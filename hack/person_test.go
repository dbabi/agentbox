package hack

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/approval"

	_ "modernc.org/sqlite"
)

// TestPerson runs person of pending-gate/lib.sh (#967) under dash, as the suites take it out of the file, against a box of files: its
// signature is one over the row's H, and only the end of a real clear counts as one.
func TestPerson(t *testing.T) {
	for _, tool := range []string{"dash", "python3", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	const id, other, sub = "pnd_01MAY7KSFPGMDT3BHTCF0EDCYG", "pnd_01MAY80M7QTVJBJ77TJC0Q9SS5", "workspace:claude#1"
	const file = "pnd_01MAY80M7QTVJBJ77TJC0Q9SS6" // the name of a file, whose row would be another one
	dir := t.TempDir()
	write := func(name, text string, mode os.FileMode) {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := errors.Join(os.MkdirAll(filepath.Dir(p), 0o700), os.WriteFile(p, []byte(text), mode)); err != nil {
			t.Fatal(err)
		}
	}
	// agentbox says what it was asked, keeps what it read, and answers like the box; runuser runs the rest of its line
	write("current/bin/agentbox", `#!/bin/sh
echo "$*" >> "$0.asked"
case "$1 $2" in
"approver add") echo '{"ok":true}' ;;
"taint review") cat <<'E'
workspace:claude#1 is tainted since 2026-12-28
add 1 B: "pending `+file+`, expires"
pending `+id+`, expires 2026-12-28: workspace:claude#1
pending `+other+`, expires 2026-12-28: ref:claude/app:refs/heads/main
each waits for an approver's signature: on the laptop, run agentbox approve `+id+` `+other+`
E
;;
"memory purge") cat <<'E'
{"ok":true,"pending":"`+id+`"}
`+id+` waits for an approver's signature: on the laptop, run agentbox approve `+id+`
E
;;
"pending approve") cat > "$0.sig"; [ "$4" = `+id+` ] && echo '{"ok":true,"state":"approved"}' || echo '{"ok":true,"state":"denied"}' ;;
*) echo '{"ok":false}' ;;
esac
`, 0o755)
	write("bin/runuser", "#!/bin/sh\nshift 3\nexec \"$@\"\n", 0o755)
	asked := func() string {
		b, _ := os.ReadFile(filepath.Join(dir, "current/bin/agentbox.asked"))
		os.Remove(filepath.Join(dir, "current/bin/agentbox.asked"))
		return string(b)
	}
	person := func(args ...string) (string, error) {
		c := exec.Command("dash", append([]string{"-euc", `sed -n '/^person() {/,/^}/p' pending-gate/lib.sh |
			sed "s|/var/lib/agentbox|$0|; s|/run/gate-person|$0/key|; s|monotonic() + 75|monotonic()|" > "$0/person.sh"; . "$0/person.sh"; person "$@"`, dir}, args...)...)
		c.Env = append(os.Environ(), "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"))
		out, err := c.Output()
		return string(out), err
	}
	const h = "2f0c4e1d9b7a6853"
	db := func(name string, stmts ...string) {
		t.Helper()
		d, err := sql.Open("sqlite", filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		for _, s := range stmts {
			if _, err := d.Exec(s); err != nil {
				t.Fatalf("%s: %v", s, err)
			}
		}
	}
	write("audit/seg-000001.jsonl", "", 0o600)
	db("rootd.db", `CREATE TABLE pending(id TEXT, h TEXT, state TEXT, reason TEXT, approved_at INTEGER, op TEXT)`)
	db("audit/taint.db", `CREATE TABLE taint(subject TEXT, tainted INTEGER, epoch INTEGER)`)
	write("memory/memory.db", "", 0o600)
	db("memory/memory.db", `CREATE TABLE facts(id TEXT)`, `INSERT INTO facts VALUES('fact_1')`)

	if out, err := person("key"); err != nil || !strings.HasPrefix(asked(), "approver add --name person-") {
		t.Fatalf("key: %q, %v", out, err)
	}
	for ask, want := range map[string]string{"taint review claude": id + "\n" + other + "\n", "memory purge --id fact": id + "\n"} {
		if out, err := person(append([]string{"ask"}, strings.Fields(ask)...)...); err != nil || out != want || asked() != ask+"\n" {
			t.Errorf("ask %s: %q, %v", ask, out, err)
		}
	}
	if out, err := person("ask", "memory", "review"); err == nil {
		t.Errorf("an ask that leaves nothing to sign: %q", out)
	}
	asked()
	db("rootd.db", `INSERT INTO pending VALUES('`+id+`', '`+h+`', 'pending', NULL, NULL, '{}'), ('`+other+`', '`+h+`', 'pending', NULL, NULL, '{}')`)
	if out, err := person("sign", other); err == nil {
		t.Errorf("an approval that ends denied: %q", out)
	}
	asked()
	if out, err := person("sign", id); err != nil || asked() != "pending approve --id "+id+"\n" {
		t.Fatalf("sign: %q, %v", out, err)
	}
	c := exec.Command("ssh-keygen", "-Y", "check-novalidate", "-n", approval.Namespace, "-s", filepath.Join(dir, "current/bin/agentbox.sig"))
	c.Stdin = strings.NewReader(h)
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("what the admin sent is no signature over the row's h: %v: %s", err, out)
	}

	rec := func(typ, id, status string, at int) string {
		return fmt.Sprintf(`{"seq":1,"ts_wall":%d,"type":%q,"body":{"opId":%q,"status":%q}}`+"\n", at, typ, id, status)
	}
	const clear = `{"name":"taint.clear","args":{"subject":"` + sub + `"},"taintEpochs":{"` + sub + `":4}}`
	const purge = `{"name":"memory.purge","args":{"factId":"fact_2"},"taintEpochs":{}}`
	intent, result := rec("INTENT", id, "", 1200), rec("RESULT", id, "executed", 61000)
	for _, c := range []struct {
		name, state, op, recs string
		tainted, epoch        int
		ends                  bool
	}{
		{"a clear", "executed", clear, rec("INTENT", other, "", 1100) + intent + result, 0, 5, true},
		{"a row that waits", "approved", clear, "", 1, 4, false},
		{"a row that still runs", "executing", clear, intent + result, 0, 5, false},
		{"a refusal", "refused", clear, intent + rec("RESULT", id, "failed", 1300), 1, 4, false},
		{"no RESULT", "executed", clear, intent, 0, 5, false},
		{"another op's RESULT", "executed", clear, intent + strings.Replace(rec("RESULT", other, "executed", 1300), `"seq":1`, `"of":"`+id+`"`, 1), 0, 5, false},
		{"a RESULT that failed", "executed", clear, intent + rec("RESULT", id, "failed", 1300), 0, 5, false},
		{"two INTENTs", "executed", clear, intent + intent + result, 0, 5, false},
		{"a minute and a millisecond", "executed", clear, intent + rec("RESULT", id, "executed", 61001), 0, 5, false},
		{"an INTENT from before the approval", "executed", clear, rec("INTENT", id, "", 999) + result, 0, 5, false},
		{"a RESULT from before the INTENT", "executed", clear, intent + rec("RESULT", id, "executed", 1199), 0, 5, false},
		{"still tainted", "executed", clear, intent + result, 1, 5, false},
		{"tainted again", "executed", clear, intent + result, 1, 6, false},
		{"the same epoch", "executed", clear, intent + result, 0, 4, false},
		{"a purge that leaves the fact", "executed", strings.Replace(purge, "fact_2", "fact_1", 1), intent + result, 1, 4, false},
		{"a purge", "executed", purge, intent + result, 1, 4, true},
	} {
		write("audit/seg-000001.jsonl", c.recs, 0o600)
		db("rootd.db", `UPDATE pending SET state='`+c.state+`', approved_at=1000, op='`+c.op+`' WHERE id='`+id+`'`)
		db("audit/taint.db", `DELETE FROM taint`, fmt.Sprintf(`INSERT INTO taint VALUES('%s', %d, %d)`, sub, c.tainted, c.epoch))
		out, err := person("ends", id)
		if (err == nil) != c.ends || c.ends && out != "1200 61000\n" {
			t.Errorf("%s: %q, %v", c.name, out, err)
		}
	}
	os.Remove(filepath.Join(dir, "memory/memory.db"))
	if out, err := person("ends", id); err == nil {
		t.Errorf("a purge that leaves no memory.db: %q", out)
	}
}
