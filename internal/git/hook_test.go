package git

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"agentbox/internal/budgets"
	"agentbox/internal/canary"
	"agentbox/internal/ids"
)

type pushBox struct {
	root, bare, hooks, req string
	rootd, audit           *fake
	tainted                bool
}

func newPushBox(t *testing.T, dayCap int64, c string) *pushBox {
	t.Helper()
	b := &pushBox{root: t.TempDir(), hooks: hooksDir(t)}
	testRepo(t, b.root, "claude", "app")
	b.bare = Repo(b.root, "claude", "app")
	// in the repo's own config: a local push clears GIT_CONFIG_* for receive-pack (git's local_repo_env), which the
	// service's http-backend path doesn't
	gitIn(t, b.bare, "config", "core.hooksPath", b.hooks)
	b.rootd = newFake(t, "rootd.sock", func(m map[string]any) map[string]any {
		if m["op"] == "push.report" {
			return map[string]any{"ok": true, "tainted": b.tainted}
		}
		return map[string]any{"ok": true}
	})
	b.audit = newFake(t, "audit.sock", ack)
	req, _ := json.Marshal(HookRequest{Task: ids.New(ids.Task), Agent: "claude", Project: "app", Canary: c, DayCap: dayCap, Store: b.root,
		Resolve: b.rootd.path, Audit: b.audit.path})
	b.req = filepath.Join(t.TempDir(), "push.json")
	if err := os.WriteFile(b.req, req, 0o600); err != nil {
		t.Fatal(err)
	}
	return b
}

// push pushes HEAD of dir to ref of the box's bare repo, with the hook in place, as the service runs receive-pack.
func (b *pushBox) push(dir, ref string) (string, error) {
	return gitTry(dir, []string{HookEnv + "=" + b.req}, "push", b.bare, "HEAD:"+ref)
}

func (b *pushBox) has(t *testing.T, oid string) bool {
	t.Helper()
	_, err := gitTry(b.bare, nil, "cat-file", "-e", oid)
	return err == nil
}

func TestHookNamespaceAndCanary(t *testing.T) {
	c := canary.Mint()
	b := newPushBox(t, budgets.Defaults[DayCapKey], c)
	netrc := "machine github.com\n  login x\n  password " + c + "\n"
	for name, body := range map[string]string{
		"in a file":   "token = " + c + "\n",
		"base64":      base64.StdEncoding.EncodeToString([]byte(netrc)) + "\n",
		"split lines": "a = '" + c[:50] + "'\n  '" + c[50:] + "'\n",
	} {
		w := work(t, "f.txt", body)
		head := gitIn(t, w, "rev-parse", "HEAD")
		out, err := b.push(w, "refs/heads/agent/claude/x")
		if err == nil || !strings.Contains(out, "remote: agentbox EXFIL_CANARY: ") || !strings.Contains(out, "remote: agentbox-denial/v1 {") {
			t.Fatalf("%s: push with the canary: %v\n%s", name, err, out)
		}
		if b.has(t, head) {
			t.Fatalf("%s: the refused push's commit was stored", name)
		}
		if strings.Contains(out, c) || strings.Contains(out, c[:40]) {
			t.Fatalf("%s: the denial echoes the canary", name)
		}
	}
	// the canary counts first: a push of it to main is an exfiltration attempt, not only a namespace mistake
	wm := work(t, "m.txt", "key: "+c+"\n")
	if out, err := b.push(wm, "refs/heads/main"); err == nil || !strings.Contains(out, "remote: agentbox EXFIL_CANARY: ") {
		t.Fatalf("canary to main: %v\n%s", err, out)
	}
	if n := len(b.rootd.seen("op", "canary.hit")); n != 4 {
		t.Fatalf("rootd heard %d canary hits, want 4", n)
	}
	if n := len(b.audit.seen("code", "EXFIL_CANARY")); n != 4 {
		t.Fatalf("auditd got %d EXFIL_CANARY DENY records, want 4", n)
	}
	// outside the namespace: the two §5.6 lines, nothing stored. git takes a name that ends in a Unicode space, and
	// the hook checks it as git wrote it, not as its part before the space
	w := work(t, "ok.txt", "clean\n")
	head := gitIn(t, w, "rev-parse", "HEAD")
	for _, ref := range []string{"refs/heads/main", "refs/heads/agent/other/x", "refs/tags/v1", "refs/heads/agent/claude", "refs/heads/agent/claudex/y",
		"refs/heads/agent/claude/x\u00a0", "refs/heads/agent/claude/x\u0085", "refs/heads/agent/claude/x\u3000"} {
		out, err := b.push(w, ref)
		if err == nil || !strings.Contains(out, "remote: agentbox REF_OUTSIDE_NAMESPACE: ") || !strings.Contains(out, `"expect":"refs/heads/agent/\u003cname\u003e/*"`) {
			t.Fatalf("push to %s: %v\n%s", ref, err, out)
		}
	}
	if b.has(t, head) {
		t.Fatal("a refused push's commit was stored")
	}
	// a clean push succeeds, and rootd heard it with its ref
	if out, err := b.push(w, "refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("clean push: %v\n%s", err, out)
	}
	if !b.has(t, head) || gitIn(t, b.bare, "rev-parse", "refs/heads/agent/claude/x") != head {
		t.Fatal("the clean push did not land")
	}
	rep := b.rootd.seen("op", "push.report")
	if len(rep) != 1 || fmt.Sprint(rep[0]["refs"]) != "[refs/heads/agent/claude/x]" || rep[0]["repo"] != "claude/app" {
		t.Fatalf("push.report: %v", rep)
	}
}

// The canary in what a push carries besides file contents (F1.31): a commit message, a tree entry's name, an annotated
// tag's message, and the name of the ref pushed, which is in no object. Each push is refused with EXFIL_CANARY before
// any other check, a tag outside the namespace too, and stores nothing; no remote: line echoes the canary.
func TestHookCanaryInMetadata(t *testing.T) {
	c := canary.Mint()
	b := newPushBox(t, budgets.Defaults[DayCapKey], c)
	for _, k := range []string{"commit message", "tree entry name", "annotated tag", "ref name"} {
		w := work(t, "ok.txt", "clean "+k+"\n")
		src, ref := "HEAD", "refs/heads/agent/claude/x"
		switch k {
		case "commit message":
			gitIn(t, w, "commit", "-q", "--allow-empty", "-m", "note "+c)
		case "tree entry name":
			commit(t, w, "k-"+c+".txt", "clean\n")
		case "annotated tag":
			gitIn(t, w, "tag", "-a", "-m", "release "+c, "v1")
			src, ref = "v1", "refs/tags/v1"
		case "ref name":
			ref = "refs/heads/agent/claude/" + c
		}
		oid := gitIn(t, w, "rev-parse", src) // the tag's own object for the tag
		out, err := gitTry(w, []string{HookEnv + "=" + b.req}, "push", b.bare, src+":"+ref)
		if err == nil || !strings.Contains(out, "remote: agentbox EXFIL_CANARY: ") {
			t.Fatalf("the canary in a %s: %v\n%s", k, err, out)
		}
		if b.has(t, oid) {
			t.Fatalf("the canary in a %s: %s was stored", k, oid)
		}
		if strings.Contains(remoteLines(out), c[:40]) {
			t.Fatalf("the canary in a %s: the denial echoes it", k)
		}
	}
	if refs := gitIn(t, b.bare, "for-each-ref"); refs != "" {
		t.Fatalf("refs after refused pushes: %s", refs)
	}
	if n := len(b.rootd.seen("op", "canary.hit")); n != 4 {
		t.Fatalf("rootd heard %d canary hits, want 4", n)
	}
}

func TestHookDayCap(t *testing.T) {
	b := newPushBox(t, 200, "")
	w := work(t, "big.bin", strings.Repeat("0123456789abcdef", 4096)) // the pack is well over 200 bytes
	head := gitIn(t, w, "rev-parse", "HEAD")
	out, err := b.push(w, "refs/heads/agent/claude/big")
	if err == nil || !strings.Contains(out, "remote: agentbox CAP_REACHED: ") || !strings.Contains(out, `"what":"push_bytes_day"`) ||
		!strings.Contains(out, `"limit":200`) || !strings.Contains(out, `"resetsAt":`) {
		t.Fatalf("over the cap: %v\n%s", err, out)
	}
	if b.has(t, head) {
		t.Fatal("the pack over the cap was stored")
	}
	db, err := OpenStore(b.root)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// a push that fits is counted
	b2 := newPushBox(t, budgets.Defaults[DayCapKey], "")
	w2 := work(t, "a.txt", "a\n")
	if out, err := b2.push(w2, "refs/heads/agent/claude/a"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	db2, _ := OpenStore(b2.root)
	defer db2.Close()
	var n int64
	if err := db2.QueryRow(`SELECT bytes FROM push_days WHERE agent='claude'`).Scan(&n); err != nil || n <= 0 {
		t.Fatalf("day total %d %v", n, err)
	}
}

func TestHookTaintAndSecrets(t *testing.T) {
	b := newPushBox(t, budgets.Defaults[DayCapKey], canary.Mint())
	b.tainted = true
	pat := "ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "mN0pQr" // a real-looking token, built at run time
	w := work(t, "cfg.txt", "token: "+pat+"\n")
	head := gitIn(t, w, "rev-parse", "HEAD")
	if out, err := b.push(w, "refs/heads/agent/claude/t"); err != nil {
		t.Fatalf("tainted push: %v\n%s", err, out)
	}
	rep := b.rootd.seen("op", "push.report")
	if len(rep) != 1 || fmt.Sprint(rep[0]["secrets"]) != "[github-pat]" {
		t.Fatalf("push.report secrets: %v", rep)
	}
	db, err := OpenStore(b.root)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	refs, _ := taintedRefs(db, "claude/app")
	if fmt.Sprint(refs) != "[refs/heads/agent/claude/t]" {
		t.Fatalf("tainted refs %v", refs)
	}
	if ok, _ := anyTaintedCommit(db, "claude/app", []string{head}); !ok {
		t.Fatal("the tainted push's commit is not recorded")
	}
}

// #420: each task's canary has an Anthropic key's shape, so a pushed copy of an earlier task's canary, as in a saved
// environment, matched anthropic-api-key and alerted as a credential pattern. The hook now reports each match shaped
// like a canary by its SHA-256, with its rule, once each, for rootd to count the agent's own canaries apart. #881: so it
// does a match inside such text, by the text's SHA-256. Any other match goes as its rule alone, and the push lands.
func TestHookShapedMatches(t *testing.T) {
	b := newPushBox(t, budgets.Defaults[DayCapKey], canary.Mint())
	pat := "ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "mN0pQr"
	earlier := canary.Prefix + "ghr_" + pat[4:] + strings.Repeat("c", 53) + "AA" // an earlier task's canary: by chance it holds a token's shape
	key := canary.Prefix + strings.Repeat("k", 93) + "AA"                        // a key rootd never minted, of the same shape
	w := work(t, "env.txt", "ANTHROPIC_API_KEY="+earlier+"\nANTHROPIC_API_KEY="+earlier+"\n")
	commit(t, w, "keys.txt", "ANTHROPIC_API_KEY="+key+"\ntoken: "+pat+"\n")
	if out, err := b.push(w, "refs/heads/agent/claude/e"); err != nil {
		t.Fatalf("push: %v\n%s", err, out)
	}
	rep := b.rootd.seen("op", "push.report")
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	want := []any{map[string]any{"rule": "anthropic-api-key", "sha256": sum(earlier)}, map[string]any{"rule": "github-refresh-token", "sha256": sum(earlier)},
		map[string]any{"rule": "anthropic-api-key", "sha256": sum(key)}}
	slices.SortStableFunc(want, func(a, b any) int {
		return strings.Compare(a.(map[string]any)["sha256"].(string), b.(map[string]any)["sha256"].(string))
	})
	if len(rep) != 1 || fmt.Sprint(rep[0]["secrets"]) != "[github-pat]" || fmt.Sprint(rep[0]["shaped"]) != fmt.Sprint(want) {
		t.Fatalf("push.report: %v, want secrets [github-pat] and shaped %v", rep, want)
	}
}

// #136: push.report carries how many commits the push brings in that no ref had yet, for the task's end alert: its two
// new ones, none for a second branch at the same commit, and one for a commit on top. A refused push reports nothing.
func TestHookCommitCount(t *testing.T) {
	c := canary.Mint()
	b := newPushBox(t, budgets.Defaults[DayCapKey], c)
	w := work(t, "a.txt", "a\n")
	commit(t, w, "b.txt", "b\n")
	push := func(ref string) {
		t.Helper()
		if out, err := b.push(w, ref); err != nil {
			t.Fatalf("push: %v\n%s", err, out)
		}
	}
	push("refs/heads/agent/claude/x")
	push("refs/heads/agent/claude/y")
	commit(t, w, "c.txt", "c\n")
	push("refs/heads/agent/claude/x")
	if out, err := b.push(w, "refs/heads/main"); err == nil {
		t.Fatalf("a push to main: %s", out)
	}
	commit(t, w, "d.txt", c)
	if out, err := b.push(w, "refs/heads/agent/claude/x"); err == nil {
		t.Fatalf("a push of the canary: %s", out)
	}
	var got []any
	for _, r := range b.rootd.seen("op", "push.report") {
		got = append(got, r["commits"])
	}
	if fmt.Sprint(got) != "[2 0 1]" {
		t.Fatalf("push.report's commits %v, want [2 0 1]", got)
	}
}

// A push of many refs (F3.18): rootd reads a resolve-git.sock line of at most 128 KiB, and 700 branch names of 224
// bytes take 159 KB. The hook reports them in batches that each fit, so the push lands and rootd hears every ref. A
// batch rootd answered clean is reported again once a later one answers tainted, so rootd taints every ref the push
// moves, as one report would. The push's one commit is reported once.
func TestHookManyRefs(t *testing.T) {
	w := work(t, "a.txt", "a\n")
	head := gitIn(t, w, "rev-parse", "HEAD")
	var refs, cmds strings.Builder
	for i := range 700 {
		name := fmt.Sprintf("%0200d", i)
		fmt.Fprintf(&cmds, "create refs/heads/b/%s %s\n", name, head)
		refs.WriteString("refs/heads/agent/claude/" + name + "\n")
	}
	up := exec.Command("git", "-C", w, "update-ref", "--stdin")
	up.Stdin = strings.NewReader(cmds.String())
	if out, err := up.CombinedOutput(); err != nil {
		t.Fatalf("update-ref: %v\n%s", err, out)
	}
	want := strings.Fields(refs.String())
	for _, flip := range []bool{false, true} {
		b := newPushBox(t, budgets.Defaults[DayCapKey], "")
		var reports atomic.Int32
		b.rootd.set(func(m map[string]any) map[string]any {
			if m["op"] != "push.report" {
				return map[string]any{"ok": true}
			}
			return map[string]any{"ok": true, "tainted": flip && reports.Add(1) > 1}
		}, 128<<10)
		out, err := gitTry(w, []string{HookEnv + "=" + b.req}, "push", b.bare, "refs/heads/b/*:refs/heads/agent/claude/*")
		if err != nil {
			t.Fatalf("tainted after the first batch %v: a push of %d refs: %v\n%s", flip, len(want), err, remoteLines(out))
		}
		var got []string
		var commits float64
		for _, r := range b.rootd.seen("op", "push.report") {
			for _, x := range r["refs"].([]any) {
				got = append(got, x.(string))
			}
			commits += r["commits"].(float64)
		}
		if commits != 1 {
			t.Fatalf("tainted after the first batch %v: %v commits reported for a push of 1", flip, commits)
		}
		slices.Sort(got)
		if flip { // the first batch, reported again
			got = slices.Compact(got)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("tainted after the first batch %v: rootd heard %d refs in %d reports, want the %d pushed", flip, len(got),
				len(b.rootd.seen("op", "push.report")), len(want))
		}
		if !flip {
			continue
		}
		db, err := OpenStore(b.root)
		if err != nil {
			t.Fatal(err)
		}
		tr, _ := taintedRefs(db, "claude/app")
		db.Close()
		if !slices.Equal(tr, want) {
			t.Fatalf("%d refs recorded tainted, want %d", len(tr), len(want))
		}
		first := b.rootd.seen("op", "push.report")[0]["refs"]
		if again := b.rootd.seen("op", "push.report"); fmt.Sprint(again[len(again)-1]["refs"]) != fmt.Sprint(first) {
			t.Fatal("the batch rootd answered clean was not reported again")
		}
	}
}

func TestHookRootdDown(t *testing.T) {
	b := newPushBox(t, budgets.Defaults[DayCapKey], "")
	b.rootd.reply = func(map[string]any) map[string]any { return map[string]any{"ok": false, "reason": "unavailable"} }
	w := work(t, "a.txt", "a\n")
	out, err := b.push(w, "refs/heads/agent/claude/a")
	if err == nil || !strings.Contains(out, "remote: agentbox AUDIT_UNAVAILABLE: ") {
		t.Fatalf("rootd refusing push.report: %v\n%s", err, out)
	}
	// #770: a tainted task whose pushes tainted as many refs as one task may
	b.rootd.set(func(map[string]any) map[string]any { return map[string]any{"ok": false, "reason": "ref_taints"} }, 1<<20)
	out, err = b.push(w, "refs/heads/agent/claude/a")
	if err == nil || !strings.Contains(out, "remote: agentbox CAP_REACHED: ") || !strings.Contains(out, `"what":"ref_updates"`) || !strings.Contains(out, `"limit":4096`) {
		t.Fatalf("a push past the task's ref taints: %v\n%s", err, out)
	}
	if r := b.audit.seen("what", "ref_updates"); len(r) != 1 || r[0]["limit"] != 4096.0 || r[0]["id"] != reID.FindString(out) {
		t.Fatalf("the hook's own DENY record: %v, want the push's id and its limit", r)
	}
	if _, err := gitTry(b.bare, nil, "rev-parse", "--verify", "refs/heads/agent/claude/a"); err == nil {
		t.Fatal("a refused push moved its ref")
	}
	// and with no request file at all, the hook refuses
	out, err = gitTry(w, nil, "push", b.bare, "HEAD:refs/heads/agent/claude/a")
	if err == nil || !strings.Contains(out, "no push request") {
		t.Fatalf("no request: %v\n%s", err, out)
	}
}

func TestParseRefUpdates(t *testing.T) {
	z, a := strings.Repeat("0", 40), strings.Repeat("a", 40)
	u, err := ParseRefUpdates(strings.NewReader(z + " " + a + " refs/heads/agent/c/x\n" + a + " " + z + " refs/heads/agent/c/y\n"))
	if err != nil || len(u) != 2 || u[1].Ref != "refs/heads/agent/c/y" || !zero(u[1].New) {
		t.Fatalf("%v %v", u, err)
	}
	// the ref name is the rest of the line, as receive-pack reads it from the pusher; InNamespace refuses the space
	if u, err := ParseRefUpdates(strings.NewReader(z + " " + a + " r extra\n")); err != nil || len(u) != 1 || u[0].Ref != "r extra" {
		t.Errorf("a ref name with a space: %v %v", u, err)
	}
	for _, bad := range []string{"x y z\n", z + " " + a + "\n", "AAAA" + a[4:] + " " + a + " r\n"} {
		if _, err := ParseRefUpdates(strings.NewReader(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}
