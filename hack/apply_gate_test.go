package hack

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// TestApplyGateChecks runs every check call of apply-gate.sh under dash, with apply-gate.sh's own check(), every
// variable the calls name and every helper they call (the VM's answers) set to shell syntax that creates a marker file
// if the host ever parses it as code. A check must name the guest's values for eval to expand, never splice them into
// the text eval parses: root in the test VM would otherwise run commands as the developer on the Mac.
func TestApplyGateChecks(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("apply-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	def := regexp.MustCompile(`(?m)^check\(\) \{.*\}$`).Find(src)
	if def == nil {
		t.Fatal("check() not found in apply-gate.sh")
	}
	// each call runs on its own, from `check "` to the end of its line
	var calls [][]byte
	for _, l := range bytes.Split(src, []byte("\n")) {
		if i := bytes.Index(l, []byte(`check "`)); i >= 0 && !bytes.HasPrefix(bytes.TrimSpace(l), []byte("#")) {
			calls = append(calls, l[i:])
		}
	}
	if len(calls) < 20 {
		t.Fatalf("found only %d check calls in apply-gate.sh", len(calls))
	}
	vars := map[string]bool{}
	for _, c := range calls {
		for _, m := range regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)`).FindAllSubmatch(c, -1) {
			vars[string(m[1])] = true
		}
	}
	for _, v := range []string{"LOG", "fails", "IFS", "PATH", "HOME"} { // check()'s own state and the shell's
		delete(vars, v)
	}
	var set strings.Builder
	for v := range vars {
		set.WriteString(v + `=$X` + "\n")
	}
	var stubs strings.Builder
	for _, m := range regexp.MustCompile(`(?m)^([a-z_]+)\(\) \{`).FindAllSubmatch(src, -1) {
		if f := string(m[1]); f != "check" && f != "log" && f != "die" {
			stubs.WriteString(f + `() { cat >/dev/null 2>&1; printf '%s\n' "$X"; }` + "\n")
		}
	}
	prelude := "fails=0 LOG=/dev/null\nlog() { printf '%s\\n' \"$*\" >> checks.out; }\ndie() { log \"ABORT $*\"; }\n" +
		stubs.String() + string(def) + "\n" + set.String() + `set -- "$X" "$X" "$X"` + "\n"
	run := func(payload string, lines [][]byte) (marker bool, checks []string, out []byte, err error) {
		dir := t.TempDir()
		script := prelude
		for _, l := range lines {
			script += "( " + string(l) + " ) || :\n"
		}
		c := exec.Command(dash, "-c", script)
		c.Dir = dir
		c.Env = append(os.Environ(), "X="+payload)
		out, err = c.CombinedOutput()
		_, serr := os.Stat(filepath.Join(dir, "ran"))
		b, _ := os.ReadFile(filepath.Join(dir, "checks.out"))
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if strings.HasPrefix(l, "PASS ") || strings.HasPrefix(l, "FAIL ") {
				checks = append(checks, l)
			}
		}
		return serr == nil, checks, out, err
	}
	// each payload breaks out of one way of splicing: single quotes, double quotes, bare words
	payloads := []string{`x';touch ran;'x`, `x";touch ran;"x`, `x;touch ran;#`, `$(touch ran)`, "`touch ran`"}
	// the payloads must run when spliced, or a pass proves nothing
	control := [][]byte{
		[]byte(`check c1 "[ \"\$(committed)\" = '$C' ]"`),
		[]byte(`check c2 "[ \"\$(committed)\" = \"$C\" ]"`),
		[]byte(`check c3 "[ \"\$(committed)\" = $C ]"`),
	}
	for _, p := range payloads {
		if marker, _, out, err := run(p, control); err != nil || !marker {
			t.Errorf("control %q: spliced, it did not run (%v)\n%s", p, err, out)
		}
		marker, checks, out, err := run(p, calls)
		if err != nil {
			t.Errorf("%q: dash: %v\n%s", p, err, out)
		}
		if marker {
			for _, c := range calls {
				if m, _, _, _ := run(p, [][]byte{c}); m {
					t.Errorf("%q: this check runs a guest value as code on the host: %s", p, c)
				}
			}
		}
		if len(checks) != len(calls) {
			t.Errorf("%q: %d of %d check calls ran:\n%s\n%s", p, len(checks), len(calls), strings.Join(checks, "\n"), out)
		}
	}
}

// TestApplyGatePCTaskFence runs apply-gate.sh's pc_task against fenceStub (#665): the heredoc as the host expands it,
// under dash as the VM's sh -s runs it. Linux can mark qgroups inconsistent once it drops a deleted subvolume, seconds
// after the delete, so rootd can fence between pc_task's quota check and its task new, and refuse that task new BUSY
// with the reason quota_fence. pc_task then waits the fence out and runs task new again, 3 times at most, as the tasks
// gate does (#230). Any other refusal fails the step at once, and a fence that never drops ends it after 300 polls.
func TestApplyGatePCTaskFence(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	if _, err := exec.LookPath("python3"); err != nil { // pc_task reads task list with it, as on the VM
		t.Skip("python3 not installed")
	}
	src, err := os.ReadFile("apply-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	def := regexp.MustCompile(`(?ms)^pc_task\(\) \{.*?^EOF\n\}$`).Find(src)
	if def == nil {
		t.Fatal("pc_task() not found in apply-gate.sh")
	}
	const prompt = "date +%s%N >> /workspace/pc.log\n"
	n, q, l := "task new --agent pc --cli sh --deadline 2m", "quota check", "task list"
	polls := strings.Split(strings.Repeat(q+"\n", 300), "\n")[:300]
	top := t.TempDir()
	for i, c := range []struct {
		name, q, r, want string
		calls            []string
	}{
		{"a fence up between the quota check and task new: task new runs again once it is down, and the task completes",
			"false\ntrue\nfalse\n", "fence\nok\n", "0\n", []string{q, n, q, q, n, l}},
		{"another refusal: no second try", "false\n", "other\n", "1\n", []string{q, n}},
		{"a fence that comes back each time: 3 more tries, then the step fails", "false\nfalse\nfalse\nfalse\n",
			"fence\nfence\nfence\nfence\nok\n", "1\n", []string{q, n, q, n, q, n, q, n}},
		{"a fence that never drops: 300 polls, then the step fails", "false\n", "fence\n", "1\n", append([]string{q, n}, polls...)},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := filepath.Join(top, strconv.Itoa(i))
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
			for f, s := range map[string]string{"agentbox": fenceStub, "q": c.q, "r": c.r, "calls": "", "stdin": ""} {
				if err := os.WriteFile(filepath.Join(d, f), []byte(s), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// root runs its stdin as on the VM, under sh -s; there a sleep function makes the polls' sleeps return at once
			script := "A=" + d + "/agentbox LOG=" + d + "/log\nroot() { { echo 'sleep() { :; }'; cat; } | " + dash + " -s; }\n" +
				strings.ReplaceAll(string(def), "/tmp/pc-new", d+"/pc-new") + "\npc_task; echo $?\n"
			out, err := exec.Command(dash, "-c", script).CombinedOutput()
			if log, _ := os.ReadFile(filepath.Join(d, "log")); err != nil || string(out) != c.want {
				t.Errorf("pc_task printed %q (%v), want %q; its log:\n%s", out, err, c.want, log)
			}
			calls, _ := os.ReadFile(filepath.Join(d, "calls"))
			if got := strings.Split(strings.TrimSuffix(string(calls), "\n"), "\n"); strings.Join(got, "|") != strings.Join(c.calls, "|") {
				t.Errorf("%d calls %q, want %d %q", len(got), got, len(c.calls), c.calls)
			}
			tries := strings.Count(strings.Join(c.calls, "\n"), n)
			if in, _ := os.ReadFile(filepath.Join(d, "stdin")); string(in) != strings.Repeat(prompt, tries) {
				t.Errorf("task new read %q, want the prompt %d times", in, tries)
			}
		})
	}
}
