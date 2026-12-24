package hack

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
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

// TestApplyGateRow runs apply-gate.sh's readers of a change of the OS under dash, as root in the VM would, on a rootd.db, an
// audit chain and a journal of this test's (#740): op_gen reads the row and the generation from what os apply printed,
// row and ended how the row stands, closure and taken what it binds, and alerted counts the alert that root changed the
// OS, of this row alone, in both places. A wrong end or count is a failure, not a wait without end.
func TestApplyGateRow(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	py, err := exec.LookPath("python3") // as on the VM
	if err != nil {
		t.Skip("python3 not installed")
	}
	src, err := os.ReadFile("apply-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	d := t.TempDir()
	script := "VM=" + d + " PRO=resolute-proposed\nroot() { " + dash + " -s; }\nsleep() { :; }\n" +
		"date() { echo >>ticks; echo $(( $(wc -l <ticks) * 100 )); }\n" // each look at the clock is 100 s later
	for _, f := range []string{"op_gen", "row", "closure", "ended", "alerts", "alerted", "taken", "last_run"} {
		def := regexp.MustCompile(`(?m)^` + f + `\(\) \{.*\}$`).Find(src)
		if def == nil {
			def = regexp.MustCompile(`(?ms)^` + f + `\(\) \{.*?^\}$`).Find(src)
		}
		if def == nil {
			t.Fatalf("%s() not found in apply-gate.sh", f)
		}
		script += string(def) + "\n"
	}
	script = strings.ReplaceAll(script, "/var/lib/agentbox/", d+"/")
	for f, b := range map[string]string{
		"apply.out": "pnd_A builds gen-7\nos: clone gen-6 -> gen-7\nbuilt gen-7: the next boot tries agentbox-gen-7-7.0.0-1-generic once; health\n",
		"none.out":  "agentbox: os apply: busy: pnd_B holds the OS lock for gen-6 (built)\n",
		"mk.py": `import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("CREATE TABLE pending(id, state, reason, result, bound)")
db.executemany("INSERT INTO pending VALUES(?, ?, ?, ?, ?)", [
    ("pnd_A", "executed", None, '{"gen":7}', '{"closureHash":"c1c2","entries":[{"op":"Inst","package":"dracut-core","version":"110-1","suite":"test/resolute-proposed"},{"op":"Inst","package":"hello","version":"2.10","suite":"resolute"},{"op":"Remv","package":"sl","version":"","suite":""}]}'),
    ("pnd_B", "failed", "EFFECT_FAILED", None, "{}")])
db.commit()
`,
		"audit/1.jsonl": `{"op":"pnd_A","reason":"os_root_apply","seq":1,"type":"ALERT"}` + "\n" + `{"op":"pnd_B","reason":"os_root_apply","seq":2,"type":"ALERT"}` + "\n" + `{"op":"pnd_A","reason":"other","seq":3,"type":"ALERT"}` + "\n",
		"bin/journalctl": "#!/bin/sh\necho 'ALERT root changes the OS with no approver: os.pkg.install pnd_A builds gen-7'\n" +
			"echo 'alert sent: root changes the OS with no approver: os.pkg.install pnd_A builds gen-7'\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(d, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, f), []byte(b), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if out, err := exec.Command(py, filepath.Join(d, "mk.py"), filepath.Join(d, "rootd.db")).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	for _, c := range [][2]string{
		{`op_gen; echo "$? $OP $M"`, "0 pnd_A gen-7\n"},
		{`mv none.out apply.out; op_gen; echo "$? $OP $M"`, "1  \n"},
		{`OP=pnd_A; row`, `executed {"gen":7}` + "\n"},
		{`OP=pnd_B; row`, "failed EFFECT_FAILED\n"},
		{`OP=pnd_C; row`, "\n"},
		{`OP=pnd_A M=gen-7; ended "executed {\"gen\":${M#gen-}}"; echo $?`, "0\n"},
		{`OP=pnd_B; ended "executed {\"gen\":7}"; echo $?`, "pnd_B: failed EFFECT_FAILED, not executed {\"gen\":7}\n1\n"},
		{`OP=pnd_A; closure`, "c1c2\nInst dracut-core 110-1 test/resolute-proposed\nInst hello 2.10 resolute\nRemv sl  \n"},
		{`OP=pnd_A; taken`, "dracut-core\n"},
		{`OP=pnd_A; alerted 1; echo $?`, "0\n"},
		{`OP=pnd_B; alerted 1; echo $?`, "pnd_B: alerts 1 0\n1\n"}, // never sent to ntfy
		{`OP=pnd_C; alerted 0; echo $?`, "0\n"},
		// the last whole run's problems, less its report of a failed unit and what follows it (#741)
		{`E=e7; { echo "agentbox: ALERT: x"; printf 'agentbox: health: %s\n' a "trial $E not committed yet; the" "u.service exit-code (restarts 3) sent to rootd; triage queued: false" b c "trial $E not committed yet; the" d; } | last_run`, "b\nc\n"},
	} {
		cmd := exec.Command(dash, "-c", script+c[0])
		cmd.Dir = d
		cmd.Env = append(os.Environ(), "PATH="+filepath.Join(d, "bin")+":"+os.Getenv("PATH"))
		if out, err := cmd.CombinedOutput(); err != nil || string(out) != c[1] {
			t.Errorf("%s printed %q (%v), want %q", c[0], out, err, c[1])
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

// TestApplyGateBootJob runs apply-gate.sh's cuts scenario and its up() under dash, with every other helper a stub, and
// stand-in hack/powercut.sh and hack/vm.sh scripts that fail at once, as the real ones do on a short disk or with no VM
// disk (#545). cuts checks the replay disk's room before it boots or cuts anything, and a wait for SSH after a
// background boot ends when that boot's job does: the gate aborts within seconds with the job's error, not 900 s later
// with "no SSH".
func TestApplyGateBootJob(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("apply-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	// every helper a stub that notes its name; each case then defines the code under test as apply-gate.sh has it
	var stubs strings.Builder
	stubs.WriteString("VM=.vm LOG=log OUT=out ENC=tpm2 DEADLINE=300 A=/agentbox\n")
	for _, m := range regexp.MustCompile(`(?m)^([a-z_]+)\(\) \{`).FindAllSubmatch(src, -1) {
		stubs.WriteString(string(m[1]) + "() { cat >/dev/null 2>&1; echo " + string(m[1]) + " >>calls; }\n")
	}
	stubs.WriteString("running() { false; }\n") // the VM is off, and bootid's stub prints no boot id: SSH never answers
	defs := map[string][]byte{}
	for _, f := range []string{"log", "die", "wait_boot", "boot_bg", "up", "sc_cuts"} {
		def := regexp.MustCompile(`(?m)^` + f + `\(\) \{.*\}$`).Find(src)
		if def == nil {
			def = regexp.MustCompile(`(?ms)^` + f + `\(\) \{\n.*?^\}$`).Find(src)
		}
		if def == nil && f != "boot_bg" { // boot_bg is the fix; the test must fail, not stop, where it is missing
			t.Fatalf("%s() not found in apply-gate.sh", f)
		}
		defs[f] = def
	}
	const short = "powercut.sh: /tmp/agentbox-powercut-2 has 24 GiB free; a logged run and its replays need 25"
	const nodisk = "vm.sh: no disk; run install first"
	for _, c := range []struct {
		name, room, run, want string
		calls, none           []string
	}{
		{"a short replay disk: cuts aborts before it boots the VM or cuts", "echo '" + short + "' >&2; exit 1", "sc_cuts",
			"ABORT cuts: " + short, []string{"powercut.sh room"}, []string{"up", "cut_at", "powercut.sh log boot"}},
		{"powercut.sh log stops at its disk check after the cuts: the wait for SSH ends with it", "exit 0", "sc_cuts",
			short, []string{"powercut.sh room", "cut_at", "powercut.sh log boot"}, nil},
		{"vm.sh boot fails: up's wait for SSH ends with it", "exit 0", "up", nodisk, []string{"vm.sh boot"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := t.TempDir()
			for f, s := range map[string]string{
				"hack/powercut.sh": "#!/bin/sh\necho \"powercut.sh $*\" >>calls\ncase $1 in room) " + c.room + " ;; log) echo '" + short + "' >&2; exit 1 ;; esac\nexit 1\n",
				"hack/vm.sh":       "#!/bin/sh\necho \"vm.sh $*\" >>calls\ncase $1 in boot) echo '" + nodisk + "' >&2; exit 1 ;; esac\nexit 1\n",
				"log":              "", "out": "", "calls": "",
			} {
				if err := os.MkdirAll(filepath.Dir(filepath.Join(d, f)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(d, f), []byte(s), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// after the writes: a case's fork while another case writes a stub gives the child that stub's descriptor until
			// the child execs, and a run of the stub meanwhile fails with ETXTBSY (golang/go#22315). So each case writes its
			// stubs before any case runs (#815)
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			script := stubs.String()
			for _, f := range []string{"log", "die", "wait_boot", "boot_bg", c.run} {
				script += string(defs[f]) + "\n"
			}
			cmd := exec.CommandContext(ctx, dash, "-c", script+c.run+"\necho returned\n")
			cmd.Dir = d
			start := time.Now()
			out, err := cmd.CombinedOutput()
			took := time.Since(start)
			if took > 30*time.Second {
				t.Errorf("took %v: the gate waited for SSH after the boot job had ended", took.Round(time.Second))
			}
			if b, _ := os.ReadFile(filepath.Join(d, "out")); err == nil || !strings.Contains(string(b), "ABORT") || !strings.Contains(string(b), c.want) {
				t.Errorf("%s: %v; gate printed:\n%s\nwant an ABORT with %q", c.run, err, b, c.want)
			}
			b, _ := os.ReadFile(filepath.Join(d, "calls"))
			calls := strings.Split(strings.TrimSpace(string(b)), "\n")
			for _, w := range c.calls {
				if !slices.Contains(calls, w) {
					t.Errorf("no %q among the calls %q", w, calls)
				}
			}
			for _, w := range c.none {
				if slices.Contains(calls, w) {
					t.Errorf("%q ran before the abort: calls %q", w, calls)
				}
			}
			if t.Failed() {
				t.Logf("dash output:\n%s", out)
			}
		})
	}
}
