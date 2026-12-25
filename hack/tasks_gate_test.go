package hack

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
)

// TestTasksGateLiveInventory runs tasks-gate.sh's check of the socket inventory while T4 runs (#216). The gate's only
// sockets check ran after every task had ended, when no per-task entry exists, and check skips a templated path that
// is absent. The new check sits between T4's start and the t4.go that lets it end. Under dash, with stand-ins, it
// passes only when T4's witness FIFO and its gate, proxy, keys and git sockets exist and sockets check passes.
func TestTasksGateLiveInventory(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("tasks-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	def, call := gateChecks(t, "tasks-gate.sh")
	check := call("  ... while it runs, its witness FIFO")
	s, at := string(src), strings.Index(string(src), check)
	if start, end := strings.Index(s, "echo $T4 > /tmp/tg-t4"), strings.Index(s, "\ntouch $W/t4.go\n"); start < 0 || end < 0 || at < start || at > end {
		t.Fatalf("the check is at byte %d, want it after T4 starts (%d) and before t4.go lets it end (%d)", at, start, end)
	}
	check = strings.ReplaceAll(check, "/run/", "$G/run/")
	for _, c := range []struct {
		name, drop, status string
		pass               bool
	}{
		{"every entry, and sockets check passes", "", "0", true},
		{"every entry, but sockets check fails", "", "1", false},
		{"no witness FIFO", "witness", "0", false},
		{"no proxy socket", "proxy", "0", false},
		{"no git socket", "git", "0", false},
	} {
		dir, err := os.MkdirTemp("", "tg") // short, so each socket path fits in sun_path
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(dir) })
		for _, v := range []string{"witness", "gate", "proxy", "keys", "git"} {
			d := filepath.Join(dir, "run", "agentbox-"+v, "t", "t1")
			if err := os.MkdirAll(d, 0o755); err != nil {
				t.Fatal(err)
			}
			switch {
			case v == c.drop:
			case v == "witness":
				if err := syscall.Mkfifo(filepath.Join(d, "witness"), 0o600); err != nil {
					t.Fatal(err)
				}
			default:
				l, err := net.Listen("unix", filepath.Join(d, v+".sock"))
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { l.Close() })
			}
		}
		script := regexp.MustCompile(`>>/tmp/[a-z-]+\.log`).ReplaceAllLiteralString(def, ">>"+filepath.Join(dir, "check.log")) + "\n" +
			"G=" + dir + " T4=t1 B=ab\nab() { [ \"$*\" = \"sockets check\" ] && return " + c.status + "; }\n" + check + "\n"
		out, err := exec.Command(dash, "-c", script).CombinedOutput()
		if err != nil || strings.HasPrefix(string(out), "PASS ") != c.pass {
			log, _ := os.ReadFile(filepath.Join(dir, "check.log"))
			t.Errorf("%s: %q %v, want pass %v; the check printed %q", c.name, out, err, c.pass, log)
		}
	}
}

// TestTasksGatePIDTakeover runs tasks-gate.sh's #125 check as root, under dash in a new PID namespace, with a setpriv
// that sleeps 0.5 s before it drops to the agent uid, as on a busy host. Until the drop, the process at the dead pause
// process's PID is root's, so the check must wait for its exec of sleep before it reads the owner (#169). When another
// process keeps the PID, the check tries again with the next pause process.
func TestTasksGatePIDTakeover(t *testing.T) {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		t.Skip("needs root on Linux, for ns_last_pid, setpriv and a PID namespace")
	}
	sp, err := exec.LookPath("setpriv")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("tasks-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\ncheck "#125: [^"]*" '(.*?)'\n`).FindSubmatch(src)
	if m == nil {
		t.Fatal("the #125 check not found in tasks-gate.sh")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { // setpriv looks sleep up on PATH as the agent uid
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "setpriv"), []byte("#!/bin/sh\nsleep 0.5\nexec "+sp+" \"$@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	reused, pp := filepath.Join(dir, "reused"), filepath.Join(dir, "pause.pid")
	check := strings.ReplaceAll(string(m[1]), "/tmp/tg-reused", reused)
	// dash is PID 1 of the namespace, and its child sleep, which upod starts, stands in for the pause process; all of
	// them die with it. No process of the namespace can kill PID 1, so a pause.pid that names it is a PID that stays taken
	for _, first := range []string{"upod", "echo 1 > $PP"} {
		script := "PATH=" + dir + ":$PATH PP=" + pp + " U=70001\nupod() { sleep 600 </dev/null >/dev/null 2>&1 & echo $! > $PP; }\n" + first + "\n(eval \"$1\")"
		if out, err := exec.Command("unshare", "--pid", "--fork", "--mount-proc", "dash", "-c", script, "dash", check).CombinedOutput(); err != nil {
			t.Fatalf("%s: the check failed: %v\n%s", first, err, out)
		}
		p, _ := os.ReadFile(pp)
		r, err := os.ReadFile(reused)
		if err != nil || string(r) != string(p) || string(r) == "1\n" {
			t.Fatalf("%s: the check wrote %q (%v), want the PID %q of a pause process", first, r, err, p)
		}
		if err := os.Remove(reused); err != nil {
			t.Fatal(err)
		}
	}
}

// fenceStub is a stand-in agentbox for TestTasksGateFenceRetry and TestApplyGatePCTaskFence. Each quota check reports
// the next line of q ("true" once q is used up), and task list lists task_01FENCE as completed. Each other task call
// or attach gets the next line of r: fence, other, usage (exit 2) or ok, printed as rootd's CLIs print it. It logs its
// arguments to calls, and what those task calls read on stdin to stdin.
const fenceStub = `#!/bin/sh
D=${0%/*}
echo "$*" >> $D/calls
pop() { [ -s $D/$1 ] || { echo "$2"; return; }; { read -r l; cat > $D/$1.rest; } < $D/$1; mv $D/$1.rest $D/$1; echo "$l"; }
[ "$1" = quota ] && { echo "{\"ok\":true,\"fenced\":$(pop q true)}"; exit 0; }
[ "$1 $2" = "task list" ] && { echo '{"ok":true,"tasks":[{"task":"task_01FENCE","end_reason":"completed"}]}'; exit 0; }
[ "$1" = attach ] || cat >> $D/stdin
case $(pop r ok) in
fence) [ "$1" = attach ] && echo "agentbox: attach: refused: qgroups are inconsistent: writing ops wait for the rescan" >&2 ||
  echo '{"denial":{"code":"BUSY","rule":"floor.quota_fence"},"error":"qgroups are inconsistent: writing ops wait for the rescan","ok":false,"reason":"quota_fence"}'
  exit 1 ;;
other) echo '{"ok":false,"reason":"secrets_in_workspace"}'; exit 1 ;;
usage) echo "flag provided but not defined: -x" >&2; exit 2 ;;
esac
echo '{"ok":true,"task":"task_01FENCE"}'
`

// TestTasksGateFenceRetry runs tasks-gate.sh's task helpers against fenceStub (#230). A snapshot delete, such as the
// prune at each task start, can mark qgroups inconsistent seconds later. rootd then fences and rescans, and refuses
// task new, task undo and attach until the rescan ends. The helpers wait the fence out and run the call again with the
// same stdin, 3 times at most. A fence that never drops ends the wait after 180 polls, and every later wait at once.
// Any other refusal returns at once, with the command's own exit status (#216).
func TestTasksGateFenceRetry(t *testing.T) {
	src, err := os.ReadFile("tasks-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	var defs string
	for _, f := range []string{"qfenced", "unfenced", "nofence", "newt", "new", "newg", "newc"} {
		defs += string(regexp.MustCompile(`(?ms)^`+f+`\(\) \{.*?\}$`).Find(src)) + "\n"
	}
	const prompt = "echo one\necho '<two>'\n\n" // newlines at the end, which $(cat) would drop
	n, q, a := "task new --agent gt --cli sh --deadline 2m", "quota check", "attach --agent gt --cli bash"
	polls := strings.Split(strings.Repeat(q+"\n", 180), "\n")[:180]
	top := t.TempDir()
	for i, c := range []struct {
		name, q, r, body, want string
		calls                  []string
		prompts                int
	}{
		{"a fence that drops after 2 polls: task new runs again with the same prompt", "true\ntrue\nfalse\n", "fence\nok\n",
			`id=$(newc sh 2m < $D/prompt); echo "$? $id"`, "0 task_01FENCE\n", []string{n, q, q, q, n}, 2},
		{"another refusal: no wait and no second try", "", "other\n", `newc sh 2m < $D/prompt; echo $?`, "1\n", []string{n}, 1},
		{"a usage error: no second try, and its status 2 comes back", "", "usage\n", `newc sh 2m < $D/prompt; echo $?`, "2\n", []string{n}, 1},
		{"a fence that rises again each time: 3 more tries, then the refusal", "false\nfalse\nfalse\n", "fence\nfence\nfence\nfence\nok\n",
			`newc sh 2m < $D/prompt; echo $?`, "1\n", []string{n, q, n, q, n, q, n}, 4},
		{"a fence that never drops: 180 polls, then the next wait fails at once", "", "fence\nfence\n",
			`newc sh 2m < $D/prompt; echo $?; newc sh 2m < $D/prompt; echo $?`, "1\n1\n", append(append([]string{n}, polls...), n), 2},
		{"attach prints only the fence's error: it runs again too, with stdin from /dev/null", "false\n", "fence\nother\n",
			`nofence /dev/null $D/out $B attach --agent gt --cli bash; echo $?; grep -c secrets_in_workspace $D/out`, "1\n1\n", []string{a, q, a}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			d := filepath.Join(top, strconv.Itoa(i))
			if err := os.Mkdir(d, 0o755); err != nil {
				t.Fatal(err)
			}
			for f, s := range map[string]string{"agentbox": fenceStub, "q": c.q, "r": c.r, "prompt": prompt, "calls": "", "stdin": ""} {
				if err := os.WriteFile(filepath.Join(d, f), []byte(s), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			// a sleep function: the polls' 1 s sleeps return at once
			cmd := exec.Command("sh", "-c", "D="+d+" B="+d+"/agentbox\nsleep() { :; }\n"+strings.ReplaceAll(defs, "/tmp/tg-", d+"/tg-")+c.body+"\n")
			var stderr strings.Builder
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil || string(out) != c.want {
				t.Errorf("output %q (%v), want %q; stderr %q", out, err, c.want, stderr.String())
			}
			calls, _ := os.ReadFile(filepath.Join(d, "calls"))
			if got := strings.Split(strings.TrimSuffix(string(calls), "\n"), "\n"); strings.Join(got, "|") != strings.Join(c.calls, "|") {
				t.Errorf("%d calls %q, want %d %q", len(got), got, len(c.calls), c.calls)
			}
			if in, _ := os.ReadFile(filepath.Join(d, "stdin")); string(in) != strings.Repeat(prompt, c.prompts) {
				t.Errorf("task new read %q, want the prompt %d times", in, c.prompts)
			}
		})
	}
}

// TestTasksGateLaunchTimes runs tasks-gate.sh's launch time check under dash with a stand-in journalctl (#455). The
// line the gate keeps, PASS or FAIL, names all 20 times in launch order, also after the first one past 300 ms and for a
// launch with no time line, so a slow host shows as slow everywhere. Each launch must take under 300 ms.
func TestTasksGateLaunchTimes(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("tasks-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	def, _ := gateChecks(t, "tasks-gate.sh")
	// from after the 20 launches to the check that counts their login sessions
	m := regexp.MustCompile(`(?s)\ncheck "20 consecutive launches" '[^\n]*'\n(.*?)\ncheck "  \.\.\. each opened exactly one login session`).FindSubmatch(src)
	if m == nil {
		t.Fatal("the launch time check not found in tasks-gate.sh")
	}
	fast := []int{35, 41, 28, 52, 33, 30, 47, 39, 36, 44, 31, 29, 40, 38, 45, 34, 37, 42, 32, 43}
	for _, c := range []struct {
		name string
		ms   []int // -1: no time line for that launch
		pass bool
	}{
		{"20 fast launches", fast, true},
		{"the 3rd and 7th past 300 ms", append(append(append([]int{}, fast[:2]...), 334), append(append(append([]int{}, fast[3:6]...), 380), fast[7:]...)...), false},
		{"one at 300 ms", append(append([]int{}, fast[:19]...), 300), false},
		{"one with no time line", append(append([]int{}, fast[:10]...), append([]int{-1}, fast[11:]...)...), false},
	} {
		dir := t.TempDir()
		var ids, journal, want strings.Builder
		for i, ms := range c.ms {
			id := fmt.Sprintf("task_01GATE%02d", i)
			fmt.Fprintln(&ids, id)
			v := "none"
			if ms >= 0 {
				v = strconv.Itoa(ms)
				fmt.Fprintf(&journal, "2026/12/15 10:00:%02d task %s (agent gt): launch %d ms over the user bus: <nil>\n", i, id, ms)
			}
			fmt.Fprintf(&want, " %s", v)
		}
		fmt.Fprintf(&journal, "2026/12/15 10:01:00 task task_01OTHER (agent gs): launch 999 ms over the user bus: <nil>\n")
		for n, b := range map[string]string{"tg-20": ids.String(), "journal": journal.String(),
			"journalctl": "#!/bin/sh\ncat " + filepath.Join(dir, "journal") + "\n"} {
			if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		script := regexp.MustCompile(`>>/tmp/[a-z-]+\.log`).ReplaceAllLiteralString(def, ">>"+filepath.Join(dir, "check.log")) + "\n" +
			"PATH=" + dir + ":$PATH\n" + strings.ReplaceAll(string(m[1]), "/tmp/", dir+"/") + "\n"
		out, err := exec.Command(dash, "-c", script).CombinedOutput()
		line := strings.TrimSuffix(string(out), "\n")
		if err != nil || strings.Contains(line, "\n") || strings.HasPrefix(line, "PASS ") != c.pass || !strings.HasSuffix(line, " in ms:"+want.String()) {
			log, _ := os.ReadFile(filepath.Join(dir, "check.log"))
			t.Errorf("%s: %q %v, want pass %v and the line to end \"in ms:%s\"; the check printed %q", c.name, out, err, c.pass, want.String(), log)
		}
	}
}
