package task

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/bus"
	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/taskrun"
)

// #950: the CLI prints 120 MB through the descriptor it gets, and as much to stderr (#1137). A second later the file of each
// in HOME, a tmpfs, still has its full size and holds no more than the newest 50 MB, and the result has the last 64 KiB and
// the full count. A process that the CLI left behind prints as much again, which is freed too.
func TestRunFreesOutput(t *testing.T) {
	var home string
	for _, dir := range []string{t.TempDir(), "/dev/shm"} { // the first may be on a disk, where freed space need not show
		var st unix.Statfs_t
		if err := unix.Statfs(dir, &st); err == nil && st.Type == unix.TMPFS_MAGIC && st.Bavail*uint64(st.Bsize) > 300e6 {
			if home, err = os.MkdirTemp(dir, "home"); err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if home == "" {
		t.Fatal("neither the test's directory nor /dev/shm is a tmpfs with 300 MB free: podman and docker run take --shm-size=1g")
	}
	t.Cleanup(func() { os.RemoveAll(home); signal.Reset(syscall.SIGTERM, syscall.SIGINT) })
	if err := os.Mkdir(filepath.Join(home, ".agentbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	code, out, n := (&Runner{Home: home, Work: home}).run([]string{"sh", "-ec", `
		print() { head -c 120000000 /dev/zero | tr '\0' x; }
		print
		print >&2
		sleep 1
		stat -c '%s %b' .agentbox/output .agentbox/errors >noted
		{ sleep 0.5; print; print >&2; touch left; } &
		printf '\nlast line\n'`}, "")
	end := "\nlast line\n"
	if want := strings.Repeat("x", 64<<10-len(end)) + end; code != 0 || out != want || n != 120_000_000+int64(len(end)) {
		t.Errorf("exit %d, %d bytes of %d that end in %q", code, len(out), n, out[max(0, len(out)-20):])
	}
	newest50 := func(blocks int64) bool { return blocks*512 >= 50_000_000 && blocks*512 <= 51_000_000 }
	const size = 120_000_000
	var s, b [2]int64 // the size and the blocks of each
	if noted, err := os.ReadFile(filepath.Join(home, "noted")); err != nil {
		t.Fatal(err)
	} else if _, err := fmt.Sscan(string(noted), &s[0], &b[0], &s[1], &b[1]); err != nil || s != [2]int64{size, size} || !newest50(b[0]) || !newest50(b[1]) {
		t.Errorf("1 s after the CLI's 120 MB each its files have %d bytes, in %d blocks (%v)", s, b, err)
	}
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, left := os.Stat(filepath.Join(home, "left"))
		for i, name := range []string{"output", "errors"} {
			var st unix.Stat_t
			if err := unix.Stat(filepath.Join(home, ".agentbox", name), &st); err != nil {
				t.Fatal(err)
			}
			s[i], b[i] = st.Size, st.Blocks
		}
		if left == nil && s == [2]int64{n + size, 2 * size} && newest50(b[0]) && newest50(b[1]) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("after 120 MB more each from a process the CLI left behind (%v) the files have %d bytes, in %d blocks", left, s, b)
		}
	}
	// #1143: of events the file keeps only what isn't read yet
	code, out, _ = (&Runner{Home: home, Work: home}).run([]string{"sh", "-ec", `
		for i in 1 2 3 4; do printf '{"type":"assistant","x":"'; head -c 5000000 /dev/zero | tr '\0' x; echo '"}'; done
		i=0; while [ $(stat -c %b .agentbox/output) -gt 2000 ]; do sleep 0.1; i=$((i + 1)); [ $i -lt 600 ] || exit 3; done
		echo '{"type":"result","result":"Done."}'`, eventForm}, "")
	if code != 0 || out != "Done.\n" {
		t.Errorf("events of 20 MB: exit %d, %.99q, want 0 once the file holds less than 1 MB of them", code, out)
	}
}

// #1137: a task's answer is what its CLI printed. If the CLI failed, or printed nothing but white space, the end of its stderr comes
// after that: from the first whole line on, and without colors. The count is that of both, and a process that the CLI left behind may
// hold stderr open.
func TestRunErrors(t *testing.T) {
	t.Cleanup(func() { signal.Reset(syscall.SIGTERM, syscall.SIGINT) })
	steps := ""
	for i := range 2000 {
		steps += fmt.Sprintf("step %d\n", i)
	}
	last := steps[len(steps)-8192:]
	start := time.Now()
	for _, c := range []struct {
		name, script string
		code         int
		out          string
		n            int
	}{
		{"a good end", `echo step 1 >&2; echo the answer`, 0, "the answer\n", 11},
		{"it failed", `echo half an answer; echo why >&2; exit 3`, 3, "half an answer\nwhy\n", 19},
		{"it failed in the middle of a line", `printf half; echo why >&2; exit 1`, 1, "half\nwhy\n", 9},
		{"it failed and didn't say why", `printf half; exit 1`, 1, "half", 4},
		{"a good end, and only white space", `printf ' \n'; echo step 1 >&2`, 0, " \nstep 1\n", 9},
		{"nothing at all", `:`, 0, "", 0},
		{"colors", `printf '\033[0m\n> build\n\033[91;1mError: \033[0mno\033[2J key\n' >&2; exit 1`, 1, "\n> build\nError: no\x1b[2J key\n", 27},
		{"2000 steps", `i=0; while [ $i -lt 2000 ]; do echo "step $i"; i=$((i + 1)); done >&2; exit 1`, 1, last[strings.Index(last, "\n")+1:], len(steps)},
		{"2000 lines of 8 bytes", `yes 1234567 | head -n 2000 >&2; exit 1`, 1, strings.Repeat("1234567\n", 1024), 16000},
		{"one long line", `head -c 20000 /dev/zero | tr '\0' x >&2; echo >&2; exit 1`, 1, strings.Repeat("x", 8192) + "\n", 20001},
		{"stderr opened by its name", `echo number one >&2; echo two > /dev/stderr; echo three >&2; exit 1`, 1, "two\nthree\n", 10},
		{"a long answer", `head -c 70000 /dev/zero | tr '\0' x; echo why >&2; exit 1`, 1, strings.Repeat("x", MaxResultOutput-5) + "\nwhy\n", 70005},
		{"a process that it left behind", `while [ ! -e go ]; do sleep 0.1; done >&2 & echo why >&2; exit 1`, 1, "why\n", 4},
	} {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, ".agentbox"), 0o700); err != nil {
			t.Fatal(err)
		}
		code, out, n := (&Runner{Home: home, Work: home}).run([]string{"sh", "-c", c.script}, "")
		if code != c.code || out != c.out || n != int64(c.n) {
			t.Errorf("%s: exit %d, %d bytes of %d: %q\nwant exit %d, %d bytes of %d: %q", c.name, code, len(out), n, out[:min(300, len(out))],
				c.code, len(c.out), c.n, c.out[:min(300, len(c.out))])
		}
		if err := os.WriteFile(filepath.Join(home, "go"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if took := time.Since(start); took > 10*time.Second { // #1143: it would be more if each waited for the next look at its output
		t.Errorf("the 13 runs took %v", took)
	}
}

// #950: while the gate's database has no room for the result, the real gate refuses the post, tells rootd nothing, and
// taskrun sends the post again. Once there is room the row has the result, and only then does rootd stop the task. A
// denial that no wait can change ends a call at once.
func TestPostStoreFull(t *testing.T) {
	dir := t.TempDir()
	db, err := bus.Open(filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	id := ids.New(ids.Task)
	row := func() bus.Task {
		r, err := bus.Get(db.Read(), id)
		if err != nil {
			t.Error(err)
		}
		return r
	}
	var stops []string // the row's state at each task.stop
	g := &gate.Server{Dir: dir, AgentIDs: func(string) (uint32, uint32, error) { return uint32(os.Getuid()), uint32(os.Getgid()), nil },
		Forward: func(m map[string]any) ([]byte, error) {
			stops = append(stops, fmt.Sprint(m["op"], " ", m["reason"], ", the row ", row().State))
			return []byte(`{"ok":true}`), nil
		}}
	if err := g.UseState(db); err != nil {
		t.Fatal(err)
	}
	td := filepath.Join(dir, "t", id) // as rootd makes it (§2.1)
	if err := errors.Join(os.MkdirAll(td, 0o700), os.Chown(td, -1, os.Getgid()), os.Chmod(td, os.ModeSetgid|0o750)); err != nil {
		t.Fatal(err)
	}
	if rep := g.Control([]byte(`{"call":"register","task":"` + id + `","agent":"claude","chain":["agent:claude"]}`)); rep["ok"] != true {
		t.Fatalf("register: %v", rep)
	}
	pages := func(n int) {
		if err := db.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(fmt.Sprintf(`PRAGMA max_page_count = %d`, n)); return err }); err != nil {
			t.Fatal(err)
		}
	}
	pages(1) // no fewer than there are, so none to add
	slept, now := 0, time.Now()
	r := &Runner{Sock: filepath.Join(td, "gate.sock"), Deadline: now.Add(10 * time.Minute), Now: func() time.Time { return now }, Sleep: func(d time.Duration) {
		now = now.Add(d)
		if slept++; row().State != bus.Working || len(stops) != 0 {
			t.Errorf("the refused post: the row is %s, sent %q", row().State, stops)
		}
		if slept == 3 {
			pages(1 << 20)
		}
	}}
	if err := r.Call("file.delete", map[string]any{}, nil); err == nil || !strings.Contains(err.Error(), "UNKNOWN_OP") || slept != 0 {
		t.Fatalf("a denial no wait can change: %v after %d waits", err, slept)
	}
	out := strings.Repeat("x", 40_000)
	if err := r.post(&taskrun.Recorder{Log: filepath.Join(dir, "none")}, Result{Output: out, OutputLen: 40_000}); err != nil || slept != 3 {
		t.Fatalf("the post: %v after %d waits", err, slept)
	}
	if want := []string{"task.stop completed, the row completed"}; !slices.Equal(stops, want) {
		t.Fatalf("rootd got %q, want %q", stops, want)
	}
	if res := row().Result; !strings.Contains(string(res), `"output":"`+out+`"`) {
		t.Fatalf("the row's result: %.200s", res)
	}
}
