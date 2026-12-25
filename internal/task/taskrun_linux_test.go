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

// #950: the CLI prints 120 MB through the descriptor it gets. A second later its file in HOME, a tmpfs, still has its full
// size and holds no more than the newest 50 MB, and the result has the last 64 KiB and the full count. A process that the
// CLI left behind prints as much again, which is freed too.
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
		sleep 1
		stat -c '%s %b' .agentbox/output >noted
		{ sleep 0.5; print; touch left; } &
		printf '\nlast line\n'`}, "")
	end := "\nlast line\n"
	if want := strings.Repeat("x", 64<<10-len(end)) + end; code != 0 || out != want || n != 120_000_000+int64(len(end)) {
		t.Errorf("exit %d, %d bytes of %d that end in %q", code, len(out), n, out[max(0, len(out)-20):])
	}
	newest50 := func(blocks int64) bool { return blocks*512 >= 50_000_000 && blocks*512 <= 51_000_000 }
	var size, blocks int64
	if b, err := os.ReadFile(filepath.Join(home, "noted")); err != nil {
		t.Fatal(err)
	} else if _, err := fmt.Sscan(string(b), &size, &blocks); err != nil || size != 120_000_000 || !newest50(blocks) {
		t.Errorf("1 s after the CLI's 120 MB its file has %d bytes and holds %d (%v)", size, blocks*512, err)
	}
	var st unix.Stat_t
	for end := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		_, left := os.Stat(filepath.Join(home, "left"))
		if err := unix.Stat(filepath.Join(home, ".agentbox", "output"), &st); err != nil {
			t.Fatal(err)
		}
		if left == nil && st.Size == n+size && newest50(st.Blocks) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("after 120 MB more from a process the CLI left behind (%v) the file has %d bytes and holds %d", left, st.Size, st.Blocks*512)
		}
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
