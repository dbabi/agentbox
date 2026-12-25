package rootd

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// #934: watchEvents wakes the wait when cgroup.events changes, and each wait gives its inotify instance back when it
// ends. Root has only 128 for the whole box.
func TestWatchEventsGivesBack(t *testing.T) {
	cg := t.TempDir()
	events := filepath.Join(cg, "cgroup.events")
	put := func() {
		t.Helper()
		if err := os.WriteFile(events, []byte("populated 1\nfrozen 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put()
	held := func() (n int) {
		fds, err := os.ReadDir("/proc/self/fd")
		if err != nil {
			t.Fatal(err)
		}
		for _, fd := range fds {
			if l, _ := os.Readlink("/proc/self/fd/" + fd.Name()); l == "anon_inode:inotify" {
				n++
			}
		}
		return n
	}
	before := held()
	ev, stop := watchEvents(events)
	if n := held(); n != before+1 {
		t.Fatalf("a watch holds %d inotify instances, want 1 (0: this user has no more, see fs.inotify.max_user_instances)", n-before)
	}
	put()
	select {
	case <-ev:
	case <-time.After(10 * time.Second):
		t.Error("no event 10 s after the file changed")
	}
	stop()
	for range 3 {
		if got := waitEmpty(cg, time.Now()); got != "deadline" {
			t.Fatalf("a populated cgroup: %q, want deadline", got)
		}
	}
	if n := held(); n != before {
		t.Errorf("after the watch and 3 waits: %d inotify instances more than before", n-before)
	}
}
