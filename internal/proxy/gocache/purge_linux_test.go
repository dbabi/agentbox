package gocache

import (
	"errors"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// #412: CloseGone runs every 5 s over every open store, so it finds a deleted one with a stat: an inotify watch on a
// live store, as the Go cache gate keeps on another agent's store (A-G9), sees no file opened or read, and the store
// stays open.
func TestCloseGoneTouchesNoLiveStore(t *testing.T) {
	x := newFixture(t)
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 {
		t.Fatalf("a fill: %d", st)
	}
	fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if _, err := unix.InotifyAddWatch(fd, filepath.Join(x.root, "ga"), unix.IN_ALL_EVENTS); err != nil {
		t.Fatal(err)
	}
	x.c.CloseGone()
	if n, err := unix.Read(fd, make([]byte, 4096)); n > 0 || !errors.Is(err, unix.EAGAIN) {
		t.Fatalf("CloseGone touched the live store: %d bytes of inotify events (%v)", n, err)
	}
	x.c.mu.Lock()
	defer x.c.mu.Unlock()
	if x.c.stores["ga"] == nil {
		t.Fatal("CloseGone closed the live store")
	}
}
