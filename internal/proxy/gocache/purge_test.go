package gocache

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// held is how many files under dir this process has open, from /proc/self/fd; -1 where there is none (not Linux).
func held(dir string) int {
	fds, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		return -1
	}
	n := 0
	for _, fd := range fds {
		if p, err := os.Readlink(filepath.Join("/proc/self/fd", fd.Name())); err == nil && strings.HasPrefix(p, dir+"/") {
			n++
		}
	}
	return n
}

// #412: a purge closes the agent's store, so the proxy holds no file in it when rootd deletes the subvolume after
// agent.remove's purge; the next request opens it again. A request that opens it between the purge and the delete
// doesn't keep it either: CloseGone, every 5 s, closes a store rootd deleted.
func TestPurgeLetsTheStoreGo(t *testing.T) {
	x := newFixture(t)
	dir := filepath.Join(x.root, "ga")
	open := func() bool { x.c.mu.Lock(); defer x.c.mu.Unlock(); return x.c.stores["ga"] != nil }
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 || !open() || held(dir) == 0 {
		t.Fatalf("a fill: %d, the store open %v, %d files held", st, open(), held(dir))
	}
	if err := x.c.Purge("ga"); err != nil {
		t.Fatal(err)
	}
	if open() || held(dir) > 0 {
		t.Fatalf("after the purge: the store open %v, %d files under it held", open(), held(dir))
	}
	if st, _ := x.do(t, "T1", "ga", zipA); st != 200 || !open() {
		t.Fatalf("a fill after the purge: %d, the store open %v", st, open())
	}
	os.RemoveAll(dir) // rootd deletes the subvolume
	x.c.CloseGone()
	if open() || held(dir) > 0 {
		t.Fatalf("after CloseGone: the deleted store open %v, %d files of it held", open(), held(dir))
	}
}
