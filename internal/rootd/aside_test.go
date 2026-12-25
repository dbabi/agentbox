package rootd

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/image/build"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/rootd/rmtree/rmtreetest"
)

// asides are the names of what a removal still deletes in dir, and others the rest.
func asides(t *testing.T, dir string) (asides, others []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range es {
		if strings.HasPrefix(e.Name(), rmtree.Aside) {
			asides = append(asides, e.Name())
		} else {
			others = append(others, e.Name())
		}
	}
	return asides, others
}

// Something that isn't root makes each of these trees, and picks its depth. No removal of one by rootd holds up its start or
// the request that asks for it, or takes more open files than a few: the name is free at once, and the tree goes after that.
func TestDeepTrees(t *testing.T) {
	b := newBaseRig(t)
	store := b.withCAS(t)
	apps, fetch, lists, img := filepath.Join(b.dir, "apps"), filepath.Join(b.dir, "fetch"), filepath.Join(b.dir, "lists"), filepath.Join(b.dir, "img")
	b.s.cfg.AppRun = apps
	b.s.cfg.Systemctl = func(...string) ([]byte, error) { return nil, nil }
	run := userRun
	userRun = filepath.Join(b.dir, "user")
	t.Cleanup(func() { userRun = run })
	w := newBenchRig(t)
	claude, err := w.box.agents.Lookup("claude")
	must(t, err)
	rel, err := build.ReadContext(w.box.rel)
	must(t, err)
	bench := w.box.m.benchDir(claude)
	for _, tc := range []struct {
		name string
		dir  string // step frees name in it
		free string
		deep string // the dir in name that holds the tree
		step func() error
	}{
		{"an app's run dirs", apps, "5", "in", func() error { b.s.dropRunDirs(accounts.App{M: 5}); return nil }},
		{"podman's runtime state", filepath.Join(userRun, "70001"), "libpod", "tmp", func() error { return b.s.podmanReset(70001, func() error { return nil }) }},
		{"the plan units' work dirs", b.dir, "fetch", "plan-1", func() error { removeWork("os plan", fetch); return nil }},
		{"a lists unit's work dir", lists, ".new-1", "w", func() error { (&osPlanner{dir: lists}).prune([]string{""}); return nil }},
		{"a base pull's dir", b.pulls, "b1", "blobs", func() error { b.s.sweepPulls(); return nil }},
		{"a download's staging dir", filepath.Join(store, ".stage"), "x.p", "w/debs", func() error { b.s.sweepCAS(); return nil }},
		{"an unfinished image's inputs", img, "1", "fetch", func() error { (&taskImages{dir: img}).prune(); return nil }},
		{"what a workbench's build left", bench, "1", "build", func() error { w.box.m.pruneBench(claude); return nil }},
		{"a workbench's build that rootd's stop cut", bench, "2", "build", func() error {
			benchAdd{}.Reconcile(w.s, pendingRow{ID: "2"}, pendingP{P: approval.P{Agent: "claude"}})
			return nil
		}},
		{"the lists unit's work dir of a workbench", w.s.bench.dir, ".new-1", "w", func() error { return w.s.putBenchLists(rel, benchSnap, []byte(planBase)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deep := filepath.Join(tc.dir, tc.free, tc.deep)
			must(t, os.MkdirAll(deep, 0o700))
			rmtreetest.Chain(t, deep, 20_000, 1)
			rmtreetest.FewFiles(t, 1024)
			t0 := time.Now()
			must(t, tc.step())
			if d := time.Since(t0); d > 30*time.Second { // one step syncs the disk, which takes a busy machine seconds
				t.Errorf("it took %v", d)
			}
			if _, err := os.Lstat(filepath.Join(tc.dir, tc.free)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("%s is still there (%v)", tc.free, err)
			}
			for end := time.Now().Add(time.Minute); ; time.Sleep(20 * time.Millisecond) {
				if left, _ := asides(t, tc.dir); len(left) == 0 {
					break
				} else if time.Now().After(end) {
					t.Fatalf("after a minute: %q", left)
				}
			}
		})
	}
}

// The sweep after a start and each hour finishes the removals that an earlier rootd didn't, and touches nothing else.
func TestSweepAside(t *testing.T) {
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	must(t, err)
	defer db.Close()
	a, err := accounts.Add(db, "claude", 0, time.Now())
	must(t, err)
	run := userRun
	userRun = filepath.Join(root, "user")
	t.Cleanup(func() { userRun = run })
	s := &server{db: db, cfg: Config{AttachRoot: root, AppRun: filepath.Join(root, "apps")}}
	dirs := []string{attach.AgentPaths(root, "claude", "").SessionHome, s.cfg.AppRun, filepath.Join(userRun, strconv.Itoa(a.UID()))}
	for _, d := range dirs {
		for _, aside := range []string{filepath.Join(d, "a"), filepath.Join(d, "other", "a")} {
			must(t, os.MkdirAll(filepath.Join(aside, "sub"), 0o700), os.Chmod(aside, 0o700|os.ModeSticky)) // as rmtree marks one
		}
	}
	s.sweepAside()
	for _, d := range dirs {
		_, left := asides(t, d)
		_, in := asides(t, filepath.Join(d, "other"))
		if !slices.Equal(left, []string{"other"}) || !slices.Equal(in, []string{"a"}) {
			t.Errorf("%s holds %q, and other %q", d, left, in)
		}
	}
}
