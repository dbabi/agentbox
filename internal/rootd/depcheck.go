package rootd

import (
	"context"
	"log"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/rootd/accounts"
)

// The dependency report of two trees of an agent's (#35; ARCHITECTURE.md §7 "Dependency report"). depcheck reads files that a task
// wrote, so it runs in a unit that can read these trees and nothing else, and rootd takes its report only if that fits rootd's own list of
// what changed. If it doesn't, or if the unit fails, each package with a changed file is one that a human has to look at.

// A run's limit, which the unit has too, and what systemd gets beside it to start and to end one (vars: tests shorten them). depStop is
// what stopping a unit may take: more than the 90 s after which systemd kills what still runs in it.
var (
	depTime = 300 * time.Second
	depMore = 10 * time.Second
	depStop = 2 * time.Minute
)

// depUnit is the name of a run's unit.
func depUnit(id string) string { return "agentbox-depcheck@" + id + ".service" }

// depcheckArgv is the transient unit that compares the trees at base, "" for none, and snapshot. It has the binary, these two and the
// agent's Go modules, all of them read-only, no process and no shared memory but its own, and no place to write. CAP_DAC_READ_SEARCH
// opens each of these files whoever owns it, and would open any other one of the disk by its handle, so the unit can't make that call.
// Each path that is closed has its "+": without one systemd looks for it outside of RootDirectory=, and closes nothing in the unit.
func depcheckArgv(root, exe, id, base, snapshot, cache string) []string {
	props := []string{"PrivateDevices=yes", "PrivatePIDs=yes", "PrivateIPC=yes", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "AmbientCapabilities=CAP_DAC_READ_SEARCH",
		"SystemCallFilter=~open_by_handle_at", "SystemCallArchitectures=native",
		"InaccessiblePaths=-+/tmp -+/var/tmp -+/run -+/sys -+/dev/shm -+/dev/mqueue -+/dev/hugepages -+/dev/pts", "MemoryMax=2G", "TasksMax=256",
		"BindReadOnlyPaths=" + snapshot + ":/snapshot", "BindReadOnlyPaths=-" + cache + ":/cache"} // "-": an agent that never fetched a module can have none
	if base != "" {
		props = append(props, "BindReadOnlyPaths="+base+":/base")
	}
	argv := sandboxArgv(root, exe, depTime, props, "depcheck", "--base", "/base", "--snapshot", "/snapshot", "--cache", "/cache")
	return append([]string{argv[0], "--unit=" + depUnit(id)}, argv[1:]...)
}

// depcheckUnit runs that unit, whose root is in control, for agent a. It gives what the unit wrote, or in failed why that is no report:
// exit, timeout or size. When it returns the unit is gone, whatever ended it.
func (s *server) depcheckUnit(control string) func(ctx context.Context, a accounts.Agent, id, base, snapshot string) (out []byte, failed string) {
	return func(ctx context.Context, a accounts.Agent, id, base, snapshot string) ([]byte, string) {
		root := filepath.Join(control, "depcheck-root")
		exe, err := sandboxRoot(root, "base", "snapshot", "cache")
		if err != nil {
			log.Printf("depcheck of %s: %v", id, err)
			return nil, "exit"
		}
		end := sync.OnceValue(func() time.Time { return time.Now().Add(depStop) }) // for both stops
		stop := func() {
			ctx, cancel := context.WithDeadline(context.Background(), end())
			defer cancel()
			if _, err := s.systemctlIn(ctx, "stop", depUnit(id)); err != nil {
				log.Printf("depcheck of %s: stopping its unit: %v", id, err)
			}
		}
		ctx, cancel := context.WithTimeout(ctx, depTime+depMore)
		defer cancel()
		argv := depcheckArgv(root, exe, id, base, snapshot, cacheOf(a))
		cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
		out, said := &capped{max: depreport.MaxReport}, &capped{max: 4096}
		cmd.Stdout, cmd.Stderr = out, said
		cmd.Cancel = func() error { // the unit would go on without systemd-run
			err := cmd.Process.Kill()
			stop()
			return err
		}
		cmd.WaitDelay = depMore
		start := time.Now()
		err = cmd.Run()
		took := time.Since(start)
		if ctx.Err() != nil {
			stop() // again: a unit that systemd started just then wasn't there yet
		}
		if len(said.b) > 0 {
			log.Printf("depcheck of %s said %q", id, masked(string(said.b)))
		}
		switch {
		case out.over: // which also ends the unit, with an error
			return nil, "size"
		case err != nil && took >= depTime: // RuntimeMaxSec= ended it, or it didn't even end then
			return nil, "timeout"
		case err != nil:
			log.Printf("depcheck of %s: %v", id, err)
			return nil, "exit"
		}
		return out.b, ""
	}
}

// depReport compares two trees in the unit agentbox-depcheck@<id> and returns the report with base and snapshot filled in. base is "" for
// the empty tree. changed is rootd's own list of changed files. A failed run is no error: the report is then the count of these
// files, with Failed set. An error means that ctx ended, and the unit is stopped by then. One run at a time is on the box, because each
// may take 2 GiB.
func (s *server) depReport(ctx context.Context, a accounts.Agent, id, base, snapshot string, changed []depreport.File) (depreport.Report, error) {
	done := s.deps.take("", ctx.Done())
	if done == nil {
		return depreport.Report{}, context.Cause(ctx)
	}
	defer done()
	start := time.Now()
	out, failed := s.depcheck(ctx, a, id, base, snapshot)
	if ctx.Err() != nil {
		return depreport.Report{}, context.Cause(ctx)
	}
	if failed == "" {
		r, err := depreport.Parse(out)
		if err == nil {
			_, err = r.Covers(changed)
		}
		if err == nil {
			r.Base, r.Snapshot = treeID(base), id
			log.Printf("depcheck of %s: %d high-risk items, %d of them don't match their lockfile, %d routine changes, in %d ms", id, len(r.High),
				r.Mismatch(), len(r.Routine.Direct)+len(r.Routine.Rest), time.Since(start).Milliseconds())
			return *r, nil
		}
		log.Printf("depcheck of %s: its report is refused: %s", id, escaped(masked(err.Error())))
		failed = "schema"
	}
	log.Printf("depcheck of %s failed: %s. Every package with a changed file is a high-risk item", id, failed)
	r := depreport.Count(treeID(base), id, changed)
	r.Fail(failed)
	return *r, nil
}

// treeID is what a report calls the tree at dir, the directory of a snapshot or "" for the empty tree.
func treeID(dir string) string {
	if dir == "" {
		return ""
	}
	return filepath.Base(dir)
}

// sweepDepchecks stops what an earlier rootd left running.
func (s *server) sweepDepchecks() {
	if _, err := s.systemctl("stop", depUnit("*")); err != nil {
		log.Printf("depcheck: stopping an earlier rootd's run: %v", err)
	}
}
