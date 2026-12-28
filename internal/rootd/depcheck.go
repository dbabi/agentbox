package rootd

import (
	"context"
	"log"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/rootd/accounts"
)

// The dependency report of two trees of an agent's (#35; ARCHITECTURE.md §7 "Dependency report"). depcheck reads files that a task
// wrote, so it runs in a unit that can read these trees and nothing else, and rootd takes its report only if that fits rootd's own list of
// what changed. If it doesn't, or if the unit fails, each package with a changed file is one that a human has to look at.
//
// A second run in such a unit lists what only the git dirs of the workspace hold (#964). It is a run of its own, because a repository can
// make git run out of memory or time, and then the report isn't lost with it.

// A run's limit, which the unit has too, and what systemd gets beside it to start and to end one (vars: tests shorten them). depStop is
// what stopping a unit may take: more than the 90 s after which systemd kills what still runs in it.
var (
	depTime = 300 * time.Second
	depMore = 10 * time.Second
	depStop = 2 * time.Minute
)

// depUnit is the name of a run's unit.
func depUnit(id string) string { return "agentbox-depcheck@" + id + ".service" }

// depArgv is the transient unit that has depcheck look at the trees at base, "" for none, and snapshot, with args. It has the binary, these
// two and what more names, all of them read-only, and no process and no shared memory but its own. CAP_DAC_READ_SEARCH opens each of
// these files whoever owns it, and would open any other one of the disk by its handle, so the unit can't make that call. closed is a
// directory that is closed beside those that always are. Each such path has its "+": without one systemd looks for it outside of
// RootDirectory=, and closes nothing in the unit.
func depArgv(root, exe, id, base, snapshot, closed string, more []string, args ...string) []string {
	props := append([]string{"PrivateDevices=yes", "PrivatePIDs=yes", "PrivateIPC=yes", "CapabilityBoundingSet=CAP_DAC_READ_SEARCH", "AmbientCapabilities=CAP_DAC_READ_SEARCH",
		"SystemCallFilter=~open_by_handle_at", "SystemCallArchitectures=native",
		"InaccessiblePaths=" + closed + " -+/var/tmp -+/run -+/sys -+/dev/shm -+/dev/mqueue -+/dev/hugepages -+/dev/pts", "MemoryMax=2G", "TasksMax=256",
		"BindReadOnlyPaths=" + snapshot + ":/snapshot"}, more...)
	if base != "" {
		props = append(props, "BindReadOnlyPaths="+base+":/base")
	}
	argv := sandboxArgv(root, exe, depTime, props, append([]string{"depcheck", "--base", "/base", "--snapshot", "/snapshot"}, args...)...)
	return append([]string{argv[0], "--unit=" + depUnit(id)}, argv[1:]...)
}

// depcheckArgv is the unit of the report. It has the agent's Go modules, and no place to write.
func depcheckArgv(root, exe, id, base, snapshot, cache string) []string {
	return depArgv(root, exe, id, base, snapshot, "-+/tmp", []string{"BindReadOnlyPaths=-" + cache + ":/cache"}, "--cache", "/cache") // "-": an agent that never fetched a module can have none
}

// historyArgv is the unit of the git dirs. It has what git needs: the programs of the box less those that somebody put into /usr/local, and
// a /tmp in memory. git asks with access(2) whether it can read the objects, and without the secure bit the kernel answers that for the user
// alone, without the capability: git then takes each repo for none. cleared are the commits that a human signed for.
func historyArgv(root, exe, id, base, snapshot string, cleared []string) []string {
	args := []string{"--history"}
	if len(cleared) > 0 {
		args = append(args, "--cleared", strings.Join(cleared, ","))
	}
	return depArgv(root, exe, id, base, snapshot, "-+/usr/local", []string{"SecureBits=no-setuid-fixup", "PrivateTmp=disconnected", "BindReadOnlyPaths=/usr /lib -/lib64"}, args...)
}

// depcheckUnit runs the unit of the report, whose root is in control, for agent a. For out and failed see runUnit.
func (s *server) depcheckUnit(control string) func(ctx context.Context, a accounts.Agent, id, base, snapshot string) (out []byte, failed string) {
	return func(ctx context.Context, a accounts.Agent, id, base, snapshot string) ([]byte, string) {
		return s.runUnit(ctx, control, id, func(root, exe string) []string { return depcheckArgv(root, exe, id, base, snapshot, cacheOf(a)) })
	}
}

// historyUnit runs the unit of the git dirs, whose root is in control. For out and failed see runUnit.
func (s *server) historyUnit(control string) func(ctx context.Context, id, base, snapshot string, cleared []string) (out []byte, failed string) {
	return func(ctx context.Context, id, base, snapshot string, cleared []string) ([]byte, string) {
		return s.runUnit(ctx, control, id, func(root, exe string) []string { return historyArgv(root, exe, id, base, snapshot, cleared) })
	}
}

// runUnit runs the unit agentbox-depcheck@<id>, which argv makes of its root, in control, and of the binary. It gives what the unit wrote,
// or in failed why that is no answer: exit, timeout or size. When it returns the unit is gone, whatever ended it.
func (s *server) runUnit(ctx context.Context, control, id string, argv func(root, exe string) []string) (_ []byte, failed string) {
	root := filepath.Join(control, "depcheck-root")
	exe, err := sandboxRoot(root, "base", "snapshot", "cache", "usr", "lib", "lib64")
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
	line := argv(root, exe)
	cmd := exec.CommandContext(ctx, line[0], line[1:]...)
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

// depChecks are the two runs for the review of a workspace: the report (depReport), and what only its git dirs hold, which are at gits
// (depHistory). They count as one for the rule that one is on the box at a time.
func (s *server) depChecks(ctx context.Context, a accounts.Agent, id, base, snapshot string, changed []depreport.File, gits []string) (*depreport.Report, *depreport.History, error) {
	done := s.deps.take("", ctx.Done())
	if done == nil {
		return nil, nil, context.Cause(ctx)
	}
	defer done()
	r, err := s.packageReport(ctx, a, id, base, snapshot, changed)
	if err != nil {
		return nil, nil, err
	}
	h, err := s.depHistory(ctx, a, id, base, snapshot, gits)
	return &r, h, err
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
	return s.packageReport(ctx, a, id, base, snapshot, changed)
}

// packageReport is depReport once it is its turn.
func (s *server) packageReport(ctx context.Context, a accounts.Agent, id, base, snapshot string, changed []depreport.File) (depreport.Report, error) {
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

// clearedMost is how many of the signed clears of an agent's branches count in its review, the newest ones.
const clearedMost = 256

// depHistory lists what the git dirs of the tree at snapshot hold and none of those at base does (#964). They are at gits, by the walk's
// order. What a signed clear of one of a's branches covers is only counted. A failed run is no error: each git dir is then unread, for
// the reason of the run. An error means that ctx ended, and the unit is stopped by then, or that rootd can't read its own clears.
func (s *server) depHistory(ctx context.Context, a accounts.Agent, id, base, snapshot string, gits []string) (*depreport.History, error) {
	if len(gits) == 0 {
		return &depreport.History{}, nil
	}
	cleared, err := s.column(`SELECT json_extract(op, '$.args.contentId') FROM pending WHERE agent = ? AND state = 'executed' AND json_extract(op, '$.name') = ?
		AND json_extract(op, '$.args.subject') LIKE 'ref:%' ORDER BY rowid DESC LIMIT ?`, a.Name, clearOp, clearedMost)
	if err != nil {
		return nil, err
	}
	id += "-history" // not the unit of the report: systemd can still have that one when systemd-run is gone
	start := time.Now()
	out, failed := s.history(ctx, id, base, snapshot, cleared)
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	h := &depreport.History{}
	if failed == "" {
		if h, err = depreport.ParseHistory(out, gits); err == nil {
			var unread, listed, left, covered int64
			for _, d := range h.Dirs {
				if d.Unread != "" {
					unread++
					continue
				}
				listed, left, covered = listed+d.Alone.Commits+d.Other.Commits, left+int64(len(d.Left))+d.More, covered+d.Covered
			}
			log.Printf("depcheck of %s: %s, %d unread; %s listed, %d left out, %d cleared; in %d ms", id, many(int64(len(gits)), "git dir"), unread, many(listed-left, "commit"), left, covered,
				time.Since(start).Milliseconds())
			return h, nil
		}
		log.Printf("depcheck of %s: its answer is refused: %s", id, escaped(masked(err.Error())))
		h, failed = &depreport.History{}, "schema"
	}
	log.Printf("depcheck of %s failed: %s. Every git dir is a high-risk item", id, failed)
	for _, dir := range gits {
		h.Dirs = append(h.Dirs, depreport.GitDir{Dir: depreport.Shown(dir), Unread: failed})
	}
	return h, nil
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
