package rootd

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/quota"
)

// checkQuota is the qgroup monitor (#79), on rootd's timer and on the admin op quota.check. Inconsistent qgroups mean
// 2/0 limits nothing, so rootd fences its writers: all that agents and apps run frozen (freeze), writing ops refused
// BUSY. Then it alerts, rescans, and thaws only once the rescan succeeded and the flag reads 0. It returns whether the
// fence is up; while a repair runs, a second call returns at once. Consistent qgroups also get 2/0's limit moved with
// the usage outside 2/0, so that usage never eats the reserve (#209).
func (s *server) checkQuota() (bool, error) { return s.check(false) }

// check is checkQuota. With probe, it also probes accounting with the fence down (quota.Counting), as rootd's 5-minute
// timer does: a rescan that root runs by hand while the fence is down can leave accounting off with the flag at 0,
// and no other check would see it (#516). The other checks don't probe then: a task start's would add two commits to
// its launch, and `agentbox quota check` is polled.
func (s *server) check(probe bool) (bool, error) {
	if !s.fenceMu.TryLock() {
		return true, nil
	}
	defer s.fenceMu.Unlock()
	return s.checkLocked(probe)
}

// startQuota is rootd's first qgroup check, before READY=1 so no writing op slips past it; a consistent one also thaws
// a freeze a dead rootd left. A repair (a rescan can take minutes) runs after READY=1, with writing ops refused until it
// ends: for a flag that is set or can't be read, and for a flag at 0 whose probe write goes uncounted (#516). The fence
// is up before the return, so systemd, which starts the user managers after rootd, starts none of them (#898).
// shortcut: a start that finds accounting on probes twice, here and in checkLocked; fold them if a probe grows costly.
func (s *server) startQuota() {
	s.fenced.Store(true)
	if s.fenceMu.TryLock() { // else the check after a snapshot this start deleted runs, which raises the fence itself
		bad, err := s.inconsistent()
		if err == nil && !bad && s.counting() {
			s.checkLocked(false)
			s.fenceMu.Unlock()
			return
		}
		s.freeze(true)
		s.fenceMu.Unlock()
	}
	go s.recheck()
}

// recheck is a check that waits out one already running, which may have read the flag before the caller did.
func (s *server) recheck() {
	s.fenceMu.Lock()
	defer s.fenceMu.Unlock()
	s.checkLocked(false)
}

// checkLocked is checkQuota with fenceMu held by the caller. A flag it can't read (quotas off) fences as a set one
// does: the rescan then fails, so the fence holds until reconcile turns quotas back on and a check reads 0 (#209).
// The rescan itself checks that accounting runs (quota.Rescan). A fence that is up when a check reads the flag 0
// comes down only once a probe write is counted too: on Linux 7.0 a rescan rootd didn't run, such as one a dead
// rootd started or an admin's, can leave accounting off with the flag at 0 (#516). With probe, a fence that is down
// comes up the same way when a probe write goes uncounted.
func (s *server) checkLocked(probe bool) (bool, error) {
	bad, err := s.inconsistent()
	if err != nil {
		log.Printf("quota: qgroups/inconsistent: %v", err)
	}
	off := !bad && err == nil && (probe || s.fenced.Load()) && !s.counting()
	if !bad && err == nil && !off {
		// the episode is over, also when a rescan rootd didn't run cleared the flag
		s.alerted = false
		if s.fenced.Load() { // at start too: a rootd that died mid-repair left its freeze behind
			s.freeze(false)
			s.fenced.Store(false) // after the thaw: appsUp then starts the apps' user managers
		}
		s.moveLimit()
		return false, nil
	}
	s.fenced.Store(true)
	if !s.alerted { // once per episode: a rescan that fails retries at each check without a new alert
		s.alerted = true
		msg := "qgroups are inconsistent, so the disk reserve limits nothing: agents are frozen and writing ops refused until a rescan repairs it"
		if err != nil {
			msg = "the qgroup flag can't be read (are quotas off?), so the disk reserve may limit nothing: agents are frozen and writing ops refused until it reads 0"
		} else if off {
			msg = "qgroups read consistent, but a test write was not counted or failed, so the disk reserve may limit nothing: agents are frozen and writing ops refused until a rescan turns qgroup accounting back on"
		}
		log.Printf("ALERT quota: %s", msg)
		go s.audit(map[string]any{"type": "ALERT", "reason": "qgroup_inconsistent"})
		if s.cfg.Alert != nil {
			if err := s.cfg.Alert("agentbox: disk quotas", msg); err != nil {
				log.Printf("alert not queued: %v", err)
			}
		}
	}
	s.freeze(true)
	for s.cfg.QuotaHold != "" {
		if _, err := os.Stat(s.cfg.QuotaHold); err != nil {
			break
		}
		time.Sleep(time.Second)
	}
	t0 := time.Now()
	if err := s.qrescan(); err != nil {
		log.Printf("quota: rescan: %v; writers stay frozen until the next check", err)
		return true, err
	}
	if bad, err = s.inconsistent(); err != nil || bad {
		log.Printf("quota: after the rescan the flag is still set (%v); writers stay frozen until the next check", err)
		return true, err
	}
	s.freeze(false)
	s.fenced.Store(false)
	s.alerted = false
	log.Printf("quota: rescan in %d ms; qgroups consistent, writers thawed", time.Since(t0).Milliseconds())
	s.moveLimit()
	return false, nil
}

// counting probes qgroup accounting (quota.Counting): true when it runs, and with no probe (tests). A probe that
// fails counts as accounting that is off, so the fence holds (#516).
func (s *server) counting() bool {
	if s.qcounting == nil {
		return true
	}
	ok, err := s.qcounting()
	if err != nil {
		log.Printf("quota: accounting probe: %v", err)
	} else if !ok {
		log.Printf("quota: qgroups/inconsistent reads 0, but the kernel did not count a probe write: qgroup accounting is off (#516)")
	}
	return ok && err == nil
}

// moveLimit moves 2/0's limit with the usage outside 2/0 (quota.Refresh). Only consistent qgroups count 2/0's bytes
// right. A failure leaves the limit where it was until the next check.
func (s *server) moveLimit() {
	if s.qlimit == nil {
		return
	}
	if err := s.qlimit(); err != nil {
		log.Printf("quota: 2/0 limit: %v", err)
	}
	s.storesFull()
}

// The shared stores' alert levels, in ‰ of 2/0's limit: the 92% at which no new task starts, and the 85% at which health
// alerts (both §3.3, of the whole pool), below which a new episode may alert again.
const (
	fullAlertAt = 920
	fullClearAt = 850
)

// storesFull is ALERT shared_stores_full (§11), after each consistent qgroup check has moved 2/0's limit: once its
// referenced bytes reach 92% of the limit, one ALERT and one ntfy alert, and the next only once usage fell below 85%.
// Agent and app writes fail at the limit, so the alert comes before they do. fenceMu is held, as for every check.
func (s *server) storesFull() {
	if s.qparent == nil {
		return
	}
	rfer, limit, err := s.qparent()
	switch {
	case err != nil:
		log.Printf("quota: 2/0's use: %v", err)
		return
	case limit == 0:
		return
	case rfer*1000 < limit*fullClearAt:
		s.fullAlerted = false
		return
	case rfer*1000 < limit*fullAlertAt || s.fullAlerted:
		return
	}
	s.fullAlerted = true
	msg := fmt.Sprintf("The shared stores (qgroup 2/0) hold %d of their %d bytes: agent and app writes fail at the limit. "+
		"Free space in the agents' workspaces, apps or caches, or remove an agent.", rfer, limit)
	log.Printf("ALERT shared_stores_full: %s", msg)
	go func() {
		if err := s.audit(map[string]any{"type": "ALERT", "reason": "shared_stores_full"}); err != nil {
			log.Printf("ALERT shared_stores_full not audited: %v", err)
		}
	}()
	if s.cfg.Alert != nil {
		if err := s.cfg.Alert("agentbox: disk", msg); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
}

// frozenSvcs are the two services that write inside 2/0, by their svc-<svc>.sock name: the proxy, which fills
// data/cache (§6.2), and agentbox-git, which writes git/ (#311). While the fence is up neither answers a call before
// the thaw (#425).
var frozenSvcs = map[string]string{"proxy": ProxyUnit, "git": GitUnit}

// What the fence freezes, as patterns of cgroup paths: all that writes inside 2/0. fencedUIDs is the uid band of agents
// and apps (accounts.UIDBase to UIDEnd), not rootd.db's rows, so one just added or removed is in a freeze and a thaw too.
//
// PID 1 starts a unit's processes in the unit's own cgroup, and waits until each of them runs its program. In a frozen
// cgroup that is not before the thaw: until then systemctl gets no answer, and the watchdog can reset the box (#898). So
// the fence freezes no slice that PID 1 starts units in, and a unit only while PID 1 has nothing to start in it.
const (
	fencedUIDs = "7[01][0-9][0-9][0-9]"
	userMgrs   = "user.slice/user-" + fencedUIDs + ".slice/user@" + fencedUIDs + ".service"
)

var (
	// fencedGroups freeze at once, as PID 1 starts nothing in them: the slices of a user manager, with every task, attach
	// session, build and pod, and the scope that holds a login's processes. A process that an agent moved out of those
	// slices is still in its user manager's cgroup, and freezes with it. They go by name: an agent can make a million
	// slices, and to freeze each one would hold the fence up.
	fencedGroups = []string{
		userMgrs + "/app.slice", userMgrs + "/background.slice", userMgrs + "/session.slice", userMgrs + "/user.slice",
		"user.slice/user-" + fencedUIDs + ".slice/session-*.scope",
	}
	// fencedUnits freeze once they have started (freezeUnits): the user managers, frozenSvcs, and the units that write to
	// data/images, the pulls (#173) and the task image's fetches and build (#757). An OS plan's fetch writes outside 2/0.
	fencedUnits = []string{
		userMgrs,
		"system.slice/" + ProxyUnit,
		"system.slice/" + GitUnit,
		`system.slice/system-osbuild\\x2dpull.slice/osbuild-pull@*.service`,
		`system.slice/system-osbuild\\x2dfetch.slice/osbuild-fetch@task-*.service`,
		`system.slice/system-osbuild\\x2dimage.slice/osbuild-image@*.service`,
	}
)

// freeze raises the fence, or takes all of it down, also what a rootd that died froze.
//
// First comes the flag file. While it is there systemd starts no user manager of an agent or an app, no pull and no step
// of a task image's build (quota.FenceAssert): neither a new one nor one that a restart of rootd or the firewall stopped.
// So nothing of theirs runs unfrozen beside the frozen ones, and the thaw starts the user managers (startUsers).
// shortcut: a broker that starts or restarts while the fence is up (its socket, a secret.set, a firewall repair) runs
// unfrozen until the next check; the tasks that feed it are frozen, and rootd refuses the admin ops that write through
// it, so it has nothing to write meanwhile.
func (s *server) freeze(on bool) {
	flag := cmp.Or(s.cfg.QuotaFlag, quota.FenceFlag)
	if on && fault.On("fence-warm") {
		return
	}
	if on {
		if err := os.WriteFile(flag, nil, 0o600); err != nil {
			log.Printf("quota: %v: a user manager, a pull or an image build that starts while the fence is up runs unfrozen", err)
		}
		s.setFreeze("1", fencedGroups...)
		s.freezeUnits()
		return
	}
	s.setFreeze("0", slices.Concat(fencedGroups, fencedUnits)...)
	if err := os.Remove(flag); err != nil && !errors.Is(err, fs.ErrNotExist) {
		log.Printf("quota: %v: systemd starts no user manager until it is gone", err)
	}
	go s.startUsers()
}

// fenceAsk is how long the fence waits for systemd's answer: systemctl itself waits 90 s for a systemd that hangs. A var
// for tests.
var fenceAsk = 5 * time.Second

// freezeUnits freezes fencedUnits, each once it has a main process and no other command. None of them has a command
// that PID 1 starts later: no ExecStartPost=, ExecReload=, ExecStop= or ExecStopPost=. A unit whose other command runs
// is starting (a user manager's fwcheck): PID 1 starts the main process in the same cgroup next, so a later pass
// freezes it. A unit with neither is down, and its next start may use a cgroup that a stuck process kept.
//
// Each pass opens the files before it asks. A unit that restarts after the answer gets a new cgroup, and the write to
// the old one fails. The second pass is for a start that systemd let through just before the flag file: PID 1 does one
// thing at a time, so that unit has its cgroup by the first answer. No answer within fenceAsk freezes every unit, also
// one that came up meanwhile: the fence comes first.
func (s *server) freezeUnits() {
	args := []string{"show", "-p", "Id,MainPID,ControlPID"}
	for _, u := range fencedUnits {
		args = append(args, filepath.Base(u))
	}
	for pass := 1; ; pass++ {
		files := s.freezers(fencedUnits...)
		ctx, cancel := context.WithTimeout(context.Background(), fenceAsk)
		out, err := s.systemctlIn(ctx, args...)
		cancel()
		if err != nil {
			log.Printf("quota: %v; the fence freezes every unit that writes inside 2/0 unasked", err)
			files = append(files, s.freezers(fencedUnits...)...)
		}
		started, starting := map[string]bool{}, false
		for _, u := range strings.Split(string(out), "\n\n") {
			p := showProps(u)
			if pid := p["ControlPID"]; pid != "" && pid != "0" {
				starting = true
			} else if pid := p["MainPID"]; pid != "" && pid != "0" {
				started[p["Id"]] = true
			}
		}
		for _, f := range files {
			if err != nil || started[filepath.Base(filepath.Dir(f.Name()))] {
				writeFreeze(f, "1")
			}
			f.Close()
		}
		if err != nil || pass > 1 && !starting {
			return
		}
		if starting {
			time.Sleep(50 * time.Millisecond)
		}
	}
}

// setFreeze writes v, 1 to freeze and 0 to thaw, to every cgroup that patterns name.
func (s *server) setFreeze(v string, patterns ...string) {
	for _, f := range s.freezers(patterns...) {
		writeFreeze(f, v)
		f.Close()
	}
}

// freezers opens the cgroup.freeze of every cgroup that patterns name. A unit that doesn't run has none. A last element
// that is a plain name isn't searched for: Glob would read all of its dir, and an agent can make a million cgroups in
// its user manager's.
func (s *server) freezers(patterns ...string) (files []*os.File) {
	for _, p := range patterns {
		dir, name := filepath.Split(p)
		if strings.ContainsAny(name, "*[") {
			dir, name = p, ""
		}
		dirs, _ := filepath.Glob(filepath.Join(s.cfg.Tasks.Cgroup, dir)) // its one error is a bad pattern
		for _, d := range dirs {
			f, err := os.OpenFile(filepath.Join(d, name, "cgroup.freeze"), os.O_WRONLY, 0)
			if err == nil {
				files = append(files, f)
			} else if !errors.Is(err, fs.ErrNotExist) {
				log.Printf("quota: freeze: %v", err)
			}
		}
	}
	return files
}

func writeFreeze(f *os.File, v string) {
	if _, err := f.WriteString(v); err != nil && !errors.Is(err, syscall.ENODEV) { // the cgroup is gone, with its processes
		log.Printf("quota: freeze: %v", err)
	}
}

// startUsers starts the user manager of every active agent and live app: the fence kept one down that stopped, or that
// was new, while it was up. systemd does nothing for one that runs. Each thaw does it, and so each start of rootd: a
// rootd that died between its thaw and these starts leaves no other trace. agentMu: an agent.remove that ran meanwhile
// would leave the user@ of a user that is gone failed. The caller holds fenceMu, and podmanReset takes agentMu first,
// so this runs in its own goroutine.
func (s *server) startUsers() {
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	agents, err := accounts.List(s.db)
	apps, aerr := accounts.ListApps(s.db)
	args := []string{"start", "--no-block"} // at rootd's start the units wait for READY=1
	for _, a := range agents {
		if a.Active {
			args = append(args, "user@"+strconv.Itoa(a.UID())+".service")
		}
	}
	for _, a := range apps {
		if a.Live() {
			args = append(args, "user@"+strconv.Itoa(a.UID())+".service")
		}
	}
	if err = errors.Join(err, aerr); err == nil && len(args) > 2 {
		_, err = s.systemctl(args...)
	}
	if err != nil {
		log.Printf("quota: the user managers after the thaw: %v", err)
	}
}

// fenceDeny is the writing ops' refusal while the fence is up: BUSY, which never names its reason to the agent (§5.6).
// It logs the refusal, so call it only for an op the fence refuses (#512).
func (s *server) fenceDeny(op string) reply {
	if !s.fenced.Load() || fault.On("fence-asks") && strings.HasPrefix(op, "memory.") || fault.On("fence-approvals") && op == "pending.approve" {
		return nil
	}
	return fenceReply(op)
}

// fenceReply is the fence's BUSY; reason and error are for the human CLIs (task new, attach), never relayed to a task.
func fenceReply(op string) reply {
	rep := denyOp(op, floor(ops.Busy, "", op), "floor.quota_fence")
	rep["reason"], rep["error"] = "quota_fence", "qgroups are inconsistent: writing ops wait for the rescan"
	return rep
}

// fenceAfter is the qgroup check after a subvolume change rootd made (#79, #205). It reads the flag at once and, when
// the flag is set or can't be read, raises the fence before it returns, so the caller's next step is refused. The
// repair runs in the background, after any check already running: that one may have read the flag before the change.
func (s *server) fenceAfter() {
	if bad, err := s.inconsistent(); err == nil && !bad {
		return
	} else if err != nil {
		log.Printf("quota: qgroups/inconsistent after a subvolume change: %v", err)
	}
	s.fenced.Store(true)
	go s.recheck()
}

// fencedNow is the fence a task launch checks after its start snapshot: up, or the flag set or unreadable now. A
// check that read the flag before the snapshot can lower the fence fenceAfter raised, until the repair raises it again.
func (s *server) fencedNow() bool {
	if s.fenced.Load() {
		return true
	}
	bad, err := s.inconsistent()
	return bad || err != nil
}

// checkedBtrfs checks qgroups after each subvolume snapshot and delete rootd makes. A snapshot into 1/N marks qgroups
// inconsistent when 1/N shares extents outside itself (Linux's qgroup_snapshot_quick_inherit fails), and the flag is
// set when the snapshot returns, so the check runs at once (#205). For a delete the kernel drops the tree, and may mark
// qgroups inconsistent, only after the delete returns, so the check waits for `btrfs subvolume sync` first (#79).
type checkedBtrfs struct {
	Btrfs
	fence func()
}

func (c checkedBtrfs) Snapshot(src, dst, q string, ro bool) error {
	err := c.Btrfs.Snapshot(src, dst, q, ro)
	if err == nil {
		c.fence()
	}
	return err
}

func (c checkedBtrfs) Delete(p string) error {
	err := c.Btrfs.Delete(p)
	if err == nil {
		go func() {
			// not on p's own directory: its caller may have removed that by now, as an export does, and the check must still wait (#117)
			if _, err := quota.Run("btrfs", "subvolume", "sync", quota.Agentbox); err != nil {
				log.Printf("quota: subvolume sync after deleting %s: %v", p, err)
			}
			c.fence()
		}()
	}
	return err
}
