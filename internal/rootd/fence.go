package rootd

import (
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/quota"
)

// checkQuota is the qgroup monitor (#79), on rootd's timer and on the admin op quota.check. Inconsistent qgroups mean
// 2/0 limits nothing, so rootd fences its writers: every agent and app slice frozen, writing ops refused BUSY. Then it alerts,
// rescans, and thaws only once the rescan succeeded and the flag reads 0. It returns whether the fence is up; while a
// repair runs, a second call returns at once. Consistent qgroups also get 2/0's limit moved with the usage outside
// 2/0, so that usage never eats the reserve (#209).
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
// ends: for a flag that is set or can't be read, and for a flag at 0 whose probe write goes uncounted (#516).
// shortcut: a start that finds accounting on probes twice, here and in checkQuota; fold them if a probe grows costly.
func (s *server) startQuota() {
	s.fenced.Store(true)
	if bad, err := s.inconsistent(); err != nil || bad || !s.counting() {
		go s.checkQuota()
		return
	}
	s.checkQuota()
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
		if s.fenced.Swap(false) { // at start too: a rootd that died mid-repair left its freeze behind
			s.freeze(false)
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

// freeze sets cgroup.freeze on every active agent's user slice (its user manager, tasks and attach), on every live
// app's (its user manager, builds and pods, #746), on frozenSvcs, on the image pulls' slice (#173) and on the task image's
// build (#757). A unit with no cgroup has nothing running.
// shortcut: a service that starts or restarts while the fence is up (its socket, a secret.set, a firewall repair) runs
// unfrozen until the next check; the tasks that feed it are frozen, and rootd refuses the admin ops that write through
// it, so it has nothing to write meanwhile.
func (s *server) freeze(on bool) {
	all, err := accounts.List(s.db)
	if err != nil {
		log.Printf("quota: freeze %v: agents: %v", on, err)
		return
	}
	apps, err := accounts.ListApps(s.db)
	if err != nil {
		log.Printf("quota: freeze %v: apps: %v", on, err)
		return
	}
	v := []byte("0")
	if on {
		v = []byte("1")
	}
	var cgs []string
	for _, unit := range frozenSvcs {
		cgs = append(cgs, filepath.Join(s.cfg.Tasks.Cgroup, "system.slice", unit, "cgroup.freeze"))
	}
	// every osbuild-pull@ unit's slice, and every osbuild-image@ unit's: a pull and a build write inside 2/0 (#173, #757).
	// An osbuild-fetch@ unit does only for the task image: the OS planner's write to os/
	for _, sl := range []string{pullSlice, imageSlice} {
		cgs = append(cgs, filepath.Join(s.cfg.Tasks.Cgroup, "system.slice", sl, "cgroup.freeze"))
	}
	fetches, _ := filepath.Glob(filepath.Join(s.cfg.Tasks.Cgroup, "system.slice", imageFetch, "cgroup.freeze"))
	cgs = append(cgs, fetches...)
	slice := func(uid int) string {
		return filepath.Join(s.cfg.Tasks.Cgroup, "user.slice", "user-"+strconv.Itoa(uid)+".slice", "cgroup.freeze")
	}
	for _, a := range all {
		if a.Active {
			cgs = append(cgs, slice(a.UID()))
		}
	}
	for _, a := range apps {
		if a.Live() {
			cgs = append(cgs, slice(a.UID()))
		}
	}
	for _, p := range cgs {
		f, err := os.OpenFile(p, os.O_WRONLY, 0)
		if err == nil {
			_, err = f.Write(v)
			f.Close()
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			log.Printf("quota: freeze %v %s: %v", on, p, err)
		}
	}
}

// fenceDeny is the writing ops' refusal while the fence is up: BUSY, which never names its reason to the agent (§5.6).
// It logs the refusal, so call it only for an op the fence refuses (#512).
func (s *server) fenceDeny(op string) reply {
	if !s.fenced.Load() {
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
	go func() {
		s.fenceMu.Lock() // waits out a check already running
		defer s.fenceMu.Unlock()
		s.checkLocked(false)
	}()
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
			if _, err := quota.Run("btrfs", "subvolume", "sync", filepath.Dir(p)); err != nil {
				log.Printf("quota: subvolume sync after deleting %s: %v", p, err)
			}
			c.fence()
		}()
	}
	return err
}
