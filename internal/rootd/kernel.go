package rootd

import (
	"cmp"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/kernelfloor"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
)

// The kernel floor's rootd half (ARCHITECTURE.md §3.3 Updates and Fallback, #116): kernel_seen, which says how long this
// box has run a kernel older than Ubuntu's newest signed one, the boots that may run agents, and an alert for each.

// kernelSchema is kernel_seen: each kernel that a verified resolute-security index offered this box, and when the box first
// saw it. A mirror's own dates count for nothing, so the days behind count from here.
const kernelSchema = `CREATE TABLE IF NOT EXISTS kernel_seen(flavor TEXT NOT NULL, version TEXT NOT NULL, first_seen_ms INTEGER NOT NULL,
  PRIMARY KEY(flavor, version)) STRICT;`

// kernelSuite is the pocket whose kernels a box must keep up with: each of Ubuntu's security fixes is there.
const kernelSuite = "ubuntu/resolute-security"

// noKernelListed is the task_alerts reason of the row that keeps when the box's lists first named no kernel for it. No
// alert is sent for it: blindSince counts from it.
const noKernelListed = "no_kernel_listed"

const day = 24 * time.Hour

// kernelNow is what the running kernel means for the box's agents now.
type kernelNow struct {
	release, entry string // the running kernel, and the entry the box booted
	floor          string // why no agent may run on this boot, "" if one may (kernelfloor.Floor)
	below          bool   // it is the kernel, not the entry
	newest         string // the newest kernel of its flavor the box has seen, "" when none is newer
	lag            time.Duration
	alert, deny    time.Duration // kernel.stale_alert_days and kernel.stale_deny_days
}

// kernelMin is the release's floor, or a test box's.
func (s *server) kernelMin() string { return cmp.Or(s.cfg.KernelFloor, kernelfloor.Minimum) }

// kernelNow reads the boot, the committed entry, the trial in flight, kernel_seen and the budgets. A boot that can't be
// read may run no agent.
func (s *server) kernelNow() (n kernelNow, err error) {
	b, _ := budgets.Read(s.budgetsPath()) // a file that doesn't parse: the defaults
	n.deny = time.Duration(b.Get("kernel.stale_deny_days")) * day
	n.alert = min(n.deny, time.Duration(b.Get("kernel.stale_alert_days"))*day) // no agent is refused before the alert
	gen, k, berr := booted()
	if berr == nil {
		n.release, n.entry = k, gens.Entry(gen, k)
	}
	t, terr := s.box().pending() // before the committed entry: a commit writes that first and removes the trial last
	c, cerr := committedEntry()
	if n.entry == c {
		terr = nil // whatever trial waits, this boot isn't its
	}
	if err := cmp.Or(berr, cerr, terr); err != nil {
		n.floor = "the boot can't be checked: " + err.Error()
	} else {
		trial := ""
		if t != nil {
			trial = t.Entry
		}
		n.floor, n.below = kernelfloor.Floor(n.entry, c, trial, s.kernelMin()), kernelfloor.Below(k, s.kernelMin()) != ""
	}
	rows, err := s.reader().Query(`SELECT flavor, version, first_seen_ms FROM kernel_seen`)
	if err != nil {
		return n, err
	}
	defer rows.Close()
	var seen []kernelfloor.Seen
	for rows.Next() {
		var k kernelfloor.Seen
		var ms int64
		if err := rows.Scan(&k.Flavor, &k.Version, &ms); err != nil {
			return n, err
		}
		k.First = time.UnixMilli(ms)
		seen = append(seen, k)
	}
	n.newest, n.lag = kernelfloor.Lag(n.release, seen, s.clock())
	return n, rows.Err()
}

// days is d in whole days.
func days(d time.Duration) int64 { return int64(d / day) }

// why is why no agent may start now, "" if one may: the release's floor first, then a kernel that has been behind for over
// kernel.stale_deny_days.
func (n kernelNow) why() string {
	switch {
	case n.below:
		return n.floor + ": no agent starts until agentbox os update installs Ubuntu's newest"
	case n.floor != "":
		return n.floor + ": no agent starts on this boot"
	case n.newest != "" && n.lag > n.deny:
		return fmt.Sprintf("kernel %s is old: this box first saw a newer signed one %d days ago, and past %d (kernel.stale_deny_days) no agent starts until agentbox os update installs it",
			n.release, days(n.lag), days(n.deny))
	}
	return ""
}

// kernelWhy is why no agent may start now, "" if one may.
func (s *server) kernelWhy() string {
	n, err := s.kernelNow()
	if err != nil {
		return "kernel_seen can't be read, so no agent starts: " + err.Error()
	}
	return n.why()
}

// kernelGate refuses a start of an agent, a task's or an attach's, while kernelWhy says why. One that runs keeps running.
func (t *tasks) kernelGate() reply {
	if t.kernel == nil {
		return nil
	}
	if why := t.kernel(); why != "" {
		return reply{"ok": false, "reason": "kernel_stale", "error": why}
	}
	return nil
}

// watchKernel is maint.run's kernel step, after its lists refresh. It also runs once at rootd's start: a boot may be one
// that no agent runs on, and a box that is off at 03:00 runs no maint. It records the kernels that the last verified lists
// offer the box, then sends each alert that holds, once: the lists are too old to say which kernel is newest, the kernel
// has been behind for kernel.stale_alert_days, and no agent may run on this boot.
func (s *server) watchKernel() (err error) {
	s.kernelMu.Lock()
	defer s.kernelMu.Unlock()
	defer func() {
		if err != nil {
			log.Printf("the kernel step: %v", err)
		}
	}()
	now := s.clock()
	next, listed, err := s.nextKernels()
	if now.Before(listed) {
		now, next = listed, nil // the lists were signed later, so the clock is behind, as after a dead battery: it dates nothing
	}
	for flavor, version := range next {
		// min: the clock may have been ahead at the first sight, and a day that is still to come would never count
		if _, err := s.db.Exec(`INSERT INTO kernel_seen VALUES(?,?,?) ON CONFLICT DO UPDATE SET first_seen_ms=min(first_seen_ms, excluded.first_seen_ms)`,
			flavor, version, now.UnixMilli()); err != nil {
			return err
		}
	}
	since, serr := s.blindSince(err != nil, listed, now)
	n, nerr := s.kernelNow()
	if err := cmp.Or(serr, nerr); err != nil {
		return err
	}
	const title = "agentbox: kernel"
	old := days(now.Sub(since))
	s.tasks.alertWhile(now.Sub(since) > listsStale, "", title, fmt.Sprintf("For %d days this box has read no new signed list of Ubuntu's security updates, "+
		"so it can't tell whether its kernel is current. rootd reads them again every night at 03:00: journalctl -u agentbox-rootd says what fails.", old),
		map[string]any{"type": "ALERT", "reason": "lists_stale", "days": old})
	s.tasks.alertWhile(n.newest != "" && n.lag >= n.alert, n.release, title, fmt.Sprintf("Kernel %s is old: this box first saw a newer signed one %d days ago, "+
		"and the newest is %s. Run agentbox os update: past %d days (kernel.stale_deny_days) no agent starts.", n.release, days(n.lag), n.newest, days(n.deny)),
		map[string]any{"type": "ALERT", "reason": "kernel_stale", "days": days(n.lag)})
	s.tasks.alertWhile(n.floor != "", s.tasks.boot, title, "Agents are stopped: "+n.why()+".",
		map[string]any{"type": "ALERT", "reason": "kernel_floor", "entry": n.entry, "why": n.floor})
	return err
}

// blindSince is since when the box can't tell which kernel is newest: the InRelease Date listed of the last lists it
// verified, or while blind, as they name no kernel for the box or there are none, the first run that found so, if earlier.
func (s *server) blindSince(blind bool, listed, now time.Time) (time.Time, error) {
	if !blind {
		_, err := s.db.Exec(`DELETE FROM task_alerts WHERE reason=?`, noKernelListed)
		return listed, err
	}
	if _, err := s.db.Exec(`INSERT INTO task_alerts VALUES('',?,?,0) ON CONFLICT DO UPDATE SET sent_at=min(sent_at, excluded.sent_at)`,
		noKernelListed, now.UnixMilli()); err != nil {
		return listed, err
	}
	var ms int64
	err := s.db.QueryRow(`SELECT sent_at FROM task_alerts WHERE reason=?`, noKernelListed).Scan(&ms)
	if first := time.UnixMilli(ms); err == nil && (listed.IsZero() || first.Before(listed)) {
		listed = first
	}
	return listed, err
}

// nextKernels is the kernel that the box's own update would install for each flavor (kernelfloor.Newest), by the last
// resolute-security index it verified, and that index's Date, which it knows even when it can't read the index.
func (s *server) nextKernels() (map[string]string, time.Time, error) {
	p := s.osp
	if p == nil {
		return nil, time.Time{}, errors.New("no OS planner")
	}
	p.mu.Lock()
	x, listed := p.idx, p.dates[kernelSuite]
	p.mu.Unlock()
	if p.kernelIndex != nil {
		w, err := p.temp("kernel")
		if err != nil {
			return nil, time.Time{}, err
		}
		defer removeWork("the kernel step", w)
		if x, listed, err = p.testKernels(w); err != nil {
			return nil, time.Time{}, err
		}
	}
	if x == nil {
		return nil, listed, errors.New("no verified apt lists")
	}
	b, err := os.ReadFile(p.status)
	if err != nil {
		return nil, listed, err
	}
	base, err := osfloor.ParseStatus(b)
	if err != nil {
		return nil, listed, err
	}
	next, err := kernelfloor.Newest(base, x, kernelSuite)
	return next, listed, err
}

// testKernels is AGENTBOX_TEST_KERNEL_INDEX's index in place of resolute-security's. A lists unit of its own fetches it
// into w, as it needs none of the release's origins, and it passes the same checks as theirs, with the gate's key.
func (p *osPlanner) testKernels(w string) (*osplan.Index, time.Time, error) {
	etc, t := filepath.Join(w, "etc"), []osplan.TestOrigin{*p.kernelIndex}
	err := osplan.Etc(p.aptDir, etc, t)
	if err == nil {
		err = os.WriteFile(filepath.Join(etc, "sources.list"), nil, 0o644)
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	srcs, err := osplan.Sources(etc, p.arch, t)
	if err != nil {
		return nil, time.Time{}, err
	}
	srcs = srcs[len(srcs)-1:]
	srcs[0].Suite = kernelSuite
	s, lists, err := p.fetch(w, etc, srcs, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	x, err := osplan.LoadIndex(lists, s, srcs, p.arch)
	return x, s.Origins[0].Date, err
}

// kernelLag is os.status's kernelLag: the running kernel, the newest signed one the box has seen, null when none is newer,
// and for how many days it has been behind; null when that can't be read.
func (s *server) kernelLag() any {
	n, err := s.kernelNow()
	if err != nil || n.release == "" {
		log.Printf("os.status: the kernel: %v %s", err, n.floor)
		return nil
	}
	m := map[string]any{"kernel": n.release, "newest": nil, "days": days(n.lag)}
	if n.newest != "" {
		m["newest"] = n.newest
	}
	return m
}

// kernelStatus is agentbox status's kernel section: the running kernel and the release's floor, a newer signed one the box
// has seen, the Date of its lists, and whether an agent may start.
func (s *server) kernelStatus() map[string]any {
	n, err := s.kernelNow()
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	m := map[string]any{"running": n.release, "floor": s.kernelMin(), "agents": cmp.Or(n.why(), "may start"), "lists": "none read"}
	if n.newest != "" {
		m["newest"], m["daysBehind"] = n.newest, days(n.lag)
	}
	if p := s.osp; p != nil {
		p.mu.Lock()
		if d := p.dates[kernelSuite]; !d.IsZero() {
			m["lists"] = d.UTC().Format(time.RFC3339)
		}
		p.mu.Unlock()
	}
	return m
}
