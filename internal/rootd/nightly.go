package rootd

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"slices"
	"strings"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
)

// The nightly os.update (ARCHITECTURE.md §3.3 Updates, #744). maint.run plans both of apt's requests at 03:00. The upgrade
// runs with no signature of its own while the signed update policy covers all of it, and what the policy doesn't cover is
// held for a human. It builds at once and reboots between 04:00 and 06:00. An armed trial boots at any reboot, so the
// build waits unarmed, and every check runs again just before the arm.

// nightlySchema is rootd.db's last_maint, what the last maint.run did, and nightly_fallbacks, each package that a nightly
// trial installed before the box fell back from it, by the trial's row.
const nightlySchema = `
CREATE TABLE IF NOT EXISTS last_maint(id INTEGER PRIMARY KEY CHECK(id = 1), night TEXT NOT NULL CHECK(json_valid(night))) STRICT;
CREATE TABLE IF NOT EXISTS nightly_fallbacks(op TEXT NOT NULL, change TEXT NOT NULL, PRIMARY KEY(op, change)) STRICT;
`

const (
	nightHours  = 2                // from the policy's reboot time, the hours in which a nightly may reboot the box
	nightStop   = 10 * time.Minute // before their end, it stops the tasks and sessions that still run
	nightArm    = 2 * time.Minute  // and this long before it, it arms no more: the arm and the shutdown take a while
	nightPoll   = 10 * time.Second
	heldRecords = 100 // the most packages that ALERT os_update_held and os.status name, and heldAlert an ntfy alert
	heldAlert   = 10
)

// night is what a maint.run did, os.status's lastMaint.
type night struct {
	At     int64    `json:"at"`    // ms
	Lists  string   `json:"lists"` // refreshed, failed, or none on a box with no planner
	OS     string   `json:"os"`    // off, busy, failed, outside_window, nothing, held or started
	Detail string   `json:"detail,omitempty"`
	Op     string   `json:"op,omitempty"`   // the row that started
	Why    string   `json:"why,omitempty"`  // why changes are held: outside_delta, disk, fallback or rollback
	Held   []string `json:"held,omitempty"` // their packages, each that would go with a "-" after it
}

// nightRun is what a nightly's row runs under (pendingP.night): the P that set the update policy, and the hours in which it
// may reboot the box.
type nightRun struct {
	policy      string
	from, until time.Time
}

// newNight is the run that starts now under policy: its hours are those of the box's own day.
func newNight(now time.Time, zone *time.Location, policy updatePolicy) *nightRun {
	at, _ := time.Parse("15:04", policy.Reboot) // parseUpdatePolicy took it
	y, m, d := now.In(zone).Date()
	return &nightRun{policy.Pending, time.Date(y, m, d, at.Hour(), at.Minute(), 0, 0, zone), time.Date(y, m, d, at.Hour()+nightHours, at.Minute(), 0, 0, zone)}
}

// late says why the reboot can no longer come within the hours, nil if it can.
func (n *nightRun) late(now time.Time) error {
	if now.Before(n.until.Add(-nightArm)) {
		return nil
	}
	return fmt.Errorf("no reboot came by %s: the next night builds again", n.until.Format("15:04"))
}

// boxZone is the box's time zone as it is now: systemd's timers follow a change of it at once, and this process's own
// doesn't. A box with no /etc/localtime runs in UTC.
func boxZone() (*time.Location, error) {
	b, err := os.ReadFile("/etc/localtime")
	if errors.Is(err, fs.ErrNotExist) {
		return time.UTC, nil
	}
	if err != nil {
		return nil, err
	}
	return time.LoadLocationFromTZData("Local", b)
}

// maintRun is maint.run from uid 0 (#739): agentbox-maint.timer's root oneshot at 03:00. Its first step refreshes the
// lists snapshot; an unreachable mirror fails no unit, it is logged, and the kernel step after it (watchKernel, #116)
// alerts once the lists are too old. That step changes nothing in the OS, so it runs whatever else does. Then comes the
// night's os.update (nightly). While another OS change runs (osBusy, #29) it changes nothing, and says busy: the next
// night's run tries again. In an update's trial the lists stay too: a fallback gives the older release no others (#1167).
func (s *server) maintRun(p peer) reply {
	if p.uid != 0 {
		return fail("bad_request")
	}
	n := &night{Lists: "none"}
	if s.osp != nil && !s.trial() {
		n.Lists = "refreshed"
		if err := s.refreshLists(); err != nil {
			log.Printf("maint.run: lists refresh: %v", err)
			n.Lists = "failed"
		}
	}
	kernel := "checked"
	if s.watchKernel() != nil {
		kernel = "failed"
	}
	s.tonight(n, true)
	rep := reply{"ok": true, "lists": n.Lists, "kernel": kernel, "os": n.OS}
	if n.Op != "" {
		rep["op"] = n.Op
	}
	return rep
}

// tonight runs nightly, says in n what it did, and keeps n for os.status. One runs at a time: a row that ends at once plans
// again only after the first run has kept its n.
func (s *server) tonight(n *night, again bool) {
	s.nightMu.Lock()
	defer s.nightMu.Unlock()
	n.OS, n.Detail = s.nightly(n, again)
	n.At, n.Detail = s.clock().UnixMilli(), trunc(escaped(n.Detail), 900)
	log.Printf("maint.run: %s: %s", n.OS, n.Detail)
	b, err := json.Marshal(n)
	if err == nil {
		_, err = s.db.Exec(`INSERT OR REPLACE INTO last_maint(id, night) VALUES(1, ?)`, string(b))
	}
	if err != nil {
		log.Printf("maint.run: os.status won't show this night: %v", err)
	}
}

// nightly plans tonight's os.update and starts what the update policy lets run by itself. It returns night's os and detail
// once that is building. A base that changes before the arm plans again, once: again.
func (s *server) nightly(n *night, again bool) (did, detail string) {
	failed := func(err error) (string, string) {
		s.alertUpdate("the nightly update failed: " + trunc(err.Error(), 900) + ". The box keeps what it runs, and the next night tries again.")
		return "failed", err.Error()
	}
	if why := s.osBusy(); why != "" {
		return "busy", why
	}
	if s.fenced.Load() {
		return "busy", "the quota fence is up: nothing is built until the rescan ends"
	}
	pol, err := s.updatePolicy()
	rolledBack := errors.Is(err, errRolledBack)
	switch {
	case errors.Is(err, errNoUpdatePolicy):
		return "off", err.Error()
	case err != nil && !rolledBack: // an approver turned it on, so it doesn't end in silence
		s.alertUpdate("nightly updates are off: " + err.Error() + ". An approver turns them on again with agentbox os update-policy --policy delta.")
		return "off", err.Error()
	case s.osp == nil || n.Lists != "refreshed":
		return "failed", "the apt lists were not refreshed, so nothing was planned"
	}
	zone, err := s.box().zone()
	if err != nil {
		return failed(fmt.Errorf("the box's time zone: %w", err))
	}
	run := newNight(s.clock(), zone, pol)
	if run.late(s.clock()) != nil {
		return "outside_window", "a nightly update builds before " + run.until.Format("15:04") + ": agentbox os update plans one now"
	}
	u, f, err := s.planNight()
	if err != nil {
		return failed(err)
	}
	fell, err := s.fellBack()
	if err != nil {
		return failed(err)
	}
	c := &bindCtx{id: s.pendingID()}
	defer func() { c.ticket.Close() }()
	runs, held, why, detail := decideNight(rolledBack, u, f, fell, func() string { return s.nightRoom(c, u) })
	s.holdNight(n, held, cmp.Or(str(f.bound, "closureHash"), str(u.bound, "closureHash")), why, detail)
	switch {
	case !runs && why != "":
		return "held", detail
	case !runs:
		return "nothing", "nothing to update"
	}
	o, _ := ops.Lookup("os.update")
	name, _ := strings.CutSuffix(pol.Signer, ":ssh")
	next := *n // the reply reads n while the row runs
	rep := s.osNow(o, s.executor(o.Name), c, binding{args: map[string]any{}, bound: u.bound}, osRun{human: name, by: runner{pol.Signer, pol.Pending}, night: run,
		ended: func(out effectOut) {
			switch {
			case out.unknown || out.d.What == "policy_changed": // the reboot comes or rootd stops, or a human ended the policy
			case out.d.What == "stale_base" && again:
				s.tonight(&next, false)
			default:
				failed(errors.New(out.detail))
			}
		}})
	switch {
	case rep["ok"] == true:
		n.Op = str(rep, "op")
		return "started", fmt.Sprintf("%s: %d changes", n.Op, len(u.Entries))
	case rep["reason"] == "busy":
		return "busy", str(rep, "error")
	case rep["reason"] == "STALE:stale_base" && again:
		return s.nightly(n, false)
	case rep["reason"] == "STALE:policy_changed":
		return "off", str(rep, "error")
	}
	return failed(errors.New(str(rep, "error")))
}

// planNight plans U, apt's upgrade, and F, its dist-upgrade, on the box as it is now. It waits for its plan units.
func (s *server) planNight() (u, f *updatePlan, err error) {
	b, rep := s.readUpdateBase()
	if rep != nil {
		return nil, nil, errors.New(cmp.Or(str(rep, "detail"), "rootd's journal says why"))
	}
	s.osp.slots <- struct{}{}
	defer func() { <-s.osp.slots }()
	if u, err = s.planUpdate(b, osplan.ModeUpgrade); err == nil {
		f, err = s.planUpdate(b, osplan.ModeFull)
	}
	return u, f, err
}

// changes reports whether u is more than the removal of old kernels, which waits for the next update that is.
func (u *updatePlan) changes() bool {
	return slices.ContainsFunc(u.rules, func(r osfloor.Rule) bool { return r != osfloor.RuleC })
}

// uncovered are u's entries that no rule of the delta covers or that the floor refuses.
func (u *updatePlan) uncovered() (out []osplan.Entry) {
	for i, e := range u.Entries {
		if u.rules[i] == osfloor.NoRule || slices.ContainsFunc(u.no, func(r osfloor.Refusal) bool { return r.Entry == e }) {
			out = append(out, e)
		}
	}
	return out
}

// decideNight is maint's decision table (§3.3 Updates). U runs only while the policy stands, no package of it was in two
// nightly trials that the box fell back from (fell), all of it is inside the delta, and room, which says what a build of it
// lacks, says nothing. held is what waits for a human, with why, os_update_held's word, and detail, the sentence for people.
// What F has beyond a whole U waits too, also on a night that U runs: apt can't do it without a removal.
func decideNight(rolledBack bool, u, f *updatePlan, fell map[string]bool, room func() string) (runs bool, held []osplan.Entry, why, detail string) {
	if !u.changes() && !f.changes() {
		return false, nil, "", ""
	}
	if rolledBack {
		if held = f.Entries; !f.changes() {
			held = u.Entries
		}
		return false, held, "rollback", errRolledBack.Error()
	}
	for _, e := range u.Entries {
		if fell[change(e)] {
			held = append(held, e)
		}
	}
	if len(held) > 0 {
		return false, held, "fallback", "the box fell back from two nightly updates that had them"
	}
	held = u.uncovered()
	if u.changes() && len(held) == 0 {
		if lacks := room(); lacks != "" {
			return false, u.Entries, "disk", lacks
		}
		runs = true
	}
	if u.more == 0 {
		for _, e := range f.Entries {
			if !slices.Contains(u.Entries, e) {
				held = append(held, e)
			}
		}
	}
	if len(held) > 0 {
		return runs, held, "outside_delta", "the update policy doesn't cover them"
	}
	return runs, nil, "", ""
}

// change is one entry as nightly_fallbacks keeps it.
func change(e osplan.Entry) string { return e.Op + " " + e.Package + ":" + e.Arch + "=" + e.Version }

// fellBack are the changes that two nightly trials had before the box fell back from each. A newer version is another
// change, so a fixed package is tried again.
func (s *server) fellBack() (map[string]bool, error) {
	rows, err := s.db.Query(`SELECT change FROM nightly_fallbacks GROUP BY change HAVING count(*) > 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	fell := map[string]bool{}
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return nil, err
		}
		fell[c] = true
	}
	return fell, rows.Err()
}

// nightFell notes what row's trial installed, once the box fell back from it, if it was a nightly's: the one os row with a
// policy. A removal isn't noted: it is an old kernel's, which the trial didn't boot.
func (s *server) nightFell(row pendingRow) error {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM pending WHERE id=? AND policy_id IS NOT NULL`, row.ID).Scan(&n); err != nil || n == 0 {
		return err
	}
	b, err := osplan.ParseBound(row.Bound)
	if err != nil {
		return err
	}
	for _, e := range b.Entries {
		if e.Op != "Inst" {
			continue
		}
		if _, err := s.db.Exec(`INSERT OR IGNORE INTO nightly_fallbacks(op, change) VALUES(?, ?)`, row.ID, change(e)); err != nil {
			return err
		}
	}
	return nil
}

// nightRoom admits u's .debs to the store for c's row and says what a build of u lacks, "" if nothing.
func (s *server) nightRoom(c *bindCtx, u *updatePlan) string {
	if _, rep := s.admitCAS(c, "os.update", cas.Debs, u.Bytes()); rep != nil {
		return cmp.Or(str(rep, "detail"), "the content store takes no more")
	}
	raw, err := json.Marshal(u.bound)
	var b osplan.Bound
	if err == nil {
		b, err = osplan.ParseBound(raw)
	}
	var why string
	if err == nil {
		why, err = s.osRoom(b)
	}
	if err != nil {
		return "the room for the build: " + err.Error()
	}
	return why
}

// holdNight notes in n the changes that wait for a human, and sends ALERT os_update_held and one ntfy alert of them. hash is
// the closure that agentbox os update would plan now. A night that plans twice sends the same ones once.
func (s *server) holdNight(n *night, held []osplan.Entry, hash, why, detail string) {
	var names []string
	for _, e := range held {
		name := e.Package
		if e.Op != "Inst" {
			name += "-"
		}
		names = append(names, name)
	}
	names = slices.Compact(names)
	all := len(names)
	names = names[:min(all, heldRecords)]
	sent := n.Why == why && slices.Equal(n.Held, names)
	if n.Why, n.Held = why, names; sent || all == 0 {
		return
	}
	go s.audit(map[string]any{"type": "ALERT", "reason": "os_update_held", "held": names, "closureHash": hash, "why": why})
	list := strings.Join(names[:min(all, heldAlert)], ", ")
	if all > heldAlert {
		list += fmt.Sprintf(" and %d more", all-heldAlert)
	}
	msg := fmt.Sprintf("the nightly update holds %s: %s. agentbox os update plans them for an approver to sign.", list, detail)
	if why == "rollback" {
		msg += " Nightly updates stay off until an approver runs agentbox os update-policy --policy delta."
	}
	s.alertUpdate(msg)
}

// alertUpdate logs msg as an ALERT, on one line, and queues one ntfy alert of it.
func (s *server) alertUpdate(msg string) { s.alertTitled("agentbox: os update", escaped(msg)) }

// policyMoved reports whether the policy set, the update policy or the release is no longer the one that p binds.
func (s *server) policyMoved(p pendingP) (bool, error) {
	upd, err := s.cfg.updatePolicyDigest()
	return p.PolicyDigest != s.policyDigest() || p.UpdatePolicyDigest != upd || p.FloorVersion != s.cfg.Version, err
}

// nightPolicy says why nightly p no longer runs under its policy, STALE{policy_changed}, nil if it does. P binds the
// policy's digest, and its signer or a rollback ends it with the file unchanged.
func (s *server) nightPolicy(p pendingP) error {
	moved, err := s.policyMoved(p)
	var u updatePolicy
	if err == nil && !moved {
		u, err = s.updatePolicy()
	}
	var why string
	switch {
	case err != nil:
		why = "the update policy: " + err.Error()
	case moved || u.Pending != p.night.policy:
		why = "the policy set, the update policy or the release changed since the update was planned"
	default:
		return nil
	}
	return &effectDenial{policyChanged(p.Name), why}
}

// nightStale is a nightly's whole check, at its reboot time and again just before the arm: the hours, the policy, the base,
// and the delta of closure b on it. An error discards the generation.
func (s *server) nightStale(p pendingP, b osplan.Bound) error {
	if err := p.night.late(s.clock()); err != nil {
		return err
	}
	if err := s.nightPolicy(p); err != nil {
		return err
	}
	if why := s.osStale(b.BaseGen, b.BaseDpkg); why != "" {
		return &effectDenial{staleBase(p.Name), why}
	}
	_, x, err := s.osp.open(b.Snapshot)
	var status []byte
	if err == nil {
		status, err = os.ReadFile(s.osp.status)
	}
	var base *osfloor.Base
	if err == nil {
		base, err = osfloor.ParseStatus(status)
	}
	if err != nil {
		return fmt.Errorf("the update delta: %w", err)
	}
	if slices.Contains(osfloor.InDelta(&osplan.Plan{Entries: b.Entries}, base, x), osfloor.NoRule) {
		return &effectDenial{policyChanged(p.Name), "the closure is no longer inside the update delta"}
	}
	return nil
}

// nightWait holds nightly p, built and not armed, from its build to its reboot step (§3.3 step 5): until the policy's
// reboot time, and then until no task and no attach session runs. From then on no new one starts (rebootPending), and
// nightStop before the hours end it stops those that still run. It looks at the policy the whole time, so an off frees the
// OS lock at once. The caller clears rebooting.
func (s *server) nightWait(id string, p pendingP, b osplan.Bound) error {
	hold := func(waits func() (bool, error)) error {
		for {
			if s.stopping.Load() {
				return errOSLeft
			}
			if err := cmp.Or(p.night.late(s.clock()), s.nightPolicy(p)); err != nil {
				return err
			}
			if on, err := waits(); err != nil || !on {
				return err
			}
			s.wait(nightPoll)
		}
	}
	log.Printf("pending %s: it is built, and its reboot waits for %s", id, p.night.from.Format("15:04"))
	if err := hold(func() (bool, error) { return s.clock().Before(p.night.from), nil }); err != nil {
		return err
	}
	if err := s.nightStale(p, b); err != nil {
		return err
	}
	s.rebooting.Store(true) // before the first look at what runs: a start that this look can't see is refused
	last := p.night.until.Add(-nightStop)
	tasks, sessions, err := s.liveWork()
	if err != nil {
		return err
	}
	log.Printf("pending %s: no new task or session starts: the reboot waits for %d tasks and %d sessions until %s", id, len(tasks), len(sessions), last.Format("15:04"))
	runs := func() (bool, error) {
		var err error
		tasks, sessions, err = s.liveWork()
		return len(tasks)+len(sessions) > 0, err
	}
	if err := hold(func() (bool, error) {
		on, err := runs()
		return on && s.clock().Before(last), err
	}); err != nil {
		return err
	}
	for _, t := range tasks {
		log.Printf("pending %s: stops task %s for the reboot", id, t)
		s.tasks.stop(t, "reboot")
	}
	for agent, ses := range sessions {
		log.Printf("pending %s: stops attach session %s of %s for the reboot", id, ses, agent)
		s.cfg.Attach.Stop(agent, ses)
	}
	return hold(runs)
}

// liveWork is what a reboot would cut: the live tasks, and each running attach session, by its agent.
func (s *server) liveWork() (tasks []string, sessions map[string]string, err error) {
	sessions = map[string]string{}
	s.live.Range(func(agent, id any) bool { sessions[agent.(string)] = id.(string); return true })
	if s.tasks == nil {
		return nil, sessions, nil
	}
	l, err := s.tasks.live()
	for _, r := range l {
		tasks = append(tasks, r.Task)
	}
	return tasks, sessions, err
}

// rebootPending refuses a new task or attach session while a nightly update waits to reboot the box, nil else.
func (s *server) rebootPending() reply {
	if !s.rebooting.Load() {
		return nil
	}
	return reply{"ok": false, "reason": "os_reboot_pending",
		"error": "the box reboots for its nightly OS update once the running tasks and sessions end: try again after that"}
}

// lastMaint is os.status's: the last maint.run's night, with how the row it started stands, nil before the first.
func (s *server) lastMaint() (any, error) {
	var b string
	err := s.reader().QueryRow(`SELECT night FROM last_maint`).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	var m struct {
		night
		State  string `json:"state,omitempty"`
		Reason string `json:"reason,omitempty"`
	}
	if err == nil {
		err = json.Unmarshal([]byte(b), &m)
	}
	if err == nil && m.Op != "" {
		err = s.reader().QueryRow(`SELECT state, coalesce(reason, '') FROM pending WHERE id=?`, m.Op).Scan(&m.State, &m.Reason)
	}
	return m, err
}
