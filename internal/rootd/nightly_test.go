package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
)

// nightSim is a box in UTC at 03:00 with the update policy signed and no task running. Each wait of rootd moves its clock.
type nightSim struct {
	*osSim
	clk    *fakeClock
	policy string // the P that set the update policy
}

func newNightSim(t *testing.T) *nightSim {
	t.Helper()
	m := &nightSim{osSim: newOSSim(t)}
	m.clk = m.clocked()
	m.s.sleep = func(d time.Duration) { m.clk.add(d.Milliseconds()) }
	if _, err := m.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed'`); err != nil { // the rig's own
		t.Fatal(err)
	}
	m.at("02:59")
	m.policy = m.signDelta(t)
	m.at("03:00")
	return m
}

// at moves the clock on to the next hh:mm.
func (m *nightSim) at(hhmm string) {
	now, h := m.clk.now().UTC(), clockOf(hhmm)
	to := time.Date(now.Year(), now.Month(), now.Day(), h.Hour(), h.Minute(), 0, 0, time.UTC)
	if to.Before(now) {
		to = to.AddDate(0, 0, 1)
	}
	m.clk.set(to.UnixMilli())
}

func clockOf(hhmm string) time.Time { t, _ := time.Parse("15:04", hhmm); return t }

// dropSigner removes the approver who signed the policy. A second one signs from then on.
func (m *nightSim) dropSigner(t *testing.T) {
	t.Helper()
	k := m.approver(t, "second")
	if rep := m.remove("boxadmin"); rep["ok"] != true {
		t.Error(rep)
	}
	m.key = k
}

// maint is agentbox-maint.service's run, and then the end of the row it starts.
func (m *nightSim) maint() reply {
	rep := m.s.admin(request{Op: "maint.run"}, peer{uid: 0})
	m.wait()
	return rep
}

// last is os.status's lastMaint.
func (m *nightSim) last(t *testing.T) (l struct {
	Lists, OS, Detail, Op, Why, State, Reason string
	Held                                      []string
	At                                        int64
}) {
	t.Helper()
	v, err := m.s.lastMaint()
	b, _ := json.Marshal(v)
	if err != nil || json.Unmarshal(b, &l) != nil {
		t.Fatalf("lastMaint: %s, %v", b, err)
	}
	return l
}

// rows is how many rows the box has, and heldAlerts its os_update_held records.
func (m *nightSim) rows(t *testing.T) int { return m.n(t, `SELECT count(*) FROM pending`) }

func (m *nightSim) heldAlerts(n int) (out []map[string]any) {
	for {
		rs := m.records("ALERT", n)
		for _, r := range rs {
			if r["reason"] == "os_update_held" {
				out = append(out, r)
			}
		}
		if len(out) > 0 || len(rs) < n {
			return out
		}
		n = len(rs) + 1 // another ALERT came first: this one is sent on a goroutine of its own
	}
}

// TestDecideNight is maint's decision table (#744): what runs by itself, what waits for a human, and why.
func TestDecideNight(t *testing.T) {
	type change struct {
		words string
		rule  osfloor.Rule
	}
	plan := func(cs ...change) *updatePlan {
		u := &updatePlan{}
		for _, c := range cs {
			f := strings.Fields(c.words)
			u.Entries = append(u.Entries, osplan.Entry{Op: f[0], Package: f[1], Arch: "arm64", Version: f[2]})
			u.rules = append(u.rules, c.rule)
		}
		return u
	}
	ssl, kernel, old := change{"Inst openssl 2", osfloor.RuleA}, change{"Inst linux-image-9 9", osfloor.RuleB}, change{"Remv linux-image-7 7", osfloor.RuleC}
	test, gone := change{"Inst hello 9", osfloor.NoRule}, change{"Remv jq 1", osfloor.NoRule}
	refused := plan(ssl, kernel)
	refused.no = osfloor.Refusals{{Entry: refused.Entries[1], Why: "no"}}
	cut := plan(ssl)
	cut.more = 3
	fell := func(names ...string) map[string]bool {
		out := map[string]bool{}
		for _, n := range names {
			out[n] = true
		}
		return out
	}
	for _, tc := range []struct {
		name       string
		rolledBack bool
		u, f       *updatePlan
		fell       map[string]bool
		lacks      string
		runs       bool
		held, why  string
	}{
		{name: "nothing", u: plan(), f: plan()},
		{name: "only old kernels go", u: plan(old), f: plan(old)},
		{name: "all inside the delta", u: plan(ssl, kernel, old), f: plan(ssl, kernel, old), runs: true},
		{name: "one package from a test archive", u: plan(ssl, test), f: plan(ssl, test), held: "hello", why: "outside_delta"},
		{name: "one that the floor refuses", u: refused, f: refused, held: "linux-image-9", why: "outside_delta"},
		{name: "a removal that only the full request has", u: plan(ssl), f: plan(ssl, gone), runs: true, held: "jq", why: "outside_delta"},
		{name: "only the full request has a change", u: plan(old), f: plan(old, test, gone), held: "hello jq", why: "outside_delta"},
		{name: "the full request beside an upgrade that has to wait", u: plan(ssl, test), f: plan(ssl, test, gone), held: "hello jq", why: "outside_delta"},
		{name: "an upgrade cut at P's limit", u: cut, f: plan(ssl, kernel), runs: true},
		{name: "no room", u: plan(ssl, kernel), f: plan(ssl, kernel, gone), lacks: "it takes 9 bytes", held: "openssl linux-image-9", why: "disk"},
		{name: "a rollback committed", rolledBack: true, u: plan(ssl), f: plan(ssl, gone), held: "openssl jq", why: "rollback"},
		{name: "a rollback, and the full request has less", rolledBack: true, u: plan(ssl), f: plan(), held: "openssl", why: "rollback"},
		{name: "a rollback and nothing new", rolledBack: true, u: plan(old), f: plan(old)},
		{name: "two fallbacks of the kernel", u: plan(ssl, kernel), f: plan(ssl, kernel, gone), fell: fell("Inst linux-image-9:arm64=9"), held: "linux-image-9", why: "fallback"},
		{name: "two fallbacks of an older version", u: plan(ssl, kernel), f: plan(ssl, kernel), fell: fell("Inst linux-image-9:arm64=8"), runs: true},
		{name: "a rollback comes before two fallbacks", rolledBack: true, u: plan(ssl), f: plan(ssl), fell: fell("Inst openssl:arm64=2"), held: "openssl", why: "rollback"},
	} {
		asked := false
		runs, held, why, detail := decideNight(tc.rolledBack, tc.u, tc.f, tc.fell, func() string { asked = true; return tc.lacks })
		var names []string
		for _, e := range held {
			names = append(names, e.Package)
		}
		if runs != tc.runs || strings.Join(names, " ") != tc.held || why != tc.why || (detail == "") != (why == "") {
			t.Errorf("%s: runs %v, held %v, why %q %q", tc.name, runs, names, why, detail)
		}
		if asked != (tc.runs || tc.lacks != "") {
			t.Errorf("%s: asked for the room: %v", tc.name, asked)
		}
	}
}

// TestNightHours: a nightly may reboot from the policy's 04:00 to 06:00 of the box's own day, also on the days its clock
// changes, and it arms nothing in the last two minutes (#744).
func TestNightHours(t *testing.T) {
	for _, tc := range []struct{ zone, now, from, until string }{
		{"UTC", "2026-12-20T03:00:00Z", "2026-12-20T04:00:00Z", "2026-12-20T06:00:00Z"},
		{"America/Los_Angeles", "2026-12-20T11:00:00Z", "2026-12-20T12:00:00Z", "2026-12-20T14:00:00Z"},
		{"America/Los_Angeles", "2027-03-14T10:00:00Z", "2027-03-14T11:00:00Z", "2027-03-14T13:00:00Z"}, // 02:00 became 03:00
		{"America/Los_Angeles", "2026-11-01T11:00:00Z", "2026-11-01T12:00:00Z", "2026-11-01T14:00:00Z"}, // 02:00 became 01:00
		{"Pacific/Auckland", "2026-12-19T14:00:00Z", "2026-12-19T15:00:00Z", "2026-12-19T17:00:00Z"},
		{"UTC", "2026-12-20T00:05:00Z", "2026-12-20T04:00:00Z", "2026-12-20T06:00:00Z"},
	} {
		z, err := time.LoadLocation(tc.zone)
		if err != nil {
			t.Fatal(err)
		}
		now, _ := time.Parse(time.RFC3339, tc.now)
		n := newNight(now, z, updatePolicy{Reboot: updateReboot, Pending: "pnd_1"})
		if from, until := n.from.UTC().Format(time.RFC3339), n.until.UTC().Format(time.RFC3339); from != tc.from || until != tc.until || n.policy != "pnd_1" {
			t.Errorf("%s at %s: %s to %s, %s", tc.zone, tc.now, from, until, n.policy)
		}
		if n.late(now) != nil || n.late(n.until.Add(-nightArm-time.Second)) != nil || n.late(n.until.Add(-nightArm)) == nil || n.late(n.until.Add(time.Hour)) == nil {
			t.Errorf("%s at %s: late", tc.zone, tc.now)
		}
	}
}

// TestNightly: with the policy signed, maint.run plans both requests, and the upgrade, all of it inside the delta, runs
// with no signature (#744): a run row that names the policy's signer and P, in the row and in its INTENT. It builds at
// 03:00 and arms and reboots at 04:00. Its commit leaves a new boot loader for a signed change, and audit who and
// os.status show it.
func TestNightly(t *testing.T) {
	m := newNightSim(t)
	m.upgrades(helloUp)
	m.refresh(t)
	m.marks = gens.BootMarks{BootChain: true}
	at := map[string]string{}
	m.during = func(step string) {
		at[step] = m.clk.now().UTC().Format("15:04")
		if step == "reboot" {
			m.s.stopping.Store(true)
		}
	}
	alerts := len(m.alerts)
	rep := m.maint()
	id := str(rep, "op")
	if rep["ok"] != true || rep["lists"] != "refreshed" || rep["os"] != "started" || !ids.Is(ids.Pending, id) {
		t.Fatalf("maint.run: %v", rep)
	}
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "arm gen-4", "systemctl reboot"}) || at["build"] != "03:00" || at["arm"] != "04:00" {
		t.Errorf("ran %q at %v", got, at)
	}
	if m.count(osplan.ModeUpgrade) != 1 || m.count(osplan.ModeFull) != 1 || m.count(osplan.ModeDebs) != 1 {
		t.Errorf("the units: %v", m.runs)
	}
	if want := (gens.BootMarks{BootChain: true}); m.trial == nil || m.trial.Op != id || m.trial.BootMarks != want {
		t.Errorf("the trial %+v: a nightly has no signature", m.trial)
	}
	var row string
	m.s.db.QueryRow(`SELECT kind || ' ' || state || ' ' || signer || ' ' || policy_id || ' ' || human || ' ' || (sig IS NULL) || ' [' || task || agent || ']' FROM pending WHERE id=?`, id).Scan(&row)
	if row != "run executing boxadmin:ssh "+m.policy+" boxadmin 1 []" {
		t.Errorf("the row: %s", row)
	}
	in := m.body("INTENT", id)
	if in["signer"] != "boxadmin:ssh" || in["policyId"] != m.policy || in["origin"] != "admin" || in["sig"] != nil || fmt.Sprint(in["chain"]) != "[human:boxadmin]" {
		t.Errorf("the INTENT: %v", in)
	}
	if es, in := m.closure(t, id); es != "Inst hello" || !in {
		t.Errorf("the closure: %s, in the delta: %v", es, in)
	}
	if len(m.alerts) != alerts {
		t.Errorf("a nightly that works alerts: %q", m.alerts[alerts:])
	}
	if l := m.last(t); l.OS != "started" || l.Op != id || l.State != "executing" || l.Why != "" {
		t.Errorf("lastMaint before the reboot: %+v", l)
	}

	m.during = nil
	m.reboot("gen-4", "boot-2")
	m.s.reconcileStart()
	m.s.admin(request{Op: "os.healthy", Gen: "gen-4"}, peer{uid: 0})
	if st := m.row(id); st != "executed" || m.lock(t).op != "" {
		t.Errorf("the committed nightly: %s", st)
	}
	if l := m.last(t); l.State != "executed" || l.At == 0 || l.Lists != "refreshed" {
		t.Errorf("lastMaint after the commit: %+v", l)
	}
	for _, inForce := range []bool{true, false} {
		w, line := m.who(t, map[string]any{"id": id})
		if len(w.Ops) != 1 || len(w.Mismatches) != 0 || w.Ops[0].Policy == nil || w.Ops[0].Policy.ID != m.policy || w.Ops[0].Policy.InForce != inForce ||
			(w.Ops[0].Policy.SetAt > 0) != inForce || w.Ops[0].Human != "boxadmin" {
			t.Errorf("audit who, the policy in force %v: %s", inForce, line)
		}
		m.updates(peer{uid: 0}, "off")
	}
	for _, r := range m.records("ALERT", 0) {
		if r["reason"] == "os_root_apply" || r["reason"] == "os_update_held" {
			t.Errorf("a nightly that ran alerts: %v", r)
		}
	}
}

// TestNightlyHeld: what the policy doesn't let run waits for a human (#744). No row, no download and no build is made for
// it, and auditd and the phone get one alert each, which names agentbox os update.
func TestNightlyHeld(t *testing.T) {
	for _, tc := range []struct {
		name, held, why, says string
		set                   func(t *testing.T, m *nightSim)
	}{
		{"a package from a test archive", "hello", "outside_delta", "holds hello: the update policy doesn't cover them", func(t *testing.T, m *nightSim) {
			m.testOrigin("hello")
			m.pkgs["test/proposed"] = pkgStanza("hello", "9.9", "hello99")
			m.vers["hello"] = [2]string{"9.9", "hello99"}
			m.upgrades("Inst hello [2.10-5] (9.9 x [arm64])\n")
		}},
		{"an upgrade in the delta that the floor refuses", "kdump-tools", "outside_delta", "holds kdump-tools: ", func(t *testing.T, m *nightSim) {
			m.offer(t, "ubuntu/resolute-updates", "kdump-tools", "1.10", "1.11")
		}},
		{"a removal that only the full request has", "jq-", "outside_delta", "holds jq-: ", func(t *testing.T, m *nightSim) {
			m.sims = map[string]string{osplan.ModeFull: "Remv jq [1.6]\n"}
		}},
		{"no room in the pool", "hello", "disk", "holds hello: the closure takes ", func(t *testing.T, m *nightSim) {
			m.upgrades(helloUp)
			m.free = 1 << 30
		}},
		{"over os.plan_max_bytes", "hello", "disk", "holds hello: 6 bytes, over the debs cap", func(t *testing.T, m *nightSim) {
			m.upgrades(helloUp)
			os.WriteFile(m.s.cfg.Budgets, []byte("os.plan_max_bytes = 5\n"), 0o644)
		}},
		{"a committed rollback", "hello", "rollback", "stay off until an approver runs agentbox os update-policy --policy delta", func(t *testing.T, m *nightSim) {
			m.upgrades(helloUp)
			if err := m.s.endUpdatePolicy(); err != nil {
				t.Fatal(err)
			}
		}},
		{"two nights fell back", "hello", "fallback", "the box fell back from two nightly updates that had them", func(t *testing.T, m *nightSim) {
			m.upgrades(helloUp + "Inst curl [7.0] (8.0 x [arm64])\n")
			m.s.db.Exec(`INSERT INTO nightly_fallbacks(op, change) VALUES('pnd_a', 'Inst hello:arm64=2.10-6'), ('pnd_b', 'Inst hello:arm64=2.10-6'), ('pnd_b', 'Inst curl:arm64=8.0')`)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newNightSim(t)
			tc.set(t, m)
			rows, alerts, recs := m.rows(t), len(m.alerts), len(m.records("ALERT", 0))
			rep := m.maint()
			if rep["ok"] != true || rep["os"] != "held" || rep["op"] != nil {
				t.Fatalf("maint.run: %v", rep)
			}
			if m.rows(t) != rows || m.count(osplan.ModeDebs) != 0 || len(m.did()) != 0 || m.n(t, `SELECT count(*) FROM cas_reservations`) != 0 || m.lock(t).op != "" {
				t.Error("a held update left a row, a reservation or a lock, or ran a unit")
			}
			if len(m.alerts) != alerts+1 || !strings.Contains(m.alerts[alerts], tc.says) || !strings.Contains(m.alerts[alerts], "agentbox os update plans them") ||
				!strings.HasPrefix(m.alerts[alerts], "agentbox: os update: ") {
				t.Errorf("the alerts: %q", m.alerts[alerts:])
			}
			h := m.heldAlerts(recs + 1)
			if len(h) != 1 || fmt.Sprint(h[0]["held"]) != "["+tc.held+"]" || h[0]["why"] != tc.why || len(str(h[0], "closureHash")) != 64 {
				t.Errorf("os_update_held: %v", h)
			}
			if l := m.last(t); l.OS != "held" || l.Why != tc.why || strings.Join(l.Held, " ") != tc.held || l.Detail == "" {
				t.Errorf("lastMaint: %+v", l)
			}
		})
	}
}

// TestNightlyHoldsBeside: the upgrade runs on a night that the full request has more, and what it has more is held.
func TestNightlyHoldsBeside(t *testing.T) {
	m := newNightSim(t)
	m.sims = map[string]string{osplan.ModeUpgrade: helloUp, osplan.ModeFull: helloUp + "Remv jq [1.6]\n"}
	m.stopAtReboot()
	recs := len(m.records("ALERT", 0))
	rep := m.maint()
	if es, _ := m.closure(t, str(rep, "op")); rep["os"] != "started" || es != "Inst hello" {
		t.Errorf("maint.run: %v, %s", rep, es)
	}
	if h := m.heldAlerts(recs + 1); len(h) != 1 || fmt.Sprint(h[0]["held"]) != "[jq-]" || h[0]["why"] != "outside_delta" || m.alerted("holds jq-:") != 1 {
		t.Errorf("os_update_held: %v, %q", h, m.alerts)
	}
	if l := m.last(t); l.OS != "started" || l.Why != "outside_delta" || strings.Join(l.Held, "") != "jq-" {
		t.Errorf("lastMaint: %+v", l)
	}
}

// TestNightlyIdle: a night on which nothing may run or nothing is new builds nothing, and says which it was (#744). Only a
// policy that an approver signed and that ended without a human's off alerts.
func TestNightlyIdle(t *testing.T) {
	for _, tc := range []struct {
		name, os, detail, alert string
		plans                   int
		set                     func(t *testing.T, m *nightSim)
	}{
		{"no policy", "off", errNoUpdatePolicy.Error(), "", 0, func(t *testing.T, m *nightSim) { m.updates(peer{uid: 0}, "off") }},
		{"its signer is no approver", "off", "boxadmin:ssh, which signed it, is no longer an approver",
			"nightly updates are off: boxadmin:ssh, which signed it, is no longer an approver. An approver turns them on again with agentbox os update-policy --policy delta.", 0,
			func(t *testing.T, m *nightSim) { m.dropSigner(t) }},
		{"another release's rules", "off", "an approver signed the rules of release 0.6.0, and this is 0.7.0", "nightly updates are off: an approver signed the rules", 0,
			func(t *testing.T, m *nightSim) { m.s.cfg.Version = "0.7.0" }},
		{"no lists", "failed", "the apt lists were not refreshed, so nothing was planned", "", 0, func(t *testing.T, m *nightSim) { m.fail = errors.New("no mirror") }},
		{"another OS change", "busy", "the trial of agentbox-gen-4-k is pending", "", 0, func(t *testing.T, m *nightSim) {
			m.trial = &gens.Pending{Gen: "gen-4", Entry: "agentbox-gen-4-k", BootID: "boot-1"}
		}},
		{"the quota fence", "busy", "the quota fence is up: nothing is built until the rescan ends", "", 0, func(t *testing.T, m *nightSim) { m.s.fenced.Store(true) }},
		{"after its hours", "outside_window", "a nightly update builds before 06:00: agentbox os update plans one now", "", 0, func(t *testing.T, m *nightSim) { m.at("06:30") }},
		{"no time zone", "failed", "the box's time zone: unreadable", "the nightly update failed: the box's time zone: unreadable. The box keeps what it runs", 0, func(t *testing.T, m *nightSim) {
			m.s.osb.zone = func() (*time.Location, error) { return nil, errors.New("unreadable") }
		}},
		{"nothing new", "nothing", "nothing to update", "", 2, func(t *testing.T, m *nightSim) { m.sims = nil }},
		{"apt fails", "failed", "exit status 100", "the nightly update failed: exit status 100. The box keeps what it runs", 1, func(t *testing.T, m *nightSim) {
			run := m.s.osp.run
			m.s.osp.run = func(u osplan.Unit) error {
				if u.Mode == osplan.ModeUpgrade {
					run(u)
					return errors.New("exit status 100")
				}
				return run(u)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newNightSim(t)
			m.upgrades(helloUp)
			tc.set(t, m)
			rows, alerts := m.rows(t), len(m.alerts)
			rep := m.maint()
			if l := m.last(t); rep["ok"] != true || rep["os"] != tc.os || l.OS != tc.os || l.Detail != tc.detail {
				t.Errorf("maint.run: %v, lastMaint %+v", rep, l)
			}
			if n := m.count(osplan.ModeUpgrade) + m.count(osplan.ModeFull); m.rows(t) != rows || len(m.did()) != 0 || n != tc.plans {
				t.Errorf("an idle night made a row or ran a unit: %d plans", n)
			}
			if got := m.alerts[alerts:]; tc.alert == "" && len(got) != 0 || tc.alert != "" && (len(got) != 1 || !strings.Contains(got[0], tc.alert)) {
				t.Errorf("the alerts: %q", got)
			}
		})
	}
}

// TestNightlyWindow: whatever ends a nightly between its build and its arm leaves the committed generation booted, gen-M
// gone and the lock free, and the next night builds again (#744).
func TestNightlyWindow(t *testing.T) {
	built := []string{"build gen-4", "disarm gen-4"}
	for _, tc := range []struct {
		name, state, detail, alert string
		set                        func(t *testing.T, m *nightSim)
	}{
		{"the policy turned off in the wait", "failed STALE:policy_changed", "the policy set, the update policy or the release changed since the update was planned", "",
			func(t *testing.T, m *nightSim) {
				m.on("03:30", func() { m.updates(peer{uid: 0}, "off") })
			}},
		{"a new policy signed in the wait", "failed STALE:policy_changed", "the policy set, the update policy or the release changed", "", func(t *testing.T, m *nightSim) {
			other := strings.Replace(m.policyFile(), m.policy, ids.New(ids.Pending), 1)
			m.on("03:30", func() { os.WriteFile(m.s.cfg.UpdatePolicy, []byte(other), 0o600) })
		}},
		{"its signer removed in the drain", "failed STALE:policy_changed", "the update policy: boxadmin:ssh, which signed it, is no longer an approver", "", func(t *testing.T, m *nightSim) {
			m.s.live.Store("claude", "ses_1") // the drain waits for it
			m.on("04:30", func() { m.dropSigner(t) })
		}},
		{"the policy turned off between the drain and the arm", "failed STALE:policy_changed", "the policy set, the update policy or the release changed", "", func(t *testing.T, m *nightSim) {
			m.services = true // so rootd saves the state of ntfy and Tailscale in between
			m.during = func(step string) {
				if step == gens.ApplyServiceSnapshots {
					m.updates(peer{uid: 0}, "off")
				}
			}
		}},
		{"a session that doesn't stop", "failed EFFECT_FAILED", "no reboot came by 06:00: the next night builds again", "the nightly update failed: no reboot came by 06:00", func(t *testing.T, m *nightSim) {
			m.s.live.Store("claude", "ses_1")
			m.s.cfg.Attach = &drains{s: &server{}} // its Stop doesn't end the session
		}},
		{"a build that ends after 06:00", "failed EFFECT_FAILED", "no reboot came by 06:00: the next night builds again", "the nightly update failed: no reboot came by 06:00", func(t *testing.T, m *nightSim) {
			m.during = func(step string) {
				if step == gens.ApplyBuild {
					m.at("06:05")
				}
			}
		}},
		{"the build fails", "failed EFFECT_FAILED", "dpkg says no", "the nightly update failed: dpkg says no", func(t *testing.T, m *nightSim) { m.buildErr = "dpkg says no" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newNightSim(t)
			m.upgrades(helloUp)
			tc.set(t, m)
			alerts := len(m.alerts)
			rep := m.maint()
			id := str(rep, "op")
			if st := m.row(id); rep["os"] != "started" || st != tc.state || m.lock(t).op != "" || m.s.rebooting.Load() {
				t.Fatalf("maint.run: %v, the row %s, rebooting %v", rep, st, m.s.rebooting.Load())
			}
			got := slices.DeleteFunc(m.did(), func(l string) bool { return m.services && l == gens.ApplyServiceSnapshots+" gen-4" })
			if !slices.Equal(got, built) || m.trial != nil || !slices.Equal(m.disk, []int{1, 2, 3}) {
				t.Errorf("ran %q, on disk %v", got, m.disk)
			}
			if !eventually(func() bool {
				return slices.ContainsFunc(m.records("DENY", 0), func(r map[string]any) bool {
					return r["op"] == "os.update" && strings.Contains(str(r, "detail"), tc.detail)
				})
			}) {
				t.Errorf("no DENY record says %q: %v", tc.detail, m.records("DENY", 0))
			}
			if got := m.alerts[alerts:]; tc.alert == "" && len(got) != 0 || tc.alert != "" && (len(got) != 1 || !strings.Contains(got[0], tc.alert)) {
				t.Errorf("the alerts: %q", got)
			}
			if l := m.last(t); l.OS != "started" || l.State+" "+l.Reason != tc.state {
				t.Errorf("lastMaint: %+v", l)
			}

			// the next night, once an approver has signed again where that was the cause
			m.during, m.buildErr, m.services = nil, "", false
			m.s.live.Delete("claude")
			m.s.sleep = func(d time.Duration) { m.clk.add(d.Milliseconds()) }
			if _, err := m.s.updatePolicy(); err != nil {
				m.signDelta(t)
			}
			m.at("03:00")
			m.stopAtReboot()
			if rep := m.maint(); rep["os"] != "started" || !slices.Equal(m.did(), []string{"build gen-5", "arm gen-5", "systemctl reboot"}) {
				t.Errorf("the next night: %v", rep)
			}
		})
	}
}

// on runs f once, at the first wait of rootd that ends at or after the next hh:mm.
func (m *nightSim) on(hhmm string, f func()) {
	now, h := m.clk.now().UTC(), clockOf(hhmm)
	at := time.Date(now.Year(), now.Month(), now.Day(), h.Hour(), h.Minute(), 0, 0, time.UTC)
	done := false
	m.s.sleep = func(d time.Duration) {
		m.clk.add(d.Milliseconds())
		if !done && !m.clk.now().Before(at) {
			done = true
			f()
		}
	}
}

// TestNightlyRestart: a rootd that stops, or a box that loses power, in the wait leaves the row to the next start, which
// discards what was built: nothing is armed, so nothing boots it (#744).
func TestNightlyRestart(t *testing.T) {
	for _, boot := range []string{"boot-1", "boot-2"} {
		m := newNightSim(t)
		m.upgrades(helloUp)
		m.on("03:30", func() { m.s.stopping.Store(true) })
		id := str(m.maint(), "op")
		if st, _ := m.state(id); st != "executing" || m.lock(t).state != "built" || !slices.Equal(m.did(), []string{"build gen-4"}) {
			t.Fatalf("%s: rootd stopped in the wait: the row is %s", boot, st)
		}
		m.reboot("gen-3", boot)
		m.s.reconcileStart()
		m.s.settleOS()
		if st := m.row(id); st != "failed EFFECT_FAILED" || m.lock(t).op != "" || !slices.Equal(m.disk, []int{1, 2, 3}) || m.trial != nil {
			t.Errorf("%s: after the start: %s, on disk %v", boot, st, m.disk)
		}
		if n := m.n(t, `SELECT count(*) FROM nightly_fallbacks`); n != 0 {
			t.Errorf("%s: a trial that never booted counts as %d fallbacks", boot, n)
		}
	}
}

// TestNightlyStaleBase: a base that changed before the arm discards the build and plans again, once (#744).
func TestNightlyStaleBase(t *testing.T) {
	m := newNightSim(t)
	m.upgrades(helloUp)
	moves := 0
	edit := func() { // root's own apt-get, in place
		moves++
		f, _ := os.OpenFile(m.s.osp.status, os.O_APPEND|os.O_WRONLY, 0)
		fmt.Fprintf(f, "Package: tree%d\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1\n\n", moves)
		f.Close()
	}
	m.on("03:30", edit)
	m.stopAtReboot()
	first := str(m.maint(), "op")
	l := m.last(t)
	if st := m.row(first); st != "failed STALE:stale_base" || l.OS != "started" || l.Op == first || l.State != "executing" {
		t.Fatalf("the first plan: %s, lastMaint %+v", st, l)
	}
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "disarm gen-4", "build gen-5", "arm gen-5", "systemctl reboot"}) {
		t.Errorf("ran %q", got)
	}
	if n := m.alerted("nightly"); n != 0 {
		t.Errorf("%d alerts: %q", n, m.alerts)
	}

	// what the first plan held and the second doesn't have needs no second alert
	m = newNightSim(t)
	m.sims = map[string]string{osplan.ModeUpgrade: helloUp, osplan.ModeFull: helloUp + "Remv jq [1.6]\n"}
	m.on("03:30", func() { edit(); m.sims[osplan.ModeFull] = helloUp })
	m.stopAtReboot()
	recs := len(m.records("ALERT", 0))
	m.maint()
	if h := m.heldAlerts(recs + 1); len(h) != 1 || m.alerted("holds") != 1 {
		t.Errorf("held alerts: %v, %q", h, m.alerts)
	}
	if l := m.last(t); l.OS != "started" || l.Why != "" || len(l.Held) != 0 {
		t.Errorf("lastMaint: %+v", l)
	}

	// and once more only: a second change leaves it to the next night, with one alert, and one of what both plans held
	m = newNightSim(t)
	m.sims = map[string]string{osplan.ModeUpgrade: helloUp, osplan.ModeFull: helloUp + "Remv jq [1.6]\n"}
	m.during = func(step string) {
		if step == gens.ApplyBuild {
			edit()
		}
	}
	m.maint()
	if got := m.did(); !slices.Equal(got, []string{"build gen-4", "disarm gen-4", "build gen-5", "disarm gen-5"}) || m.lock(t).op != "" {
		t.Errorf("ran %q", got)
	}
	if n := m.alerted("the nightly update failed: the dpkg status hashes to"); n != 1 || m.alerted("holds jq-: ") != 1 {
		t.Errorf("%d alerts: %q", n, m.alerts)
	}
}

// TestNightlyOffWhilePlanning: a policy turned off while maint.run still plans under it lets nothing build (#744).
func TestNightlyOffWhilePlanning(t *testing.T) {
	m := newNightSim(t)
	m.upgrades(helloUp)
	run := m.s.osp.run
	m.s.osp.run = func(u osplan.Unit) error {
		if u.Mode == osplan.ModeFull {
			m.updates(peer{uid: 0}, "off")
		}
		return run(u)
	}
	if rep := m.maint(); rep["os"] != "off" || m.count(osplan.ModeDebs) != 0 || len(m.did()) != 0 || m.lock(t).op != "" {
		t.Errorf("maint.run: %v", rep)
	}
}

// TestNightlyDelta: the check just before the arm also refuses a closure that the update delta doesn't cover (#744).
func TestNightlyDelta(t *testing.T) {
	m := newNightSim(t)
	m.upgrades(helloUp)
	m.stopAtReboot()
	b, err := osplan.ParseBound([]byte(m.bound(str(m.maint(), "op"))))
	if err != nil {
		t.Fatal(err)
	}
	pol, err := m.s.updatePolicy()
	if err != nil {
		t.Fatal(err)
	}
	upd, err := m.s.cfg.updatePolicyDigest()
	if err != nil {
		t.Fatal(err)
	}
	p := pendingP{P: approval.P{Name: "os.update", PolicyDigest: m.s.policyDigest(), UpdatePolicyDigest: upd, FloorVersion: m.s.cfg.Version},
		night: newNight(m.clk.now(), time.UTC, pol)}
	if err := m.s.nightStale(p, b); err != nil {
		t.Errorf("the closure that ran: %v", err)
	}
	b.Entries = append(b.Entries, osplan.Entry{Op: "Remv", Package: "jq", Arch: "arm64", Old: "1.6"})
	var ed *effectDenial
	if err := m.s.nightStale(p, b); !errors.As(err, &ed) || ed.d.What != "policy_changed" || ed.detail != "the closure is no longer inside the update delta" {
		t.Errorf("with a removal: %v", err)
	}
}

// TestNightlyFallbacks: a trial that the box falls back from is tried a second night and not a third, whatever else is
// new (#744). Another version of the package runs again.
func TestNightlyFallbacks(t *testing.T) {
	m := newNightSim(t)
	m.upgrades(helloUp)
	for night := 1; night <= 2; night++ {
		m.at("03:00")
		m.stopAtReboot()
		rep := m.maint()
		id := str(rep, "op")
		if rep["os"] != "started" {
			t.Fatalf("night %d: %v", night, rep)
		}
		m.during = nil
		m.reboot("gen-3", fmt.Sprintf("boot-%d", night+1))
		m.s.reconcileStart()
		m.s.settleOS()
		if st := m.row(id); st != "failed EFFECT_FAILED" || m.n(t, `SELECT count(*) FROM nightly_fallbacks`) != night {
			t.Fatalf("night %d fell back: %s, %d fallbacks", night, st, m.n(t, `SELECT count(*) FROM nightly_fallbacks`))
		}
	}
	m.did()
	m.upgrades("Inst curl [7.0] (8.0 x [arm64])\n") // another closure hash
	m.at("03:00")
	rows := m.rows(t)
	if rep := m.maint(); rep["os"] != "held" || m.rows(t) != rows || len(m.did()) != 0 || strings.Join(m.last(t).Held, " ") != "hello" || m.last(t).Why != "fallback" {
		t.Errorf("night 3: %v, %+v", rep, m.last(t))
	}
	m.pkgs["ubuntu/resolute-security"] = pkgStanza("hello", "2.10-7", "hello7")
	m.vers["hello"] = [2]string{"2.10-7", "hello7"}
	m.sims = nil
	m.upgrades("Inst hello [2.10-5] (2.10-7 x [arm64])\n")
	m.at("03:00")
	m.stopAtReboot()
	if rep := m.maint(); rep["os"] != "started" {
		t.Errorf("a newer version: %v, %+v", rep, m.last(t))
	}

	// a person's own change that falls back is no nightly's
	m = newNightSim(t)
	m.stopAtReboot()
	id := str(m.plan(0, request{Target: "os.pkg.install", Now: true}, "hello"), "op")
	m.wait()
	m.reboot("gen-3", "boot-2")
	m.s.reconcileStart()
	m.s.settleOS()
	if st := m.row(id); st != "failed EFFECT_FAILED" || m.n(t, `SELECT count(*) FROM nightly_fallbacks`) != 0 {
		t.Errorf("root's own fallback: %s", st)
	}
}

// drains is an attach.Runner whose Stop ends the session at once.
type drains struct {
	s       *server
	stopped []string
}

func (d *drains) Run(context.Context, attach.Session) error { return nil }
func (d *drains) Stop(agent, id string) error {
	d.stopped = append(d.stopped, agent+" "+id)
	d.s.live.Delete(agent)
	return nil
}

// TestNightlyDrain: from 04:00 no new task or session starts, each refused os_reboot_pending, and the reboot waits for the
// running ones to end (#744). At 05:50 it stops those that still run, and reboots. When no reboot comes, they start again.
func TestNightlyDrain(t *testing.T) {
	for _, tc := range []struct{ name, ends, arm string }{
		{"they end by themselves", "04:20", "04:20"},
		{"they run on", "", "05:50"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := newNightSim(t)
			m.upgrades(helloUp)
			task := m.taskFor(t, "claude", 5)
			m.s.live.Store("codex", "ses_1")
			d := &drains{s: m.s}
			m.s.cfg.Attach = d
			rig := newRig(t) // its fakes for task.stop
			m.s.tasks.cfg, m.s.tasks.audit, m.s.tasks.rebooting = rig.t.cfg, m.s.audit, m.s.rebooting.Load
			start := func() string {
				return m.s.tasks.register(ids.New(ids.Task), Account{Name: "claude", UID: 70001}, startInfo{origin: "admin:req_1", trace: "trace_1", deadline: 1 << 50})
			}
			var before, during string
			var fromAdmin reply
			m.on("03:59", func() { before = fmt.Sprint(m.s.rebootPending()) })
			look := m.s.sleep
			m.s.sleep = func(d time.Duration) {
				look(d)
				now := m.clk.now().UTC().Format("15:04")
				if now == "04:10" && during == "" {
					during = start()
					fromAdmin = m.s.admin(request{Op: "task.new", Agent: "claude", Prompt: "x"}, peer{uid: uint32(os.Getuid())})
				}
				if tc.ends != "" && now == tc.ends {
					m.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed' WHERE task=?`, task)
					m.s.live.Delete("codex")
				}
			}
			armed := ""
			m.during = func(step string) {
				switch step {
				case gens.ApplyArm:
					armed = m.clk.now().UTC().Format("15:04")
				case "reboot":
					m.s.stopping.Store(true)
				}
			}
			rep := m.maint()
			if armed != tc.arm || !slices.Equal(m.did(), []string{"build gen-4", "arm gen-4", "systemctl reboot"}) {
				t.Errorf("maint.run: %v, armed at %q", rep, armed)
			}
			if before != fmt.Sprint(reply(nil)) || during != "os_reboot_pending" || fromAdmin["reason"] != "os_reboot_pending" || fromAdmin["ok"] != false ||
				!strings.Contains(str(fromAdmin, "error"), "nightly OS update") {
				t.Errorf("before 04:00 %s, after it task.start %q, task.new %v", before, during, fromAdmin)
			}
			var end string
			m.s.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, task).Scan(&end)
			if want := map[bool]string{true: "completed", false: "failed"}[tc.ends != ""]; end != want || (len(d.stopped) == 1) != (tc.ends == "") {
				t.Errorf("the task ended %q, stopped sessions %v", end, d.stopped)
			}
			if m.s.rebooting.Load() || start() == "os_reboot_pending" {
				t.Error("no reboot comes, and starts are still refused")
			}
		})
	}
}

// TestBoxZone: the zone is the file's as it is now, and a box with none runs in UTC.
func TestBoxZone(t *testing.T) {
	z, err := boxZone()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if got, want := now.In(z).Format("15:04 -0700"), now.Local().Format("15:04 -0700"); got != want && os.Getenv("TZ") == "" {
		t.Errorf("the zone gives %s, the box's clock %s", got, want)
	}
}
