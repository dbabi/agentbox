package rootd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/onfailure"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// onfRig is the git rig's rootd (the real auditd, claude N 1 with its apps a and claude) with the release's units and
// task.start's launch steps stood in, and a clock the test moves.
type onfRig struct {
	*gitRig
	now      atomic.Int64 // ms
	launches atomic.Int32
	budgets  string
}

func newOnfRig(t *testing.T) *onfRig {
	t.Helper()
	r := &onfRig{gitRig: newGitRig(t)}
	r.now.Store(1_800_000_000_000)
	clock := func() time.Time { return time.UnixMilli(r.now.Load()) }
	dir := t.TempDir()
	units := filepath.Join(dir, "systemd")
	os.Mkdir(units, 0o755)
	for _, u := range []string{"agentbox-proxy.service", "agentbox-keys.service", "agentbox-git.service", "agentbox-health.timer"} {
		os.WriteFile(filepath.Join(units, u), nil, 0o644)
	}
	r.budgets = filepath.Join(dir, "budgets.toml")
	r.s.cfg.UnitsDir, r.s.cfg.Budgets, r.s.now = units, r.budgets, clock
	tk := r.s.tasks
	tk.audit, tk.budgets = r.s.audit, func() (budgets.Budgets, error) { return budgets.Read(r.budgets) }
	tk.cfg = TaskConfig{Accounts: fakeAccounts{}, Now: clock, Cgroup: filepath.Join(dir, "cg"), Exports: filepath.Join(dir, "exports"),
		EgressDir: filepath.Join(dir, "egress"), WitnessRoot: dir, Seccomp: "/s.json", Image: "img",
		Launch:  func([]string) error { r.launches.Add(1); return nil },
		RunAs:   func(uint32, []string, ...string) error { return nil },
		MakeDir: func(string, string, uint32) error { return nil },
		Svc: func(svc string, req map[string]any) (map[string]any, error) {
			if svc != "gate" {
				return nil, ErrNoSvc
			}
			return map[string]any{"ok": true}, nil
		}}
	saved := triagePoll
	triagePoll = 5 * time.Millisecond
	t.Cleanup(func() { triagePoll = saved })
	return r
}

func (r *onfRig) advance(d time.Duration) { r.now.Add(d.Milliseconds()) }

// failed is the health check's unit.failed for unit, as uid uid, with restarts as its count: each count its own struct.
func (r *onfRig) failed(uid uint32, unit string, restarts int64) reply {
	b, _ := json.Marshal(onfailure.Struct{Unit: unit, Result: "restart", Timestamps: onfailure.Timestamps{ActiveEnter: 1_766_000_000_000_000, Restarts: restarts}})
	return r.s.admin(request{Op: "unit.failed", Struct: b}, peer{uid: uid})
}

func (r *onfRig) set(args map[string]any) reply {
	b, _ := json.Marshal(args)
	return r.s.admin(request{Op: "onfailure.set", Args: b}, peer{})
}

func (r *onfRig) wait(ms int64) reply {
	return r.s.handle(sockGate, peer{}, request{Op: "onfailure.wait", WaitMs: &ms})
}

func (r *onfRig) start(task, agent string) reply {
	return r.s.handle(sockGate, peer{}, request{Op: "task.start", Task: task, Agent: agent, Origin: "daemon"})
}

func (r *onfRig) count(q string, args ...any) int {
	var n int
	if err := r.s.db.QueryRow(q, args...).Scan(&n); err != nil {
		panic(err)
	}
	return n
}

// unitAlerts are the chain's ALERT unit_failed records.
func (r *onfRig) unitAlerts() []string {
	var out []string
	for _, l := range strings.Split(r.chain(), "\n") {
		if strings.Contains(l, `"reason":"unit_failed"`) {
			out = append(out, l)
		}
	}
	return out
}

func (r *onfRig) ntfy() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, a := range r.alerts {
		if strings.HasPrefix(a, triageAlertTitle+": ") {
			n++
		}
	}
	return n
}

// #755: unit.failed comes from uid 0 only, with a struct that passes its check and names a unit the release lists;
// each refusal is reason refused, so the health check moves on. A new struct is one ALERT unit_failed, auditd's own
// record check passing it, then one ntfy alert per unit an hour; the same struct again is the one rootd has. auditd
// down records nothing, with no refused: the health check sends it again.
func TestUnitFailed(t *testing.T) {
	r := newOnfRig(t)
	for _, c := range []struct {
		uid  uint32
		unit string
	}{{1000, "agentbox-proxy.service"}, {0, "ssh.service"}, {0, "app:a"}} {
		if rep := r.failed(c.uid, c.unit, 1); rep["ok"] != false || rep["reason"] != "refused" {
			t.Errorf("uid %d, %s: %v", c.uid, c.unit, rep)
		}
	}
	if rep := r.s.admin(request{Op: "unit.failed", Struct: json.RawMessage(`{"unit":"agentbox-proxy.service","result":"restart"}`)}, peer{}); rep["reason"] != "refused" {
		t.Fatalf("a struct with members missing: %v", rep)
	}
	if n := len(r.unitAlerts()); n != 0 {
		t.Fatalf("refusals wrote %d ALERTs", n)
	}
	if rep := r.failed(0, "agentbox-proxy.service", 1); rep["ok"] != true || rep["queued"] != false {
		t.Fatalf("no triage agent: %v", rep)
	}
	a := r.unitAlerts()
	if len(a) != 1 || !strings.Contains(a[0], `"body":{"exit_code":0,"reason":"unit_failed","result":"restart","signal":0,"unit":"agentbox-proxy.service"}`) || r.ntfy() != 1 {
		t.Fatalf("ALERTs %q, %d alerts", a, r.ntfy())
	}
	if rep := r.failed(0, "agentbox-proxy.service", 1); rep["ok"] != true || rep["repeat"] != true || len(r.unitAlerts()) != 1 || r.ntfy() != 1 {
		t.Fatalf("the same struct again: %v, %d ALERTs", rep, len(r.unitAlerts()))
	}
	r.advance(59 * time.Minute)
	if rep := r.failed(0, "agentbox-proxy.service", 2); rep["ok"] != true || len(r.unitAlerts()) != 2 || r.ntfy() != 1 {
		t.Fatalf("a second failure in the hour: %v, %d ALERTs, %d alerts", rep, len(r.unitAlerts()), r.ntfy())
	}
	r.failed(0, "agentbox-keys.service", 1) // another unit has its own hour
	r.advance(time.Minute)
	r.failed(0, "agentbox-proxy.service", 3)
	if n := r.ntfy(); n != 3 {
		t.Fatalf("%d alerts, want the proxy's 2 and keys' 1", n)
	}
	saved := r.s.audit
	r.s.audit = func(map[string]any) error { return errors.New("auditd down") }
	rep := r.failed(0, "agentbox-proxy.service", 4)
	r.s.audit = saved
	if rep["ok"] != false || rep["reason"] != nil || r.count(`SELECT count(*) FROM onfailure_units WHERE unit='agentbox-proxy.service' AND last=?`,
		sha(`{"exit_code":0,"result":"restart","signal":0,"timestamps":{"activeEnter":1766000000000000,"inactiveEnter":0,"restarts":3},"unit":"agentbox-proxy.service"}`)) != 1 {
		t.Fatalf("auditd down: %v", rep)
	}
}

// #755: the queue and its caps. With a triage agent, a failure is queued; a second one of the unit while its row is
// queued, claimed or its task live is only an alert, and so is any failure past onfailure.tasks_per_day. The claim is
// the oldest row, under a task id rootd mints, and its start is a daemon task: tainted (TAINT before the launch),
// budget 1. Its unit queues again once the task ended, until the day's cap.
func TestTriageQueue(t *testing.T) {
	r := newOnfRig(t)
	if rep := r.set(map[string]any{"agent": "claude"}); rep["ok"] != true || rep["agent"] != "claude" || rep["cli"] != "claude" {
		t.Fatalf("set: %v", rep)
	}
	os.WriteFile(r.budgets, []byte("onfailure.tasks_per_day = 3\n"), 0o600)
	if rep := r.failed(0, "agentbox-proxy.service", 1); rep["queued"] != true {
		t.Fatalf("first: %v", rep)
	}
	if rep := r.failed(0, "agentbox-proxy.service", 2); rep["ok"] != true || rep["queued"] != false {
		t.Fatalf("its row is queued: %v", rep)
	}
	r.failed(0, "agentbox-keys.service", 1)
	c := r.wait(0)
	task, _ := c["task"].(string)
	if c["ok"] != true || c["unit"] != "agentbox-proxy.service" || c["agent"] != "claude" || c["cli"] != "claude" || !ids.Is(ids.Task, task) {
		t.Fatalf("claim: %v", c)
	}
	st, err := onfailure.ParseStruct(c["struct"].(json.RawMessage))
	if err != nil || st.Timestamps.Restarts != 1 {
		t.Fatalf("the claim's struct: %+v %v", st, err)
	}
	if rep := r.failed(0, "agentbox-proxy.service", 3); rep["queued"] != false {
		t.Fatalf("its row is claimed: %v", rep)
	}
	recs := len(strings.Split(r.chain(), "\n"))
	rep := r.start(task, "claude")
	if rep["ok"] != true || rep["tainted"] != true || r.launches.Load() != 1 {
		t.Fatalf("start: %v", rep)
	}
	var origin string
	var asks int
	r.s.db.QueryRow(`SELECT origin, asks_budget FROM task_registry WHERE task=?`, task).Scan(&origin, &asks)
	if origin != "daemon" || asks != 1 {
		t.Fatalf("registry: origin %s, budget %d", origin, asks)
	}
	if after := strings.Join(strings.Split(r.chain(), "\n")[recs-1:], "\n"); !strings.Contains(after, `"type":"TAINT"`) ||
		!strings.Contains(after, `"body":{"source":"origin:daemon","subject":"task:`+task+`"}`) {
		t.Fatalf("no TAINT of the triage task: %s", after)
	}
	if rep := r.failed(0, "agentbox-proxy.service", 4); rep["queued"] != false {
		t.Fatalf("its task runs: %v", rep)
	}
	if rep := r.failed(0, "agentbox-git.service", 1); rep["queued"] != true {
		t.Fatalf("a third unit: %v", rep)
	}
	if rep := r.failed(0, "agentbox-health.timer", 1); rep["queued"] != false {
		t.Fatalf("past tasks_per_day 3 (one started, two queued): %v", rep)
	}
	r.s.tasks.stop(task, "completed")
	if rep := r.failed(0, "agentbox-proxy.service", 5); rep["queued"] != false {
		t.Fatalf("its task ended, but the day's 3 are taken: %v", rep)
	}
	os.WriteFile(r.budgets, []byte("onfailure.tasks_per_day = 5\n"), 0o600)
	if rep := r.failed(0, "agentbox-proxy.service", 6); rep["queued"] != true {
		t.Fatalf("its task ended: %v", rep)
	}
	if c := r.wait(0); c["unit"] != "agentbox-keys.service" {
		t.Fatalf("the oldest queued row first: %v", c)
	}
	r.advance(25 * time.Hour)
	if rep := r.failed(0, "agentbox-health.timer", 2); rep["queued"] != true || r.count(`SELECT count(*) FROM onfailure_queue`) != 1 {
		t.Fatalf("a day later: %v, rows %d", rep, r.count(`SELECT count(*) FROM onfailure_queue`))
	}
	os.WriteFile(r.budgets, []byte("onfailure.tasks_per_day = 0\n"), 0o600)
	if c := r.wait(0); c["none"] != true || r.count(`SELECT count(*) FROM onfailure_queue`) != 0 {
		t.Fatalf("a cap of 0 at the claim: %v", c)
	}
}

// #755: a row the caps count stays while they count it. One agentboxd claims and starts 23 h after its failure still
// holds its unit while its task runs, past the row's first 24 h, and is the day's start for 24 h after it started. A
// row no task started goes 24 h after it came, so a failure over a day old is never claimed, but a fresh claim stays
// past that day until its start, which its row caps.
func TestTriageLateStart(t *testing.T) {
	r := newOnfRig(t)
	r.set(map[string]any{"agent": "claude"})
	os.WriteFile(r.budgets, []byte("onfailure.tasks_per_day = 1\n"), 0o600)
	if rep := r.failed(0, "agentbox-proxy.service", 1); rep["queued"] != true {
		t.Fatalf("queue: %v", rep)
	}
	r.advance(23 * time.Hour) // agentboxd was down until now
	task, _ := r.wait(0)["task"].(string)
	if rep := r.start(task, "claude"); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	r.advance(2 * time.Hour) // the row came 25 h ago, and its task started 2 h ago
	if rep := r.failed(0, "agentbox-proxy.service", 2); rep["queued"] != false {
		t.Fatalf("its task still runs: %v", rep)
	}
	r.s.tasks.stop(task, "completed")
	if rep := r.failed(0, "agentbox-keys.service", 1); rep["queued"] != false {
		t.Fatalf("the late start is the day's 1: %v", rep)
	}
	r.advance(22*time.Hour + time.Minute) // a day and a minute after the start
	if rep := r.failed(0, "agentbox-keys.service", 2); rep["queued"] != true || r.count(`SELECT count(*) FROM onfailure_queue`) != 1 {
		t.Fatalf("a day after the start: %v, rows %d", rep, r.count(`SELECT count(*) FROM onfailure_queue`))
	}
	r.advance(24*time.Hour + time.Minute) // agentboxd was down for the keys row's whole day
	if c := r.wait(0); c["none"] != true || r.count(`SELECT count(*) FROM onfailure_queue`) != 0 {
		t.Fatalf("a failure over a day old: %v, rows %d", c, r.count(`SELECT count(*) FROM onfailure_queue`))
	}
	os.WriteFile(r.budgets, []byte("onfailure.tasks_per_day = 2\n"), 0o600)
	r.failed(0, "agentbox-proxy.service", 3)
	r.advance(24*time.Hour - 30*time.Second)
	task, _ = r.wait(0)["task"].(string)
	r.advance(time.Minute) // the claim is a minute old, its row a day and 30 s
	if rep := r.failed(0, "agentbox-git.service", 1); rep["queued"] != true {
		t.Fatalf("another unit: %v", rep)
	}
	if rep := r.start(task, "claude"); rep["ok"] != true || r.count(`SELECT count(*) FROM onfailure_queue WHERE task=? AND started_at IS NOT NULL`, task) != 1 {
		t.Fatalf("a fresh claim past its row's day: %v, its row went before its start", rep)
	}
}

// #755: task.start of a claimed task id starts only while its claim holds: its agent, fresh and unstarted, the triage
// agent unchanged and the caps' room; otherwise no task, no_claim or onfailure_cap, and the claim turns stale. A
// daemon start with no claim is a daemon task as before.
func TestTriageStart(t *testing.T) {
	r := newOnfRig(t)
	r.set(map[string]any{"agent": "claude"})
	claim := func(unit string, n int64) string {
		t.Helper()
		if rep := r.failed(0, unit, n); rep["queued"] != true {
			t.Fatalf("%s: %v", unit, rep)
		}
		c := r.wait(0)
		if c["unit"] != unit {
			t.Fatalf("claim: %v", c)
		}
		return c["task"].(string)
	}
	testApp(t, r.s.db, "codex", "web")
	r.set(map[string]any{"agent": "codex"})
	if rep := r.start(claim("agentbox-health.timer", 1), "claude"); rep["reason"] != "no_claim" {
		t.Fatalf("the claim is codex's: %v", rep)
	}
	r.set(map[string]any{"agent": "claude"})
	task := claim("agentbox-proxy.service", 1)
	r.advance(claimTTL + time.Second)
	if rep := r.start(task, "claude"); rep["reason"] != "no_claim" || r.launches.Load() != 0 {
		t.Fatalf("a stale claim: %v", rep)
	}
	if rep := r.failed(0, "agentbox-proxy.service", 2); rep["queued"] != true {
		t.Fatalf("a stale claim holds no room: %v", rep)
	}
	task = r.wait(0)["task"].(string)
	os.WriteFile(r.budgets, []byte("onfailure.tasks_per_day = 0\n"), 0o600)
	if rep := r.start(task, "claude"); rep["reason"] != "onfailure_cap" || !slices.Contains(ops.StartRefusals, "onfailure_cap") {
		t.Fatalf("a cap lowered since the claim: %v", rep)
	}
	if r.count(`SELECT count(*) FROM onfailure_queue WHERE task=? AND claimed_at=0`, task) != 1 {
		t.Fatal("the refused claim is not stale")
	}
	os.Remove(r.budgets)
	task = claim("agentbox-keys.service", 1)
	r.set(map[string]any{"agent": "codex"})
	if rep := r.start(task, "claude"); rep["reason"] != "no_claim" {
		t.Fatalf("triage reassigned since the claim: %v", rep)
	}
	r.set(map[string]any{"agent": "claude"})
	task = claim("agentbox-git.service", 1)
	if rep := r.start(task, "claude"); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	if rep := r.start(task, "claude"); rep["ok"] != false {
		t.Fatalf("a claim starts once: %v", rep)
	}
	if rep := r.start(ids.New(ids.Task), "claude"); rep["ok"] != true || rep["tainted"] != true {
		t.Fatalf("a daemon start with no claim: %v", rep)
	}
}

// #755 TestAppClaim: an app's failure is queued as app:<app>, keyed by its M and its owner's N, only for the triage
// agent's own app. Between the failure and its claim, a reassigned triage agent, and a removed and re-added agent,
// leave no row to claim; a row the owner check fails at the claim goes too. No task starts.
func TestAppClaim(t *testing.T) {
	r := newOnfRig(t)
	web := testApp(t, r.s.db, "codex", "web")
	a, _ := accounts.Lookup(r.s.db, "claude")
	st := onfailure.Struct{Unit: "ignored", Result: "exit-code", ExitCode: 3}
	var claudeA int64
	r.s.db.QueryRow(`SELECT m FROM apps WHERE owner='claude' AND name='a'`).Scan(&claudeA)
	if q, err := r.s.queueApp(claudeA, st); err != nil || q {
		t.Fatalf("no triage agent: %v %v", q, err)
	}
	r.set(map[string]any{"agent": "claude"})
	if q, err := r.s.queueApp(int64(web.M), st); err != nil || q {
		t.Fatalf("codex's app, claude triages: %v %v", q, err)
	}
	if q, err := r.s.queueApp(claudeA, st); err != nil || !q {
		t.Fatalf("claude's app: %v %v", q, err)
	}
	var unit string
	var m, owner int64
	r.s.db.QueryRow(`SELECT unit, m, owner_n FROM onfailure_queue`).Scan(&unit, &m, &owner)
	if unit != "app:a" || m != claudeA || owner != int64(a.N) {
		t.Fatalf("row %s M %d owner %d", unit, m, owner)
	}
	// reassigned between the failure and its claim
	r.set(map[string]any{"agent": "codex"})
	r.set(map[string]any{"agent": "claude"})
	if c := r.wait(0); c["none"] != true {
		t.Fatalf("reassigned: %v", c)
	}
	// removed and added again between the failure and its claim
	r.s.queueApp(claudeA, st)
	if _, err := accounts.Retire(r.s.db, "claude", time.Now(), retireRows("claude")); err != nil {
		t.Fatal(err)
	}
	if rep := r.s.onfailureStatus(); rep["agent"] != "none" || r.count(`SELECT count(*) FROM onfailure_queue`) != 0 || r.count(`SELECT count(*) FROM onfailure`) != 0 {
		t.Fatalf("agent.remove left %v, %d rows and %d settings", rep, r.count(`SELECT count(*) FROM onfailure_queue`), r.count(`SELECT count(*) FROM onfailure`))
	}
	b, err := accounts.Add(r.s.db, "claude", 0, time.Now())
	if err != nil || b.N == a.N {
		t.Fatalf("re-added: %+v %v", b, err)
	}
	r.set(map[string]any{"agent": "claude"})
	// a row of the old claude's app that the removal missed: the claim's owner check drops it
	r.s.db.Exec(`INSERT INTO onfailure_queue(unit, struct, m, owner_n, queued_at) VALUES('app:a', '{}', ?, ?, ?)`, claudeA, a.N, r.now.Load())
	if c := r.wait(0); c["none"] != true || r.count(`SELECT count(*) FROM onfailure_queue`) != 0 {
		t.Fatalf("an old N's app: %v", c)
	}
	// claimed, then reassigned and back before the start: the claim is stale
	nb := testApp(t, r.s.db, "claude", "b")
	r.s.queueApp(int64(nb.M), st)
	c := r.wait(0)
	if c["unit"] != "app:b" {
		t.Fatalf("claude's new app: %v", c)
	}
	r.set(map[string]any{"agent": "codex"})
	r.set(map[string]any{"agent": "claude"})
	if rep := r.start(c["task"].(string), "claude"); rep["reason"] != "no_claim" || r.launches.Load() != 0 {
		t.Fatalf("reassigned after the claim: %v", rep)
	}
	if q, _ := r.s.queueApp(int64(web.M), st); q {
		t.Fatal("codex's app queued for claude")
	}
}

// #755: onfailure.set names an active agent, with cli claude unless named, audited as an INTENT and a RESULT; no
// agent is off, which drops every row no task started. cli needs an agent, and is claude or codex. auditd down
// changes nothing. The status reply has the onfailure section.
func TestOnfailureSet(t *testing.T) {
	r := newOnfRig(t)
	if s := r.s.admin(request{Op: "status"}, peer{})["onfailure"]; s.(map[string]any)["agent"] != "none" {
		t.Fatalf("status: %v", s)
	}
	for _, args := range []map[string]any{{"agent": "nobody"}, {"cli": "codex"}, {"agent": "claude", "cli": "sh"}, {"agent": "Claude"}, {"agent": "claude", "x": 1}} {
		if rep := r.set(args); rep["ok"] != false {
			t.Errorf("%v: %v", args, rep)
		}
	}
	before := r.chain()
	if rep := r.set(map[string]any{"agent": "claude", "cli": "codex"}); rep["ok"] != true || rep["cli"] != "codex" {
		t.Fatalf("set: %v", rep)
	}
	recs := strings.TrimPrefix(r.chain(), before)
	if !strings.Contains(recs, `"type":"INTENT"`) || !strings.Contains(recs, `"name":"onfailure.set"`) || !strings.Contains(recs, `"status":"executed"`) {
		t.Fatalf("records: %s", recs)
	}
	if s := r.s.admin(request{Op: "status"}, peer{})["onfailure"].(map[string]any); s["agent"] != "claude" || s["cli"] != "codex" {
		t.Fatalf("status: %v", s)
	}
	r.failed(0, "agentbox-proxy.service", 1)
	saved := r.s.audit
	r.s.audit = func(map[string]any) error { return errors.New("auditd down") }
	if rep := r.set(map[string]any{}); rep["ok"] != false || r.s.onfailureStatus()["agent"] != "claude" {
		t.Fatalf("auditd down: %v", rep)
	}
	r.s.audit = saved
	if rep := r.set(map[string]any{}); rep["ok"] != true || rep["agent"] != "none" || r.count(`SELECT count(*) FROM onfailure_queue`) != 0 {
		t.Fatalf("off: %v, rows %d", rep, r.count(`SELECT count(*) FROM onfailure_queue`))
	}
}

// #755: onfailure.wait takes waitMs 0 to 50000; with nothing queued it answers none once waitMs passed, and it takes a
// row queued while it waits, or ends at once when rootd stops. No row is taken while a nightly update waits to
// reboot the box, or on a kernel that runs no agent.
func TestOnfailureWait(t *testing.T) {
	r := newOnfRig(t)
	for _, ms := range []int64{-1, maxTriageWait + 1} {
		if rep := r.wait(ms); rep["reason"] != "bad_request" {
			t.Errorf("waitMs %d: %v", ms, rep)
		}
	}
	t0 := time.Now()
	if rep := r.wait(100); rep["none"] != true || time.Since(t0) < 100*time.Millisecond {
		t.Fatalf("none: %v after %v", rep, time.Since(t0))
	}
	r.set(map[string]any{"agent": "claude"})
	got := make(chan reply)
	go func() { got <- r.wait(10000) }()
	time.Sleep(50 * time.Millisecond)
	r.failed(0, "agentbox-proxy.service", 1)
	select {
	case rep := <-got:
		if rep["unit"] != "agentbox-proxy.service" {
			t.Fatalf("claim: %v", rep)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a row queued during the wait was not taken")
	}
	// while a nightly update waits to reboot the box, or on a kernel that runs no agent, task.start refuses, so the row waits too (#744, #116)
	r.s.rebooting.Store(true)
	r.failed(0, "agentbox-keys.service", 1)
	if rep := r.wait(0); rep["none"] != true {
		t.Fatalf("a claim before the nightly's reboot: %v", rep)
	}
	r.s.rebooting.Store(false)
	r.s.tasks.kernel = func() string { return "the kernel is old" }
	if rep := r.wait(0); rep["none"] != true {
		t.Fatalf("a claim on an old kernel: %v", rep)
	}
	r.s.tasks.kernel = nil
	if rep := r.wait(0); rep["unit"] != "agentbox-keys.service" {
		t.Fatalf("after both: %v", rep)
	}
	r.s.stopping.Store(true)
	t0 = time.Now()
	if rep := r.wait(10000); rep["none"] != true || time.Since(t0) > 5*time.Second {
		t.Fatalf("stopping: %v after %v", rep, time.Since(t0))
	}
}
