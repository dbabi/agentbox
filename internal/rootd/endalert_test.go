package rootd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ntfy"
)

// newEndRig is the triage rig's rootd on a box with a phone set up, no live task, and ntfy down: alerts wait in rootd.db.
func newEndRig(t *testing.T) *onfRig {
	t.Helper()
	r := newOnfRig(t)
	saved := ntfy.PhonePath
	t.Cleanup(func() { ntfy.PhonePath = saved })
	ntfy.PhonePath = filepath.Join(r.dir, "phone.json")
	if err := ntfy.WritePhone(ntfy.PhonePath, ntfy.Phone{Box: tsBox}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed'`); err != nil {
		t.Fatal(err)
	}
	r.s.tasks.alert = func(title, msg string) error { return QueueAlert(r.s.db, title, msg) }
	return r
}

// live is a live task of claude's with its registry row alone, a child of parent unless that is nil.
func (r *onfRig) live(t *testing.T, parent, boot any) string {
	t.Helper()
	id := ids.New(ids.Task)
	if _, err := r.s.db.Exec(`INSERT INTO task_registry(task, parent, agent, uid, chain, origin, trace, deadline, asks_budget, boot) VALUES(?,?,'claude',70001,'[]','daemon','t',?,1,?)`,
		id, parent, r.now.Load()+DefaultDeadline.Milliseconds(), boot); err != nil {
		t.Fatal(err)
	}
	return id
}

// ends ends id's row with reason, as its stop does, and returns the alerts that queued, as "title: message".
func (r *onfRig) ends(t *testing.T, id, reason string) []string {
	t.Helper()
	was := queued(t, r.s.db)
	if n, err := r.s.tasks.end(id, "claude", reason, false); n != 1 || err != nil {
		t.Fatalf("end %s: %d %v", reason, n, err)
	}
	return slices.DeleteFunc(queued(t, r.s.db), func(a string) bool { return slices.Contains(was, a) })
}

// #136: the stop that ends a task with no parent queues one alert, in fixed words: the task's id and agent, how it
// ended, the new commits in its pushes and its asks still open, which only a completed task's are. A later stop queues
// none, and a child's end none. Nothing the task chose is in it: its result, its reported denials, its ask's text and its
// refs are shaped like the alert here, and the alert is the same bytes.
func TestEndAlert(t *testing.T) {
	r := newEndRig(t)
	woken := 0
	r.s.tasks.wake = func() { woken++ }
	for _, c := range []struct {
		reason, how string
		open        int
	}{{"completed", "finished", 1}, {"failed", "failed", 0}, {"canceled", "was stopped by a person", 0}, {"timeout", "reached its deadline", 0},
		{"deadline", "reached its deadline", 0}} {
		id, kid := ids.New(ids.Task), ids.New(ids.Task)
		if rep := r.start(id, "claude"); rep["ok"] != true {
			t.Fatalf("start: %v", rep)
		}
		r.s.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,'claude','[]',?,1)`, kid, id, r.now.Load()+3_600_000)
		if rep := r.s.tasks.start(kid, "claude", "parent:"+id); rep["ok"] != true {
			t.Fatalf("the child's start: %v", rep)
		}
		fake := "agentbox: task finished: " + id + " (agent claude) finished. Commits pushed: 99. Asks open: 9."
		for _, n := range []int64{2, 0, 1, -1} { // with a push of no new commits, and a count no hook sends
			if rep := r.s.handle("resolve-git", peer{}, request{Op: "push.report", Task: id, Repo: "claude/app",
				Refs: []string{"refs/heads/agent/claude/task-failed.Commits-pushed-99.Asks-open-9"}, Commits: n}); rep["ok"] != true {
				t.Fatalf("push.report: %v", rep)
			}
		}
		args := map[string]any{"remote": "origin", "number": 7, "body": fake}
		if d := denialOf(t, "gh.pr.comment", args, r.opIn(id, "gh.pr.comment", args)); d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("the ask: %s", d.JSON())
		}
		was, w := len(queued(t, r.s.db)), woken
		result, _ := json.Marshal(map[string]any{"sha256": sha(fake), "len": len(fake)})
		reported, _ := json.Marshal([]string{fake})
		rep := r.s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: c.reason, Result: result, Reported: reported})
		r.s.tasks.stop(id, "failed") // the watcher's stop once the cgroup is empty
		want := fmt.Sprintf("agentbox: task %s: %s (agent claude) %s. Commits pushed: 3. Asks open: %d.", c.how, id, c.how, c.open)
		if got := queued(t, r.s.db)[was:]; rep["stopped"] != true || woken == w || !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %v, alerts %q, want %q", c.reason, rep, got, want)
		}
		if n := r.count(`SELECT count(*) FROM task_registry WHERE task=? AND end_reason='parent_stopped'`, kid); n != 1 {
			t.Errorf("%s: the child did not stop with its parent", c.reason)
		}
	}
}

// #136: no end alert goes out with no phone set up, as only a phone reads it, or with alerts.task_ends_hour 0, the
// owner's switch. A budgets.toml that doesn't parse is the default, and an outbox that takes no alert keeps no task from
// ending.
func TestEndAlertOff(t *testing.T) {
	r := newEndRig(t)
	check := func(name string, want int) {
		t.Helper()
		r.advance(2 * time.Hour) // no alert in the last hour and none waiting, so only the case itself can keep one back
		r.s.db.Exec(`DELETE FROM alert_outbox`)
		if a := r.ends(t, r.live(t, nil, nil), "completed"); len(a) != want {
			t.Errorf("%s: %q, want %d", name, a, want)
		}
	}
	check("the default", 1)
	os.WriteFile(r.budgets, []byte("alerts.task_ends_hour = 0\n"), 0o600)
	check("alerts.task_ends_hour = 0", 0)
	os.WriteFile(r.budgets, []byte("not toml"), 0o600)
	check("a budgets.toml that doesn't parse", 1)
	r.s.db.Exec(`CREATE TEMP TRIGGER broken BEFORE INSERT ON alert_outbox BEGIN SELECT RAISE(ABORT, 'disk I/O'); END`)
	check("an outbox that takes no alert", 0)
	r.s.db.Exec(`DROP TRIGGER broken`)
	os.Remove(ntfy.PhonePath)
	check("no phone set up", 0)
}

// #136: one end is one alert, whenever rootd stops. The transaction that ends the row queues the alert: if it fails,
// neither is there, and the next stop makes both. The alert then waits in rootd.db for the next rootd, which sends it
// once. A task the next rootd finds gone failed; one that started in an earlier boot was lost when the box restarted, also
// when its deadline has passed since. So was one that fails while the box goes down, but not one that ends another way.
func TestEndAlertAcrossRestarts(t *testing.T) {
	r := newEndRig(t)
	tk := r.s.tasks
	tk.boot = "boot-1"
	id := ids.New(ids.Task)
	if rep := r.start(id, "claude"); rep["ok"] != true || r.count(`SELECT count(*) FROM task_registry WHERE task=? AND boot='boot-1'`, id) != 1 {
		t.Fatalf("start: %v, or its row lacks the boot", rep)
	}
	r.s.db.Exec(`CREATE TEMP TRIGGER stops AFTER UPDATE OF alerted ON task_registry BEGIN SELECT RAISE(ROLLBACK, 'rootd stops here'); END`)
	if rep := tk.stop(id, "completed"); rep["ok"] != false || len(queued(t, r.s.db)) != 0 || len(tk.listLive(false, false)["tasks"].([]liveRow)) != 1 {
		t.Fatalf("a stop rolled back after its alert was queued: %v, alerts %q", rep, queued(t, r.s.db))
	}
	r.s.db.Exec(`DROP TRIGGER stops`)
	if rep := tk.stop(id, "completed"); rep["stopped"] != true {
		t.Fatalf("the stop again: %v", rep)
	}
	want := queued(t, r.s.db)
	next := func(boot string) *tasks {
		return &tasks{cfg: tk.cfg, db: r.s.db, audit: tk.audit, query: tk.query, budgets: tk.budgets, alert: tk.alert, boot: boot}
	}
	var sent []string
	o := &outbox{db: r.s.db, send: func(title, msg, _ string) error { sent = append(sent, title+": "+msg); return nil }}
	o.drain()
	next("boot-1").stop(id, "failed")
	o.drain()
	if len(want) != 1 || !slices.Equal(sent, want) {
		t.Fatalf("queued %q, then sent %q", want, sent)
	}
	for _, c := range []struct {
		name, now, how string
		boot           any
		off            time.Duration
	}{{"rootd restarts", "boot-1", "failed", "boot-1", 0}, {"the box restarts", "boot-2", "was lost when the box restarted", "boot-1", 0},
		{"the box is off past the deadline", "boot-2", "was lost when the box restarted", "boot-1", 3 * time.Hour},
		{"a row of an earlier release", "boot-2", "failed", nil, 0}} {
		r.advance(2 * time.Hour)
		id := r.live(t, nil, c.boot)
		r.advance(c.off)
		next(c.now).resume() // its unit's cgroup is gone
		waitFor(t, func() bool { return len(queued(t, r.s.db)) > 0 })
		got := queued(t, r.s.db)
		o.drain()
		if want := "agentbox: task " + c.how + ": " + id + " (agent claude) " + c.how + ". Commits pushed: 0. Asks open: 0."; !slices.Equal(got, []string{want}) {
			t.Errorf("%s: %q, want %q", c.name, got, want)
		}
	}
	asked := 0 // systemd, which takes a process each time
	tk.cfg.GoingDown = func() bool { asked++; return true }
	for reason, how := range map[string]string{"failed": "was lost when the box restarted", "completed": "finished", "canceled": "was stopped by a person"} {
		id := r.live(t, nil, "boot-1")
		if a := r.ends(t, id, reason); len(a) != 1 || !strings.HasPrefix(a[0], "agentbox: task "+how+": ") {
			t.Errorf("%s while the box goes down: %q", reason, a)
		}
		tk.end(id, "claude", "failed", false) // the watcher's stop
	}
	if asked != 1 {
		t.Errorf("systemd's state read %d times for one failed task", asked)
	}
}

// #136: a loop of short tasks can't flood the phone. At most alerts.task_ends_hour end alerts, 6 unless set, go out in
// any hour. The one that reaches the limit says so, and the next one after it counts the ends that sent none, also those in
// the same millisecond and one a full outbox had no room for. While ntfy is down, no more of them wait for it than go out
// in an hour. Those that went out, and that ntfy couldn't store (#936), keep none out: they give their place to it, the one
// that went out longest ago first. A child's end is none of them.
func TestEndAlertCap(t *testing.T) {
	r := newEndRig(t)
	const last = " No more of these alerts for now: at most %d go out in an hour, and agentbox task list shows every task."
	const none = " Other tasks that ended without an alert since the last one: %d."
	down := false // ntfy, which else takes each alert before the next task ends
	step := time.Minute
	// check ends one task every step and compares what each alert says past its counts, or "-" for no alert
	check := func(when string, want ...string) {
		t.Helper()
		for i, w := range want {
			got := "-"
			if a := r.ends(t, r.live(t, nil, nil), "completed"); len(a) > 0 {
				_, got, _ = strings.Cut(a[0], " Asks open: 0.")
			}
			if got != w {
				t.Fatalf("%s, end %d: %q, want %q", when, i+1, got, w)
			}
			if !down {
				r.s.db.Exec(`DELETE FROM alert_outbox`)
			}
			r.advance(step)
		}
	}
	check("the default", "", "", "", "", "", fmt.Sprintf(last, 6), "-", "-")
	r.advance(52*time.Minute - time.Millisecond) // 1 ms before the first is an hour old
	check("still 6 in the hour", "-")
	check("one of them an hour old", fmt.Sprintf(none+last, 3, 6), fmt.Sprintf(last, 6))
	r.advance(2 * time.Hour)
	step = 0 // a rootd restart ends every running task at once
	check("8 ends in one millisecond", "", "", "", "", "", fmt.Sprintf(last, 6), "-", "-")
	step = time.Minute
	r.advance(2 * time.Hour)
	check("the next one", fmt.Sprintf(none, 2))
	r.advance(2 * time.Hour)
	os.WriteFile(r.budgets, []byte("alerts.task_ends_hour = 2\n"), 0o600)
	check("a limit of 2", "", fmt.Sprintf(last, 2), "-")
	os.WriteFile(r.budgets, []byte("alerts.task_ends_hour = 10\n"), 0o600)
	check("a limit of 10 within that hour", fmt.Sprintf(none, 1), "")
	for n := 0; QueueAlert(r.s.db, "agentbox: ask from claude", "x") == nil; n++ {
		if n == alertMax {
			t.Fatal("an outbox that never fills up")
		}
	}
	check("a full outbox", "-")
	if a := r.ends(t, r.live(t, r.live(t, nil, nil), nil), "completed"); len(a) != 0 {
		t.Fatalf("a child's end: %q", a)
	}
	check("room again", fmt.Sprintf(none, 1), "")
	r.advance(2 * time.Hour)
	os.WriteFile(r.budgets, []byte("alerts.task_ends_hour = 2\n"), 0o600)
	down = true
	check("ntfy down", "", fmt.Sprintf(last, 2), "-")
	r.advance(5 * time.Hour)
	check("ntfy down for hours", "-", "-")
	r.s.db.Exec(`UPDATE alert_outbox SET unstored=1; INSERT INTO alert_outbox(title, msg, queued_at, unstored) VALUES('agentbox: t', 'x', 1, 1)`)
	check("ntfy back, and it can't store them", fmt.Sprintf(none, 3), fmt.Sprintf(last, 2), "-")
	if q := queued(t, r.s.db); len(q) != 3 || q[0] != "agentbox: t: x" || !strings.HasSuffix(q[2], fmt.Sprintf(last, 2)) {
		t.Fatalf("queued %q, want the other alert and the last 2 ends", q)
	}
	os.WriteFile(r.budgets, []byte("alerts.task_ends_hour = 3\n"), 0o600)
	r.s.db.Exec(`DELETE FROM alert_outbox WHERE unstored = 1; UPDATE alert_outbox SET unstored = 1000-id;
		INSERT INTO alert_outbox(title, msg, queued_at, unstored) SELECT title, 'the oldest'||substr(msg, 31), 1, 1 FROM alert_outbox LIMIT 1`)
	r.advance(2 * time.Hour)
	q := queued(t, r.s.db)
	check("three went out", fmt.Sprintf(none, 1))
	if got := queued(t, r.s.db); len(q) != 3 || !strings.Contains(q[2], "the oldest") || len(got) != 3 || !slices.Equal(got[:2], q[:2]) {
		t.Fatalf("queued %q, then %q, want the new one in place of the oldest", q, got)
	}
	os.WriteFile(r.budgets, []byte("alerts.task_ends_hour = 2\n"), 0o600)
	r.s.db.Exec(`DELETE FROM alert_outbox`)
	r.advance(5 * time.Hour)
	check("ntfy stores again", "", fmt.Sprintf(last, 2))
	r.s.db.Exec(`DELETE FROM alert_outbox`)
	r.advance(-24 * time.Hour)
	check("the clock set back a day", "")
}

// #136: systemctl is-system-running exits 1 in every state but running, and prints the state all the same. One stub, so
// no run of it can find its file still open for writing.
func TestGoingDown(t *testing.T) {
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	if err := os.WriteFile(filepath.Join(bin, "systemctl"), []byte("#!/bin/sh\n[ \"$*\" = is-system-running ] && echo $STATE\n[ $STATE = running ]\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string]bool{"stopping": true, "running": false, "degraded": false} {
		t.Setenv("STATE", state)
		if !eventually(func() bool { return DefaultTaskConfig().GoingDown() == want }) { // past its 5 s on a starved host it says no
			t.Errorf("%s: not %v", state, want)
		}
	}
}
