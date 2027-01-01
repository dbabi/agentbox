package rootd

import (
	"bufio"
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/task"
)

// #197: a task.stop that lands while task.start is launching waits for the launch, then kills and revokes what it
// started, so a stopped task never runs on after its stop.
func TestTaskStopDuringLaunch(t *testing.T) {
	r := newRig(t)
	entered, release := make(chan struct{}), make(chan struct{})
	r.t.cfg.Launch = func(a []string) error {
		close(entered)
		<-release
		r.call("launched")
		return nil
	}
	id := ids.New(ids.Task)
	started := make(chan reply)
	go func() { started <- r.t.start(id, "claude", "daemon") }()
	<-entered
	stopped := make(chan reply)
	go func() { stopped <- r.t.stop(id, "canceled") }()
	select {
	case rep := <-stopped:
		t.Fatalf("task.stop returned during the launch: %v", rep)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if rep := <-started; rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	if rep := <-stopped; rep["ok"] != true || rep["stopped"] != true {
		t.Fatalf("stop: %v", rep)
	}
	i, j := slices.Index(r.calls, "launched"), slices.Index(r.calls, "podman rm")
	if i < 0 || j < i || !slices.Contains(r.calls[i:], "gate revoke") {
		t.Fatalf("the stop did not come after the launch: %v", r.calls)
	}
	var reason string
	r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, id).Scan(&reason)
	if reason != "canceled" {
		t.Fatalf("end_reason %q", reason)
	}
}

// #222 R53: a task id that already used up one request is refused for a second one, and agentboxd's JSON null reply
// to dispatch is an error, not a rootd crash.
func TestTaskStartUntrustedInput(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	req1, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	req2, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if rep := r.t.start(id, "claude", "admin:"+req1); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	if rep := r.t.start(id, "claude", "admin:"+req2); rep["ok"] != false || rep["reason"] != "no_unused_request" {
		t.Fatalf("the same task id on a second request: %v", rep)
	}
	r.t.cfg.Svc = func(string, map[string]any) (map[string]any, error) { return nil, nil }
	s := &server{db: r.db, tasks: r.t}
	if rep := s.taskAdmin(request{Op: "task.new", Agent: "claude"}, peer{}); rep["ok"] != false || rep["error"] != "agentboxd: no reply object" {
		t.Fatalf("null dispatch reply: %v", rep)
	}
}

// #213: for a task new prompt at gate.MaxPrompt, full of '<' and newlines, the dispatch line rootd sends agentboxd
// fits svc-gate.sock's line limit (gate.MaxRequest): svcLine leaves each '<' 1 byte, where json.Marshal makes it 6.
func TestDispatchLineFits(t *testing.T) {
	r := newRig(t)
	var line []byte
	r.t.cfg.Svc = func(_ string, req map[string]any) (map[string]any, error) {
		line = svcLine(req)
		return map[string]any{"ok": true}, nil
	}
	p := strings.Repeat("<<<<<<<<<\n", gate.MaxPrompt/11-1) // 11 bytes each as JSON
	p += strings.Repeat("<", gate.MaxPrompt-gate.PromptLen(p))
	s := &server{db: r.db, tasks: r.t}
	if rep := s.taskAdmin(request{Op: "task.new", Agent: "claude", CLI: "claude", Prompt: p}, peer{}); rep["ok"] != true {
		t.Fatalf("task.new: %v", rep)
	}
	if gate.PromptLen(p) != gate.MaxPrompt || len(line) == 0 || len(line)-1 > gate.MaxRequest || line[len(line)-1] != '\n' || bytes.Contains(line, []byte(`\u003c`)) {
		t.Fatalf("a %d-byte dispatch line for a prompt of %d bytes as JSON", len(line), gate.PromptLen(p))
	}
}

// #222 R54: task.stop writes a leftover task's block and ended_at in one transaction. When it fails, the row stays live
// and task.stop says so.
func TestTaskStopEndAtomic(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	r.t.start(id, "claude", "daemon")
	if _, err := r.db.Exec(`CREATE TEMP TRIGGER no_leftover BEFORE INSERT ON task_leftover BEGIN SELECT RAISE(ABORT, 'disk I/O'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := r.t.end(id, "claude", "canceled", true); err == nil {
		t.Fatal("end without its block succeeded")
	}
	if l := r.t.listLive(false, false)["tasks"].([]liveRow); len(l) != 1 {
		t.Fatalf("the task ended without its block: %+v", l)
	}
	r.db.Exec(`DROP TRIGGER no_leftover`)
	r.db.Exec(`CREATE TEMP TRIGGER no_end BEFORE UPDATE ON task_registry BEGIN SELECT RAISE(ABORT, 'disk I/O'); END`)
	if rep := r.t.stop(id, "canceled"); rep["ok"] != false || rep["reason"] != "registry" {
		t.Fatalf("stop with a failed registry write: %v", rep)
	}
	if _, err := r.t.end(id, "claude", "canceled", true); err == nil {
		t.Fatal("end with a failed registry write succeeded")
	}
	if _, on, _ := attach.Blocked(r.db, "claude"); on {
		t.Fatal("the failed transaction left its block")
	}
	r.db.Exec(`DROP TRIGGER no_end`)
	if rep := r.t.stop(id, "canceled"); rep["ok"] != true || rep["stopped"] != true {
		t.Fatalf("stop again: %v", rep)
	}
}

// #222 R48: every task that left processes blocks its agent, and rescan lifts the block only once all their cgroups
// are empty. A task_not_empty task_block row from an older rootd moves to task_leftover.
func TestTaskLeftovers(t *testing.T) {
	r := newRig(t)
	t1, t2 := ids.New(ids.Task), ids.New(ids.Task)
	cg := map[string]string{}
	for _, id := range []string{t1, t2} { // two live tasks of one agent
		if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	for _, id := range []string{t1, t2} {
		cg[id] = filepath.Join(r.t.cfg.Cgroup, task.CgroupDir(70001, id))
		os.MkdirAll(cg[id], 0o755)
		os.WriteFile(filepath.Join(cg[id], "cgroup.events"), []byte("populated 1\n"), 0o644)
		if n, err := r.t.end(id, "claude", "canceled", true); n != 1 || err != nil {
			t.Fatalf("end %s: %d %v", id, n, err)
		}
	}
	if l, _ := attach.List(r.db); len(l) != 2 || !slices.Contains([]string{t1, t2}, l[0].Session) || !slices.Contains([]string{t1, t2}, l[1].Session) ||
		l[0].Session == l[1].Session || l[1].Reason != attach.TaskNotEmpty {
		t.Fatalf("blocks: %+v", l)
	}
	if err := attach.Begin(r.db, "claude", "ses_1", time.Now()); err != attach.ErrLive {
		t.Fatalf("attach with leftover tasks: %v", err)
	}
	s := &server{db: r.db, tasks: r.t, audit: r.t.audit}
	r.reset()
	if rep := s.rescan("claude", false); rep["blocked"] != true || len(r.recs()) != 0 {
		t.Fatalf("rescan with both populated changes nothing, so it sends no INTENT: %v, records %v", rep, r.recs())
	}
	os.WriteFile(filepath.Join(cg[t1], "cgroup.events"), []byte("populated 0\n"), 0o644)
	// §9: lifting a leftover is an admin effect. auditd down: the INTENT gets no ACK, and the leftover stays.
	r.auditUp = false
	if rep := s.rescan("claude", false); rep["ok"] != false || rep["blocked"] != true {
		t.Fatalf("rescan with auditd down: %v", rep)
	}
	if left, _ := attach.Leftovers(r.db, "claude"); len(left) != 2 {
		t.Fatalf("auditd down lifted a leftover: %v", left)
	}
	r.auditUp = true
	r.reset()
	if rep := s.rescan("claude", false); rep["blocked"] != true {
		t.Fatalf("rescan with %s still populated: %v", t2, rep)
	}
	if recs := r.recs(); len(recs) != 2 || recs[0]["type"] != "INTENT" || recs[0]["name"] != "attach.rescan" || recs[0]["origin"] != "admin" ||
		recs[1]["type"] != "RESULT" || recs[1]["opId"] != recs[0]["opId"] || recs[1]["status"] != "executed" ||
		!slices.Equal(recs[1]["outputs"].(map[string]any)["tasks"].([]string), []string{t1}) {
		t.Fatalf("rescan records %v", recs)
	}
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["reason"] != "agent_blocked" {
		t.Fatalf("start with %s still populated: %v", t2, rep)
	}
	os.RemoveAll(cg[t2])
	if rep := s.rescan("claude", false); rep["blocked"] != false {
		t.Fatalf("rescan with both empty: %v", rep)
	}
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("start after the block lifted: %v", rep)
	}

	// an older rootd's block row
	dbPath := filepath.Join(t.TempDir(), "old.db")
	old, err := OpenDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	old.Exec(`INSERT INTO task_block(agent, session, reason, started_ms) VALUES('claude', ?, 'task_not_empty', 1)`, t1)
	old.Close()
	db, err := OpenDB(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if b, on, _ := attach.Blocked(db, "claude"); !on || b.Reason != attach.TaskNotEmpty || b.Session != t1 {
		t.Fatalf("migrated block: %+v %v", b, on)
	}
	if left, _ := attach.Leftovers(db, "claude"); !slices.Equal(left, []string{t1}) {
		t.Fatalf("leftovers: %v", left)
	}
}

// #222: a cgroup.events rootd can't read counts as populated, never as empty. task.stop blocks the agent and alerts,
// attach rescan keeps that block and says why, and waitEmpty waits for its backstop. A cgroup that is gone is empty.
func TestPopulatedReadError(t *testing.T) {
	if p, err := populated(filepath.Join(t.TempDir(), "gone")); p || err != nil {
		t.Fatalf("a cgroup that is gone: %v %v", p, err)
	}
	saved := stopWait
	defer func() { stopWait = saved }()
	stopWait = 200 * time.Millisecond // cgroup.events stays unreadable: no need to wait 10 s for that
	r := newRig(t)
	alerts := make(chan string, 1)
	r.t.alert = func(_, m string) error { alerts <- m; return nil }
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	cg := filepath.Join(r.t.cfg.Cgroup, task.CgroupDir(70001, id))
	os.MkdirAll(filepath.Join(cg, "cgroup.events"), 0o755) // a read fails (EISDIR), also as root
	if p, err := populated(cg); !p || err == nil {
		t.Fatalf("an unreadable cgroup.events: %v %v", p, err)
	}
	if got := waitEmpty(cg, time.Now()); got != "deadline" {
		t.Fatalf("waitEmpty on an unreadable cgroup.events: %q", got)
	}
	if rep := r.t.stop(id, "canceled"); rep["ok"] != true || rep["empty"] != false {
		t.Fatalf("stop: %v", rep)
	}
	select {
	case m := <-alerts:
		if !strings.Contains(m, "not empty") {
			t.Fatalf("alert %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no alert")
	}
	s := &server{db: r.db, tasks: r.t, audit: r.t.audit}
	if rep := s.rescan("claude", true); rep["ok"] != false || rep["blocked"] != true || !strings.Contains(fmt.Sprint(rep["error"]), "cgroup.events") {
		t.Fatalf("rescan: %v", rep)
	}
	if left, _ := attach.Leftovers(r.db, "claude"); !slices.Equal(left, []string{id}) {
		t.Fatalf("leftovers after the rescan: %v", left)
	}
}

// #222: watchTask times the task on the monotonic clock. A wall clock that steps past the deadline while the task runs
// doesn't make its exit a timeout, and a deadline set by a wall clock hours behind the real one doesn't end the task
// at once (#273: the backstop must not use the wall clock either).
func TestWatchTaskClockStep(t *testing.T) {
	for _, tc := range []struct {
		name       string
		wall, step time.Duration // the wall clock at the start, against the real one, and its step while the task runs
	}{
		{"a step past the deadline", time.Until(time.UnixMilli(1_800_000_000_000)), 3 * time.Hour},
		{"a wall clock 3 h behind", -3 * time.Hour, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			var wall atomic.Int64
			wall.Store(time.Now().Add(tc.wall).UnixMilli())
			r.t.cfg.Now = func() time.Time { return time.UnixMilli(wall.Load()) }
			id := ids.New(ids.Task)
			if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
				t.Fatal(rep)
			}
			cg := filepath.Join(r.t.cfg.Cgroup, task.CgroupDir(70001, id))
			os.MkdirAll(cg, 0o755)
			os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 1\n"), 0o644)
			var dl int64
			r.db.QueryRow(`SELECT deadline FROM task_registry WHERE task=?`, id).Scan(&dl)
			r.t.noWatch = false
			r.t.watchTask(id, 70001, dl)
			wall.Add(tc.step.Milliseconds())
			var why sql.NullString
			time.Sleep(1500 * time.Millisecond) // the task runs on
			if r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, id).Scan(&why); why.Valid {
				t.Fatalf("end_reason %q 1.5 s into a 2 h task", why.String)
			}
			os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 0\n"), 0o644)
			for i := 0; i < 100 && !why.Valid; i++ {
				time.Sleep(50 * time.Millisecond)
				r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, id).Scan(&why)
			}
			if why.String != "failed" {
				t.Fatalf("end_reason %q, want failed: the task exited 2 h before its deadline", why.String)
			}
		})
	}
}

// #136: a task that fails at its deadline ends timeout, whoever tells rootd first: agentboxd, with the exit of a CLI that
// the unit's SIGTERM ended, or the watcher, once the cgroup is empty. One that failed before it, completed or was stopped
// by a person keeps its reason.
func TestStopAtDeadline(t *testing.T) {
	r := newRig(t)
	start := func() string {
		id := ids.New(ids.Task)
		if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
			t.Fatal(rep)
		}
		return id
	}
	why := func(id string) (s sql.NullString) {
		r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, id).Scan(&s)
		return s
	}
	for _, c := range []struct {
		left         time.Duration
		reason, want string
	}{{900 * time.Millisecond, "failed", "timeout"}, {-3 * time.Second, "failed", "timeout"}, {time.Minute, "failed", "failed"},
		{0, "completed", "completed"}, {0, "canceled", "canceled"}} {
		id := start()
		r.t.watch = map[string]time.Time{id: time.Now().Add(c.left)}
		if rep := r.t.stop(id, c.reason); rep["stopped"] != true || why(id).String != c.want {
			t.Errorf("%s, %v before the deadline: %v, end_reason %q, want %q", c.reason, c.left, rep, why(id).String, c.want)
		}
	}
	for left, want := range map[time.Duration]string{900 * time.Millisecond: "timeout", time.Minute: "failed"} {
		id := start()
		r.t.noWatch = false
		r.t.watchTask(id, 70001, r.t.now()+left.Milliseconds()) // its cgroup is gone
		r.t.noWatch = true
		waitFor(t, func() bool { return why(id).Valid })
		if why(id).String != want {
			t.Errorf("the watcher, %v before the deadline: end_reason %q, want %q", left, why(id).String, want)
		}
	}
}

// #222: an admin whose uid names no user is refused, never recorded as root.
func TestTaskAdminUnknownUID(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	for _, op := range []string{"task.new", "task.undo"} {
		if rep := s.taskAdmin(request{Op: op, Agent: "claude", Task: ids.New(ids.Task)}, peer{uid: 3999999999}); rep["ok"] != false ||
			!strings.Contains(fmt.Sprint(rep["error"]), "uid 3999999999 names no user") {
			t.Fatalf("%s: %v", op, rep)
		}
	}
	var n int
	if r.db.QueryRow(`SELECT count(*) FROM task_requests`).Scan(&n); n != 0 {
		t.Fatalf("%d requests recorded", n)
	}
	if rep := s.taskAdmin(request{Op: "task.new", Agent: "claude"}, peer{}); rep["ok"] != true {
		t.Fatalf("uid 0: %v", rep)
	}
	var human string
	if r.db.QueryRow(`SELECT human FROM task_requests`).Scan(&human); human != "root" {
		t.Fatalf("uid 0 recorded as %q", human)
	}
}

// #222 R182: register checks the parent and the delegation again in the transaction that inserts the child, so a
// parent's task.stop, or the delegation's expiry, between provenance and register refuses the child.
func TestRegisterRechecksParent(t *testing.T) {
	r := newRig(t)
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	p := ids.New(ids.Task)
	if rep := r.t.start(p, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("parent: %v", rep)
	}
	child := func() (string, startInfo) {
		c := ids.New(ids.Task)
		r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,?,'[]',?,1)`, c, p, "claude", int64(1_900_000_000_000))
		si, why := r.t.provenance(c, "claude", "parent:"+p, nil)
		if why != "" {
			t.Fatalf("provenance: %s", why)
		}
		return c, si
	}
	c, si := child()
	r.db.Exec(`UPDATE delegations SET expires_at=? WHERE task=?`, r.t.now(), c)
	if why := r.t.register(c, acct, si); why != "no_delegation" {
		t.Fatalf("register after the delegation expired: %q", why)
	}
	c, si = child()
	if _, err := r.t.end(p, "claude", "canceled", false); err != nil { // the parent's task.stop lands here
		t.Fatal(err)
	}
	if why := r.t.register(c, acct, si); why != "parent_ended" {
		t.Fatalf("register after the parent ended: %q", why)
	}
	var n int
	if r.db.QueryRow(`SELECT count(*) FROM task_registry WHERE parent=?`, p).Scan(&n); n != 0 {
		t.Fatalf("%d children registered", n)
	}
}

// #222 R185: a rootd killed in a parent's task.stop between step 5 (the row ends) and step 7 (its children) leaves the
// children live. After the restart, resume stops each live child of an ended parent as parent_stopped, and stop takes
// that child's children with it.
func TestResumeStopsOrphans(t *testing.T) {
	r := newRig(t)
	p, c, g := ids.New(ids.Task), ids.New(ids.Task), ids.New(ids.Task)
	if rep := r.t.start(p, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("parent: %v", rep)
	}
	for _, k := range [][2]string{{c, p}, {g, c}} {
		r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,?,'[]',?,1)`, k[0], k[1], "claude", int64(1_900_000_000_000))
		if rep := r.t.start(k[0], "claude", "parent:"+k[1]); rep["ok"] != true {
			t.Fatalf("child: %v", rep)
		}
	}
	if _, err := r.t.end(p, "claude", "canceled", false); err != nil {
		t.Fatal(err)
	}
	restarted := &tasks{cfg: r.t.cfg, db: r.db, audit: r.t.audit, query: r.t.query, noWatch: true}
	restarted.resume()
	for _, k := range []string{c, g} {
		var why sql.NullString
		for i := 0; i < 100 && !why.Valid; i++ {
			time.Sleep(50 * time.Millisecond)
			r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, k).Scan(&why)
		}
		if why.String != "parent_stopped" {
			t.Fatalf("%s 5 s after resume: end_reason %q, want parent_stopped", k, why.String)
		}
	}
}

// #1031: a stop is ok only once each task below has stopped too. Here the end of the middle one of three fails, or the read of
// what runs below it. Asked again, the stop goes on with what is left and stops no ended task again. So does rootd's next
// start, which tries until nothing is left.
func TestStopBelow(t *testing.T) {
	old := againEvery
	againEvery = 10 * time.Millisecond
	t.Cleanup(func() { againEvery = old })
	exec := func(t *testing.T, r *rig, q string) {
		t.Helper()
		if _, err := r.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name       string
		fail       func(t *testing.T, r *rig, mid string)
		heal       string
		below, why string // what the first answer says, with MID for the middle task, and how the three have ended by then
	}{
		{"the end of the middle one", func(t *testing.T, r *rig, mid string) {
			exec(t, r, `CREATE TRIGGER no BEFORE UPDATE OF ended_at ON task_registry WHEN NEW.task='`+mid+`' BEGIN SELECT RAISE(ABORT, 'no room'); END`)
		}, `DROP TRIGGER no`, "MID: registry", "canceled  parent_stopped"},
		{"the read of what runs below it", func(t *testing.T, r *rig, mid string) {
			r.t.ended = func(id string) {
				if id == mid {
					exec(t, r, `ALTER TABLE task_registry RENAME COLUMN parent TO was`)
				}
			}
		}, `ALTER TABLE task_registry RENAME COLUMN was TO parent`, "all below MID: registry", "canceled parent_stopped "},
	} {
		for _, restart := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, restart %v", c.name, restart), func(t *testing.T) {
				r := newRig(t)
				s := &server{db: r.db, tasks: r.t}
				top := ids.New(ids.Task)
				if rep := r.t.start(top, "claude", "daemon"); rep["ok"] != true {
					t.Fatal(rep)
				}
				mid := r.startBelow(t, top)
				low := r.startBelow(t, mid)
				ends := func() string {
					var out []string
					for _, id := range []string{top, mid, low} {
						var why sql.NullString
						if err := r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, id).Scan(&why); err != nil {
							t.Error(err)
						}
						out = append(out, why.String)
					}
					return strings.Join(out, " ")
				}
				c.fail(t, r, mid)
				stop := func() reply {
					return s.handle(sockGate, peer{}, request{Op: "task.stop", Task: top, Reason: "canceled"})
				}
				rep, below := stop(), []string{strings.ReplaceAll(c.below, "MID", mid)}
				if got, _ := rep["below"].([]string); rep["ok"] != false || rep["reason"] != "child_runs" || rep["stopped"] != true || !slices.Equal(got, below) || ends() != c.why {
					t.Fatalf("the stop: %v, and the tasks ended as %q", rep, ends())
				}
				const done = "canceled parent_stopped parent_stopped"
				if restart {
					(&tasks{cfg: r.t.cfg, db: r.db, audit: r.t.audit, query: r.t.query, noWatch: true}).resume()
					time.Sleep(20 * againEvery) // it has tried, and failed
					if ends() != c.why {
						t.Fatalf("after a restart, with the fault still there, the tasks ended as %q", ends())
					}
					exec(t, r, c.heal)
					for i := 0; i < 500 && ends() != done; i++ {
						time.Sleep(10 * time.Millisecond)
					}
				} else {
					exec(t, r, c.heal)
					r.mu.Lock()
					r.calls = nil
					r.mu.Unlock()
					if rep := stop(); rep["ok"] != true || rep["stopped"] != false || rep["below"] != nil {
						t.Fatalf("the stop again: %v", rep)
					}
					r.mu.Lock()
					n := 0
					for _, c := range r.calls {
						if c == "podman rm" {
							n++
						}
					}
					r.mu.Unlock()
					if n != 1 {
						t.Errorf("the second stop removed %d containers, want the one that was left", n)
					}
				}
				if ends() != done {
					t.Fatalf("the tasks ended as %q, want %q", ends(), done)
				}
			})
		}
	}
}

// startBelow starts a task of the agent below parent.
func (r *rig) startBelow(t *testing.T, parent string) string {
	t.Helper()
	id := ids.New(ids.Task)
	if _, err := r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,'claude','[]',?,1)`, id, parent, int64(1_900_000_000_000)); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.start(id, "claude", "parent:"+parent); rep["ok"] != true {
		t.Fatalf("a task below %s: %v", parent, rep)
	}
	return id
}

// A task whose own row can't end is stopped all the same, and so is what runs below it (#1031).
func TestStopBelowUnended(t *testing.T) {
	r := newRig(t)
	top := ids.New(ids.Task)
	if rep := r.t.start(top, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	kid := r.startBelow(t, top)
	if _, err := r.db.Exec(`CREATE TRIGGER no BEFORE UPDATE OF ended_at ON task_registry WHEN NEW.task='` + top + `' BEGIN SELECT RAISE(ABORT, 'no room'); END`); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.stop(top, "failed"); rep["ok"] != false || rep["reason"] != "registry" || rep["below"] != nil {
		t.Fatalf("the stop: %v", rep)
	}
	var why sql.NullString
	if err := r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, kid).Scan(&why); err != nil || why.String != "parent_stopped" {
		t.Fatalf("the task below ended as %q (%v)", why.String, err)
	}
}

// #1031: a start can get its row in just before the stop of its task ends the delegation. The stop looks again and finds it.
func TestStopMeetsStart(t *testing.T) {
	r := newRig(t)
	top, id := ids.New(ids.Task), ids.New(ids.Task)
	if rep := r.t.start(top, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	if _, err := r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,'claude','[]',?,1)`, id, top, int64(1_900_000_000_000)); err != nil {
		t.Fatal(err)
	}
	if _, err := r.db.Exec(`CREATE TRIGGER start BEFORE UPDATE ON delegations BEGIN
		INSERT INTO task_registry(task, parent, agent, uid, chain, origin, trace, deadline, asks_budget)
			SELECT NEW.task, task, agent, uid, chain, origin, trace, deadline, 0 FROM task_registry WHERE task=NEW.parent; END`); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.stop(id, "canceled"); rep["ok"] != true || rep["stopped"] != true {
		t.Fatalf("the stop of a task that is just starting: %v", rep)
	}
}

// #1031: nobody asks rootd again for a stop of its own, when the task's unit has ended. So it tries again itself.
func TestStopOwnAgain(t *testing.T) {
	old := againEvery
	againEvery = 10 * time.Millisecond
	t.Cleanup(func() { againEvery = old })
	r := newRig(t)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	kid := r.startBelow(t, id)
	if _, err := r.db.Exec(`CREATE TRIGGER no BEFORE UPDATE OF ended_at ON task_registry BEGIN SELECT RAISE(ABORT, 'no room'); END`); err != nil {
		t.Fatal(err)
	}
	r.t.noWatch = false
	r.t.watchTask(id, 70001, r.t.now()+3_600_000) // its unit's cgroup is gone
	live := func() (n int) {
		if err := r.db.QueryRow(`SELECT count(*) FROM task_registry WHERE task IN (?,?) AND ended_at IS NULL`, id, kid).Scan(&n); err != nil {
			t.Error(err)
		}
		return n
	}
	time.Sleep(20 * againEvery)
	if n := live(); n != 2 {
		t.Fatalf("%d of the 2 tasks run on while rootd.db takes no end", n)
	}
	if _, err := r.db.Exec(`DROP TRIGGER no`); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 500 && live() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if n := live(); n != 0 {
		t.Fatalf("%d tasks still run", n)
	}
}

// #222 R184: task.stop's records wait in rootd.db until auditd ACKs them. With auditd down at the stop none is lost: a
// restarted rootd sends them in order once auditd is back, each once. A record auditd refuses for now (disk-full mode)
// stays and doesn't hold back the ones after it; one it refuses for good is dropped.
func TestStopRecordsKept(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	r.t.audit = func(map[string]any) error { return errors.New("auditd down") } // for good: this rootd can still be sending when the next one starts
	r.reset()
	r.t.keepStop(request{Task: id, Probe: "route"}) // agentboxd's task.stop{probe}
	if rep := r.t.stop(id, "failed"); rep["ok"] != true {
		t.Fatalf("stop: %v", rep)
	}
	var nack map[string]string // the code auditd refuses a record with, by its type
	restarted := &tasks{cfg: r.t.cfg, db: r.db, query: r.t.query, noWatch: true, audit: func(m map[string]any) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if c := nack[m["type"].(string)]; c != "" {
			return &auditNACK{code: c, detail: ""}
		}
		r.records = append(r.records, m)
		return nil
	}}
	restarted.resume()
	want := []string{"ALERT", "WITNESS", "WRITER_DEL"}
	for i := 0; i < 100 && len(r.recs()) < len(want); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	recs := r.recs()
	if !slices.Equal(r.types(), want) || recs[0]["reason"] != "TASK_ISOLATION_PROBE" || recs[1]["task"] != id || recs[2]["holder"] != "task:"+id {
		t.Fatalf("records after the restart: %v", recs)
	}
	restarted.resume()
	time.Sleep(200 * time.Millisecond)
	if got := r.types(); len(got) != len(want) {
		t.Fatalf("sent again: %v", got)
	}

	// disk-full mode refuses the ALERT and the WITNESS for now, and a bad record for good; the WRITER_DEL behind them goes
	r.reset()
	r.mu.Lock()
	nack = map[string]string{"ALERT": "DISK_FULL", "WITNESS": "DISK_FULL", "BOGUS": "BAD_RECORD"}
	r.mu.Unlock()
	id = ids.New(ids.Task)
	if rep := restarted.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	restarted.auditLater(map[string]any{"type": "BOGUS"})
	restarted.keepStop(request{Task: id, Probe: "route"})
	restarted.stop(id, "failed")
	queued := func() (n int) { r.db.QueryRow(`SELECT count(*) FROM audit_outbox`).Scan(&n); return }
	for i := 0; i < 100 && (len(r.recs()) < 3 || queued() > 2); i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if got := r.types(); !slices.Equal(got, []string{"WRITER_ADD", "TAINT", "WRITER_DEL"}) || queued() != 2 {
		t.Fatalf("in disk-full mode: sent %v, %d queued", got, queued())
	}
	r.mu.Lock()
	nack = nil // auditd has room again
	r.mu.Unlock()
	restarted.resume()
	for i := 0; i < 100 && queued() > 0; i++ {
		time.Sleep(50 * time.Millisecond)
	}
	if got := r.types(); !slices.Equal(got, []string{"WRITER_ADD", "TAINT", "WRITER_DEL", "ALERT", "WITNESS"}) {
		t.Fatalf("after disk-full mode: %v", got)
	}
}

// #222 R186: task.stop's podman rm backup runs in a unit that systemd stops by itself. RuntimeMaxSec bounds it: a simple
// unit counts as started right after its fork, so TimeoutStartSec never did. TimeoutStopSec=1 sends the SIGKILL 1 s
// after the SIGTERM, not 90 s. Killing the systemd-run client alone would leave the unit running.
func TestRunAsBounded(t *testing.T) {
	bin := t.TempDir()
	out := filepath.Join(bin, "argv")
	if err := os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" >'"+out+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	// the test checks the argv, not the bound: a loaded host can take more than 5 s to start the stub (#423)
	defer func(d time.Duration) { runAsTimeout = d }(runAsTimeout)
	runAsTimeout = time.Minute
	if err := DefaultTaskConfig().RunAs(70001, []string{"HOME=/h"}, "podman", "rm", "task-x"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	want := "--uid=70001 --wait --collect --quiet -p RuntimeMaxSec=4 -p TimeoutStopSec=1 -E HOME=/h podman rm task-x"
	if got := strings.Join(strings.Fields(string(b)), " "); got != want {
		t.Fatalf("systemd-run %s\nwant         %s", got, want)
	}
}

// #950: a dispatch waits longer than the 60 s that agentboxd gives task.start in it (cmd/agentbox, forwardWait) and the
// 10 s that it gives each of its two writes to state.db (internal/gate, storeWait), so agentboxd's answer comes first. So
// does a setup, which starts a task too (#132). A purge of a fact waits up to a minute for its turn there (internal/gate, purgeWait)
// and then writes up to 128 MiB anew (#958). The calls about notes last no longer than what waits for them (#963). Any other call to a
// service has 60 s.
func TestSvcWait(t *testing.T) {
	for _, call := range []string{"dispatch", "setup"} {
		if d := svcWait(map[string]any{"call": call}); d < 85*time.Second {
			t.Errorf("a %s waits %v", call, d)
		}
	}
	if d := svcWait(map[string]any{"call": "memory.purge"}); d < 3*time.Minute {
		t.Errorf("a purge waits %v", d)
	}
	for call := range noteCalls {
		if d := svcWait(map[string]any{"call": call}); d != notesWait {
			t.Errorf("%s waits %v", call, d)
		}
	}
	if d := svcWait(map[string]any{"call": "revoke"}); d != time.Minute {
		t.Errorf("a revoke waits %v", d)
	}
}

// #222 R187: rootd reads at most 1 MiB of a reply line, its newline included, from a service and from auditd. A longer
// one fails the call at once with "reply over 1 MiB": it is never read whole, and the call doesn't wait for its deadline.
// #961: a call has hung up once it returns, however it ended. agentboxd goes by that to leave a late decision about a fact undone.
func TestReplyCap(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "rd") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	old := svcDir
	svcDir = dir
	t.Cleanup(func() { svcDir = old })
	sock := filepath.Join(dir, "svc-x.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var size atomic.Int64 // the next reply line's length, its newline not included
	reports := make(chan bool, 1)
	hungUp := func() bool { // whether the call that has just returned did
		select {
		case hung := <-reports:
			return hung
		case <-time.After(2 * time.Minute): // it never sent a line
			return false
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := bufio.NewReader(c).ReadBytes('\n'); err != nil {
					return
				}
				head, tail := `{"ok":true,"pad":"`, `"}`
				c.Write([]byte(head + strings.Repeat("a", int(size.Load())-len(head)-len(tail)) + tail + "\n"))
				c.SetReadDeadline(time.Now().Add(time.Minute)) // for a caller that never hangs up
				io.Copy(io.Discard, c)                         // the connection stays open: only the cap ends the read
				_, err := c.Write([]byte("late\n"))
				reports <- err != nil
			}()
		}
	}()
	calls := map[string]func() error{
		"svcCallFor": func() error { _, err := svcCallFor("x", map[string]any{"call": "list"}, 10*time.Second); return err },
		"auditSend":  func() error { return auditSend(sock, map[string]any{"type": "WRITER_DEL", "holder": "task:x"}, nil) },
		"auditQuery": func() error { _, err := auditQuery(sock, map[string]any{"type": "taint.get"}); return err },
		"auditCall":  func() error { _, err := auditCall(sock, map[string]any{"type": "op.get"}); return err },
	}
	for name, call := range calls {
		size.Store(1<<20 - 1)
		err := call()
		if hung := hungUp(); err != nil || !hung {
			t.Errorf("%s: a reply line of 1 MiB - 1: %v, hung up: %v", name, err, hung)
		}
		size.Store(1 << 20)
		t0 := time.Now()
		err = call()
		took := time.Since(t0)
		if hung := hungUp(); err == nil || !strings.Contains(err.Error(), "reply over 1 MiB") || took > 2*time.Second || !hung {
			t.Errorf("%s: a reply line of 1 MiB and its newline: %v after %v, hung up: %v", name, err, took, hung)
		}
	}
}

// #222 R184: the audit outbox is bounded, as the alert outbox is, so task.stop{probe} repeated while auditd is down
// can't fill rootd.db. A WRITER_DEL always goes in: it comes once per task, with the end of its row.
func TestAuditOutboxBounded(t *testing.T) {
	r := newRig(t)
	for i := 0; i < auditMax; i++ {
		if err := queueAudit(r.db, map[string]any{"type": "ALERT", "reason": "TASK_ISOLATION_PROBE"}); err != nil {
			t.Fatalf("record %d of %d: %v", i+1, auditMax, err)
		}
	}
	if err := queueAudit(r.db, map[string]any{"type": "ALERT", "reason": "TASK_ISOLATION_PROBE"}); err == nil {
		t.Fatal("a full audit outbox took another ALERT")
	}
	if err := queueAudit(r.db, map[string]any{"type": "WRITER_DEL", "holder": "task:x"}); err != nil {
		t.Fatalf("a full audit outbox refused a WRITER_DEL: %v", err)
	}
}
