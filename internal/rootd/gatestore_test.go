package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/taskrun"
)

// What agentboxd's row of a task gets from rootd (#950): the user who asked for it, its deadline, at its start and again
// for an agentboxd that restarted, and why it ended. No other service gets one of these fields at a register or a revoke:
// agentbox-git and agentbox-keys refuse a request with a field they don't know.
func TestGateFields(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	sent := map[string]map[string]any{} // "<svc> <call>": the last such request
	r.t.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		var m map[string]any
		json.Unmarshal([]byte(jsonOf(req)), &m)
		sent[svc+" "+fmt.Sprint(req["call"])] = m
		return map[string]any{"ok": true}, nil
	}
	fields := func(k string) string { return strings.Join(slices.Sorted(maps.Keys(sent[k])), " ") }
	if rep := s.taskAdmin(request{Op: "task.new", Agent: "claude", CLI: "claude", Prompt: "do it"}, peer{}); rep["ok"] != true || sent["gate dispatch"]["human"] != "root" {
		t.Fatalf("task.new of uid 0: %v, dispatch %v", rep, sent["gate dispatch"])
	}
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "admin:"+sent["gate dispatch"]["request"].(string)); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	var dl int64
	if err := r.db.QueryRow(`SELECT deadline FROM task_registry WHERE task=?`, id).Scan(&dl); err != nil || dl == 0 {
		t.Fatalf("the registry's deadline: %d %v", dl, err)
	}
	if got := sent["gate register"]["deadline"]; got != float64(dl) {
		t.Errorf("the gate's register has the deadline %v, want %d", got, dl)
	}
	ses := ids.New(ids.Session)
	r.t.sessions.Store(ses, liveRow{Task: ses, Agent: "claude"})
	var list struct{ Tasks []map[string]any }
	json.Unmarshal(s.line("resolve-keys", []byte(`{"op":"task.list_live"}`)), &list)
	if len(list.Tasks) != 2 || list.Tasks[0]["task"] != id || list.Tasks[0]["deadline"] != float64(dl) || list.Tasks[1]["task"] != ses || list.Tasks[1]["deadline"] != nil {
		t.Errorf("task.list_live: %v, want the task's deadline %d, and none for the attach session", list.Tasks, dl)
	}
	r.t.stop(id, "completed")
	for svc, want := range map[string][2]string{
		"gate": {"agent call canary chain deadline skills task trace", "call reason task"}, "keys": {"agent call canary chain task trace", "call task"},
		"git": {"agent call canary chain task", "call task"}, "proxy": {"agent call chain task", "call task"}} {
		if reg, rev := fields(svc+" register"), fields(svc+" revoke"); reg != want[0] || rev != want[1] {
			t.Errorf("%s: register has %q, revoke %q; want %q", svc, reg, rev, want)
		}
	}
	for reason := range endReasons {
		for _, due := range []bool{false, true} {
			id, want := ids.New(ids.Task), reason
			if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
				t.Fatalf("start: %v", rep)
			}
			if due { // a task that fails at its deadline ends timeout (#136), and the row has to say the same
				r.t.watch = map[string]time.Time{id: time.Now()}
				if reason == "failed" {
					want = "timeout"
				}
			}
			r.t.stop(id, reason)
			if m := sent["gate revoke"]; m["task"] != id || m["reason"] != want {
				t.Errorf("task.stop %s, at the deadline %v: revoke %v, want the reason %s", reason, due, m, want)
			}
		}
	}
}

// #950: agentboxd sends a task.stop again until rootd answers ok or no_task. So rootd answers neither while it can't keep all
// that the stop says or can't read the task, though it stops the task all the same. The alerts on a failed isolation probe
// and on a CLI below its floor go with the result: once, however often the stop comes. A task that rootd ended by itself still
// gets them, and isn't stopped again.
func TestStopAgain(t *testing.T) {
	r, s := floorRig(t, "0.7.0")
	start := func() string {
		id := ids.New(ids.Task)
		if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
			t.Fatalf("start: %v", rep)
		}
		return id
	}
	stop := func(id string) reply {
		return s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: "failed", Probe: "route", CLIBelowFloor: &taskrun.CLISeen{CLI: "claude", Version: "2.1.316"},
			Result: json.RawMessage(`{"sha256":"` + strings.Repeat("ab", 32) + `","len":5}`), Reported: json.RawMessage(`[]`)})
	}
	count := func(q string, args ...any) (n int) {
		t.Helper()
		if err := r.db.QueryRow(q, args...).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// has checks what rootd has of a task: its result, and of the probe and of the CLI the alerts to auditd and to the phone
	has := func(id string, result, probe, cli, phone int) {
		t.Helper()
		r.t.drainAudit()
		recs := map[any]int{}
		for _, m := range r.recs() {
			if m["task"] == id {
				recs[m["reason"]]++
			}
		}
		got := []int{count(`SELECT count(*) FROM task_registry WHERE task=? AND result_len=5`, id), recs[taskrun.ProbeFailed], recs[taskrun.CLIBelowFloor],
			count(`SELECT count(*) FROM alert_outbox WHERE msg LIKE ? OR msg LIKE ?`, "task "+id+"%TASK_ISOLATION_PROBE%", "claude in the task image%release "+r.t.release+" %")}
		if want := []int{result, probe, cli, phone}; !slices.Equal(got, want) {
			t.Fatalf("results, probe alerts, CLI alerts and phone alerts: %v, want %v", got, want)
		}
	}
	id := start()
	for i, version := range []string{"2.1.316", "9.9.9", "9.9.9"} {
		if rep := stop(id); rep["ok"] != true || rep["stopped"] != (i == 0) {
			t.Fatalf("stop %d: %v", i+1, rep)
		}
		has(id, 1, 1, 1, 2)
		if st := s.cliStatus()["claude"].(map[string]any); st["version"] != version {
			t.Fatalf("stop %d: agentbox status says %v, want %s", i+1, st, version)
		}
		// a newer task finds a newer CLI, which the same stop again must not hide (#122)
		if _, err := r.db.Exec(`UPDATE cli_seen SET version='9.9.9' WHERE cli='claude'`); err != nil {
			t.Fatal(err)
		}
	}
	id, r.t.release = start(), "0.7.1"
	if rep := r.t.stop(id, "timeout"); rep["ok"] != true {
		t.Fatalf("rootd's own stop: %v", rep)
	}
	calls := len(r.calls)
	if rep := stop(id); rep["ok"] != true || len(r.calls) != calls {
		t.Fatalf("the stop of a task that rootd ended: %v, and it called %v", rep, r.calls[calls:])
	}
	has(id, 1, 1, 1, 2)

	for i, write := range []string{`UPDATE OF result_sha256 ON task_registry`, `INSERT ON cli_seen`,
		`INSERT ON audit_outbox WHEN NEW.rec LIKE '%"TASK_ISOLATION_PROBE"%'`, `INSERT ON audit_outbox WHEN NEW.rec LIKE '%"cli_below_floor"%'`,
		`INSERT ON alert_outbox WHEN NEW.msg LIKE '%TASK_ISOLATION_PROBE%'`, `INSERT ON alert_outbox WHEN NEW.title = 'agentbox: agent CLI'`} {
		id, r.t.release = start(), fmt.Sprint("0.8.", i)
		if _, err := r.db.Exec(`UPDATE cli_seen SET version='9.9.9' WHERE cli='claude'; CREATE TRIGGER no BEFORE ` + write + ` BEGIN SELECT RAISE(ABORT, 'no room'); END`); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if rep := stop(id); rep["ok"] != false || rep["reason"] != "registry" {
				t.Fatalf("%s fails: %v", write, rep)
			}
			has(id, 0, 0, 0, 0)
			if st := s.cliStatus()["claude"].(map[string]any); st["version"] != "9.9.9" {
				t.Fatalf("%s fails, and agentbox status says %v", write, st)
			}
		}
		if n := count(`SELECT count(*) FROM task_registry WHERE task=? AND end_reason='failed'`, id); n != 1 {
			t.Fatalf("%s fails, and the task still runs", write)
		}
		if _, err := r.db.Exec(`DROP TRIGGER no`); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if rep := stop(id); rep["ok"] != true {
				t.Fatalf("%s, the same stop again: %v", write, rep)
			}
			has(id, 1, 1, 1, 2)
		}
	}
	// ntfy is down and the phone's outbox is full: that costs the phone alerts alone
	id, r.t.release = start(), "0.9.0"
	if _, err := r.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?) INSERT INTO alert_outbox(title, msg, queued_at) SELECT 'x', 'x', 0 FROM n`, alertMax); err != nil {
		t.Fatal(err)
	}
	if rep := stop(id); rep["ok"] != true {
		t.Fatalf("with a full alert outbox: %v", rep)
	}
	has(id, 1, 1, 1, 0)

	if rep := stop(ids.New(ids.Task)); rep["ok"] != false || rep["reason"] != "no_task" {
		t.Fatalf("no such task: %v", rep)
	}
	r.db.Close()
	if rep := stop(id); rep["ok"] != false || rep["reason"] != "registry" {
		t.Fatalf("with no registry: %v", rep)
	}
}

// #950: agent.remove has agentboxd end the agent's open tasks in its own database, by the rule of the agent's repos
// (gitRetire): it fails, and says so, when agentboxd doesn't, or isn't there. agent.add of the name asks again, and is
// refused, with no new agent, until agentboxd has. An add that repairs an active agent asks nothing.
func TestAgentRetireGate(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	var calls []string
	var refusal string
	var fail error
	s.tasks.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if svc != "gate" {
			return nil, ErrNoSvc
		}
		if req["call"] == "revoke" {
			return map[string]any{"ok": true}, nil // the removal stops the agent's task
		}
		calls = append(calls, fmt.Sprint(req["call"], " ", req["agent"], "#", req["n"]))
		return map[string]any{"ok": refusal == "", "error": refusal}, fail
	}
	for n, down := range []struct {
		refusal string
		err     error
		want    string
	}{{want: ""}, {err: errors.New("connect: connection refused"), want: "connection refused"}, {err: ErrNoSvc, want: ErrNoSvc.Error()}, {refusal: "disk full", want: "disk full"}} {
		n++
		calls, refusal, fail = nil, down.refusal, down.err
		retire := fmt.Sprintf("agent.retire claude#%d", n)
		rep := agentCall(s, "agent.remove", "claude")
		if down.want == "" {
			if rep["ok"] != true || !slices.Equal(calls, []string{retire}) {
				t.Fatalf("remove: %v, calls %q", rep, calls)
			}
		} else {
			says := func(rep reply) bool {
				e := fmt.Sprint(rep["error"])
				return rep["ok"] == false && strings.Contains(e, fmt.Sprintf("did not end the tasks of claude#%d", n)) && strings.Contains(e, down.want)
			}
			if !says(rep) || !slices.Equal(calls, []string{retire}) {
				t.Fatalf("%s: remove: %v, calls %q", down.want, rep, calls)
			}
			if rep := agentCall(s, "agent.add", "claude"); !says(rep) || !slices.Equal(calls, []string{retire, retire}) {
				t.Fatalf("%s: add: %v, calls %q", down.want, rep, calls)
			}
			if _, err := accounts.Lookup(s.db, "claude"); !errors.Is(err, accounts.ErrNotFound) {
				t.Fatalf("%s: a refused add made claude: %v", down.want, err)
			}
		}
		calls, refusal, fail = nil, "", nil
		for range 2 { // the second repairs the active agent
			if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != n+1 || !slices.Equal(calls, []string{retire}) {
				t.Fatalf("%s: add with agentboxd back: %v, calls %q", down.want, rep, calls)
			}
		}
	}
}

// #950: `agentbox task result` gets agentboxd's own words on the task, its text unescaped, or why agentboxd gave none. An
// id that is none reaches no service.
func TestTaskResult(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	id := ids.New(ids.Task)
	var sent []string
	var rep map[string]any
	var fail error
	r.t.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		sent = append(sent, svc+" "+jsonOf(req))
		return rep, fail
	}
	for _, tc := range []struct {
		name, id string
		rep      map[string]any
		err      error
		want     string
	}{
		{"a result", id, map[string]any{"ok": true, "state": "completed", "result": map[string]any{"exit": 0, "output": "<b> & \x1b done\n", "outputLen": 120_000_000}}, nil,
			`{"ok":true,"result":{"exit":0,"output":"<b> & \u001b done\n","outputLen":120000000},"state":"completed"}`},
		{"no row", id, map[string]any{"ok": false, "reason": "no_task"}, nil, `{"ok":false,"reason":"no_task"}`},
		{"agentboxd is down", id, nil, errors.New("connect: connection refused"), `{"error":"agentboxd: connect: connection refused","ok":false}`},
		{"a null reply", id, nil, nil, `{"error":"agentboxd: no reply object","ok":false}`},
		{"no id", "T42", nil, nil, `{"ok":false,"reason":"bad_request"}`},
	} {
		sent, rep, fail = nil, tc.rep, tc.err
		got := string(s.line(sockAdmin, []byte(`{"op":"task.result","id":"`+tc.id+`"}`)))
		if got != tc.want+"\n" {
			t.Errorf("%s: %swant %s", tc.name, got, tc.want)
		}
		want := []string{`gate {"call":"task.result","task":"` + id + `"}`}
		if tc.id != id {
			want = nil
		}
		if !slices.Equal(sent, want) {
			t.Errorf("%s: asked %q, want %q", tc.name, sent, want)
		}
	}
	if got := string(s.line(sockGate, []byte(`{"op":"task.result","id":"`+id+`"}`))); !strings.Contains(got, `"ok":false`) {
		t.Errorf("on agentboxd's own socket: %s", got)
	}
}

// #1143: `agentbox task watch` gets what agentboxd has of the task's lines, or why it gave nothing. Only an admin does.
func TestTaskOutput(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	id := ids.New(ids.Task)
	var sent []string
	var fail error
	r.t.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		sent = append(sent, svc+" "+jsonOf(req))
		return map[string]any{"ok": true, "state": "working", "at": 7, "text": "$ make\n"}, fail
	}
	ask := func(sock, id string) string {
		return strings.TrimSpace(string(s.line(sock, []byte(`{"op":"task.output","id":"`+id+`","from":5}`))))
	}
	if got, want := ask(sockAdmin, id), `{"at":7,"ok":true,"state":"working","text":"$ make\n"}`; got != want {
		t.Errorf("%s, want %s", got, want)
	}
	if want := []string{`gate {"call":"task.output","from":5,"task":"` + id + `"}`}; !slices.Equal(sent, want) {
		t.Errorf("asked %q, want %q", sent, want)
	}
	sent = nil
	if got := ask(sockAdmin, "T42"); got != `{"ok":false,"reason":"bad_request"}` {
		t.Errorf("for no id: %s", got)
	}
	for _, sock := range []string{sockGate, sockApprove} {
		if got := ask(sock, id); !strings.Contains(got, `"ok":false`) || strings.Contains(got, "make") {
			t.Errorf("on %s: %s", sock, got)
		}
	}
	if sent != nil {
		t.Errorf("asked %q", sent)
	}
	fail = errors.New("connect: connection refused")
	if got, want := ask(sockAdmin, id), `{"error":"agentboxd: connect: connection refused","ok":false}`; got != want {
		t.Errorf("with agentboxd down: %s, want %s", got, want)
	}
}

// #950: `agentbox quota check` complains about a store that has lost its own limit, with qgroups that read consistent and
// no fence. It says what repairs the box, and raises no fence for it. While the fence is up it asks nothing more.
func TestQuotaCheckOwned(t *testing.T) {
	r := newRig(t)
	var lost error
	flag, asked := false, 0
	s := &server{db: r.db, tasks: r.t, cfg: newFenceBox(t).config(), audit: func(map[string]any) error { return nil },
		inconsistent: func() (bool, error) { return flag, nil }, qrescan: func() error { return errors.New("no space") },
		qowned: func() error { asked++; return lost }}
	check := func() reply { return s.admin(request{Op: "quota.check"}, peer{}) }
	if rep := check(); rep["ok"] != true || rep["fenced"] != false || asked != 1 {
		t.Fatalf("with its limits: %v, asked %d times", rep, asked)
	}
	lost = errors.New("quota: /var/lib/agentbox/state (0/263) is under 2/0")
	if rep := check(); rep["ok"] != false || rep["fenced"] != false || rep["error"] != lost.Error()+": agentbox reconcile sets it right" || s.fenced.Load() {
		t.Fatalf("with state/ under 2/0: %v, fenced %v", rep, s.fenced.Load())
	}
	flag, asked = true, 0
	if rep := check(); rep["ok"] != false || rep["fenced"] != true || rep["error"] != "no space" || asked != 0 {
		t.Fatalf("while the fence is up: %v, asked %d times", rep, asked)
	}
}
