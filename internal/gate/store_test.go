package gate

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/taskrun"
)

const okReply = `{"ok":true}`

// eventually waits for f, for what agentboxd does after it answered.
func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within 20 s: %s", what)
		}
	}
}

// insert stores a row that is working, of agent claude#1 unless set says otherwise.
func insert(t testing.TB, s *Server, id string, set ...func(*bus.Task)) {
	t.Helper()
	r := bus.Task{ID: id, Executor: "claude#1", OriginatorKind: "human", OriginatorID: "boxadmin", CLI: "claude", Prompt: "p", State: bus.Working}
	for _, f := range set {
		f(&r)
	}
	if err := s.state.Write(context.Background(), func(tx *sql.Tx) error { return bus.Insert(tx, r) }); err != nil {
		t.Fatal(err)
	}
}

// restart is a new Server on the files of s, as a new agentboxd has them. set runs before anything of it does.
func restart(t *testing.T, s *Server, fwd func(map[string]any) ([]byte, error), set ...func(*Server)) *Server {
	t.Helper()
	n := &Server{Dir: s.Dir, Forward: fwd, AgentIDs: s.AgentIDs}
	n.Policy.Store(appendixD())
	useState(t, n)
	n.stopEvery = 5 * time.Millisecond
	for _, f := range set {
		f(n)
	}
	return n
}

func post(params string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"task.result","params":` + params + `}`
}

// rootdLog is what the fake rootd was sent.
type rootdLog struct {
	mu   sync.Mutex
	reqs []map[string]any
}

func (l *rootdLog) add(r map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.reqs = append(l.reqs, r)
}

// stops are the task.stop requests for task.
func (l *rootdLog) stops(task string) (out []map[string]any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, r := range l.reqs {
		if r["op"] == "task.stop" && r["task"] == task {
			out = append(out, r)
		}
	}
	return out
}

// #950: the row is final and has the result before rootd gets task.stop, as another connection to the file sees it. A
// second post changes nothing and gets the first one's answer. A stop that rootd never answered goes out again from a new
// agentboxd, from the row alone, until rootd has it.
func TestResultOrder(t *testing.T) {
	var sent rootdLog
	var other *bus.DB
	var atStop bus.Task
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		sent.add(r)
		if len(sent.stops("T1")) == 1 {
			atStop, _ = bus.Get(other.Read(), "T1")
		}
		return nil, errors.New("i/o timeout")
	}, func(s *Server) {
		s.stopEvery = time.Hour
		s.TaintGet = func(string) ([]byte, error) {
			return []byte(`{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":false}]}}`), nil
		}
	})
	other, err := bus.Open(filepath.Join(s.Dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	d := ops.Deny(ops.EgressNotAllowlisted, "", ops.Slots{Op: "net.allow_domain", By: "proxy", Subject: ops.Subject{Host: "pypi.org", Port: 443}})
	p := `{"exit":0,"output":"a <b> \u0000\u001b","outputLen":70000,"probe":"route","probeMs":3,"denials":[` + string(d.JSON()) + `,{"v":1}]}`
	if r := call(t, s, tk, post(p)); r.Error != nil || r.Result["stopped"] != "failed" {
		t.Fatalf("the post: %+v", r)
	}
	sum := sha256.Sum256([]byte(p))
	want := bus.Result{Output: "a <b> \x00\x1b", OutputLen: 70000, SHA256: hex.EncodeToString(sum[:]), Len: len(p), Denials: []ops.Reported{ops.ReportedOf(d)}, Probe: "route"}
	var got bus.Result
	if err := json.Unmarshal(atStop.Result, &got); err != nil || atStop.State != bus.Failed || atStop.Ended == 0 || !reflect.DeepEqual(got, want) {
		t.Fatalf("the row when rootd got task.stop: %+v (%v), want %+v", atStop, err, want)
	}
	if atStop.ResultTaint {
		t.Error("the result of a clean task is marked tainted")
	}
	if strings.Contains(string(atStop.Result), "msg") || strings.Contains(string(atStop.Result), "remedy") || !strings.Contains(string(atStop.Result), "a <b> ") {
		t.Errorf("the row has a denial's own text, or 6 bytes for a <: %s", atStop.Result)
	}
	if r := call(t, s, tk, post(`{"exit":0,"output":"another","outputLen":7}`)); r.Error != nil || r.Result["stopped"] != "failed" {
		t.Fatalf("the second post: %+v", r)
	}
	if after := row(t, s, "T1"); !reflect.DeepEqual(after, atStop) || len(sent.stops("T1")) != 1 {
		t.Fatalf("the second post changed the row to %+v, or sent %v", after, sent.stops("T1"))
	}

	var again rootdLog
	n := restart(t, s, func(r map[string]any) ([]byte, error) {
		again.add(r)
		if len(again.stops("T1")) < 3 {
			return []byte(`{"ok":false,"reason":"registry"}`), nil
		}
		return []byte(okReply), nil
	})
	if err := n.Rebind([]byte(`{"ok":true,"tasks":[{"task":"T1","agent":"claude","chain":["agent:claude"]}]}`)); err != nil {
		t.Fatal(err)
	}
	if n.Live("T1") || len(again.stops("T1")) != 0 {
		t.Fatalf("before agentboxd is ready: a socket for a task that ended (%v), or its stop %v", n.Live("T1"), again.stops("T1"))
	}
	go n.Keep(t.Context())
	eventually(t, "the stop goes out until rootd has it", func() bool { return len(again.stops("T1")) == 3 })
	first := map[string]any{"op": "task.stop", "task": "T1", "reason": "failed", "probe": "route", "reported": want.Denials,
		"result": map[string]any{"sha256": want.SHA256, "len": want.Len}}
	for _, st := range append(sent.stops("T1"), again.stops("T1")...) {
		if !reflect.DeepEqual(st, first) {
			t.Errorf("task.stop %v, want %v", st, first)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if k := len(again.stops("T1")); k != 3 {
		t.Errorf("%d stops after rootd had it", k)
	}
}

// A post for a row that is final without a result changes nothing, and a canceled one's answer is failed. A fetch gets no prompt.
func TestPostAfterEnd(t *testing.T) {
	s, _ := newServer(t, func(r map[string]any) ([]byte, error) { t.Errorf("sent to rootd: %v", r); return []byte(okReply), nil })
	for id, c := range map[string]struct{ state, reason, word string }{"T2": {bus.Canceled, "", "failed"}, "T3": {bus.Failed, "timeout", "failed"},
		"T4": {bus.Completed, "", "completed"}} {
		tk := addTask(t, s, id)
		exec(t, s, `UPDATE tasks SET cli = 'claude', prompt = 'do it' WHERE id = ?`, id)
		if err := s.state.Write(context.Background(), func(tx *sql.Tx) error { _, err := s.end(tx, id, c.state, c.reason); return err }); err != nil {
			t.Fatal(err)
		}
		before := row(t, s, id)
		if r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"task.fetch","params":{}}`); r.Error == nil || r.Result != nil {
			t.Errorf("%s: a fetch gets %+v", c.state, r)
		}
		if r := call(t, s, tk, post(`{"exit":0,"output":"late","outputLen":4}`)); r.Error != nil || r.Result["stopped"] != c.word {
			t.Errorf("%s: %+v", c.state, r)
		}
		if after := row(t, s, id); !reflect.DeepEqual(after, before) || after.State != c.state || after.Result != nil {
			t.Errorf("%s: the row is now %+v", c.state, after)
		}
	}
	// the same while the end that a revoke named isn't in the row yet: that end came first
	tk := addTask(t, s, "T5")
	s.mu.Lock()
	s.ends["T5"] = bus.Ending{State: bus.Failed, Reason: "deadline"}
	s.mu.Unlock()
	if r := call(t, s, tk, post(`{"exit":0,"output":"late","outputLen":4}`)); r.Error != nil || r.Result["stopped"] != "failed" {
		t.Errorf("a revoke first: %+v", r)
	}
	if r := row(t, s, "T5"); r.State != bus.Failed || r.Reason != "deadline" || r.Result != nil {
		t.Errorf("a revoke first: the row is %+v", r)
	}
	// and while the revoke closes the socket: the post came in before that, and is about to write
	tk = addTask(t, s, "T6")
	s.Revoked = func(string) {
		s.taskCall(tk, rpcReq{ID: json.RawMessage("1"), Method: "task.result", Params: json.RawMessage(`{"exit":0,"output":"late","outputLen":4}`)}, nil)
	}
	if rep := s.Control([]byte(`{"call":"revoke","task":"T6","reason":"canceled"}`)); rep["ok"] != true {
		t.Fatalf("revoke: %v", rep)
	}
	if r := row(t, s, "T6"); r.State != bus.Canceled || r.Result != nil {
		t.Errorf("a post while the revoke closes the socket: the row is %+v", r)
	}
}

// #950: agentboxd died after it stored a result and before rootd had the task.stop, and rootd ended the task by itself. The
// next agentboxd sends the stop all the same, once, though rootd doesn't list the task.
func TestStopOwed(t *testing.T) {
	s, tk := newServer(t, func(map[string]any) ([]byte, error) { return nil, errors.New("i/o timeout") }, func(s *Server) { s.stopEvery = time.Hour })
	if r := call(t, s, tk, post(`{"exit":0,"output":"done","outputLen":4,"probe":"route","cliBelowFloor":{"cli":"claude","version":""}}`)); r.Error != nil {
		t.Fatalf("the post: %+v", r)
	}
	owed := func(s *Server) int {
		ids, err := bus.Stops(s.state.Read())
		if err != nil {
			t.Fatal(err)
		}
		return len(ids)
	}
	if owed(s) != 1 {
		t.Fatal("the row's transaction doesn't keep that rootd hasn't answered")
	}
	for i, want := range []int{1, 0} {
		var sent rootdLog
		n := restart(t, s, func(r map[string]any) ([]byte, error) { sent.add(r); return []byte(okReply), nil })
		if err := n.Rebind([]byte(`{"ok":true,"tasks":[]}`)); err != nil {
			t.Fatal(err)
		}
		go n.Keep(t.Context())
		eventually(t, "rootd has the stop", func() bool { return owed(n) == 0 })
		time.Sleep(20 * time.Millisecond)
		st := sent.stops("T1")
		if len(st) != want {
			t.Fatalf("start %d sent %v", i+1, st)
		}
		if want == 1 && (st[0]["reason"] != "failed" || st[0]["probe"] != "route" || st[0]["result"].(map[string]any)["len"] != 102 ||
			!reflect.DeepEqual(st[0]["cliBelowFloor"], &taskrun.CLISeen{CLI: "claude"})) {
			t.Errorf("task.stop %v", st[0])
		}
	}
	// a stop that waits for rootd until the row is swept has nothing left to send
	exec(t, s, `DELETE FROM tasks`)
	s.Forward = func(r map[string]any) ([]byte, error) { t.Errorf("sent %v", r); return []byte(okReply), nil }
	if err := s.sendStop("T1", "failed"); err != nil {
		t.Errorf("the stop of a row that is gone: %v", err)
	}
}

// #950: a new agentboxd brings the rows up to date before it binds a socket. AgentIDs runs between the two, so it is
// where this test reads them.
func TestRestart(t *testing.T) {
	s, _ := newServer(t, func(map[string]any) ([]byte, error) { return []byte(okReply), nil })
	addTask(t, s, "sub")
	addTask(t, s, "done")
	addTask(t, s, "norow")
	addTask(t, s, "theirs")
	exec(t, s, `UPDATE tasks SET state = 'submitted' WHERE id = 'sub'`)
	exec(t, s, `UPDATE tasks SET executor = 'claude#1' WHERE id = 'theirs'`)
	exec(t, s, `DELETE FROM tasks WHERE id = 'norow'`)
	exec(t, s, `UPDATE tasks SET state = 'failed', reason = 'timeout', ended_at = 5 WHERE id = 'done'`)
	insert(t, s, "gone")
	insert(t, s, "gone2", func(r *bus.Task) { r.State = bus.Submitted })
	insert(t, s, "before", func(r *bus.Task) { r.Executor = "gt#3" })
	exec(t, s, `UPDATE tasks SET state = 'completed', ended_at = 5 WHERE id = 'before'`)
	for _, id := range []string{"T1", "sub", "done", "norow", "theirs"} {
		s.revoke(id) // the old agentboxd is gone
	}

	var sent rootdLog
	seen := map[string]bus.Task{}
	n := restart(t, s, func(r map[string]any) ([]byte, error) {
		sent.add(r)
		if len(sent.stops("done")) == 1 {
			return nil, errors.New("rootd is busy")
		}
		return []byte(okReply), nil
	}, func(n *Server) {
		n.AgentIDs = func(a string) (uint32, uint32, error) {
			if len(seen) == 0 {
				for _, id := range []string{"T1", "sub", "done", "gone", "gone2", "before"} {
					seen[id] = row(t, n, id)
				}
			}
			return s.AgentIDs(a)
		}
	})
	list := `{"ok":true,"tasks":[`
	for i, id := range []string{"T1", "done", "norow", "sub", "theirs"} {
		if i > 0 {
			list += ","
		}
		list += `{"task":"` + id + `","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"` + trace + `","deadline":77}`
	}
	if err := n.Rebind([]byte(list + `]}`)); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"T1": "working ", "sub": "working ", "done": "failed timeout", "gone": "failed agentboxd_restart",
		"gone2": "failed agentboxd_restart", "before": "completed "} {
		if r := seen[id]; r.State+" "+r.Reason != want {
			t.Errorf("before the first socket, %s is %q, want %q", id, r.State+" "+r.Reason, want)
		}
	}
	for id, want := range map[string]bool{"T1": true, "sub": true, "norow": true, "done": false, "theirs": false, "gone": false} {
		if n.Live(id) != want {
			t.Errorf("%s has a socket: %v, want %v", id, n.Live(id), want)
		}
	}
	if r := row(t, n, "norow"); r.State != bus.Working || r.CLI != "" || r.OriginatorKind != "human" || r.OriginatorID != "boxadmin" || r.Hop != 0 || r.Trace != trace || r.Deadline != 77 {
		t.Errorf("a live task with no row got %+v", r)
	}
	if len(sent.reqs) != 0 {
		t.Fatalf("sent before agentboxd is ready: %v", sent.reqs)
	}
	go n.Keep(t.Context())
	eventually(t, "the stop of done goes out twice", func() bool { return len(sent.stops("done")) == 2 })
	for _, st := range sent.stops("done") {
		if !reflect.DeepEqual(st, map[string]any{"op": "task.stop", "task": "done", "reason": "timeout"}) {
			t.Errorf("task.stop %v", st)
		}
	}
	for _, id := range []string{"T1", "sub", "norow", "theirs"} {
		if st := sent.stops(id); len(st) != 0 {
			t.Errorf("%s was stopped: %v", id, st)
		}
	}
}

// A start whose rows can't be written fails, before it binds a socket: also where only the row of a listed task is missing.
func TestRestartStoreFails(t *testing.T) {
	s, _ := newServer(t, nil)
	list := []byte(`{"ok":true,"tasks":[{"task":"T1","agent":"claude","chain":["agent:claude"]}]}`)
	for name, q := range map[string]string{"an end": `CREATE TRIGGER no BEFORE UPDATE ON tasks BEGIN SELECT RAISE(ABORT, 'no room'); END`,
		"a new row": `CREATE TRIGGER no BEFORE INSERT ON tasks BEGIN SELECT RAISE(ABORT, 'no room'); END`} {
		s.revoke("T1")
		exec(t, s, `DELETE FROM tasks`)
		if name == "an end" {
			insert(t, s, "gone")
		}
		exec(t, s, q)
		n := restart(t, s, nil)
		if err := n.Rebind(list); err == nil || !strings.Contains(err.Error(), "no room") || n.Live("T1") {
			t.Errorf("%s that can't be written: %v, a socket %v", name, err, n.Live("T1"))
		}
		exec(t, s, `DROP TRIGGER no`)
		n = restart(t, s, nil)
		if err := n.Rebind(list); err != nil || !n.Live("T1") {
			t.Errorf("%s: the next start: %v", name, err)
		}
		n.revoke("T1")
	}
}

// taskDir makes task id's socket dir as rootd does (§2.1).
func taskDir(t *testing.T, s *Server, id string) {
	dir := filepath.Join(s.Dir, "t", id)
	if err := errors.Join(os.MkdirAll(dir, 0o700), os.Chown(dir, -1, os.Getgid()), os.Chmod(dir, os.ModeSetgid|0o750)); err != nil {
		t.Error(err)
	}
}

// #950: what a start leaves in the row. The fake rootd registers and revokes the task from inside the start, as the real
// one does, so a transaction that is open meanwhile would hang here.
func TestStarts(t *testing.T) {
	register := func(s *Server, id string) *task {
		taskDir(t, s, id)
		if rep := s.Control([]byte(`{"call":"register","task":"` + id + `","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"` + trace + `","deadline":77}`)); rep["ok"] != true {
			t.Errorf("register: %v", rep)
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.tasks[id]
	}
	revoke := func(s *Server, id, reason string) {
		if rep := s.Control([]byte(`{"call":"revoke","task":"` + id + `","reason":"` + reason + `"}`)); rep["ok"] != true {
			t.Errorf("revoke: %v", rep)
		}
	}
	refused := `{"ok":false,"reason":"disk_full"}`
	for _, c := range []struct {
		name   string
		inside func(s *Server, id string)
		reply  string // of task.start; empty: none came
		want   string
		stop   string // the reason of the task.stop that follows; empty: none
	}{
		{"ok", func(s *Server, id string) { register(s, id) }, okReply, "working ", ""},
		{"refused", nil, refused, "failed start_refused", ""},
		{"no answer", nil, "", "failed start_refused", "failed"},
		{"no JSON", nil, "garbage", "failed start_refused", "failed"},
		{"refused after a revoke", func(s *Server, id string) { register(s, id); revoke(s, id, "failed") }, refused, "failed start_refused", ""},
		{"no answer after a revoke", func(s *Server, id string) { register(s, id); revoke(s, id, "failed") }, "", "failed start_refused", "failed"},
		{"canceled meanwhile", func(s *Server, id string) {
			register(s, id)
			revoke(s, id, "canceled")
			s.Control([]byte(`{"call":"revoke","task":"` + id + `","reason":"failed"}`)) // no socket is left to close, so not ok
		}, refused, "canceled ", ""},
		{"at its deadline meanwhile", func(s *Server, id string) { register(s, id); revoke(s, id, "timeout") }, refused, "failed timeout", ""},
		{"a result before the ok", func(s *Server, id string) {
			if r := call(t, s, register(s, id), post(`{"exit":0,"output":"quick","outputLen":5}`)); r.Error != nil {
				t.Errorf("the post: %+v", r)
			}
		}, okReply, "completed ", "completed"},
		{"a result and no answer", func(s *Server, id string) {
			call(t, s, register(s, id), post(`{"exit":0,"output":"quick","outputLen":5}`))
		}, "", "completed ", "completed"},
		{"a failed result and no answer", func(s *Server, id string) {
			call(t, s, register(s, id), post(`{"exit":3,"output":"quick","outputLen":5}`))
		}, "", "failed ", "failed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			for range 5 { // the row's two writers race
				var sent rootdLog
				var s *Server
				var id string
				s, _ = newServer(t, func(r map[string]any) ([]byte, error) {
					sent.add(r)
					if r["op"] != "task.start" {
						return []byte(okReply), nil
					}
					id = r["task"].(string)
					if got := row(t, s, id); got.State != bus.Submitted || got.Prompt != "do it" || got.CLI != "claude" || got.OriginatorKind != "human" || got.OriginatorID != "boxadmin" || len(got.Chain) != 0 {
						t.Errorf("the row when rootd got task.start: %+v", got)
					}
					if c.inside != nil {
						c.inside(s, id)
					}
					if c.reply == "" {
						return nil, errors.New("i/o timeout")
					}
					return []byte(c.reply), nil
				}, func(s *Server) { s.CLIs = []string{"claude"} })
				rep := s.Control([]byte(`{"call":"dispatch","request":"req_1","human":"boxadmin","agent":"claude","cli":"claude","prompt":"do it"}`))
				if (rep["ok"] == true) != (c.reply == okReply) || c.reply == refused && rep["reason"] != "disk_full" {
					t.Errorf("dispatch: %v", rep)
				}
				eventually(t, "the row's end", func() bool { r := row(t, s, id); return r.State+" "+r.Reason == c.want })
				if c.stop != "" {
					eventually(t, "the stop", func() bool { return len(sent.stops(id)) > 0 })
				}
				time.Sleep(10 * time.Millisecond) // and it stays
				if r := row(t, s, id); r.State+" "+r.Reason != c.want || c.inside != nil && (r.Trace != trace || r.Deadline != 77 || len(r.Chain) != 2) {
					t.Errorf("the row is %+v, want %q", r, c.want)
				}
				for _, st := range sent.stops(id) {
					if st["reason"] != c.stop {
						t.Errorf("task.stop %v, want reason %q", st, c.stop)
					}
				}
				if final := !strings.HasPrefix(c.want, "working"); final {
					s.revoke(id)
					line := `{"call":"register","task":"` + id + `","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"` + trace + `"}`
					if rep := s.Control([]byte(line)); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "has ended") || s.Live(id) {
						t.Errorf("register of a task that ended: %v", rep)
					}
				}
				s.revoke(id)
			}
		})
	}
}

// A start that got no answer counts as refused at once, also while state.db takes no end. rootd may come to that start only
// now: it had no such task when agentboxd stopped it, and it can't register the task any more.
func TestLateRegister(t *testing.T) {
	var id string
	var sent rootdLog
	s, _ := newServer(t, func(r map[string]any) ([]byte, error) {
		sent.add(r)
		if r["op"] == "task.start" {
			id = r["task"].(string)
			return nil, errors.New("i/o timeout")
		}
		return []byte(`{"ok":false,"reason":"no_task"}`), nil
	}, func(s *Server) {
		s.CLIs, s.endEvery, s.stopEvery = []string{"claude"}, 10*time.Millisecond, 5*time.Millisecond
	})
	exec(t, s, `CREATE TRIGGER no BEFORE UPDATE OF ended_at ON tasks BEGIN SELECT RAISE(ABORT, 'no room'); END`)
	if rep := s.Control([]byte(`{"call":"dispatch","request":"req_1","human":"boxadmin","agent":"claude","cli":"claude","prompt":"do it"}`)); rep["ok"] != false {
		t.Fatalf("dispatch: %v", rep)
	}
	refused := func() {
		t.Helper()
		taskDir(t, s, id)
		line := `{"call":"register","task":"` + id + `","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"` + trace + `"}`
		if rep := s.Control([]byte(line)); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "has ended") || s.Live(id) {
			t.Fatalf("a late register: %v", rep)
		}
	}
	if r := row(t, s, id); r.State != bus.Submitted {
		t.Fatalf("the row says %q while no end can be stored", r.State)
	}
	eventually(t, "rootd says no_task", func() bool { return len(sent.stops(id)) == 1 })
	refused()
	exec(t, s, `DROP TRIGGER no`)
	eventually(t, "the end is in the row, and nowhere else", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.ends) == 0
	})
	if r := row(t, s, id); r.State+" "+r.Reason != "failed start_refused" || len(sent.stops(id)) != 1 {
		t.Fatalf("the row is %+v, sent %v", r, sent.stops(id))
	}
	refused()
}

// A prompt that can't be stored starts nothing: rootd hears of no task, and the caller gets the error.
func TestStartNotStored(t *testing.T) {
	s, _ := newServer(t, func(r map[string]any) ([]byte, error) { t.Errorf("sent to rootd: %v", r); return []byte(okReply), nil },
		func(s *Server) { s.CLIs = []string{"claude"} })
	line := []byte(`{"call":"dispatch","request":"req_1","human":"boxadmin","agent":"claude","cli":"claude","prompt":"do it"}`)
	exec(t, s, `CREATE TRIGGER no BEFORE INSERT ON tasks BEGIN SELECT RAISE(ABORT, 'no room'); END`)
	if rep := s.Control(line); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "no room") {
		t.Fatalf("dispatch: %v", rep)
	}
	s.AgentIDs = func(string) (uint32, uint32, error) { return 0, 0, errors.New("no such user") }
	if rep := s.Control(line); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "no such user") {
		t.Fatalf("dispatch for an agent with no user: %v", rep)
	}
}

// A start waits for each of its two writes for storeWait at most, so rootd still waits for the answer (#950). While another
// write takes longer, a start whose row can't go in starts nothing, and one that rootd took is answered ok.
func TestStartWaits(t *testing.T) {
	var s *Server
	var sent rootdLog
	release, done := make(chan bool), make(chan error)
	hold := func() {
		locked := make(chan bool)
		go func() {
			done <- s.state.Write(context.Background(), func(*sql.Tx) error { close(locked); <-release; return nil })
		}()
		<-locked
	}
	s, _ = newServer(t, func(r map[string]any) ([]byte, error) {
		sent.add(r)
		hold()
		s.storeWait = 50 * time.Millisecond // only for the writes that are held up: a slow disk may take longer for the first
		return []byte(okReply), nil
	}, func(s *Server) { s.CLIs = []string{"claude"} })
	dispatch := func() map[string]any {
		return s.Control([]byte(`{"call":"dispatch","request":"req_1","human":"boxadmin","agent":"claude","cli":"claude","prompt":"do it"}`))
	}
	if rep := dispatch(); rep["ok"] != true || len(sent.reqs) != 1 {
		t.Fatalf("a slow write after the start: %v, sent %v", rep, sent.reqs)
	}
	if r := row(t, s, sent.reqs[0]["task"].(string)); r.State != bus.Submitted {
		t.Errorf("the row says %s, so no write was held up", r.State)
	}
	if rep := dispatch(); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "deadline exceeded") || len(sent.reqs) != 1 {
		t.Errorf("a slow write before the start: %v, sent %v", rep, sent.reqs)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// #950: revoke's reasons and the states they give.
func TestEnds(t *testing.T) {
	s, _ := newServer(t, nil)
	i := 1
	for reason, want := range map[string]string{"completed": "completed ", "failed": "failed ", "canceled": "canceled ", "timeout": "failed timeout",
		"deadline": "failed deadline", "reboot": "failed reboot", "parent_stopped": "canceled parent_stopped", "": "failed "} {
		i++
		id := fmt.Sprintf("T%d", i)
		if i%2 == 0 { // with a socket, and with none
			addTask(t, s, id)
		} else {
			insert(t, s, id)
		}
		if rep := s.Control([]byte(`{"call":"revoke","task":"` + id + `","reason":"` + reason + `"}`)); rep["ok"] != (i%2 == 0) {
			t.Fatalf("revoke: %v", rep)
		}
		eventually(t, "the end of "+id, func() bool { return row(t, s, id).Ended != 0 })
		if r := row(t, s, id); r.State+" "+r.Reason != want {
			t.Errorf("reason %q gives %q, want %q", reason, r.State+" "+r.Reason, want)
		}
		// the first end wins
		s.Control([]byte(`{"call":"revoke","task":"` + id + `","reason":"completed"}`))
		time.Sleep(10 * time.Millisecond)
		if r := row(t, s, id); r.State+" "+r.Reason != want {
			t.Errorf("a second revoke made %q of %q", r.State+" "+r.Reason, want)
		}
	}
	eventually(t, "every end is in its row", func() bool { s.mu.Lock(); defer s.mu.Unlock(); return len(s.ends) == 0 })
}

// revoke answers while another connection holds the write lock, and the row ends once the lock is gone. A write that
// fails is tried again.
func TestEndWaitsForNoOne(t *testing.T) {
	s, _ := newServer(t, nil)
	addTask(t, s, "T2")
	other, err := bus.Open(filepath.Join(s.Dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	locked, release, done := make(chan bool), make(chan bool), make(chan error)
	go func() {
		done <- other.Write(context.Background(), func(*sql.Tx) error { locked <- true; <-release; return nil })
	}()
	<-locked
	t0 := time.Now()
	if rep := s.Control([]byte(`{"call":"revoke","task":"T1","reason":"canceled"}`)); rep["ok"] != true || s.Live("T1") {
		t.Fatalf("revoke: %v", rep)
	}
	if d := time.Since(t0); d > 5*time.Second { // a write that waits for the lock gives up after 10 s
		t.Errorf("revoke answered after %v", d)
	}
	time.Sleep(50 * time.Millisecond)
	if r := row(t, s, "T1"); r.State != bus.Working {
		t.Errorf("the row is %s while another connection holds the lock: the check above shows nothing", r.State)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	eventually(t, "the row ends", func() bool { return row(t, s, "T1").State == bus.Canceled })

	s.endEvery = 5 * time.Millisecond
	exec(t, s, `CREATE TRIGGER no BEFORE UPDATE ON tasks BEGIN SELECT RAISE(ABORT, 'no room'); END`)
	s.Control([]byte(`{"call":"revoke","task":"T2","reason":"timeout"}`))
	time.Sleep(30 * time.Millisecond)
	if r := row(t, s, "T2"); r.State != bus.Working {
		t.Fatalf("the row is %s, though no row can change", r.State)
	}
	exec(t, s, `DROP TRIGGER no`)
	eventually(t, "the row ends after all", func() bool { r := row(t, s, "T2"); return r.State == bus.Failed && r.Reason == "timeout" })
}

// A task's end isn't tried again once state.db is closed: agentboxd is ending, and its next start ends the row.
func TestSettleAfterClose(t *testing.T) {
	s, _ := newServer(t, nil)
	var out journal
	log.SetOutput(&out)
	defer log.SetOutput(os.Stderr)
	s.state.Close()
	s.settle("T1", func(*sql.Tx) error { return nil })
	if got := out.String(); got != "" {
		t.Errorf("after Close: %s", got)
	}
}

// While state.db takes no result, the post is refused as a gate that isn't there, and rootd gets no task.stop. The next
// try stores it. A task.fetch that can't read its row is refused the same way.
func TestStoreFull(t *testing.T) {
	var sent rootdLog
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) { sent.add(r); return []byte(okReply), nil })
	var pages int
	if err := s.state.Read().QueryRow(`PRAGMA page_count`).Scan(&pages); err != nil {
		t.Fatal(err)
	}
	limit := func(n int) { exec(t, s, fmt.Sprintf(`PRAGMA max_page_count = %d`, n)) }
	limit(pages)
	unavailable := func(what, line string) {
		t.Helper()
		var r rpcRep // not call's: taskrun reads its own calls' replies without the in-task check
		if json.Unmarshal(s.call(tk, []byte(line)), &r); r.Error == nil || r.Error.Code != ops.RPCDenial || r.Error.Message != "BROKER_UNAVAILABLE" ||
			!strings.Contains(string(r.Error.Data), `"what":"gate"`) {
			t.Fatalf("%s: %+v", what, r)
		}
	}
	p := post(`{"exit":0,"output":"` + strings.Repeat("x", 40000) + `","outputLen":40000}`)
	unavailable("a post with no room", p)
	if r := row(t, s, "T1"); r.State != bus.Working || len(sent.reqs) != 0 {
		t.Fatalf("the row is %s, sent %v", r.State, sent.reqs)
	}
	limit(pages + 100)
	if r := call(t, s, tk, p); r.Error != nil || r.Result["stopped"] != "completed" || len(sent.stops("T1")) != 1 {
		t.Fatalf("the next try: %+v, sent %v", r, sent.reqs)
	}
	s.state.Close()
	unavailable("a fetch with no database", `{"jsonrpc":"2.0","id":1,"method":"task.fetch","params":{}}`)
}

// A post whose exit is no exit code is refused, and so is one whose output takes more than 64 KiB once it is read. A length
// that rootd's JSON reader would round is cut, so `agentbox task result` can read it back: the CLI's output can be a file
// with a hole, and that task keeps its result too.
func TestResultNumbers(t *testing.T) {
	s, tk := newServer(t, func(map[string]any) ([]byte, error) { return []byte(okReply), nil })
	for _, p := range []string{`{"exit":-1,"output":"","outputLen":0}`, `{"exit":256,"output":"","outputLen":0}`,
		`{"exit":0,"output":"` + strings.Repeat("\xff", MaxRequest/3+1) + `","outputLen":0}`} {
		if r := call(t, s, tk, post(p)); r.Error == nil || r.Error.Code != -32602 || row(t, s, "T1").State != bus.Working {
			t.Errorf("%.80q: %+v, the row is %s", p, r, row(t, s, "T1").State)
		}
	}
	for n, want := range map[string]int64{"7": 7, "9007199254740992": 1 << 53, "9223372036854775807": 1 << 53, "-9223372036854775808": 0} {
		id := "n" + n
		if r := call(t, s, addTask(t, s, id), post(`{"exit":255,"output":"","outputLen":`+n+`}`)); r.Error != nil {
			t.Errorf("%s: %+v", n, r.Error)
		}
		b, _ := json.Marshal(s.result(id))
		var m map[string]any // as rootd reads it
		json.Unmarshal(b, &m)
		b, _ = json.Marshal(m)
		var got struct{ Result bus.Result }
		if err := json.Unmarshal(b, &got); err != nil || got.Result.Exit != 255 || got.Result.OutputLen != want {
			t.Errorf("%s through rootd: %+v %v, want %d", n, got, err, want)
		}
	}
}

// #950: agent.retire ends the open rows of <agent>#<n>, and none of the next agent of that name.
func TestRetire(t *testing.T) {
	s, _ := newServer(t, nil)
	for id, ex := range map[string]string{"old": "gt#1", "old2": "gt#1", "new": "gt#2", "ten": "gt#10", "xgt": "xgt#1"} {
		insert(t, s, id, func(r *bus.Task) { r.Executor = ex })
	}
	exec(t, s, `UPDATE tasks SET state = 'completed', ended_at = 5 WHERE id = 'old2'`)
	if got := executor("gt", accounts.UIDBase+1); got != "gt#1" {
		t.Fatalf("executor: %s", got)
	}
	if rep := s.Control([]byte(`{"call":"agent.retire","agent":"gt","n":1}`)); rep["ok"] != true {
		t.Fatalf("agent.retire: %v", rep)
	}
	for id, want := range map[string]string{"old": bus.Failed, "old2": bus.Completed, "new": bus.Working, "ten": bus.Working, "xgt": bus.Working, "T1": bus.Working} {
		if r := row(t, s, id); r.State != want || r.Reason != "" {
			t.Errorf("%s is %s %s, want %s", id, r.State, r.Reason, want)
		}
	}
	for _, bad := range []string{`{"call":"agent.retire","agent":"../x","n":1}`, `{"call":"agent.retire","agent":"gt","n":-1}`} {
		if rep := s.Control([]byte(bad)); rep["ok"] != false {
			t.Errorf("%s: %v", bad, rep)
		}
	}
	inTurn := func() { // #1014
		if s.retireMu.TryLock() {
			s.retireMu.Unlock()
			t.Error("a later agent.retire can run before this one")
		}
	}
	// rootd gave up on a call before its turn came. A later one may have been answered since, and a new agent have the name
	if rep := s.control([]byte(`{"call":"agent.retire","agent":"gt","n":2}`), func() bool { inTurn(); return true }); rep["ok"] != false || row(t, s, "new").State != bus.Working {
		t.Errorf("a call whose rootd has hung up: %v, and the task is %s", rep, row(t, s, "new").State)
	}
	s.parts = append(s.parts, storePart{}, storePart{retire: func(string, int) error { inTurn(); return errors.New("no room") }})
	if rep := s.Control([]byte(`{"call":"agent.retire","agent":"gt","n":2}`)); rep["ok"] != false || rep["error"] != "no room" {
		t.Errorf("a store that fails: %v", rep)
	}
	if rep := (&Server{}).Control([]byte(`{"call":"agent.retire","agent":"gt","n":2}`)); rep["error"] != "unknown call" {
		t.Errorf("a server with no store: %v", rep)
	}
}

// Each store's part of a task's end runs in the transaction that ends the row, once, and for each task that ends with it (#957).
func TestEndedParts(t *testing.T) {
	s, _ := newServer(t, nil)
	insert(t, s, "a")
	insert(t, s, "b", func(r *bus.Task) { r.Parent = "a" })
	var got []string
	fail := true
	s.parts = append(s.parts, storePart{ended: func(tx *sql.Tx, task string) error {
		if r, err := bus.Get(tx, task); err != nil || r.Ended == 0 {
			t.Errorf("in ended: %+v %v", r, err)
		}
		if fail && task == "b" {
			return errors.New("no room")
		}
		got = append(got, task)
		return nil
	}})
	end := func() error {
		return s.state.Write(context.Background(), func(tx *sql.Tx) error { _, err := s.end(tx, "a", bus.Failed, ""); return err })
	}
	if err := end(); err == nil || row(t, s, "a").State != bus.Working || row(t, s, "b").State != bus.Working {
		t.Fatalf("a part that fails: %v, and the rows are %s and %s", err, row(t, s, "a").State, row(t, s, "b").State)
	}
	fail, got = false, nil
	if err := errors.Join(end(), end()); err != nil || !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Fatalf("ended for %v (%v), want a and b once", got, err)
	}
}

// aged adds a row that ended at the Unix ms at, or an open one that was made then.
func aged(t *testing.T, s *Server, id string, at int64, open bool) {
	t.Helper()
	insert(t, s, id)
	if open {
		exec(t, s, `UPDATE tasks SET created_at = ?, updated_at = ? WHERE id = ?`, at, at, id)
		return
	}
	exec(t, s, `UPDATE tasks SET state = 'completed', created_at = 1, ended_at = ? WHERE id = ?`, at, id)
}

func left(t *testing.T, s *Server) (n int) {
	t.Helper()
	if err := s.state.Read().QueryRow(`SELECT count(*) FROM tasks`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// #950: a row goes 7 days after its task's end. A clock that jumps deletes none.
func TestSweep(t *testing.T) {
	const day = 24 * time.Hour
	t0 := time.UnixMilli(1_800_000_000_000)
	fresh := func(t *testing.T) *Server {
		s, _ := newServer(t, nil)
		exec(t, s, `DELETE FROM tasks`)
		return s
	}
	t.Run("7 days after the end, and no row that is open", func(t *testing.T) {
		s := fresh(t)
		now := t0.Add(7 * day)
		aged(t, s, "past", t0.Add(-time.Millisecond).UnixMilli(), false)
		aged(t, s, "not yet", t0.Add(time.Millisecond).UnixMilli(), false)
		aged(t, s, "open", t0.Add(-90*day).UnixMilli(), true)
		s.sweep(now.Add(-day))
		if n := left(t, s); n != 3 {
			t.Fatalf("the first sweep of a file left %d rows of 3", n)
		}
		s.sweep(now)
		if _, err := bus.Get(s.state.Read(), "past"); !errors.Is(err, sql.ErrNoRows) || left(t, s) != 2 {
			t.Fatalf("%d rows left, and the one past its time: %v", left(t, s), err)
		}
	})
	t.Run("a clock 60 days ahead that goes back", func(t *testing.T) {
		s := fresh(t)
		s.sweep(t0)
		aged(t, s, "a", t0.UnixMilli(), false)
		s.sweep(t0.Add(60 * day))             // the start of agentboxd
		s.sweep(t0.Add(60*day + time.Minute)) // and the next one, before the clock is right
		s.sweep(t0.Add(day))
		if n := left(t, s); n != 1 {
			t.Fatal("the row is gone")
		}
		for d := 2; d <= 8; d++ { // the twin: the right clock deletes it on day 8
			if left(t, s) != 1 {
				t.Fatalf("the row went on day %d", d-1)
			}
			s.sweep(t0.Add(time.Duration(d) * day))
		}
		if n := left(t, s); n != 0 {
			t.Fatal("8 days after its end the row is there")
		}
	})
	t.Run("bus.keep_days", func(t *testing.T) { // #33: and a file that doesn't parse deletes nothing
		s := fresh(t)
		s.Budgets = filepath.Join(s.Dir, "budgets.toml")
		file := func(text string) {
			if err := os.WriteFile(s.Budgets, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		aged(t, s, "past", t0.Add(-time.Millisecond).UnixMilli(), false)
		aged(t, s, "not yet", t0.Add(time.Millisecond).UnixMilli(), false)
		midnight := utcDay(t0.Add(2 * day))
		for _, d := range []int64{midnight - dayMs, midnight} {
			exec(t, s, `INSERT INTO bus_days(agent, first, day, n) VALUES('claude#1', 'claude', ?, 1)`, d)
		}
		days := func() (n int) {
			if err := s.state.Read().QueryRow(`SELECT count(*) FROM bus_days`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		s.sweep(t0.Add(day))
		file("bus.keep_days = few\n")
		s.sweep(t0.Add(2 * day))
		if left(t, s) != 2 || days() != 2 {
			t.Fatalf("with no budgets.toml to go by a sweep left %d rows and %d days", left(t, s), days())
		}
		file("bus.keep_days = 2\n")
		s.sweep(t0.Add(2 * day))
		if _, err := bus.Get(s.state.Read(), "past"); !errors.Is(err, sql.ErrNoRows) || left(t, s) != 1 || days() != 1 {
			t.Fatalf("%d rows and %d days left, and the row past its time: %v", left(t, s), days(), err)
		}
	})
}

// Keep sweeps at agentboxd's start and every 24 hours by the monotonic clock: a box that was off for 60 days keeps its
// rows until a day after its start.
func TestKeepSweeps(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	synctest.Test(t, func(t *testing.T) {
		db, err := bus.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		s := &Server{}
		if err := s.UseState(db); err != nil {
			t.Fatal(err)
		}
		s.sweep(time.Now())
		aged(t, s, "a", time.Now().UnixMilli(), false)
		time.Sleep(60 * 24 * time.Hour) // off
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		go s.Keep(ctx)
		time.Sleep(23 * time.Hour)
		if n := left(t, s); n != 1 {
			t.Fatal("the row went at the start")
		}
		time.Sleep(2*time.Hour + time.Second) // past the round of sendResults at 25 hours, which could still use the store as it closes
		if n := left(t, s); n != 0 {
			t.Fatal("the row is there 25 hours after the start")
		}
	})
}

// rootd's task.result{task}, for `agentbox task result`.
func TestResultCall(t *testing.T) {
	s, tk := newServer(t, func(map[string]any) ([]byte, error) { return []byte(okReply), nil })
	ask := func(task string) map[string]any {
		b, _ := json.Marshal(s.Control([]byte(`{"call":"task.result","task":"` + task + `"}`)))
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	if got := ask("T1"); !reflect.DeepEqual(got, map[string]any{"ok": true, "state": "working"}) {
		t.Errorf("a task that runs: %v", got)
	}
	call(t, s, tk, post(`{"exit":3,"output":"<a>\u202e","outputLen":9}`))
	got := ask("T1")
	res, _ := got["result"].(map[string]any)
	if got["state"] != "failed" || got["reason"] != nil || got["endedAt"] == nil || res["exit"] != 3.0 || res["output"] != "<a>\u202e" || res["outputLen"] != 9.0 {
		t.Errorf("a task that answered: %v", got)
	}
	if row(t, s, "T1").ResultTaint != true {
		t.Error("with no answer from auditd the result isn't marked tainted")
	}
	insert(t, s, "T2")
	if err := s.restarted(nil); err != nil {
		t.Fatal(err)
	}
	if got := ask("T2"); got["state"] != "failed" || got["reason"] != "agentboxd_restart" || got["result"] != nil {
		t.Errorf("a task that ended in an outage: %v", got)
	}
	if got := ask("T9"); !reflect.DeepEqual(got, map[string]any{"ok": false, "reason": "no_task"}) {
		t.Errorf("an unknown task: %v", got)
	}
	s.state.Close()
	if got := ask("T1"); got["ok"] != false || got["error"] == nil {
		t.Errorf("with no database: %v", got)
	}
}

// #1143: rootd's task.output{task, from}, for `agentbox task watch`: what the task's CLI has printed from that place on, as taskrun sent it. Each
// task has its own, and no call but a right one changes it. It is there for a while after the task's end, and gone once agentboxd starts again.
func TestOutputCall(t *testing.T) {
	fwd := func(map[string]any) ([]byte, error) { return []byte(okReply), nil }
	s, tk := newServer(t, fwd)
	other := addTask(t, s, "T2")
	ask := func(s *Server, task, from string) string {
		b, _ := json.Marshal(s.Control([]byte(`{"call":"task.output","task":"` + task + `","from":` + from + `}`)))
		return string(b)
	}
	prints := func(tk *task, params string) int {
		if r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"task.output","params":`+params+`}`); r.Error != nil {
			return r.Error.Code
		}
		return 0
	}
	is := func(when, got, want string) {
		t.Helper()
		if got != want {
			t.Errorf("%s: %s, want %s", when, got, want)
		}
	}
	is("nothing yet", ask(s, "T1", "0"), `{"at":0,"ok":true,"state":"working","text":""}`)
	for _, p := range []string{`{"at":0,"text":"one\n"}`, `{"at":4,"text":"<two>\u202e\n"}`} {
		if c := prints(tk, p); c != 0 {
			t.Fatalf("%s: %d", p, c)
		}
	}
	prints(other, `{"at":0,"text":"theirs\n"}`)
	for _, p := range []string{`{"at":-1,"text":"x"}`, `{"at":9007199254740993,"text":"x"}`, `{"at":0,"text":"x","task":"T2"}`, `{"at":"0","text":"x"}`, `{"at":0,"text":7}`, `{"at":0}`, `null`} {
		if c := prints(tk, p); c != -32602 {
			t.Errorf("%s: %d", p, c)
		}
	}
	const two = `\u003ctwo\u003e` + "\u202e" + `\n`
	is("all", ask(s, "T1", "0"), `{"at":0,"ok":true,"state":"working","text":"one\n`+two+`"}`)
	is("from a place before the start", ask(s, "T1", "-5"), `{"at":0,"ok":true,"state":"working","text":"one\n`+two+`"}`)
	is("what is new", ask(s, "T1", "4"), `{"at":4,"ok":true,"state":"working","text":"`+two+`"}`)
	is("nothing new", ask(s, "T1", "13"), `{"at":13,"ok":true,"state":"working","text":""}`)
	is("another task's", ask(s, "T2", "0"), `{"at":0,"ok":true,"state":"working","text":"theirs\n"}`)
	is("an unknown task's", ask(s, "T9", "0"), `{"ok":false,"reason":"no_task"}`)

	call(t, s, tk, post(`{"exit":0,"output":"done","outputLen":4}`))
	s.revoke("T1") // as rootd does at the task's stop
	ended := func(task string) string {
		return regexp.MustCompile(`"endedAt":\d{13}`).ReplaceAllString(ask(s, task, "4"), `"endedAt":T`)
	}
	is("after the end", ended("T1"), `{"at":4,"endedAt":T,"ok":true,"state":"completed","text":"`+two+`"}`)
	if got := s.call(tk, []byte(`{"jsonrpc":"2.0","id":1,"method":"task.output","params":{"at":0,"text":"x"}}`)); !strings.Contains(string(got), `"message":"TASK_ENDED"`) {
		t.Errorf("the ended task prints on: %s", got)
	}
	is("after that", ended("T1"), `{"at":4,"endedAt":T,"ok":true,"state":"completed","text":"`+two+`"}`)
	defer func(d time.Duration) { keepPrinted = d }(keepPrinted)
	keepPrinted = time.Millisecond
	third := addTask(t, s, "T3")
	prints(third, `{"at":0,"text":"one\ntwo\n"}`)
	call(t, s, third, post(`{"exit":0,"output":"done","outputLen":4}`))
	s.revoke("T3")
	eventually(t, "the lines of a task that ended long ago to go", func() bool { return ended("T3") == `{"endedAt":T,"ok":true,"state":"completed"}` })

	s = restart(t, s, fwd)
	if err := s.Rebind([]byte(`{"ok":true,"tasks":[{"task":"T2","agent":"claude","chain":["agent:claude"]}]}`)); err != nil {
		t.Fatal(err)
	}
	other = s.tasks["T2"]
	is("after agentboxd's start", ask(s, "T2", "7"), `{"at":7,"ok":true,"state":"working","text":""}`)
	prints(other, `{"at":20,"text":"on\n"}`)
	is("its next lines", ask(s, "T2", "7"), `{"at":20,"ok":true,"state":"working","text":"on\n"}`)
	s.state.Close()
	if got := ask(s, "T2", "0"); !strings.Contains(got, `"ok":false`) || !strings.Contains(got, `"error":"`) {
		t.Errorf("with no database: %s", got)
	}
}

// #1098: rootd's list says that it is stopping a task, and why. The task's row ends as rootd's revoke would have ended it, and
// the task gets no socket. A task that rootd isn't stopping runs on.
func TestRebindStopping(t *testing.T) {
	for reason, want := range map[string]string{"": "working ", "completed": "completed ", "failed": "failed ", "canceled": "canceled ",
		"parent_stopped": "canceled parent_stopped", "timeout": "failed timeout", "deadline": "failed deadline", "reboot": "failed reboot"} {
		s, _ := newServer(t, func(map[string]any) ([]byte, error) { return []byte(okReply), nil })
		s.revoke("T1") // the old agentboxd is gone
		n := restart(t, s, func(map[string]any) ([]byte, error) { return []byte(okReply), nil })
		line, _ := json.Marshal(map[string]any{"ok": true, "tasks": []any{map[string]any{"task": "T1", "agent": "claude",
			"chain": []string{"human:boxadmin", "agent:claude"}, "stopping": reason}}})
		if err := n.Rebind(line); err != nil {
			t.Fatal(err)
		}
		if r := row(t, n, "T1"); r.State+" "+r.Reason != want || n.Live("T1") != (reason == "") {
			t.Errorf("stopping %q: the row is %q, want %q; it has a socket: %v", reason, r.State+" "+r.Reason, want, n.Live("T1"))
		}
	}
}
