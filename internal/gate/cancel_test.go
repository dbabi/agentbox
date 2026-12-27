package gate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/ids"
)

// count is how many requests rootd got.
func (l *rootdLog) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.reqs)
}

// end is a row's state and reason.
func end(t bus.Task) string { return t.State + " " + t.Reason }

// hold keeps every other write of state.db waiting until free, which first runs last, if there is one, and returns once that
// write is done.
func hold(t *testing.T, s *Server, last func(*sql.Tx) error) (free func()) {
	t.Helper()
	held, done := make(chan error, 1), make(chan struct{})
	go func() {
		held <- s.state.Write(t.Context(), func(tx *sql.Tx) error {
			held <- nil
			<-done
			if last == nil {
				return nil
			}
			return last(tx)
		})
	}()
	if err := <-held; err != nil {
		t.Fatal(err)
	}
	free = sync.OnceFunc(func() {
		close(done)
		if err := <-held; err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(free) // for a test that fails before
	return free
}

// #957 (ROW13-21): a task that has ended can't be canceled, whatever ended it, and also after its deadline. The refusal has
// A2A's name for it, the row keeps every byte, and rootd hears nothing. The same task can cancel one that is open.
func TestCancelEnded(t *testing.T) {
	var logged journal
	log.SetOutput(&logged)
	defer log.SetOutput(os.Stderr)
	b := newBusRig(t)
	a := b.human("claude")
	open, done, failed := b.child(a, "codex", ""), b.child(a, "codex", ""), b.child(a, "codex", "")
	r := b.cancel(a, open.id)
	op, _ := r.Result["opId"].(string)
	if res, _ := r.Result["result"].(map[string]any); said(r) != "ok" || !reflect.DeepEqual(res, map[string]any{"state": "TASK_STATE_CANCELED"}) || !ids.Is(ids.Op, op) {
		t.Fatalf("the cancel of an open child: %+v", r)
	}
	if want := fmt.Sprintf("task %s canceled by task %s (agent claude), and 0 below it: %s\n", open.id, a.id, op); !logged.has(want) {
		t.Errorf("the journal doesn't have %q", want)
	}
	b.update(done, done.id, "COMPLETED", artifact("42"))
	call(t, b.s, failed, post(`{"exit":1,"output":"no","outputLen":2}`))
	eventually(t, "each of the three is stopped, and auditd has the records of the cancel and the update", func() bool {
		return !b.s.Live(open.id) && !b.s.Live(done.id) && !b.s.Live(failed.id) && len(opRows(t, b.s)) == 0
	})
	for id, want := range map[string]string{open.id: "canceled ", done.id: "completed ", failed.id: "failed "} {
		for _, deadline := range []int64{time.Now().Add(time.Hour).UnixMilli(), 1} {
			exec(t, b.s, `UPDATE tasks SET deadline = ? WHERE id = ?`, deadline, id)
			before, sent := row(t, b.s, id), b.sent.count()
			r := b.cancel(a, id)
			if d := denial(r); said(r) != "BUS_REFUSED{not_cancelable} gate" || d.Msg != "bus.task.cancel: TaskNotCancelableError: the task has ended." {
				t.Errorf("the cancel of one that is %s: %s %q", want, said(r), d.Msg)
			}
			time.Sleep(10 * time.Millisecond)
			if after := row(t, b.s, id); end(after) != want || !reflect.DeepEqual(after, before) || b.sent.count() != sent {
				t.Errorf("after the cancel the row is %+v, and it was %+v; rootd got %d requests", after, before, b.sent.count()-sent)
			}
		}
	}
	free := hold(t, b.s, nil)
	if r := b.cancel(a, open.id); said(r) != "BUS_REFUSED{not_cancelable} gate" {
		t.Errorf("the cancel of one that has ended, while another write runs: %s", said(r))
	}
	free()
	if rows := opRows(t, b.s); len(rows) != 0 || len(b.l.chain(t, "INTENT")) != 2 { // the cancel's and the update's
		t.Errorf("a refused cancel leaves the rows %v, and auditd has %d INTENTs", rows, len(b.l.chain(t, "INTENT")))
	}
}

// #957: a cancel ends each open task below the canceled one, at any depth, and a wait on any of them answers at once. One that
// has ended keeps its end, and no other task changes. If the last row can't be written, or the INTENT that goes with them, none
// is, and rootd gets no stop. The canceled task is the only one that it gets a stop of.
func TestCancelTree(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBare(t)
		a := b.task(reader, "claude", "", bus.Working, "human:boxadmin")
		// level has parent send one task for each state, and returns the working one
		level := func(parent string) (working string) {
			for _, state := range []string{bus.Submitted, bus.Working, bus.InputRequired, bus.Completed, bus.Failed, bus.Canceled} {
				id := ids.New(ids.Task)
				insert(t, b.s, id, func(r *bus.Task) {
					r.Parent, r.OriginatorKind, r.OriginatorID, r.Chain, r.Trace = parent, "agent", "claude#1", []string{"human:boxadmin", "agent:claude"}, trace
					r.Deadline = 1_800_000_000_000 // the bubble's clock starts in 2000
				})
				exec(t, b.s, `UPDATE tasks SET state = ?1, ended_at = iif(?1 IN ('completed', 'failed', 'canceled'), 5, NULL) WHERE id = ?2`, state, id)
				if state == bus.Working {
					working = id
				}
			}
			return working
		}
		x := level(a.id) // beside it one in each state
		level(level(level(x)))
		insert(t, b.s, "other", func(r *bus.Task) { r.Chain, r.Trace = a.chain, trace })
		level("other")

		all := func() map[string]bus.Task {
			out := map[string]bus.Task{}
			rows, err := b.s.state.Read().Query(`SELECT id FROM tasks`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err != nil {
					t.Fatal(err)
				}
				out[id] = row(t, b.s, id)
			}
			return out
		}
		before, want, open := all(), map[string]string{x: "canceled "}, 0
		for id, r := range before {
			for up := r.Parent; r.Ended == 0 && up != ""; up = before[up].Parent {
				if up == x {
					want[id] = "canceled parent_stopped"
				}
			}
			if r.Ended == 0 {
				open++
			}
		}
		if len(want) != 10 {
			t.Fatalf("the tree has the open rows %v", want)
		}

		cancel := func() rpcRep { return (&busRig{T: t, s: b.s}).cancel(a, x) }
		for last, write := range map[string]string{
			"task":   fmt.Sprintf(`UPDATE ON tasks WHEN (SELECT count(*) FROM tasks WHERE ended_at IS NULL) = %d`, open-len(want)+1),
			"INTENT": `INSERT ON own_ops`,
		} {
			exec(t, b.s, `CREATE TRIGGER no BEFORE `+write+` BEGIN SELECT RAISE(ABORT, 'no room'); END`)
			if r := cancel(); said(r) != "BROKER_UNAVAILABLE{gate} forwarder" {
				t.Errorf("a cancel whose last %s can't be written: %s", last, said(r))
			}
			synctest.Wait()
			if after := all(); !reflect.DeepEqual(after, before) || b.sent.count() != 0 || len(opRows(t, b.s)) != 0 {
				t.Errorf("a cancel whose last %s can't be written changed the rows from %+v to %+v, rootd got %v, and the records of %v wait", last, before, after, b.sent.reqs, opRows(t, b.s))
			}
			exec(t, b.s, `DROP TRIGGER no`)
		}

		const wait = `,"waitMs":25000`
		answers, readers := make(chan string), map[string]*task{}
		for id := range want {
			readers[id] = b.task(ids.New(ids.Task), "claude", "", bus.Working, "human:boxadmin")
			b.read(readers[id], id, "") // a question is news to a first read
		}
		for id, tk := range readers {
			go func() {
				took, _, task := b.read(tk, id, wait)
				answers <- fmt.Sprint(id, " ", took, " ", task.Status.State)
			}()
		}
		time.Sleep(3 * time.Second)
		before = all()
		t0 := time.Now()
		if r := cancel(); said(r) != "ok" {
			t.Errorf("the cancel: %s", said(r))
		}
		for range want {
			got := <-answers
			if id, how, _ := strings.Cut(got, " "); want[id] == "" || how != "3s TASK_STATE_CANCELED" {
				t.Errorf("a wait answered %q, want at the cancel, after 3s", got)
			}
		}
		if d := time.Since(t0); d != 0 {
			t.Errorf("the waits took %v from the cancel on", d)
		}
		for id, r := range all() {
			was := before[id]
			if w, ok := want[id]; ok {
				if end(r) != w || r.Ended != t0.UnixMilli() || r.Updated <= was.Updated {
					t.Errorf("the row of %s is %+v, want %q", id, r, w)
				}
				was.State, was.Reason, was.Ended, was.Updated = r.State, r.Reason, r.Ended, r.Updated
			}
			if !reflect.DeepEqual(r, was) {
				t.Errorf("the row of %s is %+v, and it was %+v", id, r, was)
			}
		}
		synctest.Wait()
		if stops := b.sent.of("task.stop", ""); b.sent.count() != 1 || len(stops) != 1 || !reflect.DeepEqual(stops[0], map[string]any{"op": "task.stop", "task": x, "reason": "canceled"}) {
			t.Errorf("rootd got %v", b.sent.reqs)
		}
	})
}

// #957: whatever ends a task ends what it sent in the same write. The fake rootd names only the task that it stops, and after a
// restart it still lists the child: agentboxd then has it stopped too.
func TestEveryEnd(t *testing.T) {
	b := newBusRig(t)
	revoke := func(reason string) func(a, p *task) { return func(_, p *task) { b.revoke(p.id, reason) } }
	update := func(state string) func(a, p *task) { return func(_, p *task) { b.update(p, p.id, state, "") } }
	posts := func(exit int) func(a, p *task) {
		return func(_, p *task) { call(t, b.s, p, post(fmt.Sprintf(`{"exit":%d,"output":"","outputLen":0}`, exit))) }
	}
	var a, p, c, beside *task
	tree := func() {
		a = b.human("claude")
		p, beside = b.child(a, "codex", ""), b.child(a, "gemini", "")
		c = b.child(p, "gemini", "")
	}
	// ended waits for the end of p, and reads both rows at once: no write may have ended one without the other
	ended := func(name, want string) {
		t.Helper()
		var parent, child string
		var at int64
		eventually(t, name, func() bool {
			if err := b.s.state.Read().QueryRow(`SELECT p.state || ' ' || coalesce(p.reason, ''), c.state || ' ' || coalesce(c.reason, ''), coalesce(p.ended_at, 0)
				FROM tasks p JOIN tasks c ON c.id = ? WHERE p.id = ?`, c.id, p.id).Scan(&parent, &child, &at); err != nil {
				t.Fatal(err)
			}
			return at != 0
		})
		if parent != want || child != "canceled parent_stopped" || row(t, b.s, beside.id).Ended != 0 || row(t, b.s, a.id).Ended != 0 {
			t.Errorf("%s: the parent is %q, want %q, its child %q, and what is beside and above it %q and %q", name, parent, want, child,
				end(row(t, b.s, beside.id)), end(row(t, b.s, a.id)))
		}
	}
	for name, e := range map[string]struct {
		end  func(a, p *task)
		want string // the end of p
	}{
		"a cancel":                   {func(a, p *task) { b.cancel(a, p.id) }, "canceled "},
		"an output":                  {posts(0), "completed "},
		"the output of a failed one": {posts(1), "failed "},
		"it completed itself":        {update("COMPLETED"), "completed "},
		"it failed itself":           {update("FAILED"), "failed "},
		"completed":                  {revoke("completed"), "completed "},
		"canceled":                   {revoke("canceled"), "canceled "},
		"failed":                     {revoke("failed"), "failed "},
		"no reason":                  {revoke(""), "failed "},
		"parent_stopped":             {revoke("parent_stopped"), "canceled parent_stopped"},
		"timeout":                    {revoke("timeout"), "failed timeout"},
		"deadline":                   {revoke("deadline"), "failed deadline"},
		"reboot":                     {revoke("reboot"), "failed reboot"},
		"its agent is removed": {func(_, _ *task) {
			b.s.Control([]byte(`{"call":"agent.retire","agent":"codex","n":2}`))
			b.mu.Lock()
			defer b.mu.Unlock()
			b.uids["codex"] = 4 // no later agent gets the old number
		}, "failed "},
	} {
		tree()
		e.end(a, p)
		ended(name, e.want)
	}

	tree()
	var again rootdLog
	list := struct {
		OK    bool  `json:"ok"`
		Tasks []reg `json:"tasks"`
	}{OK: true}
	for _, tk := range []*task{a, beside, c} {
		list.Tasks = append(list.Tasks, b.known[tk.id])
	}
	line, _ := json.Marshal(list)
	eventually(t, "the records of the cancel", func() bool { return len(opRows(t, b.s)) == 0 })
	for _, tk := range []*task{a, beside, p, c} {
		b.s.revoke(tk.id) // the old agentboxd is gone
	}
	b.s = restart(t, b.s, func(r map[string]any) ([]byte, error) { again.add(r); return []byte(okReply), nil }, b.l.serve, b.serve)
	if err := b.s.Rebind(line); err != nil {
		t.Fatal(err)
	}
	ended("rootd has no such task any more", "failed agentboxd_restart")
	if b.s.Live(c.id) || !b.s.Live(beside.id) {
		t.Errorf("after the restart the child has a socket: %v, and the task beside its parent: %v", b.s.Live(c.id), b.s.Live(beside.id))
	}
	go b.s.Keep(t.Context())
	eventually(t, "the stop of the child", func() bool { return again.count() > 0 })
	time.Sleep(20 * time.Millisecond)
	if stops := again.stops(c.id); again.count() != 1 || len(stops) != 1 || stops[0]["reason"] != "parent_stopped" {
		t.Errorf("after the restart rootd got %v", again.reqs)
	}
}

// #957: a task whose end rootd has named, and whose row doesn't have that yet, has ended: it can't be canceled, and the end of
// a task above it changes nothing about how it ended.
func TestCancelNamed(t *testing.T) {
	b := newBusRig(t)
	a := b.human("claude")
	p := b.child(a, "codex", "")
	c := b.child(p, "gemini", "")
	b.s.named(c.id, bus.Ending{State: bus.Failed, Reason: "deadline"})
	before, sent, free := row(t, b.s, c.id), b.sent.count(), hold(t, b.s, nil)
	if r := b.cancel(p, c.id); said(r) != "BUS_REFUSED{not_cancelable} gate" || !reflect.DeepEqual(row(t, b.s, c.id), before) || b.sent.count() != sent {
		t.Errorf("a cancel after rootd named the end, while another write runs: %s, the row is %+v, and rootd got %d requests", said(r), row(t, b.s, c.id), b.sent.count()-sent)
	}
	free()
	if r := b.cancel(a, p.id); said(r) != "ok" || end(row(t, b.s, p.id)) != "canceled " || end(row(t, b.s, c.id)) != "failed deadline" {
		t.Errorf("the cancel of its parent: %s, the parent is %q and the child %q", said(r), end(row(t, b.s, p.id)), end(row(t, b.s, c.id)))
	}
}

// #957: a task that has ended cancels nothing any more: one whose row is final and that rootd hasn't stopped yet, and two whose
// row is still open, because a revoke has only named its end, or the removal of its agent has only closed its socket. The task
// that they name was sent by another task of their agent, so it isn't below them.
func TestCancelByEnded(t *testing.T) {
	b := newBusRig(t, func(b *busRig) {
		b.onStop = func(*busRig, map[string]any) (string, bool) { return okReply, true } // and yet the task still runs
	})
	a := b.human("claude")
	done, named, closed := b.child(a, "codex", ""), b.child(a, "codex", ""), b.child(a, "codex", "")
	y := b.child(a, "codex", "")
	c := b.child(y, "gemini", "")
	b.update(done, done.id, "COMPLETED", "")
	view := b.s.TaintGet
	b.s.TaintGet = func(holder string) ([]byte, error) { // the call is past the check that its task is live
		switch holder {
		case "task:" + named.id:
			b.s.named(named.id, bus.Ending{State: bus.Canceled})
		case "task:" + closed.id:
			b.s.revoke(closed.id)
		}
		return view(holder)
	}
	before := row(t, b.s, c.id)
	free := hold(t, b.s, nil)
	for name, by := range map[string]*task{"a completed one": done, "one with a named end": named, "one without a socket": closed} {
		if r := b.cancel(by, c.id); said(r) != "TASK_ENDED gate" {
			t.Errorf("the cancel by %s, while another write runs: %s", name, said(r))
		}
	}
	free()
	if r := row(t, b.s, c.id); !reflect.DeepEqual(r, before) || len(b.sent.stops(c.id)) != 0 {
		t.Errorf("the task is %+v, and it was %+v; rootd got the stops %v", r, before, b.sent.stops(c.id))
	}
	if row(t, b.s, named.id).Ended != 0 || row(t, b.s, closed.id).Ended != 0 {
		t.Error("a row ended that this test wants open")
	}
	if r := b.cancel(y, c.id); said(r) != "ok" {
		t.Errorf("the cancel by the task that sent it: %s", said(r))
	}
}

// #957: while a cancel waits for its turn to write, the task that asked for it can end, or the one that it names. That end comes
// first then, also if a revoke has only named it.
func TestCancelBesideEnd(t *testing.T) {
	for _, c := range []struct{ name, task, want string }{
		{"the one that cancels", reader, "TASK_ENDED gate"},
		{"the one that it cancels", busItem, "BUS_REFUSED{not_cancelable} gate"},
	} {
		for how, final := range map[string]bool{"its row is final": true, "a revoke names its end": false} {
			t.Run(c.name+" ends, "+how, func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					b := newBare(t)
					above := b.task(ids.New(ids.Task), "claude", "", bus.Working, "human:boxadmin")
					by := b.task(reader, "claude", "", bus.Working, "human:boxadmin")
					b.task(busItem, "codex", above.id, bus.Working, above.chain...)
					want := map[string]string{above.id: "working ", reader: "working ", busItem: "working "}
					free := hold(t, b.s, func(tx *sql.Tx) (err error) {
						if final {
							_, err = b.s.end(tx, c.task, bus.Completed, "")
						} else {
							b.s.named(c.task, bus.Ending{State: bus.Completed})
						}
						return err
					})
					got := make(chan string, 1)
					go func() {
						defer close(got) // also if the reply is none
						got <- said((&busRig{T: t, s: b.s}).cancel(by, busItem))
					}()
					synctest.Wait()
					if len(got) != 0 {
						t.Error("the cancel didn't wait for its turn")
					}
					free()
					if r := <-got; r != c.want {
						t.Errorf("the cancel: %s, want %s", r, c.want)
					}
					synctest.Wait()
					if final {
						want[c.task] = "completed "
					}
					for id, w := range want {
						if r := end(row(t, b.s, id)); r != w {
							t.Errorf("the row of %s is %q, want %q", id, r, w)
						}
					}
					if b.sent.count() != 0 || len(opRows(t, b.s)) != 0 {
						t.Errorf("rootd got %v, and the records of %v wait", b.sent.reqs, opRows(t, b.s))
					}
				})
			})
		}
	}
}

// #957: a revoke of the task that asked comes first too if it comes while the cancel writes its rows. That task is below the one
// that it cancels here: else its own row would have the end that the revoke names, and the row above it a cancel that it asked
// for after that end. With no revoke the same cancel works.
func TestCancelRevokedMeanwhile(t *testing.T) {
	for revoked, want := range map[bool][]string{
		true:  {"TASK_ENDED gate", "working ", "working "},
		false: {"ok", "canceled ", "canceled parent_stopped"},
	} {
		t.Run(fmt.Sprint(revoked), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				b := newBare(t)
				a := b.task(ids.New(ids.Task), "claude", "", bus.Working, "human:boxadmin")
				x := b.task(busItem, "codex", a.id, bus.Working, a.chain...)
				by := b.task(reader, "claude", x.id, bus.Working, x.chain...)
				b.s.parts = append(b.s.parts, storePart{ended: func(*sql.Tx, string) error {
					if revoked {
						b.s.named(by.id, bus.Ending{State: bus.Failed, Reason: "deadline"})
					}
					return nil
				}})
				r := said((&busRig{T: t, s: b.s}).cancel(by, x.id))
				synctest.Wait()
				if got := []string{r, end(row(t, b.s, x.id)), end(row(t, b.s, by.id))}; !slices.Equal(got, want) || end(row(t, b.s, a.id)) != "working " {
					t.Errorf("the answer and the rows are %q, want %q, and the one above is %q", got, want, end(row(t, b.s, a.id)))
				}
				if stops := b.sent.count(); (stops != 0) == revoked || len(opRows(t, b.s)) != 0 {
					t.Errorf("rootd got %v, and the records of %v wait", b.sent.reqs, opRows(t, b.s))
				}
			})
		})
	}
}

// #957: a send beside the cancel of its sender, and rootd says yes both times. If the cancel comes first, there is no child. If
// the send does, the child ends with its sender, and the start that is on its way gets no socket.
func TestCancelBesideSend(t *testing.T) {
	const send = `{"to":"gemini","message":{"parts":[{"text":"do it"}]}}`
	for _, first := range []string{"the cancel", "the send"} {
		t.Run(first, func(t *testing.T) {
			var a *task
			var sender atomic.Pointer[task]
			cancel := func(b *busRig) {
				if r := b.cancel(a, sender.Load().id); said(r) != "ok" {
					b.Errorf("the cancel: %s", said(r))
				}
			}
			b := newBusRig(t, func(b *busRig) {
				b.onStop = func(*busRig, map[string]any) (string, bool) { return okReply, true } // and yet the sender still runs
				b.onSend = func(r map[string]any) []byte {
					if x := sender.Load(); x != nil && r["task"] == x.id && first == "the cancel" {
						cancel(b)
					}
					return nil
				}
				b.onStart = func(b *busRig, id string) string {
					if sender.Load() == nil {
						b.register(id)
						return okReply
					}
					cancel(b)
					if rep := b.register(id); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "has ended") || b.s.Live(id) {
						b.Errorf("a register after the end: %v", rep)
					}
					return `{"ok":false,"reason":"gate"}`
				}
			})
			a = b.human("claude")
			x := b.child(a, "codex", "")
			sender.Store(x)
			r := call(t, b.s, x, req("bus.task.send", send))
			if first == "the cancel" {
				kids, err := bus.Children(b.s.state.Read(), x.id)
				if said(r) != "BUS_REFUSED{parent_ended} gate" || err != nil || len(kids) != 0 {
					t.Errorf("the send: %s, and the children are %v (%v)", said(r), kids, err)
				}
				time.Sleep(10 * time.Millisecond)
				if n := len(b.sent.of("task.start", "")); n != 2 {
					t.Errorf("rootd got %d starts, not those of the two tasks", n)
				}
				return
			}
			res, _ := r.Result["result"].(map[string]any)
			id, _ := res["taskId"].(string)
			if said(r) != "ok" || id == "" {
				t.Fatalf("the send: %s", said(r))
			}
			eventually(t, "the refused start of the child", func() bool {
				if row(t, b.s, id).Ended == 0 { // its end comes while rootd has the start
					return false
				}
				_, starting := b.s.starts.Load(id)
				return !starting
			})
			if got := end(row(t, b.s, id)); got != "canceled parent_stopped" {
				t.Errorf("after its start was refused the child is %q", got)
			}
		})
	}
}

// #957: a child whose start rootd refuses while its sender ends. rootd has named an end for the child, but not said yet that it
// never ran. The child ends with its sender then, and its row doesn't change once it is final.
func TestEndBesideStart(t *testing.T) {
	var sender atomic.Pointer[task]
	var final atomic.Pointer[bus.Task]
	b := newBusRig(t, func(b *busRig) {
		b.onStart = func(b *busRig, id string) string {
			x := sender.Load()
			if x == nil {
				b.register(id)
				return okReply
			}
			b.revoke(id, "")
			call(b.T, b.s, x, post(`{"exit":0,"output":"","outputLen":0}`))
			r := row(b.T, b.s, id)
			final.Store(&r)
			return `{"ok":false,"reason":"launch_failed"}`
		}
	})
	x := b.human("claude")
	sender.Store(x)
	r := call(t, b.s, x, req("bus.task.send", `{"to":"gemini","message":{"parts":[{"text":"do it"}]}}`))
	res, _ := r.Result["result"].(map[string]any)
	id, _ := res["taskId"].(string)
	if said(r) != "ok" || id == "" {
		t.Fatalf("the send: %s", said(r))
	}
	eventually(t, "the refused start of the child", func() bool {
		_, starting := b.s.starts.Load(id)
		return final.Load() != nil && !starting
	})
	if was, is := *final.Load(), row(t, b.s, id); end(was) != "canceled parent_stopped" || !reflect.DeepEqual(is, was) {
		t.Errorf("after the end of its sender the child was %+v, and after rootd's answer it is %+v", was, is)
	}
}

// #957: a task that has ended gets no task.start.
func TestStartEnded(t *testing.T) {
	b := newBusRig(t)
	id, sent := ids.New(ids.Task), b.sent.count()
	insert(t, b.s, id)
	b.known[id] = reg{Task: id} // as after a send, so the rig sees that it never starts
	exec(t, b.s, `UPDATE tasks SET state = 'canceled', ended_at = 5 WHERE id = ?`, id)
	before := row(t, b.s, id)
	if _, err := b.s.launch(before); !errors.Is(err, bus.ErrEnded) || b.sent.count() != sent || !reflect.DeepEqual(row(t, b.s, id), before) {
		t.Errorf("the start: %v, rootd got %d requests, and the row is %+v", err, b.sent.count()-sent, row(t, b.s, id))
	}
}

// #957: the stop of a canceled task goes out until rootd has it, and no longer. The cancel waits for none of that, and a stop
// that hangs holds up no other.
func TestCancelStop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newBare(t)
		a := b.task(reader, "claude", "", bus.Working, "human:boxadmin")
		x, y := b.task(ids.New(ids.Task), "codex", a.id, bus.Working, a.chain...), b.task(ids.New(ids.Task), "codex", a.id, bus.Working, a.chain...)
		hang := make(chan struct{})
		b.s.Forward = func(r map[string]any) ([]byte, error) {
			b.sent.add(r)
			if r["task"] == y.id {
				<-hang
				return []byte(okReply), nil
			}
			switch len(b.sent.stops(x.id)) {
			case 1:
				return nil, errors.New("connect: connection refused")
			case 2:
				return []byte(`{"ok":false,"reason":"stopping"}`), nil
			case 3:
				return []byte(`{"ok":false,"reason":"registry"}`), nil
			}
			return []byte(okReply), nil
		}
		t0 := time.Now()
		for _, tk := range []*task{y, x} {
			if r := (&busRig{T: t, s: b.s}).cancel(a, tk.id); said(r) != "ok" || time.Since(t0) != 0 || end(row(t, b.s, tk.id)) != "canceled " {
				t.Errorf("a cancel while rootd is away: %s after %v, and the row is %q", said(r), time.Since(t0), end(row(t, b.s, tk.id)))
			}
		}
		for n := 1; n <= 4; n++ {
			synctest.Wait()
			if got := len(b.sent.stops(x.id)); got != n || len(b.sent.stops(y.id)) != 1 {
				t.Errorf("after %v rootd got %d stops of the one, and %d of the one that hangs", time.Since(t0), got, len(b.sent.stops(y.id)))
			}
			time.Sleep(b.s.stopEvery)
		}
		time.Sleep(time.Minute)
		close(hang)
		time.Sleep(time.Minute)
		if len(b.sent.stops(x.id)) != 4 || len(b.sent.stops(y.id)) != 1 {
			t.Errorf("once rootd has both stops, it got %v", b.sent.reqs)
		}
		for _, r := range b.sent.reqs {
			if r["op"] != "task.stop" || r["reason"] != "canceled" || len(r) != 3 {
				t.Errorf("rootd got %v", r)
			}
		}
	})
}

// #957: a new agentboxd goes on with the stop of a task that was canceled before it started. It names the row's end, and
// neither that task nor one below it gets a socket.
func TestCancelStopRestart(t *testing.T) {
	b := newBusRig(t, func(b *busRig) {
		b.onStop = func(*busRig, map[string]any) (string, bool) { return "", true } // rootd is away
	})
	b.s.stopEvery = time.Hour // that agentboxd sends no second one
	a := b.human("claude")
	x := b.child(a, "codex", "")
	c := b.child(x, "gemini", "")
	if r := b.cancel(a, x.id); said(r) != "ok" {
		t.Fatalf("the cancel: %s", said(r))
	}
	eventually(t, "the first stop, and both records", func() bool { return len(b.sent.stops(x.id)) == 1 && len(opRows(t, b.s)) == 0 })
	line, _ := json.Marshal(map[string]any{"ok": true, "tasks": []reg{b.known[a.id], b.known[x.id], b.known[c.id]}})
	for _, tk := range []*task{a, x, c} {
		b.s.revoke(tk.id) // the old agentboxd is gone
	}
	var again rootdLog
	n := restart(t, b.s, func(r map[string]any) ([]byte, error) {
		again.add(r)
		if len(again.stops(r["task"].(string))) < 3 {
			return []byte(`{"ok":false,"reason":"registry"}`), nil
		}
		return []byte(okReply), nil
	}, b.l.serve, b.serve)
	if err := n.Rebind(line); err != nil {
		t.Fatal(err)
	}
	if !n.Live(a.id) || n.Live(x.id) || n.Live(c.id) {
		t.Errorf("the sender has a socket: %v, the canceled task: %v, and its child: %v", n.Live(a.id), n.Live(x.id), n.Live(c.id))
	}
	go n.Keep(t.Context())
	eventually(t, "the stops go out until rootd has them", func() bool { return again.count() == 6 })
	time.Sleep(20 * time.Millisecond)
	for id, reason := range map[string]string{x.id: "canceled", c.id: "parent_stopped"} {
		stops := again.stops(id)
		if len(stops) != 3 || slices.ContainsFunc(stops, func(r map[string]any) bool { return r["reason"] != reason }) {
			t.Errorf("rootd got the stops %v, want 3 with the reason %s", stops, reason)
		}
	}
}

// #957: a cancel sends its own two records at once, and no other op's. The row of an op goes once auditd has said in two rounds
// that it has no INTENT of it, and these must stay 10 s apart: the INTENT may still wait on auditd's socket.
func TestCancelOwnRecords(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b, l := newBare(t), newLedger(t)
		l.serve(b.s)
		l.rootd(t, `{"type":"WRITER_ADD","holder":"task:`+reader+`","workspace":"workspace:claude#1"}`)
		a := b.task(reader, "claude", "", bus.Working, "human:boxadmin")
		x := b.task(busItem, "codex", a.id, bus.Working, a.chain...)
		late := bus.OwnOp{ID: ids.New(ids.Op), Name: "bus.task.update", Task: a.id, Done: true}
		if err := b.s.write(func(tx *sql.Tx) error { return bus.PutOp(tx, late) }); err != nil {
			t.Fatal(err)
		}
		time.Sleep(time.Second) // a round sends the oldest first
		var tries atomic.Int32
		l.set(func(rec map[string]any, send func() error) error {
			if rec["opId"] == late.ID {
				tries.Add(1)
			}
			return send()
		})
		op, _ := (&busRig{T: t, s: b.s}).cancel(a, x.id).Result["opId"].(string)
		synctest.Wait() // all that the cancel began is done
		if got := l.record(t, op); got != "1 [executed]" || !slices.Equal(opRows(t, b.s), []string{late.ID}) {
			t.Errorf("auditd has %s of the cancel, and the records of %v wait", got, opRows(t, b.s))
		}
		if n := tries.Load(); n != 0 {
			t.Errorf("the cancel sent the RESULT of another op %d times", n)
		}
	})
}

// #957: a cancel waits for no auditd. Its INTENT and its RESULT wait in the row instead, also over a restart, and go out
// within 10 s of auditd being back. A taint epoch that moved after the cancel's view doesn't hold them up at all.
func TestCancelNoAudit(t *testing.T) {
	for name, broken := range map[string]func(back chan struct{}) error{
		"its socket is missing": func(chan struct{}) error { return fmt.Errorf("%w: connection refused", audit.ErrNotSent) },
		"it never answers": func(back chan struct{}) error {
			select {
			case <-back: // its connection ends
			case <-time.After(10 * time.Second): // as audit.Send
			}
			return errors.New("audit: no reply: i/o timeout")
		},
		"its disk is full": func(chan struct{}) error { return &audit.NACK{Code: audit.CodeDiskFull} },
		"an epoch moved":   nil,
	} {
		for _, restarted := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s, and agentboxd restarts: %v", name, restarted), func(t *testing.T) {
				synctest.Test(t, func(t *testing.T) {
					b, l, back := newBare(t), newLedger(t), make(chan struct{})
					serve := func(s *Server) {
						l.serve(s)
						view := s.TaintGet
						s.TaintGet = func(holder string) ([]byte, error) {
							select {
							case <-back:
							default:
								if broken != nil {
									time.Sleep(2 * time.Second) // agentboxd's limit for a view
									return nil, errors.New("i/o timeout")
								}
							}
							v, err := view(holder)
							l.rootd(t, `{"type":"TAINT","subject":"`+holder+`","source":"evil.example:443"}`)
							return v, err
						}
					}
					serve(b.s)
					l.rootd(t, `{"type":"WRITER_ADD","holder":"task:`+reader+`","workspace":"workspace:claude#1"}`)
					if broken != nil {
						l.set(func(_ map[string]any, send func() error) error {
							select {
							case <-back:
								return send()
							default:
								return broken(back)
							}
						})
					}
					a := b.task(reader, "claude", "", bus.Working, "human:boxadmin")
					x := b.task(busItem, "codex", a.id, bus.Working, a.chain...)
					keep := func(s *Server) context.CancelFunc {
						ctx, stop := context.WithCancel(t.Context())
						go s.Keep(ctx)
						return stop
					}
					stop := keep(b.s)
					defer func() { stop() }()
					synctest.Wait()

					t0 := time.Now()
					r := (&busRig{T: t, s: b.s}).cancel(a, x.id)
					took, policy := time.Since(t0), time.Duration(0)
					if broken != nil {
						policy = 2 * time.Second // the view, which every operation asks for first
					}
					synctest.Wait()
					if stops := b.sent.stops(x.id); said(r) != "ok" || took != policy || end(row(t, b.s, x.id)) != "canceled " || len(stops) != 1 || stops[0]["reason"] != "canceled" {
						t.Errorf("the cancel: %s after %v, want %v, the row is %q, and rootd got %v", said(r), took, policy, end(row(t, b.s, x.id)), stops)
					}
					op, _ := r.Result["opId"].(string)
					has := func() string { return fmt.Sprint(l.record(t, op), len(opRows(t, b.s))) }
					want := "0 []1" // the row alone has it
					if broken == nil {
						want = "1 [executed]0"
					}
					if got := has(); got != want {
						t.Errorf("at the answer auditd has %s, want %s", got, want)
					}
					if restarted {
						stop()
						n := &Server{Forward: b.s.Forward, tasks: map[string]*task{}}
						n.Policy.Store(appendixD())
						serve(n)
						if err := n.UseState(b.s.state); err != nil {
							t.Fatal(err)
						}
						b.s, stop = n, keep(n)
					}
					time.Sleep(time.Minute)
					if got := has(); got != want {
						t.Errorf("a minute later auditd has %s, want %s", got, want)
					}
					close(back)
					time.Sleep(10 * time.Second)
					synctest.Wait()
					if got := has(); got != "1 [executed]0" {
						t.Errorf("10 s after auditd is back it has %s", got)
					}
					in := l.chain(t, "INTENT")
					if len(in) != 1 {
						t.Fatalf("auditd has the INTENTs %v", in)
					}
					if ts, _ := in[0]["ts"].(float64); int64(ts) < t0.UnixMilli() || int64(ts) > t0.Add(took).UnixMilli() {
						t.Errorf("the INTENT is of %v, and the cancel of %v", int64(ts), t0.UnixMilli())
					}
					delete(in[0], "ts")
					if want := map[string]any{"opId": op, "name": "bus.task.cancel", "agent": "claude", "task": a.id,
						"chain": []any{"human:boxadmin", "agent:claude"}, "args": map[string]any{"taskId": x.id}, "taintEpochs": map[string]any{}}; !reflect.DeepEqual(in[0], want) {
						t.Errorf("the INTENT is %v, want %v", in[0], want)
					}
				})
			})
		}
	}
}
