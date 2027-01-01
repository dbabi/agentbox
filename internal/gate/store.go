package gate

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/bus"
	"agentbox/internal/rootd/accounts"
)

// errStore marks a registration that failed at state.db: a start that went on would leave the task without its socket.
var errStore = errors.New("the task's row")

// storePart is what one of agentboxd's stores does at the end of a task, for agent.retire, and at a sweep. Each store
// adds its own to Server.parts before agentboxd starts. A func that is nil does nothing.
type storePart struct {
	ended  func(tx *sql.Tx, task string) error // runs in the transaction that ends a row
	retire func(agent string, n int) error     // a part of agent.retire; an error refuses agent.add
	sweep  func(now time.Time) error           // at the start and once a day
}

// UseState has s keep its tasks in db, which is state.db.
func (s *Server) UseState(db *bus.DB) error {
	if err := db.Write(context.Background(), bus.Create); err != nil {
		return err
	}
	s.state, s.ends, s.stopEvery, s.endEvery, s.oweEvery, s.storeWait = db, map[string]bus.Ending{}, time.Second, 30*time.Second, 10*time.Second, 10*time.Second
	s.replyWait, s.facts = 5*time.Second, make(chan struct{}, 1)
	s.parts = append(s.parts, storePart{
		retire: func(agent string, n int) error {
			gone := executor(agent, uint32(accounts.UIDBase+n))
			err := s.eachOpen(func(tx *sql.Tx, t bus.Task) error {
				if t.Executor != gone {
					return nil
				}
				_, err := s.end(tx, t.ID, bus.Failed, "")
				return err
			})
			if err != nil {
				return err
			}
			// only now: with its tasks ended, nobody can send it one more message, nor it anybody
			return s.state.Write(context.Background(), func(tx *sql.Tx) error { return bus.DropMail(tx, gone) })
		},
		sweep: func(now time.Time) error { // bus.keep_days is how long a row stays after its end, with the prompt and the answer
			b, err := budgets.Read(cmp.Or(s.Budgets, budgets.Path))
			if err != nil {
				return fmt.Errorf("no row of a task is deleted: %w", err)
			}
			return db.Sweep(now, func(tx *sql.Tx) error {
				if err := bus.Drop(tx, now.UnixMilli()-b.Get("bus.keep_days")*dayMs); err != nil {
					return err
				}
				return bus.DropDays(tx, utcDay(now))
			})
		},
	})
	return nil
}

// executor is the agent in a task's row, <agent>#<N>. N comes from its uid: a new agent of a removed one's name has another.
func executor(agent string, uid uint32) string {
	return strings.TrimPrefix(accounts.WorkspaceSubject(agent, int(uid)), "workspace:")
}

// write is a write of a task's row that an answer waits for, such as one to a dispatch: rootd waits 90 s (svcWait there).
func (s *Server) write(f func(*sql.Tx) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), s.storeWait)
	defer cancel()
	return s.state.Write(ctx, f)
}

// start stores t's row, with its prompt, before it launches the task, and returns rootd's answer.
func (s *Server) start(t bus.Task) (map[string]any, error) {
	t.State = bus.Submitted
	if err := s.write(func(tx *sql.Tx) error { return bus.Insert(tx, t) }); err != nil {
		return nil, fmt.Errorf("the task can't be stored, so it doesn't start: %w", err)
	}
	return s.launch(t)
}

// launch asks rootd to start t, whose row is stored, with origin t.Origin, and returns rootd's answer. No transaction is
// open while it waits, because rootd registers the task in that time, and revokes it if the start fails. A task that rootd
// refuses ends as start_refused. So does one with no answer, which rootd may still start: agentboxd stops it. The end that a
// revoke names meanwhile goes into the row only after this, so no reader gets a refused start without its reason.
//
// A bus task that was canceled before this, or whose parent has ended, gets no task.start. This only saves rootd the work, so
// a row that can't be read is no reason to stop here: register refuses the start of a task that has ended, however late.
func (s *Server) launch(t bus.Task) (map[string]any, error) {
	if row, err := bus.Head(s.state.Read(), t.ID); err == nil && row.Ended != 0 {
		return nil, bus.ErrEnded
	}
	answered := make(chan struct{})
	s.starts.Store(t.ID, answered)
	defer func() { s.starts.Delete(t.ID); close(answered) }()
	agent := bus.Name(t.Executor)
	line, err := s.Forward(map[string]any{"op": "task.start", "task": t.ID, "agent": agent, "origin": t.Origin})
	var r map[string]any
	if err == nil {
		err = json.Unmarshal(line, &r)
	}
	if err == nil && r["ok"] == true {
		// a row that stays submitted loses nothing: its prompt is served all the same
		if err := s.write(func(tx *sql.Tx) error { return bus.Started(tx, t.ID) }); err != nil {
			log.Printf("task %s: its row still says submitted: %v", t.ID, err)
		}
		log.Printf("task %s (agent %s, %s) started, tainted %v, origin %s", t.ID, agent, t.CLI, r["tainted"], t.Origin)
		return r, nil
	}
	s.named(t.ID, bus.Ending{State: bus.Failed, Reason: "start_refused"})
	s.settle(t.ID, func(tx *sql.Tx) error {
		if _, err := s.end(tx, t.ID, bus.Failed, "start_refused"); err != nil {
			return err
		}
		return bus.NotStarted(tx, t.ID)
	})
	if err != nil {
		go s.stopAgain(t.ID)
		return nil, fmt.Errorf("rootd: %w", err)
	}
	return r, nil
}

// startTask is start for a caller that only needs to know whether the task runs.
func (s *Server) startTask(t bus.Task) error {
	r, err := s.start(t)
	if err == nil && r["ok"] != true {
		err = fmt.Errorf("rootd refused it: %v", r)
	}
	return err
}

// named has task count as ended from now on, though its row says so only later. The first end wins.
func (s *Server) named(task string, e bus.Ending) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.ends[task]; !ok {
		s.ends[task] = e
	}
}

// isNamed reports whether task counts as ended though its row doesn't say so yet.
func (s *Server) isNamed(task string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.ends[task]
	return ok
}

// end ends task's row in tx, each open row below it (bus.End), and each store's part of those tasks. Every end of a task goes
// through here. The first end wins, so one that was named and isn't in its row yet goes in instead. Only a task below whose
// start rootd hasn't answered ends with task all the same: whether that start failed isn't known yet, and a final row never
// changes. It returns how many tasks ended, and 0 if task had ended already, by its row or by such a name.
func (s *Server) end(tx *sql.Tx, task, state, reason string) (int, error) {
	ends := map[string]bus.Ending{task: {State: state, Reason: reason}}
	s.mu.Lock()
	_, named := s.ends[task]
	for id, e := range s.ends {
		if _, starting := s.starts.Load(id); id == task || !starting {
			ends[id] = e
		}
	}
	s.mu.Unlock()
	ended, err := bus.End(tx, task, ends)
	for _, id := range ended {
		for _, p := range s.parts {
			if err == nil && p.ended != nil {
				err = p.ended(tx, id)
			}
		}
	}
	if named {
		return 0, err
	}
	return len(ended), err
}

// eachOpen runs f on each open row that has an executor, in one transaction.
func (s *Server) eachOpen(f func(*sql.Tx, bus.Task) error) error {
	return s.state.Write(context.Background(), func(tx *sql.Tx) error {
		open, err := bus.Unended(tx)
		for _, t := range open {
			if err == nil {
				err = f(tx, t)
			}
		}
		return err
	})
}

// restarted brings the open rows up to date with live, the tasks that rootd has after a restart, each with the reason for
// which rootd is stopping it, if it is. A task that isn't there ended while agentboxd was down, one that rootd is stopping
// ends as its revoke would end it, which the last run may have lost (#1098), and any other was started.
func (s *Server) restarted(live map[string]string) error {
	return s.eachOpen(func(tx *sql.Tx, t bus.Task) error {
		stopping, ok := live[t.ID]
		if ok && stopping == "" {
			return bus.Started(tx, t.ID)
		}
		e := bus.Ending{State: bus.Failed, Reason: "agentboxd_restart"}
		if ok {
			e = ending(stopping)
		}
		_, err := s.end(tx, t.ID, e.State, e.Reason)
		return err
	})
}

// ending is how a task's row ends for reason, which is rootd's word for the task's end.
func ending(reason string) bus.Ending {
	switch reason {
	case "completed":
		return bus.Ending{State: bus.Completed}
	case "canceled":
		return bus.Ending{State: bus.Canceled}
	case "parent_stopped":
		return bus.Ending{State: bus.Canceled, Reason: reason}
	case "timeout", "deadline", "reboot":
		return bus.Ending{State: bus.Failed, Reason: reason}
	}
	return bus.Ending{State: bus.Failed} // failed, or no reason
}

// settle writes f, which ends task's row, and returns after the first try. rootd says how a task ended only once, so a
// write that fails is tried again every endEvery. A closed state.db takes no more writes: agentboxd is ending, and restarted
// ends the row at the next start.
func (s *Server) settle(task string, f func(*sql.Tx) error) {
	if err := s.state.Write(context.Background(), f); errors.Is(err, bus.ErrClosed) {
		return
	} else if err != nil {
		log.Printf("task %s: its end isn't stored, again in %v: %v", task, s.endEvery, err)
		time.AfterFunc(s.endEvery, func() { s.settle(task, f) })
		return
	}
	s.mu.Lock()
	delete(s.ends, task) // the row has it
	s.mu.Unlock()
}

// revokeFor is revoke, and ends task's row for the reason that rootd's revoke names, also where the task has no socket. The
// end counts from before the socket closes, so a post that comes to the row after that changes nothing. It is written in
// the background: rootd waits for the revoke's answer while it stops the task, and a slow disk must not hold that up.
func (s *Server) revokeFor(task, reason string) bool {
	e := ending(reason)
	s.named(task, e)
	had := s.revoke(task)
	start, starting := s.starts.Load(task)
	go func() {
		if starting {
			<-start.(chan struct{})
		}
		s.settle(task, func(tx *sql.Tx) error { _, err := s.end(tx, task, e.State, e.Reason); return err })
	}()
	return had
}

// stopTask has rootd stop task, whose row is final. It returns after the first try, and sends the stop again every
// stopEvery until rootd answers ok or no_task. Each task has its own loop, so a slow stop holds up no other.
func (s *Server) stopTask(task, reason string) {
	err := s.sendStop(task, reason)
	if err == nil {
		return
	}
	log.Printf("task %s: task.stop: %v; again every %v until rootd has it", task, err, s.stopEvery)
	go func() {
		for err != nil {
			time.Sleep(s.stopEvery)
			err = s.sendStop(task, reason)
		}
		log.Printf("task %s: task.stop: rootd has it", task)
	}()
}

// sendStop is one task.stop, with what the row keeps of the task's result: the hash and length of the post, its denials,
// and the isolation check that failed or the CLI below its floor. So a stop sent after a restart is the one that the restart
// cut short. A row that is gone has nothing left to send.
func (s *Server) sendStop(task, reason string) error {
	t, err := bus.Get(s.state.Read(), task)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	stop := map[string]any{"op": "task.stop", "task": task, "reason": reason}
	if t.Result != nil {
		var r bus.Result
		if err := json.Unmarshal(t.Result, &r); err != nil {
			return err
		}
		stop["result"], stop["reported"] = map[string]any{"sha256": r.SHA256, "len": r.Len}, r.Denials
		if r.Probe != "" {
			stop["probe"] = r.Probe
		}
		if r.CLIBelowFloor != nil {
			stop["cliBelowFloor"] = r.CLIBelowFloor
		}
	}
	if err = taken(s.Forward(stop)); err == nil && t.Result != nil {
		if err := s.state.Write(context.Background(), func(tx *sql.Tx) error { return bus.Stopped(tx, task) }); err != nil {
			log.Printf("task %s: rootd gets its task.stop once more after the next start: %v", task, err)
		}
	}
	return err
}

// stopAgain is the task.stop of a task that rootd may still run though its row is final, with the reason in its row.
func (s *Server) stopAgain(task string) {
	reason := bus.Failed
	switch t, err := bus.Get(s.state.Read(), task); {
	case err != nil:
	case t.Reason == "timeout" || t.Reason == "deadline" || t.Reason == "parent_stopped":
		reason = t.Reason
	case t.Ended != 0:
		reason = t.State
	}
	s.stopTask(task, reason)
}

// Keep is agentboxd's own upkeep once it is ready, until ctx ends: what the last run still owed rootd, which is the
// task.stop of each task in owed and each canary report, then the RESULTs that auditd doesn't have, every 10 s, and a
// sweep of each store, now and once a day.
func (s *Server) Keep(ctx context.Context) {
	for _, id := range s.owed {
		go s.stopAgain(id)
	}
	s.hitsMu.Lock()
	for _, h := range s.owedHits {
		s.report(h)
	}
	s.hitsMu.Unlock()
	go every(ctx, s.oweEvery, s.sendResults)
	every(ctx, 24*time.Hour, func() { s.sweep(time.Now()) })
}

// every runs f now and each time d has passed since, until ctx ends. A timer runs on the monotonic clock, as bus.DB.Sweep
// needs.
func every(ctx context.Context, d time.Duration, f func()) {
	for ctx.Err() == nil {
		f()
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
}

// sweep deletes from each store what is too old at now.
func (s *Server) sweep(now time.Time) {
	for _, p := range s.parts {
		if p.sweep == nil {
			continue
		}
		if err := p.sweep(now); err != nil {
			log.Printf("sweep: %v", err)
		}
	}
}

// retire is rootd's agent.retire{agent, n}, sent when it removes the agent: each store lets go of what it holds for it. The
// sockets of its tasks close before, so an op that waits for auditd stores nothing afterwards (effect). A call that waits for a
// store runs before a later one is answered: rootd sends that one once it gave up on the first, and then a new agent may take
// the name (#1014). For the same reason a call that rootd gave up on before its turn came does nothing.
func (s *Server) retire(agent string, n int, gaveUp func() bool) error {
	s.retireMu.Lock()
	defer s.retireMu.Unlock()
	if gaveUp() {
		return errors.New("rootd has hung up")
	}
	gone := executor(agent, uint32(accounts.UIDBase+n))
	s.retired.Store(gone, true) // before a store looks for its rows (busSend)
	var open []string
	s.mu.Lock()
	for id, t := range s.tasks {
		if executor(t.agent, t.uid) == gone {
			open = append(open, id)
		}
	}
	s.mu.Unlock()
	for _, id := range open {
		s.revoke(id)
	}
	for _, p := range s.parts {
		if p.retire == nil {
			continue
		}
		if err := p.retire(agent, n); err != nil {
			return err
		}
	}
	return nil
}

// keepPrinted is how long what the CLI of an ended task has printed is still there: who watches it asks once a second. Tests shorten it.
var keepPrinted = time.Minute

// output is rootd's task.output{task, from}, for `agentbox task watch` (#1143): task's state and, while it runs and for keepPrinted more, what
// its CLI has printed from the place from on. at is where that begins: later than from if some is gone.
func (s *Server) output(id string, from int64) map[string]any {
	row, err := bus.Get(s.state.Read(), id)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]any{"ok": false, "reason": "no_task"}
	}
	if err != nil {
		log.Printf("task.output %s: %v", id, err)
		return map[string]any{"ok": false, "error": err.Error()}
	}
	rep := map[string]any{"ok": true, "state": row.State}
	if row.Ended != 0 {
		rep["endedAt"] = row.Ended
	}
	s.mu.Lock()
	t := s.tasks[id]
	s.mu.Unlock()
	if old, ok := s.past.Load(id); ok {
		t = old.(*task)
	}
	if t != nil {
		t.mu.Lock()
		rep["at"], rep["text"] = t.printed.From(max(0, from))
		t.mu.Unlock()
	}
	return rep
}

// result is rootd's task.result{task}, for `agentbox task result`: task's state, and its result once it has one. bus is the
// Task of one that another task sent, as bus.task.get shows it to raise: true but for its output, which result has: rootd's
// reply has no room for a long one twice. children is each task that it sent.
func (s *Server) result(task string) map[string]any {
	t, err := bus.Get(s.state.Read(), task)
	if errors.Is(err, sql.ErrNoRows) {
		return map[string]any{"ok": false, "reason": "no_task"}
	}
	if err != nil {
		log.Printf("task.result %s: %v", task, err)
		return map[string]any{"ok": false, "error": err.Error()}
	}
	rep := map[string]any{"ok": true, "state": t.State}
	if t.Reason != "" {
		rep["reason"] = t.Reason
	}
	if t.Ended != 0 {
		rep["endedAt"] = t.Ended
	}
	if t.Result != nil {
		rep["result"] = t.Result
	}
	if t.Parent != "" {
		a := t.A2A(true, true)
		a.Artifacts = t.Said.Artifacts
		rep["bus"] = a
	}
	sent, err := bus.Children(s.state.Read(), task)
	if err != nil {
		log.Printf("task.result %s: its children: %v", task, err)
		return map[string]any{"ok": false, "error": err.Error()}
	}
	var kids []map[string]any
	for _, c := range sent {
		kids = append(kids, map[string]any{"task": c.ID, "agent": bus.Name(c.Executor), "state": c.State})
	}
	if kids != nil {
		rep["children"] = kids
	}
	return rep
}
