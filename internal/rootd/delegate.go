package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
)

// The bus ops that rootd answers itself (§7, #953): bus.agents.list, and bus.task.send, whose limits, deadline and asks
// hold also when agentboxd is broken, because rootd alone writes the delegation that task.start needs.

// childStates are a delegation's allowed_transitions: each state that bus.task.update takes.
const childStates = `["TASK_STATE_WORKING","TASK_STATE_INPUT_REQUIRED","TASK_STATE_COMPLETED","TASK_STATE_FAILED"]`

// busAgents is bus.agents.list (§5.3): rootd's own read of its ids table, each active agent by its name and nothing else,
// so it taints nothing and writes no INTENT.
func (s *server) busAgents(cedar cedarOutcome, digest string) reply {
	const op = "bus.agents.list"
	if rep := s.ownRead(op, cedar, digest); rep != nil {
		return rep
	}
	names, err := s.activeAgents()
	if err != nil {
		log.Printf("%s: the agents: %v", op, err)
		return deny(floor(ops.EffectFailed, "", op), "floor.db")
	}
	slices.Sort(names)
	rows := make([]map[string]any, len(names))
	for i, n := range names {
		rows[i] = map[string]any{"name": n}
	}
	return reply{"ok": true, "result": map[string]any{"agents": rows}}
}

// childReq is what a send asks for: the agent to run the child, and the asks and the deadline to give it (0: none asked).
type childReq struct {
	to             string
	asks, deadline int64
}

// busSend is bus.task.send (§7): rootd writes the delegation that agentboxd starts the child with. The rules (mayStart) run
// on the read pool first, so a task that repeats a refused call adds no INTENT, and again in the transaction that writes the
// rows. That transaction holds the op's RESULT too (audit_outbox), so a delegation and its record are there together or not
// at all; the RESULT is sent in the background, as task.stop's records are.
func (s *server) busSend(row taskRow, args map[string]any, cedar cedarOutcome, digest string) reply {
	o, _ := ops.Lookup("bus.task.send")
	if rep := s.ownRead(o.Name, cedar, digest); rep != nil {
		return rep
	}
	tainted, epochs, err := s.effectiveTaint(row.task)
	if err != nil {
		log.Printf("%s task %s: taint.get: %v", o.Name, row.task, err)
		return deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_taint")
	}
	if !sameEpochs(epochs, cedar.epochs) {
		return deny(floor(ops.Busy, "", o.Name), "floor.taint_moved") // as floorOp's: Cedar read another taint (#639)
	}
	c := childReq{str(args, "to"), num(args, "asks"), num(args, "deadline")}
	if _, rep := s.mayStart(s.reader(), row, c); rep != nil {
		return rep
	}
	op, rep, moved := s.intent(o, pendingP{args: args, P: approval.P{Name: o.Name, Agent: row.agent, Task: row.task, Chain: row.chain,
		Trace: row.trace, TaintEpochs: epochs}})
	if moved {
		return deny(floor(ops.Busy, "", o.Name), "floor.taint_moved")
	}
	if rep != nil {
		return rep
	}
	sent, rep := s.delegate(o, row, c, tainted, op)
	if rep != nil {
		d, _ := rep["denial"].(ops.Denial)
		s.tasks.auditLater(map[string]any{"type": "RESULT", "opId": op, "status": "failed", "errorCode": d.Code})
		return rep
	}
	go s.tasks.drainAudit()
	return sent
}

// delegate is op's transaction: the rules once more, the delegation of a new task id with the parent's taint, the asks it
// takes from the parent for good, and the RESULT. A refusal or a failure leaves none of them. The answer to the send has the
// number of the child's agent beside the result, for agentboxd alone: its row of the child names the agent as <name>#<N>.
func (s *server) delegate(o ops.Op, row taskRow, c childReq, tainted bool, op string) (sent, refused reply) {
	fail := func(code ops.Code, rule string, err error) (reply, reply) {
		log.Printf("%s %s task %s: no delegation: %v", op, o.Name, row.task, err)
		return nil, deny(floor(code, "", o.Name), rule)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fail(ops.EffectFailed, "floor.db", err)
	}
	defer tx.Rollback()
	dl, rep := s.mayStart(tx, row, c)
	if rep != nil {
		return nil, rep
	}
	out := map[string]any{"taskId": ids.New(ids.Task), "deadline": dl}
	if _, err = tx.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version, asks, tainted) VALUES(?,?,?,?,?,1,?,?)`,
		out["taskId"], row.task, c.to, childStates, dl, c.asks, tainted); err == nil {
		_, err = tx.Exec(`UPDATE task_registry SET asks_granted=asks_granted+? WHERE task=?`, c.asks, row.task)
	}
	var to accounts.Agent
	if err == nil {
		to, err = accounts.Lookup(tx, c.to)
	}
	if err != nil {
		return fail(ops.EffectFailed, "floor.db", err)
	}
	if err := queueAudit(tx, map[string]any{"type": "RESULT", "opId": op, "status": "executed", "outputs": ops.Classify(o.Out, out)}); err != nil {
		return fail(ops.AuditUnavailable, "audit.outbox", err)
	}
	if err := tx.Commit(); err != nil {
		return fail(ops.EffectFailed, "floor.db", err)
	}
	return reply{"ok": true, "opId": op, "result": out, "n": to.N}, nil
}

// mayStart is the rules of a child (§7 Limits), read through q: the first one that fails is the answer, its numbers in
// the detail of its DENY record. It returns the child's deadline: the earliest of the one asked for, its parent's, and
// two hours from now. Every delegation of the parent counts as a child, whatever became of it, so a loop of send and
// cancel gets around no limit; one that no task has started counts at its agent until it expires or is stopped (stopOne).
func (s *server) mayStart(q rowQuerier, row taskRow, c childReq) (deadline int64, rep reply) {
	const op = "bus.task.send"
	refuse := func(what, detail string, n ...any) (int64, reply) {
		return 0, denyBecause(floor(ops.BusRefused, what, op), "floor.bus_"+what, what+": "+fmt.Sprintf(detail, n...))
	}
	failed := func(err error) (int64, reply) {
		log.Printf("%s task %s: its rules: %v", op, row.task, err)
		return 0, deny(floor(ops.EffectFailed, "", op), "floor.db")
	}
	now := s.tasks.now()
	var pdl, left int64
	err := q.QueryRow(`SELECT deadline, asks_budget-asks_used-asks_granted FROM task_registry WHERE task=? AND ended_at IS NULL`, row.task).Scan(&pdl, &left)
	if errors.Is(err, sql.ErrNoRows) { // it ended during this call: one that ended before it gets TASK_ENDED (liveTask)
		return refuse("parent_ended", "task %s has ended", row.task)
	} else if err != nil {
		return failed(err)
	}
	agents := resolve.ChainAgents(row.chain) // a child's hop is their number
	if len(agents) == 0 {
		return failed(fmt.Errorf("its chain is %q", row.chain))
	}
	if len(agents) > maxHops {
		return refuse("hop", "the child would be at hop %d, the limit is %d", len(agents), maxHops)
	}
	var x int
	if err := q.QueryRow(`SELECT 1 FROM ids WHERE kind='agent' AND name=? AND state='active'`, c.to).Scan(&x); errors.Is(err, sql.ErrNoRows) {
		return 0, denyBecause(floor(ops.NotFoundOrNotOwned, "", op), "floor.bus_agent", "agent "+c.to+" is not an active agent")
	} else if err != nil {
		return failed(err)
	}
	if c.to != row.agent && slices.Contains(agents, c.to) {
		return refuse("cycle", "agent %s is in the task's chain, %s", c.to, strings.Join(row.chain, ", "))
	}
	var children, live int64
	if err := q.QueryRow(`SELECT (SELECT count(*) FROM delegations WHERE parent=?1),
		(SELECT count(*) FROM task_registry WHERE trace=?2 AND agent=?3 AND ended_at IS NULL) +
		(SELECT count(*) FROM delegations d JOIN task_registry p ON p.task=d.parent WHERE p.trace=?2 AND d.executor=?3 AND d.expires_at>?4
			AND NOT EXISTS(SELECT 1 FROM task_registry t WHERE t.task=d.task))`, row.task, row.trace, c.to, now).Scan(&children, &live); err != nil {
		return failed(err)
	}
	if children >= maxChildren {
		return refuse("children", "the task has had %d children, the limit is %d", children, maxChildren)
	}
	if live >= maxTraceLive {
		return refuse("children", "agent %s has %d live tasks of trace %s, the limit is %d", c.to, live, row.trace, maxTraceLive)
	}
	deadline = min(pdl, now+DefaultDeadline.Milliseconds())
	if c.deadline != 0 {
		deadline = min(deadline, c.deadline)
	}
	if deadline-now < minDeadline.Milliseconds() {
		return refuse("deadline", "the child would have %d ms, the least is %d", deadline-now, minDeadline.Milliseconds())
	}
	why := ""
	switch {
	case c.asks > left:
		why = fmt.Sprintf("the task gives %d asks and has %d left", c.asks, left)
	case c.asks > 0 && len(agents) == len(row.chain): // its asks would escape ask.daemon_per_day, which counts only daemon tasks'
		why = fmt.Sprintf("the task gives %d asks and no human started it", c.asks)
	}
	if why != "" {
		return 0, denyBecause(floor(ops.AskCap, "task_budget", op), "floor.ask_budget", "task_budget: "+why)
	}
	return deadline, nil
}
