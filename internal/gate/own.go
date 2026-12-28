package gate

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/decide"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// The ops that agentboxd runs itself, the bus (ARCHITECTURE.md §7) and shared memory (§8), have one path (runOwn, #292):
// it has the checks, the taint of a reader, the audit records of a write, the reply times and the scan for the task's
// canary, so a handler does only what is its op's own.

// own has the handler of each such op, and lookups what finds its item. The files of the bus and of memory fill them. An op
// that is in neither is UNKNOWN_OP, or goes to rootd if it is rootd's.
var (
	own     = map[string]ownFunc{}
	lookups = map[string]lookup{} // the same keys
)

// ownFunc is one op's handler: its result, or its denial, which wins over a result beside it.
type ownFunc func(*ownCall) (result any, denial *ops.Denial)

// lookup finds the item that args name, and gives Cedar its resource and, for an update, the task's delegation. It finds a
// fact only if the task could read it now, so it gets the taint view. A missing item has no owner, executor or holder, so
// it takes the same Cedar pass as another agent's. An error says that the store can't be read.
type lookup func(s *Server, t *task, args map[string]any, v taintView) (r policy.Resource, d *policy.Delegation, item any, err error)

// ownCall is one run of a handler.
type ownCall struct {
	ctx     context.Context // ends when the task is revoked
	t       *task
	o       ops.Op
	args    map[string]any         // as ValidateArgs returns them
	item    any                    // what the lookup found; nil for a miss
	view    taintView              // the one view of this run; taintReader updates it
	bound   bool                   // Cedar's workspaceBound: the write or the forget is one of a fact bound to view.bound
	cedar   policy.Decision        // Run, or Ask for memory.write and memory.forget
	unbound func() policy.Decision // Cedar's on the same write by a tainted task and without a binding, which writeFact asks for
	opID    string                 // of the INTENT: effect's, or rootd's after forward
	n       int                    // rootdReply.N, after forward
	receipt time.Time
	after   func(sent bool) // what the handler leaves for when its reply has left, or couldn't

	s     *Server
	set   *policy.Set
	line  int  // the length of the request's line, for forward
	again bool // the path may run once more
	stale bool // the handler asks for that: the task's taint has moved since the view (effect), or it has waited (wait)
	gone  bool // the item has gone since the lookup, so the answer is Cedar's to a missing one
}

// runOwn answers op o, once the task is live and args pass the schema: the scan for the task's canary, the taint view, the
// op's item, Cedar, the risk of a memory write, the handler, the check of its result and the floor of a miss. A Cedar Deny
// ends it before the handler. If effect finds the view out of date, or a read has waited, it starts once more at the policy
// and the view, so that the lookup, Cedar and the handler see the task's new taint.
func (s *Server) runOwn(t *task, r rpcReq, o ops.Op, args map[string]any, line int, receipt time.Time, gd func(ops.Denial, string) []byte, after *func(bool)) []byte {
	refuse := func(d ops.Denial) []byte {
		if d.Op == "" { // countWrite's
			d = d.For(o.Name)
		}
		switch {
		case d.By == "floor": // rootd has recorded and timed it (forward)
		case slices.Contains([]string{ops.InvalidArgs.String(), ops.TaskEnded.String(), ops.BrokerUnavailable.String()}, d.Code):
			return gd(d, "gate.own")
		default:
			d = s.refused(t, d)
			s.hold(d, o.Name, receipt)
		}
		return denied(r.ID, d)
	}
	byCedar := func(d policy.Decision) []byte {
		den := s.cedarDenial(t, o, r.Params, d)
		s.hold(den, o.Name, receipt)
		return denied(r.ID, den)
	}
	if planted(o, args, t.canary) {
		s.canaryHit(t, o.Name)
		return refuse(ops.Deny(ops.ExfilCanary, "", ops.Slots{Op: o.Name, By: "gate"}))
	}
	for again := true; ; again = false {
		set := s.Policy.Load() // on each pass: a read that waited goes by the policy of now
		if set == nil {
			log.Printf("task %s %s: no Cedar policy set", t.id, o.Name)
			return gd(noGate(o.Name), "gate.no_policy")
		}
		sn := s.snapshot(t, set)
		if isMemory(o.Name) {
			s.endBinding(t, sn.view)
		}
		res, del, item, err := s.find(t, o, args, sn)
		if err != nil {
			log.Printf("task %s %s: its item: %v", t.id, o.Name, err)
			return gd(noGate(o.Name), "gate.store")
		}
		bound := workspaceBound(o, args, item, t, sn.view)
		if o.Name == "memory.write" {
			used, _ := item.(memory.Used)
			bound = bound && s.mayBind(used, sn.view.bound)
		}
		risk := slices.Contains(s.RiskOps, o.Name)
		price := func() policy.Decision { return s.authorize(t, o, sn, []policy.Resource{res}, del, bound, risk) }
		d := price()
		// rootd has no part in it, so no resolveOnly goes out first, and no label. A forget isn't asked about: nobody can
		// answer the Ask that a high risk makes of its Run. Nor is a write that the task's own limits refuse
		if o.Name == "memory.write" && s.decides(o, sn, d) && (&ownCall{t: t, o: o, args: args, item: item, view: sn.view, cedar: d}).fate(nil).cost != "deny" &&
			s.risk(t, o, args, receipt).Risk >= decide.Escalate {
			risk = true
			d = policy.Strictest(d, price())
		}
		if d.Outcome == policy.Deny {
			return byCedar(d)
		}
		c := &ownCall{ctx: t.ctx, t: t, o: o, args: args, item: item, view: sn.view, bound: bound, cedar: d, receipt: receipt, s: s, set: set, line: line, again: again}
		c.unbound = func() policy.Decision {
			sn.view.tainted, bound = true, false
			return price()
		}
		result, den := own[o.Name](c)
		*after = c.after
		switch {
		case c.stale:
			continue
		case c.gone:
			return byCedar(policy.Decision{Code: ops.NotFoundOrNotOwned})
		case den != nil && den.By == "cedar" && !o.Rootd: // the handler refuses what Cedar asks about, or what unbound forbids, and the record says why
			if d = c.cedar; d.Outcome != policy.Deny {
				d.Code, d.Rule = ops.DeniedPolicy, den.Rule
			}
			return byCedar(d)
		case den != nil:
			return refuse(*den)
		}
		m := map[string]any{"opId": c.opID}
		if result != nil {
			m["result"] = result
		}
		b, err := json.Marshal(m)
		out, _, _, ok := ops.CheckResult(o.Name, b)
		if err != nil || !ok {
			log.Printf("task %s %s: the result fails its check (%v)", t.id, o.Name, err)
			return gd(noGate(o.Name), "gate.own_result")
		}
		b, _ = json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.ID, "result": json.RawMessage(out)})
		return b
	}
}

// noGate is BROKER_UNAVAILABLE{gate}, which the task's own forwarder shows for a gate that it can't reach: no gate code
// says that a store or rootd can't be.
func noGate(op string) ops.Denial {
	return ops.Deny(ops.BrokerUnavailable, "gate", ops.Slots{Op: op, By: "forwarder"})
}

// noACK is what a task gets for a read or a write whose record auditd didn't take.
func (c *ownCall) noACK(what string, err error) *ops.Denial {
	log.Printf("task %s %s: %s: %v", c.t.id, c.o.Name, what, err)
	d := ops.Deny(ops.AuditUnavailable, "", ops.Slots{Op: c.o.Name, By: "gate"})
	return &d
}

// noStore is what a task gets for a write whose store failed.
func (c *ownCall) noStore(opID string, err error) *ops.Denial {
	log.Printf("task %s %s %s: %v", c.t.id, c.o.Name, opID, err)
	d := noGate(c.o.Name)
	return &d
}

// taintReader records that the task is about to read source, a tainted text: fact:<id>, or bus:<agent>:<task or message
// id> with the agent that wrote it. The handler calls it before any byte of the text leaves, and not for a clean one. A
// denial means that auditd has no such record, so nothing may leave. It asks nothing of auditd if the task itself is
// tainted already, by this request's view or by an earlier source of the same call. A message has no subject of its own in
// auditd's ledger, so it goes there as a TAINT. A fact has one: auditd refuses the READ_INTENT if that says the fact is
// clean, and then memory.db and the ledger disagree, as after a restore of one of them.
func taintReader(c *ownCall, source string) *ops.Denial {
	me := holder(c.t.id)
	if c.view.marked[me] {
		return nil
	}
	rec := map[string]any{"type": "TAINT", "subject": me, "source": source}
	if strings.HasPrefix(source, "fact:") {
		rec = map[string]any{"type": "READ_INTENT", "reader": me, "source": source}
	}
	if err := c.s.audit(rec); err != nil {
		return c.noACK("no read of "+source, err)
	}
	if c.view.marked == nil {
		c.view.marked = map[string]bool{}
	}
	c.view.marked[me], c.view.tainted = true, true
	return nil
}

// cleanReader reports whether a tainted text would newly taint the task or its workspace, so that a read needs raise: true.
// Without a view the task counts as tainted. A tainted parent alone doesn't: the read would still taint the workspace.
func cleanReader(c *ownCall) bool {
	v := c.view
	return v.epochs != nil && !v.marked[holder(c.t.id)] && !slices.ContainsFunc(v.writers, func(w ops.Writer) bool { return v.marked[w.Workspace] })
}

// forward has rootd run the op, one that is rootd's (bus.task.send), with c.args. A denial by the floor goes to the task as
// it is.
func forward(c *ownCall) (json.RawMessage, *ops.Denial) {
	args, err := json.Marshal(c.args)
	fwd, cedar := taskOp(c.t, c.o, c.args, c.set, c.line, c.receipt)
	cedar["outcome"], cedar["cause"] = string(c.cedar.Outcome), c.cedar.Cause
	if c.view.epochs != nil {
		cedar["taintEpochs"] = c.view.epochs
	}
	var rep []byte
	if err == nil {
		rep, err = c.s.Forward(fwd)
	}
	var rr rootdReply
	if err == nil {
		err = json.Unmarshal(rep, &rr)
	}
	d := noGate(c.o.Name)
	if err == nil && !rr.OK {
		if den, _, ok := ops.CheckDenial(c.o.Name, args, ops.Sent{}, rr.Denial); ok {
			return nil, &den
		}
		err = fmt.Errorf("refused without a valid denial: %.200s", rep)
	}
	if err != nil {
		log.Printf("task %s %s: rootd: %v", c.t.id, c.o.Name, err)
		return nil, &d
	}
	c.opID, c.n = rr.OpID, rr.N
	return rr.Result, nil
}

// busStrip records that the handler took count metadata keys out of a text (§7). It waits for no ACK.
func busStrip(c *ownCall, count int) {
	go c.s.note(map[string]any{"type": "BUS_STRIP", "task": c.t.id, "op": c.o.Name, "count": count})
}

// audit is Audit; without one no record leaves.
func (s *Server) audit(rec map[string]any) error {
	if s.Audit == nil {
		return audit.ErrNotSent
	}
	return s.Audit(rec)
}

// note sends a record that nothing waits for.
func (s *Server) note(rec map[string]any) {
	if err := s.audit(rec); err != nil {
		log.Printf("%v not audited: %v", rec["type"], err)
	}
}

// intent is the INTENT record of the call as op opID, with args and the taint epochs that it goes by.
func (c *ownCall) intent(opID string, args map[string]any, epochs map[string]int64) map[string]any {
	return map[string]any{"type": "INTENT", "opId": opID, "name": c.o.Name, "agent": c.t.agent, "task": c.t.id, "chain": c.t.chain,
		"args": ops.Classify(c.o.Args, args), "taintEpochs": epochs, "ts": time.Now().UnixMilli()}
}

// effect is the write of an op, fn, between its two audit records (§9): the INTENT, with args and the view's epochs, whose
// ACK comes first, and the RESULT. A row of own_ops is there from before the INTENT until auditd has the RESULT, so after a
// restart between any two steps an INTENT gets its one RESULT, which sendResults sends. fn never runs again. All that the RESULT
// says is in the row before it goes out, so one that goes out late says the same.
//
// fn gets the op's id, and returns outputs only if it wrote, an empty map if it has none. A denial may come beside them. If
// it writes state.db, it calls bus.OpDone in the same transaction, with the same outputs. A fact keeps the id in memory.db, and
// effect calls OpDone.
//
// With no ACK fn doesn't run. Only a memory.write goes on, with acked false: it stores the fact in quarantine, where no task
// can read it (§8). If auditd says that the task's taint has moved since the view, the path starts again, once. fn doesn't
// run either if the task was revoked meanwhile.
func effect(c *ownCall, args map[string]any, fn func(opID string, acked bool) (outputs map[string]any, d *ops.Denial, err error)) (map[string]any, *ops.Denial) {
	s, op := c.s, bus.OwnOp{ID: ids.New(ids.Op), Name: c.o.Name, Task: c.t.id}
	s.move(op.ID, settled, running)
	defer s.move(op.ID, running, settled)
	if err := s.state.Write(context.Background(), func(tx *sql.Tx) error { return bus.PutOp(tx, op) }); err != nil {
		return nil, c.noStore(op.ID, err)
	}
	epochs := c.view.epochs
	if epochs == nil {
		epochs = map[string]int64{} // no view, so the task counts as tainted already
	}
	err := s.audit(c.intent(op.ID, args, epochs))
	acked := err == nil
	if acked {
		c.opID = op.ID
	} else {
		var nack *audit.NACK
		none := c.noACK("no ACK of the INTENT "+op.ID, err)
		if errors.As(err, &nack) || errors.Is(err, audit.ErrNotSent) {
			// auditd has no such op, so it takes no RESULT, and a task can't pile up rows while auditd is down. If only the
			// answer got lost, auditd may have the INTENT: the row stays, and its RESULT goes out later
			if err := s.ownRow(bus.DropOp, op.ID); err != nil {
				log.Printf("op %s: its row stays until auditd is asked again: %v", op.ID, err)
			}
		} else if op.Name != "memory.write" {
			s.failedOp(&op, none)
		}
		if op.Name != "memory.write" {
			c.stale = c.again && nack != nil && nack.Code == audit.CodeStale
			return nil, none
		}
	}
	out, d, err := c.write(&op, acked, fn)
	if !op.Done && d != nil && op.More == nil {
		s.failedOp(&op, d)
	}
	if err != nil { // that is for sendResults to find out, from the fact or the row
		log.Printf("op %s: whether it wrote isn't known: %v", op.ID, err)
	} else if acked {
		if err := s.sendResult(op); err != nil {
			log.Printf("op %s: its RESULT goes out again later: %v", op.ID, err) // no error for the task, which would do it twice
		}
	}
	return out, d
}

// outputs is what the RESULT of o has of its outputs: each by its audit class.
func outputs(o ops.Op, out map[string]any) json.RawMessage {
	if len(out) == 0 {
		return nil
	}
	b, _ := json.Marshal(map[string]any{"outputs": ops.Classify(o.Out, out)})
	return b
}

// failedOp has op and its row say why it wrote nothing: d.
func (s *Server) failedOp(op *bus.OwnOp, d *ops.Denial) {
	op.More, _ = json.Marshal(map[string]string{"errorCode": d.Code})
	if err := s.ownRow(func(tx *sql.Tx, id string) error { return bus.OpFailed(tx, id, op.More) }, op.ID); err != nil {
		log.Printf("op %s: a RESULT that goes out late lacks its code %s: %v", op.ID, d.Code, err)
	}
}

// write runs fn for effect, and op and its row then say whether fn wrote. An error means that they don't yet. Ops on memory
// do this one at a time, and each only once the rows of those before are right (settleFacts): nothing but the fact says what
// such an op did, and fn may write to the same fact.
func (c *ownCall) write(op *bus.OwnOp, acked bool, fn func(string, bool) (map[string]any, *ops.Denial, error)) (map[string]any, *ops.Denial, error) {
	s, memory := c.s, isMemory(op.Name)
	if memory {
		ctx, cancel := context.WithTimeout(context.Background(), factWait)
		defer cancel()
		unlock, err := s.lockFacts(ctx)
		if err == nil {
			defer unlock()
			err = s.settleFacts()
		}
		if err != nil {
			return nil, c.noStore(op.ID, err), nil
		}
	}
	if c.ctx.Err() != nil {
		d := ops.Deny(ops.TaskEnded, "", ops.Slots{Op: op.Name, By: "gate"})
		return nil, &d, nil
	}
	out, d, err := fn(op.ID, acked)
	if err != nil {
		out, d = nil, c.noStore(op.ID, err)
	}
	if !memory {
		*op, err = bus.GetOp(s.state.Read(), op.ID) // fn may have failed after its transaction
	} else if out != nil {
		op.Done, op.More = true, outputs(c.o, out)
		err = s.ownRow(func(tx *sql.Tx, id string) error { return bus.OpDone(tx, id, op.More) }, op.ID)
	}
	if err != nil && memory {
		if out == nil {
			s.failedOp(op, d) // before the move, after which a round of sendResults can send the row
		}
		s.move(op.ID, running, unread)
	}
	return out, d, err
}

// What an op that has a row in own_ops waits for before sendResults may send its RESULT.
const (
	settled = iota // nothing: the row says whether it wrote
	running        // effect runs it, and sends the RESULT itself
	unread         // its fact says whether it wrote, and memory.db hasn't been asked (settleFacts)
	unknown        // nothing, and auditd has answered UNKNOWN_OP once (sendResult)
)

// move has op id wait for to, and reports false if it doesn't wait for from.
func (s *Server) move(id string, from, to int) bool {
	s.ownMu.Lock()
	defer s.ownMu.Unlock()
	if s.ownOps[id] != from {
		return false
	}
	if s.ownOps == nil {
		s.ownOps = map[string]int{}
	}
	if s.ownOps[id] = to; to == settled {
		delete(s.ownOps, id)
	}
	return true
}

// waiting is the ops that wait for state.
func (s *Server) waiting(state int) (ids []string) {
	s.ownMu.Lock()
	defer s.ownMu.Unlock()
	for id, st := range s.ownOps {
		if st == state {
			ids = append(ids, id)
		}
	}
	return ids
}

func isMemory(op string) bool { return strings.HasPrefix(op, "memory.") }

// ownRow changes op id's row of own_ops.
func (s *Server) ownRow(f func(*sql.Tx, string) error, id string) error {
	return s.state.Write(context.Background(), func(tx *sql.Tx) error { return f(tx, id) })
}

// restartedOps settles, before any new op runs, those that a restart cut short: whether one of memory's wrote is what its
// fact says, but only until another op changes the fact. While memory.db can't be read they wait.
func (s *Server) restartedOps() error {
	rows, err := bus.OpIDs(s.state.Read())
	if err != nil {
		return err
	}
	for _, id := range rows {
		op, err := bus.GetOp(s.state.Read(), id)
		if err != nil {
			return err
		}
		if isMemory(op.Name) && !op.Done {
			s.move(id, settled, unread)
		}
	}
	if err := s.settleFacts(); err != nil {
		log.Printf("memory ops from before the restart wait: %v", err)
	}
	return nil
}

// settleFacts asks memory.db about each op that is unread, and has its row say so if the op wrote. An error says that it
// can't be read now, and the rest of them stay unread. A round of sendResults may do this while an op on memory writes: that
// op began only once each row was right.
func (s *Server) settleFacts() error {
	write, _ := ops.Lookup("memory.write")
	for _, id := range s.waiting(unread) {
		var f *memory.Fact
		err := errors.New("there is no memory store")
		if s.FactOf != nil {
			f, err = s.FactOf(id)
		}
		if err == nil && f != nil {
			var more json.RawMessage // a forget has no outputs
			if f.State != memory.Forgotten {
				if f.Bound() { // the end of the epoch may have put it into quarantine since
					f.State = memory.Active
				}
				more = outputs(write, stored(*f))
			}
			err = s.ownRow(func(tx *sql.Tx, id string) error { return bus.OpDone(tx, id, more) }, id)
		}
		if err != nil {
			return fmt.Errorf("whether op %s wrote its fact: %w", id, err)
		}
		s.move(id, unread, settled)
	}
	return nil
}

// sendResults sends the RESULT of each op that no longer runs and still has its row, the oldest first, and before it the
// INTENT if the row holds one. Keep calls it at the start and every 10 s, and nothing else does: sendResult counts on that
// time between two rounds. A handler that leaves an INTENT in its row (bus.task.cancel, #957) sends that row alone when it has
// committed.
func (s *Server) sendResults() {
	s.resultsMu.Lock() // two rounds at a time would only send each record twice
	defer s.resultsMu.Unlock()
	if err := s.settleFacts(); err != nil {
		log.Printf("the RESULTs of memory ops wait: %v", err)
	}
	rows, err := bus.OpIDs(s.state.Read())
	wait := append(s.waiting(running), s.waiting(unread)...) // read after the rows, so the row of an op that isn't here is final
	for _, id := range rows {
		if err != nil {
			break
		}
		if slices.Contains(wait, id) {
			continue
		}
		var nack *audit.NACK
		if err = s.sendRow(id); errors.As(err, &nack) { // refused for now: the other rows may still go
			log.Printf("op %s: auditd refuses its record: %v", id, err)
			err = nil
		}
	}
	if err != nil {
		log.Printf("the RESULTs of agentboxd's own ops wait: %v", err)
	}
}

// sendRow sends the records that op id's row still holds back.
func (s *Server) sendRow(id string) error {
	op, err := bus.GetOp(s.state.Read(), id)
	if errors.Is(err, sql.ErrNoRows) { // effect has sent its RESULT since
		return nil
	}
	if err == nil && op.Intent != nil {
		var v any
		if v, err = ops.Decode(op.Intent); err != nil {
			return err
		}
		rec, _ := v.(map[string]any)
		if err = s.audit(rec); err == nil || nacked(err, audit.CodeDuplicate) {
			err = s.ownRow(bus.IntentSent, id)
		}
	}
	if err != nil {
		return err
	}
	return s.sendResult(op)
}

// sendResult sends op's RESULT and deletes the row once auditd has it. UNKNOWN_OP says that auditd never had the INTENT, but
// an auditd that starts reads what waited on its socket in any order, so the INTENT may still come. The row therefore goes only
// when auditd says so again in a later round. effect's own RESULT follows an ACK of the INTENT, so for that one the first answer
// counts.
func (s *Server) sendResult(op bus.OwnOp) error {
	rec := map[string]any{"type": "RESULT", "opId": op.ID, "name": op.Name, "status": "failed"}
	if op.Done {
		rec["status"] = "executed"
	}
	if op.More != nil {
		if err := json.Unmarshal(op.More, &rec); err != nil {
			return err
		}
	}
	err := s.audit(rec)
	if nacked(err, audit.CodeUnknownOp) && !s.move(op.ID, settled, unknown) || nacked(err, audit.CodeDuplicate) {
		err = nil
	}
	if err == nil {
		err = s.ownRow(bus.DropOp, op.ID)
	}
	if err == nil {
		s.move(op.ID, unknown, settled)
	}
	return err
}

// nacked reports whether err is auditd's refusal with one of codes.
func nacked(err error, codes ...string) bool {
	var nack *audit.NACK
	return errors.As(err, &nack) && slices.Contains(codes, nack.Code)
}
