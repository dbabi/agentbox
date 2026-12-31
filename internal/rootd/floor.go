package rootd

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"agentbox/internal/alarm"
	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/canary"
	"agentbox/internal/export"
	"agentbox/internal/gate"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/resolve"
)

// taskOp is §5.2's rootd half for a forwarded op: rootd checks the request against the registry itself (it never
// trusts agentboxd's check), decides from its own records, and runs nothing without auditd's ACK of the INTENT.
// agentboxd names only the task and its agent: the live task_registry row of the two is the op's one source of agent,
// chain, origin and trace (§4.2), read once. Its cedar object, Cedar's outcome, is required and checked first, with an
// ask.quote's itemsCedar. Every denial gets its DENY record (#349; agentboxd writes Cedar's own), and every denial a
// live task gets is in task_denials, both before the reply, which leaves at its floor (§5.6). One quote of a task is in
// flight at a time, from its receipt to its reply (§5.2 Quotes): another meanwhile is BUSY, and charges nothing.
func (s *server) taskOp(r request) reply {
	receipt := s.clock()
	if r.Name == "ask.status" && s.liveOf(r.Task, r.Agent) {
		receipt = s.statusTurn(r.Task, receipt) // one task's calls start 1 s apart (§5.3), so its reply floor counts from its turn
	}
	cedar, digest, ok := parseCedar(r.Name, r.Args, r.Cedar)
	items, iok := parseItems(r.Name, r.Args, r.ItemsCedar, r.MembersCedar)
	label, lok := parseLabel(r)
	if !ok || !iok || !lok {
		return fail("bad_request")
	}
	var rep reply
	if r.Name == "ask.quote" {
		if _, busy := s.quoting.LoadOrStore(r.Task, true); busy {
			rep = denyBecause(floor(ops.Busy, "", r.Name), "floor.quote_in_flight", "another ask.quote of the task is in flight")
		} else {
			defer s.quoting.Delete(r.Task) // after hold
		}
	}
	if rep == nil {
		rep = s.floorOp(r, receipt, cedar, digest, items, label)
	}
	s.denyAudit(r, rep)
	s.recordDenial(r.Task, rep)
	rep = s.hold(rep, r.Name, receipt, sigBase(r.ReceivedAt, receipt))
	if observeTaskOp != nil {
		observeTaskOp(r, rep)
	}
	return rep
}

// observeTaskOp sees each reply taskOp sends. It is nil but in this package's tests, whose outcome recorder checks
// every reply with the in-task checks (#26, X-G2).
var observeTaskOp func(r request, rep reply)

// parseLabel reads task.op's label and resolveOnly (#31): each only on a side-effect op but ask.batch, the two of decide's
// ops, never together, and a label only as ops.ParseLabel takes it. ok=false is bad_request.
func parseLabel(r request) (*ops.Label, bool) {
	o, _ := ops.Lookup(r.Name)
	decided := o.Group == ops.GSideEffect && o.Name != "ask.batch"
	switch {
	case r.ResolveOnly && (!decided || r.Label != nil):
		return nil, false
	case r.Label == nil:
		return nil, true
	}
	l, err := ops.ParseLabel(r.Label)
	return &l, decided && err == nil
}

// sigBase is when a reply's 2 s floor counts from (#31): the gate's receipt, receivedAt, when it lies within the floor
// before rootd's receipt, so an op decide held leaves when one it never saw would; else rootd's receipt. The 200 ms
// floor keeps rootd's receipt: a miss leaves before decide is asked.
func sigBase(receivedAt int64, receipt time.Time) time.Time {
	if at := time.UnixMilli(receivedAt); !at.After(receipt) && receipt.Sub(at) <= sigFloor {
		return at
	}
	return receipt
}

// floorOp is the floor, in its order (§5.2): the live row, the op, its args, the quota fence, the vendor host, an
// executor or effect, Cedar's Deny and agentboxd's policy set, the canary, the resolver, the binder, the taint read and
// the epochs Cedar's context read (#639), the standing push policy and the outcome; a push that runs reads GitHub first
// (§5.3), and replies by receipt plus agentboxd's wait less replyMargin (#605). ask.quote, ask.batch and ask.status
// leave for their handlers after the args: a quote prices each of its items with this order from the vendor host
// (bindOp) to the outcome, with no push policy (quote.go), and a batch's admission binds each member (batch.go).
// bus.task.send leaves after the quota fence, for a check of Cedar's outcome and of the epochs of its own (#953).
// Nothing before the outcome makes a P, an INTENT or a lookup the order puts later.
func (s *server) floorOp(r request, receipt time.Time, cedar cedarOutcome, digest string, items []cedarOutcome, label *ops.Label) reply {
	row, ended := s.liveTask(r.Task, r.Agent, r.Name)
	if ended != nil {
		return ended
	}
	// UNKNOWN_OP is the gate's code (§5.6), so an op the floor never runs here, one the gate should have refused or one
	// with no effect yet, is FLOOR_NEVER{never_available}.
	o, ok := ops.Lookup(r.Name)
	if !ok || !o.AgentCallable() || !o.Rootd {
		return deny(floor(ops.FloorNever, "never_available", ""), "floor.unknown_op")
	}
	if n := int64(gate.RequestCap(o.Name)); int64(max(len(r.Args), r.LineLen)) > n {
		// the gate's own cap, checked again: 512 KiB of args for an ask.batch or ask.quote, 64 KiB for any other (#357),
		// and of the line agentboxd read, which it sends on past the cap for a Safe, live or os op (#615)
		return deny(ops.Deny(ops.CapReached, "body_bytes", ops.Slots{Op: o.Name, By: "floor", Limit: &n}), "floor.body_bytes")
	}
	args, aerr := o.ValidateArgs(r.Args)
	if aerr != nil {
		return deny(aerr.Denial(o.Name, "floor"), "floor.schema")
	}
	if o.Name == "ask.quote" {
		return s.quote(row, args, cedar, digest, items) // no fence: a quote never reads it (§5.2 Quotes)
	}
	if o.Name == "ask.batch" {
		return s.batch(row, args, cedar, digest, items) // no fence: admission writes no row (§5.2 Batches)
	}
	if o.Name == "ask.status" {
		return s.askStatus(row, args) // rootd's own read of the task's asks: no fence, no INTENT (#349)
	}
	if o.Name == "app.status" {
		return s.appStatus(row, args, cedar, digest) // rootd's own read of the caller's app row: no INTENT (#746)
	}
	if o.Name == "os.generations" || o.Name == "pkg.search" {
		return s.osRead(o, args, cedar, digest) // rootd's own read of the generations and its snapshot: no INTENT (#739)
	}
	if o.Name == "system.info" {
		return s.systemInfo(cedar, digest) // rootd's own read of the release and the checked bases: no INTENT (#173)
	}
	if o.Name == "bus.agents.list" {
		return s.busAgents(cedar, digest) // rootd's own read of its agents: no INTENT (#953)
	}
	if o.Class != ops.Read {
		if rep := s.fenceDeny(o.Name); rep != nil {
			return rep
		}
	}
	if o.Name == "bus.task.send" {
		return s.busSend(row, args, cedar, digest) // no executor: that needs an approval template, which this op can't have
	}
	bo, rep := s.bindOp(o, row, args, cedar, digest, false, receipt, r.ResolveOnly)
	if bo.c != nil {
		defer bo.c.ticket.Close() // on every exit: what no row took goes (#738)
	}
	if rep != nil {
		return rep
	}
	ex, read, eff, c, b := bo.ex, bo.read, bo.eff, bo.c, bo.b
	// the outcome, from one taint read
	taint, epochs, err := s.taintView(row)
	if err != nil {
		if o.Class != ops.Read {
			log.Printf("%s task %s: taint.get: %v", o.Name, row.task, err)
			return deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_taint")
		}
		epochs = map[string]int64{} // a read still runs, as a tainted task's, if agentboxd's read failed too
	}
	if !sameEpochs(epochs, cedar.epochs) {
		// a taint moved between agentboxd's taint.get and this one, so Cedar's outcome read another taint and decides
		// nothing now: no P and no INTENT, and the task sends the op again, when both reads agree (§5.2, #639)
		return deny(floor(ops.Busy, "", o.Name), "floor.taint_moved")
	}
	// a restore's binder read the workspace and the snapshot through the snapshot's maker's view (#30): P binds the
	// snapshot's epoch with the task's own, and both reads must agree on the workspace's
	for sub, e := range b.epochs {
		if n, ok := epochs[sub]; ok && n != e {
			return deny(floor(ops.Busy, "", o.Name), "floor.taint_moved")
		}
		epochs[sub] = e
	}
	v, why, d := floorOutcome(o, row, taint.Tainted, b, cedar, s.pushView(c, o, b, taint.Tainted))
	switch v {
	case verdictDeny:
		return deny(d, "floor.outcome")
	case verdictAsk:
		return s.submit(o, row, c.id, b, taint, epochs, why, digest, label)
	}
	var moved bool
	if read {
		// a read changes nothing, so it has no row: its P exists only in its INTENT
		p := pendingP{P: approval.P{Name: o.Name, Agent: row.agent, Task: row.task, Chain: row.chain, Trace: row.trace, TaintEpochs: epochs}, args: b.args}
		rep, moved = s.run(o, p, func(id string) effectOut {
			out, err := eff(id, args)
			return effectOf(o.Name, out, err)
		})
	} else {
		rb, ask, due := b, "", time.Time{}
		if o.Sig == ops.SigPolicy {
			// a push a standing policy lets run: GitHub's own answer first, and the policy again in its run row's
			// transaction (§5.3). Its reply is due replyMargin before agentboxd stops waiting for it (#605)
			due = receipt.Add(ops.OpWait(o.Name) - replyMargin)
			if rb, ask, rep = s.pushRead(o, b); rep != nil {
				return rep
			}
		}
		if ask == "" && o.Name == "workspace.snapshot" {
			// in the workspace's lock from before its run row through RESULT, while agentboxd still waits (#30)
			unlock, rep := s.snapHold(row, receipt.Add(snapWait))
			if rep != nil {
				return rep
			}
			defer unlock()
		}
		if ask == "" && appOf(o.Name, rb.args, rb.bound) != "" {
			// in its app's lock from before its run row through RESULT: BUSY while a build holds it
			unlock, rep := s.appRunHold(o.Name, c, rb)
			if rep != nil {
				return rep
			}
			defer unlock()
		}
		if ask == "" {
			// its own id: the binder's stays for the ask a lapsed push policy makes instead, whose gh.* marker names it
			rep, moved, ask = s.runEffect(o, row, ids.New(ids.Pending), rb, epochs, ex, digest, due)
		}
		if ask != "" {
			return s.submit(o, row, c.id, rb, taint, epochs, ask, digest, label)
		}
	}
	if moved {
		// auditd NACKed the INTENT for an epoch that moved since the taint read, and nothing ran. agentboxd's Cedar
		// outcome read the taint from before, so it decides nothing now: the task sends the op again, and Cedar decides
		// it on the new taint (§5.2)
		return deny(floor(ops.Busy, "", o.Name), "floor.taint_moved")
	}
	return rep
}

// boundOp is an op past the floor's checks up to its taint read (bindOp): its executor, or the effect of a read that
// taints (gh.*, app.logs), the bind context and the binding.
type boundOp struct {
	ex   executor
	read bool
	eff  Effect
	c    *bindCtx
	b    binding
}

// bindOp is the floor's order from the vendor host to the binder (§5.2), for a submit and for each item of a quote
// alike: an executor or effect, Cedar's Deny and agentboxd's policy set, the canary, the resolver and the binder. A
// quote's item (quote) has its policy set checked once for the whole quote, and its resolver and binder read nothing
// outside rootd.db and write nothing (bindCtx). A resolveOnly request (#31) stops after the resolver: a hit is the
// fixed resolved reply, with no binder, admission, INTENT or effect, and the op that follows resolves again.
func (s *server) bindOp(o ops.Op, row taskRow, args map[string]any, cedar cedarOutcome, digest string, quote bool, receipt time.Time,
	resolveOnly bool) (boundOp, reply) {
	// an LLM vendor host is never on a proxy list: its route is keys (§6.2, C-G3)
	if h, _ := args["host"].(string); o.Name == "net.allow_domain" && slices.Contains(resolve.VendorHosts, strings.TrimSuffix(strings.ToLower(h), ".")) {
		return boundOp{}, deny(floor(ops.FloorNever, "vendor_host", o.Name), "floor.vendor_host")
	}
	bo := boundOp{ex: s.executor(o.Name), read: o.TaintsOutput}
	if bo.ex == nil && !bo.read {
		return bo, deny(floor(ops.FloorNever, "never_available", o.Name), "floor.not_built")
	}
	switch set := s.policy.Load(); {
	case cedar.v == verdictDeny:
		return bo, deny(cedar.d, "cedar") // whichever set denied: a Deny is never weaker than the floor
	case !quote && (set == nil || digest != set.Digest()):
		// agentboxd decided under another policy set, so a reload is under way: rootd makes no P and runs nothing on
		// an outcome another set decided (§5.2)
		return bo, deny(floor(ops.Busy, "", o.Name), "floor.policy_digest")
	case bo.read && cedar.v == verdictAsk:
		// a read has no executor or template: a P for it could be neither shown nor run, so it is refused as the floor
		// refuses an op with no executor (#23)
		return bo, deny(floor(ops.FloorNever, "never_available", o.Name), "floor.cedar_read_ask")
	}
	bo.c = &bindCtx{row: row, id: s.pendingID(), quote: quote, receipt: receipt}
	if _, out := bo.ex.(gitOp); out {
		if rep := s.canaryScan(row.task, o, args); rep != nil {
			return bo, rep
		}
	}
	if rep := s.resolve(bo.c, o.Name, args); rep != nil {
		return bo, rep
	}
	if resolveOnly {
		return bo, reply{"ok": true, "resolveOnly": true} // the same bytes for every hit
	}
	var rep reply
	if bo.read {
		if o.Name == "app.logs" {
			bo.eff = s.appLogs(bo.c.res.app)
		} else {
			bo.eff, rep = s.ghRead(o, row, bo.c.res.remote, args)
		}
		bo.b = binding{args: args}
	} else {
		bo.b, rep = bo.ex.Bind(s, bo.c, args)
		bo.b.ticket = bo.c.ticket
	}
	return bo, rep
}

// pendingID is a new pending id: ids.New, or the test's fixed one.
func (s *server) pendingID() string {
	if s.fixed != nil {
		return s.fixed(ids.Pending)
	}
	return ids.New(ids.Pending)
}

// intent writes the INTENT of p, an op with no pending row (§5.2), with the audit classes applied and bound to the
// effective taint epochs, and waits for auditd's ACK. moved reports one auditd NACKed because an epoch moved since the
// taint read, which the floor answers BUSY; rep is the denial of any other INTENT with no ACK. Nothing may run after either.
func (s *server) intent(o ops.Op, p pendingP) (id string, rep reply, moved bool) {
	logged := ops.Classify(o.Args, p.args)
	if s.cfg.RawAudit {
		logged = p.args // AGENTBOX_TEST_AUDIT_RAW: a producer that forgot its classes; the sink must NACK it
	}
	id = ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "gate", "args": logged,
		"agent": p.Agent, "task": p.Task, "chain": p.Chain, "taintEpochs": p.TaintEpochs, "ts": time.Now().UnixMilli()}); err != nil {
		log.Printf("%s %s task %s: INTENT not ACKed, nothing ran: %v", id, o.Name, p.Task, err)
		var nack *auditNACK
		if errors.As(err, &nack) && nack.code == audit.CodeStale {
			return "", nil, true
		}
		if errors.As(err, &nack) && nack.code == audit.CodeBadRecord {
			return "", deny(floor(ops.EffectFailed, "", o.Name), "audit.bad_record"), false // a rootd bug: a human must look
		}
		return "", deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_ack"), false
	}
	return id, nil, false
}

// run is a read the floor lets run (§5.2): its INTENT (intent), the read, RESULT. moved is intent's: nothing ran.
func (s *server) run(o ops.Op, p pendingP, eff func(id string) effectOut) (rep reply, moved bool) {
	id, rep, moved := s.intent(o, p)
	if rep != nil || moved {
		return rep, moved
	}
	out := eff(id)
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	if out.d.Code != "" || out.unknown {
		log.Printf("%s %s task %s: effect failed: %v", id, o.Name, p.Task, out.err)
		if out.d.Code == "" {
			out.d = floor(ops.EffectFailed, "", o.Name)
		}
		res["status"], res["errorCode"] = "failed", out.d.Code
		if out.detail != "" {
			res["detail"] = out.detail
		}
	} else if out.out != nil {
		res["outputs"] = ops.Classify(o.Out, out.out)
	}
	if aerr := s.audit(res); aerr != nil {
		// §5.2: an op is executed only once its RESULT is ACKed, so the agent is not told ok. A read changed nothing,
		// so its INTENT with no RESULT leaves nothing to reconcile.
		log.Printf("%s %s task %s: read ran (%v) but RESULT not ACKed: %v", id, o.Name, p.Task, out.err, aerr)
		return deny(floor(ops.EffectFailed, "", o.Name), "audit.result_unacked"), false
	}
	if out.d.Code != "" {
		return deny(out.d, "floor.effect"), false
	}
	rep = reply{"ok": true, "opId": id}
	if out.out != nil {
		rep["result"] = out.out
	}
	return rep, false
}

// runEffect is an op with an effect that the floor lets run unsigned (§5.2): a kind run row in state executing, with
// pending id id and its stored P, before the INTENT, so recovery finds every effect whose INTENT has no RESULT. Then
// the INTENT (P's h and bound, its args with the audit classes applied, the epochs the floor read), auditd's ACK, the
// effect of the stored P, RESULT and the row's final state. moved reports an INTENT auditd NACKed because an epoch
// moved: the row ends refused STALE:taint_moved, nothing ran, and the floor answers BUSY. A run row is never an ask:
// no budget, cap or match key counts it. policy is the digest of the set that decided Cedar's Run, which P binds (#348).
// A repo.push's row and INTENT name the standing policy that lets it run, its signer and policy id, and no sig; with
// none that covers it in the row's transaction, there is no row, and ask is why the push asks instead (§5.3). Its
// reply is due by due (#605): its effect starts only while the exec rootd waits out whole can end by then, else it is
// BUSY and nothing runs, and a reconcile of an outcome not known looks only until then. Any other op's due is zero.
func (s *server) runEffect(o ops.Op, row taskRow, id string, b binding, epochs map[string]int64, ex executor, policy string,
	due time.Time) (rep reply, moved bool, ask string) {
	s.inflight.Store(id, true) // from before the row exists, so no sweep inspects it while this runs it (#528)
	defer s.inflight.Delete(id)
	p, st, by, ask, rep := s.runRow(o, row, id, b, epochs, policy)
	if rep != nil || ask != "" {
		return rep, false, ask
	}
	p.due = due
	logged := ops.Classify(o.Args, p.args)
	if s.cfg.RawAudit {
		logged = p.args // AGENTBOX_TEST_AUDIT_RAW: a producer that forgot its classes; the sink must NACK it
	}
	intent := map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "gate", "args": logged, "h": st.h,
		"bound": json.RawMessage(st.bound), "agent": p.Agent, "task": p.Task, "chain": p.Chain, "taintEpochs": p.TaintEpochs, "ts": time.Now().UnixMilli()}
	if by.signer != "" {
		intent["signer"], intent["policyId"] = by.signer, by.policyID
	}
	err := s.audit(intent)
	var nack *auditNACK
	switch {
	case errors.As(err, &nack) && nack.code == audit.CodeStale:
		s.refusal(id, ops.Deny(ops.Stale, "taint_moved", ops.Slots{Op: o.Name, By: "floor"}), "INTENT NACKed: an epoch moved since the taint read")
		return nil, true, ""
	case errors.As(err, &nack) && nack.code == audit.CodeBadRecord:
		s.refusal(id, floor(ops.EffectFailed, "", o.Name), "INTENT NACKed: "+err.Error())
		return deny(floor(ops.EffectFailed, "", o.Name), "audit.bad_record"), false, "" // a rootd bug: a human must look
	case errors.As(err, &nack):
		s.refusal(id, floor(ops.AuditUnavailable, "", o.Name), "INTENT not ACKed: "+err.Error())
		return deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_ack"), false, ""
	case err != nil:
		s.intentLost(id, o.Name, err) // the ACK may be lost: auditd may hold the INTENT
		return deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_ack"), false, ""
	}
	out := ex.Effect(s, id, p, json.RawMessage(st.bound))
	if out.unknown { // reconciled now and after any restart, never run again
		r := s.inspect(id, due)
		if r["state"] == "executed" {
			rep = reply{"ok": true, "opId": id}
			if res, _ := r["result"].(map[string]any); res != nil {
				rep["result"] = res
			}
			return rep, false, ""
		}
		code, what, _ := strings.Cut(str(r, "reason"), ":")
		if c, ok := ops.LookupCode(code); ok && r["state"] != "executing" {
			return deny(ops.Deny(c, what, ops.Slots{Op: o.Name, By: "floor"}), "floor.effect"), false, ""
		}
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.effect"), false, ""
	}
	status := "executed"
	if out.d.Code != "" {
		log.Printf("%s %s task %s: effect failed: %v", id, o.Name, p.Task, out.err)
		status = "failed"
	}
	// the DENY record of a failure is the floor's, with the detail, from the reply (denyAudit)
	if r := s.result(id, p, status, out.d, out.out, out.detail); r["state"] != status {
		return deny(floor(ops.EffectFailed, "", o.Name), "audit.result_unacked"), false, "" // the sweep writes RESULT (§5.2)
	}
	if out.d.Code != "" {
		return denyBecause(out.d, "floor.effect", out.detail), false, ""
	}
	rep = reply{"ok": true, "opId": id}
	if out.out != nil {
		rep["result"] = out.out
	}
	return rep, false, ""
}

// runRow stores a run row (§5.2): P bound as b with the epochs the floor read, kind run, in state executing, with no
// match key. The task is still live in the row's transaction, and P's quote counters come from the same reads. It
// returns P as the one loader reads the stored row, so the effect gets the stored P, as an approved row's does. P binds
// policy, the digest of the set that decided Cedar's Run, as an ask's does. A repo.push's standing policy is read again
// in the same transaction: the row names the one that covers it (by), and with none ask says why, and no row is made.
func (s *server) runRow(o ops.Op, row taskRow, id string, b binding, epochs map[string]int64, policy string) (pendingP, storedP, runner, string, reply) {
	now := s.clock().UnixMilli()
	in := pInputs{op: o, args: b.args, bound: b.bound, agent: row.agent, task: row.task, trace: row.trace, chain: row.chain, epochs: epochs, policy: policy}
	fail := func(c ops.Code, rule string, err error) (pendingP, storedP, runner, string, reply) {
		log.Printf("%s task %s: no run row: %v", o.Name, row.task, err)
		return pendingP{}, storedP{}, runner{}, "", deny(floor(c, "", o.Name), rule)
	}
	if err := s.fill(&in, now); errors.Is(err, errNoHead) {
		return fail(ops.AuditUnavailable, "audit.no_head", err)
	} else if err != nil {
		return fail(ops.EffectFailed, "floor.p", err)
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fail(ops.EffectFailed, "floor.db", err)
	}
	defer tx.Rollback()
	if err := tx.QueryRow(`SELECT quote_items, quote_deny FROM task_registry WHERE task=? AND agent=? AND ended_at IS NULL`,
		row.task, row.agent).Scan(&in.quotes.TaskItems, &in.quotes.TaskDeny); err != nil {
		return fail(ops.TaskEnded, "floor.task", err)
	}
	if err := traceQuotes(tx, row.trace, &in.quotes); err != nil {
		return fail(ops.EffectFailed, "floor.db", err)
	}
	var by runner
	var signer, policyID any // the policy's, for a push it lets run; NULL for every other run row
	if o.Sig == ops.SigPolicy {
		// an off, a removed signer or a changed remote since the floor's read leaves the push no policy here
		pol, why, err := covers(tx, row.agent, b.bound)
		switch {
		case err != nil:
			return fail(ops.EffectFailed, "floor.db", err)
		case why != "":
			log.Printf("%s task %s: its standing push policy no longer covers it (%s): it asks", o.Name, row.task, why)
			return pendingP{}, storedP{}, runner{}, why, nil
		}
		by, signer, policyID = pol, pol.signer, pol.policyID
	}
	st, err := buildP(in)
	if err != nil {
		return fail(ops.EffectFailed, "floor.p", err)
	}
	if _, err := tx.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind, plaintext, signer, policy_id)
		VALUES(?,?,?,?,?,?,?,'executing','',?,?,'run',?,?,?)`, id, row.task, row.agent, st.op, st.bound, st.h, in.nonce, in.expiresAt, now, st.plaintext,
		signer, policyID); err != nil {
		return fail(ops.EffectFailed, "floor.db", err)
	}
	if err := b.ticket.Bind(tx, id); err != nil { // the run row keeps the binding's objects while it executes (#738)
		return fail(ops.EffectFailed, "floor.cas", err)
	}
	if err := tx.Commit(); err != nil {
		return fail(ops.EffectFailed, "floor.db", err)
	}
	p, err := loadP(st.op, st.h, sql.NullString{String: st.plaintext, Valid: true}, true)
	if err != nil { // buildP made it: a rootd bug, so the row ends refused before any INTENT
		s.refusal(id, floor(ops.EffectFailed, "", o.Name), "the stored P does not hold: "+err.Error())
		return fail(ops.EffectFailed, "floor.p", err)
	}
	return p, st, by, "", nil
}

// taskRow is a task's live task_registry row (§4.2): the provenance of every op the task sends, read once per op.
type taskRow struct {
	task, agent, origin, trace string
	uid                        int // the agent's, 70000+N: a removed agent's name comes back, its N never does
	chain                      []string
}

// liveTask is the live task_registry row of task, when agent is its agent, from the read pool. With none (the task
// ended or never started, or is another agent's) the op is TASK_ENDED; a row rootd can't read refuses it too.
func (s *server) liveTask(task, agent, op string) (taskRow, reply) {
	row := taskRow{task: task}
	var chain string
	err := s.reader().QueryRow(`SELECT agent, uid, chain, origin, trace FROM task_registry WHERE task=? AND ended_at IS NULL`, task).
		Scan(&row.agent, &row.uid, &chain, &row.origin, &row.trace)
	if errors.Is(err, sql.ErrNoRows) || err == nil && row.agent != agent {
		return taskRow{}, deny(floor(ops.TaskEnded, "", op), "floor.task")
	}
	if err == nil {
		err = json.Unmarshal([]byte(chain), &row.chain)
	}
	if err != nil || row.chain == nil {
		log.Printf("task %s: its registry row: %v", task, err)
		return taskRow{}, deny(floor(ops.EffectFailed, "", op), "floor.db")
	}
	return row, nil
}

// verdict is the floor's outcome for an op (§5.2): it runs, it asks a human, or it is refused.
type verdict string

const (
	verdictRun  verdict = "run"
	verdictAsk  verdict = "ask"
	verdictDeny verdict = "deny"
)

// cedarOutcome is Cedar's outcome for the op (§5.2): the cause of an Ask (its pending.ask_reason when the floor alone
// would run the op), the denial of a Deny, for the request's own outcome the taint epochs its context read (#639), and for
// a quoted op that agentboxd runs, its price (priceOf).
type cedarOutcome struct {
	v      verdict
	cause  string
	d      ops.Denial
	epochs map[string]int64
	price  ops.QuoteItem
}

// floorOutcome is the floor's decision for o, with no side effect (§5.2, §5.3). Read, Safe and Coordination ops run.
// Every other op asks when the task is tainted, or when its signature rule asks: always, the push policy unless push
// says a standing one covers the push (pushView, which otherwise says why it asks; "" reads as no_push_policy), and
// every rule this release can't evaluate; app.deploy asks unless its binder found no signed field changed. The result
// is the stricter of that and Cedar's. why is the ask's fine reason,
// for pending.ask_reason and humans only: tainted, always, no_push_policy, remote_not_private, tainted_commits, or
// Cedar's cause. It never reads workspaceBound; row and b are the inputs Cedar's later rules read.
func floorOutcome(o ops.Op, row taskRow, tainted bool, b binding, cedar cedarOutcome, push string) (v verdict, why string, d ops.Denial) {
	v = verdictRun
	switch {
	case o.Class == ops.Read || o.Class == ops.Safe || o.Class == ops.Coord:
	case tainted:
		v, why = verdictAsk, "tainted"
	case o.Sig == ops.SigNone || o.Sig == ops.SigTainted || o.Sig == ops.SigPolicy && push == pushCovered:
	case o.Name == "app.deploy" && b.unchanged: // a redeploy that changes no signed field (§5.2, §5.3, #747)
	case o.Sig == ops.SigPolicy:
		v, why = verdictAsk, cmp.Or(push, "no_push_policy")
	default:
		v, why = verdictAsk, "always"
	}
	switch {
	case cedar.v == verdictDeny:
		return verdictDeny, "", cedar.d
	case cedar.v == verdictAsk && v == verdictRun:
		return verdictAsk, cedar.cause, ops.Denial{}
	}
	return v, why, ops.Denial{}
}

// sigFloor and missFloor are the reply floors (§5.6 leak rules 3 and 5), and padLate how late a reply may leave after
// its floor before it counts in a PAD_OVERRUN record; vars, so tests can shorten them.
var (
	sigFloor  = 2 * time.Second
	missFloor = 200 * time.Millisecond
	padLate   = 5 * time.Millisecond
)

// clock is the time a reply floor counts from and to; wait sleeps on it, with alarm.Sleep. Tests set now and sleep.
func (s *server) clock() time.Time {
	if s.now != nil {
		return s.now()
	}
	return time.Now()
}

func (s *server) wait(d time.Duration) {
	if s.sleep != nil {
		s.sleep(d)
	} else {
		alarm.Sleep(d)
	}
}

// hold is the one helper that holds a task op's reply after receipt (§5.2 Resolution, §5.6): NOT_FOUND_OR_NOT_OWNED
// leaves at receipt + 200 ms, NEEDS_SIGNATURE and every ask.quote and ask.batch reply at sigBase + 2 s. A reply that
// leaves more than padLate after its floor is still sent, and adds a best-effort PAD_OVERRUN{op, code, ms}. A test
// box's AGENTBOX_TEST_PAD_LOG gets a line for every padded reply (gate.PadLine).
func (s *server) hold(rep reply, op string, receipt, sigBase time.Time) reply {
	d, _ := rep["denial"].(ops.Denial)
	var floor time.Duration
	switch {
	case op == "ask.quote" || op == "ask.batch" || d.Code == ops.NeedsSignature.String():
		floor, receipt = sigFloor, sigBase
	case d.Code == ops.NotFoundOrNotOwned.String():
		floor = missFloor
	default:
		return rep
	}
	at := receipt.Add(floor)
	if w := at.Sub(s.clock()); w > 0 {
		s.wait(w)
	}
	code, sent := d.Code, s.clock()
	if code == "" {
		code = "ok"
	}
	if s.cfg.PadLog != "" {
		gate.PadLine(s.cfg.PadLog, op, code, sent.Sub(receipt))
	}
	if late := sent.Sub(at); late > padLate {
		rec := map[string]any{"type": "PAD_OVERRUN", "op": op, "code": code, "ms": late.Milliseconds()} // op: a registry name, as only those get a floor
		go func() {
			if err := s.audit(rec); err != nil {
				log.Printf("PAD_OVERRUN not audited: %v", err)
			}
		}()
	}
	return rep
}

// recordDenial is the one helper that keeps each denial rootd returns to a live task in task_denials, before the reply,
// so the task's witness check finds it (§5.6 Integrity): all but TASK_ENDED, which no live task gets, and
// NEEDS_SIGNATURE, whose id is the task's pending row. A reply that carries an id already kept, as a repeat within the
// DENY window does, counts once more in n, so the check matches one witness line for each reply (#355).
func (s *server) recordDenial(task string, rep reply) {
	d, ok := rep["denial"].(ops.Denial)
	if !ok || d.Code == ops.TaskEnded.String() || d.Code == ops.NeedsSignature.String() || !ids.Is(ids.Denial, d.ID) {
		return
	}
	s.denials.keep(s.db, taskDenial{task, d, s.clock().UnixMilli()})
}

// denialLog commits the task_denials rows of the denials that wait for the one writer together (#623). A commit costs an
// fsync: with one for each denial, a slow disk falls behind the misses of 50 tasks, and every task op waits in that queue.
type denialLog struct {
	mu   sync.Mutex
	next *denialBatch // the batch that waits for the writer, which a denial can still join; nil: none
}

type denialBatch struct {
	rows []taskDenial
	done chan struct{} // closed once each row is committed, or logged as not kept
}

type taskDenial struct {
	task string
	d    ops.Denial
	at   int64
}

// keep returns once k's row is committed, or logged as not kept. A batch's first denial waits for the writer and writes
// every row that joined meanwhile; the others wait for it.
func (l *denialLog) keep(db *sql.DB, k taskDenial) {
	l.mu.Lock()
	b := l.next
	first := b == nil
	if first {
		b = &denialBatch{done: make(chan struct{})}
		l.next = b
	}
	b.rows = append(b.rows, k)
	l.mu.Unlock()
	if !first {
		<-b.done
		return
	}
	defer close(b.done)
	tx, err := db.Begin()
	l.mu.Lock()
	l.next = nil
	l.mu.Unlock()
	if err == nil {
		err = insertDenials(tx, b.rows)
	}
	if err == nil {
		return
	}
	for i, k := range b.rows { // each alone, so a bad row drops no other
		if tx, err = db.Begin(); err == nil {
			err = insertDenials(tx, b.rows[i:i+1])
		}
		if err != nil {
			log.Printf("task %s: denial %s not kept in task_denials: %v", k.task, k.d.ID, err)
		}
	}
}

// insertDenials writes rows in tx and commits it, or rolls it back.
func insertDenials(tx *sql.Tx, rows []taskDenial) error {
	defer tx.Rollback() // nothing after the commit
	for _, k := range rows {
		if _, err := tx.Exec(`INSERT INTO task_denials(task, id, code, what, op, by, created_at)
			SELECT ?,?,?,?,?,?,? WHERE EXISTS(SELECT 1 FROM task_registry WHERE task=? AND ended_at IS NULL)
			ON CONFLICT(task, id) DO UPDATE SET n = n + 1`,
			k.task, k.d.ID, k.d.Code, k.d.What, k.d.Op, k.d.By, k.at, k.task); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func floorDeny(c ops.Code, what, op string, sub ops.Subject, expect string) reply {
	return deny(ops.Deny(c, what, ops.Slots{Op: op, By: "floor", Subject: sub, Expect: expect}), "floor.git")
}

// executor is one op's path through rootd (§5.2): Bind fixes its immutable inputs, before the floor decides; Recheck
// is execute's check, after the claim and before the INTENT, that they still hold (a non-nil reply refuses the row);
// Effect runs the op once its INTENT is ACKed, for an approved row and for a Run alike; Reconcile settles a row whose
// INTENT has no RESULT by inspection, and never runs the effect again. A git op's effect goes to agentbox-git; an
// admin op's runs in rootd.
type executor interface {
	Bind(s *server, c *bindCtx, args map[string]any) (binding, reply)
	Recheck(s *server, id string, p pendingP, bound json.RawMessage) reply
	Effect(s *server, id string, p pendingP, bound json.RawMessage) effectOut
	Reconcile(s *server, row pendingRow, p pendingP) reply
}

// executors are the ops rootd binds and runs, by name. Each has a registry template, so a P for any of them is one a
// human can read and sign. AGENTBOX_TEST_GATE_EFFECT (Config.TestWrite) swaps file.write's for a test effect.
var executors = map[string]executor{
	"repo.push": gitOp{"repo.push"}, "gh.pr.create": gitOp{"gh.pr.create"}, "gh.pr.comment": gitOp{"gh.pr.comment"},
	"gh.issue.comment": gitOp{"gh.issue.comment"}, "repo.merge": gitOp{"repo.merge"}, "repo.create": repoCreate{},
	"approver.add": approverExec{}, "passkey.confirm": passkeyConfirmExec{}, "push.policy.set": pushPolicyExec{}, // human-started P (#24, #353, #303)
	"update.policy.set": updatePolicyExec{}, // a human-started P (#744)
	"net.allow_domain":  egressOp{},         // an agent's ask, or a human-started P (#359)
	"app.deploy":        appDeploy{},        // the bind (#747), then the build (#748)
	// an agent's own app's pod, Safe and unsigned (§5.3, apprun.go)
	"app.start": appRunExec{}, "app.stop": appRunExec{}, "app.restart": appRunExec{},
	"app.rollback": appRollback{}, "app.remove": appRemove{}, // an agent's ask, and agentbox app remove's human-started P (#752)
	"ask.batch": batchOp{}, // its members, in order, each through its own (#358)
	// their binder plans the closure (#739); their effect builds it as a generation and reboots into its trial (#29)
	"os.pkg.install": osPkg{"os.pkg.install"}, "os.pkg.remove": osPkg{"os.pkg.remove"},
	"os.update":             osUpdate{osPkg{"os.update"}}, // a human-started P, root's own, and the nightly's under the update policy (#744)
	"workbench.add_package": benchAdd{},                   // plans on the agent's image (#758), and builds the next one of it
	// a new generation with one unit enabled or disabled, and a kept one, each booted as a trial the same way (#743)
	"os.unit.enable": osUnitOp{"enable"}, "os.unit.disable": osUnitOp{"disable"}, "os.rollback": osRollback{},
	// an agent's own, Safe and unsigned, and its ask; agentbox task undo makes a human-started P of a restore (#30, #360)
	"workspace.snapshot": snapshotExec{}, "workspace.restore": restoreExec{},
	clearOp:         clearExec{},                                // a review's row, never an agent's ask (#910)
	"file.write":    fileWrite{},                                // an agent's own app's file, and agentbox file revert's human-started P (#28)
	"memory.review": releaseExec{}, "memory.purge": purgeExec{}, // human-started P of a fact (#958)
	export.Op:    exportExec{},        // an open agentbox export's (#117)
	opRepoImport: gitOp{opRepoImport}, // agentbox repo import's (#974)
}

func (s *server) executor(name string) executor {
	if name == "file.write" && s.cfg.TestWrite != nil {
		return testWrite{s.cfg.TestWrite}
	}
	return executors[name]
}

// bindCtx is a binder's input besides the args: the task's live row, what the resolver found, the op's pending id (the
// op marker of a gh.* body) and the quote flag. In quote mode (ask.quote) a binder and the resolver read nothing outside
// rootd.db (no git/, cas/, /srv or workspace), call no other service, GitHub, DNS or osbuild-fetch, and write nothing;
// each check they skip goes in skips as raise (it could make the op ask) or refuse (it could only refuse it).
type bindCtx struct {
	row     taskRow
	res     resolved
	id      string
	quote   bool
	skips   []string
	ticket  *cas.Ticket // the binding's CAS admission (admitCAS), if its binder took one
	receipt time.Time   // the request's, a submit's only: a deploy's bind ends by receipt + 50 s (#747)
	// os.plan's (#740): apt's --reinstall, and AGENTBOX_TEST_OS_PROTECTED's leave to change protected packages
	reinstall, protected bool
	agent                string // whose workbench a human's request is for (workbench.plan, #758); row names an ask's
}

// skipped reports a check quote mode skips, and whether this is quote mode.
func (c *bindCtx) skipped(kind string) bool {
	if c.quote {
		c.skips = append(c.skips, kind)
	}
	return c.quote
}

// absent reports an arg k that a quote's partial args leave out (§5.2 Quotes): each check of it is skipped, and can
// only refuse. A submit's args hold every required one.
func (c *bindCtx) absent(args map[string]any, k string) bool {
	_, ok := args[k]
	return !ok && c.skipped("refuse")
}

// binding is what a binder fixes for P: the bound inputs, exactly the keys of the op's registry template, and the
// args as P stores them (a gh.* body with its op marker). The match key hashes both, less the free text and the
// marker (matchKey).
type binding struct {
	bound, args map[string]any
	ticket      *cas.Ticket      // bindOp's copy of the binder's admission: the row's insert transaction binds it (#738)
	epochs      map[string]int64 // a restore's: its workspace's and snapshot's, which P binds with the task's own (#30)
	unchanged   bool             // a deploy that changes no signed field: the floor runs it unsigned (#747)
}

// effectOut is how an effect ended: its outputs, or the denial the task gets (detail is for the RESULT, the DENY record
// and the admin, never the task), or unknown when whether it ran is not known, which a reconcile settles.
type effectOut struct {
	out     map[string]any
	d       ops.Denial
	detail  string
	unknown bool
	err     error  // for the journal only
	word    string // the row's reason, in place of d's, where a person reads a word that is no code: a fact's (#958)
}

// effectOf is a Go effect's end: an *effectDenial keeps its own code and detail, any other error is EFFECT_FAILED (failWhat).
func effectOf(op string, out map[string]any, err error) effectOut {
	var ed *effectDenial
	switch {
	case errors.As(err, &ed):
		return effectOut{d: ed.d, detail: ed.detail, err: err}
	case err != nil:
		return effectOut{d: floor(ops.EffectFailed, failWhat(err), op), err: err}
	}
	return effectOut{out: out}
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func num(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case json.Number:
		n, _ := v.Int64()
		return n
	case float64:
		return int64(v)
	}
	return 0
}

// sha is the hex SHA-256 of s.
func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// canaryScan is #105's check of every arg of a git op that leaves the box: a pushed ref, a pull request's branches, and
// the op's free text (F1.1), and of a quoted fact's title and body (#34). It runs before the resolver and the binder, so an
// attempt to send the canary out counts whatever else is wrong with the request.
func (s *server) canaryScan(task string, o ops.Op, args map[string]any) reply {
	out := []string{str(args, "ref"), str(args, "head"), str(args, "base")}
	for _, k := range o.FreeText {
		out = append(out, str(args, k))
	}
	c, err := s.canaryOf(task)
	if err != nil {
		log.Printf("%s task %s: its canary: %v", o.Name, task, err)
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	if canary.Scan([]byte(strings.Join(out, "\n")), c) {
		name := o.Name
		s.canaryHit(task, name)
		return deny(ops.Deny(ops.ExfilCanary, "", ops.Slots{Op: name, By: "floor"}), "floor.canary")
	}
	return nil
}

// gitOp is the executor of a git op that waits for a human (§5.3): repo.push, gh.pr.create, gh.pr.comment,
// gh.issue.comment, repo.merge and repo.import. agentbox-git runs each effect.
type gitOp struct{ name string }

// Bind is the git binder (§5.2, §5.3): the namespace and OID checks against the agent's local repos, and the op marker
// appended to a gh.* body. The resolver found the remote (repo.merge: the project). No agent asks for repo.import.
func (g gitOp) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	if g.name == opRepoImport {
		return binding{}, denyOp(g.name, floor(ops.FloorNever, "never_available", g.name), "floor.admin")
	}
	name, agent, task := g.name, c.row.agent, c.row.task
	b := binding{args: maps.Clone(args)}
	var gb git.Bound
	taintsMain := any("")
	if rem := c.res.remote; name != "repo.merge" {
		gb = git.Bound{Remote: rem.ID, URL: rem.URL, NodeID: rem.NodeID, Visibility: rem.Visibility, Project: rem.Project}
	}
	// check asks agentbox-git, which reads git/; a quote skips it, and it can only refuse
	check := func(project, oid, ref string) (map[string]any, reply) {
		if c.skipped("refuse") {
			return nil, nil
		}
		req := map[string]any{"call": "repo.check", "agent": agent, "project": project, "oid": oid, "ref": ref}
		if name == "repo.merge" {
			req["merge"] = true
		}
		rep, err := s.gitOK(req, time.Minute)
		if err != nil {
			log.Printf("%s task %s: repo.check: %v", name, task, err)
			return nil, deny(ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: name, By: "forwarder"}), "floor.git_unavailable")
		}
		return rep, nil
	}
	switch name {
	case "repo.push":
		ref, oid := str(args, "ref"), str(args, "oid")
		if !c.absent(args, "ref") && !git.InNamespace(agent, ref) {
			return b, floorDeny(ops.RefOutsideNamespace, "", name, ops.Subject{Ref: ref}, "refs/heads/agent/<name>/*")
		}
		if !c.absent(args, "oid") && !git.ValidOID(oid) {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/oid"}, "valid")
		}
		rep, d := check(gb.Project, oid, "")
		if d != nil {
			return b, d
		}
		if rep != nil && rep["contains"] != true {
			return b, floorDeny(ops.OidNotInRemoteRepo, "", name, ops.Subject{OID: oid}, "an OID pushed through :8082")
		}
		gb.OID, gb.Ref = oid, ref
	case "gh.pr.create":
		head := str(args, "head")
		if !c.absent(args, "head") && !git.InNamespace(agent, head) {
			return b, floorDeny(ops.RefOutsideNamespace, "", name, ops.Subject{Ref: head}, "refs/heads/agent/<name>/*")
		}
		base, ok := git.Branch(str(args, "base"))
		if !ok && !c.absent(args, "base") {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/base"}, "valid")
		}
		rep, d := check(gb.Project, "", head)
		if d != nil {
			return b, d
		}
		if rep != nil {
			if gb.OID = str(rep, "tip"); !git.ValidOID(gb.OID) {
				return b, floorDeny(ops.OidNotInRemoteRepo, "", name, ops.Subject{Ref: head}, "an OID pushed through :8082")
			}
		}
		gb.Ref, gb.Base = head, base
	case "gh.pr.comment", "gh.issue.comment":
		n := num(args, "number")
		if n < 1 && !c.absent(args, "number") {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/number"}, "valid")
		}
		gb.Number = n
	case "repo.merge":
		p, src, dst := c.res.project, str(args, "srcOid"), str(args, "dstOid")
		if !git.ValidOID(src) && !c.absent(args, "srcOid") || !git.ValidOID(dst) && !c.absent(args, "dstOid") {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/srcOid"}, "valid")
		}
		if strings.Trim(dst, "0") == "" {
			dst = "" // main doesn't exist yet
		}
		rep, d := check(p, src, "refs/heads/main")
		if d != nil {
			return b, d
		}
		switch {
		case rep == nil:
		case rep["exists"] != true:
			return b, floorDeny(ops.NotFoundOrNotOwned, "", name, ops.Subject{}, "")
		case rep["contains"] != true:
			return b, floorDeny(ops.OidNotInRemoteRepo, "", name, ops.Subject{OID: src}, "an OID pushed through :8082")
		case str(rep, "tip") != dst:
			return b, deny(ops.Deny(ops.Stale, "ref_moved", ops.Slots{Op: name, By: "floor", Subject: ops.Subject{OID: src}}), "floor.git")
		}
		gb = git.Bound{Project: p, SrcOID: src, DstOID: dst}
		if t, ok := rep["taintsMain"].(bool); ok {
			taintsMain = t
		}
	}
	if strings.HasPrefix(name, "gh.") {
		body := str(args, "body")
		// §5.3 step 1: ValidateArgs refused a body holding agentbox-op:; the marker is rootd's, appended before H
		gb.Marker, gb.BodyHash = c.id, sha(body)
		b.args["body"] = body + git.Marker(c.id)
	}
	b.bound = boundOf(name, gb, taintsMain)
	return b, nil
}

// boundOf is gb as op's P binds it (#347): exactly the bound keys of op's registry template, none left out, so the
// renderer places each one (§5.4). dstOid is "" while main doesn't exist. taintsMain, whether the merge taints main, is
// for the approver alone: agentbox-git's answer, or "" without one (a quote). Recheck doesn't compare it, and the merge
// decides again when it runs (#959).
func boundOf(op string, gb git.Bound, taintsMain any) map[string]any {
	all := map[string]any{"remote": gb.Remote, "remoteUrl": gb.URL, "ghNodeId": gb.NodeID, "visibility": gb.Visibility, "project": gb.Project,
		"oid": gb.OID, "ref": gb.Ref, "base": gb.Base, "number": gb.Number, "marker": gb.Marker, "bodySha256": gb.BodyHash, "srcOid": gb.SrcOID,
		"dstOid": gb.DstOID, "taintsMain": taintsMain}
	o, _ := ops.Lookup(op)
	b := map[string]any{}
	for _, f := range o.Fields {
		if f.From == ops.FromBound {
			b[f.Name] = all[f.Name]
		}
	}
	return b
}

// Recheck is execute's re-check of a git op (§5.2): the remotes row and GitHub's view of the repo, then the bound
// commit (repo.push), head ref (gh.pr.create) or main (repo.merge, repo.import).
func (g gitOp) Recheck(s *server, id string, p pendingP, bound json.RawMessage) reply {
	var b git.Bound
	if json.Unmarshal(bound, &b) != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the stored bound inputs do not parse")
	}
	stale := func(what, why string) reply {
		return s.refusal(id, ops.Deny(ops.Stale, what, ops.Slots{Op: p.Name, By: "floor"}), why)
	}
	if p.Name != "repo.merge" && p.Name != opRepoImport {
		rem, ok := s.remote(b.Remote, p.Agent)
		if !ok || rem.URL != b.URL || rem.NodeID != b.NodeID || rem.Project != b.Project || rem.Visibility != b.Visibility {
			return stale("remote_changed", "the remotes row changed since the op was bound")
		}
		rep, err := s.gitOK(map[string]any{"call": "remote.lookup", "url": b.URL}, 2*time.Minute)
		if err != nil {
			return s.refusal(id, ops.Deny(ops.RemoteRejected, whatOf(rep, "unreachable"), ops.Slots{Op: p.Name, By: "floor"}), "GitHub re-check: "+err.Error())
		}
		if rep["nodeId"] != b.NodeID || rep["visibility"] != b.Visibility {
			return stale("remote_changed", fmt.Sprintf("GitHub has node %v %v, bound %s %s", rep["nodeId"], rep["visibility"], b.NodeID, b.Visibility))
		}
	}
	switch p.Name {
	case "repo.merge", opRepoImport:
		// main's tip now: a merge onto a moved main is refused before its INTENT, and the effect's compare-and-swap
		// stays the backstop. An import can be what makes the repo
		rep, err := s.gitOK(map[string]any{"call": "repo.check", "agent": p.Agent, "project": b.Project, "ref": "refs/heads/main"}, time.Minute)
		switch {
		case err != nil:
			return s.refusal(id, ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: p.Name, By: "forwarder"}), "main check: "+err.Error())
		case rep["exists"] != true && p.Name == "repo.merge":
			return s.refusal(id, floor(ops.NotFoundOrNotOwned, "", p.Name), "the repo is not there")
		case str(rep, "tip") != b.DstOID:
			return stale("ref_moved", "main moved since the op was bound")
		}
	case "repo.push":
		rep, err := s.gitOK(map[string]any{"call": "repo.check", "agent": p.Agent, "project": b.Project, "oid": b.OID}, time.Minute)
		if err != nil || rep["contains"] != true {
			why := "the OID is in no branch now"
			if err != nil {
				why += ": " + err.Error()
			}
			return s.refusal(id, ops.Deny(ops.OidNotInRemoteRepo, "", ops.Slots{Op: p.Name, By: "floor"}), why)
		}
	case "gh.pr.create":
		rep, err := s.gitOK(map[string]any{"call": "remote.ref", "agent": p.Agent, "project": b.Project, "url": b.URL, "ref": b.Ref}, 2*time.Minute)
		if err != nil {
			return s.refusal(id, ops.Deny(ops.RemoteRejected, whatOf(rep, "unreachable"), ops.Slots{Op: p.Name, By: "floor"}), "head check: "+err.Error())
		}
		switch str(rep, "oid") {
		case b.OID:
		case "":
			return s.refusal(id, ops.Deny(ops.RemoteRejected, "no_commits", ops.Slots{Op: p.Name, By: "floor"}), "the head ref is not on the remote")
		default:
			return stale("ref_moved", "the remote head ref moved since the op was bound")
		}
	}
	return nil
}

// gitExecWait is how long rootd waits for agentbox-git's exec of an effect: longer than agentbox-git's own bounds on it
// (a push's 10 min, then 2 min to read the ref back after a failed one), so a push's lock covers its whole effect.
const gitExecWait = 15 * time.Minute

// replyMargin is how long before agentboxd stops waiting for a forwarded op (ops.OpWait) a run push's reply is due:
// what follows the due time, a RESULT, the DENY record and the reply's write, takes seconds (#605).
const replyMargin = time.Minute

// Effect has agentbox-git run the effect, once: it refuses an id it already started. A lost or unsettled reply is
// unknown: reconcile decides, now and after any restart, and never runs it again (§5.3, #316). A push holds its
// (remote, ref) lock, so it never lands between a pull request's head check and its POST. A run push whose reply is
// due waits for the lock only while its exec can still end by then (#605): after that it is BUSY, and nothing runs.
func (g gitOp) Effect(s *server, id string, p pendingP, bound json.RawMessage) effectOut {
	var b git.Bound
	if json.Unmarshal(bound, &b) != nil {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), err: errors.New("the stored bound inputs do not parse")}
	}
	if p.Name == "repo.push" {
		var unlock func()
		if p.due.IsZero() {
			unlock = s.refs.lock(refKey(b))
		} else if unlock = s.refs.lockWithin(refKey(b), p.due.Add(-gitExecWait).Sub(s.clock())); unlock == nil {
			why := "its exec could not end before its reply is due: nothing ran"
			return effectOut{d: floor(ops.Busy, "", p.Name), detail: why, err: errors.New(why)}
		}
		defer unlock()
	}
	rep, err := s.git(map[string]any{"call": "exec", "id": id, "name": p.Name, "agent": p.Agent, "task": p.Task, "args": p.args, "bound": b}, gitExecWait)
	if err != nil {
		log.Printf("pending %s: exec: %v: reconciling", id, err)
		return effectOut{unknown: true, err: err}
	}
	if rep["ok"] != true && rep["unknown"] == true {
		// the request left and GitHub's answer didn't settle it (a timeout, a reset, a 5xx, an unreadable 2xx): it may
		// have stored the write, so reconcile looks for it by its marker
		log.Printf("pending %s: exec: outcome unknown (%v): reconciling", id, trunc(fmt.Sprint(rep["detail"]), 1024))
		return effectOut{unknown: true}
	}
	return gitEnd(p, rep)
}

// refKey is a git op's (remote, ref): GitHub's node id of the repo, so two remotes rows for one repo share it, and the
// ref (a push's, a pull request's head).
func refKey(b git.Bound) string { return b.NodeID + " " + b.Ref }

// headLock is gh.pr.create's (remote, ref) lock, which execute holds from the Recheck that reads the head through the
// effect that opens the pull request (§5.3); every other op takes none. A bound that doesn't parse fails the Recheck.
func (s *server) headLock(op string, bound json.RawMessage) (unlock func()) {
	var b git.Bound
	if op != "gh.pr.create" || json.Unmarshal(bound, &b) != nil {
		return func() {}
	}
	return s.refs.lock(refKey(b))
}

// prHead checks an executed pull request's headOid, GitHub's head.sha, against the OID the human signed (§5.3), from
// the effect and from a reconcile alike. Another head, with every push of rootd's held off by the (remote, ref) lock,
// means something outside rootd moved the ref: one ALERT and one ntfy alert name it, and out keeps headOid "", so no
// OID GitHub chose reaches the task (§5.3 Op outputs). A row an earlier release stored has no P that names the signed
// OID, so its out keeps none either, with no alert.
func (s *server) prHead(id string, p pendingP, out map[string]any) {
	signed, head := str(p.bound, "oid"), str(out, "headOid")
	if out == nil || p.op != nil && head == signed {
		return
	}
	if p.op != nil {
		s.prHeadAlert(id, p, signed, head)
	}
	out["headOid"] = ""
}

// prHeadAlert is prHead's ALERT and ntfy alert.
func (s *server) prHeadAlert(id string, p pendingP, signed, head string) {
	if !git.ValidOID(head) {
		head = "unknown" // GitHub named none
	}
	msg := fmt.Sprintf("pull request %s of task %s (agent %s) opened at head %s, not the signed %s", id, p.Task, p.Agent, head, signed)
	log.Printf("ALERT %s", msg)
	go s.audit(map[string]any{"type": "ALERT", "reason": "pr_head", "opId": id, "task": p.Task, "headOid": head, "boundOid": signed})
	if s.cfg.Alert != nil {
		if err := s.cfg.Alert("agentbox: pull request head", msg); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
}

// keyLocks is one lock per key, made at first use and dropped once nothing holds it or waits for it.
type keyLocks struct {
	mu sync.Mutex
	m  map[string]*keyLock
}

type keyLock struct {
	held chan struct{} // one token while the lock is held
	n    int           // its holder and waiters
}

// lock takes key's lock and returns its unlock.
func (k *keyLocks) lock(key string) (unlock func()) { return k.take(key, nil) }

// lockWithin is lock that waits at most d, and takes nothing after it, or at once when d isn't positive: unlock is
// then nil.
func (k *keyLocks) lockWithin(key string, d time.Duration) (unlock func()) {
	if d <= 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	return k.take(key, ctx.Done())
}

// take takes key's lock, or nothing once give closes: a nil give never does.
func (k *keyLocks) take(key string, give <-chan struct{}) (unlock func()) {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyLock{}
	}
	l := k.m[key]
	if l == nil {
		l = &keyLock{held: make(chan struct{}, 1)}
		k.m[key] = l
	}
	l.n++
	k.mu.Unlock()
	drop := func() {
		k.mu.Lock()
		if l.n--; l.n == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
	select {
	case l.held <- struct{}{}:
		return func() {
			<-l.held
			drop()
		}
	case <-give:
		drop()
		return nil
	}
}

// gitEnd is the outcome agentbox-git answered for an effect it ran (the exec's reply, or the outcome it kept for a
// reconcile): its outputs, or the denial its refusal maps to. GitHub's and git's text stays in detail (§6.3).
func gitEnd(p pendingP, rep map[string]any) effectOut {
	if rep["ok"] == true {
		out, _ := rep["outputs"].(map[string]any)
		return effectOut{out: out}
	}
	d := floor(ops.EffectFailed, "", p.Name)
	switch {
	case rep["stale"] != nil:
		d = ops.Deny(ops.Stale, str(rep, "stale"), ops.Slots{Op: p.Name, By: "floor"})
	case rep["what"] != nil:
		d = ops.Deny(ops.RemoteRejected, str(rep, "what"), ops.Slots{Op: p.Name, By: "floor"})
	case p.Name == opRepoImport:
		return importFailed(p, trunc(str(rep, "detail")+str(rep, "error"), 1024))
	}
	return effectOut{d: d, detail: trunc(str(rep, "detail")+str(rep, "error"), 1024)} // a refusal sets one of them (#546)
}

// importFailed is the end of a repo.import that didn't take place, and why, for the person who sent it: only git on the box had a part in it.
func importFailed(p pendingP, why string) effectOut {
	return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: escaped(masked(why)), word: ops.EffectFailed.String()}
}

// Reconcile looks for the effect through agentbox-git, twice, reconcileGap apart. Found: RESULT executed. Not found:
// indeterminate, which re-offers a gh.* write: a new pending P with a fresh nonce and the same marker (toIndeterminate). A look GitHub refuses for good
// (the repo or the item is gone, the token is refused) found nothing; one that can't reach GitHub, or is rate limited,
// is tried again later (F3.16). A run push whose reply is due looks only until then (#605): with no time left for a
// look, the row stays executing, as after a look that fails, so the sweep's reconcile decides it. An import that isn't found has failed for
// good: agentbox-git refuses its exec from then on.
func (g gitOp) Reconcile(s *server, row pendingRow, p pendingP) reply {
	id := row.ID
	var b json.RawMessage = row.Bound
	since := row.CreatedAt
	for try := 0; try < 2; try++ {
		wait := 10 * time.Minute
		if !p.due.IsZero() {
			left := p.due.Sub(s.clock())
			if try > 0 {
				left -= reconcileGap
			}
			if wait = min(wait, left); wait <= 0 {
				log.Printf("pending %s: its reply is due before a look: left executing for the sweep", id)
				return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "its reply is due before a look"}
			}
		}
		if try > 0 {
			time.Sleep(reconcileGap)
		}
		rep, err := s.git(map[string]any{"call": "reconcile", "id": id, "name": p.Name, "agent": p.Agent, "bound": b, "since": since}, wait)
		if err == nil && rep["done"] == true && rep["unknown"] != true {
			// agentbox-git ran the effect and kept the outcome the lost exec reply held (F2.12)
			log.Printf("pending %s: reconcile got the outcome agentbox-git kept", id)
			return s.ended(id, p, gitEnd(p, rep))
		}
		if w := str(rep, "what"); err == nil && rep["ok"] != true && rep["unknown"] != true && w != "" &&
			ops.Deny(ops.RemoteRejected, w, ops.Slots{}).Next != ops.Retry {
			// GitHub refused the look for good, so it found nothing. Not a refusal: no reply, no GitHub, rate limited,
			// or an answer agentbox-git couldn't read
			log.Printf("pending %s: reconcile refused (%s), counted as not found: %s", id, w, trunc(str(rep, "detail"), 1024))
			continue
		}
		if err != nil || rep["ok"] != true {
			log.Printf("pending %s: reconcile: %v %v", id, err, rep)
			why := gitWhy(rep)
			if err != nil {
				why = err.Error()
			}
			return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "agentbox-git: " + why}
		}
		if rep["found"] == true {
			out, _ := rep["outputs"].(map[string]any)
			log.Printf("pending %s: reconcile found the effect: RESULT executed", id)
			return s.result(id, p, "executed", ops.Denial{}, out, "")
		}
		if p.Name == opRepoImport {
			return s.ended(id, p, importFailed(p, "the import was cut off, and main is as it was: run it again"))
		}
	}
	return s.result(id, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "the effect was not found on the remote")
}

// repoCreate is repo.create's executor (Safe, §5.3): agentbox-git makes the task's agent a local bare repo. The agent
// is bound from rootd's own registry row, never from the request.
type repoCreate struct{}

type repoBound struct {
	Agent   string `json:"agent"`
	Project string `json:"project"`
}

func (repoCreate) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	b := binding{args: maps.Clone(args)}
	name := str(args, "name")
	if !git.ValidProject(name) && !c.absent(args, "name") {
		return b, deny(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: "repo.create", By: "floor", Subject: ops.Subject{Pointer: "/name"}, Expect: "valid"}), "floor.repo_name")
	}
	b.bound = map[string]any{"agent": c.row.agent, "project": name}
	return b, nil
}

func (repoCreate) Recheck(*server, string, pendingP, json.RawMessage) reply { return nil }

func (repoCreate) Effect(s *server, id string, p pendingP, bound json.RawMessage) effectOut {
	var b repoBound
	if json.Unmarshal(bound, &b) != nil || b.Agent != p.Agent || !git.ValidProject(b.Project) {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), err: errors.New("the bound inputs are not this task's agent and a project")}
	}
	_, err := s.gitOK(map[string]any{"call": "repo.create", "agent": b.Agent, "project": b.Project}, time.Minute)
	return effectOf(p.Name, nil, err)
}

// Reconcile asks agentbox-git whether the repo is there: it is created once, and only by this op.
func (repoCreate) Reconcile(s *server, row pendingRow, p pendingP) reply {
	var b repoBound
	json.Unmarshal(row.Bound, &b)
	rep, err := s.gitOK(map[string]any{"call": "repo.check", "agent": b.Agent, "project": b.Project}, time.Minute)
	switch {
	case err != nil:
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": err.Error()}
	case rep["exists"] == true:
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	}
	return s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "the repo is not there")
}

// testWrite is file.write's executor on a test box (AGENTBOX_TEST_GATE_EFFECT): the effect writes the content where the
// gate looks, in rootd.
type testWrite struct{ write Effect }

// Bind binds every key of file.write's template (#737). The path's app is the caller's own, which the resolver found
// before the binder runs (#746): a test box has the apps AGENTBOX_TEST_APPS names. The write's own target,
// <dir>/<op id> (cmd/agentbox testEffects), is new: it replaces no bytes, so the previous file is the SHA-256 of none,
// not absent (a creation, which a phone may not approve), and the diff is the content.
func (testWrite) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	path, content := str(args, "path"), str(args, "content")
	return binding{args: maps.Clone(args), bound: map[string]any{"path": path, "app": c.res.app.Name, "appId": int64(c.res.app.M),
		"contentSha256": sha(content), "contentLen": int64(len(content)), "previousSha256": sha(""), "previousLen": int64(0), "diff": content}}, nil
}

func (testWrite) Recheck(*server, string, pendingP, json.RawMessage) reply { return nil }

func (t testWrite) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	out, err := t.write(id, p.args)
	return effectOf(p.Name, out, err)
}

// Reconcile can't see a test write: the row is indeterminate.
func (testWrite) Reconcile(s *server, row pendingRow, p pendingP) reply {
	return s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "a test write is not inspected")
}
