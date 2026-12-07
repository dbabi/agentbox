package rootd

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"maps"
	"strings"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// query is one query on auditd's rootd socket (op.get, audit.head).
func (s *server) query(r map[string]any) (map[string]any, error) {
	if s.auditQ != nil {
		return s.auditQ(r)
	}
	return auditCall(s.cfg.AuditSocket, r)
}

// opState is auditd's record of op id (op.get): no INTENT, an INTENT alone, or its RESULT's status.
func (s *server) opState(id string) (intent bool, status string, err error) {
	rep, err := s.query(map[string]any{"type": "op.get", "opId": id})
	if err != nil {
		return false, "", err
	}
	if rep["ok"] != true {
		return false, "", fmt.Errorf("op.get: %v", rep["code"])
	}
	o, _ := rep["op"].(map[string]any)
	if o == nil {
		return false, "", nil
	}
	st, _ := o["status"].(string)
	return true, st, nil
}

// reconcileStart is recovery's first pass (§5.2), before rootd listens: an earlier release's rows first
// (upgradeRows), then every pending or approved row past its window expires, every executing row with no INTENT is
// refused BUSY (nothing ran), and one with a RESULT takes its state, an indeterminate one with its re-offer
// (toIndeterminate). A row with an INTENT and no RESULT needs agentbox-git, which starts after rootd: the sweep settles
// it; a workspace.restore's is settled here by the live tree's digest (#360). Then each task block an undo held goes,
// but an executing row's. Each row claimed after it is this process's own execution (#528).
// shortcut: a batch's members are #358's to settle.
func (s *server) reconcileStart() {
	if err := s.upgradeRows(); err != nil {
		log.Printf("pending rows of an earlier release: %v; the next start tries again", err)
	}
	s.expireAll()
	for _, id := range s.pendingIDs(`state='executing'`) {
		intent, status, err := s.opState(id)
		switch {
		case err != nil:
			log.Printf("pending %s: op.get: %v: left executing for the sweep", id, err)
		case !intent:
			s.finish(id, "refused", "BUSY", nil) // rootd stopped between the claim and the INTENT: nothing ran
			log.Printf("pending %s: no INTENT: refused", id)
		case status != "":
			s.took(id, status)
			log.Printf("pending %s: RESULT %s found", id, status)
		case len(s.pendingIDs(`id=? AND json_extract(op, '$.name')='workspace.restore'`, id)) == 1:
			log.Printf("pending %s: a restore with an INTENT alone: %v", id, s.reconcileRow(id)) // its task block keeps the tree as it was
		}
	}
	s.releaseUndos()
}

// pendingIDs is the ids of the rows where matches, oldest first.
func (s *server) pendingIDs(where string, args ...any) []string {
	rows, err := s.db.Query(`SELECT id FROM pending WHERE `+where+` ORDER BY created_at, id`, args...)
	if err != nil {
		log.Printf("pending rows: %v", err)
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		rows.Scan(&id)
		out = append(out, id)
	}
	return out
}

// took moves executing row id to the state its RESULT has: an indeterminate one through toIndeterminate, with its
// re-offer, which it gets once whichever pass moves it.
func (s *server) took(id, status string) {
	if status != "indeterminate" {
		s.finish(id, status, "", nil)
		return
	}
	row, p, err := s.loadRow(id)
	if err != nil {
		p, _ = legacyP(row.Op) // an earlier release's row: its name, and no P to re-offer
	}
	s.toIndeterminate(id, p)
}

// crash is AGENTBOX_TEST_CRASH at one of the pending points (#351): a test box's rootd dies there, once.
func (s *server) crash(point string) {
	if s.cfg.SealCrash != nil {
		s.cfg.SealCrash(point)
	}
}

// sweepEvery is the sweep's period, gitWait how long the first sweep waits for agentbox-git and gitPoll how often it
// asks. reconcileGap is how long a reconcile waits before it lists again: GitHub's listings can lag (§5.3 step 4).
// Vars, so tests can shorten them.
var sweepEvery, gitWait, gitPoll, reconcileGap = time.Minute, 10 * time.Minute, 5 * time.Second, 30 * time.Second

// sweepLoop is recovery's second pass (§5.2), from READY=1 until ctx ends: the first sweep once agentbox-git answers,
// which starts after rootd, or after gitWait, then one every sweepEvery.
func (s *server) sweepLoop(ctx context.Context) {
	for end := time.Now().Add(gitWait); time.Now().Before(end); {
		if _, err := s.git(map[string]any{"call": "list"}, gitPoll); err == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(gitPoll):
		}
	}
	for {
		s.sweep()
		select {
		case <-ctx.Done():
			return
		case <-time.After(sweepEvery):
		}
	}
}

// sweep is one pass of recovery's sweep: each approved row inside its window, not a batch row or member, goes to the
// runner, the one path that runs a row a crash left approved (#350); then each executing row this process isn't
// running goes through its executor's Reconcile, once. A row whose look fails, a broker down, stays executing for the
// next sweep, and holds up no other (F3.16).
func (s *server) sweep() {
	now := s.clock().UnixMilli()
	for _, id := range s.pendingIDs(`state='approved' AND approved_at > ? AND batch IS NULL AND json_extract(op, '$.name') != 'ask.batch'`,
		now-approvalTTL.Milliseconds()) {
		s.executeLater(id)
	}
	for _, id := range s.pendingIDs(`state='executing'`) {
		if rep := s.reconcileRow(id); rep["retry"] == true {
			log.Printf("pending %s: left executing for the next sweep: %v", id, rep["error"])
		}
	}
}

// reconcileRow inspects one executing row, unless this process is running or settling it right now: then it answers
// "running now", for a later try (#528).
func (s *server) reconcileRow(id string) reply {
	if _, busy := s.inflight.LoadOrStore(id, true); busy {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "running now"}
	}
	defer s.inflight.Delete(id)
	return s.inspect(id)
}

// reconciling marks an id in flight whose executor's Reconcile runs: its RESULT is a reconcile's verdict.
const reconciling = "reconciling"

// inspect settles one executing row, which the caller holds in flight: a RESULT already in the chain gives its state;
// else the op's executor looks for the effect (Reconcile). It never runs the effect.
func (s *server) inspect(id string) reply {
	intent, status, err := s.opState(id)
	if err != nil {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "op.get: " + err.Error()}
	}
	if !intent {
		s.finish(id, "refused", "BUSY", nil)
		return reply{"ok": false, "id": id, "state": "refused"}
	}
	if status != "" {
		s.took(id, status)
		return reply{"ok": status == "executed", "id": id, "state": status}
	}
	row, p, err := s.loadRow(id)
	if err != nil {
		var old bool
		if p, old = legacyP(row.Op); !old {
			return reply{"ok": false, "id": id, "error": "the stored P does not hold"}
		}
	}
	ex := s.runner(p.Name)
	if ex == nil {
		return reply{"ok": false, "id": id, "state": "executing", "error": "no executor inspects " + p.Name + " in this release"}
	}
	s.inflight.Store(id, reconciling)
	return ex.Reconcile(s, row, p)
}

// toIndeterminate is every move of an executing row to indeterminate (§5.2 recovery, §5.3 step 5), after its RESULT
// said so. One BEGIN IMMEDIATE moves it and, for a gh.* write whose task is live or ended completed, inserts its
// re-offer: a kind free ask with the same op, texts and marker, the task's taint epochs as they are now, so a taint
// since the first bind doesn't refuse its INTENT (F3.29), and a fresh nonce, expiry, audit head and quote counters,
// which next names. The texts move to it as the row's end. So a crash between the move and the re-offer can't lose
// the body. A row an earlier release stored has no P to re-offer (#347). The move sends one fixed ntfy alert that
// names agentbox op resolve, and the re-offer's ask if there is one.
func (s *server) toIndeterminate(id string, p pendingP) {
	var in *pInputs
	now := s.clock().UnixMilli()
	if o, ok := ops.Lookup(p.Name); ok && strings.HasPrefix(p.Name, "gh.") && p.op != nil {
		in = &pInputs{op: o, args: p.args, bound: p.bound, agent: p.Agent, task: p.Task, trace: p.Trace, chain: p.Chain, epochs: p.TaintEpochs}
		if _, epochs, err := s.effectiveTaint(p.Task); err == nil {
			in.epochs = epochs
		} else {
			log.Printf("pending %s: the re-offer keeps the first bind's taint epochs: taint.get: %v", id, err)
		}
		if err := s.fill(in, now); err != nil {
			log.Printf("pending %s: not re-offered: %v", id, err)
			in = nil
		}
	}
	next, moved, err := s.moveIndeterminate(id, in, now)
	if err != nil && in != nil {
		log.Printf("pending %s: not re-offered: %v", id, err)
		next, moved, err = s.moveIndeterminate(id, nil, now)
	}
	switch {
	case err != nil:
		log.Printf("pending %s: indeterminate: %v; left executing for the sweep", id, err)
		return
	case !moved:
		return // another pass moved it
	}
	task, title := p.Task, "agentbox: indeterminate op"
	if task == "" {
		task = "none"
	}
	// a fixed template from P only, as an ask's (§5.4 phone flow step 1)
	msg := p.Name + " " + id + " of task " + task + " may or may not have taken effect: agentbox op resolve --id " + id + " --outcome executed|failed"
	if next != "" {
		log.Printf("pending %s: indeterminate; re-offered as %s (agentbox approve %s)", id, next, next)
		s.notify(next, title, msg+"; re-offered: agentbox approve "+next)
		return
	}
	log.Printf("pending %s: indeterminate; agentbox op resolve settles it", id)
	if s.cfg.Alert != nil {
		if err := s.cfg.Alert(title, msg); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
}

// moveIndeterminate is toIndeterminate's transaction, with the re-offer of in, or none if in is nil or the task ended
// other than completed (§4.2 step 6, F3.38). moved is false for a row that is not executing.
func (s *server) moveIndeterminate(id string, in *pInputs, now int64) (next string, moved bool, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	var key, task, agent, st string
	if err := tx.QueryRow(`SELECT match_key, task, agent, state FROM pending WHERE id=?`, id).Scan(&key, &task, &agent, &st); err != nil || st != "executing" {
		return "", false, err
	}
	if in != nil {
		// in the transaction that inserts it: tasks.end denies a task's open asks in its own
		err := tx.QueryRow(`SELECT quote_items, quote_deny FROM task_registry WHERE task=? AND (ended_at IS NULL OR end_reason='completed')`, task).
			Scan(&in.quotes.TaskItems, &in.quotes.TaskDeny)
		var stp storedP
		switch {
		case errors.Is(err, sql.ErrNoRows):
			log.Printf("pending %s: not re-offered: its task ended other than completed", id)
		case err == nil:
			if err = traceQuotes(tx, in.trace, &in.quotes); err == nil {
				stp, err = buildP(*in)
			}
			if err == nil {
				next = ids.New(ids.Pending)
				// kind free: past every cap, with no budget used (§5.4); next names it (ask.status, #349)
				err = insertAsk(tx, askRow{id: next, task: task, agent: agent, trace: in.trace, key: key, kind: "free", nonce: in.nonce, st: stp,
					expiresAt: in.expiresAt, now: now})
			}
			if err != nil {
				return "", false, err
			}
		default:
			return "", false, err
		}
	}
	if err := settle(tx, final{state: "indeterminate", next: next}, `id=:id`, sql.Named("id", id)); err != nil {
		return "", false, err
	}
	return next, true, tx.Commit()
}

// pendingDeny is pending.deny{id} (§5.3 Admin ops without an approver signature): an admin's denial of an open ask,
// audited as an admin op: its INTENT under its own op_ id, naming the row, auditd's ACK, the move to denied
// ASK_DENIED through settle, then RESULT. It writes no pending.signer, which names only the approver whose signature
// approved the row (#24). With no ACK, nothing changes.
func (s *server) pendingDeny(id, admin string) reply {
	var st string
	if !ids.Is(ids.Pending, id) || s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st) != nil || st != "pending" && st != "approved" {
		return reply{"ok": false, "error": "no open ask " + id}
	}
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": "pending.deny", "origin": "admin", "args": map[string]any{"id": id},
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	moved, err := s.denyOpen(id)
	res := map[string]any{"type": "RESULT", "opId": op, "status": "executed"}
	switch {
	case err != nil:
		res["status"], res["detail"] = "failed", err.Error()
	case !moved:
		res["status"], res["detail"] = "failed", "the ask is no longer open"
	}
	rerr := s.audit(res)
	switch {
	case err != nil:
		return reply{"ok": false, "error": "nothing changed: " + err.Error()}
	case !moved:
		return reply{"ok": false, "error": "no open ask " + id}
	}
	log.Printf("pending %s: denied by %s (%s)", id, admin, op)
	rep := reply{"ok": true, "id": id, "state": "denied"}
	if rerr != nil {
		rep["ok"], rep["error"] = false, "the ask is denied, but its audit RESULT was not ACKed: "+rerr.Error()
	}
	return rep
}

// denyOpen is pending.deny's transaction: id, if still pending or approved, moves to denied ASK_DENIED. It reports
// whether it moved.
func (s *server) denyOpen(id string) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pending WHERE id=? AND state IN ('pending','approved')`, id).Scan(&n); err != nil || n != 1 {
		return false, err
	}
	if err := settle(tx, final{state: "denied", reason: ops.AskDenied.String()}, `id=:id`, sql.Named("id", id)); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// opResolve is op.resolve{id, outcome} (§5.2 recovery): a human settles an indeterminate row as executed or failed.
// It is an admin op of its own, its INTENT under an op_ id, since auditd keeps one RESULT per op id and the row's said
// indeterminate: the INTENT, the move in one BEGIN IMMEDIATE, then RESULT. executed also denies ASK_DENIED each open
// row the row's next names, its gh.* re-offer and that one's re-pends, so the write isn't sent twice; failed leaves
// them open, for an approver. With no ACK, nothing changes.
func (s *server) opResolve(r request, admin string) reply {
	o, _ := ops.Lookup("op.resolve")
	args, aerr := o.ValidateArgs(r.Args)
	id, outcome := str(args, "id"), str(args, "outcome")
	if aerr != nil || !ids.Is(ids.Pending, id) || outcome != "executed" && outcome != "failed" {
		return fail("bad_request")
	}
	var st string
	if s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st) != nil {
		return fail("not_found")
	}
	if st != "indeterminate" {
		return reply{"ok": false, "reason": "not_indeterminate", "state": st, "error": "op resolve settles only an indeterminate op, and " + id + " is " + st}
	}
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": "op.resolve", "origin": "admin", "args": map[string]any{"id": id, "outcome": outcome},
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	denied, err := s.resolveRow(id, outcome)
	res := map[string]any{"type": "RESULT", "opId": op, "status": "executed"}
	if err != nil {
		res["status"], res["detail"] = "failed", err.Error()
	}
	rerr := s.audit(res)
	if err != nil {
		return reply{"ok": false, "error": "nothing changed: " + err.Error()}
	}
	log.Printf("pending %s: resolved %s by %s (%s); open re-offers denied: %v", id, outcome, admin, op, denied)
	rep := reply{"ok": true, "id": id, "state": outcome, "denied": denied}
	if rerr != nil {
		rep["ok"], rep["error"] = false, "the op is resolved, but its audit RESULT was not ACKed: "+rerr.Error()
	}
	return rep
}

// resolveRow is op.resolve's transaction: id from indeterminate to outcome, executed with no code and failed with
// EFFECT_FAILED, as the task's ask.status then shows it; for executed, each row along id's next, at most 8 hops
// (agentbox ask wait's), that is pending or approved inside its window (effState) is denied ASK_DENIED. It refuses a
// row that left indeterminate since the caller read it.
func (s *server) resolveRow(id, outcome string) ([]string, error) {
	now := s.clock().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var st string
	var next sql.NullString
	if err := tx.QueryRow(`SELECT state, next FROM pending WHERE id=?`, id).Scan(&st, &next); err != nil {
		return nil, err
	}
	if st != "indeterminate" {
		return nil, fmt.Errorf("%s is %s now", id, st)
	}
	f := final{state: "failed", reason: ops.EffectFailed.String()}
	if outcome == "executed" {
		if _, err := tx.Exec(`UPDATE pending SET reason=NULL WHERE id=?`, id); err != nil {
			return nil, err
		}
		f = final{state: "executed"}
	}
	if err := settle(tx, f, `id=:id`, sql.Named("id", id)); err != nil {
		return nil, err
	}
	denied := []string{}
	for hop, n := 0, next.String; outcome == "executed" && n != "" && hop < 8; hop++ {
		var st string
		var nn sql.NullString
		var exp, approved int64
		if err := tx.QueryRow(`SELECT state, next, expires_at, coalesce(approved_at, 0) FROM pending WHERE id=?`, n).Scan(&st, &nn, &exp, &approved); err != nil {
			return nil, err
		}
		if shown, _ := effState(st, "", exp, approved, now); shown == "pending" || shown == "approved" {
			if err := settle(tx, final{state: "denied", reason: ops.AskDenied.String()}, `id=:id`, sql.Named("id", n)); err != nil {
				return nil, err
			}
			denied = append(denied, n)
		}
		n = nn.String
	}
	return denied, tx.Commit()
}

// repend ends an approved row whose bound taint moved, at its re-check or at auditd's NACK of its INTENT (§5.2):
// refused STALE:taint_moved, and, while the floor and rootd's own Cedar pass (repass) still let the op ask, a new ask
// of kind free in the same transaction, which the row's next names. The re-pend keeps P's op, args, bound inputs (a
// gh.* marker too), agent, task, chain and trace, the row's match key and its texts; its nonce, expiry, quote
// counters, digests, release and audit head are fresh. It skips every cap, uses no budget and sends an ask's ntfy
// alert (§5.4). Nothing ran. A human-started P is never re-pended, and a Deny or any error makes no re-pend: next
// stays empty.
func (s *server) repend(row pendingRow, p pendingP, moved map[string]int64) reply {
	id, d, why := row.ID, ops.Deny(ops.Stale, "taint_moved", ops.Slots{Op: p.Name, By: "floor"}), "a taint epoch moved since the op was bound"
	if p.Task == "" {
		return s.refusal(id, d, why)
	}
	now := s.clock().UnixMilli()
	in, askWhy, err := s.repass(p, moved)
	if err == nil {
		err = s.fill(&in, now)
	}
	if err != nil {
		log.Printf("pending %s: not re-pended: %v", id, err)
		return s.refusal(id, d, why+"; not re-pended")
	}
	next := ids.New(ids.Pending)
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("pending %s: not re-pended: %v", id, err)
		return s.refusal(id, d, why+"; not re-pended")
	}
	defer tx.Rollback()
	// the row still executing, its task live or ended completed: a task that ended otherwise keeps no ask (§4.2 step 6)
	var key string
	err = tx.QueryRow(`SELECT p.match_key, t.quote_items, t.quote_deny FROM pending p JOIN task_registry t ON t.task = p.task WHERE p.id=? AND
		p.state='executing' AND (t.ended_at IS NULL OR t.end_reason='completed')`, id).Scan(&key, &in.quotes.TaskItems, &in.quotes.TaskDeny)
	var st storedP
	if err == nil {
		err = traceQuotes(tx, in.trace, &in.quotes)
	}
	if err == nil {
		st, err = buildP(in)
	}
	if err == nil {
		err = settle(tx, final{state: "refused", reason: d.Code + ":" + d.What, next: next}, `id=:id`, sql.Named("id", id))
	}
	if err == nil {
		err = insertAsk(tx, askRow{id: next, task: p.Task, agent: p.Agent, trace: in.trace, key: key, kind: "free", why: askWhy, nonce: in.nonce, st: st,
			expiresAt: in.expiresAt, now: now})
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		tx.Rollback() // rootd.db has one connection, which the refusal's own statement needs
		if errors.Is(err, sql.ErrNoRows) {
			err = errors.New("its task ended other than completed")
		}
		log.Printf("pending %s: not re-pended: %v", id, err)
		return s.refusal(id, d, why+"; not re-pended")
	}
	log.Printf("pending %s: refused %s:%s: %s; re-pended as %s (agentbox approve %s)", id, d.Code, d.What, why, next, next)
	// a fixed template from P only, as every ask's (§5.4 phone flow step 1)
	s.notify(next, "agentbox: ask from "+p.Agent, p.Name+" by task "+p.Task+" waits for a human: agentbox approve "+next)
	return reply{"ok": false, "id": id, "state": "refused", "reason": d.Code + ":" + d.What, "next": next, "error": why}
}

// repass is a re-pend's decision (§5.2, Appendix D): floorOutcome on the stored P, with the task's taint and the standing
// push policy as rootd reads them now, and rootd's own Cedar pass: Authorize over rootd's loaded set, with P's chain, that taint and the worst case
// of each value rootd doesn't keep, workspaceBound false, riskEscalated true and budgetLeftCents 0. Run or Ask
// re-pends, as an ask with the floor's fine reason; a Deny, or any error, is an error. It returns the re-pend's
// inputs: P's own, with the epoch of every subject P bound as moved and the view give it now, and the view's others.
func (s *server) repass(p pendingP, moved map[string]int64) (pInputs, string, error) {
	o, ok := ops.Lookup(p.Name)
	if !ok {
		return pInputs{}, "", fmt.Errorf("%s is no registry op", p.Name)
	}
	tainted, view, err := s.effectiveTaint(p.Task)
	if err != nil {
		return pInputs{}, "", fmt.Errorf("taint.get: %v", err)
	}
	set := s.policy.Load()
	if set == nil {
		return pInputs{}, "", errors.New("no policy set is loaded")
	}
	hop := int64(-1)
	for _, m := range p.Chain {
		if strings.HasPrefix(m, "agent:") {
			hop++
		}
	}
	c, err := ops.NewCtx(false, tainted, false, true, hop, 0, p.Agent)
	var rs []policy.Resource
	if err == nil {
		rs, err = policy.ResourcesFor(p.Name, p.args, p.Agent, nil) // no agent has skills yet (milestone 8)
	}
	if err != nil {
		return pInputs{}, "", fmt.Errorf("the input of rootd's Cedar pass: %v", err)
	}
	var ds []policy.Decision
	for _, r := range rs {
		ds = append(ds, set.Authorize(policy.Input{Op: p.Name, Chain: p.Chain, Ctx: c, Resource: r}))
	}
	dec := policy.Strictest(ds...)
	if dec.Outcome == policy.Deny {
		return pInputs{}, "", fmt.Errorf("rootd's Cedar pass denies it: %s %s (%s)", dec.Code, dec.Rule, dec.Diag)
	}
	row, b := taskRow{task: p.Task, agent: p.Agent, trace: p.Trace, chain: p.Chain}, binding{args: p.args, bound: p.bound}
	v, why, _ := floorOutcome(o, row, tainted, b, cedarOutcome{v: verdict(dec.Outcome), cause: dec.Cause}, s.pushView(&bindCtx{row: row}, o, b, tainted))
	if v == verdictDeny {
		return pInputs{}, "", errors.New("the floor denies it")
	}
	epochs := map[string]int64{}
	maps.Copy(epochs, p.TaintEpochs)
	maps.Copy(epochs, moved)
	maps.Copy(epochs, view)
	return pInputs{op: o, args: p.args, bound: p.bound, agent: p.Agent, task: p.Task, trace: p.Trace, chain: p.Chain, epochs: epochs}, why, nil
}
