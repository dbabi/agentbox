package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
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
// (upgradeRows), then every approved row past its window expires, every executing row with no INTENT is refused
// (nothing ran), and one with a RESULT takes its state. A row with an INTENT and no RESULT needs agentbox-git, which
// starts after rootd, so reconcileBrokers finishes it: it returns those rows, and the ones auditd couldn't answer for.
// Each row claimed after it is this process's own execution (#528).
func (s *server) reconcileStart() (left []string) {
	if err := s.upgradeRows(); err != nil {
		log.Printf("pending rows of an earlier release: %v; the next start tries again", err)
	}
	s.expireAll()
	for _, id := range s.pendingIDs("executing") {
		intent, status, err := s.opState(id)
		switch {
		case err != nil:
			log.Printf("pending %s: op.get: %v: left executing", id, err)
			left = append(left, id)
		case !intent:
			s.finish(id, "refused", "BUSY", nil) // rootd stopped between the claim and the INTENT: nothing ran
			log.Printf("pending %s: no INTENT: refused", id)
		case status != "":
			s.finish(id, status, "", nil)
			log.Printf("pending %s: RESULT %s found", id, status)
		default:
			left = append(left, id)
		}
	}
	return left
}

func (s *server) pendingIDs(state string) []string {
	rows, err := s.db.Query(`SELECT id FROM pending WHERE state=? ORDER BY created_at`, state)
	if err != nil {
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

// reconcileBrokers is recovery's second pass, once rootd is ready: the effect of each row reconcileStart left is found
// through agentbox-git, waiting for the service if it is not up yet, and the RESULT written. Each pass tries every row
// that still waits once, so one that keeps failing holds up no other (F3.16), and a row gets at most 61 tries.
func (s *server) reconcileBrokers(left []string) {
	for try := 0; try <= 60 && len(left) > 0; try++ {
		if try > 0 {
			time.Sleep(reconcileRetry)
		}
		var again []string
		for _, id := range left {
			if s.reconcileRow(id)["retry"] == true {
				again = append(again, id)
			}
		}
		left = again
	}
}

// reconcileGap is how long reconcile waits before it lists again: GitHub's listings can lag (§5.3 step 4). reconcileRetry
// is the pause between reconcileBrokers' passes. Vars, so tests can shorten them.
var reconcileGap, reconcileRetry = 30 * time.Second, 10 * time.Second

// reconcileRow inspects one executing row, unless this process is running or settling it right now: then it answers
// "running now", for a later try (#528).
func (s *server) reconcileRow(id string) reply {
	if _, busy := s.inflight.LoadOrStore(id, true); busy {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "running now"}
	}
	defer s.inflight.Delete(id)
	return s.inspect(id)
}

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
		s.finish(id, status, "", nil)
		return reply{"ok": status == "executed", "id": id, "state": status}
	}
	row, p, err := s.loadRow(id)
	if err != nil {
		var old bool
		if p, old = legacyP(row.Op); !old {
			return reply{"ok": false, "id": id, "error": "the stored P does not hold"}
		}
	}
	ex := s.executor(p.Name)
	if ex == nil {
		return reply{"ok": false, "id": id, "state": "executing", "error": "no executor inspects " + p.Name + " in this release"}
	}
	return ex.Reconcile(s, row, p)
}

// reoffer is §5.3 step 5's new pending P after an indeterminate gh.* write, built from row's P as the loader read it
// before the row turned final: the same op, texts and marker, with the task's taint epochs as they are now, so a
// taint since the first bind doesn't refuse its INTENT (F3.29), and a fresh nonce, expiry, audit head and quote
// counters. It uses no ask budget: kind free. A task that ended other than completed keeps no ask (§4.2 step 6), so it
// gets none (F3.38).
func (s *server) reoffer(row pendingRow, p pendingP) {
	o, _ := ops.Lookup(p.Name)
	in := pInputs{op: o, args: p.args, bound: p.bound, agent: p.Agent, task: p.Task, trace: p.Trace, chain: p.Chain, epochs: p.TaintEpochs}
	if _, epochs, err := s.effectiveTaint(row.Task); err == nil {
		in.epochs = epochs
	} else {
		log.Printf("pending %s: the re-offer keeps the first bind's taint epochs: taint.get: %v", row.ID, err)
	}
	now := s.clock().UnixMilli()
	if err := s.fill(&in, now); err != nil {
		log.Printf("pending %s: indeterminate; not re-offered: %v", row.ID, err)
		return
	}
	id := ids.New(ids.Pending)
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("pending %s: re-offer: %v", row.ID, err)
		return
	}
	defer tx.Rollback()
	// in the transaction that inserts it: tasks.end denies a task's open asks in its own
	var key string
	if err := tx.QueryRow(`SELECT p.match_key, t.quote_items, t.quote_deny FROM pending p JOIN task_registry t ON t.task = p.task WHERE p.id=? AND
		(t.ended_at IS NULL OR t.end_reason='completed')`, row.ID).Scan(&key, &in.quotes.TaskItems, &in.quotes.TaskDeny); err != nil {
		why := err.Error()
		if errors.Is(err, sql.ErrNoRows) {
			why = "its task ended other than completed"
		}
		log.Printf("pending %s: indeterminate; not re-offered: %s", row.ID, why)
		return
	}
	var st storedP
	err = traceQuotes(tx, in.trace, &in.quotes)
	if err == nil {
		st, err = buildP(in)
	}
	if err != nil {
		log.Printf("pending %s: indeterminate; not re-offered: %v", row.ID, err)
		return
	}
	// kind free: past every cap, with no budget used (§5.4); the indeterminate row's next names it (ask.status, #349)
	err = insertAsk(tx, askRow{id: id, task: row.Task, agent: row.Agent, trace: in.trace, key: key, kind: "free", nonce: in.nonce, st: st,
		expiresAt: in.expiresAt, now: now})
	if err == nil {
		_, err = tx.Exec(`UPDATE pending SET next=? WHERE id=?`, id, row.ID)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		log.Printf("pending %s: re-offer: %v", row.ID, err)
		return
	}
	log.Printf("pending %s: indeterminate; re-offered as %s (agentbox approve %s)", row.ID, id, id)
	s.notify(id, "agentbox: ask from "+row.Agent, p.Name+" "+row.ID+" is indeterminate; re-offered: agentbox approve "+id)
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
