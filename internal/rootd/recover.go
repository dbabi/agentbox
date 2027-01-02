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

// query is one line on auditd's rootd socket whose reply the caller reads (op.get, audit.head, a push's TAINT).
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
// refused BUSY (nothing ran; a batch member BATCH_ABORTED), and one with a RESULT takes its state, an indeterminate one
// with its re-offer (toIndeterminate). A row with an INTENT and no RESULT needs agentbox-git, which starts after rootd:
// the sweep settles it; a workspace.restore's is settled here by the live tree's digest (#360), a taint.clear's ends failed
// (#910), a file.write's is settled by its file's hash (#28), an app.rollback's by its app's row (#752), and a workbench build's by
// its own (#758). Then nothing
// in a batch runs again (§5.2 Batches): each batch row left approved or executing ends with its members (settleBatch),
// or once the sweep has settled a member still executing. Then each task block an undo held goes, but an executing
// row's. Each row claimed after it is this process's own execution (#528).
func (s *server) reconcileStart() {
	if err := s.upgradeRows(); err != nil {
		log.Printf("pending rows of an earlier release: %v; the next start tries again", err)
	}
	s.expireAll()
	for _, id := range s.pendingIDs(`state='executing' AND coalesce(json_extract(op, '$.name'), '') != 'ask.batch'`) {
		intent, status, err := s.opState(id)
		isClear, rerr := s.isClear(id)
		switch {
		case err != nil:
			log.Printf("pending %s: op.get: %v: left executing for the sweep", id, err)
		case rerr != nil:
			log.Printf("pending %s: the pending table: %v: left executing for the sweep", id, rerr)
		case !intent:
			s.finish(id, "refused", s.noIntent(id), nil) // rootd stopped between the claim and the INTENT: nothing ran
			log.Printf("pending %s: no INTENT: refused", id)
		case status == "executed" && len(s.pendingIDs(`id=? AND `+branchClear, id)) == 1:
			log.Printf("pending %s: auditd cleared the branch: the sweep tells agentbox-git, which starts after rootd", id) // (#959)
		case status != "" && isClear:
			log.Printf("pending %s: a clear with a RESULT %s: %v", id, status, s.clearEnded(id, status)) // what auditd did with it counts (#910)
		case status != "":
			s.took(id, status)
			log.Printf("pending %s: RESULT %s found", id, status)
		case isClear:
			log.Printf("pending %s: a clear with an INTENT alone: %v", id, s.reconcileRow(id)) // failed, whichever tree is there (#910)
		case len(s.pendingIDs(`id=? AND json_extract(op, '$.name')='workspace.restore'`, id)) == 1:
			log.Printf("pending %s: a restore with an INTENT alone: %v", id, s.reconcileRow(id)) // its task block keeps the tree as it was
		case len(s.pendingIDs(`id=? AND json_extract(op, '$.name')='file.write'`, id)) == 1:
			log.Printf("pending %s: a file.write with an INTENT alone: %v", id, s.reconcileRow(id)) // settled by the file's hash, its temp gone (#28)
		case len(s.pendingIDs(`id=? AND json_extract(op, '$.name')='app.rollback'`, id)) == 1:
			log.Printf("pending %s: a rollback with an INTENT alone: %v", id, s.reconcileRow(id)) // before a deploy can move the row again (#752)
		case len(s.pendingIDs(`id=? AND json_extract(op, '$.name')=?`, id, benchOp)) == 1:
			log.Printf("pending %s: a workbench build with an INTENT alone: %v", id, s.reconcileRow(id)) // its unit stops before a load reads the agent's workbench (#758)
		}
	}
	for _, id := range s.pendingIDs(`state IN ('approved','executing') AND json_extract(op, '$.name') = 'ask.batch'`) {
		s.settleBatch(id)
	}
	s.releaseUndos()
}

// noIntent is the reason of an executing row recovery finds with no INTENT, which it refuses: nothing ran (§5.2). A
// batch member's is BATCH_ABORTED, since nothing in a batch runs again after a restart (§5.2 Batches), any other's BUSY.
func (s *server) noIntent(id string) string {
	var n int
	if s.db.QueryRow(`SELECT count(*) FROM pending WHERE id=? AND batch IS NOT NULL`, id).Scan(&n); n == 1 {
		return ops.BatchAborted.String()
	}
	return ops.Busy.String()
}

// pendingIDs is pendingRows for a caller that goes on without the rows it can't read.
func (s *server) pendingIDs(where string, args ...any) []string {
	out, err := s.pendingRows(where, args...)
	if err != nil {
		log.Printf("pending rows: %v", err)
	}
	return out
}

// pendingRows is the ids of the rows where matches, oldest first.
func (s *server) pendingRows(where string, args ...any) (out []string, err error) {
	rows, err := s.db.Query(`SELECT id FROM pending WHERE `+where+` ORDER BY created_at, id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return out, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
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

// sweepLoop is recovery's second pass (§5.2), from READY=1 until ctx ends: a sweep at once and every sweepEvery. agentbox-git
// starts after rootd, and can't while 2/0 is full, so until it answers, or gitWait is over, each sweep leaves the rows that need
// it or agentboxd (lateRows), and only those: a clear must not wait for a service that it doesn't use (#910).
func (s *server) sweepLoop(ctx context.Context) {
	wait := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	if !s.untilKept(ctx) { // what was approved for the older release is still its own
		return
	}
	var next time.Time
	for end := time.Now().Add(gitWait); time.Now().Before(end); {
		if !time.Now().Before(next) {
			s.sweepRows(`NOT (` + lateRows + `)`)
			next = time.Now().Add(sweepEvery)
		}
		if _, err := s.git(map[string]any{"call": "list"}, gitPoll); err == nil {
			break
		}
		if !wait(gitPoll) {
			return
		}
	}
	for {
		s.sweep()
		if !wait(sweepEvery) {
			return
		}
	}
}

// lateRows are the rows whose re-check, effect or reconcile asks a service that starts after rootd: agentbox-git, or agentboxd
// about a fact, whose approval would end without its answer (#958). A batch and its members can be such rows.
const lateRows = `batch IS NOT NULL OR coalesce(json_extract(op, '$.name'), '') IN ('', 'ask.batch', 'repo.create', 'repo.push', 'repo.merge', 'repo.import',
	'gh.pr.create', 'gh.pr.comment', 'gh.issue.comment', 'push.policy.set', 'memory.review', 'memory.purge') OR ` + branchClear

// branchClear are the taint.clear rows of branches, which agentbox-git holds (#959). No other op has a subject.
const branchClear = `coalesce(json_extract(op, '$.args.subject'), '') LIKE 'ref:%'`

// sweep is one pass over all the rows.
func (s *server) sweep() { s.sweepRows(`1`) }

// sweepRows is one pass of recovery's sweep, over the rows that match of: each approved row inside its window, not a batch
// row or member, goes to the runner, the one path that runs a row a crash left approved (#350); then each executing row
// this process isn't running goes through its executor's Reconcile, once, each batch row after its members. A row whose
// look fails, a broker down, stays executing for the next sweep, and holds up no other (F3.16). Then what clears left
// goes (cleanAll), and what ended imports left (clearBundles). Last comes the daily alert of a trial that waits for its reboot with no row
// (armedAlert).
func (s *server) sweepRows(of string) {
	now := s.clock().UnixMilli()
	for _, id := range s.pendingIDs(`state='approved' AND approved_at > ? AND batch IS NULL AND json_extract(op, '$.name') != 'ask.batch' AND `+of,
		now-approvalTTL.Milliseconds()) {
		s.executeLater(id)
	}
	for _, where := range []string{`coalesce(json_extract(op, '$.name'), '') != 'ask.batch'`, `json_extract(op, '$.name') = 'ask.batch'`} {
		for _, id := range s.pendingIDs(`state='executing' AND ` + where + ` AND ` + of) {
			if rep := s.reconcileRow(id); rep["retry"] == true {
				log.Printf("pending %s: left executing for the next sweep: %v", id, rep["error"])
			}
		}
	}
	s.cleanAll()
	s.clearBundles()
	s.armedAlert()
}

// reconcileRow inspects one executing row, unless this process is running or settling it right now: then it answers
// "running now", for a later try (#528). An app op's row it settles in the app's lock (appLockKey), since appsUp or
// another op may move the app meanwhile; it waits appWait for the lock, as a build must not hold up the other rows.
func (s *server) reconcileRow(id string) reply {
	if _, busy := s.inflight.LoadOrStore(id, true); busy {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "running now"}
	}
	defer s.inflight.Delete(id)
	if _, p, err := s.loadRow(id); err == nil {
		if app := appOf(p.Name, p.args, p.bound); app != "" {
			unlock := s.appLocks.lockWithin(appLockKey(p.Agent, app), appWait)
			if unlock == nil {
				return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "the app's build or another op on it runs"}
			}
			defer unlock()
		}
	}
	return s.inspect(id, time.Time{})
}

// reconciling marks an id in flight whose executor's Reconcile runs: its RESULT is a reconcile's verdict.
const reconciling = "reconciling"

// inspect settles one executing row, which the caller holds in flight: a RESULT already in the chain gives its state;
// else the op's executor looks for the effect (Reconcile). It never runs the effect. A batch row has no INTENT of its
// own: its executor settles it from its members (batchOp). A restore or a clear it settles from auditd's record alone, with no
// INTENT or with a RESULT, lifts its task block here, since no Reconcile runs (undoSettled). due is when a reply waits
// on the verdict, a run push's (#605), and the executor's looks end by then; zero when none waits.
func (s *server) inspect(id string, due time.Time) reply {
	if s.isBatch(id) {
		return s.executor("ask.batch").Reconcile(s, pendingRow{ID: id}, pendingP{})
	}
	intent, status, err := s.opState(id)
	if err != nil {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "op.get: " + err.Error()}
	}
	if !intent {
		s.finish(id, "refused", s.noIntent(id), nil)
		s.undoSettled(id)
		return reply{"ok": false, "id": id, "state": "refused"}
	}
	if status != "" {
		if isClear, err := s.isClear(id); err != nil {
			return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "the pending table: " + err.Error()}
		} else if isClear {
			return s.clearEnded(id, status)
		}
		s.took(id, status)
		s.undoSettled(id)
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
	p.due = due
	s.inflight.Store(id, reconciling)
	return ex.Reconcile(s, row, p)
}

// toIndeterminate is every move of an executing row to indeterminate (§5.2 recovery, §5.3 step 5), after its RESULT
// said so. One BEGIN IMMEDIATE moves it and, for a gh.* write whose task is live or ended completed, inserts its
// re-offer: a kind free ask with the same op, texts and marker, decided as a re-pend is (repass), by rootd's own Cedar
// pass and the floor on the task's taint as it is now, under the policy set it binds; its taint epochs are P's, each
// subject the task's view holds at its epoch now, so a taint since the first bind doesn't refuse its INTENT (F3.29),
// and its nonce, expiry, audit head and quote counters are fresh. next names it. The texts move to it as the row's end. So a crash between the move
// and the re-offer can't lose the body. A Deny of the re-offer, or a row an earlier release stored, which has no P to
// re-offer (#347), moves with none. Any other error leaves the row executing, for the sweep to move it with its
// re-offer. The same transaction queues one fixed ntfy alert that names agentbox op resolve, and the re-offer's ask if
// there is one.
func (s *server) toIndeterminate(id string, p pendingP) {
	var in *pInputs
	now := s.clock().UnixMilli()
	if strings.HasPrefix(p.Name, "gh.") && p.op != nil && p.Task != "" {
		x, _, err := s.repass(p, nil, s.policy.Load())
		if err == nil {
			err = s.fill(&x, now)
		}
		switch {
		case errors.As(err, new(denied)):
			log.Printf("pending %s: not re-offered: %v", id, err)
		case err != nil:
			log.Printf("pending %s: indeterminate, but its re-offer: %v; left executing for the sweep", id, err)
			return
		default:
			in = &x
		}
	}
	task := p.Task
	if task == "" {
		task = "none"
	}
	// a fixed template from P only, as an ask's (§5.4 phone flow step 1)
	msg := p.Name + " " + id + " of task " + task + " may or may not have taken effect: agentbox op resolve --id " + id + " --outcome executed|failed"
	base := ""
	if in != nil {
		base = s.viewBase()
	}
	next, moved, err := s.moveIndeterminate(id, in, now, msg, base)
	switch {
	case err != nil:
		log.Printf("pending %s: indeterminate: %v; left executing for the sweep", id, err)
		return
	case !moved:
		return // another pass moved it
	}
	s.wakeOutbox()
	if next != "" {
		log.Printf("pending %s: indeterminate; re-offered as %s (agentbox approve %s)", id, next, next)
		return
	}
	log.Printf("pending %s: indeterminate; agentbox op resolve settles it", id)
}

// moveIndeterminate is toIndeterminate's transaction, with the re-offer of in, or none if in is nil, the task ended
// other than completed (§4.2 step 6, F3.38) or buildP refuses in, which it would every time; and the move's alert, msg,
// with the re-offer's agentbox approve and its view link from base (viewBase) when there is one. moved is false for a
// row that is not executing.
func (s *server) moveIndeterminate(id string, in *pInputs, now int64, msg, base string) (next string, moved bool, err error) {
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
		switch {
		case errors.Is(err, sql.ErrNoRows):
			log.Printf("pending %s: not re-offered: its task ended other than completed", id)
		case err != nil:
			return "", false, err
		default:
			if err := traceQuotes(tx, in.trace, &in.quotes); err != nil {
				return "", false, err
			}
			if stp, err := buildP(*in); err != nil {
				log.Printf("pending %s: not re-offered: %v", id, err)
			} else {
				next = ids.New(ids.Pending)
				// kind free: past every cap, with no budget used (§5.4); next names it (ask.status, #349)
				if err := insertAsk(tx, askRow{id: next, task: task, agent: agent, trace: in.trace, key: key, kind: "free", nonce: in.nonce, st: stp,
					expiresAt: in.expiresAt, now: now}); err != nil {
					return "", false, err
				}
			}
		}
	}
	if err := settle(tx, final{state: "indeterminate", next: next}, `id=:id`, sql.Named("id", id)); err != nil {
		return "", false, err
	}
	if title := "agentbox: indeterminate op"; next != "" {
		s.notifyTx(tx, next, base, title, msg+"; re-offered: agentbox approve "+next)
	} else if s.cfg.Alert != nil {
		if err := queueClick(tx, title, msg, ""); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
	return next, true, tx.Commit()
}

// pendingDeny is pending.deny{id, strike?, all?} (§5.3 Admin ops without an approver signature): an admin's denial
// of an open ask, audited as an admin op: its INTENT under its own op_ id, naming the row (and the strike list or all),
// auditd's ACK, the move to denied through settle, then RESULT. A single takes neither strike nor all, and ends
// ASK_DENIED. A batch takes exactly one of a non-empty strike list of its members' idx values, each once, or all
// (§5.2 Batches Deny): the batch row and each struck member end ASK_DENIED, final for its match key in the task (§5.4
// step 5), and each other member batch_denied, which may be asked again. A member is denied only with its batch
// (batch_member). It writes no pending.signer, which names only the approver whose signature approved the row (#24).
// With no ACK, nothing changes.
func (s *server) pendingDeny(r request, admin string) reply {
	id := r.ID
	var st, name string
	var batch sql.NullString
	var n int64 // the row's members
	if !ids.Is(ids.Pending, id) || s.db.QueryRow(`SELECT state, coalesce(json_extract(op, '$.name'), ''), batch, (SELECT count(*) FROM pending WHERE batch=?)
		FROM pending WHERE id=?`, id, id).Scan(&st, &name, &batch, &n) != nil || st != "pending" && st != "approved" {
		return reply{"ok": false, "error": "no open ask " + id}
	}
	if batch.Valid {
		return reply{"ok": false, "reason": "batch_member", "error": id + " is a member of batch " + batch.String + ": deny the batch, with --strike or --all"}
	}
	args, strike := map[string]any{"id": id}, map[int64]bool{}
	switch {
	case name != "ask.batch" && (r.Strike != nil || r.All):
		return reply{"ok": false, "reason": "bad_request", "error": id + " is one op: deny it with no --strike or --all"}
	case name == "ask.batch" && !(r.All && r.Strike == nil || !r.All && len(r.Strike) > 0):
		return reply{"ok": false, "reason": "bad_request", "error": id + " is a batch: deny it with --strike K,... (the pages to strike) or --all"}
	case r.All:
		args["all"] = true
	case name == "ask.batch":
		for _, k := range r.Strike {
			if k < 0 || k >= n || strike[k] {
				return reply{"ok": false, "reason": "bad_request", "error": "a strike list names each member once, by its idx: 0 to its member count less 1"}
			}
			strike[k] = true
		}
		args["strike"] = r.Strike
	}
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": "pending.deny", "origin": "admin", "args": args,
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	moved, err := s.denyOpen(id, strike, r.All)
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

// denyOpen is pending.deny's transaction: id, if still pending or approved, moves to denied ASK_DENIED, and so do a
// batch's members, each struck one or all of them; any other member batch_denied. A batch whose members are not all open
// moves nothing. It reports whether it moved.
func (s *server) denyOpen(id string, strike map[int64]bool, all bool) (bool, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var n, members, open int
	if err := tx.QueryRow(`SELECT (SELECT count(*) FROM pending WHERE id=? AND state IN ('pending','approved')), (SELECT count(*) FROM pending WHERE batch=?),
		(SELECT count(*) FROM pending WHERE batch=? AND state IN ('pending','approved'))`, id, id, id).Scan(&n, &members, &open); err != nil || n != 1 || open != members {
		return false, err
	}
	denied := ops.AskDenied.String()
	if err := settle(tx, final{state: "denied", reason: denied}, `id=:id`, sql.Named("id", id)); err != nil {
		return false, err
	}
	for k := range members {
		reason := ops.BatchDenied
		if all || strike[int64(k)] {
			reason = denied
		}
		if err := settle(tx, final{state: "denied", reason: reason}, `batch=:id AND batch_idx=:k`, sql.Named("id", id), sql.Named("k", k)); err != nil {
			return false, err
		}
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
// counters, release and audit head are fresh, and its policy digest is the set that decided it. It skips every cap,
// uses no budget and queues an ask's ntfy alert in its transaction (§5.4). Nothing ran. A human-started P is never
// re-pended, and a Deny or any error makes no re-pend: next stays empty.
func (s *server) repend(row pendingRow, p pendingP, moved map[string]int64) reply {
	id, d, why := row.ID, ops.Deny(ops.Stale, "taint_moved", ops.Slots{Op: p.Name, By: "floor"}), "a taint epoch moved since the op was bound"
	// a restore is never re-pended (#30): its P shows the taints its bind read, which a re-pend would show again, and
	// its pre-restore id may name a snapshot already; the task asks again
	if p.Task == "" || p.Name == "workspace.restore" {
		return s.refusal(id, d, why)
	}
	now := s.clock().UnixMilli()
	in, askWhy, err := s.repass(p, moved, s.policy.Load())
	if err == nil {
		err = s.fill(&in, now)
	}
	if err != nil {
		log.Printf("pending %s: not re-pended: %v", id, err)
		return s.refusal(id, d, why+"; not re-pended")
	}
	next, base := ids.New(ids.Pending), s.viewBase()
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
		// a fixed template from P only, as every ask's (§5.4 phone flow step 1)
		s.notifyTx(tx, next, base, "agentbox: ask from "+p.Agent, p.Name+" by task "+p.Task+" waits for a human: agentbox approve "+next)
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
	s.wakeOutbox()
	log.Printf("pending %s: refused %s:%s: %s; re-pended as %s (agentbox approve %s)", id, d.Code, d.What, why, next, next)
	return reply{"ok": false, "id": id, "state": "refused", "reason": d.Code + ":" + d.What, "next": next, "error": why}
}

// denied is repass's answer for an op that may not ask again: a Deny, or a P no pass can take. Its text is the reason
// alone, as the journal logs it.
type denied string

func (d denied) Error() string { return string(d) }

// repass is a re-pend's decision (§5.2, Appendix D), and a re-offer's: floorOutcome on the stored P, with the task's
// taint and the standing push policy as rootd reads them now, and rootd's own Cedar pass: Authorize over set, with P's
// chain, that taint and the worst case of each value rootd doesn't keep, workspaceBound false, riskEscalated true and
// budgetLeftCents 0. A subject that moved (auditd's NACK names it) and left the view counts as tainted, the worst
// case too: rootd can't read its taint. Run or Ask re-pends, as an ask with the floor's fine reason; a Deny is
// denied, and any other error is an error. It returns the re-pend's inputs: P's own, with the epoch of every subject
// P bound as moved and the view give it now, and the view's others, and set's digest, so the re-pend binds the set that
// decided it.
func (s *server) repass(p pendingP, moved map[string]int64, set *policy.Set) (pInputs, string, error) {
	o, ok := ops.Lookup(p.Name)
	if !ok {
		return pInputs{}, "", denied(p.Name + " is no registry op")
	}
	tainted, view, err := s.effectiveTaint(p.Task)
	if err != nil {
		return pInputs{}, "", fmt.Errorf("taint.get: %v", err)
	}
	for sub := range moved {
		if _, ok := view[sub]; !ok {
			tainted = true
		}
	}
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
		rs, err = policy.ResourcesFor(p.Name, p.args, p.Agent, nil) // no agent has skills yet (#971)
	}
	if err != nil {
		return pInputs{}, "", denied(fmt.Sprintf("the input of rootd's Cedar pass: %v", err))
	}
	var ds []policy.Decision
	for _, r := range rs {
		ds = append(ds, set.Authorize(policy.Input{Op: p.Name, Chain: p.Chain, Ctx: c, Resource: r}))
	}
	dec := policy.Strictest(ds...)
	if dec.Outcome == policy.Deny {
		return pInputs{}, "", denied(fmt.Sprintf("rootd's Cedar pass denies it: %s %s (%s)", dec.Code, dec.Rule, dec.Diag))
	}
	row, b := taskRow{task: p.Task, agent: p.Agent, trace: p.Trace, chain: p.Chain}, binding{args: p.args, bound: p.bound}
	v, why, _ := floorOutcome(o, row, tainted, b, cedarOutcome{v: verdict(dec.Outcome), cause: dec.Cause}, s.pushView(&bindCtx{row: row}, o, b, tainted))
	if v == verdictDeny {
		return pInputs{}, "", denied("the floor denies it")
	}
	epochs := map[string]int64{}
	maps.Copy(epochs, p.TaintEpochs)
	maps.Copy(epochs, moved)
	maps.Copy(epochs, view)
	return pInputs{op: o, args: p.args, bound: p.bound, agent: p.Agent, task: p.Task, trace: p.Trace, chain: p.Chain, epochs: epochs,
		policy: set.Digest()}, why, nil
}
