package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ops"
)

// pendingRow is one row as the admin CLI sees it.
type pendingRow struct {
	ID        string          `json:"id"`
	Task      string          `json:"task"`
	Agent     string          `json:"agent"`
	Op        json.RawMessage `json:"op"`
	Bound     json.RawMessage `json:"bound"`
	H         string          `json:"h"`
	State     string          `json:"state"`
	Signer    string          `json:"signer,omitempty"`
	Sig       string          `json:"-"` // the approval's signature, as its INTENT carries it (#24)
	Reason    string          `json:"reason,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	ExpiresAt int64           `json:"expiresAt"`
	CreatedAt int64           `json:"createdAt"`
}

const pendingCols = `id, task, agent, op, bound, h, state, signer, reason, result, expires_at, created_at, coalesce(sig, '')`

// scanPending scans pendingCols, then into more the columns a query adds after them.
func scanPending(sc interface{ Scan(...any) error }, more ...any) (pendingRow, error) {
	var p pendingRow
	var op, bound string
	var signer, reason, result sql.NullString
	err := sc.Scan(append([]any{&p.ID, &p.Task, &p.Agent, &op, &bound, &p.H, &p.State, &signer, &reason, &result, &p.ExpiresAt, &p.CreatedAt, &p.Sig}, more...)...)
	p.Op, p.Bound, p.Signer, p.Reason = json.RawMessage(op), json.RawMessage(bound), signer.String, reason.String
	if result.Valid {
		p.Result = json.RawMessage(result.String)
	}
	return p, err
}

// pendingAdmin answers pending.list, pending.get, pending.approve and pending.deny on rootd-admin.sock. signer is the
// admin peer, who may deny; only a signature approves (#24).
func (s *server) pendingAdmin(r request, signer string) reply {
	switch r.Op {
	case "pending.list":
		// the open asks by the one count, which counts no stale row (#349), and the indeterminate ones op.resolve settles
		rows, err := s.db.Query(`SELECT `+pendingCols+` FROM pending WHERE (`+openSQL+`) OR state='indeterminate' ORDER BY created_at`,
			openArgs(time.Now().UnixMilli())...)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		defer rows.Close()
		out := []pendingRow{}
		for rows.Next() {
			p, err := scanPending(rows)
			if err != nil {
				return reply{"ok": false, "error": err.Error()}
			}
			out = append(out, p)
		}
		return reply{"ok": true, "pending": out}
	case "pending.get":
		return s.pendingGet(r.ID)
	case "pending.deny":
		// the signer, then the final state with the end of the row's plaintext in one statement, in one transaction (#347)
		tx, err := s.db.Begin()
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		defer tx.Rollback()
		res, err := tx.Exec(`UPDATE pending SET signer=? WHERE id=? AND state IN ('pending','approved')`, signer, r.ID)
		if err != nil { // a failed UPDATE has no Result to count
			return reply{"ok": false, "error": err.Error()}
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return reply{"ok": false, "error": "no open ask " + r.ID}
		}
		if err := endAsks(tx, "denied", "ASK_DENIED", `id=?`, r.ID); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		if err := tx.Commit(); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		log.Printf("pending %s: denied by %s", r.ID, signer)
		return reply{"ok": true, "id": r.ID, "state": "denied"}
	case "pending.approve":
		return s.pendingApprove(r.ID, r.Sig)
	}
	return fail("bad_request")
}

// approve is the approval transaction (§5.2) for sig, an SSH signature by signer over h that pendingApprove verified:
// the nonce used once, pending to approved only at that h and while unexpired, with the signer and the signature. The
// reply comes at commit; the execution runs after it (executeLater). A row left approved by a rootd crash executes on
// the next approve, within the 15 min window. For an executing row, then settles it by inspection once the caller has
// let the approver lock go.
// shortcut: today's transaction with the h predicate, until #350's approval transaction and claim.
func (s *server) approve(id, h, signer, sig string) (rep reply, then func() reply) {
	now := time.Now().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return reply{"ok": false, "error": err.Error()}, nil
	}
	defer tx.Rollback()
	// an ask or approval past its window ends expired here too, not only at the task's next ask (§5.4 Expiry)
	if err := expireAsks(tx, "", now); err != nil {
		return reply{"ok": false, "error": err.Error()}, nil
	}
	var state, nonce string
	if err := tx.QueryRow(`SELECT state, nonce FROM pending WHERE id=?`, id).Scan(&state, &nonce); err != nil {
		return fail("not_found"), nil
	}
	if state == "expired" {
		if err := tx.Commit(); err != nil {
			return reply{"ok": false, "error": err.Error()}, nil
		}
		return reply{"ok": false, "id": id, "state": state, "reason": "approval_stale", "error": "approval_stale: the ask or its approval expired"}, nil
	}
	if state == "pending" {
		if _, err := tx.Exec(`INSERT INTO used_nonces(nonce, used_at) VALUES(?,?)`, nonce, now); err != nil {
			return reply{"ok": false, "reason": "approval_stale", "error": "approval_stale: its nonce is used"}, nil
		}
		res, err := tx.Exec(`UPDATE pending SET state='approved', signer=?, sig=?, approved_at=? WHERE id=? AND h=? AND state='pending' AND expires_at > ?`,
			signer, sigJSON(sig), now, id, h, now)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}, nil
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return reply{"ok": false, "reason": "approval_stale", "error": "approval_stale: the ask expired or is no longer pending"}, nil
		}
	} else if state == "executing" {
		// an effect whose outcome nothing recorded (agentbox-git was down, or rootd lost its reply): settle it by
		// inspection, never by running it again, unless this process is running it right now
		tx.Rollback()
		return nil, func() reply { return s.reconcileRow(id) }
	} else if state != "approved" {
		return reply{"ok": false, "id": id, "state": state, "reason": "approval_stale", "error": "approval_stale: the op is " + state}, nil
	}
	if err := tx.Commit(); err != nil {
		return reply{"ok": false, "error": err.Error()}, nil
	}
	log.Printf("pending %s: approved by %s", id, signer)
	s.executeLater(id)
	return reply{"ok": true, "state": "approved"}, nil
}

// execute runs an approved row (§5.2 execute): claim it, re-check the task and then, through the op's executor, what
// it was bound to; INTENT, the executor's effect, RESULT.
func (s *server) execute(id string) reply {
	// in flight from before the claim, so no reconcile settles the row while this runs it (#528)
	if _, busy := s.inflight.LoadOrStore(id, true); busy {
		return reply{"ok": false, "id": id, "state": "executing", "error": "running now"}
	}
	defer s.inflight.Delete(id)
	now := time.Now().UnixMilli()
	res, err := s.db.Exec(`UPDATE pending SET state='executing' WHERE id=? AND state='approved' AND approved_at > ?`, id, now-approvalTTL.Milliseconds())
	if err != nil { // the row stays approved, so the next approve within its window runs it
		return reply{"ok": false, "id": id, "error": err.Error()}
	}
	if n, _ := res.RowsAffected(); n != 1 {
		s.expireAll() // an approved row the claim missed is past its window: it ends expired, with no plaintext
		return reply{"ok": false, "id": id, "state": "expired", "error": "the approval is older than 15 min, or the op is not approved"}
	}
	// the one loader (#347): P as stored, hashing to H, and its texts as P hashes them, before any INTENT
	row, p, err := s.loadRow(id)
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the stored P does not hold: "+err.Error())
	}
	ex := s.executor(p.Name)
	if ex == nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "no executor runs "+p.Name+" in this release")
	}
	// the re-checks (§5.2): the task, then the executor's own. A human-started P has no task, and its INTENT is the
	// admin's (#347).
	origin := "admin"
	if p.Task != "" {
		if _, live, done, err := s.taskAgent(p.Task); err != nil || !live && !done {
			return s.refusal(id, floor(ops.TaskEnded, "", p.Name), "the task ended other than completed")
		}
		origin = "gate"
	}
	if rep := ex.Recheck(s, id, p, row.Bound); rep != nil {
		return rep
	}
	// P's args as stored, and the row's h and bound, so the chain names what the human approved (§9 Records)
	intent := map[string]any{"type": "INTENT", "opId": id, "name": p.Name, "origin": origin, "signer": row.Signer, "args": p.P.Args,
		"h": row.H, "bound": row.Bound, "agent": p.Agent, "task": p.Task, "chain": p.Chain, "taintEpochs": p.TaintEpochs, "ts": time.Now().UnixMilli()}
	if row.Sig != "" {
		intent["sig"] = json.RawMessage(row.Sig) // what the approver signed over h, so the chain alone shows it (#24)
	}
	if s.cfg.RawAudit {
		intent["args"] = p.args // AGENTBOX_TEST_AUDIT_RAW: the sink must NACK it
	}
	if err := s.audit(intent); err != nil {
		var nack *auditNACK
		if !errors.As(err, &nack) {
			return s.intentLost(id, p.Name, err)
		}
		if nack.code == audit.CodeStale {
			return s.refusal(id, ops.Deny(ops.Stale, "taint_moved", ops.Slots{Op: p.Name, By: "floor"}), "a taint epoch moved since the op was bound")
		}
		return s.refusal(id, floor(ops.AuditUnavailable, "", p.Name), "INTENT not ACKed: "+err.Error())
	}
	// the effect, once; an outcome not known is reconciled, now and after any restart, and never run again
	out := ex.Effect(s, id, p, row.Bound)
	if out.unknown {
		return s.inspect(id)
	}
	return s.ended(id, p, out)
}

// ended records how an effect ended: executed with its outputs, or failed with its denial, whose detail (GitHub's and
// git's text) goes to the DENY record and the admin, never to the task (§6.3).
func (s *server) ended(id string, p pendingP, out effectOut) reply {
	if out.d.Code != "" {
		s.denyRecord(out.d, p.Task, p.Agent, out.detail)
		return s.result(id, p, "failed", out.d, nil, out.detail)
	}
	return s.result(id, p, "executed", ops.Denial{}, out.out, "")
}

// intentLost settles an INTENT whose ACK never came back (§5.2): the effect never ran, but auditd may hold the INTENT.
// With none there, the row ends refused. With one, RESULT failed AUDIT_UNAVAILABLE closes it first. If auditd can't
// say, or doesn't ACK that RESULT, the row stays executing: recovery settles it by inspection, never by running it.
func (s *server) intentLost(id, op string, err error) reply {
	d, why := floor(ops.AuditUnavailable, "", op), "INTENT not ACKed: "+err.Error()
	intent, _, qerr := s.opState(id)
	if qerr == nil && !intent {
		return s.refusal(id, d, why)
	}
	if qerr == nil {
		s.keep(id, d.Code, nil)
		if qerr = s.audit(map[string]any{"type": "RESULT", "opId": id, "status": "failed", "errorCode": d.Code}); qerr == nil {
			return s.refusal(id, d, why+"; auditd holds it, and its RESULT says failed")
		}
	}
	log.Printf("pending %s: %s; auditd's view is unknown (%v): left executing for recovery", id, why, qerr)
	return reply{"ok": false, "id": id, "state": "executing", "reason": d.Code, "error": why + "; left executing: recovery settles it and never runs it"}
}

// whatOf is the REMOTE_REJECTED what agentbox-git named, or def.
func whatOf(rep map[string]any, def string) string {
	if w := str(rep, "what"); w != "" {
		return w
	}
	return def
}

// result writes RESULT and the row's final state. A RESULT auditd didn't ACK leaves the row executing: reconcile
// writes it after the next restart.
func (s *server) result(id string, p pendingP, status string, d ops.Denial, out map[string]any, detail string) reply {
	o, _ := ops.Lookup(p.Name)
	rec := map[string]any{"type": "RESULT", "opId": id, "status": status}
	reason := ""
	if d.Code != "" {
		reason = d.Code
		if d.What != "" {
			reason += ":" + d.What
		}
		rec["errorCode"] = d.Code
	}
	if out != nil {
		rec["outputs"] = ops.Classify(o.Out, out)
	}
	s.keep(id, reason, out)
	if err := s.audit(rec); err != nil {
		log.Printf("pending %s: the effect ended %s, but RESULT was not ACKed: %v; reconcile writes it at the next start", id, status, err)
		return reply{"ok": false, "id": id, "state": "executing", "error": "the effect ended " + status + ", but auditd did not ACK its RESULT"}
	}
	s.finish(id, status, reason, out)
	log.Printf("pending %s: %s %s %s", id, p.Name, status, reason)
	if status == "executed" {
		return reply{"ok": true, "id": id, "state": status, "result": out}
	}
	return reply{"ok": false, "id": id, "state": status, "reason": reason, "error": detail}
}
