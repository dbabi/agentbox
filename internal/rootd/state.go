package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/git"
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
	Reason    string          `json:"reason,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	ExpiresAt int64           `json:"expiresAt"`
	CreatedAt int64           `json:"createdAt"`
}

const pendingCols = `id, task, agent, op, bound, h, state, signer, reason, result, expires_at, created_at`

func scanPending(sc interface{ Scan(...any) error }) (pendingRow, error) {
	var p pendingRow
	var op, bound string
	var signer, reason, result sql.NullString
	err := sc.Scan(&p.ID, &p.Task, &p.Agent, &op, &bound, &p.H, &p.State, &signer, &reason, &result, &p.ExpiresAt, &p.CreatedAt)
	p.Op, p.Bound, p.Signer, p.Reason = json.RawMessage(op), json.RawMessage(bound), signer.String, reason.String
	if result.Valid {
		p.Result = json.RawMessage(result.String)
	}
	return p, err
}

// pendingAdmin answers pending.list, pending.get, pending.approve and pending.deny on rootd-admin.sock.
func (s *server) pendingAdmin(r request, signer string) reply {
	switch r.Op {
	case "pending.list":
		rows, err := s.db.Query(`SELECT ` + pendingCols + ` FROM pending WHERE state IN ('pending','approved','executing','indeterminate') ORDER BY created_at`)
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
		p, err := scanPending(s.db.QueryRow(`SELECT `+pendingCols+` FROM pending WHERE id=?`, r.ID))
		if err != nil {
			return reply{"ok": false, "error": "no pending op " + r.ID}
		}
		return reply{"ok": true, "pending": p}
	case "pending.deny":
		// the state and P as a final row keeps it in one transaction (#528)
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
		return s.approve(r.ID, signer)
	}
	return fail("bad_request")
}

// approve is the approval transaction (§5.2): the nonce used once, pending to approved only while unexpired; then the
// execution. A row left approved by a rootd crash executes on the next approve, within the 15 min window.
// shortcut: the signer is the admin's SO_PEERCRED user, not an SSHSIG over H (#24, #303).
func (s *server) approve(id, signer string) reply {
	now := time.Now().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	defer tx.Rollback()
	// an ask or approval past its window ends expired here too, not only at the task's next ask (§5.4 Expiry)
	if err := expireAsks(tx, "", now); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	var state, nonce string
	if err := tx.QueryRow(`SELECT state, nonce FROM pending WHERE id=?`, id).Scan(&state, &nonce); err != nil {
		return reply{"ok": false, "error": "no pending op " + id}
	}
	if state == "expired" {
		if err := tx.Commit(); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		return reply{"ok": false, "id": id, "state": state, "reason": "approval_stale", "error": "approval_stale: the ask or its approval expired"}
	}
	if state == "pending" {
		if _, err := tx.Exec(`INSERT INTO used_nonces(nonce, used_at) VALUES(?,?)`, nonce, now); err != nil {
			return reply{"ok": false, "reason": "approval_stale", "error": "approval_stale: its nonce is used"}
		}
		res, err := tx.Exec(`UPDATE pending SET state='approved', signer=?, approved_at=? WHERE id=? AND state='pending' AND expires_at > ?`,
			signer, now, id, now)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return reply{"ok": false, "reason": "approval_stale", "error": "approval_stale: the ask expired or is no longer pending"}
		}
	} else if state == "executing" {
		// an effect whose outcome nothing recorded (agentbox-git was down, or rootd lost its reply): settle it by
		// inspection, never by running it again, unless this process is running it right now
		tx.Rollback()
		return s.reconcileRow(id)
	} else if state != "approved" {
		return reply{"ok": false, "id": id, "state": state, "error": "not pending: " + state}
	}
	if err := tx.Commit(); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	log.Printf("pending %s: approved by %s", id, signer)
	return s.execute(id)
}

// execute runs an approved row (§5.2 execute): claim it, re-check what it was bound to, INTENT, the effect on
// agentbox-git, RESULT.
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
		s.expireAll() // an approved row the claim missed is past its window: it ends expired, its P kept as a final row's
		return reply{"ok": false, "id": id, "state": "expired", "error": "the approval is older than 15 min, or the op is not approved"}
	}
	row, err := scanPending(s.db.QueryRow(`SELECT `+pendingCols+` FROM pending WHERE id=?`, id))
	var p pendingP
	var b git.Bound
	if err != nil || json.Unmarshal(row.Op, &p) != nil || json.Unmarshal(row.Bound, &b) != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", ""), "the stored P does not parse")
	}
	o, _ := ops.Lookup(p.Name)
	stale := func(what, why string) reply {
		return s.refusal(id, ops.Deny(ops.Stale, what, ops.Slots{Op: p.Name, By: "floor"}), why)
	}
	// the re-checks (§5.2): the task, the remotes row, GitHub's view of the repo, the bound commits
	if _, live, done, err := s.taskAgent(p.Task); err != nil || !live && !done {
		return s.refusal(id, floor(ops.TaskEnded, "", p.Name), "the task ended other than completed")
	}
	if p.Name != "repo.merge" {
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
	case "repo.push":
		rep, err := s.gitOK(map[string]any{"call": "repo.check", "agent": p.Agent, "project": b.Project, "oid": b.OID}, time.Minute)
		if err != nil || rep["contains"] != true {
			return s.refusal(id, ops.Deny(ops.OidNotInRemoteRepo, "", ops.Slots{Op: p.Name, By: "floor"}), fmt.Sprintf("the OID is in no branch now: %v", err))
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
	// the row's h and bound, so the chain names what the human approved (§9 Records)
	intent := map[string]any{"type": "INTENT", "opId": id, "name": p.Name, "origin": "gate", "signer": row.Signer, "args": ops.Classify(o.Args, p.Args),
		"h": row.H, "bound": row.Bound, "agent": p.Agent, "task": p.Task, "chain": p.Chain, "taintEpochs": p.TaintEpochs, "ts": time.Now().UnixMilli()}
	if s.cfg.RawAudit {
		intent["args"] = p.Args // AGENTBOX_TEST_AUDIT_RAW: the sink must NACK it
	}
	if err := s.audit(intent); err != nil {
		var nack *auditNACK
		if !errors.As(err, &nack) {
			return s.intentLost(id, p.Name, err)
		}
		if nack.code == audit.CodeStale {
			return stale("taint_moved", "a taint epoch moved since the op was bound")
		}
		return s.refusal(id, floor(ops.AuditUnavailable, "", p.Name), "INTENT not ACKed: "+err.Error())
	}
	// the effect, once: agentbox-git refuses an id it already started
	rep, err := s.git(map[string]any{"call": "exec", "id": id, "name": p.Name, "agent": p.Agent, "task": p.Task, "args": p.Args, "bound": b}, 15*time.Minute)
	if err != nil {
		// whether the effect ran is unknown: reconcile decides, now and after any restart, and never runs it again
		log.Printf("pending %s: exec: %v: reconciling", id, err)
		return s.inspect(id)
	}
	if rep["ok"] != true && rep["unknown"] == true {
		// the request left and GitHub's answer didn't settle it (a timeout, a reset, a 5xx, an unreadable 2xx): it may
		// have stored the write, so reconcile looks for it by its marker, and never runs it again (§5.3, #316)
		log.Printf("pending %s: exec: outcome unknown (%v): reconciling", id, trunc(fmt.Sprint(rep["detail"]), 1024))
		return s.inspect(id)
	}
	return s.effectEnd(id, p, rep)
}

// effectEnd records the outcome agentbox-git answered for an effect it ran: executed with its outputs, or failed with
// the denial its refusal maps to. The exec's reply, or the outcome agentbox-git kept for a reconcile (done).
func (s *server) effectEnd(id string, p pendingP, rep map[string]any) reply {
	if rep["ok"] != true {
		var d ops.Denial
		switch {
		case rep["stale"] != nil:
			d = ops.Deny(ops.Stale, str(rep, "stale"), ops.Slots{Op: p.Name, By: "floor"})
		case rep["what"] != nil:
			d = ops.Deny(ops.RemoteRejected, str(rep, "what"), ops.Slots{Op: p.Name, By: "floor"})
		default:
			d = floor(ops.EffectFailed, "", p.Name)
		}
		// GitHub's and git's text goes to the DENY detail and the journal, never to the task (§6.3)
		detail := trunc(fmt.Sprint(rep["detail"], rep["error"]), 1024)
		s.denyRecord(d, p.Task, p.Agent, detail)
		return s.result(id, p, "failed", d, nil, detail)
	}
	out, _ := rep["outputs"].(map[string]any)
	return s.result(id, p, "executed", ops.Denial{}, out, "")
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

// denyRecord sends a floor DENY record (§9), unwaited.
func (s *server) denyRecord(d ops.Denial, task, agent, detail string) {
	now := time.Now().UnixMilli()
	r := map[string]any{"type": "DENY", "id": d.ID, "code": d.Code, "by": d.By, "op": d.Op, "task": task, "agent": agent, "count": 1,
		"first": now, "last": now, "detail": trunc(detail, 1024)}
	if d.What != "" {
		r["what"] = d.What
	}
	go func() {
		if err := s.audit(r); err != nil {
			log.Printf("DENY not audited: %v", err)
		}
	}()
}
