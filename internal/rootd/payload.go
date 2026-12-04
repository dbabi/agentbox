package rootd

import (
	"bytes"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"log"
	"strings"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// submit stores P for one of pendingOps (§5.2) and answers NEEDS_SIGNATURE at receipt + 2 s. An open ask with the
// same match key in this task comes back instead of a new one; a key a human denied stays denied in this task; an
// executed remote write returns its stored result, and a failed one its stored code unless that code's next is retry
// (§5.4 step 5). An ask past its window is expired, not open.
func (s *server) submit(o ops.Op, r request, args map[string]any, receipt time.Time) reply {
	agent, live, _, err := s.taskAgent(r.Task)
	if err != nil || !live || agent != r.Agent {
		return deny(floor(ops.TaskEnded, "", o.Name), "floor.task")
	}
	id := ids.New(ids.Pending)
	b, rep := s.bind(o.Name, r.Task, agent, id, args)
	if rep != nil {
		return floorAt(rep, receipt)
	}
	tainted, epochs, err := s.effectiveTaint(r.Task)
	if err != nil {
		log.Printf("%s task %s: taint.get: %v", o.Name, r.Task, err)
		return deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_taint")
	}
	chain := r.Chain
	if chain == nil {
		chain = []string{}
	}
	now := time.Now().UnixMilli()
	exp := now + askTTL.Milliseconds()
	p := pendingP{Name: o.Name, Args: b.args, Agent: agent, Task: r.Task, Chain: chain, TaintEpochs: epochs}
	nb := make([]byte, 16)
	rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	h := sha(string(canonJSON(map[string]any{"op": p, "bound": b.bound, "nonce": nonce, "expiresAt": exp})))
	key := sha(string(canonJSON(map[string]any{"op": o.Name, "args": b.key})))
	if m := s.indeterminateMarker(r.Task, key); m != "" && strings.HasPrefix(o.Name, "gh.") {
		// an earlier ask for this write ended indeterminate, so GitHub may hold it: this one keeps its marker, so
		// reconcile finds that write, and a second one shows the same marker (§5.3, #316)
		b.bound.Marker = m
		b.args["body"] = str(args, "body") + git.Marker(m)
		p.Args = b.args
		h = sha(string(canonJSON(map[string]any{"op": p, "bound": b.bound, "nonce": nonce, "expiresAt": exp})))
	}
	opJSON, boundJSON := canonJSON(p), canonJSON(b.bound)

	tx, err := s.db.Begin()
	if err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	defer tx.Rollback()
	// the task is still live in this transaction (F2.14): one that ended while bind ran keeps no ask (§4.2 step 6)
	var budget, used, granted, open int
	if err := tx.QueryRow(`SELECT asks_budget, asks_used, asks_granted FROM task_registry WHERE task=? AND ended_at IS NULL`, r.Task).
		Scan(&budget, &used, &granted); err != nil {
		return deny(floor(ops.TaskEnded, "", o.Name), "floor.task")
	}
	// this task's asks past their window end first: neither the match key nor the open count sees them (§5.4 Expiry)
	if err := expireAsks(tx, r.Task, now); err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	// one match key (§5.4 step 5), against this task's rows
	var prev, pstate string
	var preason, presult sql.NullString
	var pexp int64
	err = tx.QueryRow(`SELECT id, state, reason, result, expires_at FROM pending WHERE task=? AND match_key=? ORDER BY created_at DESC LIMIT 1`,
		r.Task, key).Scan(&prev, &pstate, &preason, &presult, &pexp)
	if err == nil {
		switch pstate {
		case "pending", "approved", "executing":
			tx.Commit() // the sweep alone: needsSig then counts the open asks this transaction saw
			return floorAt(s.needsSig(o.Name, prev, tainted, pexp, true, r.Task), receipt)
		case "denied":
			if preason.String == "ASK_DENIED" {
				return deny(ops.Deny(ops.AskDenied, "", ops.Slots{Op: o.Name, By: "floor", Pending: prev}), "floor.ask_denied")
			}
		case "failed":
			// the write failed: its stored code again, unless that code's next is retry, which allows a new ask
			code, what, _ := strings.Cut(preason.String, ":")
			if c, ok := ops.LookupCode(code); ok {
				if d := ops.Deny(c, what, ops.Slots{Op: o.Name, By: "floor", Pending: prev}); d.Next != ops.Retry {
					return deny(d, "floor.failed")
				}
			}
		case "executed":
			var res map[string]any
			json.Unmarshal([]byte(presult.String), &res)
			return reply{"ok": true, "opId": prev, "result": agentboxOutputs(res)}
		}
	}
	var openIDs []string
	rows, err := tx.Query(`SELECT id FROM pending WHERE task=? AND state IN ('pending','approved','executing') ORDER BY created_at`, r.Task)
	if err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	for rows.Next() {
		var x string
		rows.Scan(&x)
		openIDs = append(openIDs, x)
	}
	rows.Close()
	open = len(openIDs)
	switch {
	case used+granted >= budget:
		return deny(ops.Deny(ops.AskCap, "task_budget", ops.Slots{Op: o.Name, By: "floor"}), "floor.ask_budget")
	case open >= maxOpen:
		return deny(ops.Deny(ops.AskCap, "task_open", ops.Slots{Op: o.Name, By: "floor", Open: openIDs}), "floor.ask_open")
	}
	if _, err := tx.Exec(`UPDATE task_registry SET asks_used=asks_used+1, asks_created=asks_created+1 WHERE task=?`, r.Task); err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	if _, err := tx.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES(?,?,?,?,?,?,?,'pending',?,?,?)`, id, r.Task, agent, string(opJSON), string(boundJSON), h, nonce, key, exp, now); err != nil {
		log.Printf("%s task %s: pending row: %v", o.Name, r.Task, err)
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	if err := tx.Commit(); err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	log.Printf("pending %s: %s by task %s (agent %s), tainted %v, expires %s", id, o.Name, r.Task, agent, tainted, time.UnixMilli(exp).UTC().Format(time.RFC3339))
	notified := false
	if s.cfg.Alert != nil {
		// a fixed template from P only (§5.4 phone flow step 1): op name, agent, ids
		notified = s.cfg.Alert("agentbox: ask from "+agent, o.Name+" by task "+r.Task+" waits for a human: agentbox approve "+id) == nil
	}
	return floorAt(s.needsSig(o.Name, id, tainted, exp, notified, r.Task), receipt)
}

// indeterminateMarker is the op marker of task's newest ask with match key key that ended indeterminate, or "".
func (s *server) indeterminateMarker(task, key string) string {
	var bound string
	if s.db.QueryRow(`SELECT bound FROM pending WHERE task=? AND match_key=? AND state='indeterminate' ORDER BY created_at DESC LIMIT 1`,
		task, key).Scan(&bound) != nil {
		return ""
	}
	var b git.Bound
	if json.Unmarshal([]byte(bound), &b) != nil || !ids.Is(ids.Pending, b.Marker) {
		return ""
	}
	return b.Marker
}

// needsSig is the NEEDS_SIGNATURE for pending row id (§5.6 Asks).
func (s *server) needsSig(op, id string, tainted bool, exp int64, notified bool, task string) reply {
	reason := "signed"
	if tainted {
		reason = "tainted"
	}
	var budget, used, granted, open int64
	s.db.QueryRow(`SELECT asks_budget, asks_used, asks_granted FROM task_registry WHERE task=?`, task).Scan(&budget, &used, &granted)
	s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=? AND state IN ('pending','approved','executing')`, task).Scan(&open)
	left := max(0, min(budget-used-granted, maxOpen-open))
	return deny(ops.Deny(ops.NeedsSignature, "", ops.Slots{Op: op, By: "floor", Reason: reason, Taint: &ops.Taint{Tainted: tainted}, Pending: id,
		ExpiresAt: &exp, Notified: &notified, AsksLeft: &left}), "floor.ask")
}

// agentboxOutputs is the part of an op's outputs agentbox generated (§5.3 Op outputs): ask.status and a resubmission
// return only these; GitHub's numbers and URLs stay in pending.result for humans.
func agentboxOutputs(res map[string]any) map[string]any {
	out := map[string]any{}
	for _, k := range []string{"remote", "oid", "headOid", "tainted"} {
		if v, ok := res[k]; ok {
			out[k] = v
		}
	}
	return out
}

// finish moves an executing or approved row to its final state, with its reason code and result, and applies the
// audit classes to P (§5.2 Plaintext lifetime), in one transaction: no crash leaves a final row with its plaintext
// (#528). An empty reason or a nil result keeps the row's own: recovery from auditd's RESULT knows only the status,
// and keep stored the rest before that RESULT. A row that is final already keeps its outcome and P.
func (s *server) finish(id, state, reason string, result map[string]any) {
	_, res := outcome(reason, result)
	const open = `id=? AND state IN ('executing','approved')`
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		if _, err = tx.Exec(`UPDATE pending SET result=coalesce(?, result) WHERE `+open, res, id); err == nil {
			if err = endAsks(tx, state, reason, open, id); err == nil {
				err = tx.Commit()
			}
		}
	}
	if err != nil {
		log.Printf("pending %s: %s: %v", id, state, err)
	}
}

// keep stores an executing row's reason code and result before its RESULT goes to auditd, so a crash after the ACK
// loses neither: recovery takes the state from auditd and the rest from the row.
func (s *server) keep(id, reason string, result map[string]any) {
	rs, res := outcome(reason, result)
	if _, err := s.db.Exec(`UPDATE pending SET reason=?, result=? WHERE id=? AND state='executing'`, rs, res, id); err != nil {
		log.Printf("pending %s: outcome not stored: %v", id, err)
	}
}

// outcome is a reason code and a result as rootd.db stores them, NULL when empty.
func outcome(reason string, result map[string]any) (rs, res any) {
	if reason != "" {
		rs = reason
	}
	if result != nil {
		res = string(canonJSON(result))
	}
	return rs, res
}

// finalOp is P as a final row keeps it (§5.2 Plaintext lifetime): its args with the audit classes applied. false: op
// does not parse as P.
func finalOp(op string) (string, bool) {
	var p pendingP
	if json.Unmarshal([]byte(op), &p) != nil {
		return "", false
	}
	o, ok := ops.Lookup(p.Name)
	if !ok {
		return "", false
	}
	p.Args = ops.Classify(o.Args, p.Args)
	return string(canonJSON(p)), true
}

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
}

// expireAsks ends the asks of task (of every task if "") that are past their window (§5.4 Expiry): pending at or
// after expires_at, or approved and not executing approvalTTL after the approval. q is the caller's BEGIN IMMEDIATE,
// so what it decides next counts no stale ask as open.
func expireAsks(q querier, task string, now int64) error {
	where, args := `((state='pending' AND expires_at <= ?) OR (state='approved' AND approved_at <= ?))`, []any{now, now - approvalTTL.Milliseconds()}
	if task != "" {
		where, args = where+` AND task=?`, append(args, task)
	}
	return endAsks(q, "expired", "", where, args...)
}

// endAsks moves the rows that match where to state, with reason unless it is "", in q, the caller's BEGIN IMMEDIATE.
// Each keeps its P only as a final row does (§5.2 Plaintext lifetime), from the same UPDATE on.
func endAsks(q querier, state, reason, where string, args ...any) error {
	rows, err := q.Query(`SELECT id, op FROM pending WHERE `+where, args...)
	if err != nil {
		return err
	}
	ended := map[string]string{}
	for rows.Next() {
		var id, op string
		if err := rows.Scan(&id, &op); err != nil {
			rows.Close()
			return err
		}
		ended[id] = op
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	rs, _ := outcome(reason, nil)
	for id, op := range ended {
		if f, ok := finalOp(op); ok {
			op = f
		}
		if _, err := q.Exec(`UPDATE pending SET state=?, reason=coalesce(?, reason), op=? WHERE id=?`, state, rs, op, id); err != nil {
			return err
		}
	}
	return nil
}

// expireAll is expireAsks over the whole box, in its own transaction: at start and on the refill timer, so
// pending.list shows no ask past its window either.
func (s *server) expireAll() {
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		if err = expireAsks(tx, "", time.Now().UnixMilli()); err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("ask expiry: %v", err)
	}
}

// refusal is an execution that stops before its effect: the row ends refused with code, and the admin sees why.
func (s *server) refusal(id string, d ops.Denial, why string) reply {
	reason := d.Code
	if d.What != "" {
		reason += ":" + d.What
	}
	s.finish(id, "refused", reason, nil)
	log.Printf("pending %s: refused %s: %s", id, reason, why)
	return reply{"ok": false, "id": id, "state": "refused", "reason": reason, "error": why}
}

// canonJSON is v as JSON with every object's keys sorted, numbers as written and no HTML escaping: the bytes H and
// the match key hash.
// shortcut: Go's canonical JSON, not RFC 8785 JCS; the laptop recomputes H with JCS once SSHSIG approvals land (#24, #303).
func canonJSON(v any) []byte {
	b, _ := json.Marshal(v)
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var x any
	d.Decode(&x) // a map: Encode sorts its keys
	var out bytes.Buffer
	e := json.NewEncoder(&out)
	e.SetEscapeHTML(false)
	e.Encode(x)
	return bytes.TrimSuffix(out.Bytes(), []byte("\n"))
}
