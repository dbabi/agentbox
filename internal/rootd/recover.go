package rootd

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// opState is auditd's record of op id (op.get): no INTENT, an INTENT alone, or its RESULT's status.
func (s *server) opState(id string) (intent bool, status string, err error) {
	q := s.auditQ
	if q == nil {
		q = func(r map[string]any) (map[string]any, error) { return auditCall(s.cfg.AuditSocket, r) }
	}
	rep, err := q(map[string]any{"type": "op.get", "opId": id})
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

// reconcileStart is recovery's first pass (§5.2), before rootd listens: every approved row past its window expires,
// every executing row with no INTENT is refused (nothing ran), and one with a RESULT takes its state. A row with an
// INTENT and no RESULT needs agentbox-git, which starts after rootd, so reconcileBrokers finishes it: it returns those
// rows, and the ones auditd couldn't answer for. Each row claimed after it is this process's own execution (#528).
func (s *server) reconcileStart() (left []string) {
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
// else agentbox-git looks for the effect, twice, reconcileGap apart. Found: RESULT executed. Not found: indeterminate,
// and for gh.* a new pending P with a fresh nonce and the same marker. A look GitHub refuses for good (the repo or the
// item is gone, the token is refused) found nothing; one that can't reach GitHub, or is rate limited, is tried again
// later (F3.16). It never runs the effect.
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
	row, err := scanPending(s.db.QueryRow(`SELECT `+pendingCols+` FROM pending WHERE id=?`, id))
	var p pendingP
	if err != nil || json.Unmarshal(row.Op, &p) != nil {
		return reply{"ok": false, "id": id, "error": "the stored P does not parse"}
	}
	var b json.RawMessage = row.Bound
	since := row.CreatedAt
	for try := 0; try < 2; try++ {
		if try > 0 {
			time.Sleep(reconcileGap)
		}
		rep, err := s.git(map[string]any{"call": "reconcile", "id": id, "name": p.Name, "agent": p.Agent, "args": p.Args, "bound": b, "since": since}, 10*time.Minute)
		if err == nil && rep["done"] == true && rep["unknown"] != true {
			// agentbox-git ran the effect and kept the outcome the lost exec reply held (F2.12)
			log.Printf("pending %s: reconcile got the outcome agentbox-git kept", id)
			return s.effectEnd(id, p, rep)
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
			return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": fmt.Sprintf("agentbox-git: %v %v", err, rep["detail"])}
		}
		if rep["found"] == true {
			out, _ := rep["outputs"].(map[string]any)
			log.Printf("pending %s: reconcile found the effect: RESULT executed", id)
			return s.result(id, p, "executed", ops.Denial{}, out, "")
		}
	}
	d := floor(ops.Indeterminate, "", p.Name)
	r := s.result(id, p, "indeterminate", d, nil, "the effect was not found on the remote")
	if strings.HasPrefix(p.Name, "gh.") && r["state"] == "indeterminate" {
		s.reoffer(row)
	}
	return r
}

// reoffer is §5.3 step 5's new pending P after an indeterminate gh.* write: the same op and marker, a fresh nonce and
// expiry, and the task's taint epochs as they are now, so a taint since the first bind doesn't refuse its INTENT
// (F3.29). It uses no ask budget. A task that ended other than completed keeps no ask (§4.2 step 6), so it gets none
// (F3.38).
func (s *server) reoffer(row pendingRow) {
	id := ids.New(ids.Pending)
	now := time.Now().UnixMilli()
	exp := now + askTTL.Milliseconds()
	nb := make([]byte, 16)
	rand.Read(nb)
	nonce := hex.EncodeToString(nb)
	var p pendingP
	json.Unmarshal(row.Op, &p) // row was read before finalize hashed the stored body, so P keeps the bytes rootd bound
	if _, epochs, err := s.effectiveTaint(row.Task); err == nil {
		p.TaintEpochs = epochs
	} else {
		log.Printf("pending %s: the re-offer keeps the first bind's taint epochs: taint.get: %v", row.ID, err)
	}
	h := sha(string(canonJSON(map[string]any{"op": p, "bound": json.RawMessage(row.Bound), "nonce": nonce, "expiresAt": exp})))
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("pending %s: re-offer: %v", row.ID, err)
		return
	}
	defer tx.Rollback()
	// in the transaction that inserts it: tasks.end denies a task's open asks in its own
	var key string
	if err := tx.QueryRow(`SELECT p.match_key FROM pending p JOIN task_registry t ON t.task = p.task WHERE p.id=? AND
		(t.ended_at IS NULL OR t.end_reason='completed')`, row.ID).Scan(&key); err != nil {
		why := err.Error()
		if errors.Is(err, sql.ErrNoRows) {
			why = "its task ended other than completed"
		}
		log.Printf("pending %s: indeterminate; not re-offered: %s", row.ID, why)
		return
	}
	if _, err := tx.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES(?,?,?,?,?,?,?,'pending',?,?,?)`, id, row.Task, row.Agent, string(canonJSON(p)), string(row.Bound), h, nonce, key, exp, now); err != nil {
		log.Printf("pending %s: re-offer: %v", row.ID, err)
		return
	}
	if err := tx.Commit(); err != nil {
		log.Printf("pending %s: re-offer: %v", row.ID, err)
		return
	}
	log.Printf("pending %s: indeterminate; re-offered as %s (agentbox approve %s)", row.ID, id, id)
	if s.cfg.Alert != nil {
		s.cfg.Alert("agentbox: ask from "+row.Agent, p.Name+" "+row.ID+" is indeterminate; re-offered: agentbox approve "+id)
	}
}
