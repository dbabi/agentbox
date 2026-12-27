package rootd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/ops"
)

// pendingMoves is the one move table of a pending row (§5.2), which rootd.db enforces: a row starts pending (kind ask
// or free) or executing (kind run, #351) and moves only as listed; any other insert or move aborts its statement.
// OpenDB makes it after the columns it reads exist.
const pendingMoves = `
CREATE TRIGGER IF NOT EXISTS pending_start BEFORE INSERT ON pending WHEN NOT (NEW.state = 'pending' AND NEW.kind IN ('ask','free') OR
                     NEW.state = 'executing' AND NEW.kind = 'run')
                     BEGIN SELECT RAISE(ABORT, 'a pending row starts pending, or executing as a run row'); END;
CREATE TRIGGER IF NOT EXISTS pending_move BEFORE UPDATE OF state ON pending WHEN NEW.state IS NOT OLD.state AND OLD.state || '>' || NEW.state NOT IN
                     ('pending>approved', 'pending>denied', 'pending>expired', 'approved>executing', 'approved>denied', 'approved>expired',
                     'approved>refused', 'executing>executed', 'executing>failed', 'executing>refused', 'executing>indeterminate',
                     'indeterminate>executed', 'indeterminate>failed')
                     BEGIN SELECT RAISE(ABORT, 'a pending row has no such move'); END;
`

// pendingCAS keeps a row's CAS holds in step with the move table (§5.2 CAS cleanup, #738): on its final move a row's
// refs and reservation go, copied first to the row next names unless that row is final too (a re-pend's next is
// inserted after the move, in the same transaction). An indeterminate row keeps them: whether its effect ran is
// unknown, and only a human's op.resolve moves it on. OpenDB makes it after the tables it writes.
const pendingCAS = `
CREATE TRIGGER IF NOT EXISTS pending_cas AFTER UPDATE OF state ON pending
                     WHEN NEW.state IS NOT OLD.state AND NEW.state IN ('executed','failed','refused','denied','expired')
                     BEGIN
                       INSERT OR IGNORE INTO cas_refs(kind, digest, holder) SELECT kind, digest, NEW.next FROM cas_refs WHERE holder = NEW.id AND
                         NEW.next IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pending WHERE id = NEW.next AND state IN ('executed','failed','refused','denied','expired'));
                       INSERT OR IGNORE INTO cas_reservations(holder, kind, agent, bytes, created_at) SELECT NEW.next, kind, agent, bytes, created_at
                         FROM cas_reservations WHERE holder = NEW.id AND
                         NEW.next IS NOT NULL AND NOT EXISTS (SELECT 1 FROM pending WHERE id = NEW.next AND state IN ('executed','failed','refused','denied','expired'));
                       DELETE FROM cas_refs WHERE holder = NEW.id;
                       DELETE FROM cas_reservations WHERE holder = NEW.id;
                     END;
`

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

// final is a final move of a pending row (§5.2): its state, and its reason, result and next (the row that took its
// place), each kept as the row has it when empty.
type final struct {
	state, reason, next string
	result              map[string]any
}

// settle makes every final move (§5.2): the rows that match where, in q (the caller's BEGIN IMMEDIATE, or rootd.db for
// this one statement), take f's state, reason, result and next in one statement, which also ends their plaintext
// (§5.2 Plaintext lifetime). where's parameters are named, in args. The move table refuses a move it doesn't list.
// Each row a phone approved (signer <approver>:pk:…) queues one fixed alert, "<op> <id>: <state>", in q with its move
// (#25): the phone that approved it learns what became of it.
func settle(q querier, f final, where string, args ...any) error {
	if openState(f.state) {
		return fmt.Errorf("%s is not a final state", f.state)
	}
	rs, res := outcome(f.reason, f.result)
	var next any
	if f.next != "" {
		next = f.next
	}
	rows, err := q.Query(`UPDATE pending SET state=:state, reason=coalesce(:reason, reason), result=coalesce(:result, result), next=coalesce(:next, next),
		plaintext=NULL WHERE `+where+` RETURNING id, coalesce(json_extract(op, '$.name'), ''), coalesce(signer, '')`,
		append([]any{sql.Named("state", f.state), sql.Named("reason", rs), sql.Named("result", res), sql.Named("next", next)}, args...)...)
	if err != nil {
		return err
	}
	var phone []string
	for rows.Next() {
		var id, name, signer string
		if err := rows.Scan(&id, &name, &signer); err != nil {
			rows.Close()
			return err
		}
		if strings.Contains(signer, ":pk:") {
			phone = append(phone, name+" "+id+": "+f.state)
		}
	}
	err = rows.Err()
	rows.Close() // before the alerts: rootd.db has one connection (OpenDB)
	if err != nil {
		return err
	}
	for _, msg := range phone {
		if err := queueClick(q, "agentbox: phone approval", msg, ""); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
	return nil
}

// pendingAdmin answers pending.list, pending.get, pending.approve, pending.deny and op.resolve on rootd-admin.sock.
// signer is the admin peer, who may deny or resolve, for the journal; only a signature approves (#24).
func (s *server) pendingAdmin(r request, signer string) reply {
	switch r.Op {
	case "pending.list":
		// the open asks by the one count, which counts no stale row (#349), and the indeterminate ones op.resolve settles
		rows, err := s.db.Query(`SELECT `+pendingCols+` FROM pending WHERE (`+openSQL+`) OR state='indeterminate' ORDER BY created_at`,
			openArgs(s.clock().UnixMilli())...)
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
		return s.pendingDeny(r, signer)
	case "pending.approve":
		return s.pendingApprove(r.ID, r.Sig)
	case "op.resolve":
		return s.opResolve(r, signer)
	}
	return fail("bad_request")
}

// approvalRow is one row an approval moves (§5.2): its id, the h it must still hold, and its P's nonce and expiresAt.
type approvalRow struct {
	id, h, nonce string
	expiresAt    int64
}

// rowsFor is the rows an approval of id over h moves, read in q: the row alone, or for an ask.batch row the row, whose
// P must be a BatchP that hashes to the h it stores, then its members in idx order, each at the h the BatchP lists
// (§5.2 Batches Approval). A row that holds no P is errNotP; a member alone is errMember; members other than the
// BatchP's list, by count or place, are errMembers.
func rowsFor(q rowQuerier, id, h string) ([]approvalRow, error) {
	var op, stored string
	var batch sql.NullString
	if err := q.QueryRow(`SELECT op, h, batch FROM pending WHERE id=?`, id).Scan(&op, &stored, &batch); err != nil {
		return nil, err
	}
	if batch.Valid {
		return nil, errMember
	}
	bp, err := loadBatchP(op, stored)
	if err != nil {
		p, err := approval.ParseP([]byte(op)) // ParseP takes no ask.batch: a BatchP that doesn't hold is no P either
		if err != nil {
			return nil, errNotP
		}
		return []approvalRow{{id: id, h: h, nonce: p.Nonce, expiresAt: p.ExpiresAt}}, nil
	}
	out := []approvalRow{{id: id, h: h, nonce: bp.Nonce, expiresAt: bp.ExpiresAt}}
	rows, err := q.Query(`SELECT id, op FROM pending WHERE batch=? ORDER BY batch_idx`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for i := 0; rows.Next(); i++ {
		var mid, mop string
		if err := rows.Scan(&mid, &mop); err != nil {
			return nil, err
		}
		p, err := approval.ParseP([]byte(mop))
		if err != nil || i >= len(bp.Members) || p.Batch == nil || *p.Batch != (approval.Batch{ID: id, Idx: int64(i), N: int64(len(bp.Members))}) {
			return nil, errMembers
		}
		out = append(out, approvalRow{id: mid, h: bp.Members[i].H, nonce: p.Nonce, expiresAt: p.ExpiresAt})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) != len(bp.Members)+1 {
		return nil, errMembers
	}
	return out, nil
}

// errMember is a batch member's id where a batch's or a single's belongs; errMembers a batch row whose member rows are
// not the ones its BatchP lists.
var (
	errMember  = errors.New("a member of a batch")
	errMembers = errors.New("the batch's member rows are not the ones its P lists")
)

// signerLive reports whether signer may still approve and run what it approved (§5.3 Revocation): <name>:ssh while that
// approver is unrevoked, and <name>:pk:<credIdHash> while that passkey of that approver is in the lookup of the
// passkeys that may approve for box, the box's name now (credentials, #25). No box ("") holds no passkey.
func signerLive(q rowQuerier, signer, box string) (bool, error) {
	if name, ok := strings.CutSuffix(signer, ":ssh"); ok {
		if !reApprover.MatchString(name) {
			return false, nil
		}
		var n int
		err := q.QueryRow(`SELECT count(*) FROM approvers WHERE name=? AND revoked_at IS NULL`, name).Scan(&n)
		return n == 1, err
	}
	name, hash, ok := strings.Cut(signer, ":pk:")
	if !ok || !reApprover.MatchString(name) || box == "" {
		return false, nil
	}
	cs, err := credentials(q, box)
	return slices.ContainsFunc(cs, func(c credential) bool { return c.approver == name && c.credIDHash == hash }), err
}

// signerBox is the box a passkey signer's lookup reads at row id's claim (#25): the box while phoneReady passes, so a
// phone approval runs only while the phone path is ready, and "" for any other signer, which needs none. It runs before
// the claim's transaction, since the serve check runs the tailscale CLI.
func (s *server) signerBox(id string) string {
	var signer sql.NullString
	if s.db.QueryRow(`SELECT signer FROM pending WHERE id=?`, id).Scan(&signer) != nil || !strings.Contains(signer.String, ":pk:") {
		return ""
	}
	if box, ok := s.phoneReady(); ok {
		return box
	}
	return ""
}

// approve is the approval transaction (§5.2) for sig, the signature by signer over h that the caller verified, as
// pending.sig keeps it. Asks past their window end expired first. Go checks each row's P.expiresAt, then one BEGIN
// IMMEDIATE checks that the signer is live, uses each row's nonce once and moves it from pending to approved, only at
// its h and while unexpired, with the signer, the signature and approved_at :now_ms. A passkey's approval (pk, #25)
// checks its signer against the lookup for pk's box, and then moves the passkey's counter and last_used_at in one
// guarded UPDATE. Every row of rowsFor commits, or none does: approval_stale (a row in any other state included, and a
// batch's members other than its BatchP's), batch_member for a member alone, or refused for a signer no longer live, a
// counter that didn't rise, or a batch signer other than an approver's SSH key (CLI only, §5.2 Batches). Only a
// returned row authorizes execution. The reply comes at commit; the runner then claims the row (executeLater).
func (s *server) approve(id, h, signer, sig string, pk *pkUse) reply {
	now := s.clock().UnixMilli()
	s.expireAt(now) // an ask or approval past its window ends expired here too, not only on the timer (§5.4 Expiry)
	tx, err := s.db.Begin()
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	defer tx.Rollback()
	// stale rolls the transaction back, so no nonce is used, then names the state the row is in
	stale := func(why string) reply {
		tx.Rollback()
		var st string
		s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st)
		if st != "pending" {
			why = "the op is " + st
		}
		return reply{"ok": false, "id": id, "state": st, "reason": "approval_stale", "error": "approval_stale: " + why}
	}
	rows, err := rowsFor(tx, id, h)
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, errNotP):
		return fail("not_found")
	case errors.Is(err, errMember):
		return fail("batch_member")
	case errors.Is(err, errMembers):
		return stale(err.Error())
	case err != nil:
		return reply{"ok": false, "error": err.Error()}
	case len(rows) > 1 && (pk != nil || !strings.HasSuffix(signer, ":ssh")):
		return fail("refused") // a batch is reversible=false: CLI only
	}
	for _, r := range rows {
		if r.expiresAt <= now { // Go's check of P's own expiresAt; the UPDATE's predicate is the second
			return stale("the ask expired")
		}
	}
	box := ""
	if pk != nil {
		box = pk.box
	}
	live, err := signerLive(tx, signer, box)
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	if !live {
		return fail("refused")
	}
	for _, r := range rows {
		var used int
		if err := tx.QueryRow(`SELECT count(*) FROM used_nonces WHERE nonce=?`, r.nonce).Scan(&used); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		if used != 0 {
			return stale("its nonce is used")
		}
		if _, err := tx.Exec(`INSERT INTO used_nonces(nonce, used_at) VALUES(:nonce, :now_ms)`, sql.Named("nonce", r.nonce), sql.Named("now_ms", now)); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		var got string
		err := tx.QueryRow(`UPDATE pending SET state='approved', signer=:signer, sig=:sig, approved_at=:now_ms
			WHERE id=:id AND h=:h AND state='pending' AND expires_at > :now_ms RETURNING id`, sql.Named("signer", signer), sql.Named("sig", sig),
			sql.Named("now_ms", now), sql.Named("id", r.id), sql.Named("h", r.h)).Scan(&got)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			return stale("the ask is not pending at that H")
		case err != nil:
			return reply{"ok": false, "error": err.Error()} // a failed UPDATE (a full disk) approves nothing
		}
	}
	if pk != nil {
		// a count must rise, unless it and the stored one are both 0, as synced passkeys keep them (WebAuthn §7.2
		// step 22); anything else may be a cloned authenticator
		res, err := tx.Exec(`UPDATE passkeys SET sign_count=:n, last_used_at=:now_ms WHERE reg_id=:reg AND state='confirmed' AND revoked_at IS NULL
			AND (sign_count < :n OR sign_count = 0 AND :n = 0)`, sql.Named("n", pk.signCount), sql.Named("now_ms", now), sql.Named("reg", pk.reg))
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		if n, _ := res.RowsAffected(); n != 1 {
			tx.Rollback()
			s.counterAlert(id, pk)
			return fail("refused")
		}
	}
	if err := tx.Commit(); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	s.crash("pending.approved") // approved, before the runner: recovery's sweep runs it
	log.Printf("pending %s: approved by %s", id, signer)
	s.executeLater(id)
	return reply{"ok": true, "state": "approved"}
}

// claimHold is AGENTBOX_TEST_CLAIM_HOLD: while its file exists, the runner waits before each claim (test VMs only).
func (s *server) claimHold(id string) {
	HoldWhile(s.cfg.ClaimHold, "pending "+id+": the runner holds before its claim (AGENTBOX_TEST_CLAIM_HOLD)")
}

// HoldWhile waits while file exists, logging why once: a test hook's hold. An unset hook ("") holds nothing. Reconcile holds
// the steps of a restore with it too (#573).
func HoldWhile(file, why string) {
	for logged := false; file != ""; time.Sleep(100 * time.Millisecond) {
		if _, err := os.Stat(file); err != nil {
			return
		}
		if !logged {
			log.Print(why)
			logged = true
		}
	}
}

// claim is the execution claim (§5.2), one BEGIN IMMEDIATE: Go loads the row's P, then checks P.expiresAt, the 15 min
// window since approved_at and a live signer, and the row moves from approved to executing, the SQL predicate a second
// check of the window. A P that doesn't load (it doesn't parse, hash to h or match its texts), or a pending.bound other
// than P's own bound inputs, ends the row refused EFFECT_FAILED; a passed window ends it expired STALE:approval_expired;
// a signer no longer live ends it refused STALE:signer_revoked. A row no longer approved (denied since, or claimed
// already) stays as it is. It returns the claimed row and its P, or the reply.
func (s *server) claim(id string) (pendingRow, pendingP, reply) {
	now := s.clock().UnixMilli()
	box := s.signerBox(id)
	tx, err := s.db.Begin()
	if err != nil {
		return pendingRow{}, pendingP{}, reply{"ok": false, "id": id, "error": err.Error()}
	}
	defer tx.Rollback()
	var plaintext sql.NullString
	var approvedAt sql.NullInt64
	row, err := scanPending(tx.QueryRow(`SELECT `+pendingCols+`, plaintext, approved_at FROM pending WHERE id=?`, id), &plaintext, &approvedAt)
	if err != nil {
		return row, pendingP{}, reply{"ok": false, "id": id, "error": err.Error()}
	}
	if row.State != "approved" {
		log.Printf("pending %s: the op is %s, so nothing claims it", id, row.State)
		return row, pendingP{}, reply{"ok": false, "id": id, "state": row.State, "error": "the op is " + row.State + ", so nothing claims it"}
	}
	p, perr := loadP(string(row.Op), row.H, plaintext, true)
	if perr == nil && !boundIsP(p.op, row.Bound) {
		perr = errors.New("pending.bound is not P's bound inputs")
	}
	live, err := signerLive(tx, row.Signer, box)
	if err != nil {
		return row, p, reply{"ok": false, "id": id, "state": row.State, "error": err.Error()}
	}
	end := func(state string, d ops.Denial, why string) reply {
		reason := d.Code
		if d.What != "" {
			reason += ":" + d.What
		}
		if err := settle(tx, final{state: state, reason: reason}, `id=:id AND state='approved'`, sql.Named("id", id)); err != nil {
			return reply{"ok": false, "id": id, "state": row.State, "error": err.Error()}
		}
		if err := tx.Commit(); err != nil {
			return reply{"ok": false, "id": id, "state": row.State, "error": err.Error()}
		}
		log.Printf("pending %s: %s %s at the claim: %s", id, state, reason, why)
		return reply{"ok": false, "id": id, "state": state, "reason": reason, "error": why}
	}
	slots := ops.Slots{Op: p.Name, By: "floor"}
	switch {
	case perr != nil:
		return row, p, end("refused", floor(ops.EffectFailed, "", p.Name), "the stored P does not hold: "+perr.Error())
	case p.ExpiresAt <= now || !approvedAt.Valid || approvedAt.Int64 <= now-approvalTTL.Milliseconds():
		return row, p, end("expired", ops.Deny(ops.Stale, "approval_expired", slots), "the ask or its approval is past its window")
	case !live:
		return row, p, end("refused", ops.Deny(ops.Stale, "signer_revoked", slots), "its signer "+row.Signer+" is no longer live")
	}
	if err := claimMove(tx, id, now); err != nil {
		// no row only if the Go checks above and the predicate disagree; a failed UPDATE (a full disk) leaves it approved
		return row, p, reply{"ok": false, "id": id, "state": row.State, "error": "the claim moved no row: " + err.Error()}
	}
	if err := tx.Commit(); err != nil {
		return row, p, reply{"ok": false, "id": id, "state": row.State, "error": err.Error()}
	}
	row.State = "executing"
	return row, p, nil
}

// claimMove is the claim's move (§5.2 execute), a single's and a batch row's (claimBatch): row id from approved to
// executing, the SQL predicate a second check of the 15 min window since approved_at.
func claimMove(tx *sql.Tx, id string, now int64) error {
	var got string
	return tx.QueryRow(`UPDATE pending SET state='executing' WHERE id=:id AND state='approved' AND approved_at > :now_ms - 900000 RETURNING id`,
		sql.Named("id", id), sql.Named("now_ms", now)).Scan(&got)
}

// boundIsP reports whether bound, pending.bound as a row holds it, is P's own bound inputs: the bytes of the bound
// member of op, P's RFC 8785 bytes, which buildP stores. The re-checks, the effect and the INTENT read the row's bound,
// so they get only what P binds (§5.2 Exact execution).
func boundIsP(op []byte, bound json.RawMessage) bool {
	var m map[string]json.RawMessage
	return json.Unmarshal(op, &m) == nil && m["bound"] != nil && bytes.Equal(m["bound"], bound)
}

// execute runs an approved row (§5.2 execute), from the runner, after the approval's reply: an ask.batch row through
// runBatch, any other through executeRow. A stopping rootd claims nothing: the row stays approved.
func (s *server) execute(id string) reply {
	// in flight from before the claim, so no reconcile settles the row while this runs it (#528)
	if _, busy := s.inflight.LoadOrStore(id, true); busy {
		return reply{"ok": false, "id": id, "state": "executing", "error": "running now"}
	}
	defer s.inflight.Delete(id)
	s.claimHold(id)
	if s.stopping.Load() {
		log.Printf("pending %s: rootd is stopping, so nothing claims it", id)
		return reply{"ok": false, "id": id, "state": "approved", "error": "rootd is stopping: the op stays approved"}
	}
	if s.isBatch(id) {
		return s.runBatch(id)
	}
	// an agent's approved restore takes its agent's task block before its claim, and stays approved, unclaimed, while
	// it can't: a live task must not see its workspace replaced, and a claim would refuse at once (#30). It waits out
	// the quota fence the same way, as it writes the workspace. task.stop, an attach's end and the sweep run it again;
	// it expires 15 min after its approval, and its signer's revocation denies it
	if agent := s.waitingRestore(id); agent != "" {
		if s.fenced.Load() {
			log.Printf("pending %s: an approved restore waits for the quota fence", id)
			return reply{"ok": false, "id": id, "state": "approved", "error": "the restore waits for the quota fence"}
		}
		release, err := s.takeBlock(id, agent)
		if err != nil {
			log.Printf("pending %s: an approved restore waits for %s's task block: %v", id, agent, err)
			return reply{"ok": false, "id": id, "state": "approved", "error": "the restore waits for the agent's task block: " + err.Error()}
		}
		defer release()
	}
	return s.executeRow(id, nil)
}

// executeRow is execute of row id, held in flight by the caller: the claim, then the re-checks in order (the task, the
// policy set, the update policy and the release, the executor's own, the taint epochs), INTENT, the executor's effect,
// RESULT. in places a batch member in its batch (runBatch): its INTENT carries batch and batchH, and a moved taint
// re-pends it as rependMember says.
func (s *server) executeRow(id string, in *inBatch) reply {
	row, p, rep := s.claim(id)
	if rep != nil {
		return rep
	}
	p.signed = row.Sig != ""
	s.crash("pending.claimed") // executing with no INTENT: recovery refuses it BUSY, a batch member BATCH_ABORTED
	ex := s.executor(p.Name)
	if ex == nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "no executor runs "+p.Name+" in this release")
	}
	// the task is live or ended completed; a human-started P has no task, and its INTENT is the admin's (#347)
	origin := "admin"
	if p.Task != "" {
		if _, live, done, err := s.taskAgent(p.Task); err != nil || !live && !done {
			return s.refusal(id, floor(ops.TaskEnded, "", p.Name), "the task ended other than completed")
		}
		origin = "gate"
	}
	moved, err := s.policyMoved(p)
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the update policy: "+err.Error())
	}
	if moved {
		return s.refusal(id, policyChanged(p.Name), "the policy set, the update policy or the release changed since the op was bound")
	}
	defer s.headLock(p.Name, row.Bound)()  // gh.pr.create: from its Recheck through its effect (§5.3)
	defer s.appHold(p)()                   // an app op: its app's lock, from its Recheck through RESULT (#748, #752)
	defer s.benchHold(p)()                 // a workbench build: its agent's, the same way (#758)
	defer s.factHold(p)()                  // a decision about a fact: the one lock of all of them, the same way (#958)
	swaps := p.Name == "workspace.restore" // it puts another tree in the place of the workspace
	if p.Name == clearOp {
		if rep := s.clearable(id, row, p); rep != nil {
			return rep
		}
		if r, isRef := refClearOf(p); isRef { // a branch: agentbox-git's hold, the same way (#959)
			hold, rep := s.holdRef(id, r)
			if rep != nil {
				return rep
			}
			defer hold.end()
			p.hold = hold
		} else {
			swaps = true
			defer s.clearOver(p.Agent) // once the two below let go
		}
	}
	// the agent's task block, from before the re-checks through RESULT (#360, #910)
	if swaps {
		release, rep := s.restoreHold(id, p)
		if rep != nil {
			return rep
		}
		defer release()
	}
	// then a workspace op's lock, from before the re-checks through RESULT (#30)
	if swaps || p.Name == "workspace.snapshot" {
		unlock, rep := s.wsHold(id, p)
		if rep != nil {
			return rep
		}
		defer unlock()
	}
	if rep := ex.Recheck(s, id, p, row.Bound); rep != nil {
		return rep
	}
	// an epoch that moved since the bind, which re-pends the op (#351); auditd's INTENT check is the backstop, and the
	// only check of a human-started P's epochs
	if p.Task != "" {
		_, epochs, err := s.effectiveTaint(p.Task)
		switch {
		case err != nil:
			return s.refusal(id, floor(ops.AuditUnavailable, "", p.Name), "taint.get: "+err.Error())
		case taintMoved(p.TaintEpochs, epochs):
			return s.rependMember(row, p, nil, in)
		}
	}
	// P's args as stored, and the row's h and bound, so the chain names what the human approved (§9 Records)
	intent := map[string]any{"type": "INTENT", "opId": id, "name": p.Name, "origin": origin, "signer": row.Signer, "args": p.P.Args,
		"h": row.H, "bound": row.Bound, "agent": p.Agent, "task": p.Task, "chain": p.Chain, "taintEpochs": p.TaintEpochs, "ts": time.Now().UnixMilli()}
	if row.Sig != "" {
		intent["sig"] = json.RawMessage(row.Sig) // what the approver signed over h, so the chain alone shows it (#24)
	}
	if p.Name == "workspace.restore" {
		r, _ := restoreOf(p)
		intent["workspace"] = r.ws // auditd moves it to a new epoch at max(its taint, the snapshot's) (§5.3)
	}
	if in != nil && p.Batch != nil {
		intent["batch"], intent["batchH"] = p.Batch, in.h // the H the batch signature covers, which lists this member's h (§9)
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
			return s.rependMember(row, p, nack.moved, in)
		}
		return s.refusal(id, floor(ops.AuditUnavailable, "", p.Name), "INTENT not ACKed: "+err.Error())
	}
	if p.Name == clearOp {
		log.Printf("pending %s: auditd took the INTENT", id)
	}
	s.crash("pending.intent") // an INTENT and no effect: recovery finds nothing, and the row ends indeterminate
	// the effect, once; an outcome not known is reconciled, now and after any restart, and never run again
	out := ex.Effect(s, id, p, row.Bound)
	s.crash("pending.effect") // the effect ran, with no RESULT: recovery's reconcile finds it
	if out.unknown {
		return s.inspect(id, time.Time{})
	}
	return s.ended(id, p, out)
}

// policyChanged is the denial of a row bound under a policy that is no longer in force.
func policyChanged(op string) ops.Denial {
	return ops.Deny(ops.Stale, "policy_changed", ops.Slots{Op: op, By: "floor"})
}

// policyDigest is the digest of the policy set in force, as P binds it (fill).
func (s *server) policyDigest() string {
	if set := s.policy.Load(); set != nil {
		return set.Digest()
	}
	return ""
}

// taintMoved reports whether the task's taint view moved since P bound it (§5.2 Taint fence): a subject P binds whose
// epoch changed, or one that joined the effective set at an epoch other than 0, so tainted or cleared since. A bound
// subject that left the view (an ended task's workspace, once WRITER_DEL removed its writer) is auditd's to check: the
// INTENT binds its epoch, and auditd refuses it STALE if that moved. snap: subjects don't count (snapSubject).
func taintMoved(bound, now map[string]int64) bool {
	for sub, e := range bound {
		if n, ok := now[sub]; ok && n != e && !snapSubject(sub) {
			return true
		}
	}
	for sub, e := range now {
		if _, ok := bound[sub]; !ok && e != 0 && !snapSubject(sub) {
			return true
		}
	}
	return false
}

// snapSubject reports a snapshot's taint subject, which rootd's epoch compares skip (#30): a restore's binder adds
// snap:<id> to the view of the task that made the snapshot, which can be the caller, so the caller's set gains it
// between agentboxd's read and rootd's. A snapshot's taint is set by its RESULT, before any restore can name it, and
// moves again only by the clear that swaps it in, which holds the agent's task block, so no task or session of the agent
// runs then (#910). A restore's executor checks the snapshot's epoch itself, and auditd every bound epoch at the INTENT.
func snapSubject(sub string) bool { return strings.HasPrefix(sub, "snap:") }

// sameEpochs is maps.Equal over two taint epoch sets, but for snap: subjects (snapSubject).
func sameEpochs(a, b map[string]int64) bool {
	ma, mb := maps.Clone(a), maps.Clone(b)
	maps.DeleteFunc(ma, func(k string, _ int64) bool { return snapSubject(k) })
	maps.DeleteFunc(mb, func(k string, _ int64) bool { return snapSubject(k) })
	return maps.Equal(ma, mb)
}

// ended records how an effect ended: executed with its outputs, or failed with its denial, whose detail (GitHub's and
// git's text) goes to the DENY record and the admin, never to the task (§6.3).
func (s *server) ended(id string, p pendingP, out effectOut) reply {
	if out.d.Code != "" {
		if p.Name != clearOp { // no task asked for it, and in disk-full mode auditd takes no DENY (#910)
			s.denyRecord(out.d, p.Task, p.Agent, out.detail)
		}
		return s.result(id, p, "failed", out.d, nil, out.detail, out.word)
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

// result writes RESULT and the row's final state, an indeterminate one with its re-offer (toIndeterminate). A RESULT
// auditd didn't ACK leaves the row executing: the sweep's reconcile writes it. A run row whose effect nothing found ends failed EFFECT_FAILED: no human approved
// it, so no human resolves it, and the task may send the op again (#351). word is effectOut's: with one the row keeps detail too, for
// pending.get.
func (s *server) result(id string, p pendingP, status string, d ops.Denial, out map[string]any, detail string, word ...string) reply {
	var kind string
	if s.db.QueryRow(`SELECT kind FROM pending WHERE id=?`, id).Scan(&kind); status == "indeterminate" && kind == "run" {
		status, d = "failed", floor(ops.EffectFailed, "", p.Name)
	}
	if p.Name == "gh.pr.create" && status == "executed" {
		s.prHead(id, p, out) // before the row and RESULT keep it
	}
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
	if len(word) > 0 && word[0] != "" {
		reason, out = word[0], map[string]any{"error": detail}
	}
	s.keep(id, reason, out)
	if p.Name == clearOp && status == "executed" {
		return s.cleared(id, p, rec) // auditd's answer says whether it cleared the taint (#910)
	}
	if err := s.audit(rec); err != nil {
		log.Printf("pending %s: the effect ended %s, but RESULT was not ACKed: %v; the sweep writes it", id, status, err)
		return reply{"ok": false, "id": id, "state": "executing", "error": "the effect ended " + status + ", but auditd did not ACK its RESULT"}
	}
	if v, _ := s.inflight.Load(id); v == reconciling {
		s.crash("pending.verdict") // after a reconcile's verdict and its RESULT, before the transaction that moves the row
	}
	if status == "indeterminate" {
		s.toIndeterminate(id, p)
	} else {
		s.finish(id, status, reason, out)
	}
	log.Printf("pending %s: %s %s %s", id, p.Name, status, reason)
	if status == "executed" {
		return reply{"ok": true, "id": id, "state": status, "result": out}
	}
	return reply{"ok": false, "id": id, "state": status, "reason": reason, "error": detail}
}
