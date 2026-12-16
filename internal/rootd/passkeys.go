package rootd

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/approvald/wire"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/webauthn"
)

// Passkeys (ARCHITECTURE.md §5.4 Passkey registration, §5.3 Revocation, #353): an approver's phone credentials.
// passkey.register opens a 120 s registration window after it stops approvald; passkey.finish on approve.sock records
// the one credential the window takes, in probation; passkey.confirm is a human-started P that the credential's own
// approver signs on the laptop, and only a confirmed credential is in the lookup that may approve (credentials, #25).
// A window past its 120 s and a probation credential past 15 min read as expired and discarded everywhere; the timer
// and each start write it down, with a PASSKEY record.
const passkeySchema = `
CREATE TABLE IF NOT EXISTS reg_windows(id TEXT PRIMARY KEY, approver TEXT NOT NULL, rp_id TEXT NOT NULL,
                     challenge BLOB NOT NULL CHECK(length(challenge) = 32), user_handle BLOB NOT NULL CHECK(length(user_handle) = 16),
                     state TEXT NOT NULL CHECK(state IN ('open','finished','contested','failed','expired')),
                     created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, CHECK(expires_at > created_at)) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS reg_windows_one_open ON reg_windows(state) WHERE state = 'open';
CREATE TABLE IF NOT EXISTS passkeys(reg_id TEXT PRIMARY KEY, approver TEXT NOT NULL, rp_id TEXT NOT NULL,
                     cred_id BLOB NOT NULL CHECK(length(cred_id) BETWEEN 1 AND 1023), cred_id_hash TEXT NOT NULL UNIQUE,
                     cose_key BLOB NOT NULL, cose_key_hash TEXT NOT NULL, alg INTEGER NOT NULL CHECK(alg IN (-7, -8)), aaguid TEXT NOT NULL,
                     attestation BLOB NOT NULL, sign_count INTEGER NOT NULL CHECK(sign_count >= 0),
                     state TEXT NOT NULL CHECK(state IN ('probation','confirmed','contested','discarded')),
                     created_at INTEGER NOT NULL, confirmed_at INTEGER, confirmed_by TEXT, last_used_at INTEGER, revoked_at INTEGER) STRICT;
CREATE TRIGGER IF NOT EXISTS passkeys_kept BEFORE DELETE ON passkeys BEGIN SELECT RAISE(ABORT, 'passkeys rows are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS passkeys_fixed BEFORE UPDATE ON passkeys WHEN NEW.reg_id IS NOT OLD.reg_id OR NEW.approver IS NOT OLD.approver OR
                     NEW.rp_id IS NOT OLD.rp_id OR NEW.cred_id IS NOT OLD.cred_id OR NEW.cred_id_hash IS NOT OLD.cred_id_hash OR
                     NEW.cose_key IS NOT OLD.cose_key OR NEW.cose_key_hash IS NOT OLD.cose_key_hash OR NEW.alg IS NOT OLD.alg OR
                     NEW.aaguid IS NOT OLD.aaguid OR NEW.attestation IS NOT OLD.attestation OR NEW.created_at IS NOT OLD.created_at OR
                     OLD.revoked_at IS NOT NULL AND NEW.revoked_at IS NOT OLD.revoked_at OR NEW.state IS NOT OLD.state AND OLD.state <> 'probation'
                     BEGIN SELECT RAISE(ABORT, 'a passkey keeps its credential, leaves probation once, and a revoked one stays revoked'); END;
`

const (
	ApprovaldUnit = "agentbox-approvald.service" // the phone page's service (#354)
	regTTL        = 120 * time.Second            // a registration window
	probationTTL  = 15 * time.Minute             // a credential's time to be confirmed
)

// userHandle is an approver's WebAuthn user handle: the first 16 bytes of SHA-256 of agentbox-approver, NUL, name.
func userHandle(name string) []byte {
	h := sha256.Sum256([]byte("agentbox-approver\x00" + name))
	return h[:16]
}

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// passkeyRecord is a best-effort PASSKEY record (§9): a credential in probation, a refused finish, a window's expiry,
// or a credential's discard. auditd logs it and returns none to a query; the journal line stays when auditd is down.
func (s *server) passkeyRecord(event, reg, approver string, more map[string]any) {
	rec := map[string]any{"type": "PASSKEY", "event": event, "regId": reg, "approver": approver}
	maps.Copy(rec, more)
	log.Printf("passkey %s of approver %s: %s %v", reg, approver, event, more)
	if s.audit != nil {
		go s.audit(rec)
	}
}

// stopApprovaldUnit stops agentbox-approvald.service and waits up to 30 s for its cgroup under cgroup2 root cg to
// empty (§5.4 Passkey registration step 2): its socket starts the next approvald from the release's binary. A box with
// no approvald unit has none to stop, and its cgroup is empty all the same.
func stopApprovaldUnit(cg string) error {
	out, err := quota.Run("systemctl", "show", "-P", "LoadState", ApprovaldUnit)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(out)) != "not-found" {
		if _, err := quota.Run("systemctl", "stop", ApprovaldUnit); err != nil {
			return err
		}
	}
	if waitEmpty(filepath.Join(cg, "system.slice", ApprovaldUnit), time.Now().Add(30*time.Second)) != "" {
		return fmt.Errorf("%s still has processes 30 s after its stop", ApprovaldUnit)
	}
	return nil
}

// passkeyRegister is passkey.register{name} (§5.4 Passkey registration steps 1-2), on rootd-admin.sock: not_found but
// for an unrevoked approver, and phone_off unless phoneReady passes. INTENT; then approvald's stop; then the end of
// every older approve.sock connection and of any open window; then one 120 s window with a fresh 32-byte challenge and
// the approver's user handle; RESULT. The reply and an ntfy alert carry the window's URL, which approvald's page reads.
func (s *server) passkeyRegister(r request) reply {
	o, _ := ops.Lookup("passkey.register")
	args, aerr := o.ValidateArgs(r.Args)
	name, _ := args["name"].(string)
	if aerr != nil || !reApprover.MatchString(name) {
		return fail("bad_request")
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name=? AND revoked_at IS NULL`, name).Scan(&n); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	if n != 1 {
		return fail("not_found")
	}
	box, ok := s.phoneReady()
	if !ok {
		return fail("phone_off")
	}
	s.regMu.Lock()
	defer s.regMu.Unlock()
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "admin", "args": map[string]any{"name": name},
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	stop := s.stopApprovald
	if stop == nil {
		stop = func() error { return stopApprovaldUnit(s.cfg.Tasks.Cgroup) }
	}
	err := stop()
	var reg, url string
	var exp int64
	if err == nil {
		s.approveConns.closeAll()
		reg, url, exp, err = s.openWindow(name, box)
	}
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed", "outputs": map[string]any{"regId": reg, "url": url, "expiresAt": exp}}
	if err != nil {
		res = map[string]any{"type": "RESULT", "opId": id, "status": "failed", "detail": trunc(err.Error(), 1024)}
	}
	aerr2 := s.audit(res)
	if err != nil {
		return reply{"ok": false, "error": "no window opened: " + err.Error()}
	}
	log.Printf("passkey %s: a registration window for approver %s, until %s", reg, name, time.UnixMilli(exp).UTC().Format(time.RFC3339))
	msg := "Open this alert on the phone within 2 minutes to make a passkey for approver " + name +
		". It approves nothing until you confirm it from your laptop: agentbox passkey confirm " + reg
	if err := s.alertClick("agentbox: passkey registration", msg, url); err != nil {
		log.Printf("alert not queued: %v", err)
	}
	rep := reply{"ok": true, "regId": reg, "url": url, "expiresAt": exp}
	if aerr2 != nil {
		rep["ok"], rep["error"] = false, "the window is open, but its audit RESULT was not ACKed: "+aerr2.Error()
	}
	return rep
}

// alertClick queues an alert with its Click URL, or without one where no outbox runs (tests).
func (s *server) alertClick(title, msg, click string) error {
	switch {
	case s.cfg.AlertClick != nil:
		return s.cfg.AlertClick(title, msg, click)
	case s.cfg.Alert != nil:
		return s.cfg.Alert(title, msg)
	}
	return nil
}

// openWindow ends every open window and opens one for name on box, in one transaction, while name is an unrevoked
// approver: its id, URL and expiry.
func (s *server) openWindow(name, box string) (reg, url string, exp int64, err error) {
	ch := make([]byte, 32)
	rand.Read(ch)
	uh, now := userHandle(name), s.clock().UnixMilli()
	reg, exp = ids.New(ids.Reg), now+regTTL.Milliseconds()
	tx, err := s.db.Begin()
	if err != nil {
		return "", "", 0, err
	}
	defer tx.Rollback()
	ended, err := endWindows(tx, `state='open'`)
	if err != nil {
		return "", "", 0, err
	}
	res, err := tx.Exec(`INSERT INTO reg_windows(id, approver, rp_id, challenge, user_handle, state, created_at, expires_at)
		SELECT ?,?,?,?,?,'open',?,? WHERE EXISTS(SELECT 1 FROM approvers WHERE name=? AND revoked_at IS NULL)`, reg, name, box, ch, uh, now, exp, name)
	if err != nil {
		return "", "", 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return "", "", 0, errors.New("approver " + name + " was removed")
	}
	if err := tx.Commit(); err != nil {
		return "", "", 0, err
	}
	for w, a := range ended {
		s.passkeyRecord("expired", w, a, nil)
	}
	return reg, fmt.Sprintf("https://%s/#reg=%s&c=%s&u=%s&n=%s", box, reg, b64url(ch), b64url(uh), name), exp, nil
}

// endWindows expires the windows where says, in tx: their ids and approvers.
func endWindows(tx *sql.Tx, where string, args ...any) (map[string]string, error) {
	rows, err := tx.Query(`UPDATE reg_windows SET state='expired' WHERE `+where+` RETURNING id, approver`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, a string
		if err := rows.Scan(&id, &a); err != nil {
			return nil, err
		}
		out[id] = a
	}
	return out, rows.Err()
}

// regWindow is one window as passkey.finish reads it.
type regWindow struct {
	approver, rpID, state string
	challenge             []byte
	expiresAt             int64
}

// passkeyFinish is approve.sock's passkey.finish{regId, response} (§5.4 Passkey registration step 3): no_window but
// for a window that is open or has its credential, within its 120 s, then refused while phoneReady fails: the serve
// check runs only for a live window, so a flood of finishes costs rootd no tailscale run. A window that has its
// credential takes no other: any later finish is contested, and so is its credential, with an ALERT and one ntfy
// alert. In an open window, the response must pass webauthn.Register for the window's box and challenge, with a
// credential id no passkey has; one that passes is the window's credential, in probation, and one that fails closes
// the window, refused. Replies hold fixed words only.
func (s *server) passkeyFinish(c wire.Call) reply {
	var w regWindow
	if s.db.QueryRow(`SELECT approver, rp_id, challenge, state, expires_at FROM reg_windows WHERE id=? AND state IN ('open','finished','contested')
		AND expires_at > ?`, c.RegID, s.clock().UnixMilli()).Scan(&w.approver, &w.rpID, &w.challenge, &w.state, &w.expiresAt) != nil {
		return fail("no_window")
	}
	box, ok := s.phoneReady()
	if !ok {
		return fail("refused")
	}
	att := c.Parts["attestationObject"]
	cred, cerr := webauthn.Register(c.Parts["clientDataJSON"], att, w.rpID, w.challenge)
	if cerr == nil && w.rpID != box {
		cerr = webauthn.BadRPID // the box has another name since the window opened
	}
	idHash, keyHash := sha(string(cred.ID)), sha(string(cred.COSEKey))
	now := s.clock().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		return fail("refused")
	}
	defer tx.Rollback()
	var state string
	if tx.QueryRow(`SELECT state FROM reg_windows WHERE id=? AND expires_at > ?`, c.RegID, now).Scan(&state) != nil {
		return fail("no_window")
	}
	switch state {
	case "finished":
		return s.contest(tx, c.RegID, w.approver)
	case "contested":
		return fail("contested")
	case "open":
	default:
		return fail("no_window")
	}
	if cerr == nil {
		var n int
		if err := tx.QueryRow(`SELECT count(*) FROM passkeys WHERE cred_id_hash=?`, idHash).Scan(&n); err != nil {
			return fail("refused")
		}
		if n > 0 {
			cerr = webauthn.BadCredential // not a new credential
		}
	}
	if cerr != nil {
		var word webauthn.Refused
		if !errors.As(cerr, &word) {
			word = webauthn.BadAttestation
		}
		if _, err := tx.Exec(`UPDATE reg_windows SET state='failed' WHERE id=? AND state='open'`, c.RegID); err != nil || tx.Commit() != nil {
			return fail("refused")
		}
		s.passkeyRecord("refused", c.RegID, w.approver, map[string]any{"check": string(word)})
		return fail("refused")
	}
	if _, err := tx.Exec(`INSERT INTO passkeys(reg_id, approver, rp_id, cred_id, cred_id_hash, cose_key, cose_key_hash, alg, aaguid, attestation,
		sign_count, state, created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,'probation',?)`, c.RegID, w.approver, w.rpID, cred.ID, idHash, cred.COSEKey,
		keyHash, cred.Alg, cred.AAGUID, att, int64(cred.SignCount), now); err != nil {
		return fail("refused")
	}
	if _, err := tx.Exec(`UPDATE reg_windows SET state='finished' WHERE id=? AND state='open'`, c.RegID); err != nil || tx.Commit() != nil {
		return fail("refused")
	}
	s.passkeyRecord("probation", c.RegID, w.approver, map[string]any{"credIdHash": idHash, "aaguid": cred.AAGUID, "alg": cred.Alg})
	return reply{"ok": true, "state": "probation"}
}

// contest marks a window that has its credential, and the credential, contested (§5.4 Passkey registration step 3):
// one ALERT passkey_contested, and one ntfy alert, at the move.
func (s *server) contest(tx *sql.Tx, reg, approver string) reply {
	if _, err := tx.Exec(`UPDATE reg_windows SET state='contested' WHERE id=? AND state='finished'`, reg); err != nil {
		return fail("refused")
	}
	if _, err := tx.Exec(`UPDATE passkeys SET state='contested' WHERE reg_id=? AND state='probation'`, reg); err != nil || tx.Commit() != nil {
		return fail("refused")
	}
	log.Printf("ALERT passkey_contested: a second passkey.finish for %s of approver %s", reg, approver)
	if s.audit != nil {
		go s.audit(map[string]any{"type": "ALERT", "reason": "passkey_contested", "regId": reg, "approver": approver})
	}
	if s.cfg.Alert != nil {
		msg := "A second passkey came for registration " + reg + " of approver " + approver + ", so that passkey is contested and " +
			"can't be confirmed. approvald may be compromised: register again, and check the ALERT passkey_contested record in the audit chain."
		if err := s.cfg.Alert("agentbox: passkey contested", msg); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
	return fail("contested")
}

// expirePasskeys writes down what the time rules already make true (§5.4): each open window past its 120 s, or every
// open window when rootd starts, is expired, and each credential in probation past 15 min is discarded, each with a
// PASSKEY record. At start and on rootd's 30 s timer.
func (s *server) expirePasskeys(start bool) {
	now := s.clock().UnixMilli()
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("passkey expiry: %v", err)
		return
	}
	defer tx.Rollback()
	ended, err := endWindows(tx, `state='open' AND (:start OR expires_at <= :now_ms)`, sql.Named("start", start), sql.Named("now_ms", now))
	if err != nil {
		log.Printf("passkey expiry: %v", err)
		return
	}
	gone := map[string]string{}
	rows, err := tx.Query(`UPDATE passkeys SET state='discarded' WHERE state='probation' AND created_at <= :now_ms - 900000 RETURNING reg_id, approver`,
		sql.Named("now_ms", now))
	if err == nil {
		for rows.Next() {
			var id, a string
			if rows.Scan(&id, &a) == nil {
				gone[id] = a
			}
		}
		err = rows.Close()
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		log.Printf("passkey expiry: %v", err)
		return
	}
	for w, a := range ended {
		s.passkeyRecord("expired", w, a, nil)
	}
	for k, a := range gone {
		s.passkeyRecord("discarded", k, a, nil)
	}
}

// credential is one passkey that may approve: the lookup's row.
type credential struct {
	regID, approver, credIDHash string
	credID, coseKey             []byte
	alg, signCount              int64
}

// credentials is the one lookup of the passkeys that may approve (§5.4, PLAN-G13): confirmed and unrevoked, for box,
// the box's name now, of an unrevoked approver whose phone_allowed is 1. No credential in probation, contested,
// discarded or revoked is in it, and none of a removed approver, of one with phone_allowed 0, or for another name. q is
// rootd.db or the caller's transaction: approve.sock's allow list and signerLive read it (#25).
func credentials(q rowQuerier, box string) ([]credential, error) {
	rows, err := q.Query(`SELECT p.reg_id, p.approver, p.cred_id_hash, p.cred_id, p.cose_key, p.alg, p.sign_count FROM passkeys p
		JOIN approvers a ON a.name = p.approver WHERE p.state = 'confirmed' AND p.revoked_at IS NULL AND a.revoked_at IS NULL
		AND a.phone_allowed = 1 AND p.rp_id = ? ORDER BY p.created_at, p.reg_id`, box)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []credential
	for rows.Next() {
		var c credential
		if err := rows.Scan(&c.regID, &c.approver, &c.credIDHash, &c.credID, &c.coseKey, &c.alg, &c.signCount); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// passkeyConfirm is passkey.confirm{regId} (§5.4 Passkey registration step 4), on rootd-admin.sock: contested for a
// contested window; else the human-started P of the window's credential while it is in probation, undiscarded and
// unrevoked, and its approver unrevoked: no_window for anything else. P binds the registration's id, the SHA-256 of the
// credential id and of its COSE key, the credential's time and its AAGUID, which the laptop shows, and expires at the
// earlier of 15 min and the credential's discard. Its reply is humanP's {ok, pending, h}.
func (s *server) passkeyConfirm(r request, p peer) reply {
	o, _ := ops.Lookup("passkey.confirm")
	args, aerr := o.ValidateArgs(r.Args)
	reg, _ := args["regId"].(string)
	if aerr != nil || !ids.Is(ids.Reg, reg) {
		return fail("bad_request")
	}
	u, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the P can't name its human", p.uid)}
	}
	var state string
	if s.db.QueryRow(`SELECT state FROM reg_windows WHERE id=?`, reg).Scan(&state) == nil && state == "contested" {
		return fail("contested")
	}
	var b confirmBound
	err = s.db.QueryRow(`SELECT p.cred_id_hash, p.cose_key_hash, p.created_at, p.aaguid FROM passkeys p JOIN approvers a ON a.name = p.approver
		WHERE p.reg_id = :reg AND p.state = 'probation' AND p.revoked_at IS NULL AND p.created_at > :now_ms - 900000 AND a.revoked_at IS NULL`,
		sql.Named("reg", reg), sql.Named("now_ms", s.clock().UnixMilli())).Scan(&b.CredIDHash, &b.COSEKeyHash, &b.CreatedAt, &b.AAGUID)
	if errors.Is(err, sql.ErrNoRows) {
		return fail("no_window")
	}
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	bound := map[string]any{"regId": reg, "credIdHash": b.CredIDHash, "coseKeyHash": b.COSEKeyHash, "createdAt": b.CreatedAt, "aaguid": b.AAGUID}
	return s.humanPUntil(o, u.Username, "", map[string]any{"regId": reg}, bound, nil, b.CreatedAt+probationTTL.Milliseconds())
}

// confirmBound is passkey.confirm's bound inputs.
type confirmBound struct {
	RegID       string `json:"regId"`
	CredIDHash  string `json:"credIdHash"`
	COSEKeyHash string `json:"coseKeyHash"`
	CreatedAt   int64  `json:"createdAt"`
	AAGUID      string `json:"aaguid"`
}

// confirmable is what passkey.confirm's Recheck and effect both need: the bound credential still in probation with
// every bound value, undiscarded at :now_ms and unrevoked, in a window that is not contested, and :signer its own
// approver's SSH key.
const confirmable = `reg_id = :reg AND state = 'probation' AND revoked_at IS NULL AND cred_id_hash = :cred AND cose_key_hash = :key
	AND created_at = :at AND aaguid = :aaguid AND created_at > :now_ms - 900000 AND approver || ':ssh' = :signer
	AND reg_id IN (SELECT id FROM reg_windows WHERE state <> 'contested')`

// passkeyConfirmExec is passkey.confirm's executor (#23's table): an approved human-started P confirms the credential
// it binds, in rootd.
type passkeyConfirmExec struct{}

// Bind: an admin op, which no task sends.
func (passkeyConfirmExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, denyOp("passkey.confirm", floor(ops.FloorNever, "never_available", "passkey.confirm"), "floor.admin")
}

// confirmArgs are the named values of confirmable for row id: its bound inputs, its signer and the time.
func (s *server) confirmArgs(id string, bound json.RawMessage) ([]any, confirmBound, error) {
	var b confirmBound
	var signer sql.NullString
	if err := json.Unmarshal(bound, &b); err != nil {
		return nil, b, err
	}
	if err := s.db.QueryRow(`SELECT signer FROM pending WHERE id=?`, id).Scan(&signer); err != nil {
		return nil, b, err
	}
	return []any{sql.Named("reg", b.RegID), sql.Named("cred", b.CredIDHash), sql.Named("key", b.COSEKeyHash), sql.Named("at", b.CreatedAt),
		sql.Named("aaguid", b.AAGUID), sql.Named("now_ms", s.clock().UnixMilli()), sql.Named("signer", signer.String)}, b, nil
}

// Recheck refuses NOT_FOUND_OR_NOT_OWNED unless the credential is still confirmable by the row's signer: an approval
// by another approver's key ends here.
func (passkeyConfirmExec) Recheck(s *server, id string, p pendingP, bound json.RawMessage) reply {
	args, _, err := s.confirmArgs(id, bound)
	var n int
	if err == nil {
		err = s.db.QueryRow(`SELECT count(*) FROM passkeys WHERE `+confirmable, args...).Scan(&n)
	}
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the passkeys table: "+err.Error())
	}
	if n != 1 {
		return s.refusal(id, floor(ops.NotFoundOrNotOwned, "", p.Name), "no credential in probation is the one P binds, of the signer's approver")
	}
	return nil
}

// Effect is one guarded UPDATE that needs all of Recheck's conditions again and an unrevoked approver; no row it moves
// is NOT_FOUND_OR_NOT_OWNED.
func (passkeyConfirmExec) Effect(s *server, id string, p pendingP, bound json.RawMessage) effectOut {
	args, b, err := s.confirmArgs(id, bound)
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	res, err := s.db.Exec(`UPDATE passkeys SET state='confirmed', confirmed_at=:now_ms, confirmed_by=:id WHERE `+confirmable+
		` AND approver IN (SELECT name FROM approvers WHERE revoked_at IS NULL)`, append(args, sql.Named("id", id))...)
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return effectOut{d: floor(ops.NotFoundOrNotOwned, "", p.Name), err: errors.New("no credential in probation is the one P binds, of the signer's approver")}
	}
	log.Printf("passkey %s: confirmed by %s", b.RegID, id)
	return effectOut{out: map[string]any{"credIdHash": b.CredIDHash}}
}

// Reconcile: the confirmation is one statement that names its pending row, so the credential holds it or the effect
// never committed.
func (passkeyConfirmExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	var b confirmBound
	var n int
	if json.Unmarshal(row.Bound, &b) != nil || s.db.QueryRow(`SELECT count(*) FROM passkeys WHERE confirmed_by=?`, row.ID).Scan(&n) != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the passkeys table"}
	}
	if n == 1 {
		return s.result(row.ID, p, "executed", ops.Denial{}, map[string]any{"credIdHash": b.CredIDHash}, "")
	}
	return s.result(row.ID, p, "failed", floor(ops.NotFoundOrNotOwned, "", p.Name), nil, "the credential is not confirmed: the effect never committed")
}

// passkeyRevoke is passkey.revoke{id} (§5.3 Revocation), id a credential's registration id: not_found with no
// unrevoked credential of that id. Under the approver lock: INTENT, then one BEGIN IMMEDIATE that sets its revoked_at
// and denies every approved row it signed, <approver>:pk:<credIdHash>, STALE:signer_revoked (denySigned), then RESULT
// with that count.
func (s *server) passkeyRevoke(r request) reply {
	o, _ := ops.Lookup("passkey.revoke")
	args, aerr := o.ValidateArgs(r.Args)
	reg, _ := args["id"].(string)
	if aerr != nil || !ids.Is(ids.Reg, reg) {
		return fail("bad_request")
	}
	s.approverMu.Lock()
	defer s.approverMu.Unlock()
	var approver, credHash string
	if err := s.db.QueryRow(`SELECT approver, cred_id_hash FROM passkeys WHERE reg_id=? AND revoked_at IS NULL`, reg).Scan(&approver, &credHash); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fail("not_found")
		}
		return reply{"ok": false, "error": err.Error()}
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "admin", "args": map[string]any{"id": reg},
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	denied, err := s.revokePasskey(reg, approver+":pk:"+credHash)
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed", "outputs": map[string]any{"denied": denied}}
	if err != nil {
		res = map[string]any{"type": "RESULT", "opId": id, "status": "failed", "detail": trunc(err.Error(), 1024)}
	}
	rerr := s.audit(res)
	if err != nil {
		return reply{"ok": false, "error": "nothing changed: " + err.Error()}
	}
	log.Printf("passkey %s of approver %s revoked: %d approved rows it signed denied", reg, approver, denied)
	rep := reply{"ok": true, "id": reg, "denied": denied}
	if rerr != nil {
		rep["ok"], rep["error"] = false, "the passkey is revoked, but its audit RESULT was not ACKed: "+rerr.Error()
	}
	return rep
}

// revokePasskey is passkey.revoke's transaction: revoked_at, and the denial of the approved rows signer signed.
func (s *server) revokePasskey(reg, signer string) (int, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`UPDATE passkeys SET revoked_at=? WHERE reg_id=? AND revoked_at IS NULL`, s.clock().UnixMilli(), reg)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return 0, errors.New("the passkey is gone or revoked already")
	}
	denied, err := denySigned(tx, signer, "")
	if err != nil {
		return 0, err
	}
	return denied, tx.Commit()
}

// passkeyList is passkey.list, read only: every passkey, oldest first, with its state as the time rules make it, so one
// in probation past 15 min shows discarded.
func (s *server) passkeyList() reply {
	type passkey struct {
		ID          string `json:"id"`
		Approver    string `json:"approver"`
		State       string `json:"state"`
		AAGUID      string `json:"aaguid"`
		CreatedAt   int64  `json:"created_at"`
		ConfirmedAt *int64 `json:"confirmed_at"`
		LastUsedAt  *int64 `json:"last_used_at"`
		RevokedAt   *int64 `json:"revoked_at"`
	}
	rows, err := s.db.Query(`SELECT reg_id, approver, CASE WHEN state = 'probation' AND created_at <= ? - 900000 THEN 'discarded' ELSE state END,
		aaguid, created_at, confirmed_at, last_used_at, revoked_at FROM passkeys ORDER BY created_at, reg_id`, s.clock().UnixMilli())
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	defer rows.Close()
	out := []passkey{}
	for rows.Next() {
		var k passkey
		var conf, used, rev sql.NullInt64
		if err := rows.Scan(&k.ID, &k.Approver, &k.State, &k.AAGUID, &k.CreatedAt, &conf, &used, &rev); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		for _, x := range []struct {
			v *sql.NullInt64
			p **int64
		}{{&conf, &k.ConfirmedAt}, {&used, &k.LastUsedAt}, {&rev, &k.RevokedAt}} {
			if x.v.Valid {
				*x.p = &x.v.Int64
			}
		}
		out = append(out, k)
	}
	if err := rows.Err(); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	return reply{"ok": true, "passkeys": out}
}
