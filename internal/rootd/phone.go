package rootd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"log"

	"agentbox/internal/approval"
	"agentbox/internal/approvald/wire"
	"agentbox/internal/fault"
	"agentbox/internal/ops"
	"agentbox/internal/webauthn"
)

// Phone approvals (ARCHITECTURE.md §5.4 Phone, approve.sock calls, Origin isolation; #25): approvald's pending.get and
// pending.approve_webauthn on approve.sock. approvald may be compromised, so rootd decides from its own row and the
// registry alone which rows a phone may approve, takes the challenge from the row's own H, and checks every byte of
// the assertion itself: the exact origin https://<box>, since the WebAuthn RP ID ignores scheme and port, the box's
// rpIdHash, UP and UV, and the signature by a confirmed passkey's stored key. The approval is the one approval
// transaction an SSH signature's is, with signer <approver>:pk:<credIdHash>.

// phoneEligible says whether a phone may approve a row (§5.4 Phone: reversible ops only), from rootd's own row alone:
// its P, task and batch. P's op is reversible in the registry, the row is an agent's ask (a task other than "", P's
// own) and in no batch, a workspace.restore binds a clean snapshot (snapshotTaint 0), and a file.write replaces a file
// it keeps a copy of: a creation keeps none, so another write can't revert it (§5.4, #28). Nothing approvald sends, and
// no phone_allowed value, enters it.
func phoneEligible(op, task string, batch sql.NullString) bool {
	p, err := approval.ParseP([]byte(op))
	if err == nil && fault.On("phone-facts") && (p.Name == "memory.review" || p.Name == "memory.purge" || p.Name == "taint.clear") {
		return true
	}
	if err != nil || task == "" || p.Task != task || batch.Valid || p.Batch != nil {
		return false
	}
	if o, ok := ops.Lookup(p.Name); !ok || !o.Reversible {
		return false
	}
	switch p.Name {
	case "workspace.restore":
		n, ok := p.Bound["snapshotTaint"].(json.Number)
		return ok && n == "0"
	case "file.write":
		prev, ok := p.Bound["previousSha256"].(string)
		return ok && prev != "absent"
	}
	return true
}

// phoneRow is a row as the phone calls read it: its P, which loads, its h, state and task. ok is false for a row
// that isn't there, isn't phoneEligible, or holds no P that loads.
type phoneRow struct {
	op, h, state, task string
	p                  pendingP
}

func (s *server) phoneRow(id string) (r phoneRow, ok bool) {
	var batch, plaintext sql.NullString
	if s.db.QueryRow(`SELECT op, h, state, task, batch, plaintext FROM pending WHERE id=?`, id).Scan(&r.op, &r.h, &r.state, &r.task, &batch,
		&plaintext) != nil || !phoneEligible(r.op, r.task, batch) {
		return r, false
	}
	p, err := loadP(r.op, r.h, plaintext, openState(r.state))
	r.p = p
	return r, err == nil
}

// phoneGet is approve.sock's pending.get{id} (§5.4 approve.sock calls): {ok, id, p, h, plaintext, related, label,
// tainted, rpId, allow} for a phone-eligible row that is pending and unexpired by P's own expiresAt on Go's clock,
// while phoneReady passes. p is P's bytes as a JSON string, label and tainted the page's summary (summaryOf, #31), rpId
// the box, and allow the unpadded base64url ids of the passkeys that may approve (credentials). Anything else is one
// not_found, the same bytes whatever failed.
func (s *server) phoneGet(id string) reply {
	r, ok := s.phoneRow(id)
	if !ok || r.state != "pending" || r.p.ExpiresAt <= s.clock().UnixMilli() {
		return fail("not_found")
	}
	box, ready := s.phoneReady()
	if !ready {
		return fail("not_found")
	}
	cs, err := credentials(s.db, box)
	if err != nil {
		log.Printf("phone: pending.get %s: the passkeys table: %v", id, err)
		return fail("not_found")
	}
	allow := []string{}
	for _, c := range cs {
		allow = append(allow, b64url(c.credID))
	}
	label, tainted := s.summaryOf(id)
	return reply{"ok": true, "id": id, "p": r.op, "h": r.h, "plaintext": r.p.plain, "related": s.related(id, r.task, r.p.Name), "rpId": box,
		"allow": allow, "label": label, "tainted": tainted}
}

// phoneApprove is approve.sock's pending.approve_webauthn{id, assertion} (§5.4 Phone flow step 4). Before it parses a
// byte of the assertion it checks the row: one that isn't there or isn't phone-eligible is refused, with an ALERT
// phone_ineligible; an eligible one no longer pending, or past P's expiresAt, is approval_stale; then a phone path that
// isn't ready is refused. Then the credential id must be one of the lookup's, a userHandle sent its approver's, and
// the assertion must pass webauthn.Assert for the box and the row's own H, with that passkey's stored key and alg;
// each failed check is refused with an ALERT phone_assertion that names it. Then the approval transaction, with signer
// <approver>:pk:<credIdHash>, the assertion's parts as its sig, and the counter's move. The reply is {ok: true} at
// commit, approval_stale or refused.
func (s *server) phoneApprove(c wire.Call) reply {
	r, ok := s.phoneRow(c.ID)
	if !ok {
		more := map[string]any{"id": c.ID}
		if p, err := approval.ParseP([]byte(r.op)); err == nil {
			more["op"] = p.Name
		}
		s.refusedCall(kindIneligible, more)
		return fail("refused")
	}
	if r.state != "pending" || r.p.ExpiresAt <= s.clock().UnixMilli() {
		return fail("approval_stale")
	}
	box, ready := s.phoneReady()
	if !ready {
		return fail("refused")
	}
	refuse := func(check string, more map[string]any) reply {
		more["id"], more["check"] = c.ID, check
		s.refusedCall(kindAssertion, more)
		return fail("refused")
	}
	cs, err := credentials(s.db, box)
	if err != nil {
		log.Printf("phone: pending.approve_webauthn %s: the passkeys table: %v", c.ID, err)
		return fail("refused")
	}
	sent := c.Parts["credentialId"]
	var k *credential
	for i := range cs {
		if bytes.Equal(cs[i].credID, sent) {
			k = &cs[i]
		}
	}
	if k == nil {
		// not a passkey that may approve: in probation, contested, discarded or revoked, another approver's, or none
		return refuse("credential", map[string]any{"credIdHash": sha(string(sent))})
	}
	if uh, has := c.Parts["userHandle"]; has && !bytes.Equal(uh, userHandle(k.approver)) {
		return refuse("user_handle", map[string]any{"regId": k.regID})
	}
	ch, _ := approval.Challenge(r.h) // loadP took r.h as P's SHA-256
	n, err := webauthn.Assert(c.Parts["clientDataJSON"], c.Parts["authenticatorData"], c.Parts["signature"], k.coseKey, k.alg, box, ch)
	if err != nil {
		word := webauthn.BadSignature
		errors.As(err, &word)
		return refuse(string(word), map[string]any{"regId": k.regID})
	}
	rep := s.approve(c.ID, r.h, k.approver+":pk:"+k.credIDHash, webauthnSig(c.Parts), &pkUse{box: box, reg: k.regID, signCount: int64(n)})
	switch {
	case rep["ok"] == true:
		log.Printf("pending %s: approved on the phone with passkey %s of approver %s", c.ID, k.regID, k.approver)
		return reply{"ok": true}
	case rep["reason"] == "approval_stale":
		return fail("approval_stale")
	}
	if e, _ := rep["error"].(string); e != "" {
		log.Printf("pending %s: a phone approval with passkey %s refused: %s", c.ID, k.regID, e)
	}
	return fail("refused")
}

// webauthnSig is a phone approval's signature as pending.sig and the INTENT keep it (§9 Records): kind webauthn and
// each part of the assertion but its credential id, which the signer names by its hash, as unpadded base64url of at
// most 1 KiB (wire.AssertionParts).
func webauthnSig(parts map[string][]byte) string {
	m := map[string]string{"kind": "webauthn"}
	for k, b := range parts {
		if k != "credentialId" {
			m[k] = b64url(b)
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// pkUse is a passkey approval's part of the approval transaction (#25): the box whose lookup its signer must pass, and
// the credential and signature counter its assertion carries.
type pkUse struct {
	box, reg  string
	signCount int64
}

// counterAlert is a phone approval refused for its signature counter: one at or below the one rootd holds, unless
// both are 0 (WebAuthn §7.2 step 22), so the passkey may be a clone. The journal keeps each; the audit chain and ntfy
// get them through refusedCall's throttle, as kind passkey_counter: the first ALERT at once, then at most one a minute
// with the count since, and one ntfy alert an hour. An assertion held back for a row still pending can be replayed
// once the counter passed it, as often as approvald likes, so one record each would let it flood both.
func (s *server) counterAlert(id string, pk *pkUse) {
	var approver string
	var stored int64
	s.db.QueryRow(`SELECT approver, sign_count FROM passkeys WHERE reg_id=?`, pk.reg).Scan(&approver, &stored)
	log.Printf("passkey_counter: pending %s: passkey %s of approver %s signed with counter %d, not above the %d rootd holds: refused",
		id, pk.reg, approver, pk.signCount, stored)
	s.refusedCall(approveKind{"passkey_counter", "agentbox: passkey counter", "A phone approval of " + id + " with passkey " + pk.reg +
		" of approver " + approver + " carried a signature counter that is not above the one rootd holds, so the passkey may be a clone, and " +
		"rootd refused it. Revoke it: agentbox passkey revoke --id " + pk.reg + ". The ALERT passkey_counter records in the audit chain count " +
		"every one; this alert comes at most once an hour."},
		map[string]any{"id": id, "regId": pk.reg, "approver": approver, "signCount": pk.signCount, "stored": stored})
}

// viewLink is the Click URL of row id's ntfy push (§5.4 Phone flow step 1): https://<box>/#<id> for a phone-eligible
// row while the phone path is ready and some passkey may approve, else "".
func (s *server) viewLink(id string) string {
	if !s.eligible(s.db, id) {
		return ""
	}
	if base := s.viewBase(); base != "" {
		return base + id
	}
	return ""
}

// viewBase is a view link but for its id, https://<box>/#, while the phone path is ready and some passkey may
// approve, else "". It reads rootd.db and runs the serve check, so it runs before a transaction that needs it.
func (s *server) viewBase() string {
	box, ready := s.phoneReady()
	if !ready {
		return ""
	}
	if cs, err := credentials(s.db, box); err != nil || len(cs) == 0 {
		return ""
	}
	return "https://" + box + "/#"
}

// eligible reports whether row id, as q reads it, is phoneEligible.
func (s *server) eligible(q rowQuerier, id string) bool {
	var op, task string
	var batch sql.NullString
	return q.QueryRow(`SELECT op, task, batch FROM pending WHERE id=?`, id).Scan(&op, &task, &batch) == nil && phoneEligible(op, task, batch)
}
