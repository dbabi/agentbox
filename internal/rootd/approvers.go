package rootd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/seed"
	"agentbox/internal/sshsig"

	"golang.org/x/crypto/ssh"
)

// Approvers (ARCHITECTURE.md §5.3 Admin trust and Revocation, §5.4, Appendix E): the keys whose SSH signature over H
// approves a pending op. pending.approve verifies one; approver.add is a human-started P that an approver signs, or
// root's add at once with an ALERT; approver.remove revokes a key and denies what it approved and has not run. Approver
// #1 is the seed's key, which rootd imports. A row is never deleted, and a revoked key never verifies or comes back.
const approverSchema = `
CREATE TABLE IF NOT EXISTS approvers(name TEXT PRIMARY KEY, ssh_pub TEXT NOT NULL, fingerprint TEXT NOT NULL UNIQUE,
                     phone_allowed INTEGER NOT NULL DEFAULT 1 CHECK(phone_allowed IN (0, 1)), created_at INTEGER NOT NULL,
                     revoked_at INTEGER) STRICT;
CREATE TRIGGER IF NOT EXISTS approvers_kept BEFORE DELETE ON approvers BEGIN SELECT RAISE(ABORT, 'approvers rows are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS approvers_fixed BEFORE UPDATE ON approvers WHEN OLD.revoked_at IS NOT NULL OR NEW.name IS NOT OLD.name OR
                     NEW.ssh_pub IS NOT OLD.ssh_pub OR NEW.fingerprint IS NOT OLD.fingerprint
                     BEGIN SELECT RAISE(ABORT, 'an approver keeps its key, and a revoked one stays revoked'); END;
`

var (
	reApprover = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`) // the seed's admin grammar: the admin is approver #1
	reSigner   = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:(ssh|pk:.+)$`)
)

// approverUID owns approver #1's file: root. importRetry is how often rootd tries the import again while approvers
// has no row. Vars, so tests can use their own files and clock.
var (
	approverUID = 0
	importRetry = time.Minute
)

func (c Config) approverFile() string {
	if c.ApproverFile != "" {
		return c.ApproverFile
	}
	return seed.ApproverPath
}

// pendingApprove is pending.approve{id, sig} (§5.4 CLI step 3): not_found, then batch_member, then bad_signature for no
// signature or one over 1 KiB. Under the approver lock, sig must verify over Message(h) of the row's stored h, against
// the unrevoked approvers' keys, under agentbox-approve-batch-v1 for an ask.batch row and agentbox-approve-v1 for any
// other: unknown_signer or bad_signature. A verified ask.batch row is refused until #358. Then the approval, with signer
// <name>:ssh and the signature; the effect runs after the reply.
func (s *server) pendingApprove(id, sig string) reply {
	var h string
	var name, batch sql.NullString
	if !ids.Is(ids.Pending, id) || s.db.QueryRow(`SELECT h, json_extract(op, '$.name'), batch FROM pending WHERE id=?`, id).Scan(&h, &name, &batch) != nil {
		return fail("not_found")
	}
	if batch.Valid {
		return fail("batch_member")
	}
	msg, err := approval.Message(h)
	if sig == "" || len(sig) > sshsig.MaxArmored || err != nil {
		return fail("bad_signature")
	}
	ns := approval.Namespace
	if name.String == "ask.batch" {
		ns = approval.BatchNamespace
	}
	s.approverMu.Lock()
	defer s.approverMu.Unlock()
	return s.approveSigned(id, h, ns, msg, sig)
}

// approveSigned is pendingApprove under the approver lock: the key load, Verify and the approval.
func (s *server) approveSigned(id, h, ns string, msg []byte, sig string) reply {
	names, keys, err := s.approverKeys()
	if err != nil {
		return reply{"ok": false, "error": "the approvers table: " + err.Error()}
	}
	i, err := sshsig.Verify(sig, ns, msg, keys)
	switch {
	case errors.Is(err, sshsig.ErrUnknownKey):
		return fail("unknown_signer")
	case err != nil:
		return fail("bad_signature")
	case ns == approval.BatchNamespace:
		return fail("refused") // an ask.batch is approved and run with #358
	}
	return s.approve(id, h, names[i]+":ssh", sigJSON(sig), nil)
}

// approverKeys are the unrevoked approvers' names and keys, read under the approver lock. A row whose key doesn't
// parse refuses every approval: rootd wrote it, so the table is not what rootd keeps.
func (s *server) approverKeys() ([]string, []ssh.PublicKey, error) {
	rows, err := s.db.Query(`SELECT name, ssh_pub FROM approvers WHERE revoked_at IS NULL ORDER BY name`)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	names, keys := []string{}, []ssh.PublicKey{}
	for rows.Next() {
		var name, line string
		if err := rows.Scan(&name, &line); err != nil {
			return nil, nil, err
		}
		k, err := sshsig.ParseKey(line)
		if err != nil {
			return nil, nil, fmt.Errorf("approver %s: %v", name, err)
		}
		names, keys = append(names, name), append(keys, k)
	}
	return names, keys, rows.Err()
}

// executeLater is the runner: it claims and runs an approved row after the approval's reply, holding the drain's
// request lock, so a stop waits for it (§5.2). Once the drain has begun nothing is claimed, and the row stays approved.
func (s *server) executeLater(id string) {
	if !s.reqs.TryRLock() {
		log.Printf("pending %s: approved while rootd stops, so nothing claims it", id)
		return
	}
	go func() {
		defer s.reqs.RUnlock()
		rep := s.execute(id)
		if s.executed != nil {
			s.executed(id, rep)
		}
	}()
}

// sigJSON is a signature as pending.sig and the INTENT keep it (§9 Records).
func sigJSON(armored string) string {
	b, _ := json.Marshal(map[string]string{"kind": "ssh", "armored": armored})
	return string(b)
}

// approverArgs checks approver.add's args: an approver name, and a key line ParseKey takes. The key comes back with
// no comment, as P binds it, with its fingerprint.
func approverArgs(r request) (name, key, fp string, rep reply) {
	o, _ := ops.Lookup("approver.add")
	args, aerr := o.ValidateArgs(r.Args)
	name, _ = args["name"].(string)
	line, _ := args["sshPub"].(string)
	k, err := sshsig.ParseKey(line)
	if aerr != nil || !reApprover.MatchString(name) || err != nil {
		return "", "", "", fail("bad_request")
	}
	return name, sshsig.Line(k), ssh.FingerprintSHA256(k), nil
}

// approverAdd is approver.add{name, sshPub} (§5.3 Admin trust): from an admin peer, a human-started P that an approver
// signs, bound to the name, the key and its fingerprint, whose executor adds the row; from uid 0, the add at once, with
// an ALERT and one ntfy alert, since root can change the box anyway. A name or a key that any row holds, revoked or
// not, is refused.
func (s *server) approverAdd(r request, p peer) reply {
	name, key, fp, rep := approverArgs(r)
	if rep != nil {
		return rep
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name=? OR fingerprint=?`, name, fp).Scan(&n); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	if n > 0 {
		return fail("refused")
	}
	if p.uid != 0 {
		u, err := user.LookupId(strconv.Itoa(int(p.uid)))
		if err != nil {
			return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the P can't name its human", p.uid)}
		}
		o, _ := ops.Lookup("approver.add")
		return s.humanP(o, u.Username, "", map[string]any{"name": name, "sshPub": key}, map[string]any{"name": name, "sshPub": key, "fingerprint": fp}, nil)
	}
	s.approverMu.Lock()
	defer s.approverMu.Unlock()
	if err := s.addApprover(name, key, fp); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	msg := fmt.Sprintf("root added approver %s (%s) on the box, with no approver's signature", name, fp)
	log.Printf("ALERT %s", msg)
	go s.audit(map[string]any{"type": "ALERT", "reason": "approver_break_glass", "name": name, "fingerprint": fp})
	if s.cfg.Alert != nil {
		if err := s.cfg.Alert("agentbox: approver added by root", msg); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
	return reply{"ok": true, "name": name, "fingerprint": fp}
}

// addApprover is an add that rootd runs itself, audited: INTENT, the row, RESULT. The caller holds the approver lock.
func (s *server) addApprover(name, key, fp string) error {
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "approver.add", "origin": "admin",
		"args": map[string]any{"name": name, "sshPub": key}, "ts": time.Now().UnixMilli()}); err != nil {
		return fmt.Errorf("audit: the INTENT was not ACKed, nothing changed: %v", err)
	}
	_, err := s.db.Exec(`INSERT INTO approvers(name, ssh_pub, fingerprint, created_at) VALUES(?,?,?,?)`, name, key, fp, time.Now().UnixMilli())
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	if err != nil {
		res["status"], res["detail"] = "failed", err.Error()
	}
	if aerr := s.audit(res); aerr != nil {
		log.Printf("approver.add %s: %s, but its RESULT was not ACKed: %v", name, res["status"], aerr)
	}
	return err
}

// approverExec is approver.add's executor (#23's table): an approved human-started P adds the approver it binds, in
// rootd, in one statement.
type approverExec struct{}

type approverBound struct {
	Name        string `json:"name"`
	SSHPub      string `json:"sshPub"`
	Fingerprint string `json:"fingerprint"`
}

// Bind: an admin op, which no task sends.
func (approverExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, deny(floor(ops.FloorNever, "never_available", "approver.add"), "floor.admin")
}

func (approverExec) Recheck(*server, string, pendingP, json.RawMessage) reply { return nil }

func (approverExec) Effect(s *server, id string, p pendingP, bound json.RawMessage) effectOut {
	var b approverBound
	err := json.Unmarshal(bound, &b)
	var k ssh.PublicKey
	if err == nil {
		k, err = sshsig.ParseKey(b.SSHPub)
	}
	if err != nil || !reApprover.MatchString(b.Name) || sshsig.Line(k) != b.SSHPub || ssh.FingerprintSHA256(k) != b.Fingerprint {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), err: errors.New("the bound approver is not a name, a key and its fingerprint")}
	}
	s.approverMu.Lock()
	defer s.approverMu.Unlock()
	_, err = s.db.Exec(`INSERT INTO approvers(name, ssh_pub, fingerprint, created_at) VALUES(?,?,?,?)`, b.Name, b.SSHPub, b.Fingerprint, time.Now().UnixMilli())
	return effectOf(p.Name, nil, err)
}

// Reconcile: the add is one statement and no row is deleted, so the row is there or the add never committed.
func (approverExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	var b approverBound
	var n int
	if json.Unmarshal(row.Bound, &b) != nil || s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name=? AND fingerprint=?`, b.Name, b.Fingerprint).Scan(&n) != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the approvers table"}
	}
	if n == 1 {
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	}
	return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, "the approver is not there: the add never committed")
}

// approverRemove is approver.remove{name} (§5.3 Revocation): INTENT, then one BEGIN IMMEDIATE that sets revoked_at,
// revokes the approver's passkeys, expires its open registration window, and denies every approved row signed
// <name>:ssh or <name>:pk:…, STALE:signer_revoked, then RESULT. The last unrevoked SSH key stays: last_approver,
// checked in that transaction. The approver lock keeps any approval by the key from committing after it.
func (s *server) approverRemove(r request) reply {
	o, _ := ops.Lookup("approver.remove")
	args, aerr := o.ValidateArgs(r.Args)
	name, _ := args["name"].(string)
	if aerr != nil || !reApprover.MatchString(name) {
		return fail("bad_request")
	}
	s.approverMu.Lock()
	defer s.approverMu.Unlock()
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "approver.remove", "origin": "admin",
		"args": map[string]any{"name": name}, "ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	denied, ended, word, err := s.revoke(name)
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	switch {
	case err != nil:
		res["status"], res["detail"] = "failed", err.Error()
	case word != "":
		res["status"], res["detail"] = "failed", word
	}
	rerr := s.audit(res)
	switch {
	case err != nil:
		return reply{"ok": false, "error": "nothing changed: " + err.Error()}
	case word != "":
		return fail(word)
	}
	for w := range ended {
		s.passkeyRecord("expired", w, name, nil)
	}
	log.Printf("approver %s removed: %d approved rows it signed denied", name, denied)
	rep := reply{"ok": true, "name": name, "denied": denied}
	if rerr != nil {
		rep["ok"], rep["error"] = false, "the key is revoked, but its audit RESULT was not ACKed: "+rerr.Error()
	}
	return rep
}

// revoke is approver.remove's transaction: not_found with no unrevoked row of name, last_approver for the last
// unrevoked SSH key; else revoked_at, the approver's passkeys revoked and its open window expired (#353), and the
// denial of the approved rows name signed. ended is the windows it expired.
func (s *server) revoke(name string) (denied int, ended map[string]string, word string, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, nil, "", err
	}
	defer tx.Rollback()
	var live, others int
	if err := tx.QueryRow(`SELECT coalesce(sum(name = ?), 0), coalesce(sum(name <> ?), 0) FROM approvers WHERE revoked_at IS NULL`, name, name).
		Scan(&live, &others); err != nil {
		return 0, nil, "", err
	}
	switch {
	case live == 0:
		return 0, nil, "not_found", nil
	case others == 0:
		return 0, nil, "last_approver", nil
	}
	now := time.Now().UnixMilli()
	if _, err := tx.Exec(`UPDATE approvers SET revoked_at=? WHERE name=? AND revoked_at IS NULL`, now, name); err != nil {
		return 0, nil, "", err
	}
	if _, err := tx.Exec(`UPDATE passkeys SET revoked_at=? WHERE approver=? AND revoked_at IS NULL`, now, name); err != nil {
		return 0, nil, "", err
	}
	if ended, err = endWindows(tx, `approver=? AND state='open'`, name); err != nil {
		return 0, nil, "", err
	}
	if denied, err = denySigned(tx, name+":ssh", name+":pk:"); err != nil {
		return 0, nil, "", err
	}
	return denied, ended, "", tx.Commit()
}

// denySigned denies, in tx, every approved row whose signer is signer, or starts with prefix ("" matches none):
// STALE:signer_revoked (§5.3 Revocation). approver.remove names the key and the approver's passkeys; passkey.revoke
// (#353) one passkey. It returns how many rows it denied.
func denySigned(tx *sql.Tx, signer, prefix string) (int, error) {
	where, args := `state='approved' AND signer=:signer`, []any{sql.Named("signer", signer)}
	if prefix != "" {
		where, args = `state='approved' AND (signer=:signer OR substr(signer, 1, :n)=:prefix)`, append(args, sql.Named("n", len(prefix)), sql.Named("prefix", prefix))
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pending WHERE `+where, args...).Scan(&n); err != nil {
		return 0, err
	}
	return n, settle(tx, final{state: "denied", reason: "STALE:signer_revoked"}, where, args...)
}

// approverList is approver.list, read only.
func (s *server) approverList() reply {
	rows, err := s.db.Query(`SELECT name, ssh_pub, fingerprint, phone_allowed, created_at, revoked_at FROM approvers ORDER BY created_at, name`)
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	defer rows.Close()
	type approver struct {
		Name         string `json:"name"`
		SSHPub       string `json:"sshPub"`
		Fingerprint  string `json:"fingerprint"`
		PhoneAllowed bool   `json:"phoneAllowed"`
		CreatedAt    int64  `json:"createdAt"`
		RevokedAt    *int64 `json:"revokedAt,omitempty"`
	}
	out := []approver{}
	for rows.Next() {
		var a approver
		var revoked sql.NullInt64
		if err := rows.Scan(&a.Name, &a.SSHPub, &a.Fingerprint, &a.PhoneAllowed, &a.CreatedAt, &revoked); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		if revoked.Valid {
			a.RevokedAt = &revoked.Int64
		}
		out = append(out, a)
	}
	return reply{"ok": true, "approvers": out}
}

// denyUnsigned runs before rootd listens (#24): an approved row whose signer is no <name>:ssh or <name>:pk:…, an
// admin's approval from before signed approvals, is denied STALE:signer_revoked, so none runs unsigned.
func (s *server) denyUnsigned() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id, coalesce(signer, '') FROM pending WHERE state='approved'`)
	if err != nil {
		return err
	}
	var stale []string
	for rows.Next() {
		var id, signer string
		if err := rows.Scan(&id, &signer); err != nil {
			rows.Close()
			return err
		}
		if !reSigner.MatchString(signer) {
			stale = append(stale, id)
		}
	}
	rows.Close()
	for _, id := range stale {
		if err := settle(tx, final{state: "denied", reason: "STALE:signer_revoked"}, `id=:id AND state='approved'`, sql.Named("id", id)); err != nil {
			return err
		}
		log.Printf("pending %s: approved unsigned, before signed approvals: denied STALE:signer_revoked", id)
	}
	return tx.Commit()
}

// importApprover is approver #1's import (§5.4): while approvers has no row, the seed's file, root's, writable by no
// one else and one line of <type> <base64> <admin>, becomes an audited add named for its comment. It reports whether
// the table has a row now, and why not.
func (s *server) importApprover() (bool, error) {
	s.approverMu.Lock()
	defer s.approverMu.Unlock()
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM approvers`).Scan(&n); err != nil || n > 0 {
		return n > 0, err
	}
	path := s.cfg.approverFile()
	name, key, fp, err := readApproverFile(path)
	if err == nil {
		err = s.addApprover(name, key, fp)
	}
	if err != nil {
		return false, err
	}
	log.Printf("approver #1 %s (%s) imported from %s", name, fp, path)
	return true, nil
}

// readApproverFile reads approver #1's line: a regular file of root's that no group or other may write, holding one line.
func readApproverFile(path string) (name, key, fp string, err error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", "", "", err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return "", "", "", err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || int(st.Uid) != approverUID || fi.Mode().Perm()&0o022 != 0 {
		return "", "", "", fmt.Errorf("%s is not a regular file of uid %d that no group or other may write", path, approverUID)
	}
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	if err != nil {
		return "", "", "", err
	}
	line, ok := strings.CutSuffix(string(b), "\n")
	if !ok || strings.Contains(line, "\n") {
		return "", "", "", fmt.Errorf("%s is not one line", path)
	}
	k, err := sshsig.ParseKey(line)
	if err != nil {
		return "", "", "", fmt.Errorf("%s: %v", path, err)
	}
	f3 := strings.SplitN(line, " ", 3)
	if len(f3) < 3 || !reApprover.MatchString(f3[2]) {
		return "", "", "", fmt.Errorf("%s: its comment is not an approver name, the admin's", path)
	}
	return f3[2], sshsig.Line(k), ssh.FingerprintSHA256(k), nil
}

// importLoop retries the import every importRetry while approvers has no row, from READY=1 on. At the first retry
// that still finds none, one ALERT for the import and one ALERT and ntfy alert for the box with no approver: at first
// boot rootd starts before auditd, so the import at start alone may fail.
func (s *server) importLoop(ctx context.Context, have bool) {
	for alerted := false; !have; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(importRetry):
		}
		var err error
		if have, err = s.importApprover(); have || alerted {
			continue
		}
		alerted = true
		log.Printf("ALERT approver #1 import from %s: %v; rootd tries again every %v", s.cfg.approverFile(), err, importRetry)
		go s.audit(map[string]any{"type": "ALERT", "reason": "approver_import", "detail": trunc(err.Error(), 1024)})
		const msg = "No approver key is registered, so no ask can be approved. On the box: sudo agentbox approver add --name NAME --pub \"$(cat key.pub)\""
		log.Printf("ALERT %s", msg)
		go s.audit(map[string]any{"type": "ALERT", "reason": "no_approver"})
		if s.cfg.Alert != nil {
			if err := s.cfg.Alert("agentbox: no approver", msg); err != nil {
				log.Printf("alert not queued: %v", err)
			}
		}
	}
}
