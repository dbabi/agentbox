package rootd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
)

// The update policy (ARCHITECTURE.md §3.3 Updates, #744): a human-signed rule that lets the nightly os.update run with no
// signature of its own, while its whole closure is inside the delta rules this release compiles in (osfloor.InDelta).
// update.policy.set delta is a human-started P an approver signs, and its executor writes control/update-policy, whose
// digest every P binds. off is unsigned and audited, and deletes the file. The policy ends with its signer, with its
// release, whose rules it names, and with the next os.rollback that commits: a nightly must not undo a signed rollback.

// updatePolicySchema is rootd.db's ended_update_policies: each policy that a rollback ended, by the P that set it.
const updatePolicySchema = `
CREATE TABLE IF NOT EXISTS ended_update_policies(pending TEXT PRIMARY KEY) STRICT;
`

// updateReboot is the box's local time from which a nightly may reboot it, the one value a policy can bind.
const updateReboot = "04:00"

// updatePolicy is control/update-policy, in JCS. Only delta is ever in the file.
type updatePolicy struct {
	V       int    `json:"v"`
	Policy  string `json:"policy"`
	Reboot  string `json:"reboot"`
	Rules   string `json:"rules"`   // the release whose delta rules the approver signed
	Signer  string `json:"signer"`  // <approver>:ssh: the op is CLI only
	SetAt   int64  `json:"setAt"`   // ms
	Pending string `json:"pending"` // the P that set it
}

func (u updatePolicy) canonical() ([]byte, error) {
	b, err := json.Marshal(u)
	if err != nil {
		return nil, err
	}
	return jcs.Canonical(b)
}

// parseUpdatePolicy reads the file's bytes: only what the executor writes counts, byte for byte.
func parseUpdatePolicy(b []byte) (updatePolicy, error) {
	var u updatePolicy
	if err := json.Unmarshal(b, &u); err != nil {
		return updatePolicy{}, errors.New("the file is not an update policy")
	}
	if c, err := u.canonical(); err != nil || !bytes.Equal(b, c) {
		return updatePolicy{}, errors.New("the file is not a canonical update policy")
	}
	name, ssh := strings.CutSuffix(u.Signer, ":ssh")
	if u.V != 1 || u.Policy != "delta" || u.Reboot != updateReboot || !ssh || !reApprover.MatchString(name) || u.SetAt < 1 || !ids.Is(ids.Pending, u.Pending) {
		return updatePolicy{}, errors.New("the file is not an update policy of this release")
	}
	return u, nil
}

// errNoUpdatePolicy: no approver signed one, or a human turned it off. errRolledBack: an os.rollback committed since, so
// the nightly holds what it would install until an approver signs delta again.
var (
	errNoUpdatePolicy = errors.New("no approver has signed it")
	errRolledBack     = errors.New("an OS rollback committed after an approver signed it")
)

// updatePolicy reads the update policy in force, delta. An error is why the policy reads off.
func (s *server) updatePolicy() (updatePolicy, error) {
	b, err := os.ReadFile(s.cfg.updatePolicyPath())
	if errors.Is(err, fs.ErrNotExist) {
		return updatePolicy{}, errNoUpdatePolicy
	}
	if err != nil {
		return updatePolicy{}, err
	}
	u, err := parseUpdatePolicy(b)
	if err != nil {
		return updatePolicy{}, err
	}
	if u.Rules != s.cfg.Version {
		return u, fmt.Errorf("an approver signed the rules of release %s, and this is %s", u.Rules, s.cfg.Version)
	}
	live, err := signerLive(s.db, u.Signer, "")
	if err != nil {
		return u, err
	}
	if !live {
		return u, errors.New(u.Signer + ", which signed it, is no longer an approver")
	}
	var ended int
	if err := s.db.QueryRow(`SELECT count(*) FROM ended_update_policies WHERE pending=?`, u.Pending).Scan(&ended); err != nil {
		return u, err
	}
	if ended > 0 {
		return u, errRolledBack
	}
	return u, nil
}

// endUpdatePolicy ends the policy in the file, as an os.rollback that has committed settles. The mark names the policy by
// its P: a time would let a clock that was set back since hide the rollback.
func (s *server) endUpdatePolicy() error {
	b, err := os.ReadFile(s.cfg.updatePolicyPath())
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	u, err := parseUpdatePolicy(b)
	if err != nil {
		return nil // it reads off already
	}
	if _, err := s.db.Exec(`INSERT OR IGNORE INTO ended_update_policies(pending) VALUES(?)`, u.Pending); err != nil {
		return err
	}
	log.Printf("update.policy.set: %s, of %s, ends with this rollback", u.Policy, u.Pending)
	return nil
}

// updatePolicySet is update.policy.set{policy} on rootd-admin.sock (§5.3): delta is a human-started P that an approver
// signs, bound to the reboot time and to this release's rules, and off is unsigned and takes effect at once.
func (s *server) updatePolicySet(r request, p peer) reply {
	o, _ := ops.Lookup("update.policy.set")
	args, aerr := o.ValidateArgs(r.Args)
	if pol := str(args, "policy"); aerr != nil || pol != "delta" && pol != "off" {
		return fail("bad_request")
	}
	if str(args, "policy") == "off" {
		return s.updatePolicyOff(o, args)
	}
	u, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the P can't name its human", p.uid)}
	}
	return s.humanP(o, u.Username, "", args, map[string]any{"policy": "delta", "reboot": updateReboot, "rules": s.cfg.Version}, nil)
}

// updatePolicyOff is update.policy.set off: INTENT, the delete, RESULT. With no ACK, nothing changes.
func (s *server) updatePolicyOff(o ops.Op, args map[string]any) reply {
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": o.Name, "origin": "admin", "args": ops.Classify(o.Args, args),
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	path := s.cfg.updatePolicyPath()
	err := os.Remove(path)
	changed := err == nil
	if changed || errors.Is(err, fs.ErrNotExist) {
		err = gens.SyncDir(filepath.Dir(path)) // a power cut must not bring the policy back
	}
	rec := map[string]any{"type": "RESULT", "opId": op, "status": "executed", "changed": changed}
	if err != nil {
		rec = map[string]any{"type": "RESULT", "opId": op, "status": "failed", "detail": trunc(err.Error(), 1024)}
	}
	rerr := s.audit(rec)
	if err != nil {
		return reply{"ok": false, "error": "update.policy.set: the policy may still be on: " + err.Error()}
	}
	log.Printf("update.policy.set off (a policy was there: %v, %s)", changed, op)
	rep := reply{"ok": true, "policy": "off", "changed": changed}
	if rerr != nil {
		rep["ok"], rep["error"] = false, "the policy is off, but its audit RESULT was not ACKed: "+rerr.Error()
	}
	return rep
}

// updatePolicyExec is update.policy.set's executor (#23's table): an approved delta writes control/update-policy.
type updatePolicyExec struct{}

// Bind: an admin op, which no task sends.
func (updatePolicyExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, denyOp("update.policy.set", floor(ops.FloorNever, "never_available", "update.policy.set"), "floor.admin")
}

// Recheck: execute has checked the release, which is the bound rules' (humanRow), and that the policy file is still the one
// P binds.
func (updatePolicyExec) Recheck(s *server, id string, p pendingP, bound json.RawMessage) reply {
	var b struct{ Policy, Reboot, Rules string }
	if json.Unmarshal(bound, &b) != nil || b.Policy != "delta" || b.Reboot != updateReboot || b.Rules != s.cfg.Version {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the stored bound inputs are no delta of this release")
	}
	return nil
}

func (updatePolicyExec) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	u := updatePolicy{V: 1, Policy: "delta", Reboot: updateReboot, Rules: s.cfg.Version, SetAt: s.clock().UnixMilli(), Pending: id}
	err := s.db.QueryRow(`SELECT coalesce(signer, '') FROM pending WHERE id=?`, id).Scan(&u.Signer)
	var b []byte
	if err == nil {
		b, err = u.canonical()
	}
	if err == nil {
		_, err = parseUpdatePolicy(b) // nothing is written that would read off
	}
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	if err := gens.WriteAtomic(s.cfg.updatePolicyPath(), b, 0o600); err != nil {
		return effectOut{unknown: true, err: err} // the rename may have happened: Reconcile looks
	}
	return effectOut{}
}

// Reconcile reads the file: the write is one rename, so a file with this P's id is there, or the write never happened (or
// an off or a newer delta has replaced it since).
func (updatePolicyExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	b, err := os.ReadFile(s.cfg.updatePolicyPath())
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": err.Error()}
	}
	if u, err := parseUpdatePolicy(b); err == nil && u.Pending == row.ID {
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	}
	return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil,
		"the policy file does not name it: its write never happened, or an off or a newer delta has replaced it")
}
