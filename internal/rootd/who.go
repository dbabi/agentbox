package rootd

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"strings"

	"agentbox/internal/git"
	"agentbox/internal/ids"
)

// Who made a change (#143): GitHub records every write under the token's account, but the box keeps a row for each
// remote write, with its agent, task, bound commit and signer, and every gh.* body carries its pending id.
// rootd-admin.sock's audit.who reads those rows. It is read only, not audited and not a registry op.

// whoMax is the most rows one audit.who answer holds; more says there are newer ones.
const whoMax = 100

// WhoReply is audit.who's answer: the ops, one per pending row, oldest first, whether there are more, each
// disagreement between a row that ran and auditd's record of its op, and whether auditd failed to answer, so some row
// that ran went unchecked.
type WhoReply struct {
	OK               bool          `json:"ok"`
	Ops              []WhoRow      `json:"ops"`
	More             bool          `json:"more"`
	Mismatches       []WhoMismatch `json:"mismatches"`
	AuditUnavailable bool          `json:"auditUnavailable"`
}

// WhoRow is one pending row as audit.who shows it: the row, who asked and from where, what it bound, what its effect
// made, and who signed it. It holds no free text: no args, no text P hashes and no fine reason.
type WhoRow struct {
	ID         string `json:"id"`
	Op         string `json:"op"`
	Kind       string `json:"kind"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"` // state and reason as pending.get shows them (effState)
	Next       string `json:"next,omitempty"`
	Batch      string `json:"batch,omitempty"`
	BatchIdx   *int64 `json:"batchIdx,omitempty"`
	CreatedAt  int64  `json:"createdAt"`
	ExpiresAt  int64  `json:"expiresAt"`
	ApprovedAt int64  `json:"approvedAt,omitempty"`
	Agent      string `json:"agent"`
	// a task's op: the task, and its chain, origin and trace from its registry row; a human-started P: its human
	Task   string   `json:"task,omitempty"`
	Chain  []string `json:"chain,omitempty"`
	Origin string   `json:"origin,omitempty"`
	Trace  string   `json:"trace,omitempty"`
	Human  string   `json:"human,omitempty"`
	// the bound inputs: the remote (a push policy's remoteId), its URL, the local repo, the ref, the commits and the number
	Remote    string     `json:"remote,omitempty"`
	RemoteURL string     `json:"remoteUrl,omitempty"`
	Project   string     `json:"project,omitempty"`
	Ref       string     `json:"ref,omitempty"`
	OID       string     `json:"oid,omitempty"`
	SrcOID    string     `json:"srcOid,omitempty"`
	DstOID    string     `json:"dstOid,omitempty"`
	Number    int64      `json:"number,omitempty"`
	Result    *WhoResult `json:"result,omitempty"`
	// the signer and what identifies it: an approver key's fingerprint for <name>:ssh, a passkey's credential hash for
	// <name>:pk:<hash>, or no signature for <name>:admin, an admin's approval from before signed approvals
	Signer      string `json:"signer,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	CredIDHash  string `json:"credIdHash,omitempty"`
	NoSignature bool   `json:"noSignature,omitempty"`
	// a run push's standing push policy, by the policy id its row records (#303), or a nightly os.update's update policy (#744)
	Policy *WhoPolicy `json:"policy,omitempty"`
	Audit  string     `json:"audit,omitempty"` // a row that ran: the RESULT status auditd holds
}

// WhoResult is what a row's effect made, as its outputs have it: the commit, the head commit, the number and the URL.
type WhoResult struct {
	OID     string `json:"oid,omitempty"`
	HeadOID string `json:"headOid,omitempty"`
	Number  int64  `json:"number,omitempty"`
	URL     string `json:"url,omitempty"`
}

// WhoPolicy is the standing push policy a run push ran under: the pnd_ id of the P that set it, and whether a policy row
// still holds that id, with its set time. off, a remote.set to another repo and agent.remove delete the row, and a new
// policy replaces it; the run row keeps the id. A nightly os.update's is the update policy, in force as updatePolicy reads it.
type WhoPolicy struct {
	ID      string `json:"id"`
	InForce bool   `json:"inForce"`
	SetAt   int64  `json:"setAt,omitempty"`
}

// WhoMismatch is one way a row that ran disagrees with op.get: what (intent, name, status, origin or signer), as
// rootd.db and as auditd have it.
type WhoMismatch struct {
	ID    string `json:"id"`
	What  string `json:"what"`
	Rootd string `json:"rootd"`
	Audit string `json:"audit"`
}

// whoCols are a WhoRow's columns: the pending row, its task's registry row, its ssh signer's approvers row and the set
// time of the policy row that holds its policy id.
const whoCols = `p.id, coalesce(json_extract(p.op, '$.name'), ''), p.kind, p.state, coalesce(p.reason, ''), coalesce(p.next, ''),
	coalesce(p.batch, ''), p.batch_idx, p.created_at, p.expires_at, coalesce(p.approved_at, 0), p.agent, p.task, coalesce(p.human, ''),
	coalesce(p.signer, ''), coalesce(p.policy_id, ''), p.bound, coalesce(p.result, '{}'), coalesce(t.chain, '[]'), coalesce(t.origin, ''),
	coalesce(t.trace, ''), coalesce(a.fingerprint, ''), (SELECT set_at FROM push_policies WHERE policy_id = p.policy_id)`

// auditWho is audit.who{id} or {oid}, exactly one (#143). By a pending id: that row, each row whose gh.* marker is
// that id (a re-offer of the write), and a batch's members. By a full commit id: each row whose bound oid or srcOid, or
// result oid, is that commit. At most whoMax rows, oldest first, with more. Each row that ran (executed, failed or
// indeterminate) is checked against auditd's op.get; auditd down sets auditUnavailable.
func (s *server) auditWho(r request) reply {
	var where, key string
	switch {
	case r.OID == "" && ids.Is(ids.Pending, r.ID):
		where, key = `p.id = :k OR json_extract(p.bound, '$.marker') = :k OR p.batch = :k`, r.ID
	case r.ID == "" && git.ValidOID(r.OID):
		where, key = `json_extract(p.bound, '$.oid') = :k OR json_extract(p.bound, '$.srcOid') = :k OR json_extract(p.result, '$.oid') = :k`, r.OID
	default:
		return fail("bad_request")
	}
	rows, err := s.db.Query(`SELECT `+whoCols+` FROM pending p LEFT JOIN task_registry t ON t.task = p.task
		LEFT JOIN approvers a ON p.signer = a.name || ':ssh' WHERE `+where+` ORDER BY p.created_at, p.id LIMIT :n`,
		sql.Named("k", key), sql.Named("n", whoMax+1))
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	ws, err := scanWho(rows, s.clock().UnixMilli())
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	more := len(ws) > whoMax
	ws = ws[:min(len(ws), whoMax)]
	mismatches, unavailable := []WhoMismatch{}, false
	for i := range ws {
		if w := &ws[i]; w.Op == "os.update" && w.Policy != nil { // a nightly's: the update policy is a file, not a push_policies row
			if u, err := s.updatePolicy(); err == nil && u.Pending == w.Policy.ID {
				w.Policy.InForce, w.Policy.SetAt = true, u.SetAt
			}
		}
		if w := &ws[i]; !unavailable && (w.State == "executed" || w.State == "failed" || w.State == "indeterminate") {
			m, err := s.whoAudit(w)
			if err != nil {
				log.Printf("audit.who %s: %v: auditd's record is not checked", w.ID, err)
				unavailable = true
			}
			mismatches = append(mismatches, m...)
		}
	}
	return reply{"ok": true, "ops": ws, "more": more, "mismatches": mismatches, "auditUnavailable": unavailable}
}

// scanWho reads whoCols rows into WhoRows. rootd.db has one connection, so it reads them all before any other query.
func scanWho(rows *sql.Rows, now int64) ([]WhoRow, error) {
	defer rows.Close()
	ws := []WhoRow{}
	for rows.Next() {
		var w WhoRow
		var state, reason, policy, bound, result, chain string
		var idx, setAt sql.NullInt64
		if err := rows.Scan(&w.ID, &w.Op, &w.Kind, &state, &reason, &w.Next, &w.Batch, &idx, &w.CreatedAt, &w.ExpiresAt, &w.ApprovedAt, &w.Agent,
			&w.Task, &w.Human, &w.Signer, &policy, &bound, &result, &chain, &w.Origin, &w.Trace, &w.Fingerprint, &setAt); err != nil {
			return nil, err
		}
		w.State, w.Reason = effState(state, reason, w.ExpiresAt, w.ApprovedAt, now)
		if idx.Valid {
			w.BatchIdx = &idx.Int64
		}
		// rootd's own JSON, where a key of another kind stays empty; a struct of its own, since a bound input can
		// share a name with a WhoRow field (approver.add's fingerprint is the new key's, not the signer's)
		var b struct {
			Remote    string `json:"remote"`
			RemoteID  string `json:"remoteId"` // push.policy.set's
			RemoteURL string `json:"remoteUrl"`
			Project   string `json:"project"`
			Ref       string `json:"ref"`
			OID       string `json:"oid"`
			SrcOID    string `json:"srcOid"`
			DstOID    string `json:"dstOid"`
			Number    int64  `json:"number"`
		}
		json.Unmarshal([]byte(bound), &b)
		w.Remote, w.RemoteURL, w.Project, w.Ref, w.OID, w.SrcOID, w.DstOID, w.Number = cmp.Or(b.Remote, b.RemoteID), b.RemoteURL, b.Project, b.Ref,
			b.OID, b.SrcOID, b.DstOID, b.Number
		var res WhoResult
		json.Unmarshal([]byte(result), &res)
		if res != (WhoResult{}) {
			w.Result = &res
		}
		json.Unmarshal([]byte(chain), &w.Chain)
		_, by, _ := strings.Cut(w.Signer, ":") // the approvers join gave the fingerprint of <name>:ssh alone
		if h, ok := strings.CutPrefix(by, "pk:"); ok {
			w.CredIDHash = h
		}
		w.NoSignature = by == "admin"
		if policy != "" {
			w.Policy = &WhoPolicy{ID: policy, InForce: setAt.Valid, SetAt: setAt.Int64}
		}
		ws = append(ws, w)
	}
	return ws, rows.Err()
}

// whoAudit checks row w, one that ran, against auditd's record of its op (op.get): the INTENT, the op's name, the
// INTENT's origin (gate for a task's op, admin for a human-started P) and signer, and the RESULT's status. An op a
// human settled with op resolve keeps its indeterminate RESULT, since op resolve is an op of its own, so that agrees
// with an executed or failed ask; a run row is never indeterminate. It sets w.Audit to the RESULT's status. An error
// is auditd that didn't answer.
func (s *server) whoAudit(w *WhoRow) ([]WhoMismatch, error) {
	rep, err := s.query(map[string]any{"type": "op.get", "opId": w.ID})
	if err == nil && rep["ok"] != true {
		err = fmt.Errorf("op.get: %v", rep["code"])
	}
	if err != nil {
		return nil, err
	}
	o, _ := rep["op"].(map[string]any)
	if o == nil {
		return []WhoMismatch{{ID: w.ID, What: "intent", Rootd: w.State}}, nil
	}
	origin := "admin"
	if w.Task != "" {
		origin = "gate"
	}
	w.Audit = str(o, "status")
	resolved := w.Audit == "indeterminate" && w.Kind != "run" && (w.State == "executed" || w.State == "failed")
	var out []WhoMismatch
	for _, c := range []struct {
		what, rootd, audit string
		ok                 bool
	}{
		{"name", w.Op, str(o, "name"), w.Op == str(o, "name")},
		{"status", w.State, w.Audit, w.State == w.Audit || resolved},
		{"origin", origin, str(o, "origin"), origin == str(o, "origin")},
		{"signer", w.Signer, str(o, "signer"), w.Signer == str(o, "signer")},
	} {
		if !c.ok {
			out = append(out, WhoMismatch{ID: w.ID, What: c.what, Rootd: c.rootd, Audit: c.audit})
		}
	}
	return out, nil
}
