package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os/user"
	"strconv"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// The standing push policy (ARCHITECTURE.md §5.3): a human-signed rule that lets a clean task's repo.push to its own
// private remote run with no ask. push.policy.set allow is a human-started P an approver signs, and its executor
// writes the policy row; off, a remote.set to another repo and agent.remove delete it. A policy never covers a tainted
// task, a remote that isn't private, or an OID that reaches a commit a tainted push brought in.

// pushPolicySchema is rootd.db's push_policies: at most one per remotes row. signer is the approver whose signature
// approved the P that set it, and policy_id that P's pnd_ id, so each push it lets run names both (#143).
const pushPolicySchema = `
CREATE TABLE IF NOT EXISTS push_policies(remote TEXT PRIMARY KEY, remote_url TEXT NOT NULL, gh_node_id TEXT NOT NULL, signer TEXT NOT NULL,
                     policy_id TEXT NOT NULL, set_at INTEGER NOT NULL) STRICT;
`

// pushCovered is floorOutcome's push when a standing policy covers a clean task's repo.push (pushView).
const pushCovered = "covered"

// runner is who a run row names (§5.3): for a repo.push that a standing push policy lets run, and for a nightly os.update
// (#744), the policy's signer and the pnd_ id of the P that set it; for any other run row, no one.
type runner struct{ signer, policyID string }

// covers reads in q whether the standing push policy of the remote bound in b covers a push by owner (§5.3): the policy
// row exists, its URL and node id are the remotes row's and the bound ones, the row is private, and its signer is
// live. why is "" when it covers, else the fine reason the push asks: remote_not_private or no_push_policy. pol is the
// policy row whenever there is one, covering or not.
func covers(q rowQuerier, owner string, b map[string]any) (pol runner, why string, err error) {
	var vis string
	var url, node sql.NullString
	err = q.QueryRow(`SELECT r.visibility, p.remote_url, p.gh_node_id, coalesce(p.signer, ''), coalesce(p.policy_id, '') FROM remotes r
		LEFT JOIN push_policies p ON p.remote = r.id WHERE r.id=? AND r.owner=? AND r.remote_url=? AND r.gh_node_id=?`,
		str(b, "remote"), owner, str(b, "remoteUrl"), str(b, "ghNodeId")).Scan(&vis, &url, &node, &pol.signer, &pol.policyID)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return runner{}, "no_push_policy", nil // the remotes row isn't the bound one now
	case err != nil:
		return runner{}, "", err
	case vis != "private" || str(b, "visibility") != "private":
		return pol, "remote_not_private", nil
	case !url.Valid || url.String != str(b, "remoteUrl") || node.String != str(b, "ghNodeId"):
		return pol, "no_push_policy", nil
	}
	live, err := signerLive(q, pol.signer, "") // push.policy.set is CLI only, so no passkey signs a policy (#25)
	if err != nil || !live {
		return pol, "no_push_policy", err
	}
	return pol, "", nil
}

// pushView is the floor's read of the standing push policy for o, floorOutcome's push (§5.3): for a clean task's
// repo.push, remote_not_private unless its remotes row is private, no_push_policy unless a policy covers it, and
// tainted_commits when its OID reaches a commit that a tainted push brought in and main doesn't reach (repo.check
// reach, where any error counts as one); covered otherwise. Any other op, a tainted task and a quote get "": a quote
// reads no policy, so it never gives Run (§5.2 Quotes).
func (s *server) pushView(c *bindCtx, o ops.Op, b binding, tainted bool) string {
	if o.Sig != ops.SigPolicy || tainted && !fault.On("push-tainted") || c.quote {
		return ""
	}
	if _, why, err := covers(s.db, c.row.agent, b.bound); err != nil || why != "" {
		if err != nil {
			log.Printf("%s task %s: the push policy: %v", o.Name, c.row.task, err)
			return "no_push_policy"
		}
		return why
	}
	rep, err := s.gitOK(map[string]any{"call": "repo.check", "agent": c.row.agent, "project": str(b.bound, "project"), "oid": str(b.bound, "oid"),
		"reach": true}, time.Minute)
	if err != nil || rep["reachesTainted"] != false {
		if err != nil {
			log.Printf("%s task %s: repo.check reach: %v", o.Name, c.row.task, err)
		}
		return "tainted_commits"
	}
	return pushCovered
}

// pushRead is GitHub's answer for a repo.push the floor lets run under a standing policy, before its run row (§5.3):
// an error is REMOTE_REJECTED, another node id STALE{remote_changed}, and a visibility other than private asks, bound
// to GitHub's (remote_not_private), so the human sees where the push goes.
func (s *server) pushRead(o ops.Op, b binding) (binding, string, reply) {
	rep, err := s.gitOK(map[string]any{"call": "remote.lookup", "url": str(b.bound, "remoteUrl")}, 2*time.Minute)
	switch vis := str(rep, "visibility"); {
	case err != nil:
		log.Printf("%s: GitHub: %v", o.Name, err)
		return b, "", deny(ops.Deny(ops.RemoteRejected, whatOf(rep, "unreachable"), ops.Slots{Op: o.Name, By: "floor"}), "floor.push_github")
	case rep["nodeId"] != b.bound["ghNodeId"]:
		return b, "", deny(ops.Deny(ops.Stale, "remote_changed", ops.Slots{Op: o.Name, By: "floor"}), "floor.push_github")
	case vis == "internal" || vis == "public":
		nb := binding{args: b.args, bound: maps.Clone(b.bound)}
		nb.bound["visibility"] = vis
		return nb, "remote_not_private", nil
	case vis != "private":
		return b, "", deny(ops.Deny(ops.RemoteRejected, "other", ops.Slots{Op: o.Name, By: "floor"}), "floor.push_github")
	}
	return b, "", nil
}

// pushPolicySet is push.policy.set{remote, policy} on rootd-admin.sock (§5.3). allow is a human-started P that an
// approver signs, from uid 0 too, made only while the remotes row's agent is active, the row says private, and GitHub
// answers its node id and private. off is unsigned and audited, and deletes the policy row.
func (s *server) pushPolicySet(r request, p peer) reply {
	o, _ := ops.Lookup("push.policy.set")
	args, aerr := o.ValidateArgs(r.Args)
	id, pol := str(args, "remote"), str(args, "policy")
	if aerr != nil || !reRemoteID.MatchString(id) || pol != "allow" && pol != "off" {
		return fail("bad_request")
	}
	if pol == "off" {
		return s.pushPolicyOff(o, args)
	}
	if rep := s.fenceDeny(r.Op); rep != nil { // its GitHub read runs in agentbox-git, which the fence freezes
		return rep
	}
	var rem remoteRow
	err := s.db.QueryRow(`SELECT id, project, owner, remote_url, gh_node_id, visibility FROM remotes WHERE id=?`, id).
		Scan(&rem.ID, &rem.Project, &rem.Owner, &rem.URL, &rem.NodeID, &rem.Visibility)
	if errors.Is(err, sql.ErrNoRows) {
		return fail("not_found")
	}
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	refuse := func(reason, why string) reply {
		return reply{"ok": false, "reason": reason, "error": "push.policy.set: " + why}
	}
	if a, err := accounts.Lookup(s.db, rem.Owner); err != nil || !a.Active {
		return refuse("agent_inactive", "remote "+id+" belongs to "+rem.Owner+", which is not an active agent")
	}
	if rem.Visibility != "private" {
		return refuse("not_private", "remote "+id+" is "+rem.Visibility+": a standing push policy covers only a private remote")
	}
	gh, err := s.gitOK(map[string]any{"call": "remote.lookup", "url": rem.URL}, 2*time.Minute)
	switch {
	case err != nil:
		return refuse("remote_rejected", lookupWho(gh, rem.URL)+": "+err.Error())
	case gh["nodeId"] != rem.NodeID || gh["visibility"] != "private":
		return refuse("remote_changed", fmt.Sprintf("GitHub has %v, %v for %s, and remote %s has %s, private: run remote set again", gh["nodeId"],
			gh["visibility"], rem.URL, id, rem.NodeID))
	}
	u, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the P can't name its human", p.uid)}
	}
	return s.humanP(o, u.Username, rem.Owner, map[string]any{"remote": id, "policy": "allow"}, map[string]any{"remoteId": id, "owner": rem.Owner,
		"remoteUrl": rem.URL, "ghNodeId": rem.NodeID, "visibility": rem.Visibility, "policy": "allow"}, nil)
}

// pushPolicyOff is push.policy.set off (§5.3 Admin ops without an approver signature): INTENT, the delete, RESULT. With
// no ACK, nothing changes. A remote with no policy is off already, and stays so.
func (s *server) pushPolicyOff(o ops.Op, args map[string]any) reply {
	id := str(args, "remote")
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": o.Name, "origin": "admin", "args": ops.Classify(o.Args, args),
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	res, err := s.db.Exec(`DELETE FROM push_policies WHERE remote=?`, id)
	var n int64
	if err == nil {
		n, _ = res.RowsAffected()
	}
	rec := map[string]any{"type": "RESULT", "opId": op, "status": "executed", "changed": n > 0}
	if err != nil {
		rec = map[string]any{"type": "RESULT", "opId": op, "status": "failed", "detail": trunc(err.Error(), 1024)}
	}
	rerr := s.audit(rec)
	if err != nil {
		return reply{"ok": false, "error": "push.policy.set: nothing changed: " + err.Error()}
	}
	log.Printf("push.policy.set %s off (%d policy rows deleted, %s)", id, n, op)
	rep := reply{"ok": true, "remote": id, "policy": "off", "changed": n > 0}
	if rerr != nil {
		rep["ok"], rep["error"] = false, "the policy is off, but its audit RESULT was not ACKed: "+rerr.Error()
	}
	return rep
}

// pushPolicyExec is push.policy.set's executor (#23's table): an approved allow writes the policy row, in rootd.
type pushPolicyExec struct{}

// policyBound is push.policy.set's bound inputs.
type policyBound struct {
	RemoteID   string `json:"remoteId"`
	Owner      string `json:"owner"`
	RemoteURL  string `json:"remoteUrl"`
	GhNodeID   string `json:"ghNodeId"`
	Visibility string `json:"visibility"`
	Policy     string `json:"policy"`
}

// Bind: an admin op, which no task sends.
func (pushPolicyExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, denyOp("push.policy.set", floor(ops.FloorNever, "never_available", "push.policy.set"), "floor.admin")
}

// policyRow is the remotes row an allow binds, as it must still be: its owner's, at the bound URL and node id, private.
const policyRow = `r.id = :remote AND r.owner = :owner AND r.remote_url = :url AND r.gh_node_id = :node AND r.visibility = 'private'`

func (b policyBound) args() []any {
	return []any{sql.Named("remote", b.RemoteID), sql.Named("owner", b.Owner), sql.Named("url", b.RemoteURL), sql.Named("node", b.GhNodeID)}
}

// Recheck: the remotes row and GitHub still name the bound repo, private (§5.3 Remote re-check), else
// STALE{remote_changed}; GitHub's error is REMOTE_REJECTED.
func (pushPolicyExec) Recheck(s *server, id string, p pendingP, bound json.RawMessage) reply {
	var b policyBound
	if json.Unmarshal(bound, &b) != nil || b.Policy != "allow" || b.Visibility != "private" {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the stored bound inputs are not an allow of a private remote")
	}
	stale := func(why string) reply {
		return s.refusal(id, ops.Deny(ops.Stale, "remote_changed", ops.Slots{Op: p.Name, By: "floor"}), why)
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM remotes r WHERE `+policyRow, b.args()...).Scan(&n); err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the remotes table: "+err.Error())
	}
	if n != 1 {
		return stale("the remotes row changed since the policy was asked for")
	}
	rep, err := s.gitOK(map[string]any{"call": "remote.lookup", "url": b.RemoteURL}, 2*time.Minute)
	if err != nil {
		return s.refusal(id, ops.Deny(ops.RemoteRejected, whatOf(rep, "unreachable"), ops.Slots{Op: p.Name, By: "floor"}), "GitHub re-check: "+err.Error())
	}
	if rep["nodeId"] != b.GhNodeID || rep["visibility"] != "private" {
		return stale(fmt.Sprintf("GitHub has node %v %v, bound %s private", rep["nodeId"], rep["visibility"], b.GhNodeID))
	}
	return nil
}

// Effect writes the policy row, with the P's signer and id, in one statement, only while the remotes row still matches
// (an allow before it is replaced): a remote.set or agent.remove since leaves no row, and the op fails
// STALE{remote_changed}.
func (pushPolicyExec) Effect(s *server, id string, p pendingP, bound json.RawMessage) effectOut {
	var b policyBound
	if err := json.Unmarshal(bound, &b); err != nil {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), err: err}
	}
	res, err := s.db.Exec(`INSERT INTO push_policies(remote, remote_url, gh_node_id, signer, policy_id, set_at)
		SELECT r.id, r.remote_url, r.gh_node_id, p.signer, p.id, :now_ms FROM remotes r JOIN pending p ON p.id = :id AND p.state = 'executing' AND
		p.signer IS NOT NULL WHERE `+policyRow+` ON CONFLICT(remote) DO UPDATE SET remote_url=excluded.remote_url, gh_node_id=excluded.gh_node_id,
		signer=excluded.signer, policy_id=excluded.policy_id, set_at=excluded.set_at`,
		append(b.args(), sql.Named("id", id), sql.Named("now_ms", s.clock().UnixMilli()))...)
	if err == nil {
		if n, _ := res.RowsAffected(); n != 1 {
			return effectOut{d: ops.Deny(ops.Stale, "remote_changed", ops.Slots{Op: p.Name, By: "floor"}), err: errors.New("the remotes row changed: no policy row")}
		}
	}
	return effectOf(p.Name, nil, err)
}

// Reconcile reads the policy row: the write is one statement, so a row with this P's id is there, or it never
// committed (or an off or a remote.set has deleted it since, and the policy is off either way).
func (pushPolicyExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM push_policies WHERE policy_id=?`, row.ID).Scan(&n); err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the push_policies table: " + err.Error()}
	}
	if n == 1 {
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	}
	return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil,
		"no policy row has its id: its write never committed, or an off, a remote.set or a newer allow has replaced it")
}

// policyStates is each remotes row's push policy as remote.list shows it: allow while it covers a push, lapsed while a
// policy row stays that covers none (a remote that changed, or a removed signer), off with no row.
func (s *server) policyStates(rs []remoteRow) error {
	for i, r := range rs {
		pol, why, err := covers(s.db, r.Owner, map[string]any{"remote": r.ID, "remoteUrl": r.URL, "ghNodeId": r.NodeID, "visibility": r.Visibility})
		switch {
		case err != nil:
			return err
		case why == "":
			rs[i].Policy = "allow"
		case pol.policyID != "":
			rs[i].Policy = "lapsed"
		default:
			rs[i].Policy = "off"
		}
	}
	return nil
}
