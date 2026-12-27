package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// gitSchema is rootd.db's part of the git ops (Appendix E): remotes, which only the admin op remote.set writes;
// pending and used_nonces, the stored P that each ask waits in for a human (§5.2); task_canaries, each live task's
// canary (#105); and task_denials, the id of each denial rootd returned to a live task, for its witness check (§5.6),
// and n, how many replies carried it: a repeat within the DENY window carries the first one's id (#355).
// A pending row's kind is ask (counted against the task's ask budget), free (a re-offer or re-pend, which is not) or
// run (an unsigned op's own row, #351); ask_reason is an ask's fine reason, for humans only; next names the row that
// took a row's place. op is JCS(P) and never changes; plaintext holds the texts of P's hash-class values while the
// row is open; human is the user who started a human-started P (#347). A run row of a repo.push names the standing
// push policy that let it run: its signer, and the pnd_ id of the P that set it, in policy_id (#303). label is
// decide's {choice, p} for a clean task's ask (#31), outside P and H; only pending.get reads it. No row is ever deleted, and
// each clean write to an app's file adds one (#28), so pending_state, pending_asks and pending_task keep what runs under
// rootd.db's one writer off those rows: expiry, at every CAS binding, the agent's caps on asks in 24 h, at every ask, and the
// clean-up of the snapshots of each cleared workspace, every minute, among the rows of humans, which have no task (#910).
const gitSchema = `
CREATE TABLE IF NOT EXISTS remotes(id TEXT PRIMARY KEY, project TEXT NOT NULL, owner TEXT NOT NULL, remote_url TEXT NOT NULL, gh_node_id TEXT NOT NULL,
                     visibility TEXT NOT NULL CHECK(visibility IN ('private','internal','public')), created_at INTEGER) STRICT;
CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, task TEXT NOT NULL, agent TEXT NOT NULL, op TEXT NOT NULL CHECK(json_valid(op)),
                     bound TEXT NOT NULL CHECK(json_valid(bound)), h TEXT UNIQUE NOT NULL, nonce TEXT UNIQUE NOT NULL,
                     state TEXT NOT NULL CHECK(state IN ('pending','approved','executing','executed','refused','failed','indeterminate','denied','expired')),
                     signer TEXT, reason TEXT, result TEXT CHECK(result IS NULL OR json_valid(result)), match_key TEXT NOT NULL,
                     batch TEXT, batch_idx INTEGER, expires_at INTEGER NOT NULL, approved_at INTEGER, created_at INTEGER NOT NULL,
                     kind TEXT NOT NULL DEFAULT 'ask' CHECK(kind IN ('ask','free','run')), ask_reason TEXT, next TEXT,
                     plaintext ` + pendingPlaintext + `, human TEXT, notified ` + pendingNotified + `,
                     sig TEXT CHECK(sig IS NULL OR json_valid(sig)), policy_id TEXT, label ` + pendingLabel + `,
                     CHECK(expires_at > created_at), CHECK((batch IS NULL) = (batch_idx IS NULL))) STRICT;
CREATE TABLE IF NOT EXISTS task_denials(task TEXT NOT NULL, id TEXT NOT NULL, code TEXT NOT NULL, what TEXT NOT NULL, op TEXT NOT NULL,
                     by TEXT NOT NULL, created_at INTEGER NOT NULL, n ` + denialsN + `, PRIMARY KEY(task, id)) STRICT;
CREATE INDEX IF NOT EXISTS pending_task ON pending(task, state);
CREATE INDEX IF NOT EXISTS pending_match ON pending(task, match_key);
CREATE INDEX IF NOT EXISTS pending_batch ON pending(batch, batch_idx) WHERE batch IS NOT NULL;
CREATE INDEX IF NOT EXISTS pending_state ON pending(state, expires_at);
CREATE TABLE IF NOT EXISTS used_nonces(nonce TEXT PRIMARY KEY, used_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS task_canaries(task TEXT PRIMARY KEY, canary TEXT NOT NULL) STRICT;
`

// pendingAsks is the index of asks (#28), made once pending has its kind column, which a table from before #23 gets at open.
const pendingAsks = `
CREATE INDEX IF NOT EXISTS pending_asks ON pending(agent, created_at) WHERE kind = 'ask';`

// pendingLabel is pending.label (#31): decide's label as JSON, {choice, p}, or NULL; rootd took it only as ops.ParseLabel
// does.
const pendingLabel = `TEXT CHECK(label IS NULL OR json_valid(label))`

// pendingNotified is pending.notified: whether the ask's ntfy alert went out, which every NEEDS_SIGNATURE of it says
// (§5.6 Asks, #349).
const pendingNotified = `INTEGER NOT NULL DEFAULT 0 CHECK(notified IN (0,1))`

// pendingPlaintext is pending.plaintext: a JSON object of texts, and only in a row that may still run, so no statement
// can leave a final row with an agent's text (§5.2 Plaintext lifetime, #347).
const pendingPlaintext = `TEXT CHECK(plaintext IS NULL OR json_valid(plaintext) AND state IN ('pending','approved','executing'))`

// GitCall sends one call to agentbox-git's svc-git.sock and returns the reply; ErrNoSvc if the service isn't installed.
type GitCall func(req map[string]any, timeout time.Duration) (map[string]any, error)

// gitCall is the box's: svc-git.sock, with the caller's timeout (a push or a reconcile listing can take minutes).
func gitCall(req map[string]any, timeout time.Duration) (map[string]any, error) {
	return svcCallFor("git", req, timeout)
}

// reRemoteID is a remotes row id: the ops grammar for a remote, so a denial can name it.
var reRemoteID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

type remoteRow struct {
	ID         string `json:"id"`
	Project    string `json:"project"`
	Owner      string `json:"owner"`
	URL        string `json:"remote_url"`
	NodeID     string `json:"gh_node_id"`
	Visibility string `json:"visibility"`
	Policy     string `json:"push_policy,omitempty"` // remote.list: allow, lapsed or off (policyStates)
}

// remote is the remotes row id that owner owns. Another agent's row and a missing one are one miss (§5.2).
func (s *server) remote(id, owner string) (remoteRow, bool) {
	var r remoteRow
	if !reRemoteID.MatchString(id) {
		return r, false
	}
	err := s.reader().QueryRow(`SELECT id, project, owner, remote_url, gh_node_id, visibility FROM remotes WHERE id=? AND owner=?`, id, owner).
		Scan(&r.ID, &r.Project, &r.Owner, &r.URL, &r.NodeID, &r.Visibility)
	return r, err == nil
}

// gitOK calls the git service and returns its reply if it says ok; otherwise an error with the service's reason
// (gitWhy). A refusal comes back with its reply, so a caller can tell GitHub's what from no answer, which has none.
func (s *server) gitOK(req map[string]any, timeout time.Duration) (map[string]any, error) {
	rep, err := s.git(req, timeout)
	if err != nil {
		return nil, fmt.Errorf("agentbox-git: %w", err)
	}
	if rep["ok"] != true {
		return rep, errors.New("agentbox-git: " + gitWhy(rep))
	}
	return rep, nil
}

// gitWhy is why the git service refused: of a bad request's error and a refusal's what and detail, the ones rep sets
// (#546), so no part it lacks reads <nil>.
func gitWhy(rep map[string]any) string {
	var why []string
	for _, k := range []string{"error", "what", "detail"} {
		if v, _ := rep[k].(string); v != "" {
			why = append(why, v)
		}
	}
	if len(why) == 0 {
		return "refused, with no reason"
	}
	return strings.Join(why, " ")
}

// lookupWho is who refused a remote.lookup that gitOK failed, rep its reply (#546): GitHub did not answer only for
// unreachable, and any other what is GitHub's refusal, not_found for a repo that moved too.
func lookupWho(rep map[string]any, url string) string {
	switch what, _ := rep["what"].(string); {
	case rep == nil:
		return "agentbox-git did not answer for " + url
	case what == "unreachable":
		return "GitHub did not answer for " + url
	case what == "":
		return "agentbox-git refused the lookup of " + url
	}
	return "GitHub refused the lookup of " + url
}

// remoteSet is the admin op remote.set{id, agent, project, url} (Appendix E remotes): GitHub REST gives the repo's
// node id and visibility, the agent's local repo project is made if missing, and the row is written (or replaced)
// between INTENT and RESULT. A standing push policy names the repo a human signed it for: a new URL or node id deletes
// it in the row's transaction (§5.3).
func (s *server) remoteSet(r request) reply {
	o, _ := ops.Lookup("remote.set")
	args, aerr := o.ValidateArgs(r.Args)
	if aerr != nil {
		return reply{"ok": false, "error": "remote.set: " + aerr.Error()}
	}
	id, agent, project, url := args["id"].(string), args["agent"].(string), args["project"].(string), args["url"].(string)
	owner, repo, err := git.ParseRemoteURL(url)
	switch {
	case err != nil:
		return reply{"ok": false, "error": "remote.set: " + err.Error()}
	case !reRemoteID.MatchString(id):
		return reply{"ok": false, "error": "remote.set: an id is [a-z0-9][a-z0-9._-], at most 64 bytes"}
	case !git.ValidProject(project):
		return reply{"ok": false, "error": "remote.set: a project is [a-z0-9][a-z0-9_-], at most 64 bytes"}
	}
	a, err := accounts.Lookup(s.db, agent)
	if err != nil || !a.Active {
		return reply{"ok": false, "error": "remote.set: no active agent " + agent}
	}
	var other string
	if err := s.db.QueryRow(`SELECT owner FROM remotes WHERE id=?`, id).Scan(&other); err == nil && other != agent {
		return reply{"ok": false, "error": "remote.set: remote id " + id + " belongs to another agent; pick another id"}
	}
	url = git.CanonURL(owner, repo)
	rep, err := s.gitOK(map[string]any{"call": "remote.lookup", "url": url}, 2*time.Minute)
	if err != nil {
		return reply{"ok": false, "error": "remote.set: " + lookupWho(rep, url) + ": " + err.Error()}
	}
	node, _ := rep["nodeId"].(string)
	vis, _ := rep["visibility"].(string)
	// the repo and the row are made under agent.remove's lock for the same agent, still active: a removal while GitHub
	// answered leaves neither for a new agent of the same name, also one added since (#363)
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	if now, err := accounts.Lookup(s.db, agent); err != nil || now.N != a.N {
		return reply{"ok": false, "error": "remote.set: agent " + agent + " was removed while GitHub answered; nothing changed"}
	}
	opID := ids.New(ids.Op)
	in := map[string]any{"id": id, "agent": agent, "project": project, "url": url}
	if err := s.audit(map[string]any{"type": "INTENT", "opId": opID, "name": "remote.set", "origin": "admin", "args": ops.Classify(o.Args, in),
		"ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	err = nil
	if _, cerr := s.gitOK(map[string]any{"call": "repo.create", "agent": agent, "project": project}, time.Minute); cerr != nil {
		err = cerr
	} else {
		err = s.setRemote(remoteRow{ID: id, Project: project, Owner: agent, URL: url, NodeID: node, Visibility: vis})
	}
	res := map[string]any{"type": "RESULT", "opId": opID, "status": "executed", "outputs": map[string]any{"nodeId": node, "visibility": vis}}
	if err != nil {
		res = map[string]any{"type": "RESULT", "opId": opID, "status": "failed", "detail": trunc(err.Error(), 1024)}
	}
	if aerr := s.audit(res); aerr != nil {
		log.Printf("remote.set %s: RESULT not audited: %v", id, aerr)
	}
	if err != nil {
		return reply{"ok": false, "error": "remote.set: " + err.Error()}
	}
	log.Printf("remote.set %s: agent %s, project %s, %s (%s)", id, agent, project, url, vis)
	return reply{"ok": true, "remote": remoteRow{ID: id, Project: project, Owner: agent, URL: url, NodeID: node, Visibility: vis}}
}

// setRemote writes remote.set's row in one transaction: only the owner's row is replaced, since another agent's
// remote.set may have taken the id since its check (F2.39), and a push policy for another URL or node id goes.
func (s *server) setRemote(r remoteRow) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	ins, err := tx.Exec(`INSERT INTO remotes(id, project, owner, remote_url, gh_node_id, visibility, created_at) VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET project=excluded.project, remote_url=excluded.remote_url, gh_node_id=excluded.gh_node_id,
		visibility=excluded.visibility WHERE remotes.owner=excluded.owner`, r.ID, r.Project, r.Owner, r.URL, r.NodeID, r.Visibility, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	if n, _ := ins.RowsAffected(); n == 0 {
		return errors.New("remote id " + r.ID + " belongs to another agent; pick another id")
	}
	del, err := tx.Exec(`DELETE FROM push_policies WHERE remote=? AND (remote_url<>? OR gh_node_id<>?)`, r.ID, r.URL, r.NodeID)
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if n, _ := del.RowsAffected(); n > 0 {
		log.Printf("remote.set %s: its standing push policy was for another repo, and is off", r.ID)
	}
	return nil
}

// remoteList is `agentbox remote list` (admin): every row, or one agent's, each with its push policy's state.
func (s *server) remoteList(agent string) reply {
	rows, err := s.db.Query(`SELECT id, project, owner, remote_url, gh_node_id, visibility FROM remotes WHERE ?='' OR owner=? ORDER BY owner, id`, agent, agent)
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	defer rows.Close()
	out := []remoteRow{}
	for rows.Next() {
		var r remoteRow
		if err := rows.Scan(&r.ID, &r.Project, &r.Owner, &r.URL, &r.NodeID, &r.Visibility); err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	rows.Close() // rootd.db has one connection, which policyStates reads on
	if err := s.policyStates(out); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	return reply{"ok": true, "remotes": out}
}

// canaryOf is task's canary, or "" if it has none (#105), from the read pool: a miss of a git op reads it too (#623).
func (s *server) canaryOf(task string) (c string, err error) {
	if err = s.reader().QueryRow(`SELECT canary FROM task_canaries WHERE task=?`, task).Scan(&c); errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return c, err
}

// taskAgent is the task_registry row of task: its agent, and whether it is live (ended_at IS NULL) or ended
// completed, the two states a pending op may still execute in (§5.2 re-check).
func (s *server) taskAgent(task string) (agent string, live, completed bool, err error) {
	var ended sql.NullInt64
	var why sql.NullString
	err = s.db.QueryRow(`SELECT agent, ended_at, end_reason FROM task_registry WHERE task=?`, task).Scan(&agent, &ended, &why)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, false, nil
	}
	return agent, err == nil && !ended.Valid, why.String == "completed", err
}

// effectiveTaint is the task's effective taint (§5.2), from the one helper the start, every floor check and the claim
// read it with.
func (s *server) effectiveTaint(task string) (bool, map[string]int64, error) {
	if s.tasks == nil {
		return true, nil, errors.New("no task registry")
	}
	return s.tasks.effectiveTaint("task:" + task)
}
