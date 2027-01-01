package git

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/ids"
)

// Bound is what rootd bound into an op's P (§5.2) and sends with exec and reconcile: the remotes row's URL and node
// id, the local project, and the op's own OIDs, refs and numbers. The service acts on these, never on a resubmitted
// request.
type Bound struct {
	Remote     string `json:"remote,omitempty"` // the remotes row id
	URL        string `json:"remoteUrl,omitempty"`
	NodeID     string `json:"ghNodeId,omitempty"`
	Visibility string `json:"visibility,omitempty"`
	Project    string `json:"project"`
	OID        string `json:"oid,omitempty"` // repo.push: the commit pushed; gh.pr.create: the head commit; repo.import: main's next one
	Ref        string `json:"ref,omitempty"` // repo.push: the remote ref; gh.pr.create: the head ref
	Base       string `json:"base,omitempty"`
	Number     int64  `json:"number,omitempty"`
	Marker     string `json:"marker,omitempty"` // gh.*: the id in the body's op marker
	BodyHash   string `json:"bodySha256,omitempty"`
	SrcOID     string `json:"srcOid,omitempty"` // repo.merge
	DstOID     string `json:"dstOid,omitempty"` // repo.merge, repo.import: main's commit at bind, "" when main doesn't exist yet
}

// opArgs are the op args an effect needs.
type opArgs struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

// errStale is an effect whose bound state moved (STALE{ref_moved}).
var errStale = errors.New("ref_moved")

// errUnsynced is a merge or an import that moved main but couldn't sync it to disk: it may not survive a power cut, so rootd
// reconciles it.
var errUnsynced = errors.New("main moved, not synced")

// exec runs one approved op's effect, once: rootd has the INTENT ACKed and sends the stored P's args and bound inputs.
// The op counts as running until its outcome is kept in the store (F2.12): a reconcile after a rootd restart answers
// retry while it runs, then that outcome, which rootd's lost exec reply held.
func (s *Server) exec(r ctlReq) map[string]any {
	var b Bound
	var a opArgs
	if !ids.Is(ids.Pending, r.ID) || json.Unmarshal(r.Bound, &b) != nil || len(r.Args) > 0 && json.Unmarshal(r.Args, &a) != nil ||
		!reAgent.MatchString(r.Agent) || !ValidProject(b.Project) {
		return bad(errors.New("bad exec request"))
	}
	s.opMu.Lock()
	err := startOp(s.store, r.ID, r.Name, s.Now().UnixMilli())
	if err == nil {
		s.running[r.ID] = true
	}
	s.opMu.Unlock()
	if err != nil {
		return bad(err)
	}
	out := s.effect(r, b, a)
	if err := keepOutcome(s.store, r.ID, out, s.Now().UnixMilli()); err != nil {
		log.Printf("op %s: its outcome was not kept, so a reconcile looks for it: %v", r.ID, err)
	}
	s.opMu.Lock()
	delete(s.running, r.ID)
	s.opMu.Unlock()
	return out
}

// effect is exec's effect, by op name.
func (s *Server) effect(r ctlReq, b Bound, a opArgs) map[string]any {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	repo := Repo(s.Root, r.Agent, b.Project)
	switch r.Name {
	case "repo.push":
		out := map[string]any{"remote": b.Remote, "oid": b.OID}
		if err := s.Pusher.Push(ctx, repo, b.URL, b.OID, b.Ref); err != nil {
			if errors.Is(err, errNotSent) {
				return refused(err) // git never ran, so the remote ref can't have moved
			}
			// the update may have landed before the error (a timeout or reset after receive-pack applied it): only a
			// ref that reads back and differs is a known failure; an unreadable one is unknown, for rootd to reconcile
			cctx, ccancel := context.WithTimeout(context.Background(), 2*time.Minute)
			oid, rerr := s.Pusher.RemoteRef(cctx, repo, b.URL, b.Ref)
			ccancel()
			switch {
			case rerr == nil && oid == b.OID:
				return ok("outputs", out)
			case rerr != nil:
				m := refused(err)
				m["unknown"] = true
				return m
			}
			return refused(err)
		}
		return ok("outputs", out)
	case "gh.pr.create":
		owner, name, err := ParseRemoteURL(b.URL)
		if err != nil {
			return bad(err)
		}
		it, err := s.GitHub.CreatePR(ctx, owner, name, a.Title, strings.TrimPrefix(b.Ref, "refs/heads/"), b.Base, a.Body)
		if err != nil {
			return refused(err)
		}
		return ok("outputs", prOutputs(b, it))
	case "gh.pr.comment", "gh.issue.comment":
		owner, name, err := ParseRemoteURL(b.URL)
		if err != nil {
			return bad(err)
		}
		it, err := s.GitHub.Comment(ctx, owner, name, b.Number, a.Body)
		if err != nil {
			return refused(err)
		}
		return ok("outputs", map[string]any{"remote": b.Remote, "id": it.ID, "url": it.URL})
	case "repo.merge":
		oid, tainted, err := s.merge(ctx, r.Task, r.Agent, b, r.ID)
		return mainMoved(map[string]any{"oid": oid, "tainted": tainted}, err)
	case "repo.import":
		return mainMoved(map[string]any{"oid": b.OID}, s.takeBundle(ctx, r.Agent, b, r.ID))
	}
	return bad(fmt.Errorf("no effect for %q", r.Name))
}

// mainMoved is how an effect that moves main ended: with out, or with err.
func mainMoved(out map[string]any, err error) map[string]any {
	switch {
	case errors.Is(err, errStale):
		return map[string]any{"ok": false, "stale": "ref_moved"}
	case errors.Is(err, errUnsynced):
		return map[string]any{"ok": false, "unknown": true, "detail": err.Error()}
	case err != nil:
		return map[string]any{"ok": false, "failed": true, "detail": err.Error()}
	}
	return ok("outputs", out)
}

// prOutputs are a pull request's outputs: headOid is GitHub's head.sha, "" when it is no OID, which rootd compares
// with the OID the human signed (§5.3).
func prOutputs(b Bound, it Item) map[string]any {
	head := it.Head.SHA
	if !ValidOID(head) {
		head = ""
	}
	return map[string]any{"remote": b.Remote, "headOid": head, "number": it.Number, "url": it.URL}
}

// srcTainted is taint(src at srcOid) (§6.3 Merge taint): a commit that merging brings into main was recorded as
// tainted by pre-receive, or src is the tip of a ref a tainted push or merge updated.
func (s *Server) srcTainted(agent string, b Bound) (bool, error) {
	repo := Repo(s.Root, agent, b.Project)
	name := RepoName(agent, b.Project)
	in, err := Between(repo, b.SrcOID, b.DstOID)
	if err != nil {
		return false, err
	}
	if t, err := anyTaintedCommit(s.store, name, in); err != nil || t {
		return t, err
	}
	refs, err := taintedRefs(s.store, name)
	if err != nil {
		return false, err
	}
	tips, err := Tips(repo)
	if err != nil {
		return false, err
	}
	for _, r := range refs {
		if tips[r] == b.SrcOID {
			return true, nil
		}
	}
	return false, nil
}

// merge is repo.merge's effect (§5.3, §6.3): compare-and-swap of main from dstOid to the merge of srcOid. Merge taint
// comes first: taint(main) |= taint(src at srcOid), ACKed by auditd before main moves, so no fetch sees the merged
// main untainted. A merge signature doesn't clear taint. Only merge and takeBundle move main, and a repo's run one at a time
// from the check of main to the swap (F3.17), so a merge that finds main moved taints nothing. None runs while somebody
// clears the taint of a branch of the repo (#959). A swap git refuses because main is elsewhere is STALE{ref_moved}; any
// other refusal fails the merge, git's text in the detail.
func (s *Server) merge(ctx context.Context, task, agent string, b Bound, id string) (string, bool, error) {
	repo := Repo(s.Root, agent, b.Project)
	l := s.locks(repo)
	l.merge.Lock()
	defer l.merge.Unlock()
	release, err := l.take(ctx, false)
	if err != nil {
		return "", false, err
	}
	defer release()
	s.clearStale(repo)
	main, err := Tip(repo, "refs/heads/main")
	if err != nil {
		return "", false, err
	}
	if main != b.DstOID {
		return "", false, errStale
	}
	if ok, err := Contains(repo, b.SrcOID, "refs/heads/"); err != nil || !ok {
		return "", false, fmt.Errorf("source %s is in no branch: %v", b.SrcOID, err)
	}
	tainted, err := s.srcTainted(agent, b)
	if err != nil {
		return "", false, err
	}
	msg := "Merge " + b.SrcOID + " into main\n\nagentbox repo.merge " + id + "\n"
	commit, err := MergeCommit(repo, b.SrcOID, b.DstOID, msg, s.Now())
	if err != nil {
		return "", false, err
	}
	if tainted {
		if err := s.Audit.Send(map[string]any{"type": "TAINT", "subject": RefSubject(agent, b.Project, "refs/heads/main"),
			"source": "merge:" + b.SrcOID}); err != nil {
			return "", false, fmt.Errorf("auditd TAINT: %v", err)
		}
		if err := markTainted(s.store, RepoName(agent, b.Project), task, []string{"refs/heads/main"}, nil, s.Now().UnixMilli()); err != nil {
			return "", false, err
		}
	}
	if err := MoveRef(repo, "refs/heads/main", commit, b.DstOID); err != nil {
		return "", false, err
	}
	// git synced main's file, not its rename into refs/heads: that goes to disk before rootd records RESULT executed
	if err := syncDir(filepath.Join(repo, "refs", "heads")); err != nil {
		return "", false, fmt.Errorf("%w: refs/heads: %v", errUnsynced, err)
	}
	return commit, tainted, nil
}

// reconcile finds an effect whose INTENT has no RESULT, after a rootd restart (§5.2 recovery, §5.3), and never runs
// it again. An effect that exec still runs answers retry (ok false, no what). One that ended answers the outcome exec
// kept, with done, which rootd records as the exec's reply. Else reconcile looks: repo.push compares the remote ref
// with the bound OID; gh.* lists candidates and matches the token user's item that ends with the op marker;
// repo.merge and repo.import check main.
func (s *Server) reconcile(r ctlReq) map[string]any {
	var b Bound
	if json.Unmarshal(r.Bound, &b) != nil || !reAgent.MatchString(r.Agent) || !ValidProject(b.Project) {
		return bad(errors.New("bad reconcile request"))
	}
	s.opMu.Lock()
	running := s.running[r.ID]
	s.opMu.Unlock()
	if running {
		return map[string]any{"ok": false, "detail": "the effect is still running"}
	}
	out, kept, err := keptOutcome(s.store, r.ID)
	if err != nil {
		return bad(err)
	}
	if kept && out["unknown"] != true { // an unknown outcome is for the look below
		out["done"] = true
		return out
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	repo := Repo(s.Root, r.Agent, b.Project)
	switch r.Name {
	case "repo.push":
		oid, err := s.Pusher.RemoteRef(ctx, repo, b.URL, b.Ref)
		if err != nil {
			return refused(err)
		}
		if oid != b.OID {
			return ok("found", false)
		}
		return ok("found", true, "outputs", map[string]any{"remote": b.Remote, "oid": b.OID})
	case "gh.pr.create", "gh.pr.comment", "gh.issue.comment":
		owner, name, err := ParseRemoteURL(b.URL)
		if err != nil {
			return bad(err)
		}
		var it Item
		var found bool
		if r.Name == "gh.pr.create" {
			it, found, err = s.GitHub.FindPR(ctx, owner, name, strings.TrimPrefix(b.Ref, "refs/heads/"), b.Base, b.Marker)
		} else {
			it, found, err = s.GitHub.FindComment(ctx, owner, name, b.Number, time.UnixMilli(r.Since).Add(-time.Minute), b.Marker)
		}
		if err != nil {
			return refused(err)
		}
		if !found {
			return ok("found", false)
		}
		if r.Name == "gh.pr.create" {
			return ok("found", true, "outputs", prOutputs(b, it))
		}
		return ok("found", true, "outputs", map[string]any{"remote": b.Remote, "id": it.ID, "url": it.URL})
	case "repo.merge":
		oid, done, err := Merged(repo, b.SrcOID, b.DstOID)
		if err != nil {
			return bad(err)
		}
		if !done {
			return ok("found", false)
		}
		t, _ := s.srcTainted(r.Agent, b)
		return ok("found", true, "outputs", map[string]any{"oid": oid, "tainted": t})
	case "repo.import":
		found, err := s.tookBundle(ctx, r, b)
		if err != nil {
			return bad(err)
		}
		return ok("found", found, "outputs", map[string]any{"oid": b.OID})
	}
	return bad(fmt.Errorf("no reconcile for %q", r.Name))
}

// remoteRef answers remote.ref for rootd's execution re-check: ref's commit on the remote.
func (s *Server) remoteRef(r ctlReq) map[string]any {
	if !reAgent.MatchString(r.Agent) || !ValidProject(r.Project) {
		return bad(errors.New("bad remote.ref request"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	oid, err := s.Pusher.RemoteRef(ctx, Repo(s.Root, r.Agent, r.Project), r.URL, r.Ref)
	if err != nil {
		return refused(err)
	}
	return ok("oid", oid)
}
