package git

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os/exec"
	"slices"
	"strings"
	"sync"

	"agentbox/internal/broker"
)

// The clear of a branch's taint (§7 Ref clears, #959). auditd answers a push to a tainted branch with no new record, so one that runs
// while a person clears the branch could leave a commit on it that nobody reviewed (#770). rootd therefore holds the branch while it
// clears it, and no push or merge of its repo runs then.

// sharedLock is held by many callers at once, or by one alone. Who waits for it gives up when its ctx ends. The zero value is free.
type sharedLock struct {
	mu      sync.Mutex
	changed sync.Cond
	shared  int
	alone   bool
	waiting int // who wants it alone. They go first, or an agent that pushes without a pause keeps them out
}

// take waits for the lock until ctx ends.
func (l *sharedLock) take(ctx context.Context, alone bool) (release func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.changed.L == nil {
		l.changed.L = &l.mu
	}
	defer context.AfterFunc(ctx, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		l.changed.Broadcast()
	})()
	if alone {
		l.waiting++
		defer func() {
			l.waiting--
			l.changed.Broadcast()
		}()
	}
	for ctx.Err() == nil && (l.alone || alone && l.shared > 0 || !alone && l.waiting > 0) {
		l.changed.Wait()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if alone {
		l.alone = true
	} else {
		l.shared++
	}
	return sync.OnceFunc(func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if alone {
			l.alone = false
		} else {
			l.shared--
		}
		l.changed.Broadcast()
	}), nil
}

// repoLocks are what the pushes and merges of one repo wait for.
type repoLocks struct {
	sharedLock            // the pushes and the merges share it, and the clear of a branch has it alone
	merge      sync.Mutex // its repo.merge, from the check of main to the swap
	stale      sync.Once  // clearStale, before its first push or merge since Open
}

// locks are repo's. There is one set per repo, kept: repos are few.
func (s *Server) locks(repo string) *repoLocks {
	s.opMu.Lock()
	defer s.opMu.Unlock()
	l := s.repos[repo]
	if l == nil {
		l = &repoLocks{}
		s.repos[repo] = l
	}
	return l
}

var errHungUp = errors.New("rootd has hung up")

// ctlConn is what a connection of svc-git.sock has between its calls.
type ctlConn struct {
	c       net.Conn // nil in Control, which has none
	objects objects
	held    ctlReq // the ref.hold that it got, while release is set
	release func()
}

// gone reports whether rootd has hung up by now. The connection's ctx ends only once ctlLines gets to read that, and by then rootd's next
// call can have its answer (#1076).
func (k *ctlConn) gone() bool { return k.c != nil && broker.HungUp(k.c) }

func (k *ctlConn) close() {
	k.objects.close()
	if k.release != nil {
		k.release()
	}
}

// hold answers ref.hold: k has the branch from now on, if it is at r.OID. It comes after every push and merge that ran before, so none of
// them moves the branch any more.
func (s *Server) hold(ctx context.Context, r ctlReq, k *ctlConn) map[string]any {
	if !reAgent.MatchString(r.Agent) || !ValidProject(r.Project) || !ValidOID(r.OID) {
		return bad(errors.New("bad ref.hold"))
	}
	repo := Repo(s.Root, r.Agent, r.Project)
	release, err := s.locks(repo).take(ctx, true)
	if err != nil {
		return bad(err)
	}
	tip := ""
	is, err := exists(s.Root, r.Agent, r.Project)
	if is {
		tip, err = Tip(repo, r.Ref)
	}
	if err == nil && tip != r.OID {
		err = errStale
	}
	if err != nil {
		release()
		return bad(err)
	}
	k.held, k.release = r, release
	return ok()
}

// cleared counts r.OID and each commit that it reaches as reviewed: auditd has applied the clear of a branch at that commit, and the
// review named each of them. So they leave tainted_commits, which the push policy, a merge, a fetch and the next review read. held says
// that the caller holds r.Ref, whose own row then goes too. Without that a tainted push may have moved the branch again. ctx then ends with
// the hold, so that the agent's pushes wait no longer: rootd asks again.
func (s *Server) cleared(ctx context.Context, r ctlReq, held bool) map[string]any {
	if !reAgent.MatchString(r.Agent) || !ValidProject(r.Project) || !ValidOID(r.OID) {
		return bad(errors.New("bad ref.cleared"))
	}
	if is, err := exists(s.Root, r.Agent, r.Project); err != nil {
		return bad(err)
	} else if !is {
		return ok("commits", 0)
	}
	release, err := s.refTurn.take(ctx, true)
	if err != nil {
		return bad(err)
	}
	defer release()
	repo, name := Repo(s.Root, r.Agent, r.Project), RepoName(r.Agent, r.Project)
	there, _, err := peel(ctx, repo, []string{r.OID}) // git may have dropped it since, once no branch had it
	var batch, reviewed []string
	look := func() error {
		tainted, err := taintedOf(s.store, name, batch)
		reviewed, batch = slices.AppendSeq(reviewed, maps.Keys(tainted)), batch[:0]
		return err
	}
	if err == nil && len(there) > 0 {
		if err = revs(ctx, repo, func(id string, _ bool) error {
			if batch = append(batch, id); len(batch) < 512 {
				return nil
			}
			return look()
		}, r.OID); err == nil {
			err = look()
		}
	}
	if err != nil {
		return bad(err)
	}
	ref := ""
	if held {
		ref = r.Ref
	}
	if err := dropTainted(s.store, name, ref, reviewed); err != nil {
		return bad(err)
	}
	log.Printf("%s: a person cleared the taint of %s: %d of its commits count as reviewed now", name, r.OID, len(reviewed))
	return ok("commits", len(reviewed))
}

// peel is the commits that ids are in repo, or that they name as tags. other says that one of them is, or names, a tree or a blob. An id
// that the repo lacks is neither.
func peel(ctx context.Context, repo string, ids []string) (commits []string, other bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, refTime)
	defer cancel()
	var stderr bytes.Buffer
	c := exec.CommandContext(ctx, "git", "-C", repo, "cat-file", "--batch-check=%(objecttype) %(objectname)")
	c.Env, c.Stderr = Env(append(configEnv(gitConfig), "GIT_NO_REPLACE_OBJECTS=1")...), &stderr
	c.Stdin = strings.NewReader(strings.Join(ids, "^{}\n") + "^{}\n")
	out, err := c.Output()
	if ctx.Err() != nil {
		return nil, false, tooSlow()
	}
	if err != nil {
		return nil, false, gitFailed("cat-file", err, string(bytes.TrimSpace(stderr.Bytes())))
	}
	for line := range strings.Lines(string(out)) {
		switch kind, id, _ := strings.Cut(strings.TrimSpace(line), " "); {
		case kind == "commit" && ValidOID(id):
			commits = append(commits, id)
		case kind == "tree" || kind == "blob":
			other = true
		case id != "missing":
			return nil, false, fmt.Errorf("git cat-file: %q", line)
		}
	}
	return commits, other, nil
}
