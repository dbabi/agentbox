package git

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/canary"
	"agentbox/internal/ids"
)

// The branch that a person brings in from a clone of their own (#974, §6.3). It comes as a git bundle, git's file format for a branch with
// its commits. rootd writes that into a directory of its own here, asks what is in it (bundle.check), and lets an approver sign the answer.
// Then the effect repo.import moves the branch to main of the agent's repo.

// rootd has a directory under git/ for each repo.import: IncomingName, and in it the id of its pending row. No agent can have that name. It
// holds the bundle at first, and then the repo that git made of it. rootd removes it once the row is over.
const (
	IncomingName = ".incoming"
	BundleName   = "bundle"
	incomingRepo = "repo.git"
)

// bundleTime is how long a check may take: git's look at a large history, and the scan for canaries. It is also how long the git of a
// bundle.send may write nothing, and rootd may take nothing of what it wrote. A var, so a test can shorten it.
var bundleTime = 30 * time.Minute

// bundleConfig is what git checks in a bundle: every object, as at a push. Three things pass that a push is refused for. The commits of
// five of twelve well-known projects have one of them, from an old git or a tool, and nobody can mend them without a new history.
var bundleConfig = [][2]string{{"fetch.fsckObjects", "true"}, {"fetch.fsck.zeroPaddedFilemode", "ignore"},
	{"fetch.fsck.missingSpaceBeforeDate", "ignore"}, {"fetch.fsck.badTimezone", "ignore"}}

// notTaken is why the box doesn't take a bundle: a word for programs, and the sentence for the person who sent it.
type notTaken struct{ word, text string }

func (n *notTaken) Error() string { return n.text }

func (s *Server) incoming(id string) (dir, repo string) {
	dir = filepath.Join(s.Root, IncomingName, id)
	return dir, filepath.Join(dir, incomingRepo)
}

// bundleCheck answers bundle.check{agent, project, id}: the branch that the bundle of row id has, its commit, main's in agent's repo, and
// how many commits and files main would get, or that it has the commit. It makes a repo of the bundle beside it, and changes nothing else.
func (s *Server) bundleCheck(ctx context.Context, r ctlReq, gone func() bool) map[string]any {
	if !ids.Is(ids.Pending, r.ID) || !reAgent.MatchString(r.Agent) || !ValidProject(r.Project) {
		return bad(errors.New("bad bundle.check"))
	}
	s.importMu.Lock() // one at a time: git takes over 1 GiB of memory for a large one
	defer s.importMu.Unlock()
	if gone() {
		return bad(errHungUp)
	}
	ctx, cancel := context.WithTimeout(ctx, bundleTime)
	defer cancel()
	rep, err := s.lookInto(ctx, r)
	var no *notTaken
	switch {
	case ctx.Err() != nil:
		return bad(fmt.Errorf("the check of the bundle ended: %w", ctx.Err()))
	case errors.As(err, &no):
		return map[string]any{"ok": false, "refused": no.word, "detail": no.text}
	case err != nil:
		return bad(err)
	}
	return rep
}

func (s *Server) lookInto(ctx context.Context, r ctlReq) (map[string]any, error) {
	repo, name := Repo(s.Root, r.Agent, r.Project), RepoName(r.Agent, r.Project)
	if t, err := taintedIn(s.store, name, []string{"refs/heads/main"}); err != nil {
		return nil, err
	} else if len(t) > 0 {
		return nil, &notTaken{"main_tainted", "main of " + name + " is tainted. Clear it first: agentbox taint review " + RefSubject(r.Agent, r.Project, "refs/heads/main")}
	}
	dir, from := s.incoming(r.ID)
	file := filepath.Join(dir, BundleName)
	branch, err := bundleBranch(ctx, dir, file)
	if err != nil {
		return nil, err
	}
	if _, err := run(ctx, dir, nil, "init", "-q", "--bare", "-b", "main", from); err != nil {
		return nil, err
	}
	if _, err := run(ctx, from, configEnv(slices.Concat(bundleConfig, gitConfig)), "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-auto-maintenance",
		file, branch+":refs/heads/main"); err != nil {
		says := gitSays(err, dir)
		// the first for a bundle of a few commits, the second for one of a shallow clone
		if strings.Contains(says, "prerequisite commits") || strings.Contains(says, "did not send all necessary objects") {
			return nil, &notTaken{"needs_commits", "the bundle lacks older commits that it needs. Send the whole branch, as git bundle create - refs/heads/main does. " +
				"A shallow clone has to get them first: git fetch --unshallow"}
		}
		return nil, &notTaken{"bad_bundle", "git doesn't take the bundle: " + says}
	}
	if err := os.Remove(file); err != nil {
		return nil, err
	}
	oid, err := Tip(from, "refs/heads/main")
	if err != nil {
		return nil, err
	}
	main, not := "", []string{}
	if is, err := exists(s.Root, r.Agent, r.Project); err != nil {
		return nil, err
	} else if is {
		if main, err = Tip(repo, "refs/heads/main"); err != nil {
			return nil, err
		}
	}
	rep := ok("branch", branch, "oid", oid, "main", main)
	if main != "" {
		if rep["has"], err = Contains(repo, oid, "refs/heads/main"); err != nil || rep["has"] == true {
			return rep, err
		}
		if in, err := Contains(from, main, "refs/heads/main"); err != nil {
			return nil, err
		} else if !in {
			return nil, &notTaken{"not_ahead", "main of " + name + " is at " + main + ", which isn't in the history of your branch. " +
				"Get main with agentbox repo export --agent " + r.Agent + " --repo " + r.Project + ", merge it into your branch, and send that again"}
		}
		not = []string{"--not", main}
	}
	if hit, err := s.holdsCanary(ctx, from); err != nil {
		return nil, err
	} else if hit {
		return nil, &notTaken{"canary", "the branch holds the canary of a task that runs now, a made-up key that only this task has. So text of that task has left the box. Find it in your clone before you go on"}
	}
	n, err := run(ctx, from, nil, append([]string{"rev-list", "--count", oid}, not...)...)
	if err != nil {
		return nil, err
	}
	if rep["commits"], err = strconv.Atoi(strings.TrimSpace(string(n))); err != nil {
		return nil, err
	}
	files, err := run(ctx, from, nil, "ls-tree", "-r", "-z", "--name-only", oid)
	rep["files"] = bytes.Count(files, []byte{0})
	return rep, err
}

// bundleBranch is the one branch that the bundle file has.
func bundleBranch(ctx context.Context, dir, file string) (string, error) {
	out, err := run(ctx, dir, nil, "bundle", "list-heads", file)
	if err != nil {
		return "", &notTaken{"bad_bundle", "what came is no git bundle: " + gitSays(err, dir)}
	}
	heads := strings.Split(strings.TrimSpace(string(out)), "\n")
	oid, ref, _ := strings.Cut(heads[0], " ")
	if tail, is := strings.CutPrefix(ref, "refs/heads/"); len(heads) != 1 || !is || !refTail(tail) {
		return "", &notTaken{"one_branch", "the bundle must have one branch, as git bundle create - refs/heads/main makes it, with a name of letters, digits, dots, slashes, - and _ " +
			"(git branch NEW OLD gives a branch a second name). This one has: " + trunc(strings.Join(heads, ", "), 400)}
	}
	if len(oid) != 40 {
		return "", &notTaken{"bad_bundle", "the ids of its commits are SHA-256. The repos on the box have SHA-1"}
	}
	return ref, nil
}

// gitSays is what a git that failed says is wrong, without the path of dir and without its warnings: a history can bring thousands.
func gitSays(err error, dir string) string {
	var said []string
	text := strings.ReplaceAll(err.Error(), dir+"/", "")
	for l := range strings.Lines(text) {
		if _, l, is := strings.Cut(l, "error: "); is {
			said = append(said, strings.TrimSpace(l))
		} else if _, l, is := strings.Cut(l, "fatal: "); is {
			said = append(said, strings.TrimSpace(l))
		}
	}
	if said == nil {
		return trunc(text, 400)
	}
	return trunc(strings.Join(said, "; "), 400)
}

// holdsCanary reports whether any object of repo holds the canary of a task that runs now, of whichever agent.
func (s *Server) holdsCanary(ctx context.Context, repo string) (bool, error) {
	var cs []string
	s.mu.Lock()
	for _, t := range s.tasks {
		cs = append(cs, t.canary)
	}
	s.mu.Unlock()
	sc := canary.New(cs...)
	if sc == nil {
		return false, nil
	}
	var stderr bytes.Buffer
	c := exec.CommandContext(ctx, "git", "-C", repo, "cat-file", "--batch", "--batch-all-objects", "--unordered", "--buffer")
	c.Env, c.Stdout, c.Stderr = Env(configEnv(gitConfig)...), sc, &stderr
	if err := c.Run(); err != nil {
		return false, gitFailed("cat-file", err, string(bytes.TrimSpace(stderr.Bytes())))
	}
	return sc.Hit(), nil
}

// takeBundle is repo.import's effect: main goes from dstOid to oid, the branch that bundleCheck has for row id. It waits for what a merge
// waits for. It sends no TAINT, since a person signed that commit, and what it reaches counts as reviewed from then on, as after the clear
// of a branch.
func (s *Server) takeBundle(ctx context.Context, agent string, b Bound, id string) error {
	if err := CreateRepo(s.Root, agent, b.Project); err != nil {
		return err
	}
	repo := Repo(s.Root, agent, b.Project)
	l := s.locks(repo)
	l.merge.Lock()
	defer l.merge.Unlock()
	release, err := l.take(ctx, false)
	if err != nil {
		return err
	}
	defer release()
	s.clearStale(repo)
	main, err := Tip(repo, "refs/heads/main")
	if err != nil {
		return err
	}
	if main != b.DstOID {
		return errStale
	}
	if t, err := taintedIn(s.store, RepoName(agent, b.Project), []string{"refs/heads/main"}); err != nil {
		return err
	} else if len(t) > 0 {
		return errors.New("main has been tainted since the check. Clear it, then import again")
	}
	_, from := s.incoming(id)
	if tip, err := Tip(from, "refs/heads/main"); err != nil || tip != b.OID {
		return fmt.Errorf("the branch that was checked isn't there: %q, %v", tip, err)
	}
	// as a pack, also if there are only a few objects: git syncs each loose one, but not its name in one of 256 directories
	if _, err := run(ctx, repo, configEnv(append([][2]string{{"fetch.unpackLimit", "1"}}, gitConfig...)), "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
		"--no-auto-maintenance", from, "refs/heads/main"); err != nil {
		return err
	}
	// the objects are on disk before main names them, and the repo too, which can be new
	for _, d := range []string{filepath.Join(repo, "objects", "pack"), repo, filepath.Dir(repo), s.Root} {
		if err := syncDir(d); err != nil {
			return err
		}
	}
	if err := MoveRef(repo, "refs/heads/main", b.OID, b.DstOID); err != nil {
		return err
	}
	return s.taken(ctx, agent, b)
}

// taken is the end of repo.import's effect, once main has oid: main is on disk, and no commit that it reaches is in tainted_commits.
func (s *Server) taken(ctx context.Context, agent string, b Bound) error {
	if err := syncDir(filepath.Join(Repo(s.Root, agent, b.Project), "refs", "heads")); err != nil {
		return fmt.Errorf("%w: refs/heads: %v", errUnsynced, err)
	}
	if r := s.cleared(ctx, ctlReq{Agent: agent, Project: b.Project, OID: b.OID}, false); r["ok"] != true {
		return fmt.Errorf("%w: its commits still count as unreviewed: %v", errUnsynced, r["error"])
	}
	return nil
}

// tookBundle reports, for a reconcile, whether repo.import's effect took place, and brings it to its end if so. From here on an exec of the
// row that comes late is refused, so a no stays right.
func (s *Server) tookBundle(ctx context.Context, r ctlReq, b Bound) (bool, error) {
	if err := startOp(s.store, r.ID, r.Name, s.Now().UnixMilli()); err != nil && !errors.Is(err, errOpSeen) {
		return false, err
	}
	if is, err := exists(s.Root, r.Agent, b.Project); err != nil || !is {
		return false, err
	}
	if in, err := Contains(Repo(s.Root, r.Agent, b.Project), b.OID, "refs/heads/main"); err != nil || !in {
		return false, err
	}
	return true, s.taken(ctx, r.Agent, b)
}

// The way back (#1127): a person gets a branch of an agent's repo as a git bundle, and git fetch or git clone reads that. Nothing changes
// here.

// packConfig bounds the memory of the git that packs the branch: an agent can push files that would take all that the service has.
var packConfig = []string{"-c", "pack.threads=2", "-c", "pack.windowMemory=128m", "-c", "core.bigFileThreshold=32m"}

// bundleSend answers bundle.send{agent, project, ref} on c. The first line is {ok, oid, tainted, reaches}: the branch's commit, whether the
// branch is tainted, and if not, whether it reaches a commit of a tainted push that nobody has reviewed. The bundle follows in frames
// (broker.Frame). The last line says whether it is whole. A refusal is the only line.
func (s *Server) bundleSend(ctx context.Context, r ctlReq, c net.Conn) map[string]any {
	if c == nil || !reAgent.MatchString(r.Agent) || !strings.HasPrefix(r.Ref, "refs/heads/") {
		return bad(errors.New("bad bundle.send"))
	}
	release, err := s.sendTurn.take(ctx, true)
	if err != nil {
		return bad(err)
	}
	defer release()
	err = s.sendBundle(ctx, r, c)
	var no *notTaken
	switch {
	case errors.As(err, &no):
		return map[string]any{"ok": false, "refused": no.word, "detail": no.text}
	case err != nil:
		return bad(err)
	}
	return ok()
}

func (s *Server) sendBundle(ctx context.Context, r ctlReq, c net.Conn) error {
	repo, name, branch := Repo(s.Root, r.Agent, r.Project), RepoName(r.Agent, r.Project), strings.TrimPrefix(r.Ref, "refs/heads/")
	itHas := func(l []string) string {
		if len(l) == 0 {
			return ". It has none"
		}
		slices.Sort(l)
		return ". It has: " + trunc(strings.Join(l, ", "), 400)
	}
	if is, err := exists(s.Root, r.Agent, r.Project); err != nil {
		return err
	} else if !is {
		var repos []string
		es, _ := os.ReadDir(filepath.Join(s.Root, r.Agent)) // none if it never had a repo
		for _, e := range es {
			if p, is := strings.CutSuffix(e.Name(), ".git"); is {
				repos = append(repos, p)
			}
		}
		return &notTaken{"no_repo", r.Agent + " has no repo " + r.Project + itHas(repos)}
	}
	tips, err := tips(ctx, repo, "refs/heads/")
	if err != nil {
		return err
	}
	if tips[r.Ref] == "" {
		var branches []string
		for ref := range tips {
			branches = append(branches, strings.TrimPrefix(ref, "refs/heads/"))
		}
		return &notTaken{"no_branch", name + " has no branch " + branch + itHas(branches)}
	}

	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	g, out, stderr, err := refGit(ctx, repo, append(slices.Clone(packConfig), "bundle", "create", "--quiet", "-", r.Ref)...)
	if err != nil {
		return err
	}
	// git packs in a child, which would go on without its parent
	g.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	g.Cancel = func() error { return syscall.Kill(-g.Process.Pid, syscall.SIGKILL) }
	if err := g.Start(); err != nil {
		return err
	}
	limit := bundleTime // read once: the timer's own goroutine can outlive this call
	stuck := time.AfterFunc(limit, func() { cancel(fmt.Errorf("nothing of the bundle moved for %v", limit)) })
	defer stuck.Stop()
	send := func(b []byte) error {
		stuck.Reset(limit)
		c.SetWriteDeadline(time.Now().Add(limit))
		if _, err := c.Write(b); err != nil {
			c.Close() // it can have a part of b, and nothing may follow that
			return err
		}
		return nil
	}
	begun := false
	err = func() error {
		in := bufio.NewReader(out)
		head, oid := "", "" // git's own head of the bundle names the commit: the branch can have moved since tips
		for !strings.HasSuffix(head, "\n\n") {
			line, err := in.ReadString('\n')
			if err != nil {
				return nil // git has ended, and says why
			}
			if id, ref, _ := strings.Cut(strings.TrimSpace(line), " "); ref == r.Ref {
				oid = id
			}
			head += line
		}
		if oid == "" { // the branch went after tips
			return &notTaken{"no_branch", name + " has no branch " + branch + " any more"}
		}
		// after that: a tainted push is in the store before it moves the branch
		refs, err := taintedRefs(s.store, name)
		if err != nil {
			return err
		}
		tainted, reach := slices.Contains(refs, r.Ref), reachNone
		if !tainted {
			if reach, err = s.cleanReach(r.Agent, r.Project, []string{oid}, tips, refs); err != nil {
				return err
			}
		}
		if err := send(replyLine(ok("oid", oid, "tainted", tainted, "reaches", reach != reachNone))); err != nil {
			return err
		}
		begun = true
		_, err = io.Copy(frames(send), io.MultiReader(strings.NewReader(head), in))
		return err
	}()
	if err != nil {
		cancel(err)
	}
	if werr := g.Wait(); werr != nil {
		err = cmp.Or(context.Cause(ctx), gitFailed("bundle", werr, string(bytes.TrimSpace(stderr.Bytes()))))
	} else if err == nil && !begun {
		err = errors.New("git made no bundle")
	}
	if begun { // rootd reads frames until this one
		err = cmp.Or(err, send(broker.Frame(nil)))
	}
	return err
}

// frames writes each piece as a frame.
type frames func([]byte) error

func (f frames) Write(b []byte) (int, error) { return len(b), f(broker.Frame(b)) }
