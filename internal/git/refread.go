package git

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"agentbox/internal/gitdir"
)

// The calls of a branch's review (§7 Clearing taint, #956): what a tainted branch holds since it was last clean. ref.open names
// two commits, and every other call reads by a commit's or a blob's id, so a push meanwhile changes no answer. They compare the
// trees themselves: git diff says only that a file with a NUL byte differs, and git archive leaves out what the branch's own
// .gitattributes names.
const (
	refPage    = 1<<20 - 1<<10 // a list in one reply line, of which rootd reads 1 MiB
	refCommits = 1000          // the most commits in one ref.log
	refBlob    = 1 << 20       // the largest blob that ref.blob sends
)

// vars: tests shorten and lower them
var (
	refTime = 2 * time.Minute // what one git of theirs may take
	refWalk = 4 << 20         // the ids of commits and parents that ref.open reads: the Linux kernel's history has 2.7 million
)

// refRead answers one of them. ctx ends with its connection.
func (s *Server) refRead(ctx context.Context, r ctlReq, o *objects) map[string]any {
	release, err := s.refTurn.take(ctx, true)
	if err != nil { // nobody waits for the answer any more, and other reviews wait for their turn
		return bad(err)
	}
	defer release()
	if r.After < 0 {
		return bad(errors.New("bad after"))
	}
	if r.Call == "ref.list" {
		return s.refList(ctx, r.Agent, r.Project, r.Ref)
	}
	if is, err := exists(s.Root, r.Agent, r.Project); err != nil {
		return bad(err)
	} else if !is {
		return bad(errNoRef)
	}
	repo, name := Repo(s.Root, r.Agent, r.Project), RepoName(r.Agent, r.Project)
	if r.Call == "ref.open" {
		return s.refOpen(ctx, repo, name, r.Ref)
	}
	id, other := r.OID, r.Base
	if r.Call == "ref.files" {
		id, other = r.To, r.From
	}
	if !ValidOID(id) || other != "" && !ValidOID(other) {
		return bad(errors.New("bad oid"))
	}
	switch r.Call {
	case "ref.log":
		return s.refLog(ctx, o, repo, name, other, id, r.After, r.Limit)
	case "ref.files":
		return refFiles(ctx, o, repo, other, id, r.After)
	}
	return refBlobOf(ctx, o, repo, id, r.Sum)
}

// errNoRef is ref.open's answer for a repo or a branch that isn't there.
var errNoRef = errors.New("no_ref")

// errEnough ends what reads from a git that has more to say.
var errEnough = errors.New("enough")

// refGit is a git that only reads repo, until ctx ends. It hasn't started yet.
func refGit(ctx context.Context, repo string, args ...string) (c *exec.Cmd, out io.Reader, stderr *bytes.Buffer, err error) {
	c, stderr = exec.CommandContext(ctx, "git", append([]string{"-C", repo}, args...)...), &bytes.Buffer{}
	// a replace ref would show another object than a fetch gives
	c.Env, c.Stderr = Env(append(configEnv(gitConfig), "GIT_NO_REPLACE_OBJECTS=1")...), stderr
	out, err = c.StdoutPipe()
	return c, out, stderr, err
}

// objects is the git cat-file --batch that the ref.* calls of one connection share, from the first of them on: a review can ask for
// 100,000 objects, and a git for each would take minutes.
type objects struct {
	*gitdir.Objects
	repo string
	kill context.CancelFunc
	wait func() (stderr string)
}

// tooSlow is the error of what one git can't read in refTime. Another try takes as long, so it is one of too much.
func tooSlow() error {
	return gitdir.TooMuch(fmt.Sprintf("takes too long to read (agentbox stops a git after %v)", refTime))
}

// read has get read objects of repo, for refTime at most. If get fails, the git ends too: get can have left an answer half read.
func (o *objects) read(ctx context.Context, repo string, get func(ctx context.Context) error) error {
	if o.repo != repo {
		o.close()
		if err := o.start(repo); err != nil {
			return err
		}
	}
	ctx, cancel := context.WithTimeout(ctx, refTime)
	defer cancel()
	stop := context.AfterFunc(ctx, o.kill)
	err := get(ctx)
	inTime := stop()
	if err == nil && inTime {
		return nil
	}
	switch stderr := o.close(); {
	case err == nil || errors.Is(err, errEnough):
		return nil
	case !inTime:
		return tooSlow()
	default:
		return gitFailed("cat-file", err, stderr)
	}
}

// gitFailed is why a git command failed, with what it said on its standard error.
func gitFailed(command string, err error, stderr string) error {
	if stderr != "" {
		stderr = ": " + stderr
	}
	return fmt.Errorf("git %s: %w%s", command, err, stderr)
}

func (o *objects) start(repo string) error {
	ctx, kill := context.WithCancel(context.Background())
	c, out, stderr, err := refGit(ctx, repo, "cat-file", "--batch")
	in, inErr := c.StdinPipe()
	if err = cmp.Or(err, inErr); err == nil {
		err = c.Start()
	}
	if err != nil {
		kill()
		return err
	}
	*o = objects{gitdir.NewObjects(in, out), repo, kill, func() string { c.Wait(); return string(bytes.TrimSpace(stderr.Bytes())) }}
	return nil
}

// close ends the git, if there is one, and gives what it said on its standard error.
func (o *objects) close() (stderr string) {
	if o.repo != "" {
		o.kill()
		stderr = o.wait()
	}
	*o = objects{}
	return stderr
}

// revs gives each every id that git rev-list prints for args, a commit after its parents. last is whether the id ends its line:
// with --parents, the ids of a commit's parents follow its own.
func revs(ctx context.Context, repo string, each func(id string, last bool) error, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, refTime)
	defer cancel()
	c, out, stderr, err := refGit(ctx, repo, append([]string{"rev-list", "--topo-order", "--reverse"}, args...)...)
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		return err
	}
	sc := bufio.NewScanner(out)
	sc.Split(func(b []byte, _ bool) (int, []byte, error) { // by id, not by line: a commit can have a million parents
		i := bytes.IndexAny(b, " \n")
		if i < 0 {
			return 0, nil, nil
		}
		return i + 1, b[:i+1], nil
	})
	for err == nil && sc.Scan() {
		w := sc.Text()
		err = each(w[:len(w)-1], w[len(w)-1] == '\n')
	}
	if err == nil {
		err = sc.Err()
	}
	late := ctx.Err() != nil
	if err != nil {
		cancel() // it may still be printing
	}
	ended := c.Wait()
	switch {
	case errors.Is(err, errEnough):
		return nil
	case late:
		return tooSlow()
	case err == nil:
		err = ended
	}
	if err != nil {
		return gitFailed("rev-list", err, string(bytes.TrimSpace(stderr.Bytes())))
	}
	return nil
}

// refOpen answers ref.open: the commit of the branch ref, its base, and how many commits it reaches that the base doesn't.
func (s *Server) refOpen(ctx context.Context, repo, name, ref string) map[string]any {
	m, err := tips(ctx, repo, ref)
	oid := m[ref]
	if err == nil && oid == "" {
		err = errNoRef
	}
	if err != nil {
		return bad(err)
	}
	base, err := s.refBase(ctx, repo, name, oid)
	if err != nil {
		return bad(err)
	}
	n := 0
	if err := revs(ctx, repo, func(string, bool) error { n++; return nil }, since(base, oid)...); err != nil {
		return bad(err)
	}
	return ok("oid", oid, "base", base, "commits", n)
}

// since names to rev-list the commits that oid reaches and base doesn't.
func since(base, oid string) []string {
	if base == "" {
		return []string{oid}
	}
	return []string{oid, "^" + base}
}

// refBase is the newest commit on oid's own line, its first parents, that reaches no commit which a tainted push brought into the
// repo name, or "" if each one does. A commit reaches one if it is one, or if a parent of it does.
func (s *Server) refBase(ctx context.Context, repo, name, oid string) (string, error) {
	reaches := map[string]string{} // the commits that do, and the first parent of each
	var batch [][]string           // commits that aren't looked up yet, each with its parents
	look := func() error {
		ids := make([]string, len(batch))
		for i, c := range batch {
			ids[i] = c[0]
		}
		tainted, err := taintedOf(s.store, name, ids)
		if err != nil {
			return err
		}
		for _, c := range batch {
			if !tainted[c[0]] && !slices.ContainsFunc(c[1:], func(p string) bool { _, does := reaches[p]; return does }) {
				continue
			}
			first := ""
			if len(c) > 1 {
				first = c[1]
			}
			reaches[c[0]] = first
		}
		batch = batch[:0]
		return nil
	}
	var line []string
	seen := map[string]bool{}
	n := 0
	err := revs(ctx, repo, func(id string, last bool) error {
		if n++; n > refWalk {
			return gitdir.TooMuch(fmt.Sprintf("has a history of over %d commits and parents", refWalk))
		}
		if len(line) > 0 && !seen[id] { // in another order a commit would count as clean before its tainted parent comes
			return fmt.Errorf("git listed the commit %s before its parent %s", line[0], id)
		}
		if line = append(line, id); !last {
			return nil
		}
		seen[line[0]] = true
		batch, line = append(batch, line), nil
		if len(batch) < 512 {
			return nil
		}
		return look()
	}, "--parents", oid)
	if err == nil {
		err = look()
	}
	if err != nil {
		return "", err
	}
	base := oid
	for first, does := reaches[base]; does; first, does = reaches[base] {
		base = first
	}
	return base, nil
}

// refLog answers ref.log: the commits that oid reaches and base doesn't, parents first, without the first after ones.
func (s *Server) refLog(ctx context.Context, o *objects, repo, name, base, oid string, after, limit int) map[string]any {
	limit = min(max(limit, 1), refCommits)
	var ids []string
	n := 0
	if err := revs(ctx, repo, func(id string, _ bool) error {
		if n++; n > after {
			ids = append(ids, id)
		}
		if len(ids) > limit {
			return errEnough
		}
		return nil
	}, since(base, oid)...); err != nil {
		return bad(err)
	}
	tainted, err := taintedOf(s.store, name, ids)
	if err != nil {
		return bad(err)
	}
	var p entries
	err = o.read(ctx, repo, func(context.Context) error {
		for _, id := range ids[:min(len(ids), limit)] {
			c, err := o.Commit(id)
			if err != nil {
				return err
			}
			if !p.add(refCommit(id, c, tainted[id])) {
				break
			}
		}
		return nil
	})
	return p.reply("commits", len(ids) > len(p.list), err)
}

// refCommit is a commit as ref.log sends it.
func refCommit(id string, c gitdir.Commit, tainted bool) map[string]any {
	m := map[string]any{"oid": id, "parents": append([]string{}, c.Parents...), "tainted": tainted}
	if c.AllParents > len(c.Parents) {
		m["parentsSize"] = c.AllParents
	}
	who, when := c.Author.Text, ""
	if !c.Author.Cut() {
		who, when = gitdir.Ident(who)
	}
	m["authorTime"] = when
	putText(m, "author", who, c.Author.Size-int64(len(c.Author.Text)-len(who)))
	if c.Committer != c.Author {
		putText(m, "committer", c.Committer.Text, c.Committer.Size)
	}
	if c.Headers.Size > 0 {
		putText(m, "headers", c.Headers.Text, c.Headers.Size)
	}
	putText(m, "message", c.Message.Text, c.Message.Size)
	return m
}

// refFiles answers ref.files: the paths that the commits from and to don't have alike, or all of to's without a from.
func refFiles(ctx context.Context, o *objects, repo, from, to string, after int) map[string]any {
	var p entries
	n, more := 0, false
	err := o.read(ctx, repo, func(ctx context.Context) error {
		var trees [2]string
		for i, id := range [2]string{from, to} {
			if id == "" {
				continue
			}
			c, err := o.Commit(id)
			if err != nil {
				return err
			}
			trees[i] = c.Tree
		}
		return o.Changes(trees[0], trees[1], func(c gitdir.Change) error {
			if n++; n > after && !p.add(refFile(c)) {
				more = true
				return errEnough
			}
			return ctx.Err()
		})
	})
	return p.reply("files", more, err)
}

// refFile is a path as ref.files sends it. The modes are octal, as git writes them, and a side that lacks the path has none.
func refFile(c gitdir.Change) map[string]any {
	m := map[string]any{"status": "changed"}
	if c.OldID == "" {
		m["status"] = "added"
	} else {
		m["oldMode"], m["oldOid"] = strconv.FormatUint(uint64(c.OldMode), 8), c.OldID
	}
	if c.NewID == "" {
		m["status"] = "deleted"
	} else {
		m["newMode"], m["newOid"] = strconv.FormatUint(uint64(c.NewMode), 8), c.NewID
	}
	putText(m, "path", c.Path.Text, c.Path.Size)
	return m
}

// refBlobOf answers ref.blob: a blob, or the size of one that is too large to send, with its SHA-256 if sum asks for that. A push
// of a few MB can hold a blob of many GB, so the caller sees the size first.
func refBlobOf(ctx context.Context, o *objects, repo, oid string, sum bool) map[string]any {
	out := ok()
	if err := o.read(ctx, repo, func(context.Context) error {
		size, r, err := o.Blob(oid)
		if err != nil {
			return err
		}
		out["size"] = size
		switch {
		case size <= refBlob:
			out["data"], err = io.ReadAll(r) // JSON has it as base64
		case sum:
			h := sha256.New()
			_, err = io.Copy(h, r)
			out["sha256"] = hex.EncodeToString(h.Sum(nil))
		default:
			err = errEnough // another git is quicker than to read on to the end of this one's answer
		}
		return err
	}); err != nil {
		return bad(err)
	}
	return out
}

// refList answers ref.list: agent's branches that a tainted push or merge updated and that are still there, by project and name. A
// page starts after ref of project, so a branch that is deleted meanwhile moves no other out of the list.
func (s *Server) refList(ctx context.Context, agent, project, ref string) map[string]any {
	if !reAgent.MatchString(agent) {
		return bad(errors.New("bad agent"))
	}
	repos, err := taintedRepos(s.store, agent)
	if err != nil {
		return bad(err)
	}
	var p entries
	for _, in := range repos {
		if in < project {
			continue
		}
		if is, err := exists(s.Root, agent, in); err != nil {
			return bad(err)
		} else if !is {
			continue
		}
		refs, err := taintedRefs(s.store, RepoName(agent, in))
		if err != nil {
			return bad(err)
		}
		tips, err := tips(ctx, Repo(s.Root, agent, in), "refs/")
		if err != nil {
			return bad(err)
		}
		for _, r := range refs {
			oid := tips[r]
			if oid == "" || in == project && r <= ref {
				continue
			}
			if !p.add(map[string]any{"project": in, "ref": r, "oid": oid}) {
				return p.reply("refs", true, nil)
			}
		}
	}
	return p.reply("refs", false, nil)
}

// entries is the list of a reply, which has to fit into one line that rootd reads.
type entries struct {
	list []json.RawMessage
	size int
}

// add puts v at the end, unless the line has no room for it.
func (p *entries) add(v any) bool {
	b := bytes.TrimSpace(replyLine(v))
	if p.size+len(b)+1 > refPage {
		return false
	}
	p.list, p.size = append(p.list, b), p.size+len(b)+1
	return true
}

// reply is the answer with the list as name. more is whether there are entries after its last one.
func (p *entries) reply(name string, more bool, err error) map[string]any {
	if err != nil {
		return bad(err)
	}
	out := ok(name, append([]json.RawMessage{}, p.list...))
	if more {
		out["more"] = true
	}
	return out
}

// putText sets name in m to a text of a task's. One that isn't UTF-8 goes as base64, in name+"B64", so whoever shows it escapes
// the bytes that are there. size is what all of it has: a text that is cut has that in name+"Size".
func putText(m map[string]any, name, text string, size int64) {
	if size > int64(len(text)) {
		m[name+"Size"] = size
	}
	if !utf8.ValidString(text) {
		name, text = name+"B64", base64.StdEncoding.EncodeToString([]byte(text))
	}
	m[name] = text
}
