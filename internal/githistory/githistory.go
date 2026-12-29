// Package githistory lists what only the git dirs of a workspace hold (ARCHITECTURE.md §7, #964): each commit that is new since the last
// review, with its patch, what is staged and in no file, and new tags. A task wrote all of that, so nothing is read before it was checked:
// each object has to be what its name says, and each directory that an index names has to be the one that the staged files give. git does
// the reading, in a git dir of our own that borrows only the objects and the index, so no setting of the workspace counts.
//
// It runs in depcheck's unit, which has no network and can read these two trees alone.
package githistory

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/git"
)

// gitTime is what one git may take, and what one commit may take of the git that reads it. depcheck's unit ends after 5 minutes, and then there
// is no answer at all. So a run ends before that by itself: past checkTime it checks nothing more, past textTime it makes no more texts, and
// past readTime no git reads. A git dir that it hasn't checked by then is unread, and a commit without a text is left out. (vars: tests shorten them)
var (
	gitTime   = 2 * time.Minute
	checkTime = 3 * time.Minute
	textTime  = 4 * time.Minute
	readTime  = textTime + 30*time.Second
)

// ourConfig is all that git reads of settings. A pack is checked against its index alone, and with one more thread or with blobs of over 1 MiB
// in memory that takes hundreds of MB. From a split index git leaves out a name that one of its two checks of names refuses, and goes on. Both are
// on here, so whatever another git could leave out is missing in what this one lists.
const ourConfig = `[core]
	repositoryformatversion = 0
	bare = true
	commitGraph = false
	multiPackIndex = false
	bigFileThreshold = 1m
	protectHFS = true
	protectNTFS = true
[pack]
	threads = 2
`

// run is one Report.
type run struct {
	own   string // our git dir
	said  io.Writer
	begin time.Time
	end   time.Time // of all gits
	packs map[string]checked
	open  *reader // the last one

	// what history starts anew
	news     map[oid]*commit
	notShown int64
	sums     int64 // what is left of maxSums,
	compared int64 // of maxCompared
	looks    int   // and of maxLooks
}

// Report compares the git dirs of the tree at snapshot with those of the one at base, an empty directory if there is none. cleared are
// commits that a human signed for with a branch: what they reach is only counted. What makes a git dir unread is for the log, on said.
func Report(base, snapshot string, cleared []string, said io.Writer) (*depreport.History, error) {
	r, end, err := newRun(said)
	if err != nil {
		return nil, err
	}
	defer end()
	was, err := repos(base, r.end)
	if err != nil {
		return nil, err
	}
	now, err := repos(snapshot, r.end)
	if err != nil {
		return nil, err
	}
	var old known
	all := slices.Concat(was.stores, now.stores)
	slices.SortStableFunc(all, func(a, b *store) int { return cmp.Compare(a.size, b.size) }) // so a large one takes no time from the small ones
	for _, s := range all {
		r.check(s)
		if s.in == was { // an unread one has no commits, which can only make the lists longer
			old.commits, old.tags = append(old.commits, s.commits...), append(old.tags, s.tags...)
			s.commits, s.tags, s.trees = nil, nil, nil
			continue
		}
		for _, p := range s.users {
			switch {
			case s.unread == "":
				r.checkIndex(now, p)
			case &p.own == s:
				p.fail(s.unread, s.at)
			default:
				p.fail(s.unread, "")
			}
		}
		s.trees, s.treeSet = nil, nil
	}
	for _, l := range []*[]oid{&old.commits, &old.tags} {
		slices.SortFunc(*l, oid.compare)
		*l = slices.Compact(*l)
	}
	for _, p := range now.repos {
		if p.unread != "" {
			r.tell("snapshot %q is unread: %s %q", p.dir, p.unread, p.at)
		}
	}
	for r.end = r.begin.Add(readTime); ; {
		h, err := r.history(was, now, &old, cleared)
		if err == nil {
			return h, nil
		}
		var bad *failure
		if !errors.As(err, &bad) {
			return nil, err
		}
		r.tell("snapshot %q: %v", bad.store.name, err)
		late := r.left() <= 0
		for _, p := range now.repos { // git stopped in the middle, so everything is listed again, without these
			if late || p.store() == bad.store {
				p.fail(depreport.GitFailed, "")
			}
		}
	}
}

// newRun makes our own git dir. end removes it.
func newRun(said io.Writer) (r *run, end func(), err error) {
	own, err := os.MkdirTemp("", "githistory")
	if err != nil {
		return nil, nil, err
	}
	for _, dir := range []string{"refs", "objects/pack"} {
		err = cmp.Or(err, os.MkdirAll(filepath.Join(own, dir), 0o700))
	}
	for name, text := range map[string]string{"HEAD": "ref: refs/heads/none\n", "config": ourConfig} {
		err = cmp.Or(err, os.WriteFile(filepath.Join(own, name), []byte(text), 0o600))
	}
	r = &run{own: own, said: said, begin: time.Now(), packs: map[string]checked{}}
	r.end = r.begin.Add(checkTime)
	end = func() {
		r.close()
		os.RemoveAll(own)
	}
	if err != nil {
		end()
	}
	return r, end, err
}

// failure is the error of a git that stopped while it read objects.
type failure struct {
	store *store
	error
}

func (f *failure) Unwrap() error { return f.error }

// left is what a git that starts now may take.
func (r *run) left() time.Duration { return min(gitTime, time.Until(r.end)) }

// tell writes a line for the log.
func (r *run) tell(format string, args ...any) { fmt.Fprintf(r.said, format+"\n", args...) }

// command is git with args, on the objects at objects.
func (r *run) command(ctx context.Context, objects string, args ...string) *exec.Cmd {
	c := exec.CommandContext(ctx, "git", args...)
	c.Dir = r.own
	c.Env = git.Env("GIT_DIR="+r.own, "GIT_OBJECT_DIRECTORY="+objects)
	return c
}

// ours is our own directory of objects, which has none.
func (r *run) ours() string { return filepath.Join(r.own, "objects") }

// objects is where git finds the objects of s. It doesn't start without a directory.
func (r *run) objects(s *store) string {
	if !s.there {
		return r.ours()
	}
	return s.path
}

// git runs git and gives read all that it prints. Of an error, why is what it makes of a git dir: bad if git itself or read says that
// something is wrong, and GitFailed if git was stopped or didn't start.
func (r *run) git(bad, objects string, env []string, read func(io.Reader) error, args ...string) (why string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.left())
	defer cancel()
	c, said := r.command(ctx, objects, args...), &strings.Builder{}
	c.Env, c.Stderr = append(c.Env, env...), &start{to: said, left: 1000}
	out, err := c.StdoutPipe()
	if err == nil {
		err = c.Start()
	}
	if err != nil {
		return depreport.GitFailed, err
	}
	wrong := read(out)
	if wrong != nil {
		cancel()
	}
	err = c.Wait()
	var exit *exec.ExitError
	switch {
	case wrong != nil && ctx.Err() == context.Canceled:
		return bad, fmt.Errorf("git %s: %w", args[0], wrong)
	case errors.As(err, &exit) && exit.ExitCode() > 0:
		return bad, fmt.Errorf("git %s: %w: %s", args[0], err, said)
	case err != nil:
		return depreport.GitFailed, fmt.Errorf("git %s: %w", args[0], err)
	}
	return "", nil
}

// start takes the first bytes of what is written to it.
type start struct {
	to   io.Writer
	left int
}

func (s *start) Write(b []byte) (int, error) {
	n := min(len(b), s.left)
	s.left -= n
	s.to.Write(b[:n])
	return len(b), nil
}

// oid is the id of an object.
type oid [20]byte

func (o oid) String() string { return hex.EncodeToString(o[:]) }

func (o oid) compare(b oid) int { return slices.Compare(o[:], b[:]) }

// parse is the id that s has.
func parse(s string) (o oid, ok bool) {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != len(o) {
		return o, false
	}
	return oid(b), true
}

// has reports whether the sorted list l has o.
func has(l []oid, o oid) bool {
	_, ok := slices.BinarySearchFunc(l, o, oid.compare)
	return ok
}

// known is what the base's git dirs hold.
type known struct{ commits, tags []oid }
