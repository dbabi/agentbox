package rootd

import (
	"cmp"
	"context"
	"io/fs"
	"log"
	"maps"
	"path"
	"slices"
	"time"

	"agentbox/internal/gitdir"
	"agentbox/internal/shown"
)

// The review of a workspace doesn't show a second time what a human has read in the review of a branch (#959). A task that pushed a
// branch mostly leaves the same files in its workspace, in a repository whose HEAD stands at the commit that it pushed. Each file there
// that is as in that commit shows as one of a count. The approval names it and counts it as before.

// sameWait is how long agentbox-git may take for all that a review asks it about such commits. The files that it hasn't answered for by
// then show like any others. A var: tests shorten it.
var sameWait = 3 * time.Minute

// outMax is how many files rootd remembers of a page that leaves their content out. A var: tests lower it.
var outMax = 1000

// readPage is what the page of a branch had.
type readPage struct {
	oid string          // its commit
	out map[string]bool // the files whose content it left out; nil if they are more than outMax
}

// readCommit is a commit that a human has read, in the review of a branch.
type readCommit struct {
	branch
	when string
	out  map[string]bool // the files that nobody has read, nor signed for
}

// readBefore is what of S a human has read already.
type readBefore struct {
	commits   map[string]readCommit
	sameTrees []*sameTree
	inCommit  map[string]sameFile // the changed files of S that are in the commit of their work tree, by their path in S
	done      func()              // it closes the connection to agentbox-git
}

// sameTree is a work tree of S whose HEAD stands at a readCommit.
type sameTree struct {
	dir   string
	at    string // the commit, and when a human read it
	git   *refReading
	files int64 // that show as a count alone
}

// sameFile is what the commit has in the place of a file.
type sameFile struct {
	*sameTree
	mode fs.FileMode
	id   string
}

// readCommits are the commits of agent's branches that a human has read, by their ids: each that a signed clear names, and those that
// the command of v has just shown. Who signed the clear has also typed how many files its page left out. Nobody has for the others yet, so
// those files show again.
func (s *server) readCommits(v *openReview, agent string) (map[string]readCommit, error) {
	rows, err := s.db.Query(`SELECT json_extract(op, '$.args.subject'), json_extract(op, '$.args.contentId'), coalesce(approved_at, created_at)
		FROM pending WHERE agent = ? AND state = 'executed' AND json_extract(op, '$.name') = ? AND json_extract(op, '$.args.subject') LIKE 'ref:%' ORDER BY rowid`, agent, clearOp)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	commits := map[string]readCommit{}
	put := func(subject, oid, when string, out map[string]bool) {
		if b, is := branchOf(subject); is {
			commits[oid] = readCommit{b, when, out}
		}
	}
	pages := s.reviews.read(v)
	for _, subject := range slices.Sorted(maps.Keys(pages)) {
		if p := pages[subject]; p.out != nil {
			put(subject, p.oid, "whose changes you just reviewed", p.out)
		}
	}
	for rows.Next() {
		var subject, oid string
		var at int64
		if err := rows.Scan(&subject, &oid, &at); err != nil {
			return nil, err
		}
		put(subject, oid, "cleared on "+time.UnixMilli(at).UTC().Format(time.DateOnly), nil)
	}
	return commits, rows.Err()
}

// inCommits finds the work trees of S whose HEAD stands at a commit that a human has read, and which of the changed files that commit
// has too. What HEAD says is a task's, but it only chooses the commit to compare with.
func (r *reading) inCommits() error {
	var g *gitReader
	var failed error
	for _, dir := range slices.SortedFunc(maps.Keys(r.git[1]), order) {
		oid := r.git[1][dir].Commit()
		c, read := r.commits[oid]
		if path.Base(dir) != ".git" || !read {
			continue
		}
		if g == nil {
			var ctx context.Context
			ctx, r.done = context.WithTimeout(r.l.Ctx, sameWait)
			if g, failed = openGit(ctx); failed != nil {
				break
			}
			r.inCommit = map[string]sameFile{}
		}
		t := &sameTree{dir: path.Dir(dir), at: "commit " + oid + " of " + c.subject + ", " + c.when, git: &refReading{branch: c.branch, g: g, content: reviewContent}}
		r.sameTrees = append(r.sameTrees, t)
		failed = cmp.Or(failed, g.list(t.git.call("ref.files", "from", "", "to", oid), "files", func(m map[string]any) error {
			p, err := pathIn(m)
			if err != nil {
				return err
			}
			if p.Path.Cut() || c.out[p.Path.Text] || p.NewMode != gitdir.ModeFile|0o644 && p.NewMode != gitdir.ModeFile|0o755 {
				return nil
			}
			i, changed := slices.BinarySearchFunc(r.jobs, path.Join(t.dir, p.Path.Text), func(j job, rel string) int { return order(j.rel, rel) })
			if changed && r.jobs[i].class == project {
				r.inCommit[r.jobs[i].rel] = sameFile{t, shown.Mode(p.NewMode), p.NewID}
			}
			return nil
		}))
	}
	r.unsaid(failed)
	return nil
}

// unsaid notes that agentbox-git didn't say all that is as a human has read it.
func (r *reading) unsaid(err error) {
	if err != nil {
		log.Printf("taint.review: files that a human has read already can show again: agentbox-git: %s", escaped(masked(err.Error())))
	}
}

// asRead is the work tree of the file of j if a human has read that file: the commit has it with the mode of m and the bytes of sum, and
// nothing else about it is out of the ordinary. git's id for the bytes doesn't settle that, because two files can be made with the same one.
func (r *reading) asRead(j *job, m *meta, sum string) *sameTree {
	f, in := r.inCommit[j.rel]
	if !in || sum == "" || j.turned != asBefore || m.Mode != f.mode || [2]uint32{m.UID, m.GID} != r.owner || len(m.Attrs) > 0 {
		return nil
	}
	b, err := f.git.blob(f.id, true)
	if err != nil {
		r.unsaid(err)
		r.inCommit = nil // it isn't asked again
	}
	if b.Sum != sum {
		return nil
	}
	return f.sameTree
}
