package git

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"slices"
)

// ImportName is where rootd puts the copy of another box's git/, under this one's, while it imports an export of that box (#117). No agent
// can have that name.
const ImportName = ".import"

// importRepo answers repo.import{agent, project, undo}: agent's repo project gets the branches that the copy of the other box has, and
// nothing else of it. It fetches them, as git takes care that a repo which isn't trusted can be fetched from: no setting and no hook of
// the copy counts here. Every branch is tainted. What a review of one shows is what nobody had reviewed on the other box, so the commits
// that this box's tainted_commits lists come from that one's.
//
// No agent exists on this box until rootd has imported everything, so nobody reads a repo meanwhile. A call drops first what an earlier one
// made of this repo, and with undo that is all it does. One whose rootd is gone when its turn comes does nothing, or it could make the repo
// after its undo.
func (s *Server) importRepo(ctx context.Context, agent, project string, undo bool, gone func() bool) (branches int, err error) {
	from := filepath.Join(s.Root, ImportName)
	if !Exists(from, agent, project) { // or a bad name
		return 0, errors.New("the import has no such repo")
	}
	s.importMu.Lock() // an undo waits for the call whose connection has ended
	defer s.importMu.Unlock()
	if gone() {
		return 0, errHungUp
	}
	repo, name := Repo(s.Root, agent, project), RepoName(agent, project)
	made, err := filepath.Glob(filepath.Join(filepath.Dir(repo), unmade(project)+"*"))
	for _, d := range append(made, repo) {
		err = cmp.Or(err, os.RemoveAll(d))
	}
	if err = cmp.Or(err, forget(s.store, name)); err != nil || undo {
		os.Remove(filepath.Dir(repo)) // which works for the agent's last one
		return 0, err
	}
	if err := CreateRepo(s.Root, agent, project); err != nil {
		return 0, err
	}
	if _, err := run(ctx, repo, nil, "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--no-auto-maintenance", Repo(from, agent, project),
		"+refs/heads/*:refs/heads/*"); err != nil {
		return 0, err
	}
	tips, err := Tips(repo)
	if err != nil {
		return 0, err
	}
	old, err := OpenStore(from)
	if err != nil {
		return 0, err
	}
	defer old.Close()
	deleted, err := taintedRefs(old, name) // a tainted branch that is gone keeps its row
	if err != nil {
		return 0, err
	}
	commits, err := column(old, `SELECT oid FROM tainted_commits WHERE repo=?`, name)
	if err != nil {
		return 0, err
	}
	refs := slices.Compact(slices.Sorted(slices.Values(slices.AppendSeq(deleted, maps.Keys(tips)))))
	for _, ref := range refs {
		if err := ctx.Err(); err != nil {
			return 0, err
		}
		if err := s.Audit.Send(map[string]any{"type": "TAINT", "subject": RefSubject(agent, project, ref), "source": "import"}); err != nil {
			return 0, err
		}
	}
	return len(tips), markTainted(s.store, name, "import", refs, commits, s.Now().UnixMilli())
}
