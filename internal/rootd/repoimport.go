package rootd

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"

	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// repo.import (§6.3, #974) makes a branch of a person's own clone main of an agent's repo. It is one call on rootd-admin.sock. After the
// request the client sends the branch as a git bundle. rootd puts that into a directory of git/ which has the id of the row to come. Then
// agentbox-git says what is in it (internal/git/bundle.go), and the row waits for an approver, who compares the commit with the clone.
// The effect is agentbox-git's, as that of a merge is (gitOp).
//
// The answer: {ok, oid, main, branch}, and with it {pending, h, commits, files} if main doesn't have oid yet, or {ok: false, reason, error}.
const opRepoImport = "repo.import"

// maxBundle is how many bytes a bundle may have: as many as a push. A var, so tests lower it.
var maxBundle = int64(git.MaxPushBytes)

func (s *server) importRepo(c net.Conn, p peer, r request, rest []byte) {
	s.keepsConn(c, p, r, func(v *openReview) (reply, func(), error) {
		rep, err := s.runRepoImport(v, p, r.Agent, r.Repo, io.MultiReader(bytes.NewReader(rest), fromClient{v}))
		return rep, func() {}, err
	})
}

func (s *server) runRepoImport(v *openReview, p peer, agent, repo string, in io.Reader) (rep reply, err error) {
	human, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return nil, fmt.Errorf("uid %d names no user on this box, so the approval can't name the human: %v", p.uid, err)
	}
	if !git.ValidProject(repo) {
		return nil, &reviewRefusal{"bad_repo", "a repo's name has 1 to 64 lower-case letters, digits, - and _, and begins with a letter or a digit"}
	}
	a, err := s.importsTo(agent)
	if err != nil {
		return nil, err
	}
	id := ids.New(ids.Pending)
	s.bundles.Store(id, true) // before its directory is there: clearBundles leaves that alone from now on
	defer s.bundles.Delete(id)
	defer func() {
		if rep["pending"] != nil {
			return
		}
		if err := s.dropBundle(id); err != nil {
			log.Printf("repo.import: %s stays until the next sweep: %v", id, err)
		}
	}()
	if rep, err = s.readBundle(v, id, agent, repo, in); err != nil || rep["commits"] == nil {
		return rep, err
	}
	s.agentMu.Lock() // no agent goes, and none takes its name, until the row is there
	defer s.agentMu.Unlock()
	if now, err := s.importsTo(agent); err != nil || now.N != a.N {
		return nil, cmp.Or[error](err, &reviewRefusal{word: "no_agent"})
	}
	o, _ := ops.Lookup(opRepoImport)
	bound := map[string]any{"project": repo, "branch": rep["branch"], "oid": rep["oid"], "dstOid": rep["main"], "commits": rep["commits"], "files": rep["files"]}
	maps.Copy(rep, s.humanPRow(id, nil, o, human.Username, agent, map[string]any{"agent": agent, "repo": repo, "oid": rep["oid"]}, bound, nil, 0))
	return rep, nil
}

// importsTo is the agent that an import is for, while the box takes one.
func (s *server) importsTo(agent string) (accounts.Agent, error) {
	if s.fenced.Load() {
		return accounts.Agent{}, &reviewRefusal{word: "quota_fence"}
	}
	a, err := accounts.Lookup(s.db, agent)
	if errors.Is(err, accounts.ErrNotFound) {
		err = &reviewRefusal{word: "no_agent"}
	}
	return a, err
}

// readBundle puts what comes from in where agentbox-git looks for the bundle of row id, and gives what it says of that.
func (s *server) readBundle(v *openReview, id, agent, repo string, in io.Reader) (reply, error) {
	if err := s.putBundle(id, in); err != nil {
		return nil, err
	}
	why := func(err error) error {
		var no *reviewRefusal
		if errors.As(err, &no) {
			return err
		}
		return cmp.Or[error](context.Cause(v.ctx), &reviewRefusal{"git_unavailable", escaped(masked(err.Error()))})
	}
	g, err := openGit(v.ctx)
	if err != nil {
		return nil, why(err)
	}
	defer g.close()
	m, err := g.ask(map[string]any{"call": "bundle.check", "agent": agent, "project": repo, "id": id}, maxReply)
	if err != nil {
		return nil, why(err)
	}
	branch, _ := m["branch"].(string)
	oid, _ := m["oid"].(string)
	main, _ := m["main"].(string)
	if !git.ValidOID(oid) || main != "" && !git.ValidOID(main) || branch == "" {
		return nil, why(notRight("commit"))
	}
	rep := reply{"ok": true, "branch": branch, "oid": oid, "main": main}
	if m["has"] == true {
		return rep, nil // without the numbers
	}
	for _, k := range []string{"commits", "files"} {
		if rep[k], err = number(m, k); err != nil {
			return nil, why(err)
		}
	}
	return rep, nil
}

// inGit does step in git/, where no path leads out of. agentbox-git owns that directory, and could have put anything there.
func (s *server) inGit(step func(root *os.Root) error) error {
	root, err := os.OpenRoot(filepath.Join(s.attachRoot(), "git"))
	if err != nil {
		return err
	}
	defer root.Close()
	return step(root)
}

func (s *server) putBundle(id string, in io.Reader) error {
	return s.inGit(func(root *os.Root) error {
		fi, err := root.Stat(".")
		if err != nil {
			return err
		}
		dir := filepath.Join(git.IncomingName, id)
		file := filepath.Join(dir, git.BundleName)
		if err := root.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		f, err := root.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		n, err := io.Copy(f, io.LimitReader(in, maxBundle+1))
		switch {
		case err != nil:
			return err
		case n == 0:
			return &reviewRefusal{"no_bundle", "nothing came. If git bundle create printed an error on your laptop, that is why"}
		case n > maxBundle:
			return &reviewRefusal{"too_large", fmt.Sprintf("the bundle has more than %d MiB, and the box takes no more, as in a push", maxBundle>>20)}
		}
		owner := fi.Sys().(*syscall.Stat_t)
		for _, p := range []string{git.IncomingName, dir, file} {
			if err := root.Lchown(p, int(owner.Uid), int(owner.Gid)); err != nil {
				return err
			}
		}
		return f.Close()
	})
}

func (s *server) dropBundle(id string) error {
	return s.inGit(func(root *os.Root) error { return root.RemoveAll(filepath.Join(git.IncomingName, id)) })
}

// clearBundles removes the directory of each import that is over: its row has ended, or rootd did before the row was there.
func (s *server) clearBundles() {
	err := s.inGit(func(root *os.Root) error {
		es, err := fs.ReadDir(root.FS(), git.IncomingName)
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		for _, e := range es {
			if _, open := s.bundles.Load(e.Name()); open {
				continue
			}
			// a row that is there now was there before its import stopped being open, so this can't miss one
			rows, rerr := s.pendingRows(`id=? AND state IN ('pending', 'approved', 'executing')`, e.Name())
			if rerr == nil && len(rows) == 0 {
				rerr = root.RemoveAll(filepath.Join(git.IncomingName, e.Name()))
			}
			err = errors.Join(err, rerr)
		}
		return err
	})
	if err != nil {
		log.Printf("the bundles of ended imports: %v; the next sweep tries again", err)
	}
}
