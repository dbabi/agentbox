package rootd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os/user"
	"strconv"

	"agentbox/internal/broker"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// repo.export (§6.3, #1127) gives a person a branch of an agent's repo as a git bundle, which git fetch takes into their own clone. It is
// one call on rootd-admin.sock. agentbox-git makes the bundle (internal/git/bundle.go). An admin can read every branch anyway and the box
// stays as it is, so no approver signs this. Before the first byte goes out, the audit log has who takes which commit.
//
// The answer: {ok, oid, tainted, reaches, stream}, the bundle in frames, and {ok} once it is whole. Or {ok: false, reason, error}, which can also
// come after the frames.
const opRepoExport = "repo.export"

func (s *server) exportRepo(c net.Conn, p peer, r request) {
	s.keepsConn(c, p, r, func(v *openReview) (reply, func(), error) {
		return reply{"ok": true}, func() {}, s.runRepoExport(v, p, r.Agent, r.Repo, r.Branch)
	})
}

func (s *server) runRepoExport(v *openReview, p peer, agent, repo, branch string) error {
	human, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return fmt.Errorf("uid %d names no user on this box, so the audit log can't name the human: %v", p.uid, err)
	}
	if _, err := accounts.Lookup(s.db, agent); errors.Is(err, accounts.ErrNotFound) {
		return &reviewRefusal{word: "no_agent"}
	} else if err != nil {
		return err
	}
	g, err := openGit(v.ctx)
	if err != nil {
		return v.gitErr(err)
	}
	defer g.close()
	m, err := g.ask(map[string]any{"call": "bundle.send", "agent": agent, "project": repo, "ref": "refs/heads/" + branch}, maxReply)
	if err != nil {
		return v.gitErr(err)
	}
	oid, _ := m["oid"].(string)
	tainted, said := m["tainted"].(bool)
	reaches, both := m["reaches"].(bool)
	if !git.ValidOID(oid) || !said || !both {
		return v.gitErr(notRight("commit"))
	}
	o, _ := ops.Lookup(opRepoExport)
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": o.Name, "origin": "admin", "chain": []string{"human:" + human.Username}, "agent": agent,
		"args": ops.Classify(o.Args, map[string]any{"agent": agent, "repo": repo, "branch": branch, "oid": oid})}); err != nil {
		return fmt.Errorf("audit: the INTENT was not ACKed, nothing was sent: %v", err)
	}
	err = v.stream(reply{"ok": true, "oid": oid, "tainted": tainted, "reaches": reaches, "stream": true}, func(out io.Writer) error {
		_, err := broker.CopyFrames(out, g.in)
		if err == nil {
			_, err = g.answer(maxReply) // whether that was all
		}
		return err
	})
	status, detail := "executed", ""
	if err != nil {
		err = v.gitErr(err)
		status, detail = "failed", trunc(err.Error(), 1024)
	}
	if aerr := s.audit(map[string]any{"type": "RESULT", "opId": op, "status": status, "detail": detail}); aerr != nil {
		log.Printf("repo.export of %s/%s: RESULT not audited: %v", agent, repo, aerr) // the INTENT says who has the commit
	}
	return err
}

// gitErr is why a call to agentbox-git for v failed, as v's client may see it.
func (v *openReview) gitErr(err error) error {
	var no *reviewRefusal
	switch {
	case errors.As(err, &no), errors.Is(err, errHungUp):
		return err
	case v.ctx.Err() != nil:
		return context.Cause(v.ctx)
	}
	return &reviewRefusal{"git_unavailable", escaped(masked(err.Error()))}
}
