package rootd

import (
	"log"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/ops"
)

// resolved is what the resolver found for an op: the item it names, in the caller's own namespace.
type resolved struct {
	remote remoteRow
	// project is repo.merge's local repo, by its name
	project string
}

// owned is each op that names an owned item (§5.2 Resolution): the arg that names it, and its kind. A pending row is
// ask.status's, looked up by the task.
var owned = map[string][2]string{
	"repo.push": {"remote", "remote"}, "gh.pr.create": {"remote", "remote"}, "gh.pr.comment": {"remote", "remote"},
	"gh.issue.comment": {"remote", "remote"}, "gh.issue.read": {"remote", "remote"}, "gh.pr.read": {"remote", "remote"},
	"repo.merge": {"p", "project"}, "workspace.restore": {"id", "snapshot"}, "ask.status": {"id", "pending"},
}

// resolve is the one resolver (§5.2 Resolution, §5.6 leak rule 3): remotes, projects and snapshots are looked up by
// the task's own agent, pending rows by the task. A missing item and another owner's are one lookup and one
// NOT_FOUND_OR_NOT_OWNED, which leaves at receipt + 200 ms. A project is in agentbox-git's git/, so a quote skips that
// lookup, which can only refuse, as it skips the lookup of an item its partial args leave out. Rows come from
// rootd.db's read pool, so a miss waits on the one writer only for its task_denials row (#26).
func (s *server) resolve(c *bindCtx, name string, args map[string]any) reply {
	item, ok := owned[name]
	if !ok || c.absent(args, item[0]) {
		return nil
	}
	id, x := str(args, item[0]), 0
	miss := func() reply {
		return deny(ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: name, By: "floor"}), "floor.resolve")
	}
	switch item[1] {
	case "remote":
		var found bool
		if c.res.remote, found = s.remote(id, c.row.agent); !found {
			return miss()
		}
		return nil
	case "project":
		if !git.ValidProject(id) {
			return miss()
		}
		if c.skipped("refuse") {
			c.res.project = id
			return nil
		}
		rep, err := s.gitOK(map[string]any{"call": "repo.check", "agent": c.row.agent, "project": id}, time.Minute)
		if err != nil {
			log.Printf("%s task %s: repo.check: %v", name, c.row.task, err)
			return deny(ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: name, By: "forwarder"}), "floor.git_unavailable")
		}
		if rep["exists"] != true {
			return miss()
		}
		c.res.project = id
		return nil
	case "snapshot":
		if s.reader().QueryRow(`SELECT 1 FROM workspace_snapshots WHERE id=? AND agent=?`, id, c.row.agent).Scan(&x) != nil {
			return miss()
		}
	case "pending":
		if s.reader().QueryRow(`SELECT 1 FROM pending WHERE id=? AND task=?`, id, c.row.task).Scan(&x) != nil {
			return miss()
		}
	}
	return nil
}
