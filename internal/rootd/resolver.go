package rootd

import (
	"errors"
	"log"
	"strings"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// resolved is what the resolver found for an op: the item it names, in the caller's own namespace.
type resolved struct {
	remote remoteRow
	// project is repo.merge's local repo, by its name
	project string
	// app is the app an app op or a file.write's path names (#746); M 0 is app.deploy's new app
	app accounts.App
	// snap is workspace.restore's snapshot, in the caller's own workspace (#30)
	snap snapRow
}

// snapRow is a workspace_snapshots row the resolver found: its id, kind, the task that made it and its tree digest.
type snapRow struct{ id, kind, task, tree string }

// owned is each op that names an owned item (§5.2 Resolution): the arg that names it, and its kind. A pending row is
// ask.status's, looked up by the task. An app is the arg of every app op, and file.write's path's first component.
var owned = map[string][2]string{
	"repo.push": {"remote", "remote"}, "gh.pr.create": {"remote", "remote"}, "gh.pr.comment": {"remote", "remote"},
	"gh.issue.comment": {"remote", "remote"}, "gh.issue.read": {"remote", "remote"}, "gh.pr.read": {"remote", "remote"},
	"repo.merge": {"p", "project"}, "workspace.restore": {"id", "snapshot"}, "ask.status": {"id", "pending"},
	"app.deploy": {"app", "app"}, "app.logs": {"app", "app"}, "app.remove": {"app", "app"}, "app.restart": {"app", "app"},
	"app.rollback": {"app", "app"}, "app.start": {"app", "app"}, "app.status": {"app", "app"}, "app.stop": {"app", "app"},
	"file.write": {"path", "app"},
}

// resolve is the one resolver (§5.2 Resolution, §5.6 leak rule 3): remotes, projects and apps are looked up by the
// task's own agent, snapshots by its workspace, pending rows by the task. A missing item and another owner's are one
// lookup and one NOT_FOUND_OR_NOT_OWNED, which leaves at receipt + 200 ms. An app is looked up by its owner's N, never its name, so a
// new agent of a removed agent's name has none of its apps (#746); app.deploy's miss is a new app, no denial. A project
// is in agentbox-git's git/, so a quote skips that lookup, which can only refuse, as it skips the lookup of an item its
// partial args leave out. Rows come from rootd.db's read pool, so a miss waits on the one writer only for its
// task_denials row (#26).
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
		// by the caller's current workspace subject, so a new agent of a removed agent's name finds none of its
		// snapshots, and never one that a failed snapshot's row keeps with no task (#30)
		r := snapRow{id: id}
		if s.reader().QueryRow(`SELECT kind, task, tree_digest FROM workspace_snapshots WHERE id=? AND workspace=? AND task IS NOT NULL`,
			id, accounts.WorkspaceSubject(c.row.agent, c.row.uid)).Scan(&r.kind, &r.task, &r.tree) != nil {
			return miss()
		}
		c.res.snap = r
	case "pending":
		if s.reader().QueryRow(`SELECT 1 FROM pending WHERE id=? AND task=?`, id, c.row.task).Scan(&x) != nil {
			return miss()
		}
	case "app":
		app := id
		if item[0] == "path" { // /srv/<app>/<rel>, as the path kind has it
			app, _, _ = strings.Cut(strings.TrimPrefix(id, "/srv/"), "/")
		}
		a, err := accounts.LookupApp(s.reader(), c.row.uid-accounts.UIDBase, app)
		switch {
		case err == nil:
			c.res.app = a
		case errors.Is(err, accounts.ErrNoApp) && name == "app.deploy":
		case errors.Is(err, accounts.ErrNoApp):
			return miss()
		default: // a store that can't be read is no miss: app.deploy would bind a new app
			log.Printf("%s task %s: app lookup: %v", name, c.row.task, err)
			return deny(floor(ops.EffectFailed, "", name), "floor.db")
		}
	}
	return nil
}
