package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
)

// A task undo is a signed workspace.restore (ARCHITECTURE.md §5.3 Snapshots carry taint, §5.4; #360). agentbox task
// undo makes a human-started P of the task's start snapshot that shows its kind and taint, the task that made it and a
// file-level diff against the live tree, and nothing changes until an approver signs it on the laptop: the phone never
// gets one (phoneEligible). Its executor holds the agent's task block from before its re-checks through RESULT, so no
// task or attach starts mid-restore, and recovery settles one a crash left by the live tree's digest, before rootd
// listens.

// taskUndo is task.undo{task} on rootd-admin.sock from user: the workspace.restore P of the task's start snapshot,
// {ok, pending, h}. It refuses what an undo refused before it was signed: a task with no start snapshot (pruned, or
// never taken), an agent gone or replaced, another undo of the agent in this process, a task, attach or leftover of
// the agent (the task block), and nested subvolumes, which taint the workspace (§4.1). It holds the task block only
// while it walks the two trees.
func (s *server) taskUndo(task, user string) reply {
	t := s.tasks
	if !ids.Is(ids.Task, task) {
		return fail("bad_task_id")
	}
	var snap, agent, ws, kind string
	err := s.db.QueryRow(`SELECT id, agent, workspace, kind FROM workspace_snapshots WHERE task=? AND kind='task-start'`, task).Scan(&snap, &agent, &ws, &kind)
	if errors.Is(err, sql.ErrNoRows) {
		return reply{"ok": false, "error": "no start snapshot for " + task + " (pruned after " + fmt.Sprint(KeepTaskStart) + " newer tasks, or never taken)"}
	}
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	acct, err := t.cfg.Accounts.Lookup(agent)
	if err != nil || accounts.WorkspaceSubject(acct.Name, int(acct.UID)) != ws {
		return reply{"ok": false, "error": "agent " + agent + " is gone or was replaced; its snapshots are archived"}
	}
	pre := ids.New(ids.Snap) // the pre-restore snapshot's id, which P binds
	release, err := t.hold(agent, "undo:"+pre)
	if err != nil {
		return reply{"ok": false, "error": "undo: " + err.Error()}
	}
	bound, epochs, err := s.bindRestore(acct, task, snap, ws, kind, pre)
	release()
	if err != nil {
		return reply{"ok": false, "error": "undo: " + err.Error()}
	}
	o, _ := ops.Lookup("workspace.restore")
	return s.humanP(o, user, agent, map[string]any{"id": snap}, bound, epochs)
}

// bindRestore is an undo's bound inputs and taint epochs (§5.2), under the agent's task block: no nested subvolume,
// the taint of the workspace and of snap:<snap> in the view of the task that made the snapshot, then the diff of the
// live tree against the snapshot's, whose digest the snapshot's row keeps. taintEpochs is exactly those two subjects'.
func (s *server) bindRestore(acct Account, task, snap, ws, kind, pre string) (map[string]any, map[string]int64, error) {
	t := s.tasks
	if err := t.noNested(acct); err != nil {
		return nil, nil, err
	}
	v, err := t.undoView("task:"+task, ws, snap)
	if err != nil {
		return nil, nil, err
	}
	d, err := diffTrees(nodes(acct.Workspace), nodes(filepath.Join(acct.Snaps, snap)))
	if err != nil {
		return nil, nil, fmt.Errorf("the diff: %s", escaped(err.Error())) // a walk error names a workspace path
	}
	res, err := s.db.Exec(`UPDATE workspace_snapshots SET tree_digest=:d WHERE id=:id AND tree_digest IN ('', :d)`, sql.Named("d", d.snap), sql.Named("id", snap))
	if err == nil {
		if n, _ := res.RowsAffected(); n != 1 {
			err = errors.New("the snapshot's tree is not the one its first undo read")
		}
	}
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{"agent": acct.Name, "createdBy": task, "kind": kind, "snapshotTaint": taint01(v[1].Tainted),
			"afterTaint": taint01(v[0].Tainted || v[1].Tainted), "preRestore": pre, "treeDigest": d.snap, "currentDigest": d.cur,
			"controlPaths": d.controlPaths, "deletes": d.deletes, "adds": d.adds, "changes": d.changes, "diff": d.text},
		map[string]int64{ws: v[0].Epoch, "snap:" + snap: v[1].Epoch}, nil
}

// taint01 is a taint as P's count fields bind it: 1 tainted, 0 clean.
func taint01(tainted bool) int64 {
	if tainted {
		return 1
	}
	return 0
}

// undoView is the taint of ws and of snap:<snap> in holder's view, which SUBJECT_ADD gives both first: auditd answers
// taint.get per task or session, not per subject (#347).
func (t *tasks) undoView(holder, ws, snap string) ([2]taintSubject, error) {
	var v [2]taintSubject
	for _, sub := range []string{ws, "snap:" + snap} {
		if err := t.audit(map[string]any{"type": "SUBJECT_ADD", "task": holder, "subject": sub}); err != nil {
			return v, fmt.Errorf("audit: %v", err)
		}
	}
	rep, err := t.query(map[string]any{"type": "taint.get", "holder": holder})
	if err != nil || !rep.OK || rep.View == nil {
		return v, fmt.Errorf("auditd taint.get: %v", err)
	}
	found := 0
	for _, x := range rep.View.Subjects {
		switch x.Subject {
		case ws:
			v[0], found = x, found|1
		case "snap:" + snap:
			v[1], found = x, found|2
		}
	}
	if found != 3 {
		return v, fmt.Errorf("auditd taint.get: %s's view lacks %s or snap:%s", holder, ws, snap)
	}
	return v, nil
}

// hold takes agent's task block as h (attach.Begin): it refuses while another undo of the agent runs in this process,
// or a task, attach or leftover of the agent stands. The mark goes before the block and outlives it, so attach rescan
// never takes the hold for a crashed attach's (#222).
func (t *tasks) hold(agent, h string) (release func(), err error) {
	if _, busy := t.undos.LoadOrStore(agent, h); busy {
		return nil, errors.New("another undo of " + agent + " is running")
	}
	if err := attach.Begin(t.db, agent, h, t.cfg.Now()); err != nil {
		t.undos.CompareAndDelete(agent, h)
		return nil, err
	}
	return func() {
		if err := attach.End(t.db, agent, h, nil); err != nil {
			log.Printf("undo of %s: its task block %s: %v", agent, h, err)
			return // the block stays, and so does the mark
		}
		t.undos.CompareAndDelete(agent, h)
	}, nil
}

// restoreHold takes agent's task block for undo execution id, as undo:<id>, before the re-checks: BUSY while a task,
// an attach or a leftover of the agent stands, or another undo of it runs here. release lifts it once the row is
// final; a row left executing keeps it until its reconcile settles the row (releaseUndo).
func (s *server) restoreHold(id, agent string) (release func(), rep reply) {
	h := "undo:" + id
	if s.tasks == nil {
		return nil, s.refusal(id, floor(ops.EffectFailed, "", "workspace.restore"), "this rootd runs no tasks, so it restores no workspace")
	}
	if _, busy := s.tasks.undos.LoadOrStore(agent, h); busy {
		return nil, s.refusal(id, floor(ops.Busy, "", "workspace.restore"), "another undo of "+agent+" is running")
	}
	if err := attach.Begin(s.db, agent, h, s.clock()); err != nil {
		s.tasks.undos.CompareAndDelete(agent, h)
		return nil, s.refusal(id, floor(ops.Busy, "", "workspace.restore"), "the agent's task block: "+err.Error())
	}
	return func() { s.releaseUndo(agent, id) }, nil
}

// releaseUndo lifts undo:<id>, the task block of agent that undo execution id took, unless its row is still
// executing: its reconcile lifts it once it settles the row.
func (s *server) releaseUndo(agent, id string) {
	h := "undo:" + id
	if _, err := s.db.Exec(`DELETE FROM task_block WHERE agent=? AND session=? AND NOT EXISTS(SELECT 1 FROM pending WHERE id=? AND state='executing')`,
		agent, h, id); err != nil {
		log.Printf("pending %s: the task block of %s stays: %v", id, agent, err)
		return
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM task_block WHERE agent=? AND session=?`, agent, h).Scan(&n); err == nil && n == 0 && s.tasks != nil {
		s.tasks.undos.CompareAndDelete(agent, h)
	}
}

// undoSettled lifts the task block of row id once recovery settled it from auditd's record alone, if it is an undo's
// workspace.restore: no Reconcile ran, so none lifted it (#360).
func (s *server) undoSettled(id string) {
	var agent string
	if s.db.QueryRow(`SELECT agent FROM pending WHERE id=? AND json_extract(op, '$.name') = 'workspace.restore'`, id).Scan(&agent) == nil {
		s.releaseUndo(agent, id)
	}
}

// releaseUndos lifts each task block an undo held when an earlier rootd stopped, at start once recovery settled the
// rows: a bind's, and an execution's that is no longer executing. One still executing keeps its block until the
// sweep's reconcile settles it.
func (s *server) releaseUndos() {
	rows, err := s.db.Query(`DELETE FROM task_block WHERE session LIKE 'undo:%' AND NOT EXISTS(SELECT 1 FROM pending p
		WHERE task_block.session = 'undo:' || p.id AND p.state = 'executing') RETURNING agent, session`)
	if err != nil {
		log.Printf("the undo task blocks an earlier rootd left: %v", err)
		return
	}
	var lifted []string
	for rows.Next() {
		var agent, h string
		if rows.Scan(&agent, &h) == nil {
			lifted = append(lifted, agent+" "+h)
		}
	}
	err = rows.Err()
	rows.Close()
	for _, l := range lifted {
		log.Printf("task block %s lifted: its undo ended when an earlier rootd stopped", l)
	}
	if err != nil {
		log.Printf("the undo task blocks an earlier rootd left: %v", err)
	}
}

// restoreP is an undo's P as its executor reads it: the snapshot, the workspace subject its taint epochs bind, and its
// bound inputs.
type restoreP struct {
	snap, ws, agent, task, kind, pre, tree, cur string
}

// readRestore reads p as an undo's P: human-started, the restore of a snapshot P names, its taintEpochs exactly the
// agent's workspace and the snapshot.
func readRestore(p pendingP) (restoreP, bool) {
	r := restoreP{snap: str(p.args, "id"), agent: str(p.bound, "agent"), task: str(p.bound, "createdBy"), kind: str(p.bound, "kind"),
		pre: str(p.bound, "preRestore"), tree: str(p.bound, "treeDigest"), cur: str(p.bound, "currentDigest")}
	for sub := range p.TaintEpochs {
		if strings.HasPrefix(sub, "workspace:"+r.agent+"#") {
			r.ws = sub
		}
	}
	_, snapBound := p.TaintEpochs["snap:"+r.snap]
	return r, p.Task == "" && p.Agent == r.agent && r.ws != "" && snapBound && len(p.TaintEpochs) == 2 && ids.Is(ids.Snap, r.snap) &&
		ids.Is(ids.Snap, r.pre) && ids.Is(ids.Task, r.task)
}

// restoreExec is workspace.restore's executor for an undo's P, a human-only one (humanOnly). It runs in rootd.
type restoreExec struct{}

// Bind: the floor never binds a restore (humanOnly); only a human's undo makes its P.
func (restoreExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, deny(floor(ops.FloorNever, "never_available", "workspace.restore"), "floor.not_built")
}

// Recheck runs with the agent's task block held (restoreHold), so no task or attach is live: the agent is the one P
// binds, the snapshot's row is the bound one with the bound tree digest (NOT_FOUND_OR_NOT_OWNED), the workspace
// holds no nested subvolume (BUSY), the two epochs are the bound ones (STALE{taint_moved}, never re-pended), and the
// live tree has the bound digest (STALE{cas_changed}). Then a leftover copy from an earlier restore goes, and the
// pre-restore snapshot, with the id P binds, keeps the live tree before the INTENT.
func (restoreExec) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	r, ok := readRestore(p)
	if !ok || s.tasks == nil || s.tasks.cfg.Btrfs == nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the stored P is not an undo's, or this rootd takes no snapshots")
	}
	t := s.tasks
	gone := func(why string) reply { return s.refusal(id, floor(ops.NotFoundOrNotOwned, "", p.Name), why) }
	acct, err := t.cfg.Accounts.Lookup(r.agent)
	if err != nil || accounts.WorkspaceSubject(acct.Name, int(acct.UID)) != r.ws {
		return gone("agent " + r.agent + " is gone or was replaced")
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots WHERE id=? AND workspace=? AND agent=? AND task=? AND kind=? AND tree_digest=?`,
		r.snap, r.ws, r.agent, r.task, r.kind, r.tree).Scan(&n); err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the workspace_snapshots table: "+err.Error())
	}
	if n != 1 {
		return gone("snapshot " + r.snap + " is gone, or is not the one the undo bound")
	}
	if err := t.noNested(acct); err != nil {
		return s.refusal(id, floor(ops.Busy, "", p.Name), err.Error())
	}
	v, err := t.undoView("task:"+r.task, r.ws, r.snap)
	if err != nil {
		return s.refusal(id, floor(ops.AuditUnavailable, "", p.Name), err.Error())
	}
	if v[0].Epoch != p.TaintEpochs[r.ws] || v[1].Epoch != p.TaintEpochs["snap:"+r.snap] {
		return s.refusal(id, ops.Deny(ops.Stale, "taint_moved", ops.Slots{Op: p.Name, By: "floor"}),
			"a taint epoch moved since the undo was bound: agentbox task undo makes a new one")
	}
	d, err := treeDigest(acct.Workspace)
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the live tree: "+escaped(err.Error()))
	}
	if d != r.cur {
		return s.refusal(id, ops.Deny(ops.Stale, "cas_changed", ops.Slots{Op: p.Name, By: "floor"}),
			"the workspace changed since the undo was bound: agentbox task undo makes a new one")
	}
	// a rootd that died mid-restore left it: before the swap a copy of the snapshot, after it the tree the pre-restore
	// snapshot holds, so neither is lost
	if next := acct.Workspace + ".undo-" + r.snap; exists(next) {
		if err := t.cfg.Btrfs.Delete(next); err != nil {
			return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "a leftover "+next+" from an earlier restore: "+err.Error())
		}
		log.Printf("pending %s: deleted %s, left by an earlier restore", id, next)
	}
	if _, err := t.snapshot(acct, "task:"+r.task, r.task, "pre-restore", r.pre); err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the pre-restore snapshot: "+err.Error())
	}
	return nil
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// Effect puts the snapshot back, after the INTENT that moved the workspace to a new epoch at max(its taint, the
// snapshot's) (§5.3): a writable copy of the snapshot beside the workspace, the workspace marked unchecked, so its
// next task scans the restored tree for credentials even if rootd stops after the swap, then the two swapped in one
// rename, both under the scan lock, so a scan of the replaced tree can't check the workspace again (#222). The old
// tree goes after: the pre-restore snapshot holds it.
func (restoreExec) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	r, _ := readRestore(p)
	t := s.tasks
	acct, err := t.cfg.Accounts.Lookup(r.agent)
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	next := acct.Workspace + ".undo-" + r.snap
	if err := t.cfg.Btrfs.Snapshot(filepath.Join(acct.Snaps, r.snap), next, quota.AgentQgroup(int(acct.UID)-accounts.UIDBase), false); err != nil {
		return effectOf(p.Name, nil, err) // a partial copy is a leftover the next restore deletes
	}
	mu := t.scanLock(r.ws)
	mu.Lock()
	_, err = t.db.Exec(`UPDATE secret_scan SET checked=0 WHERE workspace=?`, r.ws)
	if err == nil {
		err = t.cfg.Btrfs.Exchange(next, acct.Workspace)
	}
	mu.Unlock()
	if err != nil {
		t.cfg.Btrfs.Delete(next)
		return effectOf(p.Name, nil, err)
	}
	if err := t.cfg.Btrfs.Delete(next); err != nil {
		log.Printf("pending %s: the replaced workspace %s: %v", id, next, err)
	}
	log.Printf("pending %s: workspace %s restored from %s (task %s's start; pre-restore %s)", id, r.ws, r.snap, r.task, r.pre)
	return effectOut{}
}

// Reconcile settles a restore whose INTENT has no RESULT by the live tree's digest: with the task block held since
// the claim, nothing else wrote the workspace. The snapshot's tree is there: executed; the one P bound: failed, the
// swap never ran; any other: indeterminate, for op resolve. A leftover copy goes, and then the task block.
func (restoreExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	r, ok := readRestore(p)
	if !ok || s.tasks == nil {
		rep := s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "the stored P is not an undo's, or this rootd has no tasks")
		s.releaseUndo(p.Agent, row.ID)
		return rep
	}
	acct, err := s.tasks.cfg.Accounts.Lookup(r.agent)
	if err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": fmt.Sprintf("the undo's agent %s: %v", r.agent, err)}
	}
	d, err := treeDigest(acct.Workspace)
	if err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the live tree: " + escaped(err.Error())}
	}
	if next := acct.Workspace + ".undo-" + r.snap; exists(next) && s.tasks.cfg.Btrfs != nil {
		if err := s.tasks.cfg.Btrfs.Delete(next); err != nil {
			log.Printf("pending %s: a leftover %s: %v", row.ID, next, err)
		}
	}
	var rep reply
	switch d {
	case r.tree:
		rep = s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	case r.cur:
		rep = s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, "the live tree is the one the undo bound: the swap never ran")
	default:
		rep = s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "the live tree is neither the snapshot's nor the one the undo bound")
	}
	s.releaseUndo(r.agent, row.ID)
	return rep
}

// noNested refuses a workspace that holds nested subvolumes (§4.1), and taints it, as agent.remove's check does: a
// snapshot or a restore would lack what they hold (#222).
func (t *tasks) noNested(acct Account) error {
	n, err := t.nested(acct.Workspace)
	if err != nil {
		return fmt.Errorf("nested subvolume check: %v", err)
	}
	if len(n) == 0 {
		return nil
	}
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	if err := t.audit(map[string]any{"type": "TAINT", "subject": ws, "source": "nested_subvolume"}); err != nil {
		log.Printf("%s: NESTED_SUBVOLUME: the workspace taint was not ACKed: %v", ws, err)
	}
	return fmt.Errorf("%s: the workspace holds nested subvolumes %q; remove them by hand first", ops.NestedSubvolume, n)
}
