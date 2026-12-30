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
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/treediff"
)

// A workspace.restore is a signed restore of one of the workspace's snapshots (ARCHITECTURE.md §5.3 Snapshots carry
// taint, §5.4): a human's agentbox task undo of a task's start snapshot (#360), or an agent's own ask (#30). Its P shows
// the snapshot's kind and taint, the task that made it and a file-level diff against the live tree, and nothing changes
// until an approver signs it: on the laptop, or for an agent's ask of a clean snapshot, on the phone (phoneEligible).
// Its executor holds the agent's task block from before its re-checks through RESULT, so no task or attach starts
// mid-restore, then the workspace's lock, and recovery settles one a crash left by the live tree's digest, before rootd
// listens. An agent's approved restore takes the task block before its claim, and waits unclaimed while it can't.

// taskUndo is task.undo{task} on rootd-admin.sock from user: the workspace.restore P of the task's start snapshot,
// {ok, pending, h, preRestore}, the last the snapshot that will keep the tree of now. It refuses what an undo refused before it was signed: a task with no start snapshot (pruned, or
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
	bound, epochs, err := s.bindRestore(acct, task, snap, ws, kind, pre, restoreWait)
	release()
	if err != nil {
		return reply{"ok": false, "error": "undo: " + err.Error()}
	}
	o, _ := ops.Lookup("workspace.restore")
	rep := s.humanP(o, user, agent, map[string]any{"id": snap}, bound, epochs)
	if rep["ok"] == true {
		rep["preRestore"] = pre
	}
	return rep
}

// bindRestore is a restore's bound inputs and taint epochs (§5.2), an undo's under the agent's task block and an
// agent's beside its live task (restoreExec.Bind): no nested subvolume, the taint of the workspace and of snap:<snap>
// in the view of the task that made the snapshot, then the diff of the live tree against the snapshot's, whose digest
// the snapshot's row keeps. taintEpochs is exactly those two subjects'. It waits at most wait for another bind's diff of
// the workspace to end (errBusy): a task can ask for as many restores at once as it has connections.
func (s *server) bindRestore(acct Account, task, snap, ws, kind, pre string, wait time.Duration) (map[string]any, map[string]int64, error) {
	t := s.tasks
	if err := t.noNested(acct); err != nil {
		return nil, nil, err
	}
	v, err := t.undoView("task:"+task, ws, snap)
	if err != nil {
		return nil, nil, err
	}
	unlock := t.diffs.lockWithin(ws, wait)
	if unlock == nil {
		return nil, nil, errBusy
	}
	d, err := diffTrees(treediff.Nodes(nil, acct.Workspace, nil), treediff.Nodes(nil, filepath.Join(acct.Snaps, snap), nil))
	unlock()
	if err != nil {
		return nil, nil, fmt.Errorf("the diff: %s", diffErr(err, acct)) // a walk error names a workspace path
	}
	res, err := s.db.Exec(`UPDATE workspace_snapshots SET tree_digest=:d WHERE id=:id AND tree_digest IN ('', :d)`, sql.Named("d", d.snap), sql.Named("id", snap))
	if err == nil {
		if n, _ := res.RowsAffected(); n != 1 {
			err = errors.New("the snapshot's tree is not the one its first restore read")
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
func (t *tasks) undoView(holder, ws, snap string) ([2]ops.TaintRow, error) {
	var v [2]ops.TaintRow
	for _, sub := range []string{ws, "snap:" + snap} {
		if err := t.audit(map[string]any{"type": "SUBJECT_ADD", "task": holder, "subject": sub}); err != nil {
			return v, fmt.Errorf("%w SUBJECT_ADD: %v", errView, err)
		}
	}
	rep, err := t.query(map[string]any{"type": "taint.get", "holder": holder})
	if err != nil || !rep.OK || rep.View == nil {
		return v, fmt.Errorf("%w taint.get: %v", errView, err)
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
		return v, fmt.Errorf("%w taint.get: %s's view lacks %s or snap:%s", errView, holder, ws, snap)
	}
	return v, nil
}

// errView is a taint view of auditd's that a restore could not read: AUDIT_UNAVAILABLE.
var errView = errors.New("auditd")

// undoBusy is why nothing more takes agent's task block as undo:<id>: one that did still runs.
func undoBusy(agent string) error {
	return errors.New("an undo, a restore or a taint clear of " + agent + " is running")
}

// hold takes agent's task block as h (attach.Begin): it refuses while another undo of the agent runs in this process,
// or a task, attach or leftover of the agent stands. The mark goes before the block and outlives it, so attach rescan
// never takes the hold for a crashed attach's (#222).
func (t *tasks) hold(agent, h string) (release func(), err error) {
	if _, busy := t.undos.LoadOrStore(agent, h); busy {
		return nil, undoBusy(agent)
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

// restoreHold takes the agent's task block for id, the execution of a restore or a clear, before the re-checks (takeBlock): BUSY,
// the row refused, while it can't.
func (s *server) restoreHold(id string, p pendingP) (release func(), rep reply) {
	if s.tasks == nil {
		return nil, s.refusal(id, floor(ops.EffectFailed, "", p.Name), "this rootd runs no tasks, so it restores no workspace")
	}
	release, err := s.takeBlock(id, p.Agent)
	if err != nil {
		return nil, s.refusal(id, floor(ops.Busy, "", p.Name), err.Error())
	}
	return release, nil
}

// takeBlock takes agent's task block for id, the execution of a restore or a clear, as undo:<id> (attach.Begin): an error while a task, an
// attach or a leftover of the agent stands, or another undo or restore of it runs here. release lifts it once the row
// is final; a row left executing keeps it until its reconcile settles the row (releaseUndo). A block this execution
// took already, before its claim (an agent's restore, #30), is its own: release is then a no-op, and the first
// release lifts it.
func (s *server) takeBlock(id, agent string) (release func(), err error) {
	h := "undo:" + id
	if v, busy := s.tasks.undos.LoadOrStore(agent, h); busy {
		if v == h {
			return func() {}, nil
		}
		return nil, undoBusy(agent)
	}
	if err := attach.Begin(s.db, agent, h, s.clock()); err != nil {
		s.tasks.undos.CompareAndDelete(agent, h)
		return nil, errors.New("the agent's task block: " + err.Error())
	}
	return func() { s.releaseUndo(agent, id) }, nil
}

// waitingRestore is the agent of row id when it is an agent's approved restore, which takes its agent's task block
// before its claim (execute, #30); "" for any other row.
func (s *server) waitingRestore(id string) string {
	var agent string
	if s.tasks == nil || s.db.QueryRow(`SELECT agent FROM pending WHERE id=? AND state='approved' AND task != ''
		AND json_extract(op, '$.name') = 'workspace.restore'`, id).Scan(&agent) != nil {
		return ""
	}
	return agent
}

// restorePending reports an approved restore of agent's, which waits for its claim: task.start and agent.attach refuse
// with restore_pending meanwhile, so no new task or session keeps the agent's task block from it (#30).
func restorePending(q rowQuerier, agent string, now int64) (bool, error) {
	var n int
	err := q.QueryRow(`SELECT count(*) FROM pending WHERE agent=? AND state='approved' AND approved_at > ? AND
		json_extract(op, '$.name') = 'workspace.restore'`, agent, now-approvalTTL.Milliseconds()).Scan(&n)
	return n > 0, err
}

// retryRestores runs again each approved restore of agent's that waits for the task block (#30), once a task's end or
// an attach's may have let it go; the sweep runs each every minute too.
func (s *server) retryRestores(agent string) {
	for _, id := range s.pendingIDs(`agent=? AND task != '' AND state='approved' AND approved_at > ? AND json_extract(op, '$.name') = 'workspace.restore'`,
		agent, s.clock().UnixMilli()-approvalTTL.Milliseconds()) {
		s.executeLater(id)
	}
}

// taskEnded runs once a stop ended task's registry row: its quote recon alerts (#356), then its agent's approved
// restores, which may wait for that task's end (#30).
func (s *server) taskEnded(task string) {
	s.quoteEnded(task)
	if agent, _, _, err := s.taskAgent(task); err == nil && agent != "" {
		s.retryRestores(agent)
	}
}

// wsHold takes the lock of the workspace an approved snapshot, restore or clear names, for its execution id, before its
// re-checks (#30): BUSY past restoreWait, the row refused with no INTENT. A P whose workspace this can't name takes
// none, and its Recheck refuses it.
func (s *server) wsHold(id string, p pendingP) (unlock func(), rep reply) {
	ws := ""
	switch {
	case s.tasks == nil:
	case p.Name == "workspace.restore":
		r, _ := restoreOf(p)
		ws = r.ws
	case p.Name == clearOp:
		c, _ := clearOf(p)
		ws = c.ws
	case s.tasks.cfg.Accounts != nil:
		if acct, err := s.tasks.cfg.Accounts.Lookup(p.Agent); err == nil {
			ws = accounts.WorkspaceSubject(acct.Name, int(acct.UID))
		}
	}
	if ws == "" {
		return func() {}, nil
	}
	if unlock = s.tasks.wsLock(ws, restoreWait); unlock == nil {
		return nil, s.refusal(id, floor(ops.Busy, "", p.Name), errBusy.Error())
	}
	return unlock, nil
}

// releaseUndo lifts undo:<id>, the task block of agent that undo execution id took, unless its row is still
// executing: its reconcile lifts it once it settles the row.
func (s *server) releaseUndo(agent, id string) {
	h := "undo:" + id
	res, err := s.db.Exec(`DELETE FROM task_block WHERE agent=? AND session=? AND NOT EXISTS(SELECT 1 FROM pending WHERE id=? AND state='executing')`,
		agent, h, id)
	if err != nil {
		log.Printf("pending %s: the task block of %s stays: %v", id, agent, err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 { // it was lifted before, or the row still executes
		if err := s.db.QueryRow(`SELECT count(*) FROM task_block WHERE agent=? AND session=?`, agent, h).Scan(&n); err != nil || n > 0 {
			return
		}
	}
	if s.tasks != nil {
		s.tasks.undos.CompareAndDelete(agent, h)
	}
}

// undoSettled lifts the task block of row id once recovery settled it from auditd's record alone, if it is a workspace.restore or
// a taint.clear: no Reconcile ran, so none lifted it (#360, #910).
func (s *server) undoSettled(id string) {
	var agent string
	if s.db.QueryRow(`SELECT agent FROM pending WHERE id=? AND json_extract(op, '$.name') IN ('workspace.restore', 'taint.clear')`, id).Scan(&agent) == nil {
		s.releaseUndo(agent, id)
	}
}

// releaseUndos lifts each task block an undo held when an earlier rootd stopped, at start once recovery settled the
// rows: a bind's, and an execution's that is no longer executing. One still executing keeps its block until the
// sweep's reconcile settles it. An attach's block goes as well if rootd stopped during its check (#453): no session ran.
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
		log.Printf("task block %s lifted: what held it ended when an earlier rootd stopped", l)
	}
	if err != nil {
		log.Printf("the undo task blocks an earlier rootd left: %v", err)
	}
}

// restoreP is a restore's P as its executor reads it: the snapshot, the workspace subject its taint epochs bind, and
// its bound inputs; task is the task that made the snapshot (createdBy).
type restoreP struct {
	snap, ws, agent, task, kind, pre, tree, cur string
}

// restoreOf reads p with its own reader: an undo's (readRestore), or with a task, an agent's (readAgentRestore).
func restoreOf(p pendingP) (restoreP, bool) {
	if p.Task == "" {
		return readRestore(p)
	}
	return readAgentRestore(p)
}

// restoreFields are the snapshot and bound inputs every restore's P holds, and its one workspace subject of the
// agent's among the taint epochs P binds.
func restoreFields(p pendingP) (restoreP, bool) {
	r := restoreP{snap: str(p.args, "id"), agent: str(p.bound, "agent"), task: str(p.bound, "createdBy"), kind: str(p.bound, "kind"),
		pre: str(p.bound, "preRestore"), tree: str(p.bound, "treeDigest"), cur: str(p.bound, "currentDigest")}
	n := 0
	for sub := range p.TaintEpochs {
		if strings.HasPrefix(sub, "workspace:"+r.agent+"#") {
			r.ws, n = sub, n+1
		}
	}
	_, snapBound := p.TaintEpochs["snap:"+r.snap]
	return r, p.Agent == r.agent && n == 1 && snapBound && ids.Is(ids.Snap, r.snap) && ids.Is(ids.Snap, r.pre) && ids.Is(ids.Task, r.task)
}

// readRestore reads p as an undo's P: human-started, the restore of a snapshot P names, its taintEpochs exactly the
// agent's workspace and the snapshot.
func readRestore(p pendingP) (restoreP, bool) {
	r, ok := restoreFields(p)
	return r, ok && p.Task == "" && len(p.TaintEpochs) == 2
}

// readAgentRestore reads p as an agent's restore P (#30): the ask of a task, P's own, of a snapshot P names, its
// taintEpochs that task's full set, its own subject included, with the snapshot's, which its binder read through the
// view of the task that made it, createdBy.
func readAgentRestore(p pendingP) (restoreP, bool) {
	r, ok := restoreFields(p)
	_, own := p.TaintEpochs["task:"+p.Task]
	return r, ok && ids.Is(ids.Task, p.Task) && own
}

// restoreExec is workspace.restore's executor, for a human's undo and an agent's ask alike. It runs in rootd.
type restoreExec struct{}

// Bind is an agent's restore of one of its workspace's snapshots (#30), which the resolver found by id in the caller's
// own workspace: what an undo binds (bindRestore), so no nested subvolume (NESTED_SUBVOLUME, the workspace tainted),
// the taint of the workspace and of snap:<id> in the view of the task that made the snapshot, and the diff of the live
// tree against it. P's taint epochs are the task's own, with the snapshot's (floorOp). The task runs, so the walk runs
// beside its writes: a tree that changes after it is the executor's STALE{cas_changed}. A quote reads no workspace file
// and calls no service, so its price is never exact: the nested check and the walk can only refuse, and the snapshot's
// taint can raise the ask to the CLI.
func (restoreExec) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	const name = "workspace.restore"
	b := binding{args: args}
	if c.skipped("refuse") {
		c.skipped("raise")
		return b, nil
	}
	t, snap := s.tasks, c.res.snap
	if !s.snapshots() {
		return b, deny(floor(ops.FloorNever, "never_available", name), "floor.not_built")
	}
	ws := accounts.WorkspaceSubject(c.row.agent, c.row.uid)
	acct, err := t.cfg.Accounts.Lookup(c.row.agent)
	if err != nil || accounts.WorkspaceSubject(acct.Name, int(acct.UID)) != ws {
		return b, denyBecause(floor(ops.EffectFailed, "", name), "floor.restore", fmt.Sprintf("agent %s is not the task's: %v", c.row.agent, err))
	}
	wait := restoreWait
	if !c.receipt.IsZero() {
		wait = c.receipt.Add(bindDeadline).Sub(s.clock()) // agentboxd still waits for the reply
	}
	bound, epochs, err := s.bindRestore(acct, snap.task, snap.id, ws, snap.kind, ids.New(ids.Snap), wait)
	switch {
	case errors.Is(err, errBusy):
		return b, denyBecause(floor(ops.Busy, "", name), "floor.workspace_lock", err.Error())
	case errors.Is(err, errNested):
		return b, denyBecause(floor(ops.NestedSubvolume, "", name), "floor.nested", escaped(err.Error()))
	case errors.Is(err, errView):
		return b, denyBecause(floor(ops.AuditUnavailable, "", name), "audit.no_taint", err.Error())
	case err != nil:
		return b, denyBecause(floor(ops.EffectFailed, "", name), "floor.restore", err.Error())
	}
	b.bound, b.epochs = bound, epochs
	return b, nil
}

// Recheck runs with the agent's task block held (restoreHold), so no task or attach is live: the agent is the one P
// binds, the snapshot's row is the bound one with the bound tree digest (NOT_FOUND_OR_NOT_OWNED), the workspace
// holds no nested subvolume (BUSY), the two epochs are the bound ones (STALE{taint_moved}, never re-pended), and the
// live tree has the bound digest (STALE{cas_changed}). Then a leftover copy from an earlier restore goes, and the
// pre-restore snapshot, with the id P binds, keeps the live tree before the INTENT. The oldest of that kind past KeepPreRestore go.
func (restoreExec) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	r, ok := restoreOf(p)
	if !ok || s.tasks == nil || s.tasks.cfg.Btrfs == nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the stored P is not a restore's, or this rootd takes no snapshots")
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
		return gone("snapshot " + r.snap + " is gone, or is not the one the restore bound")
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
			"a taint epoch moved since the restore was bound: a new ask or agentbox task undo binds it again")
	}
	d, err := treeDigest(acct.Workspace)
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the live tree: "+wayOut(err, r.agent, askAgain))
	}
	if d != r.cur {
		return s.refusal(id, ops.Deny(ops.Stale, "cas_changed", ops.Slots{Op: p.Name, By: "floor"}),
			"the workspace changed since the restore was bound: a new ask or agentbox task undo binds it again")
	}
	// a rootd that died mid-restore left it: before the swap a copy of the snapshot, after it the tree the pre-restore
	// snapshot holds, so neither is lost
	if next := undoCopy(acct, r.snap); exists(next) {
		if err := t.pastIfFull(func() error { return t.cfg.Btrfs.Delete(next) }); err != nil {
			return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "a leftover "+next+" from an earlier restore: "+err.Error())
		}
		log.Printf("pending %s: deleted %s, left by an earlier restore", id, next)
	}
	origin := "rootd" // an agent's restore: its INTENT is the gate's, which auditd refuses in disk-full mode
	if p.Task == "" {
		origin = "admin"
	}
	if err := t.snapshotLocked(acct, "task:"+r.task, r.task, "pre-restore", r.pre, origin); err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the pre-restore snapshot: "+err.Error())
	}
	t.prune(acct, "pre-restore")
	return nil
}

func exists(p string) bool { _, err := os.Lstat(p); return err == nil }

// Effect puts the snapshot back, after the INTENT that moved the workspace to a new epoch at max(its taint, the
// snapshot's) (§5.3): a writable copy of the snapshot beside the workspace, the workspace marked unchecked, so its
// next task scans the restored tree for credentials even if rootd stops after the swap, then the two swapped in one
// rename, both under the scan lock, so a scan of the replaced tree can't check the workspace again (#222). The old
// tree goes after: the pre-restore snapshot holds it. A full quota stops no step (#1090): the undone task may be what filled it.
func (restoreExec) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	r, _ := restoreOf(p)
	t := s.tasks
	acct, err := t.cfg.Accounts.Lookup(r.agent)
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	next := undoCopy(acct, r.snap)
	drop := func() error { return t.pastIfFull(func() error { return t.cfg.Btrfs.Delete(next) }) }
	if err := t.pastIfFull(func() error {
		return t.cfg.Btrfs.Snapshot(filepath.Join(acct.Snaps, r.snap), next, quota.AgentQgroup(int(acct.UID)-accounts.UIDBase), false)
	}); err != nil {
		return effectOf(p.Name, nil, err) // a partial copy is a leftover the next restore deletes
	}
	mu := t.scanLock(r.ws)
	mu.Lock()
	_, err = t.db.Exec(`UPDATE secret_scan SET checked=0 WHERE workspace=?`, r.ws)
	if err == nil {
		err = t.pastIfFull(func() error { return t.cfg.Btrfs.Exchange(next, acct.Workspace) })
	}
	mu.Unlock()
	if err != nil {
		drop()
		return effectOf(p.Name, nil, err)
	}
	if err := drop(); err != nil {
		log.Printf("pending %s: the replaced workspace %s: %v", id, next, err)
	}
	log.Printf("pending %s: workspace %s restored from %s (%s, made by task %s; pre-restore %s)", id, r.ws, r.snap, r.kind, r.task, r.pre)
	return effectOut{}
}

// Reconcile settles a restore whose INTENT has no RESULT by the live tree's digest: with the task block held since
// the claim, nothing else wrote the workspace. The snapshot's tree is there: executed; the one P bound: failed, the
// swap never ran; any other: indeterminate, for op resolve. A leftover copy goes, and then the task block.
func (restoreExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	r, ok := restoreOf(p)
	if !ok || s.tasks == nil {
		rep := s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "the stored P is not a restore's, or this rootd has no tasks")
		s.releaseUndo(p.Agent, row.ID)
		return rep
	}
	acct, err := s.tasks.cfg.Accounts.Lookup(r.agent)
	if err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": fmt.Sprintf("the restore's agent %s: %v", r.agent, err)}
	}
	d, err := treeDigest(acct.Workspace)
	if err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": "the live tree: " + wayOut(err, r.agent, "wait: rootd tries again by itself")}
	}
	if next := undoCopy(acct, r.snap); exists(next) && s.tasks.cfg.Btrfs != nil {
		if err := s.tasks.pastIfFull(func() error { return s.tasks.cfg.Btrfs.Delete(next) }); err != nil {
			log.Printf("pending %s: a leftover %s: %v", row.ID, next, err)
		}
	}
	var rep reply
	switch d {
	case r.tree:
		rep = s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	case r.cur:
		rep = s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, "the live tree is the one the restore bound: the swap never ran")
	default:
		rep = s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "the live tree is neither the snapshot's nor the one the restore bound")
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
	return fmt.Errorf("%w: the workspace holds nested subvolumes %q; remove them by hand first", errNested, n)
}

// errNested is a workspace that holds nested subvolumes: NESTED_SUBVOLUME (§4.1).
var errNested = errors.New(ops.NestedSubvolume.String())
