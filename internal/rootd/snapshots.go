package rootd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
)

// snapSchema is Appendix E's workspace_snapshots, plus the task-start kind: rootd snapshots the workspace before every
// task's container starts, so `agentbox task undo` can put back what the task deleted (#103). Taint lives in taint.db
// as snap:<id>. tree_digest is empty until the first restore of the snapshot binds its tree's digest (§5.4), which
// every later one must match (#360).
const snapSchema = `
CREATE TABLE IF NOT EXISTS workspace_snapshots(id TEXT PRIMARY KEY, workspace TEXT NOT NULL, agent TEXT NOT NULL, task TEXT,
  kind TEXT NOT NULL CHECK(kind IN ('agent','pre-restore','clean-baseline','task-start')),
  tree_digest TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS workspace_snapshots_ws ON workspace_snapshots(workspace, kind, id);
`

// KeepTaskStart, KeepAgent and KeepPreRestore are how many task-start, agent and pre-restore snapshots each workspace keeps (#103, #30,
// #1090). The task-start snapshots of tasks that another task started have a KeepTaskStart of their own, so the work that tasks send
// takes no one's undo point (#953). There are as many pre-restore ones as undo points, so whoever undoes one task after the other can
// still go back to where they began. A human can remove any of the three kinds sooner (snapshotRemove). A clean-baseline one is a
// review's: it goes with the review unless a clear binds it (#165), and then once it is over (cleanSnapshots, #910).
const (
	KeepTaskStart  = 5
	KeepAgent      = 10
	KeepPreRestore = KeepTaskStart
)

// The workspace lock (§5.3 Snapshots carry taint, #30): workspace.snapshot, workspace.restore and taint.clear run one at a
// time per workspace subject. A snapshot holds it from before its INTENT through its RESULT, a restore and a clear from
// before their re-checks through their RESULT, a restore's pre-restore snapshot inside; the agent's task block comes
// first. No lock is held across a human's wait. Each waits at most its wait, and past it is BUSY and runs nothing: an
// agent's snapshot while agentboxd still waits for its reply, a task's start snapshot while agentboxd still waits for
// task.start, an approved restore or clear a minute. Vars, so tests shorten them.
var (
	snapWait    = ops.OpWait("workspace.snapshot") - 15*time.Second
	startWait   = 30 * time.Second
	restoreWait = time.Minute
)

// errBusy is a workspace op that found its workspace's lock held past its wait: it sent no INTENT and changed nothing.
var errBusy = errors.New("another snapshot, restore or clear of the workspace held its lock past this op's wait")

// wsLock takes workspace subject ws's lock, waiting at most d, or nothing (nil) past it. Every workspace op takes the
// lock here.
func (t *tasks) wsLock(ws string, d time.Duration) (unlock func()) { return t.ws.lockWithin(ws, d) }

// Btrfs is the subvolume calls snapshots make; tests replace it.
type Btrfs interface {
	// Snapshot snapshots subvolume src at dst, in qgroup q, or in none if q is "".
	Snapshot(src, dst, q string, readOnly bool) error
	// Send writes read-only snapshot snap to w as btrfs receive reads it, until ctx ends (#117).
	Send(ctx context.Context, w io.Writer, snap string) error
	// Receive makes a read-only subvolume in dir of the stream that send writes, whose error comes first (#117).
	Receive(dir string, send func(io.Writer) error) error
	// Delete deletes subvolume subvol, durably once it returns; a missing subvol is an os.ErrNotExist error.
	Delete(subvol string) error
	// Exchange swaps two paths in one step (renameat2 RENAME_EXCHANGE). btrfs keeps it over a power cut once it commits, which a
	// Delete after it waits for.
	Exchange(a, b string) error
	// Sync commits the file system of p.
	Sync(p string) error
}

type btrfsCmd struct{}

func (btrfsCmd) Snapshot(src, dst, q string, ro bool) error {
	args := []string{"subvolume", "snapshot"}
	if q != "" {
		args = append(args, "-i", q)
	}
	if ro {
		args = append(args, "-r")
	}
	_, err := quota.Run("btrfs", append(args, src, dst)...)
	return err
}

func (btrfsCmd) Send(ctx context.Context, w io.Writer, snap string) error {
	return quota.Write(ctx, w, "btrfs", "send", "-q", snap)
}

func (btrfsCmd) Delete(p string) error {
	if _, err := os.Lstat(p); err != nil {
		return err // btrfs fails on a missing path, which prune and a failed snapshot's cleanup take as deleted
	}
	// by default btrfs commits the delete up to 30 s later, and a power cut before that brings the subvolume back,
	// after the caller deleted its row (#222)
	_, err := quota.Run("btrfs", "subvolume", "delete", "--commit-after", p)
	return err
}

func (btrfsCmd) Exchange(a, b string) error { return gens.Exchange(a, b) }

func (btrfsCmd) Sync(p string) error {
	_, err := quota.Run("btrfs", "filesystem", "sync", p)
	return err
}

// wsTaint is the workspace's row in auditd's view of holder, which must hold it (as a writer or a subject), or its row as it is
// if holder is "": no task may hold a workspace that a review snapshots (#165).
func (t *tasks) wsTaint(holder, ws string) (ops.TaintRow, error) {
	if holder == "" {
		rep, err := t.query(map[string]any{"type": "taint.subject", "subject": ws})
		if err != nil || !rep.OK || rep.Subject == nil {
			return ops.TaintRow{}, fmt.Errorf("%w taint.subject: %v", errView, err)
		}
		return *rep.Subject, nil
	}
	rep, err := t.query(map[string]any{"type": "taint.get", "holder": holder})
	if err != nil || !rep.OK || rep.View == nil {
		return ops.TaintRow{}, fmt.Errorf("auditd taint.get: %v", err)
	}
	for _, s := range rep.View.Subjects {
		if s.Subject == ws {
			return s, nil
		}
	}
	return ops.TaintRow{}, fmt.Errorf("auditd taint.get: %s is not in %s's view: %w", ws, holder, errNotInView)
}

// errNotInView is a view that doesn't hold the subject read: a task's once it ended, and WRITER_DEL took its writer.
var errNotInView = errors.New("not in the view")

// snapshot takes a task-start snapshot (#103) in the workspace's lock, which it waits for at most d (errBusy), and
// prunes the workspace's oldest of the kind before it lets go of the lock.
func (t *tasks) snapshot(acct Account, holder, task, kind, id string, d time.Duration) error {
	unlock := t.wsLock(accounts.WorkspaceSubject(acct.Name, int(acct.UID)), d)
	if unlock == nil {
		return errBusy
	}
	defer unlock()
	if err := t.snapshotLocked(acct, holder, task, kind, id, "rootd"); err != nil {
		return err
	}
	t.prune(acct, kind)
	return nil
}

// snapshotLocked takes a read-only snapshot of acct's workspace into its qgroup 1/N and records it (§5.3 Snapshots carry
// taint), with the workspace's lock held. It refuses NESTED_SUBVOLUME first (§4.1): a nested subvolume would be an
// empty dir in the snapshot. holder is a task whose auditd view holds the workspace; id is the snapshot's: a new one, or
// the pre-restore id a restore's P binds (#360); origin is admin for an undo's pre-restore snapshot, which auditd takes in
// disk-full mode too (#222), and rootd for any other.
func (t *tasks) snapshotLocked(acct Account, holder, task, kind, id, origin string) error {
	if err := t.noNested(acct); err != nil {
		return err
	}
	cur, err := t.wsTaint(holder, accounts.WorkspaceSubject(acct.Name, int(acct.UID)))
	if err != nil {
		return err
	}
	return t.snapshotAt(acct, holder, task, kind, id, origin, cur.Epoch)
}

// snapshotAt is snapshotLocked past its checks, which read epoch. The INTENT binds it, so it is ACKed only if the taint is
// unchanged; take then raises snap:<id> to the taint the workspace has after the btrfs call. A snapshot whose TAINT, row or
// RESULT failed is deleted, its subvolume first (dropSnapshot). A review's snapshot has no holder and no task (#165).
func (t *tasks) snapshotAt(acct Account, holder, task, kind, id, origin string, epoch int64) error {
	intent := map[string]any{"type": "INTENT", "opId": id, "name": "workspace.snapshot", "origin": origin, "agent": acct.Name,
		"taintEpochs": map[string]int64{accounts.WorkspaceSubject(acct.Name, int(acct.UID)): epoch}}
	if task != "" {
		intent["task"] = task
	}
	if err := t.audit(intent); err != nil {
		return fmt.Errorf("%w: the snapshot INTENT was not ACKed: %v", errNoACK, err)
	}
	snapped, err := t.take(acct, holder, task, kind, id)
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", err.Error()
	}
	if aerr := t.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail}); err == nil && aerr != nil {
		err = fmt.Errorf("%w: the snapshot RESULT was not ACKed: %v", errNoACK, aerr)
	}
	if err != nil && snapped {
		t.dropSnapshot(acct, id)
	}
	return err
}

// errNoACK is a snapshot one of whose records auditd didn't take.
var errNoACK = errors.New("audit")

// take is a snapshot between its INTENT's ACK and its RESULT, in the workspace's lock: AGENTBOX_TEST_SNAPSHOT_HOLD's
// hold (test VMs only), the btrfs call, then snap:<id> raised to the workspace taint read after it (§5.3). That read
// bounds what the snapshot holds: taint only rises while a holder is live, and a clear takes this lock. The row goes
// in last, once that TAINT went through, so a restore never finds a snapshot with a wrong label. snapped reports a
// subvolume made, which the caller deletes when take or its RESULT fails.
func (t *tasks) take(acct Account, holder, task, kind, id string) (snapped bool, err error) {
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	HoldWhile(t.cfg.SnapshotHold, "snapshot "+id+" of "+ws+": held between its INTENT's ACK and the btrfs call (AGENTBOX_TEST_SNAPSHOT_HOLD)")
	snap := func() error { return t.make(acct, id) }
	switch kind {
	case reviewKind: // a human must be able to review a workspace that fills its agent's quota (#910)
		err = t.overQuota(snap)
	case "pre-restore": // and to undo the task that filled it (#1090)
		err = t.pastIfFull(snap)
	default:
		err = snap()
	}
	snapped = err == nil
	var after ops.TaintRow
	if err == nil {
		after, err = t.wsTaint(holder, ws)
	}
	if errors.Is(err, errNotInView) {
		// an agent's task that ended mid-snapshot: WRITER_DEL took the workspace out of its view, which gets it back as a
		// subject, as a restore's binder reads an ended task's
		if err = t.audit(map[string]any{"type": "SUBJECT_ADD", "task": holder, "subject": ws}); err == nil {
			after, err = t.wsTaint(holder, ws)
		}
	}
	if err == nil && after.Tainted {
		if err = t.audit(map[string]any{"type": "TAINT", "subject": "snap:" + id, "source": ws}); err != nil {
			err = fmt.Errorf("%w: the TAINT of the snapshot was not ACKed: %v", errNoACK, err)
		}
	}
	if err == nil { // no task is NULL: only a snapshot with a task can be restored
		_, err = t.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,?,nullif(?,''),?,?)`,
			id, ws, acct.Name, task, kind, t.now())
	}
	return snapped, err
}

// make makes the read-only snapshot id of acct's workspace, in its qgroup 1/N.
func (t *tasks) make(acct Account, id string) error {
	if err := os.MkdirAll(acct.Snaps, 0o700); err != nil {
		return err
	}
	return t.cfg.Btrfs.Snapshot(acct.Workspace, filepath.Join(acct.Snaps, id), quota.AgentQgroup(int(acct.UID)-accounts.UIDBase), true)
}

// attachSnapshot makes snapshot id of acct's workspace for an attach, which holds the agent's task block (#453): errBusy past startWait for
// the workspace's lock, errNested for a workspace with a nested subvolume, whose content no snapshot has. It is made also if the agent
// fills its quota, since a person frees the space in such a session. It gets no record and no row, so nothing can restore, prune or
// review it. attach_baseline keeps it if an admin accepts it (dropLoose).
func (t *tasks) attachSnapshot(acct Account, id string) error {
	unlock := t.wsLock(accounts.WorkspaceSubject(acct.Name, int(acct.UID)), startWait)
	if unlock == nil {
		return errBusy
	}
	defer unlock()
	if err := t.noNested(acct); err != nil {
		return err
	}
	return t.overQuota(func() error { return t.make(acct, id) })
}

// dropLoose deletes each of snaps, snapshots of acct, that nothing names: neither a row of workspace_snapshots nor attach_baseline, which
// has the agent's reviewed one (#453), and says if it deleted one. One of which rootd can't tell that stays, and its next start looks again.
// who is the step that drops them, for the journal.
func (t *tasks) dropLoose(acct Account, who string, snaps ...string) (dropped bool) {
	keep, err := attach.Reviewed(t.db, acct.Name)
	if err != nil {
		log.Printf("%s: which snapshot is the reviewed one: %v, so these stay: %s", who, err, strings.Join(snaps, " "))
		return false
	}
	for _, id := range snaps {
		if id == "" || id == keep {
			continue
		}
		var x int
		if err := t.db.QueryRow(`SELECT 1 FROM workspace_snapshots WHERE id=?`, id).Scan(&x); !errors.Is(err, sql.ErrNoRows) {
			if err != nil {
				log.Printf("%s: %s stays: %v", who, id, err)
			}
			continue
		}
		switch err := t.overQuota(func() error { return t.cfg.Btrfs.Delete(filepath.Join(acct.Snaps, id)) }); {
		case err == nil:
			dropped = true
			log.Printf("%s: %s deleted: no row names it", who, id)
		case !errors.Is(err, os.ErrNotExist):
			log.Printf("%s: %s, which no row names: %v", who, id, err)
		}
	}
	return dropped
}

// snapsOf are the snapshots in acct's directory.
func snapsOf(acct Account) (snaps []string, err error) {
	es, err := os.ReadDir(acct.Snaps)
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	for _, e := range es {
		if ids.Is(ids.Snap, e.Name()) {
			snaps = append(snaps, e.Name())
		}
	}
	return snaps, err
}

// dropSnapshot deletes snapshot id, one that failed or a review's that nothing needs any more (#165), its subvolume first: if
// that fails, its row, if written, stays so that prune, or for a review's the next review or start, deletes the subvolume
// later, and names no task, so no restore finds it (#222).
func (t *tasks) dropSnapshot(acct Account, id string) {
	if derr := t.overQuota(func() error { return t.cfg.Btrfs.Delete(filepath.Join(acct.Snaps, id)) }); derr != nil && !errors.Is(derr, os.ErrNotExist) {
		log.Printf("snapshot %s: its subvolume is not deleted: %v; its row, if any, stays, so it goes later", id, derr)
		if _, derr := t.db.Exec(`UPDATE workspace_snapshots SET task=NULL WHERE id=?`, id); derr != nil {
			log.Printf("snapshot %s: its row still names its task: %v", id, derr)
		}
	} else if _, derr := t.db.Exec(`DELETE FROM workspace_snapshots WHERE id=?`, id); derr != nil {
		log.Printf("snapshot %s: its subvolume is deleted, but not its row: %v", id, derr)
	}
}

// pastIfFull runs step, and past the limits (overQuota) only if one of them stops it: meanwhile agents can write past theirs too.
func (t *tasks) pastIfFull(step func() error) error {
	err := step()
	if quota.Full(err) {
		err = t.overQuota(step)
	}
	return err
}

// deleteSnapshot deletes snapshot id of acct and then its row, once the delete is durable (#222). A subvolume that is gone already is no
// error.
func (t *tasks) deleteSnapshot(acct Account, id string) error {
	err := t.pastIfFull(func() error { return t.cfg.Btrfs.Delete(filepath.Join(acct.Snaps, id)) })
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if _, err := t.db.Exec(`DELETE FROM workspace_snapshots WHERE id=?`, id); err != nil {
		return fmt.Errorf("the subvolume is deleted, but not its row: %v", err)
	}
	return nil
}

// prune deletes the workspace's snapshots of kind past its newest KeepTaskStart, KeepAgent or KeepPreRestore, in the order
// their rows went in: ids and created_at come from the wall clock, which can step back (#222). A task-start snapshot counts among
// those of tasks with a parent, or among the others, as task_registry has its task. It spares each that an open
// workspace.restore row names, which its restore must still find (#30); the caller holds the workspace's lock. A row
// goes only once its subvolume's delete is durable, and one whose subvolume is gone goes at the next prune.
func (t *tasks) prune(acct Account, kind string) {
	keep := map[string]int{"task-start": KeepTaskStart, "agent": KeepAgent, "pre-restore": KeepPreRestore}[kind]
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	rows, err := t.db.Query(`SELECT s.id FROM (SELECT id, row_number() OVER (PARTITION BY kind='task-start' AND EXISTS(SELECT 1 FROM task_registry t
		WHERE t.task=workspace_snapshots.task AND t.parent IS NOT NULL) ORDER BY rowid DESC) n FROM workspace_snapshots WHERE workspace=? AND kind=?) s
		WHERE s.n > ? AND NOT EXISTS(SELECT 1 FROM pending p WHERE p.state IN ('pending','approved','executing') AND json_extract(p.op, '$.name') = 'workspace.restore'
		AND json_extract(p.op, '$.args.id') = s.id)`, ws, kind, keep)
	if err != nil {
		log.Printf("snapshot prune %s: %v", ws, err)
		return
	}
	var old []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			old = append(old, id)
		}
	}
	rows.Close()
	for _, id := range old {
		if err := t.deleteSnapshot(acct, id); err != nil {
			log.Printf("snapshot prune %s: %s: %v", ws, id, err)
			continue
		}
		log.Printf("snapshot prune %s: %s deleted", ws, id)
	}
}

// sweepSnapshots runs at rootd's start, before the accept loops, so no snapshot is in flight (#224): a rootd that
// stopped between a snapshot and its row left a subvolume that no row names, which prune never deletes, and one that stopped
// during an attach left that one's (#453). It deletes each one in an active agent's snapshots dir but the reviewed one, and each
// snapshot of a review that ended with the rootd that ran it, so that no clear names it (#165).
func (t *tasks) sweepSnapshots() {
	if t.cfg.Btrfs == nil {
		return
	}
	all, err := accounts.List(t.db)
	if err != nil {
		log.Printf("snapshot sweep: agents: %v", err)
		return
	}
	for _, a := range all {
		if !a.Active {
			continue
		}
		acct, err := t.cfg.Accounts.Lookup(a.Name)
		if err != nil {
			log.Printf("snapshot sweep %s: %v", a.Name, err)
			continue
		}
		for _, id := range t.unclaimed(accounts.WorkspaceSubject(acct.Name, int(acct.UID))) {
			log.Printf("snapshot sweep %s: %s goes: its review ended when rootd stopped", a.Name, id)
			t.dropSnapshot(acct, id)
		}
		snaps, err := snapsOf(acct)
		if err != nil {
			log.Printf("snapshot sweep %s: %v", a.Name, err)
		}
		t.dropLoose(acct, "snapshot sweep "+a.Name, snaps...)
	}
}

// unclaimed is the snapshots that reviews of ws made and that no taint.clear names, whatever became of it.
func (t *tasks) unclaimed(ws string) (ids []string) {
	rows, err := t.db.Query(`SELECT id FROM workspace_snapshots s WHERE workspace=? AND kind='clean-baseline' AND NOT EXISTS(SELECT 1 FROM pending p
		WHERE p.task = '' AND json_extract(p.op, '$.name') = 'taint.clear' AND json_extract(p.op, '$.args.contentId') = s.id)`, ws)
	if err != nil {
		log.Printf("snapshot sweep %s: the snapshots of its reviews: %v", ws, err)
		return nil
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	return ids
}

// snapshotExec is workspace.snapshot's executor (§5.3, #30): a Safe op, so a clean or a tainted task's runs unsigned,
// and its reply holds the new snapshot's id. It runs in the workspace's lock, from before its INTENT through RESULT,
// and its records go INTENT, TAINT, RESULT. The snapshot is kind agent, its row naming the task.
type snapshotExec struct{}

// Bind binds the agent and the id the new snapshot takes, once the task is under its cap. It reads rootd.db alone, so
// a quote prices it exactly.
func (snapshotExec) Bind(s *server, c *bindCtx, _ map[string]any) (binding, reply) {
	if !s.snapshots() {
		return binding{}, deny(floor(ops.FloorNever, "never_available", "workspace.snapshot"), "floor.not_built")
	}
	if rep := s.snapCap(c.row.task, ""); rep != nil {
		return binding{}, rep
	}
	return binding{args: map[string]any{}, bound: map[string]any{"agent": c.row.agent, "snapshot": ids.New(ids.Snap)}}, nil
}

// snapCap is workspace.snapshots_task (#30): the task's agent snapshots, executed or running (but row self's), against
// the budget, CAP_REACHED{snapshots_task} at it. Pending rows count, not snapshot rows, which prune deletes. A
// budgets.toml that doesn't parse is BUSY.
func (s *server) snapCap(task, self string) reply {
	const name = "workspace.snapshot"
	b, err := budgets.Read(s.budgetsPath())
	if err != nil {
		return denyBecause(floor(ops.Busy, "", name), "floor.budgets", "budgets.toml does not parse: "+trunc(err.Error(), 900))
	}
	limit := b.Get("workspace.snapshots_task")
	var n int64
	if err := s.reader().QueryRow(`SELECT count(*) FROM pending WHERE task=? AND id != ? AND json_extract(op, '$.name') = 'workspace.snapshot'
		AND state IN ('executing','executed')`, task, self).Scan(&n); err != nil {
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	if n >= limit {
		return denyBecause(ops.Deny(ops.CapReached, "snapshots_task", ops.Slots{Op: name, By: "floor", Limit: &limit}), "floor.snapshots_task",
			fmt.Sprintf("snapshots_task: task %s took %d snapshots, workspace.snapshots_task is %d", task, n, limit))
	}
	return nil
}

// snapChecks are a snapshot's checks in its workspace's lock, before its INTENT: the cap again, exact now that one
// snapshot of the workspace runs at a time, and no nested subvolume, which taints the workspace (§4.1). self is the
// row that runs it, "" before a run row.
func (s *server) snapChecks(task, agent, self string) reply {
	if rep := s.snapCap(task, self); rep != nil {
		return rep
	}
	t := s.tasks
	if !s.snapshots() {
		return deny(floor(ops.FloorNever, "never_available", "workspace.snapshot"), "floor.not_built")
	}
	acct, err := t.cfg.Accounts.Lookup(agent)
	if err != nil {
		return denyBecause(floor(ops.EffectFailed, "", "workspace.snapshot"), "floor.snapshot", fmt.Sprintf("agent %s: %v", agent, err))
	}
	if err := t.noNested(acct); err != nil {
		code := ops.EffectFailed
		if errors.Is(err, errNested) {
			code = ops.NestedSubvolume
		}
		return denyBecause(floor(code, "", "workspace.snapshot"), "floor.nested", escaped(err.Error()))
	}
	return nil
}

// snapshots reports whether this rootd takes snapshots: a box's does; a test's may not.
func (s *server) snapshots() bool {
	return s.tasks != nil && s.tasks.cfg.Accounts != nil && s.tasks.cfg.Btrfs != nil
}

// snapHold is an agent snapshot's start in the workspace's lock, before its run row and INTENT: the lock, waited for
// until due (BUSY past it, with no row and no INTENT), then snapChecks.
func (s *server) snapHold(row taskRow, due time.Time) (unlock func(), rep reply) {
	if !s.snapshots() {
		return nil, deny(floor(ops.FloorNever, "never_available", "workspace.snapshot"), "floor.not_built")
	}
	if unlock = s.tasks.wsLock(accounts.WorkspaceSubject(row.agent, row.uid), due.Sub(s.clock())); unlock == nil {
		return nil, denyBecause(floor(ops.Busy, "", "workspace.snapshot"), "floor.workspace_lock", errBusy.Error())
	}
	if rep = s.snapChecks(row.task, row.agent, ""); rep != nil {
		unlock()
		return nil, rep
	}
	return unlock, nil
}

// Recheck is an approved snapshot's checks, with the workspace's lock held (executeRow): snapChecks, each refusal
// the row's.
func (snapshotExec) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	if rep := s.snapChecks(p.Task, p.Agent, id); rep != nil {
		d, _ := rep["denial"].(ops.Denial)
		return s.refusal(id, d, str(rep, "detail"))
	}
	return nil
}

// Effect takes the snapshot P binds once its INTENT is ACKed (take), then the workspace's agent snapshots past
// KeepAgent go, in the same lock. A failed snapshot's subvolume goes, and the task gets EFFECT_FAILED.
func (snapshotExec) Effect(s *server, _ string, p pendingP, _ json.RawMessage) effectOut {
	t, snap := s.tasks, str(p.bound, "snapshot")
	acct, err := t.cfg.Accounts.Lookup(p.Agent)
	if err != nil {
		return effectOf(p.Name, nil, err)
	}
	snapped, err := t.take(acct, "task:"+p.Task, p.Task, "agent", snap)
	if err != nil {
		if snapped {
			t.dropSnapshot(acct, snap)
		}
		return effectOf(p.Name, nil, err)
	}
	t.prune(acct, "agent")
	return effectOut{out: map[string]any{"id": snap}}
}

// Reconcile settles a snapshot whose INTENT has no RESULT by its row, which take writes last: there, it was taken; not
// there, it never was, and rootd's start deleted any subvolume of it (sweepSnapshots).
func (snapshotExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	snap := str(p.bound, "snapshot")
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots WHERE id=? AND task=? AND kind='agent'`, snap, p.Task).Scan(&n); err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": err.Error()}
	}
	if n == 1 {
		return s.result(row.ID, p, "executed", ops.Denial{}, map[string]any{"id": snap}, "")
	}
	return s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", p.Name), nil, "no row names snapshot "+snap+": it was never taken")
}
