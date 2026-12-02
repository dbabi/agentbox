package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
)

// snapSchema is Appendix E's workspace_snapshots, plus the task-start kind: rootd snapshots the workspace before every
// task's container starts, so `agentbox task undo` can put back what the task deleted (#103). Taint lives in taint.db
// as snap:<id>.
// shortcut: tree_digest stays empty until a restore approval binds one (§5.4); undo is an admin op on rootd-admin.sock.
const snapSchema = `
CREATE TABLE IF NOT EXISTS workspace_snapshots(id TEXT PRIMARY KEY, workspace TEXT NOT NULL, agent TEXT NOT NULL, task TEXT,
  kind TEXT NOT NULL CHECK(kind IN ('agent','pre-restore','clean-baseline','task-start')),
  tree_digest TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS workspace_snapshots_ws ON workspace_snapshots(workspace, kind, id);
`

// KeepTaskStart is how many task-start snapshots each workspace keeps. Only that kind is pruned: clean-baseline,
// pre-restore and agent snapshots stay until a human removes them.
const KeepTaskStart = 5

// Btrfs is the subvolume calls snapshots make; tests replace it.
type Btrfs interface {
	// Snapshot snapshots subvolume src at dst, in qgroup q.
	Snapshot(src, dst, q string, readOnly bool) error
	// Delete deletes subvolume subvol, durably once it returns; a missing subvol is an os.ErrNotExist error.
	Delete(subvol string) error
	// Exchange swaps two paths in one step (renameat2 RENAME_EXCHANGE).
	Exchange(a, b string) error
}

type btrfsCmd struct{}

func (btrfsCmd) Snapshot(src, dst, q string, ro bool) error {
	args := []string{"subvolume", "snapshot", "-i", q}
	if ro {
		args = append(args, "-r")
	}
	_, err := quota.Run("btrfs", append(args, src, dst)...)
	return err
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

func (btrfsCmd) Exchange(a, b string) error { return exchange(a, b) }

// wsTaint is the workspace's row in auditd's view of holder, which must hold it (as a writer or a subject).
func (t *tasks) wsTaint(holder, ws string) (taintSubject, error) {
	rep, err := t.query(map[string]any{"type": "taint.get", "holder": holder})
	if err != nil || !rep.OK || rep.View == nil {
		return taintSubject{}, fmt.Errorf("auditd taint.get: %v", err)
	}
	for _, s := range rep.View.Subjects {
		if s.Subject == ws {
			return s, nil
		}
	}
	return taintSubject{}, fmt.Errorf("auditd taint.get: %s is not in %s's view", ws, holder)
}

// snapshot takes a read-only snapshot of acct's workspace into its qgroup 1/N and records it (§5.3 Snapshots carry
// taint). It refuses NESTED_SUBVOLUME first (§4.1): a nested subvolume would be an empty dir in the snapshot. The
// INTENT binds the workspace epoch, so it is ACKed only if the taint is unchanged; snap:<id> then gets the taint the
// workspace had before or after the snapshot. The row is written only once that TAINT went through, so undo never
// restores a snapshot with a wrong label. A snapshot whose TAINT, row or RESULT failed is deleted, its subvolume
// first: if that fails, its row, if written, stays so prune deletes the subvolume later, and names no task, so undo
// never restores it (#222). holder is a task whose auditd view holds the workspace.
func (t *tasks) snapshot(acct Account, holder, task, kind string) (string, error) {
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	if n, err := t.nested(acct.Workspace); err != nil {
		return "", fmt.Errorf("nested subvolume check: %v", err)
	} else if len(n) > 0 {
		// tainted as at agent.remove (refuseNested): the snapshot would lack what the subvolume holds (#222)
		if err := t.audit(map[string]any{"type": "TAINT", "subject": ws, "source": "nested_subvolume"}); err != nil {
			log.Printf("snapshot of %s: NESTED_SUBVOLUME: the workspace taint was not ACKed: %v", ws, err)
		}
		return "", fmt.Errorf("%s: the workspace holds nested subvolumes %q; remove them by hand first", ops.NestedSubvolume, n)
	}
	cur, err := t.wsTaint(holder, ws)
	if err != nil {
		return "", err
	}
	id := ids.New(ids.Snap)
	origin := "rootd"
	if kind == "pre-restore" { // part of an admin's undo, which auditd takes in disk-full mode too (#222)
		origin = "admin"
	}
	if err := t.audit(map[string]any{"type": "INTENT", "opId": id, "name": "workspace.snapshot", "origin": origin, "agent": acct.Name,
		"task": task, "taintEpochs": map[string]int64{ws: cur.Epoch}}); err != nil {
		return "", fmt.Errorf("audit: the snapshot INTENT was not ACKed: %v", err)
	}
	dst, snapped := filepath.Join(acct.Snaps, id), false
	err = os.MkdirAll(acct.Snaps, 0o700)
	if err == nil {
		err = t.cfg.Btrfs.Snapshot(acct.Workspace, dst, quota.AgentQgroup(int(acct.UID)-accounts.UIDBase), true)
		snapped = err == nil
	}
	tainted := cur.Tainted
	if err == nil && !tainted {
		// a concurrent task may have tainted the workspace and written to it during the snapshot. Taint only goes up
		// between the two reads (a clear is its own signed op), so this read bounds what the snapshot holds.
		var after taintSubject
		after, err = t.wsTaint(holder, ws)
		tainted = after.Tainted
	}
	if err == nil && tainted {
		err = t.audit(map[string]any{"type": "TAINT", "subject": "snap:" + id, "source": ws})
	}
	if err == nil {
		_, err = t.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,?,?,?,?)`,
			id, ws, acct.Name, task, kind, t.now())
	}
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", err.Error()
	}
	if aerr := t.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail}); err == nil && aerr != nil {
		err = fmt.Errorf("audit: the snapshot RESULT was not ACKed: %v", aerr)
	}
	if err != nil && snapped {
		if derr := t.cfg.Btrfs.Delete(dst); derr != nil && !errors.Is(derr, os.ErrNotExist) {
			log.Printf("snapshot %s: the subvolume of a failed snapshot, %s: %v; its row, if any, stays for prune", id, dst, derr)
			if _, derr := t.db.Exec(`UPDATE workspace_snapshots SET task=NULL WHERE id=?`, id); derr != nil {
				log.Printf("snapshot %s: the row of a failed snapshot still names its task: %v", id, derr)
			}
		} else if _, derr := t.db.Exec(`DELETE FROM workspace_snapshots WHERE id=?`, id); derr != nil {
			log.Printf("snapshot %s: the row of a failed snapshot: %v", id, derr)
		}
	}
	return id, err
}

// prune deletes the workspace's task-start snapshots past the newest KeepTaskStart, in the order their rows went in:
// ids and created_at come from the wall clock, which can step back (#222). A row goes only once its subvolume's delete
// is durable, and one whose subvolume is gone goes at the next prune.
func (t *tasks) prune(acct Account) {
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	rows, err := t.db.Query(`SELECT id FROM workspace_snapshots WHERE workspace=? AND kind='task-start' ORDER BY rowid DESC LIMIT -1 OFFSET ?`, ws, KeepTaskStart)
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
		p := filepath.Join(acct.Snaps, id)
		if err := t.cfg.Btrfs.Delete(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("snapshot prune %s: %s: %v", ws, id, err)
			continue
		}
		if _, err := t.db.Exec(`DELETE FROM workspace_snapshots WHERE id=?`, id); err != nil {
			log.Printf("snapshot prune %s: %s: the subvolume is deleted, but not its row: %v", ws, id, err)
			continue
		}
		log.Printf("snapshot prune %s: %s deleted", ws, id)
	}
}

// sweepSnapshots runs at rootd's start, before the accept loops, so no snapshot is in flight (#224): a rootd that
// stopped between a snapshot and its row left a subvolume that no row names, which prune never deletes. It deletes
// each one in an active agent's snapshots dir.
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
		es, err := os.ReadDir(acct.Snaps)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("snapshot sweep %s: %v", a.Name, err)
		}
		for _, e := range es {
			id := e.Name()
			if !ids.Is(ids.Snap, id) {
				continue
			}
			var x int
			if err := t.db.QueryRow(`SELECT 1 FROM workspace_snapshots WHERE id=?`, id).Scan(&x); !errors.Is(err, sql.ErrNoRows) {
				if err != nil {
					log.Printf("snapshot sweep %s: %s: %v", a.Name, id, err)
				}
				continue
			}
			if err := t.cfg.Btrfs.Delete(filepath.Join(acct.Snaps, id)); err != nil {
				log.Printf("snapshot sweep %s: %s, which no row names: %v", a.Name, id, err)
				continue
			}
			log.Printf("snapshot sweep %s: %s deleted: no row names it, so rootd stopped while it was made", a.Name, id)
		}
	}
}

// undo is `agentbox task undo <task>` on rootd-admin.sock: a signed workspace.restore of the task's start snapshot
// (§5.3). It refuses while a task or an attach of the agent is live, and holds the agent's task block throughout, so
// no task or attach starts mid-restore (a rootd crash leaves the block for `agentbox attach rescan`).
// The current tree is kept first as a pre-restore snapshot, with the current taint. auditd's INTENT sets the
// workspace taint to max(current, snapshot) as a new epoch; then the restored subvolume and the current one swap in one
// rename, and the old one is deleted.
// shortcut: the signer is the admin on rootd-admin.sock (peer uid), not an SSHSIG approval; that lands with approvals.
func (t *tasks) undo(task, signer string) reply {
	if !ids.Is(ids.Task, task) {
		return fail("bad_task_id")
	}
	var snap, agent, ws string
	err := t.db.QueryRow(`SELECT id, agent, workspace FROM workspace_snapshots WHERE task=? AND kind='task-start'`, task).Scan(&snap, &agent, &ws)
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
	hold := "undo:" + snap
	// marked before the hold is taken and until it is gone, so attach rescan never takes it for a crashed attach (#222)
	if _, busy := t.undos.LoadOrStore(agent, hold); busy {
		return reply{"ok": false, "error": "undo: another undo of " + agent + " is running"}
	}
	defer t.undos.Delete(agent)
	if err := attach.Begin(t.db, agent, hold, t.cfg.Now()); err != nil {
		return reply{"ok": false, "error": "undo: " + err.Error()}
	}
	defer attach.End(t.db, agent, hold, nil)
	next := acct.Workspace + ".undo-" + snap
	// a rootd that died mid-undo left it: before the swap it is a copy of snap, after it the tree the pre-restore
	// snapshot holds, so neither is lost
	if _, err := os.Lstat(next); err == nil {
		if err := t.cfg.Btrfs.Delete(next); err != nil {
			return reply{"ok": false, "error": "undo: a leftover " + next + " from an earlier undo: " + err.Error()}
		}
		log.Printf("task undo %s: deleted %s, left by an earlier undo", task, next)
	}
	holder := "task:" + task
	if err := t.audit(map[string]any{"type": "SUBJECT_ADD", "task": holder, "subject": ws}); err != nil {
		return reply{"ok": false, "error": "audit: " + err.Error()}
	}
	pre, err := t.snapshot(acct, holder, task, "pre-restore")
	if err != nil {
		return reply{"ok": false, "error": "undo: pre-restore snapshot: " + err.Error()}
	}
	id := newDenyID()
	if err := t.audit(map[string]any{"type": "INTENT", "opId": id, "name": "workspace.restore", "origin": "admin", "signer": signer,
		"agent": agent, "workspace": ws, "args": map[string]string{"id": snap}}); err != nil {
		return reply{"ok": false, "error": "audit: the restore INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	err = t.cfg.Btrfs.Snapshot(filepath.Join(acct.Snaps, snap), next, quota.AgentQgroup(int(acct.UID)-accounts.UIDBase), false)
	if err == nil {
		// the restored tree was never scanned: unchecked before the swap, so a rootd that dies after it still leaves the
		// next task to scan it, and under the scan lock, so a scan of the tree it replaces can't check it again (#222)
		mu := t.scanLock(ws)
		mu.Lock()
		if _, err = t.db.Exec(`UPDATE secret_scan SET checked=0 WHERE workspace=?`, ws); err == nil {
			err = t.cfg.Btrfs.Exchange(next, acct.Workspace)
		}
		mu.Unlock()
		if err != nil {
			t.cfg.Btrfs.Delete(next)
		}
	}
	if err == nil {
		if derr := t.cfg.Btrfs.Delete(next); derr != nil { // the pre-restore snapshot holds the same tree
			log.Printf("task undo %s: the replaced workspace %s: %v", task, next, derr)
		}
	}
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", err.Error()
	}
	aerr := t.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail})
	if err != nil {
		return reply{"ok": false, "error": "undo: " + err.Error(), "preRestore": pre}
	}
	after, terr := t.wsTaint(holder, ws)
	log.Printf("task undo %s: workspace %s restored from %s (pre-restore %s), tainted %v", task, ws, snap, pre, after.Tainted)
	rep := reply{"ok": true, "task": task, "snapshot": snap, "preRestore": pre, "tainted": after.Tainted}
	if aerr != nil || terr != nil {
		rep["ok"], rep["error"] = false, fmt.Sprintf("restored, but the audit RESULT or taint read failed: %v %v", aerr, terr)
	}
	return rep
}
