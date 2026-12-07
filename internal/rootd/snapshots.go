package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/quota"
)

// snapSchema is Appendix E's workspace_snapshots, plus the task-start kind: rootd snapshots the workspace before every
// task's container starts, so `agentbox task undo` can put back what the task deleted (#103). Taint lives in taint.db
// as snap:<id>. tree_digest is empty until the first undo of the snapshot binds its tree's digest (§5.4), which every
// later one must match (#360).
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
// never restores it (#222). holder is a task whose auditd view holds the workspace; id is the snapshot's: a new one, or
// the pre-restore id an undo's P binds (#360).
func (t *tasks) snapshot(acct Account, holder, task, kind, id string) (string, error) {
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	if err := t.noNested(acct); err != nil {
		return "", err
	}
	cur, err := t.wsTaint(holder, ws)
	if err != nil {
		return "", err
	}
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
