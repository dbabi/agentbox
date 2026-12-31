package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
)

// A person's side of an agent's workspace snapshots (#1090): what each of them holds, and the removal of one. An undo keeps the tree that
// it replaced in a pre-restore snapshot, which counts against the agent's disk limit. So after the undo of a task that filled the disk the
// agent can't write until that snapshot is gone.

// agentSnap is one snapshot of an agent, as agentbox snapshot list shows it.
type agentSnap struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"`
	Task      string `json:"task,omitempty"`      // the task whose view it was made in: of a pre-restore one the task that was undone
	CreatedAt int64  `json:"createdAt,omitempty"` // not of an attach's, which has no row
	Bytes     uint64 `json:"bytes"`               // all that it holds
	Alone     uint64 `json:"alone"`               // what no other subvolume holds: its removal frees that much
	Keep      string `json:"keep,omitempty"`      // why it can't be removed
}

// agentSnaps are acct's snapshots, the oldest first, without what they hold: those of workspace_snapshots, and then the one that an admin
// accepted at an attach (#453), if no clear has replaced it since: the snapshot of a clear has a row.
func (t *tasks) agentSnaps(acct Account) ([]agentSnap, error) {
	rows, err := t.db.Query(`SELECT id, kind, coalesce(task, ''), created_at, coalesce((SELECT p.id FROM pending p WHERE p.state IN ('pending','approved','executing')
		AND json_extract(p.op, '$.name') = 'workspace.restore' AND json_extract(p.op, '$.args.id') = s.id LIMIT 1), '')
		FROM workspace_snapshots s WHERE workspace=? ORDER BY rowid`, accounts.WorkspaceSubject(acct.Name, int(acct.UID)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	snaps := []agentSnap{}
	for rows.Next() {
		var a agentSnap
		var open string
		if err := rows.Scan(&a.ID, &a.Kind, &a.Task, &a.CreatedAt, &open); err != nil {
			return nil, err
		}
		switch {
		case a.Kind == reviewKind:
			a.Keep = "the agent's next clear replaces it"
		case open != "":
			a.Keep = open + " asks to restore it"
		}
		snaps = append(snaps, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	reviewed, err := attach.Reviewed(t.db, acct.Name)
	if err == nil && reviewed != "" && !slices.ContainsFunc(snaps, func(a agentSnap) bool { return a.ID == reviewed }) {
		snaps = append(snaps, agentSnap{ID: reviewed, Kind: "attach", Keep: "the agent's next clear or accepted attach replaces it"})
	}
	return snaps, err
}

// snapshotList is rootd-admin.sock's snapshot.list{agent}: the agent's snapshots with what each one holds, and how much the agent can
// still write.
func (s *server) snapshotList(agent string) reply {
	no := func(err error) reply { return reply{"ok": false, "error": "snapshot.list: " + err.Error()} }
	acct, err := s.tasks.cfg.Accounts.Lookup(agent)
	if err != nil {
		return no(err)
	}
	snaps, err := s.tasks.agentSnaps(acct)
	if err != nil {
		return no(err)
	}
	if s.held != nil {
		paths := make([]string, len(snaps))
		for i, a := range snaps {
			paths[i] = filepath.Join(acct.Snaps, a.ID)
		}
		held, err := s.held(paths...)
		if err != nil {
			return no(err)
		}
		for i, q := range held {
			snaps[i].Bytes, snaps[i].Alone = q.Rfer, q.Excl
		}
	}
	return s.withRoom(reply{"ok": true, "snapshots": snaps}, acct)
}

// withRoom is rep with how many bytes acct can still write, if rootd can tell: while qgroups are inconsistent their numbers are wrong.
func (s *server) withRoom(rep reply, acct Account) reply {
	if s.bench.room == nil || s.fencedNow() { // no room: a rootd with no quotas (tests)
		return rep
	}
	room, err := s.bench.room(benchN(acct))
	if err != nil {
		log.Printf("snapshots of %s: how much of its disk is left: %v", acct.Name, err)
		return rep
	}
	rep["room"] = room
	return rep
}

// snapshotRemove is the admin op snapshot.remove{id}. It needs no approver's signature, as it gives no one anything: it takes a way back.
// It answers once the space counts no more, so that the agent can write.
func (s *server) snapshotRemove(id string) reply {
	acct, err := s.removeSnapshot(id)
	if err != nil {
		return reply{"ok": false, "error": "snapshot.remove: " + err.Error()}
	}
	log.Printf("snapshot %s of agent %s deleted by an admin", id, acct.Name)
	if s.freed != nil {
		if err := s.freed(); err != nil {
			log.Printf("snapshot %s: its space: %v", id, err)
		}
	}
	return s.withRoom(reply{"ok": true, "agent": acct.Name}, acct)
}

// removeSnapshot deletes snapshot id, with its records, in its workspace's lock and beside no account step: agent.remove moves the
// snapshots away. It returns whose it was.
func (s *server) removeSnapshot(id string) (acct Account, err error) {
	if !ids.Is(ids.Snap, id) {
		return acct, errors.New("bad_snapshot_id")
	}
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	t := s.tasks
	var agent, ws string
	if err := s.db.QueryRow(`SELECT agent, workspace FROM workspace_snapshots WHERE id=?`, id).Scan(&agent, &ws); errors.Is(err, sql.ErrNoRows) {
		return acct, fmt.Errorf("no snapshot %s that can be removed", id)
	} else if err != nil {
		return acct, err
	}
	acct, err = t.cfg.Accounts.Lookup(agent)
	if err != nil || accounts.WorkspaceSubject(acct.Name, int(acct.UID)) != ws {
		return acct, fmt.Errorf("agent %s is gone or was replaced; its snapshots are archived", agent)
	}
	unlock := t.wsLock(ws, restoreWait)
	if unlock == nil {
		return acct, errBusy
	}
	defer unlock()
	snaps, err := t.agentSnaps(acct)
	if err != nil {
		return acct, err
	}
	var kind string
	for _, a := range snaps {
		if a.ID == id && a.Keep != "" {
			return acct, fmt.Errorf("%s stays: %s", id, a.Keep)
		} else if a.ID == id {
			kind = a.Kind
		}
	}
	if kind == "" {
		return acct, fmt.Errorf("%s is gone already", id)
	}
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": "snapshot.remove", "origin": "admin", "agent": acct.Name,
		"args": map[string]string{"id": id}}); err != nil {
		return acct, fmt.Errorf("audit: the INTENT was not ACKed, nothing changed: %v", err)
	}
	err = t.deleteSnapshot(acct, id)
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", trunc(err.Error(), 1024)
	}
	if aerr := s.audit(map[string]any{"type": "RESULT", "opId": op, "status": status, "detail": detail}); err == nil && aerr != nil {
		err = fmt.Errorf("%s is deleted, but the audit RESULT was not ACKed: %v", id, aerr)
	}
	return acct, err
}
