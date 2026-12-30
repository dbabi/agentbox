package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
)

// snapshotOf is snapshot.list of agent arg, or snapshot.remove of snapshot arg, from this test's user on rootd-admin.sock.
func (u *undoRig) snapshotOf(op, arg string) reply {
	r := request{Op: "snapshot." + op}
	if op == "list" {
		r.Agent = arg
	} else {
		r.ID = arg
	}
	return u.s.admin(r, peer{uid: uint32(os.Getuid())})
}

// undid runs a task that writes b.txt and undoes it: the ids of the task's start snapshot and of the one that has b.txt.
func (u *undoRig) undid(t *testing.T) (start, pre string) {
	t.Helper()
	id := u.undone(t, u.run(t, func() { u.put(t, "b.txt", "two") }))
	if rep := u.approve(t, id); rep["state"] != "executed" || exists(filepath.Join(u.ws, "b.txt")) {
		t.Fatalf("the undo: %v", rep)
	}
	starts, pres := u.rowsOf("task-start"), u.rowsOf("pre-restore")
	return starts[len(starts)-1], pres[len(pres)-1]
}

// keptSnapshot is a snapshot of claude's of kind, with a row and a directory.
func (u *undoRig) keptSnapshot(t *testing.T, kind string) string {
	t.Helper()
	id := ids.New(ids.Snap)
	_, err := u.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, kind, created_at) VALUES(?,?,'claude',?,1)`, id, undoWS, kind)
	must(t, err, os.MkdirAll(filepath.Join(u.snaps, id), 0o700))
	return id
}

// asksFor is an open ask for the restore of snap, as an agent's.
func (u *undoRig) asksFor(t *testing.T, snap string) string {
	t.Helper()
	id := ids.New(ids.Pending)
	_, err := u.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES(?,?,'claude',?,'{}','h','n','pending',?,?,1)`, id, u.task, `{"name":"workspace.restore","args":{"id":"`+snap+`"}}`, id, time.Now().Add(time.Hour).UnixMilli())
	must(t, err)
	return id
}

// quotas gives the rig qgroups: the snapshot at place i of a list holds 100+i bytes, i of them alone, and claude can write room more bytes.
func (u *undoRig) quotas(t *testing.T, room uint64) {
	u.s.held = func(paths ...string) ([]quota.Qgroup, error) {
		qs := make([]quota.Qgroup, len(paths))
		for i, p := range paths {
			if filepath.Dir(p) != u.snaps {
				t.Errorf("what %s holds, not in %s", p, u.snaps)
			}
			qs[i] = quota.Qgroup{Rfer: 100 + uint64(i), Excl: uint64(i)}
		}
		return qs, nil
	}
	u.s.inconsistent = func() (bool, error) { return false, nil }
	u.s.bench.room = func(n int) (uint64, error) {
		if n != 1 {
			t.Errorf("the room of agent %d", n)
		}
		return room, nil
	}
}

// #1090: snapshot.list has each snapshot of the agent once, the oldest first and the one of an attach last, with what it holds, what of
// that it holds alone, and why it stays if it does; and how much the agent can still write. That is left out while the numbers are wrong,
// and under the quota fence there is no list.
func TestSnapshotList(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	if rep := u.snapshotOf("list", "claude"); rep["ok"] != true || fmt.Sprint(rep["snapshots"]) != "[]" || len(rep) != 2 {
		t.Errorf("no snapshot, no quotas: %v", rep)
	}
	start, pre := u.undid(t)
	own, base, reviewed := u.keptSnapshot(t, "agent"), u.keptSnapshot(t, reviewKind), ids.New(ids.Snap)
	_, err := u.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, kind, created_at) VALUES(?,'workspace:codex#2','codex','agent',1)`, ids.New(ids.Snap))
	must(t, err, attach.SaveBaseline(u.s.db, "claude", map[string]string{}, reviewed))
	open := u.asksFor(t, own)
	u.quotas(t, 4096)
	var task string
	u.s.db.QueryRow(`SELECT task FROM workspace_snapshots WHERE id=?`, start).Scan(&task)
	want := []agentSnap{
		{ID: start, Kind: "task-start", Task: task, Bytes: 100},
		{ID: pre, Kind: "pre-restore", Task: task, Bytes: 101, Alone: 1},
		{ID: own, Kind: "agent", Bytes: 102, Alone: 2, Keep: open + " asks to restore it"},
		{ID: base, Kind: reviewKind, Bytes: 103, Alone: 3, Keep: "the agent's next clear replaces it"},
		{ID: reviewed, Kind: "attach", Bytes: 104, Alone: 4, Keep: "the agent's next clear or accepted attach replaces it"},
	}
	rep := u.snapshotOf("list", "claude")
	got, _ := rep["snapshots"].([]agentSnap)
	for i := range got {
		if (got[i].CreatedAt == 0) != (got[i].Kind == "attach") {
			t.Errorf("%s: made at %d", got[i].Kind, got[i].CreatedAt)
		}
		got[i].CreatedAt = 0
	}
	if rep["ok"] != true || rep["room"] != uint64(4096) || !slices.Equal(got, want) {
		t.Errorf("the list: %+v, room %v\nwant %+v", got, rep["room"], want)
	}
	if rep := u.snapshotOf("list", "codex"); rep["ok"] != false || rep["snapshots"] != nil {
		t.Errorf("an agent that isn't there: %v", rep)
	}

	must(t, attach.SaveBaseline(u.s.db, "claude", map[string]string{}, base))
	if got, _ := u.snapshotOf("list", "claude")["snapshots"].([]agentSnap); len(got) != 4 || got[3].ID != base || got[3].Kind != reviewKind {
		t.Errorf("after a clear, whose snapshot an attach compares with too: %+v", got)
	}

	u.s.bench.room = func(int) (uint64, error) { return 0, errors.New("no such qgroup") }
	if rep := u.snapshotOf("list", "claude"); rep["ok"] != true || len(rep) != 2 {
		t.Errorf("a room that can't be read: %v", rep)
	}
	u.quotas(t, 4096)
	u.s.inconsistent = func() (bool, error) { return true, nil }
	if rep := u.snapshotOf("list", "claude"); rep["ok"] != true || len(rep) != 2 {
		t.Errorf("a room while qgroups are inconsistent: %v", rep)
	}
	u.s.held = func(...string) ([]quota.Qgroup, error) { return nil, errors.New("no quota") }
	if rep := u.snapshotOf("list", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "no quota") {
		t.Errorf("snapshots whose size can't be read: %v", rep)
	}
	u.s.fenced.Store(true)
	for _, op := range []string{"list", "remove"} {
		if rep := u.snapshotOf(op, map[string]string{"list": "claude", "remove": pre}[op]); rep["ok"] != false || rep["reason"] != "quota_fence" {
			t.Errorf("snapshot.%s under the fence: %v", op, rep)
		}
	}
}

// #1090: snapshot.remove deletes a snapshot and then its row, between its INTENT and its RESULT, and answers with the agent's room once the
// space counts no more. It refuses, with no record and nothing changed, what isn't an id of a snapshot with a row, one of an agent that is
// gone, a review's, one that an open ask wants to restore, and any while a snapshot or a restore holds the workspace. After a delete that
// failed the snapshot is still there, and can be removed later.
func TestSnapshotRemove(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	start, pre := u.undid(t)
	base, own, reviewed, ghosts := u.keptSnapshot(t, reviewKind), u.keptSnapshot(t, "agent"), ids.New(ids.Snap), ids.New(ids.Snap)
	must(t, attach.SaveBaseline(u.s.db, "claude", map[string]string{}, reviewed), os.Mkdir(filepath.Join(u.snaps, reviewed), 0o700))
	earlier := ids.New(ids.Snap)
	_, err := u.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, kind, created_at)
		VALUES(?,'workspace:ghost#9','ghost','agent',1), (?,'workspace:claude#9','claude','agent',1)`, ghosts, earlier)
	must(t, err)
	open := u.asksFor(t, own)
	u.quotas(t, 4096)
	freed := 0
	u.s.freed = func() error {
		if exists(filepath.Join(u.snaps, pre)) || len(u.rowsOf("pre-restore")) != 0 {
			t.Error("it waits for the space before the snapshot and its row are gone")
		}
		freed++
		return nil
	}
	state := func() string {
		var rows int
		u.s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots`).Scan(&rows)
		dirs, _ := os.ReadDir(u.snaps)
		return fmt.Sprint(rows, len(dirs), freed, len(u.fb.calls), len(u.chain()))
	}
	refused := func(name, id, want string) {
		t.Helper()
		before := state()
		if rep := u.snapshotOf("remove", id); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), want) || state() != before {
			t.Errorf("%s: %v, want %q; %s, before %s", name, rep, want, state(), before)
		}
	}
	refused("no id", "", "bad_snapshot_id")
	refused("a task's id", ids.New(ids.Task), "bad_snapshot_id")
	refused("one that nobody made", ids.New(ids.Snap), "no snapshot snap_")
	refused("the reviewed one of the agent's attaches", reviewed, "no snapshot snap_")
	refused("one of an agent that is gone", ghosts, "agent ghost is gone or was replaced")
	refused("one of an earlier agent of the name", earlier, "agent claude is gone or was replaced")
	refused("a review's", base, "the agent's next clear replaces it")
	for _, st := range []string{"pending", "approved", "executing"} {
		_, err := u.s.db.Exec(`UPDATE pending SET state=? WHERE id=?`, st, open)
		must(t, err)
		refused("one that a restore wants back, "+st, own, open+" asks to restore it")
	}
	unlock := u.s.tasks.wsLock(undoWS, restoreWait)
	lower(t, &restoreWait, 20*time.Millisecond)
	refused("one while the workspace is locked", pre, errBusy.Error())
	unlock()
	restoreWait = time.Minute
	audit := u.s.audit
	u.s.audit = func(map[string]any) error { return errors.New("auditd is away") }
	refused("one with no INTENT", pre, "nothing changed: auditd is away")
	u.s.audit = audit

	// records are the last two of the chain, the opId of both left out
	records := func() string {
		var out []string
		for _, l := range strings.Split(strings.TrimSpace(u.chain()), "\n") {
			var r struct {
				Type string
				Body struct {
					OpID, Name, Origin, Agent, Status, Detail string
					Args                                      map[string]string
				}
			}
			if json.Unmarshal([]byte(l), &r) != nil || r.Type != "INTENT" && r.Type != "RESULT" {
				continue
			}
			b := r.Body
			if !ids.Is(ids.Op, b.OpID) {
				r.Type += " with no op"
			}
			out = append(out, strings.TrimSpace(fmt.Sprint(r.Type, " ", b.Name, b.Origin, b.Agent, b.Args["id"], b.Status, " ", b.Detail)))
		}
		return strings.Join(out[max(0, len(out)-2):], "; ")
	}
	intent := func(id string) string { return "INTENT snapshot.removeadminclaude" + id }
	u.fb.before = func(string) {
		if u.s.agentMu.TryLock() {
			u.s.agentMu.Unlock()
			t.Error("agent.remove can move the snapshots away meanwhile")
		}
	}
	if rep := u.snapshotOf("remove", pre); !reflect.DeepEqual(rep, reply{"ok": true, "agent": "claude", "room": uint64(4096)}) || freed != 1 {
		t.Errorf("the one from before the undo: %v, waited for its space %d times", rep, freed)
	}
	u.fb.before = nil
	if got, want := records(), intent(pre)+"; RESULT executed"; got != want {
		t.Errorf("its records: %s\nwant %s", got, want)
	}
	refused("it again", pre, "no snapshot "+pre)

	u.fb.fail = func(string) error { return errors.New("btrfs: exit status 1: ERROR: Device or resource busy") }
	if rep := u.snapshotOf("remove", start); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "resource busy") || freed != 1 ||
		!slices.Equal(u.rowsOf("task-start"), []string{start}) || !exists(filepath.Join(u.snaps, start)) {
		t.Errorf("a delete that fails: %v, rows %v", rep, u.rowsOf("task-start"))
	}
	if got, want := records(), intent(start)+"; RESULT failed btrfs: exit status 1: ERROR: Device or resource busy"; got != want {
		t.Errorf("its records: %s\nwant %s", got, want)
	}
	u.fb.fail = nil
	u.s.audit = func(r map[string]any) error {
		if r["type"] == "RESULT" {
			return errors.New("auditd is away")
		}
		return audit(r)
	}
	if rep := u.snapshotOf("remove", start); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), start+" is deleted, but the audit RESULT was not ACKed") ||
		len(u.rowsOf("task-start")) != 0 || exists(filepath.Join(u.snaps, start)) {
		t.Errorf("no RESULT: %v, rows %v", rep, u.rowsOf("task-start"))
	}
	u.s.audit, u.s.freed = audit, nil
	_, err = u.s.db.Exec(`UPDATE pending SET state='refused' WHERE id=?`, open)
	must(t, err)
	if rep := u.snapshotOf("remove", own); rep["ok"] != true || exists(filepath.Join(u.snaps, own)) {
		t.Errorf("one whose restore is over: %v", rep)
	}
}

// #1090: of the snapshots that undos took the newest 5 stay, and one that an open ask wants back.
func TestPreRestoreSnapshotsPruned(t *testing.T) {
	const keep = 5
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	var made []string
	undo := func() { _, pre := u.undid(t); made = append(made, pre) }
	for range keep + 1 {
		undo()
	}
	if got := u.rowsOf("pre-restore"); !slices.Equal(got, made[1:]) || exists(filepath.Join(u.snaps, made[0])) {
		t.Errorf("after %d undos: %v, want %v", len(made), got, made[1:])
	}
	u.asksFor(t, made[1])
	undo()
	undo()
	want := append([]string{made[1]}, made[len(made)-keep:]...)
	if got := u.rowsOf("pre-restore"); !slices.Equal(got, want) || !exists(filepath.Join(u.snaps, made[1])) || exists(filepath.Join(u.snaps, made[2])) {
		t.Errorf("after two more, with the oldest of them wanted back: %v, want %v", got, want)
	}
}

// #1090: agents can fill the quota of all, which btrfs then holds rootd to as well. A task's undo still runs, with a copy that an earlier
// one left and with more snapshots than are kept, and so does the removal of a snapshot, each step past the limits once one of them stopped
// it. With room no step goes past them.
func TestUndoFullQuota(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	past := 0
	on := false
	u.s.past = func(step func() error) error {
		past++
		on = true
		defer func() { on = false }()
		return step()
	}
	u.s.tasks.over = u.s.overQuota
	for range KeepPreRestore {
		u.undid(t)
	}
	if past != 0 {
		t.Errorf("with room %d steps went past the limits", past)
	}
	task := u.run(t, func() { u.put(t, "b.txt", "two") })
	starts := u.rowsOf("task-start")
	next := u.ws + ".undo-" + starts[len(starts)-1]
	must(t, os.Mkdir(next, 0o700))
	id := u.undone(t, task)
	calls := len(u.fb.calls)
	u.fb.fail = func(call string) error {
		switch {
		case on:
			return nil
		case strings.HasPrefix(call, "exchange"):
			return &os.LinkError{Op: "renameat2", Err: syscall.EDQUOT}
		}
		return errors.New("btrfs: exit status 1: ERROR: Disk quota exceeded")
	}
	if rep := u.approve(t, id); rep["state"] != "executed" || exists(filepath.Join(u.ws, "b.txt")) || exists(next) {
		t.Fatalf("an undo at a full quota: %v, %v", rep, u.fb.calls[calls:])
	}
	// the copy that was left, the snapshot, the oldest one's delete, the copy, the exchange and the delete of what it replaced
	pres := u.rowsOf("pre-restore")
	if past != 6 || len(u.fb.calls)-calls != 2*past || len(pres) != KeepPreRestore || u.taintOf(t, undoWS).Tainted {
		t.Errorf("%d steps past the limits: %v; %d snapshots of undos", past, u.fb.calls[calls:], len(pres))
	}
	if rep := u.snapshotOf("remove", pres[0]); rep["ok"] != true || past != 7 || exists(filepath.Join(u.snaps, pres[0])) {
		t.Errorf("the removal at a full quota: %v, %d steps past the limits", rep, past)
	}
	// a rootd that stopped in the middle left its copy, which its next start deletes
	id = u.undone(t, task)
	fired := u.crashAt("pending.intent")
	u.approveOnly(t, u.key, id)
	u.wait()
	u.s.cfg.SealCrash = nil
	must(t, os.Mkdir(next, 0o700))
	was := past
	u.s.reconcileStart()
	if !fired() || exists(next) || past != was+1 {
		t.Errorf("a copy that is left at a start: still there %v, %d steps past the limits", exists(next), past-was)
	}
	past = 7
	u.fb.fail = func(string) error { return errors.New("btrfs: exit status 1: ERROR: Read-only file system") }
	if rep := u.snapshotOf("remove", pres[1]); rep["ok"] != false || past != 7 {
		t.Errorf("a delete that no quota stops: %v, %d steps past the limits", rep, past)
	}
}
