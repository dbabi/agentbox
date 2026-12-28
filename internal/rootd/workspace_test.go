package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/treediff"
	"agentbox/internal/webauthn"
	"agentbox/internal/wsfs"

	"golang.org/x/crypto/ssh"
)

// The agent's workspace ops (#30): workspace.snapshot and workspace.restore from a task, and the workspace lock they
// and a task's start snapshot share.

// live is a live task of claude's, a writer of its workspace in auditd's view, as task.start registers one.
func (u *undoRig) live(t *testing.T) string {
	t.Helper()
	id, _ := u.startTask(t)
	if err := u.s.audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + id, "workspace": undoWS}); err != nil {
		t.Fatal(err)
	}
	return id
}

// budgets writes budgets.toml with lines, which rootd reads at each op.
func (u *undoRig) budgets(t *testing.T, lines string) {
	t.Helper()
	p := filepath.Join(u.dir, "budgets.toml")
	if err := os.WriteFile(p, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	u.s.cfg.Budgets = p
}

// snapOf is task's workspace.snapshot: the reply, and the new snapshot's id.
func (u *undoRig) snapOf(task string) (reply, string) {
	rep := u.opIn(task, "workspace.snapshot", map[string]any{})
	res, _ := rep["result"].(map[string]any)
	return rep, str(res, "id")
}

// order is the types of the chain's INTENT, TAINT and RESULT records of op id and of subject snap:<snap>, in order.
func (u *undoRig) order(id, snap string) []string {
	var out []string
	for _, l := range strings.Split(u.chain(), "\n") {
		var r struct {
			Type string         `json:"type"`
			Body map[string]any `json:"body"`
		}
		if json.Unmarshal([]byte(l), &r) != nil {
			continue
		}
		switch {
		case (r.Type == "INTENT" || r.Type == "RESULT") && r.Body["opId"] == id:
			out = append(out, r.Type)
		case r.Type == "TAINT" && r.Body["subject"] == "snap:"+snap:
			out = append(out, r.Type)
		}
	}
	return out
}

// snapRowOf is snapshot id's row: its workspace, agent, task and kind, "" with none.
func (u *undoRig) snapRowOf(id string) string {
	var ws, agent, task, kind string
	if u.s.db.QueryRow(`SELECT workspace, agent, coalesce(task, ''), kind FROM workspace_snapshots WHERE id=?`, id).Scan(&ws, &agent, &task, &kind) != nil {
		return ""
	}
	return ws + " " + agent + " " + task + " " + kind
}

// #30 TestAgentSnapshot: a task's workspace.snapshot runs unsigned, clean or tainted, and replies the new snapshot's id,
// which the in-task check passes: a read-only snapshot of the tree, a row of kind agent naming the task, a run row,
// and its INTENT and RESULT, with snap:<id>'s TAINT between them for a tainted workspace and none for a clean one.
func TestAgentSnapshot(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	u.put(t, "a.txt", "one")
	task := u.live(t)
	rep, snap := u.snapOf(task)
	op := str(rep, "opId")
	res, _ := rep["result"].(map[string]any)
	if rep["ok"] != true || !ids.Is(ids.Pending, op) || !ids.Is(ids.Snap, snap) || len(res) != 1 {
		t.Fatalf("a clean task's snapshot: %v", rep)
	}
	if _, _, _, ok := ops.CheckResult("workspace.snapshot", encode(reply{"opId": op, "result": res})); !ok {
		t.Errorf("the in-task check refuses %v", res)
	}
	if got := u.snapRowOf(snap); got != undoWS+" claude "+task+" agent" {
		t.Errorf("its row: %q", got)
	}
	if b, _ := os.ReadFile(filepath.Join(u.snaps, snap, "a.txt")); string(b) != "one" || u.fb.count("snapshot claude "+snap+" ro=true") != 1 {
		t.Errorf("its tree: a.txt %q, btrfs %q", b, u.fb.calls)
	}
	var kind, state string
	u.s.db.QueryRow(`SELECT kind, state FROM pending WHERE id=?`, op).Scan(&kind, &state)
	in := u.body("INTENT", op)
	if kind != "run" || state != "executed" || in["name"] != "workspace.snapshot" || in["origin"] != "gate" || in["task"] != task ||
		!slices.Equal(u.order(op, snap), []string{"INTENT", "RESULT"}) || !strings.Contains(u.record("RESULT", op), `"outputs":{"id":"`+snap+`"}`) {
		t.Errorf("run row %s %s; INTENT %v; records %v; RESULT %s", kind, state, in, u.order(op, snap), u.record("RESULT", op))
	}
	if u.taintOf(t, "snap:"+snap).Tainted {
		t.Error("a clean workspace's snapshot is tainted")
	}

	// tainted: the task's CONNECT taints it and, as a writer, the workspace; the snapshot still runs, and its TAINT
	// comes between its INTENT and its RESULT
	if err := u.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "connect:x.example:443"}); err != nil {
		t.Fatal(err)
	}
	rep, snap2 := u.snapOf(task)
	op2 := str(rep, "opId")
	if rep["ok"] != true || !ids.Is(ids.Snap, snap2) || !slices.Equal(u.order(op2, snap2), []string{"INTENT", "TAINT", "RESULT"}) ||
		!u.taintOf(t, "snap:"+snap2).Tainted {
		t.Errorf("a tainted task's snapshot: %v, records %v", rep, u.order(op2, snap2))
	}
}

// #30 TestSnapshotCap: past workspace.snapshots_task in a task, CAP_REACHED{snapshots_task} with its limit, and no
// row, INTENT or btrfs call; another task has its own count; budget set raises it, at most 10. Each workspace keeps
// its newest 10 agent snapshots, pruned in its lock, sparing one an open restore names, and its task-start ones apart.
func TestSnapshotCap(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	task := u.live(t)
	var taken []string
	for range 3 {
		rep, snap := u.snapOf(task)
		if rep["ok"] != true {
			t.Fatalf("snapshot %d: %v", len(taken)+1, rep)
		}
		taken = append(taken, snap)
	}
	calls, rows := len(u.fb.calls), 0
	u.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&rows)
	rep, _ := u.snapOf(task)
	d := denialOf(t, "workspace.snapshot", map[string]any{}, rep)
	var after int
	u.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&after)
	if d.Code != "CAP_REACHED" || d.What != "snapshots_task" || d.Limit == nil || *d.Limit != 3 || len(u.fb.calls) != calls || after != rows {
		t.Fatalf("the 4th snapshot of a task: %s, %d btrfs calls, %d rows", d.JSON(), len(u.fb.calls)-calls, after-rows)
	}
	if rep, _ := u.snapOf(u.live(t)); rep["ok"] != true {
		t.Errorf("another task's first snapshot: %v", rep)
	}
	u.budgets(t, "workspace.snapshots_task = 10\n")
	for range 7 {
		rep, snap := u.snapOf(task)
		if rep["ok"] != true {
			t.Fatalf("snapshot %d at 10: %v", len(taken)+1, rep)
		}
		taken = append(taken, snap)
	}
	if rep, _ := u.snapOf(task); denialOf(t, "workspace.snapshot", map[string]any{}, rep).What != "snapshots_task" {
		t.Errorf("the 11th at 10: %v", rep)
	}
	// 11 agent snapshots: the oldest went, its subvolume first
	if got := u.rowsOf("agent"); len(got) != KeepAgent || slices.Contains(got, taken[0]) || exists(filepath.Join(u.snaps, taken[0])) {
		t.Errorf("after 11: %v", got)
	}
	// an open restore row names the oldest kept one: each prune spares it past the newest 10, and takes the others
	if _, err := u.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES(?,?,'claude',?,'{}','h','n','pending','k',?,1)`, ids.New(ids.Pending), task, `{"name":"workspace.restore","args":{"id":"`+taken[1]+`"}}`,
		time.Now().Add(time.Hour).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	more := u.live(t)
	for i := range 2 {
		if rep, _ := u.snapOf(more); rep["ok"] != true {
			t.Fatal(rep)
		}
		got := u.rowsOf("agent")
		if !slices.Contains(got, taken[1]) || slices.Contains(got, taken[2]) != (i == 0) || len(got) != KeepAgent+1 {
			t.Errorf("snapshot %d with %s named by an open restore: %v", i+1, taken[1], got)
		}
	}
	if n := len(u.rowsOf("task-start")); n != 0 {
		t.Errorf("%d task-start rows", n)
	}
}

// rowsOf is the ids of the snapshot rows of kind, oldest first.
func (u *undoRig) rowsOf(kind string) []string {
	var out []string
	rows, _ := u.s.db.Query(`SELECT id FROM workspace_snapshots WHERE kind=? ORDER BY rowid`, kind)
	defer rows.Close()
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// #30 TestSnapshotNested: a nested subvolume refuses a task's snapshot with NESTED_SUBVOLUME before its INTENT, and
// taints the workspace (§4.1); so does a restore's bind, with no P.
func TestSnapshotNested(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	task := u.live(t)
	_, snap := u.snapOf(task)
	u.s.tasks.nested = func(string) ([]string, error) { return []string{"workspaces/claude/sub"}, nil }
	calls := len(u.fb.calls)
	rep, _ := u.snapOf(task)
	d := denialOf(t, "workspace.snapshot", map[string]any{}, rep)
	var runs int
	u.s.db.QueryRow(`SELECT count(*) FROM pending WHERE json_extract(op, '$.name') = 'workspace.snapshot'`).Scan(&runs)
	if d.Code != "NESTED_SUBVOLUME" || len(u.fb.calls) != calls || runs != 1 || !u.taintOf(t, undoWS).Tainted {
		t.Fatalf("a nested subvolume: %s, %d btrfs calls, %d runs, the workspace %+v", d.JSON(), len(u.fb.calls)-calls, runs, u.taintOf(t, undoWS))
	}
	args := map[string]any{"id": snap}
	rep = u.opIn(task, "workspace.restore", args)
	var asks int
	u.s.db.QueryRow(`SELECT count(*) FROM pending WHERE json_extract(op, '$.name') = 'workspace.restore'`).Scan(&asks)
	if d := denialOf(t, "workspace.restore", args, rep); d.Code != "NESTED_SUBVOLUME" || asks != 0 {
		t.Errorf("a restore's bind: %s, %d asks", d.JSON(), asks)
	}
}

// at is the line of the chain's first record of type typ for op id, -1 with none.
func (u *undoRig) at(typ, id string) int {
	for i, l := range strings.Split(u.chain(), "\n") {
		if strings.Contains(l, `"type":"`+typ+`"`) && strings.Contains(l, `"opId":"`+id+`"`) {
			return i
		}
	}
	return -1
}

// held is the run row of the agent snapshot that waits in AGENTBOX_TEST_SNAPSHOT_HOLD's hold: its INTENT is in the
// chain. It waits at most 10 s.
func (u *undoRig) held(t *testing.T) string {
	t.Helper()
	for range 1000 {
		var id string
		u.s.db.QueryRow(`SELECT id FROM pending WHERE kind='run' AND state='executing' AND json_extract(op, '$.name') = 'workspace.snapshot'`).Scan(&id)
		if id != "" && u.intents(id) == 1 {
			return id
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no agent snapshot reached its hold")
	return ""
}

// hookOn holds every snapshot between its INTENT's ACK and its btrfs call until the returned release, as
// AGENTBOX_TEST_SNAPSHOT_HOLD does on a test box.
func (u *undoRig) hookOn(t *testing.T) (release func()) {
	t.Helper()
	f := filepath.Join(t.TempDir(), "hold")
	if err := os.WriteFile(f, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	u.s.tasks.cfg.SnapshotHold = f
	return func() { os.Remove(f) }
}

// shortWaits shortens the workspace lock's waits for the test.
func shortWaits(t *testing.T, d time.Duration) {
	s, st, r := snapWait, startWait, restoreWait
	snapWait, startWait, restoreWait = d, d, d
	t.Cleanup(func() { snapWait, startWait, restoreWait = s, st, r })
}

// #30 TestSnapshotHold (v5.3 B-G3.1's unit half): the test hook holds a snapshot in the workspace's lock between its
// INTENT's ACK and the btrfs call while a sibling task makes a CONNECT and writes a file: the snapshot holds the file
// and is recorded tainted. For an agent snapshot and a task-start one; neither INTENT bound a tainted workspace.
func TestSnapshotHold(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	release := u.hookOn(t)
	t1, sib := u.live(t), u.live(t)
	done := make(chan reply, 1)
	go func() { rep, _ := u.snapOf(t1); done <- rep }()
	op := u.held(t)
	sibling := func(name string) {
		if err := u.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + sib, "source": "connect:x.example:443"}); err != nil {
			t.Fatal(err)
		}
		u.put(t, name, "from the sibling")
	}
	sibling("sib1.txt")
	release()
	rep := <-done
	res, _ := rep["result"].(map[string]any)
	snap := str(res, "id")
	b, _ := os.ReadFile(filepath.Join(u.snaps, snap, "sib1.txt"))
	if rep["ok"] != true || str(rep, "opId") != op || string(b) != "from the sibling" || !u.taintOf(t, "snap:"+snap).Tainted ||
		!slices.Equal(u.order(op, snap), []string{"INTENT", "TAINT", "RESULT"}) {
		t.Errorf("the held agent snapshot: %v, sib1.txt %q, records %v", rep, b, u.order(op, snap))
	}

	// a task-start snapshot of a new workspace epoch: auditd's restore of a clean snapshot makes the workspace clean
	// again only by a clear, so this one starts from a fresh rig
	u = newUndoRig(t)
	release = u.hookOn(t)
	t2, sib := u.live(t), u.live(t)
	acct, _ := u.s.tasks.cfg.Accounts.Lookup("claude")
	id := ids.New(ids.Snap)
	errc := make(chan error, 1)
	go func() { errc <- u.s.tasks.snapshot(acct, "task:"+t2, t2, "task-start", id, time.Minute) }()
	for i := 0; u.intents(id) == 0; i++ {
		if i == 1000 {
			t.Fatal("the task-start snapshot never reached its hold")
		}
		time.Sleep(10 * time.Millisecond)
	}
	in := u.body("INTENT", id)
	sibling("sib2.txt")
	release()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	b, _ = os.ReadFile(filepath.Join(u.snaps, id, "sib2.txt"))
	if string(b) != "from the sibling" || !u.taintOf(t, "snap:"+id).Tainted || !slices.Equal(u.order(id, id), []string{"INTENT", "TAINT", "RESULT"}) ||
		fmt.Sprint(in["taintEpochs"]) != "map["+undoWS+":0]" {
		t.Errorf("the held task-start snapshot: sib2.txt %q, records %v, INTENT %v", b, u.order(id, id), in)
	}
}

// #30 TestWorkspaceLock (issues-68, v53-28): while the hook holds an agent snapshot, a task-start snapshot of the same
// workspace, a signed restore of it and a signed clear of it (#910) each write their INTENT only after its RESULT; a
// waiter past its wait gets BUSY with no INTENT.
func TestWorkspaceLock(t *testing.T) {
	c := newClearRig(t)
	u := c.undoRig
	u.budgets(t, "")
	u.put(t, "a.txt", "one")
	undone := u.run(t, func() { u.put(t, "b.txt", "two") })
	undo := u.undone(t, undone) // bound with no task live
	acct, _ := u.s.tasks.cfg.Accounts.Lookup("claude")

	// a task-start snapshot waits for the held agent snapshot
	release := u.hookOn(t)
	t1, t2 := u.live(t), u.live(t)
	done := make(chan reply, 1)
	go func() { rep, _ := u.snapOf(t1); done <- rep }()
	op := u.held(t)
	start := ids.New(ids.Snap)
	errc := make(chan error, 1)
	go func() { errc <- u.s.tasks.snapshot(acct, "task:"+t2, t2, "task-start", start, time.Minute) }()
	if u.s.tasks.wsLock(undoWS, 50*time.Millisecond) != nil {
		t.Fatal("the workspace's lock was free while a snapshot held it")
	}
	time.Sleep(200 * time.Millisecond) // the waiter would write now if it took no lock
	if u.intents(start) != 0 {
		t.Fatalf("the start snapshot wrote %d INTENTs while the held one had the lock", u.intents(start))
	}
	release() // and the waiter's own snapshot finds no hold file
	if rep := <-done; rep["ok"] != true {
		t.Fatal(rep, u.record("RESULT", op))
	}
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if r, s := u.at("RESULT", op), u.at("INTENT", start); r < 0 || s < r {
		t.Errorf("the held snapshot's RESULT at line %d, the start snapshot's INTENT at %d", r, s)
	}
	u.end(t, t1)
	u.end(t, t2)

	// a signed restore, then a signed clear: each is approved while the hook holds a snapshot of a task that ended
	// mid-hold, takes the task block, then waits for the lock, and its INTENT comes after the snapshot's RESULT
	for _, name := range []string{"restore", "clear"} {
		signed := undo
		if name == "clear" {
			signed, _ = c.waits(t)
		}
		release = u.hookOn(t)
		t3 := u.live(t)
		go func() { rep, _ := u.snapOf(t3); done <- rep }()
		op = u.held(t)
		u.end(t, t3)
		ran := make(chan reply, 1)
		go func() { ran <- u.approve(t, signed) }()
		for i := 0; u.block() != "undo:"+signed; i++ {
			if i == 1000 {
				t.Fatalf("the %s never took the task block", name)
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(200 * time.Millisecond)
		if u.intents(signed) != 0 || c.asked.Load() != 0 || c.modules() != "1 module" {
			t.Fatalf("the %s went on while a snapshot held the lock: %d INTENTs, %s", name, u.intents(signed), c.modules())
		}
		release()
		if rep := <-done; rep["ok"] != true {
			t.Fatal(rep)
		}
		if rep := <-ran; rep["state"] != "executed" || u.at("INTENT", signed) < u.at("RESULT", op) {
			t.Errorf("the %s: %v, its INTENT at line %d, the snapshot's RESULT at %d", name, rep, u.at("INTENT", signed), u.at("RESULT", op))
		}
	}

	// past their waits: an agent snapshot BUSY with no run row or INTENT, a task-start snapshot errBusy with no INTENT,
	// and an approved restore refused BUSY with no INTENT
	shortWaits(t, 100*time.Millisecond)
	release = u.hookOn(t)
	t4, t5 := u.live(t), u.live(t)
	go func() { rep, _ := u.snapOf(t4); done <- rep }()
	u.held(t)
	var runs int
	u.s.db.QueryRow(`SELECT count(*) FROM pending WHERE kind='run'`).Scan(&runs)
	rep, _ := u.snapOf(t5)
	var after int
	u.s.db.QueryRow(`SELECT count(*) FROM pending WHERE kind='run'`).Scan(&after)
	if d := denialOf(t, "workspace.snapshot", map[string]any{}, rep); d.Code != "BUSY" || after != runs {
		t.Errorf("a waiter past its wait: %s, %d new run rows", d.JSON(), after-runs)
	}
	busy := ids.New(ids.Snap)
	if err := u.s.tasks.snapshot(acct, "task:"+t5, t5, "task-start", busy, startWait); !errors.Is(err, errBusy) || u.intents(busy) != 0 {
		t.Errorf("a start snapshot past its wait: %v, %d INTENTs", err, u.intents(busy))
	}
	release()
	<-done
	u.end(t, t4)
	u.end(t, t5)
}

// nextRun is row id's next execution's reply, once something runs it again: a retry, the sweep.
func (u *undoRig) nextRun(t *testing.T, id string, kick func()) reply {
	t.Helper()
	ch := make(chan reply, 1)
	u.mu.Lock()
	u.waits[id] = ch
	u.mu.Unlock()
	kick()
	select {
	case r := <-ch:
		return r
	case <-time.After(30 * time.Second):
		t.Fatalf("pending %s: no execution", id)
		return nil
	}
}

// restoreAsk is task's workspace.restore of snap: its NEEDS_SIGNATURE, and the row's id.
func (u *undoRig) restoreAsk(t *testing.T, task, snap string) (ops.Denial, string) {
	t.Helper()
	args := map[string]any{"id": snap}
	d := denialOf(t, "workspace.restore", args, u.opIn(task, "workspace.restore", args))
	if d.Code != "NEEDS_SIGNATURE" || !ids.Is(ids.Pending, d.ID) {
		t.Fatalf("task %s's restore of %s: %s", task, snap, d.JSON())
	}
	return d, d.ID
}

// statusChannel is ask.status's channel for task's row id.
func (u *undoRig) statusChannel(task, id string) string {
	v, err := u.s.statusOf(task, id)
	if err != nil || v.Ask == nil {
		return "error: " + fmt.Sprint(err)
	}
	return v.Ask.Channel
}

// #30 TestAgentRestore: an agent's workspace.restore leaves humanOnly. Its P names the requesting task, the
// snapshot's maker and the task's full epoch set with the snapshot's, and its own reader takes it, undo's not. The
// control half of B-G3.3: a clean snapshot's restore asks cli_or_phone, its ntfy alert has the view link, and the
// phone approves it while the requester runs: it stays approved and unclaimed, with no INTENT and no block, while
// task.start refuses restore_pending; once the requester ends, its retry runs it, with the pre-restore snapshot, the
// workspace at a new epoch and the block gone. B-G3.2 and B-G3.3: a tainted snapshot's restore asks cli, with no view
// link; pending.get is not_found and a WebAuthn approval is refused, the row unchanged with no INTENT; signed with SSH
// it runs once its task ends, and the workspace stays tainted at a new epoch.
func TestAgentRestore(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	k, _ := u.confirmed(t, "boxadmin", u.key, webauthn.AlgEdDSA)
	u.put(t, "a.txt", "one")
	maker := u.live(t)
	_, snap := u.snapOf(maker)
	u.end(t, maker)
	u.put(t, "b.txt", "two")
	task := u.live(t)
	d, id := u.restoreAsk(t, task, snap)
	p := u.loaded(t, id)
	r, ok := readAgentRestore(p)
	_, undoOK := readRestore(p)
	if !ok || undoOK || p.Task != task || r.task != maker || r.ws != undoWS || p.bound["kind"] != "agent" || p.bound["snapshotTaint"] != json.Number("0") ||
		p.plain["diff"] != "delete b.txt" || len(p.TaintEpochs) != 3 || d.Channel != "cli_or_phone" || u.statusChannel(task, id) != "cli_or_phone" {
		t.Fatalf("a clean snapshot's restore: P %s by %s, bound %s, epochs %v, diff %q, channel %s and %s; readers %v %v", p.Name, p.Task, jsonOf(p.bound),
			p.TaintEpochs, p.plain["diff"], d.Channel, u.statusChannel(task, id), ok, undoOK)
	}
	if _, ok := p.TaintEpochs["snap:"+snap]; !ok {
		t.Errorf("P binds no epoch of snap:%s: %v", snap, p.TaintEpochs)
	}
	// its reader takes only a task's P that binds the task's own subject, the snapshot's and one workspace of the agent's
	for name, edit := range map[string]func(q *pendingP){
		"no own subject": func(q *pendingP) { delete(q.TaintEpochs, "task:"+task) },
		"no snapshot":    func(q *pendingP) { delete(q.TaintEpochs, "snap:"+snap) },
		"two workspaces": func(q *pendingP) { q.TaintEpochs["workspace:claude#9"] = 0 },
		"no task":        func(q *pendingP) { q.Task = "" },
	} {
		q := p
		q.TaintEpochs = maps.Clone(p.TaintEpochs)
		edit(&q)
		if _, ok := readAgentRestore(q); ok {
			t.Errorf("the agent restore reader takes a P with %s: %v", name, q.TaintEpochs)
		}
	}
	if c := u.clicks[len(u.clicks)-1]; c != "https://"+tsBox+"/#"+id {
		t.Errorf("its alert's view link: %q", c)
	}
	tree := u.digest(t)
	if rep := u.phoneRun(t, id, k); rep["state"] != "approved" || u.intents(id) != 0 || u.block() != "" || u.digest(t) != tree {
		t.Fatalf("a phone approval while the requester runs: %v, %d INTENTs, block %q", rep, u.intents(id), u.block())
	}
	if _, rep := u.startTaskOf(t); rep["reason"] != "restore_pending" {
		t.Errorf("task.start while the restore waits: %v", rep)
	}
	u.end(t, task)
	rep := u.nextRun(t, id, func() { u.s.taskEnded(task) })
	in := u.body("INTENT", id)
	pre := str(p.bound, "preRestore")
	b, _ := os.ReadFile(filepath.Join(u.snaps, pre, "b.txt"))
	if rep["state"] != "executed" || exists(filepath.Join(u.ws, "b.txt")) || string(b) != "two" || u.snapRowOf(pre) != undoWS+" claude "+maker+" pre-restore" ||
		in["origin"] != "gate" || in["workspace"] != undoWS || !strings.Contains(fmt.Sprint(in["signer"]), ":pk:") || u.block() != "" {
		t.Fatalf("once the requester ended: %v; the pre-restore snapshot %q holds b.txt %q; INTENT %v; block %q", rep, u.snapRowOf(pre), b, in, u.block())
	}
	if w := u.taintOf(t, undoWS); w.Tainted || w.Epoch != p.TaintEpochs[undoWS]+1 {
		t.Errorf("the workspace after a clean restore: %+v, bound at epoch %d", w, p.TaintEpochs[undoWS])
	}
	if _, rep := u.startTaskOf(t); rep["ok"] != true {
		t.Errorf("task.start after the restore: %v", rep)
	}

	// a tainted snapshot's restore: CLI only
	u.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed' WHERE ended_at IS NULL`)
	maker2 := u.live(t)
	if err := u.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + maker2, "source": "connect:x.example:443"}); err != nil {
		t.Fatal(err)
	}
	_, snap2 := u.snapOf(maker2)
	u.end(t, maker2)
	u.put(t, "c.txt", "three")
	task2 := u.live(t)
	d, id2 := u.restoreAsk(t, task2, snap2)
	p2 := u.loaded(t, id2)
	if d.Channel != "cli" || u.statusChannel(task2, id2) != "cli" || p2.bound["snapshotTaint"] != json.Number("1") || p2.bound["afterTaint"] != json.Number("1") {
		t.Errorf("a tainted snapshot's restore: channel %s and %s, bound %s", d.Channel, u.statusChannel(task2, id2), jsonOf(p2.bound))
	}
	if c := u.clicks[len(u.clicks)-1]; c != "" {
		t.Errorf("its alert's view link: %q", c)
	}
	before := u.rowOf(id2)
	if g, a := u.get(id2), u.phone(id2, k); g != `{"ok":false,"reason":"not_found"}` || a != `{"ok":false,"reason":"refused"}` || u.rowOf(id2) != before || u.intents(id2) != 0 {
		t.Errorf("a tainted restore on the phone: pending.get %s, approve %s", g, a)
	}
	u.flushed()
	if n, _ := u.alertSum("phone_ineligible", 1); n != 1 {
		t.Errorf("ALERT phone_ineligible counts %d", n)
	}
	e := u.taintOf(t, undoWS).Epoch
	if rep := u.approve(t, id2); rep["state"] != "approved" || u.intents(id2) != 0 {
		t.Fatalf("signed while its requester runs: %v", rep)
	}
	u.end(t, task2)
	if rep := u.nextRun(t, id2, func() { u.s.taskEnded(task2) }); rep["state"] != "executed" || exists(filepath.Join(u.ws, "c.txt")) {
		t.Fatalf("the tainted restore, once its requester ended: %v", rep)
	}
	if in := u.body("INTENT", id2); in["signer"] != "boxadmin:ssh" {
		t.Errorf("its INTENT: %v", in)
	}
	if w := u.taintOf(t, undoWS); !w.Tainted || w.Epoch != e+1 {
		t.Errorf("after the tainted restore: %+v (was epoch %d)", w, e)
	}
}

// #30 TestAgentRestoreEnds: an approved restore that waits for its requester ends without running when it expires 15
// min after its approval, when its signer is revoked (STALE:signer_revoked), and when its task ends other than
// completed (TASK_ENDED); and it is never re-pended: a requester's epoch that moved refuses it STALE:taint_moved,
// with no next row and no INTENT.
func TestAgentRestoreEnds(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	u.put(t, "a.txt", "one")
	maker := u.live(t)
	_, snap := u.snapOf(maker)
	u.end(t, maker)
	u.put(t, "b.txt", "two")
	waiting := func(task string, k ssh.Signer) string {
		t.Helper()
		_, id := u.restoreAsk(t, task, snap)
		if rep := u.approveWith(t, k, id); rep["state"] != "approved" {
			t.Fatalf("approved while its task runs: %v", rep)
		}
		return id
	}
	none := func(name, id, state, reason string) {
		t.Helper()
		if st, r := u.state(id); st != state || r != reason || u.intents(id) != 0 || !exists(filepath.Join(u.ws, "b.txt")) || u.nextOf(id) != "" {
			t.Errorf("%s: %s %s, %d INTENTs, next %q", name, st, r, u.intents(id), u.nextOf(id))
		}
	}
	task := u.live(t)
	id := waiting(task, u.key)
	u.clk.add(approvalTTL.Milliseconds() + 1000)
	u.s.expireAll()
	none("15 min after its approval", id, "expired", "STALE:approval_expired")
	if on, _ := restorePending(u.s.db, "claude", u.clk.at()); on {
		t.Error("an expired restore still refuses task.start")
	}
	two := u.approver(t, "two")
	id = waiting(task, two)
	if rep := u.remove("two"); rep["ok"] != true {
		t.Fatal(rep)
	}
	none("its signer removed", id, "denied", "STALE:signer_revoked")
	id = waiting(task, u.key)
	if _, err := u.s.tasks.end(task, "claude", "failed", false); err != nil {
		t.Fatal(err)
	}
	u.s.taskEnded(task)
	u.wait()
	none("its task ended failed", id, "denied", "TASK_ENDED")
	task = u.live(t)
	id = waiting(task, u.key)
	u.end(t, task)
	// the task's own subject moves once it ended: WRITER_DEL took its writer, so the workspace stays as it was
	if err := u.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "connect:x.example:443"}); err != nil {
		t.Fatal(err)
	}
	if rep := u.nextRun(t, id, func() { u.s.taskEnded(task) }); rep["state"] != "refused" || rep["reason"] != "STALE:taint_moved" || rep["next"] != nil {
		t.Errorf("a moved epoch: %v", rep)
	}
	none("a moved epoch", id, "refused", "STALE:taint_moved")
}

// #30 TestRestoreQuote: a quote of a restore reads no workspace file and calls no service but auditd's one taint read:
// no walk of either tree and no SUBJECT_ADD, and it is never exact. A clean task whose workspace is at epoch 0, which no
// taint, clear or restore ever moved, has only clean snapshots: ask_phone unchecked. Once the epoch moved, the
// snapshot's taint the quote can't read may be tainted, which is CLI only: ask_cli unchecked for a clean task, ask_cli
// tainted for a tainted one. Each submit asks on its snapshot's own channel: cli_or_phone for a clean one, cli for a
// tainted one.
func TestRestoreQuote(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	u.put(t, "a.txt", "one")
	maker := u.live(t)
	_, snap := u.snapOf(maker)
	u.end(t, maker)
	task := u.live(t)
	var walked int
	saved := treediff.Stamp
	treediff.Stamp = func(e wsfs.Entry) (string, error) { walked++; return saved(e) }
	t.Cleanup(func() { treediff.Stamp = saved })
	quote := func(name, task, snap, cost, reason string) {
		t.Helper()
		walked = 0
		adds := strings.Count(u.chain(), `"type":"SUBJECT_ADD"`)
		q := u.quoted(t, task, []any{it("workspace.restore", map[string]any{"id": snap})})
		if it := q.Items[0]; it.Cost != cost || it.Reason != reason || it.Exact || walked != 0 || strings.Count(u.chain(), `"type":"SUBJECT_ADD"`) != adds {
			t.Errorf("%s: %+v, %d entries walked, %d SUBJECT_ADDs", name, it, walked, strings.Count(u.chain(), `"type":"SUBJECT_ADD"`)-adds)
		}
	}
	quote("a clean task, its workspace at epoch 0", task, snap, "ask_phone", "unchecked")
	u.put(t, "b.txt", "two")
	d, id := u.restoreAsk(t, task, snap)
	if d.Channel != "cli_or_phone" {
		t.Errorf("its submit: %s", d.JSON())
	}
	// the restore runs once its task ends, and moves the workspace, still clean, to epoch 1
	if rep := u.approve(t, id); rep["state"] != "approved" {
		t.Fatal(rep)
	}
	u.end(t, task)
	if rep := u.nextRun(t, id, func() { u.s.taskEnded(task) }); rep["state"] != "executed" {
		t.Fatal(rep)
	}
	if w := u.taintOf(t, undoWS); w.Tainted || w.Epoch != 1 {
		t.Fatalf("the workspace after a clean restore: %+v", w)
	}
	task = u.live(t)
	quote("a clean task, its workspace at epoch 1", task, snap, "ask_cli", "unchecked")
	u.put(t, "c.txt", "three")
	if d, _ := u.restoreAsk(t, task, snap); d.Channel != "cli_or_phone" {
		t.Errorf("its submit: %s", d.JSON())
	}
	if err := u.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "connect:x.example:443"}); err != nil {
		t.Fatal(err)
	}
	_, tainted := u.snapOf(task)
	quote("a tainted task", task, tainted, "ask_cli", "tainted")
	if d, _ := u.restoreAsk(t, task, tainted); d.Channel != "cli" {
		t.Errorf("its submit: %s", d.JSON())
	}
	// a snapshot's quote is exact: it reads rootd.db alone
	if q := u.quoted(t, task, []any{it("workspace.snapshot", map[string]any{})}); !q.Items[0].Exact || q.Items[0].Cost != "run" {
		t.Errorf("a snapshot's quote: %+v", q.Items[0])
	}
}

// #30 TestSnapEpochs: rootd's epoch compares skip snap: subjects, which a restore's binder adds to a snapshot maker's
// view; every other subject still counts.
func TestSnapEpochs(t *testing.T) {
	ws, task, snap := "workspace:claude#1", "task:task_A", "snap:snap_A"
	a := map[string]int64{ws: 1, task: 2}
	if !sameEpochs(a, map[string]int64{ws: 1, task: 2, snap: 1}) || !sameEpochs(map[string]int64{ws: 1, snap: 3}, map[string]int64{ws: 1, snap: 4}) ||
		sameEpochs(a, map[string]int64{ws: 2, task: 2}) || sameEpochs(a, map[string]int64{ws: 1}) {
		t.Error("sameEpochs")
	}
	if taintMoved(map[string]int64{ws: 1, snap: 0}, map[string]int64{ws: 1, snap: 1}) || taintMoved(a, map[string]int64{ws: 1, task: 2, snap: 5}) ||
		!taintMoved(a, map[string]int64{ws: 2, task: 2}) || !taintMoved(a, map[string]int64{ws: 1, task: 2, "ref:r": 1}) {
		t.Error("taintMoved")
	}
}

// withSnapshots gives g's rootd claude's workspace and snapshots, as a box's has (#30): trees copied by copyBtrfs and
// stamped by content, no nested subvolume, and tasks registered as the workspace's writers by liveWriter.
func (g *gitRig) withSnapshots(t *testing.T) dirAccounts {
	t.Helper()
	dir := t.TempDir()
	d := dirAccounts{filepath.Join(dir, "workspaces", "claude"), filepath.Join(dir, "snapshots")}
	if err := os.MkdirAll(d.ws, 0o700); err != nil {
		t.Fatal(err)
	}
	tk := g.s.tasks
	tk.cfg.Accounts, tk.cfg.Btrfs, tk.audit = d, &copyBtrfs{}, g.s.audit
	tk.nested = func(string) ([]string, error) { return nil, nil }
	saved := treediff.Stamp
	treediff.Stamp = contentStamp
	t.Cleanup(func() { treediff.Stamp = saved })
	return d
}

// liveWriter is a live task of claude's that writes its workspace, as task.start registers one.
func (g *gitRig) liveWriter(t *testing.T) (string, string) {
	t.Helper()
	id, c := g.startTask(t)
	if err := g.s.audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + id, "workspace": undoWS}); err != nil {
		t.Fatal(err)
	}
	return id, c
}

// #30 TestRestoreMisses: the resolver finds a snapshot by id in the caller's current workspace only: another agent's,
// a removed agent's of the same name, one that a failed snapshot left with no task, and a missing id are one
// NOT_FOUND_OR_NOT_OWNED each, byte for byte but the denial id, with no P.
func TestRestoreMisses(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	task := u.live(t)
	_, mine := u.snapOf(task)
	other, old, failed := ids.New(ids.Snap), ids.New(ids.Snap), ids.New(ids.Snap)
	for _, r := range [][3]any{{other, "workspace:codex#2", "codex"}, {old, "workspace:claude#9", "claude"}} {
		u.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,?,?,'agent',1)`, r[0], r[1], r[2], task)
	}
	u.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,'claude',NULL,'agent',1)`, failed, undoWS)
	var want string
	for _, id := range []string{other, old, failed, ids.New(ids.Snap)} {
		args := map[string]any{"id": id}
		d := denialOf(t, "workspace.restore", args, u.opIn(task, "workspace.restore", args))
		d.ID = ""
		got := string(d.JSON())
		if want == "" {
			want = got
		}
		if d.Code != "NOT_FOUND_OR_NOT_OWNED" || got != want {
			t.Errorf("restore of %s: %s", id, got)
		}
	}
	var asks int
	u.s.db.QueryRow(`SELECT count(*) FROM pending WHERE json_extract(op, '$.name') = 'workspace.restore'`).Scan(&asks)
	if asks != 0 {
		t.Errorf("%d asks", asks)
	}
	if _, id := u.restoreAsk(t, task, mine); !ids.Is(ids.Pending, id) {
		t.Error("the task's own snapshot")
	}
}

// #30 TestRestoreMatchKey (§5.4 step 5): a restore's match key leaves out its pre-restore id, which rootd makes new at
// each bind, so the same restore asked again on the same tree is the open row, with no new row and no second alert,
// and once a human denies it the key is final in the task: ASK_DENIED with the denied row's id. A file the task writes
// after that is a new diff, so a new question.
func TestRestoreMatchKey(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	u.put(t, "a.txt", "one")
	maker := u.live(t)
	_, snap := u.snapOf(maker)
	u.end(t, maker)
	u.put(t, "b.txt", "two")
	task := u.live(t)
	rows := func() (n int) {
		u.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=? AND json_extract(op, '$.name') = 'workspace.restore'`, task).Scan(&n)
		return n
	}
	alerts := func() int { u.mu.Lock(); defer u.mu.Unlock(); return len(u.clicks) }
	_, id := u.restoreAsk(t, task, snap)
	sent := alerts()
	if _, again := u.restoreAsk(t, task, snap); again != id || rows() != 1 || alerts() != sent {
		t.Fatalf("the same restore asked again: row %s (first %s), %d rows, %d more alerts", again, id, rows(), alerts()-sent)
	}
	if rep := u.s.pendingAdmin(request{Op: "pending.deny", ID: id}, "boxadmin:admin"); rep["state"] != "denied" {
		t.Fatalf("pending.deny: %v", rep)
	}
	args := map[string]any{"id": snap}
	if d := denialOf(t, "workspace.restore", args, u.opIn(task, "workspace.restore", args)); d.Code != "ASK_DENIED" || d.Pending != id || rows() != 1 {
		t.Errorf("asked again after a human's deny: %s, %d rows", d.JSON(), rows())
	}
	u.put(t, "c.txt", "three")
	if _, next := u.restoreAsk(t, task, snap); next == id || rows() != 2 {
		t.Errorf("a new diff: row %s, %d rows", next, rows())
	}
}

// #30 TestRestoreWaitsFence: while the quota fence is up an approved agent restore stays approved and unclaimed, with
// no INTENT, as it does for the task block: it writes the workspace, as every op the fence refuses does (§4.1). Once
// the fence is down the sweep runs it.
func TestRestoreWaitsFence(t *testing.T) {
	u := newUndoRig(t)
	u.budgets(t, "")
	u.put(t, "a.txt", "one")
	maker := u.live(t)
	_, snap := u.snapOf(maker)
	u.end(t, maker)
	u.put(t, "b.txt", "two")
	task := u.live(t)
	_, id := u.restoreAsk(t, task, snap)
	if rep := u.approve(t, id); rep["state"] != "approved" {
		t.Fatalf("approved while its task runs: %v", rep)
	}
	u.end(t, task)
	u.s.fenced.Store(true)
	if rep := u.nextRun(t, id, func() { u.s.taskEnded(task) }); rep["state"] != "approved" || u.intents(id) != 0 || u.block() != "" ||
		!exists(filepath.Join(u.ws, "b.txt")) {
		t.Fatalf("its retry under the fence: %v, %d INTENTs, block %q", rep, u.intents(id), u.block())
	}
	u.s.fenced.Store(false)
	if rep := u.nextRun(t, id, u.s.sweep); rep["state"] != "executed" || exists(filepath.Join(u.ws, "b.txt")) {
		t.Errorf("the sweep after the thaw: %v", rep)
	}
}
