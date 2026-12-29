package rootd

import (
	"archive/tar"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"iter"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
	"agentbox/internal/webauthn"
	"agentbox/internal/wsfs"
)

// copyBtrfs takes snapshots by copying trees: each dir, file and link keeps its mode, and a link its target. A copy
// keeps no ctime, so its rig stamps files by their content (contentStamp). before, if set, runs before each call.
type copyBtrfs struct {
	mu     sync.Mutex
	calls  []string
	before func(call string)
	fail   func(call string) error // what btrfs says instead of doing it
}

func (c *copyBtrfs) log(call string) error {
	c.mu.Lock()
	c.calls = append(c.calls, call)
	hook, fail := c.before, c.fail
	c.mu.Unlock()
	if hook != nil {
		hook(call)
	}
	if fail != nil {
		return fail(call)
	}
	return nil
}

func (c *copyBtrfs) Snapshot(src, dst, q string, ro bool) error {
	if err := c.log(fmt.Sprintf("snapshot %s %s ro=%v", filepath.Base(src), filepath.Base(dst), ro)); err != nil {
		return err
	}
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		to := filepath.Join(dst, rel)
		fi, err := d.Info()
		switch {
		case err != nil:
			return err
		case fi.Mode()&fs.ModeSymlink != 0:
			l, err := os.Readlink(p)
			if err == nil {
				err = os.Symlink(l, to)
			}
			return err
		case fi.IsDir():
			if err := os.Mkdir(to, 0o700); err != nil {
				return err
			}
			return os.Chmod(to, fi.Mode().Perm())
		}
		b, err := os.ReadFile(p)
		if err == nil {
			err = os.WriteFile(to, b, 0o600)
		}
		if err == nil {
			err = os.Chmod(to, fi.Mode().Perm())
		}
		return err
	})
}

// Send writes a tar of snap, with no times.
func (c *copyBtrfs) Send(ctx context.Context, w io.Writer, snap string) error {
	if err := c.log("send " + filepath.Base(snap)); err != nil {
		return err
	}
	tw := tar.NewWriter(w)
	if err := filepath.WalkDir(snap, func(p string, d fs.DirEntry, err error) error {
		if err = cmp.Or(err, ctx.Err()); err != nil || p == snap {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		link, _ := os.Readlink(p)
		h, err := tar.FileInfoHeader(fi, link)
		if err != nil {
			return err
		}
		h.Name, _ = filepath.Rel(snap, p)
		h.ModTime = time.Time{}
		if err := tw.WriteHeader(h); err != nil || !fi.Mode().IsRegular() {
			return err
		}
		b, err := os.ReadFile(p)
		if err == nil {
			_, err = tw.Write(b)
		}
		return err
	}); err != nil {
		return err
	}
	return tw.Close()
}

// Receive makes dir/received of what a Send wrote.
func (c *copyBtrfs) Receive(dir string, send func(io.Writer) error) error {
	if err := c.log("receive " + filepath.Base(dir)); err != nil {
		return err
	}
	r, w := io.Pipe()
	made := make(chan error, 1)
	go func() {
		err := untar(r, filepath.Join(dir, "received"))
		io.Copy(io.Discard, r)
		made <- err
	}()
	err := send(w)
	w.CloseWithError(err)
	return cmp.Or(<-made, err)
}

func untar(r io.Reader, to string) error {
	err := os.Mkdir(to, 0o700)
	for tr := tar.NewReader(r); err == nil; {
		var h *tar.Header
		if h, err = tr.Next(); err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
		p := filepath.Join(to, h.Name)
		switch h.Typeflag {
		case tar.TypeDir:
			err = os.Mkdir(p, h.FileInfo().Mode().Perm())
		case tar.TypeSymlink:
			err = os.Symlink(h.Linkname, p)
		default:
			var b []byte
			if b, err = io.ReadAll(tr); err == nil {
				err = os.WriteFile(p, b, h.FileInfo().Mode().Perm())
			}
		}
	}
	return err
}

func (c *copyBtrfs) Delete(p string) error {
	if err := c.log("delete " + filepath.Base(p)); err != nil {
		return err
	}
	if _, err := os.Lstat(p); err != nil {
		return err
	}
	return os.RemoveAll(p)
}

func (c *copyBtrfs) Exchange(a, b string) error {
	if err := c.log("exchange " + filepath.Base(a) + " " + filepath.Base(b)); err != nil {
		return err
	}
	tmp := a + ".x"
	if err := os.Rename(a, tmp); err != nil {
		return err
	}
	if err := os.Rename(b, a); err != nil {
		return err
	}
	return os.Rename(tmp, b)
}

func (c *copyBtrfs) Sync(p string) error {
	return c.log("sync " + filepath.Base(p))
}

// count is how many calls start with prefix.
func (c *copyBtrfs) count(prefix string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, call := range c.calls {
		if strings.HasPrefix(call, prefix) {
			n++
		}
	}
	return n
}

// noAccounts is a box whose agents are all gone.
type noAccounts struct{}

func (noAccounts) Lookup(string) (Account, error) { return Account{}, accounts.ErrNotFound }

// contentStamp stamps a regular file by its content, which a copy keeps, where a box stamps its ctime.
func contentStamp(e wsfs.Entry) (string, error) {
	if !e.Mode.IsRegular() {
		return "", nil
	}
	f, err := e.Open()
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := f.ReadAll(1 << 30)
	return sha(string(b)), err
}

// undoRig is a phoneRig whose rootd snapshots claude's workspace, workspace:claude#1, in dirs through copyBtrfs, and
// starts tasks with no launch. Its first task has ended, so no live task blocks an undo.
type undoRig struct {
	*phoneRig
	ws, snaps string
	fb        *copyBtrfs
}

const undoWS = "workspace:claude#1"

func newUndoRig(t *testing.T) *undoRig {
	t.Helper()
	x := newPhoneRig(t)
	dir := t.TempDir()
	x.s.cfg.AttachRoot = dir
	u := &undoRig{phoneRig: x, ws: attach.AgentPaths(dir, "claude", "").Workspace, snaps: filepath.Join(dir, "snapshots"), fb: &copyBtrfs{}}
	if err := os.MkdirAll(u.ws, 0o700); err != nil {
		t.Fatal(err)
	}
	tk := x.s.tasks
	tk.audit, tk.nested = x.s.audit, func(string) ([]string, error) { return nil, nil }
	tk.cfg.Accounts, tk.cfg.Btrfs = dirAccounts{u.ws, u.snaps}, u.fb
	tk.cfg.Cgroup, tk.cfg.Exports, tk.cfg.EgressDir, tk.cfg.WitnessRoot = filepath.Join(dir, "cg"), filepath.Join(dir, "exports"), filepath.Join(dir, "egress"), dir
	tk.cfg.Seccomp, tk.cfg.Image = "/s.json", "img"
	tk.cfg.Launch = func([]string) error { return nil }
	tk.cfg.MakeDir = func(string, string, uint32) error { return nil }
	tk.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if svc != "gate" {
			return nil, ErrNoSvc
		}
		if req["call"] == "memory.bound" {
			return map[string]any{"ok": true, "facts": []any{}}, nil
		}
		return map[string]any{"ok": true}, nil
	}
	saved := treediff.Stamp
	treediff.Stamp = contentStamp
	t.Cleanup(func() { treediff.Stamp = saved })
	x.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed' WHERE task=?`, x.task)
	return u
}

// put writes a new file at rel in the workspace, with its dirs.
func (u *undoRig) put(t *testing.T, rel, content string) {
	t.Helper()
	p := filepath.Join(u.ws, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// run is a task of claude's as task.start and its end leave one: its start snapshot, then do's changes to the
// workspace, then its end, completed. It returns the task's id.
func (u *undoRig) run(t *testing.T, do func()) string {
	t.Helper()
	id, _ := u.startTask(t)
	if err := u.s.audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + id, "workspace": undoWS}); err != nil {
		t.Fatal(err)
	}
	acct, _ := u.s.tasks.cfg.Accounts.Lookup("claude")
	if err := u.s.tasks.snapshot(acct, "task:"+id, id, "task-start", ids.New(ids.Snap), time.Minute); err != nil {
		t.Fatal(err)
	}
	if do != nil {
		do()
	}
	u.end(t, id)
	return id
}

// end ends live task id as completed, as task.stop does.
func (u *undoRig) end(t *testing.T, id string) {
	t.Helper()
	if err := u.s.audit(map[string]any{"type": "WRITER_DEL", "holder": "task:" + id}); err != nil {
		t.Fatal(err)
	}
	u.s.db.Exec(`UPDATE task_registry SET ended_at=?, end_reason='completed' WHERE task=?`, time.Now().UnixMilli(), id)
}

// undo is task.undo of task from this test's user on rootd-admin.sock: its reply.
func (u *undoRig) undo(task string) reply {
	return u.s.admin(request{Op: "task.undo", Task: task}, peer{uid: uint32(os.Getuid())})
}

// undone is task.undo of task's P: its pending id.
func (u *undoRig) undone(t *testing.T, task string) string {
	t.Helper()
	rep := u.undo(task)
	id, _ := rep["pending"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, id) {
		t.Fatalf("task.undo %s: %v", task, rep)
	}
	return id
}

// loaded is row id's P, as execute loads it.
func (u *undoRig) loaded(t *testing.T, id string) pendingP {
	t.Helper()
	_, p, err := u.s.loadRow(id)
	if err != nil {
		t.Fatalf("pending %s: %v", id, err)
	}
	return p
}

// block is claude's standing task block's session, "" with none.
func (u *undoRig) block() string {
	b, on, _ := attach.Blocked(u.s.db, "claude")
	if !on {
		return ""
	}
	return b.Session
}

// taintOf is subject's taint and epoch in auditd, through a view that holds it.
func (u *undoRig) taintOf(t *testing.T, subject string) ops.TaintRow {
	t.Helper()
	const holder = "task:task_00000000000000000000VIEW00"
	if err := u.s.audit(map[string]any{"type": "SUBJECT_ADD", "task": holder, "subject": subject}); err != nil {
		t.Fatal(err)
	}
	rep, err := u.s.tasks.query(map[string]any{"type": "taint.get", "holder": holder})
	if err == nil && rep.View != nil {
		for _, x := range rep.View.Subjects {
			if x.Subject == subject {
				return x
			}
		}
	}
	t.Fatalf("taint.get: %v", err)
	return ops.TaintRow{}
}

// digest is the tree digest of the workspace now.
func (u *undoRig) digest(t *testing.T) string {
	t.Helper()
	d, err := treeDigest(u.ws)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// startTaskOf is task.start of a task of claude's, as agentboxd sends it for a human's task new.
func (u *undoRig) startTaskOf(t *testing.T) (string, reply) {
	t.Helper()
	req, err := u.s.tasks.newRequest("boxadmin", "claude", 3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := ids.New(ids.Task)
	return id, u.s.tasks.start(id, "claude", "admin:"+req)
}

// #360 TestUndoPends: task.undo is a human-started workspace.restore P, {ok, pending, h, preRestore}, and nothing changes until
// it runs: the tree, the snapshots, the workspace's epoch, the chain, which has no restore, and the task block. It
// refuses what the undo refused before it was signed, each with no P and no block: a malformed task id, a task with no
// start snapshot, an agent gone, a live task of the agent, an attach of it, another undo of it, and a nested
// subvolume, which taints the workspace.
func TestUndoPends(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	task := u.run(t, func() { u.put(t, "b.txt", "two") })
	tree, epoch := u.digest(t), u.taintOf(t, undoWS).Epoch
	me, _ := user.Current()
	rep := u.undo(task)
	id, _ := rep["pending"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, id) || len(rep) != 4 || rep["h"] != u.hOf(id) || rep["preRestore"] != u.loaded(t, id).Bound["preRestore"] {
		t.Fatalf("task.undo: %v", rep)
	}
	var tk, agent, kind, human, state string
	u.s.db.QueryRow(`SELECT task, agent, kind, human, state FROM pending WHERE id=?`, id).Scan(&tk, &agent, &kind, &human, &state)
	if tk != "" || agent != "claude" || kind != "ask" || human != me.Username || state != "pending" {
		t.Errorf("its row: task %q, agent %q, kind %q, human %q, %s", tk, agent, kind, human, state)
	}
	var pre int
	u.s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots WHERE kind='pre-restore'`).Scan(&pre)
	snaps, _ := os.ReadDir(u.snaps)
	if u.digest(t) != tree || pre != 0 || len(snaps) != 1 || u.taintOf(t, undoWS).Epoch != epoch || strings.Contains(u.chain(), `"workspace.restore"`) ||
		u.block() != "" || u.s.undoing("claude") != "" || u.fb.count("exchange") != 0 {
		t.Errorf("the P changed something: %d pre-restore rows, %d snapshots, epoch %d (was %d), block %q, mark %q, btrfs %q", pre, len(snaps),
			u.taintOf(t, undoWS).Epoch, epoch, u.block(), u.s.undoing("claude"), u.fb.calls)
	}

	rows := func() (n int) { u.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&n); return n }
	n := rows()
	refused := func(name string, rep reply, want string) {
		t.Helper()
		if rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["reason"], rep["error"]), want) || rows() != n || u.s.undoing("claude") != "" {
			t.Errorf("%s: %v, %d new rows, mark %q", name, rep, rows()-n, u.s.undoing("claude"))
		}
		if b := u.block(); b != "" && !strings.HasPrefix(b, "ses_") {
			t.Errorf("%s: it left the task block %s", name, b)
		}
	}
	refused("a malformed task id", u.undo("task_x"), "bad_task_id")
	refused("a task with no start snapshot", u.undo(ids.New(ids.Task)), "no start snapshot")
	ghost := ids.New(ids.Task)
	u.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,'workspace:ghost#9','ghost',?,'task-start',1)`,
		ids.New(ids.Snap), ghost)
	refused("an agent gone", u.undo(ghost), "gone or was replaced")
	live, _ := u.startTask(t)
	refused("a live task of the agent", u.undo(task), "task of this agent is running")
	u.end(t, live)
	ses := ids.New(ids.Session)
	attach.Begin(u.s.db, "claude", ses, time.Now())
	refused("an attach of the agent", u.undo(task), "an attach is live")
	attach.End(u.s.db, "claude", ses, nil)
	u.s.tasks.undos.Store("claude", "undo:x")
	if rep := u.undo(task); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), undoBusy("claude").Error()) || rows() != n {
		t.Errorf("another undo of the agent: %v", rep)
	}
	u.s.tasks.undos.Delete("claude")
	u.s.tasks.nested = func(string) ([]string, error) { return []string{"workspaces/claude/sub"}, nil }
	refused("a nested subvolume", u.undo(task), "NESTED_SUBVOLUME")
	if !u.taintOf(t, undoWS).Tainted {
		t.Error("the nested subvolume did not taint the workspace")
	}
}

// #360 TestUndoP: an undo's P binds the agent, the task that made the snapshot and its kind, the snapshot's taint and
// the one the workspace will have, the pre-restore snapshot's id, both trees' digests, the diff's exact counts and
// its text, control paths first; its taintEpochs are exactly the workspace's and the snapshot's, its chain the human
// alone. It renders with the diff under untrusted text, control paths first. v5.3 B-G3's phone half: approve.sock's
// pending.get is not_found for a clean and a tainted undo P, and a valid assertion by a confirmed passkey is refused,
// each with its ALERT phone_ineligible; an SSH signature then approves each, and it runs once: the pre-restore
// snapshot keeps the replaced tree under the bound id, the INTENT names the workspace and carries h, the signature
// and the approver, auditd moves the epoch to max(current, snapshot), and the tree is the task's start.
func TestUndoP(t *testing.T) {
	u := newUndoRig(t)
	k, _ := u.confirmed(t, "boxadmin", u.key, webauthn.AlgEdDSA)
	u.put(t, ".claude/settings.json", "{}")
	u.put(t, "CLAUDE.md", "rules")
	u.put(t, "src/a.go", "package a")
	u.put(t, "src/b.go", "package b")
	u.put(t, "docs/x.md", "x")
	os.Symlink("src/a.go", filepath.Join(u.ws, "link"))
	start := u.digest(t)
	t1 := u.run(t, func() {
		os.Remove(filepath.Join(u.ws, "CLAUDE.md"))
		u.put(t, ".claude/settings.json", `{"hooks":1}`)
		os.RemoveAll(filepath.Join(u.ws, "src"))
		u.put(t, "build/out1", "1")
		u.put(t, "build/out2", "2")
		os.Remove(filepath.Join(u.ws, "link"))
		os.Symlink("docs/x.md", filepath.Join(u.ws, "link"))
		u.put(t, "new\nline", "lf")
	})
	var snap string
	u.s.db.QueryRow(`SELECT id FROM workspace_snapshots WHERE task=? AND kind='task-start'`, t1).Scan(&snap)
	cur, epoch := u.digest(t), u.taintOf(t, undoWS).Epoch
	id := u.undone(t, t1)
	p := u.loaded(t, id)
	const diff = "change .claude/settings.json\nadd CLAUDE.md\ndelete 3 entries: build/\nchange link\ndelete !new\\u{000A}line\nadd 3 entries: src/"
	me, _ := user.Current()
	if p.Name != "workspace.restore" || p.Task != "" || p.Agent != "claude" || !slices.Equal(p.Chain, []string{"human:" + me.Username}) ||
		jsonOf(p.args) != `{"id":"`+snap+`"}` {
		t.Errorf("P %s for %s, task %q, chain %v, args %s", p.Name, p.Agent, p.Task, p.Chain, jsonOf(p.args))
	}
	want := map[string]any{"agent": "claude", "createdBy": t1, "kind": "task-start", "snapshotTaint": json.Number("0"), "afterTaint": json.Number("0"),
		"preRestore": str(p.bound, "preRestore"), "treeDigest": start, "currentDigest": cur, "controlPaths": json.Number("2"),
		"deletes": json.Number("4"), "adds": json.Number("4"), "changes": json.Number("2"), "diff": diff}
	if jsonOf(p.bound) != jsonOf(want) || !ids.Is(ids.Snap, str(p.bound, "preRestore")) {
		t.Errorf("bound:\n%s\nwant\n%s", jsonOf(p.bound), jsonOf(want))
	}
	if jsonOf(p.TaintEpochs) != jsonOf(map[string]int64{undoWS: epoch, "snap:" + snap: 0}) {
		t.Errorf("taintEpochs %v", p.TaintEpochs)
	}
	var td string
	u.s.db.QueryRow(`SELECT tree_digest FROM workspace_snapshots WHERE id=?`, snap).Scan(&td)
	if td != start {
		t.Errorf("the snapshot row's tree_digest %q, want %q", td, start)
	}
	o, _ := ops.Lookup("workspace.restore")
	d, err := render.Single(o, &p.P, p.plain, false)
	if err != nil {
		t.Fatal(err)
	}
	if i, j := slices.Index(d.Text, `    "add CLAUDE.md"`), slices.Index(d.Text, `    "delete 3 entries: build/"`); i < 0 || j < i ||
		!slices.Contains(d.Text, `    "delete !new\u{000A}line"`) {
		t.Errorf("rendered: %q", d.Text)
	}
	if g := u.s.pendingGet(id); g["ok"] != true || g["plaintext"].(map[string]string)["diff"] != diff {
		t.Errorf("pending.get: %v", g)
	}
	before := u.rowOf(id)
	if g, a := u.get(id), u.phone(id, k); g != `{"ok":false,"reason":"not_found"}` || a != `{"ok":false,"reason":"refused"}` || u.rowOf(id) != before || u.intents(id) != 0 {
		t.Errorf("a clean undo P on the phone: pending.get %s, approve %s", g, a)
	}
	if rep := u.approve(t, id); rep["state"] != "executed" {
		t.Fatalf("approved: %v", rep)
	}
	pre := str(p.bound, "preRestore")
	var preTask string
	u.s.db.QueryRow(`SELECT task FROM workspace_snapshots WHERE id=? AND kind='pre-restore'`, pre).Scan(&preTask)
	if b, _ := os.ReadFile(filepath.Join(u.snaps, pre, "build", "out1")); preTask != t1 || string(b) != "1" {
		t.Errorf("the pre-restore snapshot %s: task %q, build/out1 %q", pre, preTask, b)
	}
	if u.digest(t) != start || !exists(filepath.Join(u.ws, "CLAUDE.md")) || exists(filepath.Join(u.ws, "build")) {
		t.Error("the tree is not the task's start")
	}
	in := u.body("INTENT", id)
	sig, _ := in["sig"].(map[string]any)
	if in["name"] != "workspace.restore" || in["origin"] != "admin" || in["workspace"] != undoWS || in["signer"] != "boxadmin:ssh" || in["h"] != u.hOf(id) ||
		sig["kind"] != "ssh" || u.intents(id) != 1 || !strings.Contains(u.record("RESULT", id), `"status":"executed"`) {
		t.Errorf("INTENT %v, RESULT %s", in, u.record("RESULT", id))
	}
	if w := u.taintOf(t, undoWS); w.Tainted || w.Epoch != epoch+1 || u.block() != "" || u.s.undoing("claude") != "" {
		t.Errorf("after: the workspace %+v (was epoch %d), block %q", w, epoch, u.block())
	}

	// a tainted snapshot's undo: the phone never gets it either, and its restore leaves the workspace tainted
	u.s.audit(map[string]any{"type": "TAINT", "subject": undoWS, "source": "gate"})
	t2 := u.run(t, func() { u.put(t, "after.txt", "x") })
	id2 := u.undone(t, t2)
	p2 := u.loaded(t, id2)
	if p2.bound["snapshotTaint"] != json.Number("1") || p2.bound["afterTaint"] != json.Number("1") || p2.plain["diff"] != "delete after.txt" {
		t.Errorf("a tainted snapshot's P: %s", jsonOf(p2.bound))
	}
	before = u.rowOf(id2)
	if g, a := u.get(id2), u.phone(id2, k); g != `{"ok":false,"reason":"not_found"}` || a != `{"ok":false,"reason":"refused"}` || u.rowOf(id2) != before {
		t.Errorf("a tainted undo P on the phone: pending.get %s, approve %s", g, a)
	}
	u.flushed()
	if n, _ := u.alertSum("phone_ineligible", 2); n != 2 {
		t.Errorf("ALERT phone_ineligible counts %d, want 2", n)
	}
	e := u.taintOf(t, undoWS).Epoch
	if rep := u.approve(t, id2); rep["state"] != "executed" || exists(filepath.Join(u.ws, "after.txt")) {
		t.Fatalf("the tainted undo, approved: %v", rep)
	}
	if w := u.taintOf(t, undoWS); !w.Tainted || w.Epoch != e+1 {
		t.Errorf("after the tainted undo: %+v (was epoch %d)", w, e)
	}
}

// seq is a walk of the nodes ns, as nodes would give them.
func seq(ns ...treediff.Node) iter.Seq2[treediff.Node, error] {
	return func(yield func(treediff.Node, error) bool) {
		for _, n := range ns {
			if !yield(n, nil) {
				return
			}
		}
	}
}

// #360 TestRestoreDiff: one walk of the two trees, on inode and ctime stamps: a file both share (a hard link here, as
// in a btrfs snapshot) is no line, and every other difference is one, control paths' first, a file of the same size
// written apart within one clock tick included: a changed control file, a .git
// dir on one side only (one line with its count of entries and of control paths), a control file on one side, a
// retargeted link, a dir on one side, a dir on one side and a file on the other, an LF in a name (escaped, with "!"),
// a replaced file. The counts are exact, and the digests are each tree's. Past 1 MiB the text stops at a line, control
// paths' still first, with a last line that counts the rest, and the counts stay exact.
func TestRestoreDiff(t *testing.T) {
	cur, snap := t.TempDir(), t.TempDir()
	mk := func(root, rel, content string) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, r := range []string{cur, snap} {
		os.Chmod(r, 0o700)
		for _, d := range []string{".claude", "keep"} {
			os.Mkdir(filepath.Join(r, d), 0o755)
		}
	}
	mk(snap, "keep/same.txt", "same")
	if err := os.Link(filepath.Join(snap, "keep/same.txt"), filepath.Join(cur, "keep/same.txt")); err != nil {
		t.Fatal(err)
	}
	mk(snap, ".claude/settings.json", "{}")
	mk(cur, ".claude/settings.json", `{"hooks":1}`)
	mk(cur, ".git/config", "[core]")
	mk(snap, "AGENTS.md", "rules")
	os.Symlink("a", filepath.Join(snap, "l"))
	os.Symlink("b", filepath.Join(cur, "l"))
	mk(snap, "src/a/b.go", "b")
	mk(cur, "t/f", "f")
	mk(snap, "t", "a file")
	mk(cur, "x\ny", "lf")
	mk(snap, "z.txt", "one")
	mk(cur, "z.txt", "two")
	gh := "gh" + "p_Xy7Qm2Lk9Pz4Rt8Wv1Bn6Hj3Gf5Dc0Sa2Ee4" // a token in a name shows as the credential scan shows it (#224)
	mk(cur, gh+".txt", "x")
	d, err := diffTrees(treediff.Nodes(nil, cur, nil), treediff.Nodes(nil, snap, nil))
	if err != nil {
		t.Fatal(err)
	}
	want := "change .claude/settings.json\ndelete 2 entries, 2 control paths: .git/\nadd AGENTS.md\ndelete (a name holding a github-pat)\nchange l\n" +
		"add 3 entries: src/\ndelete 2 entries: t/\nadd t\n" +
		"delete !x\\u{000A}y\nchange z.txt"
	dc, _ := treeDigest(cur)
	ds, _ := treeDigest(snap)
	if d.text != want || d.controlPaths != 4 || d.deletes != 6 || d.adds != 5 || d.changes != 3 || d.cur != dc || d.snap != ds || dc == ds {
		t.Errorf("diff:\n%s\ncounts %d %d %d %d, digests %v %v", d.text, d.controlPaths, d.deletes, d.adds, d.changes, d.cur == dc, d.snap == ds)
	}
	if same, _ := diffTrees(treediff.Nodes(nil, snap, nil), treediff.Nodes(nil, snap, nil)); same.text != "" || same.deletes+same.adds+same.changes != 0 {
		t.Errorf("a tree against itself: %+v", same)
	}
	// a walk that fails names its path without a name that holds a token: with the way out for the live tree, and none
	// for a snapshot, which nobody can delete anything from (#914)
	deep := filepath.Join(t.TempDir(), "deep")
	if err := os.MkdirAll(filepath.Join(deep, gh, strings.Repeat("d/", 260)), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err = diffTrees(treediff.Nodes(nil, deep, nil), treediff.Nodes(nil, snap, nil)); err == nil {
		t.Fatal("a walk past 256 dirs passed")
	}
	for live, want := range map[string]string{
		deep: "something below '" + deep + "' is more than 256 directories deep: delete what it doesn't need",
		snap: `this snapshot can't be restored: "(a name holding a github-pat)/d/d/`,
	} {
		if msg := diffErr(err, Account{Name: "a1", Workspace: live}); !strings.HasPrefix(msg, want) || strings.Contains(msg, gh) {
			t.Errorf("a walk past 256 dirs: %s", msg)
		}
	}

	// the 1 MiB cut: 6000 lines of 250-byte names, then a control path last in walk order
	root := treediff.Node{Rel: ".", Dir: true, Meta: "d"}
	ns := []treediff.Node{root}
	for i := range 6000 {
		ns = append(ns, treediff.Node{Rel: fmt.Sprintf("f%05d-%s", i, strings.Repeat("n", 244)), Meta: "f"})
	}
	ns = append(ns, treediff.Node{Rel: "zz", Dir: true, Meta: "d"}, treediff.Node{Rel: "zz/CLAUDE.md", Meta: "f"})
	d, err = diffTrees(seq(ns...), seq(root))
	lines := strings.Split(d.text, "\n")
	if err != nil || len(d.text) > maxDiff || lines[0] != "delete 2 entries, 1 control paths: zz/" || !strings.HasPrefix(lines[1], "delete f00000-") ||
		lines[len(lines)-1] != fmt.Sprintf("and %d more lines, not shown: the diff stops at 1 MiB", 6001-(len(lines)-1)) || d.deletes != 6002 ||
		d.controlPaths != 1 || len(d.text) < maxDiff-300 {
		t.Errorf("the cut: %v, %d bytes, %d lines, first %q, last %q, deletes %d", err, len(d.text), len(lines), lines[0], lines[len(lines)-1], d.deletes)
	}
}

// #360 TestRestoreRecheck: the executor re-checks with the task block held, and each failed check refuses the row
// with no INTENT, no pre-restore snapshot and the tree as it was: the agent gone (NOT_FOUND_OR_NOT_OWNED), the
// snapshot's row not the bound one (NOT_FOUND_OR_NOT_OWNED), a nested subvolume (BUSY, and tainted), a live task
// (BUSY), an epoch that moved (STALE:taint_moved, never re-pended) and a file written after the P (STALE:cas_changed).
// A copy an earlier restore left is deleted, and the restore runs.
func TestRestoreRecheck(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	task := u.run(t, func() { u.put(t, "b.txt", "two") })
	var snap string
	u.s.db.QueryRow(`SELECT id FROM workspace_snapshots WHERE task=?`, task).Scan(&snap)
	refused := func(name, reason string, perturb, undo func()) {
		t.Helper()
		id := u.undone(t, task)
		perturb()
		tree := u.digest(t)
		rep := u.approve(t, id)
		same := u.digest(t) == tree
		undo()
		var pre int
		u.s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots WHERE kind='pre-restore'`).Scan(&pre)
		if rep["state"] != "refused" || rep["reason"] != reason || u.intents(id) != 0 || pre != 0 || !same || u.nextOf(id) != "" ||
			u.block() != "" || u.s.undoing("claude") != "" {
			t.Errorf("%s: %v, %d INTENTs, %d pre-restore, block %q", name, rep, u.intents(id), pre, u.block())
		}
	}
	accts := u.s.tasks.cfg.Accounts
	refused("the agent gone", "NOT_FOUND_OR_NOT_OWNED", func() { u.s.tasks.cfg.Accounts = noAccounts{} }, func() { u.s.tasks.cfg.Accounts = accts })
	refused("the snapshot not the bound one", "NOT_FOUND_OR_NOT_OWNED",
		func() { u.s.db.Exec(`UPDATE workspace_snapshots SET task=? WHERE id=?`, ids.New(ids.Task), snap) },
		func() { u.s.db.Exec(`UPDATE workspace_snapshots SET task=? WHERE id=?`, task, snap) })
	refused("a nested subvolume", "BUSY", func() { u.s.tasks.nested = func(string) ([]string, error) { return []string{"sub"}, nil } },
		func() { u.s.tasks.nested = func(string) ([]string, error) { return nil, nil } })
	live := ""
	refused("a live task", "BUSY", func() { live, _ = u.startTask(t) }, func() { u.end(t, live) })
	refused("a file written after the P", "STALE:cas_changed", func() { u.put(t, "late.txt", "x") }, func() { os.Remove(filepath.Join(u.ws, "late.txt")) })
	refused("an epoch that moved", "STALE:taint_moved", func() { u.s.audit(map[string]any{"type": "TAINT", "subject": "snap:" + snap, "source": "x"}) },
		func() {})
	if !u.taintOf(t, undoWS).Tainted {
		t.Error("the nested subvolume did not taint the workspace")
	}
	// a tree that no walk takes in has no digest to compare: refused, with the command that deletes what is too much (#914)
	id := u.undone(t, task)
	os.MkdirAll(filepath.Join(u.ws, "deep", strings.Repeat("d/", 256)), 0o755)
	rep := u.approve(t, id)
	if rep["state"] != "refused" || rep["reason"] != "EFFECT_FAILED" || u.intents(id) != 0 || u.block() != "" {
		t.Errorf("a tree too deep: %v, %d INTENTs, block %q", rep, u.intents(id), u.block())
	}
	takeWayOut(t, fmt.Sprint(rep["error"]), "")
	id = u.undone(t, task)
	next := u.ws + ".undo-" + snap
	os.Mkdir(next, 0o700)
	if rep := u.approve(t, id); rep["state"] != "executed" || exists(next) || exists(filepath.Join(u.ws, "b.txt")) {
		t.Errorf("with a leftover copy: %v, the copy there %v", rep, exists(next))
	}
}

// #360 TestRestoreBlock: an undo's execution takes the agent's task block before its re-checks and holds it through
// RESULT: mid-swap a task.start is refused attach_blocked, agent.attach's block is refused, attach rescan keeps the
// hold, and another undo is refused; after RESULT each works.
func TestRestoreBlock(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	task := u.run(t, func() { u.put(t, "b.txt", "two") })
	id := u.undone(t, task)
	var during []string
	u.fb.before = func(call string) {
		if !strings.HasPrefix(call, "exchange") {
			return
		}
		_, rep := u.startTaskOf(t)
		err := attach.Begin(u.s.db, "claude", ids.New(ids.Session), time.Now())
		res := u.s.rescan("claude", true)
		during = append(during, fmt.Sprint(rep["reason"]), fmt.Sprint(err), fmt.Sprint(res["blocked"], " ", res["error"]), fmt.Sprint(u.undo(task)["error"]),
			u.block())
	}
	if rep := u.approve(t, id); rep["state"] != "executed" {
		t.Fatalf("approved: %v", rep)
	}
	u.fb.before = nil
	if len(during) != 5 || during[0] != "attach_blocked" || during[1] != attach.ErrLive.Error() || !strings.Contains(during[2], "true a task undo of this agent is running") ||
		!strings.Contains(during[3], undoBusy("claude").Error()) || during[4] != "undo:"+id {
		t.Errorf("mid-swap: %q", during)
	}
	if u.block() != "" || u.s.undoing("claude") != "" {
		t.Fatalf("after RESULT: block %q, mark %q", u.block(), u.s.undoing("claude"))
	}
	live, rep := u.startTaskOf(t)
	if rep["ok"] != true {
		t.Errorf("task.start after RESULT: %v", rep)
	}
	u.end(t, live)
	ses := ids.New(ids.Session)
	if err := attach.Begin(u.s.db, "claude", ses, time.Now()); err != nil {
		t.Errorf("agent.attach's block after RESULT: %v", err)
	}
	attach.End(u.s.db, "claude", ses, nil)
	if rep := u.undo(task); rep["ok"] != true {
		t.Errorf("another undo after RESULT: %v", rep)
	}
}

// #360 TestRestoreRecover: rootd dies at each point of an undo's execution, and recovery settles the row before rootd
// listens, by the live tree's digest, and lifts the task block: after the claim, no INTENT, refused BUSY; after the
// INTENT, the tree P bound, failed; after the swap, the snapshot's tree, executed; and a tree that is neither,
// indeterminate, for op resolve. A RESULT auditd didn't ACK keeps the block until the sweep's reconcile settles it,
// and a bind's block an earlier rootd left goes at start.
func TestRestoreRecover(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	task := u.run(t, func() { u.put(t, "b.txt", "two") })
	for _, c := range []struct {
		point, state, reason string
		intents              int
		after                func()
		swapped              bool
	}{
		{"pending.claimed", "refused", "BUSY", 0, nil, false},
		{"pending.intent", "failed", "EFFECT_FAILED", 1, nil, false},
		{"pending.effect", "executed", "", 1, nil, true},
		{"pending.intent", "indeterminate", "INDETERMINATE", 1, func() { u.put(t, "c.txt", "by hand") }, false},
	} {
		u.put(t, "b.txt", "two") // the task's change, each time
		os.Remove(filepath.Join(u.ws, "c.txt"))
		id := u.undone(t, task)
		fired := u.crashAt(c.point)
		u.approveOnly(t, u.key, id)
		u.wait()
		if !fired() {
			t.Fatalf("%s never fired", c.point)
		}
		if c.intents == 1 && u.block() != "undo:"+id {
			t.Errorf("%s: the crash left the block %q", c.point, u.block())
		}
		if c.after != nil {
			c.after()
		}
		u.s.cfg.SealCrash = nil
		u.s.reconcileStart() // before rootd listens
		var st, reason string
		u.s.db.QueryRow(`SELECT state, coalesce(reason, '') FROM pending WHERE id=?`, id).Scan(&st, &reason)
		if st != c.state || reason != c.reason || u.intents(id) != c.intents || exists(filepath.Join(u.ws, "b.txt")) == c.swapped || u.block() != "" ||
			u.s.undoing("claude") != "" {
			t.Errorf("after %s: %s %q, %d INTENTs, swapped %v, block %q", c.point, st, reason, u.intents(id), !exists(filepath.Join(u.ws, "b.txt")), u.block())
		}
	}
	// a tree that no walk takes in has no digest to settle by: the row and its block stay until the way out ran, and then
	// the tree is neither (#914)
	u.put(t, "b.txt", "two")
	id := u.undone(t, task)
	u.crashAt("pending.intent")
	u.approveOnly(t, u.key, id)
	u.wait()
	u.s.cfg.SealCrash = nil
	os.MkdirAll(filepath.Join(u.ws, "deep", strings.Repeat("d/", 256)), 0o755)
	rep := u.s.reconcileRow(id)
	if rep["retry"] != true || u.block() != "undo:"+id {
		t.Errorf("a tree too deep: %v, block %q", rep, u.block())
	}
	takeWayOut(t, fmt.Sprint(rep["error"]), "")
	if rep := u.s.reconcileRow(id); rep["state"] != "indeterminate" || u.block() != "" {
		t.Errorf("after the way out: %v, block %q", rep, u.block())
	}
	// a RESULT auditd doesn't ACK: the row stays executing with its block, which the sweep's reconcile lifts
	id = u.undone(t, task)
	ack := u.s.audit
	u.s.audit = func(r map[string]any) error {
		if r["type"] == "RESULT" && r["opId"] == id {
			return errors.New("auditd down")
		}
		return ack(r)
	}
	if rep := u.approve(t, id); rep["state"] != "executing" || u.block() != "undo:"+id {
		t.Fatalf("an unACKed RESULT: %v, block %q", rep, u.block())
	}
	u.s.audit = ack
	u.s.sweep()
	if r := u.record("RESULT", id); !strings.Contains(r, `"status":"executed"`) || u.block() != "" || u.s.undoing("claude") != "" {
		t.Errorf("the sweep: RESULT %s, block %q", r, u.block())
	}
	// a RESULT auditd records but whose ACK is lost, and an INTENT that never reached auditd while op.get failed: each
	// row stays executing with its block, and the sweep settles it from auditd's record alone, and lifts the block
	state := func(id string) (st string) {
		u.s.db.QueryRow(`SELECT state || ' ' || coalesce(reason, '') FROM pending WHERE id=?`, id).Scan(&st)
		return st
	}
	q := u.s.auditQ
	for _, c := range []struct{ lost, want string }{{"RESULT", "executed "}, {"INTENT", "refused BUSY"}} {
		u.put(t, "b.txt", "two")
		id := u.undone(t, task)
		u.s.audit = func(r map[string]any) error {
			if r["type"] != c.lost || r["opId"] != id {
				return ack(r)
			}
			if c.lost == "RESULT" {
				ack(r)
			}
			return errors.New("no ACK")
		}
		u.s.auditQ = func(r map[string]any) (map[string]any, error) {
			if r["type"] == "op.get" && r["opId"] == id {
				return nil, errors.New("auditd down")
			}
			return q(r)
		}
		if rep := u.approve(t, id); rep["state"] != "executing" || u.block() != "undo:"+id {
			t.Fatalf("no %s ACK: %v, block %q", c.lost, rep, u.block())
		}
		u.s.audit, u.s.auditQ = ack, q
		u.s.sweep()
		if st := state(id); st != c.want || u.block() != "" || u.s.undoing("claude") != "" {
			t.Errorf("the sweep after no %s ACK: %q, block %q, undoing %q", c.lost, st, u.block(), u.s.undoing("claude"))
		}
	}
	// a bind's block an earlier rootd left
	attach.Begin(u.s.db, "claude", "undo:"+ids.New(ids.Snap), time.Now())
	u.s.reconcileStart()
	if u.block() != "" {
		t.Errorf("a bind's block after a restart: %q", u.block())
	}
}

// #222 R181, #360: the restore unchecks the workspace's credential scan before the swap, so the next task scans the
// tree it put back, also after a rootd that died past the swap; and it swaps under the workspace's scan lock, so a
// scan of the replaced tree that still runs can't check the workspace again after that.
func TestUndoUnchecksScan(t *testing.T) {
	u := newUndoRig(t)
	u.put(t, "a.txt", "one")
	task := u.run(t, nil)
	checked := func() (c bool) {
		u.s.db.QueryRow(`SELECT checked FROM secret_scan WHERE workspace=?`, undoWS).Scan(&c)
		return c
	}
	u.s.db.Exec(`INSERT INTO secret_scan(workspace, agent, scanned_at, hits, checked) VALUES(?,'claude',1,'[]',1)`, undoWS)
	id := u.undone(t, task)
	mu := u.s.tasks.scanLock(undoWS)
	mu.Lock() // a scan of the tree the restore replaces, still running
	var atSwap []bool
	u.fb.before = func(call string) {
		if strings.HasPrefix(call, "exchange") {
			atSwap = append(atSwap, checked())
		}
	}
	done := make(chan reply, 1)
	go func() { done <- u.approve(t, id) }()
	time.Sleep(200 * time.Millisecond) // the restore would swap meanwhile if it took no lock
	if len(atSwap) != 0 || u.fb.count("exchange") != 0 {
		t.Fatalf("it swapped while the scan held the lock: %v", u.fb.calls)
	}
	mu.Unlock()
	if rep := <-done; rep["state"] != "executed" || !slices.Equal(atSwap, []bool{false}) || checked() {
		t.Fatalf("restored: %v, checked at the swap %v, after %v", rep, atSwap, checked())
	}
}

// #360 TestUndoReplySize: undo Ps whose 1 MiB diffs are of names of '<' and of backslashes make pending.get lines
// under the laptop's 4 MiB: rootd writes '<' as itself, and JSON at most doubles a backslash.
func TestUndoReplySize(t *testing.T) {
	u := newUndoRig(t)
	for _, ch := range []string{"<", `\`} {
		task := u.run(t, func() {
			dir := filepath.Join(u.ws, "d")
			os.Mkdir(dir, 0o755)
			u.put(t, "d/CLAUDE.md", "x") // a control path, so the dir's line comes first
			for i := range 4400 {
				if err := os.WriteFile(filepath.Join(u.ws, fmt.Sprintf("%s%05d", strings.Repeat(ch, 240), i)), nil, 0o644); err != nil {
					t.Fatal(err)
				}
			}
		})
		id := u.undone(t, task)
		line := u.s.lineFrom(sockAdmin, peer{uid: uint32(os.Getuid())}, []byte(`{"op":"pending.get","id":"`+id+`"}`))
		var rep struct {
			OK        bool              `json:"ok"`
			P         string            `json:"p"`
			H         string            `json:"h"`
			Plaintext map[string]string `json:"plaintext"`
		}
		err := json.Unmarshal(line, &rep)
		diff := rep.Plaintext["diff"]
		if err != nil || !rep.OK || len(line) >= 4<<20 || len(diff) > maxDiff || len(diff) < maxDiff-300 || approval.HashHex([]byte(rep.P)) != rep.H ||
			!strings.HasPrefix(diff, "delete 2 entries, 1 control paths: d/\n") || !strings.HasSuffix(diff, "the diff stops at 1 MiB") {
			t.Errorf("%s names: %v, a %d-byte line, a %d-byte diff starting %.60q", ch, err, len(line), len(diff), diff)
		}
		if p := u.loaded(t, id); p.bound["deletes"] != json.Number("4402") {
			t.Errorf("%s names: deletes %v", ch, p.bound["deletes"])
		}
		u.s.pendingAdmin(request{Op: "pending.deny", ID: id}, "boxadmin:admin")
		es, _ := os.ReadDir(u.ws)
		for _, e := range es {
			os.RemoveAll(filepath.Join(u.ws, e.Name()))
		}
	}
}
