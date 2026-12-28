package rootd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
)

// fakeBtrfs copies nothing: a snapshot is a dir holding a "from" file, so a test can see which tree is where.
type fakeBtrfs struct{ calls []string }

func (f *fakeBtrfs) Snapshot(src, dst, q string, ro bool) error {
	f.calls = append(f.calls, "snapshot "+filepath.Base(src)+" "+filepath.Base(dst)+" "+q+" ro="+map[bool]string{true: "1", false: "0"}[ro])
	if err := os.Mkdir(dst, 0o700); err != nil {
		return err
	}
	b, _ := os.ReadFile(filepath.Join(src, "from"))
	if len(b) == 0 {
		b = []byte(filepath.Base(src))
	}
	return os.WriteFile(filepath.Join(dst, "from"), b, 0o600)
}

func (f *fakeBtrfs) Send(context.Context, io.Writer, string) error {
	return errors.New("a fakeBtrfs has nothing to send")
}

func (f *fakeBtrfs) Receive(string, func(io.Writer) error) error {
	return errors.New("a fakeBtrfs receives nothing")
}

func (f *fakeBtrfs) Delete(p string) error {
	f.calls = append(f.calls, "delete "+filepath.Base(p))
	return os.RemoveAll(p)
}

func (f *fakeBtrfs) Exchange(a, b string) error {
	f.calls = append(f.calls, "exchange "+filepath.Base(a)+" "+filepath.Base(b))
	tmp := a + ".x"
	if err := os.Rename(a, tmp); err != nil {
		return err
	}
	if err := os.Rename(b, a); err != nil {
		return err
	}
	return os.Rename(tmp, b)
}

func (f *fakeBtrfs) Sync(p string) error {
	f.calls = append(f.calls, "sync "+filepath.Base(p))
	return nil
}

type dirAccounts struct{ ws, snaps string }

func (d dirAccounts) Lookup(a string) (Account, error) {
	acct, err := fakeAccounts{}.Lookup(a)
	acct.Workspace, acct.Snaps = d.ws, d.snaps
	return acct, err
}

func snapRig(t *testing.T) (*rig, *fakeBtrfs, dirAccounts) {
	r := newRig(t)
	dir := t.TempDir()
	d := dirAccounts{filepath.Join(dir, "workspaces", "claude"), filepath.Join(dir, "snapshots")}
	os.MkdirAll(d.ws, 0o700)
	fb := &fakeBtrfs{}
	r.t.cfg.Accounts, r.t.cfg.Btrfs = d, fb
	r.t.nested = func(string) ([]string, error) { return nil, nil }
	return r, fb, d
}

func (r *rig) adminTask(t *testing.T) string {
	t.Helper()
	req, err := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "admin:"+req); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	r.db.Exec(`UPDATE task_registry SET ended_at=1 WHERE task=?`, id)
	return id
}

// undo is task.undo of task from boxadmin on a rootd that holds r's tasks: one that refuses makes no P.
func (r *rig) undo(task string) reply {
	return (&server{db: r.db, tasks: r.t}).taskUndo(task, "boxadmin")
}

func (r *rig) snaps(kind string) []string {
	var out []string
	rows, _ := r.db.Query(`SELECT id FROM workspace_snapshots WHERE kind=? ORDER BY id`, kind)
	defer rows.Close()
	for rows.Next() {
		var s string
		rows.Scan(&s)
		out = append(out, s)
	}
	return out
}

// #103: a read-only snapshot in the agent's qgroup before the launch, its INTENT bound to the workspace epoch and its
// taint copied; after 7 tasks the newest 5 task-start snapshots are kept and a clean-baseline one is never pruned.
func TestTaskStartSnapshot(t *testing.T) {
	r, fb, d := snapRig(t)
	r.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, kind, created_at) VALUES('snap_00000000000000000000000000','workspace:claude#1','claude','clean-baseline',1)`)
	r.wsTaint, r.wsEpoch = true, 4
	first := r.adminTask(t)
	var intent map[string]any
	for _, m := range r.recs() {
		if m["name"] == "workspace.snapshot" {
			intent = m
		}
	}
	snap := r.snaps("task-start")
	if len(snap) != 1 || intent == nil || intent["opId"] != snap[0] || intent["task"] != first ||
		intent["taintEpochs"].(map[string]int64)["workspace:claude#1"] != 4 {
		t.Fatalf("snapshot INTENT %v, rows %v", intent, snap)
	}
	if !slices.ContainsFunc(r.recs(), func(m map[string]any) bool { return m["type"] == "TAINT" && m["subject"] == "snap:"+snap[0] }) {
		t.Fatalf("the workspace taint was not copied to snap:%s: %v", snap[0], r.recs())
	}
	if want := "snapshot claude " + snap[0] + " 1/1 ro=1"; len(fb.calls) != 1 || fb.calls[0] != want || len(r.launch) != 1 {
		t.Fatalf("calls %v, want %q before the one launch", fb.calls, want)
	}
	if _, err := os.Stat(filepath.Join(d.snaps, snap[0])); err != nil {
		t.Fatal(err)
	}
	r.wsTaint = false
	for range 6 {
		r.adminTask(t)
	}
	if got := r.snaps("task-start"); len(got) != 5 || slices.Contains(got, snap[0]) || len(r.snaps("clean-baseline")) != 1 {
		t.Fatalf("after 7 tasks: task-start %v, clean-baseline %v", got, r.snaps("clean-baseline"))
	}
	if n := len(slices.DeleteFunc(slices.Clone(fb.calls), func(c string) bool { return !strings.HasPrefix(c, "delete ") })); n != 2 {
		t.Fatalf("%d deletes: %v", n, fb.calls)
	}
	if rep := r.undo(first); rep["ok"] != false || !strings.Contains(rep["error"].(string), "pruned") {
		t.Fatalf("undo of a pruned snapshot: %v", rep)
	}
}

// A snapshot that fails stops the task before its container starts.
func TestTaskStartSnapshotFails(t *testing.T) {
	r, _, d := snapRig(t)
	os.WriteFile(d.snaps, nil, 0o600) // the snapshots dir can't be made
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["ok"] != false || rep["reason"] != "snapshot_failed" || len(r.launch) != 0 {
		t.Fatalf("start: %v, launches %d", rep, len(r.launch))
	}
}

// hookBtrfs runs during each snapshot, after the tree is taken.
type hookBtrfs struct {
	*fakeBtrfs
	during func()
}

func (h hookBtrfs) Snapshot(src, dst, q string, ro bool) error {
	err := h.fakeBtrfs.Snapshot(src, dst, q, ro)
	h.during()
	return err
}

// #184: a task that taints the workspace while the snapshot runs (the bytes it wrote are in the tree) taints
// snap:<id>, though the INTENT saw a clean workspace.
func TestTaskStartSnapshotTaintedDuring(t *testing.T) {
	r, fb, _ := snapRig(t)
	r.t.cfg.Btrfs = hookBtrfs{fb, func() { r.wsTaint = true }}
	r.adminTask(t)
	snap := r.snaps("task-start")
	if len(snap) != 1 || !slices.ContainsFunc(r.recs(), func(m map[string]any) bool { return m["type"] == "TAINT" && m["subject"] == "snap:"+snap[0] }) {
		t.Fatalf("rows %v: snap: not tainted: %v", snap, r.recs())
	}
}

// #184: when the TAINT of a tainted snapshot is not ACKed, the task fails and neither the row nor the subvolume is
// left for undo to restore with a clean label.
func TestTaskStartSnapshotTaintNotACKed(t *testing.T) {
	r, _, d := snapRig(t)
	r.wsTaint = true
	audit := r.t.audit
	r.t.audit = func(m map[string]any) error {
		if m["type"] == "TAINT" {
			return errors.New("auditd disk full")
		}
		return audit(m)
	}
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["ok"] != false || rep["reason"] != "snapshot_failed" || len(r.launch) != 0 {
		t.Fatalf("start: %v, launches %d", rep, len(r.launch))
	}
	if rows := r.snaps("task-start"); len(rows) != 0 {
		t.Fatalf("rows %v left", rows)
	}
	if es, _ := os.ReadDir(d.snaps); len(es) != 0 {
		t.Fatalf("subvolumes %v left", es)
	}
	var op string
	for _, m := range r.recs() {
		if m["name"] == "workspace.snapshot" {
			op, _ = m["opId"].(string)
		}
	}
	if !slices.ContainsFunc(r.recs(), func(m map[string]any) bool {
		return m["type"] == "RESULT" && m["opId"] == op && m["status"] == "failed"
	}) {
		t.Fatalf("no failed RESULT for %s: %v", op, r.recs())
	}
}

// #184: a nested subvolume refuses the task-start snapshot with NESTED_SUBVOLUME before its INTENT; the task fails.
// #222 R178: the refusal taints the workspace, as agent.remove's does (§4.1), and so does an undo's.
func TestTaskStartSnapshotNested(t *testing.T) {
	r, fb, _ := snapRig(t)
	undo := r.adminTask(t) // its start snapshot is taken before the nested subvolume is there
	fb.calls, r.launch = nil, nil
	r.reset()
	r.t.nested = func(string) ([]string, error) { return []string{"workspaces/claude/sub"}, nil }
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req)
	if rep["ok"] != false || rep["reason"] != "snapshot_failed" || !strings.Contains(rep["error"].(string), "NESTED_SUBVOLUME") || len(r.launch) != 0 || len(fb.calls) != 0 {
		t.Fatalf("start: %v, launches %d, btrfs %v", rep, len(r.launch), fb.calls)
	}
	if slices.ContainsFunc(r.recs(), func(m map[string]any) bool { return m["name"] == "workspace.snapshot" }) {
		t.Fatalf("an INTENT was sent: %v", r.recs())
	}
	taint := func(m map[string]any) bool {
		return m["type"] == "TAINT" && m["subject"] == "workspace:claude#1" && m["source"] == "nested_subvolume"
	}
	if !slices.ContainsFunc(r.recs(), taint) {
		t.Fatalf("task start: the workspace was not tainted: %v", r.recs())
	}
	r.reset()
	if rep := r.undo(undo); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "NESTED_SUBVOLUME") ||
		!slices.ContainsFunc(r.recs(), taint) || len(fb.calls) != 0 {
		t.Fatalf("undo: %v, records %v, btrfs %v", rep, r.recs(), fb.calls)
	}
	if _, on, _ := attach.Blocked(r.db, "claude"); on {
		t.Fatal("the refused undo left its task block")
	}
}

// #224 R199: a rootd that stops between a snapshot and its row leaves a subvolume that no row names, which prune never
// deletes. rootd's start deletes it, and keeps each snapshot a row names and an entry not named like a snapshot.
func TestSweepSnapshots(t *testing.T) {
	r, fb, d := snapRig(t)
	if _, err := accounts.Add(r.db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	r.adminTask(t)
	kept := r.snaps("task-start")
	orphan := ids.New(ids.Snap)
	for _, n := range []string{orphan, "notes"} {
		if err := os.Mkdir(filepath.Join(d.snaps, n), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	fb.calls = nil
	r.t.sweepSnapshots()
	left, _ := os.ReadDir(d.snaps)
	var names []string
	for _, e := range left {
		names = append(names, e.Name())
	}
	if want := append([]string{"notes"}, kept...); len(kept) != 1 || !slices.Equal(names, want) || !slices.Equal(fb.calls, []string{"delete " + orphan}) {
		t.Fatalf("after the sweep: %q, btrfs calls %q; want %q left and only the orphan deleted", names, fb.calls, want)
	}
}

// #222 R230: prune keeps the KeepTaskStart task-start snapshots taken last. Ids and created_at come from the wall
// clock, so after it steps back a new snapshot has the lowest id, and an id order deleted it as its launch returned.
func TestPruneAfterClockStep(t *testing.T) {
	r, _, d := snapRig(t)
	var ahead []string
	for i := range KeepTaskStart {
		id := fmt.Sprintf("snap_7ZZZZZZZZZ%016d", i) // taken before the clock stepped back: above any id ids.New makes now
		if err := os.MkdirAll(filepath.Join(d.snaps, id), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := r.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,?,?,?,?)`,
			id, "workspace:claude#1", "claude", ids.New(ids.Task), "task-start", r.t.now()+3_600_000); err != nil {
			t.Fatal(err)
		}
		ahead = append(ahead, id)
	}
	task := r.adminTask(t)
	var snap string
	r.db.QueryRow(`SELECT id FROM workspace_snapshots WHERE task=? AND kind='task-start'`, task).Scan(&snap)
	if got, want := r.snaps("task-start"), append([]string{snap}, ahead[1:]...); snap == "" || !slices.Equal(got, want) {
		t.Fatalf("task-start rows %v, want the new task's and the 4 taken before it: %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(d.snaps, ahead[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the oldest snapshot's subvolume: %v", err)
	}
	if _, err := os.Stat(filepath.Join(d.snaps, snap)); err != nil {
		t.Fatalf("the new task's snapshot: %v", err)
	}
}

// failDelete is fakeBtrfs whose deletes fail while err is set.
type failDelete struct {
	*fakeBtrfs
	err error
}

func (f *failDelete) Delete(p string) error {
	if f.err != nil {
		return f.err
	}
	return f.fakeBtrfs.Delete(p)
}

// #222 R179: a snapshot's row goes only after its subvolume. A failed snapshot whose subvolume can't be deleted keeps
// its row, so a later prune deletes both, but the row names no task, so undo never restores it (#184). A pruned row
// whose own DELETE fails is logged as such, not as deleted, and goes at the next prune.
func TestSnapshotRowAfterSubvolume(t *testing.T) {
	r, fb, d := snapRig(t)
	fd := &failDelete{fakeBtrfs: fb, err: errors.New("device or resource busy")}
	r.t.cfg.Btrfs = fd
	// the start's executed RESULT fails while refuse is set. r.t.audit is set once: the drain its stop starts reads it,
	// and nothing waits for that drain (#518)
	audit := r.t.audit
	var refuse atomic.Bool
	refuse.Store(true)
	r.t.audit = func(m map[string]any) error {
		if refuse.Load() && m["type"] == "RESULT" && m["status"] == "executed" {
			return errors.New("auditd down")
		}
		return audit(m)
	}
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	task := ids.New(ids.Task)
	if rep := r.t.start(task, "claude", "admin:"+req); rep["reason"] != "snapshot_failed" {
		t.Fatalf("start: %v", rep)
	}
	failed := r.snaps("task-start")
	if len(failed) != 1 {
		t.Fatalf("a failed snapshot whose subvolume delete failed: rows %v", failed)
	}
	if _, err := os.Stat(filepath.Join(d.snaps, failed[0])); err != nil {
		t.Fatal(err)
	}
	refuse.Store(false)
	fd.err = nil
	if rep := r.undo(task); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "no start snapshot") {
		t.Fatalf("undo of the task whose snapshot failed: %v", rep)
	}
	for range KeepTaskStart {
		r.adminTask(t)
	}
	if got := r.snaps("task-start"); len(got) != KeepTaskStart || slices.Contains(got, failed[0]) {
		t.Fatalf("after %d more tasks: rows %v", KeepTaskStart, got)
	}
	if _, err := os.Stat(filepath.Join(d.snaps, failed[0])); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("prune left the failed snapshot's subvolume: %v", err)
	}

	w := log.Writer()
	t.Cleanup(func() { log.SetOutput(w) })
	var logs bytes.Buffer
	log.SetOutput(&logs)
	if _, err := r.db.Exec(`CREATE TRIGGER keep BEFORE DELETE ON workspace_snapshots BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`); err != nil {
		t.Fatal(err)
	}
	var oldest string
	r.db.QueryRow(`SELECT id FROM workspace_snapshots WHERE kind='task-start' ORDER BY rowid LIMIT 1`).Scan(&oldest)
	r.adminTask(t)
	if _, err := os.Stat(filepath.Join(d.snaps, oldest)); !errors.Is(err, os.ErrNotExist) || !slices.Contains(r.snaps("task-start"), oldest) {
		t.Fatalf("prune with a failing row DELETE: subvolume %v, rows %v", err, r.snaps("task-start"))
	}
	if s := logs.String(); strings.Contains(s, oldest+" deleted") || !strings.Contains(s, "disk I/O error") {
		t.Fatalf("prune's log for a row its DELETE kept:\n%s", s)
	}
	r.db.Exec(`DROP TRIGGER keep`)
	r.adminTask(t)
	if got := r.snaps("task-start"); len(got) != KeepTaskStart || slices.Contains(got, oldest) {
		t.Fatalf("the next prune: rows %v", got)
	}
}

// #222 R179: btrfsCmd.Delete returns once btrfs has committed the delete (--commit-after), so a power cut after the
// caller deletes the row can't bring the subvolume back with no row. A missing path is os.ErrNotExist, as prune
// expects, and runs no btrfs, which fails on one.
func TestBtrfsDeleteCommits(t *testing.T) {
	bin := t.TempDir()
	out := filepath.Join(bin, "argv")
	if err := os.WriteFile(filepath.Join(bin, "btrfs"), []byte("#!/bin/sh\necho \"$*\" >>'"+out+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	p := filepath.Join(t.TempDir(), "snap")
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := (btrfsCmd{}).Delete(p); err != nil {
		t.Fatal(err)
	}
	if err := (btrfsCmd{}).Delete(p + "-gone"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing path: %v, want os.ErrNotExist", err)
	}
	if b, _ := os.ReadFile(out); string(b) != "subvolume delete --commit-after "+p+"\n" {
		t.Fatalf("btrfs ran %q", b)
	}
}
