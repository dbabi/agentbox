package rootd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/secrets"
	"agentbox/internal/wsfs"
)

// takeWayOut runs the command that a way out gives for agent claude in a shell, as a person copies it from the JSON reply
// that agentbox prints, with pattern in place of PATTERN.
func takeWayOut(t *testing.T, msg, pattern string) {
	t.Helper()
	_, cmd, ok := strings.Cut(string(encode(reply{"error": msg})), "also while the agent's tasks are blocked: ")
	cmd, _, ok2 := strings.Cut(cmd, " (if it says")
	if cmd = strings.Replace(cmd, "sudo -u ag-claude ", "", 1); !ok || !ok2 {
		t.Fatalf("no way out in %q", msg)
	}
	sh := exec.Command("bash", "-c", strings.Replace(cmd, "PATTERN", pattern, 1))
	sh.Dir = t.TempDir() // a name that gets out of its quotes deletes nothing of the repo
	if out, err := sh.CombinedOutput(); err != nil || len(out) > 0 {
		t.Errorf("%s: %v %s", cmd, err, out)
	}
}

// The command in the way out deletes the dir that a walk stopped at and nothing else, whatever its name holds; no name
// with a credential shows, nor a path too long to read.
func TestWayOut(t *testing.T) {
	token := "gh" + "p_Xy7Qm2Lk9Pz4Rt8Wv1Bn6Hj3Gf5Dc0Sa2Ee4"
	long := strings.Repeat(strings.Repeat("n", 200)+"/", 6) + "x"
	for _, c := range []struct{ path, deletes string }{
		{"a/big", "a/big"},
		{"a b/-rf *", "a b/-rf *"},
		{"$(echo a>&2)`echo b>&2`/<&>|;#", "$(echo a>&2)`echo b>&2`/<&>|;#"},
		{"it's", "it's"},
		{`"/\x61`, `"/\x61`},
		{"\u00fcber/\u202e", "\u00fcber/\u202e"},
		{"esc\x1b[2J\n/\u202e", "esc\x1b[2J\n/\u202e"},
		{"\xff", "\xff"},
		{"up/" + token + "/big", "up"},
		{long, strings.Join(strings.Split(long, "/")[:4], "/")},
	} {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, c.path), 0o755); err != nil {
			continue // APFS takes only UTF-8 names
		}
		os.WriteFile(filepath.Join(root, "keep"), nil, 0o644)
		got := wayOut(fmt.Errorf("the walk: %w", &wsfs.TreeError{Root: root, Path: c.path, Why: wsfs.TooMany}), "claude", "attach again")
		if !strings.Contains(got, wsfs.TooMany) || !strings.HasSuffix(got, "then attach again") || strings.Contains(got, token) ||
			len(got) > 3*maxShown || strings.ContainsFunc(got, func(r rune) bool { return r < ' ' || r > '~' }) || strings.HasPrefix(got, "something below ") != (c.path != c.deletes) {
			t.Errorf("%q: %s", c.path, got)
		}
		takeWayOut(t, got, "")
		left := []string{"keep"}
		for d := filepath.Dir(c.deletes); d != "."; d = filepath.Dir(d) {
			left = append(left, d)
		}
		var is []string
		filepath.WalkDir(root, func(p string, _ os.DirEntry, _ error) error {
			if rel, _ := filepath.Rel(root, p); rel != "." {
				is = append(is, rel)
			}
			return nil
		})
		if slices.Sort(left); !slices.Equal(is, left) {
			t.Errorf("%q: %s left %q, want %q", c.path, got, is, left)
		}
	}

	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "f1", "g"), 0o755)
	os.WriteFile(filepath.Join(root, "f2"), nil, 0o644)
	os.Link(filepath.Join(root, "f2"), filepath.Join(root, "f1", "f2")) // each name counts (#920)
	os.WriteFile(filepath.Join(root, "g\x1b[2J"), nil, 0o644)
	got := wayOut(&wsfs.TreeError{Root: root, Path: ".", Why: wsfs.TooMany}, "claude", "attach again")
	if _, err := exec.LookPath("gnudu"); err == nil { // Ubuntu has it, as a CI runner
		_, du, _ := strings.Cut(got, "the most KiB: sudo ")
		du, _, _ = strings.Cut(du, "), from a shell")
		out, err := exec.Command("bash", "-c", du).CombinedOutput()
		if want := fmt.Sprintf("1\t%s/f2\n1\t%[1]s/g^[[2J\n3\t%[1]s/f1\n6\t%[1]s\n", root); err != nil || string(out) != want {
			t.Errorf("%s: %v %q, want %q", du, err, out, want)
		}
	}
	takeWayOut(t, got, "f*")
	if left, _ := os.ReadDir(root); len(left) != 1 || left[0].Name() != "g\x1b[2J" {
		t.Errorf("the root's way out left %v", left)
	}

	if got := wayOut(errors.New("open x\x1b: denied"), "claude", "attach again"); got != `open x\x1b: denied` {
		t.Errorf("another error: %s", got)
	}
}

// #914: a tree that no walk takes in refuses each thing that reads the workspace, with the command that deletes what is
// too much, and each works again once that ran.
func TestTreeStops(t *testing.T) {
	u := newUndoRig(t)
	root, data := t.TempDir(), filepath.Dir(filepath.Dir(u.ws))
	os.Symlink(data, filepath.Join(root, "data"))
	creds := filepath.Join(data, "agents", "claude", "session-home", ".claude", ".credentials.json") // a token to scan for
	os.MkdirAll(filepath.Dir(creds), 0o755)
	os.WriteFile(creds, []byte(`{"claudeAiOauth":{"accessToken":"gate-oauth-at-stops-HHHHHHHHHHHHHHHHHHHHHH"}}`), 0o600)
	u.s.cfg.AttachRoot, u.s.depcheck = root, depcheckHere(t)
	tk := u.s.tasks
	tk.cfg.SecretScan = func(a Account, key []byte, _ []string) ([]secrets.Hit, int, error) { // as runSecretScan takes the unit's report
		r, err := secrets.Scan(a.Workspace, secrets.Input{Key: key})
		if r.Stopped != nil {
			err = r.Stopped.Err(a.Workspace)
		}
		return r.Hits, r.Canaries, err
	}
	fill := func() { os.MkdirAll(filepath.Join(u.ws, "a", strings.Repeat("d/", 256)), 0o755) }
	task := u.run(t, nil)
	acct, _ := tk.cfg.Accounts.Lookup("claude")
	var row snapRow
	row.task, row.kind = task, "task-start"
	u.s.db.QueryRow(`SELECT id FROM workspace_snapshots WHERE task=?`, task).Scan(&row.id)
	var receipt time.Time
	bind := func() reply { // an agent's restore
		_, rep := restoreExec{}.Bind(u.s, &bindCtx{row: taskRow{task: task, agent: "claude", uid: int(acct.UID)}, res: resolved{snap: row}, receipt: receipt}, map[string]any{"id": row.id})
		if rep == nil {
			return reply{"ok": true}
		}
		return reply{"ok": false, "error": fmt.Sprint(rep["denial"].(ops.Denial).Code, ": ", rep["detail"])}
	}
	for _, c := range []struct {
		name string
		ask  func() reply
	}{
		{"a task's start", func() reply {
			if rep := tk.secretGate(acct, 0); rep != nil {
				return rep
			}
			return reply{"ok": true}
		}},
		{"attach status --changes", func() reply { return u.s.admin(request{Op: "attach.changes", Name: "claude"}, peer{}) }},
		{"attach rescan", func() reply {
			attach.Begin(u.s.db, "claude", "ses_old", time.Now())
			return u.s.admin(request{Op: "attach.rescan", Name: "claude", AckRestart: true}, peer{})
		}},
		{"task undo", func() reply { return u.undo(task) }},
		{"an agent's restore", bind},
	} {
		fill()
		rep := c.ask()
		msg := fmt.Sprint(rep["error"])
		if rep["ok"] != false || !strings.Contains(msg, `"a/d/d/`) || !strings.Contains(msg, wsfs.TooDeep) || u.s.undoing("claude") != "" {
			t.Errorf("%s with a tree too deep: %v", c.name, rep)
			continue
		}
		takeWayOut(t, msg, "")
		if rep := c.ask(); rep["ok"] != true {
			t.Errorf("%s after the way out: %v", c.name, rep)
		}
	}

	// a snapshot of such a tree has no way out: nothing can be deleted from it
	fill()
	late := u.run(t, nil)
	os.RemoveAll(filepath.Join(u.ws, "a"))
	if rep := u.undo(late); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), `this snapshot can't be restored: "a/d/d/`) || strings.Contains(fmt.Sprint(rep), "sudo") {
		t.Errorf("an undo to a tree too deep: %v", rep)
	}

	// one restore's diff of a workspace at a time: a task can ask for many at once
	shortWaits(t, 20*time.Millisecond)
	unlock := tk.diffs.lockWithin(undoWS, time.Minute)
	if rep := u.undo(task); rep["ok"] != false || rep["error"] != "undo: "+errBusy.Error() {
		t.Errorf("a task undo during another's diff: %v", rep)
	}
	if rep := bind(); rep["error"] != "BUSY: "+errBusy.Error() {
		t.Errorf("an agent's restore during it: %v", rep)
	}
	restoreWait, receipt = time.Minute, time.Now().Add(-bindDeadline)
	if rep := bind(); rep["error"] != "BUSY: "+errBusy.Error() || time.Since(receipt) > bindDeadline+restoreWait/2 {
		t.Errorf("one that nobody waits for any more, during it: %v after %v", rep, time.Since(receipt)-bindDeadline)
	}
	unlock()
	receipt = time.Now()
	if rep := bind(); rep["ok"] != true || !ids.Is(ids.Snap, row.id) {
		t.Errorf("an agent's restore after it: %v", rep)
	}
}
