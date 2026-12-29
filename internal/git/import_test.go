package git

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// #117: an import takes the branches of the other box's repo, all of them tainted, and what nobody had reviewed there. It takes no
// setting and no hook, and starts over when it is asked again. An undo leaves nothing of the repo.
func TestImportRepo(t *testing.T) {
	old := newHTTPBox(t) // its repos are claude/app and other/secret
	testRepo(t, old.s.Root, "claude", "empty")
	app := Repo(old.s.Root, "claude", "app")
	w := work(t, "a", "1\n")
	first := gitIn(t, w, "rev-parse", "HEAD")
	gitIn(t, w, "push", "-q", app, "HEAD:refs/heads/main", "HEAD:refs/heads/agent/claude/clean", "HEAD:refs/notes/x")
	second := commit(t, w, "b", "2\n")
	third := commit(t, w, "c", "3\n")
	gitIn(t, w, "tag", "v1")
	gitIn(t, w, "push", "-q", app, "HEAD:refs/heads/agent/claude/read", "v1")
	taint(t, old.s, "claude/app", []string{"refs/heads/agent/claude/read", "refs/heads/agent/claude/gone"}, []string{second, third})
	taint(t, old.s, "claude/apple", []string{"refs/heads/main"}, []string{first})
	taint(t, old.s, "other/secret", []string{"refs/heads/main"}, []string{first})
	ran := filepath.Join(t.TempDir(), "ran")
	for _, h := range []string{"post-checkout", "reference-transaction", "pre-receive", "post-update", "pre-auto-gc"} {
		if err := os.WriteFile(filepath.Join(app, "hooks", h), []byte("#!/bin/sh\necho "+h+" >> "+ran+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range [][2]string{{"core.fsmonitor", "touch " + ran}, {"uploadpack.packObjectsHook", "touch " + ran}, {"core.hooksPath", filepath.Join(app, "hooks")}, {"x.y", "z"}} {
		gitIn(t, app, "config", c[0], c[1])
	}
	if err := old.s.store.Close(); err != nil {
		t.Fatal(err)
	}

	b := newHTTPBox(t)
	for _, p := range []string{"claude", "other"} { // which this box has none of
		if err := os.RemoveAll(filepath.Join(b.s.Root, p)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.CopyFS(filepath.Join(b.s.Root, ImportName), os.DirFS(old.s.Root)); err != nil {
		t.Fatal(err)
	}
	call := func(agent, project, more string) map[string]any {
		return b.s.Control(fmt.Appendf(nil, `{"call":"repo.import","agent":%q,"project":%q%s}`, agent, project, more))
	}
	rows := func(repo string) (refs, commits []string) {
		t.Helper()
		refs, err := taintedRefs(b.s.store, repo)
		if err != nil {
			t.Fatal(err)
		}
		commits, err = column(b.s.store, `SELECT oid FROM tainted_commits WHERE repo=? ORDER BY oid`, repo)
		if err != nil {
			t.Fatal(err)
		}
		return refs, commits
	}
	repo := Repo(b.s.Root, "claude", "app")
	heads := []string{"refs/heads/agent/claude/clean", "refs/heads/agent/claude/read", "refs/heads/main"}
	unread := []string{second, third}
	slices.Sort(unread)
	imported := func(what string) {
		t.Helper()
		if rep := call("claude", "app", ""); rep["ok"] != true || rep["branches"] != 3 {
			t.Fatalf("%s: %v", what, rep)
		}
		got := gitIn(t, repo, "for-each-ref", "--format=%(refname) %(objectname)")
		if want := heads[0] + " " + first + "\n" + heads[1] + " " + third + "\n" + heads[2] + " " + first; got != want {
			t.Errorf("%s: the repo has\n%s\nwant\n%s", what, got, want)
		}
		refs, commits := rows("claude/app")
		if want := slices.Sorted(slices.Values(append([]string{"refs/heads/agent/claude/gone"}, heads...))); !slices.Equal(refs, want) || !slices.Equal(commits, unread) {
			t.Errorf("%s: tainted are %v and %v", what, refs, commits)
		}
	}
	imported("the first import")
	for _, ref := range append([]string{"refs/heads/agent/claude/gone"}, heads...) {
		if got := b.audit.seen("subject", "ref:claude/app:"+ref); len(got) != 1 || got[0]["type"] != "TAINT" || got[0]["source"] != "import" {
			t.Errorf("auditd got %v for %s", got, ref)
		}
	}
	// a review starts where the other box's reviews ended
	for ref, want := range map[string]string{third: first, first: first} {
		if base, err := b.s.refBase(t.Context(), repo, "claude/app", ref); err != nil || base != want {
			t.Errorf("the base of %s is %q, %v; want %s", ref, base, err, want)
		}
	}
	gitIn(t, repo, "fsck", "--full", "--strict")
	if got := gitIn(t, repo, "config", "--local", "--list"); strings.Contains(got, "x.y") || strings.Contains(got, "hook") || strings.Contains(got, "monitor") {
		t.Errorf("the repo's settings:\n%s", got)
	}
	if es, _ := os.ReadDir(filepath.Join(repo, "hooks")); slices.ContainsFunc(es, func(e os.DirEntry) bool { return !strings.HasSuffix(e.Name(), ".sample") }) {
		t.Errorf("the repo's hooks: %v", es)
	}
	if _, err := os.Stat(ran); err == nil {
		t.Error("a command of the copy ran")
	}
	if _, err := os.Stat(filepath.Join(repo, "FETCH_HEAD")); err == nil {
		t.Error("the repo names the copy")
	}

	// what an earlier call left goes, also of a service that ended while it made the repo
	half := func() string {
		t.Helper()
		d := filepath.Join(filepath.Dir(repo), ".app.new-1")
		if err := os.MkdirAll(filepath.Join(d, "objects"), 0o700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	made := half()
	gitIn(t, repo, "update-ref", "refs/heads/agent/claude/more", first)
	gitIn(t, repo, "update-ref", "refs/heads/main", second)
	taint(t, b.s, "claude/app", []string{"refs/heads/agent/claude/more"}, []string{first})
	imported("the second import")
	if _, err := os.Lstat(made); !os.IsNotExist(err) {
		t.Errorf("a repo that was never whole is still there: %v", err)
	}

	for _, c := range [][2]string{{"claude", "nope"}, {"claude", "../app"}, {"other", "app"}, {".import", "app"}, {"", ""}} {
		if rep := call(c[0], c[1], ""); rep["ok"] != false || rep["error"] != "the import has no such repo" {
			t.Errorf("%v: %v", c, rep)
		}
	}
	if rep := call("claude", "empty", ""); rep["ok"] != true || rep["branches"] != 0 || !Exists(b.s.Root, "claude", "empty") {
		t.Errorf("a repo with no branch: %v", rep)
	}

	// an undo leaves the agent's other repos and rows, and its directory goes with the last one
	taint(t, b.s, "claude/apple", []string{"refs/heads/main"}, []string{first})
	half()
	if rep := call("claude", "app", `,"undo":true`); rep["ok"] != true || rep["branches"] != 0 {
		t.Fatalf("undo: %v", rep)
	}
	refs, commits := rows("claude/app")
	if _, err := os.Lstat(repo); !os.IsNotExist(err) || len(refs)+len(commits) != 0 || !Exists(b.s.Root, "claude", "empty") {
		t.Errorf("after the undo: %v, %v, %v", err, refs, commits)
	}
	if refs, commits := rows("claude/apple"); len(refs) != 1 || len(commits) != 1 {
		t.Errorf("the undo of claude/app took %v and %v of claude/apple", refs, commits)
	}
	for range 2 { // again, when the answer got lost
		if rep := call("claude", "empty", `,"undo":true`); rep["ok"] != true {
			t.Fatalf("undo: %v", rep)
		}
	}
	if _, err := os.Lstat(filepath.Join(b.s.Root, "claude")); !os.IsNotExist(err) {
		t.Errorf("the agent's directory is still there: %v", err)
	}
}

// #117: an import that fails says so, and no branch of it counts as clean: without auditd, with a copy that lacks an object, and when rootd
// has hung up.
func TestImportRepoFails(t *testing.T) {
	b := newHTTPBox(t)
	from := filepath.Join(b.s.Root, ImportName)
	testRepo(t, from, "claude", "lib")
	w := work(t, "a", strings.Repeat("a line\n", 200))
	gitIn(t, w, "push", "-q", Repo(from, "claude", "lib"), "HEAD:refs/heads/main", "HEAD:refs/heads/agent/claude/x")
	const line = `{"call":"repo.import","agent":"claude","project":"lib"}`
	fails := func(what string, rep map[string]any, want string) {
		t.Helper()
		if msg, _ := rep["error"].(string); rep["ok"] != false || !strings.Contains(msg, want) {
			t.Errorf("%s: %v, want %q", what, rep, want)
		}
		if refs, err := taintedRefs(b.s.store, "claude/lib"); err != nil || len(refs) != 0 {
			t.Errorf("%s: the rows %v, %v", what, refs, err)
		}
	}
	b.audit.set(func(map[string]any) map[string]any { return map[string]any{"ok": false, "code": "UNAVAILABLE"} }, 0)
	fails("no auditd", b.s.Control([]byte(line)), "")
	ctx, hangUp := context.WithCancel(t.Context())
	b.audit.set(func(m map[string]any) map[string]any { hangUp(); return ack(m) }, 0)
	var k ctlConn
	fails("rootd hangs up at the first branch", b.s.control(ctx, []byte(line), &k), "context canceled")
	b.audit.set(ack, 0)
	fails("rootd has hung up", b.s.control(endedCtx(t), []byte(line), &k), "")
	if rep := b.s.Control([]byte(`{"call":"repo.import","agent":"claude","project":"lib","undo":true}`)); rep["ok"] != true {
		t.Fatalf("undo: %v", rep)
	}
	if _, err := b.s.importRepo(t.Context(), "claude", "lib", false, goneInTurn(t, &b.s.importMu)); err != errHungUp || Exists(b.s.Root, "claude", "lib") {
		t.Errorf("a call that rootd gave up on before its undo ran: %v", err)
	}
	blob := gitIn(t, w, "rev-parse", "HEAD:a")
	if err := os.Remove(filepath.Join(Repo(from, "claude", "lib"), "objects", blob[:2], blob[2:])); err != nil {
		t.Fatal(err)
	}
	fails("a copy that lacks an object", b.s.Control([]byte(line)), "git fetch")
}
