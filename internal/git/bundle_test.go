package git

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/canary"
	"agentbox/internal/ids"
)

// sent has git make a bundle of refs in the clone w, where rootd puts the one of a row, and gives the row's id.
func sent(t *testing.T, s *Server, w string, refs ...string) (id string) {
	t.Helper()
	id = ids.New(ids.Pending)
	dir, _ := s.incoming(id)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	gitIn(t, w, append([]string{"bundle", "create", "-q", filepath.Join(dir, BundleName)}, refs...)...)
	return id
}

// looked is what the box says of row id's bundle, for claude's repo project.
func looked(s *Server, id, project string) map[string]any {
	return execLine(s, map[string]any{"call": "bundle.check", "agent": "claude", "project": project, "id": id})
}

// takes is how the signed row id ends, for the commit oid and main at the commit main.
func takes(s *Server, id, project, oid, main string) map[string]any {
	return execLine(s, takeCall(id, project, oid, main))
}

func takeCall(id, project, oid, main string) map[string]any {
	return map[string]any{"call": "exec", "id": id, "name": "repo.import", "agent": "claude", "bound": Bound{Project: project, OID: oid, DstOID: main}}
}

// holds is every ref and every object of repo.
func holds(t *testing.T, repo string) string {
	t.Helper()
	return gitIn(t, repo, "for-each-ref") + "\n" + gitIn(t, repo, "cat-file", "--batch-all-objects", "--batch-check")
}

func unread(t *testing.T, s *Server, repo string) []string {
	t.Helper()
	l, err := column(s.store, `SELECT oid FROM tainted_commits WHERE repo=? ORDER BY oid`, repo)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// #974: what the box says of the branch that a person sends, before anybody signs. It makes no repo for the agent and changes none.
func TestBundleCheck(t *testing.T) {
	b := newHTTPBox(t)
	app := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	c1 := gitIn(t, w, "rev-parse", "HEAD")
	commit(t, w, "b.txt", "b\n")
	c3 := commit(t, w, "c.txt", "c\n")
	gitIn(t, w, "branch", "feature/x.y", c1)
	gitIn(t, w, "push", "-q", app, c3+":refs/heads/agent") // what only another branch has isn't on main
	for _, c := range []struct {
		label, project, main, branch, oid string
		commits, files                    int
	}{
		{"a project that is new here", "website", "", "main", c3, 3, 3},
		{"a repo with no main", "app", "", "main", c3, 3, 3},
		{"a branch of another name", "app", "", "feature/x.y", c1, 1, 1},
		{"main is two commits behind", "app", c1, "main", c3, 2, 3},
		{"main is there already", "app", c3, "main", c3, 0, 0},
		{"main is further on", "app", c3, "feature/x.y", c1, 0, 0},
	} {
		if c.main != "" {
			gitIn(t, w, "push", "-q", app, c.main+":refs/heads/main")
		}
		before := holds(t, app)
		id := sent(t, b.s, w, c.branch)
		want := map[string]any{"ok": true, "branch": "refs/heads/" + c.branch, "oid": c.oid, "main": c.main}
		if c.commits > 0 {
			want["commits"], want["files"] = c.commits, c.files
		}
		if c.main != "" {
			want["has"] = c.commits == 0
		}
		if got := looked(b.s, id, c.project); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s: %v, want %v", c.label, got, want)
		}
		if after := holds(t, app); after != before || Exists(b.s.Root, "claude", "website") {
			t.Errorf("%s: the check changed the agent's repo from\n%s\nto\n%s", c.label, before, after)
		}
		dir, repo := b.s.incoming(id)
		if tip, err := Tip(repo, "refs/heads/main"); err != nil || tip != c.oid {
			t.Errorf("%s: the branch is kept at %q, %v", c.label, tip, err)
		}
		if l, err := os.ReadDir(dir); err != nil || len(l) != 1 {
			t.Errorf("%s: beside the repo there is %v, %v", c.label, l, err)
		}
	}
	for label, m := range map[string]map[string]any{
		"another id":  {"agent": "claude", "project": "app", "id": ids.New(ids.Task)},
		"no id":       {"agent": "claude", "project": "app", "id": ".."},
		"no agent":    {"agent": "../x", "project": "app", "id": ids.New(ids.Pending)},
		"no project":  {"agent": "claude", "project": "..", "id": ids.New(ids.Pending)},
		"no such row": {"agent": "claude", "project": "app", "id": ids.New(ids.Pending)},
	} {
		m["call"] = "bundle.check"
		if r := execLine(b.s, m); r["ok"] != false || (r["error"] == "bad bundle.check") != (label != "no such row") {
			t.Errorf("%s: %v", label, r)
		}
	}
}

// The box takes no bundle that it can't put on main as it is, and says which one it needs. A repo of the agent stays as it was, and the
// good bundle goes through after each.
func TestBundleRefused(t *testing.T) {
	b := newHTTPBox(t)
	app := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	c1 := gitIn(t, w, "rev-parse", "HEAD")
	c2 := commit(t, w, "b.txt", "b\n")
	gitIn(t, w, "push", "-q", app, "main", "main:refs/heads/agent/claude/x")
	c3 := commit(t, w, "c.txt", "c\n")
	gitIn(t, w, "tag", "v1")
	gitIn(t, w, "branch", "behind", c1)
	gitIn(t, w, "branch", "fix#2")
	from := func(refs ...string) func(*testing.T) string {
		return func(t *testing.T) string { return sent(t, b.s, w, refs...) }
	}
	aside := func(how, branch string, start ...string) func(*testing.T) string { // of one more commit
		return func(t *testing.T) string {
			gitIn(t, w, append([]string{"checkout", "-q", how, branch}, start...)...)
			commit(t, w, "d.txt", "d\n")
			gitIn(t, w, "checkout", "-q", "main")
			return sent(t, b.s, w, branch)
		}
	}
	file := func(change func(b []byte) []byte) func(*testing.T) string { // the good one, but for change
		return func(t *testing.T) string {
			id := sent(t, b.s, w, "main")
			dir, _ := b.s.incoming(id)
			f := filepath.Join(dir, BundleName)
			text, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(f, change(text), 0o600); err != nil {
				t.Fatal(err)
			}
			return id
		}
	}
	leaked := func(key string) func(*testing.T) string { // in base64 in an older commit, which the next one mends
		return func(t *testing.T) string {
			d := filepath.Join(t.TempDir(), "w")
			gitIn(t, w, "clone", "-q", w, d)
			commit(t, d, "a.txt", "key: "+base64.StdEncoding.EncodeToString([]byte("login "+key))+"\n")
			commit(t, d, "a.txt", "a\n")
			return sent(t, b.s, d, "main")
		}
	}
	others := canary.Mint()
	b.s.tasks["tsk_other"] = &task{id: "tsk_other", agent: "other", canary: others}

	for _, c := range []struct {
		label, word, text string
		send              func(*testing.T) string
	}{
		{"it lacks the commits before", "needs_commits", "Send the whole branch", from("main", "^"+c2)},
		{"a shallow clone's", "needs_commits", "git fetch --unshallow", func(t *testing.T) string {
			d := filepath.Join(t.TempDir(), "w")
			gitIn(t, w, "clone", "-q", "--depth", "1", "file://"+w, d)
			return sent(t, b.s, d, "main")
		}},
		{"two branches", "one_branch", "refs/heads/behind", from("main", "behind")},
		{"a branch and HEAD", "one_branch", c3 + " HEAD", from("HEAD", "main")},
		{"HEAD only", "one_branch", "git bundle create - refs/heads/main", from("HEAD")},
		{"a tag", "one_branch", "refs/tags/v1", from("v1")},
		{"a branch with an odd name", "one_branch", "(git branch NEW OLD gives a branch a second name). This one has: " + c3 + " refs/heads/fix#2", from("fix#2")},
		{"all the branches of a large project", "one_branch", "refs/heads/behind", func(t *testing.T) string {
			for i := range 40 {
				gitIn(t, w, "branch", "-f", fmt.Sprint("n", i), c1)
			}
			return sent(t, b.s, w, "--branches")
		}},
		{"beside main", "not_ahead", "main of claude/app is at " + c2, aside("-b", "beside", c1)},
		{"another project's", "not_ahead", "main of claude/app is at " + c2, aside("--orphan", "another")},
		{"one byte is wrong", "bad_bundle", "git doesn't take the bundle: ", file(func(b []byte) []byte { b[len(b)-40] ^= 1; return b })},
		{"its end is missing", "bad_bundle", "git doesn't take the bundle: ", file(func(b []byte) []byte { return b[:len(b)-40] })},
		{"no bundle", "bad_bundle", "is no git bundle", file(func([]byte) []byte { return []byte("fatal: not a git repository\n") })},
		{"nothing", "bad_bundle", "is no git bundle", file(func([]byte) []byte { return nil })},
		{"a file named .git", "bad_bundle", "hasDotgit", func(t *testing.T) string {
			tree := putObject(t, w, "tree", treeEntry("100644", ".git", putObject(t, w, "blob", "x")))
			gitIn(t, w, "branch", "-f", "dotgit", gitIn(t, w, "commit-tree", "-p", c3, "-m", "x", tree))
			return sent(t, b.s, w, "dotgit")
		}},
		{"ids of SHA-256", "bad_bundle", "SHA-256", func(t *testing.T) string {
			d := t.TempDir()
			gitIn(t, d, "init", "-q", "-b", "main", "--object-format=sha256")
			commit(t, d, "a.txt", "a\n")
			return sent(t, b.s, d, "main")
		}},
		{"the canary of a task of the agent", "canary", "the canary of a task that runs now", leaked(b.c)},
		{"the canary of another agent's task", "canary", "the canary of a task that runs now", leaked(others)},
		{"main is tainted", "main_tainted", "agentbox taint review ref:claude/app:refs/heads/main", func(t *testing.T) string {
			taint(t, b.s, "claude/app", []string{"refs/heads/main"}, nil)
			return sent(t, b.s, w, "main")
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			before := holds(t, app)
			got := looked(b.s, c.send(t), "app")
			text, _ := got["detail"].(string)
			if got["ok"] != false || got["refused"] != c.word || !strings.Contains(text, c.text) {
				t.Errorf("%v, want %s with %q", got, c.word, c.text)
			}
			if strings.Contains(text, b.c) || strings.Contains(text, "tsk_") || strings.Contains(text, b.s.Root) || len(text) > 800 {
				t.Errorf("the answer says too much: %s", text)
			}
			if after := holds(t, app); after != before {
				t.Errorf("the check changed the agent's repo from\n%s\nto\n%s", before, after)
			}
			if err := dropTainted(b.s.store, "claude/app", "refs/heads/main", nil); err != nil {
				t.Fatal(err)
			}
			if got := looked(b.s, sent(t, b.s, w, "main"), "app"); got["ok"] != true || got["oid"] != c3 || got["main"] != c2 || got["commits"] != 1 {
				t.Errorf("the good bundle after it: %v", got)
			}
		})
	}
}

// The signed branch becomes main, in a repo that the box makes for it, with all that it reaches and nothing else. That is no taint: a task
// clones it and stays clean. Commits that a tainted task pushed count as reviewed once main reaches them.
func TestBundleTaken(t *testing.T) {
	b := newHTTPBox(t)
	const site, ns = "claude/website", "refs/heads/agent/claude/"
	repo := Repo(b.s.Root, "claude", "website")
	w := work(t, "a.txt", "a\n")
	commit(t, w, "b.txt", "b\n")
	c3 := commit(t, w, "c.txt", "c\n")
	id := sent(t, b.s, w, "main")
	if r := looked(b.s, id, "website"); r["oid"] != c3 {
		t.Fatalf("the check: %v", r)
	}
	_, from := b.s.incoming(id)
	putObject(t, from, "blob", "nobody sees this one\n")
	if r := takes(b.s, id, "website", c3, ""); fmt.Sprint(r) != fmt.Sprint(map[string]any{"ok": true, "outputs": map[string]any{"oid": c3}}) {
		t.Fatalf("the import: %v", r)
	}
	if got, want := holds(t, repo), holds(t, w); got != want {
		t.Errorf("the repo has\n%s\nwant\n%s", got, want)
	}
	if l, err := filepath.Glob(filepath.Join(repo, "objects", "*", "*.pack")); err != nil || len(l) != 1 {
		t.Errorf("its packs: %v, %v", l, err)
	}
	clone := filepath.Join(t.TempDir(), "website")
	gitIn(t, b.s.Root, "clone", "-q", b.url+"/website", clone)
	if got := gitIn(t, clone, "rev-parse", "HEAD", "origin/main"); got != c3+"\n"+c3 {
		t.Errorf("a task's clone is at %s, want %s", got, c3)
	}
	for _, kind := range []string{"TAINT", "READ_INTENT"} {
		if l := b.audit.seen("type", kind); len(l) > 0 {
			t.Errorf("auditd has %v", l)
		}
	}

	// a tainted task goes on in its clone, and a person takes its work into theirs
	b.taintedPush = true
	commit(t, clone, "d.txt", "d\n")
	c5 := commit(t, clone, "e.txt", "e\n")
	gitIn(t, clone, "push", "-q", "origin", "HEAD:"+ns+"x")
	aside := commit(t, clone, "aside.txt", "x\n")
	gitIn(t, clone, "push", "-q", "origin", "HEAD:"+ns+"aside")
	b.taintedPush = false
	if n := len(unread(t, b.s, site)); n != 3 {
		t.Fatalf("a tainted push of three commits left %d rows", n)
	}
	gitIn(t, w, "fetch", "-q", clone, c5)
	gitIn(t, w, "merge", "-q", "--ff-only", c5)
	c6 := commit(t, w, "f.txt", "f\n")
	reach := func(oid string) any {
		return execLine(b.s, map[string]any{"call": "repo.check", "agent": "claude", "project": "website", "oid": oid, "reach": true})["reachesTainted"]
	}
	id = sent(t, b.s, w, "main")
	if r := looked(b.s, id, "website"); r["main"] != c3 || r["commits"] != 3 {
		t.Fatalf("the second check: %v", r)
	}
	if reach(c5) != true {
		t.Error("the tainted commits count as reviewed before the import")
	}
	if r := takes(b.s, id, "website", c6, c3); r["ok"] != true {
		t.Fatalf("the second import: %v", r)
	}
	if tip, _ := Tip(repo, "refs/heads/main"); tip != c6 || reach(c5) != false || reach(aside) != true {
		t.Errorf("main at %s, want %s; %s unread %v, %s unread %v", tip, c6, c5, reach(c5), aside, reach(aside))
	}
	if got := fmt.Sprint(unread(t, b.s, site)); got != "["+aside+"]" {
		t.Errorf("unread commits: %s, want %s", got, aside)
	}
	if refs, err := taintedRefs(b.s.store, site); fmt.Sprint(refs) != "["+ns+"aside "+ns+"x]" {
		t.Errorf("tainted refs: %v, %v", refs, err)
	}
}

// A signature is for one commit on main as it was then. Whatever else is there when the row runs, main stays.
func TestBundleNotTaken(t *testing.T) {
	b := newHTTPBox(t)
	app := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	c1 := gitIn(t, w, "rev-parse", "HEAD")
	c2 := commit(t, w, "b.txt", "b\n")
	c3 := commit(t, w, "c.txt", "c\n")
	gitIn(t, w, "push", "-q", app, c1+":refs/heads/main", c2+":refs/heads/agent/claude/x")
	for _, c := range []struct {
		label, oid, main string
		since            func(id string)
		want             string
	}{
		{"main has moved", c3, c1, func(string) { gitIn(t, app, "update-ref", "refs/heads/main", c2) }, "stale: ref_moved"},
		{"main has come", c3, "", func(string) {}, "stale: ref_moved"},
		{"main is tainted", c3, c1, func(string) { taint(t, b.s, "claude/app", []string{"refs/heads/main"}, nil) }, "failed: main has been tainted since the check. Clear it, then import again"},
		{"another commit", c2, c1, func(string) {}, "failed: the branch that was checked isn't there"},
		{"nothing there", c3, c1, func(id string) {
			dir, _ := b.s.incoming(id)
			if err := os.Rename(dir, dir+".gone"); err != nil {
				t.Fatal(err)
			}
		}, "failed: the branch that was checked isn't there"},
		{"as it was signed", c3, c1, func(string) {}, ""},
	} {
		id := sent(t, b.s, w, "main")
		if r := looked(b.s, id, "app"); r["ok"] != true {
			t.Fatalf("%s: the check: %v", c.label, r)
		}
		c.since(id)
		before := holds(t, app)
		r := takes(b.s, id, "app", c.oid, c.main)
		got := ""
		if r["stale"] != nil {
			got = fmt.Sprint("stale: ", r["stale"])
		} else if r["ok"] != true {
			got = fmt.Sprint("failed: ", r["detail"])
		}
		if after := holds(t, app); !strings.HasPrefix(got, c.want) || c.want == "" && got != "" || (after == before) != (c.want != "") {
			t.Errorf("%s: %q, want %q; the repo changed: %v", c.label, got, c.want, after != before)
		}
		if r := takes(b.s, id, "app", c3, c1); r["ok"] != false || r["error"] != errOpSeen.Error() {
			t.Errorf("%s: a second run of the same row: %v", c.label, r)
		}
		if c.want != "" {
			gitIn(t, app, "update-ref", "refs/heads/main", c1)
			if err := dropTainted(b.s.store, "claude/app", "refs/heads/main", nil); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// An import waits for a merge of the repo, and for a person who clears the taint of one of its branches, as a merge does.
func TestBundleWaits(t *testing.T) {
	h := newHoldBox(t)
	taking := func(oid, main string) <-chan map[string]any {
		t.Helper()
		id := sent(t, h.s, h.w, "main")
		if r := looked(h.s, id, "app"); r["ok"] != true {
			t.Fatalf("the check: %v", r)
		}
		done := make(chan map[string]any, 1)
		go func() { done <- takes(h.s, id, "app", oid, main) }()
		return done
	}
	c, held := h.hold(t, h.x)
	if r := within(t, held, "the hold"); !r.OK {
		t.Fatalf("the hold: %+v", r)
	}
	done := taking(h.x, "")
	notYet(t, done, "an import beside a clear")
	c.Close()
	if r := within(t, done, "the import after the clear"); r["ok"] != true {
		t.Errorf("the import after the clear: %v", r)
	}
	next := commit(t, h.w, "b.txt", "b\n")
	l := h.s.locks(h.repo)
	l.merge.Lock()
	done = taking(next, h.x)
	notYet(t, done, "an import beside a merge")
	l.merge.Unlock()
	if r := within(t, done, "the import after the merge"); r["ok"] != true {
		t.Errorf("the import after the merge: %v", r)
	}
}

// Many projects have objects from an old git or a tool that a push is refused for. Three kinds of them come in with a bundle. A task then
// goes on with that history, and a review reads it.
func TestBundleOldHistory(t *testing.T) {
	b := newHTTPBox(t)
	w := t.TempDir()
	gitIn(t, w, "init", "-q", "-b", "main")
	a := putObject(t, w, "blob", "a\n")
	sub := putObject(t, w, "tree", treeEntry("100644", "a.txt", a)+treeEntry("100644", "b.txt", a))
	tree := putObject(t, w, "tree", treeEntry("040000", "dir", sub)) // git itself writes 40000
	one := putObject(t, w, "commit", "tree "+tree+"\nauthor A <a@b.c> 1000000000 +51800\ncommitter A <a@b.c> 1000000000 +0000\n\none\n")
	two := putObject(t, w, "commit", "tree "+tree+"\nparent "+one+"\nauthor A <a@b.c>1000000001 +0000\ncommitter A <a@b.c> 1000000001 +0000\n\ntwo\n")
	gitIn(t, w, "update-ref", "refs/heads/main", two)
	const x = "refs/heads/agent/claude/x"
	if out, err := gitTry(w, nil, "push", b.url+"/app", "main:"+x); err == nil || !strings.Contains(out, "fsck error in packed object") {
		t.Errorf("a push of it: %v\n%s", err, out)
	}
	id := sent(t, b.s, w, "main")
	if r := looked(b.s, id, "app"); r["oid"] != two || r["commits"] != 2 || r["files"] != 2 {
		t.Fatalf("the check: %v", r)
	}
	if r := takes(b.s, id, "app", two, ""); r["ok"] != true {
		t.Fatalf("the import: %v", r)
	}
	clone := filepath.Join(t.TempDir(), "app")
	gitIn(t, b.s.Root, "clone", "-q", b.url+"/app", clone)
	b.taintedPush = true
	next := commit(t, clone, "dir/a.txt", "changed\n")
	gitIn(t, clone, "push", "-q", "origin", "HEAD:"+x)
	call := refDial(t, b.s)
	if r := call(map[string]any{"call": "ref.open", "agent": "claude", "project": "app", "ref": x}); !r.OK || r.OID != next || r.Base != two {
		t.Errorf("the review of the task's branch: %+v", r)
	}
	for from, status := range map[string]string{two: "changed", "": "added"} { // the second is a review of all that came
		r := call(map[string]any{"call": "ref.files", "agent": "claude", "project": "app", "from": from, "to": next})
		if !r.OK || len(r.Files) == 0 || r.Files[0].Path != "dir/a.txt" || r.Files[0].Status != status || (len(r.Files) == 1) != (from == two) {
			t.Errorf("its files since %q: %+v", from, r)
		}
	}
}

// The commits are on disk before main names them, and so is main before rootd hears of it. If the disk fails before that move, main stays.
// If it fails after, nobody knows whether main outlives a power cut: a reconcile finds the import, and brings it to its end.
func TestBundleSynced(t *testing.T) {
	b := newHTTPBox(t)
	app := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	c1 := gitIn(t, w, "rev-parse", "HEAD")
	c2 := commit(t, w, "b.txt", "b\n")
	gitIn(t, w, "push", "-q", app, c1+":refs/heads/main", c2+":refs/heads/agent/claude/x")
	orig := syncDir
	t.Cleanup(func() { syncDir = orig })
	var at []string // each directory that is synced, with main then
	fails := ""
	syncDir = func(dir string) error {
		rel, err := filepath.Rel(b.s.Root, dir)
		if err != nil {
			return err
		}
		tip, err := Tip(app, "refs/heads/main")
		if at = append(at, rel+" "+tip); rel == fails {
			return errors.New("input/output error")
		}
		return err
	}
	run := func(how string) (r map[string]any, id string) {
		t.Helper()
		taint(t, b.s, "claude/app", []string{"refs/heads/agent/claude/x"}, []string{c2})
		id = sent(t, b.s, w, "main")
		if r := looked(b.s, id, "app"); r["ok"] != true {
			t.Fatalf("%s: the check: %v", how, r)
		}
		at = nil
		return takes(b.s, id, "app", c2, c1), id
	}
	dirs := []string{"claude/app.git/objects/pack", "claude/app.git", "claude", "."}
	for _, d := range dirs {
		fails = d
		if r, _ := run(d); r["failed"] != true || !strings.Contains(fmt.Sprint(r["detail"]), "input/output error") || at[len(at)-1] != d+" "+c1 {
			t.Errorf("%s fails: %v, synced %q", d, r, at)
		}
		if tip, _ := Tip(app, "refs/heads/main"); tip != c1 {
			t.Fatalf("%s fails: main is at %s", d, tip)
		}
	}
	reviewed := func(how, id string) {
		t.Helper()
		if n := len(unread(t, b.s, "claude/app")); n != 1 {
			t.Errorf("%s: %d commits are unread before the reconcile", how, n)
		}
		m := takeCall(id, "app", c2, c1)
		m["call"] = "reconcile"
		if r := execLine(b.s, m); r["ok"] != true || r["found"] != true && r["done"] != true || len(unread(t, b.s, "claude/app")) > 0 {
			t.Errorf("%s: reconcile: %v, unread are %v", how, r, unread(t, b.s, "claude/app"))
		}
		gitIn(t, app, "update-ref", "refs/heads/main", c1)
	}
	fails = "claude/app.git/refs/heads"
	r, id := run(fails)
	want := append([]string{}, dirs...)
	for i := range want {
		want[i] += " " + c1
	}
	if want = append(want, fails+" "+c2); r["unknown"] != true || fmt.Sprint(at) != fmt.Sprint(want) {
		t.Errorf("%s fails: %v, synced\n%q, want\n%q", fails, r, at, want)
	}
	fails = ""
	reviewed("refs/heads fails", id)

	exec := func(q string) {
		if _, err := b.s.store.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER full BEFORE DELETE ON tainted_commits BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	r, id = run("the store fails")
	if r["unknown"] != true || !strings.Contains(fmt.Sprint(r["detail"]), "its commits still count as unreviewed: ") {
		t.Errorf("the store fails: %v", r)
	}
	exec(`DROP TRIGGER full`)
	reviewed("the store fails", id)
}

// A new repo has its name only once its HEAD and its config are on disk, and none if the disk fails.
func TestCreateRepoSynced(t *testing.T) {
	root := t.TempDir()
	orig := syncDir
	t.Cleanup(func() { syncDir = orig })
	fails, synced := "config", ""
	syncDir = func(p string) error {
		name := filepath.Base(p)
		if b, err := os.ReadFile(p); err != nil || len(b) == 0 || Exists(root, "claude", "app") {
			t.Errorf("%s is synced with %q, %v; the repo is there: %v", p, b, err, Exists(root, "claude", "app"))
		}
		if synced += name + " "; name == fails {
			return errors.New("input/output error")
		}
		return orig(p)
	}
	if err := CreateRepo(root, "claude", "app"); err == nil || Exists(root, "claude", "app") {
		t.Errorf("the disk fails: %v, and the repo is there: %v", err, Exists(root, "claude", "app"))
	}
	fails = ""
	if err := CreateRepo(root, "claude", "app"); err != nil || !Exists(root, "claude", "app") || synced != "HEAD config HEAD config " {
		t.Errorf("then: %v, the repo is there: %v, synced %s", err, Exists(root, "claude", "app"), synced)
	}
	if l, err := os.ReadDir(filepath.Join(root, "claude")); err != nil || len(l) != 1 {
		t.Errorf("beside it are %v, %v", l, err)
	}
}

// oneCall is agentbox-git in a process of its own, which a test can kill: TestMain answers one call from stdin, for the repos at root.
func oneCall(root string) int {
	s := &Server{Root: root}
	if err := s.Open(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	if err := os.WriteFile(filepath.Join(root, "pid"), []byte(strconv.Itoa(os.Getpid())), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	line, _ := io.ReadAll(os.Stdin)
	json.NewEncoder(os.Stdout).Encode(s.Control(line))
	s.Close()
	return 0
}

// agentbox-git and its git are killed while main moves. After the restart main has the old commit or the new one, and reconcile says
// which. A row that didn't take place never does, and the next one does, over the lock that the killed git left.
func TestBundleCrash(t *testing.T) {
	for _, c := range []struct {
		state string // git's, of the change to main
		lock  bool   // stays
		moved bool
	}{{"", false, true}, {"prepared", true, false}, {"committed", false, true}} {
		t.Run(c.state, func(t *testing.T) {
			root := t.TempDir()
			start := func() *Server {
				s := &Server{Root: root}
				if err := s.Open(); err != nil {
					t.Fatal(err)
				}
				return s
			}
			s := start()
			testRepo(t, root, "claude", "app")
			app := Repo(root, "claude", "app")
			w := work(t, "a.txt", "a\n")
			c1 := gitIn(t, w, "rev-parse", "HEAD")
			c2 := commit(t, w, "b.txt", "b\n")
			c3 := commit(t, w, "c.txt", "c\n")
			gitIn(t, w, "push", "-q", app, c1+":refs/heads/main", c2+":refs/heads/agent/claude/x")
			taint(t, s, "claude/app", []string{"refs/heads/agent/claude/x"}, []string{c2})
			id := sent(t, s, w, "main")
			if r := looked(s, id, "app"); r["ok"] != true {
				t.Fatalf("the check: %v", r)
			}
			never := ids.New(ids.Pending) // a row that agentbox-git never hears of before the restart
			s.Close()

			hook, mark := filepath.Join(app, "hooks", "reference-transaction"), filepath.Join(root, "mark")
			if err := os.WriteFile(hook, []byte("#!/bin/sh\n[ \"$1\" = '"+c.state+"' ] && grep -q ' refs/heads/main$' || exit 0\necho \"$1\" >>'"+mark+
				"'\nkill -9 $(cat '"+root+"/pid') $PPID\n"), 0o700); err != nil {
				t.Fatal(err)
			}
			exe, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			line, _ := json.Marshal(takeCall(id, "app", c3, c1))
			cmd := exec.Command(exe)
			cmd.Env, cmd.Stdin = append(os.Environ(), "AGENTBOX_TEST_ROOT="+root), strings.NewReader(string(line))
			out, err := cmd.Output()
			if c.state != "" {
				ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
				if at, _ := os.ReadFile(mark); !ws.Signaled() || ws.Signal() != syscall.SIGKILL || string(at) != c.state+"\n" || len(out) > 0 {
					t.Fatalf("agentbox-git ended with %v, at %q, and said %s", err, at, out)
				}
			} else if err != nil || !strings.Contains(string(out), `"ok":true`) {
				t.Fatalf("agentbox-git that nobody kills: %v, %s", err, out)
			}
			if err := os.Remove(hook); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(filepath.Join(app, "refs", "heads", "main.lock")); (err == nil) != c.lock {
				t.Errorf("git's lock on main: %v", err)
			}

			s = start()
			defer s.Close()
			reconcile := func(id, project, oid string) map[string]any {
				m := takeCall(id, project, oid, c1)
				m["call"] = "reconcile"
				return execLine(s, m)
			}
			main, rows := c1, "["+c2+"]"
			if c.moved {
				main, rows = c3, "[]"
			}
			r := reconcile(id, "app", c3)
			if r["ok"] != true || (r["found"] == true || r["done"] == true) != c.moved || c.moved && fmt.Sprint(r["outputs"]) != fmt.Sprint(map[string]any{"oid": c3}) {
				t.Errorf("reconcile: %v", r)
			}
			if tip, err := Tip(app, "refs/heads/main"); err != nil || tip != main || fmt.Sprint(unread(t, s, "claude/app")) != rows {
				t.Errorf("main is at %s, %v, want %s; unread are %v, want %s", tip, err, main, unread(t, s, "claude/app"), rows)
			}
			if c.moved {
				return
			}
			if r := reconcile(never, "app", c3); r["ok"] != true || r["found"] != false {
				t.Errorf("reconcile of a row that never ran: %v", r)
			}
			if r := reconcile(ids.New(ids.Pending), "app", c2); r["ok"] != true || r["found"] != false {
				t.Errorf("reconcile of a row for the commit of another branch: %v", r)
			}
			if r := reconcile(ids.New(ids.Pending), "web", c3); r["ok"] != true || r["found"] != false {
				t.Errorf("reconcile of a row for a repo that isn't there: %v", r)
			}
			for _, id := range []string{id, never} {
				if r := takes(s, id, "app", c3, c1); r["ok"] != false || r["error"] != errOpSeen.Error() {
					t.Errorf("a row runs after its reconcile: %v", r)
				}
			}
			id = sent(t, s, w, "main")
			if r := looked(s, id, "app"); r["ok"] != true {
				t.Fatalf("the next check: %v", r)
			}
			if r := takes(s, id, "app", c3, c1); r["ok"] != true {
				t.Errorf("the next import: %v", r)
			}
		})
	}
}

// Two checks run one after the other. rootd that hangs up ends the git of its check, so the next one gets its turn. A check that takes too
// long ends by itself.
func TestBundleHungUp(t *testing.T) {
	b := newHTTPBox(t)
	w := work(t, "a.txt", "a\n")
	gitIn(t, w, "push", "-q", Repo(b.s.Root, "claude", "app"), "main")
	first, next := sent(t, b.s, w, "main"), sent(t, b.s, w, "main")
	conn := refConns(t, b.s)
	pids := slowGitAt(t, "*"+first+"*list-heads*) echo $$ >>\"$0.pids\"; exec sleep 60;;")
	c := conn()
	l, _ := json.Marshal(map[string]any{"call": "bundle.check", "agent": "claude", "project": "app", "id": first})
	c.Write(append(l, '\n'))
	for end := time.Now().Add(20 * time.Second); len(pids()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no git hangs")
		}
	}
	done := make(chan map[string]any, 1)
	go func() { done <- looked(b.s, next, "app") }()
	notYet(t, done, "a check beside another one")
	c.Close()
	if r := within(t, done, "the next check"); r["ok"] != true {
		t.Errorf("the next check: %v", r)
	}
	if syscall.Kill(pids()[0], 0) == nil {
		t.Error("the git of the call whose rootd hung up still runs")
	}

	defer func(d time.Duration) { bundleTime = d }(bundleTime)
	bundleTime = time.Second
	last := sent(t, b.s, w, "main")
	slowGitAt(t, "*"+last+"*list-heads*) exec sleep 60;;")
	if r := looked(b.s, last, "app"); r["ok"] != false || r["error"] != "the check of the bundle ended: context deadline exceeded" {
		t.Errorf("a check that never ends: %v", r)
	}
}
