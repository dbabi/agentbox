package git

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/broker"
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
		{"beside main", "not_ahead", "main of claude/app is at " + c2 + ", which isn't in the history of your branch. Get main with agentbox repo export --agent claude --repo app, ", aside("-b", "beside", c1)},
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

// asksFor asks on c for a branch of claude's repo project as a bundle, and gives a reader of the answer.
func asksFor(c net.Conn, project, branch string) *bufio.Reader {
	l, _ := json.Marshal(map[string]any{"call": "bundle.send", "agent": "claude", "project": project, "ref": "refs/heads/" + branch})
	c.Write(append(l, '\n'))
	return bufio.NewReader(c)
}

func lineOf(t *testing.T, in *bufio.Reader) (m map[string]any) {
	t.Helper()
	l, err := in.ReadBytes('\n')
	if err == nil {
		err = json.Unmarshal(l, &m)
	}
	if err != nil {
		t.Fatalf("no line: %q, %v", l, err)
	}
	return m
}

// gets is the answer to asksFor: the first line, the bundle and the last line, or a refusal alone.
func gets(t *testing.T, in *bufio.Reader) (first map[string]any, file []byte, last map[string]any) {
	t.Helper()
	if first = lineOf(t, in); first["ok"] != true {
		return first, nil, nil
	}
	var b bytes.Buffer
	if _, err := broker.CopyFrames(&b, in); err != nil {
		t.Fatalf("the bundle after %v: %v", first, err)
	}
	return first, b.Bytes(), lineOf(t, in)
}

// cloned is a clone of the branch in the bundle file.
func cloned(t *testing.T, file []byte, branch string) (dir string) {
	t.Helper()
	d := t.TempDir()
	f, dir := filepath.Join(d, "app.bundle"), filepath.Join(d, "app")
	if err := os.WriteFile(f, file, 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, d, "-c", "fetch.fsckObjects=true", "clone", "-q", "-b", branch, f, dir)
	return dir
}

// #1127: a person gets a branch as a bundle, with all that it reaches and nothing else. The answer names its commit. It says whether the branch
// is tainted, and if not, whether a task that fetched it would be. The repo stays as it is, and no record says that anybody read it.
func TestBundleSent(t *testing.T) {
	b := newHTTPBox(t)
	app := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	gitIn(t, w, "push", "-q", app, "main")
	push := func(branch string, tainted bool) {
		t.Helper()
		b.taintedPush = tainted
		gitIn(t, w, "push", "-q", b.url+"/app", "HEAD:refs/heads/agent/claude/"+branch)
	}
	commit(t, w, "b.txt", "b\n")
	push("clean", false)
	push("same", true)
	bad := commit(t, w, "c.txt", "c\n")
	push("read", true)
	push("points-there", false)
	commit(t, w, "d.txt", "d\n")
	push("on-top", false)
	gitIn(t, w, "checkout", "-q", "--orphan", "other")
	commit(t, w, "other.txt", "other\n")
	push("other", false)
	putObject(t, app, "blob", "nobody sees this one\n")
	conn := refConns(t, b.s)
	c := conn()
	defer c.Close()
	audited := len(b.audit.seen("type", "TAINT")) + len(b.audit.seen("type", "READ_INTENT"))
	check := func(label, branch string, tainted, reaches bool) {
		t.Helper()
		before := holds(t, app)
		first, file, last := gets(t, asksFor(c, "app", branch))
		tip := gitIn(t, app, "rev-parse", "refs/heads/"+branch)
		if want := map[string]any{"ok": true, "oid": tip, "tainted": tainted, "reaches": reaches}; fmt.Sprint(first) != fmt.Sprint(want) || fmt.Sprint(last) != "map[ok:true]" {
			t.Errorf("%s: %v and %v, want %v", label, first, last, want)
			return
		}
		clone := cloned(t, file, branch)
		objects := func(l string) []string {
			ids := strings.Fields(l)
			slices.Sort(ids)
			return ids
		}
		got := objects(gitIn(t, clone, "cat-file", "--batch-all-objects", "--batch-check=%(objectname)"))
		want := objects(gitIn(t, app, "rev-list", "--objects", "--no-object-names", tip))
		if at := gitIn(t, clone, "rev-parse", "HEAD"); at != tip || !slices.Equal(got, want) {
			t.Errorf("%s: a clone of the bundle is at %s with %v, want %s with %v", label, at, got, tip, want)
		}
		if after := holds(t, app); after != before {
			t.Errorf("%s: the repo changed from\n%s\nto\n%s", label, before, after)
		}
	}
	check("main", "main", false, false)
	check("a clean branch", "agent/claude/clean", false, false)
	check("a tainted push of the same commit", "agent/claude/same", true, false)
	check("a tainted branch", "agent/claude/read", true, false)
	check("a clean push of a commit from a tainted one", "agent/claude/points-there", false, true)
	check("a clean commit on top of it", "agent/claude/on-top", false, true)
	check("one with no commit of main's", "agent/claude/other", false, false)

	// a merge took the tainted branch to main, and a person reviewed that
	gitIn(t, app, "update-ref", "refs/heads/main", bad)
	taint(t, b.s, "claude/app", []string{"refs/heads/main"}, nil)
	check("main after the merge", "main", true, false)
	check("a clean commit on that main", "agent/claude/on-top", false, true)
	if err := dropTainted(b.s.store, "claude/app", "refs/heads/main", nil); err != nil {
		t.Fatal(err)
	}
	check("main after its review", "main", false, false)
	check("a clean commit on the reviewed main", "agent/claude/on-top", false, false)
	if n := len(b.audit.seen("type", "TAINT")) + len(b.audit.seen("type", "READ_INTENT")); n != audited {
		t.Errorf("auditd has %d records of a read, want %d", n, audited)
	}
}

// What isn't there gets an answer that names what is. The connection takes the next call after it.
func TestBundleNotSent(t *testing.T) {
	b := newHTTPBox(t)
	w := work(t, "a.txt", "a\n")
	gitIn(t, w, "push", "-q", Repo(b.s.Root, "claude", "app"), "main", "main:refs/heads/agent/claude/x")
	testRepo(t, b.s.Root, "claude", "empty")
	testRepo(t, b.s.Root, "claude", "many")
	many, branches := Repo(b.s.Root, "claude", "many"), ""
	gitIn(t, w, "push", "-q", many, "main")
	for i := range 30 {
		branches += fmt.Sprintf("agent/claude/b%d, ", i+10)
		gitIn(t, many, "update-ref", fmt.Sprintf("refs/heads/agent/claude/b%d", i+10), "main")
	}
	if err := os.MkdirAll(filepath.Join(b.s.Root, "claude", unmade("half")+"1"), 0o700); err != nil {
		t.Fatal(err)
	}
	conn := refConns(t, b.s)
	c := conn()
	defer c.Close()
	for _, x := range []struct{ project, branch, word, text string }{
		{"apps", "main", "no_repo", "claude has no repo apps. It has: app, empty, many"},
		{"../other/secret", "main", "no_repo", "claude has no repo ../other/secret. It has: app, empty, many"},
		{"app", "trunk", "no_branch", "claude/app has no branch trunk. It has: agent/claude/x, main"},
		{"app", "mai", "no_branch", "claude/app has no branch mai. It has: agent/claude/x, main"},
		{"app", "agent", "no_branch", "claude/app has no branch agent. It has: agent/claude/x, main"},
		{"app", "--all", "no_branch", "claude/app has no branch --all. It has: agent/claude/x, main"},
		{"app", "", "no_branch", "claude/app has no branch . It has: agent/claude/x, main"},
		{"empty", "main", "no_branch", "claude/empty has no branch main. It has none"},
		{"many", "x", "no_branch", "claude/many has no branch x. It has: " + branches[:400]},
	} {
		first, _, _ := gets(t, asksFor(c, x.project, x.branch))
		if want := map[string]any{"ok": false, "refused": x.word, "detail": x.text}; fmt.Sprint(first) != fmt.Sprint(want) {
			t.Errorf("%s, %s: %v, want %v", x.project, x.branch, first, want)
		}
	}
	for label, m := range map[string]map[string]any{
		"no branch": {"agent": "claude", "project": "app", "ref": "refs/tags/v1"},
		"HEAD":      {"agent": "claude", "project": "app", "ref": "HEAD"},
		"no agent":  {"agent": "../claude", "project": "app", "ref": "refs/heads/main"},
	} {
		m["call"] = "bundle.send"
		l, _ := json.Marshal(m)
		c.Write(append(l, '\n'))
		if r := lineOf(t, bufio.NewReader(c)); r["error"] != "bad bundle.send" {
			t.Errorf("%s: %v", label, r)
		}
	}
	if r := execLine(b.s, map[string]any{"call": "bundle.send", "agent": "claude", "project": "app", "ref": "refs/heads/main"}); r["error"] != "bad bundle.send" {
		t.Errorf("without a connection: %v", r)
	}
	if first, _, last := gets(t, asksFor(c, "app", "main")); first["ok"] != true || last["ok"] != true {
		t.Errorf("the branch after all of them: %v, %v", first, last)
	}

	// a branch that goes while git walks its history isn't in the bundle's head
	slowGitAt(t, "*'bundle create'*) printf '# v2 git bundle\\n\\n'; echo 'fatal: Refusing to create empty bundle.' >&2; exit 128;;")
	first, _, _ := gets(t, asksFor(c, "app", "agent/claude/x"))
	if want := map[string]any{"ok": false, "refused": "no_branch", "detail": "claude/app has no branch agent/claude/x any more"}; fmt.Sprint(first) != fmt.Sprint(want) {
		t.Errorf("a branch that goes in the middle: %v, want %v", first, want)
	}
}

// large is n bytes that no git makes smaller.
func large(n int) string {
	r := rand.New(rand.NewPCG(1, 2))
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return string(b)
}

// One bundle goes out at a time. rootd that hangs up in the middle ends its git with the child that packs, and the next one gets its turn.
func TestBundleSentInTurn(t *testing.T) {
	b := newHTTPBox(t)
	w := work(t, "a.bin", large(4<<20)) // more than the socket holds
	gitIn(t, w, "push", "-q", Repo(b.s.Root, "claude", "app"), "main")
	conn := refConns(t, b.s)
	next := func() <-chan string {
		done := make(chan string, 1)
		go func() {
			c := conn()
			defer c.Close()
			in := asksFor(c, "app", "main")
			l, err := in.ReadBytes('\n')
			if err == nil {
				_, err = broker.CopyFrames(io.Discard, in)
			}
			last, _ := in.ReadBytes('\n')
			done <- fmt.Sprint(strings.Contains(string(l), `"ok":true`), err, string(last))
		}()
		return done
	}
	const whole = "true <nil>{\"ok\":true}\n"
	c := conn()
	in := asksFor(c, "app", "main")
	if first := lineOf(t, in); first["ok"] != true {
		t.Fatalf("the first: %v", first)
	}
	second := next()
	notYet(t, second, "a bundle beside another one")
	if _, err := broker.CopyFrames(io.Discard, in); err != nil {
		t.Error(err)
	}
	if last := lineOf(t, in); last["ok"] != true {
		t.Errorf("the first: %v", last)
	}
	c.Close()
	if got := within(t, second, "the second"); got != whole {
		t.Errorf("the second: %q", got)
	}

	c = conn()
	if first := lineOf(t, asksFor(c, "app", "main")); first["ok"] != true {
		t.Fatalf("the third: %v", first)
	}
	fourth := next()
	notYet(t, fourth, "a bundle beside one that nobody reads")
	c.Close()
	if got := within(t, fourth, "the fourth"); got != whole {
		t.Errorf("the one after a hang-up: %q", got)
	}

	// one that takes nothing more ends too, though it doesn't hang up, and what it has then isn't a whole bundle
	defer func(d time.Duration) { bundleTime = d }(bundleTime)
	bundleTime = 2 * time.Second
	c = conn()
	in = asksFor(c, "app", "main")
	if first := lineOf(t, in); first["ok"] != true {
		t.Fatalf("the fifth: %v", first)
	}
	if got := within(t, next(), "the sixth"); got != whole {
		t.Errorf("the one after a client that takes nothing: %q", got)
	}
	c.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := broker.CopyFrames(io.Discard, in); err != io.EOF && err != io.ErrUnexpectedEOF {
		t.Errorf("the client that took nothing: %v, want an early end", err)
	}
	c.Close()
	bundleTime = time.Minute

	pids := slowGitAt(t, "*'bundle create'*) sleep 60 & echo $! $$ >\"$0.pids\"; wait;;")
	c = conn()
	asksFor(c, "app", "main")
	for end := time.Now().Add(20 * time.Second); len(pids()) < 2; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("no git hangs")
		}
	}
	c.Close()
	for _, pid := range pids() {
		for end := time.Now().Add(20 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("process %d goes on after the hang-up", pid)
			}
		}
	}
	release, err := b.s.sendTurn.take(t.Context(), true) // that call has ended too, before bundleTime goes back
	if err != nil {
		t.Fatal(err)
	}
	release()
}

// A bundle that isn't whole never passes for one: the last line says what went wrong, whenever that was.
func TestBundleCutShort(t *testing.T) {
	b := newHTTPBox(t)
	app := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	tip := commit(t, w, "b.bin", large(1<<20))
	gitIn(t, w, "push", "-q", app, "main")
	conn := refConns(t, b.s)
	defer func(d time.Duration) { bundleTime = d }(bundleTime)
	for _, c := range []struct {
		label, sh, why string
		begun          bool
		bytes          int // of the bundle
		time           time.Duration
	}{
		{"git says nothing", "exec sleep 60", "nothing of the bundle moved for 1s", false, 0, time.Second},
		{"git fails at once", "echo 'fatal: no room' >&2; exit 128", "git bundle: exit status 128: fatal: no room", false, 0, time.Minute},
		{"git fails in the head", "echo '# v2 git bundle'; exit 3", "git bundle: exit status 3", false, 0, time.Minute},
		{"git ends too early", "echo '# v2 git bundle'; exit 0", "git made no bundle", false, 0, time.Minute},
		{"git hangs after the head", "printf '# v2 git bundle\\n" + tip + " refs/heads/main\\n\\nPACK'; exec sleep 60", "nothing of the bundle moved for 1s", true, 78, time.Second},
		{"git fails after the head", "printf '# v2 git bundle\\n" + tip + " refs/heads/main\\n\\nPACK'; echo 'fatal: no room' >&2; exit 128", "git bundle: exit status 128: fatal: no room", true, 78, time.Minute},
	} {
		t.Run(c.label, func(t *testing.T) {
			slowGitAt(t, "*'bundle create'*) "+c.sh+";;")
			bundleTime = c.time
			k := conn()
			defer k.Close()
			first, file, last := gets(t, asksFor(k, "app", "main"))
			if !c.begun {
				last = first
			}
			if first["ok"] != c.begun || c.begun && first["oid"] != tip || len(file) != c.bytes || last["ok"] != false || last["error"] != c.why {
				t.Errorf("%v, %d bytes, %v, want %q", first, len(file), last, c.why)
			}
		})
	}
	bundleTime = time.Minute

	blob := gitIn(t, app, "rev-parse", "main:a.txt")
	drop(t, app, blob)
	k := conn()
	defer k.Close()
	if first, _, last := gets(t, asksFor(k, "app", "main")); first["oid"] != tip || last["ok"] != false || !strings.Contains(fmt.Sprint(last["error"]), blob) {
		t.Errorf("a repo that lacks an object: %v, %v, want its name %s", first, last, blob)
	}
	if first, _, _ := gets(t, asksFor(k, "app", "mainz")); first["refused"] != "no_branch" {
		t.Errorf("the next call on the connection: %v", first)
	}
}

// A person with a slow line gets a large repo, however long that takes: only a bundle that doesn't move at all ends. And the answer names the
// commit that the bundle has, also if a push moves the branch just before git reads it.
func TestBundleSentSlowly(t *testing.T) {
	b := newHTTPBox(t)
	app := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.bin", large(4<<20))
	gitIn(t, w, "push", "-q", app, "main")
	next := commit(t, w, "b.txt", "b\n")
	gitIn(t, w, "push", "-q", app, "main:refs/heads/next")
	conn := refConns(t, b.s)
	slowGitAt(t, "*'"+strings.Join(packConfig, " ")+" bundle create'*refs/heads/main*) git -C '"+app+"' update-ref refs/heads/main "+next+";;") // with its limits
	defer func(d time.Duration) { bundleTime = d }(bundleTime)
	bundleTime = 2 * time.Second
	c := conn()
	defer c.Close()
	in := asksFor(c, "app", "main")
	first := lineOf(t, in)
	var file bytes.Buffer
	began := time.Now()
	slow := writerFunc(func(p []byte) (int, error) {
		if file.Len()>>18 != (file.Len()+len(p))>>18 { // 16 times
			time.Sleep(200 * time.Millisecond)
		}
		return file.Write(p)
	})
	if _, err := broker.CopyFrames(slow, in); err != nil {
		t.Fatal(err)
	}
	if last := lineOf(t, in); first["oid"] != next || last["ok"] != true || time.Since(began) < bundleTime {
		t.Errorf("%v, %v after %v, want the commit %s", first, last, time.Since(began), next)
	}
	if at := gitIn(t, cloned(t, file.Bytes(), "main"), "rev-parse", "HEAD"); at != next {
		t.Errorf("the bundle has %s, want %s", at, next)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
