package rootd

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/githistory"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
)

// What only the git dirs hold, in the review of a workspace (#964). internal/githistory has the tests of what is listed.

// historyHere is historyUnit without a unit: what that one runs, in this process.
func historyHere(t *testing.T) func(ctx context.Context, id, base, snapshot string, cleared []string) ([]byte, string) {
	empty := t.TempDir()
	return func(_ context.Context, id, base, snapshot string, cleared []string) ([]byte, string) {
		h, err := githistory.Report(cmp.Or(base, empty), snapshot, cleared, io.Discard)
		if err != nil {
			t.Errorf("depcheck of %s: %v", id, err)
			return nil, "exit"
		}
		b, err := h.Encode()
		must(t, err)
		return b, ""
	}
}

// headings are those of a page.
func headings(page string) (names []string) {
	for l := range strings.Lines(page) {
		if name, is := strings.CutPrefix(l, "== "); is {
			names = append(names, strings.TrimSuffix(name, " ==\n"))
		}
	}
	return names
}

// partOf is what a page has below the heading name.
func partOf(page, name string) string {
	_, s, _ := strings.Cut("\n"+page, "\n== "+name+" ==\n")
	s, _, _ = strings.Cut("\n"+s, "\n== ")
	return strings.TrimPrefix(s, "\n") + "\n"
}

// inRepo makes a repo with one commit at dir in the workspace.
func (r *reviewRig) inRepo(t *testing.T, dir string) {
	t.Helper()
	gitIn(t, r.ws, "init", "-q", "-b", "main", dir)
	r.put(t, dir+"/a.txt", "one\n")
	r.commits(t, dir, "first of "+dir)
}

// commits commits all of the repo dir with that message.
func (r *reviewRig) commits(t *testing.T, dir, message string) (id string) {
	t.Helper()
	at := filepath.Join(r.ws, dir)
	gitIn(t, at, "add", ".")
	gitIn(t, at, "commit", "-q", "-m", message)
	return gitIn(t, at, "rev-parse", "HEAD")
}

// #964: a commit that a task took off its branch shows with its patch right after the git part, though no file has its text. One that is on
// a branch comes after the files. What is staged and in no file comes with the first ones, and counts as no commit. A git dir with an
// object that lies has no list: it is a high-risk item, which the approval asks for. The approval has the number of commits. What the last
// clear had is in no list, and git dirs whose paths sort otherwise than a walk goes don't change that.
func TestReviewHistory(t *testing.T) {
	r := newReviewRig(t)
	for _, dir := range []string{"a", "a-b", "a.b", "b"} {
		r.inRepo(t, dir)
	}
	first := gitIn(t, r.ws+"/a", "rev-parse", "HEAD")
	r.baseline(t)
	secret := rand.Text()
	r.put(t, "a/secret.txt", secret+"\n")
	hidden := r.commits(t, "a", "hide it")
	gitIn(t, r.ws+"/a", "reset", "-q", "--hard", "HEAD~1")
	r.put(t, "a/open.txt", "open\n")
	open := r.commits(t, "a", "show it")
	r.put(t, "a.b/s.txt", "staged\n")
	gitIn(t, r.ws+"/a.b", "add", "s.txt")
	must(t, os.Remove(r.ws+"/a.b/s.txt"))
	lies := "objects/12/" + strings.Repeat("0", 38)
	r.put(t, "a-b/.git/"+lies, "junk")
	must(t, filepath.WalkDir(r.ws, func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || strings.Contains(p, ".git/") {
			return err
		}
		b, err := os.ReadFile(p)
		if strings.Contains(string(b), secret) {
			t.Errorf("%s has the hidden text", p)
		}
		return err
	}))
	r.forget(t)
	v := r.review(t)
	commit := func(id, message, file, text string) string {
		return "    commit " + id + "\n    author, at 2026-12-24T07:56:40Z, time zone +0000:\n        agent <agent@box>\n    message:\n        " + message + "\n    patch against its parent " + first +
			":\n    add mode 0644, " + many(int64(len(text)), "byte") + ": " + file + "\n        @@ -0,0 +1,1 @@\n        +" + text
	}
	names := headings(v.page)
	want := []string{"content not shown: 1 high-risk item", "git: 1 ref moved, 7 new objects; their content is not shown here", "commits that no branch reaches: 1", "dependency packages: 0",
		NotesPart + ": 0", "files", "other commits: 1", "git logs: 7 new lines"}
	if !slices.Equal(names, want) {
		t.Errorf("the parts are %q, want %q", names, want)
	}
	const unread = "git dir, unread, its objects don't pass the check: a-b/.git/\n"
	still := unread + "    " + lies + "\ngit dir, 0 commits: a.b/.git/\n    staged, add mode 0644, 7 bytes: s.txt\n        @@ -0,0 +1,1 @@\n        +staged\n"
	for name, want := range map[string]string{
		"content not shown: 1 high-risk item": unread,
		"commits that no branch reaches: 1":   "not listed: new objects that no commit, tag or staged file here uses\ngit dir, 1 commit: a/.git/\n" + commit(hidden, "hide it", "secret.txt", secret+"\n") + still,
		"other commits: 1":                    "git dir, 1 commit: a/.git/\n" + commit(open, "show it", "open.txt", "open\n"),
	} {
		if got := partOf(v.page, name); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", name, got, want)
		}
	}
	if h := v.head; *h.Commits != 2 || h.NotShown != 1 || h.HighRisk != 1 {
		t.Errorf("the head: %d commits, %d not shown, %d high-risk items", *h.Commits, h.NotShown, h.HighRisk)
	}
	id := pendingID(t, v.pend(""))
	if p := r.loaded(t, id); fmt.Sprintf("%v %v %v", p.bound["commits"], p.bound["notShown"], p.bound["highRisk"]) != "2 1 1" {
		t.Errorf("the approval binds %v", p.bound)
	}
	if asks := r.shownFor(t, id).Prompts; !slices.Equal(asks, []render.Prompt{{Label: "Type the number of high-risk items to sign", Want: "1"}}) {
		t.Errorf("the approval asks for %+v", asks)
	}

	// the same person finds the same page without a change, and with the base of a clear only what nobody can read and what is still staged
	if v = r.review(t); !strings.HasPrefix(v.page, "== no file changed since ") {
		t.Errorf("read before:\n%s", v.page)
	}
	if rep := r.approve(t, pendingID(t, v.pend(""))); rep["state"] != "executed" {
		t.Fatalf("the clear: %v", rep)
	}
	r.taint(t)
	r.forget(t)
	v = r.review(t)
	if want := "== content not shown: 1 high-risk item ==\n" + unread + "== commits that no branch reaches: 0 ==\nnot listed: new objects that no commit, tag or staged file here uses\n" + still + "== dependency"; !strings.HasPrefix(v.page, want) || *v.head.Commits != 0 {
		t.Errorf("nothing changed: %d commits\n%s", *v.head.Commits, v.page)
	}
	v.hangUp()
}

// #964: each line that rootd writes about a git dir. What a run for the git dirs could write there itself is below such a line and four
// spaces to the right of it. A git dir with nothing to say has no line, and without one there is no part.
func TestReviewHistoryLines(t *testing.T) {
	files := map[string]string{"x\n== y/.git/HEAD": "ref: refs/heads/main\n"}
	const at = `: !x\u{000A}== y/.git/` + "\n"
	base, snap := treeOf(t, files), treeOf(t, files)
	const first, note = "== commits that no branch reaches: %d ==\n", "not listed: new objects that no commit, tag or staged file here uses\n"
	const top, second = "== content not shown: %s ==\n", "== other commits: %d ==\n"
	id := func(n int) string { return fmt.Sprintf("%040x", n) }
	list := func(n int64, text string) *depreport.Commits { return &depreport.Commits{Commits: n, Text: text} }
	unread := func(why, at string) depreport.GitDir { return depreport.GitDir{Unread: why, At: at} }
	refused := func(why, words string) string {
		return fmt.Sprintf(top, "1 high-risk item") + "git dir, unread, " + words + at + fmt.Sprintf(first, 0) + note + "git dir, unread, " + words + at
	}
	for _, c := range []struct {
		name     string
		d        depreport.GitDir
		notShown int64 // that the texts name
		page     string
		items    int64
	}{
		{"nothing", depreport.GitDir{Alone: list(0, ""), Other: list(0, "")}, 0, "", 0},
		{"a hidden commit", depreport.GitDir{Alone: list(1, "commit 1\n== files ==\n"), Other: list(0, "")}, 0, fmt.Sprintf(first, 1) + note + "git dir, 1 commit" + at + "    commit 1\n    == files ==\n", 0},
		{"others, and some that are cleared", depreport.GitDir{Alone: list(0, ""), Other: list(2, "commit 1\ncommit 2\n"), Covered: 12}, 0,
			fmt.Sprintf(second, 2) + "git dir, 2 commits, and 12 cleared with a branch" + at + "    commit 1\n    commit 2\n", 0},
		{"none but cleared ones", depreport.GitDir{Alone: list(0, ""), Other: list(0, ""), Covered: 1}, 0, fmt.Sprintf(second, 0) + "git dir, 0 commits, and 1 cleared with a branch" + at, 0},
		{"only a staged file", depreport.GitDir{Alone: list(0, "staged, delete: a\n"), Other: list(0, "")}, 0, fmt.Sprintf(first, 0) + note + "git dir, 0 commits" + at + "    staged, delete: a\n", 0},
		{"a commit without its text", depreport.GitDir{Alone: list(1, ""), Other: list(0, ""), Left: []depreport.LeftOut{{OID: id(1)}}}, 0,
			fmt.Sprintf(top, "1 high-risk item") + "git dir, 1 commit left out" + at + "    " + id(1) + "\n" + fmt.Sprintf(first, 1) + note + "git dir, 1 commit" + at, 1},
		{"many", depreport.GitDir{Alone: list(1, "commit 1\n"), Other: list(7, "commit 2\n"), Left: []depreport.LeftOut{{OID: id(3), Size: 1}, {OID: id(4), Size: 2097152}}, More: 4}, 2,
			fmt.Sprintf(top, "8 high-risk items") + "git dir, 6 commits left out, 4 of them without a line here" + at + "    " + id(3) + ", 1 byte\n    " + id(4) + ", 2097152 bytes\n" +
				"in the lists of commits: 2 items\n" + fmt.Sprintf(first, 1) + note + "git dir, 1 commit" + at + "    commit 1\n" + fmt.Sprintf(second, 7) + "git dir, 7 commits" + at + "    commit 2\n", 8},
		{"a file that a commit names", depreport.GitDir{Alone: list(1, "commit 1\n"), Other: list(0, "")}, 1,
			fmt.Sprintf(top, "1 high-risk item") + "in the lists of commits: 1 item\n" + fmt.Sprintf(first, 1) + note + "git dir, 1 commit" + at + "    commit 1\n", 1},
		{"objects that lie", unread("objects", `!objects/12/\u{202E}`), 0, refused("objects", "its objects don't pass the check") + `    !objects/12/\u{202E}` + "\n", 1},
		{"a table that lies", unread("table", "objects/info/commit-graph"), 0,
			refused("table", "its commit-graph or multi-pack-index doesn't fit its objects") + "    objects/info/commit-graph\n", 1},
		{"an index that lies", unread("index", "index"), 0, refused("index", "its index doesn't pass the check") + "    index\n", 1},
		{"objects elsewhere", unread("elsewhere", ""), 0, refused("elsewhere", "its objects are in another place"), 1},
		{"SHA-256", unread("format", ""), 0, refused("format", "its ids are SHA-256 ones, which agentbox doesn't read"), 1},
		{"a git that failed", unread("git", ""), 0, refused("git", "git failed or took too long"), 1},
		{"a run that took too long", unread("timeout", ""), 0, refused("timeout", "the check failed (timeout)"), 1},
	} {
		p, page, err := reviewBy(t, reviewLimit(t), base, snap, func(base, snap string, files []depreport.File, gits []string) (*depreport.Report, *depreport.History, error) {
			if !slices.Equal(gits, []string{"x\n== y/.git"}) {
				t.Errorf("the git dirs are %q", gits)
			}
			c.d.Dir = depreport.Shown(gits[0])
			return depreport.Count(treeID(base), treeID(snap), files), &depreport.History{Dirs: []depreport.GitDir{c.d}, NotShown: c.notShown}, nil
		})
		must(t, err)
		if page != c.page || p.highRisk != c.items || p.notShown != c.items {
			t.Errorf("%s: %d high-risk items and %d not shown, want %d, and the page is\n%s\nwant\n%s", c.name, p.highRisk, p.notShown, c.items, page, c.page)
		}
	}
}

// #964, #910: what changed since a review that a person read has files only. With a list of commits on the page it says that it doesn't
// compare those: a commit comes with no more than git's own files, and a staged file gets into the list once its work file is gone.
func TestReviewHistorySince(t *testing.T) {
	for name, then := range map[string]func(t *testing.T, r *clearRig){
		"a commit that no branch reaches": func(t *testing.T, r *clearRig) {
			r.put(t, "a/hidden.txt", "hidden\n")
			r.commits(t, "a", "hide it")
			gitIn(t, r.ws+"/a", "reset", "-q", "--hard", "HEAD~1")
		},
		"a staged file whose work file is gone": func(t *testing.T, r *clearRig) { must(t, os.Remove(r.ws+"/a/staged.txt")) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newClearRig(t)
			clock := r.clocked()
			r.inRepo(t, "a")
			r.put(t, "a/staged.txt", "staged\n")
			gitIn(t, r.ws+"/a", "add", "staged.txt")
			first := r.review(t)
			id := pendingID(t, first.pend(first.head.ControlDigest))
			at := clock.at()
			moveTo(t, r.s.db, id, "denied")
			then(t, r)
			clock.set(at + 1000)
			v := r.review(t)
			v.hangUp()
			since, rest, _ := strings.Cut(v.page, "\n== changed control paths: ")
			if !strings.HasPrefix(since, "== changed since the review that you read at ") || !strings.HasSuffix(since, "\ncommits and staged files: not compared with that review, so read the lists of commits below again") ||
				!strings.Contains(rest, "\n== commits that no branch reaches: ") {
				t.Errorf("the page:\n%s", v.page)
			}
		})
	}
}

// #964, #165: nothing that the lists can't show gets a plain yes. A commit on no branch, an older version of a file on one, and a staged
// file make a high-risk item each if the text has a byte that isn't UTF-8, and the approval asks for that number. With the same text in
// UTF-8 they make none, and it asks for yes.
func TestReviewHistoryUnseen(t *testing.T) {
	for want, text := range map[int64]string{0: "b\u00ff\n", 3: "b\xff\n"} {
		r := newReviewRig(t)
		r.inRepo(t, "a")
		r.baseline(t)
		at := r.ws + "/a"
		r.put(t, "a/b.txt", text)
		r.commits(t, "a", "hidden")
		gitIn(t, at, "reset", "-q", "--hard", "HEAD~1")
		r.put(t, "a/c.txt", text)
		r.commits(t, "a", "old")
		r.put(t, "a/c.txt", "new\n")
		r.commits(t, "a", "new")
		r.put(t, "a/d.txt", text)
		gitIn(t, at, "add", "d.txt")
		must(t, os.Remove(at+"/d.txt"))
		r.forget(t)
		v := r.review(t)
		asks := []render.Prompt{{Label: "Type yes to approve", Want: "yes"}}
		if want > 0 {
			asks = []render.Prompt{{Label: "Type the number of high-risk items to sign", Want: fmt.Sprint(want)}}
		}
		got := r.shownFor(t, pendingID(t, v.pend(""))).Prompts
		named := strings.HasPrefix(v.page, "== content not shown: 3 high-risk items ==\nin the lists of commits: 3 items\n== git: ") && strings.Count(v.page, "content not shown: ") == 5 // the last commit's too, whose file is there
		if h := v.head; *h.Commits != 3 || h.NotShown != want || h.HighRisk != want || named != (want > 0) || !slices.Equal(got, asks) {
			t.Errorf("%q: %+v, the approval asks for %+v\n%s", text, h, got, v.page)
		}
	}
}

// #964: the lines of the git dirs count like any others of a page, and so does each commit that has only its id there. What depcheck wrote
// doesn't: it is at most 16 MiB.
func TestReviewHistoryRoom(t *testing.T) {
	files := map[string]string{"x/.git/HEAD": "ref: refs/heads/main\n"}
	base, snap := treeOf(t, files), treeOf(t, files)
	of := func(d depreport.GitDir, lines int) (left int, err error) {
		l := reviewLimit(t)
		l.Lines = lines
		_, _, err = reviewBy(t, l, base, snap, func(base, snap string, files []depreport.File, gits []string) (*depreport.Report, *depreport.History, error) {
			d.Dir = gits[0]
			return depreport.Count(treeID(base), treeID(snap), files), &depreport.History{Dirs: []depreport.GitDir{d}}, nil
		})
		return l.Lines, err
	}
	d := depreport.GitDir{Alone: &depreport.Commits{}, Other: &depreport.Commits{Commits: 1000}, Left: slices.Repeat([]depreport.LeftOut{{OID: zeros, Size: 1}}, 1000)}
	const all = 1 << 20
	none, err := of(depreport.GitDir{Alone: &depreport.Commits{}, Other: &depreport.Commits{}}, all)
	must(t, err)
	some, err := of(d, all)
	must(t, err)
	if took := none - some; took < 1000*(len(zeros)+lineCost) || took > 1000*(len(zeros)+2*lineCost) {
		t.Errorf("1000 commits left out take %d of what the lines can count", took)
	}
	if _, err := of(d, all-some-1); err == nil {
		t.Error("they have room where there is none")
	}
	d.Left, d.Other.Text = nil, strings.Repeat("+\n", all)
	if left, err := of(d, all); err != nil || none-left > 1000 {
		t.Errorf("a long text takes %d of them: %v", none-left, err)
	}
}

// #964: whatever makes the run fail, each git dir is one that nobody read, with the reason of the run, and the review ends all the same with a
// clear that waits for a signature. With a good answer the same review lists the commit.
func TestReviewHistoryFails(t *testing.T) {
	r := newReviewRig(t)
	r.inRepo(t, "a")
	r.inRepo(t, "b")
	r.baseline(t)
	r.put(t, "a/b.txt", "two\n")
	id := r.commits(t, "a", "second")
	run, good := r.s.history, ""
	r.s.history = func(ctx context.Context, id, base, snapshot string, cleared []string) ([]byte, string) {
		b, failed := run(ctx, id, base, snapshot, cleared)
		good = string(b)
		return b, failed
	}
	says := rootdLog(t)
	v := r.review(t)
	pendingID(t, v.pend(""))
	if *v.head.Commits != 1 || v.head.HighRisk != 0 || !strings.Contains(v.page, "\ngit dir, 1 commit: a/.git/\n    commit "+id+"\n") || !strings.Contains(says.String(), "\ndepcheck of "+v.head.Snapshot+"-history: 2 git dirs, 0 unread; 1 commit listed, 0 left out, 0 cleared; in ") {
		t.Fatalf("a good answer: %+v\n%s\n%s", v.head, v.page, says)
	}
	edit := func(change func(m map[string]any)) string {
		var m map[string]any
		must(t, json.Unmarshal([]byte(good), &m))
		change(m)
		b, err := json.Marshal(m)
		must(t, err)
		return string(b)
	}
	for _, c := range []struct{ name, out, failed, why string }{
		{"exit", "", "exit", "exit"},
		{"timeout", "", "timeout", "timeout"},
		{"size", "", "size", "size"},
		{"no answer", "", "", "schema"},
		{"half of one", good[:len(good)/2], "", "schema"},
		{"an unknown field", strings.Replace(good, `"dirs":`, `"x":1,"dirs":`, 1), "", "schema"},
		{"a git dir less", edit(func(m map[string]any) { m["dirs"] = m["dirs"].([]any)[1:] }), "", "schema"},
		{"other git dirs", strings.Replace(good, `"dir":"b/.git"`, `"dir":"c/.git"`, 1), "", "schema"},
		{"a text that isn't escaped", strings.Replace(good, "commit "+id, `commit \u001b`, 1), "", "schema"},
	} {
		r.s.history = func(context.Context, string, string, string, []string) ([]byte, string) {
			return []byte(c.out), c.failed
		}
		r.forget(t)
		says.Reset()
		v := r.review(t)
		row := pendingID(t, v.pend(""))
		lines := "git dir, unread, the check failed (" + c.why + "): a/.git/\ngit dir, unread, the check failed (" + c.why + "): b/.git/\n"
		if *v.head.Commits != 0 || v.head.HighRisk != 2 || v.head.NotShown != 2 || !strings.HasPrefix(v.page, "== content not shown: 2 high-risk items ==\n"+lines+"== ") || !strings.Contains(v.page, "uses\n"+lines) || strings.Contains(v.page, "== other commits") {
			t.Errorf("%s: %+v\n%s", c.name, v.head, v.page)
		}
		if got, _ := r.state(row); got != "pending" {
			t.Errorf("%s: the clear is %s", c.name, got)
		}
		if want := "\ndepcheck of " + v.head.Snapshot + "-history failed: " + c.why + ". Every git dir is a high-risk item\n"; !strings.Contains(says.String(), want) {
			t.Errorf("%s: the journal has %q", c.name, says)
		}
	}
	// without a git dir there is nothing to run
	must(t, os.RemoveAll(r.ws+"/a"), os.RemoveAll(r.ws+"/b"))
	r.s.history = func(context.Context, string, string, string, []string) ([]byte, string) {
		t.Error("a run for no git dir")
		return nil, "exit"
	}
	r.forget(t)
	v = r.review(t)
	if *v.head.Commits != 0 || v.head.HighRisk != 0 || strings.Contains(v.page, "commits that") {
		t.Errorf("no git dir: %+v\n%s", v.head, v.page)
	}
	v.hangUp()
}

// #964: which clears count for the lists: the newest 256 that ran, of the agent's own branches. One that nobody signed doesn't, and no
// commit that a clear of a workspace could name.
func TestReviewHistoryCleared(t *testing.T) {
	r := newClearRig(t)
	r.inRepo(t, "a")
	oid := func(n int) string { return fmt.Sprintf("%040x", n) }
	at := time.Unix(1, 0)
	var want []string
	for n := range clearedMost + 2 {
		r.row(t, clearOp, map[string]any{"subject": "ref:claude/app:refs/heads/x", "contentId": oid(n)}, "executed", at)
		if n >= 2 {
			want = append(want, oid(n))
		}
	}
	for n, state := range []string{"pending", "denied", "expired", "failed", "indeterminate"} {
		r.row(t, clearOp, map[string]any{"subject": "ref:claude/app:refs/heads/x", "contentId": oid(1000 + n)}, state, at)
	}
	r.row(t, clearOp, map[string]any{"subject": undoWS, "contentId": oid(2000)}, "executed", at)
	r.row(t, "repo.push", map[string]any{"subject": "ref:claude/app:refs/heads/x", "contentId": oid(2001)}, "executed", at)
	other := r.row(t, clearOp, map[string]any{"subject": "ref:codex/app:refs/heads/x", "contentId": oid(2002)}, "executed", at)
	_, err := r.s.db.Exec(`UPDATE pending SET agent='codex' WHERE id=?`, other)
	must(t, err)
	slices.Reverse(want)
	var got []string
	r.s.history = func(_ context.Context, _, _, _ string, cleared []string) ([]byte, string) {
		got = cleared
		return nil, "exit"
	}
	r.review(t).hangUp()
	if !slices.Equal(got, want) {
		t.Errorf("%d commits, want %d:\n%q", len(got), len(want), got)
	}
	// rootd's own rows can't be read: the review ends, and doesn't guess
	_, err = r.s.db.Exec(`ALTER TABLE pending RENAME COLUMN op TO was`)
	must(t, err)
	if _, err := r.s.depHistory(t.Context(), accounts.Agent{Name: "codex"}, "snap_1", "", "/s", []string{"a/.git"}); err == nil {
		t.Error("rows that rootd can't read are none")
	}
}

// #964, #959: what a signed clear of a branch covers isn't listed again in the workspace that has a clone of it: one line has its number. A
// commit on top of it is.
func TestReviewHistoryOfClone(t *testing.T) {
	r := newSameRig(t, map[string]string{"100644 f.txt": "f\n"})
	dir := r.clone(t, "website")
	r.pid = 7
	v := r.review(t)
	if *v.head.Commits != 6 || !strings.Contains(v.page, "== commits that no branch reaches: 1 ==\n") || !strings.Contains(v.page, "== other commits: 5 ==\ngit dir, 5 commits: website/.git/\n    commit ") {
		t.Errorf("nothing is cleared: %+v\n%s", v.head, v.page)
	}
	v.hangUp()
	r.clears(t)
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "on top")
	top := gitIn(t, dir, "rev-parse", "HEAD")
	v = r.review(t)
	if *v.head.Commits != 5 || !strings.Contains(v.page, "== other commits: 4 ==\ngit dir, 4 commits, and 2 cleared with a branch: website/.git/\n") || !strings.Contains(v.page, "\n    commit "+top+"\n") || strings.Contains(v.page, "\n    commit "+r.oids["y"]+"\n") {
		t.Errorf("y is cleared: %+v\n%s", v.head, v.page)
	}
	v.hangUp()
}

// #964: the two runs of a review count as one: while its second one goes on, no run of another review starts. A client that goes away in the
// second one gets the reason, and one that is gone after the first one starts no second.
func TestDepChecksOnce(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	must(t, err)
	t.Cleanup(func() { db.Close() })
	runs, goOn := make(chan string), make(chan struct{})
	step := func(ctx context.Context, what string) {
		runs <- what
		select {
		case <-goOn:
		case <-ctx.Done():
		}
	}
	report, err := json.Marshal(&depreport.Report{V: "agentbox-depreport/v1", By: "depcheck", High: []depreport.Item{}, Routine: depreport.Routine{Direct: []depreport.Item{}}})
	must(t, err)
	answer, err := (&depreport.History{Dirs: []depreport.GitDir{{Dir: "a/.git", Alone: &depreport.Commits{Commits: 1}, Other: &depreport.Commits{}, Left: []depreport.LeftOut{{OID: zeros}}}}}).Encode()
	must(t, err)
	s := &server{db: db,
		depcheck: func(ctx context.Context, _ accounts.Agent, id, _, _ string) ([]byte, string) {
			step(ctx, id)
			return report, ""
		},
		history: func(ctx context.Context, id, _, _ string, _ []string) ([]byte, string) {
			step(ctx, id)
			return answer, ""
		}}
	type ended struct {
		h   *depreport.History
		err error
	}
	check := func(ctx context.Context, id string) chan ended {
		end := make(chan ended, 1)
		go func() {
			_, h, err := s.depChecks(ctx, accounts.Agent{Name: "claude"}, id, "", "/s/"+id, nil, []string{"a/.git"})
			end <- ended{h, err}
		}()
		return end
	}
	next := func(want string) {
		t.Helper()
		select {
		case got := <-runs:
			if got != want {
				t.Fatalf("%s runs, want %s", got, want)
			}
		case <-time.After(time.Minute):
			t.Fatalf("%s doesn't run", want)
		}
	}
	one := check(t.Context(), "one")
	next("one")
	ctx, hangUp := context.WithCancelCause(t.Context())
	two := check(ctx, "two")
	waitFor(t, func() bool {
		s.deps.mu.Lock()
		defer s.deps.mu.Unlock()
		return s.deps.m[""].n == 2
	})
	goOn <- struct{}{}
	next("one-history") // and not two
	goOn <- struct{}{}
	next("two")
	if e := <-one; e.err != nil || len(e.h.Dirs) != 1 || e.h.Dirs[0].Alone == nil {
		t.Errorf("one: %+v", e)
	}
	goOn <- struct{}{}
	next("two-history")
	gone := errors.New("the client is gone")
	hangUp(gone)
	if e := <-two; e.err != gone || e.h != nil {
		t.Errorf("two: %+v", e)
	}
	ctx, hangUp = context.WithCancelCause(t.Context())
	three := check(ctx, "three")
	next("three")
	hangUp(gone)
	if e := <-three; e.err != gone || !reflect.DeepEqual(e, ended{err: gone}) {
		t.Errorf("three: %+v", e)
	}
	select {
	case got := <-runs:
		t.Errorf("%s runs for nobody", got)
	default:
	}
}
