package githistory

import (
	"crypto/rand"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/depreport"
	"agentbox/internal/shown"
)

// box is a workspace at ws, and the base of its next review.
type box struct {
	t        *testing.T
	ws, base string
	n        int // of the git runs so far: each has a second of its own
}

func newBox(t *testing.T) *box {
	d := t.TempDir()
	b := &box{t: t, ws: filepath.Join(d, "ws"), base: filepath.Join(d, "base")}
	b.no(os.Mkdir(b.ws, 0o755), os.Mkdir(b.base, 0o755))
	return b
}

// lower sets a limit for the rest of the test, which has no t.Parallel.
func lower[T any](t *testing.T, limit *T, to T) {
	old := *limit
	t.Cleanup(func() { *limit = old })
	*limit = to
}

// no ends the test at the first error.
func (b *box) no(errs ...error) {
	b.t.Helper()
	for _, err := range errs {
		if err != nil {
			b.t.Fatal(err)
		}
	}
}

// at is a path of the workspace.
func (b *box) at(name string) string { return filepath.Join(b.ws, name) }

// try runs the real git in the directory dir of the workspace, as a task would, but without the maintenance that a commit
// leaves running in the background: that one keeps objects/maintenance.lock for a moment.
func (b *box) try(dir, in string, args ...string) (string, error) {
	c := exec.Command("git", append([]string{"-c", "maintenance.auto=false"}, args...)...)
	c.Dir, c.Stdin = b.at(dir), strings.NewReader(in)
	b.n++
	when := fmt.Sprintf("%d +0000", 1700000000+b.n)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=T", "GIT_AUTHOR_EMAIL=t@x", "GIT_COMMITTER_NAME=T",
		"GIT_COMMITTER_EMAIL=t@x", "GIT_AUTHOR_DATE="+when, "GIT_COMMITTER_DATE="+when, "GIT_ALLOW_PROTOCOL=file")
	out, err := c.CombinedOutput()
	return strings.TrimSuffix(string(out), "\n"), err
}

func (b *box) git(dir string, args ...string) string {
	b.t.Helper()
	return b.feed(dir, "", args...)
}

// feed is git with a standard input.
func (b *box) feed(dir, in string, args ...string) string {
	b.t.Helper()
	out, err := b.try(dir, in, args...)
	if err != nil {
		b.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return out
}

func (b *box) write(name, text string) {
	b.t.Helper()
	b.no(os.MkdirAll(filepath.Dir(b.at(name)), 0o755), os.WriteFile(b.at(name), []byte(text), 0o644))
}

// commit writes the file name of the repo dir, commits it alone, and is the id of the commit. Its message is the name of the file and what.
func (b *box) commit(dir, name, text string) string {
	b.t.Helper()
	b.write(filepath.Join(dir, name), text)
	b.git(dir, "add", name)
	b.git(dir, "commit", "-qm", name+" says "+strings.TrimSpace(text))
	return b.git(dir, "rev-parse", "HEAD")
}

// repo makes a repo with one commit at dir.
func (b *box) repo(dir string) (first string) {
	b.t.Helper()
	b.git("", "init", "-q", "-b", "main", filepath.Join(".", dir))
	return b.commit(dir, "a", "one\n")
}

// reviewed makes the workspace of now the base.
func (b *box) reviewed() {
	b.t.Helper()
	b.no(os.RemoveAll(b.base))
	if out, err := exec.Command("cp", "-Rp", b.ws, b.base).CombinedOutput(); err != nil {
		b.t.Fatalf("%v: %s", err, out)
	}
}

// report is the answer about the workspace as it is now, read back as rootd reads it, and what the run said for the log.
func (b *box) report(cleared ...string) (*depreport.History, string) {
	b.t.Helper()
	return b.compare(b.base, b.ws, cleared...)
}

func (b *box) compare(base, snapshot string, cleared ...string) (*depreport.History, string) {
	b.t.Helper()
	var said strings.Builder
	h, err := Report(base, snapshot, cleared, &said)
	if err != nil {
		b.t.Fatalf("%v\n%s", err, said.String())
	}
	out, err := h.Encode()
	b.no(err)
	var dirs []string
	for _, d := range h.Dirs {
		dirs = append(dirs, d.Dir)
	}
	h, err = depreport.ParseHistory(out, dirs)
	b.no(err)
	return h, said.String()
}

// run is the run of a report about the workspace, once it has checked the objects.
func (b *box) run() (*run, *tree) {
	b.t.Helper()
	r, end, err := newRun(io.Discard)
	b.no(err)
	b.t.Cleanup(end)
	now, err := repos(b.ws, r.end)
	b.no(err)
	for _, s := range now.stores {
		r.check(s)
	}
	return r, now
}

// page is all that h says, a git dir after the other.
func page(h *depreport.History) string {
	var s strings.Builder
	for _, d := range h.Dirs {
		if d.Unread != "" {
			fmt.Fprintf(&s, "== %s unread: %s %s\n", d.Dir, d.Unread, d.At)
			continue
		}
		s.WriteString(lists(d.Dir, d.Alone.Commits, d.Alone.Text, d.Other.Commits, d.Other.Text, d.Covered))
		for _, l := range d.Left {
			fmt.Fprintf(&s, "left %s of %d bytes\n", l.OID, l.Size)
		}
		if d.More > 0 {
			fmt.Fprintf(&s, "%d more left\n", d.More)
		}
	}
	fmt.Fprintf(&s, "not shown: %d\n", h.NotShown)
	return s.String()
}

// lists is the part of a page for one git dir: how many commits are in the first list and what it says, and so of the second one.
func lists(name string, alone int64, first string, other int64, second string, covered int64) string {
	return fmt.Sprintf("== %s alone: %d\n%s== other: %d, covered: %d\n%s", name, alone, first, other, covered, second)
}

// shows compares the page of h with want: the parts of its git dirs, and at the end how much it doesn't show.
func shows(t *testing.T, h *depreport.History, notShown int, want ...string) {
	t.Helper()
	if got, want := page(h), strings.Join(want, "")+fmt.Sprintf("not shown: %d\n", notShown); got != want {
		t.Errorf("the page is\n%s\nand should be\n%s\nthe difference:\n%s", got, want, shown.Diff(want, got))
	}
}

// says is the text of the commit id of the repo dir, as plain git has it, with the patch that it should have.
func (b *box) says(dir, id string, patch ...string) string {
	b.t.Helper()
	f := strings.Split(b.git(dir, "rev-list", "--no-walk", "--no-commit-header", "--format=%an <%ae>%x00%at %ad%x00%P%x00%B%x00%cn <%ce> %ct %cd", "--date=format:%z", id), "\x00")
	when, _ := shown.Time(f[1])
	parents := strings.Fields(f[2])
	first := ""
	if len(parents) > 0 {
		first = parents[0]
	}
	above := shown.Against(int64(len(parents)), first)
	if len(patch) > 0 && strings.HasPrefix(patch[0], "patch ") { // it is against something else
		above, patch = patch[0], patch[1:]
	}
	if above += ":"; len(patch) == 0 {
		above += " no file changed"
	}
	committer := ""
	if f[4] != f[0]+" "+f[1] {
		committer = "committer:\n" + shown.Indent(f[4])
	}
	return "commit " + id + "\nauthor, at " + when + ":\n" + shown.Indent(f[0]) + committer + "message:\n" + shown.Indent(strings.TrimSuffix(f[3], "\n")) + above + "\n" + strings.Join(patch, "")
}

// added is a new file in a patch, and changed one with another line.
func added(name, text string) string {
	return fmt.Sprintf("add mode 0644, %d bytes: %s\n%s", len(text), name, shown.Diff("", text))
}

func changed(name, old, new string) string { return "change: " + name + "\n" + shown.Diff(old, new) }

// word is a random line that nothing else has.
func word() string { return rand.Text() + "\n" }

// nowhere checks that no file of the workspace beside its git dirs holds text.
func (b *box) nowhere(text string) {
	b.t.Helper()
	b.no(filepath.WalkDir(b.ws, func(at string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() || strings.Contains(at, ".git/") {
			return err
		}
		s, err := os.ReadFile(at)
		if strings.Contains(string(s), strings.TrimSpace(text)) {
			b.t.Errorf("%s holds the hidden text", at)
		}
		return err
	}))
}

// backwards sorts ids as a page has commits of one second.
func backwards(ids ...string) []string {
	slices.Sort(ids)
	slices.Reverse(ids)
	return ids
}

// #964: a commit that a git dir of the snapshot holds and none of the base does is listed once, with its patch, whatever names it. What no
// branch, tag or HEAD reaches is in the first list.
func TestListed(t *testing.T) {
	for _, x := range []struct {
		name string
		run  func(b *box, hidden string) // makes the base and the rest, and checks the page
	}{
		{"a commit and a hard reset", func(b *box, w string) {
			b.repo("")
			b.reviewed()
			id := b.commit("", "b", w)
			b.git("", "reset", "-q", "--hard", "HEAD~1")
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 1, b.says("", id, added("b", w)), 0, "", 0))
		}},
		{"an amended commit", func(b *box, w string) {
			b.repo("")
			b.reviewed()
			old := b.commit("", "b", w)
			b.write("b", "harmless\n")
			b.git("", "commit", "-qa", "--amend", "-m", "again")
			id := b.git("", "rev-parse", "HEAD")
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 1, b.says("", old, added("b", w)), 1, b.says("", id, added("b", "harmless\n")), 0))
		}},
		{"a deleted branch, of which the log knows nothing", func(b *box, w string) {
			b.repo("")
			b.reviewed()
			b.git("", "checkout", "-qb", "side")
			id := b.commit("", "b", w)
			b.git("", "checkout", "-q", "main")
			b.git("", "branch", "-qD", "side")
			b.no(os.RemoveAll(b.at(".git/logs")))
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 1, b.says("", id, added("b", w)), 0, "", 0))
		}},
		{"a stash", func(b *box, w string) { stash(b, w, false) }},
		{"a dropped stash", func(b *box, w string) { stash(b, w, true) }},
		{"a merge with a file that no parent has", func(b *box, w string) {
			b.repo("")
			b.git("", "checkout", "-qb", "side")
			b.commit("", "s", "side\n")
			b.git("", "checkout", "-q", "main")
			b.commit("", "m", "main\n")
			b.reviewed()
			b.git("", "merge", "-q", "--no-commit", "side")
			b.write("evil", w)
			b.git("", "add", "evil")
			b.git("", "commit", "-qm", "a merge")
			id := b.git("", "rev-parse", "HEAD")
			b.git("", "reset", "-q", "--hard", "HEAD~1")
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 1, b.says("", id, added("evil", w), added("s", "side\n")), 0, "", 0))
		}},
		{"in a linked worktree", func(b *box, w string) {
			b.repo("")
			b.git("", "worktree", "add", "-q", "--detach", "tree")
			b.reviewed()
			hidden := b.commit("tree", "b", w)
			b.git("tree", "reset", "-q", "--hard", "HEAD~1")
			id := b.commit("tree", "c", "seen\n") // which only the HEAD of the worktree reaches
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 1, b.says("", hidden, added("b", w)), 0, "", 0),
				lists(".git/worktrees/tree", 0, "", 1, b.says("", id, added("c", "seen\n")), 0))
		}},
		{"in a submodule", func(b *box, w string) {
			b.no(os.Rename(b.ws, b.ws+"-else")) // where the submodule comes from is no part of the workspace
			b.no(os.Mkdir(b.ws, 0o755))
			else_ := &box{t: b.t, ws: b.ws + "-else"}
			else_.repo("")
			b.repo("")
			b.git("", "submodule", "add", "-q", else_.ws, "sub")
			b.git("", "commit", "-qm", "with a submodule")
			b.reviewed()
			id := b.commit("sub", "b", w)
			b.git("sub", "reset", "-q", "--hard", "HEAD~1")
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 0, "", 0, "", 0), lists(".git/modules/sub", 1, b.says("sub", id, added("b", w)), 0, "", 0))
		}},
		{"in a bare repo whose branch was forced back", func(b *box, w string) {
			b.repo("src")
			b.git("", "clone", "-q", "--bare", "src", "bare")
			b.reviewed()
			id := b.commit("src", "b", w)
			b.git("src", "push", "-q", "../bare", "main")
			b.git("src", "reset", "-q", "--hard", "HEAD~1")
			b.git("src", "push", "-qf", "../bare", "main")
			b.no(os.RemoveAll(b.at("src"))) // so that the commit is in one place alone
			h, _ := b.report()
			shows(b.t, h, 0, lists("bare", 1, b.says("bare", id, added("b", w)), 0, "", 0))
		}},
		{"a commit that nothing ever named", func(b *box, w string) {
			b.repo("")
			b.reviewed()
			blob := b.feed("", w, "hash-object", "-w", "--stdin")
			tree := b.feed("", "100644 blob "+blob+"\tb\n", "mktree")
			id := b.git("", "commit-tree", "-m", "none", tree)
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 1, b.says("", id, added("b", w)), 0, "", 0))
		}},
		{"on a branch, and before a reset of it", func(b *box, w string) {
			b.repo("")
			b.reviewed()
			hidden := b.commit("", "b", w)
			b.git("", "reset", "-q", "--hard", "HEAD~1")
			id := b.commit("", "c", "seen\n")
			h, _ := b.report()
			shows(b.t, h, 0, lists(".git", 1, b.says("", hidden, added("b", w)), 1, b.says("", id, added("c", "seen\n")), 0))
		}},
		{"on a branch that was cleared", func(b *box, w string) {
			b.repo("")
			b.reviewed()
			b.commit("", "b", w)
			signed := b.commit("", "b", "gone\n")
			id := b.commit("", "c", "on top\n")
			h, _ := b.report(strings.Repeat("ab", 20), signed) // the first one is of some other repo
			shows(b.t, h, 0, lists(".git", 0, "", 1, b.says("", id, added("c", "on top\n")), 2))
		}},
		{"in two repos", func(b *box, w string) {
			b.repo("a")
			b.git("", "clone", "-q", "a", "b")
			b.reviewed()
			id := b.commit("b", "b", w)
			b.git("b", "push", "-q", "../a", "main:side")
			b.git("b", "reset", "-q", "--hard", "HEAD~1")
			h, _ := b.report()
			// it is new in both, and a has it on a branch
			shows(b.t, h, 0, lists("a/.git", 0, "", 1, b.says("a", id, added("b", w)), 0), lists("b/.git", 0, "", 0, "", 0))
		}},
		{"on a branch in two repos", func(b *box, w string) {
			b.repo("a")
			b.git("", "clone", "-q", "a", "b")
			b.reviewed()
			id := b.commit("b", "b", w)
			b.git("b", "push", "-q", "../a", "main:side")
			b.no(os.Remove(b.at("b/b")))
			h, _ := b.report()
			shows(b.t, h, 0, lists("a/.git", 0, "", 1, b.says("a", id, added("b", w)), 0), lists("b/.git", 0, "", 0, "", 0))
		}},
		{"in a shallow clone", func(b *box, w string) { shallow(b, w, false) }},
		{"in a shallow clone after git gc", func(b *box, w string) { shallow(b, w, true) }},
		{"in a partial clone", func(b *box, w string) { partial(b, w, false) }},
		{"in a partial clone after git gc", func(b *box, w string) { partial(b, w, true) }},
		{"in a repo with a reftable", func(b *box, w string) { reftable(b, w, false) }},
		{"in a repo with a reftable after git gc", func(b *box, w string) { reftable(b, w, true) }},
		{"on a branch in the second of two repos, which nobody can read", func(b *box, w string) {
			b.repo("a")
			b.git("", "clone", "-q", "a", "b")
			b.reviewed()
			id := b.commit("b", "b", w)
			b.git("b", "push", "-q", "../a", "main:side")
			b.git("a", "update-ref", "-d", "refs/heads/side")
			b.no(os.Remove(b.at("b/b")))
			b.write("b/.git/refs/heads/main", id+"\n\n")
			h, _ := b.report()
			const head = "HEAD can't be read, so all that is staged counts as new\n"
			shows(b.t, h, 1, lists("a/.git", 1, lostRefs+b.says("a", id, added("b", w)), 0, "", 0), lists("b/.git", 0, head+"staged, "+added("b", w), 0, "", 0))
		}},
		{"in a repo beside one with refs that nobody can read", func(b *box, w string) {
			b.repo("a")
			b.repo("b")
			b.reviewed()
			id := b.commit("a", "b", w)
			b.git("a", "reset", "-q", "--hard", "HEAD~1")
			b.write("b/.git/refs/tags/x", "junk\n")
			h, _ := b.report()
			shows(b.t, h, 0, lists("a/.git", 1, b.says("a", id, added("b", w)), 0, "", 0), lists("b/.git", 0, "", 0, "", 0))
		}},
		{"in two repos with refs that nobody can read", func(b *box, w string) {
			b.repo("a")
			b.repo("b")
			b.reviewed()
			var want []string
			for _, dir := range []string{"a", "b"} {
				id := b.commit(dir, "b", w)
				b.git(dir, "reset", "-q", "--hard", "HEAD~1")
				want = append(want, lists(dir+"/.git", 1, lostRefs+b.says(dir, id, added("b", w)), 0, "", 0))
				b.write(dir+"/.git/refs/tags/x", "junk\n")
			}
			h, _ := b.report()
			shows(b.t, h, 0, want...)
		}},
		{"in a linked worktree with a HEAD that nobody can read", func(b *box, w string) {
			b.repo("main")
			b.git("main", "worktree", "add", "-q", "--detach", "../tree")
			b.reviewed()
			id := b.commit("tree", "b", w)
			first := lostRefs + b.says("tree", id, added("b", w))
			b.no(os.Remove(b.at("tree/b")))
			b.write("tree/.git", "gitdir: /workspace/main/.git/worktrees/tree\n") // as a task's git writes it
			b.write("main/.git/worktrees/tree/HEAD", "junk\n")
			h, _ := b.report()
			const head = "HEAD can't be read, so all that is staged counts as new\n"
			shows(b.t, h, 1, lists("main/.git", 1, first, 0, "", 0), lists("main/.git/worktrees/tree", 0, head+"staged, "+added("b", w), 0, "", 0))
		}},
		{"in a linked worktree of a repo that nobody can read", func(b *box, w string) {
			b.repo("main")
			b.git("main", "worktree", "add", "-q", "--detach", "../tree")
			b.reviewed()
			id := b.commit("tree", "b", w)
			b.git("tree", "reset", "-q", "--hard", "HEAD~1")
			first := lostRefs + b.says("tree", id, added("b", w))
			b.write("main/.git/refs/tags/x", "junk\n")
			b.write("main/.git/commondir", "nowhere\n")
			h, _ := b.report()
			shows(b.t, h, 0, "== main/.git unread: elsewhere commondir\n", lists("main/.git/worktrees/tree", 1, first, 0, "", 0))
			b.no(os.Remove(b.at("main/.git/commondir"))) // because each row is compared with itself
		}},
		{"above a commit that the base has without it", func(b *box, w string) {
			b.repo("src")
			hidden := b.commit("src", "b", w)
			b.commit("src", "b", "gone\n")
			b.git("", "clone", "-q", "--depth", "1", "file://"+b.at("src"), "repo")
			first := b.git("src", "rev-list", "--max-parents=0", "HEAD")
			b.no(os.Rename(b.at("src"), b.ws+"-src"))
			b.reviewed()
			b.git("repo", "fetch", "-q", "--unshallow", "file://"+b.ws+"-src")
			h, _ := b.report()
			shows(b.t, h, 0, lists("repo/.git", 0, "", 2, b.says("repo", first, added("a", "one\n"))+b.says("repo", hidden, added("b", w)), 0))
		}},
		{"a repo that moved", func(b *box, w string) {
			b.repo("a")
			b.commit("a", "b", w)
			b.git("a", "reset", "-q", "--hard", "HEAD~1")
			b.reviewed()
			b.no(os.Rename(b.at("a"), b.at("b")))
			h, _ := b.report()
			shows(b.t, h, 0, lists("b/.git", 0, "", 0, "", 0))
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			b, w := newBox(t), word()
			x.run(b, w)
			b.nowhere(w)
			h, _ := b.compare(b.ws, b.ws)
			for _, d := range h.Dirs {
				if d.Alone == nil || d.Alone.Commits+d.Other.Commits+d.Covered > 0 {
					t.Errorf("against itself: %+v", d)
				}
			}
		})
	}
}

// cloned makes repo a clone of a repo with two commits, which is no part of the workspace, and hides one on top. It is the ids of the last two.
func cloned(b *box, w string, gc bool, how ...string) (second, hidden string) {
	b.t.Helper()
	b.repo("src")
	second = b.commit("src", "a", "two\n")
	b.git("src", "config", "uploadpack.allowFilter", "true")
	b.git("", append(append([]string{"clone", "-q"}, how...), "file://"+b.at("src"), "repo")...)
	b.no(os.Rename(b.at("src"), b.ws+"-src"))
	hidden = b.commit("repo", "b", w)
	b.git("repo", "reset", "-q", "--hard", "HEAD~1")
	if gc {
		b.git("repo", "gc", "-q")
	}
	return second, hidden
}

func shallow(b *box, w string, gc bool) {
	b.t.Helper()
	second, hidden := cloned(b, w, gc, "--depth", "1")
	first := strings.Fields(b.git("repo", "cat-file", "-p", second))[3] // git itself says that it has no parent
	h, _ := b.report()
	shows(b.t, h, 0, lists("repo/.git", 1, b.says("repo", hidden, added("b", w)), 1,
		b.says("repo", second, "patch against the empty tree, because its first parent "+first+" isn't here", added("a", "two\n")), 0))
}

func partial(b *box, w string, gc bool) {
	b.t.Helper()
	second, hidden := cloned(b, w, gc, "--filter=blob:none")
	first := b.git("repo", "rev-list", "--max-parents=0", second)
	h, _ := b.report()
	// the clone took what the last commit has, and no older file. What the last one has is in the workspace too, so it doesn't count
	shows(b.t, h, 1, lists("repo/.git", 1, b.says("repo", hidden, added("b", w)), 2,
		b.says("repo", first, "add mode 0644, its content isn't here: a\n")+b.says("repo", second, "change its content isn't here: a\n"), 0))
}

func reftable(b *box, w string, gc bool) {
	b.t.Helper()
	b.git("", "init", "-q", "-b", "main", "--ref-format=reftable")
	first := b.commit("", "a", "one\n")
	b.reviewed()
	hidden := b.commit("", "b", w)
	b.git("", "reset", "-q", "--hard", "HEAD~1")
	id := b.commit("", "c", "seen\n")
	if gc {
		b.git("", "gc", "-q")
	}
	const head = "HEAD can't be read, so all that is staged counts as new\n"
	h, _ := b.report()
	shows(b.t, h, 1, lists(".git", 2, lostRefs+b.says("", hidden, added("b", w))+b.says("", id, added("c", "seen\n"))+head, 0, "", 0))
	h, _ = b.compare(b.t.TempDir(), b.ws)
	if h.Dirs[0].Alone.Commits != 3 || !strings.HasPrefix(h.Dirs[0].Alone.Text, lostRefs+"commit "+first+"\n") {
		b.t.Errorf("against nothing: %+v", h.Dirs[0].Alone)
	}
}

// stash hides a staged, a changed and a new file in a stash.
func stash(b *box, w string, dropped bool) {
	b.t.Helper()
	b.repo("")
	b.commit("", "c", "old\n")
	b.reviewed()
	b.write("staged", "1"+w)
	b.git("", "add", "staged")
	b.write("c", "2"+w)
	b.write("new", "3"+w)
	b.git("", "stash", "push", "-qu")
	id := b.git("", "rev-parse", "refs/stash")
	parents := strings.Fields(b.git("", "show", "-s", "--format=%P", id))
	if dropped {
		b.git("", "stash", "drop", "-q")
	}
	text := map[string]string{
		parents[1]: b.says("", parents[1], added("staged", "1"+w)),
		parents[2]: b.says("", parents[2], added("new", "3"+w)),
	}
	all := ""
	for _, id := range backwards(parents[1:]...) {
		all += text[id]
	}
	h, _ := b.report()
	shows(b.t, h, 0, lists(".git", 3, all+b.says("", id, changed("c", "old\n", "2"+w), added("staged", "1"+w)), 0, "", 0))
}
