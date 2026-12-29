package githistory

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/shown"
)

// #964: the page has what is staged and neither in HEAD's commit nor in the workspace, because the next commit takes it. It says nothing of
// what a file shows.
func TestStaged(t *testing.T) {
	const none = "staged, "
	for _, x := range []struct {
		name string
		run  func(b *box)
		text string
		not  int64
	}{
		{"a new file that was deleted, beside one that wasn't", func(b *box) {
			b.write("gone", "hidden\n")
			b.write("here", "seen\n")
			b.git("", "add", ".")
			b.no(os.Remove(b.at("gone")))
		}, none + added("gone", "hidden\n"), 0},
		{"a change that was undone in the file", func(b *box) {
			b.write("ci/x", "hidden\n")
			b.git("", "add", ".")
			b.write("ci/x", "ci/x\n")
		}, none + changed("ci/x", "ci/x\n", "hidden\n"), 0},
		{"a change under another one", func(b *box) {
			b.write("z", "hidden\n")
			b.git("", "add", ".")
			b.write("z", "later\n")
		}, none + changed("z", "z\n", "hidden\n"), 0},
		{"a file and a directory that only the index lacks", func(b *box) {
			b.git("", "rm", "-qr", "--cached", "docs", "z")
			b.no(os.Remove(b.at("docs/y")))
		}, none + "delete: docs/samples/x\n" + none + "delete: z\n", 0},
		{"files that nothing has any more", func(b *box) { b.git("", "rm", "-qr", "docs", "z") }, "", 0},
		{"a mode", func(b *box) {
			b.git("", "update-index", "--chmod=+x", "z")
		}, none + "change mode 0755, was 0644, same bytes: z\n", 0},
		{"a mode that the file has too", func(b *box) {
			b.no(os.Chmod(b.at("z"), 0o755))
			b.git("", "add", "z")
		}, "", 0},
		{"links", func(b *box) {
			b.no(os.Symlink("one", b.at("same")), os.Symlink("one", b.at("other")))
			b.git("", "add", ".")
			b.no(os.Remove(b.at("other")), os.Symlink("two", b.at("other")))
		}, none + "add link: other\n    to: one\n", 0},
		{"a link where the workspace has a file with that text", func(b *box) {
			b.no(os.Symlink("one", b.at("l")))
			b.git("", "add", ".")
			b.no(os.Remove(b.at("l")))
			b.write("l", "one")
		}, none + "add link: l\n    to: one\n", 0},
		{"a file for a directory, and a directory for a file", func(b *box) {
			b.git("", "rm", "-qr", "ci", "z")
			b.write("ci", "hidden\n")
			b.write("z/in", "hidden\n")
			b.git("", "add", ".")
			b.no(os.Remove(b.at("ci")), os.RemoveAll(b.at("z")))
			b.write("ci/x", "ci/x\n")
			b.write("z", "z\n")
		}, none + added("ci", "hidden\n") + none + "delete: ci/x\n" + none + "delete: z\n" + none + added("z/in", "hidden\n"), 0},
		{"a submodule at another commit", func(b *box) {
			b.repo("sub")
			b.git("", "add", "sub")
			b.git("", "commit", "-qm", "sub")
			b.commit("sub", "b", "x\n")
		}, "", 1}, // HEAD has the one that is staged, and its commit is new
		{"a submodule at a commit that it doesn't have now", func(b *box) {
			b.repo("sub")
			b.git("", "add", "sub")
			b.git("sub", "commit", "-q", "--allow-empty", "-m", "on")
		}, "", 1},
		{"a submodule as it is", func(b *box) {
			b.repo("sub")
			b.git("", "add", "sub")
		}, "", 0},
		{"a submodule whose git dir is elsewhere", func(b *box) {
			b.repo("sub")
			b.no(os.MkdirAll(b.at(".git/modules"), 0o755), os.Rename(b.at("sub/.git"), b.at(".git/modules/sub")))
			b.write("sub/.git", "gitdir: ../.git/modules/sub\n")
			b.git("", "add", "sub")
		}, "", 0},
		{"files that only one of two directories with this git dir has", func(b *box) {
			b.write("b", "seen\n")
			b.write("c", "seen\n")
			b.git("", "add", "b", "c")
			b.no(os.Mkdir(b.at("other"), 0o755), os.Rename(b.at("b"), b.at("other/b")))
			b.write("other/.git", "gitdir: ../.git\n")
		}, none + added("b", "seen\n") + none + added("c", "seen\n"), 0},
		{"a file that both of two directories with this git dir have", func(b *box) {
			b.write("b", "seen\n")
			b.git("", "add", "b")
			b.write("other/b", "seen\n")
			b.write("other/.git", "gitdir: ../.git\n")
		}, "", 0},
		{"a directory of HEAD that isn't here", func(b *box) {
			b.git("", "rm", "-q", "docs/y")
			b.no(os.Remove(b.at(".git/" + loose(b.git("", "rev-parse", "HEAD:docs")))))
		}, "directory that isn't here, content not shown: docs/\n", 1},
		{"no index at all", func(b *box) { // which is an empty one for git
			b.no(os.Remove(b.at(".git/index")), os.RemoveAll(b.at("ci")))
		}, none + "delete: docs/samples/x\n" + none + "delete: docs/y\n" + none + "delete: vendor/x\n" + none + "delete: z\n", 0},
		{"an index in a bare repo", func(b *box) {
			b.git("", "rm", "-qr", "docs", "z")
			b.write("b", "hidden\n")
			b.git("", "add", "b")
			b.no(os.Remove(b.at("b")), os.Rename(b.at(".git"), b.at("bare")))
		}, none + added("b", "hidden\n") + none + "delete: docs/samples/x\n" + none + "delete: docs/y\n" + none + "delete: z\n", 0},
		{"no index in a bare repo with a work tree beside it", func(b *box) {
			b.git("", "worktree", "add", "-q", "--detach", "tree")
			b.no(os.Remove(b.at(".git/index")), os.Rename(b.at(".git"), b.at("bare")))
			b.write("tree/.git", "gitdir: ../bare/worktrees/tree\n")
		}, "", 0},
		{"a file that git add -N announces where HEAD has one", func(b *box) {
			b.git("", "rm", "-q", "--cached", "z")
			b.git("", "add", "-N", "z")
		}, none + "delete: z\n" + none + "add mode 0644, 0 bytes: z\n", 0},
		{"an empty file that git add -N announces where HEAD has one", func(b *box) {
			b.write("empty", "")
			b.git("", "add", "empty")
			b.git("", "commit", "-qm", "empty")
			b.git("", "rm", "-q", "--cached", "empty")
			b.git("", "add", "-N", "empty")
		}, none + "delete: empty\n", 0},
		{"a file that is only announced, with the content of HEAD", func(b *box) {
			b.announce("docs/samples/x", false)
		}, none + "delete: docs/samples/x\n", 0},
		{"an empty index", func(b *box) {
			b.git("", "read-tree", "--empty")
			b.no(os.RemoveAll(b.at("ci")))
		}, none + "delete: docs/samples/x\n" + none + "delete: docs/y\n" + none + "delete: vendor/x\n" + none + "delete: z\n", 0},
		{"a large file", func(b *box) {
			b.write("large", strings.Repeat("0123456789abcde\n", 70_000))
			b.write("large and here", strings.Repeat("0123456789abcde\n", 70_001))
			b.git("", "add", ".")
			b.no(os.Remove(b.at("large")))
		}, "", 1},
		{"a file whose content isn't here", func(b *box) {
			b.write("gone", "hidden\n")
			b.write("here", "seen\n")
			b.git("", "add", ".")
			for _, name := range []string{"gone", "here"} {
				b.no(os.Remove(b.at(".git/" + loose(b.git("", "rev-parse", ":"+name)))))
			}
			b.no(os.Remove(b.at("gone")))
		}, none + "add mode 0644, its content isn't here: gone\n", 1},
		{"a HEAD that names nothing here", func(b *box) {
			b.put(".git/HEAD", []byte(strings.Repeat("ab", 20)+"\n"))
			b.git("", "rm", "-q", "--cached", "-r", "docs", "ci", "vendor")
			b.no(os.Remove(b.at("z")))
		}, "HEAD can't be read, so all that is staged counts as new\n" + none + added("z", "z\n"), 1},
		{"a branch without a commit", func(b *box) {
			b.git("", "checkout", "-q", "--orphan", "new")
			b.no(os.Remove(b.at("z")))
		}, none + added("z", "z\n"), 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			b.dirs("")
			b.reviewed()
			x.run(b)
			want := x.text
			switch x.name {
			case "a submodule at a commit that it doesn't have now":
				want = none + "add submodule, content not shown: sub\n    to: " + b.git("sub", "rev-parse", "HEAD~1") + "\n"
			case "a large file":
				s := sha256.Sum256([]byte(strings.Repeat("0123456789abcde\n", 70_000)))
				want = none + "add mode 0644, 1120000 bytes, sha256 " + hex.EncodeToString(s[:]) + ", content not shown: large\n"
			}
			h, said := b.report()
			if h.Dirs[0].Unread != "" {
				t.Fatal(said)
			}
			if d := h.Dirs[0]; d.Alone.Commits != 0 || !strings.HasSuffix(d.Alone.Text, want) || strings.Count(d.Alone.Text, none) != strings.Count(want, none) || h.NotShown != x.not {
				t.Errorf("%d commits, %d not shown, it says\n%swant\n%s%s", h.Dirs[0].Alone.Commits, h.NotShown, d.Alone.Text, want, said)
			}
		})
	}
}

// #964: git compares an index with the directory of the .git that leads to it, in a linked worktree and in a submodule too.
func TestStagedElsewhere(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.dirs("main")
	b.git("main", "worktree", "add", "-q", "--detach", "../tree")
	b.reviewed()
	for _, dir := range []string{"main", "tree"} {
		b.write(dir+"/gone", dir+"\n")
		b.write(dir+"/here", dir+"\n")
		b.git(dir, "add", ".")
		b.no(os.Remove(b.at(dir + "/gone")))
	}
	b.write("tree/.git", "gitdir: /workspace/main/.git/worktrees/tree\n") // as git has it in a task
	h, _ := b.report()
	shows(t, h, 0, lists("main/.git", 0, "staged, "+added("gone", "main\n"), 0, "", 0), lists("main/.git/worktrees/tree", 0, "staged, "+added("gone", "tree\n"), 0, "", 0))
}

// #964: a path that no git command stages shows too.
func TestStagedByHand(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.git("", "init", "-q", "-b", "main")
	b.write("xgit/hooks/post-checkout", "hidden\n")
	b.git("", "add", ".")
	b.no(os.RemoveAll(b.at("xgit")))
	b.resum(".git/index", func(s []byte) { s[strings.Index(string(s), "xgit/")] = '.' })
	h, _ := b.report()
	shows(t, h, 0, lists(".git", 0, "staged, "+added(".git/hooks/post-checkout", "hidden\n"), 0, "", 0))

	// a path in conflict at whose first stage is what HEAD has: the directory looks as in HEAD
	b = newBox(t)
	b.dirs("")
	b.reviewed()
	b.conflict("ci/x")
	b.conflict("docs/samples/x")
	h, _ = b.report()
	shows(t, h, 2, lists(".git", 0, "staged in conflict, content not shown: ci/x\nstaged in conflict, content not shown: docs/samples/x\n", 0, "", 0))
}

// #964: what a tag says shows, and what a tag or another ref names shows as a commit or has a line.
func TestTags(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.dirs("")
	b.git("", "tag", "-am", "an old one", "old")
	b.git("", "tag", "before", "HEAD:z")
	b.reviewed()
	head := b.git("", "rev-parse", "HEAD")
	hidden := b.git("", "commit-tree", "-m", "tagged alone", "HEAD^{tree}")
	b.git("", "tag", "-am", "a word", "one", hidden)
	b.git("", "tag", "-am", "of a tag", "two", "one")
	b.git("", "tag", "-am", "of a file", "file", "HEAD:z")
	b.git("", "tag", "-am", "of a directory", "directory", "HEAD:ci")
	b.git("", "tag", "-am", "deleted", "none", "HEAD")
	b.git("", "tag", "-am", strings.Repeat("0123456789abcde\n", 5000), "long", "HEAD")
	b.git("", "tag", "light", "HEAD:z")
	b.git("", "update-ref", "refs/some/dir", "HEAD:ci")
	b.put(".git/refs/heads/nothing", []byte(strings.Repeat("ab", 20)+"\n"))
	object := func(text string) string {
		return b.feed("", text, "hash-object", "-w", "--literally", "-t", "tag", "--stdin")
	}
	gone := object("object " + strings.Repeat("ab", 20) + "\ntype commit\ntag gone\ntagger T <t@x> 1 +0000\n\nof nothing\n")
	junk := object("junk\n")
	more := map[string]string{junk: " of nothing that git can read, content not shown", gone: " of something that isn't here, content not shown"}
	ids := []string{junk, gone}
	for name, says := range map[string]string{"one": "", "two": "", "file": " of a single file, content not shown", "directory": " of a directory, content not shown", "none": "",
		"long": ", the first 65536 of 80102 bytes"} {
		id := b.git("", "rev-parse", name)
		more[id], ids = says, append(ids, id)
	}
	b.git("", "tag", "-d", "none", "one") // only the tag of it leads to the hidden commit now
	slices.Sort(ids)
	text := ""
	for _, id := range ids {
		raw := b.git("", "cat-file", "tag", id) + "\n"
		text += "tag " + id + more[id] + ":\n" + shown.Indent(raw[:min(len(raw), 65536)])
	}
	text += "ref of something that isn't here, content not shown: refs/heads/nothing\nref of a directory, content not shown: refs/some/dir\n" +
		"ref of a single file, content not shown: refs/tags/light\n"
	h, _ := b.report()
	shows(t, h, 8, lists(".git", 0, text, 1, b.says("", hidden, "patch against the empty tree", added("ci/x", "ci/x\n"), added("docs/samples/x", "docs/samples/x\n"),
		added("docs/y", "docs/y\n"), added("vendor/x", "vendor/x\n"), added("z", "z\n")), 0))
	if head == hidden {
		t.Error("the commit is an old one")
	}

	// one that two repos have shows once
	b = newBox(t)
	b.repo("a")
	b.git("", "clone", "-q", "a", "b")
	b.reviewed()
	b.git("a", "tag", "-am", "a word", "one")
	b.git("b", "fetch", "-q", "--tags", "../a")
	id := b.git("b", "rev-parse", "one")
	h, _ = b.report()
	shows(t, h, 0, lists("a/.git", 0, "tag "+id+":\n"+shown.Indent(b.git("a", "cat-file", "tag", id)+"\n"), 0, "", 0), lists("b/.git", 0, "", 0, "", 0))
}

// #964: what there is no room for is counted.
func TestExtraRoom(t *testing.T) {
	b := newBox(t)
	b.repo("a")
	b.repo("b")
	b.reviewed()
	some, much := strings.Repeat("0123456789abcde\n", 200), strings.Repeat("0123456789abcde\n", 2000) // each line takes 22 bytes of an answer
	for _, dir := range []string{"a", "b"} {
		b.write(dir+"/0", much)
		for i := 1; i < 9; i++ {
			b.write(filepath.Join(dir, fmt.Sprint(i)), some)
		}
		b.git(dir, "add", ".")
		for i := range 9 {
			b.no(os.Remove(b.at(filepath.Join(dir, fmt.Sprint(i)))))
		}
	}
	lower(t, &maxText, 1<<20+40_000) // and half of what is left is for this
	h, _ := b.report()
	sum := sha256.Sum256([]byte(much))
	want := "staged, add mode 0644, 32000 bytes, sha256 " + hex.EncodeToString(sum[:]) + ", content not shown: 0\n"
	for i := 1; i < 5; i++ {
		want += "staged, " + added(fmt.Sprint(i), some)
	}
	const rest = "not shown, because there is no room here: %d more staged files, tags or refs\n"
	if h.Dirs[0].Alone.Text != want+fmt.Sprintf(rest, 4) || h.Dirs[1].Alone.Text != fmt.Sprintf(rest, 9) || h.NotShown != 1+4+9 {
		t.Errorf("%d not shown, and\n%s", h.NotShown, strings.ReplaceAll(h.Dirs[0].Alone.Text+h.Dirs[1].Alone.Text, "    +0123456789abcde\n", ""))
	}

	b = newBox(t)
	b.repo("")
	b.reviewed()
	b.git("", "tag", "-am", strings.Repeat("0123456789abcde\n", 5000), "long")
	id := b.git("", "rev-parse", "long")
	h, _ = b.report()
	shows(t, h, 1, lists(".git", 0, "tag "+id+", "+b.git("", "cat-file", "-s", id)+" bytes, content not shown\n", 0, "", 0))
}
