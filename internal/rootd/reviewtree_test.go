package rootd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/controlpaths"
	"agentbox/internal/escape"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/task"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"

	"golang.org/x/sys/unix"
)

// reviewLimit is a limit that no test's trees come near.
func reviewLimit(t *testing.T) *wsfs.Limit {
	return &wsfs.Limit{Ctx: t.Context(), Entries: wsfs.MaxEntries, Lines: wsfs.MaxLines}
}

// reviewOf reads the review of the tree at snap against the one at base, "" for the empty one, within l, and gives its page too. It asks
// no depcheck.
func reviewOf(t *testing.T, l *wsfs.Limit, base, snap string) (*reviewed, string, error) {
	t.Helper()
	return reviewBy(t, l, base, snap, counted)
}

// reviewBy is reviewOf with the report of check.
func reviewBy(t *testing.T, l *wsfs.Limit, base, snap string, check depCheck) (*reviewed, string, error) {
	t.Helper()
	var trees [2]attach.Tree
	for i, root := range []string{base, snap} {
		if root == "" {
			continue
		}
		var err error
		if trees[i], err = attach.ReviewTree(l, root); err != nil {
			return nil, "", err
		}
	}
	return pageOf(l, base, snap, trees, check)
}

// pageOf leaves out what the page says of the packages when none changed. The digest of a report is REPORT.
func pageOf(l *wsfs.Limit, base, snap string, trees [2]attach.Tree, check depCheck) (*reviewed, string, error) {
	p, err := readReview(l, base, snap, trees, nil, check)
	if err != nil {
		return nil, "", err
	}
	p.report = "REPORT"
	var b strings.Builder
	p.page(func(_, text string) error { b.WriteString(text); return nil })
	return p, strings.Replace(b.String(), "== dependency packages: 0 ==\nreport REPORT\n", "", 1), nil
}

// gitIn runs git in dir, without the maintenance that a commit leaves running in the background: that one keeps
// objects/maintenance.lock for a moment, one more file in the tree.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=agent", "-c", "user.email=agent@box", "-c", "commit.gpgsign=false", "-c", "maintenance.auto=false"}, args...)...)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TEMPLATE_DIR="+t.TempDir(),
		"GIT_AUTHOR_DATE=1798099000 +0000", "GIT_COMMITTER_DATE=1798099000 +0000")
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// putIn writes a file of mode 0644 at rel below root, with its dirs.
func putIn(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(content), 0o644))
}

// copied is a copy of the tree at root, in which no file keeps its inode number or its ctime.
func copied(t *testing.T, root string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "snap")
	if out, err := exec.Command("cp", "-Rp", root, to).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v: %s", err, out)
	}
	return to
}

const zeros = "0000000000000000000000000000000000000000"

// #165: a workspace with a change of each kind gives, byte for byte, this page, and these paths for the approval. The control path
// that sorts last comes before every other file. Each file whose content doesn't show has a twin whose text does: full.txt has 1
// MiB a side and over.txt a byte more, nul.txt holds a NUL and img/logo.png a byte that is no UTF-8. keep.txt, which didn't
// change, and same.txt, which was written again, aren't there.
func TestReviewPage(t *testing.T) {
	base := t.TempDir()
	must(t, os.Chmod(base, 0o755))
	full := strings.Repeat("0123456789abcde\n", 1<<16)
	logo := "\x89PNG\r\n\x1a\n"
	for rel, content := range map[string]string{
		"keep.txt": "keep\n", "same.txt": "same\n", "old.txt": "bye\n", "olddir/a": "a\n", "swap": "a file\n", "run.sh": "#!/bin/sh\n",
		"main.go":     "package main\n\nfunc main() {\n\tprintln(1)\n}\n",
		"docs/was.md": "was\n", "docs/now.md": "now\n", "z/CLAUDE.md": "be brief\n@../docs/was.md\n",
		"full.txt": full, "over.txt": full + "!", "nul.txt": "a\x00b\n", "img/logo.png": logo + "1",
		"became/a": "a\n", "became/b": "b\n", "olddir.txt": "bye\n", "img/was.png": logo,
	} {
		putIn(t, base, rel, content)
	}
	must(t, os.Symlink("main.go", filepath.Join(base, "link")))
	gitIn(t, base, "init", "-q", "-b", "main")
	gitIn(t, base, "commit", "-q", "--allow-empty", "-m", "first")

	snap := copied(t, base)
	in := func(rel string) string { return filepath.Join(snap, rel) }
	full2 := strings.TrimSuffix(full, "e\n") + "X\n"
	must(t, os.Remove(in("old.txt")), os.RemoveAll(in("olddir")), os.Remove(in("swap")), os.Remove(in("link")), os.Remove(in("same.txt")),
		os.RemoveAll(in("became")), os.Remove(in("olddir.txt")))
	for rel, content := range map[string]string{
		"same.txt": "same\n", "swap/in": "x\n", "main.go": "package main\n\nfunc main() {\n\tprintln(2)\n}\n",
		"z/CLAUDE.md": "be brief\n@../docs/now.md\n", ".vscode/tasks.json": `{"version":"2.0.0"}` + "\n",
		"full.txt": full2, "over.txt": full2 + "!", "nul.txt": "a\x00c\n", "img/logo.png": logo + "2", "new.txt": "new\n", "empty.txt": "", "open": "no newline",
		"became": "x\n", "became2.txt": "y\n", "img/was.png": "text\n",
	} {
		putIn(t, snap, rel, content)
	}
	must(t, os.Symlink("run.sh", in("link")), os.Chmod(in("run.sh"), 0o755), os.Mkdir(in("emptydir"), 0o755), unix.Mkfifo(in("pipe"), 0o644))
	next := gitIn(t, snap, "commit-tree", "-p", "main", "-m", "next", "main^{tree}")
	gitIn(t, snap, "update-ref", "refs/heads/next", next)

	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := treeDigest(snap)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	file := func(content string) string { return "-rw-r--r-- " + sumHex(content) }
	for _, c := range [][2]string{{".vscode", "dir drwxr-xr-x"}, {".vscode/tasks.json", file(`{"version":"2.0.0"}` + "\n")}, {"docs/now.md", file("now\n")},
		{"docs/was.md", ""}, {"z/CLAUDE.md", file("be brief\n@../docs/now.md\n")}} {
		fmt.Fprintf(h, "%q %q %t\n", c[0], c[1], c[1] != "")
	}
	fmt.Fprintf(h, "%q\n%s", ".git/: new at "+next+": refs/heads/next", digest)
	want := fmt.Sprintf(`== content not shown: 3 high-risk items ==
change 9 bytes, sha256 %[1]s, was 9 bytes, sha256 %[2]s: img/logo.png
change 5 bytes, sha256 %[8]s, was 8 bytes, sha256 %[9]s: img/was.png
change 1048577 bytes, sha256 %[3]s, was 1048577 bytes, sha256 %[4]s: over.txt
== changed control paths: 5 ==
add directory, mode 0755: .vscode/
add mode 0644, 20 bytes: .vscode/tasks.json
    @@ -0,0 +1,1 @@
    +{"version":"2.0.0"}
same bytes, now a control path: docs/now.md
    @@ -0,0 +1,1 @@
    +now
same bytes, no longer a control path: docs/was.md
change: z/CLAUDE.md
    @@ -1,2 +1,2 @@
     be brief
    -@../docs/was.md
    +@../docs/now.md
digest: %[5]s
== git: 1 ref moved, 1 new object; their content is not shown here ==
git dir, 1 new object, also changed logs: .git/
    new at %[6]s: refs/heads/next
== files ==
delete: became/
delete: became/a
delete: became/b
add mode 0644, 2 bytes: became
    @@ -0,0 +1,1 @@
    +x
add mode 0644, 2 bytes: became2.txt
    @@ -0,0 +1,1 @@
    +y
add mode 0644, 0 bytes: empty.txt
add directory, mode 0755: emptydir/
change: full.txt
    @@ -65533,4 +65533,4 @@
     0123456789abcde
     0123456789abcde
     0123456789abcde
    -0123456789abcde
    +0123456789abcdX
change 9 bytes, sha256 %[1]s, was 9 bytes, sha256 %[2]s, content not shown: img/logo.png
change 5 bytes, sha256 %[8]s, was 8 bytes, sha256 %[9]s, content not shown: img/was.png
change link: link
    to: run.sh
    was to: main.go
change: main.go
    @@ -1,5 +1,5 @@
     package main
     
     func main() {
    -→       println(1)
    +→       println(2)
     }
add mode 0644, 4 bytes: new.txt
    @@ -0,0 +1,1 @@
    +new
change: nul.txt
    @@ -1,1 +1,1 @@
    -a\u{0000}b
    +a\u{0000}c
delete: old.txt
delete: olddir/
delete: olddir/a
delete: olddir.txt
add mode 0644, 10 bytes: open
    @@ -0,0 +1,1 @@
    +no newline
    \ No newline at end of file
change 1048577 bytes, sha256 %[3]s, was 1048577 bytes, sha256 %[4]s, content not shown: over.txt
add FIFO, mode 0644: pipe
change mode 0755, was 0644, same bytes: run.sh
delete: swap
add directory, mode 0755: swap/
add mode 0644, 2 bytes: swap/in
    @@ -0,0 +1,1 @@
    +x
== git logs: 1 new line ==
log: .git/logs/refs/heads/next
    %[7]s %[6]s agent <agent@box> 1798099000 +0000
`, sumHex(logo+"2"), sumHex(logo+"1"), sumHex(full2+"!"), sumHex(full+"!"), hex.EncodeToString(h.Sum(nil)), next, zeros, sumHex("text\n"), sumHex(logo))
	if page != want {
		t.Errorf("the page:\n%s\nwant:\n%s\n%+v", page, want, p)
	}
	if want := `add 2 entries, 2 control paths: .vscode/
now a control path: docs/now.md
no longer a control path: docs/was.md
change z/CLAUDE.md
git dir, 1 ref moved, 1 new object: .git/
delete 3 entries: became/
add became
add became2.txt
add empty.txt
add 1 entries: emptydir/
change full.txt
change img/logo.png
change img/was.png
change link
change main.go
add new.txt
change nul.txt
delete old.txt
delete 2 entries: olddir/
delete olddir.txt
add open
change over.txt
add pipe
change run.sh
delete swap
add 2 entries: swap/`; p.diff != want {
		t.Errorf("the approval's paths:\n%s\nwant:\n%s", p.diff, want)
	}
	if got := [...]int64{p.added, p.changed, p.deleted, p.notShown, p.moves, p.objects}; got != [...]int64{11, 9, 8, 3, 1, 1} {
		t.Errorf("added, changed, deleted, not shown, moves, new objects: %v", got)
	}
	if p.digest != digest {
		t.Errorf("the tree digest %s, want %s", p.digest, digest)
	}
}

// movedLines is the lines of the page's git part that name what moved.
func movedLines(p *reviewed) (out []string) {
	for _, s := range p.git {
		for l := range strings.Lines(s) {
			if m, in := strings.CutPrefix(l, "    "); in {
				out = append(out, strings.TrimSuffix(m, "\n"))
			}
		}
	}
	return out
}

// #165: what a task does to refs, HEAD and the stash gives its exact lines and number of moves, though no file of the project
// changes: also in a submodule's git dir and a linked worktree's. The same repo copied gives nothing.
func TestReviewGitMoves(t *testing.T) {
	base, sub := t.TempDir(), t.TempDir()
	gitIn(t, sub, "init", "-q", "-b", "main")
	gitIn(t, sub, "commit", "-q", "--allow-empty", "-m", "of the submodule")
	gitIn(t, base, "init", "-q", "-b", "main")
	putIn(t, base, "a.txt", "one\n")
	gitIn(t, base, "add", ".")
	gitIn(t, base, "commit", "-qm", "first")
	gitIn(t, base, "branch", "old")
	gitIn(t, base, "-c", "protocol.file.allow=always", "submodule", "--quiet", "add", sub, "lib")
	gitIn(t, base, "commit", "-qm", "second")
	putIn(t, base, "a.txt", "two\n")
	gitIn(t, base, "stash", "push", "-qm", "half done")
	gitIn(t, base, "worktree", "add", "-q", "-b", "topic", "wt")
	putIn(t, base, "wt/.git", "gitdir: /workspace/.git/worktrees/wt\n") // as a task's git writes it
	one, two, stash := gitIn(t, base, "rev-parse", "old"), gitIn(t, base, "rev-parse", "main"), gitIn(t, base, "rev-parse", "stash")
	inLib := gitIn(t, sub, "rev-parse", "main")

	for _, c := range []struct {
		name string
		do   func(ws string)
		want []string
		only bool // no file and no control path changes
	}{
		{"nothing", func(string) {}, nil, true},
		{"a branch", func(ws string) { gitIn(t, ws, "update-ref", "refs/heads/next", one) }, []string{"new at " + one + ": refs/heads/next"}, true},
		{"a tag", func(ws string) { gitIn(t, ws, "tag", "v1", one) }, []string{"new at " + one + ": refs/tags/v1"}, true},
		{"HEAD", func(ws string) { putIn(t, ws, ".git/HEAD", "ref: refs/heads/old\n") }, []string{"moved from refs/heads/main to refs/heads/old: HEAD"}, true},
		{"a new stash entry", func(ws string) {
			putIn(t, ws, "a.txt", "three\n")
			gitIn(t, ws, "stash", "push", "-qm", "more")
		}, []string{"new stash entry at STASH: On main: more"}, true},
		{"a dropped stash entry", func(ws string) { gitIn(t, ws, "stash", "drop", "-q") }, []string{"gone stash entry, was at " + stash + ": On main: half done"}, true},
		{"a deleted branch", func(ws string) { gitIn(t, ws, "branch", "-qD", "old") }, []string{"gone, was at " + one + ": refs/heads/old"}, true},
		{"a branch of the submodule", func(ws string) { gitIn(t, ws+"/.git/modules/lib", "update-ref", "refs/heads/next", inLib) },
			[]string{"new at " + inLib + ": refs/heads/next"}, true},
		{"HEAD of the linked worktree", func(ws string) { putIn(t, ws, ".git/worktrees/wt/HEAD", two+"\n") },
			[]string{"moved from refs/heads/topic to " + two + ": HEAD"}, true},
		{"no .git any more", func(ws string) { must(t, os.RemoveAll(ws+"/.git")) }, nil, false},
	} {
		snap := copied(t, base)
		c.do(snap)
		p, page, err := reviewOf(t, reviewLimit(t), base, snap)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for i := range c.want {
			if head, tail, ok := strings.Cut(c.want[i], "STASH"); ok { // no other row asks git for a stash, which it may lack
				c.want[i] = head + gitIn(t, snap, "rev-parse", "stash") + tail
			}
		}
		moves := int64(len(c.want))
		if c.name == "no .git any more" { // each of the three is one line and one move
			moves = 3
			if want := "git dir, gone: .git/\ngit dir, gone: .git/modules/lib/\ngit dir, gone: .git/worktrees/wt/\n"; strings.Join(p.git, "") != want {
				t.Errorf("%s: %q", c.name, p.git)
			}
			h := sha256.New()
			for _, c := range p.control {
				attach.WriteState(h, c.rel, "", false)
			}
			digest, err := treeDigest(snap)
			must(t, err)
			fmt.Fprintf(h, "%q\n%q\n%q\n%s", ".git/: gone", ".git/modules/lib/: gone", ".git/worktrees/wt/: gone", digest)
			if want := hex.EncodeToString(h.Sum(nil)); p.controlDigest != want {
				t.Errorf("%s: the digest is %s, want %s", c.name, p.controlDigest, want)
			}
		}
		if got := movedLines(p); !slices.Equal(got, c.want) || p.moves != moves || c.only != (len(p.files)+len(p.control) == 0) || p.notShown != 0 {
			t.Errorf("%s: %d moves\n got %q\nwant %q\n%s", c.name, p.moves, got, c.want, page)
		}
	}
}

// #165: objects that no ref names are counted, though a commit of them shows nowhere else, and not those that the base has. A
// script that a task names like an object is none: it shows as a file.
func TestReviewHiddenCommit(t *testing.T) {
	base := t.TempDir()
	gitIn(t, base, "init", "-q", "-b", "main")
	putIn(t, base, "a.txt", "one\n")
	gitIn(t, base, "add", ".")
	gitIn(t, base, "commit", "-qm", "first") // three objects
	snap, out := copied(t, base), t.TempDir()
	putIn(t, out, "blob", "hidden\n")
	blob := gitIn(t, snap, "hash-object", "-w", filepath.Join(out, "blob"))
	id, err := hex.DecodeString(blob)
	must(t, err)
	putIn(t, out, "tree", "100644 hidden.txt\x00"+string(id))
	gitIn(t, snap, "commit-tree", "-m", "hidden", gitIn(t, snap, "hash-object", "-w", "-t", "tree", filepath.Join(out, "tree")))
	script := ".git/objects/ab/" + strings.Repeat("c", 38)
	putIn(t, snap, script, "#!/bin/sh\n")
	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	if want := "== git: 0 refs moved, 3 new objects; their content is not shown here ==\ngit dir, 3 new objects: .git/\n" +
		"== files ==\nadd mode 0644, 10 bytes: " + script + "\n    @@ -0,0 +1,1 @@\n    +#!/bin/sh\n"; page != want || p.objects != 3 || p.moves != 0 {
		t.Errorf("%d new objects, %d moves:\n%s\nwant:\n%s", p.objects, p.moves, page, want)
	}
}

// #165: a file that was written again with the same bytes isn't in a review, though its inode number and its ctime moved, by
// which a walk compares it first. Its neighbour with one other byte is. A link that was made again is as it was, but nobody can
// tell of a FIFO what it held, so it shows.
func TestReviewSameBytes(t *testing.T) {
	base := t.TempDir()
	putIn(t, base, "near.txt", "b\n")
	putIn(t, base, "same.txt", "a\n")
	must(t, os.Symlink("same.txt", filepath.Join(base, "link")), unix.Mkfifo(filepath.Join(base, "pipe"), 0o644))
	snap := copied(t, base)
	stamps := func(root string) (ino, ctime string) {
		must(t, wsfs.Walk(root, func(e wsfs.Entry) error {
			if e.Rel == "same.txt" {
				s, err := treediff.Stamp(e)
				ino, ctime, _ = strings.Cut(s, " ")
				return err
			}
			return nil
		}))
		return ino, ctime
	}
	for i := 0; ; i++ {
		for _, f := range []string{"near.txt", "same.txt"} {
			must(t, os.Remove(filepath.Join(snap, f)))
		}
		putIn(t, snap, "near.txt", "c\n")
		putIn(t, snap, "same.txt", "a\n")
		wasIno, was := stamps(base)
		ino, ctime := stamps(snap)
		if ino != "" && ino != wasIno && ctime != was {
			break
		}
		if i == 100 {
			t.Fatalf("same.txt: inode %s, was %s, ctime %s, was %s", ino, wasIno, ctime, was)
		}
		time.Sleep(time.Millisecond) // before Linux 6.13 the files of one tick have one ctime
	}
	_, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if want := "== files ==\nchange: near.txt\n    @@ -1,1 +1,1 @@\n    -b\n    +c\nchange FIFO: pipe\n"; err != nil || page != want {
		t.Errorf("%v\n%s\nwant:\n%s", err, page, want)
	}
}

// #165: no snapshot is the base of a first review, and a task can change the mode of its workspace's root as well: it shows unless
// it is as agentbox made it.
func TestReviewRoot(t *testing.T) {
	for _, c := range []struct {
		mode fs.FileMode
		want string
	}{
		{0o700, ""},
		{0o755, "== files ==\nchange directory, mode 0755, was 0700: ./\n"},
		{0o700 | fs.ModeSticky, "== files ==\nchange directory, mode 1700, was 0700: ./\n"},
	} {
		ws := t.TempDir()
		must(t, os.Chmod(ws, c.mode))
		if _, page, err := reviewOf(t, reviewLimit(t), "", ws); err != nil || page != c.want {
			t.Errorf("a root of mode %v: %v\n%s\nwant:\n%s", c.mode, err, page, c.want)
		}
	}
}

// #165: of git's own files a review has one line for a git dir, by the names that git gives them. One that was written again with
// the same bytes isn't in it, and one with other bytes or another mode is. The large ones are read last, so that what they take
// can't make the others count as changed.
func TestReviewGitLine(t *testing.T) {
	const none = "== git: 0 refs moved, 0 new objects; their content is not shown here ==\n"
	base, id, object, other := t.TempDir(), strings.Repeat("a", 40), "objects/aa/"+strings.Repeat("a", 38), "objects/aa/"+strings.Repeat("b", 38)
	line := func(msg string) string {
		return zeros + " " + id + " agent <agent@box> 1798099000 +0000\t" + msg + "\n"
	}
	shows := func(line string) string { return "    " + escape.Text(strings.TrimSuffix(line, "\n")) + "\n" }
	four, fetched := line("four"), id+"\t\tbranch 'two' of x\n"
	files := map[string]string{"HEAD": "ref: refs/heads/main\n", "refs/heads/main": id + "\n", "index": "DIRC, the old one", object: "x\x01 of an object",
		"logs/HEAD": line("one") + line("two") + line("three"), "logs/notes.txt": "one\ntwo\n", "FETCH_HEAD": id + "\t\tbranch 'one' of x\n"}
	for rel, content := range files {
		putIn(t, base, ".git/"+rel, content)
	}
	sums := func(content string) string { return fmt.Sprintf("%d bytes, sha256 %s", len(content), sumHex(content)) }
	shrunk, added := "change log, "+sums(four)+", was "+sums(files["logs/HEAD"]), "add log, "+sums(four)
	for _, c := range []struct {
		name string
		do   func(t *testing.T, ws, git string)
		want string
	}{
		{"each one written again", func(t *testing.T, _, git string) {}, ""},
		{"another index", func(t *testing.T, _, git string) { putIn(t, git, "index", "DIRC, the new one") }, none + "git dir, changed index: .git/\n"},
		{"the index with another mode", func(t *testing.T, _, git string) { must(t, os.Chmod(git+"/index", 0o600)) }, none + "git dir, changed index: .git/\n"},
		{"a directory with another mode", func(t *testing.T, _, git string) { must(t, os.Chmod(git+"/logs", 0o700)) }, none + "git dir, changed logs: .git/\n"},
		{"an object with another mode, and no index", func(t *testing.T, _, git string) { must(t, os.Chmod(git+"/"+object, 0o444), os.Remove(git+"/index")) },
			none + "git dir, changed index and objects: .git/\n"},
		{"a new object for an old one", func(t *testing.T, _, git string) {
			must(t, os.Remove(git+"/"+object))
			putIn(t, git, other, "x\x01 of another one")
		}, "== git: 0 refs moved, 1 new object; their content is not shown here ==\ngit dir, 1 new object: .git/\n"},
		{"a new object, and an old one with another mode", func(t *testing.T, _, git string) {
			must(t, os.Chmod(git+"/"+object, 0o444))
			putIn(t, git, other, "x\x01 of another one")
		}, "== git: 0 refs moved, 1 new object; their content is not shown here ==\ngit dir, 1 new object, also changed objects: .git/\n"},
		{"a new ref", func(t *testing.T, _, git string) { putIn(t, git, "refs/heads/x", id+"\n") },
			"== git: 1 ref moved, 0 new objects; their content is not shown here ==\ngit dir: .git/\n    new at " + id + ": refs/heads/x\n"},
		{"a new ref, and an old one with another mode", func(t *testing.T, _, git string) {
			must(t, os.Chmod(git+"/refs/heads/main", 0o600))
			putIn(t, git, "refs/heads/x", id+"\n")
		}, "== git: 1 ref moved, 0 new objects; their content is not shown here ==\ngit dir, changed refs: .git/\n    new at " + id + ": refs/heads/x\n"},
		{"a new ref, and its directory with another mode", func(t *testing.T, _, git string) {
			putIn(t, git, "refs/heads/x", id+"\n")
			must(t, os.Chmod(git+"/refs/heads", 0o700))
		}, "== git: 1 ref moved, 0 new objects; their content is not shown here ==\ngit dir, changed refs: .git/\n    new at " + id + ": refs/heads/x\n"},
		{"a ref that moved and has another mode", func(t *testing.T, _, git string) {
			putIn(t, git, "refs/heads/main", strings.Repeat("b", 40)+"\n")
			must(t, os.Chmod(git+"/refs/heads/main", 0o600))
		}, "== git: 1 ref moved, 0 new objects; their content is not shown here ==\ngit dir, changed refs: .git/\n" +
			"    moved from " + id + " to " + strings.Repeat("b", 40) + ": refs/heads/main\n"},
		{"a log that only lost a line", func(t *testing.T, _, git string) { putIn(t, git, "logs/HEAD", line("one")+line("three")) }, none + "git dir, changed logs: .git/\n"},
		{"files that are no logs of git's", func(t *testing.T, _, git string) {
			putIn(t, git, "logs/HEAD", line("one")+"make evil\n") // it lost two lines, too
			putIn(t, git, "logs/notes.txt", "one\n")
			putIn(t, git, "logs/refs/heads/x", "#!/bin/sh\n")
			putIn(t, git, "FETCH_HEAD", "two\n")
		}, "== files ==\nchange: .git/FETCH_HEAD\n    @@ -1,1 +1,1 @@\n    -" + strings.TrimPrefix(shows(files["FETCH_HEAD"]), "    ") + "    +two\n" +
			"change: .git/logs/HEAD\n    @@ -1,3 +1,2 @@\n     " + strings.TrimPrefix(shows(line("one")), "    ") + "    -" + strings.TrimPrefix(shows(line("two")), "    ") +
			"    -" + strings.TrimPrefix(shows(line("three")), "    ") + "    +make evil\n" +
			"change: .git/logs/notes.txt\n    @@ -1,2 +1,1 @@\n     one\n    -two\n" +
			"add mode 0644, 10 bytes: .git/logs/refs/heads/x\n    @@ -0,0 +1,1 @@\n    +#!/bin/sh\n"},
		{"code where a branch can have that name", func(t *testing.T, _, git string) { putIn(t, git, "refs/heads/node_modules/evil/index.js", "evil()\n") },
			"== git: 1 ref moved, 0 new objects; their content is not shown here ==\ngit dir: .git/\n    can't be read as git writes it, so it counts as moved: refs/heads/node_modules/evil/index.js\n" +
				"== files ==\nadd mode 0644, 7 bytes: .git/refs/heads/node_modules/evil/index.js\n    @@ -0,0 +1,1 @@\n    +evil()\n"},
		{"a file that git names for what it fetched", func(t *testing.T, _, git string) { putIn(t, git, "FETCH_HEAD", fetched) },
			none + "git dir, changed *HEAD files: .git/\n== git logs: 1 new line ==\nlog: .git/FETCH_HEAD\n" + shows(fetched)},
		{"a new log and a new object", func(t *testing.T, _, git string) {
			putIn(t, git, "logs/refs/heads/main", four)
			putIn(t, git, other, "x\x01 of another one")
		}, "== git: 0 refs moved, 1 new object; their content is not shown here ==\ngit dir, 1 new object, also changed logs: .git/\n" +
			"== git logs: 1 new line ==\nlog: .git/logs/refs/heads/main\n" + shows(four)},
		{"a new log with no room for its text", func(t *testing.T, _, git string) {
			lower(t, &reviewText, 8)
			putIn(t, git, "logs/refs/heads/main", four)
			putIn(t, git, "logs/HEAD", four)
		}, "== content not shown: 2 high-risk items ==\n" + shrunk + ": .git/logs/HEAD\n" + added + ": .git/logs/refs/heads/main\n" + none +
			"git dir, changed logs: .git/\n== git logs: 0 new lines ==\n" + shrunk + ", content not shown: .git/logs/HEAD\n" + added + ", content not shown: .git/logs/refs/heads/main\n"},
		{"a new git dir", func(t *testing.T, ws, _ string) {
			for rel, content := range files {
				putIn(t, ws, "app/.git/"+rel, content)
			}
		}, "== changed control paths: 1 ==\nadd directory, mode 0755: app/.git/\ndigest: \n" +
			"== git: 2 refs moved, 1 new object; their content is not shown here ==\nnew git dir, 1 new object, also new *HEAD files, index and logs: app/.git/\n" +
			"    new at refs/heads/main: HEAD\n    new at " + id + ": refs/heads/main\n== files ==\nadd directory, mode 0755: app/\n" +
			"add mode 0644, 8 bytes: app/.git/logs/notes.txt\n    @@ -0,0 +1,2 @@\n    +one\n    +two\n" +
			"== git logs: 4 new lines ==\nlog: app/.git/FETCH_HEAD\n" + shows(files["FETCH_HEAD"]) + "log: app/.git/logs/HEAD\n" + shows(line("one")) + shows(line("two")) + shows(line("three"))},
		{"an index too large for what may still be read", func(t *testing.T, _, git string) {
			lower(t, &reviewContent, 10_000)
			putIn(t, git, "index", "DIRC"+strings.Repeat("x", 10_000))
		}, none + "git dir, changed index: .git/\n"},
		{"a log more than may be looked at", func(t *testing.T, _, git string) { // the content of the control paths is read after it
			lower(t, &reviewContent, int64(8*len(files["FETCH_HEAD"]+files["FETCH_HEAD"]+files["logs/HEAD"]+four))) // up to the next one's
			must(t, os.Remove(git+"/logs/HEAD"))
			putIn(t, git, "logs/refs/heads/main", four)
			putIn(t, git, "logs/refs/heads/next", four)
		}, none + "git dir, changed logs: .git/\n== files ==\nadd mode 0644, " + fmt.Sprint(len(four)) + " bytes: .git/logs/refs/heads/next\n    @@ -0,0 +1,1 @@\n    +" +
			strings.TrimPrefix(shows(four), "    ") + "== git logs: 1 new line ==\nlog: .git/logs/refs/heads/main\n" + shows(four)},
	} {
		t.Run(c.name, func(t *testing.T) {
			snap := copied(t, base)
			c.do(t, snap, filepath.Join(snap, ".git"))
			p, page, err := reviewOf(t, reviewLimit(t), base, snap)
			if err != nil {
				t.Fatal(err)
			}
			if page = strings.Replace(page, ControlsLast+p.controlDigest, ControlsLast, 1); page != c.want {
				t.Errorf("%s\nwant:\n%s", page, c.want)
			}
		})
	}
}

// #165: a file that is one of git's own now, and was none in the base, shows what it was, as any other file does.
func TestReviewBecameGits(t *testing.T) {
	id := strings.Repeat("a", 40)
	log, object := zeros+" "+id+" agent <agent@box> 1798099000 +0000\n", "objects/aa/"+strings.Repeat("a", 38)
	lost := func(rel string) string { return "change: " + rel + "\n    @@ -1,2 +1,1 @@\n     " + log + "    -" }
	for _, c := range []struct {
		name, rel, was, is string
		objects            int64
		want               string
	}{
		{"a log with a line that git doesn't write", ".git/logs/HEAD", log + "a note\n", log, 0, lost(".git/logs/HEAD") + "a note\n"},
		{"a script with an object's name", ".git/" + object, "#!/bin/sh\n", "x\x01\xff", 1, "change 3 bytes, sha256 " + sumHex("x\x01\xff") + ", was 10 bytes, sha256 " +
			sumHex("#!/bin/sh\n") + ", content not shown: .git/" + object + "\n"},
		{"HEAD that was a link", ".git/HEAD", "-> refs/heads/main", "ref: refs/heads/main\n", 0, "change now a file, mode 0644, was a link: .git/HEAD\n    was to: refs/heads/main\n" +
			"    @@ -0,0 +1,1 @@\n    +ref: refs/heads/main\n"},
		{"a log of what is a git dir only now", "bare/logs/HEAD", log + log, log, 0, lost("bare/logs/HEAD") + log},
		{"a log of what was in another git dir", ".git/logs/refs/heads/old/index", log + log, log, 0, lost(".git/logs/refs/heads/old/index") + log},
	} {
		base := t.TempDir()
		putIn(t, base, "app/a.txt", "one\n")
		putIn(t, base, ".git/index", "DIRC")
		putIn(t, base, "old/.git", "gitdir: ../.git/logs/refs/heads/old\n")
		if to, link := strings.CutPrefix(c.was, "-> "); link {
			must(t, os.Symlink(to, filepath.Join(base, c.rel)))
		} else {
			putIn(t, base, c.rel, c.was)
		}
		snap := copied(t, base)
		must(t, os.Remove(filepath.Join(snap, c.rel)))
		putIn(t, snap, c.rel, c.is)
		must(t, os.Remove(filepath.Join(snap, "old/.git")))
		putIn(t, snap, "app/.git", "gitdir: ../bare\n")
		p, page, err := reviewOf(t, reviewLimit(t), base, snap)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		_, files, _ := strings.Cut(page, "== files ==\n")
		if files != c.want || p.objects != c.objects || len(p.logs) != 0 {
			t.Errorf("%s: %d objects, files\n%s\nwant %d and\n%s\nthe page\n%s", c.name, p.objects, files, c.objects, c.want, page)
		}
	}
}

// #165: once a review has ended it reads no more of the file that it is in, which can have 8 GiB, and it opens no other one. That
// holds after a file of which it reads nothing too.
func TestReviewStopsInAFile(t *testing.T) {
	ctx, end := context.WithCancelCause(t.Context())
	l := reviewLimit(t)
	l.Ctx = ctx
	r, reads := &reading{l: l, buf: make([]byte, 1<<10)}, 0
	_, err := r.compare("a.bin", nil, &blob{reviewFile + 1, stopping{endless{}, func() error {
		if reads++; reads == 3 {
			end(errStopping)
		}
		return nil
	}}}, aDiff)
	if !errors.Is(err, errStopping) || reads != 3 {
		t.Errorf("%v after %d reads", err, reads)
	}
	r.roots[1] = t.TempDir()
	putIn(t, r.roots[1], "b.bin", "x")
	r.content = reviewContent // so it isn't read
	r.jobs = []job{{rel: "b.bin", class: project, in: [2]bool{1: true}}, {rel: "none", class: project, in: [2]bool{1: true}}}
	if err := r.readJobs(); !errors.Is(err, errStopping) {
		t.Errorf("after a file that is too large to be read: %v", err)
	}
}

// endless is a file of zeros without an end.
type endless struct{}

func (endless) Read(b []byte) (int, error) { clear(b); return len(b), nil }

// #165: what a review keeps of the files that it reads after its walk counts in the 64 MiB of that walk: 1,500 files that were
// touched, with paths of 50,000 bytes, are too many for it.
func TestReviewManyTouched(t *testing.T) {
	was, n := treediff.Stamp, 0
	t.Cleanup(func() { treediff.Stamp = was })
	treediff.Stamp = func(wsfs.Entry) (string, error) { n++; return fmt.Sprint(n), nil } // each time another one
	ws := t.TempDir()
	at, err := os.OpenRoot(ws)
	must(t, err)
	for range 200 {
		name := strings.Repeat("d", 249)
		must(t, at.Mkdir(name, 0o755))
		in, err := at.OpenRoot(name)
		must(t, err, at.Close())
		at = in
	}
	defer at.Close()
	for i := range 1500 {
		f, err := at.Create(fmt.Sprintf("%05d", i))
		must(t, err, f.Close())
	}
	if p, _, err := reviewOf(t, reviewLimit(t), ws, ws); err == nil || !strings.HasSuffix(err.Error(), wsfs.TooMany) {
		t.Errorf("%v, %+v", err, p)
	}
}

// #165: what a review says of an entry beside its content. An attribute's name and value end their lines, escaped, and a value
// shows whole, however long it is. A path with more than 1 MiB of them has no review.
func TestReviewSaid(t *testing.T) {
	owner := [2]uint32{2003, 2003}
	of := func(mode fs.FileMode, target string, attrs ...string) *meta {
		m := &meta{mode: mode, uid: owner[0], gid: owner[1], target: target}
		for i := 0; i < len(attrs); i += 2 {
			must(t, m.attr(attrs[i], []byte(attrs[i+1])))
		}
		return m
	}
	root := func(m *meta) *meta { m.uid, m.gid = 0, 0; return m }
	names := func(n uint64, m *meta) *meta { m.links = n; return m } // as a control path's file has them
	const dir, link, hostile = fs.ModeDir | 0o755, fs.ModeSymlink | 0o777, "\x1b[2J\u202e\n== files ==\xff"
	safe := must1(escape.String(hostile))
	for _, c := range []struct {
		name        string
		old, new    *meta
		words, more string
		same        bool
	}{
		{name: "nothing", old: of(0o644, "", "user.a", "1"), new: of(0o644, "", "user.a", "1"), same: true},
		{name: "a new file", new: of(0o644, ""), words: "mode 0644"},
		{name: "a new file of root's", new: root(of(0o644, "")), words: "mode 0644, owner 0:0"},
		{name: "setuid", old: of(0o755, ""), new: of(0o755|fs.ModeSetuid, ""), words: "mode 4755, was 0755"},
		{name: "setgid", old: of(dir, ""), new: of(dir|fs.ModeSetgid, ""), words: "directory, mode 2755, was 0755"},
		{name: "sticky", old: of(dir|fs.ModeSticky, ""), new: of(dir, ""), words: "directory, mode 0755, was 1755"},
		{name: "owner", old: of(0o644, ""), new: root(of(0o644, "")), words: "owner 0:0, was 2003:2003"},
		{name: "a second name", old: names(1, of(0o644, "")), new: names(2, of(0o600, "")), words: "mode 0600, was 0644, 2 hard links, was 1"},
		{name: "one name again", old: names(2, of(0o644, "")), new: names(1, of(0o644, "")), words: "1 hard link, was 2"},
		{name: "two names as before", old: names(2, of(0o644, "")), new: names(2, of(0o644, "")), words: "2 hard links", same: true},
		{name: "a new file with two names", new: names(2, of(0o644, "")), words: "mode 0644, 2 hard links"},
		{name: "a new file with one", new: names(1, of(0o644, "")), words: "mode 0644"},
		{name: "a new link", new: of(link, hostile), words: "link", more: "    to: !" + safe + "\n"},
		{name: "a moved link", old: of(link, "a"), new: of(link, hostile), words: "link", more: "    to: !" + safe + "\n    was to: a\n"},
		{name: "a file for a link", old: of(link, "a"), new: of(0o600, ""), words: "now a file, mode 0600, was a link", more: "    was to: a\n"},
		{name: "a FIFO for a directory", old: of(dir, ""), new: of(fs.ModeNamedPipe|0o644, ""), words: "now a FIFO, mode 0644, was a directory"},
		{name: "a new socket", new: of(fs.ModeSocket|0o600, ""), words: "socket, mode 0600"},
		{name: "a new device", new: of(fs.ModeDevice|fs.ModeCharDevice|0o600, ""), words: "device, mode 0600"},
		{name: "attributes", old: of(0o644, "", "user.gone", "1", "user.same", "2", "user.was", "3"), new: of(0o644, "", "user."+hostile, hostile, "user.same", "2", "user.was", "4"), words: "attributes",
			more: "    attribute, new: !user." + safe + "\n        " + fmt.Sprint(len(hostile)) + " bytes: " + safe + "\n    attribute, changed: user.was\n        1 byte: 4\n    attribute, gone: user.gone\n"},
		{name: "one that reads as if escaped", new: of(0o644, "", `user.\u{41}`, `\u{41}`), words: "mode 0644", more: "    attribute, new: !user.\\u{005C}u{41}\n        6 bytes: \\u{005C}u{41}\n"},
		{name: "a long value that differs at its end", old: of(0o644, "", "user.a", strings.Repeat("x", 9000)+"y"), new: of(0o644, "", "user.a", strings.Repeat("x", 9000)+"z"), words: "attributes",
			more: "    attribute, changed: user.a\n        9001 bytes: " + strings.Repeat("x", 9000) + "z\n"},
	} {
		if words, more, moved := said(c.old, c.new, owner); words != c.words || more != c.more || moved == c.same {
			t.Errorf("%s: %q, %v, and below it\n%s\nwant %q\n%s", c.name, words, moved, more, c.words, c.more)
		}
	}
	if got, want := linkTo(hostile), "    to: !"+safe+"\n"; got != want {
		t.Errorf("a link that is as it was: %q, want %q", got, want)
	}
	full := of(0o644, "", "user.a", strings.Repeat("x", 1<<20-12), "user.b", "") // 1 MiB with the names
	if err := full.attr("", []byte{0}); err != unix.E2BIG {
		t.Errorf("attributes of more than 1 MiB: %v", err)
	}
}

// #165: a second name for a control path lets a task change it later by another path, so it shows. One for any other file is only
// a new file. A control path with two names shows again once a task touched it, because it can have another second name then.
func TestReviewSecondName(t *testing.T) {
	base := t.TempDir()
	putIn(t, base, "CLAUDE.md", "be brief\n")
	putIn(t, base, "a.txt", "one\n")
	snap := copied(t, base)
	must(t, os.Link(filepath.Join(snap, "CLAUDE.md"), filepath.Join(snap, "notes.md")), os.Link(filepath.Join(snap, "a.txt"), filepath.Join(snap, "b.txt")))
	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	if want := "== changed control paths: 1 ==\nchange 2 hard links, was 1, same bytes: CLAUDE.md\ndigest: " + p.controlDigest + "\n== files ==\n" +
		"add mode 0644, 4 bytes: b.txt\n    @@ -0,0 +1,1 @@\n    +one\nadd mode 0644, 9 bytes: notes.md\n    @@ -0,0 +1,1 @@\n    +be brief\n"; page != want {
		t.Errorf("%s\nwant:\n%s", page, want)
	}
	if _, page, err := reviewOf(t, reviewLimit(t), snap, snap); err != nil || page != "" {
		t.Errorf("two names, and nothing touched: %v\n%s", err, page)
	}
	base, snap = snap, copied(t, snap)
	must(t, os.Remove(filepath.Join(snap, "notes.md")), os.Link(filepath.Join(snap, "CLAUDE.md"), filepath.Join(snap, "todo.md")))
	p, page, err = reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	if want := "== changed control paths: 1 ==\nchange 2 hard links, same bytes: CLAUDE.md\ndigest: " + p.controlDigest + "\n== files ==\n" +
		"delete: notes.md\nadd mode 0644, 9 bytes: todo.md\n    @@ -0,0 +1,1 @@\n    +be brief\n"; page != want || !strings.HasPrefix(p.diff, "change CLAUDE.md\n") {
		t.Errorf("another second name:\n%s\nwant:\n%s\nthe approval has:\n%s", page, want, p.diff)
	}
}

// #165: each control file is compared in full. What the walk and the manifests have of one can be as it was, though a task changed
// it: in the clock's same tick, or in what neither of them holds. One that is too large for that is listed each time, and as a
// change only if the walk or its mode says so.
func TestReviewControlInFull(t *testing.T) {
	was := treediff.Stamp
	t.Cleanup(func() { treediff.Stamp = was })
	treediff.Stamp = func(wsfs.Entry) (string, error) { return "", nil }
	review := func(name string, change func(p string) error) (*reviewed, string) {
		base := t.TempDir()
		putIn(t, base, "CLAUDE.md", "be brief\n")
		snap := copied(t, base)
		must(t, change(filepath.Join(snap, "CLAUDE.md")))
		tree, err := attach.ReviewTree(reviewLimit(t), snap)
		must(t, err)
		p, page, err := pageOf(reviewLimit(t), base, snap, [2]attach.Tree{tree, tree}, counted)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return p, page
	}
	nothing := func(string) error { return nil }
	for _, c := range []struct {
		name, line string
		change     func(p string) error
	}{
		{"nothing", "", nothing},
		{"a byte", "\nchange: CLAUDE.md\n    @@ -1,1 +1,1 @@\n    -be brief\n    +be_brief\n", func(p string) error { return os.WriteFile(p, []byte("be_brief\n"), 0o644) }},
		{"setuid", "\nchange mode 4644, was 0644, same bytes: CLAUDE.md\n", func(p string) error { return os.Chmod(p, 0o644|fs.ModeSetuid) }},
		{"a second name", "\nchange 2 hard links, was 1, same bytes: CLAUDE.md\n", func(p string) error { return os.Link(p, p+".too") }},
	} {
		if _, page := review(c.name, c.change); !strings.Contains(page, c.line) || c.line == "" && page != "" {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, page, c.line)
		}
	}
	lower(t, &reviewContent, 17) // a byte less than both sides have
	for _, c := range []struct {
		name, line, diff string
		changed          int64
		change           func(p string) error
	}{
		{"nothing, but too large", "too large to compare, 9 bytes", "too large to compare: CLAUDE.md", 0, nothing},
		{"setuid, and too large", "change mode 4644, was 0644, 9 bytes, was 9 bytes", "change CLAUDE.md", 1, func(p string) error { return os.Chmod(p, 0o644|fs.ModeSetuid) }},
		{"touched, and too large", "change 9 bytes, was 9 bytes", "change CLAUDE.md", 1, func(string) error { treediff.Stamp = was; return nil }},
	} {
		p, page := review(c.name, c.change)
		want := "== content not shown: 1 high-risk item ==\n" + c.line + ": CLAUDE.md\n== changed control paths: 1 ==\n" + c.line + ", content not shown: CLAUDE.md\ndigest: " + p.controlDigest + "\n"
		if page != want || p.diff != c.diff || p.changed != c.changed {
			t.Errorf("%s: %d changed, the approval has %q\n%s\nwant:\n%s", c.name, p.changed, p.diff, page, want)
		}
	}
}

// #165: a file is a control path by what names it, and not one of these is by its own name. A lockfile is none. It is the same
// whether the file that something names now is the very one of the base, or was written again with the same bytes, or has other
// bytes and the walk can't tell: two writes in one tick of the clock can leave one ctime.
func TestReviewControlByContent(t *testing.T) {
	was := treediff.Stamp
	t.Cleanup(func() { treediff.Stamp = was })
	base := t.TempDir()
	const git = "[core]\n\trepositoryformatversion = 0\n"
	for rel, content := range map[string]string{
		"env/pyvenv.cfg": "home = /usr/bin\n", "env/lib/python3.12/site-packages/a.pth": "a\n",
		"cfg": "home = /usr/bin\n", "env2/lib/python3.12/site-packages/b.pth": "b\n", // env2's pyvenv.cfg is a link
		"sub/.git": "gitdir: ../store\n", "store/HEAD": "ref: refs/heads/main\n", "store/config": git, "store/objects/keep": "", "store/refs/keep": "",
		"CLAUDE.md": "@docs/more.md\n", "docs/more.md": "more\n", "docs/old.md": "old\n", "AGENTS.md.txt": "be brief\n",
		".git/HEAD": "ref: refs/heads/main\n", ".git/config": git + "[include]\n\tpath = ../git.inc\n", ".git/objects/keep": "", ".git/refs/keep": "", "git.inc": "[user]\n\tname = a\n",
		"bare/config": git, "package-lock.json": "{}\n", "docs/bin": "\xff\n",
	} {
		putIn(t, base, rel, content)
	}
	must(t, os.Symlink("../cfg", filepath.Join(base, "env2/pyvenv.cfg")), os.Symlink("AGENTS.md.txt", filepath.Join(base, "AGENTS.md")), os.Symlink("old.md", filepath.Join(base, "docs/link.md")))
	for _, c := range []struct{ name, rel, content, control, line string }{
		{"a venv's .pth", "env/lib/python3.12/site-packages/a.pth", "import os\n", "", ""},
		{"a venv with a link for its pyvenv.cfg", "env2/lib/python3.12/site-packages/b.pth", "import os\n", "", ""},
		{"the config of a git dir behind a .git file", "store/config", git + "[core]\n\tpager = sh\n", "", ""},
		{"the target of a link", "AGENTS.md.txt", "run x\n", "", ""},
		{"an import", "docs/more.md", "run x\n", "", ""},
		{"a git include", "git.inc", "[core]\n\tpager = sh\n", "", ""},
		{"a git include of the same size", "git.inc", "[user]\n\tname = b\n", "", ""},
		{"an old file that is imported now", "CLAUDE.md", "@docs/more.md\n@docs/old.md\n", "docs/old.md", "same bytes, now a control path"},
		{"an old file that isn't any more", "CLAUDE.md", "be brief\n", "docs/more.md", "same bytes, no longer a control path"},
		{"an old file that is no text", "CLAUDE.md", "@docs/more.md\n@docs/bin\n", "docs/bin", "same bytes, now a control path, 2 bytes, sha256 " + sumHex("\xff\n") + ", content not shown"},
		{"an old link", "CLAUDE.md", "@docs/more.md\n@docs/link.md\n", "docs/link.md\n    to: old.md", "link, now a control path"},
		{"an old link that leads elsewhere now", "CLAUDE.md", "@docs/more.md\n@docs/link.md\n", "docs/link.md\n    to: more.md\n    was to: old.md", "change link, now a control path"},
		{"an old config in what is a bare repo now", "bare/HEAD", "ref: refs/heads/main\n", "bare/config", "same bytes, now a control path"},
		{"a lockfile", "package-lock.json", "{\"a\": 1}\n", "", ""},
	} {
		for _, treediff.Stamp = range []func(wsfs.Entry) (string, error){was, contentStamp, func(wsfs.Entry) (string, error) { return "", nil }} {
			snap := copied(t, base)
			putIn(t, snap, c.rel, c.content)
			if c.rel == "bare/HEAD" {
				must(t, os.Mkdir(filepath.Join(snap, "bare/objects"), 0o755), os.Mkdir(filepath.Join(snap, "bare/refs"), 0o755))
			}
			if c.name == "an old link that leads elsewhere now" {
				must(t, os.Remove(filepath.Join(snap, "docs/link.md")), os.Symlink("more.md", filepath.Join(snap, "docs/link.md")))
			}
			if c.control == "" {
				c.control, c.line = c.rel, "change"
			}
			p, page, err := reviewOf(t, reviewLimit(t), base, snap)
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			_, part, _ := strings.Cut(page, "== "+ControlPart)
			part, _, _ = strings.Cut(part, "\n"+ControlsLast)
			listed := strings.Contains(part+"\n", "\n"+c.line+": "+c.control+"\n")
			if want := c.name != "a lockfile"; listed != want || !want && len(p.control) > 0 || controlpaths.Is(c.control) {
				t.Errorf("%s: %s is listed: %v, a control path by its name: %v\n%s", c.name, c.control, listed, controlpaths.Is(c.control), page)
			}
		}
	}
}

// #165: large files can't push out a small change: of 64 new files of 1 MiB, whose text doesn't fit beside it, some are left out
// and counted, and the 100 bytes that changed in a file after them show.
func TestReviewSmallChangeFits(t *testing.T) {
	base := t.TempDir()
	putIn(t, base, "src/app.js", strings.Repeat("a", 99)+"\n")
	snap := copied(t, base)
	putIn(t, snap, "src/app.js", strings.Repeat("b", 99)+"\n")
	full := strings.Repeat("0123456789abcde\n", 1<<16)
	for i := range 64 {
		putIn(t, snap, fmt.Sprintf("big/%02d.txt", i), full)
	}
	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	// a line takes 5 bytes more on the page, and each file has a line before its text
	one := len(full) + 5<<16 + len("    @@ -0,0 +1,65536 @@\n")
	want := int64(64 - (64<<20-2*105)/one)
	small := "change: src/app.js\n    @@ -1,1 +1,1 @@\n    -" + strings.Repeat("a", 99) + "\n    +" + strings.Repeat("b", 99) + "\n"
	if p.notShown != want || want < 10 || want > 60 || !strings.HasSuffix(page, small) {
		t.Errorf("%d files don't show, want %d; the page ends %q", p.notShown, want, page[max(0, len(page)-400):])
	}
	for i := range int64(64) { // of texts as long as each other the last ones go
		if hidden := strings.Contains(page, fmt.Sprintf(", content not shown: big/%02d.txt\n", i)); hidden != (i >= 64-want) {
			t.Errorf("big/%02d.txt doesn't show: %v", i, hidden)
		}
	}
}

// #165: past the limits on text and on content a file still shows, with its sizes, and it counts as not shown. One byte fewer
// fits. The control paths come first, then the files of at most 1 MiB, and of the texts the longest one goes.
func TestReviewContentLimits(t *testing.T) {
	const add = "    @@ -0,0 +1,1 @@\n    +"
	base, snap := t.TempDir(), t.TempDir()
	putIn(t, base, "c.txt", "old\n")
	for rel, content := range map[string]string{"CLAUDE.md": strings.Repeat("c", 200) + "\n", "a.txt": strings.Repeat("a", 100) + "\n", "b.txt": "b\n", "c.txt": "new\n"} {
		putIn(t, snap, rel, content)
	}
	texts := 3*len(add) + 200 + 100 + 1 + 3 + len("    @@ -1,1 +1,1 @@\n    -old\n    +new\n")
	sum := map[string]string{}
	for _, f := range []string{"a.txt", "CLAUDE.md"} {
		b, err := os.ReadFile(filepath.Join(snap, f))
		must(t, err)
		sum[f] = sumHex(string(b))
	}
	putIn(t, snap, "big.bin", strings.Repeat("x", 300)) // over the lowered limit on a file, which is 250
	lower(t, &reviewFile, 250)
	const all = 201 + 101 + 2 + 4 + 4 + 300
	bigSum := ", sha256 " + sumHex(strings.Repeat("x", 300))
	for _, c := range []struct {
		name          string
		text, content int
		hidden        []string // each file with no content, with its sizes; big.bin always is one
	}{
		{"all fits", texts, all, []string{"add mode 0644, 300 bytes" + bigSum + ": big.bin"}},
		{"a byte of text less", texts - 1, all, []string{"add mode 0644, 101 bytes, sha256 " + sum["a.txt"] + ": a.txt", "add mode 0644, 300 bytes" + bigSum + ": big.bin"}},
		{"room for the control path alone", len(add) + 201, all, []string{"add mode 0644, 101 bytes, sha256 " + sum["a.txt"] + ": a.txt", "add mode 0644, 2 bytes, sha256 " + sumHex("b\n") + ": b.txt",
			"add mode 0644, 300 bytes" + bigSum + ": big.bin", "change 4 bytes, sha256 " + sumHex("new\n") + ", was 4 bytes, sha256 " + sumHex("old\n") + ": c.txt"}},
		{"not even for it", len(add) + 200, all, []string{"add mode 0644, 201 bytes, sha256 " + sum["CLAUDE.md"] + ": CLAUDE.md", "add mode 0644, 300 bytes" + bigSum + ": big.bin"}},
		{"a byte of content less", texts, all - 1, []string{"add mode 0644, 300 bytes: big.bin"}},
		{"content for the control path and one more", texts, 201 + 101, []string{"add mode 0644, 2 bytes: b.txt", "add mode 0644, 300 bytes: big.bin", "change 4 bytes, was 4 bytes: c.txt"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			lower(t, &reviewText, c.text)
			lower(t, &reviewContent, int64(c.content))
			p, page, err := reviewOf(t, reviewLimit(t), base, snap)
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.TrimSuffix(strings.Join(p.hidden, ""), "\n"); got != strings.Join(c.hidden, "\n") || p.notShown != int64(len(c.hidden)) || strings.Count(page, notShown+": ")-1 != len(c.hidden) {
				t.Errorf("%d not shown:\n%s\nwant:\n%s\n%s", p.notShown, got, strings.Join(c.hidden, "\n"), page)
			}
		})
	}
}

// #165: a file over the limit for one that shows is read after the others, whichever side of it is so large, though its path
// comes before theirs: here none of the three leaves room for a.txt, whose size is at the limit.
func TestReviewLargeFilesLast(t *testing.T) {
	lower(t, &reviewFile, 250)
	lower(t, &reviewContent, 400)
	base, snap := t.TempDir(), t.TempDir()
	line := zeros + " " + zeros + " agent <a> 1 +0000\n" // 100 bytes
	putIn(t, base, ".git/logs/HEAD", line+line+line)
	putIn(t, snap, ".git/logs/HEAD", line)
	putIn(t, base, ".git/logs/ORIG_HEAD", line)
	putIn(t, snap, ".git/logs/ORIG_HEAD", line+line+line)
	putIn(t, snap, "0.bin", strings.Repeat("x", 251))
	putIn(t, snap, "a.txt", strings.Repeat("a", 249)+"\n")
	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if want := "change 100 bytes, was 300 bytes: .git/logs/HEAD\nchange 300 bytes, was 100 bytes: .git/logs/ORIG_HEAD\nadd mode 0644, 251 bytes: 0.bin\n"; err != nil ||
		strings.Join(p.hidden, "") != want || !strings.Contains(page, "\n    +"+strings.Repeat("a", 249)+"\n") {
		t.Errorf("%v, not shown:\n%s\nwant:\n%s\n%s", err, strings.Join(p.hidden, ""), want, page)
	}

	// and among git's own files: the index of a would leave no room for that of b, which is as it was
	base, snap = t.TempDir(), t.TempDir()
	all := 0
	for _, root := range []string{base, snap} {
		for rel, content := range map[string]string{"a/.git/HEAD": "ref: refs/heads/main\n", "a/.git/index": "DIRC", "b/.git/index": "DIRC"} {
			if root == snap && rel == "a/.git/index" {
				content += strings.Repeat("x", 300)
			}
			putIn(t, root, rel, content)
			all += len(content)
		}
	}
	lower(t, &reviewContent, int64(all-1))
	if _, page, err := reviewOf(t, reviewLimit(t), base, snap); err != nil || !strings.HasSuffix(page, "== git: 0 refs moved, 0 new objects; their content is not shown here ==\ngit dir, changed index: a/.git/\n") {
		t.Errorf("%v\n%s", err, page)
	}
}

// #165: more than 20 files of one directory whose content doesn't show are one line of the first part, and each still counts.
func TestReviewManyHidden(t *testing.T) {
	base, snap := t.TempDir(), t.TempDir()
	for i := range 21 {
		putIn(t, snap, fmt.Sprintf("img/%02d.png", i), "\xff")
		if i < 20 {
			putIn(t, snap, fmt.Sprintf("img/few/%02d.png", i), "\xff")
		}
	}
	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	first, rest, _ := strings.Cut(page, "== files ==\n")
	line := ", sha256 " + sumHex("\xff")
	if want := "== content not shown: 41 high-risk items ==\n21 files of one directory: img/\nadd mode 0644, 1 byte" + line + ": img/few/00.png\n"; p.notShown != 41 || !strings.HasPrefix(first, want) ||
		strings.Count(first, "\n") != 22 || strings.Count(rest, line+", content not shown: img/") != 41 {
		t.Errorf("%d not shown, want\n%s\n%s", p.notShown, want, page)
	}
}

// #165: a clone that git makes in a task, or in an attach session, has no example hooks: each would be one more control path to
// review. The same clone without GIT_TEMPLATE_DIR has them, so it's the variable that keeps them out and not this machine's git.
func TestCloneHasNoExamples(t *testing.T) {
	src, exports := t.TempDir(), t.TempDir()
	gitIn(t, src, "init", "-q", "-b", "main")
	gitIn(t, src, "commit", "-q", "--allow-empty", "-m", "one")
	must(t, os.Mkdir(filepath.Join(exports, attach.NoHooks), 0o755))
	envs := map[string][]string{"an attach session": attach.GitEnv}
	for argv := task.Argv(task.Spec{}); len(argv) > 1; argv = argv[1:] {
		if argv[0] == "-e" && strings.HasPrefix(argv[1], "GIT_") {
			envs["a task"] = append(envs["a task"], argv[1])
		}
	}
	controls := func(env []string) []string {
		ws := t.TempDir()
		c := exec.Command("git", "clone", "-q", src, filepath.Join(ws, "app"))
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		for _, v := range env {
			c.Env = append(c.Env, strings.ReplaceAll(v, attach.Exports, exports))
		}
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git clone with %q: %v\n%s", env, err, b)
		}
		m, err := attach.Manifest(ws)
		must(t, err)
		return slices.Sorted(maps.Keys(m))
	}
	for name, env := range envs {
		if got := controls(env); !slices.Equal(got, []string{"app/.git/config"}) {
			t.Errorf("a clone in %s has the control paths %q, want its config alone", name, got)
		}
		without := slices.DeleteFunc(slices.Clone(env), func(v string) bool { return strings.HasPrefix(v, "GIT_TEMPLATE_DIR=") })
		if got := controls(without); len(got) <= 10 {
			t.Errorf("a clone in %s without the variable has only the control paths %q: this test shows nothing here", name, got)
		}
	}
}
