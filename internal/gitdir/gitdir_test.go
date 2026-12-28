package gitdir

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/wsfs"
)

// git runs git in dir with fixed names and times, so each run of a test gives the same ids, and without the maintenance that
// a commit or a fetch leaves running in the background: that one keeps objects/maintenance.lock for a moment.
func git(t testing.TB, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-c", "maintenance.auto=false"}, args...)...)
	c.Dir = dir
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_AUTHOR_NAME=agent", "GIT_AUTHOR_EMAIL=agent@box",
		"GIT_COMMITTER_NAME=agent", "GIT_COMMITTER_EMAIL=agent@box", "GIT_AUTHOR_DATE=1798099000 +0000", "GIT_COMMITTER_DATE=1798099000 +0000")
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// repo is a repo with two commits on main, a packed branch and tag, a remote's HEAD, and two stash entries.
func repo(t testing.TB) string {
	t.Helper()
	d := t.TempDir()
	git(t, d, "init", "-q", "-b", "main")
	write(t, d, "a.txt", "one\n")
	git(t, d, "add", ".")
	git(t, d, "commit", "-qm", "first")
	git(t, d, "branch", "old")
	git(t, d, "tag", "-am", "a tag", "v1")
	git(t, d, "pack-refs", "--all")
	write(t, d, "a.txt", "two\n")
	git(t, d, "commit", "-qam", "second")
	git(t, d, "update-ref", "refs/remotes/origin/main", "HEAD")
	git(t, d, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/main")
	for _, s := range []string{"three\n", "four\n"} {
		write(t, d, "a.txt", s)
		git(t, d, "stash", "push", "-qm", "work on "+strings.TrimSpace(s))
	}
	return d
}

func write(t testing.TB, dir, name, s string) {
	t.Helper()
	p := filepath.Join(dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

// read is the git dir .git of dir as a walk finds it, with the paths in it that aren't git's own.
func read(t testing.TB, dir string) (d *Dir, others []string, objects int64) {
	t.Helper()
	if err := wsfs.Walk(dir, func(e wsfs.Entry) error {
		if e.Rel == ".git" && e.IsDir() {
			d = &Dir{}
		}
		rest, in := strings.CutPrefix(e.Rel, ".git/")
		if !in {
			return nil
		}
		if err := d.Take(e, rest); err != nil {
			return err
		}
		if IsGits(rest) {
			own, n, err := d.Own(e, rest)
			if objects += n; !own {
				others = append(others, rest)
			}
			return err
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return d, others, objects
}

// #165: each change of a ref, HEAD or the stash gives its exact line, one line a move, and everything of git's own is known for
// it. A repack, and the same repo again, give none.
func TestMoves(t *testing.T) {
	base := repo(t)
	old, others, _ := read(t, base)
	if len(others) != 0 {
		t.Errorf("not known as git's own: %q", others)
	}
	id := func(rev string) string { return git(t, base, "rev-parse", rev) }
	one, two, tag := id("main~"), id("main"), id("v1")
	stash0, stash1 := id("stash@{0}"), id("stash@{1}")
	log, err := os.ReadFile(base + "/.git/logs/refs/stash")
	if err != nil {
		t.Fatal(err)
	}
	entry1, entry0, _ := strings.Cut(string(log), "\n") // the oldest one comes first
	for _, c := range []struct {
		name string
		do   func(d string)
		want []string
	}{
		{"nothing", func(string) {}, nil},
		{"git pack-refs", func(d string) { git(t, d, "pack-refs", "--all") }, nil},
		{"git gc", func(d string) { git(t, d, "gc", "-q") }, nil},
		{"a new branch", func(d string) { git(t, d, "update-ref", "refs/heads/next", one) }, []string{"new at " + one + ": refs/heads/next"}},
		{"a new tag", func(d string) { git(t, d, "tag", "v2") }, []string{"new at " + two + ": refs/tags/v2"}},
		{"a branch that moves, from packed to loose", func(d string) { git(t, d, "update-ref", "refs/heads/old", two) },
			[]string{"moved from " + one + " to " + two + ": refs/heads/old"}},
		{"a packed branch that moves", func(d string) {
			b, _ := os.ReadFile(d + "/.git/packed-refs")
			write(t, d, ".git/packed-refs", strings.Replace(string(b), one+" refs/heads/old\n", two+" refs/heads/old\n", 1))
		}, []string{"moved from " + one + " to " + two + ": refs/heads/old"}},
		{"a deleted branch and tag", func(d string) { git(t, d, "branch", "-qD", "old"); git(t, d, "tag", "-d", "v1") },
			[]string{"gone, was at " + one + ": refs/heads/old", "gone, was at " + tag + ": refs/tags/v1"}},
		{"HEAD on another branch", func(d string) { git(t, d, "symbolic-ref", "HEAD", "refs/heads/old") },
			[]string{"moved from refs/heads/main to refs/heads/old: HEAD"}},
		{"HEAD on a commit", func(d string) { git(t, d, "checkout", "-q", "--detach") }, []string{"moved from refs/heads/main to " + two + ": HEAD"}},
		{"new first, then moved, then gone", func(d string) {
			git(t, d, "update-ref", "refs/heads/z", one)
			git(t, d, "update-ref", "refs/heads/main", one)
			git(t, d, "update-ref", "-d", "refs/heads/old")
		}, []string{"new at " + one + ": refs/heads/z", "moved from " + two + " to " + one + ": refs/heads/main", "gone, was at " + one + ": refs/heads/old"}},
		{"the last stash entry dropped", func(d string) { git(t, d, "stash", "drop", "-q") }, []string{"gone stash entry, was at " + stash0 + ": On main: work on four"}},
		{"the first one dropped", func(d string) { git(t, d, "stash", "drop", "-q", "stash@{1}") }, []string{"gone stash entry, was at " + stash1 + ": On main: work on three"}},
		{"the stash cleared", func(d string) { git(t, d, "stash", "clear") }, []string{"gone stash entry, was at " + stash1 + ": On main: work on three",
			"gone stash entry, was at " + stash0 + ": On main: work on four"}},
		{"a ref below refs/stash, with its log", func(d string) {
			git(t, d, "stash", "clear")
			git(t, d, "update-ref", "--create-reflog", "refs/stash/x", one)
		}, []string{"new at " + one + ": refs/stash/x", "gone stash entry, was at " + stash1 + ": On main: work on three", "gone stash entry, was at " + stash0 + ": On main: work on four"}},
		{"a stash entry twice", func(d string) { write(t, d, ".git/logs/refs/stash", string(log)+entry0) }, []string{"new stash entry at " + stash0 + ": On main: work on four"}},
		{"the stash in another order", func(d string) {
			write(t, d, ".git/logs/refs/stash", entry0+entry1+"\n")
			write(t, d, ".git/refs/stash", stash1+"\n")
		}, []string{"moved stash entry at " + stash0 + ": On main: work on four", "moved stash entry at " + stash1 + ": On main: work on three"}},
		{"refs/stash elsewhere than its log ends", func(d string) { write(t, d, ".git/refs/stash", one+"\n") }, []string{"moved from " + stash0 + " to " + one + ": refs/stash"}},
		{"the log of the stash without refs/stash", func(d string) { os.Remove(d + "/.git/refs/stash") }, []string{"gone, was at " + stash0 + ": refs/stash"}},
		{"refs/stash without its log", func(d string) {
			git(t, d, "update-ref", "--no-deref", "refs/stash", one)
			os.Remove(d + "/.git/logs/refs/stash")
		},
			[]string{"moved from " + stash0 + " to " + one + ": refs/stash", "gone stash entry, was at " + stash1 + ": On main: work on three", "gone stash entry, was at " + stash0 + ": On main: work on four"}},
		{"a ref that isn't one", func(d string) { write(t, d, ".git/refs/heads/old", one+"\nrm -rf /\n") },
			[]string{"can't be read as git writes it, so it counts as moved: refs/heads/old"}},
		{"a ref with a bad name", func(d string) { write(t, d, ".git/refs/heads/a\x1b[2J\u202e", one+"\n") },
			[]string{"new at " + one + `: !refs/heads/a\u{001B}[2J\u{202E}`}},
		{"a ref with that text for its name", func(d string) { write(t, d, `.git/refs/heads/a\u{001B}[2J\u{202E}`, one+"\n") },
			[]string{"new at " + one + `: !refs/heads/a\u{005C}u{001B}[2J\u{005C}u{202E}`}},
		{"packed-refs over 16 MiB", func(d string) { os.Truncate(d+"/.git/packed-refs", 8<<40) }, []string{"is over 16 MiB, so it counts as moved: packed-refs"}},
		{"packed-refs out of order", func(d string) {
			write(t, d, ".git/packed-refs", "# pack-refs with: peeled fully-peeled sorted \n"+one+" refs/heads/old\n"+one+" refs/heads/a\n")
		}, []string{"can't be read as git writes it, so it counts as moved: packed-refs"}},
		{"words in the header of packed-refs", func(d string) {
			b, _ := os.ReadFile(d + "/.git/packed-refs")
			write(t, d, ".git/packed-refs", strings.Replace(string(b), " sorted ", " sorted run-me ", 1))
		}, []string{"can't be read as git writes it, so it counts as moved: packed-refs"}},
		{"a reftable", func(d string) { write(t, d, ".git/reftable/tables.list", "x\n") },
			[]string{"has its refs in a reftable, which agentbox can't read, so it counts as moved: reftable"}},
		{"HEAD as a link", func(d string) { os.Remove(d + "/.git/HEAD"); os.Symlink("refs/heads/main", d+"/.git/HEAD") },
			[]string{"can't be read as git writes it, so it counts as moved: HEAD"}},
		{"an empty stash log", func(d string) { write(t, d, ".git/logs/refs/stash", "no entry\n") },
			[]string{"can't be read as git writes it, so it counts as moved: logs/refs/stash"}},
	} {
		d := t.TempDir()
		if err := os.CopyFS(d, os.DirFS(base)); err != nil {
			t.Fatal(err)
		}
		c.do(d)
		dir, _, _ := read(t, d)
		if got := Moves(old, dir); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
		if got := Moves(dir, dir); strings.Contains(strings.Join(c.want, ""), "counts as moved") != (len(got) > 0) {
			t.Errorf("%s, with itself: %q", c.name, got)
		}
	}
	if got := Moves(nil, old); len(got) != 8 { // HEAD, main, old, v1, origin's two, two entries
		t.Errorf("a new git dir: %q", got)
	}
	write(t, base, ".git/refs/stash", one+"\n")
	if elsewhere, _, _ := read(t, base); !slices.Equal(Moves(elsewhere, old), []string{"moved from " + one + " to " + stash0 + ": refs/stash"}) {
		t.Errorf("refs/stash back where its log ends: %q", Moves(elsewhere, old))
	}

	// what was unreadable in the base is no less a move, and one alone where it can be read now
	for rest, now := range map[string]string{"packed-refs": "", "refs/heads/a": one + "\n"} {
		bad, fine := &Dir{}, &Dir{}
		bad.put(rest, "x", "")
		fine.put(rest, now, "")
		if got := Moves(bad, fine); !slices.Equal(got, []string{"can't be read as git writes it in the base, so it counts as moved: " + rest}) {
			t.Errorf("a bad %s in the base: %q", rest, got)
		}
	}
}

// #165: what stands among git's objects, refs and logs is git's own only by both its name and its form, and each object and
// each one in a pack counts.
func TestOwn(t *testing.T) {
	d := repo(t)
	_, _, loose := read(t, d)
	if n := git(t, d, "count-objects"); loose == 0 || !strings.HasPrefix(n, fmt.Sprint(loose, " objects,")) {
		t.Errorf("%d loose objects, git counts %s", loose, n)
	}
	git(t, d, "gc", "-q")
	git(t, d, "repack", "-qadb")
	git(t, d, "multi-pack-index", "write")
	git(t, d, "fetch", "-q", ".", "main")
	_, others, packed := read(t, d)
	if !slices.Equal(others, []string{"objects/info/packs"}) || packed != loose {
		t.Errorf("after git gc: %d objects, was %d; not known as git's own: %q", packed, loose, others)
	}

	h := strings.Repeat("a", 38)
	large := h + "aa refs/heads/" + strings.Repeat("a", maxFile-len(h)-15)
	long := "ref: refs/heads/" + strings.Repeat("a", maxRef-17)
	line := h + "aa " + h + "bb agent <agent@box> 1798099000 +0000\tcommit: one\n"
	ids, two := h+"aa "+h+"bb ", h+"aa "+h+"bb agent <agent@box> 1798099000 +0000\t"+strings.Repeat("x", 10)+"\n" // of 128 bytes
	if len(two) != 128 {
		t.Fatalf("a line of %d bytes: no log of whole ones has %d", len(two), maxLog)
	}
	for _, c := range []struct {
		rest, b string
		mode    fs.FileMode
		own     bool
	}{
		{"objects/aa/" + h, "x\x01rest", 0o444, true},
		{"objects/aa/" + h, "#!/bin/sh\n", 0o644, false},
		{"objects/aa/" + h, "x\x01rest", 0o755, false},
		{"objects/aa/" + h, "x\x01rest", 0o444 | fs.ModeSetuid, false},
		{"objects/aa/" + h, "", 0o444, false},
		{"objects/aa/" + h, "x\x02rest", 0o444, false}, // no zlib stream starts so
		{"objects/aa/" + h[1:], "x\x01rest", 0o444, false},
		{"objects/aa/" + h + ".sh", "x\x01rest", 0o444, false},
		{"objects/info/alternates", "/other\n", 0o644, false},
		{"objects/pack/pack-aa" + h + ".pack", "PACK\x00\x00\x00\x02\x00\x00\x00\x07", 0o444, true},
		{"objects/pack/pack-aa" + h + ".pack", "PACK", 0o444, false},
		{"objects/pack/pack-aa" + h + ".pack", "#!/bin/sh -e\n", 0o444, false},
		{"objects/pack/pack-aa" + h + ".idx", "PACK", 0o444, false},
		{"objects/pack/pack-aa" + h + ".keep", "read me\n", 0o444, false},
		{"objects/pack/multi-pack-index", "MIDX\x01", 0o444, true},
		{"objects/pack/multi-pack-index", "read me\n", 0o444, false},
		{"objects/info/commit-graph", "CGPH\x01", 0o444, true},
		{"objects/info/commit-graph", "read me\n", 0o444, false},
		{"objects/info/commit-graphs/graph-aa" + h + ".graph", "read me\n", 0o444, false},
		{"objects/run.sh", "x\x01rest", 0o644, false},
		{"index", "DIRC\x00\x00\x00\x02", 0o644, true},
		{"index", "text", 0o644, false},
		{"logs/HEAD", line + line, 0o644, true},
		{"logs/HEAD", line, 0o755, false},
		{"logs/HEAD", line + "any text\n", 0o644, false},
		{"logs/HEAD", line + strings.TrimSuffix(line, "\n"), 0o644, false},
		{"logs/HEAD", h + "aa\n", 0o644, false},
		{"logs/HEAD", h + "aa " + h + "bb\n", 0o644, false},
		{"logs/HEAD", ids + " <> 1 -0130\n" + ids + "an\tagent <a b> 1 +0000\n", 0o644, true},
		{"logs/HEAD", ids + "any text\n", 0o644, false},
		{"logs/HEAD", ids + "agent <agent@box>\n", 0o644, false},
		{"logs/HEAD", ids + "agent <agent@box> now +0000\n", 0o644, false},
		{"logs/HEAD", ids + "agent <agent@box> 1 UTC\n", 0o644, false},
		{"logs/HEAD", ids + "agent <agent@box> 1 +0000 any\ttext\n", 0o644, false},
		{"logs/HEAD", ids + "agent <agent@box> 1 +10039\n", 0o644, true}, // git takes +9999 for a zone, and writes it so
		{"logs/HEAD", h + "aa " + strings.Repeat("b", 64) + " agent <agent@box> 1 +0000\n", 0o644, false},
		{"logs/HEAD", strings.Repeat(strings.Repeat("b", 64)+" ", 2) + "agent <agent@box> 1 +0000\n", 0o644, true},
		{"logs/HEAD", "run " + line, 0o644, false},
		{"logs/HEAD", h + "aa run " + line, 0o644, false},
		{"logs/HEAD", strings.Repeat("x", maxLog), 0o644, false},
		{"logs/HEAD", line + strings.Repeat("x", maxLog-2*len(line)-1) + "\n" + line, 0o644, false},
		{"logs/HEAD", strings.Repeat(two, maxLog/len(two)), 0o644, true},
		{"logs/HEAD", strings.Repeat(two, maxLog/len(two)+1), 0o644, false}, // too large to look at
		{"logs/ORIG_HEAD", line, 0o644, true},
		{"logs/refs/heads/a.sh", line, 0o644, true},
		{"logs/refs/heads/a.sh", "any text\n", 0o644, false},
		{"logs/refs/heads/a b", line, 0o644, false}, // no ref can have that name
		{"logs/refs/heads/a.lock", line, 0o644, false},
		{"logs/notes.txt", line, 0o644, false},
		{"FETCH_HEAD", h + "aa\t\tbranch 'main' of .\n" + h + "bb\tnot-for-merge\tbranch 'old' of .\n", 0o644, true},
		{"FETCH_HEAD", h + "aa any text\n", 0o644, false},
		{"FETCH_HEAD", h + "aa\tany text\n", 0o644, false},
		{"FETCH_HEAD", h + "aa\tany text\tbranch 'main' of .\n", 0o644, false},
		{"MERGE_HEAD", h + "aa\n" + h + "bb\n", 0o644, true},
		{"MERGE_HEAD", h + "aa\t\tbranch 'main' of .\n", 0o644, false},
		{"MERGE_HEAD", "any text\n", 0o644, false},
		{"refs/heads/a", h + "aa\n", 0o644, true},
		{"refs/heads/a", "text\n", 0o644, false},
		{"refs/heads/a", long + "\n", 0o644, true},
		{"refs/heads/a", long + "a\n", 0o644, false},
		{"HEAD", "ref: refs/heads/a\n", 0o644, true},
		{"HEAD", "ref: refs/heads/a b\n", 0o644, false},
		{"HEAD", "ref: refs/heads/a.lock\n", 0o644, false},
		{"HEAD", long + "a\n", 0o644, false},
		{"packed-refs", h + "aa refs/heads/a\n", 0o644, true},
		{"packed-refs", h + "aa refs/heads/a", 0o644, false},
		{"packed-refs", h + "aa refs/heads/a\n" + h + "bb refs/heads/a\n", 0o644, false},
		{"packed-refs", large + "\n", 0o644, true},
		{"packed-refs", large + "a\n", 0o644, false},
	} {
		ws := t.TempDir()
		write(t, ws, ".git/"+c.rest, c.b)
		if err := os.Chmod(filepath.Join(ws, ".git", c.rest), c.mode); err != nil {
			t.Fatal(err)
		}
		_, others, n := read(t, ws)
		wantN := int64(0)
		switch {
		case c.own && strings.HasPrefix(c.rest, "objects/aa/"):
			wantN = 1
		case c.own && strings.HasSuffix(c.rest, ".pack"):
			wantN = 7
		}
		if slices.Contains(others, c.rest) == c.own || n != wantN {
			t.Errorf("%s with %.60q, mode %v: own %v, %d objects; others %q", c.rest, c.b, c.mode, !c.own, n, others)
		}
	}
	for rest, want := range map[string][2]bool{"objects/a/b": {true, false}, "logs/HEAD": {true, true}, "logs/refs/heads/a": {true, true}, "logs/AUTO_MERGE": {true, true},
		"logs/notes.txt": {true, false}, "logs/x/HEAD": {true, false}, "logs/refs/heads/a b": {true, false}, "logs/refs": {true, false}, "x_HEAD": {}, "A HEAD": {}, "ORIG_HEAD": {true, true}, "HEAD": {true, false},
		"config": {}, "hooks/pre-commit": {}, "worktrees/w/HEAD": {}, "indexes": {}, "COMMIT_EDITMSG": {}} {
		if IsGits(rest) != want[0] || IsLog(rest) != want[1] {
			t.Errorf("%s: IsGits %v, IsLog %v", rest, IsGits(rest), IsLog(rest))
		}
	}
}

// #959: the commit that HEAD stands at is the one that git finds, and none where git finds none.
func TestCommit(t *testing.T) {
	d := repo(t)
	head := func(s string) { write(t, d, ".git/HEAD", s+"\n") }
	for _, c := range []struct {
		name string
		do   func()
		none bool
	}{
		{"on a branch", func() {}, false},
		{"on a packed branch", func() { git(t, d, "checkout", "-qf", "old"); git(t, d, "pack-refs", "--all") }, false},
		{"on a packed branch that moved", func() { git(t, d, "commit", "-qm", "third", "--allow-empty") }, false},
		{"on no branch", func() { git(t, d, "checkout", "-qf", "--detach", "main") }, false},
		{"on another name of a branch", func() { git(t, d, "symbolic-ref", "refs/heads/alias", "refs/heads/old"); head("ref: refs/heads/alias") }, false},
		{"on a branch without a commit", func() { head("ref: refs/heads/none") }, true},
		{"on a circle of names", func() {
			write(t, d, ".git/refs/heads/one", "ref: refs/heads/two\n")
			write(t, d, ".git/refs/heads/two", "ref: refs/heads/one\n")
			head("ref: refs/heads/one")
		}, true},
		{"at half an id", func() { head(git(t, d, "rev-parse", "main")[:20]) }, true},
		{"gone", func() {
			if err := os.Remove(filepath.Join(d, ".git/HEAD")); err != nil {
				t.Fatal(err)
			}
		}, true},
	} {
		c.do()
		var want string
		if !c.none {
			want = git(t, d, "rev-parse", "HEAD")
		} else if out, err := exec.Command("git", "--git-dir", filepath.Join(d, ".git"), "rev-parse", "--verify", "-q", "HEAD").Output(); err == nil {
			t.Fatalf("%s: git says HEAD is at %s", c.name, out)
		}
		if r, _, _ := read(t, d); r.Commit() != want {
			t.Errorf("%s: HEAD is at %q, want %q", c.name, r.Commit(), want)
		}
	}
}

// at is the git dir at dir in the tree root as a walk finds it.
func at(t testing.TB, root, dir string) *Dir {
	t.Helper()
	d := &Dir{}
	if err := wsfs.Walk(root, func(e wsfs.Entry) error {
		if rest, in := strings.CutPrefix(e.Rel, dir+"/"); in {
			return d.Take(e, rest)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return d
}

// #964: HEAD of a git dir and of a linked worktree is what git says it is, or nothing that a page can go by.
func TestHead(t *testing.T) {
	d := repo(t)
	git(t, d, "worktree", "add", "-q", "-b", "side", "wt", "old")
	write(t, d, "wt/b.txt", "side\n")
	git(t, filepath.Join(d, "wt"), "add", ".")
	git(t, filepath.Join(d, "wt"), "commit", "-qm", "on the side")
	const linked = ".git/worktrees/wt"
	main, side, old := git(t, d, "rev-parse", "main"), git(t, d, "rev-parse", "side"), git(t, d, "rev-parse", "old")
	if side == old || main == old {
		t.Fatal("the branches are at one commit")
	}
	for _, c := range []struct {
		name string
		dir  string
		do   func()
		want string // "?" if it can't be read
	}{
		{"on a branch", ".git", func() {}, main},
		{"a linked one on its branch", linked, func() {}, side},
		{"on a packed branch", linked, func() { git(t, d, "pack-refs", "--all") }, side},
		{"on no branch", linked, func() { write(t, d, linked+"/HEAD", old+"\n") }, old},
		{"at a ref that each worktree has for itself", linked, func() {
			write(t, d, linked+"/refs/worktree/x", old+"\n")
			write(t, d, ".git/refs/worktree/x", main+"\n")
			write(t, d, linked+"/HEAD", "ref: refs/worktree/x\n")
		}, old},
		{"on a branch without a commit", linked, func() { write(t, d, linked+"/HEAD", "ref: refs/heads/none\n") }, ""},
		{"packed refs that can't be read, on a loose branch", ".git", func() {
			write(t, d, ".git/refs/heads/main", main+"\n")
			write(t, d, ".git/packed-refs", "junk\n")
		}, main},
		{"packed refs that can't be read, on another one", linked, func() {}, "?"},
		{"on a branch that can't be read", ".git", func() { write(t, d, ".git/refs/heads/main", "junk\n") }, "?"},
		{"junk", ".git", func() { write(t, d, ".git/HEAD", main[:20]+"\n") }, "?"},
		{"on a circle of names", ".git", func() {
			write(t, d, ".git/refs/heads/one", "ref: refs/heads/two\n")
			write(t, d, ".git/refs/heads/two", "ref: refs/heads/one\n")
			write(t, d, ".git/HEAD", "ref: refs/heads/one\n")
		}, "?"},
		{"gone", ".git", func() {
			if err := os.Remove(filepath.Join(d, ".git/HEAD")); err != nil {
				t.Fatal(err)
			}
		}, ""},
		{"a reftable", ".git", func() {
			write(t, d, ".git/HEAD", main+"\n")
			write(t, d, ".git/reftable/tables.list", "\n")
		}, "?"},
	} {
		c.do()
		id, ok := at(t, d, c.dir).Head(at(t, d, ".git"))
		if got := map[bool]string{true: id, false: "?"}[ok]; got != c.want || !ok && id != "" {
			t.Errorf("%s: HEAD is at %q (%q), want %q", c.name, got, id, c.want)
		}
	}
}

// #964: a git dir says whether a branch, a tag, a remote branch or HEAD can stand somewhere that nobody can read. Of other files it says nothing.
func TestUnread(t *testing.T) {
	for name, want := range map[string]bool{
		"HEAD": true, "packed-refs": true, "reftable": true, "refs/heads/x": true, "refs/tags/x": true, "refs/remotes/origin/x": true,
		"refs/stash": false, "refs/notes/commits": false, "logs/refs/stash": false,
	} {
		d := &Dir{}
		if d.put(name, "", ""); name != "reftable" && name != "packed-refs" && name != stashLog && !d.Unread() == want {
			t.Errorf("an empty %s: %v", name, d.Unread())
		}
		if d.put(name, "junk\n", notGits); d.Unread() != want {
			t.Errorf("%s: %v, want %v", name, d.Unread(), want)
		}
	}
	if d := at(t, repo(t), ".git"); d.Unread() {
		t.Error("a repo that git made")
	}
}

// #964: the objects that the refs of a git dir name.
func TestNames(t *testing.T) {
	d := repo(t)
	of := func(ref string) string { return git(t, d, "rev-parse", ref) }
	before := at(t, d, ".git")
	if got, want := before.Tips(), []string{of("main"), of("old"), of("origin/main"), of("v1")}; !slices.Equal(got, want) || of("v1") == of("v1^{}") {
		t.Errorf("tips %q, want %q", got, want)
	}
	if got, want := Named(nil, before), map[string]string{"refs/heads/main": of("main"), "refs/heads/old": of("old"), "refs/remotes/origin/main": of("main"),
		"refs/tags/v1": of("v1"), "refs/stash": of("stash")}; !maps.Equal(got, want) {
		t.Errorf("all refs of a new git dir: %q, want %q", got, want)
	}
	if got := Named(before, at(t, d, ".git")); len(got) != 0 {
		t.Errorf("the same refs: %q", got)
	}
	if got := Named(before, nil); len(got) != 0 {
		t.Errorf("a git dir that is gone: %q", got)
	}
	was := of("old")
	git(t, d, "branch", "-f", "old", "main")
	git(t, d, "update-ref", "refs/x/file", was+":a.txt")
	git(t, d, "branch", "-q", "-D", "-r", "origin/main")
	git(t, d, "pack-refs", "--all")
	if got, want := Named(before, at(t, d, ".git")), map[string]string{"refs/heads/old": of("main"), "refs/x/file": of(was + ":a.txt")}; !maps.Equal(got, want) {
		t.Errorf("moved and new refs: %q, want %q", got, want)
	}
	if before.SHA256() {
		t.Error("a repo with SHA-1 counts as one with SHA-256")
	}
	long := strings.Repeat("ab", 32)
	for name, text := range map[string]string{"refs/heads/x": long + "\n", "packed-refs": long + " refs/heads/x\n", "logs/refs/stash": long + " " + long + " a <b> 1 +0000\tx\n"} {
		e := &Dir{}
		if e.put(name, text, ""); !e.SHA256() {
			t.Errorf("%s with an id of 64 digits: not a repo with SHA-256", name)
		}
	}
}
