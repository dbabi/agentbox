package githistory

import (
	"bytes"
	"cmp"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// tree makes a directory of git's with one file, which nothing names, and is its id.
func (b *box) tree(dir, name, text string) string {
	b.t.Helper()
	blob := b.feed(dir, text, "hash-object", "-w", "--stdin")
	return b.feed(dir, "100644 blob "+blob+"\t"+name+"\n", "mktree")
}

// swapID puts the id to in the place of the only from in an index, or with nth in that of the nth one.
func (b *box) swapID(index, from, to string, nth int) {
	b.t.Helper()
	old, err := hex.DecodeString(from)
	b.no(err)
	new, err := hex.DecodeString(to)
	b.no(err)
	b.resum(index, func(s []byte) {
		n := bytes.Count(s, old)
		if nth == 0 && n != 1 || nth > n {
			b.t.Fatalf("%s has %s %d times", index, from, n)
		}
		for at := 0; ; at += len(old) {
			if at += bytes.Index(s[at:], old); nth <= 1 {
				copy(s[at:], new)
				return
			}
			nth--
		}
	})
}

// dirs makes a repo with the directories vendor, ci and docs/samples.
func (b *box) dirs(dir string) {
	b.t.Helper()
	b.git("", "init", "-q", "-b", "main", filepath.Join(".", dir))
	for _, name := range []string{"vendor/x", "ci/x", "docs/samples/x", "docs/y", "z"} {
		b.write(filepath.Join(dir, name), name+"\n")
	}
	b.git(dir, "add", ".")
	b.git(dir, "commit", "-qm", "first")
}

// next is what the next commit takes for the file name, if somebody stages the new file add and commits with plain git. The workspace stays as
// it is.
func (b *box) next(dir, name, add string) string {
	b.t.Helper()
	copied := &box{t: b.t, ws: b.t.TempDir(), n: b.n}
	b.no(os.CopyFS(copied.ws, os.DirFS(b.ws)))
	copied.write(filepath.Join(dir, add), "new\n")
	copied.git(dir, "add", add)
	copied.git(dir, "commit", "-qm", "harmless")
	return copied.git(dir, "show", "HEAD:"+name)
}

// #964: an index that names another directory than its files make is a lie: the next commit would take that one, and nothing shows it.
func TestIndexThatLies(t *testing.T) {
	const hidden = "hidden\n"
	vendor := func(b *box, dir string) string { return b.git(dir, "rev-parse", "HEAD:vendor") }
	for _, x := range []struct {
		name string
		lie  func(b *box) (dir, git string) // where the repo and its git dir are
		took string                         // a file, and what the next commit takes for it; "" if git refuses such an index
		text string
		add  string // the file that is staged before that, "new" if it isn't here
	}{
		{"a directory that isn't staged", func(b *box) (string, string) {
			b.dirs("")
			b.swapID(".git/index", vendor(b, ""), b.tree("", "x", hidden), 0)
			return "", ".git"
		}, "vendor/x", hidden, ""},
		{"a directory that is staged elsewhere", func(b *box) (string, string) {
			b.dirs("")
			b.swapID(".git/index", b.git("", "rev-parse", "HEAD:ci"), b.git("", "rev-parse", "HEAD:docs/samples"), 0)
			return "", ".git"
		}, "ci/x", "docs/samples/x\n", ""},
		{"a directory in another one", func(b *box) (string, string) {
			b.dirs("")
			b.swapID(".git/index", b.git("", "rev-parse", "HEAD:docs/samples"), vendor(b, ""), 0)
			return "", ".git"
		}, "docs/samples/x", "vendor/x\n", "docs/new"},
		{"in a linked worktree", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "worktree", "add", "-q", "--detach", "tree")
			b.git("tree", "read-tree", "HEAD") // it fills in the directories
			b.swapID(".git/worktrees/tree/index", vendor(b, ""), b.tree("", "x", hidden), 0)
			return "", ".git/worktrees/tree"
		}, "", "", ""},
		{"in a split index", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "update-index", "--split-index")
			b.swapID(".git/index", vendor(b, ""), b.tree("", "x", hidden), 0)
			return "", ".git"
		}, "vendor/x", hidden, ""},
		{"in version 4", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "update-index", "--index-version=4")
			b.swapID(".git/index", vendor(b, ""), b.tree("", "x", hidden), 0)
			return "", ".git"
		}, "vendor/x", hidden, ""},
		{"in the table of a sparse index", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "sparse-checkout", "set", "--cone", "--sparse-index", "ci")
			b.swapID(".git/index", vendor(b, ""), b.tree("", "x", hidden), 2) // the first one is the entry, and git goes by that
			return "", ".git"
		}, "vendor/x", "vendor/x\n", ""},
		{"in a part that git doesn't know", func(b *box) (string, string) {
			b.dirs("")
			id, _ := hex.DecodeString(b.tree("", "x", hidden))
			s, err := os.ReadFile(b.at(".git/index"))
			b.no(err)
			s = append(s[:len(s)-20], "XTRA\x00\x00\x00\x15-"...)
			s = append(append(s, id...), make([]byte, 20)...)
			b.put(".git/index", s)
			b.resum(".git/index", func(s []byte) { s[len(s)-21] = '+' })
			return "", ".git"
		}, "vendor/x", "vendor/x\n", ""}, // git goes by nothing there
		{"the table for one file more", func(b *box) (string, string) {
			b.dirs("")
			b.resum(".git/index", func(s []byte) { copy(s[bytes.Index(s, []byte("vendor\x001 0\n")):], "vendor\x002 0\n") })
			return "", ".git"
		}, "", "", ""},
		{"a table that is cut", func(b *box) (string, string) {
			b.dirs("")
			b.resum(".git/index", func(s []byte) { copy(s[bytes.Index(s, []byte("vendor\x001 0\n")):], "vendor\x001 7\n") })
			return "", ".git"
		}, "", "", ""},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			dir, at := x.lie(b)
			if x.took != "" {
				if got := b.next(dir, x.took, cmp.Or(x.add, "new")) + "\n"; got != x.text {
					t.Errorf("the next commit takes %q for %s, want %q", got, x.took, x.text)
				}
			}
			h, said := b.report()
			for _, d := range h.Dirs {
				if want := d.Dir == at; (d.Unread == "index" && d.At == "index") != want || !want && d.Unread != "" {
					t.Errorf("%s is unread: %q %q\n%s", d.Dir, d.Unread, d.At, said)
				}
			}
		})
	}
}

// #964: each index that git itself writes passes, and says nothing if all that it has is committed.
func TestIndexesOfGit(t *testing.T) {
	has := func(b *box, name, part string) { // that the index is of the kind that the row is about
		b.t.Helper()
		if s, err := os.ReadFile(b.at(name)); err != nil || !bytes.Contains(s, []byte(part)) {
			b.t.Errorf("%s lacks %q, %v", name, part, err)
		}
	}
	for _, x := range []struct {
		name string
		run  func(b *box)
		text string // what is staged and in no file
		not  int64
	}{
		{"after a commit", func(b *box) { has(b, ".git/index", "TREE") }, "", 0},
		{"after a merge", func(b *box) {
			b.git("", "checkout", "-qb", "side")
			b.commit("", "s", "side\n")
			b.git("", "checkout", "-q", "main")
			b.commit("", "m", "main\n")
			b.git("", "merge", "-q", "side")
		}, "", 0},
		{"in a conflict", func(b *box) {
			b.git("", "checkout", "-qb", "side")
			b.commit("", "vendor/x", "side\n")
			b.git("", "checkout", "-q", "main")
			b.commit("", "vendor/x", "main\n")
			if out, err := b.try("", "", "merge", "-q", "side"); err == nil {
				b.t.Fatalf("no conflict: %s", out)
			}
		}, "staged in conflict, content not shown: vendor/x\n", 1},
		{"after a conflict", func(b *box) {
			b.git("", "checkout", "-qb", "side")
			b.commit("", "vendor/x", "side\n")
			b.git("", "checkout", "-q", "main")
			b.commit("", "vendor/x", "main\n")
			b.try("", "", "merge", "-q", "side")
			b.write("vendor/x", "both\n")
			b.git("", "add", ".")
			has(b, ".git/index", "REUC")
		}, "", 0},
		{"after a stash", func(b *box) {
			b.write("vendor/x", "changed\n")
			b.git("", "stash", "push", "-q")
		}, "", 0},
		{"after git rm", func(b *box) { b.git("", "rm", "-qr", "vendor", "z") }, "", 0},
		{"after git add of a directory in git add -N", func(b *box) {
			b.write("docs/new", "new\n")
			b.git("", "add", "-N", "docs/new")
			b.git("", "write-tree")
		}, "staged, add mode 0644, 0 bytes: docs/new\n", 0},
		{"with all but one file left out", func(b *box) {
			b.git("", "sparse-checkout", "set", "--no-cone", "z")
		}, "", 0},
		{"sparse", func(b *box) {
			b.git("", "sparse-checkout", "set", "--cone", "--sparse-index", "ci")
			has(b, ".git/index", "sdir")
			has(b, ".git/index", "docs/\x00")
		}, "", 0},
		{"split", func(b *box) {
			b.git("", "update-index", "--split-index")
			b.write("ci/new", "new\n")
			b.git("", "add", "ci/new")
			b.git("", "rm", "-q", "z")
			has(b, ".git/index", "link")
		}, "", 0},
		{"split and in version 4", func(b *box) {
			b.git("", "update-index", "--index-version=4")
			b.git("", "update-index", "--split-index")
			b.write("ci/new", "new\n")
			b.git("", "add", "ci/new")
			has(b, ".git/index", "link")
		}, "", 0},
		{"in version 4", func(b *box) {
			b.git("", "update-index", "--index-version=4")
			has(b, ".git/index", "DIRC\x00\x00\x00\x04")
		}, "", 0},
		{"with what git knows of untracked files", func(b *box) {
			b.git("", "update-index", "--force-untracked-cache")
			b.write("un/tracked", "x\n")
			b.git("", "status", "-s")
			has(b, ".git/index", "UNTR")
		}, "", 0},
		{"with a file system monitor", func(b *box) {
			b.git("", "-c", "core.fsmonitor=true", "update-index", "--fsmonitor")
			has(b, ".git/index", "FSMN")
		}, "", 0},
		{"with a table of its entries", func(b *box) {
			for i := range 300 {
				b.write(fmt.Sprintf("many/%03d", i), fmt.Sprintln(i))
			}
			b.git("", "add", ".")
			b.git("", "-c", "index.threads=3", "-c", "index.recordOffsetTable=true", "-c", "index.recordEndOfIndexEntries=true", "commit", "-qm", "many")
			has(b, ".git/index", "EOIE")
			has(b, ".git/index", "IEOT")
		}, "", 0},
		{"of a directory with an old mode and an empty one in it", func(b *box) {
			blob := b.git("", "rev-parse", "HEAD:z")
			empty := b.feed("", "", "mktree")
			sub := b.feed("", "100664 blob "+blob+"\tf\n040000 tree "+empty+"\tnone\n", "mktree", "--missing")
			if out := b.git("", "cat-file", "tree", sub); !strings.Contains(out, "100664 f") || !strings.Contains(out, "none") {
				b.t.Fatalf("mktree made %q", out)
			}
			top := b.feed("", "040000 tree "+sub+"\told\n", "mktree")
			b.git("", "reset", "-q", "--hard", b.git("", "commit-tree", "-m", "old", top))
			b.git("", "read-tree", "HEAD")
			id, _ := hex.DecodeString(sub)
			has(b, ".git/index", string(id))
		}, "", 0},
		{"with nothing in it", func(b *box) {
			b.git("", "rm", "-qr", ".")
			b.git("", "commit", "-qm", "none")
		}, "", 0},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			b.dirs("")
			x.run(b)
			h, said := b.report()
			d := h.Dirs[0]
			if d.Unread != "" {
				t.Fatalf("unread: %s", said)
			}
			_, text, _ := strings.Cut("\n"+d.Alone.Text, "\nstaged")
			if text != "" {
				text = "staged" + text
			}
			if text != x.text || h.NotShown != x.not {
				t.Errorf("it says %q and doesn't show %d, want %q and %d", text, h.NotShown, x.text, x.not)
			}
		})
	}
}

// taken compares what plain git puts into the next commit, of the index in the git dir at dir and with one more file staged, with the files that
// the index lists. It is "" if they are the same, or if git can't make a commit of it.
func (b *box) taken() string {
	b.t.Helper()
	index := filepath.Join(b.t.TempDir(), "index")
	s, err := os.ReadFile(b.at(".git/index"))
	b.no(err, os.WriteFile(index, s, 0o644))
	in := func(args ...string) (string, error) { // git with the copy
		return b.try("", "", append([]string{"--git-dir=" + b.at(".git"), "--work-tree=" + b.ws}, args...)...)
	}
	b.t.Setenv("GIT_INDEX_FILE", index)
	for range 2 {
		tree, err := in("write-tree")
		if err != nil {
			return ""
		}
		has, err := in("ls-tree", "-r", "--format=%(objectmode) %(objectname) %(path)", "-z", tree)
		if err != nil {
			return ""
		}
		lists, err := in("ls-files", "-z", "--format=%(objectmode) %(objectname) %(path)")
		if err != nil {
			return ""
		}
		if has = strings.ReplaceAll("\x00"+has, "\x00100664 ", "\x00100644 ")[1:]; has != lists {
			return fmt.Sprintf("git takes %q and lists %q", has, lists)
		}
		if _, err := in("update-index", "--add", "--cacheinfo", "100644,"+b.git("", "rev-parse", "HEAD:z")+",zz"); err != nil {
			return ""
		}
	}
	return ""
}

const more = 40 // changes of an index by chance, in TestIndexTaken

// #964: whatever a task writes into an index, the page has the files that the next commit takes, or its git dir is unread.
func TestIndexTaken(t *testing.T) {
	b := newBox(t)
	b.dirs("")
	b.git("", "-c", "index.recordEndOfIndexEntries=true", "update-index", "--force-untracked-cache")
	b.git("", "status", "-s")
	hidden := b.tree("", "x", "hidden\n")
	good, err := os.ReadFile(b.at(".git/index"))
	b.no(err)
	tree, err := repos(b.ws)
	b.no(err)
	r := &run{own: t.TempDir(), said: io.Discard, open: map[*store]*reader{}}
	defer r.close()
	for _, name := range []string{"refs", "objects"} {
		b.no(os.Mkdir(filepath.Join(r.own, name), 0o755))
	}
	b.no(os.WriteFile(filepath.Join(r.own, "HEAD"), []byte("ref: refs/heads/none\n"), 0o644), os.WriteFile(filepath.Join(r.own, "config"), []byte(ourConfig), 0o644))
	p := tree.repos[0]
	r.check(p.store())
	if p.store().unread != "" || !slices.Contains(p.store().trees, must(parse(hidden))) {
		t.Fatalf("%+v", p.store())
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	ids := p.store().trees
	lies := 0
	try := func(always bool, change func(s []byte)) {
		s := bytes.Clone(good)
		b.put(".git/index", s)
		b.resum(".git/index", change)
		_, err := r.readIndex(tree, p)
		p.staged = nil
		if err != nil && !always {
			return
		}
		if took := b.taken(); took != "" {
			if lies++; err == nil {
				t.Errorf("not unread, and %s", took)
			}
		}
	}
	if _, err := r.readIndex(tree, p); err != nil || b.taken() != "" {
		t.Fatalf("as git wrote it: %v, %s", err, b.taken())
	}
	for _, from := range ids { // each directory named for each other one
		at := bytes.Index(good, from[:])
		if at < 0 {
			continue
		}
		for _, to := range ids {
			if to != from {
				try(true, func(s []byte) { copy(s[at:], to[:]) })
			}
		}
	}
	if lies < 10 {
		t.Errorf("only %d of the lies work with plain git", lies)
	}
	for range more { // and anything else
		n := binary.BigEndian.Uint32(good[8:])
		try(false, func(s []byte) {
			switch at := 12 + rnd.IntN(len(s)-12); rnd.IntN(4) {
			case 0:
				s[at] ^= 1 << rnd.IntN(8)
			case 1:
				copy(s[at:], ids[rnd.IntN(len(ids))][:])
			case 2: // an entry of another number
				binary.BigEndian.PutUint32(s[8:], n+uint32(rnd.IntN(5))-2|1)
				s[at] ^= 1
			case 3:
				table := bytes.Index(s, []byte("TREE"))
				s[table+rnd.IntN(120)] = "0123-9\n\x00"[rnd.IntN(8)]
			}
			if bytes.Equal(s, good[:len(s)]) {
				s[len(s)-1] ^= 1
			}
		})
	}
}
