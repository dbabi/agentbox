package githistory

import (
	"bytes"
	"cmp"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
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

// retable gives an index another table of directories.
func (b *box) retable(index string, change func(table string) string) {
	b.t.Helper()
	s, err := os.ReadFile(b.at(index))
	b.no(err)
	at := bytes.Index(s, []byte("TREE"))
	end := at + 8 + int(binary.BigEndian.Uint32(s[at+4:]))
	table := change(string(s[at+8 : end]))
	size := binary.BigEndian.AppendUint32(nil, uint32(len(table)))
	b.put(index, resummed(slices.Concat(s[:at+4], size, []byte(table), s[end:])))
}

// resummed is s, which ends with a sum of the rest, with the right one.
func resummed(s []byte) []byte {
	h := sha1.Sum(s[:len(s)-sha1.Size])
	return append(s[:len(s)-sha1.Size:len(s)-sha1.Size], h[:]...)
}

// forThreads is the index s, with an extension that git ignores. In it are the same entries, but with the blob to for from, and the tables that
// tell a git with threads to read these instead.
func (b *box) forThreads(s []byte, from, to string) []byte {
	b.t.Helper()
	old, err := hex.DecodeString(from)
	b.no(err)
	new, err := hex.DecodeString(to)
	b.no(err)
	n, end := binary.BigEndian.Uint32(s[8:]), 12
	for range n {
		end += (62 + int(binary.BigEndian.Uint16(s[end+60:])&0xfff) + 8) &^ 7
	}
	word := binary.BigEndian.AppendUint32
	entries := bytes.ReplaceAll(s[12:end], old, new)
	at := len(s) - sha1.Size + 8
	table := word(word(word([]byte("IEOT\x00\x00\x00\x0c"), 1), uint32(at)), n)
	h := sha1.Sum(table[:8])
	data := slices.Concat(entries, table, word([]byte("EOIE\x00\x00\x00\x18"), uint32(at+len(entries))), h[:])
	return resummed(slices.Concat(s[:len(s)-sha1.Size], word([]byte("XTRA"), uint32(len(data))), data, h[:]))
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

// conflict puts the file name of HEAD into the index as one side of a conflict, and another file as the other one.
func (b *box) conflict(name string) {
	b.t.Helper()
	ours, theirs := b.git("", "rev-parse", "HEAD:"+name), b.feed("", "hidden\n", "hash-object", "-w", "--stdin")
	b.feed("", fmt.Sprintf("0 %040d\t%s\n100644 %s 1\t%s\n100644 %s 3\t%s\n", 0, name, ours, name, theirs, name), "update-index", "--index-info")
}

// announce has the entry of the staged file name say that git add -N made it, so that no commit takes it. It keeps its content, and with table the
// table keeps the id of its directory.
func (b *box) announce(name string, table bool) {
	b.t.Helper()
	b.git("", "update-index", "--skip-worktree", name) // which gives it the flags
	if table {
		b.git("", "write-tree")
	}
	b.resum(".git/index", func(s []byte) { s[bytes.Index(s, []byte(name+"\x00"))-2] = 0x20 })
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
	// as has the table of an index name a tree of these entries for the directory dir
	as := func(b *box, dir, format string, args ...any) (string, string) {
		b.dirs("")
		for i, a := range args {
			args[i] = b.git("", "rev-parse", "HEAD:"+a.(string))
		}
		b.swapID(".git/index", b.git("", "rev-parse", "HEAD:"+dir), b.feed("", fmt.Sprintf(format, args...), "mktree"), 0)
		return "", ".git"
	}
	// a file of git add -N in a sparse checkout, whose git makes a sparse index from now on
	later := func(b *box) {
		b.dirs("")
		b.git("", "sparse-checkout", "set", "--cone", "docs")
		b.write("docs/later", "x\n")
		b.git("", "add", "-N", "docs/later")
		b.git("", "config", "--worktree", "index.sparse", "true")
	}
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
		{"a directory with another one in it", func(b *box) (string, string) {
			return as(b, "docs", "040000 tree %s\tsamples\n100644 blob %s\ty\n", "vendor", "docs/y")
		}, "docs/samples/x", "vendor/x\n", ""},
		{"a directory that lacks a file", func(b *box) (string, string) {
			return as(b, "docs", "040000 tree %s\tsamples\n", "docs/samples")
		}, "docs", "tree HEAD:docs\n\nsamples/\n", ""},
		{"a directory with one file more", func(b *box) (string, string) {
			return as(b, "vendor", "100644 blob %s\tx\n100644 blob %s\ty\n", "vendor/x", "z")
		}, "vendor/y", "z\n", ""},
		{"a directory whose file has another name", func(b *box) (string, string) {
			return as(b, "vendor", "100644 blob %s\tevil\n", "vendor/x")
		}, "vendor/evil", "vendor/x\n", ""},
		{"a directory whose file has another mode", func(b *box) (string, string) {
			return as(b, "vendor", "100755 blob %s\tx\n", "vendor/x")
		}, "vendor/x", "vendor/x\n", ""},
		{"entries for a git with threads", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "config", "index.threads", "3")
			s, err := os.ReadFile(b.at(".git/index"))
			b.no(err)
			b.put(".git/index", b.forThreads(s, b.git("", "rev-parse", "HEAD:vendor/x"), b.feed("", hidden, "hash-object", "-w", "--stdin")))
			return "", ".git"
		}, "vendor/x", hidden, ""},
		{"entries for a git with threads, in the rest of a split index", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "config", "index.threads", "3")
			for _, name := range strings.Fields(b.git("", "ls-files")) { // git has a file that is as new as the index in both parts
				b.no(os.Chtimes(b.at(name), time.Unix(1e9, 0), time.Unix(1e9, 0)))
			}
			b.git("", "update-index", "--refresh")
			b.git("", "update-index", "--split-index")
			rest := b.one(".git/sharedindex.*")
			s, err := os.ReadFile(b.at(rest))
			b.no(err)
			s = b.forThreads(s, b.git("", "rev-parse", "HEAD:vendor/x"), b.feed("", hidden, "hash-object", "-w", "--stdin"))
			id := hex.EncodeToString(s[len(s)-20:])
			b.no(os.Remove(b.at(rest)))
			b.put(".git/sharedindex."+id, s)
			b.swapID(".git/index", strings.TrimPrefix(rest, ".git/sharedindex."), id, 0)
			return "", ".git"
		}, "vendor/x", hidden, "vendor/new"}, // the first part has the right id of vendor
		{"without the rest of a split index", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "update-index", "--split-index")
			b.no(os.Remove(b.at(b.one(".git/sharedindex.*"))))
			return "", ".git"
		}, "", "", ""},
		{"a link", func(b *box) (string, string) {
			b.dirs("")
			b.no(os.Rename(b.at(".git/index"), b.at("else")), os.Symlink("../else", b.at(".git/index")))
			return "", ".git"
		}, "vendor/x", "vendor/x\n", ""},
		{"a number of directories that git reads as another one", func(b *box) (string, string) {
			b.dirs("")
			b.write("samples/x", "samples/x\n")
			b.git("", "add", ".")
			b.git("", "commit", "-qm", "samples")
			// for git the directory after docs is in it
			raw := func(name string) string {
				s, _ := hex.DecodeString(b.git("", "rev-parse", "HEAD:"+name))
				return string(s)
			}
			b.retable(".git/index", func(string) string {
				return "\x00-1 3\ndocs\x00-1 -4294967295\nsamples\x001 0\n" + raw("samples") + "vendor\x001 0\n" + raw("vendor") + "zz\x00-1 0\n"
			})
			return "", ".git"
		}, "docs/samples/x", "samples/x\n", "docs/new"},
		{"the entry of a sparse index for a directory with an odd name", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "sparse-checkout", "set", "--cone", "--sparse-index", "ci")
			raw, _ := hex.DecodeString(b.git("", "rev-parse", "HEAD:z"))
			b.swapID(".git/index", vendor(b, ""), b.feed("", "100644 a/b\x00"+string(raw), "hash-object", "-w", "--literally", "-t", "tree", "--stdin"), 1)
			b.retable(".git/index", func(string) string { return "\x00-1 0\n" })
			return "", ".git"
		}, "", "", ""},
		{"more directories in each other than git makes", func(b *box) (string, string) {
			b.dirs("")
			b.retable(".git/index", func(string) string { return "\x00-1 1\n" + strings.Repeat("a\x00-1 1\n", maxDirs+1) + "a\x00-1 0\n" })
			return "", ".git"
		}, "", "", ""},
		{"in a linked worktree", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "worktree", "add", "-q", "--detach", "tree")
			b.git("tree", "read-tree", "HEAD") // it fills in the directories
			b.swapID(".git/worktrees/tree/index", vendor(b, ""), b.tree("", "x", hidden), 0)
			return "tree", ".git/worktrees/tree"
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
		{"the table for a directory with a conflict in it", func(b *box) (string, string) {
			b.dirs("")
			b.conflict("ci/x")
			b.retable(".git/index", func(string) string {
				raw, _ := hex.DecodeString(b.git("", "rev-parse", "HEAD:ci"))
				return "\x00-1 1\nci\x002 0\n" + string(raw)
			})
			return "", ".git"
		}, "", "", ""},
		{"the table for a directory with a file that is only announced", func(b *box) (string, string) {
			b.dirs("")
			b.announce("ci/x", true)
			return "", ".git"
		}, "ci", "tree HEAD:ci\n\nnew\n", "ci/new"}, // x is gone, because the new file makes git leave the table
		{"a split index with a file that is only announced", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "update-index", "--split-index")
			b.write("ci/later", "x\n")
			b.git("", "add", "-N", "ci/later")
			return "", ".git"
		}, "", "", ""},
		{"a split index with such a file in the rest", func(b *box) (string, string) {
			b.dirs("")
			b.write("ci/later", "x\n")
			b.git("", "add", "-N", "ci/later")
			b.git("", "update-index", "--split-index")
			return "", ".git"
		}, "", "", ""},
		{"a file that is only announced in a sparse checkout", func(b *box) (string, string) {
			later(b)
			return "", ".git"
		}, "docs", "tree HEAD:docs\n\nnew\n", "docs/new"}, // git loses y and samples as it makes a sparse index
		{"a file that is only announced in a sparse checkout, whose patterns are behind a link", func(b *box) (string, string) {
			later(b)
			b.no(os.Rename(b.at(".git/info"), b.at("info")), os.Symlink("../info", b.at(".git/info")))
			return "", ".git"
		}, "docs", "tree HEAD:docs\n\nnew\n", "docs/new"},
		{"a split index of a sparse checkout", func(b *box) (string, string) {
			b.dirs("")
			b.no(os.Chtimes(b.at("z"), time.Unix(1, 0), time.Unix(1, 0))) // so git has no doubt about it, and leaves its entry in the other file
			b.git("", "update-index", "--refresh")
			b.git("", "sparse-checkout", "set", "--cone", "ci")
			b.git("", "update-index", "--split-index")
			b.git("", "update-index", "--assume-unchanged", "vendor/x") // the fourth entry, and with docs and vendor as one each that is z
			b.git("", "config", "--worktree", "index.sparse", "true")
			return "", ".git"
		}, "z", "vendor/x\n", "ci/new"},
		{"a split index with a path that git takes only with other settings", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "update-index", "--split-index")
			b.git("", "config", "core.protectNTFS", "false")
			b.write("git~1/x", hidden)
			b.git("", "add", "git~1/x")
			b.no(os.RemoveAll(b.at("git~1")))
			return "", ".git"
		}, "git~1/x", hidden, "new"},
		{"a split index with a path that git leaves out with other settings", func(b *box) (string, string) {
			b.dirs("")
			b.git("", "update-index", "--split-index")
			b.git("", "config", "core.protectHFS", "false")
			b.write("docs/.g\u200cit", "x\n")
			b.git("", "add", ".")
			b.git("", "commit", "-qm", "odd")
			b.git("", "config", "core.protectHFS", "true")
			return "", ".git"
		}, "docs", "tree HEAD:docs\n\nnew\nsamples/\ny\n", "docs/new"},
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
			// the way out that docs/wiki/Approvals.md names
			b.no(os.Remove(b.at(at + "/index")))
			b.git(dir, "-c", "core.protectHFS=false", "reset", "-q") // else git refuses the odd name in HEAD
			h, said = b.report()
			for _, d := range h.Dirs {
				if d.Unread != "" {
					t.Errorf("%s is still unread: %q %q\n%s", d.Dir, d.Unread, d.At, said)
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
		{"split, and a copy of it", func(b *box) {
			b.git("", "update-index", "--split-index")
			b.no(os.CopyFS(b.at("copy/.git"), os.DirFS(b.at(".git"))))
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
		{"in version 4 with a long name", func(b *box) {
			b.write("ci/"+strings.Repeat("long", 60), "x\n") // the next name takes more than 127 bytes less of it
			b.git("", "add", ".")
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
			for _, d := range h.Dirs {
				if d.Unread != "" {
					t.Fatalf("unread: %s", said)
				}
			}
			d := h.Dirs[0]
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

// made is an index of files with these names, less the sum at its end, and where each entry starts. The last of these is where they end.
func made(version uint32, names ...string) (s []byte, starts []int) {
	word := binary.BigEndian.AppendUint32
	s = word(word([]byte("DIRC"), version), uint32(len(names)))
	last := ""
	for _, name := range names {
		starts = append(starts, len(s))
		s = append(s, make([]byte, 24)...)
		s = append(word(s, 0o100644), make([]byte, 12)...)
		s = binary.BigEndian.AppendUint16(append(s, sum(name)...), uint16(min(len(name), 0xfff)))
		same := 0
		if version == 4 {
			for same < min(len(last), len(name)) && last[same] == name[same] {
				same++
			}
			s = append(s, byte(len(last)-same))
		}
		s = append(append(s, name[same:]...), 0)
		for version < 4 && (len(s)-starts[len(starts)-1])%8 != 0 {
			s = append(s, 0)
		}
		last = name
	}
	return s, append(starts, len(s))
}

// #964: what git itself doesn't refuse, or what would end this reader.
func TestParseIndex(t *testing.T) {
	num := func(l ...int) (s string) { // 32 bits each
		for _, n := range l {
			s += string(binary.BigEndian.AppendUint32(nil, uint32(n)))
		}
		return s
	}
	with := func(s []byte, ext ...string) []byte { // the name of an extension and what it holds, and so on
		s = bytes.Clone(s)
		for ; len(ext) > 0; ext = ext[2:] {
			s = append(s, ext[0]+num(len(ext[1]))+ext[1]...)
		}
		return s
	}
	set := func(s []byte, at int, to string) []byte {
		s = bytes.Clone(s)
		copy(s[at:], to)
		return s
	}
	two, at := made(2, "a", "ab", "b")
	four, at4 := made(4, "a", "ab", "b")
	long, atLong := made(2, strings.Repeat("a", 200), "b")
	none := string(make([]byte, 20))
	for _, x := range []struct {
		name string
		s    []byte
		want string // of the error, "" for none
	}{
		{"as git writes one", two, ""},
		{"in version 4", four, ""},
		{"with a name of 5000 bytes", first(made(2, strings.Repeat("a", 5000))), ""},
		{"with tables for threads", with(two, "TREE", "x", "IEOT", num(1, at[0], 2, at[2], 1), "EOIE", num(at[3])+none), ""},
		{"with tables for threads in version 4", with(four, "IEOT", num(1, at4[0], 2, at4[2], 1), "EOIE", num(at4[3])+none), ""},
		{"with no entries at all", first(made(2)), ""},
		{"with a few bytes that git doesn't read", append(bytes.Clone(two), "1234567"...), ""},
		{"something else", set(two, 0, "DIRD"), "no index"},
		{"too short", []byte("DIRC\x00\x00\x00\x02"), "no index"},
		{"another version", set(two, 4, num(5)), "version 5"},
		{"more entries than there is room for", set(two, 8, num(1<<31)), "entries"},
		{"a cut entry", long[:atLong[1]+63], "entry 1 is cut"},
		{"a cut name", first(made(2, "abcdefgh"))[:12+66], "has no end"},
		{"a name of another length", set(two, at[0]+61, "\x02"), "another length"},
		{"a name that takes more of the last one than it has", set(four, at4[1]+62, "\x02"), "no right name"},
		{"a name that takes no number of the last one", set(four, at4[0]+62, "\xff\xff\xff\xff\xff\xff"), "no right name"},
		{"a cut extension", append(bytes.Clone(two), "XTRA"+num(5)+"1234"...), "is cut"},
		{"a split one without the name of the other file", with(two, "link", none[1:]), "which file"},
		{"entries that start elsewhere", with(two, "IEOT", num(1, at[0], 2, at[2]+8, 1)), "table of entries is wrong"},
		{"entries that start in the middle of a name", with(four, "IEOT", num(1, at4[0], 1, at4[1], 2)), "table of entries is wrong"},
		{"more entries than there are", with(two, "IEOT", num(1, at[0], 3, at[2], 1)), "table of entries is wrong"},
		{"more entries than there are, in the last place", with(two, "IEOT", num(1, at[0], 2, at[2], 2)), "another number"},
		{"a place after the last entry", with(two, "IEOT", num(1, at[0], 3, at[3], 0)), "table of entries is wrong"},
		{"fewer entries than there are", with(two, "IEOT", num(1, at[0], 2)), "another number"},
		{"no entries", with(two, "IEOT", "x"), "another number"},
		{"entries that end elsewhere", with(two, "EOIE", num(at[2])+none), "end somewhere else"},
		{"entries that end somewhere before the end", with(two, "EOIE", num(at[3])+none, "TREE", "x"), "end somewhere else"},
		{"entries that end nowhere", with(two, "EOIE", "abc", "XTRA", none[:13]), "end somewhere else"},
		{"entries that end where an extension says", with(two, "XTRA", "EOIE"+num(24, at[3])+none), "something in it says"},
		{"entries that end where an entry says", set(two, at[3]-32, "EOIE"), "something in it says"},
	} {
		if _, err := parseIndex(append(x.s, none...)); (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s: %v, want %q", x.name, err, x.want)
		}
	}
	lower(t, &maxIndex, 0)
	for maxIndex = range int64(5) { // the names have 4 bytes, in version 4 too
		for _, s := range [][]byte{two, four} {
			if _, err := parseIndex(append(bytes.Clone(s), none...)); (err == nil) != (maxIndex == 4) {
				t.Errorf("with room for %d bytes of names: %v", maxIndex, err)
			}
		}
	}
}

func first(s []byte, _ []int) []byte { return s }

// #964: an index takes at most so much memory, and a split one no more.
func TestLargeIndex(t *testing.T) {
	b := newBox(t)
	b.dirs("")
	size := func(name string) int64 {
		st, err := os.Stat(b.at(name))
		b.no(err)
		return st.Size()
	}
	check := func(whole int64) {
		t.Helper()
		lower(t, &maxIndex, whole)
		if h, said := b.report(); h.Dirs[0].Unread != "" {
			t.Errorf("unread with just enough room: %s", said)
		}
		lower(t, &maxIndex, whole-1)
		if h, _ := b.report(); h.Dirs[0].Unread != depreport.BadIndex {
			t.Error("not unread with one byte less")
		}
	}
	check(size(".git/index"))
	b.git("", "update-index", "--split-index")
	check(size(".git/index") + size(b.one(".git/sharedindex.*")))
}

// #964: what git lists has to be what the file has, and what an index of git's can have.
func TestDirs(t *testing.T) {
	file := func(name string, stage int) entry {
		return entry{name: name, mode: 0o100644, id: oid(sum(name)), stage: stage}
	}
	files := func(names ...string) (l []entry) {
		for _, name := range names {
			l = append(l, file(name, 0))
		}
		return l
	}
	odd := file("a", 0)
	odd.mode = 0o100600
	runs := file("a", 0)
	runs.mode = 0o100755
	for _, x := range []struct {
		has, lists []entry // the second one is the first if it is nil
		want       string  // of the error, "" for none
	}{
		{files("a", "a-b", "b/c/d", "b/c/e", "b-c"), nil, `"b-c" isn't in git's order`},
		{files("a", "a-b", "b-c", "b/c/d", "b/c/e"), nil, ""},
		{[]entry{file("a", 1), file("a", 3), file("b", 0)}, nil, ""},
		{files("a"), files("a", "b"), `one more file, "b"`},
		{files("a", "b"), files("a"), `another file than "b"`},
		{[]entry{{name: "a", mode: 0o100644, at: 52}}, files("a"), `another file than "a"`},
		{[]entry{odd}, nil, "the mode 100600"},
		{files("a", "a"), nil, "order"},
		{[]entry{file("a", 2), file("a", 1)}, nil, "order"},
		{[]entry{file("a", 0), file("a", 1)}, nil, "twice"},
		{files(""), nil, "no path"},
		{files("a//b"), nil, "no path"},
		{files("a/"), nil, "no path"},
		{files("./a"), nil, "no path"},
		{files("a/../b"), nil, "no path"},
		{files("a", "a-b", "a/c"), nil, `"a/" is a file and a directory`},
		{[]entry{{name: "a/", mode: gitdir.ModeDir}}, files("a/b"), ""},
		{[]entry{{name: "a", mode: gitdir.ModeDir}}, files("ab"), `another file than "a"`},
	} {
		lists := x.lists
		if lists == nil {
			lists = x.has
		}
		if _, err := (&parsed{entries: x.has}).dirs(lists); (err == nil) != (x.want == "") || err != nil && !strings.Contains(err.Error(), x.want) {
			t.Errorf("%v listed as %v: %v, want %q", x.has, lists, err, x.want)
		}
	}
	for _, x := range []struct { // of a split index
		has, lists []entry
		ok         bool
	}{
		{files("b", ""), files("a", "b"), true}, // the one without a name changes one of the other file
		{files("c"), files("a", "b"), false},
		{files("a"), []entry{runs}, false},
		{[]entry{{name: "a/", mode: gitdir.ModeDir}}, files("a/b"), false},
	} {
		if _, err := (&parsed{split: true, entries: x.has}).dirs(x.lists); (err == nil) != x.ok {
			t.Errorf("%v of a split index, listed as %v: %v", x.has, x.lists, err)
		}
	}
}

// #964: a line of the table of directories says for each git what it says here.
func TestTable(t *testing.T) {
	for s, ok := range map[string]bool{
		"\x00-1 0\n": true, "\x00-1 1\na\x00-1 0\n": true, "\x000 0\n" + string(emptyTree[:]): true, "\x00-1 0\nmore": true,
		"": false, "\x00": false, "\x00-1 0": false, "\x00-1\n": false, "\x00-1 0 0\n": false, "\x00-1 00\n": false, "\x00 -1 0\n": false, "\x00-1 -1\n": false,
		"\x00-4294967295 0\n": false, "\x00-1 1\n": false, "\x000 0\n" + string(emptyTree[:19]): false, "\x001 0\n" + string(emptyTree[:]): false,
		"\x000 0\n" + string(sum("tree 1")): false,
	} {
		x := &table{b: []byte(s), places: map[int]bool{}}
		if err := x.node(func(string) *dir { return nil }, 0); (err == nil) != ok {
			t.Errorf("%q: %v", s, err)
		}
	}
}

// #964: the id of a directory is only where a reader of the index looked at it.
func TestNoOther(t *testing.T) {
	a := oid(sum("a tree"))
	s := &store{trees: []oid{a}}
	at := func(o oid, at int) []byte { return append(make([]byte, at), o[:]...) }
	for _, x := range []struct {
		files [][]byte
		ok    bool
	}{
		{[][]byte{at(a, 5)}, true},
		{[][]byte{at(oid(sum("a file")), 7)}, true},
		{[][]byte{at(a, 6)}, false},
		{[][]byte{append(at(a, 5), at(a, 0)...)}, false},
		{[][]byte{at(a, 5), nil}, true},
		{[][]byte{nil, at(a, 5)}, false},
		{[][]byte{at(emptyTree, 6)}, false},
	} {
		if err := s.noOther(x.files, map[int]bool{5: true}); (err == nil) != x.ok {
			t.Errorf("%x: %v", x.files, err)
		}
	}
}

// taken compares what a git with so many threads puts into the next commit, of the index as it is and with one more file staged, with the files
// that the index lists. It is "" if they are the same, or if git can't make a commit of it.
func (b *box) taken(threads int) string {
	b.t.Helper()
	index := filepath.Join(b.t.TempDir(), "index")
	s, err := os.ReadFile(b.at(".git/index"))
	b.no(err, os.WriteFile(index, s, 0o644))
	in := func(args ...string) (string, error) { // git with the copy
		return b.try("", "", append([]string{"-c", fmt.Sprint("index.threads=", threads), "--git-dir=" + b.at(".git"), "--work-tree=" + b.ws}, args...)...)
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
		lists, err := in("-c", "index.threads=1", "ls-files", "-z", "--format=%(objectmode) %(objectname) %(path)")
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
	b.git("", "config", "index.threads", "3") // and then it writes the tables for them
	b.git("", "update-index", "--force-untracked-cache")
	b.git("", "status", "-s")
	hidden := b.tree("", "x", "hidden\n")
	good, err := os.ReadFile(b.at(".git/index"))
	b.no(err)
	if !bytes.Contains(good, []byte("IEOT")) || !bytes.Contains(good, []byte("EOIE")) {
		t.Fatal("git wrote no tables for threads")
	}
	r, tree := b.run()
	p := tree.repos[0]
	if p.store().unread != "" || !slices.Contains(p.store().trees, must(parse(hidden))) {
		t.Fatalf("%+v", p.store())
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	ids := p.store().trees
	lies := 0
	try := func(always bool, threads int, change func(s []byte)) {
		s := bytes.Clone(good)
		b.put(".git/index", s)
		b.resum(".git/index", change)
		_, err := r.readIndex(tree, p)
		p.staged = nil
		if err != nil && !always {
			return
		}
		if took := b.taken(threads); took != "" {
			if lies++; err == nil {
				t.Errorf("not unread, and %s", took)
			}
		}
	}
	if _, err := r.readIndex(tree, p); err != nil || b.taken(1)+b.taken(3) != "" {
		t.Fatalf("as git wrote it: %v, %s%s", err, b.taken(1), b.taken(3))
	}
	for _, from := range ids { // each directory named for each other one
		at := bytes.Index(good, from[:])
		if at < 0 {
			continue
		}
		for _, to := range ids {
			if to != from {
				try(true, 1, func(s []byte) { copy(s[at:], to[:]) })
			}
		}
	}
	if lies < 10 {
		t.Errorf("only %d of the lies work with plain git", lies)
	}
	for range more { // and anything else
		n := binary.BigEndian.Uint32(good[8:])
		try(false, 1+2*rnd.IntN(2), func(s []byte) {
			switch at := 12 + rnd.IntN(len(s)-12); rnd.IntN(5) {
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
			case 4:
				table := bytes.Index(s, []byte("IEOT"))
				binary.BigEndian.PutUint32(s[table+8+4*rnd.IntN(12):], uint32(rnd.IntN(len(s))))
			}
			if bytes.Equal(s, good[:len(s)]) {
				s[len(s)-1] ^= 1
			}
		})
	}
}
