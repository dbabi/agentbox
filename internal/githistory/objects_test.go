package githistory

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/depreport"
	"agentbox/internal/wsfs"
)

// put writes b over the file name, which git may have made read-only.
func (b *box) put(name string, text []byte) {
	b.t.Helper()
	err := os.Remove(b.at(name))
	if errors.Is(err, os.ErrNotExist) {
		err = os.MkdirAll(filepath.Dir(b.at(name)), 0o755)
	}
	b.no(err, os.WriteFile(b.at(name), text, 0o644))
}

// resum changes the file name, which ends with a sum of the rest, and makes the sum right again.
func (b *box) resum(name string, change func(s []byte)) {
	b.t.Helper()
	s, err := os.ReadFile(b.at(name))
	b.no(err)
	before := bytes.Clone(s)
	change(s[:len(s)-sha1.Size])
	if bytes.Equal(before, s) {
		b.t.Fatalf("%s didn't change", name)
	}
	sum := sha1.Sum(s[:len(s)-sha1.Size])
	b.put(name, append(s[:len(s)-sha1.Size], sum[:]...))
}

// one is the only file that a pattern matches.
func (b *box) one(pattern string) string {
	b.t.Helper()
	l, err := filepath.Glob(b.at(pattern))
	if err != nil || len(l) != 1 {
		b.t.Fatalf("%s: %q, %v", pattern, l, err)
	}
	rel, err := filepath.Rel(b.ws, l[0])
	b.no(err)
	return rel
}

// chunk is the part id of a file whose table of parts begins at byte at (gitformat-chunk).
func chunk(s []byte, at int, id string) []byte {
	for ; ; at += 12 {
		if string(s[at:at+4]) == id {
			return s[binary.BigEndian.Uint64(s[at+4:]):binary.BigEndian.Uint64(s[at+16:])]
		}
	}
}

// swap exchanges the first n bytes of s with the next.
func swap(s []byte, n int) {
	for i := range n {
		s[i], s[n+i] = s[n+i], s[i]
	}
}

// loose is the path of an object that has a file of its own.
func loose(id string) string { return "objects/" + id[:2] + "/" + id[2:] }

func packed(kind, text string) []byte {
	var b bytes.Buffer
	z := zlib.NewWriter(&b)
	fmt.Fprintf(z, "%s %d\x00%s", kind, len(text), text)
	z.Close()
	return b.Bytes()
}

// #964: nothing of a git dir is read that has an object which isn't what its name says, or a file that leads git to another object. A git
// dir beside it still lists its commit.
func TestObjectsThatLie(t *testing.T) {
	for _, x := range []struct {
		name   string
		break_ func(b *box) (why, at string) // makes the git dir .git a lie; "" for why if it is none
	}{
		{"an object with what another one holds", func(b *box) (string, string) {
			id := b.git("", "rev-parse", "HEAD:a")
			b.put(".git/"+loose(id), packed("blob", "two\n"))
			return depreport.BadObjects, loose(id)
		}},
		{"an object with something after it", func(b *box) (string, string) {
			id := b.git("", "rev-parse", "HEAD:a")
			b.put(".git/"+loose(id), append(packed("blob", "one\n"), 'x'))
			return depreport.BadObjects, loose(id)
		}},
		{"an object that is longer than it says", func(b *box) (string, string) {
			id := hex.EncodeToString(sum("blob 3\x00one\n"))
			var s bytes.Buffer
			z := zlib.NewWriter(&s)
			z.Write([]byte("blob 3\x00one\n"))
			z.Close()
			b.put(".git/"+loose(id), s.Bytes())
			return depreport.BadObjects, loose(id)
		}},
		{"junk with the name of an object", func(b *box) (string, string) {
			at := loose(strings.Repeat("ab", 20))
			b.put(".git/"+at, []byte("junk"))
			return depreport.BadObjects, at
		}},
		{"a name that differs from its object in capitals alone", func(b *box) (string, string) {
			id := hex.EncodeToString(sum("blob 4\x00two\n"))
			at := "objects/" + id[:2] + "/" + strings.ToUpper(id[2:])
			b.put(".git/"+at, packed("blob", "two\n"))
			return depreport.BadObjects, at
		}},
		{"a FIFO", func(b *box) (string, string) {
			b.no(syscall.Mkfifo(b.at(".git/objects/pack/tmp_x"), 0o644))
			return depreport.BadObjects, "objects/pack/tmp_x"
		}},
		{"a link", func(b *box) (string, string) {
			b.no(os.Symlink("../../a", b.at(".git/objects/info/x")))
			return depreport.Elsewhere, "objects/info/x"
		}},
		{"a link for some of them", func(b *box) (string, string) {
			at := filepath.Dir(loose(b.git("", "rev-parse", "HEAD:a")))
			b.no(os.Rename(b.at(".git/"+at), b.at("else")), os.Symlink("../../else", b.at(".git/"+at)))
			return depreport.Elsewhere, at
		}},
		{"a link for all of them", func(b *box) (string, string) {
			b.no(os.Rename(b.at(".git/objects"), b.at("else")), os.Symlink("../else", b.at(".git/objects")))
			return depreport.Elsewhere, "objects"
		}},
		{"a file for all of them", func(b *box) (string, string) {
			b.no(os.RemoveAll(b.at(".git/objects")))
			b.write(".git/objects", "")
			return depreport.BadObjects, "objects"
		}},
		{"a directory with the name of an object", func(b *box) (string, string) {
			at := loose(strings.Repeat("ab", 20))
			b.no(os.MkdirAll(b.at(".git/"+at), 0o755))
			return depreport.BadObjects, at
		}},
		{"the index of a pack with two offsets swapped", func(b *box) (string, string) {
			b.git("", "repack", "-adq")
			at := b.one(".git/objects/pack/*.idx")
			b.resum(at, mixUp)
			return depreport.BadObjects, strings.TrimPrefix(at, ".git/")
		}},
		{"a changed pack", func(b *box) (string, string) {
			b.git("", "repack", "-adq")
			b.resum(b.one(".git/objects/pack/*.pack"), func(s []byte) { s[len(s)-1] ^= 1 })
			return depreport.BadObjects, strings.TrimPrefix(b.one(".git/objects/pack/*.idx"), ".git/")
		}},
		{"a pack of the base that changed", func(b *box) (string, string) {
			b.resum(b.one(".git/objects/pack/*.pack"), func(s []byte) { s[len(s)-1] ^= 1 })
			return depreport.BadObjects, strings.TrimPrefix(b.one(".git/objects/pack/*.idx"), ".git/")
		}},
		{"a pack of the base whose index changed", func(b *box) (string, string) {
			at := b.one(".git/objects/pack/*.idx")
			b.resum(at, mixUp)
			return depreport.BadObjects, strings.TrimPrefix(at, ".git/")
		}},
		{"a pack of the base that is there as it was", func(b *box) (string, string) { return "", "" }},
		{"an index of several packs with two offsets swapped", func(b *box) (string, string) {
			b.git("", "repack", "-dq")
			b.commit("", "c", "more\n")
			b.git("", "repack", "-dq")
			b.git("", "multi-pack-index", "write")
			b.resum(".git/objects/pack/multi-pack-index", func(s []byte) { swap(chunk(s, 12, "OOFF"), 8) })
			return depreport.BadTable, "objects/pack/multi-pack-index"
		}},
		{"a chain of indexes of several packs", func(b *box) (string, string) {
			b.put(".git/objects/pack/multi-pack-index.d/multi-pack-index-chain", []byte(strings.Repeat("ab", 20)+"\n"))
			return depreport.BadTable, "objects/pack/multi-pack-index.d"
		}},
		{"an index of several packs that names one elsewhere", func(b *box) (string, string) {
			name := b.manyIndex()
			there := "../info/" + name[8:]
			for _, end := range []string{".idx", ".pack"} {
				s, err := os.ReadFile(b.at(".git/objects/pack/" + name + end))
				b.no(err)
				b.put(".git/objects/pack/"+there+end, s)
			}
			b.resum(".git/objects/pack/"+there+".idx", mixUp)
			var id oid
			b.resum(".git/objects/pack/multi-pack-index", func(s []byte) {
				copy(chunk(s, 12, "PNAM"), there)
				swap(chunk(s, 12, "OOFF"), 8)
				copy(id[:], chunk(s, 12, "OIDL"))
			})
			b.git("", "multi-pack-index", "verify") // it goes there too, and finds the same places
			if text := b.git("", "cat-file", "-p", id.String()); text == b.git("", "-c", "core.multiPackIndex=false", "cat-file", "-p", id.String()) {
				b.t.Errorf("git reads the right object: %q", text)
			}
			return depreport.BadTable, "objects/pack/multi-pack-index"
		}},
		{"an index of several packs that names one without an index of its own", func(b *box) (string, string) {
			b.no(os.Remove(b.at(".git/objects/pack/" + b.manyIndex() + ".idx")))
			return depreport.BadTable, "objects/pack/multi-pack-index"
		}},
		{"an index of several packs as git writes it", func(b *box) (string, string) {
			b.manyIndex()
			return "", ""
		}},
		{"a pack with a line break in its name", func(b *box) (string, string) {
			b.git("", "repack", "-adq")
			at := strings.TrimSuffix(b.one(".git/objects/pack/*.idx"), ".idx")
			b.no(os.Rename(b.at(at+".idx"), b.at(".git/objects/pack/a\nb.idx")), os.Rename(b.at(at+".pack"), b.at(".git/objects/pack/a\nb.pack")))
			b.resum(".git/objects/pack/a\nb.idx", mixUp)
			return depreport.BadObjects, "objects/pack/a\nb.idx"
		}},
		{"a commit-graph with another parent", func(b *box) (string, string) {
			b.commit("", "c", "more\n")
			b.git("", "commit-graph", "write", "--reachable")
			b.resum(".git/objects/info/commit-graph", func(s []byte) {
				for d := chunk(s, 8, "CDAT"); len(d) > 0; d = d[36:] {
					if binary.BigEndian.Uint32(d[20:]) != 0x70000000 { // it has a parent: now it has none
						binary.BigEndian.PutUint32(d[20:], 0x70000000)
						return
					}
				}
			})
			return depreport.BadTable, "objects/info/commit-graph"
		}},
		{"a commit-graph with another directory", func(b *box) (string, string) {
			b.commit("", "c", "more\n")
			b.git("", "commit-graph", "write", "--reachable")
			b.resum(".git/objects/info/commit-graph", func(s []byte) {
				d := chunk(s, 8, "CDAT")
				copy(d[:20], d[36:56])
			})
			return depreport.BadTable, "objects/info/commit-graph"
		}},
		{"a chain of commit-graphs with another parent", func(b *box) (string, string) {
			b.commit("", "c", "more\n")
			b.git("", "commit-graph", "write", "--reachable", "--split")
			b.resum(b.one(".git/objects/info/commit-graphs/*.graph"), func(s []byte) {
				d := chunk(s, 8, "CDAT")
				copy(d[:20], d[36:56])
			})
			return depreport.BadTable, "objects/info/commit-graphs/commit-graph-chain"
		}},
		{"a chain of commit-graphs behind another one", func(b *box) (string, string) {
			b.commit("", "c", "more\n")
			b.git("", "commit-graph", "write", "--reachable")
			b.put(".git/objects/info/commit-graphs/commit-graph-chain", []byte(strings.Repeat("ab", 20)+"\n"))
			return depreport.BadTable, "objects/info/commit-graphs/commit-graph-chain"
		}},
		{"a commit-graph with a commit that git pruned", func(b *box) (string, string) {
			gone := b.commit("", "c", "more\n")
			b.git("", "commit-graph", "write", "--reachable")
			b.git("", "reset", "-q", "--hard", "HEAD~1")
			b.no(os.Remove(b.at(".git/" + loose(gone))))
			return depreport.BadTable, "objects/info/commit-graph"
		}},
		{"objects in another place", func(b *box) (string, string) {
			b.put(".git/objects/info/alternates", []byte("/somewhere\n"))
			return depreport.Elsewhere, "objects/info/alternates"
		}},
		{"an empty list of other places", func(b *box) (string, string) {
			b.put(".git/objects/info/alternates", nil)
			return "", ""
		}},
		{"a directory for the list of other places", func(b *box) (string, string) {
			b.no(os.MkdirAll(b.at(".git/objects/info/alternates"), 0o755))
			return depreport.BadObjects, "objects/info/alternates"
		}},
		{"one half of a pack, and the other half of another one", func(b *box) (string, string) {
			b.put(".git/objects/pack/pack-"+strings.Repeat("ab", 20)+".idx", []byte("junk"))
			b.put(".git/objects/pack/pack-"+strings.Repeat("cd", 20)+".pack", []byte("junk"))
			return "", "" // git reads neither
		}},
		{"a commondir that leads out", func(b *box) (string, string) {
			b.put(".git/commondir", []byte("../../elsewhere\n"))
			return depreport.Elsewhere, "commondir"
		}},
		{"a commondir beside objects", func(b *box) (string, string) {
			b.put(".git/commondir", []byte("../beside/.git\n"))
			return depreport.Elsewhere, "commondir"
		}},
		{"SHA-256 with loose objects", func(b *box) (string, string) {
			longIDs(b)
			return depreport.BadFormat, ""
		}},
		{"SHA-256 with packed objects", func(b *box) (string, string) {
			longIDs(b)
			b.git("", "gc", "-q")
			return depreport.BadFormat, ""
		}},
		{"a branch with an id of 64 digits", func(b *box) (string, string) {
			b.put(".git/refs/heads/long", []byte(strings.Repeat("ab", 32)+"\n"))
			return depreport.BadFormat, ""
		}},
		{"SHA-256 with packed objects, and refs that nobody reads", func(b *box) (string, string) {
			longIDs(b)
			b.git("", "gc", "-q")
			b.no(os.RemoveAll(b.at(".git/packed-refs")), os.RemoveAll(b.at(".git/refs")), os.Mkdir(b.at(".git/refs"), 0o755), os.RemoveAll(b.at(".git/logs")))
			return depreport.BadFormat, strings.TrimPrefix(b.one(".git/objects/pack/*.idx"), ".git/")
		}},
		{"SHA-256 with one loose object, and refs that nobody reads", func(b *box) (string, string) {
			longIDs(b)
			at := loose(b.git("", "rev-parse", "HEAD:a"))
			s, err := os.ReadFile(b.at(".git/" + at))
			b.no(err, os.RemoveAll(b.at(".git/objects")), os.RemoveAll(b.at(".git/refs")), os.Mkdir(b.at(".git/refs"), 0o755), os.RemoveAll(b.at(".git/logs")))
			b.put(".git/"+at, s)
			return depreport.BadFormat, at
		}},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			b.repo("")
			b.repo("beside")
			b.git("", "commit", "-q", "--allow-empty", "-m", "another")
			if strings.HasPrefix(x.name, "a pack of the base") {
				b.git("", "gc", "-q")
			}
			b.reviewed()
			lie := b.git("", "commit-tree", "-m", "hidden", "HEAD^{tree}")
			why, at := x.break_(b)
			id := b.git("beside", "commit-tree", "-m", "hidden", "HEAD^{tree}")
			h, said := b.report()
			beside := lists("beside/.git", 1, b.says("beside", id, "patch against the empty tree", added("a", "one\n")), 0, "", 0)
			if why == "" {
				shows(t, h, 0, lists(".git", 1, b.says("", lie, "patch against the empty tree", added("a", "one\n")), 0, "", 0), beside)
				return
			}
			shows(t, h, 0, fmt.Sprintf("== .git unread: %s %s\n", why, depreport.Shown(at)), beside)
			if want := fmt.Sprintf("snapshot \".git\" is unread: %s %q\n", why, at); !strings.Contains(said, want) || strings.Contains(said, "beside") {
				t.Errorf("the log has %q", said)
			}
		})
	}
}

// mixUp gives the first object in the index s of a pack the place of the second one, and that one its place.
func mixUp(s []byte) { swap(s[8+256*4+int(binary.BigEndian.Uint32(s[8+255*4:]))*24:], 4) }

// manyIndex packs all objects, writes the index of several packs, and is the name of the only pack in it.
func (b *box) manyIndex() string {
	b.t.Helper()
	b.git("", "repack", "-adq")
	b.git("", "multi-pack-index", "write")
	return strings.TrimSuffix(filepath.Base(b.one(".git/objects/pack/*.idx")), ".idx")
}

func sum(s string) []byte {
	h := sha1.Sum([]byte(s))
	return h[:]
}

// longIDs makes the workspace's repo anew with ids of 64 digits.
func longIDs(b *box) {
	b.t.Helper()
	b.no(os.RemoveAll(b.at(".git")))
	b.git("", "init", "-q", "-b", "main", "--object-format=sha256")
	b.commit("", "a", "one\n")
}

// #964: a linked worktree has the objects of its repo, so nobody reads it either if one of these lies. The file is none of its own.
func TestUnreadWorktree(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.repo("main")
	b.git("main", "worktree", "add", "-q", "--detach", "../tree")
	at := loose(strings.Repeat("ab", 20))
	b.put("main/.git/"+at, []byte("junk"))
	h, _ := b.report()
	shows(t, h, 0, "== main/.git unread: objects "+at+"\n", "== main/.git/worktrees/tree unread: objects \n")
}

// #964: a git dir that a task made in the objects of another one hides no lie there.
func TestGitDirInObjects(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.repo("")
	at := loose(b.git("", "rev-parse", "HEAD:a"))
	in := ".git/" + filepath.Dir(at)
	b.no(os.Mkdir(b.at(in+"/refs"), 0o755), os.Mkdir(b.at(in+"/objects"), 0o755))
	b.write(in+"/HEAD", "ref: refs/heads/main\n")
	b.put(".git/"+at, packed("blob", "two\n"))
	h, _ := b.report()
	shows(t, h, 0, "== .git unread: objects "+at+"\n", lists(in, 0, "", 0, "", 0))
}

// #964: a git that something else ends, such as the kernel for its memory, says nothing about its git dir. Only this one is unread.
func TestGitStops(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	b := newBox(t)
	b.repo("a")
	b.git("a", "worktree", "add", "-q", "--detach", "../tree")
	b.git("a", "gc", "-q")
	b.reviewed()
	b.repo("z")
	id := b.git("z", "rev-parse", "HEAD")
	want := lists("z/.git", 0, "", 1, b.says("z", id, added("a", "one\n")), 0)
	path := os.Getenv("PATH")
	const object, pack = `*/a/.git/objects" cat-file --batch"`, `*" index-pack "*/a/.git/objects/*`
	for i, x := range []struct{ name, call string }{ // the objects that git has, and what it does
		{"index-pack of the base", pack}, // which has the same pack, so git doesn't check that of the snapshot
		{"index-pack", pack},
		{"the list", `*/a/.git/objects" cat-file --batch-all-objects "*`},
		{"an index", `*/a/.git/objects" ls-files "*`},
		{"an object", object},
		{"what it says", `*/a/.git/objects" cat-file --batch-check"`},
		{"a directory that an index names", object},
	} {
		t.Run(x.name, func(t *testing.T) {
			if strings.HasPrefix(x.name, "a directory") { // which git has to read, because no staged file makes it
				b.swapID("a/.git/index", b.git("a", "rev-parse", "HEAD^{tree}"), b.tree("a", "x", "two\n"), 0)
			}
			if i > 0 {
				b.no(os.RemoveAll(filepath.Join(b.base, "a")))
			}
			dir := t.TempDir()
			script := "#!/bin/sh\ncase \"$GIT_OBJECT_DIRECTORY $*\" in\n" + x.call + ") kill -9 $$ ;;\nesac\nexec " + git + " \"$@\"\n"
			b.no(os.WriteFile(filepath.Join(dir, "git"), []byte(script), 0o755))
			t.Setenv("PATH", dir+":"+path)
			h, _ := b.report()
			shows(t, h, 0, "== a/.git unread: git \n", "== a/.git/worktrees/tree unread: git \n", want)
		})
	}
}

// #964: the objects of a repo that have files of their own share one time, and so does all that a reader gives of one commit.
func TestObjectTime(t *testing.T) {
	b := newBox(t)
	first := b.repo("")
	for _, c := range []struct {
		spent, left time.Duration
		want        string
	}{{0, time.Hour, ""}, {gitTime, time.Hour, depreport.GitFailed}, {0, 0, depreport.GitFailed}} {
		s, z := &store{spent: c.spent}, &inflater{from: bufio.NewReader(nil), buf: make([]byte, 64<<10), end: time.Now().Add(c.left)}
		l := &wsfs.Limit{Ctx: context.Background(), Entries: 100}
		b.no(l.Walk(b.at(".git/objects"), func(e wsfs.Entry) error { return s.take(e, strings.TrimPrefix(e.Rel, "."), z) }))
		if s.unread != c.want || s.spent <= c.spent {
			t.Errorf("after %v, and with %v left, the store is unread: %q %q, and %v are gone", c.spent, c.left, s.unread, s.at, s.spent)
		}
	}

	r, tree := b.run()
	s := tree.stores[0]
	x := r.reader(s)
	lower(t, &gitTime, time.Nanosecond)
	if r.reader(s) != x {
		t.Error("another reader, and the first one had time left")
	}
	for end := time.Now().Add(20 * time.Second); x.lost() == nil; x.Commit(first) { // its time started again, and is over now
		if time.Now().After(end) {
			t.Fatal("the time of a reader doesn't start again")
		}
	}
	gitTime = time.Hour
	y := r.reader(s)
	if _, err := y.Commit(first); y == x || err != nil || y.lost() != nil {
		t.Errorf("a reader that nobody asked for too long can't be replaced: %v, %v", err, y.lost())
	}
	y.timer.Stop()
	w := walk{r: r, x: y, seen: make([]bool, len(s.commits)), left: 1}
	if b.no(w.from([]string{first}, nil)); !y.timer.Stop() {
		t.Error("the time of a reader doesn't start again at a commit that the base has")
	}
}

// #964: a lie in the base hides nothing: what it says that it had counts as new.
func TestBaseThatLies(t *testing.T) {
	t.Parallel()
	b, w := newBox(t), word()
	first := b.repo("")
	b.reviewed()
	id := b.commit("", "b", w)
	b.no(os.MkdirAll(filepath.Join(b.base, ".git", filepath.Dir(loose(id))), 0o755), os.WriteFile(filepath.Join(b.base, ".git", loose(id)), []byte("junk"), 0o644))
	h, _ := b.report()
	shows(t, h, 0, lists(".git", 0, "", 2, b.says("", first, added("a", "one\n"))+b.says("", id, added("b", w)), 0))
}

// #964: a commit of which git can read only a part is listed, and what can't be read has a line.
func TestBrokenCommits(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	first := b.repo("")
	b.reviewed()
	blob := b.git("", "rev-parse", "HEAD:a")
	raw, err := hex.DecodeString(blob)
	b.no(err)
	object := func(kind, text string) string {
		return b.feed("", text, "hash-object", "-w", "--literally", "-t", kind, "--stdin")
	}
	twice := object("tree", "100644 x\x00"+string(raw)+"100644 x\x00"+string(raw))
	rawTwice, _ := hex.DecodeString(twice)
	above := object("tree", "40000 sub\x00"+string(rawTwice)+"100644 z\x00"+string(raw))
	who := "T <t@x> 1700000100 +0000"
	bad := object("commit", "tree "+above+"\nparent "+first+"\nauthor "+who+"\ncommitter "+who+"\n\nbad\n")
	none := object("commit", "tree "+strings.Repeat("ab", 20)+"\nauthor "+who+"\ncommitter "+who+"\n\nnone\n")
	odd := object("commit", "tree "+object("tree", "100644 file\x00"+string(rawTwice))+"\nauthor "+who+"\ncommitter "+who+"\n\nodd\n")
	below, trees := oid(rawTwice), ""
	for range 2050 { // directories in each other: all of them in one git
		trees += "040000 tree " + below.String() + "\tn\n\n"
		below = oid(sum("tree 28\x0040000 n\x00" + string(below[:])))
	}
	b.feed("", trees, "mktree", "--batch", "--missing")
	deep := object("commit", "tree "+below.String()+"\nauthor "+who+"\ncommitter "+who+"\n\ndeep\n")
	junk := object("commit", "junk\n")
	h, _ := b.report()
	texts := map[string]string{
		bad:  b.says("", bad, "delete: a\n", "directory that isn't as git writes one, content not shown: sub/\n", added("z", "one\n")),
		none: b.says("", none, "directory that isn't here, content not shown: ./\n"),
		odd:  b.says("", odd, "add mode 0644, its content isn't here: file\n"),
		deep: b.says("", deep, "the rest isn't shown, because this commit has directories that are more than 2048 deep in each other\n"),
	}
	all := ""
	for _, id := range backwards(bad, none, odd, deep) {
		all += texts[id]
	}
	shows(t, h, 4, lists(".git", 5, all, 0, "", 0), "left "+junk+" of 0 bytes\n")
}

// #964: a git that hangs or a disk that is too slow ends with its git dir unread, and with nothing of it on the page.
func TestSlowGit(t *testing.T) {
	b := newBox(t)
	b.repo("")
	b.repo("beside")
	lower(t, &gitTime, time.Nanosecond)
	h, _ := b.report()
	shows(t, h, 0, "== .git unread: git \n", "== beside/.git unread: git \n")
}
