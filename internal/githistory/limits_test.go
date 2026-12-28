package githistory

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/depreport"
	"agentbox/internal/escape"
)

// chain adds n commits to the branch of the repo dir, which has one, and is their ids, the oldest first. Each has another file f, of so many lines.
func (b *box) chain(dir, branch string, n, lines int) []string {
	b.t.Helper()
	b.n++
	var s strings.Builder
	for i := range n {
		body := strings.Repeat(fmt.Sprintf("%015d\n", b.n+i), lines)
		fmt.Fprintf(&s, "commit refs/heads/%s\ncommitter T <t@x> %d +0000\ndata 2\nm\n", branch, 1700000000+b.n+i)
		if i == 0 {
			fmt.Fprintf(&s, "from refs/heads/%s^0\n", branch)
		}
		fmt.Fprintf(&s, "M 100644 inline f\ndata %d\n%s\n", len(body), body)
	}
	b.n += n
	b.feed(dir, s.String(), "fast-import", "--quiet")
	ids := strings.Fields(b.git(dir, "rev-list", "--reverse", fmt.Sprintf("--max-count=%d", n), branch))
	b.git(dir, "reset", "-q", "--hard")
	return ids
}

// #964: what a commit has and a page can't show counts as not shown. What a work tree of the repo has at the same path doesn't: the review
// of the files has that one, and counts it. The line of the commit is the same.
func TestInFiles(t *testing.T) {
	const bin, other = "\x00\xff\n", "\x00\xfe\n"
	put := func(b *box, dir, name, text string) {
		b.write(filepath.Join(dir, name), text)
		b.git(dir, "add", name)
		b.git(dir, "commit", "-qm", "a file")
	}
	for _, x := range []struct {
		name string
		run  func(b *box) // after the review of a repo with one commit
		want int
	}{
		{"the same file", func(b *box) { put(b, "", "b", bin) }, 0},
		{"a file of the same size", func(b *box) { put(b, "", "b", bin); b.write("b", other) }, 1},
		{"a longer file", func(b *box) { put(b, "", "b", bin); b.write("b", bin+bin) }, 1},
		{"no file", func(b *box) { put(b, "", "b", bin); b.no(os.Remove(b.at("b"))) }, 1},
		{"a file elsewhere", func(b *box) { put(b, "", "b", bin); b.no(os.Rename(b.at("b"), b.at("c"))) }, 1},
		{"a file of another mode", func(b *box) { put(b, "", "b", bin); b.no(os.Chmod(b.at("b"), 0o755)) }, 1},
		{"a directory there", func(b *box) { put(b, "", "b", bin); b.no(os.Remove(b.at("b")), os.Mkdir(b.at("b"), 0o755)) }, 1},
		{"each older version", func(b *box) { put(b, "", "b", other); put(b, "", "b", other+bin); put(b, "", "b", bin) }, 2},
		{"a hidden commit of the file that is there", func(b *box) {
			put(b, "", "b", bin)
			b.git("", "reset", "-q", "--soft", "HEAD~1")
			b.git("", "reset", "-q")
		}, 0},
		{"below a directory", func(b *box) { put(b, "", "d/e/b", bin) }, 0},
		{"in the work tree of its branch", func(b *box) {
			b.git("", "worktree", "add", "-q", "-b", "side", "tree")
			put(b, "tree", "b", bin)
			b.write("tree/.git", "gitdir: /workspace/.git/worktrees/tree\n") // as a task's git writes it
		}, 0},
		{"in the work trees of nine branches", func(b *box) {
			for i := range 9 {
				tree := fmt.Sprint("tree", i)
				b.git("", "worktree", "add", "-q", "-b", "side"+tree, tree)
				put(b, tree, tree, bin+tree)
				b.write(tree+"/.git", "gitdir: /workspace/.git/worktrees/"+tree+"\n")
			}
		}, 0},
		{"in a clone of the bare repo that has it first", func(b *box) {
			b.git("", "clone", "-q", "--bare", ".", "bare")
			b.git("", "clone", "-q", "bare", "clone")
			put(b, "clone", "b", bin)
			b.git("clone", "push", "-q", "origin", "main")
		}, 0},
		{"in another repo", func(b *box) {
			b.repo("else")
			put(b, "else", "b", bin)
			b.git("else", "reset", "-q", "--hard", "HEAD~1")
			b.write("b", bin)
		}, 1},
		{"a file with a reason of its own", func(b *box) { put(b, "", ".gitattributes", "*.txt working-tree-encoding=UTF-16\n") }, 1},
		{"a message of 64 KiB", func(b *box) { b.git("", "commit", "-q", "--allow-empty", "-m", strings.Repeat("a", 64<<10-1)) }, 0},
		{"a longer message", func(b *box) { b.git("", "commit", "-q", "--allow-empty", "-m", strings.Repeat("a", 64<<10)) }, 1},
		{"a commit in another encoding", func(b *box) {
			b.git("", "-c", "i18n.commitEncoding=UTF-7", "commit", "-q", "--allow-empty", "-m", "another encoding")
		}, 1},
		{"a submodule", func(b *box) {
			b.repo("sub")
			b.git("", "add", "sub")
			b.git("", "commit", "-qm", "with a repo")
		}, 0},
		{"a submodule at another commit", func(b *box) {
			b.repo("sub")
			b.git("", "add", "sub")
			b.git("", "commit", "-qm", "with a repo")
			put(b, "sub", "b", "two\n")
		}, 1},
	} {
		t.Run(x.name, func(t *testing.T) {
			t.Parallel()
			b := newBox(t)
			b.repo("")
			b.reviewed()
			x.run(b)
			h, _ := b.report()
			if h.NotShown != int64(x.want) || !strings.Contains(page(h), "\ncommit ") {
				t.Errorf("%d not shown, want %d\n%s", h.NotShown, x.want, page(h))
			}
		})
	}
}

// #964: 1,000 commits show, whatever git dirs they are in, and the ones that no branch reaches come first. The others are counted and named.
func TestManyCommits(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.repo("a")
	b.repo("b")
	b.reviewed()
	old := b.chain("a", "main", 501, 1)
	b.chain("b", "main", 500, 1)
	h, _ := b.report()
	count := func(text string) int { return strings.Count("\n"+text, "\ncommit ") }
	a, z := h.Dirs[0], h.Dirs[1]
	if a.Other.Commits != 501 || z.Other.Commits != 500 || count(a.Other.Text) != 500 || count(z.Other.Text) != 500 || a.Alone.Commits+z.Alone.Commits != 0 {
		t.Errorf("%d of %d and %d of %d commits show", count(a.Other.Text), a.Other.Commits, count(z.Other.Text), z.Other.Commits)
	}
	if !slices.Equal(a.Left, []depreport.LeftOut{{OID: old[0]}}) || z.Left != nil || a.More+z.More+h.NotShown != 0 {
		t.Errorf("left out: %+v and %+v, not shown %d; want %s", a.Left, z.Left, h.NotShown, old[0])
	}

	// one that nothing names, older than all the others
	b.n = -1000
	hidden := b.git("b", "commit-tree", "-m", "hidden", "HEAD^{tree}")
	h, _ = b.report()
	a, z = h.Dirs[0], h.Dirs[1]
	if z.Alone.Commits != 1 || !strings.HasPrefix(z.Alone.Text, "commit "+hidden+"\n") || count(a.Other.Text)+count(z.Other.Text) != 999 {
		t.Errorf("%d of the first list: %q, and %d of the second", z.Alone.Commits, z.Alone.Text, count(a.Other.Text)+count(z.Other.Text))
	}
	if !slices.Equal(a.Left, []depreport.LeftOut{{OID: old[0]}, {OID: old[1]}}) && !slices.Equal(a.Left, []depreport.LeftOut{{OID: old[1]}, {OID: old[0]}}) {
		t.Errorf("left out: %+v", a.Left)
	}
}

// #964: 16 MiB of text end the lists before 1,000 commits do. Of those that no branch reaches the longest one goes, and of the others the oldest.
func TestLongCommits(t *testing.T) {
	t.Parallel()
	b := newBox(t)
	b.repo("")
	b.reviewed()
	const lines = 60_000 // 960 kB, and 1,320 kB in an answer
	b.git("", "branch", "side")
	hidden := b.chain("", "side", 2, lines)
	b.git("", "branch", "-D", "side")
	small := b.git("", "commit-tree", "-m", "small", "HEAD^{tree}")
	ids := b.chain("", "main", 9, lines)
	h, _ := b.report()
	d := h.Dirs[0]
	out, err := h.Encode()
	b.no(err)
	if len(out) > depreport.MaxReport || len(out) < depreport.MaxReport-4<<20 {
		t.Errorf("the answer has %d bytes", len(out))
	}
	// each patch of the chain but the first one takes out as much as it puts in: 2,640 kB
	shows := func(text, id string) bool { return strings.Contains(text, "commit "+id+"\n") }
	if d.Alone.Commits != 3 || !shows(d.Alone.Text, small) || !shows(d.Alone.Text, hidden[0]) || !shows(d.Alone.Text, hidden[1]) {
		t.Errorf("%d commits that no branch reaches, and %d bytes of them", d.Alone.Commits, len(d.Alone.Text))
	}
	var left []string
	for _, l := range d.Left {
		left = append(left, l.OID)
	}
	slices.Reverse(left)
	if n := len(left); d.Other.Commits != 9 || n < 5 || !slices.Equal(left, ids[:n]) || !shows(d.Other.Text, ids[n]) || h.NotShown != 0 {
		t.Errorf("%d other commits, left out %q of %q", d.Other.Commits, left, ids)
	}
}

// #964: a commit that no branch reaches is left out only for a shorter one.
func TestLongestGoes(t *testing.T) {
	b := newBox(t)
	b.repo("")
	b.reviewed()
	b.git("", "branch", "side")
	long := b.chain("", "side", 1, 2000)[0] // 42 kB
	short := append(b.chain("", "side", 1, 1), b.chain("", "side", 1, 1)...)
	b.git("", "branch", "-D", "side")
	b.commit("", "b", "x\n")
	whole, most := maxText, maxShown
	lower(t, &maxMade, maxMade)
	state := func() (alone, other, left int) {
		h, _ := b.report()
		d := h.Dirs[0]
		if d.Alone.Commits != 3 || d.Other.Commits != 1 {
			t.Errorf("%d and %d commits", d.Alone.Commits, d.Other.Commits)
		}
		return strings.Count(d.Alone.Text, "commit "), strings.Count(d.Other.Text, "commit "), len(d.Left)
	}
	// the second one takes all of the long text away again
	lower(t, &maxText, 1<<20+60_000)
	h, _ := b.report()
	d := h.Dirs[0]
	if l := d.Left; len(l) != 1 || l[0].OID != long && l[0].OID != short[0] || l[0].Size < 40_000 || !strings.Contains(d.Alone.Text, "commit "+short[1]+"\n") || !strings.Contains(d.Other.Text, "commit ") {
		t.Errorf("left out %+v; the texts have %d and %d bytes", l, len(d.Alone.Text), len(d.Other.Text))
	}
	maxText = whole
	lower(t, &maxShown, 2)
	if a, o, l := state(); a != 2 || o != 0 || l != 2 {
		t.Errorf("of two that show, %d in the first list and %d in the second, and %d left out", a, o, l)
	}
	maxShown, maxMade = most, 1
	if a, o, l := state(); a != 1 || o != 1 || l != 2 {
		t.Errorf("with one patch made, %d in the first list and %d in the second, and %d left out", a, o, l)
	}
}

// #964: whatever their order, those hidden commits stay that take the least room in the answer, where a quote takes two bytes.
func TestLeastRoomStays(t *testing.T) {
	quotes, plain := strings.Repeat(`"`, 63)+"\n", strings.Repeat("a", 63)+"\n"
	texts := []string{strings.Repeat(quotes, 100), strings.Repeat(quotes, 110), strings.Repeat(plain, 120)}
	for _, order := range [][]int{{0, 1, 2}, {2, 1, 0}, {1, 2, 0}} {
		b := newBox(t)
		b.repo("")
		b.reviewed()
		var ids [3]string
		for _, i := range order {
			tree := b.feed("", "100644 blob "+b.feed("", texts[i], "hash-object", "-w", "--stdin")+"\tf\n", "mktree")
			ids[i] = b.git("", "commit-tree", "-m", "hidden", tree)
		}
		lower(t, &maxText, 1<<20+23_000) // for the first and the third
		h, _ := b.report()
		for i, id := range ids {
			if strings.Contains(h.Dirs[0].Alone.Text, "commit "+id+"\n") == (i == 1) {
				t.Errorf("made as %v, and number %d is wrong:\n%+v", order, i, h.Dirs[0].Left)
			}
		}
	}
}

// #964: of the commits that a branch reaches the page has none that is older than one without room, but for those that no page has room for.
func TestOldestGo(t *testing.T) {
	b := newBox(t)
	b.repo("")
	b.reviewed()
	const line = "0123456789abcde\n" // 22 bytes of an answer, and as many in the message
	old := b.commit("", "old", "x\n")
	long := b.commit("", "long", strings.Repeat(line, 1000))
	id := b.commit("", "new", strings.Repeat(line, 500))
	for room, want := range map[int]string{
		90_000: id + long + old,
		60_000: id,
		40_000: id + old,
	} {
		lower(t, &maxText, 1<<20+room)
		h, _ := b.report()
		d, shown, left := h.Dirs[0], "", ""
		for _, id := range []string{id, long, old} {
			if strings.Contains(d.Other.Text, "commit "+id+"\n") {
				shown += id
			} else {
				left += id
			}
		}
		named := ""
		for _, l := range d.Left {
			named += l.OID
		}
		if shown != want || named != left || d.Other.Commits != 3 || h.NotShown != 0 {
			t.Errorf("with room for %d bytes it shows %s and names %s", room, shown, named)
		}
	}
}

// #964: a file that is too large to show has its sum, and one that is staged isn't there again if a work tree has it. A run reads only so
// much for that, and what it doesn't read it says.
func TestLargeFiles(t *testing.T) {
	b := newBox(t)
	b.repo("")
	b.reviewed()
	large := strings.Repeat("0123456789abcde\n", 70_000)
	b.write("x", large)
	b.write("y", large+"y\n")
	b.git("", "add", ".")
	says := func(name string, size int, sum string) string {
		return fmt.Sprintf("staged, add mode 0644, %d bytes, %scontent not shown: %s\n", size, sum, name)
	}
	sha := func(s string) string { return fmt.Sprintf("sha256 %x, ", sha256.Sum256([]byte(s))) }
	want := func(not int, text string) {
		t.Helper()
		h, _ := b.report()
		shows(t, h, not, lists(".git", 0, text, 0, "", 0))
	}
	want(0, "")
	lower(t, &maxCompared, 2_000_000)
	want(1, says("y", 1120002, sha(large+"y\n")))
	b.no(os.Remove(b.at("x")), os.Remove(b.at("y")))
	want(2, says("x", 1120000, sha(large))+says("y", 1120002, sha(large+"y\n")))
	lower(t, &maxSums, 2_000_000)
	want(2, says("x", 1120000, sha(large))+says("y", 1120002, ""))
	maxCompared, maxSums = 8<<30, 2<<30
	b.tried()
	b.write("x", large)
	b.tried()
}

// tried compares the answer of a try after one that used up every limit, before something stopped it, with that of a new run.
func (b *box) tried() {
	b.t.Helper()
	r, now := b.run()
	for _, p := range now.repos {
		r.checkIndex(now, p)
	}
	r.notShown, r.sums, r.compared, r.looks = 5, 0, 0, -1
	h, err := r.history(&tree{}, now, &known{}, nil)
	b.no(err)
	if want, _ := b.compare(b.t.TempDir(), b.ws); page(h) != page(want) {
		b.t.Errorf("a second try says\n%s\nand a new run\n%s", page(h), page(want))
	}
}

// #964: a task can make any number of work trees. After so many looks at them all that is staged shows, and each file of a commit without its
// content counts.
func TestManyLooks(t *testing.T) {
	b := newBox(t)
	b.repo("")
	b.commit("", "z", "z\n")
	b.reviewed()
	b.write("b", "\x00\xff\n")
	b.git("", "add", "b")
	b.git("", "commit", "-qm", "an image")
	id := b.git("", "rev-parse", "HEAD")
	b.git("", "rm", "-q", "z") // the work tree lacks it too
	b.write("new", "new\n")
	b.git("", "add", "new")
	sum := fmt.Sprintf("add mode 0644, 3 bytes, sha256 %x, content not shown: b\n", sha256.Sum256([]byte("\x00\xff\n")))
	h, _ := b.report()
	shows(t, h, 0, lists(".git", 0, "", 1, b.says("", id, sum), 0))
	b.tried()
	lower(t, &maxLooks, 2)
	h, _ = b.report() // new and z: none is left for b
	shows(t, h, 1, lists(".git", 0, "", 1, b.says("", id, sum), 0))
	lower(t, &maxLooks, 0)
	h, _ = b.report()
	shows(t, h, 1, lists(".git", 0, "staged, "+added("new", "new\n")+"staged, delete: z\n", 1, b.says("", id, sum), 0))
}

// #964: a text takes in the answer what cost says, so the answer has room for all that was taken.
func TestCost(t *testing.T) {
	size := func(text string) int {
		h := &depreport.History{Dirs: []depreport.GitDir{{Dir: "a", Alone: &depreport.Commits{Text: text}, Other: &depreport.Commits{}}}}
		s, err := h.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return len(s)
	}
	text := "\n→"
	for c := byte(' '); c <= '~'; c++ {
		text += string(c)
	}
	if got, want := cost(text), size(text+"x")-size("x"); got != want {
		t.Errorf("%d, and the encoder needs %d", got, want)
	}
}

// #964: 10,000 of the commits that are left out have a name, and the others are counted.
func TestNamesOfLeft(t *testing.T) {
	b := newBox(t)
	b.repo("a")
	b.repo("b")
	b.reviewed()
	b.chain("a", "main", depreport.MaxLeft-3, 1)
	b.chain("b", "main", 10, 1)
	lower(t, &maxShown, 2)
	h, _ := b.report()
	a, z := h.Dirs[0], h.Dirs[1]
	if named, all := len(a.Left)+len(z.Left), a.Other.Commits+z.Other.Commits; named != depreport.MaxLeft || all != depreport.MaxLeft+7 || a.More+z.More != 5 {
		t.Errorf("%d of %d have a name, and %d don't", named, all, a.More+z.More)
	}
}

// odd is a text with what can change a page: control characters, bidi, a zero-width space, a byte that isn't UTF-8, and lines of the page's.
const odd = "\x1b[31m\u202eevil\u200b\xff"

// #964: a text of the repo never stands where the page has its own lines.
func TestTextOfARepo(t *testing.T) {
	t.Parallel()
	const lines = "\n== files ==\ncommit 0000000000000000000000000000000000000000\nnot shown: 0\n"
	var own []string
	for _, x := range []struct{ message, author, name, body string }{
		{"harmless" + strings.ReplaceAll(lines, "=", "-"), "Someone", "name", "text\n" + strings.ReplaceAll(lines, "=", "-")},
		{odd + lines, "Some" + "\x1b[31m\u202e\xff" + "one", "== files ==\nname\u202e", strings.TrimSuffix(odd, "\xff") + lines},
	} {
		b := newBox(t)
		b.repo("")
		b.reviewed()
		blob := b.feed("", x.body, "hash-object", "-w", "--stdin")
		b.feed("", "100644 blob "+blob+"\t"+x.name+"\x00", "update-index", "-z", "--add", "--index-info")
		tree := b.git("", "write-tree")
		who := x.author + " <t@x> 1700000100 +0000"
		b.feed("", "tree "+tree+"\nauthor "+who+"\ncommitter "+who+"\n\n"+x.message, "hash-object", "-w", "--literally", "-t", "commit", "--stdin")
		b.feed("", "object "+tree+"\ntype tree\ntag "+x.author+"\ntagger "+who+"\n\n"+x.message, "hash-object", "-w", "--literally", "-t", "tag", "--stdin")
		h, _ := b.report()
		text := h.Dirs[0].Alone.Text
		var l []string
		for line := range strings.Lines(text) {
			if !strings.HasPrefix(line, "    ") {
				line, _, _ = strings.Cut(line, ": ") // the path comes last
				l = append(l, regexp.MustCompile(`[0-9a-f]{40}|[0-9]+ bytes|, content not shown`).ReplaceAllString(line, "N"))
			}
		}
		if own == nil {
			own = l
			continue
		}
		if !slices.Equal(own, l) {
			t.Errorf("the page's own lines are\n%s\nand with harmless texts\n%s", strings.Join(l, ""), strings.Join(own, ""))
		}
		for _, s := range []string{odd, strings.TrimSuffix(odd, "\xff"), "== files ==", "Some\x1b[31m\u202e\xffone"} {
			if e, _ := escape.String(s); !strings.Contains(text, "    "+e) {
				t.Errorf("%q isn't there as %q:\n%s", s, e, text)
			}
		}
		if e := escape.Name(x.name); !strings.Contains(text, ": "+e+"\n") {
			t.Errorf("the path isn't there as %q:\n%s", e, text)
		}
	}
}
