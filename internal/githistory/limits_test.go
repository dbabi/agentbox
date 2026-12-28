package githistory

import (
	"fmt"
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
	old, shown, made := maxText, maxShown, maxMade
	t.Cleanup(func() { maxText, maxShown, maxMade = old, shown, made })
	state := func() (alone, other, left int) {
		h, _ := b.report()
		d := h.Dirs[0]
		if d.Alone.Commits != 3 || d.Other.Commits != 1 {
			t.Errorf("%d and %d commits", d.Alone.Commits, d.Other.Commits)
		}
		return strings.Count(d.Alone.Text, "commit "), strings.Count(d.Other.Text, "commit "), len(d.Left)
	}
	// the second one takes all of the long text away again
	maxText = 1<<20 + 60_000
	h, _ := b.report()
	d := h.Dirs[0]
	if l := d.Left; len(l) != 1 || l[0].OID != long && l[0].OID != short[0] || l[0].Size < 40_000 || !strings.Contains(d.Alone.Text, "commit "+short[1]+"\n") || !strings.Contains(d.Other.Text, "commit ") {
		t.Errorf("left out %+v; the texts have %d and %d bytes", l, len(d.Alone.Text), len(d.Other.Text))
	}
	maxText = old
	maxShown = 2
	if a, o, l := state(); a != 2 || o != 0 || l != 2 {
		t.Errorf("of two that show, %d in the first list and %d in the second, and %d left out", a, o, l)
	}
	maxShown, maxMade = shown, 1
	if a, o, l := state(); a != 1 || o != 1 || l != 2 {
		t.Errorf("with one patch made, %d in the first list and %d in the second, and %d left out", a, o, l)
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
	old := maxShown
	t.Cleanup(func() { maxShown = old })
	maxShown = 2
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
