package gitdir

import (
	"fmt"
	"io"
	"maps"
	"math/big"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/escape"
)

// FuzzGitDir (#165): a task writes HEAD, the refs and the stash's log that a review reads as root, so they hold any bytes. Two
// versions of them never crash the reader, and each line of what moved is printable. They give a move if they differ in a ref or
// in the stash, or if git could read one in two ways, and only then. The seeds are what git wrote, before and after git pack-refs.
//
// It pushes the objects that a branch's review reads too (#956). What git cat-file --batch answers for a tree or a commit is either
// read to its last byte or an error: put together again, the entries or the texts are the object.
func FuzzGitDir(f *testing.F) {
	d := repo(f)
	loose, _, _ := read(f, d)
	git(f, d, "pack-refs", "--all")
	all, _, _ := read(f, d)
	if m := Moves(loose, all); len(m) != 0 {
		f.Fatalf("git pack-refs moved %q", m)
	}
	files := func(d *Dir) [4]string {
		return [4]string{d.files["HEAD"], d.files["refs/heads/main"], d.files["packed-refs"], d.files[stashLog]}
	}
	a, b := files(loose), files(all)
	f.Add(a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3], "", "")
	f.Add(a[0], a[1], a[2], a[3], a[0], a[1], a[2], a[3], "", "")
	f.Add("ref: refs/heads/next\n", a[1], "", a[3], a[1], "", a[2], a[3][:strings.IndexByte(a[3], '\n')+1], "", "")
	f.Add("ref: refs/heads/\x1b[2J\n", "\u202e\n", "# pack-refs with: sorted\n", "\t\n", "", " ", "^", "\x00", "", "")
	one, two := git(f, d, "rev-parse", "main~"), git(f, d, "rev-parse", "main")
	back := strings.Replace(b[2], two+" refs/heads/main\n", one+" refs/heads/main\n", 1)
	if _, ok := packed(back); !ok || back == b[2] {
		f.Fatalf("main isn't packed: %q", b[2])
	}
	f.Add(a[0], "", b[2], a[3], a[0], "", back, a[3], "", "")
	f.Add(a[0], a[1], git(f, d, "rev-parse", "stash")+" refs/stash\n", a[3], a[0], a[1], "", a[3], "", "")
	object := func(kind, text string) string { // as git answers for it; the id isn't checked
		return fmt.Sprintf("%s %s %d\n%s\n", two, kind, len(text), text)
	}
	const who = "A <a@b> 1700000000 +0000\n"
	file, long := rawEntry("100644", "f", one), rawEntry("100644", "f", strings.Repeat("ab", 32))
	head := "tree " + one + "\nparent " + two + "\nauthor " + who + "committer " + who
	for _, o := range [][2]string{
		{object("tree", file+rawEntry("40000", "d", one)), object("commit", head+"\nhi\n")},
		{object("tree", rawEntry("40000", "d", one)+rawEntry("120000", "e", one)+rawEntry("100664", "f", one)) + object("tree", file), object("commit", head+"gpgsig a\n b\n")},
		{object("tree", file[:20]), object("commit", head[:70])},                                                       // cut objects
		{object("tree", file)[:60], object("commit", head+"\nhi")[:120]},                                               // cut answers
		{object("tree", rawEntry("140000", "f", one)), object("commit", head+"x y")},                                   // an odd mode; a header with no end
		{object("tree", rawEntry("040000", "d", one)), object("commit", strings.Replace(head, "author", "x", 1)+"\n")}, // another one
		{object("tree", rawEntry("1000100644", "f", one)), object("commit", strings.ToUpper(head[:45])+head[45:])},     // a long one; an id in capitals
		{strings.Repeat("ab", 32) + object("tree", long)[40:], object("commit", strings.Repeat(head, 2))},              // ids of 64 digits
		{two + " missing\n", two + " missing\n"},
	} {
		f.Add("", "", "", "", "", "", "", "", o[0], o[1])
	}
	f.Fuzz(func(t *testing.T, head1, ref1, packed1, log1, head2, ref2, packed2, log2, tree, commit string) {
		readObjects(t, tree, commit)
		dir := func(head, ref, packed, log string) *Dir {
			d := &Dir{}
			for rest, b := range map[string]string{"HEAD": head, "refs/heads/main": ref, "packed-refs": packed, stashLog: log} {
				if b != "" { // else there is no such file
					d.put(rest, b, "")
				}
			}
			return d
		}
		x, y := dir(head1, ref1, packed1, log1), dir(head2, ref2, packed2, log2)
		moves := Moves(x, y)
		for _, l := range moves {
			if strings.ContainsFunc(l, func(r rune) bool { return !escape.Passes(r) }) {
				t.Fatalf("not printable: %q", l)
			}
		}
		if len(x.bad) == 0 && len(Moves(x, x)) != 0 {
			t.Fatalf("a git dir moves to itself: %q", Moves(x, x))
		}
		refs := func(d *Dir, loose string) map[string]string {
			all, _ := packed(d.files["packed-refs"])
			if loose != "" { // it goes before a packed one, and holds nothing but what it names
				all["refs/heads/main"] = strings.TrimSuffix(loose, "\n")
			}
			return all
		}
		s1, _ := stash(x.files[stashLog])
		s2, _ := stash(y.files[stashLog])
		differ := head1 != head2 || !maps.Equal(refs(x, ref1), refs(y, ref2)) || !slices.Equal(s1, s2) || len(x.bad)+len(y.bad) > 0
		if differ != (len(moves) > 0) {
			t.Fatalf("they differ: %v, and what moved is %q:\n%q\n%q", differ, moves, x, y)
		}
	})
}

// readObjects reads what git answered for a tree, whose directories' answers follow it, and for a commit.
func readObjects(t *testing.T, treeAnswer, commitAnswer string) {
	id, _, _ := strings.Cut(treeAnswer, " ")
	n := 0
	err := NewObjects(io.Discard, strings.NewReader(treeAnswer)).Changes("", id, func(c Change) error {
		if c.Path.Text == "" || c.OldMode != 0 || c.OldID != "" || !isID(c.NewID) {
			t.Fatalf("%q as new: %+v", treeAnswer, c)
		}
		n++
		return nil
	})
	o := NewObjects(io.Discard, strings.NewReader(treeAnswer))
	if size, e := o.open(id, "tree"); e == nil && size < 1<<20 {
		b := make([]byte, size)
		if _, e = io.ReadFull(body{o}, b); e == nil {
			again, entries := "", 0
			for tr := (tree{b: b, n: len(id) / 2}); ; entries++ {
				digits, _, _ := strings.Cut(string(tr.b), " ")
				var x treeEntry
				if x, e = tr.next(); e != nil || x.name == "" {
					break
				}
				mode, _ := new(big.Int).SetString(digits, 8)
				if last := new(big.Int).And(mode, big.NewInt(ModeOdd-1)); last.Uint64() != uint64(x.mode%ModeOdd) || (x.mode >= ModeOdd) != (mode.BitLen() > 16) {
					t.Fatalf("the mode %s reads as %o", digits, x.mode)
				}
				again += rawEntry(digits, x.name, x.id)
			}
			switch {
			case e == nil && again != string(b):
				t.Fatalf("the tree %q reads as %q", b, again)
			case e != nil && err == nil:
				t.Fatalf("the tree %q has an entry that can't be read, and its list of %d paths ends in no error: %v", b, n, e)
			case err == nil && n < entries:
				t.Fatalf("the tree %q has %d entries, and only %d paths", b, entries, n)
			}
		} else if err == nil {
			t.Fatalf("a cut tree %q gives %d paths and no error", treeAnswer, n)
		}
	}
	id, _, _ = strings.Cut(commitAnswer, " ")
	c, err := NewObjects(io.Discard, strings.NewReader(commitAnswer)).Commit(id)
	if err != nil {
		return
	}
	_, answer, _ := strings.Cut(commitAnswer, "\n")
	ids := "tree " + c.Tree + "\n"
	for _, p := range c.Parents {
		ids += "parent " + p + "\n"
	}
	texts := "author " + c.Author.Text + "\ncommitter " + c.Committer.Text + "\n" + c.Headers.Text + "\n" + c.Message.Text
	whole := !c.Author.Cut() && !c.Committer.Cut() && !c.Headers.Cut() && !c.Message.Cut() && len(c.Parents) == c.AllParents
	if whole && (len(answer) < len(ids) || strings.ToLower(answer[:len(ids)]) != ids || !strings.HasPrefix(answer[len(ids):], texts)) {
		t.Fatalf("the commit %q reads as %+v", answer, c)
	}
}
