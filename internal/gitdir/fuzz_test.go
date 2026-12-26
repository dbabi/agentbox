package gitdir

import (
	"maps"
	"strings"
	"testing"

	"agentbox/internal/escape"
)

// FuzzGitDir (#165): a task writes HEAD, the refs and the stash's log that a review reads as root, so they hold any bytes. Two
// versions of them never crash the reader, each line of what moved is printable, and two that differ in a ref give a move,
// as two that git could read in two ways do. The seeds are what git wrote, before and after git pack-refs: those give none.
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
	f.Add(a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3])
	f.Add(a[0], a[1], a[2], a[3], a[0], a[1], a[2], a[3])
	f.Add("ref: refs/heads/next\n", a[1], "", a[3], a[1], "", a[2], a[3][:strings.IndexByte(a[3], '\n')+1])
	f.Add("ref: refs/heads/\x1b[2J\n", "\u202e\n", "# pack-refs with: sorted\n", "\t\n", "", " ", "^", "\x00")
	f.Fuzz(func(t *testing.T, head1, ref1, packed1, log1, head2, ref2, packed2, log2 string) {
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
		// a loose ref and HEAD hold nothing but what they name, so another byte is another ref
		p1, _ := packed(x.files["packed-refs"])
		p2, _ := packed(y.files["packed-refs"])
		delete(p1, "refs/heads/main") // the loose one hides it
		delete(p2, "refs/heads/main")
		s1, _ := stash(x.files[stashLog])
		s2, _ := stash(y.files[stashLog])
		delete(p1, "refs/stash")
		delete(p2, "refs/stash")
		differ := head1 != head2 || ref1 != "" && ref2 != "" && ref1 != ref2 || !maps.Equal(p1, p2) || len(s1) != len(s2) || len(x.bad)+len(y.bad) > 0
		if differ && len(moves) == 0 {
			t.Fatalf("no move between\n%q\n%q", x, y)
		}
	})
}
