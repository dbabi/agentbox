package gitdir

import (
	"maps"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/escape"
)

// FuzzGitDir (#165): a task writes HEAD, the refs and the stash's log that a review reads as root, so they hold any bytes. Two
// versions of them never crash the reader, and each line of what moved is printable. They give a move if they differ in a ref or
// in the stash, or if git could read one in two ways, and only then. The seeds are what git wrote, before and after git pack-refs.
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
	one, two := git(f, d, "rev-parse", "main~"), git(f, d, "rev-parse", "main")
	back := strings.Replace(b[2], two+" refs/heads/main\n", one+" refs/heads/main\n", 1)
	if _, ok := packed(back); !ok || back == b[2] {
		f.Fatalf("main isn't packed: %q", b[2])
	}
	f.Add(a[0], "", b[2], a[3], a[0], "", back, a[3])
	f.Add(a[0], a[1], git(f, d, "rev-parse", "stash")+" refs/stash\n", a[3], a[0], a[1], "", a[3])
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
