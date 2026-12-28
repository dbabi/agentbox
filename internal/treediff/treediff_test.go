package treediff

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"iter"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"agentbox/internal/wsfs"
)

// #35: what counts as a changed file, for rootd and for depcheck. The metadata says it where it can, and only then do the bytes.
func TestChanged(t *testing.T) {
	file := func(text string, mode os.FileMode) func(string) error {
		return func(at string) error {
			if err := os.WriteFile(at, []byte(text), 0o600); err != nil {
				return err
			}
			return os.Chmod(at, mode)
		}
	}
	link := func(to string) func(string) error { return func(at string) error { return os.Symlink(to, at) } }
	pipe := func(at string) error { return unix.Mkfifo(at, 0o644) }
	attribute := func(at string) error {
		if err := file("text", 0o644)(at); err != nil {
			return err
		}
		return unix.Setxattr(at, "user.a", []byte("v"), 0)
	}
	big := strings.Repeat("0123456789abcdef", 5<<10) // more than one buffer
	other := func(e *wsfs.Entry) { e.UID++ }
	group := func(e *wsfs.Entry) { e.GID++ }

	for _, c := range []struct {
		name          string
		first, second func(at string) error
		edit          func(*wsfs.Entry) // of the second entry
		want          string            // changed, same, or what only the bytes say: bytes changed, bytes same
	}{
		{"the same bytes, written again", file("text", 0o644), file("text", 0o644), nil, "bytes same"},
		{"no bytes", file("", 0o644), file("", 0o644), nil, "bytes same"},
		{"many bytes", file(big, 0o644), file(big, 0o644), nil, "bytes same"},
		{"other bytes, as many", file("text", 0o644), file("next", 0o644), nil, "bytes changed"},
		{"another last byte of many", file(big, 0o644), file(big[:len(big)-1]+"!", 0o644), nil, "bytes changed"},
		{"one byte more", file("text", 0o644), file("text\n", 0o644), nil, "changed"},
		{"an execute bit", file("text", 0o644), file("text", 0o755), nil, "changed"},
		{"a setuid bit", file("text", 0o755), file("text", 0o755|os.ModeSetuid), nil, "changed"},
		{"another owner", file("text", 0o644), file("text", 0o644), other, "changed"},
		{"another group", file("text", 0o644), file("text", 0o644), group, "changed"},
		{"an extended attribute", file("text", 0o644), attribute, nil, "changed"},
		{"the same extended attribute", attribute, attribute, nil, "bytes same"},
		{"the same link", link("to"), link("to"), nil, "same"},
		{"a link to elsewhere", link("to"), link("up"), nil, "changed"},
		{"another owner of a link", link("to"), link("to"), other, "changed"},
		{"a link in a file's place", file("to", 0o644), link("to"), nil, "changed"},
		{"a file in a link's place", link("to"), file("to", 0o644), nil, "changed"},
		{"a FIFO in a FIFO's place", pipe, pipe, nil, "changed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if strings.Contains(c.name, "attribute") && runtime.GOOS != "linux" {
				t.Skip("wsfs reads extended attributes on Linux only")
			}
			var dirs [2]string
			for i, put := range []func(string) error{c.first, c.second} {
				dirs[i] = t.TempDir()
				if err := put(filepath.Join(dirs[i], "f")); errors.Is(err, unix.ENOTSUP) {
					t.Skip("this filesystem has no extended attributes")
				} else if err != nil {
					t.Fatal(err)
				}
			}
			seen := false
			if _, err := InStep(Nodes(nil, dirs[0], nil), Nodes(nil, dirs[1], nil), func(a, b *Node) error {
				if b.Rel != "f" {
					return nil
				}
				seen = true
				if c.edit != nil {
					c.edit(&b.E)
				}
				changed, unknown, err := Changed(a, b)
				got := map[bool]string{true: "changed", false: "same"}[changed]
				if unknown && err == nil {
					var same bool
					same, err = Same(nil, dirs[1], a, b)
					got = map[bool]string{true: "bytes same", false: "bytes changed"}[same]
				}
				if got != c.want || changed && unknown {
					t.Errorf("%s, want %s", got, c.want)
				}
				return err
			}); err != nil || !seen {
				t.Fatal(seen, err)
			}
		})
	}
}

// #35: a walk of two trees in step gives what one directory after the other gives: each path that differs once, in the order of a walk,
// and all of the first tree's first where only one of the two has a directory.
func TestInStep(t *testing.T) {
	defer func(s func(wsfs.Entry) (string, error)) { Stamp = s }(Stamp)
	Stamp = func(wsfs.Entry) (string, error) { return "", nil } // so two files of one size are the same
	rnd := rand.New(rand.NewPCG(35, 1))
	var grow func(dir string, depth int)
	grow = func(dir string, depth int) {
		for _, name := range []string{"a", "a-", "a.b", "ab", "b"} { // "-" and "." come before a "/", and "b" after it
			switch at := filepath.Join(dir, name); rnd.IntN(7) {
			case 0, 1:
				os.WriteFile(at, []byte("text")[:rnd.IntN(2)], 0o644)
			case 2:
				os.Symlink([]string{"to", "up"}[rnd.IntN(2)], at)
			case 3, 4, 5:
				os.Mkdir(at, []fs.FileMode{0o700, 0o755}[rnd.IntN(2)])
				if depth > 1 {
					grow(at, depth-1)
				}
			}
		}
	}
	type tree struct {
		root string
		at   map[string]Node
		in   map[string][]string // the names in a directory
	}
	plant := func() tree {
		x := tree{t.TempDir(), map[string]Node{}, map[string][]string{}}
		grow(x.root, 3)
		for n, err := range Nodes(nil, x.root, nil) {
			if err != nil {
				t.Fatal(err)
			}
			if x.at[n.Rel] = n; n.Rel != "." {
				x.in[path.Dir(n.Rel)] = append(x.in[path.Dir(n.Rel)], path.Base(n.Rel))
			}
		}
		return x
	}
	compare := func(a, b tree) (got []string, digests [2]string) {
		digests, err := InStep(Nodes(nil, a.root, nil), Nodes(nil, b.root, nil), func(x, y *Node) error {
			switch {
			case y == nil:
				got = append(got, "first "+x.Rel)
			case x == nil:
				got = append(got, "second "+y.Rel)
			case x.Rel == y.Rel:
				got = append(got, "both "+x.Rel)
			default:
				t.Fatalf("%s and %s together", x.Rel, y.Rel)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		return got, digests
	}
	kinds := map[string]int{}
	for range 40 {
		a, b := plant(), plant()
		var want []string
		var all func(x tree, which, rel string)
		all = func(x tree, which, rel string) {
			if _, ok := x.at[rel]; !ok {
				return
			}
			want = append(want, which+" "+rel)
			for _, name := range slices.Sorted(slices.Values(x.in[rel])) {
				all(x, which, path.Join(rel, name))
			}
		}
		var each func(rel string)
		each = func(rel string) {
			x, inA := a.at[rel]
			y, inB := b.at[rel]
			if !inA || !inB || x.Dir != y.Dir {
				if inA && inB {
					kinds[fmt.Sprintf("a directory in the first tree alone: %v", x.Dir)]++
				}
				all(a, "first", rel)
				all(b, "second", rel)
				return
			}
			if x.Meta != y.Meta {
				want = append(want, "both "+rel)
			}
			for _, name := range slices.Compact(slices.Sorted(slices.Values(slices.Concat(a.in[rel], b.in[rel])))) {
				each(path.Join(rel, name))
			}
		}
		each(".")
		got, digests := compare(a, b)
		if !slices.Equal(got, want) {
			t.Fatalf("%d paths:\n%s\nwant %d:\n%s", len(got), strings.Join(got, "\n"), len(want), strings.Join(want, "\n"))
		}
		for i, x := range []tree{a, b} {
			if d, err := Digest(nil, x.root); err != nil || d != digests[i] {
				t.Fatal("the digest of a tree alone is another:", d, digests[i], err)
			}
		}
		if got, digests := compare(a, a); got != nil || digests[0] != digests[1] {
			t.Fatalf("a tree and itself: %q, %q", got, digests)
		}
	}
	if t.Log(kinds); len(kinds) != 2 {
		t.Error("too few kinds of difference")
	}
}

// #35: no two trees have one digest: it holds each path and what a node says, each with its end. And a walk that fails ends the comparison.
func TestInStepNodes(t *testing.T) {
	broken := errors.New("broken")
	of := func(nodes ...Node) iter.Seq2[Node, error] {
		return func(yield func(Node, error) bool) {
			for _, n := range nodes {
				var err error
				if n.Meta == "broken" {
					n, err = Node{}, broken
				}
				if !yield(n, err) {
					return
				}
			}
		}
	}
	digests := map[string]string{}
	for _, nodes := range [][]Node{
		{}, {{Rel: "a", Meta: "bc"}}, {{Rel: "ab", Meta: "c"}}, {{Rel: "a", Meta: "b"}, {Rel: "c", Meta: "d"}}, {{Rel: "a", Meta: "bc"}, {Rel: "d"}},
		{{Rel: "a"}, {Rel: "b"}}, {{Rel: "a"}, {Rel: "c"}}, {{Rel: "a", Meta: "b"}, {Rel: "c"}}, {{Rel: "a", Meta: "bc"}, {Meta: "d"}},
	} {
		two, err := InStep(of(nodes...), of(), func(a, b *Node) error { return nil })
		if same, again := digests[two[0]]; err != nil || again {
			t.Errorf("%v: %v, and the digest is that of %s", nodes, err, same)
		}
		digests[two[0]] = fmt.Sprint(nodes)
	}
	a, b := Node{Rel: "a"}, Node{Rel: "b"}
	bad := Node{Meta: "broken"}
	for name, trees := range map[string][2][]Node{
		"the first tree at once": {{bad}, {a}}, "the second at once": {{a}, {bad}}, "the first later": {{a, bad}, {a, b}}, "the second later": {{a, b}, {a, bad}},
		"after a path of the first alone": {{a, bad}, {b}}, "after one of the second alone": {{b}, {a, bad}},
		"below a directory of the first alone": {{{Rel: "a", Dir: true}, {Rel: "a/b"}, bad}, {a}}, "after a directory of the second alone": {{a, b}, {{Rel: "a", Dir: true}, bad}},
	} {
		if _, err := InStep(of(trees[0]...), of(trees[1]...), func(a, b *Node) error { return nil }); err != broken {
			t.Errorf("%s fails: %v", name, err)
		}
	}
	n := 0
	if _, err := InStep(of(a, b), of(), func(a, b *Node) error { n++; return broken }); err != broken || n != 1 {
		t.Errorf("the caller's error: %v after %d paths", err, n)
	}
}

// #35: a comparison of bytes ends with its job, and fails on what is no regular file any more.
func TestSameEnds(t *testing.T) {
	first, second := t.TempDir(), t.TempDir()
	for _, dir := range []string{first, second} {
		if err := os.WriteFile(filepath.Join(dir, "f"), []byte("text"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gone := errors.New("the caller went away")
	ctx, cancel := context.WithCancelCause(t.Context())
	l := &wsfs.Limit{Ctx: ctx, Entries: 10}
	_, err := InStep(Nodes(nil, first, nil), Nodes(nil, second, nil), func(a, b *Node) error {
		if b.Rel != "f" {
			return nil
		}
		if same, err := Same(l, second, a, b); !same || err != nil {
			t.Error("before the job ends:", same, err)
		}
		cancel(gone)
		if same, err := Same(l, second, a, b); same || err != gone {
			t.Error("after the job ends:", same, err)
		}
		os.Remove(filepath.Join(second, "f"))
		if err := unix.Mkfifo(filepath.Join(second, "f"), 0o644); err != nil {
			t.Error(err)
		}
		if same, err := Same(nil, second, a, b); same || !errors.Is(err, wsfs.ErrNotRegular) {
			t.Error("a FIFO in the file's place:", same, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// #35: a link's target is read from its metadata, and a file has none.
func TestTarget(t *testing.T) {
	dir := t.TempDir()
	os.Symlink("../a b", filepath.Join(dir, "link"))
	os.WriteFile(filepath.Join(dir, "text"), nil, 0o644)
	got := map[string]string{}
	for n, err := range Nodes(nil, dir, nil) {
		if err != nil {
			t.Fatal(err)
		}
		if to, link := n.Target(); link != (n.E.Mode&fs.ModeSymlink != 0) || to != "" && !link {
			t.Errorf("%s: %q, %v", n.Rel, to, link)
		} else if link {
			got[n.Rel] = to
		}
	}
	if len(got) != 1 || got["link"] != "../a b" {
		t.Errorf("%q", got)
	}
}
