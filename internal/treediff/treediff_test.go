package treediff

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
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
		{"another last byte of many", file(big, 0o644), file(big[1:]+"!", 0o644), nil, "bytes changed"},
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
