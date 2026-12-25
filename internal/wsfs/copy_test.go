package wsfs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
)

var lim = Limits{Bytes: 1 << 20, Entries: 100, Depth: 8}

func walkAt(t *testing.T, ws, rel string, l Limits, charge func(int64) error) ([]Copied, string, error) {
	t.Helper()
	dst := filepath.Join(t.TempDir(), "copy")
	if charge == nil {
		charge = func(int64) error { return nil }
	}
	out, err := WalkAt(ws, rel, dst, l, charge)
	return out, dst, err
}

func sum(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// #747: the copy's files have the content store's modes whatever the workspace's were, its dirs 0700 for the store
// to seal; each entry comes in walk order with the hash of the bytes written; each dir's files are charged once, their
// sizes summed, before any is written (b holds no file, so it is no charge), and charge gets a 0 before each entry.
func TestWalkAt(t *testing.T) {
	ws := t.TempDir()
	ctx := filepath.Join(ws, "apps", "web")
	os.MkdirAll(filepath.Join(ctx, "b", "c"), 0o755)
	os.Chmod(filepath.Join(ctx, "b"), 0o700)
	for name, mode := range map[string]fs.FileMode{"f600": 0o600, "f700": 0o700, "f644": 0o644, "f755": 0o755, "b/c/x": 0o640} {
		if err := os.WriteFile(filepath.Join(ctx, name), []byte(name), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(filepath.Join(ctx, name), mode) // past the umask
	}
	os.WriteFile(filepath.Join(ctx, "Containerfile"), nil, 0o644)
	var charged []int64
	checks := 0
	out, dst, err := walkAt(t, ws, "apps/web", lim, func(n int64) error {
		if n == 0 {
			checks++
		} else {
			charged = append(charged, n)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range out {
		got = append(got, fmt.Sprintf("%s %v %o %d", c.Rel, c.Dir, c.Mode, c.Size))
		if !c.Dir && c.SHA256 != sum(strings.TrimPrefix(c.Rel, "")) && c.Rel != "Containerfile" {
			t.Errorf("%s: sha256 %s", c.Rel, c.SHA256)
		}
		fi, err := os.Lstat(filepath.Join(dst, c.Rel))
		switch {
		case err != nil:
			t.Errorf("%s: %v", c.Rel, err)
		case c.Dir && (!fi.IsDir() || fi.Mode().Perm() != 0o700), !c.Dir && (!fi.Mode().IsRegular() || fi.Mode().Perm() != c.Mode):
			t.Errorf("%s: copied as %v", c.Rel, fi.Mode())
		}
	}
	want := []string{"Containerfile false 444 0", "b true 555 0", "b/c true 555 0", "b/c/x false 444 5", "f600 false 444 4", "f644 false 444 4",
		"f700 false 555 4", "f755 false 555 4"}
	if !slices.Equal(got, want) || !slices.Equal(charged, []int64{16, 5}) || checks != len(want) {
		t.Errorf("copied %q, charged %v, %d checks", got, charged, checks)
	}
	if out, _, err := walkAt(t, ctx, ".", lim, nil); err != nil || len(out) != len(want) {
		t.Errorf("the workspace's root: %d entries, %v", len(out), err)
	}
}

// A link, FIFO or socket anywhere, a context that is a link or no dir, a bad name, or a cap: refused, the copy gone.
func TestWalkAtRefusals(t *testing.T) {
	mk := func(t *testing.T, f func(ctx string)) string {
		ws := t.TempDir()
		ctx := filepath.Join(ws, "c")
		os.MkdirAll(filepath.Join(ctx, "d"), 0o755)
		os.WriteFile(filepath.Join(ctx, "d", "f"), []byte("x"), 0o644)
		f(ctx)
		return ws
	}
	out := t.TempDir()
	short, _ := os.MkdirTemp("/tmp", "wsfs") // a socket's path is at most 108 bytes
	t.Cleanup(func() { os.RemoveAll(short) })
	for _, c := range []struct {
		name  string
		rel   string
		plant func(ctx string)
		l     Limits
		want  error
	}{
		{"a file link", "c", func(ctx string) { os.Symlink(out, filepath.Join(ctx, "d", "l")) }, lim, ErrNotRegular},
		{"a dir link", "c", func(ctx string) { os.Symlink(out, filepath.Join(ctx, "z")) }, lim, ErrNotRegular},
		{"a FIFO", "c", func(ctx string) { syscall.Mkfifo(filepath.Join(ctx, "d", "p"), 0o644) }, lim, ErrNotRegular},
		{"the context a link", "l", func(ctx string) { os.Symlink(ctx, filepath.Join(filepath.Dir(ctx), "l")) }, lim, ErrNotRegular},
		{"a link on the context's path", "l/d", func(ctx string) { os.Symlink(ctx, filepath.Join(filepath.Dir(ctx), "l")) }, lim, ErrNotRegular},
		{"the context a file", "c/d/f", func(string) {}, lim, ErrNotRegular},
		{"no context", "none", func(string) {}, lim, fs.ErrNotExist},
		{"ESC in a name", "c", func(ctx string) { os.WriteFile(filepath.Join(ctx, "a\x1b[2J"), nil, 0o644) }, lim, ErrBadName},
		{"a C1 control", "c", func(ctx string) { os.WriteFile(filepath.Join(ctx, "a\u0085"), nil, 0o644) }, lim, ErrBadName},
		{"a bidi control", "c", func(ctx string) { os.Mkdir(filepath.Join(ctx, "d", "x\u202eyz"), 0o755) }, lim, ErrBadName},
		{"not UTF-8", "c", func(ctx string) { os.WriteFile(filepath.Join(ctx, "a\xff"), nil, 0o644) }, lim, ErrBadName},
		{"DEL", "c", func(ctx string) { os.WriteFile(filepath.Join(ctx, "a\x7f"), nil, 0o644) }, lim, ErrBadName},
		{"past the bytes cap", "c", func(ctx string) { os.WriteFile(filepath.Join(ctx, "big"), make([]byte, 10), 0o644) },
			Limits{Bytes: 10, Entries: 100, Depth: 8}, &CapError{"bytes", 10}},
		{"past the entries cap", "c", func(ctx string) {
			for i := range 3 {
				os.WriteFile(filepath.Join(ctx, fmt.Sprint(i)), nil, 0o644)
			}
		}, Limits{Bytes: 10, Entries: 4, Depth: 8}, &CapError{"entries", 4}},
		{"past the depth cap", "c", func(ctx string) { os.MkdirAll(filepath.Join(ctx, "d", "e", "g"), 0o755) }, Limits{Bytes: 10, Entries: 100, Depth: 2},
			&CapError{"depth", 2}},
	} {
		t.Run(c.name, func(t *testing.T) {
			ws := mk(t, c.plant)
			if _, err := os.Lstat(filepath.Join(ws, "c", "a\xff")); err != nil && c.name == "not UTF-8" {
				t.Skip("this file system refuses a name that is not UTF-8") // APFS does
			}
			_, dst, err := walkAt(t, ws, c.rel, c.l, nil)
			var ce *CapError
			if want, ok := c.want.(*CapError); ok {
				if !errors.As(err, &ce) || *ce != *want {
					t.Errorf("%v, want %v", err, want)
				}
			} else if !errors.Is(err, c.want) {
				t.Errorf("%v, want %v", err, c.want)
			}
			if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the copy is still there: %v", err)
			}
		})
	}
	t.Run("a socket", func(t *testing.T) {
		os.MkdirAll(filepath.Join(short, "c"), 0o755)
		l, err := net.Listen("unix", filepath.Join(short, "c", "s"))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		if _, _, err := walkAt(t, short, "c", lim, nil); !errors.Is(err, ErrNotRegular) {
			t.Errorf("%v", err)
		}
	})
	t.Run("charge refuses", func(t *testing.T) {
		ws := mk(t, func(string) {})
		no := errors.New("no room")
		if _, dst, err := walkAt(t, ws, "c", lim, func(int64) error { return no }); !errors.Is(err, no) {
			t.Errorf("%v", err)
		} else if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the copy is still there: %v", err)
		}
	})
	t.Run("charge stops the walk between two files", func(t *testing.T) {
		ws := mk(t, func(ctx string) { os.WriteFile(filepath.Join(ctx, "d", "g"), []byte("y"), 0o644) })
		late, checks := errors.New("late"), 0
		out, dst, err := walkAt(t, ws, "c", lim, func(n int64) error {
			if n == 0 {
				if checks++; checks == 3 { // d, then d/f, then d/g
					return late
				}
			}
			return nil
		})
		if !errors.Is(err, late) || out != nil {
			t.Errorf("%v, copied %v", err, out)
		} else if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the copy is still there: %v", err)
		}
	})
	t.Run("past the cap of all paths", func(t *testing.T) {
		defer func(n int64) { maxPaths = n }(maxPaths)
		maxPaths = 1000
		ws := mk(t, func(ctx string) { // paths of 200, 400 and 600 bytes
			os.MkdirAll(filepath.Join(ctx, strings.Repeat(strings.Repeat("d", 199)+"/", 3)), 0o755)
		})
		var ce *CapError
		if _, dst, err := walkAt(t, ws, "c", lim, nil); !errors.As(err, &ce) || *ce != (CapError{"path bytes", 1000}) {
			t.Errorf("%v", err)
		} else if _, err := os.Lstat(dst); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the copy is still there: %v", err)
		}
	})
	t.Run("a path past MaxPath", func(t *testing.T) {
		ws := mk(t, func(ctx string) {
			p := ctx
			for i := 0; len(p)-len(ctx) <= MaxPath; i++ {
				p = filepath.Join(p, strings.Repeat("n", 200))
				if err := os.Mkdir(p, 0o755); err != nil {
					t.Skip(err) // a file system with a shorter limit
				}
			}
		})
		if _, _, err := walkAt(t, ws, "c", Limits{Bytes: 10, Entries: 100, Depth: 64}, nil); !errors.Is(err, ErrBadName) {
			t.Errorf("%v", err)
		}
	})
}

// A dir of many names is refused at the entries cap after about one batch more than it, not after reading every name.
func TestWalkAtBatches(t *testing.T) {
	ws := t.TempDir()
	os.Mkdir(filepath.Join(ws, "c"), 0o755)
	for i := range 3 * batch {
		os.WriteFile(filepath.Join(ws, "c", fmt.Sprint(i)), nil, 0o644)
	}
	d, _ := os.Open(ws)
	defer d.Close()
	w := &copier{lim: Limits{Bytes: 1, Entries: 10, Depth: 8}, charge: func(int64) error { return nil }}
	fd, err := openDir(int(d.Fd()), "c")
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(fd)
	var ce *CapError
	if _, err := w.names(fd, ""); !errors.As(err, &ce) || w.entries != 11 {
		t.Errorf("%v after %d names", err, w.entries)
	}
}
