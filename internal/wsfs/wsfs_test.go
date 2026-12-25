package wsfs

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestWalk(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(out, "secret"), []byte("outside"), 0o600)
	os.MkdirAll(filepath.Join(ws, "d/e"), 0o755)
	os.WriteFile(filepath.Join(ws, "d/e/f"), []byte("x"), 0o640)
	os.Symlink(out, filepath.Join(ws, "linkdir"))
	os.Symlink(filepath.Join(out, "secret"), filepath.Join(ws, "linkfile"))
	if err := syscall.Mkfifo(filepath.Join(ws, "fifo"), 0o644); err != nil {
		t.Fatal(err)
	}
	var got []string
	err := Walk(ws, func(e Entry) error {
		got = append(got, e.Rel+" "+e.Mode.Type().String())
		if e.Rel == "linkdir" {
			if l, _ := e.Readlink(); l != out {
				t.Errorf("Readlink = %q", l)
			}
		}
		switch e.Rel {
		case "fifo", "linkfile", "linkdir", "d":
			if f, err := e.Open(); err == nil {
				t.Errorf("Open(%s) = %v; want refused", e.Rel, f.Name())
			}
		case "d/e/f":
			f, err := e.Open()
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if b, err := f.ReadAll(1); string(b) != "x" || err != nil || e.Mode.Perm() != 0o640 {
				t.Errorf("d/e/f: %q %v %v", b, err, e.Mode)
			}
			// the owner and the inode, which a restore's diff compares (#360)
			if fi, err := os.Lstat(filepath.Join(ws, "d/e/f")); err != nil || e.UID != fi.Sys().(*syscall.Stat_t).Uid || e.GID != fi.Sys().(*syscall.Stat_t).Gid ||
				e.Ino != uint64(fi.Sys().(*syscall.Stat_t).Ino) {
				t.Errorf("d/e/f: owner %d:%d, inode %d, Lstat %v", e.UID, e.GID, e.Ino, err)
			}
		}
		return nil
	})
	want := []string{". d---------", "d d---------", "d/e d---------", "d/e/f ----------", "fifo p---------", "linkdir L---------", "linkfile L---------"}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("Walk = %q, %v; want %q", got, err, want)
	}
}

// #914: an agent picks how many entries a tree has. A walk whose names, and what its caller keeps, take more than maxHeld
// ends with a *TreeError that names the dir to delete: the deepest one that more than half of them are under.
func TestWalkHeld(t *testing.T) {
	defer func(n int) { maxHeld = n }(maxHeld)
	maxHeld = 100 * (200 + nameCost)
	name := func(i int) string { return fmt.Sprintf("%0200d", i) } // 100 of them are maxHeld
	fill := func(t *testing.T, dir string, n int) {
		os.MkdirAll(dir, 0o755)
		for i := range n {
			if err := os.WriteFile(filepath.Join(dir, name(i)), nil, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name string
		tree map[string]int // how many names each dir has
		keep int            // what the caller keeps for each file, in names
		want string         // the dir the error names; "" for a whole walk
	}{
		{"within the bound", map[string]int{"a": 99, "b": 99, "c/d": 90}, 0, ""},
		{"one dir", map[string]int{"a/big": 101, "a/small": 3}, 0, "a/big"},
		{"the root", map[string]int{".": 101}, 0, "."},
		{"dirs in one another", map[string]int{"a": 30, "a/~b": 30, "a/~b/~c": 30, "a/~b/~c/~d": 30}, 0, "a/~b"},
		{"kept", map[string]int{"a/x": 40, "b": 40}, 1, "b"},
		{"kept, from many small dirs", map[string]int{"a": 1, "x/1": 9, "x/2": 9, "x/3": 9, "x/4": 9, "x/5": 9, "x/6": 9}, 2, "x"},
		{"kept, from a dir it left", map[string]int{"a/x": 30, "b": 50}, 2, "a/x"},
		{"kept, from a dir it left, too little now", map[string]int{"a/x": 20, "b": 70}, 2, "b"},
	} {
		t.Run(c.name, func(t *testing.T) {
			ws := t.TempDir()
			for d, n := range c.tree {
				fill(t, filepath.Join(ws, d), n)
			}
			err := Walk(ws, func(e Entry) error {
				if e.IsDir() {
					return nil
				}
				return e.Keep(c.keep * (200 + nameCost))
			})
			var te *TreeError
			if c.want == "" {
				if err != nil {
					t.Errorf("Walk: %v", err)
				}
			} else if !errors.As(err, &te) || *te != (TreeError{ws, c.want, TooMany}) || !strings.HasPrefix(err.Error(), strconv.Quote(c.want)+" ") {
				t.Errorf("Walk: %.300v, want %q named", err, c.want)
			}
		})
	}

	t.Run("memory", func(t *testing.T) {
		maxHeld = 256 << 10
		ws := t.TempDir()
		fill(t, filepath.Join(ws, "d"), 5000) // 1.1 MiB of names
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		err := Walk(ws, func(Entry) error { return nil })
		runtime.ReadMemStats(&after)
		var te *TreeError
		if n := after.TotalAlloc - before.TotalAlloc; !errors.As(err, &te) || te.Path != "d" || n > 3<<18 {
			t.Errorf("a dir of 5000 names: %.300v, with %d bytes allocated, want at most 768 KiB", err, n)
		}
	})

	t.Run("depth", func(t *testing.T) {
		ws := t.TempDir()
		deep := strings.TrimSuffix(strings.Repeat("d/", MaxDepth), "/")
		os.MkdirAll(filepath.Join(ws, filepath.Dir(deep)), 0o755)
		if err := Walk(ws, func(Entry) error { return nil }); err != nil {
			t.Errorf("%d dirs in one another: %v", MaxDepth-1, err)
		}
		os.Mkdir(filepath.Join(ws, deep), 0o755)
		var te *TreeError
		if err := Walk(ws, func(Entry) error { return nil }); !errors.As(err, &te) || *te != (TreeError{ws, deep, TooDeep}) {
			t.Errorf("%d dirs in one another: %.300v", MaxDepth, err)
		}
	})
}

// A walk reads a dir's names in batches and passes them on in order, however many there are.
func TestWalkOrder(t *testing.T) {
	ws := t.TempDir()
	for i := range 2*batch + 7 {
		p := filepath.Join(ws, "d", strconv.Itoa(i*7919%10007))
		if i%100 == 0 {
			p = filepath.Join(p, "f")
		}
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var got, want []string
	err := Walk(ws, func(e Entry) error { got = append(got, e.Rel); return nil })
	filepath.WalkDir(ws, func(p string, _ fs.DirEntry, _ error) error {
		r, _ := filepath.Rel(ws, p)
		want = append(want, r)
		return nil
	})
	if err != nil || len(want) < 2*batch || !slices.Equal(got, want) {
		t.Errorf("Walk: %v, %d entries, not the %d that filepath.WalkDir passes on in its order", err, len(got), len(want))
	}
}

// The agent swaps an entry after the walk listed it: the reader still never leaves the tree or blocks.
func TestWalkSwap(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(out, "secret"), []byte("outside"), 0o600)
	os.MkdirAll(filepath.Join(ws, "z"), 0o755) // sorts last: the walk stops at it (#224)
	os.WriteFile(filepath.Join(ws, "f"), nil, 0o644)
	os.WriteFile(filepath.Join(ws, "p"), nil, 0o644)
	var seen []string
	err := Walk(ws, func(e Entry) error {
		seen = append(seen, e.Rel)
		switch e.Rel {
		case "z": // a dir becomes a link to outside before the walk descends
			os.Rename(filepath.Join(ws, "z"), filepath.Join(ws, "z.old"))
			os.Symlink(out, filepath.Join(ws, "z"))
		case "f": // a file becomes a link
			os.Remove(filepath.Join(ws, "f"))
			os.Symlink(filepath.Join(out, "secret"), filepath.Join(ws, "f"))
			if _, err := e.Open(); err == nil {
				t.Error("opened f through a link swapped in")
			}
		case "p": // a file becomes a FIFO with no writer: refused, not blocked
			os.Remove(filepath.Join(ws, "p"))
			syscall.Mkfifo(filepath.Join(ws, "p"), 0o644)
			if _, err := e.Open(); !errors.Is(err, ErrNotRegular) {
				t.Errorf("Open(fifo) = %v", err)
			}
		}
		return nil
	})
	if err == nil || slices.ContainsFunc(seen, func(s string) bool { return strings.Contains(s, "secret") }) {
		t.Errorf("Walk went through the swapped dir: %v %q", err, seen)
	}
	if !slices.Equal(seen, []string{".", "f", "p", "z"}) {
		t.Errorf("Walk saw %q: not every swap ran", seen)
	}
}

func TestReadFile(t *testing.T) { testReadFile(t) }

// The one-name-at-a-time walk, which Linux falls back to when a seccomp filter answers openat2 with ENOSYS, refuses
// the same paths.
func TestReadFileByNames(t *testing.T) {
	old := openFn
	openFn = openatNames
	defer func() { openFn = old }()
	testReadFile(t)
}

// #844: the data ranges of a file hold every byte that it stores, and skip the holes between them. A file with no hole
// is one range, and its filesystem isn't asked. An answer that leads a reader back, or nowhere, is an error.
func TestNextData(t *testing.T) {
	ws := t.TempDir()
	const size = 1 << 30
	data := []int64{0, 300<<20 + 1, 300<<20 + 2, 700 << 20, size - 1}
	f, err := os.Create(filepath.Join(ws, "sparse"))
	if err == nil {
		err = f.Truncate(size)
	}
	for _, off := range data {
		if err == nil {
			_, err = f.WriteAt([]byte("x"), off)
		}
	}
	if err := errors.Join(err, f.Close(), os.WriteFile(filepath.Join(ws, "full"), []byte("12345"), 0o644), os.WriteFile(filepath.Join(ws, "empty"), nil, 0o644),
		os.Link(filepath.Join(ws, "full"), filepath.Join(ws, "same"))); err != nil {
		t.Fatal(err)
	}
	open := func(name string) *File {
		t.Helper()
		fd, err := unix.Open(ws, unix.O_RDONLY|unix.O_DIRECTORY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(fd)
		f, err := openFile(fd, name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}

	s, stored := open("sparse"), int64(0)
	for off, n := int64(0), 0; ; n++ {
		start, end, err := s.NextData(off)
		if err != nil || start < off || end < start || end > size || n > 5 {
			t.Fatalf("range %d, from %d: %d to %d, %v", n, off, start, end, err)
		}
		if len(data) > 0 && start > data[0] {
			t.Fatalf("the byte at %d is in no range", data[0])
		}
		for len(data) > 0 && data[0] < end {
			data = data[1:]
		}
		if off, stored = end, stored+end-start; start == end {
			break
		}
	}
	if len(data) > 0 || stored > 64<<20 {
		t.Errorf("no range has the bytes at %d; the ranges hold %d bytes", data, stored)
	}

	defer func(f func(*os.File, int64, int) (int64, error)) { seek = f }(seek)
	for _, tc := range []struct {
		name       string
		data, hole int64
		err        error // of the call that finds data
		start, end int64
		want       error
	}{
		{"a range", 4096, 8192, nil, 4096, 8192, nil},
		{"data past the size at open", 4096, size + 1, nil, 4096, size, nil},
		{"data only past the size at open", size + 5, size + 9, nil, size, size, nil},
		{"no more data", 0, 0, unix.ENXIO, size, size, nil},
		{"data before the offset", 10, 8192, nil, 0, 0, ErrHoles},
		{"a hole where the data starts", 4096, 4096, nil, 0, 0, ErrHoles},
		{"a hole before the data", 4096, 0, nil, 0, 0, ErrHoles},
		{"no answer", 0, 0, unix.EINVAL, 0, 0, unix.EINVAL},
	} {
		seek = func(_ *os.File, _ int64, whence int) (int64, error) {
			if whence == unix.SEEK_DATA {
				return tc.data, tc.err
			}
			return tc.hole, nil
		}
		start, end, err := s.NextData(4000)
		if !errors.Is(err, tc.want) || tc.want == nil && (err != nil || start != tc.start || end != tc.end) {
			t.Errorf("%s: %d to %d, %v; want %d to %d, %v", tc.name, start, end, err, tc.start, tc.end, tc.want)
		}
	}
	seek = func(*os.File, int64, int) (int64, error) {
		t.Error("asked for the holes of a file that has none")
		return 0, nil
	}
	full, same := open("full"), open("same")
	for off, want := range map[int64][2]int64{0: {0, 5}, 3: {3, 5}, 5: {5, 5}, 9: {5, 5}} {
		if start, end, err := full.NextData(off); err != nil || [2]int64{start, end} != want {
			t.Errorf("a full file from %d: %d to %d, %v; want %d", off, start, end, err, want)
		}
	}
	if start, end, err := open("empty").NextData(0); start != 0 || end != 0 || err != nil {
		t.Errorf("an empty file: %d to %d, %v", start, end, err)
	}
	if full.Links != 2 || full.ID != same.ID || full.ID == s.ID || s.Links != 1 {
		t.Errorf("two names of a file: %d links, %v and %v; another: %d links, %v", full.Links, full.ID, same.ID, s.Links, s.ID)
	}
}

func testReadFile(t *testing.T) {
	ws, out := t.TempDir(), t.TempDir()
	os.WriteFile(filepath.Join(out, "secret"), []byte("outside"), 0o600)
	os.MkdirAll(filepath.Join(ws, "a"), 0o755)
	os.WriteFile(filepath.Join(ws, "a/f"), []byte("12345"), 0o644)
	os.Symlink(out, filepath.Join(ws, "l"))
	os.Symlink(filepath.Join(out, "secret"), filepath.Join(ws, "a/s"))
	os.Symlink("f", filepath.Join(ws, "a/rel"))
	syscall.Mkfifo(filepath.Join(ws, "a/fifo"), 0o644)
	if b, err := ReadFile(ws, "a/f", 5); string(b) != "12345" || err != nil {
		t.Errorf("ReadFile(a/f) = %q, %v", b, err)
	}
	os.WriteFile(filepath.Join(ws, "a/holes"), nil, 0o644)
	os.Truncate(filepath.Join(ws, "a/holes"), 1<<40)
	for _, rel := range []string{"a/f", "a/holes"} { // one byte over the cap, and 1 TiB of holes: each costs the cap
		if b, err := ReadFile(ws, rel, 4); !errors.Is(err, ErrTooLarge) || cap(b) > 5+bytes.MinRead {
			t.Errorf("%s, over the cap: %v, with a buffer of %d bytes", rel, err, cap(b))
		}
	}
	for _, rel := range []string{"l/secret", "a/s", "a/rel", "a/fifo", "a/../a/f", "/etc/passwd", "a", ""} {
		if b, err := ReadFile(ws, rel, 1<<20); err == nil {
			t.Errorf("ReadFile(%s) = %q, want refused", rel, b)
		}
		if b, _, err := ReadTail(ws, rel, 1<<20); err == nil {
			t.Errorf("ReadTail(%s) = %q, want refused", rel, b)
		}
	}
	os.Chmod(filepath.Join(ws, "a/f"), 0o604)
	for rel, want := range map[string]fs.FileMode{".": fs.ModeDir, "a": fs.ModeDir, "a/f": 0o604, "a/s": fs.ModeSymlink, "l": fs.ModeSymlink, "a/fifo": fs.ModeNamedPipe} {
		if m, err := Lstat(ws, rel); err != nil || m.Type() != want.Type() || want.IsRegular() && m != want {
			t.Errorf("Lstat(%s) = %v, %v, want %v", rel, m, err, want)
		}
	}
	for rel, want := range map[string]error{"a/none": fs.ErrNotExist, "none/f": fs.ErrNotExist, "a/f/x": unix.ENOTDIR, "l/secret": nil, "a/../a/f": fs.ErrInvalid, "/etc/passwd": fs.ErrInvalid, "": fs.ErrInvalid} {
		if m, err := Lstat(ws, rel); err == nil || want != nil && !errors.Is(err, want) {
			t.Errorf("Lstat(%s) = %v, %v, want refused, with %v", rel, m, err, want)
		}
	}
	// #921: a file whose path is longer than a system call takes
	d, err := os.OpenRoot(ws)
	name := strings.Repeat("n", 250)
	for i := 0; i < 20 && err == nil; i++ {
		up := d
		up.Mkdir(name, 0o755)
		d, err = up.OpenRoot(name)
		up.Close()
	}
	if err == nil {
		err = errors.Join(d.WriteFile("f", []byte("deep"), 0o644), d.Close())
	}
	deep := strings.Repeat(name+"/", 20) + "f"
	b, rerr := ReadFile(ws, deep, 4)
	if m, lerr := Lstat(ws, deep); errors.Join(err, rerr, lerr) != nil || string(b) != "deep" || !m.IsRegular() {
		t.Errorf("a path of %d bytes: %v, %q, %v, %v, %v", len(deep), err, b, rerr, m, lerr)
	}
	// the end of a file, no more than the cap, and whether anything is before it (app.logs, #752)
	for _, c := range []struct {
		max  int64
		want string
		cut  bool
	}{{3, "345", true}, {4, "2345", true}, {5, "12345", false}, {99, "12345", false}} {
		if b, cut, err := ReadTail(ws, "a/f", c.max); string(b) != c.want || cut != c.cut || err != nil {
			t.Errorf("ReadTail(a/f, %d) = %q, %v, %v", c.max, b, cut, err)
		}
	}
	if err := os.Truncate(filepath.Join(ws, "a/f"), 1<<40); err != nil { // sparse: it costs no more than the cap
		t.Fatal(err)
	}
	if b, cut, err := ReadTail(ws, "a/f", 8); string(b) != strings.Repeat("\x00", 8) || !cut || err != nil {
		t.Errorf("ReadTail of a sparse file = %q, %v, %v", b, cut, err)
	}
	if _, _, err := ReadTail(ws, "a/none", 8); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("ReadTail of no file: %v", err)
	}
}

// readers are the files that read an agent-writable tree from root. Each must do it through this package only. Every
// other file that imports this package is one too, and the test finds it (#224); a new reader goes here as well, so
// it can't drop the import unseen.
var readers = []string{"../rootd/attach/scan.go", "../rootd/attach/control.go", "../rootd/attach/work.go", "../controlpaths/controlpaths.go", "../secrets/secrets.go"}

// importers is every non-test Go file of the module, outside this package, that imports it, as a path from here:
// dirs named testdata or vendor, or starting with . or _, are skipped, as go skips them.
func importers(t *testing.T) []string {
	var out []string
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	err = filepath.WalkDir("../..", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		n := d.Name()
		if d.IsDir() {
			if p != "../.." && (n == "testdata" || n == "vendor" || strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") || p == "../wsfs") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			if s, _ := strconv.Unquote(im.Path.Value); s == "agentbox/internal/wsfs" {
				rel, err := filepath.Rel(wd, filepath.Join(wd, p))
				if err != nil {
					return err
				}
				out = append(out, rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fsCalls are the calls that open, list or stat a path by name, which a planted symlink can redirect.
var fsCalls = map[string][]string{
	"os":       {"Open", "OpenFile", "ReadFile", "ReadDir", "Lstat", "Stat", "Readlink", "OpenRoot", "OpenInRoot", "DirFS", "CopyFS"},
	"filepath": {"Walk", "WalkDir", "Glob", "EvalSymlinks"},
	"fs":       {"WalkDir", "ReadFile", "ReadDir", "Glob", "Stat"},
	"syscall":  {"Open", "Openat", "Stat", "Lstat", "Readlink"},
	"unix":     {"Open", "Openat", "Openat2", "Stat", "Lstat", "Fstatat", "Readlink", "Readlinkat"},
	"ioutil":   {"ReadFile", "ReadDir"},
}

func TestReadersUseWalker(t *testing.T) {
	files := importers(t)
	if !slices.Contains(files, "../secrets/secrets.go") {
		t.Fatalf("importers found %q, not internal/secrets", files)
	}
	for _, p := range readers {
		if !slices.Contains(files, p) {
			files = append(files, p)
		}
	}
	for _, p := range files {
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		uses := false
		for _, im := range f.Imports {
			if s, _ := strconv.Unquote(im.Path.Value); s == "agentbox/internal/wsfs" {
				uses = true
			}
		}
		if !uses {
			t.Errorf("%s does not import internal/wsfs", p)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if s, ok := n.(*ast.SelectorExpr); ok {
				if x, ok := s.X.(*ast.Ident); ok && slices.Contains(fsCalls[x.Name], s.Sel.Name) {
					t.Errorf("%s calls %s.%s: read the tree through internal/wsfs", p, x.Name, s.Sel.Name)
				}
			}
			return true
		})
	}
}
