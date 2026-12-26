package rmtree

import (
	"bytes"
	"errors"
	"fmt"
	"log"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/rootd/rmtree/rmtreetest"

	"golang.org/x/sys/unix"
)

// scale is n, or a tenth of it on a Mac, which takes ten times as long.
func scale(n int) int {
	if runtime.GOOS != "linux" {
		return n / 10
	}
	return n
}

// few lets the process have as many files open as a removal needs, and few more. A Mac reads a dir through a second one.
func few(t *testing.T) {
	n := uint64(maxOpen + 64)
	if runtime.GOOS == "darwin" {
		n += maxOpen
	}
	rmtreetest.FewFiles(t, n)
}

func must(t *testing.T, errs ...error) {
	t.Helper()
	if err := errors.Join(errs...); err != nil {
		t.Fatal(err)
	}
}

func open(t *testing.T, at int, name string) int {
	t.Helper()
	fd, err := unix.Openat(at, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	must(t, err)
	return fd
}

func touch(dir int, name string) error {
	fd, err := unix.Openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
	if err == nil {
		unix.Close(fd)
	}
	return err
}

// mixed makes n entries in dir, of every type and at every depth, from eight places in the tree that wander down.
func mixed(t *testing.T, dir, outside string, n int) {
	t.Helper()
	r := rand.New(rand.NewPCG(9, 79))
	at := make([]int, 8)
	for i := range at {
		at[i] = open(t, unix.AT_FDCWD, dir)
	}
	for i := range n {
		k, name := r.IntN(len(at)), fmt.Sprintf("%d%s", i, strings.Repeat("x", r.IntN(200)))
		switch r.IntN(8) {
		case 0:
			must(t, touch(at[k], name))
		case 1:
			must(t, unix.Symlinkat(outside, at[k], name))
		case 2:
			must(t, touch(at[k], name), unix.Linkat(at[k], name, at[k], name+".2", 0))
		case 3: // an empty dir, or one that nobody may read
			must(t, unix.Mkdirat(at[k], name, []uint32{0, 0o700}[r.IntN(2)]))
		default:
			must(t, unix.Mkdirat(at[k], name, 0o700))
			sub := open(t, at[k], name)
			unix.Close(at[k])
			at[k] = sub
		}
	}
	for _, fd := range at {
		unix.Close(fd)
	}
}

// wide makes n files in dir, side by side.
func wide(t *testing.T, dir string, n int) {
	t.Helper()
	fd := open(t, unix.AT_FDCWD, dir)
	defer unix.Close(fd)
	for i := range n {
		must(t, touch(fd, fmt.Sprint(i)))
	}
}

// outside is a dir with a file that no removal of another tree may touch, and what checks that.
func outside(t *testing.T) (dir string, check func()) {
	t.Helper()
	dir = t.TempDir()
	must(t, os.MkdirAll(filepath.Join(dir, "sub"), 0o700), os.WriteFile(filepath.Join(dir, "sub", "keep"), []byte("x"), 0o600))
	return dir, func() {
		t.Helper()
		if b, err := os.ReadFile(filepath.Join(dir, "sub", "keep")); err != nil || string(b) != "x" {
			t.Errorf("a removal left its tree: %q, %v", b, err)
		}
	}
}

func names(t *testing.T, dir string) (out []string) {
	t.Helper()
	es, err := os.ReadDir(dir)
	must(t, err)
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

// logged is what fn logs, up to the text last: on a busy machine a removal can go on after Remove.
func logged(t *testing.T, last string, fn func()) string {
	t.Helper()
	var b lockedBuf
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	fn()
	until(t, func() bool { return strings.Contains(b.String(), last) })
	return b.String()
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// Trees of every shape go, also far deeper than the process may have files open, and nothing outside goes with them.
func TestRemove(t *testing.T) {
	away, intact := outside(t)
	for _, tc := range []struct {
		name string
		make func(t *testing.T, dir string)
	}{
		{"a chain with names of 1 byte", func(t *testing.T, d string) { rmtreetest.Chain(t, d, 100_000, 1) }},
		{"a chain with names of 255 bytes", func(t *testing.T, d string) { rmtreetest.Chain(t, d, 100_000, 255) }},
		{"many chains side by side", func(t *testing.T, d string) {
			for i := range scale(200) {
				sub := filepath.Join(d, fmt.Sprint(i))
				must(t, os.Mkdir(sub, 0o700))
				rmtreetest.Chain(t, sub, 3*maxOpen-1+i%3, 10)
			}
		}},
		{"a wide dir", func(t *testing.T, d string) {
			fd := open(t, unix.AT_FDCWD, d)
			defer unix.Close(fd)
			for i := range scale(50_000) {
				must(t, touch(fd, fmt.Sprint("f", i)))
				if i%10 == 0 {
					must(t, unix.Mkdirat(fd, fmt.Sprint("d", i), 0o700))
				}
			}
		}},
		{"a mixed tree", func(t *testing.T, d string) { mixed(t, d, away, scale(50_000)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			p := filepath.Join(dir, "tree")
			must(t, os.Mkdir(p, 0o700))
			t0 := time.Now()
			tc.make(t, p)
			t1 := time.Now()
			few(t)
			must(t, Remove(p))
			until(t, func() bool { return len(names(t, dir)) == 0 })
			t.Logf("made in %v, removed in %v", t1.Sub(t0).Round(time.Millisecond), time.Since(t1).Round(time.Millisecond))
			intact()
		})
	}
}

// What isn't a dir goes too: a link itself, never what it leads to, and a file. An empty dir and a missing path are no error.
func TestRemoveOther(t *testing.T) {
	away, intact := outside(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "p")
	for _, tc := range []struct {
		name string
		make func() error
	}{
		{"nothing", func() error { return nil }},
		{"an empty dir", func() error { return os.Mkdir(p, 0o700) }},
		{"a file", func() error { return os.WriteFile(p, []byte("x"), 0) }},
		{"a link to a dir", func() error { return os.Symlink(away, p) }},
		{"a broken link", func() error { return os.Symlink("nowhere", p) }},
		{"a fifo", func() error { return syscall.Mkfifo(p, 0o600) }},
		{"a dir with links", func() error {
			return errors.Join(os.Mkdir(p, 0o700), os.Symlink(away, filepath.Join(p, "l")), os.Symlink(away+"/sub/keep", filepath.Join(p, "k")))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			must(t, tc.make())
			must(t, Remove(p))
			until(t, func() bool { return len(names(t, dir)) == 0 })
		})
	}
	must(t, Remove(filepath.Join(dir, "none", "p")))
	intact()

	// a unit can leave a link or a fifo where a dir of its work dir should be
	link, fifo, sub := filepath.Join(dir, "link"), filepath.Join(dir, "fifo"), filepath.Join(away, "sub")
	must(t, os.Symlink(away, link), syscall.Mkfifo(fifo, 0o600), os.Chmod(sub, asideMode))
	for _, d := range []string{link, fifo} {
		if err := Remove(filepath.Join(d, "sub")); err == nil {
			t.Errorf("Remove in %s: no error", d)
		}
		Sweep(d)
		if err := Empty(d, time.Minute, nil); err == nil {
			t.Errorf("Empty of %s: no error", d)
		}
	}
	intact()
}

// The name is free once Remove returns, however large the tree is: the rest goes on being deleted beside it.
func TestRemoveFreesTheName(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tree")
	must(t, os.Mkdir(p, 0o700))
	wide(t, p, scale(20*many))
	said := logged(t, "", func() {
		must(t, Remove(p))
		must(t, os.Mkdir(p, 0o700), os.WriteFile(filepath.Join(p, "new"), nil, 0o600))
		until(t, func() bool { return len(names(t, dir)) == 1 })
	})
	if !strings.Contains(said, fmt.Sprintf("%q is large: it goes on being deleted as %s", p, Aside)) {
		t.Errorf("logged: %q", said)
	}
	if n := names(t, p); len(n) != 1 || n[0] != "new" {
		t.Errorf("what came to the name after the removal: %q", n)
	}
}

func until(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(time.Minute); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("not within a minute")
		}
	}
}

// What can't be deleted stays aside and is logged, on one line that its name can't break or fill, and all else goes. The
// next Sweep deletes it, once it can.
func TestRemoveStays(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root deletes a file in a 0500 dir")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "tree")
	must(t, os.Mkdir(p, 0o700))
	rmtreetest.Chain(t, p, 3*maxOpen, 5)
	name := "a\nb" + strings.Repeat("\x01", 250)
	must(t, os.Mkdir(filepath.Join(p, "sub"), 0o700), os.WriteFile(filepath.Join(p, "sub", name), nil, 0o600), os.Chmod(filepath.Join(p, "sub"), 0o500))
	said := logged(t, " stays: ", func() { must(t, Remove(p)) })
	left := names(t, dir)
	if len(left) != 1 || !strings.HasPrefix(left[0], Aside) {
		t.Fatalf("left: %q", left)
	}
	aside := filepath.Join(dir, left[0])
	t.Cleanup(func() { // for t.TempDir's own, if this ends early
		for _, sub := range []string{left[0], "a\nb"} {
			os.Chmod(filepath.Join(dir, sub, "sub"), 0o700)
		}
	})
	if !strings.Contains(said, fmt.Sprintf("rmtree: %q stays: ", aside)+`"a\nb\x01`) || !strings.HasSuffix(said, ": permission denied\n") ||
		strings.Contains(said, "a\nb") || strings.Contains(said, strings.Repeat(`\x01`, 250)) {
		t.Errorf("logged: %q", said)
	}
	if n := names(t, aside); len(n) != 1 || n[0] != "sub" {
		t.Errorf("what stays: %q, want sub alone", n)
	}
	// the agent whose home it is in can give it another name, and one of its own dirs such a name
	moved, own := filepath.Join(dir, "a\nb"), filepath.Join(dir, Aside+"X")
	must(t, os.Rename(aside, moved), os.Mkdir(own, 0o700))
	said = logged(t, "", func() { Sweep(filepath.Join(dir, "none"), dir) })
	if strings.Count(said, "\n") != 1 || !strings.Contains(said, fmt.Sprintf("rmtree: %q stays: ", moved)) {
		t.Errorf("logged: %q", said)
	}
	must(t, os.Chmod(filepath.Join(moved, "sub"), 0o700))
	Sweep(dir)
	if left := names(t, dir); len(left) != 1 || left[0] != filepath.Base(own) {
		t.Errorf("left after Sweep: %q", left)
	}
}

// A removal ends at its time limit, also in the middle of a dir, says how far it came, and leaves the rest to the next Sweep.
func TestRemoveGivesUp(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tree")
	must(t, os.Mkdir(p, 0o700))
	wide(t, p, scale(10_000))
	defer func(d time.Duration) { limit = d }(limit)
	limit = time.Millisecond
	said := logged(t, " stays: ", func() { must(t, Remove(p)) })
	left := names(t, dir)
	if len(left) != 1 || !strings.Contains(said, left[0]+`" stays: time is up, with `) {
		t.Fatalf("left: %q, logged: %q", left, said)
	}
	if n := len(names(t, filepath.Join(dir, left[0]))); n < scale(5000) {
		t.Errorf("a millisecond's removal left %d of %d files", n, scale(10_000))
	}
	limit = time.Hour
	Sweep(dir)
	if left := names(t, dir); len(left) > 0 {
		t.Errorf("left after Sweep: %q", left)
	}
}

// Empty leaves the dir itself and what its caller keeps, at the top alone.
func TestEmpty(t *testing.T) {
	away, intact := outside(t)
	dir := t.TempDir()
	must(t, Empty(filepath.Join(dir, "none"), time.Minute, nil))
	keep := map[string]bool{"kept": true, "keptdir": true, "missing": true}
	must(t, os.WriteFile(filepath.Join(dir, "kept"), []byte("x"), 0o600), os.MkdirAll(filepath.Join(dir, "keptdir", "sub"), 0o700),
		os.MkdirAll(filepath.Join(dir, "a", "kept"), 0o700))
	mixed(t, filepath.Join(dir, "a"), away, scale(20_000))
	rmtreetest.Chain(t, filepath.Join(dir, "a"), 10*maxOpen, 1)
	few(t)
	must(t, Empty(dir, time.Hour, keep))
	if left := names(t, dir); len(left) != 2 || left[0] != "kept" || left[1] != "keptdir" {
		t.Errorf("left: %q", left)
	}
	if _, err := os.Stat(filepath.Join(dir, "keptdir", "sub")); err != nil {
		t.Error(err)
	}
	for range 2 { // the second time it is empty
		must(t, Empty(dir, time.Minute, nil))
		if left := names(t, dir); len(left) > 0 {
			t.Errorf("left: %q", left)
		}
	}
	mixed(t, dir, away, scale(20_000))
	if err := Empty(dir, time.Millisecond, nil); err == nil || !strings.HasPrefix(err.Error(), "empty "+dir+": time is up, with ") {
		t.Errorf("past its wait: %v", err)
	}
	must(t, Empty(dir, time.Hour, nil))
	intact()
}

// The time a removal takes grows with the entries of its tree, not with their square: four times the levels take four times
// as long, not sixteen.
func TestRemoveLinear(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("a Mac's own calls take longer the more levels there are")
	}
	took := func(n int) time.Duration {
		best := time.Hour
		for range 3 {
			p := filepath.Join(t.TempDir(), "tree")
			must(t, os.Mkdir(p, 0o700))
			rmtreetest.Chain(t, p, n, 100)
			t0 := time.Now()
			must(t, Empty(p, time.Hour, nil))
			best = min(best, time.Since(t0))
		}
		return best
	}
	for try := 1; ; try++ {
		short, long := took(10_000), took(40_000)
		t.Logf("10,000 levels in %v, 40,000 in %v", short, long)
		if long < 8*short {
			return
		}
		if try == 3 { // twice it may be a busy machine
			t.Fatalf("four times the levels take %.1f times as long", float64(long)/float64(short))
		}
	}
}
