package rmtree

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/rootd/rmtree/rmtreetest"

	"golang.org/x/sys/unix"
)

// A process that still writes in the tree swaps dirs, links and files for each other all the time, moves dirs up and down,
// and fills what the removal empties. The removal never follows a link or leaves the tree, and it ends once the writer has.
func TestRemoveRaces(t *testing.T) {
	away, intact := outside(t)
	dir := t.TempDir()
	p := filepath.Join(dir, "tree")
	const width = 8
	must(t, os.Mkdir(p, 0o700))
	var at []int // dirs in the tree, which the writer holds open
	for i := range width {
		sub := filepath.Join(p, fmt.Sprint("s", i), "a", "b")
		must(t, os.MkdirAll(sub, 0o700))
		at = append(at, open(t, unix.AT_FDCWD, p), open(t, unix.AT_FDCWD, sub), open(t, unix.AT_FDCWD, filepath.Dir(sub)))
		rmtreetest.Chain(t, sub, 2*maxOpen, 1)
	}
	// one dir that can't go keeps the tree's own dir there, for as long as the writer goes on
	stuck := filepath.Join(p, "stuck")
	must(t, os.Mkdir(stuck, 0o700), os.WriteFile(filepath.Join(stuck, "f"), nil, 0o600), os.Chmod(stuck, 0o500))
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for w := range width {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				d, to, n := at[(i+w)%len(at)], at[(i*7+w*3)%len(at)], fmt.Sprint("n", i%5)
				unix.Mkdirat(d, n, 0o700)
				if fd, err := unix.Openat(d, n, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
					touch(fd, "f")
					unix.Mkdirat(fd, "sub", 0o700)
					unix.Close(fd)
				}
				unix.Symlinkat(away, d, n+"l")
				unix.Renameat2(d, n, d, n+"l", unix.RENAME_EXCHANGE) // the dir and the link change places at once
				unix.Renameat(d, "sub", to, n)
				unix.Renameat(d, n, to, fmt.Sprint("m", i%3))
				touch(d, fmt.Sprint("t", i%4))
			}
		})
	}
	must(t, Remove(p))
	if _, err := os.Lstat(p); err == nil {
		t.Error("the tree is still at its name")
	}
	logged(t, "", func() {
		for t0 := time.Now(); time.Since(t0) < 2*time.Second; {
			Sweep(dir)
		}
	})
	intact()
	close(stop)
	wg.Wait()
	for _, fd := range at {
		unix.Close(fd)
	}
	for _, name := range names(t, dir) {
		os.Chmod(filepath.Join(dir, name, "stuck"), 0o700)
	}
	until(t, func() bool {
		if len(names(t, dir)) == 0 {
			return true
		}
		Sweep(dir) // the writer filled the tree's own dir after the last look: a root's tree is out of its reach
		return false
	})
	intact()
}

// A removal by root: nothing goes that lies under a mount in the tree, which then stays aside, all else gone, as root's own.
func TestRemoveMount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root, to mount")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "tree")
	in := filepath.Join(p, strings.Repeat("d/", 10)+"mnt")
	other := t.TempDir() // on the same file system: st_dev doesn't tell
	must(t, os.MkdirAll(in, 0o755), os.WriteFile(filepath.Join(other, "keep"), []byte("x"), 0o600),
		os.WriteFile(filepath.Join(p, "d", "file"), nil, 0o600), os.Chown(p, 12345, 12345), os.Chmod(p, 0o777))
	if err := unix.Mount(other, in, "", unix.MS_BIND, ""); err != nil {
		t.Skipf("no mount here: %v", err)
	}
	above, err := os.Open(filepath.Dir(in))
	must(t, err)
	defer above.Close()
	if _, err := openDir(above, "mnt"); err != unix.EXDEV { // a removal gets here only if the mount came after its rmdir
		t.Errorf("openDir of the mount: %v", err)
	}
	said := logged(t, " stays: ", func() { must(t, Remove(p)) })
	left := names(t, dir)
	if len(left) != 1 || !strings.HasPrefix(left[0], Aside) {
		t.Fatalf("left: %q", left)
	}
	aside := filepath.Join(dir, left[0])
	defer unix.Unmount(filepath.Join(aside, strings.Repeat("d/", 10)+"mnt"), unix.MNT_DETACH)
	if !strings.Contains(said, ` stays: "mnt": `) {
		t.Errorf("logged: %q", said)
	}
	if fi, err := os.Lstat(aside); err != nil || fi.Mode().Perm() != 0o700 || fi.Sys().(*syscall.Stat_t).Uid != 0 {
		t.Errorf("aside: %v, %v: want root's own, 0700", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(other, "keep")); err != nil || string(b) != "x" {
		t.Errorf("a file under the mount: %q, %v", b, err)
	}
	if _, err := os.Lstat(filepath.Join(aside, "d", "file")); err == nil {
		t.Error("a file beside the mount stayed")
	}
	must(t, unix.Unmount(filepath.Join(aside, strings.Repeat("d/", 10)+"mnt"), 0))
	fake := filepath.Join(dir, Aside+"mine") // an agent's own, down to the mode
	must(t, os.Mkdir(fake, 0o700), os.Chmod(fake, asideMode), os.Chown(fake, 12345, 12345))
	Sweep(dir)
	if left := names(t, dir); len(left) != 1 || left[0] != filepath.Base(fake) {
		t.Errorf("left after Sweep: %q", left)
	}
}
