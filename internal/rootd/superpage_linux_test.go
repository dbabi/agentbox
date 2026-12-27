package rootd

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// A locked page stays cached when the kernel is asked to drop it, and the file's other pages go. A direct write drops it all
// the same, as a thaw of the disk does. Another lock holds it again, also once the first one is gone (#936).
func TestLockPage(t *testing.T) {
	file := filepath.Join(t.TempDir(), "disk")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())
	if _, err := f.Write(make([]byte, 2*superOff)); err != nil {
		t.Fatal(err)
	}
	all, err := unix.Mmap(fd, 0, 2*superOff, unix.PROT_READ, unix.MAP_SHARED) // for mincore: no page of it is touched
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(all)
	// how many pages of the file are cached once the kernel was asked to drop all of them, and whether the one at superOff is.
	// XFS caches in groups of up to 512 pages, and one locked page keeps its group.
	kept := func() (n int, held bool) {
		t.Helper()
		if err := unix.Fsync(fd); err != nil {
			t.Fatal(err)
		}
		if err := unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED); err != nil {
			t.Fatal(err)
		}
		in := make([]byte, len(all)/pageLen)
		if _, _, e := unix.Syscall(unix.SYS_MINCORE, uintptr(unsafe.Pointer(&all[0])), uintptr(len(all)), uintptr(unsafe.Pointer(&in[0]))); e != 0 {
			t.Fatal("mincore: ", e)
		}
		for _, b := range in {
			n += int(b & 1)
		}
		return n, in[superOff/pageLen]&1 != 0
	}
	if n, _ := kept(); n != 0 {
		t.Skipf("%s keeps %d pages that nothing holds", file, n)
	}
	lock := func() []byte {
		t.Helper()
		m, err := lockPage(file, superOff)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	held := func() {
		t.Helper()
		if n, held := kept(); !held || n > len(all)/pageLen/2 {
			t.Fatalf("%d pages stay cached, the locked one: %v", n, held)
		}
	}
	first := lock()
	held()
	page, err := unix.Mmap(-1, 0, pageLen, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(page)
	copy(page, "new")
	d, err := os.OpenFile(file, os.O_WRONLY|unix.O_DIRECT, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.WriteAt(page, superOff); err != nil {
		t.Fatal(err)
	}
	if n, held := kept(); held {
		t.Fatalf("%d pages stay cached after a direct write, also the one it wrote", n)
	}
	m := lock()
	unix.Munmap(first)
	held()
	if string(m[:3]) != "new" {
		t.Errorf("the held page is %q, want what the disk has", m[:3])
	}
	unix.Munmap(m)
	if n, held := kept(); held {
		t.Errorf("%d pages stay cached with no lock, also the one that had it", n)
	}
}
