package rootd

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

// A mapped and locked page stays cached when the kernel is asked to drop it, and the page beside it goes. A direct write
// drops it all the same, as a thaw of the disk does, and another mlock holds it again (#936).
func TestMapPage(t *testing.T) {
	file := filepath.Join(t.TempDir(), "disk")
	f, err := os.Create(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fd := int(f.Fd())
	// the pages of the file that are cached once the kernel was asked to drop all of them
	kept := func() (n uint64) {
		t.Helper()
		if err := unix.Fsync(fd); err != nil {
			t.Fatal(err)
		}
		if err := unix.Fadvise(fd, 0, 0, unix.FADV_DONTNEED); err != nil {
			t.Fatal(err)
		}
		var st unix.Cachestat_t
		if err := unix.Cachestat(uint(fd), &unix.CachestatRange{}, &st, 0); err != nil {
			t.Fatal(err)
		}
		return st.Cache
	}
	if _, err := f.Write(make([]byte, 2*superOff)); err != nil {
		t.Fatal(err)
	}
	if n := kept(); n != 0 {
		t.Skipf("%s keeps %d pages that nothing holds", file, n)
	}
	m, err := mapPage(file, superOff)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Munmap(m)
	lock := func() {
		t.Helper()
		if err := unix.Mlock(m); err != nil {
			t.Fatal(err)
		}
		if n := kept(); n != 1 {
			t.Fatalf("%d pages stay cached, want the locked one", n)
		}
	}
	lock()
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
	if n := kept(); n != 0 {
		t.Fatalf("%d pages stay cached after a direct write, want 0", n)
	}
	lock()
	if string(m[:3]) != "new" {
		t.Errorf("the held page is %q, want what the disk has", m[:3])
	}
}
