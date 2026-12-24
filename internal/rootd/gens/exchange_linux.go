package gens

import (
	"os"

	"golang.org/x/sys/unix"
)

// Exchange swaps the paths a and b in one step.
func Exchange(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}

// dropPages has the next read of f come from the disk: the page cache forgets what it holds of f, all of it written back.
func dropPages(f *os.File) error { return unix.Fadvise(int(f.Fd()), 0, 0, unix.FADV_DONTNEED) }
