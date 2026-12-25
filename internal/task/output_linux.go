package task

import (
	"os"

	"golang.org/x/sys/unix"
)

// freeOldest frees what f holds before its newest keep bytes. Its size and its offset stay. The hole starts at 0 each
// time: only whole pages go, so one that started where the last one ended would leave the page between them.
func freeOldest(f *os.File, keep int64) error {
	fi, err := f.Stat()
	if err != nil || fi.Size() <= keep {
		return err
	}
	return unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, fi.Size()-keep)
}
