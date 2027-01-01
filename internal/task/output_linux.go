package task

import (
	"os"

	"golang.org/x/sys/unix"
)

// freeTo frees what f holds before the offset end. Its size and its offset stay. The hole starts at 0 each
// time: only whole pages go, so one that started where the last one ended would leave the page between them.
func freeTo(f *os.File, end int64) error {
	if end <= 0 {
		return nil
	}
	return unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, end)
}
