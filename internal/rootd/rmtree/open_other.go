//go:build !linux

package rmtree

import (
	"os"

	"golang.org/x/sys/unix"
)

// openDir off Linux (the unit tests on a Mac) has no openat2.
func openDir(d *os.File, name string) (*os.File, error) {
	return opened(unix.Openat(int(d.Fd()), name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0))
}
