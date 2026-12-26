package rmtree

import (
	"os"

	"golang.org/x/sys/unix"
)

// openDir opens the dir name in d, never through a link and never one that something is mounted on.
func openDir(d *os.File, name string) (*os.File, error) {
	return opened(unix.Openat2(int(d.Fd()), name, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	}))
}
