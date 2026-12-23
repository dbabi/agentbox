package wsfs

import (
	"errors"

	"golang.org/x/sys/unix"
)

// openDirX opens the dir rel below dir for a write (§5.3): openat2 with RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS,
// RESOLVE_NO_MAGICLINKS and RESOLVE_NO_XDEV, so no link, ".." or mount on the way; openParent refuses the nested
// subvolume these let through. Under a seccomp filter that answers openat2 with ENOSYS, the same walk one name at a
// time, each dir on dev, the root's device.
func openDirX(dir int, rel string, dev uint64) (int, error) {
	fd, err := unix.Openat2(dir, rel, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
	})
	if errors.Is(err, unix.ENOSYS) {
		return openDirNames(dir, rel, dev)
	}
	return fd, err
}

// rename moves temp over name in dir; with noReplace it fails EEXIST when name is taken (RENAME_NOREPLACE).
func rename(dir int, temp, name string, noReplace bool) error {
	var flags uint
	if noReplace {
		flags = unix.RENAME_NOREPLACE
	}
	return unix.Renameat2(dir, temp, dir, name, flags)
}
