//go:build !linux

package wsfs

import "golang.org/x/sys/unix"

// openDirX off Linux (the unit tests on a Mac) has no openat2: the walk one name at a time, each dir on dev.
func openDirX(dir int, rel string, dev uint64) (int, error) { return openDirNames(dir, rel, dev) }

// rename moves temp over name in dir; with noReplace it fails EEXIST when name is taken (RENAME_EXCL).
func rename(dir int, temp, name string, noReplace bool) error {
	var flags uint32
	if noReplace {
		flags = unix.RENAME_EXCL
	}
	return unix.RenameatxNp(dir, temp, dir, name, flags)
}
