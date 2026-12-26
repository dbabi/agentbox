package wsfs

import (
	"bytes"
	"errors"
	"slices"

	"golang.org/x/sys/unix"
)

// attrs passes each extended attribute of the open file or dir fd to fn, in order of name. One that is gone since the
// listing is left out, and so is SELinux's label: a host that runs SELinux puts one on each file, and no task can set it.
func attrs(fd int, fn func(name string, value []byte) error) error {
	list, err := grown(func(b []byte) (int, error) { return unix.Flistxattr(fd, b) })
	switch {
	case errors.Is(err, unix.ENOTSUP): // this filesystem has none
		return nil
	case err != nil:
		return err
	case len(list) == 0:
		return nil
	}
	names := bytes.Split(bytes.TrimSuffix(list, []byte{0}), []byte{0})
	slices.SortFunc(names, bytes.Compare)
	for _, n := range names {
		if string(n) == "security.selinux" {
			continue
		}
		v, err := grown(func(b []byte) (int, error) { return unix.Fgetxattr(fd, string(n), b) })
		if errors.Is(err, unix.ENODATA) {
			continue
		}
		if err == nil {
			err = fn(string(n), v)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// grown is what read puts into a buffer, with one that is large enough: Linux gives a list of names or a value at most 64 KiB.
func grown(read func([]byte) (int, error)) ([]byte, error) {
	for size := 256; ; size = 64 << 10 {
		b := make([]byte, size)
		n, err := read(b)
		if errors.Is(err, unix.ERANGE) && size < 64<<10 {
			continue
		}
		return b[:max(n, 0)], err
	}
}
