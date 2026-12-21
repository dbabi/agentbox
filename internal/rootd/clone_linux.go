package rootd

import (
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// clone makes out share in's extents (FICLONE), or copies in's bytes where the file system can't: btrfs, which every
// rootd path is on, always can, across its subvolumes too.
func clone(out, in *os.File) error {
	err := unix.IoctlFileClone(int(out.Fd()), int(in.Fd()))
	if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EXDEV) || errors.Is(err, unix.EINVAL) || errors.Is(err, unix.ENOTTY) {
		_, err = io.Copy(out, in)
	}
	return err
}
