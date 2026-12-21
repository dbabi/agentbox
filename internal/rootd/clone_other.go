//go:build !linux

package rootd

import (
	"io"
	"os"
)

// clone copies in's bytes to out: no FICLONE here.
func clone(out, in *os.File) error {
	_, err := io.Copy(out, in)
	return err
}
