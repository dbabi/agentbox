package llm

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Install is agentbox-model-fetch.service's root step (ExecStartPost=+, #287): it puts the staged model in place as
// models/<sha256>.gguf, root's, 0444. It never renames the fetch user's file: a process that user left running could
// still hold it open for writing, so a hash checked before a rename would not be the bytes the instances load. It
// copies the staged bytes into a file of its own instead, hashing what it writes, and renames that copy into place only
// if its size and hash are the pin's. done is whether the model is in place now. No staged file, after a fetch that
// failed outside, is no error. A staged file that is not the pin's is removed and refused.
func Install(models, stage string) (done bool, err error) {
	return install(models, stage, ModelBytes, ModelSHA256)
}

func install(models, stage string, size int64, sum string) (bool, error) {
	final := filepath.Join(models, sum+".gguf")
	staged := filepath.Join(stage, Staged)
	if fi, err := os.Lstat(final); err == nil {
		if fi.Mode().IsRegular() && fi.Size() == size && fi.Mode().Perm() == 0o444 {
			return true, removeStale(staged) // the fetch has nothing to add: drop what it left
		}
		if err := os.Remove(final); err != nil { // not the file this step writes: put the pin's in its place
			return false, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	src, err := os.OpenFile(staged, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("the staged model: %w", errors.Join(err, removeStale(staged)))
	}
	defer src.Close()
	fi, err := src.Stat()
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() != size {
		err := fmt.Errorf("the staged model is a %v of %d bytes, not the pin's %d: refused, and removed", fi.Mode().Type(), fi.Size(), size)
		return false, errors.Join(err, removeStale(staged))
	}
	tmp := filepath.Join(models, "."+sum+".gguf.tmp")
	if err := removeStale(tmp); err != nil { // a step a power cut stopped
		return false, err
	}
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return false, err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(src, size+1))
	if err == nil {
		err = dst.Sync()
	}
	if err == nil {
		err = dst.Chmod(0o444)
	}
	err = errors.Join(err, dst.Close())
	got := hex.EncodeToString(h.Sum(nil))
	if err == nil && (n != size || got != sum) {
		err = fmt.Errorf("the staged model has %d bytes with SHA-256 %s, not the pin's %d with %s: refused, and removed", n, got, size, sum)
		err = errors.Join(err, removeStale(staged))
	}
	if err != nil {
		os.Remove(tmp)
		return false, err
	}
	if err := os.Rename(tmp, final); err != nil {
		os.Remove(tmp)
		return false, err
	}
	if err := syncDir(models); err != nil {
		return false, err
	}
	return true, removeStale(staged)
}

func removeStale(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
