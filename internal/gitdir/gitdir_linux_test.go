package gitdir

import (
	"errors"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

// #165: git puts no extended attribute on its files, so one that has an attribute shows as any other file does.
func TestOwnAttribute(t *testing.T) {
	ws := t.TempDir()
	write(t, ws, ".git/logs/HEAD", "any text")
	write(t, ws, ".git/index", "DIRC")
	if err := unix.Setxattr(filepath.Join(ws, ".git/logs/HEAD"), "user.a", []byte("1"), 0); errors.Is(err, unix.ENOTSUP) {
		t.Skip("this filesystem has no extended attributes")
	} else if err != nil {
		t.Fatal(err)
	}
	if _, others, _ := read(t, ws); !slices.Equal(others, []string{"logs/HEAD"}) {
		t.Errorf("not known as git's own: %q", others)
	}
}
