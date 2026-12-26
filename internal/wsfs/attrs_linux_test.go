package wsfs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// #165: a walk reads the extended attributes of a file and of a dir, the root too, in order of name and in full, and finds
// none on what a session can put none on.
func TestAttrs(t *testing.T) {
	ws := t.TempDir()
	if err := unix.Setxattr(ws, "user.root", []byte("r"), 0); errors.Is(err, unix.ENOTSUP) {
		t.Skip("this filesystem has no extended attributes")
	}
	f, d := filepath.Join(ws, "f"), filepath.Join(ws, "d")
	os.WriteFile(f, []byte("x"), 0o644)
	os.Mkdir(d, 0o755)
	os.WriteFile(filepath.Join(ws, "none"), nil, 0o644)
	os.Symlink("f", filepath.Join(ws, "link"))
	syscall.Mkfifo(filepath.Join(ws, "pipe"), 0o644)
	long := strings.Repeat("v", 3000)
	for _, a := range [][3]string{{f, "user.z", "\x00\xff"}, {f, "user.a", long}, {f, "user.empty", ""}, {d, "user.d", "dir"}} {
		if err := unix.Setxattr(a[0], a[1], []byte(a[2]), 0); err != nil {
			t.Fatal(err)
		}
	}
	got := map[string]string{}
	if err := Walk(ws, func(e Entry) error {
		return e.Attrs(func(name string, v []byte) error {
			if strings.HasPrefix(name, "user.") { // a label of the host's own can be there too
				got[e.Rel] += fmt.Sprintf("%s=%q ", name, v)
			}
			return nil
		})
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{".": `user.root="r" `, "f": fmt.Sprintf(`user.a=%q user.empty="" user.z="\x00\xff" `, long), "d": `user.d="dir" `}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("got  %v\nwant %v", got, want)
	}

	stop := errors.New("stop")
	o, err := Open(ws, "f")
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	if err := o.Attrs(ws, "f", func(string, []byte) error { return stop }); err != stop {
		t.Errorf("an error of the caller's: %v", err)
	}
	var tree *TreeError
	if err := o.Attrs(ws, "f", func(string, []byte) error { return unix.E2BIG }); !errors.As(err, &tree) || tree.Path != "f" {
		t.Errorf("more than the caller takes: %v", err)
	}
	if err := attrsOf(-1, ws, "f", nil); !errors.Is(err, unix.EBADF) {
		t.Errorf("a list that can't be read: %v", err)
	}
}
