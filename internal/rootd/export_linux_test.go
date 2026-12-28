package rootd

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/export"
)

// #117: btrfs send gives the same bytes of a snapshot each time, whatever happens to the workspace in between, so the file holds what
// the manifest says. btrfs receive, in the unit that an import runs it in, makes the same tree of them: owners, modes, times, links, a
// FIFO, odd names, holes and files that share their data. A send stops with its export, and one that fails is an error, not a short copy.
func TestExportBtrfs(t *testing.T) {
	ws, _ := onBtrfs(t)
	put := func(rel string, b []byte, mode os.FileMode, uid int) {
		t.Helper()
		p := filepath.Join(ws, rel)
		must(t, os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, b, 0o600), os.Chown(p, uid, uid), os.Chmod(p, mode))
	}
	big := make([]byte, 40<<20)
	rand.NewChaCha8([32]byte{1}).Read(big)
	put("src/a.txt", []byte("one\n"), 0o640, 70001)
	put("src/big", big, 0o644, 70001)
	put("bin/su", []byte("#!/bin/sh\n"), 0o755|os.ModeSetuid, 165536)
	put("odd \xff\nname", nil, 0o644, 70001)
	put("holes", nil, 0o644, 70001)
	old := time.Unix(1_600_000_000, 123_456_789)
	must(t, os.Truncate(filepath.Join(ws, "holes"), 64<<20), os.Symlink("../../etc/passwd", filepath.Join(ws, "src/link")), os.Link(filepath.Join(ws, "src/big"), filepath.Join(ws, "src/again")),
		unix.Mkfifo(filepath.Join(ws, "fifo"), 0o622), os.Chtimes(filepath.Join(ws, "src/a.txt"), old, old))
	put("src/shares", nil, 0o644, 70001)
	from, err := os.Open(filepath.Join(ws, "src/big"))
	must(t, err)
	to, err := os.OpenFile(filepath.Join(ws, "src/shares"), os.O_WRONLY, 0)
	must(t, err, unix.IoctlFileClone(int(to.Fd()), int(from.Fd())), to.Close(), from.Close())

	dir := t.TempDir()
	snap := filepath.Join(dir, "copy")
	must(t, btrfsCmd{}.Snapshot(ws, snap, "", true))
	t.Cleanup(func() { btrfsCmd{}.Delete(snap) })
	s := &server{tasks: &tasks{cfg: TaskConfig{Btrfs: btrfsCmd{}}}}
	measure := func() (p export.Part) {
		t.Helper()
		must(t, s.sent(t.Context(), snap, func(r io.Reader) (err error) { p, err = export.Measure("x", r); return err }))
		return p
	}
	first := measure()
	must(t, os.WriteFile(filepath.Join(ws, "src/a.txt"), []byte("two\n"), 0o600), os.WriteFile(filepath.Join(ws, "src/big"), big[:1<<20], 0o600), os.Remove(filepath.Join(ws, "bin/su")))
	must(t, btrfsCmd{}.Snapshot(ws, snap+"2", "", true), btrfsCmd{}.Delete(snap+"2"))
	if first.Bytes < int64(len(big)) {
		t.Errorf("the send has %d bytes of a file with %d", first.Bytes, len(big))
	}

	if _, err := os.Stat("/run/systemd/system"); err != nil { // as in a container: then the unit is only its command
		bin := t.TempDir()
		must(t, os.WriteFile(filepath.Join(bin, "systemd-run"), []byte("#!/bin/sh\nwhile [ \"$1\" != btrfs ]; do shift; done\nexec \"$@\"\n"), 0o755))
		t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	}
	receive := func(send func(w io.Writer) error) (string, error) {
		dir := t.TempDir()
		err := btrfsCmd{}.Receive(dir, send)
		got := filepath.Join(dir, "copy")
		if exists(got) {
			t.Cleanup(func() { btrfsCmd{}.Delete(got) })
		}
		return got, err
	}
	got, err := receive(func(w io.Writer) error {
		return s.sent(t.Context(), snap, func(r io.Reader) error { return first.Copy(w, r) }) // refuses other bytes than the first send's
	})
	must(t, err)
	tree := func(root string) string {
		var out strings.Builder
		must(t, filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
			var st unix.Stat_t
			if err = cmp.Or(err, unix.Lstat(p, &st)); err != nil {
				return err
			}
			var data []byte
			if st.Mode&unix.S_IFMT == unix.S_IFREG {
				data, err = os.ReadFile(p)
			}
			link, _ := os.Readlink(p)
			fmt.Fprintf(&out, "%q %o %d:%d links %d, %d bytes, modified %d.%d %q %x\n", strings.TrimPrefix(p, root), st.Mode, st.Uid, st.Gid, st.Nlink, st.Size, st.Mtim.Sec, st.Mtim.Nsec,
				link, sha256.Sum256(data))
			return err
		}))
		return out.String()
	}
	if a, b := tree(snap), tree(got); a != b || !strings.Contains(a, `"/bin/su" 104755 165536:165536`) {
		t.Errorf("the snapshot:\n%s\nand what btrfs receive made of it:\n%s", a, b)
	}

	short := errors.New("the client is gone")
	if _, err := receive(func(w io.Writer) error {
		s.sent(t.Context(), snap, func(r io.Reader) error { _, err := io.CopyN(w, r, 1<<20); return err })
		return short
	}); err != short {
		t.Errorf("a receive of the first MiB: %v", err)
	}
	if _, err := receive(func(w io.Writer) error { _, err := io.Copy(w, bytes.NewReader(big)); return err }); err == nil || !strings.Contains(err.Error(), "btrfs receive "+os.TempDir()) {
		t.Errorf("a receive of something else: %v", err)
	}

	ctx, stop := context.WithCancelCause(t.Context())
	err = s.sent(ctx, snap, func(r io.Reader) error {
		if _, err := io.CopyN(io.Discard, r, 1<<20); err != nil {
			return err
		}
		stop(errHungUp)
		_, err := io.Copy(io.Discard, r)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "btrfs send") {
		t.Errorf("a send whose export has ended: %v", err)
	}
	if err := s.sent(t.Context(), snap+"-gone", func(r io.Reader) error { _, err := export.Measure("x", r); return err }); err == nil || !strings.Contains(err.Error(), "copy-gone") {
		t.Errorf("a send of a snapshot that is gone: %v", err)
	}
	if err := s.sent(t.Context(), ws, func(r io.Reader) error { _, err := export.Measure("x", r); return err }); err == nil {
		t.Error("a send of a subvolume that isn't read-only")
	}
}
