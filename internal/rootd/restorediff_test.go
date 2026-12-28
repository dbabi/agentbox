package rootd

import (
	"io/fs"
	"iter"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// pinned is nodes of the tree at root with an owner, inode numbers and times that are the same on every machine, once edit
// had each entry.
func pinned(root string, edit func(*wsfs.Entry)) iter.Seq2[treediff.Node, error] {
	return func(yield func(treediff.Node, error) bool) {
		ino := int64(0)
		wsfs.Walk(root, func(e wsfs.Entry) error {
			ino++
			e.UID, e.GID, e.Ino, e.Ctime = 1000, 1001, uint64(256+ino), time.Unix(1798099000, ino)
			if e.Mode&fs.ModeSymlink != 0 {
				e.Mode = fs.ModeSymlink | 0o777 // a Mac gives a link other bits
			}
			edit(&e)
			n, err := treediff.NodeOf(e)
			if !yield(n, err) {
				return fs.SkipAll
			}
			return nil
		})
	}
}

// fixedTrees are two trees with an entry of each kind, and a difference of each.
func fixedTrees(t *testing.T) (cur, snap string) {
	t.Helper()
	cur, snap = t.TempDir(), t.TempDir()
	put := func(root, rel, b string, mode fs.FileMode) {
		p := filepath.Join(root, rel)
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
	}
	for _, r := range []string{cur, snap} {
		os.Chmod(r, 0o755)
		put(r, ".claude/settings.json", "{}", 0o644)
		put(r, "a.txt", "one", 0o644)
		put(r, "d/x", "x", 0o600)
		os.Chmod(filepath.Join(r, "d"), 0o750)
		os.Symlink("a.txt", filepath.Join(r, "link"))
		syscall.Mkfifo(filepath.Join(r, "pipe"), 0o644)
	}
	put(cur, "new/deep/f", "f", 0o644)
	put(cur, "new/CLAUDE.md", "g", 0o644)
	put(cur, "swap", "a file", 0o644)
	put(snap, "swap/a", "in a dir", 0o644)
	put(snap, "z\n", "z", 0o755)
	os.Chmod(filepath.Join(snap, "d"), 0o700)
	os.Remove(filepath.Join(snap, "link"))
	os.Symlink("d/x", filepath.Join(snap, "link"))
	return cur, snap
}

// #165: the digests, the text and the counts of a restore are those that agentbox made before a walk read a directory's setuid,
// setgid and sticky bits and its attributes: computed with the code of main at 18eeefc0. So a snapshot whose digest is in
// rootd.db still restores. A directory with such a bit has another digest, and shows as a change.
func TestRestoreDiffConstants(t *testing.T) {
	cur, snap := fixedTrees(t)
	as := func(*wsfs.Entry) {}
	d, err := diffTrees(pinned(cur, as), pinned(snap, as))
	want := restoreDiff{
		text:         "delete 4 entries, 1 control paths: new/\nchange d\nchange link\nchange pipe\ndelete swap\nadd 2 entries: swap/\nadd !z\\u{000A}",
		controlPaths: 1, deletes: 5, adds: 3, changes: 3,
		cur:  "999f32b2d424a87417c756c717f9477f9ed1c7436cfaaf39b5487ad0745432b9",
		snap: "ba4013cc637830b77f2654a5975259fda706faa8827787da226cb08743dfd201",
	}
	if err != nil || d != want {
		t.Errorf("got  %+v %v\nwant %+v", d, err, want)
	}
	for _, bit := range []fs.FileMode{fs.ModeSetgid, fs.ModeSticky, fs.ModeSetuid} {
		for _, rel := range []string{"d", ".", "a.txt"} {
			d, err := diffTrees(pinned(cur, as), pinned(cur, func(e *wsfs.Entry) {
				if e.Rel == rel {
					e.Mode |= bit
				}
			}))
			// of a file, the ctime tells
			if moved := d.snap != want.cur && d.text == "change "+rel && d.changes == 1; err != nil || d.cur != want.cur || moved != (rel != "a.txt") {
				t.Errorf("%v on %s: %+v %v", bit, rel, d, err)
			}
		}
	}
}
