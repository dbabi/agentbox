// Package rmtree deletes the trees that something other than root wrote (ARCHITECTURE.md §4.1): an agent's session, an
// app, or a unit that unpacks or builds what came from the network. The writer picks a tree's depth. PATH_MAX bounds a
// path, not a tree: mkdirat in an open dir goes on below it, and only a quota ends that. os.RemoveAll holds one dir open
// for each level, and an error's path grows by a name at each, so such a tree would use up rootd's open files, hold rootd
// for hours and never go.
//
// A removal here holds at most maxOpen+2 dirs open and takes time in proportion to the tree's entries, whatever its shape.
// It follows no link, enters no mount, and takes what its writer changes meanwhile as it comes.
package rmtree

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"time"

	"agentbox/internal/rootd/quota"

	"golang.org/x/sys/unix"
)

// Aside begins the name that a tree has while it is deleted, in the dir it was in. It is for people: see IsAside.
const Aside = ".agentbox-gone-"

const asideMode = fs.ModeSticky | 0o700

// IsAside reports whether a dir with this owner and mode is a tree that is being deleted: root's own, closed to all others,
// and sticky, as no other such dir is. Its name doesn't tell: an agent can rename any dir in its home, and give one of its
// own such a name.
func IsAside(uid uint32, mode fs.FileMode) bool {
	return int(uid) == os.Geteuid() && mode == fs.ModeDir|asideMode
}

const (
	// maxOpen is how many levels below a tree's own dir a removal opens. A dir below them moves up beside the first, so a
	// chain of n dirs takes n/maxOpen renames.
	maxOpen = 64
	batch   = 256 // names read from a dir at once: one dir can hold millions
	// Remove waits for this many entries, and no longer than moment: an ordinary tree is gone by then
	many   = 5000
	moment = time.Second

	// openTop opens the dir that a tree is in, or that Empty clears, and never through a link: where a unit made that dir,
	// in its work dir, it could have made a link or a fifo instead
	openTop = unix.O_DIRECTORY | unix.O_NOFOLLOW
)

// limit ends a removal that a process which still writes in the tree would keep going for good. A var: tests lower it.
var limit = time.Hour

// Remove deletes the file or tree at path. Once it returns nil, nothing is at path, and its caller may use the name again:
// a tree first moves aside in the same dir, as root's own, which nobody it was of can enter. An ordinary tree is gone by
// then too. A large one goes on in the background. What can't be deleted is logged and stays aside for the next Sweep. An
// error says why path is still there.
func Remove(path string) error {
	dir, err := os.OpenFile(filepath.Dir(path), openTop, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	t := &tree{dir: dir, name: Aside + rand.Text(), end: time.Now().Add(limit), large: make(chan struct{})}
	if moved, err := t.aside(filepath.Base(path)); !moved {
		dir.Close()
		if err != nil {
			err = &fs.PathError{Op: "remove", Path: path, Err: err}
		}
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer dir.Close()
		t.delete()
	}()
	select {
	case <-done:
		return nil
	case <-t.large:
	case <-time.After(moment):
	}
	log.Printf("rmtree: %q is large: it goes on being deleted as %s", path, t.name)
	return nil
}

// Sweep deletes the trees that are aside in each of dirs, and waits for it: their removal gave up, or ended with an earlier
// process.
func Sweep(dirs ...string) {
	for _, p := range dirs {
		dir, err := os.OpenFile(p, openTop, 0)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = each(dir, func(name string) bool {
				fi, err := os.Lstat(filepath.Join(p, name))
				if err == nil && IsAside(fi.Sys().(*syscall.Stat_t).Uid, fi.Mode()) {
					(&tree{dir: dir, name: name, end: time.Now().Add(limit)}).delete()
				}
				return true
			})
			dir.Close()
		}
		if err != nil {
			log.Printf("rmtree: %v", err)
		}
	}
}

// Empty deletes what is in dir but for the names in keep, and waits for it, up to wait: for a caller that needs the space
// again, or the rest of the dir. An error says what is left.
func Empty(dir string, wait time.Duration, keep map[string]bool) error {
	top, err := os.OpenFile(dir, openTop, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer top.Close()
	if err := (&tree{top: top, keep: keep, end: time.Now().Add(wait)}).empty(); err != nil {
		return fmt.Errorf("empty %s: %w", dir, err)
	}
	return nil
}

// tree is one removal.
type tree struct {
	dir  *os.File // the tree is in it, as name
	name string
	top  *os.File // the tree's own dir
	keep map[string]bool
	end  time.Time

	large chan struct{} // closes once many entries are gone, if not nil

	gone  int   // the entries deleted
	seen  bool  // this pass saw an entry
	moved int   // the entries that this pass deleted or moved up, or that changed under it
	err   error // why the first entry stays that this pass left
}

// aside deletes what is at path in dir if one call can, else gives that dir the tree's name, and reports whether it did. The
// dir becomes this process's own first, so no later session or app enters it or reads what is left in it as its own.
func (t *tree) aside(path string) (moved bool, err error) {
	if err = unlink(t.dir, path); full(err) {
		err = past(func() error {
			top, err := openDir(t.dir, path)
			if err != nil {
				return err
			}
			defer top.Close()
			if err := errors.Join(top.Chown(os.Geteuid(), -1), top.Chmod(asideMode)); err != nil {
				return err
			}
			return unix.Renameat(int(t.dir.Fd()), path, int(t.dir.Fd()), t.name)
		})
		moved = err == nil
	}
	if is(err, unix.ENOENT) {
		err = nil
	}
	return moved, err
}

// delete deletes the tree at name in dir, and logs what stays.
func (t *tree) delete() {
	t0 := time.Now()
	err := unlink(t.dir, t.name)
	if full(err) {
		if t.top, err = openDir(t.dir, t.name); err == nil {
			err = t.empty()
			t.top.Close()
			if err == nil {
				err = unlink(t.dir, t.name)
			}
		}
	}
	p := filepath.Join(t.dir.Name(), t.name)
	if err != nil && !is(err, unix.ENOENT) {
		log.Printf("rmtree: %q stays: %v", p, err)
	} else if d := time.Since(t0); d > moment {
		log.Printf("rmtree: %q is gone: %d entries in %v", p, t.gone+1, d.Round(time.Millisecond))
	}
}

// empty deletes what is in top, in passes over it: each takes maxOpen levels, and the next what that one moved up.
func (t *tree) empty() error {
	for {
		if _, err := t.top.Seek(0, io.SeekStart); err != nil {
			return err
		}
		t.seen, t.moved, t.err = false, 0, nil
		t.clear(t.top, 0)
		switch {
		case t.err != nil && t.moved == 0:
			return t.err
		case t.err == nil && !t.seen:
			return nil
		case time.Now().After(t.end):
			return fmt.Errorf("time is up, with %d entries deleted", t.gone)
		case t.moved == 0: // the writer fills a dir as fast as this empties it
			time.Sleep(10 * time.Millisecond)
		}
	}
}

// clear deletes what is in d, a dir depth levels below top.
func (t *tree) clear(d *os.File, depth int) {
	err := each(d, func(name string) bool {
		if depth == 0 && t.keep[name] {
			return true
		}
		t.seen = true
		if time.Now().After(t.end) {
			return false
		}
		t.entry(d, name, depth)
		return true
	})
	if err != nil && !is(err, unix.ENOENT) && t.err == nil { // ENOENT: d itself is gone
		t.err = err
	}
}

// entry deletes name in d, or moves it up to top if it is a dir too deep to open.
func (t *tree) entry(d *os.File, name string, depth int) {
	err := unlink(d, name)
	up := full(err) && depth == maxOpen
	switch {
	case up:
		err = past(func() error { return unix.Renameat(int(d.Fd()), name, int(t.top.Fd()), rand.Text()) })
	case full(err):
		var sub *os.File
		if sub, err = openDir(d, name); err == nil {
			t.clear(sub, depth+1)
			sub.Close()
			err = unlink(d, name)
		}
	}
	switch {
	case err == nil && !up:
		t.moved++
		if t.gone++; t.gone == many && t.large != nil {
			close(t.large)
		}
	case err == nil, is(err, unix.ENOENT, unix.ENOTDIR, unix.ELOOP, unix.EINTR):
		t.moved++ // no longer what it was a moment before: the next pass sees what it is
	case t.err == nil && !full(err): // a dir is full because of an entry in it, which has the reason
		t.err = fmt.Errorf("%.200q: %w", name, err)
	}
}

// each calls fn with the names in dir d, until it returns false.
func each(d *os.File, fn func(name string) bool) error {
	for {
		names, err := d.Readdirnames(batch)
		for _, n := range names {
			if !fn(n) {
				return nil
			}
		}
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// unlink deletes name in d: a file, a link or an empty dir. Of another dir, its error is full.
func unlink(d *os.File, name string) error {
	err := unix.Unlinkat(int(d.Fd()), name, 0)
	if is(err, unix.EISDIR, unix.EPERM) { // EPERM: a dir on a Mac. Of a file that nobody may delete, rmdir says it too
		err = unix.Unlinkat(int(d.Fd()), name, unix.AT_REMOVEDIR)
	}
	return err
}

func full(err error) bool { return is(err, unix.ENOTEMPTY, unix.EEXIST) }

func is(err error, any ...unix.Errno) bool {
	return slices.ContainsFunc(any, func(e unix.Errno) bool { return errors.Is(err, e) })
}

// opened is openDir's dir. The name its writer chose stays out of it, so no error of a read has it.
func opened(fd int, err error) (*os.File, error) {
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "a dir"), nil
}

// past runs f, and once more past the quota limits if one stops it. btrfs refuses root too a rename or a chown in a full
// quota, so whoever fills its quota with one deep tree could otherwise keep it for good (§4.1).
func past(f func() error) error {
	err := f()
	if errors.Is(err, unix.EDQUOT) {
		err = quota.Past(f)
	}
	return err
}
