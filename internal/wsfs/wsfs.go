// Package wsfs is the one way root-side code reads an agent-writable tree: a workspace or a session-home
// (ARCHITECTURE.md §5.3). The agent controls every name and type in it, and can swap any of them between two calls, so
// nothing here resolves a path through a name it did not just open itself:
//   - every open is openat2 from an already open dir with RESOLVE_BENEATH, RESOLVE_NO_SYMLINKS and
//     RESOLVE_NO_MAGICLINKS (a per-name O_NOFOLLOW openat off Linux, for tests), with O_NONBLOCK, so a FIFO can't
//     block the reader;
//   - a file is read only if fstat on the open fd says it is regular, so a FIFO, device or socket swapped in after the
//     listing is refused;
//   - every read has a size cap, or skips the file's holes (File.NextData), so a sparse file of any size costs at most
//     the cap, or what it stores;
//   - a walk holds at most maxHeld bytes of the tree, however many entries it has: past that it stops (TreeError).
//
// A symlink is never followed: a walk reports it, with its target, as a link.
package wsfs

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

var (
	// ErrNotRegular is a file that is not a regular file when opened: a FIFO, a device, a socket, a dir or a symlink.
	ErrNotRegular = errors.New("not a regular file")
	// ErrTooLarge is a file over the reader's cap.
	ErrTooLarge = errors.New("over the size cap")
	// ErrHoles is a file whose filesystem doesn't say in order where its data is.
	ErrHoles = errors.New("the filesystem doesn't give the file's data and holes in order")
)

// MaxDepth bounds a walk: each level holds one open dir, and a tree any deeper than this is refused.
const MaxDepth = 256

// maxHeld bounds the memory a walk takes for the tree: the names of each dir from the root down to the one it is in,
// each counted with nameCost, and what its caller keeps (Entry.Keep). The agent makes the entries, and only its disk quota
// bounds their number: 190,000 links, all that 1 GiB takes, took rootd to 1.6 GiB (#914). One dir can hold 230,000 names of
// 255 bytes, or 1.2 million of 20; the largest dir in the npm packages counted for the bound has 43,009 files (a var:
// tests lower it).
var maxHeld = 64 << 20

// nameCost is what a held name takes beside its bytes: its string, and what the allocator adds.
const nameCost = 32

// TreeError is a walk, or a reader of a tree, that stopped at something it doesn't take in: Path, a dir or a file below
// Root, is what someone has to delete or make smaller, and Why says why, in fixed words: never what the agent wrote.
// Nothing after it was read, so no caller may take the tree for checked.
type TreeError struct{ Root, Path, Why string }

// The two that a walk itself stops at.
const (
	TooMany = "has too many files or links (agentbox holds at most 64 MiB of a tree's names and links)"
	TooDeep = "is more than 256 directories deep"
)

func (e *TreeError) Error() string { return fmt.Sprintf("%q %s", e.Path, e.Why) }

// Entry is one entry of a walk, from fstatat on its parent's open dir.
type Entry struct {
	Rel   string      // slash-separated, relative to the walk's root; "." for the root
	Name  string      // base name
	Mode  fs.FileMode // type, permission bits and the sticky bit
	UID   uint32      // the owner
	GID   uint32
	Ino   uint64 // the inode number, which a btrfs snapshot keeps
	Size  int64
	Ctime time.Time // a session can't set ctime back, so it bounds when the entry last changed
	dir   int       // the parent's fd, open only during the callback
	walk  *walk
}

func (e Entry) IsDir() bool { return e.Mode.IsDir() }

// File is an open regular file, as fstat found it at open.
type File struct {
	*os.File
	Size   int64
	Links  uint64 // how many names it has
	ID     FileID // the same under each of them
	sparse bool   // it takes less space than Size: it has holes
}

// FileID tells a file from every other, whatever name it was opened by.
type FileID struct{ Dev, Ino uint64 }

func newFile(fd int, name string, st *unix.Stat_t) *File {
	return &File{
		File: os.NewFile(uintptr(fd), name), Size: st.Size, Links: uint64(st.Nlink),
		ID: FileID{uint64(st.Dev), uint64(st.Ino)}, sparse: st.Blocks*512 < st.Size,
	}
}

// Open opens a regular file entry for reading. It is valid only inside the walk's callback.
func (e Entry) Open() (*File, error) {
	if e.dir < 0 {
		return nil, ErrNotRegular // the root is a dir
	}
	return openFile(e.dir, e.Name)
}

// Readlink returns a symlink entry's target, which is never followed.
func (e Entry) Readlink() (string, error) {
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(e.dir, e.Name, buf)
	if err != nil {
		return "", &fs.PathError{Op: "readlinkat", Path: e.Rel, Err: err}
	}
	return string(buf[:n]), nil
}

// Keep counts n bytes that the caller of a walk keeps for e past its callback. An error, for the callback to return, is
// the walk's *TreeError: the walk and its caller would hold more than maxHeld.
func (e Entry) Keep(n int) error {
	l := &e.walk.open[len(e.walk.open)-1]
	l.kept += n
	return e.walk.hold(n)
}

// Stop is the walk's *TreeError for a bound of its caller's own: why, of the dir to blame.
func (e Entry) Stop(why string) error { return &TreeError{e.walk.root, e.walk.blame(), why} }

// Walk calls fn for root (Rel ".") and every entry under it, depth first, in lexical order, the way
// filepath.WalkDir does. fn returning fs.SkipDir for a dir skips what is under it. A symlink is passed to fn and not
// followed. root itself is trusted: it is a path rootd built, not one the agent chose. A tree deeper than MaxDepth, or one
// that takes more memory than maxHeld, ends the walk with a *TreeError.
func Walk(root string, fn func(Entry) error) error {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: root, Err: err}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	w := &walk{root: root, fn: fn, open: []level{{rel: "."}}}
	if err := fn(w.entry(".", ".", -1, &st)); err != nil {
		if err == fs.SkipDir {
			return nil
		}
		return err
	}
	return w.dir(fd, ".")
}

// walk is one Walk: open is the dirs from the root down to the one it is in, and held what it and its caller hold.
type walk struct {
	root string
	fn   func(Entry) error
	open []level
	held int
	most level // the deepest dir it left that the caller keeps more than half of held for
}

// level is a dir that a walk is in: the bytes of its names, held until the walk leaves it, and what the caller keeps for
// what is under it.
type level struct {
	rel         string
	names, kept int
}

// hold counts n bytes more, up to maxHeld.
func (w *walk) hold(n int) error {
	if w.held += n; w.held <= maxHeld {
		return nil
	}
	return &TreeError{w.root, w.blame(), TooMany}
}

// blame is the deepest dir that holds more than half of what is held, for its names and all that is under it: without
// that dir the walk goes on, and a tree of many small dirs is one to delete, not a thousand.
func (w *walk) blame() string {
	if 2*w.most.kept > w.held {
		return w.most.rel
	}
	i, sum := len(w.open)-1, 0
	for ; i > 0; i-- {
		if sum += w.open[i].names + w.open[i].kept; 2*sum > w.held {
			break
		}
	}
	return w.open[i].rel
}

// dir walks the open dir fd, the last of w.open.
func (w *walk) dir(fd int, rel string) error {
	names, err := readNames(fd, rel, func(names []string) error {
		n := 0
		for _, s := range names {
			n += len(s) + nameCost
		}
		w.open[len(w.open)-1].names += n
		return w.hold(n)
	})
	if err != nil {
		return err
	}
	for _, name := range names {
		r := name
		if rel != "." {
			r = rel + "/" + name
		}
		var st unix.Stat_t
		if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue // removed since the listing
			}
			return &fs.PathError{Op: "fstatat", Path: r, Err: err}
		}
		e := w.entry(r, name, fd, &st)
		err := w.fn(e)
		if err == fs.SkipDir || (err == nil && !e.IsDir()) {
			continue
		}
		if err != nil {
			return err
		}
		if len(w.open) == MaxDepth {
			return &TreeError{w.root, r, TooDeep}
		}
		sub, err := openDir(fd, name)
		if err != nil {
			return &fs.PathError{Op: "openat2", Path: r, Err: err}
		}
		w.open = append(w.open, level{rel: r})
		err = w.dir(sub, r)
		unix.Close(sub)
		if err != nil {
			return err
		}
		w.leave()
	}
	return nil
}

// leave drops the last of w.open: its names go, and what the caller keeps for it counts for its parent.
func (w *walk) leave() {
	i := len(w.open) - 1
	l := w.open[i]
	w.open = w.open[:i]
	w.open[i-1].kept += l.kept
	w.held -= l.names
	if 2*w.most.kept <= w.held && 2*l.kept > w.held {
		w.most = l
	}
}

// readNames is the names in dir fd, at path rel, sorted. It reads them in batches and passes each to take, whose error ends
// the read: a dir of a million names costs no more than what take lets through.
func readNames(fd int, rel string, take func([]string) error) ([]string, error) {
	d, err := unix.Dup(fd)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: rel, Err: err}
	}
	f := os.NewFile(uintptr(d), "dir")
	defer f.Close()
	var names []string
	for {
		b, err := f.Readdirnames(batch)
		if err := take(b); err != nil {
			return nil, err
		}
		names = append(names, b...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &fs.PathError{Op: "readdir", Path: rel, Err: err}
		}
	}
	slices.Sort(names)
	return names, nil
}

func (w *walk) entry(rel, name string, dir int, st *unix.Stat_t) Entry {
	return Entry{Rel: rel, Name: name, Mode: fileMode(st), UID: st.Uid, GID: st.Gid, Ino: uint64(st.Ino), Size: st.Size, Ctime: time.Unix(st.Ctim.Unix()), dir: dir, walk: w}
}

func fileMode(st *unix.Stat_t) fs.FileMode {
	m := fs.FileMode(st.Mode & 0o777)
	if st.Mode&unix.S_ISVTX != 0 {
		m |= fs.ModeSticky
	}
	switch st.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
		m |= fs.ModeDir
	case unix.S_IFLNK:
		m |= fs.ModeSymlink
	case unix.S_IFIFO:
		m |= fs.ModeNamedPipe
	case unix.S_IFSOCK:
		m |= fs.ModeSocket
	case unix.S_IFCHR:
		m |= fs.ModeDevice | fs.ModeCharDevice
	case unix.S_IFBLK:
		m |= fs.ModeDevice
	}
	return m
}

var openFn = openat // tests swap in openatNames

func openFile(dir int, rel string) (*File, error) {
	fd, err := openFn(dir, rel, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC)
	if err != nil {
		return nil, &fs.PathError{Op: "openat2", Path: rel, Err: err}
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		unix.Close(fd)
		if err == nil {
			err = ErrNotRegular
		}
		return nil, &fs.PathError{Op: "open", Path: rel, Err: err}
	}
	return newFile(fd, rel, &st), nil
}

var seek = (*os.File).Seek // tests swap in a filesystem that answers wrong

// NextData returns the start and the end of f's first range of data at or after off, within its size at open; they are
// equal if there is none. Between two ranges is a hole, which takes no space and reads as zeros. So a reader of the
// ranges reads no more than was written to the file, whatever its size (#844). A file that takes all the space of its
// size is one range, whatever its filesystem says of it.
// shortcut: data that a filesystem calls a hole is not seen. btrfs, which holds every agent's trees, calls none so.
func (f *File) NextData(off int64) (start, end int64, err error) {
	if off >= f.Size || !f.sparse {
		return min(off, f.Size), f.Size, nil
	}
	start, err = seek(f.File, off, unix.SEEK_DATA)
	if errors.Is(err, unix.ENXIO) { // a hole up to the end
		return f.Size, f.Size, nil
	}
	if err == nil {
		end, err = seek(f.File, start, unix.SEEK_HOLE)
	}
	if err == nil && (start < off || end <= start) { // the reader would never get to the end
		err = &fs.PathError{Op: "seek", Path: f.Name(), Err: ErrHoles}
	}
	return min(start, f.Size), min(end, f.Size), err
}

func openDir(dir int, name string) (int, error) {
	return openFn(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NONBLOCK|unix.O_CLOEXEC)
}

// ReadFile reads the regular file rel (slash-separated, below root) in full. Any symlink, "..", or absolute path on
// the way is refused, and so is a file over max bytes.
func ReadFile(root, rel string, max int64) ([]byte, error) {
	f, err := Open(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return f.ReadAll(max)
}

// ReadTail reads the last max bytes of the regular file rel, which it opens as ReadFile does, and says whether the file
// has more before them.
func ReadTail(root, rel string, max int64) (b []byte, cut bool, err error) {
	f, err := Open(root, rel)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	at := f.Size - max
	if at <= 0 {
		at = 0
	}
	b, err = io.ReadAll(io.NewSectionReader(f, at, max))
	return b, at > 0, err
}

// Open opens the regular file rel for reading, with what ReadFile refuses on the way refused.
func Open(root, rel string) (*File, error) {
	fd, err := openRoot(root, rel)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	return openFile(fd, rel)
}

// Lstat is the type and the permissions of what is at rel, found as Open finds it. A symlink at rel is one.
func Lstat(root, rel string) (fs.FileMode, error) {
	fd, err := openRoot(root, rel)
	if err != nil {
		return 0, err
	}
	defer unix.Close(fd)
	dir, name := path.Split(rel)
	if dir != "" {
		if fd, err = openDir(fd, path.Clean(dir)); err != nil {
			return 0, &fs.PathError{Op: "openat2", Path: dir, Err: err}
		}
		defer unix.Close(fd)
	}
	var st unix.Stat_t
	if err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, &fs.PathError{Op: "fstatat", Path: rel, Err: err}
	}
	return fileMode(&st), nil
}

// openRoot opens root, for rel to be opened from it.
func openRoot(root, rel string) (int, error) {
	if rel == "" || strings.HasPrefix(rel, "/") || slices.Contains(strings.Split(rel, "/"), "..") {
		return -1, &fs.PathError{Op: "open", Path: rel, Err: fs.ErrInvalid}
	}
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &fs.PathError{Op: "open", Path: root, Err: err}
	}
	return fd, nil
}

// ReadAll reads the whole file, refusing one that is, or grows, over max bytes. It takes as much memory as the file has
// bytes, up to max, where io.ReadAll, which grows its buffer step by step, takes twice that and more (#915).
func (f *File) ReadAll(max int64) ([]byte, error) {
	b := bytes.NewBuffer(make([]byte, 0, min(f.Size, max+1)+bytes.MinRead)) // MinRead: ReadFrom grows a buffer with less room
	_, err := b.ReadFrom(io.LimitReader(f, max+1))
	if err == nil && int64(b.Len()) > max {
		err = &fs.PathError{Op: "read", Path: f.Name(), Err: ErrTooLarge}
	}
	return b.Bytes(), err
}
