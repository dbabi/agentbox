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
//   - a walk holds at most maxHeld bytes of the tree, however many entries it has: past that it stops (TreeError). A job
//     that reads trees in several walks can have a Limit on its entries and its time too.
//
// A symlink is never followed: a walk reports it, with its target, as a link.
package wsfs

import (
	"bytes"
	"context"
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

// The ones that a walk itself stops at, and those of a Limit.
const (
	TooMany   = "has too many files or links (agentbox holds at most 64 MiB of a tree's names and links)"
	TooDeep   = "is more than 256 directories deep"
	manyAttrs = "has more extended attributes than Linux can list"

	TooMuch = "has too many files (agentbox reads at most 2,000,000 files, links and directories of one tree)"
	TooLong = "has too many changes (agentbox lists at most 64 MiB of them)"
	TooSlow = "takes too long to read (agentbox stops after 10 minutes)"
)

// What TooMuch, TooLong and TooSlow say, for whoever makes a Limit.
const (
	MaxEntries = 2_000_000
	MaxLines   = 64 << 20
	MaxTime    = 10 * time.Minute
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

	Special fs.FileMode // the setuid, setgid and sticky bits, which Mode doesn't have

	dir  int // the parent's fd, open only during the callback
	walk *walk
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
	e.walk.open[len(e.walk.open)-1].n[held] += n
	return e.walk.hold(n)
}

// Stop is the walk's *TreeError for a bound of its caller's own: why, of the dir to blame.
func (e Entry) Stop(why string) error { return &TreeError{e.walk.root, e.walk.blame(held), why} }

// Attrs passes each extended attribute of a file or a dir to fn, in order of name: ACLs and capabilities are ones too. A value
// is good only until fn returns. What is neither a file nor a dir gives none: a session can put none on a link, and what
// changes the ACL of a FIFO, a socket or a device moves its ctime.
func (e Entry) Attrs(fn func(name string, value []byte) error) error {
	fd, err := -1, error(nil)
	switch {
	case e.dir < 0:
		fd, err = unix.Open(e.walk.root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	case e.IsDir():
		fd, err = openDir(e.dir, e.Name)
	case e.Mode.IsRegular():
		f, err := e.Open()
		if err != nil {
			return err
		}
		defer f.Close()
		return f.Attrs(e.walk.root, e.Rel, fn)
	default:
		return nil
	}
	if err != nil {
		return &fs.PathError{Op: "open", Path: e.Rel, Err: err}
	}
	defer unix.Close(fd)
	return attrsOf(fd, e.walk.root, e.Rel, fn)
}

// Attrs is Entry.Attrs of the open file f, which is at rel below root.
func (f *File) Attrs(root, rel string, fn func(name string, value []byte) error) error {
	return attrsOf(int(f.Fd()), root, rel, fn)
}

func attrsOf(fd int, root, rel string, fn func(string, []byte) error) error {
	err := attrs(fd, fn)
	if errors.Is(err, unix.E2BIG) {
		return &TreeError{root, rel, manyAttrs}
	}
	return err
}

// Limit bounds one job that reads trees in one walk or many: the entries of each tree, the lines that the job makes of what
// it finds, and its time. Past one of them the job ends with a *TreeError. nil bounds nothing.
type Limit struct {
	Ctx     context.Context // its deadline is the job's; once it is cancelled the job ends with the cause
	Entries int             // the most of one walk
	Lines   int             // the bytes left for the whole job
}

// Walk is Walk within l.
func (l *Limit) Walk(root string, fn func(Entry) error) error { return walkTree(l, root, fn) }

// Line takes n bytes of l for a line about something in root; blame is the path to name if there are not as many left.
func (l *Limit) Line(root string, n int, blame func() string) error {
	if l.Lines -= n; l.Lines >= 0 {
		return nil
	}
	return &TreeError{root, blame(), TooLong}
}

// Err is why the job must end now, or nil. Past the deadline it is a *TreeError that names at, a path below root.
func (l *Limit) Err(root, at string) error {
	if l == nil || l.Ctx.Err() == nil {
		return nil
	}
	if err := context.Cause(l.Ctx); !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return &TreeError{root, at, TooSlow}
}

// Walk calls fn for root (Rel ".") and every entry under it, depth first, in lexical order, the way
// filepath.WalkDir does. fn returning fs.SkipDir for a dir skips what is under it. A symlink is passed to fn and not
// followed. root itself is trusted: it is a path rootd built, not one the agent chose. A tree deeper than MaxDepth, or one
// that takes more memory than maxHeld, ends the walk with a *TreeError.
func Walk(root string, fn func(Entry) error) error { return walkTree(nil, root, fn) }

func walkTree(l *Limit, root string, fn func(Entry) error) error {
	fd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &fs.PathError{Op: "open", Path: root, Err: err}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	w := &walk{root: root, fn: fn, limit: l, open: []level{{rel: "."}}}
	if err := fn(w.entry(".", ".", -1, &st)); err != nil {
		if err == fs.SkipDir {
			return nil
		}
		return err
	}
	return w.dir(fd, ".")
}

// walk is one Walk: open is the dirs from the root down to the one it is in, and sum what is counted of each kind.
type walk struct {
	root  string
	fn    func(Entry) error
	limit *Limit
	open  []level
	sum   [kinds]int
	most  [kinds]level // the deepest dir it left that more than half of the sum is for
}

// What a walk counts: the bytes that it and its caller hold, and the entries.
const (
	held = iota
	entries
	kinds
)

// level is a dir that a walk is in: the bytes of its names, held until the walk leaves it, and what else counts for what is
// under it, of each kind.
type level struct {
	rel   string
	names int
	n     [kinds]int
}

// hold counts n bytes more, up to maxHeld.
func (w *walk) hold(n int) error {
	if w.sum[held] += n; w.sum[held] <= maxHeld {
		return nil
	}
	return &TreeError{w.root, w.blame(held), TooMany}
}

// step counts one entry of the dir that the walk is in, within its limit.
func (w *walk) step() error {
	w.sum[entries]++
	w.open[len(w.open)-1].n[entries]++
	if w.limit == nil {
		return nil
	}
	if w.sum[entries] > w.limit.Entries {
		return &TreeError{w.root, w.blame(entries), TooMuch}
	}
	if w.limit.Ctx.Err() != nil {
		return w.limit.Err(w.root, w.blame(entries))
	}
	return nil
}

// blame is the deepest dir that more than half of what is counted of a kind is for, for its names and all that is under it:
// without that dir the walk goes on, and a tree of many small dirs is one to delete, not a thousand.
func (w *walk) blame(kind int) string {
	if 2*w.most[kind].n[kind] > w.sum[kind] {
		return w.most[kind].rel
	}
	i, sum := len(w.open)-1, 0
	for ; i > 0; i-- {
		if sum += w.open[i].n[kind]; kind == held {
			sum += w.open[i].names
		}
		if 2*sum > w.sum[kind] {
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
		if err := w.step(); err != nil {
			return err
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

// leave drops the last of w.open: its names go, and what else counts for it counts for its parent.
func (w *walk) leave() {
	i := len(w.open) - 1
	l := w.open[i]
	w.open = w.open[:i]
	w.sum[held] -= l.names
	for k := range kinds {
		w.open[i-1].n[k] += l.n[k]
		if 2*w.most[k].n[k] <= w.sum[k] && 2*l.n[k] > w.sum[k] {
			w.most[k] = l
		}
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
	return Entry{Rel: rel, Name: name, Mode: fileMode(st), UID: st.Uid, GID: st.Gid, Ino: uint64(st.Ino), Size: st.Size, Ctime: time.Unix(st.Ctim.Unix()),
		Special: special(st), dir: dir, walk: w}
}

func special(st *unix.Stat_t) (m fs.FileMode) {
	for _, b := range []struct {
		bit  uint32
		mode fs.FileMode
	}{{unix.S_ISUID, fs.ModeSetuid}, {unix.S_ISGID, fs.ModeSetgid}, {unix.S_ISVTX, fs.ModeSticky}} {
		if uint32(st.Mode)&b.bit != 0 {
			m |= b.mode
		}
	}
	return m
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
