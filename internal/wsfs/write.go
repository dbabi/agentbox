package wsfs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// file.write (ARCHITECTURE.md §5.3, #28) writes one file below an app's store, /srv/app-<M>, which the app's own
// processes write too and can rearrange between any two calls. So every step runs from a dir this package just opened:
// the root with O_DIRECTORY|O_NOFOLLOW, the target's parent from it with openat2 and RESOLVE_NO_XDEV beside the read
// flags, the target and the temp by one name from the parent's fd. The target must be a regular file of one link on
// the fd, and the temp's owner, mode and bytes are set on its own fd.

var (
	// ErrNoDir is a write path whose parent, or a dir above it, is missing: a write makes no dir.
	ErrNoDir = errors.New("a dir on the path is missing")
	// ErrLinked is a file with more than one link: a write neither reads nor replaces one, so no other name sees or
	// keeps what it writes, or holds what it keeps.
	ErrLinked = errors.New("a file with more than one link")
	// ErrChanged is a target that is not the one the write was bound to (other bytes, a file where there was none, or
	// none where there was one), or one that changed while it was read.
	ErrChanged = errors.New("the file is not the one the write was bound to")
	// ErrTempTaken is a write whose temp name something holds already: the write fails and unlinks nothing.
	ErrTempTaken = errors.New("the write's temp name is taken")
	// ErrUnsynced is a write that renamed its temp over the target but couldn't sync the dir, so a power cut may undo it.
	// After any other error of WriteFile the target is as it was.
	ErrUnsynced = errors.New("the target is replaced, but its dir is not synced")
)

// Absent is a write's prev when its path names no file: it creates one.
const Absent = "absent"

// MaxWrite is the most a write writes, or reads of the file it replaces: the content store's file cap
// (internal/rootd/cas FileMax).
const MaxWrite = 64 << 10

// TempName is the temp file that write id makes beside its target.
func TempName(id string) string { return ".agentbox-" + id + ".tmp" }

// rePath is the registry's path kind (internal/ops KindPath): /srv/<app>/<rel>, each component of rel 1 to 255 bytes
// of 0x21-0x7E but '/'.
var rePath = regexp.MustCompile(`^/srv/([a-z][a-z0-9]{0,31})/([!-.0-~]{1,255}(?:/[!-.0-~]{1,255})*)$`)

// SplitWritePath splits p, a file.write path in the registry's path grammar (at most 1024 bytes, no "." or ".."
// component), into its app's name and rel, the path below the app's store.
func SplitWritePath(p string) (app, rel string, err error) {
	m := rePath.FindStringSubmatch(p)
	if m == nil || len(p) > 1024 || slices.ContainsFunc(strings.Split(m[2], "/"), func(c string) bool { return c == "." || c == ".." }) {
		return "", "", &fs.PathError{Op: "split", Path: p, Err: fs.ErrInvalid}
	}
	return m[1], m[2], nil
}

// parent is a write's open parent dir below its root, the target's name in it, and the root's device.
type parent struct {
	dir  int
	name string
	dev  uint64
}

func (p parent) close() { unix.Close(p.dir) }

var openDirFn = openDirX // tests swap in openDirNames

var fsyncDir = unix.Fsync // tests swap in one that fails

// raceHook, nil but in tests, runs at a read's steps ("opened": the target's open, before its fstat; "read": after its
// read, before the name's check), where a test renames or links as the app's racer would.
var raceHook func(step string)

// openParent opens root, a path rootd built, with O_DIRECTORY|O_NOFOLLOW, then rel's parent from it (openDirX): a
// missing dir is ErrNoDir; a link, a file, another file system or a FIFO on the way is ErrNotRegular. No dir is made.
func openParent(root, rel string) (parent, error) {
	r, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		// %v, not %w: a missing root is no missing target, which OpenTarget's callers read as a file to create
		return parent{}, fmt.Errorf("the write's root %s: %v", root, err)
	}
	defer unix.Close(r)
	var st unix.Stat_t
	if err := unix.Fstat(r, &st); err != nil {
		return parent{}, err
	}
	return parentIn(r, rel, uint64(st.Dev))
}

// parentIn is openParent's second half: from r, the open root, which is on device dev.
func parentIn(r int, rel string, dev uint64) (parent, error) {
	dir, name := path.Split(rel)
	var fd int
	var err error
	if dir == "" {
		fd, err = unix.FcntlInt(uintptr(r), unix.F_DUPFD_CLOEXEC, 0)
	} else if fd, err = openDirFn(r, strings.TrimSuffix(dir, "/"), dev); err == nil {
		// RESOLVE_NO_XDEV stops at a mount, not at a nested btrfs subvolume: the parent's fd is on root's device, as
		// the walk one name at a time checks each dir
		var pst unix.Stat_t
		if err = unix.Fstat(fd, &pst); err == nil && uint64(pst.Dev) != dev {
			err = unix.EXDEV
		}
		if err != nil {
			unix.Close(fd)
		}
	}
	switch {
	case errors.Is(err, unix.ENOENT):
		err = ErrNoDir
	case err != nil && !errors.Is(err, unix.EMFILE) && !errors.Is(err, unix.ENFILE) && !errors.Is(err, unix.ENOMEM):
		err = ErrNotRegular
	}
	if err != nil {
		return parent{}, &fs.PathError{Op: "openat2", Path: dir, Err: err}
	}
	return parent{fd, name, dev}, nil
}

// openDirNames is openDirX one name at a time, as openatNames walks, each dir on dev, root's device: what
// RESOLVE_NO_XDEV refuses is EXDEV here too.
func openDirNames(dir int, rel string, dev uint64) (int, error) {
	fd := dir
	for _, c := range strings.Split(rel, "/") {
		if c == "" || c == "." || c == ".." {
			closeBelow(fd, dir)
			return -1, unix.EXDEV
		}
		next, err := unix.Openat(fd, c, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		closeBelow(fd, dir)
		if err != nil {
			return -1, err
		}
		var st unix.Stat_t
		if err := unix.Fstat(next, &st); err != nil || uint64(st.Dev) != dev {
			unix.Close(next)
			if err == nil {
				err = unix.EXDEV
			}
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

func closeBelow(fd, dir int) {
	if fd != dir {
		unix.Close(fd)
	}
}

// target opens p's target for reading, never through a link, with O_NONBLOCK, so a FIFO swapped in can't block, and
// O_NOCTTY, so a terminal can't become the controlling one. On the open fd it must be a regular file of one link on
// the root's device: else ErrNotRegular or ErrLinked. A name that holds nothing is fs.ErrNotExist.
func (p parent) target() (*File, error) {
	fd, err := unix.Openat(p.dir, p.name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err == nil && raceHook != nil {
		raceHook("opened")
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENXIO) || errors.Is(err, unix.EOPNOTSUPP) {
		err = ErrNotRegular // a link, a socket, a device with no driver
	}
	if err != nil {
		return nil, &fs.PathError{Op: "openat", Path: p.name, Err: err}
	}
	var st unix.Stat_t
	err = unix.Fstat(fd, &st)
	switch {
	case err != nil:
	case st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Dev) != p.dev:
		err = ErrNotRegular
	case st.Nlink != 1:
		err = ErrLinked
	}
	if err != nil {
		unix.Close(fd)
		return nil, &fs.PathError{Op: "open", Path: p.name, Err: err}
	}
	return newFile(fd, p.name, &st), nil
}

// OpenTarget opens the file a write of rel below root would replace (§5.3), as WriteFile does before it writes:
// root, then rel's parent through openParent, then the file by its one name, which on the open fd must be a regular
// file of one link. A file the path doesn't name is fs.ErrNotExist; a missing dir ErrNoDir.
func OpenTarget(root, rel string) (*File, error) {
	p, err := openParent(root, rel)
	if err != nil {
		return nil, err
	}
	defer p.close()
	return p.target()
}

// read is p's target whole, opened as OpenTarget opens it, at most MaxWrite bytes (else ErrTooLarge), and its mode.
// After the read its name must still hold the file read, of one link and unchanged since its fstat, else ErrChanged. The
// name can be a second name of another file, a canary's, at the open, and the app can rename a file over it before the
// fstat, which then counts one link (#28). Two things would hide that from the name's check, so read rules both out:
//   - a rename drops the replaced file's link count before its name goes, so until it ends the name still leads to the
//     canary, of one link: read lists the dir first, which waits for the dir's lock, and so for that rename's end;
//   - the app can link the canary in again: each link, rename and unlink of a file moves its ctime, which Linux keeps
//     distinct once a stat has read it (6.13's multigrain times, on btrfs).
func (p parent) read() ([]byte, uint32, error) {
	f, err := p.target()
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, 0, err
	}
	b, err := f.ReadAll(MaxWrite)
	if err != nil {
		return nil, 0, err
	}
	if raceHook != nil {
		raceHook("read")
	}
	_, lerr := unix.ReadDirent(p.dir, make([]byte, 4096)) // for its wait alone
	var now unix.Stat_t
	if err := unix.Fstatat(p.dir, p.name, &now, unix.AT_SYMLINK_NOFOLLOW); lerr != nil || err != nil || now.Dev != st.Dev || now.Ino != st.Ino ||
		now.Nlink != 1 || now.Ctim != st.Ctim {
		return nil, 0, &fs.PathError{Op: "reread", Path: p.name, Err: ErrChanged}
	}
	return b, uint32(st.Mode) & 0o7777, nil
}

// ReadTarget is the file a write of rel below root would replace, read as WriteFile reads it before it writes: at most
// MaxWrite bytes (else ErrTooLarge), fs.ErrNotExist for none, and the refusals of OpenTarget.
func ReadTarget(root, rel string) ([]byte, error) {
	p, err := openParent(root, rel)
	if err != nil {
		return nil, err
	}
	defer p.close()
	b, _, err := p.read()
	return b, err
}

// sum is the SHA-256 of p's target, read as read reads it, and its mode; Absent for none.
func (p parent) sum() (string, uint32, error) {
	b, mode, err := p.read()
	if errors.Is(err, fs.ErrNotExist) {
		return Absent, 0, nil
	}
	if err != nil {
		return "", 0, err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), mode, nil
}

// TargetSum is the SHA-256 of the file rel below root names, read as OpenTarget reads it, or Absent when there is
// none: a write's re-check and its recovery compare it with what the write was bound to.
func TargetSum(root, rel string) (string, error) {
	p, err := openParent(root, rel)
	if err != nil {
		return "", err
	}
	defer p.close()
	s, _, err := p.sum()
	return s, err
}

// Hooks are the steps WriteFile gives its caller. Made runs once the temp exists, with its inode number, before any
// byte goes into it, so the caller can record which file is its own; its error ends the write, and the temp goes.
// Written runs once the temp holds the content, its owner and mode, fsynced, just before the rename. Either may be nil.
type Hooks struct {
	Made    func(ino uint64) error
	Written func()
}

// WriteFile writes content to rel below root (§5.3, #28): it replaces the file whose SHA-256 is prev, or with prev
// Absent creates one where there is none. From the dirs openParent opens it re-reads the target against prev
// (ErrChanged otherwise), then makes the temp TempName(id) beside it with O_CREAT|O_EXCL|O_NOFOLLOW, where a taken name
// is ErrTempTaken and nothing is unlinked. On the temp's fd it writes content, sets owner uid:gid and the replaced
// file's mode less setuid, setgid and sticky (0640 for a new file), and fsyncs; then it renames the temp over the
// target, with RENAME_NOREPLACE for a new file, makes no call by path after, and fsyncs the parent. A dir that took the
// target's name by the rename is ErrChanged too. A failure up to the rename leaves the target as it was and unlinks the
// temp, if its name still holds it; the parent's fsync failing after it is ErrUnsynced.
func WriteFile(root, rel, id string, content []byte, prev string, uid, gid int, h Hooks) error {
	if len(content) > MaxWrite {
		return &fs.PathError{Op: "write", Path: rel, Err: ErrTooLarge}
	}
	p, err := openParent(root, rel)
	if err != nil {
		return err
	}
	defer p.close()
	sum, mode, err := p.sum()
	if errors.Is(err, ErrTooLarge) || err == nil && sum != prev {
		err = &fs.PathError{Op: "reread", Path: rel, Err: ErrChanged}
	}
	if err != nil {
		return err
	}
	mode &^= unix.S_ISUID | unix.S_ISGID | unix.S_ISVTX
	if prev == Absent {
		mode = 0o640
	}
	temp := TempName(id)
	fd, err := unix.Openat(p.dir, temp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if errors.Is(err, unix.EEXIST) {
		return &fs.PathError{Op: "create", Path: temp, Err: ErrTempTaken}
	}
	if err != nil {
		return &fs.PathError{Op: "create", Path: temp, Err: err}
	}
	f := os.NewFile(uintptr(fd), temp)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		unix.Unlinkat(p.dir, temp, 0) // made this instant by O_EXCL, with no fd but this one: its name is still ours
		return err
	}
	// each failure before the rename unlinks the temp, in its own path rather than in a defer, so a crash point in a
	// hook leaves the temp as a power cut would
	fail := func(err error) error {
		p.removeTemp(temp, st.Ino)
		return err
	}
	if h.Made != nil {
		if err := h.Made(st.Ino); err != nil {
			return fail(err)
		}
	}
	if _, err := f.Write(content); err != nil {
		return fail(err)
	}
	if err := unix.Fchown(fd, uid, gid); err != nil {
		return fail(&fs.PathError{Op: "fchown", Path: temp, Err: err})
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		return fail(&fs.PathError{Op: "fchmod", Path: temp, Err: err})
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if h.Written != nil {
		h.Written()
	}
	if err := rename(p.dir, temp, p.name, prev == Absent); err != nil {
		if errors.Is(err, unix.EISDIR) {
			err = ErrChanged // a dir took the target's name: a rename replaces no dir, so nothing was written
		}
		return fail(&fs.PathError{Op: "renameat2", Path: rel, Err: err})
	}
	if err := fsyncDir(p.dir); err != nil {
		return &fs.PathError{Op: "fsync", Path: rel, Err: fmt.Errorf("%w: %v", ErrUnsynced, err)}
	}
	return nil
}

// removeTemp unlinks temp from p's dir when the name still holds the file of inode ino, on the root's device: one
// planted under the name stays. The device is the root's as it is now, never one recorded with ino: btrfs numbers a
// subvolume's device anew at each mount, so after the power cut that left a temp the recorded one need not match. The
// inode names the temp only while it exists: had the app removed it, a file system that reuses inode numbers (btrfs
// only after a remount) could give the app's next file the same one, and that file, the app's own under the temp's name
// in its own dir, would go.
func (p parent) removeTemp(temp string, ino uint64) (bool, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(p.dir, temp, &st, unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
		return false, nil
	} else if err != nil {
		return false, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || uint64(st.Dev) != p.dev || st.Ino != ino {
		return false, nil
	}
	if err := unix.Unlinkat(p.dir, temp, 0); err != nil {
		return false, err
	}
	return true, unix.Fsync(p.dir)
}

// RemoveTemp unlinks the temp that write id left beside rel below root, when the name still holds the file of inode
// ino, the one the write made and recorded (Hooks.Made). removed reports whether it did; a file of another inode under
// the name, planted there, stays. With no temp to unlink it syncs the dir: the write may have renamed it over rel and
// died before its own sync. A path whose parent is gone, or is a link or a file now, has no temp.
func RemoveTemp(root, rel, id string, ino uint64) (removed bool, err error) {
	p, err := openParent(root, rel)
	if errors.Is(err, ErrNoDir) || errors.Is(err, ErrNotRegular) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer p.close()
	removed, err = p.removeTemp(TempName(id), ino)
	if err == nil && !removed {
		err = fsyncDir(p.dir)
	}
	return removed, err
}
