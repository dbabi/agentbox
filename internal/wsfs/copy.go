package wsfs

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// Limits are a copy's caps (#747): its files' bytes, its entries and its depth, the components of an entry's path.
type Limits struct {
	Bytes          int64
	Entries, Depth int
}

// MaxPath is the longest path a copy holds below its root: a store's prefix and it stay within PATH_MAX, so every
// later reader of the copy can open each entry by its path.
const MaxPath = 3072

// maxPaths bounds the bytes of a copy's paths, all of which its caller holds: 65,536 entries with paths of MaxPath would
// be 200 MiB (#914; a var: a test lowers it).
var maxPaths int64 = 16 << 20

// batch is how many names a walk reads from a dir at a time (readNames).
const batch = 512

// Copied is one entry WalkAt copied: its path below the copy's root, slash-separated, whether it is a dir, its
// canonical mode (0555 for a dir or a file with any execute bit, else 0444) and, for a file, the SHA-256 of the bytes
// WalkAt wrote and their count.
type Copied struct {
	Rel    string
	Dir    bool
	Mode   fs.FileMode
	SHA256 string
	Size   int64
}

// CapError is a copy past one of its caps: What is bytes, entries, depth or path bytes, and Limit that cap.
type CapError struct {
	What  string
	Limit int64
}

func (e *CapError) Error() string { return fmt.Sprintf("over the %s cap, %d", e.What, e.Limit) }

// ErrBadName is a name WalkAt refuses: one that is not UTF-8, or holds a C0 or C1 control, DEL or a bidi control, or a
// path below the root longer than MaxPath.
var ErrBadName = errors.New("a name that is not UTF-8, holds a control character, or makes a path over the cap")

// BadName reports a name a copy refuses.
func BadName(name string) bool {
	return !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool {
		return r < 0x20 || r >= 0x7F && r <= 0x9F || unicode.Is(unicode.Bidi_Control, r)
	})
}

// canonical is a copied entry's mode, as the content store keeps it (internal/rootd/cas).
func canonical(m fs.FileMode) fs.FileMode {
	if m.IsDir() || m&0o111 != 0 {
		return 0o555
	}
	return 0o444
}

// WalkAt copies the dir rel below root into dst, which it makes 0700, and returns what it copied in walk order: depth
// first, names in byte order, the root no entry. root is trusted, a path rootd built, as Walk's is; rel is opened with
// openat2 from root's dirfd, with no symlink, magic link or "..", and every name below it from its parent's open dir,
// as Walk does; each dir's names are read in batches. Only regular files and dirs are copied: a symlink, FIFO, socket
// or device is ErrNotRegular, and so is a rel that is not a dir. Files are made with their canonical mode and dirs
// 0700, for the store to seal; each file's bytes are hashed as they are written, at most the size it had when its dir
// was listed and when it was opened, so a file growing under the walk can't stall it or pass its charge. charge is
// called once a dir with its files' sizes summed, before any of them is written, and with 0 before each entry it
// copies, so its caller can end the walk at a deadline; its error ends the walk. Past lim, or maxPaths bytes of paths, it
// is a *CapError; a bad name is ErrBadName. On any error the copy is gone.
func WalkAt(root, rel, dst string, lim Limits, charge func(int64) error) (out []Copied, err error) {
	dir, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: root, Err: err}
	}
	defer unix.Close(dir)
	fd := dir
	if rel != "." {
		fd, err = openDir(dir, rel)
	} else {
		fd, err = unix.Dup(dir)
	}
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.EXDEV) {
		err = ErrNotRegular
	}
	if err != nil {
		return nil, &fs.PathError{Op: "openat2", Path: rel, Err: err}
	}
	defer unix.Close(fd)
	if err := os.Mkdir(dst, 0o700); err != nil {
		return nil, err
	}
	w := &copier{lim: lim, charge: charge}
	if err = w.dir(fd, "", dst, 1); err != nil {
		removeAll(dst)
		return nil, err
	}
	return w.out, nil
}

// copier is one WalkAt's state: what it copied and its counts.
type copier struct {
	lim     Limits
	charge  func(int64) error
	out     []Copied
	entries int
	bytes   int64
	paths   int64 // the bytes of the entries' paths
}

// dir copies the entries of open dir fd, at path rel below the root ("" for the root), into dst; depth is its
// entries'. Its files' sizes, from fstatat, are counted against the bytes cap and charged once for the dir before any
// is written, so the charge is exact and takes one call a dir.
func (w *copier) dir(fd int, rel, dst string, depth int) error {
	names, err := w.names(fd, rel)
	if err != nil {
		return err
	}
	sts := make([]unix.Stat_t, len(names))
	var sum int64
	for i, name := range names {
		if err := unix.Fstatat(fd, name, &sts[i], unix.AT_SYMLINK_NOFOLLOW); errors.Is(err, unix.ENOENT) {
			sts[i].Mode = 0 // removed since the listing: skipped
		} else if err != nil {
			return &fs.PathError{Op: "fstatat", Path: path.Join(rel, name), Err: err}
		} else if sts[i].Mode&unix.S_IFMT == unix.S_IFREG {
			sum += sts[i].Size
		}
	}
	if w.bytes+sum > w.lim.Bytes {
		return &CapError{"bytes", w.lim.Bytes}
	}
	if sum > 0 {
		if err := w.charge(sum); err != nil {
			return err
		}
	}
	w.bytes += sum
	for i, name := range names {
		r := path.Join(rel, name)
		st := sts[i]
		if st.Mode == 0 {
			continue
		}
		if err := w.charge(0); err != nil {
			return err
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFDIR:
			if depth > w.lim.Depth {
				return &CapError{"depth", int64(w.lim.Depth)}
			}
			sub, err := openDir(fd, name)
			if err != nil {
				return &fs.PathError{Op: "openat2", Path: r, Err: notRegular(err)}
			}
			d := filepath.Join(dst, name)
			if err = os.Mkdir(d, 0o700); err == nil {
				w.out = append(w.out, Copied{Rel: r, Dir: true, Mode: 0o555})
				err = w.dir(sub, r, d, depth+1)
			}
			unix.Close(sub)
			if err != nil {
				return err
			}
		case unix.S_IFREG:
			if depth > w.lim.Depth {
				return &CapError{"depth", int64(w.lim.Depth)}
			}
			if err := w.file(fd, name, r, filepath.Join(dst, name), st.Size); err != nil {
				return err
			}
		default:
			return &fs.PathError{Op: "copy", Path: r, Err: ErrNotRegular}
		}
	}
	return nil
}

// names are dir fd's names, sorted, each counted against the entries cap and maxPaths as it is read and checked: a bad
// name, or a path past MaxPath, is ErrBadName.
func (w *copier) names(fd int, rel string) ([]string, error) {
	return readNames(fd, rel, func(names []string) error {
		for _, n := range names {
			if w.entries++; w.entries > w.lim.Entries {
				return &CapError{"entries", int64(w.lim.Entries)}
			}
			if BadName(n) || len(rel)+1+len(n) > MaxPath {
				return &fs.PathError{Op: "readdir", Path: rel, Err: ErrBadName}
			}
			if w.paths += int64(len(rel) + 1 + len(n)); w.paths > maxPaths {
				return &CapError{"path bytes", maxPaths}
			}
		}
		return nil
	})
}

// file copies the regular file name of dir fd, at path rel, to dst: at most size bytes, the size its dir charged, and
// at most the size its open fd has, written and hashed.
func (w *copier) file(fd int, name, rel, dst string, size int64) error {
	src, err := openFile(fd, name)
	if err != nil {
		var pe *fs.PathError
		if errors.As(err, &pe) {
			pe.Path, pe.Err = rel, notRegular(pe.Err)
		}
		return err
	}
	defer src.Close()
	size = min(size, src.Size)
	var st unix.Stat_t
	if err := unix.Fstat(int(src.Fd()), &st); err != nil {
		return err
	}
	mode := canonical(fs.FileMode(st.Mode & 0o777))
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, mode)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.CopyN(io.MultiWriter(f, h), src, size)
	if errors.Is(err, io.EOF) {
		err = nil // it shrank since its open: the copy holds what was read
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return &fs.PathError{Op: "copy", Path: rel, Err: err}
	}
	w.out = append(w.out, Copied{Rel: rel, Mode: mode, SHA256: hex.EncodeToString(h.Sum(nil)), Size: n})
	return nil
}

// notRegular is an open's error for a name that turned out a link, or not a dir or a regular file: ErrNotRegular.
func notRegular(err error) error {
	if errors.Is(err, unix.ELOOP) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ENXIO) || errors.Is(err, ErrNotRegular) {
		return ErrNotRegular
	}
	return err
}

// removeAll removes a copy: its dirs are 0700, and its files' modes don't matter to their dir's owner.
func removeAll(p string) { os.RemoveAll(p) }
