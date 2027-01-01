package wsfs

import (
	"cmp"
	"crypto/rand"
	"errors"
	"io"
	"io/fs"
	"maps"
	"math"
	"os"
	"path"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// MaxDelivery is how many files and folders a Delivery can have, with the folders above them: each file holds an open fd until the end.
const MaxDelivery = 10_000

var (
	// ErrTaken is a file whose name another file has already.
	ErrTaken = errors.New("a file has this name already")
	// ErrKind is a path where the tree has something else than the delivery: a folder for a file, a file for a folder, or a link.
	ErrKind = errors.New("something of another kind has this name")
	// ErrTwice is a path that the delivery has already, or that would be a file and a folder.
	ErrTwice = errors.New("the delivery has this name twice")
	// ErrMoved is a delivery whose tree isn't at its path any more.
	ErrMoved = errors.New("another tree is at the path")
)

// A Delivery is files and folders from outside on their way into an agent's tree (workspace.put, #1138). A file has no name while it comes
// in: the agent can't open it, and nothing of it stays if rootd ends or the power fails. Place then gives all of them their names.
//
// The agent can rearrange its tree between any two calls. So each step begins at a folder that it has just opened with no link on the way
// (parentIn), and a file has its owner and its mode before it has a name.
type Delivery struct {
	root     int
	id       FileID
	uid, gid int // the tree's owner, who gets what comes
	replace  bool
	files    []*os.File      // each with its path below the root as its name
	all      map[string]bool // every path that will be there, and whether it is a folder
}

// NewDelivery begins one into the tree at root, a path that rootd built. With replace a file can take the place of another one.
func NewDelivery(root string, replace bool) (*Delivery, error) {
	fd, st, err := openTree(root)
	if err != nil {
		return nil, err
	}
	return &Delivery{root: fd, id: FileID{uint64(st.Dev), uint64(st.Ino)}, uid: int(st.Uid), gid: int(st.Gid), replace: replace, all: map[string]bool{}}, nil
}

func openTree(root string) (fd int, st unix.Stat_t, err error) {
	if fd, err = unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0); err == nil {
		if err = unix.Fstat(fd, &st); err != nil {
			unix.Close(fd)
		}
	}
	if err != nil {
		return -1, st, &fs.PathError{Op: "open", Path: root, Err: err}
	}
	return fd, st, nil
}

// Close ends the delivery. A file that has no name by then is gone.
func (d *Delivery) Close() {
	for _, f := range d.files {
		f.Close()
	}
	unix.Close(d.root)
}

// Folder adds the folder rel. One that the tree has already stays as it is.
func (d *Delivery) Folder(rel string) error { return d.add(rel, true) }

// File adds the file rel with all that r gives. Anyone may run it if exec. If rel can't get its name, nothing is read.
func (d *Delivery) File(rel string, exec bool, r io.Reader) (int64, error) {
	if err := d.add(rel, false); err != nil {
		return 0, err
	}
	fd, err := unnamed(d.root)
	if err != nil {
		return 0, &fs.PathError{Op: "create", Path: rel, Err: err}
	}
	f := os.NewFile(uintptr(fd), rel)
	d.files = append(d.files, f)
	n, err := io.Copy(f, r)
	if err != nil {
		return n, err
	}
	mode := fs.FileMode(0o644)
	if exec {
		mode = 0o755
	}
	return n, errors.Join(f.Chown(d.uid, d.gid), f.Chmod(mode))
}

// Sent is what the file rel of the delivery has, or nil if it has no such file.
func (d *Delivery) Sent(rel string) io.Reader {
	for _, f := range d.files {
		if f.Name() == rel {
			return io.NewSectionReader(f, 0, math.MaxInt64)
		}
	}
	return nil
}

// add takes rel in, and the folders above it, if the delivery can have that name and the tree has room for it now.
func (d *Delivery) add(rel string, folder bool) error {
	no := func(err error) error { return &fs.PathError{Op: "deliver", Path: rel, Err: err} }
	parts := strings.Split(rel, "/")
	switch {
	case rel != path.Clean(rel) || rel == "." || parts[0] == "" || parts[0] == "..":
		return no(fs.ErrInvalid)
	case len(rel) > MaxPath || len(parts) >= MaxDepth || BadName(rel) || slices.ContainsFunc(parts, func(s string) bool { return len(s) > unix.NAME_MAX }):
		return no(ErrBadName)
	}
	for at := path.Dir(rel); at != "."; at = path.Dir(at) {
		if is, there := d.all[at]; there && !is {
			return no(ErrTwice)
		}
		d.all[at] = true
	}
	if was, there := d.all[rel]; there && !(was && folder) {
		return no(ErrTwice)
	}
	if d.all[rel] = folder; len(d.all) > MaxDelivery {
		return &CapError{"entries", MaxDelivery}
	}
	return d.free(rel)
}

// free is nil if rel can have its name in the tree as that is now.
func (d *Delivery) free(rel string) error {
	no := func(err error) error { return &fs.PathError{Op: "deliver", Path: rel, Err: err} }
	p, err := parentIn(d.root, rel, d.id.Dev)
	switch {
	case errors.Is(err, ErrNoDir):
		return nil // nor is there anything below it
	case errors.Is(err, ErrNotRegular):
		return no(ErrKind)
	case err != nil:
		return err
	}
	defer p.close()
	mode, err := p.mode()
	switch {
	case errors.Is(err, fs.ErrNotExist) || err == nil && d.all[rel] && mode.IsDir():
		return nil
	case err != nil:
		return err
	case d.all[rel] || !mode.IsRegular():
		return no(ErrKind)
	case !d.replace:
		return no(ErrTaken)
	}
	return nil
}

// mode is that of what has p's name, never of what a link leads to.
func (p parent) mode() (fs.FileMode, error) {
	var st unix.Stat_t
	if err := unix.Fstatat(p.dir, p.name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return 0, &fs.PathError{Op: "fstatat", Path: p.name, Err: err}
	}
	return fileMode(&st), nil
}

// Check says whether Place can go on: root must still be the tree that the delivery began with, and have room for every name.
func (d *Delivery) Check(root string) error {
	fd, st, err := openTree(root)
	if err == nil {
		unix.Close(fd)
	}
	if errors.Is(err, fs.ErrNotExist) || err == nil && (FileID{uint64(st.Dev), uint64(st.Ino)}) != d.id {
		err = &fs.PathError{Op: "deliver", Path: root, Err: ErrMoved}
	}
	for _, rel := range slices.Sorted(maps.Keys(d.all)) {
		if err != nil {
			return err
		}
		err = d.free(rel)
	}
	return err
}

// Place gives every folder and then every file its name. It returns how many files have theirs: after an error not all of them.
func (d *Delivery) Place() (n int, err error) {
	for _, rel := range slices.Sorted(maps.Keys(d.all)) { // a folder before what is in it
		if d.all[rel] {
			if err := d.mkdir(rel); err != nil {
				return 0, err
			}
		}
	}
	for _, f := range d.files {
		if err := d.name(f); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (d *Delivery) mkdir(rel string) error {
	p, err := parentIn(d.root, rel, d.id.Dev)
	if err != nil {
		return err
	}
	defer p.close()
	made := unix.Mkdirat(p.dir, p.name, 0o700)
	if made != nil && !errors.Is(made, unix.EEXIST) {
		return &fs.PathError{Op: "mkdir", Path: rel, Err: made}
	}
	fd, err := openDir(p.dir, p.name)
	if err != nil {
		return &fs.PathError{Op: "mkdir", Path: rel, Err: err}
	}
	defer unix.Close(fd)
	if made != nil {
		return nil
	}
	return errors.Join(unix.Fchown(fd, d.uid, d.gid), unix.Fchmod(fd, 0o755))
}

func (d *Delivery) name(f *os.File) error {
	no := func(err error) error { return &fs.PathError{Op: "link", Path: f.Name(), Err: err} }
	p, err := parentIn(d.root, f.Name(), d.id.Dev)
	if err != nil {
		return err
	}
	defer p.close()
	if err = link(int(f.Fd()), p.dir, p.name); err == nil {
		return nil
	} else if !d.replace || !errors.Is(err, unix.EEXIST) {
		return no(err)
	}
	if mode, err := p.mode(); err != nil || !mode.IsRegular() {
		return no(cmp.Or(err, ErrKind))
	}
	temp := TempName(rand.Text()) // no link takes the place of a file, but a rename does
	if err := link(int(f.Fd()), p.dir, temp); err != nil {
		return no(err)
	}
	if err := rename(p.dir, temp, p.name, false); err != nil {
		unix.Unlinkat(p.dir, temp, 0)
		return no(err)
	}
	return nil
}
