// Package units reads a generation's persistent unit files from outside it, as its own PID 1 would (systemd 259): what a
// unit name is (a unit file, an alias, a mask) and what enables it. The build's GRUB writer check (gens, #144) finds its
// units with it, and Same is the protected-unit floor of a build (ARCHITECTURE.md §5.3, #126).
package units

import (
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// SystemDirs are the system manager's persistent unit dirs, highest priority first (systemd.unit(5)). The /run ones are
// empty at build time, and PID 1 reads /lib/systemd/system only on a split /usr. UserDirs are the box's own for every
// user's manager, in the same order.
var (
	SystemDirs = []string{"/etc/systemd/system.control", "/etc/systemd/system", "/etc/systemd/system.attached",
		"/usr/local/lib/systemd/system", "/usr/lib/systemd/system"}
	UserDirs = []string{"/etc/xdg/systemd/user", "/etc/systemd/user", "/usr/local/share/systemd/user", "/usr/share/systemd/user",
		"/usr/local/lib/systemd/user", "/usr/lib/systemd/user"}
)

const (
	maxLinks   = 40 // Linux's limit on symlinks in one path walk
	chaseLinks = 31 // systemd 259's chase, which reads the links in unit dirs, stops at its CHASE_MAX 32nd
)

var types = []string{"service", "socket", "target", "timer", "path", "slice", "mount", "automount", "swap", "device", "scope"}

// Type is a unit name's type, or "".
func Type(n string) string {
	i := strings.LastIndexByte(n, '.')
	if i < 1 || !slices.Contains(types, n[i+1:]) {
		return ""
	}
	return n[i+1:]
}

// valid: systemd 259 takes n as a unit name (unit_name_is_valid): under 256 bytes, of [0-9A-Za-z:_.\-@] before the
// type, and not starting with @. It skips an entry or alias of any other name.
func valid(n string) bool {
	t := Type(n)
	if t == "" || len(n) >= 256 || n[0] == '@' {
		return false
	}
	for _, c := range []byte(n[:len(n)-len(t)-1]) {
		if !(c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || strings.IndexByte(`:-.\@`, c) >= 0) {
			return false
		}
	}
	return true
}

// alias: systemd takes a link from the unit name n to the name a in a unit dir as an alias, as
// unit_validate_alias_symlink_or_warn does: another valid name of n's type, plain to plain, a template to a template,
// an instance to the same instance or to a template. It skips any other link there, and reads the next unit dir.
func alias(n, a string) bool {
	ni, nt := Instance(n)
	ai, at := Instance(a)
	return a != n && valid(a) && Type(a) == Type(n) && nt == at && (ai == ni || ai == "")
}

// Instance is the unit name n's instance, "" for a template, and whether n has an @ at all.
func Instance(n string) (string, bool) {
	_, i, ok := strings.Cut(n, "@")
	return strings.TrimSuffix(i, "."+Type(n)), ok
}

// Tree reads the unit files of the generation at Root.
type Tree struct {
	Root  string
	Dirs  []string            // the unit dirs resolved inside Root, those that exist, each once
	names []string            // scan's: every unit name in Dirs and in their .wants dirs
	links map[string][]string // scan's: what enables each unit
}

// Open reads the unit dirs dirs of the generation at root.
func Open(root string, dirs []string) (*Tree, error) {
	if fi, err := os.Stat(root); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, &fs.PathError{Op: "open", Path: root, Err: syscall.ENOTDIR}
	}
	t := &Tree{Root: root}
	for _, d := range dirs {
		r, err := t.Dir(d)
		if err != nil {
			return nil, err
		}
		if r != "" && !slices.Contains(t.Dirs, r) {
			t.Dirs = append(t.Dirs, r)
		}
	}
	return t, nil
}

// Kind is what a unit name is in one unit dir.
type Kind int

const (
	None  Kind = iota // no entry, or one systemd ignores: a directory, a dangling or looping link, a bad alias
	Mask              // a link to /dev/null, or an empty file
	Alias             // a link into a unit dir: the unit is the target's name
	File              // a unit file, perhaps through a link outside the unit dirs (systemctl link)
)

// Entry says what the name n is in the unit dir d: its kind, and the alias's name or the file to read.
func (t *Tree) Entry(d, n string) (Kind, string, error) {
	p := path.Join(d, n)
	fi, err := os.Lstat(filepath.Join(t.Root, p))
	if gone(err) {
		return None, "", nil
	} else if err != nil {
		return 0, "", err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		l, err := os.Readlink(filepath.Join(t.Root, p))
		if err != nil {
			return 0, "", err
		}
		if !path.IsAbs(l) {
			l = d + "/" + l // not path.Join, which would drop a .. before resolve could follow what it needs
		}
		s, err := resolve(t.Root, l, false)
		if gone(err) {
			return None, "", nil
		} else if err != nil {
			return 0, "", err
		}
		if s == "/dev/null" {
			return Mask, "", nil
		}
		for _, u := range t.Dirs {
			if strings.HasPrefix(s, u+"/") {
				if a := path.Base(s); alias(n, a) {
					return Alias, a, nil
				}
				return None, "", nil
			}
		}
		if p, err = resolve(t.Root, l, true); gone(err) {
			return None, "", nil
		} else if err != nil {
			return 0, "", err
		}
		if p == "/dev/null" {
			return Mask, "", nil
		}
		if fi, err = os.Lstat(filepath.Join(t.Root, p)); gone(err) {
			return None, "", nil
		} else if err != nil {
			return 0, "", err
		}
	}
	switch {
	case !fi.Mode().IsRegular():
		return None, "", nil
	case fi.Size() == 0:
		return Mask, "", nil
	}
	return File, p, nil
}

// Find is what PID 1 takes the unit name n for: the first unit dir's entry of that name, with its aliases followed. An
// instance with no entry of its own is its template's, and one that is an alias of a template is that template's. It
// returns the unit's own name, which is n unless n is an alias, and whether that is a unit file, a mask or nothing.
func (t *Tree) Find(n string) (string, Kind, error) {
	name, inst := n, "" // inst is the instance n asks for, once name is its template
	for hops := 0; valid(name) && hops <= maxLinks; hops++ {
		k, a, err := t.first(name)
		i, _ := Instance(name)
		switch {
		case err != nil:
			return "", None, err
		case k == None && i != "":
			inst, a = i, template(name)
		case k != Alias && inst != "":
			return strings.Replace(name, "@", "@"+inst, 1), k, nil
		case k != Alias:
			return name, k, nil
		case i != "" && a == template(a):
			inst = i
		}
		name = a
	}
	return n, None, nil // no unit name, or aliases that loop: PID 1 finds no unit
}

// template is the template of the unit name n, which has an @.
func template(n string) string { return n[:strings.IndexByte(n, '@')] + "@." + Type(n) }

// first is the entry of the name n in the first unit dir that has one.
func (t *Tree) first(n string) (Kind, string, error) {
	for _, d := range t.Dirs {
		if k, a, err := t.Entry(d, n); err != nil || k != None {
			return k, a, err
		}
	}
	return None, "", nil
}

// Dir resolves the directory p inside Root, or returns "" if there is none.
func (t *Tree) Dir(p string) (string, error) {
	r, err := resolve(t.Root, p, true)
	if gone(err) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if fi, err := os.Lstat(filepath.Join(t.Root, r)); gone(err) {
		return "", nil
	} else if err != nil {
		return "", err
	} else if !fi.IsDir() {
		return "", nil
	}
	return r, nil
}

// File resolves p inside Root to a regular file to read, executable if exe, or returns "" if there is none, as for a
// link to /dev/null.
func (t *Tree) File(p string, exe bool) (string, error) {
	r, err := resolve(t.Root, p, true)
	if gone(err) || r == "/dev/null" {
		return "", nil
	} else if err != nil {
		return "", err
	}
	fi, err := os.Lstat(filepath.Join(t.Root, r))
	if gone(err) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if !fi.Mode().IsRegular() || exe && fi.Mode()&0o111 == 0 {
		return "", nil
	}
	return r, nil
}

// gone: a name that is missing or too long, a directory that is a file, or too many links. systemd skips such an entry.
func gone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENAMETOOLONG)
}

// resolve resolves p, an absolute path on the generation at root, as the booted generation would: an absolute symlink
// starts again at root and ".." stops there, so the walk never leaves root. At the first name that does not exist the
// rest of p is appended unresolved, so a missing /dev/null comes back as is, unless a .. in it needs that name: then p
// does not exist, as for systemd 259's chase (path_is_safe). With follow false, a symlink in the last name stays
// unresolved.
func resolve(root, p string, follow bool) (string, error) {
	todo, cur, links := strings.Split(p, "/"), "/", 0
	for len(todo) > 0 {
		c := todo[0]
		todo = todo[1:]
		switch c {
		case "", ".":
			continue
		case "..":
			cur = path.Dir(cur)
			continue
		}
		next := path.Join(cur, c)
		if !follow && !slices.ContainsFunc(todo, func(c string) bool { return c != "" && c != "." }) {
			return next, nil
		}
		fi, err := os.Lstat(filepath.Join(root, next))
		if errors.Is(err, fs.ErrNotExist) {
			if slices.Contains(todo, "..") { // systemd's chase refuses a .. past a name that does not exist
				return "", err
			}
			return path.Join(append([]string{next}, todo...)...), nil
		} else if err != nil {
			return "", err
		}
		if fi.Mode()&fs.ModeSymlink == 0 {
			cur = next
			continue
		}
		if links++; links > maxLinks || !follow && links > chaseLinks {
			return "", &fs.PathError{Op: "resolve", Path: p, Err: syscall.ELOOP}
		}
		l, err := os.Readlink(filepath.Join(root, next))
		if err != nil {
			return "", err
		}
		if path.IsAbs(l) {
			cur = "/"
		}
		todo = append(strings.Split(l, "/"), todo...)
	}
	return cur, nil
}
