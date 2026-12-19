package gens

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
)

// A unit that runs a GRUB tool at boot rewrites grubenv or grub.cfg in place, where a power cut can leave it empty or
// split, outside the GRUB-safe replace of the one-time boot (§3.3 step 8). gen-1 masks Ubuntu's two such units by
// name; every build also finds them by what they run, so one under a new name fails the build until it is masked.

// GrubTools write grubenv, grub.cfg or the boot loader in place.
var GrubTools = []string{"grub-editenv", "grub-reboot", "grub-set-default", "update-grub", "update-grub2", "grub-mkconfig", "grub-install"}

// UnitDirs are the system manager's persistent unit dirs, highest priority first (systemd.unit(5)). The /run ones are
// empty at build time, and PID 1 reads /lib/systemd/system only on a split /usr.
var UnitDirs = []string{"/etc/systemd/system.control", "/etc/systemd/system", "/etc/systemd/system.attached",
	"/usr/local/lib/systemd/system", "/usr/lib/systemd/system"}

// InitDir holds the SysV scripts that systemd-sysv-generator runs as <name>.service.
const InitDir = "/etc/init.d"

const (
	maxUnitFile = 4 << 20 // a unit file is a few KiB, and systemd refuses a line over 1 MiB
	maxLinks    = 40      // Linux's limit on symlinks in one path walk
	chaseLinks  = 31      // systemd 259's chase, which reads the links in unit dirs, stops at its CHASE_MAX 32nd
)

// Exec is one assignment in a unit file or drop-in whose key starts with Exec.
type Exec struct {
	Line  int // the line its key is on
	Key   string
	Value string // with continuation lines joined
}

const (
	eolNUL byte = 1 << iota
	eolLF
	eolCR
)

func eolKind(c byte) byte {
	switch c {
	case 0:
		return eolNUL
	case '\n':
		return eolLF
	case '\r':
		return eolCR
	}
	return 0
}

// UnitExecs reads a unit file or drop-in as systemd's config parser does (config_parse and read_line_full in systemd
// 259): a line ends at \n, \r or NUL, and \r\n, \n\r or a NUL after either ends one line; a line whose first character
// after blanks is # or ; is a comment, also inside a continuation; a line that ends in an odd number of backslashes
// goes on in the next line, its last backslash read as a space; the first line that starts with a UTF-8 byte order
// mark loses it; a line that starts with [ is a section header; key and value lose the blanks around them (space, tab,
// CR, LF). It returns every assignment whose key starts with Exec, in any section, also from a file that systemd would
// refuse to load: such a line never runs, so reporting it errs only toward a finding.
func UnitExecs(b []byte) []Exec {
	const blanks = " \t\n\r"
	var out []Exec
	emit := func(l []byte, line int) {
		s := strings.Trim(string(l), blanks)
		k, v, ok := strings.Cut(s, "=")
		if !ok || k == "" || s[0] == '[' {
			return
		}
		if k = strings.TrimRight(k, blanks); strings.HasPrefix(k, "Exec") {
			out = append(out, Exec{Line: line, Key: k, Value: strings.Trim(v, blanks)})
		}
	}
	var cont []byte // a continued line so far
	first, n, bom := 0, 0, false
	for i := 0; i < len(b); {
		start, end := i, -1
		for seen := byte(0); i < len(b); i++ {
			e := eolKind(b[i])
			if seen&eolNUL != 0 || e == 0 && seen != 0 || e != 0 && seen&e != 0 {
				break
			}
			if e != 0 && end < 0 {
				end = i
			}
			seen |= e
		}
		if end < 0 {
			end = i
		}
		n++
		l := b[start:end]
		if t := bytes.TrimLeft(l, blanks); len(t) > 0 && (t[0] == '#' || t[0] == ';') {
			continue
		}
		if !bom {
			l, bom = bytes.CutPrefix(l, []byte("\xef\xbb\xbf"))
		}
		if cont != nil {
			cont = append(cont, l...)
		}
		if (len(l)-len(bytes.TrimRight(l, `\`)))%2 == 1 { // the last backslash is not escaped: the line goes on
			if cont == nil {
				cont, first = append([]byte{}, l...), n
			}
			cont[len(cont)-1] = ' '
			continue
		}
		if cont != nil {
			emit(cont, first)
			cont = nil
		} else {
			emit(l, n)
		}
	}
	if cont != nil {
		emit(cont, first)
	}
	return out
}

// grubToolsIn returns each of GrubTools that s names as a whole word, not next to a letter, digit or underscore:
// /usr/sbin/update-grub and -grub-editenv name a tool, update-grubx and grub-mkconfig_lib do not.
func grubToolsIn(s string) []string {
	word := func(c byte) bool {
		return c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
	}
	var found []string
	for _, t := range GrubTools {
		for i := 0; ; {
			j := strings.Index(s[i:], t)
			if j < 0 {
				break
			}
			j += i
			if e := j + len(t); (j == 0 || !word(s[j-1])) && (e == len(s) || !word(s[e])) {
				found = append(found, t)
				break
			}
			i = j + 1
		}
	}
	return found
}

// GrubWriter is a line that runs one of GrubTools: an Exec line of a unit file or drop-in, or a SysV script's line.
type GrubWriter struct {
	Unit   string // the unit file's or drop-in's unit, or <script>.service
	File   string // on the generation
	Line   int
	Tool   string
	Shared bool // a drop-in for a name prefix or a whole type: it reaches units of other names, so no mask clears it
}

func (w GrubWriter) String() string {
	return fmt.Sprintf("%s runs %s (%s:%d)", w.Unit, w.Tool, w.File, w.Line)
}

// GrubWriters finds the units of the generation at root that run one of GrubTools, by what they run, not by name. It
// reads every .service and .socket file in UnitDirs and their drop-ins (<unit>.d/*.conf, also for a template, a name
// prefix and the type's service.d and socket.d), and every executable in InitDir. A unit file or drop-in counts if an
// Exec value names a tool as a whole word, a script if any line but a comment does. Only a mask clears a unit: a
// disabled unit still starts when another one pulls it in. A unit is masked if the first unit dir with an entry of its
// name has /dev/null or an empty file there, or an alias to a masked unit; a link that systemd skips is no entry. A
// template's drop-in also counts for each instance with an entry of its own, which the template's mask does not
// cover, and a drop-in for a name prefix or a whole type reaches other units too, so no mask clears it. Symlinks
// resolve inside root, as on the booted generation.
func GrubWriters(root string) ([]GrubWriter, error) {
	if fi, err := os.Stat(root); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}
	t := &unitTree{root: root}
	for _, d := range UnitDirs {
		r, err := t.dir(d)
		if err != nil {
			return nil, err
		}
		if r != "" && !slices.Contains(t.dirs, r) {
			t.dirs = append(t.dirs, r)
		}
	}
	dirEnts := make([][]fs.DirEntry, len(t.dirs))
	var insts []string // instance names with an entry of their own, which a template's mask does not cover
	for i, d := range t.dirs {
		ents, err := os.ReadDir(filepath.Join(root, d))
		if err != nil {
			return nil, err
		}
		dirEnts[i] = ents
		for _, e := range ents {
			n := e.Name()
			if in, ok := instance(n); ok && in != "" && unitType(n) != "" && !slices.Contains(insts, n) {
				insts = append(insts, n)
			}
		}
	}
	var ws []GrubWriter
	for i, d := range t.dirs {
		for _, e := range dirEnts[i] {
			n := e.Name()
			if unitType(n) != "" {
				k, f, err := t.entry(d, n)
				if err != nil {
					return nil, err
				}
				if k == entryFile {
					if ws, err = t.scan(ws, GrubWriter{Unit: n, File: f}, true); err != nil {
						return nil, err
					}
				}
				continue
			}
			stem, ok := strings.CutSuffix(n, ".d")
			if !ok || stem != "service" && stem != "socket" && unitType(stem) == "" {
				continue
			}
			dd, err := t.dir(path.Join(d, n))
			if err != nil {
				return nil, err
			}
			if dd == "" {
				continue
			}
			confs, err := os.ReadDir(filepath.Join(root, dd))
			if err != nil {
				return nil, err
			}
			// a template's drop-in reaches each instance, also one with a unit file of its own
			units := []string{stem}
			if p, ok := strings.CutSuffix(stem, "@."+unitType(stem)); ok {
				for _, inst := range insts {
					if strings.HasPrefix(inst, p+"@") && unitType(inst) == unitType(stem) {
						units = append(units, inst)
					}
				}
			}
			for _, c := range confs {
				if !strings.HasSuffix(c.Name(), ".conf") {
					continue
				}
				f, err := t.file(path.Join(dd, c.Name()), false)
				if err != nil {
					return nil, err
				}
				if f == "" {
					continue
				}
				for _, u := range units {
					if ws, err = t.scan(ws, GrubWriter{Unit: u, File: f, Shared: shared(stem)}, true); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	d, err := t.dir(InitDir)
	if err != nil {
		return nil, err
	}
	if d != "" {
		ents, err := os.ReadDir(filepath.Join(root, d))
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			f, err := t.file(path.Join(d, e.Name()), true)
			if err != nil {
				return nil, err
			}
			if f != "" {
				if ws, err = t.scan(ws, GrubWriter{Unit: strings.TrimSuffix(e.Name(), ".sh") + ".service", File: f}, false); err != nil {
					return nil, err
				}
			}
		}
	}
	var out []GrubWriter
	masked := map[string]bool{}
	for _, w := range ws {
		m, ok := masked[w.Unit]
		if !ok && !w.Shared {
			if m, err = t.masked(w.Unit, 0); err != nil {
				return nil, err
			}
			masked[w.Unit] = m
		}
		if w.Shared || !m {
			out = append(out, w)
		}
	}
	return out, nil
}

// unitType is a .service or .socket unit name's type, or "".
func unitType(n string) string {
	for _, t := range []string{"service", "socket"} {
		if p, ok := strings.CutSuffix(n, "."+t); ok && p != "" {
			return t
		}
	}
	return ""
}

// shared: the drop-in dir <n>.d also reaches units of other names, as a name prefix's (foo-.service.d,
// foo-@.service.d) or a whole type's (service.d, socket.d) does, so no mask clears its writers.
func shared(n string) bool {
	t := unitType(n)
	base, _, _ := strings.Cut(strings.TrimSuffix(n, "."+t), "@")
	return t == "" || strings.HasSuffix(base, "-")
}

// validUnit: systemd 259 takes n as a .service or .socket unit name (unit_name_is_valid): under 256 bytes, of
// [0-9A-Za-z:_.\-@] before the type, and not starting with @. It skips an entry or alias of any other name.
func validUnit(n string) bool {
	t := unitType(n)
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

// unitTree reads the files of a generation at root.
type unitTree struct {
	root string
	dirs []string // UnitDirs resolved inside root, those that exist, each once
}

const (
	entryNone  = iota // no entry, or one systemd ignores: a directory, a dangling or looping link, a bad alias
	entryMask         // a link to /dev/null, or an empty file
	entryAlias        // a link into a unit dir: the unit is the target's name
	entryFile         // a unit file, perhaps through a link outside the unit dirs (systemctl link)
)

// alias: systemd takes a link from the unit name n to the name a in a unit dir as an alias, as
// unit_validate_alias_symlink_or_warn does: another valid name of n's type, plain to plain, a template to a template,
// an instance to the same instance or to a template. It skips any other link there, and reads the next unit dir.
func alias(n, a string) bool {
	ni, nt := instance(n)
	ai, at := instance(a)
	return a != n && validUnit(a) && unitType(a) == unitType(n) && nt == at && (ai == ni || ai == "")
}

// instance is the unit name n's instance, "" for a template, and whether n has an @ at all.
func instance(n string) (string, bool) {
	_, i, ok := strings.Cut(n, "@")
	return strings.TrimSuffix(i, "."+unitType(n)), ok
}

// entry says what the name n is in the unit dir d: its kind, and the alias's name or the file to read.
func (t *unitTree) entry(d, n string) (int, string, error) {
	p := path.Join(d, n)
	fi, err := os.Lstat(filepath.Join(t.root, p))
	if gone(err) {
		return entryNone, "", nil
	} else if err != nil {
		return 0, "", err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		l, err := os.Readlink(filepath.Join(t.root, p))
		if err != nil {
			return 0, "", err
		}
		if !path.IsAbs(l) {
			l = d + "/" + l // not path.Join, which would drop a .. before resolve could follow what it needs
		}
		s, err := resolve(t.root, l, false)
		if gone(err) {
			return entryNone, "", nil
		} else if err != nil {
			return 0, "", err
		}
		if s == "/dev/null" {
			return entryMask, "", nil
		}
		for _, u := range t.dirs {
			if strings.HasPrefix(s, u+"/") {
				if a := path.Base(s); alias(n, a) {
					return entryAlias, a, nil
				}
				return entryNone, "", nil
			}
		}
		if p, err = resolve(t.root, l, true); gone(err) {
			return entryNone, "", nil
		} else if err != nil {
			return 0, "", err
		}
		if p == "/dev/null" {
			return entryMask, "", nil
		}
		if fi, err = os.Lstat(filepath.Join(t.root, p)); gone(err) {
			return entryNone, "", nil
		} else if err != nil {
			return 0, "", err
		}
	}
	switch {
	case !fi.Mode().IsRegular():
		return entryNone, "", nil
	case fi.Size() == 0:
		return entryMask, "", nil
	}
	return entryFile, p, nil
}

// masked reports whether the unit n is masked: the first unit dir with an entry of that name holds a mask, or an
// alias to a masked unit. An instance with no entry of its own is its template's.
func (t *unitTree) masked(n string, hops int) (bool, error) {
	if !validUnit(n) || hops > maxLinks {
		return false, nil
	}
	for _, d := range t.dirs {
		k, a, err := t.entry(d, n)
		switch {
		case err != nil:
			return false, err
		case k == entryNone:
			continue
		case k == entryAlias:
			return t.masked(a, hops+1)
		}
		return k == entryMask, nil
	}
	if p, inst, ok := strings.Cut(n, "@"); ok && !strings.HasPrefix(inst, ".") {
		return t.masked(p+"@"+inst[strings.LastIndexByte(inst, '.'):], hops+1)
	}
	return false, nil
}

// dir resolves the directory p inside root, or returns "" if there is none.
func (t *unitTree) dir(p string) (string, error) {
	r, err := resolve(t.root, p, true)
	if gone(err) {
		return "", nil
	} else if err != nil {
		return "", err
	}
	if fi, err := os.Lstat(filepath.Join(t.root, r)); gone(err) {
		return "", nil
	} else if err != nil {
		return "", err
	} else if !fi.IsDir() {
		return "", nil
	}
	return r, nil
}

// file resolves p inside root to a regular file to read, executable if exe, or returns "" if there is none, as for
// a link to /dev/null.
func (t *unitTree) file(p string, exe bool) (string, error) {
	r, err := resolve(t.root, p, true)
	if gone(err) || r == "/dev/null" {
		return "", nil
	} else if err != nil {
		return "", err
	}
	fi, err := os.Lstat(filepath.Join(t.root, r))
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

// scan adds the writers in w's file to ws, each w with its line and tool: the file's Exec values if unit, else each
// line of the script that is not a comment (a #! first line names what runs it, so it counts).
func (t *unitTree) scan(ws []GrubWriter, w GrubWriter, unit bool) ([]GrubWriter, error) {
	b, err := readCapped(filepath.Join(t.root, w.File))
	if err != nil {
		return nil, err
	}
	if unit {
		for _, e := range UnitExecs(b) {
			for _, tool := range grubToolsIn(e.Value) {
				w.Line, w.Tool = e.Line, tool
				ws = append(ws, w)
			}
		}
		return ws, nil
	}
	for i, l := range strings.Split(string(b), "\n") {
		if s := strings.TrimLeft(l, " \t"); strings.HasPrefix(s, "#") && !(i == 0 && strings.HasPrefix(l, "#!")) {
			continue
		}
		for _, tool := range grubToolsIn(l) {
			w.Line, w.Tool = i+1, tool
			ws = append(ws, w)
		}
	}
	return ws, nil
}

// readCapped reads the file p, at most maxUnitFile bytes of it: a bigger one fails the check, so nothing goes unread.
func readCapped(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxUnitFile+1))
	if err == nil && len(b) > maxUnitFile {
		err = fmt.Errorf("%s is over %d MiB, too big to check", p, maxUnitFile>>20)
	}
	return b, err
}

// gone: a name that is missing, a directory that is a file, or too many links. systemd skips such an entry.
func gone(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) || errors.Is(err, syscall.ELOOP)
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

// grubWritersError names each writer and ends with the fix. The build clones the running generation, so a mask made
// there also covers a unit file that the plan's closure brings, and the approved plan still applies: a mask changes no
// package. A drop-in for many units cannot be masked away; it goes, or the package that ships it stays out of the plan.
func grubWritersError(ws []GrubWriter) error {
	var units, files []string
	for _, w := range ws {
		if !w.Shared {
			if !slices.Contains(units, w.Unit) {
				units = append(units, w.Unit)
			}
		} else if !slices.Contains(files, w.File) {
			files = append(files, w.File)
		}
	}
	var b strings.Builder
	b.WriteString("GRUB writer check: ")
	for i, w := range ws {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(w.String())
	}
	b.WriteString(". At boot, each would rewrite grubenv or grub.cfg in place and break the one-time boot. Fix it on the running box, then apply again: ")
	if len(units) > 0 {
		b.WriteString("systemctl mask " + strings.Join(units, " "))
	}
	if len(files) > 0 {
		if len(units) > 0 {
			b.WriteString("; ")
		}
		b.WriteString("remove each drop-in that reaches more than one unit, or plan without the package that ships it: " + strings.Join(files, " "))
	}
	return errors.New(b.String())
}
