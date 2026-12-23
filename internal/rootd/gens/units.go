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

	"agentbox/internal/rootd/osfloor/units"
)

// A unit that runs a GRUB tool at boot rewrites grubenv or grub.cfg in place, where a power cut can leave it empty or
// split, outside the GRUB-safe replace of the one-time boot (§3.3 step 8). gen-1 masks Ubuntu's two such units by
// name; every build also finds them by what they run, so one under a new name fails the build until it is masked.

// GrubTools write grubenv, grub.cfg or the boot loader in place.
var GrubTools = []string{"grub-editenv", "grub-reboot", "grub-set-default", "update-grub", "update-grub2", "grub-mkconfig", "grub-install"}

// InitDir holds the SysV scripts that systemd-sysv-generator runs as <name>.service.
const InitDir = "/etc/init.d"

const maxUnitFile = 4 << 20 // a unit file is a few KiB, and systemd refuses a line over 1 MiB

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
// reads every .service and .socket file in units.SystemDirs and their drop-ins (<unit>.d/*.conf, also for a template, a
// name prefix and the type's service.d and socket.d), and every executable in InitDir. A unit file or drop-in counts if
// an Exec value names a tool as a whole word, a script if any line but a comment does. Only a mask clears a unit: a
// disabled unit still starts when another one pulls it in. A unit is masked if the first unit dir with an entry of its
// name has /dev/null or an empty file there, or an alias to a masked unit; a link that systemd skips is no entry. A
// template's drop-in also counts for each instance with an entry of its own, which the template's mask does not
// cover, and a drop-in for a name prefix or a whole type reaches other units too, so no mask clears it. Symlinks
// resolve inside root, as on the booted generation.
func GrubWriters(root string) ([]GrubWriter, error) {
	t, err := units.Open(root, units.SystemDirs)
	if err != nil {
		return nil, err
	}
	dirEnts := make([][]fs.DirEntry, len(t.Dirs))
	var insts []string // instance names with an entry of their own, which a template's mask does not cover
	for i, d := range t.Dirs {
		ents, err := os.ReadDir(filepath.Join(root, d))
		if err != nil {
			return nil, err
		}
		dirEnts[i] = ents
		for _, e := range ents {
			n := e.Name()
			if in, ok := units.Instance(n); ok && in != "" && unitType(n) != "" && !slices.Contains(insts, n) {
				insts = append(insts, n)
			}
		}
	}
	var ws []GrubWriter
	for i, d := range t.Dirs {
		for _, e := range dirEnts[i] {
			n := e.Name()
			if unitType(n) != "" {
				k, f, err := t.Entry(d, n)
				if err != nil {
					return nil, err
				}
				if k == units.File {
					if ws, err = scan(root, ws, GrubWriter{Unit: n, File: f}, true); err != nil {
						return nil, err
					}
				}
				continue
			}
			stem, ok := strings.CutSuffix(n, ".d")
			if !ok || stem != "service" && stem != "socket" && unitType(stem) == "" {
				continue
			}
			dd, err := t.Dir(path.Join(d, n))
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
			names := []string{stem}
			if p, ok := strings.CutSuffix(stem, "@."+unitType(stem)); ok {
				for _, inst := range insts {
					if strings.HasPrefix(inst, p+"@") && unitType(inst) == unitType(stem) {
						names = append(names, inst)
					}
				}
			}
			for _, c := range confs {
				if !strings.HasSuffix(c.Name(), ".conf") {
					continue
				}
				f, err := t.File(path.Join(dd, c.Name()), false)
				if err != nil {
					return nil, err
				}
				if f == "" {
					continue
				}
				for _, u := range names {
					if ws, err = scan(root, ws, GrubWriter{Unit: u, File: f, Shared: shared(stem)}, true); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	d, err := t.Dir(InitDir)
	if err != nil {
		return nil, err
	}
	if d != "" {
		ents, err := os.ReadDir(filepath.Join(root, d))
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			f, err := t.File(path.Join(d, e.Name()), true)
			if err != nil {
				return nil, err
			}
			if f != "" {
				if ws, err = scan(root, ws, GrubWriter{Unit: strings.TrimSuffix(e.Name(), ".sh") + ".service", File: f}, false); err != nil {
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
			_, k, err := t.Find(w.Unit)
			if err != nil {
				return nil, err
			}
			m = k == units.Mask
			masked[w.Unit] = m
		}
		if w.Shared || !m {
			out = append(out, w)
		}
	}
	return out, nil
}

// unitType is the type of a unit name whose files have Exec lines, a .service or a .socket, or "".
func unitType(n string) string {
	if t := units.Type(n); t == "service" || t == "socket" {
		return t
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

// scan adds the writers in w's file to ws, each w with its line and tool: the file's Exec values if unit, else each
// line of the script that is not a comment (a #! first line names what runs it, so it counts).
func scan(root string, ws []GrubWriter, w GrubWriter, unit bool) ([]GrubWriter, error) {
	b, err := readCapped(filepath.Join(root, w.File))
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
