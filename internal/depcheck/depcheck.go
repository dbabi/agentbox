// Package depcheck reads what a project pins and what is installed in it (ARCHITECTURE.md §7 "Dependency report", #952,
// #969, #1068): the lockfiles of Go, npm, yarn, pnpm, bun, cargo and uv, the requirements files of pip, vendor/modules.txt,
// the RECORD files and pyvenv.cfg of a Python environment, and the names that a Go file or a package.json names itself. The
// dependency report (#35) compares these pins before and after a task, and Owners says which package a changed file belongs to.
//
// A task can write every one of these files. So a reader is a pure function of the file's bytes, and for a RECORD of its
// path too: it opens nothing, its time and memory have limits, and it gives pins or one error, never both. Where the
// package manager and the text could disagree, it refuses the file and doesn't guess: a refused file is one more item to
// review, and a wrong guess hides a change.
package depcheck

import (
	"bytes"
	"io/fs"
	"iter"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"
)

// Pin is one package that a file names. A source in its Version can hold the password of a URL: mask it before you show
// or log it.
type Pin struct {
	Eco     string // cargo, go, npm or python
	Name    string
	Version string // "1.2.3", "1.2.3 => source", "=> source" with no version, or ""
	Hash    string // the hashes that the package manager checks, but no MD5, sorted, a space between them; "" for none
	File    string // what the package owns; a folder ends in "/"; "" for nothing
	Direct  bool   // the project names it itself: GoImports, PackageJSON, CargoLock, UVLock, Requirements
}

// Error is why a reader refuses a file. It never holds the file's bytes.
type Error struct {
	Reason string // too_large, syntax, version or too_many
	Line   int    // from 1; 0 when it isn't known
}

func (e *Error) Error() string {
	if e.Line == 0 {
		return e.Reason
	}
	return e.Reason + " at line " + strconv.Itoa(e.Line)
}

const (
	tooLarge  = "too_large" // over MaxFile
	tooMany   = "too_many"  // over MaxPins, maxTexts, maxLines, maxObjects or maxValues
	syntax    = "syntax"    // breaks a rule of its format or of its reader
	badFormat = "version"   // a format of a lockfile that its reader doesn't know
)

// MaxFile is the most bytes of a file that a reader takes, MaxPins the most pins that it gives.
const MaxFile, MaxPins = 16 << 20, 200_000

const (
	maxText    = 1024     // bytes of a Name, a Version or a File
	maxTexts   = 64 << 20 // bytes of all of them together. An entry of 6 bytes can have a path of 1,024
	maxLine    = 4096     // bytes of a line of a go.mod, a go.work or a RECORD, and of a requirement without its hashes
	maxLines   = 200_000  // of a go.mod, a go.work, a RECORD or a requirements file
	maxObjects = 400_000  // "{" in an npm lockfile, about twice as many as npm writes into 16 MiB
)

// read gives the pins that f adds to its list for a file that isn't too large, or the one error.
func read(eco string, b []byte, f func(*list, []byte) error) ([]Pin, error) {
	if len(b) > MaxFile {
		return nil, &Error{Reason: tooLarge}
	}
	l := &list{eco: eco}
	if err := f(l, b); err != nil {
		return nil, err
	}
	return l.pins, nil
}

// list is the pins of one file so far, and the bytes of their texts.
type list struct {
	eco   string
	pins  []Pin
	texts int
	seen  map[Pin]bool // of a file in which equal pins come once
}

// fits counts n more bytes of text, and says whether they are within maxTexts.
func (l *list) fits(n int) bool {
	l.texts += n
	return l.texts <= maxTexts
}

// add checks what every pin has to keep, whatever file it comes from.
func (l *list) add(line int, p Pin) error {
	for _, s := range []string{p.Name, p.Version, p.File} {
		if len(s) > maxText || !plain(s) {
			return &Error{syntax, line}
		}
	}
	if len(l.pins) == MaxPins || !l.fits(len(p.Name)+len(p.Version)+len(p.File)) {
		return &Error{tooMany, line}
	}
	p.Eco = l.eco
	l.pins = append(l.pins, p)
	return nil
}

// once is add for a pin that the file can name more than once.
func (l *list) once(line int, p Pin) error {
	if p.Eco = l.eco; l.seen[p] {
		return nil
	}
	if err := l.add(line, p); err != nil {
		return err
	}
	if l.seen == nil {
		l.seen = map[Pin]bool{}
	}
	l.seen[p] = true
	return nil
}

// plain says whether s is UTF-8 without control characters and without Unicode's own two line ends.
func plain(s string) bool {
	return utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl) && !strings.ContainsAny(s, "\u2028\u2029")
}

// inside says whether p is a relative path in its shortest form that stays below its root.
func inside(p string) bool { return fs.ValidPath(p) && p != "." }

// lines gives each line with its number, from 1, and without its end: "\n", "\r\n", or "\r" at the end of the file.
func lines(b []byte) iter.Seq2[int, string] {
	return func(yield func(int, string) bool) {
		n := 0
		for s := range strings.Lines(string(b)) {
			n++
			if !yield(n, strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r")) {
				return
			}
		}
	}
}

// lineAt is the number of the line that holds the byte at off.
func lineAt(b []byte, off int) int { return 1 + bytes.Count(b[:min(off, len(b))], []byte("\n")) }

// from is a Version with its source, and Split splits it again. No version holds a space, so the first " => " of a
// Version starts its source.
func from(version, source string) string {
	switch {
	case source == "":
		return version
	case version == "":
		return "=> " + source
	}
	return version + " => " + source
}

// Split is the version in the Version s of a pin, and its source, "" for none.
func Split(s string) (version, source string) {
	if source, ok := strings.CutPrefix(s, "=> "); ok {
		return "", source
	}
	version, source, _ = strings.Cut(s, " => ")
	return version, source
}

// Alias is the Version of an npm package that has another name in the project than its own one, own: s with own in its source. Own takes the two apart
// again. For a package with its own name it gives "" and s.
func Alias(s, own string) string {
	version, source := Split(s)
	return from(version, alias(own, source))
}

func alias(own, source string) string {
	if source != "" {
		own += " from " + source
	}
	return "npm:" + own
}

func Own(s string) (own, of string) {
	version, source := Split(s)
	own, isAlias := strings.CutPrefix(source, "npm:")
	if !isAlias {
		return "", s
	}
	own, source, _ = strings.Cut(own, " from ")
	return own, from(version, source)
}

// NeedsHash says whether a pin of a lockfile with no hash is odd, because its package comes from elsewhere. It isn't for a local folder,
// which is in the workspace, and for a package that comes in its parent's tarball.
func NeedsHash(p Pin) bool {
	version, source := Split(p.Version)
	switch p.Eco {
	case "cargo", "python": // only a folder has no version there
		return version != "" || source != "path" && !strings.HasPrefix(source, "file:")
	case "go":
		return !modfile.IsDirectoryPath(source)
	}
	request, _, _ := strings.Cut(source, " for ") // of the folder that asks (NPMLock)
	return source != "bundled" && !(isFolder(source) && isFolder(request))
}

// Reader is the reader for the lockfile at path, which its last part picks, or nil for a file that no reader takes.
func Reader(path string) func([]byte) ([]Pin, error) {
	switch name := path[strings.LastIndexByte(path, '/')+1:]; name {
	case "Cargo.lock":
		return CargoLock
	case "uv.lock":
		return UVLock
	case "go.mod":
		return GoMod
	case "go.work":
		return GoWork
	case "go.sum", "go.work.sum":
		return GoSum
	case "package-lock.json", "npm-shrinkwrap.json":
		return NPMLock
	case "yarn.lock":
		return YarnLock
	case "pnpm-lock.yaml":
		return PnpmLock
	case "bun.lock":
		return BunLock
	default:
		if IsRequirements(name) {
			return Requirements
		}
	}
	return nil
}

// Owners gives a function that finds the package that owns a path: the pin with the longest File that covers it, by
// whole parts. A folder's pin owns the folder's own path too, because a link can take its place. A File that two
// different pins have has no owner, and neither has what lies in it, unless a longer File covers that: then the pin that
// comes back has nothing but this File, and for a path that no pin covers it is empty. pins are those of one modules.txt,
// of one npm lockfile, or of every RECORD of one environment.
func Owners(pins []Pin) func(path string) (Pin, bool) {
	pins = slices.Clone(pins) // the caller may sort or change its own
	at := map[string]*Pin{}   // nil for a File of two different pins
	for i := range pins {
		p := &pins[i]
		if q, ok := at[p.File]; ok && (q == nil || *q != *p) {
			p = nil
		}
		at[pins[i].File] = p
	}
	return func(path string) (Pin, bool) {
		if !inside(path) {
			return Pin{}, false
		}
		file := path
		p, ok := at[file]
		dir := path + "/"
		for n := len(dir); !ok && n > 0; n = strings.LastIndexByte(dir[:n-1], '/') + 1 {
			file = dir[:n]
			p, ok = at[file]
		}
		switch {
		case !ok:
			return Pin{}, false
		case p == nil:
			return Pin{File: file}, false
		}
		return *p, true
	}
}

// Compare orders the Versions of two pins of one package: order is below 0 if a is the older one, above 0 if b is, and
// 0 if neither is, which two builds of one version also give. ok is false where there is no order: a version is missing
// or isn't one of its ecosystem, or the sources differ. Python's order is that of PEP 440.
func Compare(eco, a, b string) (order int, ok bool) {
	va, sa := Split(a)
	vb, sb := Split(b)
	switch {
	case sa != sb:
		return 0, false
	case eco == "python":
		x, ok1 := parsePy(va)
		y, ok2 := parsePy(vb)
		if !ok1 || !ok2 {
			return 0, va == vb && va != ""
		}
		return x.compare(y), true
	case eco == "npm" || eco == "cargo":
		va, vb = "v"+va, "v"+vb
	}
	if !full(va) || !full(vb) {
		return 0, false
	}
	return semver.Compare(va, vb), true
}

// Key is one text for all forms of a version: for Python "1.0", "1.0.0" and "v1" are one version. Any other text is its own.
func Key(eco, version string) string {
	if eco == "python" {
		if v, ok := parsePy(version); ok {
			return v.key()
		}
	}
	return version
}

// full says whether v is a whole semantic version. semver takes "v1.2" for v1.2.0 too, which npm and a go.mod don't.
func full(v string) bool {
	c := semver.Canonical(v)
	return c != "" && strings.HasPrefix(v, c)
}
