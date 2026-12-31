package depcheck

import (
	"regexp"
	"slices"
	"strings"
)

var (
	reCrate    = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	reChecksum = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// cratesIO is the source of a crate from crates.io, which cargo writes for its sparse index too.
const cratesIO = "registry+https://github.com/rust-lang/crates.io-index"

// CargoLock reads a Cargo.lock of the format 2, 3 or 4: one pin for each package. The source of a crate from crates.io is left out, and
// that of a folder is "path", because the file doesn't say which one. An older file isn't read: one line in its [metadata] makes cargo
// ignore every checksum.
func CargoLock(b []byte) ([]Pin, error) { return read("cargo", b, (*list).cargoLock) }

func (l *list) cargoLock(b []byte) error {
	packages, _, err := lockTables(b, func(version int64, there bool) bool { return !there || version == 3 || version == 4 }, "version", "package", "patch")
	if err != nil {
		return err
	}
	direct := map[string]bool{}
	for _, p := range packages {
		deps, ok := get[[]any](p, "dependencies")
		_, elsewhere := p.values["source"]
		for _, d := range deps {
			s, text := d.(string)
			if ok = ok && text; ok && !elsewhere {
				name, _, _ := strings.Cut(s, " ")
				direct[name] = true
			}
		}
		if !ok || !p.only("name", "version", "source", "checksum", "dependencies", "replace") {
			return &Error{syntax, lineAt(b, p.at)}
		}
	}
	for _, p := range packages {
		name, ok1 := p.text("name")
		version, ok2 := p.text("version")
		source, ok3 := p.text("source")
		hash, ok4 := p.text("checksum")
		replace, ok5 := p.text("replace")
		if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !reCrate.MatchString(name) || !full("v"+version) || hash != "" && !reChecksum.MatchString(hash) {
			return &Error{syntax, lineAt(b, p.at)}
		}
		switch {
		case replace != "":
			version = from(version, replace)
		case source == "":
			version = from("", "path") // else each release of the project itself would be a changed package
		case source != cratesIO:
			version = from(version, source)
		}
		if err := l.once(b, p, Pin{Name: name, Version: version, Hash: hash, Direct: direct[name]}); err != nil {
			return err
		}
	}
	return nil
}

// lockTables gives the [[package]] tables of a lockfile in TOML, and the table around them, which may have no other names than these. good
// says whether the file's format is one that is known. It comes before the names, because a newer format has new ones too.
func lockTables(b []byte, good func(version int64, there bool) bool, names ...string) (tables, *table, error) {
	root, err := readTOML(b)
	if err != nil {
		return nil, nil, err
	}
	version, ok := get[int64](root, "version")
	if _, there := root.values["version"]; ok && !good(version, there) {
		return nil, nil, &Error{Reason: badFormat}
	}
	packages, many := get[*tables](root, "package")
	if !ok || !many || !root.only(names...) {
		return nil, nil, &Error{Reason: syntax}
	}
	if packages == nil {
		return nil, root, nil
	}
	return *packages, root, nil
}

// once adds p, which the table t of the file b names, if the list hasn't got it.
func (l *list) once(b []byte, t *table, p Pin) error {
	if p.Eco = l.eco; l.seen[p] {
		return nil
	}
	if err := l.add(0, p); err != nil {
		err.(*Error).Line = lineAt(b, t.at)
		return err
	}
	if l.seen == nil {
		l.seen = map[Pin]bool{}
	}
	l.seen[p] = true
	return nil
}

// only is whether t has no other names than these. The tools read more names than they write: one that was skipped here could hide a
// package.
func (t *table) only(names ...string) bool {
	for name := range t.values {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

// get is the value of name in t. It is no error if there is none, but one of another type is.
func get[T any](t *table, name string) (v T, ok bool) {
	x, there := t.values[name]
	if !there {
		return v, true
	}
	v, ok = x.(T)
	return v, ok
}

// text is get for a text, which must not be empty: from takes an empty source for none.
func (t *table) text(name string) (string, bool) {
	s, ok := get[string](t, name)
	_, there := t.values[name]
	return s, ok && (s != "" || !there)
}
