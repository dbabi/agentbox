package depcheck

import (
	"cmp"
	"encoding/base64"
	"errors"
	"go/scanner"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// GoMod reads a go.mod. Each require is a pin. So is each replace, with its target as the source, because which version
// go takes depends on the whole module graph. "// indirect" changes nothing, and no other line gives a pin.
func GoMod(b []byte) ([]Pin, error) { return read("go", b, (*list).goMod) }

func (l *list) goMod(b []byte) error {
	b, err := code(b)
	if err != nil {
		return err
	}
	f, err := modfile.Parse("go.mod", b, canonical)
	if err != nil {
		return modError(err)
	}
	excluded := map[module.Version]bool{}
	for _, x := range f.Exclude {
		excluded[x.Mod] = true
	}
	for _, r := range f.Require {
		if excluded[r.Mod] {
			return &Error{syntax, r.Syntax.Start.Line} // in a workspace go then drops this line, and says nothing
		}
		if err := l.goModule(r.Syntax.Start.Line, r.Mod, ""); err != nil {
			return err
		}
	}
	return l.goReplaces(f.Replace)
}

// GoWork reads a go.work. Its pins are its replaces.
func GoWork(b []byte) ([]Pin, error) { return read("go", b, (*list).goWork) }

func (l *list) goWork(b []byte) error {
	b, err := code(b)
	if err != nil {
		return err
	}
	f, err := modfile.ParseWork("go.work", b, canonical)
	if err != nil {
		return modError(err)
	}
	return l.goReplaces(f.Replace)
}

// code is a go.mod or a go.work without its comments, or an error for a file that would take modfile too much memory. It
// keeps every token and every error, and for each retract in a block a copy of the block's comments.
func code(b []byte) ([]byte, error) {
	out := make([]byte, 0, len(b)+1)
	for n, s := range lines(b) {
		if n > maxLines {
			return nil, &Error{tooMany, n}
		}
		if len(s) > maxLine {
			return nil, &Error{syntax, n}
		}
		s, _, _ = strings.Cut(s, "//") // in quotes this starts no comment, but it leaves an open quote, which is an error
		out = append(append(out, s...), '\n')
	}
	return out, nil
}

// DefaultGo is the Go version that go gives a module that names none.
const DefaultGo = "1.16"

// GoVersion is the Go version of the module with this go.mod. If the file names one, "go mod vendor" writes that into a modules.txt for the
// module. A whole file can take modfile too much memory, so it gets only the first line outside of a block that starts with "go", if that
// can be a version: thousands of words take too much too. An error in that one means that go doesn't take the file.
func GoVersion(b []byte) string {
	const blanks = " \t\r"
	block := false
	for _, s := range lines(b) {
		s, _, _ = strings.Cut(s, "//") // in quotes this starts no comment, but a go version has none
		s = strings.Trim(s, blanks)
		rest, isGo := strings.CutPrefix(s, "go")
		version := strings.TrimLeft(rest, blanks)
		switch {
		case block:
			block = s != ")"
		case len(s) > 1 && s[len(s)-1] == '(':
			block = true
		case strings.HasSuffix(s, ")") && strings.HasSuffix(strings.TrimRight(s[:len(s)-1], blanks), "("): // an empty block
		case isGo && (rest == "" || len(version) < len(rest)): // the word "go"
			if len(version) > maxLine && strings.ContainsAny(version, blanks+"()[]{},\"`") {
				return DefaultGo // a version is one word, but one of any length: go takes 1.0 from 1.0x and whatever follows
			}
			f, err := modfile.ParseLax("go.mod", []byte("go "+version), nil)
			if err != nil {
				return DefaultGo
			}
			if f.Go != nil {
				return f.Go.Version
			}
		}
	}
	return DefaultGo
}

// canonical refuses a version that go takes for another one in a go.mod. It looks up a branch, or one such as v1.2, in
// the network, where modfile without a fixer takes v1.2 for v1.2.0 (x/mod v0.44.0). And it takes an old form of
// gopkg.in's, such as v2.4.0-gopkgin-v2.2.1, for v2.2.1. A go.work has the same rule here, though go has no fixer there.
func canonical(_, version string) (string, error) {
	if !goVersion(version) || strings.Contains(version, "-gopkgin-") {
		return "", errors.New("the version isn't canonical")
	}
	return version, nil
}

func modError(err error) error {
	var es modfile.ErrorList
	if errors.As(err, &es) && len(es) > 0 {
		return &Error{syntax, es[0].Pos.Line}
	}
	return &Error{Reason: syntax}
}

func (l *list) goReplaces(rs []*modfile.Replace) error {
	targets := map[module.Version]module.Version{}
	for _, r := range rs {
		line, target := r.Syntax.Start.Line, r.New.Path
		if other, ok := targets[r.Old]; ok && other != r.New {
			return &Error{syntax, line} // go fails on two targets for one module
		}
		targets[r.Old] = r.New
		if r.New.Version != "" {
			if !goPath(target) {
				return &Error{syntax, line}
			}
			target += " " + r.New.Version
		}
		if err := l.goModule(line, r.Old, target); err != nil {
			return err
		}
	}
	return nil
}

func (l *list) goModule(line int, m module.Version, source string) error {
	if !goPath(m.Path) {
		return &Error{syntax, line}
	}
	return l.add(line, Pin{Name: m.Path, Version: from(m.Version, source)})
}

// goPath says whether s can be the path of a module or a package. A replaced module's path may have no dot, so this
// isn't module.CheckPath.
func goPath(s string) bool { return len(s) <= maxText && module.CheckImportPath(s) == nil }

// noGoMod is the hash of an empty go.mod. go skips a line that has it, which an old version of go wrote by mistake.
const noGoMod = "h1:G7mAYYxgmS0lVkHyy2hEOLQCFB0DlQFTMLWggykrydY="

// GoSum reads a go.sum or a go.work.sum. The Version of a line for the module's go.mod alone ends in "/go.mod".
func GoSum(b []byte) ([]Pin, error) { return read("go", b, (*list).goSum) }

func (l *list) goSum(b []byte) error {
	hashes := map[module.Version]string{}
	for n, s := range lines(b) {
		f := strings.Fields(s)
		if len(f) == 0 {
			continue
		}
		if len(f) != 3 || len(f[0]) > maxText || len(f[1]) > maxText {
			return &Error{syntax, n}
		}
		m := module.Version{Path: f[0], Version: strings.TrimSuffix(f[1], "/go.mod")}
		digest, ok := strings.CutPrefix(f[2], "h1:")
		if !ok || !isDigest(digest, 32) || module.Check(m.Path, m.Version) != nil || module.CanonicalVersion(m.Version) != m.Version {
			return &Error{syntax, n}
		}
		if f[2] == noGoMod {
			continue
		}
		m.Version = f[1]
		if h, ok := hashes[m]; ok {
			if h != f[2] {
				return &Error{syntax, n}
			}
			continue
		}
		hashes[m] = f[2]
		if err := l.add(n, Pin{Name: m.Path, Version: m.Version, Hash: f[2]}); err != nil {
			return err
		}
	}
	return nil
}

// isDigest says whether s is n bytes in base64, in the one form that they have.
func isDigest(s string, n int) bool {
	if len(s) != base64.StdEncoding.EncodedLen(n) {
		return false
	}
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	return err == nil && len(b) == n
}

// ModulesTxt reads the vendor/modules.txt that "go mod vendor" writes: which module each package in vendor/ is from. A
// module that lists a package owns vendor/<module path>/, and a replaced one goes by the path before "=>". go also
// allows a package in the path of another module: it has a pin of its own, with its module and with vendor/<package>/.
func ModulesTxt(b []byte) ([]Pin, error) { return read("go", b, (*list).modulesTxt) }

func (l *list) modulesTxt(b []byte) error {
	targets := map[module.Version]string{}
	for n, s := range lines(b) {
		if s == "" || strings.HasPrefix(s, "## ") && len(s) <= maxText {
			continue
		}
		if s, ok := strings.CutPrefix(s, "# "); ok {
			m, target, ok := vendored(s)
			if other, twice := targets[m]; !ok || twice && other != target {
				return &Error{syntax, n} // of two targets for one module go takes the last
			}
			targets[m] = target
			if err := l.goModule(n, m, target); err != nil {
				return err
			}
			continue
		}
		if len(l.pins) == 0 || !goPath(s) {
			return &Error{syntax, n}
		}
		p := &l.pins[len(l.pins)-1]
		p.File = "vendor/" + p.Name + "/"
		if s != p.Name && !strings.HasPrefix(s, p.Name+"/") || len(p.File) > maxText {
			return &Error{syntax, n}
		}
	}
	return l.elsewhere(b)
}

// elsewhere adds a pin for each package in b whose files Owners would give to another module than its own, or to another version of that. l
// has one for each module's line.
func (l *list) elsewhere(b []byte) error {
	lists := map[string]bool{} // the modules with a package
	for _, p := range l.pins {
		if p.File != "" {
			lists[p.Name] = true
		}
	}
	packages := GoPackages(b) // two of one module and one version have the same pointer
	// owns says whether what lies in a folder is of m: the nearest package is, or else the nearest one of lists. Neither is one right at the
	// path of another module
	owns := func(m *GoModule, at string) bool {
		for ; ; at = at[:strings.LastIndexByte(at, '/')] {
			switch near := packages[at]; {
			case near != nil:
				return near == m && (near.Name == at || !lists[at])
			case lists[at]:
				return at == m.Name
			}
		}
	}
	var others []string
	for s, m := range packages {
		if s != m.Name && (lists[s] || !owns(m, s[:strings.LastIndexByte(s, '/')])) { // its own module is above it
			others = append(others, s)
		}
	}
	slices.Sort(others)
	for _, s := range others {
		if err := l.add(0, Pin{Name: packages[s].Name, Version: packages[s].Version, File: "vendor/" + s + "/"}); err != nil {
			return err
		}
	}
	return nil
}

// GoModule is a module in a modules.txt, with the Version of its Pin. Go is the Go version that go compiles its packages for.
type GoModule struct{ Name, Version, Go string }

// GoPackages reads from a modules.txt that ModulesTxt takes which module each package is of. As go does, it takes the last line of a package
// and the last Go version of a module, wherever they are.
func GoPackages(b []byte) map[string]*GoModule {
	packages, modules := map[string]*GoModule{}, map[module.Version]*GoModule{}
	m := &GoModule{} // of the lines before the first module
	for _, s := range lines(b) {
		if line, ok := strings.CutPrefix(s, "# "); ok {
			old, target, _ := vendored(line)
			if m = modules[old]; m == nil {
				m = &GoModule{Name: old.Path, Version: from(old.Version, target), Go: DefaultGo}
				modules[old] = m
			}
		} else if notes, ok := strings.CutPrefix(s, "## "); ok {
			for note := range strings.SplitSeq(notes, ";") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(note), "go "); ok {
					m.Go = v
				}
			}
		} else if s != "" {
			packages[s] = m
		}
	}
	return packages
}

// vendored reads a module's line: "path version", "path version => target" or "path => target". A target is a module
// and its version, or a folder. A folder with a space is refused, because go splits the line there and skips the target.
func vendored(s string) (m module.Version, target string, ok bool) {
	s, target, replaced := strings.Cut(s, " => ")
	m.Path, m.Version, _ = strings.Cut(s, " ")
	if !goVersion(m.Version) && (m.Version != "" || !replaced) {
		return m, "", false
	}
	path, version, _ := strings.Cut(target, " ")
	folder := modfile.IsDirectoryPath(target) && !strings.ContainsFunc(target, unicode.IsSpace)
	return m, target, !replaced || folder || goPath(path) && goVersion(version)
}

func goVersion(s string) bool { return s != "" && len(s) <= maxText && module.CanonicalVersion(s) == s }

// GoImports reads the paths that a Go file imports, without "C" and relative ones. It reads no further than the first
// word after the imports, so the first part of a file will do, if it holds that much: an import after its end isn't seen.
func GoImports(b []byte) ([]Pin, error) { return read("go", b, (*list).goImports) }

// goImports takes its words from go/scanner, as go/parser does, and ends at the first error. go/parser keeps an error for
// each bad byte: 485 MiB of them for a file of 4 MiB (go 1.26.12).
func (l *list) goImports(b []byte) error {
	var (
		words     scanner.Scanner
		word      token.Token // the last one that was read, its text and its place
		text      string
		at, wrong token.Pos // wrong is the place of the first error
	)
	file := token.NewFileSet().AddFile("", -1, len(b))
	words.Init(file, b, func(p token.Position, _ string) { wrong = cmp.Or(wrong, file.Pos(p.Offset)) }, 0)
	next := func() token.Token {
		if at, word, text = words.Scan(); wrong != token.NoPos {
			at, word = wrong, token.ILLEGAL
		}
		return word
	}
	line := func() int { return file.PositionFor(at, false).Line } // false: a //line comment doesn't count

	if next() != token.PACKAGE || next() != token.IDENT || next() != token.SEMICOLON {
		return &Error{syntax, line()}
	}
	for next() == token.IMPORT {
		several := next() == token.LPAREN
		if several {
			next()
		}
		for word != token.RPAREN {
			if word == token.IDENT || word == token.PERIOD {
				next()
			}
			p, err := strconv.Unquote(text)
			if word != token.STRING || err != nil {
				return &Error{syntax, line()}
			}
			if first, _, _ := strings.Cut(p, "/"); p != "C" && first != "." && first != ".." {
				if !goPath(p) {
					return &Error{syntax, line()}
				}
				if err := l.add(line(), Pin{Name: p, Direct: true}); err != nil {
					return err
				}
			}
			if next(); !several {
				break
			}
			if word == token.SEMICOLON {
				next()
			} else if word != token.RPAREN {
				return &Error{syntax, line()}
			}
		}
		if several {
			next()
		}
		if word != token.SEMICOLON {
			return &Error{syntax, line()}
		}
	}
	if word == token.ILLEGAL {
		return &Error{syntax, line()}
	}
	return nil
}
