package depcheck

import (
	"encoding/base64"
	"errors"
	"go/parser"
	"go/scanner"
	"go/token"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
)

// GoMod reads a go.mod. Each require is a pin. So is each replace, with its target as the source, because which version
// go takes depends on the whole module graph. "// indirect" changes nothing, and no other line gives a pin.
func GoMod(b []byte) ([]Pin, error) { return read("go", b, (*list).goMod) }

func (l *list) goMod(b []byte) error {
	if err := shortLines(b); err != nil {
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
			return &Error{syntax, r.Syntax.Start.Line} // in a workspace go then takes another version, and says nothing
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
	if err := shortLines(b); err != nil {
		return err
	}
	f, err := modfile.ParseWork("go.work", b, canonical)
	if err != nil {
		return modError(err)
	}
	return l.goReplaces(f.Replace)
}

// shortLines refuses a file on which modfile would take too much memory: it keeps every token and every error.
func shortLines(b []byte) error {
	for n, s := range lines(b) {
		if n > maxLines {
			return &Error{tooMany, n}
		}
		if len(s) > maxLine {
			return &Error{syntax, n}
		}
	}
	return nil
}

// canonical refuses a version that go takes for another one. It looks up a branch, or one such as v1.2, in the network,
// where modfile without a fixer takes v1.2 for v1.2.0 (x/mod v0.44.0). And it takes an old form of gopkg.in's, such as
// v2.4.0-gopkgin-v2.2.1, for v2.2.1.
func canonical(_, version string) (string, error) {
	if module.CanonicalVersion(version) != version || strings.Contains(version, "-gopkgin-") {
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
// module that lists a package owns vendor/<module path>/, and a replaced one goes by the path before "=>".
//
// shortcut: a package that lies in the path of another module goes to that module, the longer path. Upgrade if a real
// tree has one: go allows it, and Pin has one File.
func ModulesTxt(b []byte) ([]Pin, error) { return read("go", b, (*list).modulesTxt) }

func (l *list) modulesTxt(b []byte) error {
	for n, s := range lines(b) {
		if s == "" || strings.HasPrefix(s, "## ") {
			continue
		}
		if s, ok := strings.CutPrefix(s, "# "); ok {
			m, target, ok := vendored(s)
			if !ok {
				return &Error{syntax, n}
			}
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
	return nil
}

// vendored reads a module's line: "path version", "path version => target" or "path => target". A target is a module
// and its version, or a folder.
func vendored(s string) (m module.Version, target string, ok bool) {
	s, target, replaced := strings.Cut(s, " => ")
	m.Path, m.Version, _ = strings.Cut(s, " ")
	if !goVersion(m.Version) && (m.Version != "" || !replaced) {
		return m, "", false
	}
	path, version, _ := strings.Cut(target, " ")
	return m, target, !replaced || modfile.IsDirectoryPath(target) || goPath(path) && goVersion(version)
}

func goVersion(s string) bool { return s != "" && len(s) <= maxText && module.CanonicalVersion(s) == s }

// GoImports reads the paths that a Go file imports, without "C" and relative ones. It reads no further than the first
// word after the imports, so the first part of a file will do, if it holds that much: an import after its end isn't seen.
func GoImports(b []byte) ([]Pin, error) { return read("go", b, (*list).goImports) }

func (l *list) goImports(b []byte) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", b, parser.ImportsOnly|parser.SkipObjectResolution)
	if err != nil {
		var es scanner.ErrorList
		if errors.As(err, &es) && len(es) > 0 {
			return &Error{syntax, lineAt(b, es[0].Pos.Offset)} // not Pos.Line, which a //line comment sets
		}
		return &Error{Reason: syntax}
	}
	for _, i := range f.Imports {
		line := fset.PositionFor(i.Pos(), false).Line
		p, _ := strconv.Unquote(i.Path.Value) // the parser has read it, so it is a string
		if p == "C" || p == "." || p == ".." || strings.HasPrefix(p, "./") || strings.HasPrefix(p, "../") {
			continue
		}
		if !goPath(p) {
			return &Error{syntax, line}
		}
		if err := l.add(line, Pin{Name: p, Direct: true}); err != nil {
			return err
		}
	}
	return nil
}
