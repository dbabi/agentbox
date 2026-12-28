package depcheck

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"path"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// The fuzz tests of the readers, one for each kind of input (#952). A task can write all of these files.

// kind is one kind of file that a fuzz test reads. The first argument of its body picks one.
type kind struct {
	name, eco string
	read      func([]byte) ([]Pin, error)
}

// seed is a good file of a kind, and its pins as show writes them.
type seed struct{ name, text, pins string }

// add gives the seeds to a fuzz test. Each must give exactly its pins, so a reader that refuses everything fails here.
func add(f *testing.F, kinds []kind, seeds []seed) {
	for _, s := range seeds {
		i := slices.IndexFunc(kinds, func(k kind) bool { return k.name == s.name })
		text, want := []byte(expand.Replace(s.text)), expand.Replace(s.pins)
		ps, err := kinds[i].read(text)
		if got := show(kinds[i].eco, ps, err); got != want {
			f.Fatalf("the seed for %s gives\n%s\nwant\n%s", s.name, got, want)
		}
		f.Add(uint8(i), text)
	}
}

// held checks what every reader owes for every file: pins or one of the named reasons and never both, and texts that are
// short, clean and stay in their folder. It says whether there are pins to look at.
func held(t *testing.T, eco string, ps []Pin, err error) bool {
	t.Helper()
	if err != nil {
		var e *Error
		if !errors.As(err, &e) || !slices.Contains([]string{"too_large", "syntax", "version", "too_many"}, e.Reason) || e.Line < 0 || ps != nil {
			t.Fatalf("%d pins and %#v", len(ps), err)
		}
		return false
	}
	for _, p := range ps {
		if p.Eco != eco || p.Name == "" || strings.Contains(p.Name, "=>") {
			t.Fatalf("%+v", p)
		}
		for _, s := range []string{p.Name, p.Version, p.File} {
			if len(s) > 1024 || !utf8.ValidString(s) || strings.ContainsFunc(s, unicode.IsControl) || strings.ContainsAny(s, "\u2028\u2029") {
				t.Fatalf("%+v", p)
			}
		}
		if f := strings.TrimSuffix(p.File, "/"); p.File != "" && (f == "" || path.Clean("/"+f) != "/"+f) {
			t.Fatalf("%+v leaves its folder", p)
		}
	}
	owners(t, ps)
	return true
}

// owners compares Owners with a scan of all pins, for paths in, at and beside the folders and files of the pins.
func owners(t *testing.T, ps []Pin) {
	t.Helper()
	owner := Owners(ps)
	for _, p := range ps[:min(len(ps), 50)] {
		at := strings.TrimSuffix(p.File, "/")
		for _, f := range []string{at, at + "/x.go", at + "x/y", at + "/a/b/c", at + "/node_modules/x/y", path.Dir(at), path.Dir(at) + "/x"} {
			got, ok := owner(f)
			if want, found := longest(ps, f); ok != found || got != want {
				t.Fatalf("%q belongs to %+v, %v, and a scan finds %+v, %v", f, got, ok, want, found)
			}
		}
	}
}

// longest is the pin with the longest File that covers f, found with a scan of all pins, or only that File if another
// pin has it too.
func longest(ps []Pin, f string) (Pin, bool) {
	var best Pin
	two := false
	for _, p := range ps {
		if p.File == "" || f != p.File && !(strings.HasSuffix(p.File, "/") && strings.HasPrefix(f+"/", p.File)) || path.Clean("/"+f) != "/"+f {
			continue
		}
		switch {
		case len(p.File) > len(best.File) && best.File != f:
			best, two = p, false
		case p.File == best.File && p != best:
			two = true
		}
	}
	if two || best.File == "" {
		return Pin{File: best.File}, false
	}
	return best, true
}

// turns checks that Compare gives the opposite answer when two pins swap, and none or 0 for a pin and itself.
func turns(t *testing.T, ps []Pin) {
	t.Helper()
	for i, p := range ps[:min(len(ps), 50)] {
		q := ps[(i+1)%len(ps)]
		ab, ok := Compare(p.Eco, p.Version, q.Version)
		ba, ok2 := Compare(p.Eco, q.Version, p.Version)
		if ok != ok2 || ab != -ba || !ok && ab != 0 {
			t.Fatalf("%q and %q: %d, %v and swapped %d, %v", p.Version, q.Version, ab, ok, ba, ok2)
		}
		if same, _ := Compare(p.Eco, p.Version, p.Version); same != 0 {
			t.Fatalf("%q and itself: %d", p.Version, same)
		}
	}
}

// modfiles checks the pins of a go.mod or a go.work against what modfile reads in the whole file. The reader gives it a
// copy without the comments.
func modfiles(t *testing.T, name string, b []byte, ps []Pin) {
	t.Helper()
	var requires []*modfile.Require
	var replaces []*modfile.Replace
	if name == "go.mod" {
		f, err := modfile.Parse(name, b, nil)
		if err != nil {
			t.Fatalf("pins of a file that modfile refuses: %v", err)
		}
		requires, replaces = f.Require, f.Replace
	} else {
		f, err := modfile.ParseWork(name, b, nil)
		if err != nil {
			t.Fatalf("pins of a file that modfile refuses: %v", err)
		}
		replaces = f.Replace
	}
	var want []Pin
	for _, r := range requires {
		want = append(want, Pin{Eco: "go", Name: r.Mod.Path, Version: r.Mod.Version})
	}
	for _, r := range replaces {
		target := r.New.Path
		if r.New.Version != "" {
			target += " " + r.New.Version
		}
		want = append(want, Pin{Eco: "go", Name: r.Old.Path, Version: from(r.Old.Version, target)})
	}
	if !slices.Equal(ps, want) {
		t.Fatalf("the pins are %+v, and modfile reads %+v", ps, want)
	}
}

// goVersionOf checks GoVersion against modfile, for each go.mod that go takes from a module. A word in quotes can hold a //.
func goVersionOf(t *testing.T, b []byte) {
	t.Helper()
	f, err := modfile.ParseLax("go.mod", b, nil)
	if err != nil || bytes.ContainsAny(b, "\"`") {
		return
	}
	version := DefaultGo
	if f.Go != nil {
		version = f.Go.Version
	}
	if got := GoVersion(b); got != version {
		t.Fatalf("Go version %q, and modfile reads %q", got, version)
	}
}

// FuzzLockfile reads a go.mod, a go.work, a package.json or an npm lockfile twice and wants one answer. That of the first
// two is modfile's, and so is the Go version of a go.mod. NPMRest reads every npm lockfile that has pins, but for one with a long path below a link (#35).
func FuzzLockfile(f *testing.F) {
	kinds := []kind{{"go.mod", "go", GoMod}, {"go.work", "go", GoWork}, {"package.json", "npm", PackageJSON}, {"package-lock.json", "npm", NPMLock}}
	add(f, kinds, []seed{
		{"go.mod", "module m\n\ngo 1.26\n\nrequire (\n\ta.b/c v1.2.3 // indirect\n\td.e/f v0.0.0-20260102030405-0123456789ab\n)\n\nreplace a.b/c v1.2.3 => ../c\n\nreplace d.e/f => g.h/i v1.0.0\n",
			"a.b/c|v1.2.3\nd.e/f|v0.0.0-20260102030405-0123456789ab\na.b/c|v1.2.3 => ../c\nd.e/f|=> g.h/i v1.0.0\n"},
		{"go.work", "go 1.26\n\nuse (\n\t.\n\t./x\n)\n\nreplace a.b/c v1.0.0 => ../c\n", "a.b/c|v1.0.0 => ../c\n"},
		{"package.json", `{"name":"r","dependencies":{"a":"^1.0.0","@s/b":"npm:c@1"},"devDependencies":{"d":"*"}}`, "@s/b||||direct\na||||direct\nd||||direct\n"},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{"name":"r","dependencies":{"a":"^1.0.0","l":"file:lib"}},"node_modules/a":{"version":"1.0.0","resolved":"https://registry.npmjs.org/a/-/a-1.0.0.tgz","integrity":"{sha512} {sha1}",` +
			`"dependencies":{"@s/b":"npm:c@^1.9.0","d":"1.x"},"peerDependencies":{"p":"","q":"2 || 3"},"peerDependenciesMeta":{"q":{"optional":true}}},` +
			`"node_modules/a/node_modules/@s/b":{"name":"c","version":"1.10.0-rc.1","resolved":"https://npm.example/c/-/c-1.10.0-rc.1.tgz","integrity":"{sha256}"},` +
			`"node_modules/a/node_modules/d":{"version":"1.9.0","inBundle":true},"node_modules/l":{"resolved":"lib","link":true},"lib":{}}}`,
			"a|1.0.0|{sha512}|node_modules/a/\nc|1.10.0-rc.1 => https://npm.example|{sha256}|node_modules/a/node_modules/@s/b/\nd|1.9.0 => bundled||node_modules/a/node_modules/d/\n" +
				"l|=> file:lib||node_modules/l/\nl|=> file:lib\np|=> * for node_modules/a\n"},
		{"package-lock.json", `{"lockfileVersion":1,"dependencies":{"a":{"version":"npm:@s/b@1.0.0","integrity":"{sha512}","requires":{"c":"x/c","d":"npm:e@next"},"dependencies":{"c":{"version":"1.0.0","bundled":true}}},` +
			`"g":{"version":"git+ssh://git@github.com/x/g.git#0123","from":"g@github:x/g"},"l":{"version":"file:lib","dependencies":{"d":{"version":"1.10.0"}}},"t":{"version":"https://e.example/t.tgz","integrity":"{sha384}"}}}`,
			"@s/b|1.0.0|{sha512}|node_modules/a/\nc|1.0.0 => bundled||node_modules/a/node_modules/c/\ng|=> git+ssh://git@github.com/x/g.git#0123 g@github:x/g||node_modules/g/\n" +
				"l|=> file:lib||node_modules/l/\nd|1.10.0||lib/node_modules/d/\nt|=> https://e.example/t.tgz|{sha384}|node_modules/t/\nc|=> x/c for node_modules/a\nd|=> npm:e@next for node_modules/a\n"},
		{"package-lock.json", `{"lockfileVersion":2,"packages":{"":{},"lib":{},"node_modules/l":{"resolved":"lib","link":true}},"dependencies":{"l":{"version":"file:lib","dependencies":{"a":{"version":"1.0.0","resolved":"https://github.com/x/a","integrity":"{sha512}"}}}}}`,
			"l|=> file:lib||node_modules/l/\na|1.0.0 => https://github.com/x/a||lib/node_modules/a/\n"},
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"node_modules/a":{"version":"1.0.0","integrity":"{sha512}","hasShrinkwrap":true},"node_modules/a/node_modules/b":{"version":"1.0.0","integrity":"{sha512}"}}}`,
			"a|1.0.0|{sha512}|node_modules/a/\nb|1.0.0||node_modules/a/node_modules/b/\n"},
	})
	f.Fuzz(func(t *testing.T, i uint8, b []byte) {
		k := kinds[int(i)%len(kinds)]
		ps, err := k.read(b)
		again, err2 := k.read(bytes.Clone(b))
		if !slices.Equal(ps, again) || !reflect.DeepEqual(err, err2) {
			t.Fatalf("two answers for one %s: %v %v and %v %v", k.name, ps, err, again, err2)
		}
		if k.name == "go.mod" && len(b) < 1<<16 {
			goVersionOf(t, b)
		}
		if held(t, k.eco, ps, err) {
			turns(t, ps)
			if k.eco == "go" && len(b) < 1<<16 { // modfile can take gigabytes for a large file with comments
				modfiles(t, k.name, b, ps)
			}
			if k.name == "package-lock.json" {
				rest, err := NPMRest(b)
				again, err2 := NPMRest(b)
				if !reflect.DeepEqual(rest, again) || !reflect.DeepEqual(err, err2) || err != nil && !bytes.Contains(b, []byte("file:")) {
					t.Fatalf("beside the pins: %v %v and %v %v", rest, err, again, err2)
				}
			}
		}
	})
}

// FuzzGoSum reads a go.sum, a modules.txt or a Go file's imports. No line of a file that is read may be lost, and no
// path and no version leaves its grammar. The imports are those that go/parser finds, and the module of each package is
// the one that cmd/go takes (#35). The seeds hold a module inside another one's path, a replaced module and a module in
// two versions, so there are paths to contest.
func FuzzGoSum(f *testing.F) {
	kinds := []kind{{"go.sum", "go", GoSum}, {"modules.txt", "go", ModulesTxt}, {"x.go", "go", GoImports}}
	add(f, kinds, []seed{
		{"go.sum", "a.b/c v1.0.0 {h1}\na.b/c v1.0.0/go.mod {h2}\n\na.b/c v1.1.0 {h2}\n", "a.b/c|v1.0.0|{h1}\na.b/c|v1.0.0/go.mod|{h2}\na.b/c|v1.1.0|{h2}\n"},
		{"modules.txt", "## workspace\n# a.b/c v1.0.0 => ../c\n## explicit; go 1.26\na.b/c\na.b/c/x\n# a.b/c/d v1.1.0\na.b/c/d/y\n# e.f/g v1.0.0\n",
			"a.b/c|v1.0.0 => ../c||vendor/a.b/c/\na.b/c/d|v1.1.0||vendor/a.b/c/d/\ne.f/g|v1.0.0\n"},
		{"modules.txt", "# a.b/c v1.0.0\na.b/c\n# a.b/c v1.1.0\na.b/c\n# a.b v1.0.0\na.b\n", "a.b/c|v1.0.0||vendor/a.b/c/\na.b/c|v1.1.0||vendor/a.b/c/\na.b|v1.0.0||vendor/a.b/\n"},
		{"modules.txt", "# a.b/c v1.0.0\n## go 1.26\na.b/c\na.b/c/d\n# a.b/c/d v1.0.0\n## go 1.20;x\na.b/c/d\n# a.b/c v1.0.0\n## x; go 1.21 \n",
			"a.b/c|v1.0.0||vendor/a.b/c/\na.b/c/d|v1.0.0||vendor/a.b/c/d/\na.b/c|v1.0.0\n"},
		{"modules.txt", "# a.b/c/d v1.0.0\na.b/c/d/x\n# a.b/c v1.0.0\na.b/c/d\na.b/c/d/y\n",
			"a.b/c/d|v1.0.0||vendor/a.b/c/d/\na.b/c|v1.0.0||vendor/a.b/c/\na.b/c|v1.0.0||vendor/a.b/c/d/\na.b/c/d|v1.0.0||vendor/a.b/c/d/x/\na.b/c|v1.0.0||vendor/a.b/c/d/y/\n"},
		{"modules.txt", "# a.b/c v1.0.0\na.b/c/d/x\n# a.b/c/d v1.1.0\na.b/c/d\na.b/c/d/x/z\n",
			"a.b/c|v1.0.0||vendor/a.b/c/\na.b/c/d|v1.1.0||vendor/a.b/c/d/\na.b/c|v1.0.0||vendor/a.b/c/d/x/\na.b/c/d|v1.1.0||vendor/a.b/c/d/x/z/\n"},
		{"modules.txt", "# a.b/c v1.0.0\na.b/c\n# a.b v1.0.0\na.b/x\na.b/c/d/y\n# a.b v1.1.0\na.b/c/d\na.b/c/d/y/z\n",
			"a.b/c|v1.0.0||vendor/a.b/c/\na.b|v1.0.0||vendor/a.b/\na.b|v1.1.0||vendor/a.b/\na.b|v1.1.0||vendor/a.b/c/d/\na.b|v1.0.0||vendor/a.b/c/d/y/\na.b|v1.1.0||vendor/a.b/c/d/y/z/\n"},
		{"x.go", "package p\n\nimport (\n\t\"fmt\"\n\tx \"a.b/c/d\"\n)\nimport \"C\"\nvar _ = 1\n", "fmt||||direct\na.b/c/d||||direct\n"},
		{"x.go", "package p; import (`a`; . \"\\x62\"); import _ \"a\" // x\nfunc f() {}\n", "a||||direct\nb||||direct\na||||direct\n"},
	})
	f.Fuzz(func(t *testing.T, i uint8, b []byte) {
		k := kinds[int(i)%len(kinds)]
		ps, err := k.read(b)
		if k.name == "x.go" {
			imports(t, b, ps, err)
		}
		if !held(t, k.eco, ps, err) {
			return
		}
		for _, p := range ps {
			version, source, _ := strings.Cut(p.Version, " => ")
			if strings.HasPrefix(p.Version, "=> ") {
				version, source = "", p.Version[3:]
			}
			ok := module.CheckImportPath(p.Name) == nil && (version == "" || module.CanonicalVersion(strings.TrimSuffix(version, "/go.mod")) == strings.TrimSuffix(version, "/go.mod"))
			switch k.name {
			case "go.sum":
				ok = ok && version != "" && source == "" && module.Check(p.Name, strings.TrimSuffix(version, "/go.mod")) == nil && strings.HasPrefix(p.Hash, "h1:")
			case "modules.txt":
				ok = ok && !strings.HasSuffix(version, "/go.mod") && version+source != "" && (p.File == "" || strings.HasPrefix(p.File, "vendor/"+p.Name+"/"))
			case "x.go":
				ok = ok && p.Version == "" && p.Direct
			}
			if !ok {
				t.Fatalf("%s: %+v", k.name, p)
			}
		}
		if lost := lostLine(k.name, b, ps); lost != "" {
			t.Fatalf("%s: the line %q is lost", k.name, lost)
		}
		if k.name == "modules.txt" {
			vendorList(t, b, ps)
		}
	})
}

// vendorList checks GoPackages, and the owner of each package's files by the pins ps, against what cmd/go reads in a modules.txt: this is
// its readVendorList (go 1.26.12) without what isn't about a package. A package has no owner if its module has packages in two versions, or if
// it has the path of another module.
func vendorList(t *testing.T, b []byte, ps []Pin) {
	t.Helper()
	var mod module.Version
	of, versions := map[string]module.Version{}, map[module.Version]string{}
	for line := range strings.SplitSeq(string(b), "\n") {
		f := strings.Fields(line)
		if strings.HasPrefix(line, "# ") {
			switch {
			case len(f) < 3:
			case semver.IsValid(f[2]):
				mod = module.Version{Path: f[1], Version: f[2]}
			case f[2] == "=>":
				mod = module.Version{Path: f[1]}
			default:
				mod = module.Version{}
			}
			continue
		}
		if mod.Path == "" {
			continue
		}
		if annotations, ok := strings.CutPrefix(line, "## "); ok {
			for entry := range strings.SplitSeq(annotations, ";") {
				if v, ok := strings.CutPrefix(strings.TrimSpace(entry), "go "); ok {
					versions[mod] = v
				}
			}
			continue
		}
		if len(f) == 1 && module.CheckImportPath(f[0]) == nil {
			of[f[0]] = mod
		}
	}
	got, owner := GoPackages(b), Owners(ps)
	lists := map[string][]Pin{} // of each module, its pins with a package
	for _, p := range ps {
		if p.File == "vendor/"+p.Name+"/" && !slices.Contains(lists[p.Name], p) {
			lists[p.Name] = append(lists[p.Name], p)
		}
	}
	if len(got) != len(of) {
		t.Fatalf("%d packages, and go reads %d", len(got), len(of))
	}
	for p, m := range of {
		g := got[p]
		if g == nil {
			t.Fatalf("%s is of no module, and go reads %v", p, m)
		}
		if v, _ := Split(g.Version); g.Name != m.Path || v != m.Version || g.Go != cmp.Or(versions[m], "1.16") {
			t.Fatalf("%s is of %+v, and go reads %v for go %q", p, *g, m, versions[m])
		}
		none := len(lists[m.Path]) > 1 || p != m.Path && len(lists[p]) > 0
		if o, ok := owner("vendor/" + p + "/x.go"); ok && (o.Name != g.Name || o.Version != g.Version) || !ok && !none {
			t.Fatalf("a file of %s is of %+v, and go reads %v", p, o, m)
		}
	}
}

// imports checks an answer of GoImports against go/parser. That takes every file with pins and finds the same imports in
// it. And if it takes the whole of a file without pins, then a path in it is none that go takes, or there are too many.
func imports(t *testing.T, b []byte, ps []Pin, err error) {
	t.Helper()
	mode := parser.ImportsOnly
	if err != nil {
		mode = 0
	}
	file, err2 := parser.ParseFile(token.NewFileSet(), "", b, mode)
	if err2 != nil {
		if err == nil {
			t.Fatalf("pins of a file that go/parser refuses: %v", err2)
		}
		return
	}
	var want []Pin
	good := true
	for _, i := range file.Imports {
		p, _ := strconv.Unquote(i.Path.Value)
		if first, _, _ := strings.Cut(p, "/"); p != "C" && first != "." && first != ".." {
			want = append(want, Pin{Eco: "go", Name: p, Direct: true})
			good = good && len(p) <= 1024 && module.CheckImportPath(p) == nil
		}
	}
	if err == nil && !slices.Equal(ps, want) || err != nil && good && len(want) <= MaxPins {
		t.Fatalf("the pins are %+v, %v, and go/parser reads %+v", ps, err, want)
	}
}

// lostLine is a line of a go.sum or a modules.txt that no pin stands for, or "".
func lostLine(name string, b []byte, ps []Pin) string {
	sums := map[Pin]bool{}
	for _, p := range ps {
		sums[p] = true
	}
	module := -1 // of modules.txt
	for line := range strings.Lines(string(b)) {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 0:
		case name == "go.sum":
			if fields[2] != noGoMod && !sums[Pin{Eco: "go", Name: fields[0], Version: fields[1], Hash: fields[2]}] {
				return line
			}
		case name == "modules.txt" && fields[0] == "#":
			module++
			if module >= len(ps) || ps[module].Name != fields[1] {
				return line
			}
		case name == "modules.txt" && fields[0] != "##":
			if module < 0 || ps[module].File == "" || !strings.HasPrefix("vendor/"+fields[0]+"/", ps[module].File) {
				return line
			}
		}
	}
	return ""
}

// FuzzRecord reads a RECORD or a pyvenv.cfg. Each row of a RECORD that is read has a pin, or its path leaves the
// environment. So a row that the reader can't read makes the whole file an error, and its file isn't lost.
func FuzzRecord(f *testing.F) {
	kinds := []kind{{"RECORD", "python", recordOf("a_b-1.0.dist-info")}, {"pyvenv.cfg", "python", PyVenv}}
	add(f, kinds, []seed{
		{"RECORD", "a/__init__.py,sha256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU,0\r\n\"a/b,\"\"c.py\",,\n../../../bin/a,,\n../../../../etc/x,,\n/etc/y,,\n",
			"a-b|1.0||lib/python3.14/site-packages/a/__init__.py\na-b|1.0||lib/python3.14/site-packages/a/b,\"c.py\na-b|1.0||bin/a\n"},
		{"pyvenv.cfg", "home = /usr/bin\ninclude-system-site-packages = false\nversion = 3.14.4\n", "python|3.14.4 => /usr/bin\n"},
	})
	f.Fuzz(func(t *testing.T, i uint8, b []byte) {
		k := kinds[int(i)%len(kinds)]
		ps, err := k.read(b)
		if !held(t, k.eco, ps, err) {
			return
		}
		if k.name == "pyvenv.cfg" {
			if len(ps) != 1 || ps[0].Name != "python" || ps[0].File != "" || !strings.Contains(ps[0].Version, "=> ") {
				t.Fatalf("%+v", ps)
			}
			return
		}
		var want []string
		for _, row := range rows(t, b) {
			p := row[0]
			if !strings.HasPrefix(p, "/") {
				p = path.Join("lib/python3.14/site-packages", p)
			}
			if p != "." && p != ".." && !strings.HasPrefix(p, "../") && !strings.HasPrefix(p, "/") {
				want = append(want, fmt.Sprintf("a-b 1.0 %s", p))
			}
		}
		var got []string
		for _, p := range ps {
			got = append(got, fmt.Sprintf("%s %s %s", p.Name, p.Version, p.File))
		}
		if !slices.Equal(got, want) {
			t.Fatalf("the pins are %q and the rows inside %q", got, want)
		}
	})
}

// rows splits a RECORD that the reader has read: at each comma if there is no quote in it, and else with encoding/csv.
func rows(t *testing.T, b []byte) (out [][]string) {
	t.Helper()
	if bytes.Contains(b, []byte(`"`)) {
		r := csv.NewReader(bytes.NewReader(b))
		r.FieldsPerRecord = 3
		out, err := r.ReadAll()
		if err != nil {
			t.Fatalf("pins of a file that encoding/csv refuses: %v", err)
		}
		return out
	}
	for line := range strings.Lines(string(b)) {
		row := strings.Split(strings.TrimRight(line, "\r\n"), ",")
		if len(row) != 3 || row[0] == "" {
			t.Fatalf("pins of a file with the row %q", line)
		}
		out = append(out, row)
	}
	return out
}
