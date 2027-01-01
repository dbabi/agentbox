package depcheck

import (
	"bytes"
	"cmp"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"go/parser"
	"go/token"
	"path"
	"reflect"
	"regexp"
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

// oneMore is a package at the end of a lockfile, and its pin (#969). In a pnpm-lock.yaml it stands at the end of the packages.
var oneMore = map[string]struct {
	text string
	pin  Pin
}{
	"yarn.lock":        {"\nzz@1:\n  version \"1.0.0\"\n", Pin{Eco: "npm", Name: "zz", Version: "1.0.0"}},
	"pnpm-lock.yaml":   {"\n  zz@1.0.0:\n    resolution: {directory: x, type: directory}\n", Pin{Eco: "npm", Name: "zz", Version: "1.0.0 => file:x"}},
	"Cargo.lock":       {"\n[[package]]\nname = \"zz\"\nversion = \"1.0.0\"\nsource = \"x\"\n", Pin{Eco: "cargo", Name: "zz", Version: "1.0.0 => x"}},
	"uv.lock":          {"\n[[package]]\nname = \"zz\"\nversion = \"1.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n", Pin{Eco: "python", Name: "zz", Version: "1.0"}},
	"requirements.txt": {"\nzz==1.0\n", Pin{Eco: "python", Name: "zz", Version: "1.0", Direct: true}},
}

// swallows checks that nothing in a file that is read hides the package after it: with one more at its end it has one more pin (#969).
func swallows(t *testing.T, k kind, b []byte, ps []Pin) {
	t.Helper()
	m, ok := oneMore[k.name]
	if !ok || len(ps) == MaxPins {
		return
	}
	n, end := len(ps), len(b) // where the pin and the text go
	switch k.name {
	case "yarn.lock":
		if bytes.Contains(b, []byte("zz")) {
			return // the file may ask for it, or have it already
		}
		if n = slices.IndexFunc(ps, func(p Pin) bool { return strings.Contains(p.Version, " for ") }); n < 0 { // these come after those of the entries
			n = len(ps)
		}
	case "pnpm-lock.yaml":
		all := rePackages.FindAllIndex(b, -1)
		if all == nil || bytes.Contains(b, []byte("zz")) {
			return
		}
		end = all[len(all)-1][1] // of its last document that has packages
	}
	got, err := k.read(slices.Concat(b[:end], []byte(m.text), b[end:]))
	if k.name == "pnpm-lock.yaml" { // its aliases come after the packages
		n = max(0, slices.IndexFunc(got, func(p Pin) bool { return p.Name == "zz" }))
	}
	if err == nil && len(got) == len(ps)+1 {
		m.pin.Direct = m.pin.Direct || got[n].Direct // a project in the file can ask for it
		if got[n] == m.pin && slices.Equal(slices.Delete(got, n, n+1), ps) {
			return
		}
	}
	if !slices.ContainsFunc(ps, func(p Pin) bool { return p.Name == "zz" && p.Version == m.pin.Version && p.Hash == "" }) || !slices.Equal(got, ps) {
		t.Fatalf("one more package at the end of a %s gives %v, %v and not one more pin than %v", k.name, got, err, ps)
	}
}

// rePackages are the packages of a pnpm-lock.yaml, from the line with their name to the next part of the file, or to its end, which can have no
// line end.
var rePackages = regexp.MustCompile(`(?m)^packages:\r?\n(?:(?: .*)?\r?\n)*(?: .*\z)?`)

// FuzzLockfile reads a go.mod, a go.work, a package.json, a requirements file or a lockfile of npm, yarn, pnpm, bun, cargo or uv twice and wants one answer.
// That of the first two is modfile's, and so is the Go version of a go.mod. NPMRest reads every npm lockfile that has pins, but for one with a long path below
// a link (#35). Of a file that is JSON as it stands, BunLock changes nothing before it reads it (#1068).
func FuzzLockfile(f *testing.F) {
	kinds := []kind{{"go.mod", "go", GoMod}, {"go.work", "go", GoWork}, {"package.json", "npm", PackageJSON}, {"package-lock.json", "npm", NPMLock},
		{"Cargo.lock", "cargo", CargoLock}, {"uv.lock", "python", UVLock}, {"requirements.txt", "python", Requirements},
		{"yarn.lock", "npm", YarnLock}, {"pnpm-lock.yaml", "npm", PnpmLock}, {"bun.lock", "npm", BunLock}}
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
		{"package-lock.json", `{"lockfileVersion":3,"packages":{"":{},"node_modules/@s/a":{"version":"1.0.0","resolved":"https://gitlab.com/api/v4/projects/7/packages/npm/@s/a/-/@s/a-1.0.0.tgz","integrity":"{sha512}"},` +
			`"node_modules/@s/b":{"version":"1.0.0","resolved":"https://codeberg.org/api/packages/o/npm/%40s%2Fb/-/1.0.0/b-1.0.0.tgz","integrity":"{sha512}"},` +
			`"node_modules/@s/c":{"version":"1.0.0","resolved":"https://npm.pkg.github.com/download/@s/c/1.0.0/` + ones + `","integrity":"{sha512}"},` +
			`"node_modules/@s/d":{"name":"@jsr/s__d","version":"1.0.0","resolved":"https://npm.jsr.io/~/11/@jsr/s__d/1.0.0.tgz","integrity":"{sha512}"}}}`,
			"@s/a|1.0.0 => https://gitlab.com/api/v4/projects/7/packages/npm|{sha512}|node_modules/@s/a/\n@s/b|1.0.0 => https://codeberg.org/api/packages/o/npm|{sha512}|node_modules/@s/b/\n" +
				"@s/c|1.0.0 => https://npm.pkg.github.com/download|{sha512}|node_modules/@s/c/\n@jsr/s__d|1.0.0 => https://npm.jsr.io|{sha512}|node_modules/@s/d/\n"},
		{"Cargo.lock", "version = 4\n\n[[package]]\nname = \"app\"\nversion = \"0.1.0\"\ndependencies = [\n \"a 1.0.0\",\n \"b\",\n]\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"" + cratesIO + "\"\nchecksum = \"{x1}\"\n\n" +
			"[[package]]\nname = \"a\"\nversion = \"0.9.0-rc.1+x.2\"\nsource = \"" + cratesIO + "\"\nchecksum = \"{x2}\"\nreplace = \"a 1.0.0\"\n\n[[package]]\nname = \"b\"\nversion = \"2.0.0\"\nsource = \"git+https://e.example/b?rev=1#01\"\n\n[[patch.unused]]\nname = \"c\"\nversion = \"1.0.0\"\n",
			"app|=> path\na|1.0.0|{x1}||direct\na|0.9.0-rc.1+x.2 => a 1.0.0|{x2}||direct\nb|2.0.0 => git+https://e.example/b?rev=1#01|||direct\n"},
		{"uv.lock", "version = 1\nrevision = 3\nrequires-python = \">=3.12\"\nconflicts = [[{ package = \"app\", extra = 'x' }, { package = \"app\" }]]\n\n[options]\nexclude-newer = \"2026-01-01T00:00:00Z\"\n\n[manifest.dependency-groups]\ndev = [{ name = \"b\" }]\n\n" +
			"[[package]]\nname = \"app\"\nsource = { virtual = \".\" }\ndependencies = [\n    { name = \"A_a\", marker = \"sys_platform == 'linux'\" },\n]\n\n" +
			"[[package]]\nname = \"A_a\"\nversion = \"1.0rc1\"\nsource = { registry = \"https://pypi.org/simple\" }\nsdist = { url = \"https://files.pythonhosted.org/x/a-a-1.0rc1.tar.gz\", hash = \"sha256:{x2}\", size = 1 }\n" +
			"wheels = [\n    { url = \"https://e.example/x/a_a-1.0rc1-py3-none-any.whl\", hash = \"sha256:{x1}\", size = 2 },\n]\n\n[package.metadata]\nx = true\n\n" +
			"[[package]]\nname = \"b\"\nversion = \"2\"\nsource = { url = \"https://e.example/b.zip\", subdirectory = \"s\" }\nsdist = { hash = \"md5:0123456789abcdef0123456789abcdef\" }\n",
			"app|=> file:.\na-a|1.0rc1 => https://e.example|sha256:{x1} sha256:{x2}||direct\nb|2 => https://e.example/b.zip s|||direct\n"},
		{"requirements.txt", "# x\n--index-url https://pypi.org/simple  # y\n-rother.txt\n-e ./lib#egg=l\nA_a[x, y]==1.0 ; python_version > \"3\" \\\n    --hash=sha256:{x2} \\\n    --hash sha256:{x1}\nb >=2, <3\r\nc\nd @ https://e.example/d.zip\n./e.whl\n--pre",
			"--index-url|=> https://pypi.org/simple|||direct\n--requirement|=> other.txt|||direct\n--editable|=> ./lib#egg=l|||direct\na-a|1.0|sha256:{x1} sha256:{x2}||direct\nb|=> >=2,<3|||direct\nc|=> *|||direct\n" +
				"d|=> https://e.example/d.zip|||direct\n./e.whl|=> ./e.whl|||direct\n--pre||||direct\n"},
		{"yarn.lock", "# yarn lockfile v1\n\n\n\"@s/a@^1.0.0\", \"@s/a@~1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://registry.yarnpkg.com/@s/a/-/a-1.0.0.tgz#" + ones + "\"\n  integrity {sha512}\n" +
			"  dependencies:\n    b \"^2.0.0\"\n    c \"npm:d@1.x\"\n\nb@^2.0.0:\n  version \"2.0.0\"\n  resolved \"https://npm.example/b/-/b-2.0.0.tgz#" + ones + "\"\n",
			"@s/a|1.0.0|{sha512}\nb|2.0.0 => https://npm.example|{sha1}\nc|=> npm:d@1.x for @s/a\n"},
		{"yarn.lock", "# yarn lockfile v1\n\n\n\"@s/d@npm:@jsr/s__d@^1.0.0\":\n  version \"1.0.0\"\n  resolved \"https://npm.jsr.io/~/11/@jsr/s__d/1.0.0.tgz#" + ones + "\"\n  integrity {sha512}\n",
			"@s/d|1.0.0 => npm:@jsr/s__d from https://npm.jsr.io|{sha512}\n"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nsettings:\n  autoInstallPeers: true\n\nimporters:\n\n  .:\n    dependencies:\n      '@s/a':\n        specifier: ^1.0.0\n        version: 1.0.0(p@2.0.0)\n\npackages:\n\n" +
			"  '@s/a@1.0.0':\n    resolution: {integrity: {sha512}}\n    engines: {node: '>=6'}\n    cpu: [x64, '!arm']\n    deprecated: |-\n      no\n      more\n\n" +
			"  d@https://codeload.github.com/x/d/tar.gz/0a1b:\n    resolution: {gitHosted: true, integrity: {sha256}, path: s, tarball: https://codeload.github.com/x/d/tar.gz/0a1b}\n    version: 1.5.0\n\n" +
			"snapshots:\n\n  '@s/a@1.0.0(p@2.0.0)':\n    dependencies:\n      d: https://codeload.github.com/x/d/tar.gz/0a1b\n    transitivePeerDependencies:\n      - p\n",
			"@s/a|1.0.0|{sha512}\nd|1.5.0 => https://codeload.github.com/x/d/tar.gz/0a1b&path:s|{sha256}\n"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: {sha512}}", "a|1.0.0|{sha512}\n"},
		{"pnpm-lock.yaml", "---\nlockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    configDependencies: {}\n\npackages:\n\n  p@2.0.0:\n    resolution: {integrity: {sha256}}\n\nsnapshots:\n\n  p@2.0.0: {}\n\n" +
			"---\nlockfileVersion: '9.0'\n\npackages:\n\n  a@1.0.0:\n    resolution: {integrity: {sha512}}\n", "p|2.0.0|{sha256}\na|1.0.0|{sha512}\n"},
		{"pnpm-lock.yaml", "lockfileVersion: '9.0'\n\nimporters:\n\n  .:\n    dependencies:\n      x:\n        specifier: npm:@s/a@^1.0.0\n        version: '@s/a@1.0.0(p@2.0.0)'\n\npackages:\n\n" +
			"  '@s/a@1.0.0':\n    resolution: {integrity: {sha512}}\n\n  r@runtime:2.0.0:\n    resolution:\n      type: variations\n      variants:\n        - resolution:\n            archive: zip\n            bin:\n" +
			"              r: bin/r\n            integrity: {sha256}\n            type: binary\n            url: https://e.example/v2.0.0/r.zip\n          targets:\n            - cpu: x64\n              os: linux\n" +
			"    version: 2.0.0\n\nsnapshots:\n\n  '@s/a@1.0.0(p@2.0.0)':\n    optionalDependencies:\n      y: r@runtime:2.0.0\n",
			"@s/a|1.0.0|{sha512}\nr|2.0.0 => https://e.example/v*|{sha256}\nx|1.0.0 => npm:@s/a|{sha512}\ny|2.0.0 => npm:r from https://e.example/v*|{sha256}\n"},
		{"bun.lock", "{\n  \"lockfileVersion\": 3,\n  \"overrides\": { \"a\": { \"b\": \"1.9.0\" } },\n  \"workspaces\": {\n    \"\": {\n      \"name\": \"r\",\n      \"dependencies\": {\n        \"a\": \"^1.0.0\",\n      },\n    },\n  },\n  \"packages\": {\n" +
			"    \"a\": [\"a@1.0.0\", \"\", { \"dependencies\": { \"b\": \"^1.0.0\" } }, \"{sha512}\"],\n\n    \"a/b\": [\"c@1.9.0\", \"https://npm.example/c/-/c-1.9.0.tgz\", {}, \"{sha256}\"],\n\n" +
			"    \"g\": [\"g@github:x/g#0a1b\", {}, \"x-y-0a1b\", \"{sha512}\"],\n\n    \"h\": [\"h@git+https://e.example/h#0a1b\", {}, \"0a1b\", \"{sha384}\"],\n\n    \"w\": [\"w@workspace:w\"],\n  }\n}\n",
			"a|1.0.0|{sha512}\nb|1.9.0 => npm:c from https://npm.example|{sha256}\ng|=> github:x/g#0a1b@x-y-0a1b|{sha512}\nh|=> git+https://e.example/h#0a1b|{sha384}\nw|=> file:w\n"},
	})
	f.Fuzz(func(t *testing.T, i uint8, b []byte) {
		k := kinds[int(i)%len(kinds)]
		if k.name == "bun.lock" && json.Valid(b) && !bytes.Equal(withoutLastCommas(b), b) {
			t.Fatalf("other bytes than those of a file of JSON: %q", withoutLastCommas(b))
		}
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
			swallows(t, k, b, ps)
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

// FuzzTOML reads a file of TOML. It gives its tables, or a named reason and the line. What was read, written back plainly, reads the same, and a
// [[package]] at the end of the file is one more package and changes nothing else (#969).
func FuzzTOML(f *testing.F) {
	for _, s := range []struct{ text, plain string }{
		{everyForm, everyPlain},
		{"version = 1\n[[package]]\nname = \"a\"\nsource = { registry = 'x' }\nwheels = [\n    { url = \"u\", size = 1 },\n]\n[package.metadata]\nb = [[], [\"\\t\"]] # c\n[[package]]\n",
			"version = 1\n[[package]]\nname = \"a\"\nsource = {registry = \"x\"}\nwheels = [{size = 1, url = \"u\"}]\n[package.metadata]\nb = [[], [\"\\t\"]]\n[[package]]\n"},
		{"[a.b]\n[[a.c]]\n[a.c.d]\r\ne = true\n[a]\nf = {}\n", "[a]\nf = {}\n[a.b]\n[[a.c]]\n[a.c.d]\ne = true\n"},
	} {
		if got := tomlOf(s.text); got != s.plain {
			f.Fatalf("a seed gives\n%s\nwant\n%s", got, s.plain)
		}
		f.Add([]byte(s.text))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		root, err := readTOML(b)
		if err != nil {
			var e *Error
			if root != nil || !errors.As(err, &e) || e.Reason != syntax && e.Reason != tooMany || e.Line < 1 || e.Line > 1+bytes.Count(b, []byte("\n")) {
				t.Fatalf("%v and %#v", root, err)
			}
			return
		}
		plain := written(root)
		if got := tomlOf(plain); got != plain {
			t.Fatalf("written back it is\n%s\nand that reads as\n%s", plain, got)
		}
		was, many := get[*tables](root, "package")
		more, err := readTOML(slices.Concat(b, []byte("\n[[package]]\nname = \"z\"\n")))
		var e *Error
		if !many || errors.As(err, &e) && e.Reason == tooMany {
			if err == nil {
				t.Fatal("a value and a list of tables have one name")
			}
			return
		}
		n := 0
		if was != nil {
			n = len(*was)
		}
		if err != nil {
			t.Fatalf("with one more package: %v", err)
		}
		now, _ := get[*tables](more, "package")
		if len(*now) != n+1 || written((*now)[n]) != "name = \"z\"\n" {
			t.Fatalf("%d packages and one more are %d", n, len(*now))
		}
		if *now = (*now)[:n]; n == 0 {
			delete(more.values, "package")
		}
		if got := written(more); got != plain {
			t.Fatalf("one more package changes\n%s\nto\n%s", plain, got)
		}
	})
}
