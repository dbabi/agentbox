package depcheck

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"fmt"
	"go/parser"
	"go/token"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// show writes what a reader gave: its pins, one a line, as name|version|hash|file|direct without the empty fields at the
// end, or its error.
func show(eco string, ps []Pin, err error) string {
	if err != nil {
		if len(ps) > 0 {
			return fmt.Sprintf("%d pins and %v", len(ps), err)
		}
		return err.Error()
	}
	var b strings.Builder
	for _, p := range ps {
		direct := ""
		if p.Direct {
			direct = "direct"
		}
		if p.Eco != eco {
			direct += " of " + p.Eco
		}
		fields := []string{p.Name, p.Version, p.Hash, p.File, direct}
		for len(fields) > 1 && fields[len(fields)-1] == "" {
			fields = fields[:len(fields)-1]
		}
		b.WriteString(strings.Join(fields, "|") + "\n")
	}
	return b.String()
}

// digest is n bytes in base64, each of them c.
func digest(c byte, n int) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, n))
}

// expand writes out the hashes of the tables below: {h1} and {h2} are two of go's, {sha1} to {sha512} parts of an
// integrity, {x1} and {x2} 32 bytes in hexadecimal, {x48} and {x64} 48 and 64.
var expand = strings.NewReplacer("{h1}", "h1:"+digest(1, 32), "{h2}", "h1:"+digest(2, 32),
	"{sha1}", "sha1-"+digest(1, 20), "{sha224}", "sha224-"+digest(1, 28), "{sha256}", "sha256-"+digest(1, 32),
	"{sha384}", "sha384-"+digest(1, 48), "{sha512}", "sha512-"+digest(1, 64),
	"{x1}", strings.Repeat("1a", 32), "{x2}", strings.Repeat("2b", 32), "{x48}", strings.Repeat("3c", 48), "{x64}", strings.Repeat("4d", 64))

// sample is a file that its reader takes, and its pins as show writes them.
type sample struct {
	eco        string
	read       func([]byte) ([]Pin, error)
	text, pins string
}

// change is one change of a sample: old, which its text has once, becomes new. Then pin, which its pins have once,
// becomes now. With no pin, now is the error, and with neither the pins stay the same.
type change struct{ name, old, new, pin, now string }

// check reads the sample and each change of it. So a file that is refused differs in one place from one that is read, and
// the error names that place.
func (s sample) check(t *testing.T, changes []change) {
	t.Helper()
	text, pins := expand.Replace(s.text), expand.Replace(s.pins)
	ps, err := s.read([]byte(text))
	if got := show(s.eco, ps, err); got != pins {
		t.Fatalf("the sample gives\n%s\nwant\n%s", got, pins)
	}
	for _, c := range changes {
		old, pin, now := expand.Replace(c.old), expand.Replace(c.pin), expand.Replace(c.now)
		if strings.Count(text, old) != 1 || pin != "" && strings.Count(pins, pin) != 1 {
			t.Errorf("%s: the sample has %q %d times and %q %d times", c.name, old, strings.Count(text, old), pin, strings.Count(pins, pin))
			continue
		}
		want := now
		if pin != "" || now == "" {
			want = strings.Replace(pins, pin, now, 1)
		}
		ps, err := s.read([]byte(strings.Replace(text, old, expand.Replace(c.new), 1)))
		if got := show(s.eco, ps, err); got != want {
			t.Errorf("%s:\n%.2000s\nwant\n%.2000s", c.name, got, want)
		}
	}
}

// long is a text of n bytes.
func long(n int) string { return strings.Repeat("x", n) }

// TestGoMod: the pins of a go.mod are its requires and its replaces, and a version that go would look up is an error
// (#952).
func TestGoMod(t *testing.T) {
	sample{"go", GoMod, `module m.example/app

go 1.26

require (
	a.b/c v1.2.3
	d.e/f v0.0.0-20260102030405-0123456789ab // indirect
)

replace a.b/c => ../c
`, `a.b/c|v1.2.3
d.e/f|v0.0.0-20260102030405-0123456789ab
a.b/c|=> ../c
`}.check(t, []change{
		{"indirect changes nothing", " // indirect", "", "", ""},
		{"the other lines give no pin", "go 1.26\n", "go 1.26\n\ntoolchain go1.26.12\n\ngodebug default=go1.21\n\ntool a.b/c/x\n\nignore ./x\n\n" +
			"exclude a.b/c v1.2.2\n\nretract [v0.0.1, v0.0.2]\n", "", ""},
		{"a line end of Windows", "go 1.26\n", "go 1.26\r\n", "", ""},
		{"another version is excluded", "go 1.26\n", "go 1.26\n\nexclude a.b/c v1.2.2\n", "", ""},
		{"one replace twice", "=> ../c\n", "=> ../c\n\nreplace a.b/c => ../c\n", "=> ../c\n", "=> ../c\na.b/c|=> ../c\n"},
		{"a replace of one version beside that of the others", "=> ../c\n", "=> ../c\n\nreplace a.b/c v1.2.3 => ../d\n", "=> ../c\n", "=> ../c\na.b/c|v1.2.3 => ../d\n"},
		{"a module in two versions", "v1.2.3\n", "v1.2.3\n\ta.b/c v1.2.4\n", "v1.2.3\n", "v1.2.3\na.b/c|v1.2.4\n"},
		{"a version without go.mod", "c v1.2.3", "c v2.0.0+incompatible", "c|v1.2.3", "c|v2.0.0+incompatible"},
		{"one version is replaced", "replace a.b/c =>", "replace a.b/c v1.2.3 =>", "c|=> ../c", "c|v1.2.3 => ../c"},
		{"another module is the target", "=> ../c", "=> x.y/z v1.0.0", "=> ../c", "=> x.y/z v1.0.0"},
		{"a replaced path without a dot", "replace a.b/c", "replace nodot", "a.b/c|=>", "nodot|=>"},
		{"a path of 1,024 bytes", "\ta.b/c ", "\ta.b/" + long(1020) + " ", "a.b/c|v", "a.b/" + long(1020) + "|v"},
		{"a line of 4,096 bytes", "go 1.26\n", "go 1.26 //" + long(4086) + "\n", "", ""},
		{"a comment right behind a word", "v1.2.3\n", "v1.2.3//x\n", "", ""},

		{"a version with two parts", "v1.2.3", "v1.2", "", "syntax at line 6"},
		{"an empty version", "v1.2.3", `""`, "", "syntax at line 6"},
		{"a branch", "v1.2.3", "main", "", "syntax at line 6"},
		{"no version", " v1.2.3", "", "", "syntax at line 6"},
		{"a version of another major", "v1.2.3", "v2.0.0", "", "syntax at line 6"},
		{"no import path", "a.b/c v", "a.b/c. v", "", "syntax at line 6"},
		{"a path of 1,025 bytes", "\ta.b/c ", "\ta.b/" + long(1021) + " ", "", "syntax at line 6"},
		{"a target with a version with two parts", "=> ../c", "=> x.y/z v1.0", "", "syntax at line 10"},
		{"a target with an empty version", "=> ../c", `=> x.y/z ""`, "", "syntax at line 10"},
		{"a target with two slashes in quotes", "=> ../c", `=> "..//c"`, "", "syntax at line 10"},
		{"a target that is no import path", "=> ../c", "=> x.y/z. v1.0.0", "", "syntax at line 10"},
		{"a target that is no folder", "=> ../c", "=> x.y/z", "", "syntax at line 10"},
		{"two targets for one module", "=> ../c\n", "=> ../c\n\nreplace a.b/c => ../d\n", "", "syntax at line 12"},
		{"a target with a control character", "=> ../c", "=> \"../\\u0001\"", "", "syntax at line 10"},
		{"a replaced path that is no import path", "replace a.b/c", "replace a.b/c.", "", "syntax at line 10"},
		{"an unknown word", "go 1.26", "goo 1.26", "", "syntax at line 3"},
		{"an open quote", "go 1.26", "go \"1.26", "", "syntax at line 3"},
		{"a line of 4,097 bytes", "go 1.26\n", "go 1.26 //" + long(4087) + "\n", "", "syntax at line 3"},
	})
}

// TestGoWork: the pins of a go.work are its replaces (#952).
func TestGoWork(t *testing.T) {
	sample{"go", GoWork, `go 1.26

use (
	.
	./x
)

replace a.b/c v1.0.0 => ../c
`, "a.b/c|v1.0.0 => ../c\n"}.check(t, []change{
		{"the other lines give no pin", "go 1.26\n", "go 1.26\n\ntoolchain go1.26.12\n\ngodebug default=go1.21\n", "", ""},
		{"every version is replaced", " v1.0.0", "", "v1.0.0 => ", "=> "},
		{"two targets for one version", "=> ../c\n", "=> ../c\n\nreplace a.b/c v1.0.0 => ../d\n", "", "syntax at line 10"},
		{"another module is the target", "=> ../c", "=> x.y/z v1.0.0", "=> ../c", "=> x.y/z v1.0.0"},
		{"a line of 4,096 bytes", "go 1.26\n", "go 1.26 //" + long(4086) + "\n", "", ""},

		{"a version with two parts", "v1.0.0", "v1.0", "", "syntax at line 8"},
		{"a target with a version with two parts", "=> ../c", "=> x.y/z v1.0", "", "syntax at line 8"},
		{"a target with an empty version", "=> ../c", `=> x.y/z ""`, "", "syntax at line 8"},
		{"a target that is no import path", "=> ../c", "=> x.y/z. v1.0.0", "", "syntax at line 8"},
		{"no import path", "a.b/c", "a.b/c.", "", "syntax at line 8"},
		{"a word of go.mod", "go 1.26\n", "go 1.26\n\nrequire a.b/c v1.0.0\n", "", "syntax at line 3"},
		{"a line of 4,097 bytes", "go 1.26\n", "go 1.26 //" + long(4087) + "\n", "", "syntax at line 1"},
	})
}

// TestGoSum: each line of a go.sum is a pin with its hash, and a second hash for one module and version is an error
// (#952).
func TestGoSum(t *testing.T) {
	sample{"go", GoSum, `a.b/c v1.0.0 {h1}
a.b/c v1.0.0/go.mod {h2}
d.e/f/v2 v2.0.1 {h1}
`, `a.b/c|v1.0.0|{h1}
a.b/c|v1.0.0/go.mod|{h2}
d.e/f/v2|v2.0.1|{h1}
`}.check(t, []change{
		{"an empty line", "d.e", "\nd.e", "", ""},
		{"a line end of Windows", "{h2}\n", "{h2}\r\n", "", ""},
		{"one line twice", "d.e", "a.b/c v1.0.0 {h1}\nd.e", "", ""},
		{"the hash of a go.mod that isn't there", "d.e", "x.y/z v1.0.0/go.mod h1:G7mAYYxgmS0lVkHyy2hEOLQCFB0DlQFTMLWggykrydY=\nd.e", "", ""},
		{"a pseudo-version", "v2.0.1", "v2.0.2-0.20260102030405-0123456789ab", "v2.0.1", "v2.0.2-0.20260102030405-0123456789ab"},
		{"a path of 1,024 bytes", "d.e/f/v2", "d.e/" + long(1017) + "/v2", "d.e/f/v2", "d.e/" + long(1017) + "/v2"},
		{"a version of 1,024 bytes", "v2.0.1", "v2.0.1-" + long(1017), "v2.0.1", "v2.0.1-" + long(1017)},

		{"another hash", "d.e", "a.b/c v1.0.0 {h2}\nd.e", "", "syntax at line 3"},
		{"another hash of the go.mod", "d.e", "a.b/c v1.0.0/go.mod {h1}\nd.e", "", "syntax at line 3"},
		{"two fields", "v2.0.1 ", "", "", "syntax at line 3"},
		{"four fields", "v2.0.1 ", "v2.0.1 x ", "", "syntax at line 3"},
		{"another kind of hash", "v2.0.1 h1:", "v2.0.1 h2:", "", "syntax at line 3"},
		{"a hash of 31 bytes", "v2.0.1 {h1}", "v2.0.1 h1:" + digest(1, 31), "", "syntax at line 3"},
		{"a hash of 33 bytes", "v2.0.1 {h1}", "v2.0.1 h1:" + digest(1, 33), "", "syntax at line 3"},
		{"a hash in another writing", "v2.0.1 {h1}", "v2.0.1 h1:" + strings.Replace(digest(1, 32), "E=", "F=", 1), "", "syntax at line 3"},
		{"a version with two parts", "v2.0.1", "v2.0", "", "syntax at line 3"},
		{"a version with build metadata", "v2.0.1", "v2.0.1+x", "", "syntax at line 3"},
		{"a version of another major", "v2.0.1", "v3.0.1", "", "syntax at line 3"},
		{"no version", "v2.0.1", "/go.mod", "", "syntax at line 3"},
		{"a path without a dot", "d.e/f/v2", "de/f/v2", "", "syntax at line 3"},
		{"a path of 1,025 bytes", "d.e/f/v2", "d.e/" + long(1018) + "/v2", "", "syntax at line 3"},
		{"a version of 1,025 bytes", "v2.0.1", "v2.0.1-" + long(1018), "", "syntax at line 3"},
	})
}

// TestModulesTxt: a module that lists a package owns its folder in vendor/, a replaced one under the path before "=>"
// (#952).
func TestModulesTxt(t *testing.T) {
	sample{"go", ModulesTxt, `## workspace
# a.b/c v1.0.0
## explicit; go 1.26
a.b/c
a.b/c/x
# a.b/c/d v1.1.0
a.b/c/d/y
# e.f/g v1.0.0 => ../g
## explicit
e.f/g/h
# i.j/k v1.0.0
## explicit
# l.m/n => ../n
`, `a.b/c|v1.0.0||vendor/a.b/c/
a.b/c/d|v1.1.0||vendor/a.b/c/d/
e.f/g|v1.0.0 => ../g||vendor/e.f/g/
i.j/k|v1.0.0
l.m/n|=> ../n
`}.check(t, []change{
		{"an empty line", "a.b/c/x\n", "a.b/c/x\n\n", "", ""},
		{"a line end of Windows", "a.b/c/x\n", "a.b/c/x\r\n", "", ""},
		{"another module is the target", "=> ../g", "=> x.y/z v2.0.0+incompatible", "=> ../g", "=> x.y/z v2.0.0+incompatible"},
		{"a module without a dot", "# l.m/n", "# nodot", "l.m/n", "nodot"},
		{"one module twice", "=> ../n\n", "=> ../n\n# l.m/n => ../n\n", "=> ../n\n", "=> ../n\nl.m/n|=> ../n\n"},
		{"another target for one version", "=> ../n\n", "=> ../n\n# l.m/n v1.0.0 => ../o\n", "=> ../n\n", "=> ../n\nl.m/n|v1.0.0 => ../o\n"},
		{"a package of 1,024 bytes", "a.b/c/x\n", "a.b/c/" + long(1018) + "\n", "", ""},
		{"a package below another one of its module", "a.b/c/x\n", "a.b/c/x\na.b/c/x/y\n", "", ""},
		{"a package in the path of another module", "a.b/c/x\n", "a.b/c/x\na.b/c/d/x\n", "=> ../n\n", "=> ../n\na.b/c|v1.0.0||vendor/a.b/c/d/x/\n"},
		{"one that its own module has further down", "a.b/c/x\n", "a.b/c/x\na.b/c/d/y\n", "", ""},
		{"one that its own module has further up", "e.f/g/h\n", "e.f/g/h\n# a.b/c v1.0.0\na.b/c/d/y\n", "=> ../g||vendor/e.f/g/\ni.j/k|v1.0.0\nl.m/n|=> ../n\n",
			"=> ../g||vendor/e.f/g/\na.b/c|v1.0.0||vendor/a.b/c/\ni.j/k|v1.0.0\nl.m/n|=> ../n\na.b/c|v1.0.0||vendor/a.b/c/d/y/\n"},
		{"one of that module below it", "a.b/c/x\n# a.b/c/d v1.1.0\n", "a.b/c/x\na.b/c/d/x\n# a.b/c/d v1.1.0\na.b/c/d/x/z\n", "=> ../n\n",
			"=> ../n\na.b/c|v1.0.0||vendor/a.b/c/d/x/\na.b/c/d|v1.1.0||vendor/a.b/c/d/x/z/\n"},
		{"one right at the path of that module", "a.b/c/x\n# a.b/c/d v1.1.0\n", "a.b/c/x\na.b/c/d\n# a.b/c/d v1.1.0\n", "=> ../n\n",
			"=> ../n\na.b/c|v1.0.0||vendor/a.b/c/d/\na.b/c/d|v1.1.0||vendor/a.b/c/d/y/\n"},
		{"one in the path of a module with no package", "e.f/g/h\n", "e.f/g/h\n# i.j v1.0.0\ni.j/k/x\n", "i.j/k|v1.0.0", "i.j|v1.0.0||vendor/i.j/\ni.j/k|v1.0.0"},
		{"one with a path of 1,017 bytes", "a.b/c/x\n", "a.b/c/x\na.b/c/d/" + long(1009) + "\n", "", "syntax"},
		{"a note of 1,024 bytes", "## explicit; go 1.26\n", "## explicit; go " + long(1008) + "\n", "", ""},
		{"a version of 1,024 bytes", "k v1.0.0", "k v1.0.0-" + long(1017), "k|v1.0.0", "k|v1.0.0-" + long(1017)},
		{"a path of 1,016 bytes, 1,024 with its folder", "# i.j/k v1.0.0\n", "# i.j/" + long(1012) + " v1.0.0\ni.j/" + long(1012) + "\n",
			"i.j/k|v1.0.0", "i.j/" + long(1012) + "|v1.0.0||vendor/i.j/" + long(1012) + "/"},

		{"a package of no module", "## workspace\n", "a.b/c\n", "", "syntax at line 1"},
		{"a package outside its module", "a.b/c/x\n", "a.b/cx\n", "", "syntax at line 5"},
		{"a package in the parent of its module", "a.b/c/d/y\n", "a.b/c/y\n", "", "syntax at line 7"},
		{"no import path", "a.b/c/x\n", "a.b/c//x\n", "", "syntax at line 5"},
		{"a space before the package", "a.b/c/x\n", " a.b/c/x\n", "", "syntax at line 5"},
		{"a line of another form", "a.b/c/x\n", "#a.b/c/x\n", "", "syntax at line 5"},
		{"a version with two parts", "c v1.0.0", "c v1.0", "", "syntax at line 2"},
		{"a replaced version with two parts", "g v1.0.0 =>", "g v1.0 =>", "", "syntax at line 8"},
		{"no version", "c v1.0.0", "c", "", "syntax at line 2"},
		{"a package of 1,025 bytes", "a.b/c/x\n", "a.b/c/" + long(1019) + "\n", "", "syntax at line 5"},
		{"a note of 1,025 bytes", "## explicit; go 1.26\n", "## explicit; go " + long(1009) + "\n", "", "syntax at line 3"},
		{"a version of 1,025 bytes", "k v1.0.0", "k v1.0.0-" + long(1018), "", "syntax at line 11"},
		{"two versions", "c v1.0.0", "c v1.0.0 v1.0.1", "", "syntax at line 2"},
		{"two targets for one module", "=> ../n\n", "=> ../n\n# l.m/n => ../o\n", "", "syntax at line 14"},
		{"a module that is no import path", "# i.j/k", "# i.j//k", "", "syntax at line 11"},
		{"a target that is no folder", "=> ../g", "=> x.y/z", "", "syntax at line 8"},
		{"a folder with a version", "=> ../g", "=> ../g v1.0.0", "", "syntax at line 8"},
		{"a target with a version with two parts", "=> ../g", "=> x.y/z v1.0", "", "syntax at line 8"},
		{"a target with a control character", "=> ../g", "=> ../g\x01", "", "syntax at line 8"},
		{"a path of 1,017 bytes, 1,025 with its folder", "# i.j/k v1.0.0\n", "# i.j/" + long(1013) + " v1.0.0\ni.j/" + long(1013) + "\n",
			"", "syntax at line 12"},
	})
}

// TestGoPackages: go takes the last line of a package and the last Go version of a module's version, wherever they are (#35).
func TestGoPackages(t *testing.T) {
	got := GoPackages([]byte(`## workspace; go 1.1
# a.b/c v1.0.0
## explicit; go 1.26
a.b/c
a.b/c/d
a.b/c/e

# a.b/c/d v1.1.0
## go 1.20.1
a.b/c/d
# a.b/c v0.9.0
a.b/c/f
# e.f/g v1.0.0 => ../g
## explicit
e.f/g
# a.b/c v1.0.0
## x;go 1.21; y
# i.j/k => l.m/n v1.2.0
## go 1.9
i.j/k
# i.j/k  => l.m/n v1.2.0
## go 1.10
`))
	var b strings.Builder
	for _, p := range slices.Sorted(maps.Keys(got)) {
		fmt.Fprintf(&b, "%s: %s %s, go %q\n", p, got[p].Name, got[p].Version, got[p].Go)
	}
	const want = `a.b/c: a.b/c v1.0.0, go "1.21"
a.b/c/d: a.b/c/d v1.1.0, go "1.20.1"
a.b/c/e: a.b/c v1.0.0, go "1.21"
a.b/c/f: a.b/c v0.9.0, go "1.16"
e.f/g: e.f/g v1.0.0 => ../g, go "1.16"
i.j/k: i.j/k => l.m/n v1.2.0, go "1.10"
`
	if b.String() != want {
		t.Errorf("got\n%s\nwant\n%s", b.String(), want)
	}
}

// TestGoVersion: the one line of a go.mod counts, whatever the others hold. Without it the module has the Go version that go takes then (#35).
func TestGoVersion(t *testing.T) {
	for b, want := range map[string]string{
		"module a.b/c\n\n\tgo\t1.26.1 // or later\r\n":                                               "1.26.1",
		"module a.b/c\n\n// go 1.20\ngodebug default=go1.21\nreplace go => ./go\n":                   "1.16",
		"module gopkg.in/c\n\nreplace (\n\tgo v1.2.3 => \"./a//b\"\n\tgo.d/e => ../e\n)\n\ngo 1.9\n": "1.9",
		"module a.b/c // " + long(maxLine) + "\n\ngo 1.12.x\n":                                       "1.12",
		"module a.b/c\n\ngo 1.26 // " + long(maxLine) + "\n":                                         "1.26",
		"module a.b/c\nexclude (\n\tgo v1.2.3\n\tgo v1.2.4\n) // go 1.4\ngo 1.21\n":                  "1.21",
		"module a.b/c\nx(\ngo 1.4\n)\ngo 1.21\n":                                                     "1.21",
		"module a.b/c\nreplace a.b/d => \"./a//b\"\ngo 1.9\n":                                        "1.9",
		"module a.b/c\ngo ()\ngo 1.21\n":                                                             "1.21",
		"module a.b/c\n(\ngo 1.21\n":                                                                 "1.21",
		"module a.b/c\ngo1.20\ngo x\ngo 1.21\n":                                                      "1.16",
		"module a.b/c\ngo\ngo 1.21\n":                                                                "1.16",
		"module a.b/c\ngo" + strings.Repeat(" ", maxLine) + "1.21\n":                                 "1.21",
		"module a.b/c\n\u00a0go 1.20\ngo 1.21\n":                                                     "1.21",
		"module a.b/c\ngo 1." + strings.Repeat("1", maxLine-2) + "\n":                                "1." + strings.Repeat("1", maxLine-2),
		"module a.b/c\ngo 1." + strings.Repeat("1", maxLine-1) + "\n":                                "1." + strings.Repeat("1", maxLine-1),
		"module a.b/c\ngo 1.0x" + strings.Repeat("*", maxLine) + "\n":                                "1.0",
		"module a.b/c\ngo 1.20 " + strings.Repeat("x ", maxLine) + "\n":                              "1.16",
		"module a.b/c\ngo (" + strings.Repeat(" ", maxLine) + ")\ngo 1.21\n":                         "1.21",
		"module a.b/c\ngo 1.20 (\t)\ngo 1.21\n":                                                      "1.21",
	} {
		if got := GoVersion([]byte(b)); got != want {
			t.Errorf("%.40q: %q, not %q", b, got, want)
		}
	}
}

// TestGoImports: a Go file names each path that it imports. After the imports only one word is read (#952).
func TestGoImports(t *testing.T) {
	sample{"go", GoImports, `// Package p.
package p

import (
	"fmt"
	x "a.b/c/d"
)

import _ "embed"

var _ = fmt.Sprint

func f( {
`, "fmt||||direct\na.b/c/d||||direct\nembed||||direct\n"}.check(t, []change{
		{"C, and paths from the file's own folder", `"fmt"`, "\"fmt\"\n\t\"C\"\n\t\".\"\n\t\"..\"\n\t\"./y\"\n\t\"../y\"", "", ""},
		{"a raw string", `"a.b/c/d"`, "`a.b/c/d`", "", ""},
		{"an escape", `"a.b/c/d"`, `"a.b/c/\x64"`, "", ""},
		{"nothing after the imports", "\nvar _ = fmt.Sprint\n\nfunc f( {\n", "", "", ""},
		{"an import after the first declaration", "Sprint\n", "Sprint\n\nimport \"y\"\n", "", ""},
		{"a bad byte after the first word", "Sprint\n", "Sprint\x00\n", "", ""},
		{"imports in one line", `import _ "embed"`, `import _ "embed"; import ("x"; . "y"); import ()`, "embed||||direct\n", "embed||||direct\nx||||direct\ny||||direct\n"},

		{"no import path", `"fmt"`, `"a b"`, "", "syntax at line 5"},
		{"an empty path", `"fmt"`, `""`, "", "syntax at line 5"},
		{"no string", `"fmt"`, "fmt", "", "syntax at line 5"},
		{"a character", `"fmt"`, "'f'", "", "syntax at line 5"},
		{"a comma after an import", `"fmt"`, `"fmt",`, "", "syntax at line 5"},
		{"two paths in one import", `"fmt"`, `"fmt" "x"`, "", "syntax at line 5"},
		{"two names in one import", "x \"a", "x y \"a", "", "syntax at line 6"},
		{"a word after a list", ")\n", ") x\n", "", "syntax at line 7"},
		{"a word after an import", "\"embed\"\n", "\"embed\" x\n", "", "syntax at line 9"},
		{"an escape that Go doesn't have", `"fmt"`, `"\q"`, "", "syntax at line 5"},
		{"a bad byte in a comment", "Package p.", "Package \x00.", "", "syntax at line 1"},
		{"two bad bytes", "Package p.\n", "Package \x00.\n//\x00\n", "", "syntax at line 1"},
		{"a bad byte before the first word", "var _", "/*\n\xff*/ var _", "", "syntax at line 12"},
		{"a path of 1,025 bytes", `"fmt"`, `"` + long(1025) + `"`, "", "syntax at line 5"},
		{"the end is cut off", ")\n\nimport _ \"embed\"\n\nvar _ = fmt.Sprint\n\nfunc f( {\n", "", "", "syntax at line 6"},
		{"no package", "package p\n", "", "", "syntax at line 3"},
		{"no name of the package", "package p\n", "package\n", "", "syntax at line 4"},
		{"a word after the package", "package p\n", "package p x\n", "", "syntax at line 2"},
		{"a name for another line", `"a.b/c/d"`, "`a.b/c/d` x\n//line x.go:100\n", "", "syntax at line 6"},
		{"a comment that names another line", "\t\"fmt\"\n", "//line x.go:100\n\t\"a b\"\n", "", "syntax at line 6"},
		{"a comment that names another line, before what doesn't parse", "\t\"fmt\"\n", "//line x.go:100\n\tx y\n", "", "syntax at line 6"},
		{"a comment that names another line, before a bad byte", "\t\"fmt\"\n", "//line x.go:100\n/*\n\x00*/\n", "", "syntax at line 7"},
	})
}

// recordOf is a RECORD's reader for the package in folder.
func recordOf(folder string) func([]byte) ([]Pin, error) {
	return func(b []byte) ([]Pin, error) { return Record("lib/python3.14/site-packages/"+folder+"/RECORD", b) }
}

// TestRecord: each row of a RECORD is a pin that owns one file of the environment, under the package's PEP 503 name
// (#952).
func TestRecord(t *testing.T) {
	sample{"python", recordOf("Foo_.Bar-1.0.dist-info"), `foo/__init__.py,sha256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU,0
"foo/a,""b"".py",,
../../../bin/foo,sha256=47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU,12
../../../../outside,,
/etc/x,,
Foo_.Bar-1.0.dist-info/RECORD,,
`, `foo-bar|1.0||lib/python3.14/site-packages/foo/__init__.py
foo-bar|1.0||lib/python3.14/site-packages/foo/a,"b".py
foo-bar|1.0||bin/foo
foo-bar|1.0||lib/python3.14/site-packages/Foo_.Bar-1.0.dist-info/RECORD
`}.check(t, []change{
		{"a line end of Windows", "/etc/x,,\n", "/etc/x,,\r\n", "", ""},
		{"a path that isn't in its shortest form", "foo/__init__.py", "./foo//y/../__init__.py", "", ""},
		{"the environment itself", "/etc/x", "../../..", "", ""},
		{"one file twice", "/etc/x", "../../../bin/foo", "|bin/foo\n", "|bin/foo\nfoo-bar|1.0||bin/foo\n"},
		{"every printed sign but a comma and a quote", "/etc/x", "../../../bin/x !#$%&'()*+-./:;<=>?@[\\]^_`{|}~", "|bin/foo\n", "|bin/foo\nfoo-bar|1.0||bin/x !#$%&'()*+-./:;<=>?@[\\]^_`{|}~\n"},
		{"a line of 4,096 bytes", "/etc/x", "/etc/" + long(4089), "", ""},

		{"an empty line", "/etc", "\n/etc", "", "syntax at line 5"},
		{"two fields", "/etc/x,,", "/etc/x,", "", "syntax at line 5"},
		{"two fields in the first row", "SuFU,0\n", "SuFU\n", "", "syntax at line 1"},
		{"four fields", "/etc/x,,", "/etc/x,,,", "", "syntax at line 5"},
		{"no path", "/etc/x,,", ",,", "", "syntax at line 5"},
		{"an open quote", "/etc/x,,", `"/etc/x,,`, "", "syntax at line 5"},
		{"a field on two lines", "/etc/x,,", "\"/etc\n/x\",,", "", "syntax at line 5"},
		{"a quote in a field without quotes", "/etc/x,,", `/etc/""x,,`, "", "syntax at line 5"},
		{"a text after the quotes", "/etc/x,,", `"/etc/"x,,`, "", "syntax at line 5"},
		{"a control character", "/etc/x", "/etc/\x01x", "", "syntax at line 5"},
		{"a line end of Unicode", "/etc/x", "/etc/\u2028x", "", "syntax at line 5"},
		{"another line end of Unicode", "/etc/x", "/etc/\u2029x", "", "syntax at line 5"},
		{"bad UTF-8", "/etc/x", "/etc/\xffx", "", "syntax at line 5"},
		{"a path of 1,025 bytes", "../../../bin/foo", long(1025 - len("lib/python3.14/site-packages/")), "", "syntax at line 3"},
		{"a line of 4,097 bytes", "/etc/x", "/etc/" + long(4090), "", "syntax at line 5"},
	})

	good := "lib/python3.14/site-packages/a-1.0.dist-info/RECORD"
	for file, want := range map[string]string{
		good:                     "a|1.0||lib/python3.14/site-packages/x\n",
		"a-1.0.dist-info/RECORD": "a|1.0||x\n",
		"x/A__b.C-1!2.0rc1.post2+l_3.dist-info/RECORD": "a-b-c|1!2.0rc1.post2+l_3||x/x\n",
		"7_3z9-2.0RC1.dist-info/RECORD":                "7-3z9|2.0RC1||x\n",
		"ab-1.dist-info/RECORD":                        "ab|1||x\n",
		long(1024-len("/"+good)) + "/" + good:          "a|1.0||" + long(1024-len("/"+good)) + "/lib/python3.14/site-packages/x\n",
		"a-1.0.dist-infox/RECORD":                      "syntax",
		"a-1.0.dist-info/METADATA":                     "syntax",
		"a-1.0.egg-info/RECORD":                        "syntax",
		"a-1.0-1.dist-info/RECORD":                     "syntax",
		"a.dist-info/RECORD":                           "syntax",
		"-1.0.dist-info/RECORD":                        "syntax",
		"a-.dist-info/RECORD":                          "syntax",
		"_a-1.0.dist-info/RECORD":                      "syntax",
		"a b-1.0.dist-info/RECORD":                     "syntax",
		"RECORD":                                       "syntax",
		"":                                             "syntax",
		"/" + good:                                     "syntax",
		"../" + good:                                   "syntax",
		"x/../" + good:                                 "syntax",
		long(1025-len("/"+good)) + "/" + good:          "syntax",
	} {
		ps, err := Record(file, []byte("x,,\n"))
		if got := show("python", ps, err); got != want {
			t.Errorf("a RECORD at %.80q gives %q, want %q", file, got, want)
		}
	}
}

// TestPyVenv: the pin of a pyvenv.cfg is the Python that it names (#952).
func TestPyVenv(t *testing.T) {
	sample{"python", PyVenv, `home = /usr/bin
include-system-site-packages = false
version = 3.14.4
command = /usr/bin/python3 -m venv /x
`, "python|3.14.4 => /usr/bin\n"}.check(t, []change{
		{"no spaces", "home = /usr", "home=/usr", "", ""},
		{"tabs, and another case", "home = /usr/bin", "\tHome\t=\t/usr/bin\t", "", ""},
		{"a line end of Windows", "/usr/bin\ni", "/usr/bin\r\ni", "", ""},
		{"a sign in the value", "/usr/bin\ni", "/usr/a=b\ni", "/usr/bin", "/usr/a=b"},
		{"uv's name for the version", "version =", "version_info =", "", ""},
		{"every sign of a version", "3.14.4", "1!3.15.0rC1+l_2", "3.14.4", "1!3.15.0rC1+l_2"},
		{"both names", "version =", "version_info = 3.14.5\nversion =", "3.14.4", "3.14.5"},
		{"no version", "version = 3.14.4\n", "", "3.14.4 => ", "=> "},
		{"an empty version", "3.14.4", "", "3.14.4 => ", "=> "},
		{"a line that is no setting", "version =", "x\nversion =", "", ""},
		{"another setting twice", "version =", "x = 1\nx = 2\nversion =", "", ""},

		{"no home", "home = /usr/bin\n", "", "", "syntax"},
		{"an empty home", "/usr/bin\ni", "\ni", "", "syntax"},
		{"home twice", "version =", "home = /usr/bin\nversion =", "", "syntax at line 3"},
		{"home twice, in another case", "version =", "HOME = /x\nversion =", "", "syntax at line 3"},
		{"version twice", "command", "version = 3.14.4\ncommand", "", "syntax at line 4"},
		{"version_info twice", "command", "version_info = 3.14.4\nversion_info = 3.14.4\ncommand", "", "syntax at line 5"},
		{"a version with a space", "3.14.4", "3.14.4 => x", "", "syntax at line 3"},
		{"a control character", "/usr/bin\ni", "/usr/\x1bbin\ni", "", "syntax at line 1"},
		{"a line end of Unicode", "/usr/bin\ni", "/usr/\u2028bin\ni", "", "syntax at line 1"},
		{"bad UTF-8", "false", "\xff", "", "syntax at line 2"},
		{"a home over 1,024 bytes", "/usr/bin\ni", long(1025) + "\ni", "", "syntax"},
	})
}

// TestParsersDisagree: on a file that two parsers read in two ways, a reader gives what the package manager reads, or
// refuses the file. Each row names the tool that gave the answer, and its twin without the trap is the sample (#952).
func TestParsersDisagree(t *testing.T) {
	sample{"npm", NPMLock, `{
  "lockfileVersion": 2,
  "packages": {
    "node_modules/foo": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "integrity": "{sha512}"}
  },
  "dependencies": {
    "foo": {"version": "2.0.0"}
  }
}
`, "foo|1.0.0|{sha512}|node_modules/foo/\n"}.check(t, []change{
		{"npm 11.21.3 reads integrity and not INTEGRITY", `"integrity": "{sha512}"`, `"integrity": "{sha512}", "INTEGRITY": "sha512-` + digest(2, 64) + `"`, "", ""},
		{"npm 11.21.3 reads packages and not Packages", "  \"dependencies\"", "  \"Packages\": {\"node_modules/foo\": {\"version\": \"6.6.6\"}, \"node_modules/evil\": {}},\n  \"dependencies\"", "", ""},
		{"npm 11.21.3 takes the last of two versions", `"version": "1.0.0"`, `"version": "6.6.6", "version": "1.0.0"`, "", "syntax at line 4"},
		{"npm 11.21.3 takes the last of two packages", "  \"dependencies\"", "  \"packages\": {},\n  \"dependencies\"", "", "syntax at line 6"},
		{"npm 11.21.3 looks in dependencies for a path that packages lacks (arborist's Shrinkwrap.get)", `"node_modules/foo": {`, `"node_modules/bar": {`,
			"foo|1.0.0|{sha512}|node_modules/foo/\n", "bar|1.0.0 => https://registry.npmjs.org/foo/-/foo-1.0.0.tgz|{sha512}|node_modules/bar/\nfoo|2.0.0||node_modules/foo/\n"},
		{"npm 11.21.3 checks nothing with an integrity that it can't use", "{sha512}", "SHA512-" + digest(1, 64), "|{sha512}|", "||"},
		{"npm 11.21.3 installs a package with another sha1 if it has no resolved", `"resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "integrity": "{sha512}"`, `"integrity": "{sha1}"`, "|{sha512}|", "||"},
		{"npm 11.21.3 clones a page of github.com and checks nothing", "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz", "https://github.com/x/foo", "1.0.0|{sha512}|", "1.0.0 => https://github.com/x/foo||"},
		{"npm 11.21.3 clones what _resolved names and checks nothing", `"resolved": "https://registry.npmjs.org/foo/-/foo-1.0.0.tgz"`, `"_resolved": "git+ssh://git@github.com/x/foo.git"`, "", "syntax at line 4"},
		{"npm 11.21.3 installs what another package asks for, if the version is the same", `"integrity": "{sha512}"}`, `"integrity": "{sha512}"}, "node_modules/a": {"dependencies": {"foo": "https://e.example/foo.tgz"}}`,
			"foo|1.0.0|{sha512}|node_modules/foo/\n", "a|||node_modules/a/\nfoo|1.0.0|{sha512}|node_modules/foo/\nfoo|=> https://e.example/foo.tgz for node_modules/a\n"},
		{"npm 11.21.3 asks the registry again for a tag, if the entry comes from elsewhere", `"integrity": "{sha512}"}`, `"integrity": "{sha512}"}, "node_modules/a": {"dependencies": {"foo": "latest"}}`,
			"foo|1.0.0|{sha512}|node_modules/foo/\n", "a|||node_modules/a/\nfoo|1.0.0|{sha512}|node_modules/foo/\nfoo|=> latest for node_modules/a\n"},
		{"npm 11.21.3 runs the scripts in an entry", `"integrity": "{sha512}"}`, `"integrity": "{sha512}", "scripts": {"install": "id"}}`, "", "syntax at line 4"},
		{"npm 11.21.3 keeps the last of two names that differ in case", `"node_modules/foo": {`, `"node_modules/Foo": {"version": "6.6.6"}, "node_modules/foo": {`, "", "syntax"},
		{"npm 11.21.3 keeps the last of two keys that differ in / and \\", `"integrity": "{sha512}"}`, `"integrity": "{sha512}"}, "node_modules\\foo": {"version": "6.6.6"}`, "", "syntax"},
		{"npm 11.21.3 takes a file with the three signs of a merge conflict for one, and drops lines of it", "  \"dependencies\"", "  \"x\": \"<<<<<<< ======= >>>>>>>\",\n  \"dependencies\"", "", "syntax"},
		{"npm 11.21.3 takes six < for no such sign", "  \"dependencies\"", "  \"x\": \"<<<<<< ======= >>>>>>>\",\n  \"dependencies\"", "", ""},
		{"npm 11.21.3 takes six = for no such sign", "  \"dependencies\"", "  \"x\": \"<<<<<<< ====== >>>>>>>\",\n  \"dependencies\"", "", ""},
		{"npm 11.21.3 takes six > for no such sign", "  \"dependencies\"", "  \"x\": \"<<<<<<< ======= >>>>>>\",\n  \"dependencies\"", "", ""},
		{"npm 11.21.3 gives foo the file's own source and hash, if packages lacks both foo and the project", `2,
  "packages": {
    "node_modules/foo"`, `2, "version": "file:node_modules/foo", "resolved": "https://e.example/foo/-/foo-1.0.0.tgz", "integrity": "{sha384}",
  "packages": {
    "node_modules/bar"`, "", "syntax"},
		{"npm 11.21.3 doesn't, if the file's own version is no folder", `2,
  "packages": {
    "node_modules/foo"`, `2, "version": "1.0.0", "resolved": "https://e.example/foo/-/foo-1.0.0.tgz", "integrity": "{sha384}",
  "packages": {
    "node_modules/bar"`, "foo|1.0.0|{sha512}|node_modules/foo/\n", "bar|1.0.0 => https://registry.npmjs.org/foo/-/foo-1.0.0.tgz|{sha512}|node_modules/bar/\nfoo|2.0.0||node_modules/foo/\n"},
	})
	sample{"npm", NPMLock, `{"lockfileVersion": 1, "dependencies": {"foo": {"version": "git+ssh://git@github.com/x/foo.git#0123"}}}
`, "foo|=> git+ssh://git@github.com/x/foo.git#0123||node_modules/foo/\n"}.check(t, []change{
		{"npm 11.21.3 takes the default branch if there is an integrity", `#0123"`, `#0123", "integrity": "{sha512}"`, "", "syntax"},
		{"npm 11.21.3 takes the default branch if there is no version", `"version"`, `"resolved"`, "", "syntax"},
	})
	sample{"go", GoMod, "module m\n\nrequire a.b/c v1.2.0\n", "a.b/c|v1.2.0\n"}.check(t, []change{
		{"go 1.26.12 asks for the newest v1.2, and modfile without a fixer takes v1.2.0", "v1.2.0", "v1.2", "", "syntax at line 3"},
		{"go 1.26.12 drops a require in a workspace if its version is excluded", "v1.2.0\n", "v1.2.0 // indirect\n\nexclude a.b/c v1.2.0\n", "", "syntax at line 3"},
	})
	sample{"go", GoMod, "module m\n\nrequire gopkg.in/c.v1 v1.2.5\n", "gopkg.in/c.v1|v1.2.5\n"}.check(t, []change{
		{"go 1.26.12 takes v1.2.0", "v1.2.5", "v1.2.5-gopkgin-v1.2.0", "", "syntax at line 3"},
	})
	sample{"go", GoSum, "a.b/c v1.0.0 {h1}\nd.e/f v1.0.0 {h1}\n", "a.b/c|v1.0.0|{h1}\nd.e/f|v1.0.0|{h1}\n"}.check(t, []change{
		{"go 1.26.12 goes by the first of two hashes", "d.e/f", "a.b/c v1.0.0 {h2}\nd.e/f", "", "syntax at line 2"},
	})
	sample{"go", ModulesTxt, "# a.b/c v1.0.0\na.b/c/x\n", "a.b/c|v1.0.0||vendor/a.b/c/\n"}.check(t, []change{
		{"go 1.26.12 takes a package outside its module's path", "a.b/c/x", "x.y/z", "", "syntax at line 2"},
		{"go 1.26.12 skips a folder with a space", "v1.0.0", "v1.0.0 => ../x y", "", "syntax at line 1"},
		{"go 1.26.12 takes the last of two targets for one module", "v1.0.0\na.b/c/x\n", "v1.0.0 => ../x\na.b/c/x\n# a.b/c v1.0.0 => ../y\n", "", "syntax at line 3"},
	})
	sample{"python", PyVenv, "home = /usr/bin\nversion = 3.14.4\n", "python|3.14.4 => /usr/bin\n"}.check(t, []change{
		{"Python 3.14.7 starts from the first home, and its site module reads the last", "version", "home = /x\nversion", "", "syntax at line 2"},
	})
	sample{"python", recordOf("a-1.0.dist-info"), "x.py,,\n", "a|1.0||lib/python3.14/site-packages/x.py\n"}.check(t, []change{
		{"Python 3.14.7 reads a name in quotes as one field", "x.py", `"x,y.py"`, "/x.py", "/x,y.py"},
		{"Python 3.14.7 ends a line at U+2028, and encoding/csv doesn't", "x.py", "x\u2028.py", "", "syntax at line 1"},
		{"Python 3.14.7 fails on an empty line, and encoding/csv skips it", "x.py,,\n", "x.py,,\n\n", "", "syntax at line 2"},
	})
}

// TestLimits: each reader takes a file of 16 MiB, and not one byte more. It gives 200,000 pins, and an error for one
// more. Lines, objects and the text of all pins have limits too (#952).
func TestLimits(t *testing.T) {
	if MaxFile != 16777216 || MaxPins != 200000 {
		t.Fatal(MaxFile, MaxPins)
	}
	npm := func(name string) string { return "node_modules/" + name }
	for _, c := range []struct {
		name              string
		read              func([]byte) ([]Pin, error)
		head, tail        string             // of a file with no pins
		lineHead, lineEnd string             // of a line that the reader skips
		pin               func(i int) string // the text of one pin, or nil if the limit on lines comes first
	}{
		{"go.mod", GoMod, "module m\n", "", "// ", "\n", nil},
		{"go.work", GoWork, "go 1.26\n", "", "// ", "\n", nil},
		{"go.sum", GoSum, "", "", "", "\n", func(i int) string { return expand.Replace(fmt.Sprintf("a.b/%d v1.0.0 {h1}\n", i)) }},
		{"modules.txt", ModulesTxt, "", "", "## ", "\n", func(i int) string { return fmt.Sprintf("# a.b/%d v1.0.0\n", i) }},
		{"x.go", GoImports, "package p\nimport (\n", ")\n", "// ", "\n", func(i int) string { return fmt.Sprintf("\"a/%d\"\n", i) }},
		{"package-lock.json", NPMLock, `{"lockfileVersion":3,"packages":{`, `"":{}}}`, "", "\n", func(i int) string { return fmt.Sprintf("%q:{},", npm(strconv.Itoa(i))) }},
		{"package-lock.json of version 1", NPMLock, `{"lockfileVersion":1,"dependencies":{`, `"0":{}}}`, "", "\n", func(i int) string { return fmt.Sprintf(`"%d":{},`, i) }},
		{"package.json", PackageJSON, `{"dependencies":{`, `"0":""}}`, "", "\n", func(i int) string { return fmt.Sprintf(`"%d":"",`, i) }},
		{"RECORD", recordOf("a-1.0.dist-info"), "", "", "/", ",,\n", func(i int) string { return fmt.Sprintf("%d,,\n", i) }},
		{"requirements.txt", Requirements, "", "", "# ", "\n", func(i int) string { return fmt.Sprintf("a%d\n", i) }},
		{"pyvenv.cfg", PyVenv, "home = /usr/bin\n", "", "# ", "\n", nil},
		{"yarn.lock", YarnLock, "# yarn lockfile v1\n", "", "# ", "\n", func(i int) string { return fmt.Sprintf("a%d@1:\n  version \"1\"\n", i) }},
		{"pnpm-lock.yaml", PnpmLock, "lockfileVersion: '9.0'\nsettings:\n  a: |2\n", "packages: {}\n", "", "\n", nil},
		{"pnpm-lock.yaml with aliases", PnpmLock, expand.Replace("lockfileVersion: '9.0'\npackages:\n  b@1.0.0:\n    resolution: {integrity: {sha1}}\nsnapshots:\n  b@1.0.0:\n    dependencies:\n      a: b@1.0.0\n      c: |2\n"), "", "", "\n",
			func(i int) string { return fmt.Sprintf("      a%d: b@1.0.0\n", i) }},
		{"bun.lock", BunLock, `{"lockfileVersion":1,"packages":{`, `"a":["a@file:a",{}],}}`, "", "\n", nil},
	} {
		small, err := c.read([]byte(c.head + c.tail))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// lines of 1,000 bytes at most, which is below the limit of a line and that of a note in a modules.txt
		var b strings.Builder
		b.WriteString(c.head)
		for left := MaxFile - len(c.head) - len(c.tail); left > 0; {
			n := min(left, 1000)
			if rest := left - n; rest > 0 && rest < 100 {
				n -= 100
			}
			b.WriteString(c.lineHead + strings.Repeat(" ", n-len(c.lineHead)-len(c.lineEnd)) + c.lineEnd)
			left -= n
		}
		b.WriteString(c.tail)
		full := []byte(b.String())
		if len(full) != MaxFile {
			t.Fatalf("%s: a file of %d bytes", c.name, len(full))
		}
		if ps, err := c.read(full); err != nil || !slices.Equal(ps, small) {
			t.Errorf("%s of 16 MiB: %d pins, %v, want the %d pins without its empty lines", c.name, len(ps), err, len(small))
		}
		if ps, err := c.read(append(full, '\n')); ps != nil || err == nil || err.Error() != "too_large" {
			t.Errorf("%s of 16 MiB and one byte: %d pins, %v", c.name, len(ps), err)
		}
		if c.pin == nil {
			continue
		}
		b.Reset()
		b.WriteString(c.head)
		for i := range MaxPins - len(small) {
			b.WriteString(c.pin(i + 1))
		}
		if ps, err := c.read([]byte(b.String() + c.tail)); err != nil || len(ps) != MaxPins {
			t.Errorf("%s with 200,000 pins: %d pins, %v", c.name, len(ps), err)
		}
		want := "too_many" // and the line, if each pin has its own
		if strings.HasSuffix(c.pin(0), "\n") {
			want += fmt.Sprintf(" at line %d", strings.Count(b.String(), "\n")+1)
		}
		if ps, err := c.read([]byte(b.String() + c.pin(MaxPins+1) + c.tail)); ps != nil || err == nil || err.Error() != want {
			t.Errorf("%s with 200,001 pins: %d pins, %v, want %s", c.name, len(ps), err, want)
		}
	}
	list := func(unit, sep string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, unit+sep, i)
		}
		return strings.TrimSuffix(b.String(), sep)
	}
	for _, c := range []struct {
		name string
		read func([]byte) ([]Pin, error)
		most int
		text func(n int) string
		pins int    // of a file with the most
		want string // for one more
	}{
		{"lines of a go.mod", GoMod, 200_000, func(n int) string { return "module m" + strings.Repeat("\n", n) }, 0, "too_many at line 200001"},
		{"lines of a go.work", GoWork, 200_000, func(n int) string { return "go 1.26" + strings.Repeat("\n", n) }, 0, "too_many at line 200001"},
		{"lines of a RECORD that give no pin", recordOf("a-1.0.dist-info"), 200_000, func(n int) string { return strings.Repeat("/,,\n", n) }, 0, "too_many at line 200001"},
		{"lines of a requirements.txt", Requirements, 200_000, func(n int) string { return strings.Repeat("\n", n) }, 0, "too_many at line 200001"},
		{"objects in a package-lock.json", NPMLock, 400_000, func(n int) string {
			return `{"lockfileVersion":3,"packages":{` + list(`"%d":{}`, ",", n-2) + "}}"
		}, 0, "too_many"},
		// 1,024 for each pin: 4 for its name and version, 991 for the folder, and here 29 for the file
		{"bytes of text", func(b []byte) ([]Pin, error) { return Record(long(990)+"/a-1.0.dist-info/RECORD", b) }, 64 << 20, func(n int) string {
			return list("%029d,,\n", "", 65_535) + fmt.Sprintf("%0*d,,", 29+n-64<<20, 65_535)
		}, 65_536, "too_many at line 65536"},
		{"links to one folder, each with the same 1,000 packages, whose paths have 998 bytes", NPMLock, 67, func(n int) string {
			return `{"lockfileVersion":1,"dependencies":{` + list(`"l%d":{"version":"file:`+long(980)+`","dependencies":{`+list(`"%d":{}`, ",", 1000)+"}}", ",", n) + "}}"
		}, 1067, "too_many"},
	} {
		if ps, err := c.read([]byte(c.text(c.most))); err != nil || len(ps) != c.pins {
			t.Errorf("%d %s: %d pins, %v, want %d", c.most, c.name, len(ps), err, c.pins)
		}
		if ps, err := c.read([]byte(c.text(c.most + 1))); ps != nil || err == nil || err.Error() != c.want {
			t.Errorf("%d %s: %d pins, %v, want %s", c.most+1, c.name, len(ps), err, c.want)
		}
	}
}

// TestReader: the last part of a path picks the reader, at any depth, and any other name has none (#952).
func TestReader(t *testing.T) {
	for path, want := range map[string]func([]byte) ([]Pin, error){
		"go.mod": GoMod, "a/b/go.mod": GoMod, "go.work": GoWork, "a/go.work": GoWork, "go.sum": GoSum, "a/go.sum": GoSum, "go.work.sum": GoSum,
		"package-lock.json": NPMLock, "a/b/package-lock.json": NPMLock, "npm-shrinkwrap.json": NPMLock,
		"": nil, "go.mod/": nil, "go.mod/x": nil, "xgo.mod": nil, "x-package-lock.json": nil, "go.mod.bak": nil, "GO.MOD": nil, "package.json": nil,
		"vendor/modules.txt": nil, "RECORD": nil, "pyvenv.cfg": nil, "x.go": nil,
		"Cargo.lock": CargoLock, "a/Cargo.lock": CargoLock, "uv.lock": UVLock, "a/b/uv.lock": UVLock,
		"requirements.txt": Requirements, "a/requirements.txt": Requirements, "requirements-dev.txt": Requirements, "requirements_3.txt": Requirements,
		"yarn.lock": YarnLock, "a/yarn.lock": YarnLock, "pnpm-lock.yaml": PnpmLock, "a/b/pnpm-lock.yaml": PnpmLock, "bun.lock": BunLock, "a/bun.lock": BunLock,
		"bun.lockb": nil, "pnpm-lock.yml": nil, "pnpm-workspace.yaml": nil, "Yarn.lock": nil, ".yarn.lock": nil,
		"cargo.lock": nil, "Cargo.toml": nil, "x.py.lock": nil, "poetry.lock": nil, "requirements.in": nil, "requirements": nil, "dev-requirements.txt": nil, "requirements/dev.txt": nil, "requirements.txt/x": nil,
	} {
		if got := Reader(path); reflect.ValueOf(got).Pointer() != reflect.ValueOf(want).Pointer() {
			t.Errorf("%q has another reader", path)
		}
	}
}

// pinsOf reads a file that must be good.
func pinsOf(t testing.TB, read func([]byte) ([]Pin, error), text string) []Pin {
	t.Helper()
	ps, err := read([]byte(expand.Replace(text)))
	if err != nil {
		t.Fatalf("%v of %s", err, text)
	}
	return ps
}

// TestOwners: a path belongs to the package with the longest folder around it, whatever the order of the pins, and to
// none if two packages claim that folder or file (#952).
func TestOwners(t *testing.T) {
	for _, c := range []struct {
		name  string
		pins  []Pin
		owner map[string]string // "" for none
	}{
		{"modules", pinsOf(t, ModulesTxt, "# a.b/c v1.0.0\na.b/c\n# a.b/c/d v1.1.0\na.b/c/d/x\n# e.f/g v1.0.0 => ../g\ne.f/g\n# i.j/k v1.0.0\n"), map[string]string{
			"vendor/a.b/c/x.go": "a.b/c v1.0.0", "vendor/a.b/c/y/z/x.go": "a.b/c v1.0.0", "vendor/a.b/c": "a.b/c v1.0.0", "vendor/a.b/c/dd/x.go": "a.b/c v1.0.0",
			"vendor/a.b/c/d/x.go": "a.b/c/d v1.1.0", "vendor/a.b/c/d": "a.b/c/d v1.1.0", "vendor/a.b/c/d/x/y.go": "a.b/c/d v1.1.0",
			"vendor/e.f/g/x.go":  "e.f/g v1.0.0 => ../g",
			"vendor/a.b/cd/x.go": "", "vendor/a.b": "", "vendor/a.b/x.go": "", "vendor": "", "vendor/modules.txt": "", "vendor/i.j/k/x.go": "", "a.b/c/x.go": "",
			"x/vendor/a.b/c/x.go": "", "": "", ".": "", "/": "", "/vendor/a.b/c/x.go": "", "./vendor/a.b/c/x.go": "", "vendor/a.b/c/": "", "vendor/a.b/c/../c/x.go": "",
		}},
		{"one folder of two modules", pinsOf(t, ModulesTxt, "# a.b/c v1.0.0\na.b/c\n# a.b/c/d v1.1.0\na.b/c/d\n# a.b/c/d v1.2.0\na.b/c/d\n# a.b/c/d/e v1.0.0\na.b/c/d/e\n"), map[string]string{
			"vendor/a.b/c/x.go": "a.b/c v1.0.0", "vendor/a.b/c/d/x.go": "", "vendor/a.b/c/d": "", "vendor/a.b/c/d/e/x.go": "a.b/c/d/e v1.0.0",
		}},
		{"npm", pinsOf(t, NPMLock, `{"lockfileVersion":3,"packages":{"":{},"node_modules/a":{"version":"1.0.0"},"node_modules/a/node_modules/b":{"version":"2.0.0"},
			"node_modules/@s/p":{"version":"3.0.0"},"node_modules/al":{"name":"real","version":"4.0.0"},"node_modules/l":{"link":true,"resolved":"lib"},
			"lib":{},"lib/node_modules/b":{"version":"5.0.0"},"../out/node_modules/b":{"version":"6.0.0"}}}`), map[string]string{
			"node_modules/a/x.js": "a 1.0.0", "node_modules/a/node_modules/x.js": "a 1.0.0", "node_modules/a/node_modules/b/x.js": "b 2.0.0", "node_modules/a/node_modules/b": "b 2.0.0",
			"node_modules/@s/p/x.js": "@s/p 3.0.0", "node_modules/al/x.js": "real 4.0.0", "node_modules/l": "l => file:lib", "lib/node_modules/b/x.js": "b 5.0.0",
			"node_modules/@s": "", "node_modules/@s/x.js": "", "node_modules/real/x.js": "", "node_modules/b/x.js": "", "node_modules/ab/x.js": "", "lib/x.js": "",
			"node_modules/.package-lock.json": "", "node_modules": "", "../out/node_modules/b/x.js": "", "out/node_modules/b/x.js": "",
		}},
		{"python", append(pinsOf(t, recordOf("a-1.0.dist-info"), "a/x.py,,\nboth.py,,\na/twice.py,,\na/twice.py,,\n"), pinsOf(t, recordOf("b-2.0.dist-info"), "b/x.py,,\nboth.py,,\n")...), map[string]string{
			"lib/python3.14/site-packages/a/x.py": "a 1.0", "lib/python3.14/site-packages/b/x.py": "b 2.0", "lib/python3.14/site-packages/a/twice.py": "a 1.0",
			"lib/python3.14/site-packages/both.py": "", "lib/python3.14/site-packages/a": "", "lib/python3.14/site-packages/a/y.py": "", "lib/python3.14/site-packages/a/x.py/y": "",
		}},
		{"no pins", nil, map[string]string{"a": "", "": ""}},
	} {
		two := map[string]string{"vendor/a.b/c/d/x.go": "vendor/a.b/c/d/", "vendor/a.b/c/d": "vendor/a.b/c/d/", "lib/python3.14/site-packages/both.py": "lib/python3.14/site-packages/both.py"}
		for _, order := range []string{"as read", "reversed"} {
			owner := Owners(c.pins)
			slices.Reverse(c.pins) // which changes nothing for this owner
			for path, want := range c.owner {
				p, ok := owner(path)
				if got := strings.TrimSpace(p.Name + " " + p.Version); got != want || ok != (want != "") {
					t.Errorf("%s, %s: %q belongs to %q, %v, want %q", c.name, order, path, got, ok, want)
				}
				if !ok && p.File != two[path] {
					t.Errorf("%s, %s: two pins have %q as %q, want %q", c.name, order, path, p.File, two[path])
				}
			}
		}
	}
}

// TestCompare: which of two versions is the older one, and which pairs have no order (#952).
func TestCompare(t *testing.T) {
	const none = 9
	for _, c := range []struct {
		eco, a, b string
		want      int
	}{
		{"go", "v1.9.0", "v1.10.0", -1}, {"npm", "1.9.0", "1.10.0", -1},
		{"go", "v1.0.0-rc.1", "v1.0.0", -1}, {"npm", "1.0.0-rc.1", "1.0.0", -1},
		{"npm", "1.0.0-rc.2", "1.0.0-rc.10", -1}, {"npm", "1.0.0-1", "1.0.0-a", -1},
		{"go", "v1.2.3", "v1.2.4-0.20260102030405-0123456789ab", -1}, {"go", "v1.2.4-0.20260102030405-0123456789ab", "v1.2.4", -1},
		{"go", "v0.0.0-20260102030405-ffffffffffff", "v0.0.0-20260102030406-000000000000", -1}, {"go", "v1.9.0", "v2.0.0+incompatible", -1},
		{"go", "v1.0.0", "v1.0.0", 0}, {"npm", "1.0.0", "1.0.0", 0}, {"npm", "1.0.0+a", "1.0.0+b", 0},
		{"npm", "1.9.0 => https://npm.example", "1.10.0 => https://npm.example", -1}, {"go", "v1.9.0 => ../c", "v1.10.0 => ../c", -1},

		{"npm", "1.0.0 => https://npm.example", "1.1.0", none}, {"npm", "1.0.0 => https://a.example", "1.1.0 => https://b.example", none},
		{"npm", "1.0.0 => bundled", "1.0.0", none}, {"npm", "=> file:a", "=> file:a", none}, {"npm", "=> file:a", "1.0.0", none}, {"npm", "", "", none}, {"npm", "", "1.0.0", none},
		{"go", "=> ../c", "=> ../c", none}, {"go", "", "v1.0.0", none},
		{"npm", "1.0", "1.1.0", none}, {"npm", "1", "2", none}, {"npm", "1.0.0rc1", "1.0.0", none}, {"npm", "latest", "1.0.0", none}, {"npm", "v1.0.0", "1.0.0", none},
		{"npm", "01.0.0", "1.0.0", none}, {"npm", "1.0.0-01", "1.0.0", none},
		{"go", "1.0.0", "v1.0.0", none}, {"go", "v1.0", "v1.0.0", none}, {"go", "v1.0.0/go.mod", "v1.1.0/go.mod", none},

		{"cargo", "1.9.0", "1.10.0", -1}, {"cargo", "1.0.0-rc.1", "1.0.0", -1}, {"cargo", "0.18.1+1.9.0", "0.18.1+1.9.1", 0}, {"cargo", "1.9.0 => git+https://a.example", "1.10.0 => git+https://a.example", -1},
		{"cargo", "1.9.0", "1.10.0 => git+https://a.example", none}, {"cargo", "=> path", "=> path", none}, {"cargo", "1.0", "1.0.0", none}, {"cargo", "v1.0.0", "1.0.0", none},

		{"python", "1.0", "1.0", 0}, {"python", "1.0 => /usr/bin", "1.0 => /usr/bin", 0}, {"python", "1.9 => https://a.example", "1.10 => https://a.example", -1},
		{"python", "", "", none}, {"python", "=> /usr/bin", "=> /usr/bin", none}, {"python", "3.14.4 => /usr/bin", "3.14.4 => /x", none}, {"python", "1.9", "1.10 => https://a.example", none},
		{"python", "x", "x", 0}, {"python", "x", "y", none}, {"python", "x", "1.0", none}, // the name of a folder can hold any text
	} {
		for _, swap := range []bool{false, true} {
			a, b, want := c.a, c.b, c.want
			if swap {
				a, b = b, a
				if want != none {
					want = -want
				}
			}
			order, ok := Compare(c.eco, a, b)
			if !ok {
				order += none
			}
			if order != want {
				t.Errorf("%s: %q and %q: %d, want %d", c.eco, a, b, order, want)
			}
		}
	}
}

// #35, #969: only a package that comes from elsewhere is odd without a hash.
func TestNeedsHash(t *testing.T) {
	for _, c := range []struct {
		eco, version string
		want         bool
	}{
		{"go", "v1.0.0", true}, {"go", "v1.0.0 => example.com/fork v1.0.1", true}, {"go", "=> example.com/fork v1.0.1", true},
		{"go", "v1.0.0 => ../fork", false}, {"go", "=> ./fork", false}, {"go", "v1.0.0 => /fork", false},
		{"npm", "1.0.0", true}, {"npm", "", true}, {"npm", "1.0.0 => https://e.example/a.tgz", true}, {"npm", "=> git+ssh://git@github.com/x/a.git#0123", true},
		{"npm", "=> file:lib", false}, {"npm", "1.0.0 => file:lib", false}, {"npm", "=> file:a.tgz", true}, {"npm", "1.0.0 => file:a.tar.gz", true},
		{"npm", "1.0.0 => bundled", false}, {"npm", "=> bundled", false}, {"npm", "=> bundled for node_modules/a", true}, {"npm", "1.0.0 => file:bundled.tgz", true},
		{"npm", "=> file:lib for node_modules/a", false}, {"npm", "=> file:a.tgz for node_modules/a", true}, {"npm", "=> file:x for y.tgz", true}, {"npm", "=> * for node_modules/a", true},
		{"npm", "=> github:x/a#0123", true}, {"npm", "1.0.0 => npm:b", true}, {"npm", "=> file:lib&path:s", false}, {"npm", "=> https://e.example/a.tgz&path:s", true},
		{"cargo", "1.0.0", true}, {"cargo", "1.0.0 => git+https://e.example/a", true}, {"cargo", "1.0.0 => path", true}, {"cargo", "=> path", false},
		{"python", "1.0", true}, {"python", "1.0 => https://e.example/simple", true}, {"python", "=> git+https://e.example/a", true}, {"python", "=> https://e.example/a.zip", true},
		{"python", "1.0 => file:a.whl", true}, {"python", "=> file:.", false}, {"python", "=> file:../a", false},
	} {
		if got := NeedsHash(Pin{Eco: c.eco, Name: "a", Version: c.version}); got != c.want {
			t.Errorf("%s, %q: %v", c.eco, c.version, got)
		}
	}
}

// TestNoFileAccess: the readers see bytes and nothing else. So the package doesn't import what opens a file or a
// connection, or another package of agentbox, which could (#952).
func TestNoFileAccess(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	read := 0
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			read++
			path, _ := strconv.Unquote(i.Path.Value)
			if first, _, _ := strings.Cut(path, "/"); slices.Contains([]string{"os", "net", "syscall", "agentbox"}, first) || path == "io/ioutil" || path == "path/filepath" {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
	if read == 0 {
		t.Fatal(cmp.Or(strings.Join(files, " "), "no files"), "import nothing")
	}
}
