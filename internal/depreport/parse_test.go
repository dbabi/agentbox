package depreport

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

func item(class, why, eco, name, version, from, dir string, added, changed, deleted int64, direct bool, paths ...string) Item {
	return Item{Class: class, Eco: eco, Name: name, Version: version, From: from, Dir: dir, Files: added + changed + deleted, Added: added, Changed: changed, Deleted: deleted,
		Why: why, Direct: direct, Paths: paths}
}

// good is a report of depcheck's with an item of each class and a routine entry of each kind, and the files that it is about. A name in
// it holds a line end, a token and a byte that is no UTF-8.
func good() (*Report, []File) {
	odd := "node_modules/a\nb/ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "mN0pQr/\xff.js"
	r := &Report{V: "agentbox-depreport/v1", By: "depcheck", High: []Item{
		item("drift", "same version, the cached zip differs", "go", "example.com/m", "v1.1.0", "", "vendor/example.com/m", 1, 1, 0, true, "vendor/example.com/m/evil.go", "vendor/example.com/m/m.go"),
		item("drift", "files changed, same version", "python", "requests", "2.32.0", "", ".venv", 0, 1, 1, false, ".venv/bin/r", ".venv/lib/python3/site-packages/requests/api.py"),
		item("anomaly", "downgrade", "npm", "left-pad", "1.2.0", "1.3.0", "package-lock.json", 0, 0, 0, true),
		item("anomaly", "doesn't parse", "npm", "package-lock.json", "", "", "x/package-lock.json", 0, 0, 0, false),
		item("new", "new code", "npm", `!a\u{000A}b`, "", "", `!node_modules/a\u{000A}b`, 1, 0, 0, false, Shown(odd)),
		item("changed", "new version, changed code", "npm", "lodash", "4.17.21", "4.17.20", "node_modules/lodash", 1, 1, 1, true, "node_modules/lodash/a.js", "node_modules/lodash/b.js", "node_modules/lodash/c.js"),
		item("changed", "no reader for it yet", "npm", "yarn.lock", "", "", "yarn.lock", 0, 0, 0, false),
	}, Routine: Routine{Direct: []Item{
		item("", "same as the cached zip", "go", "example.com/two", "v1.0.0", "", "vendor/example.com/two", 2, 1, 1, true),
	}, Rest: []Item{
		item("", "same pins", "go", "go.sum", "", "", "go.sum", 0, 0, 0, false),
		item("", "removed", "npm", "old", "1.0.0", "", "node_modules/old", 0, 0, 2, false),
		item("", "no code changed", "npm", "p", "2.0.0 => https://***@npm.example", "1.0.0", "package-lock.json", 0, 0, 0, false),
	}, Count: 3}}
	npm, golang, venv := &Package{Eco: "npm", Name: "x", Dir: "node_modules/x"}, &Package{Eco: "go", Name: "x", Dir: "vendor/x"}, &Package{Eco: "python", Name: ".venv", Dir: ".venv"}
	return r, []File{
		{Path: ".venv/bin/r", Verb: "delete", Of: venv}, {Path: ".venv/lib/python3/site-packages/requests/api.py", Verb: "change", Of: venv}, {Path: odd, Verb: "add", Of: npm},
		{Path: "node_modules/lodash/a.js", Verb: "add", Of: npm}, {Path: "node_modules/lodash/b.js", Verb: "change", Of: npm}, {Path: "node_modules/lodash/c.js", Verb: "delete", Of: npm},
		{Path: "node_modules/.package-lock.json", Verb: "change", Of: &Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{Path: "node_modules/old/1.js", Verb: "delete", Of: npm}, {Path: "node_modules/old/2.js", Verb: "delete", Of: npm}, {Path: "node_modules/unsure.js", Verb: "change", Of: npm, Unsure: true},
		{Path: "vendor/example.com/m/evil.go", Verb: "add", Of: golang}, {Path: "vendor/example.com/m/m.go", Verb: "change", Of: golang}, {Path: "vendor/example.com/two/1.go", Verb: "add", Of: golang},
		{Path: "vendor/example.com/two/2.go", Verb: "add", Of: golang}, {Path: "vendor/example.com/two/3.go", Verb: "change", Of: golang}, {Path: "vendor/example.com/two/4.go", Verb: "delete", Of: golang},
		{Path: "vendor/modules.txt", Verb: "change", Of: &Package{Eco: "go", Name: "vendor", Dir: "vendor"}},
	}
}

func written(t testing.TB, r *Report) []byte {
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// #35: rootd takes a good report and nothing else. Each bad one differs from the good one in one place.
func TestParse(t *testing.T) {
	r, _ := good()
	text := written(t, r)
	if got, err := Parse(text); err != nil || !reflect.DeepEqual(got, r) || got.Mismatch() != 4 {
		t.Fatalf("a good report: %v, mismatch %d\n%+v\nwant\n%+v", err, got.Mismatch(), got, r)
	}
	for name, change := range map[string]func(r *Report){
		"another version":                  func(r *Report) { r.V = "agentbox-depreport/v2" },
		"the count":                        func(r *Report) { r.By = "count" },
		"a snapshot":                       func(r *Report) { r.Snapshot = "snap_1" },
		"a base":                           func(r *Report) { r.Base = "snap_1" },
		"a failed one":                     func(r *Report) { r.Failed = "exit" },
		"no high":                          func(r *Report) { r.High = nil },
		"no direct":                        func(r *Report) { r.Routine.Direct = nil },
		"a wrong count":                    func(r *Report) { r.Routine.Count++ },
		"a class that isn't one":           func(r *Report) { r.High[0].Class = "tree" },
		"no class":                         func(r *Report) { r.High[0].Class = "" },
		"a why that isn't one":             func(r *Report) { r.High[1].Why = "all is well" },
		"a why of another class":           func(r *Report) { r.High[1].Why = "new code" },
		"a why of a routine entry":         func(r *Report) { r.High[1].Why = "removed" },
		"the item of a failed check":       func(r *Report) { r.High[3].Why = "check failed" },
		"an eco that isn't one":            func(r *Report) { r.High[1].Eco = "pip" },
		"no eco":                           func(r *Report) { r.High[1].Eco = "" },
		"no name":                          func(r *Report) { r.High[1].Name = "" },
		"no dir":                           func(r *Report) { r.High[1].Dir = "" },
		"a go why for npm":                 func(r *Report) { r.High[0].Eco = "npm" },
		"a file more than the kinds":       func(r *Report) { r.High[0].Files++ },
		"an added file more":               func(r *Report) { r.High[0].Added++; r.High[0].Files++ },
		"a file less than none":            func(r *Report) { r.High[0].Added, r.High[0].Changed = 3, -1 },
		"no path":                          func(r *Report) { r.High[1].Paths = nil },
		"a path less":                      func(r *Report) { r.High[0].Paths = r.High[0].Paths[:1] },
		"a path twice":                     func(r *Report) { r.High[0].Paths[1] = r.High[0].Paths[0] },
		"paths out of order":               func(r *Report) { slices.Reverse(r.High[0].Paths) },
		"an absolute path":                 func(r *Report) { r.High[0].Paths[0] = "/vendor/example.com/m/evil.go" },
		"a path out of the workspace":      func(r *Report) { r.High[0].Paths[0] = "../m/evil.go" },
		"a path with an escaped way out":   func(r *Report) { r.High[4].Paths[0] = `!../a\u{000A}b` },
		"a path that isn't clean":          func(r *Report) { r.High[0].Paths[0] = "vendor//example.com/m/evil.go" },
		"the workspace as a path":          func(r *Report) { r.High[0].Paths[0] = "." },
		"an absolute dir":                  func(r *Report) { r.High[1].Dir = "/etc" },
		"a line end in a name":             func(r *Report) { r.High[1].Name = "a\nb" },
		"one in a version":                 func(r *Report) { r.High[1].Version = "1\n2" },
		"one in the version before":        func(r *Report) { r.High[5].From = "1\n2" },
		"one in a path":                    func(r *Report) { r.High[4].Paths[0] = "node_modules/a\nb" },
		"what turns a line around":         func(r *Report) { r.High[1].Name = "a\u202eb" },
		"an escape without its sign":       func(r *Report) { r.High[4].Name = `a\u{000A}b` },
		"an escape of what needs none":     func(r *Report) { r.High[4].Name = `!a\u{0041}b` },
		"an escape of one past a byte":     func(r *Report) { r.High[4].Name = `!a\u{0141}b` },
		"an escape in another form":        func(r *Report) { r.High[4].Name = `!a\u{00000A}b` },
		"an escape that is none":           func(r *Report) { r.High[4].Name = `!a\u{110000}b` },
		"a token in a name":                func(r *Report) { r.High[1].Name = "ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "mN0pQr" },
		"a file of a changed lockfile":     func(r *Report) { r.High[6] = r.High[5]; r.High[6].Why = "no reader for it yet" },
		"classes out of order":             func(r *Report) { r.High[1], r.High[2] = r.High[2], r.High[1] },
		"direct ones last":                 func(r *Report) { r.High[0], r.High[1] = r.High[1], r.High[0] },
		"directories out of order":         func(r *Report) { r.Routine.Rest[0], r.Routine.Rest[1] = r.Routine.Rest[1], r.Routine.Rest[0] },
		"names out of order":               func(r *Report) { r.Routine.Rest[0].Dir = "package-lock.json"; r.Routine.Rest[0].Name = "q" },
		"a routine entry with a class":     func(r *Report) { r.Routine.Rest[0].Class = "changed"; r.Routine.Rest[0].Why = "no reader for it yet" },
		"a routine entry with paths":       func(r *Report) { r.Routine.Rest[1].Paths = []string{"node_modules/old/1.js", "node_modules/old/2.js"} },
		"a direct one among the others":    func(r *Report) { r.Routine.Rest[0].Direct = true },
		"another one among the direct":     func(r *Report) { r.Routine.Direct[0].Direct = false },
		"a routine npm package with files": func(r *Report) { r.Routine.Direct[0].Eco = "npm" },
		"removed, and added":               func(r *Report) { r.Routine.Rest[1].Added++; r.Routine.Rest[1].Files++ },
		"no code changed, and a file":      func(r *Report) { r.Routine.Rest[2].Deleted++; r.Routine.Rest[2].Files++ },
		"links that are gone, and one new": func(r *Report) { r.Routine.Rest[1].Why = Linked; r.Routine.Rest[1].Added++; r.Routine.Rest[1].Files++ },
		"no link that changed":             func(r *Report) { r.High[6].Why = Linked },
		"a copy without a file":            func(r *Report) { r.High[6].Why = Copied },
		"the same of a new module":         func(r *Report) { r.High[4].Why = NoCode },
		"the same of a new version":        func(r *Report) { r.High[5].Why = NoCode },
		"numbers that no int64 holds":      func(r *Report) { r.Routine.Rest[1].Deleted, r.Routine.Rest[1].Files = math.MaxInt64, math.MaxInt64 },
		"one file more than there can be":  func(r *Report) { r.Routine.Rest[1].Deleted, r.Routine.Rest[1].Files = math.MaxInt32+1, math.MaxInt32+1 },
		"the directory above as a path":    func(r *Report) { r.High[0].Paths[0] = ".." },
		"a changed package without a file": func(r *Report) { r.High[1].Changed, r.High[1].Deleted, r.High[1].Files, r.High[1].Paths = 0, 0, 0, nil },
		"a vendored one without a file":    func(r *Report) { r.High[0].Added, r.High[0].Changed, r.High[0].Files, r.High[0].Paths = 0, 0, 0, nil },
		"the same zip, and only deleted": func(r *Report) {
			r.Routine.Direct[0].Added, r.Routine.Direct[0].Changed, r.Routine.Direct[0].Files = 0, 0, 1
		},
		"removed, one added, one changed": func(r *Report) { r.Routine.Rest[1].Added, r.Routine.Rest[1].Changed, r.Routine.Rest[1].Files = 1, 1, 4 },
		"a routine entry's wrong sum":     func(r *Report) { r.Routine.Rest[1].Files++ },
	} {
		r, _ := good()
		change(r)
		if got, err := Parse(written(t, r)); err == nil {
			t.Errorf("%s: taken\n%+v", name, got)
		}
	}
	for name, change := range map[string]func(r *Report){
		"one added file, the same as in the zip": func(r *Report) {
			r.Routine.Direct[0] = item("", SameZip, "go", "a.test/m", "v1.0.0", "", "vendor/a.test/m", 1, 0, 0, true)
		},
		"one added and one changed file": func(r *Report) {
			r.Routine.Direct[0] = item("", SameZip, "go", "a.test/m", "v1.0.0", "", "vendor/a.test/m", 1, 1, 0, true)
		},
		"one changed file of a vendored module": func(r *Report) {
			r.High[0].Added, r.High[0].Files, r.High[0].Paths = 0, 1, r.High[0].Paths[1:]
		},
		"as many files as there can be":          func(r *Report) { r.Routine.Rest[1].Deleted, r.Routine.Rest[1].Files = math.MaxInt32, math.MaxInt32 },
		"a venv that is the workspace":           func(r *Report) { r.High[1].Dir = "." },
		"changed links, and some that are gone":  func(r *Report) { r.High[5].Why, r.Routine.Rest[1].Why = Linked, Linked },
		"another copy of a package":              func(r *Report) { r.High[5].Why = Copied },
		"names that start with an escape's sign": func(r *Report) { r.High[4].Name, r.High[4].Dir, r.High[4].Paths[0] = "!a", "!a", "!../a" },
		"two entries that are alike":             func(r *Report) { r.Routine.Rest = append(r.Routine.Rest, r.Routine.Rest[2]); r.Routine.Count++ },
		"a new module and a new version with no changed file": func(r *Report) {
			r.High[4] = item("new", "no code changed", "go", "a.test/m/sub", "v1.0.0", "", "vendor/a.test/m/sub", 0, 0, 0, false)
			r.High[6] = item("changed", "no code changed", "go", "a.test/n", "v1.1.0", "v1.0.0", "vendor/a.test/n", 0, 0, 0, false)
		},
	} {
		r, _ := good()
		change(r)
		if got, err := Parse(written(t, r)); err != nil || !reflect.DeepEqual(got, r) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(string) string{
		"empty":                    func(string) string { return "" },
		"cut off":                  func(s string) string { return s[:len(s)-1] },
		"two values":               func(s string) string { return s + s },
		"a space":                  func(s string) string { return s + " " },
		"an unknown key":           func(s string) string { return strings.Replace(s, `"by":`, `"x":1,"by":`, 1) },
		"a key twice":              func(s string) string { return strings.Replace(s, `"by":"depcheck"`, `"by":"count","by":"depcheck"`, 1) },
		"a key in another case":    func(s string) string { return strings.Replace(s, `"by":`, `"By":`, 1) },
		"a text for a number":      func(s string) string { return strings.Replace(s, `"files":2`, `"files":"2"`, 1) },
		"a number in another form": func(s string) string { return strings.Replace(s, `"files":2`, `"files":2.0`, 1) },
		"null for no paths":        func(s string) string { return strings.Replace(s, `"direct":true`, `"direct":true,"paths":null`, 1) },
		"a byte that is no UTF-8":  func(s string) string { return strings.Replace(s, "example.com/m", "example.com/\xff", 1) },
		"another order of keys": func(s string) string {
			return strings.Replace(s, `"base":"","snapshot":""`, `"snapshot":"","base":""`, 1)
		},
	} {
		if got, err := Parse([]byte(change(string(text)))); err == nil {
			t.Errorf("%s: taken\n%+v", name, got)
		}
	}
}

// Two items that differ in one field have an order, so the same items always give the same report. Two folders can print alike, for one.
func TestOrder(t *testing.T) {
	a := item(Anomaly, OtherHash, "go", "m", "v1", "v0", "a", 1, 1, 1, false, "x", "y", "z")
	for what, edit := range map[string]func(*Item){
		"class": func(i *Item) { i.Class = Drift }, "why": func(i *Item) { i.Why = NoHash }, "eco": func(i *Item) { i.Eco = "npm" }, "name": func(i *Item) { i.Name = "n" },
		"version": func(i *Item) { i.Version = "v2" }, "from": func(i *Item) { i.From = "" }, "dir": func(i *Item) { i.Dir = "b" }, "direct": func(i *Item) { i.Direct = true },
		"added": func(i *Item) { i.Added, i.Changed = 2, 0 }, "changed": func(i *Item) { i.Changed, i.Deleted = 2, 0 }, "paths": func(i *Item) { i.Paths = []string{"x", "y", "zz"} },
	} {
		b := a
		edit(&b)
		if there, back := Order(a, b), Order(b, a); there == 0 || there != -back {
			t.Errorf("another %s: %d, and %d the other way round", what, there, back)
		}
	}
	if Order(a, a) != 0 {
		t.Error("an item isn't in the place of itself")
	}
}

// #35: a report may have 16 MiB and not a byte more.
func TestParseSize(t *testing.T) {
	r := &Report{V: version, By: "depcheck", High: []Item{{Class: Drift, Eco: "npm", Name: "a", Dir: "node_modules/a", Files: 1, Added: 1, Why: SameVersion}}, Routine: Routine{Direct: []Item{}}}
	r.High[0].Paths = []string{"x"}
	r.High[0].Paths[0] = strings.Repeat("x", 1+MaxReport-len(written(t, r)))
	b := written(t, r)
	if _, err := Parse(b); len(b) != MaxReport || err != nil {
		t.Errorf("%d bytes: %v", len(b), err)
	}
	r.High[0].Paths[0] += "x"
	if _, err := Parse(written(t, r)); err == nil {
		t.Error("a byte more: taken")
	}
}

// #35: nothing is left out: each file of rootd's own list is in one item, or a routine entry counts it. Each case differs from the good
// one in one place.
func TestCovers(t *testing.T) {
	r, files := good()
	in, err := r.Covers(files)
	if want := []int{1, 1, 4, 5, 5, 5, -1, -1, -1, -1, 0, 0, -1, -1, -1, -1, -1}; err != nil || !slices.Equal(in, want) {
		t.Fatalf("a good report: %v, %v, want %v", in, err, want)
	}
	file := func(files []File, path string) *File {
		return &files[slices.IndexFunc(files, func(f File) bool { return f.Path == path })]
	}
	npm := &Package{Eco: "npm", Name: "x", Dir: "node_modules/x"}
	for name, c := range map[string]struct {
		change func(r *Report, files *[]File)
		ok     bool
	}{
		"a path dropped from an item": {func(r *Report, _ *[]File) {
			i := &r.High[5]
			i.Paths, i.Added, i.Files = i.Paths[1:], 0, 2
		}, false},
		"a vendored one dropped": {func(r *Report, _ *[]File) {
			i := &r.High[0]
			i.Paths, i.Added, i.Files = i.Paths[1:], 0, 1
		}, false},
		"a deleted one dropped": {func(r *Report, _ *[]File) {
			i := &r.High[1]
			i.Paths, i.Deleted, i.Files = i.Paths[1:], 0, 1
		}, false},
		"a path in two items": {func(r *Report, _ *[]File) {
			i := &r.High[1]
			i.Paths, i.Added, i.Files = append(i.Paths, "node_modules/lodash/a.js"), 1, 3
		}, false},
		"a file of the first item in another": {func(r *Report, _ *[]File) {
			i := &r.High[1]
			i.Paths, i.Added, i.Files = append(i.Paths, "vendor/example.com/m/evil.go"), 1, 3
		}, false},
		"a file that didn't change": {func(r *Report, _ *[]File) { r.High[1].Paths[0] = ".venv/bin/other" }, false},
		"another verb":              {func(r *Report, _ *[]File) { r.High[1].Added, r.High[1].Deleted = 1, 0 }, false},
		"a routine file less":       {func(r *Report, _ *[]File) { r.Routine.Direct[0].Added--; r.Routine.Direct[0].Files-- }, false},
		"a routine file more":       {func(r *Report, _ *[]File) { r.Routine.Direct[0].Changed++; r.Routine.Direct[0].Files++ }, false},
		"a removed file less":       {func(r *Report, _ *[]File) { r.Routine.Rest[1].Deleted--; r.Routine.Rest[1].Files-- }, false},
		"one more changed file": {func(_ *Report, fs *[]File) {
			*fs = append(*fs, File{Path: "node_modules/x/1.js", Verb: "add", Of: npm})
		}, false},
		"one that rootd couldn't compare": {func(_ *Report, fs *[]File) {
			*fs = append(*fs, File{Path: "node_modules/x/1.js", Verb: "change", Of: npm, Unsure: true})
		}, true},
		"a vendored one that rootd couldn't compare": {func(_ *Report, fs *[]File) { file(*fs, "vendor/example.com/two/3.go").Unsure = true }, true},
		"which depcheck found to be the same": {func(r *Report, fs *[]File) {
			file(*fs, "vendor/example.com/two/3.go").Unsure = true
			r.Routine.Direct[0].Changed, r.Routine.Direct[0].Files = 0, 3
		}, true},
		"npm's own list in a package": {func(_ *Report, fs *[]File) {
			*fs = append(*fs, File{Path: "node_modules/x/.package-lock.json", Verb: "add", Of: npm})
		}, false},
		"go's own list in a package": {func(_ *Report, fs *[]File) {
			*fs = append(*fs, File{Path: "vendor/x/modules.txt", Verb: "add", Of: &Package{Eco: "go", Name: "x", Dir: "vendor/x"}})
		}, false},
		"a file of the npm package vendor that is called as go's list": {func(_ *Report, fs *[]File) {
			*fs = append(*fs, File{Path: "node_modules/vendor/modules.txt", Verb: "add", Of: &Package{Eco: "npm", Name: "vendor", Dir: "node_modules/vendor"}})
		}, false},
		"two files that print alike": {func(_ *Report, fs *[]File) {
			*fs = append(*fs, File{Path: "node_modules/a\\u{000A}", Verb: "delete", Of: npm}, File{Path: "node_modules/ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "mN0pQr", Verb: "delete", Of: npm},
				File{Path: "node_modules/ghp_" + strings.Repeat("xB3dE6gH9k", 3) + "mN0pQr", Verb: "delete", Of: npm})
			// so the numbers fit
		}, false},
	} {
		r, files := good()
		c.change(r, &files)
		if name == "two files that print alike" {
			r.Routine.Rest[1].Deleted, r.Routine.Rest[1].Files = 5, 5
		}
		if _, err := r.Covers(files); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// #35: the report of a check that failed is the count of the same files, with one item more, which is the same whatever failed.
func TestFail(t *testing.T) {
	_, files := good()
	r := Count("snap_1", "snap_2", files)
	var lines []string
	for _, i := range r.High {
		lines = append(lines, fmt.Sprintf("%s %s %s %d %d %d", i.Class, i.Eco, i.Dir, i.Added, i.Changed, i.Deleted))
	}
	want := []string{"tree python .venv 0 1 1", "tree npm node_modules 0 1 0", "tree npm node_modules/x 2 2 3", "tree go vendor 0 1 0", "tree go vendor/x 3 2 1"}
	if !slices.Equal(lines, want) || r.Mismatch() != 0 || r.By != "count" || r.Base != "snap_1" || r.Snapshot != "snap_2" {
		t.Errorf("%q\nwant %q\n%+v", lines, want, r)
	}
	count := slices.Clone(r.High)
	digests := map[string]bool{}
	for _, why := range []string{"exit", "timeout", "size", "schema"} {
		r := Count("snap_1", "snap_2", files)
		r.Fail(why)
		d, err := r.Digest()
		if digests[d] = true; err != nil || r.Failed != why || r.Mismatch() != 1 || !reflect.DeepEqual(r.High[0], Item{Class: "anomaly", Name: "depcheck", Why: "check failed"}) || !reflect.DeepEqual(r.High[1:], count) {
			t.Errorf("%s: %v\n%+v", why, err, r)
		}
	}
	if len(digests) != 4 {
		t.Errorf("%d digests of four reports", len(digests))
	}
}

// #955: a venv is one package, although only a part of its files is Loose.
func TestCountOfVenv(t *testing.T) {
	v := Venvs{".venv": true}
	var files []File
	for _, p := range []string{".venv/bin/x", ".venv/lib/site-packages/y.py", ".venv/lib/site-packages/a/z.py"} {
		of, in := v.Package(p, false)
		if !in {
			t.Fatal(p)
		}
		files = append(files, File{Path: p, Verb: "add", Of: &of})
	}
	if files[0].Of.Loose == files[1].Of.Loose {
		t.Fatal("both files are the same kind")
	}
	got := Count("", "snap_1", files).High
	if len(got) != 2 || got[0].Dir != ".venv" || got[0].Added != 2 || got[1].Name != "a" || got[1].Added != 1 {
		t.Errorf("%+v", got)
	}
}

// FuzzReport: whatever depcheck prints, rootd refuses it or gets a report that keeps every rule (#35), or an answer about the git dirs that
// does (#964). The rules are told here again.
func FuzzReport(f *testing.F) {
	r, files := good()
	text := written(f, r)
	empty := written(f, &Report{V: version, By: "depcheck", High: []Item{}, Routine: Routine{Direct: []Item{}}})
	for _, s := range [][]byte{text, empty} {
		if _, err := Parse(s); err != nil {
			f.Fatalf("a good report: %v\n%s", err, s)
		}
		f.Add(s)
	}
	f.Add(text[:len(text)/2])
	f.Add(bytes.Repeat(text, 3))
	f.Add(bytes.Replace(text, []byte(`"files":2`), []byte(`"files":2,"files":2`), 1))
	f.Add([]byte(strings.Repeat(`{"high":[`, 10_000)))
	h, dirs := goodHistory()
	hist := encoded(f, h)
	if _, err := ParseHistory(hist, dirs); err != nil {
		f.Fatalf("a good answer about the git dirs: %v\n%s", err, hist)
	}
	f.Add(hist)
	f.Add(bytes.Replace(hist, []byte(`"notShown":1`), []byte(`"notShown":1,"x":1`), 1))
	f.Add(bytes.Replace(hist, []byte(`"commits":3`), []byte(`"commits":-3`), 1))
	f.Fuzz(func(t *testing.T, b []byte) {
		if h, err := ParseHistory(b, dirs); (h == nil) == (err == nil) {
			t.Fatalf("%+v and %v", h, err)
		} else if h != nil {
			if len(b) > 16<<20 || !bytes.Equal(encoded(t, h), b) || len(h.Dirs) != 2 || h.Dirs[0].Dir != ".git" || h.Dirs[1].Dir != "site/.git" || h.NotShown < 0 {
				t.Fatalf("%+v", h)
			}
			for _, d := range h.Dirs {
				if d.Unread != "" {
					continue
				}
				if min(d.Alone.Commits, d.Other.Commits, d.Covered, d.More) < 0 || int64(len(d.Left))+d.More > d.Alone.Commits+d.Other.Commits || len(d.Left) > 10_000 {
					t.Fatalf("%+v", d)
				}
				for _, s := range []string{d.Alone.Text, d.Other.Text} {
					if s != "" && !strings.HasSuffix(s, "\n") || strings.ContainsFunc(s, func(r rune) bool { return r != '\n' && !unicode.IsPrint(r) }) {
						t.Fatalf("%q", s)
					}
				}
			}
		}
		r, err := Parse(b)
		if err != nil {
			if r != nil {
				t.Fatal("a report beside an error")
			}
			return
		}
		if len(b) > 16<<20 || !bytes.Equal(written(t, r), b) || r.By != "depcheck" || r.Failed != "" || r.Routine.Count != int64(len(r.Routine.Rest)) {
			t.Fatalf("%+v", r)
		}
		shown := func(s string) {
			if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return unicode.IsControl(r) || !unicode.IsPrint(r) }) || strings.Contains(s, `\u{`) && s[0] != '!' {
				t.Fatalf("%q", s)
			}
		}
		number := map[string]int{"drift": 0, "anomaly": 1, "new": 2, "changed": 3}
		last := []int{-1, 0}
		for _, i := range r.High {
			n, ok := number[i.Class]
			at := []int{n, 1}
			if i.Direct {
				at[1] = 0
			}
			if !ok || slices.Compare(last, at) > 0 || i.Why == "check failed" || i.Added+i.Changed+i.Deleted != int64(len(i.Paths)) || i.Files != int64(len(i.Paths)) || min(i.Added, i.Changed, i.Deleted) < 0 {
				t.Fatalf("%+v after %v", i, last)
			}
			last = at
			for n, p := range i.Paths {
				if shown(p); p == "" || p[0] == '/' || strings.HasPrefix(p, "../") || path.Clean(p) != p || n > 0 && i.Paths[n-1] >= p {
					t.Fatalf("the path %q", p)
				}
			}
		}
		for _, i := range slices.Concat(r.High, r.Routine.Direct, r.Routine.Rest) {
			for _, s := range []string{i.Name, i.Version, i.From, i.Dir} {
				shown(s)
			}
		}
		r.Covers(files) // of other files: it only must not panic
	})
}
