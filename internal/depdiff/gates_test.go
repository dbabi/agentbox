package depdiff

import (
	"archive/zip"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/proxy/gocache/goproxytest"
)

// trees puts was and now on the disk, and returns the report of the two as show prints it.
func trees(t *testing.T, cache string, was, now files) string {
	t.Helper()
	base, snap := t.TempDir(), t.TempDir()
	was.put(t, base)
	now.put(t, snap)
	return show(report(t, base, snap, cache, was, now))
}

// two is the module of the gates: a task vendors its second package after its first one.
var two = goproxytest.Module{Path: "example.com/two", Version: "v1.0.0", Files: map[string]string{
	"go.mod": "module example.com/two\n\ngo 1.26\n", "one/one.go": "package one\n", "two/two.go": "package two\n", "two/more.go": "package two\n\nconst More = 1\n"}}

// A-G17 (a): an edited vendored file is the first item, before a downgrade and a new package. And two clears in a row: the first accepts a
// pin with no code, the second still shows the code when it comes. (c), a second package of a module that was there, is routine beside both.
func TestVendoredEdit(t *testing.T) {
	m := goproxytest.Module{Path: "example.com/m", Version: "v1.1.0", Files: map[string]string{"go.mod": "module example.com/m\n\ngo 1.26\n", "m.go": "package m\n"}}
	cache, sum := cached(t, two, m)
	req := func(lines ...string) files { return files{"go.mod": gomod(lines...)} }
	base := files{"go.sum": sum("example.com/two v1.0.0"), "vendor/modules.txt": modules("example.com/two v1.0.0: example.com/two/one"),
		"package-lock.json": npm("node_modules/b 2.0.0 2")}.with(req("require example.com/two v1.0.0"), vendored(two, "one"))

	const edited = "vendor/example.com/two/one/one.go"
	want := "drift, 1 changed (same version, the cached zip differs): go example.com/two v1.0.0, vendor/example.com/two: " + edited + "\n" +
		"anomaly (downgrade): npm b 2.0.0 to 1.0.0, package-lock.json\n" +
		"new, 1 added (new code): npm a 1.0.0, node_modules/a: node_modules/a/x.js\n"
	if got := trees(t, cache, base, base.with(files{edited: "package one // planted\n", "package-lock.json": npm("node_modules/a 1.0.0 1", "node_modules/b 1.0.0 3"), "node_modules/a/x.js": "a"})); got != want {
		t.Errorf("(a): got\n%s\nwant\n%s", got, want)
	}

	pinned := base.with(files{"go.sum": sum("example.com/two v1.0.0", "example.com/m v1.1.0"), "vendor/modules.txt": modules("example.com/two v1.0.0: example.com/two/one example.com/two/two")},
		req("require example.com/two v1.0.0", "require example.com/m v1.1.0"), vendored(two, "two"))
	const second = "routine, 2 added (same as the cached zip): go example.com/two v1.0.0, vendor/example.com/two\n"
	if got, want := trees(t, cache, base, pinned), "routine (no code changed): go example.com/m v1.1.0, go.mod\n"+second; got != want {
		t.Errorf("the first clear: got\n%s\nwant\n%s", got, want)
	}
	coded := pinned.with(vendored(m, ""), files{"vendor/modules.txt": modules("example.com/two v1.0.0: example.com/two/one example.com/two/two", "example.com/m v1.1.0: example.com/m")})
	want = "new, 1 added (new code, same as the cached zip): go example.com/m v1.1.0, vendor/example.com/m: vendor/example.com/m/m.go\n"
	if got := trees(t, cache, pinned, coded); got != want {
		t.Errorf("the second clear: got\n%s\nwant\n%s", got, want)
	}

	// (c): the same files are drift once the zip isn't whole any more
	blobs, err := filepath.Glob(filepath.Join(cache, "blobs", "*"))
	if err != nil {
		t.Fatal(err)
	}
	for _, blob := range blobs {
		if strings.HasPrefix(first(blob), "example.com/two@v1.0.0/") {
			flip(t, blob, "example.com/two@v1.0.0/one/one.go")
		}
	}
	want = "drift, 2 added (same version, no cached zip): go example.com/two v1.0.0, vendor/example.com/two: vendor/example.com/two/two/more.go vendor/example.com/two/two/two.go\n" +
		"routine (no code changed): go example.com/m v1.1.0, go.mod\n"
	if got := trees(t, cache, base, pinned); got != want {
		t.Errorf("a damaged zip: got\n%s\nwant\n%s", got, want)
	}
	bare := base.with(files{"go.sum": gone})
	want = "drift, 2 added (files changed, same version): go example.com/two v1.0.0, vendor/example.com/two: vendor/example.com/two/two/more.go vendor/example.com/two/two/two.go\n"
	if got := trees(t, cache, bare, bare.with(vendored(two, "two"), files{"vendor/modules.txt": pinned["vendor/modules.txt"]})); got != want {
		t.Errorf("a damaged zip and no hash: got\n%s\nwant\n%s", got, want)
	}
}

// #35: new code of a vendored module is routine only in a version that somebody was asked about, and so is its Go version. One clear can bring
// the pin and a later one the code, so this goes every way of clears without an item, from a tree with one package of a module, and looks for
// code of the next version, and for code that go compiles for another Go version than its module has. On the way an item names each version
// that modules.txt gives code for the first time.
func TestNobodyAsked(t *testing.T) {
	module := func(version string) goproxytest.Module {
		return goproxytest.Module{Path: "example.com/m", Version: version, Files: map[string]string{"go.mod": "module example.com/m\n\ngo 1.26\n",
			"m.go": "package m // " + version + "\n", "sub/sub.go": "package sub // " + version + "\n"}}
	}
	code := []goproxytest.Module{module("v1.0.0"), module("v1.1.0")}
	cache, sum := cached(t, code...)
	lists := []string{"", modules("example.com/m v1.0.0: example.com/m"), modules("example.com/m v1.0.0: example.com/m example.com/m/sub"), modules("example.com/m v1.1.0: example.com/m example.com/m/sub"),
		modules("example.com/m v1.1.0: example.com/m/x"), strings.Replace(modules("example.com/m v1.0.0: example.com/m example.com/m/sub"), "go 1.26", "go 1.21", 1),
		modules("example.com/m v1.0.0: example.com/m", "example.com/m v1.1.0: example.com/m/sub")}
	versions := []string{"", "v1.0.0", "v1.0.0", "v1.1.0", "v1.1.0", "v1.0.0", ""} // of the module in each, "" for none or two

	type tree struct{ pin, list, m, sub int } // the version in go.mod, the modules.txt, and the version of the code of each package, 0 for none
	dirs := map[tree]string{}
	for pin := 1; pin <= 2; pin++ {
		for list := range lists {
			for m := range 3 {
				for sub := range 3 {
					w := files{"go.mod": gomod("require example.com/m " + code[pin-1].Version), "go.sum": sum("example.com/m v1.0.0", "example.com/m v1.1.0")}
					if list > 0 {
						w["vendor/modules.txt"] = lists[list]
					}
					if m > 0 {
						w = w.with(vendored(code[m-1], ""))
					}
					if sub > 0 {
						w = w.with(vendored(code[sub-1], "sub"))
					}
					dir := t.TempDir()
					w.put(t, dir)
					dirs[tree{pin, list, m, sub}] = dir
				}
			}
		}
	}

	start := tree{1, 1, 1, 0}
	from, found := map[tree]tree{start: start}, false
	for next := []tree{start}; len(next) > 0; {
		was := next[0]
		next = next[1:]
		for now, dir := range dirs {
			if _, seen := from[now]; seen {
				continue
			}
			r, err := Report(dirs[was], dir, cache)
			if err != nil {
				t.Fatal(err)
			}
			if v := versions[now.list]; v != "" && now.m+now.sub > 0 && (versions[was.list] != v || was.m+was.sub == 0) &&
				!slices.ContainsFunc(r.High, func(i depreport.Item) bool { return i.Name == "example.com/m" && i.Version == v }) {
				t.Errorf("from %v to %v no item names %s", was, now, v)
			}
			if len(r.High) > 0 {
				continue
			}
			from[now], next, found = was, append(next, now), found || now == tree{1, 2, 1, 1}
			if now.m == 2 || now.sub == 2 || now.list == 5 && now.m+now.sub > 0 || now.sub > 0 && !strings.Contains(lists[now.list], "/sub") {
				way := fmt.Sprint(now)
				for at := now; at != start; at = from[at] {
					way = fmt.Sprint(from[at], " to ", way)
				}
				t.Errorf("nobody is asked about %s", way)
			}
		}
	}
	if !found {
		t.Error("the second package in the version of the first one isn't routine")
	}
	t.Logf("%d of %d trees without an item", len(from), len(dirs))
}

// #35: the hash of that version too. One clear can take it out of the go.sum and a later one bring that of another zip, or a second go.sum of a
// workspace can bring it, and the first one lose its own. So this goes every way of clears without an item as well, and looks for a go.sum with
// the hash of the other zip, and for code of it.
func TestNobodyAskedForHash(t *testing.T) {
	module := func(text string) goproxytest.Module {
		return goproxytest.Module{Path: "example.com/m", Version: "v1.0.0", Files: map[string]string{"go.mod": "module example.com/m\n\ngo 1.26\n", "m.go": "package m\n", "sub/sub.go": text}}
	}
	first, other := module("package sub\n"), module("package sub // of the other zip\n")
	cache, sum, ofOther := cachedBoth(t, first, other)
	sums := []string{sum, strings.SplitAfter(sum, "\n")[1], "", ofOther} // the second one has only the hash of the go.mod

	// whether it is a workspace, the module's go.sum and that of a directory beside it, whether its go.mod requires the vendored one, and whose
	// second package it has, 0 for none
	type tree struct{ space, sum, beside, mod, sub int }
	const whole, none, ofOtherZip = 0, 2, 3 // of sums
	dirs := map[tree]string{}
	for at, text := range sums {
		for beside, more := range sums {
			for mod, line := range []string{"", "require example.com/m v1.0.0"} {
				for sub, m := range []goproxytest.Module{{}, first, other} {
					list := modules("example.com/m v1.0.0: example.com/m")
					if sub > 0 {
						list = modules("example.com/m v1.0.0: example.com/m example.com/m/sub")
					}
					w := files{"vendor/modules.txt": list}.with(vendored(first, ""), vendored(m, "sub"))
					if beside == none {
						dirs[tree{0, at, beside, mod, sub}] = t.TempDir()
						w.with(files{"go.mod": gomod(line), "go.sum": text}).put(t, dirs[tree{0, at, beside, mod, sub}])
					}
					dirs[tree{1, at, beside, mod, sub}] = t.TempDir()
					w.with(files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod(line), "app/go.sum": text, "x/go.sum": more, "vendor/modules.txt": "## workspace\n" + list}).put(t, dirs[tree{1, at, beside, mod, sub}])
				}
			}
		}
	}
	start := tree{0, whole, none, 1, 0}
	seen := map[tree]bool{start: true}
	for next := []tree{start}; len(next) > 0; next = next[1:] {
		for now, dir := range dirs {
			if seen[now] {
				continue
			}
			r, err := Report(dirs[next[0]], dir, cache)
			if err != nil {
				t.Fatal(err)
			}
			if len(r.High) > 0 {
				continue
			}
			seen[now], next = true, append(next, now)
			if now.sum == ofOtherZip || now.beside == ofOtherZip || now.sub == 2 {
				t.Errorf("nobody is asked about the other zip on the way to %v, the last step from %v", now, next[0])
			}
		}
	}
	for _, now := range []tree{{0, whole, none, 1, 1}, {1, whole, none, 1, 1}} {
		if !seen[now] {
			t.Errorf("the second package of the first zip isn't routine in %v", now)
		}
	}
	t.Logf("%d of %d trees without an item", len(seen), len(dirs))
}

// flip changes one byte of the file name in the zip at blob.
func flip(t *testing.T, blob, name string) {
	t.Helper()
	z, err := zip.OpenReader(blob)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	b, err := os.ReadFile(blob)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range z.File {
		if f.Name == name {
			at, err := f.DataOffset()
			if err != nil {
				t.Fatal(err)
			}
			b[at+int64(f.CompressedSize64)/2] ^= 0xFF // the first byte of it can change and give the same text
			if err := os.WriteFile(blob, b, 0o644); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("the zip has no %s", name)
}

// The proxy can drop a module while the check runs, after its zip was hashed for another vendor/. Then no zip vouches for its files.
func TestZipGone(t *testing.T) {
	cache, sum := cached(t, two)
	z := zips{dir: filepath.Join(cache, "blobs")}
	hash := strings.Fields(sum("example.com/two v1.0.0"))[2]
	f, _, err := z.find("example.com/two v1.0.0", hash)
	if f == nil || err != nil {
		t.Fatalf("got %v, %v, want the zip", f, err)
	}
	f.Close()
	if err := os.RemoveAll(z.dir); err != nil {
		t.Fatal(err)
	}
	if f, _, err := z.find("example.com/two v1.0.0", hash); f != nil || err != nil {
		t.Errorf("without its file: got %v, %v, want none", f, err)
	}
}

// #35: a vendored file with the right bytes has nothing else from its zip: not a second link, which makes another file change with it,
// and no attribute.
func TestVendoredMetadata(t *testing.T) {
	cache, sum := cached(t, two)
	base := files{"go.mod": gomod("require example.com/two v1.0.0"), "go.sum": sum("example.com/two v1.0.0"), "vendor/modules.txt": modules("example.com/two v1.0.0: example.com/two/one example.com/two/two")}.with(vendored(two, "one"))
	const at, routine = "vendor/example.com/two/two/two.go", "routine, 1 added (same as the cached zip): go example.com/two v1.0.0, vendor/example.com/two\n"
	const drift = "drift, 1 added (files changed, same version): go example.com/two v1.0.0, vendor/example.com/two: " + at + "\n"
	now := base.with(files{at: two.Files["two/two.go"]})
	for _, c := range []struct {
		name string
		edit func(string) error
		want string
	}{
		{"plain", func(string) error { return nil }, routine},
		{"a second link", func(p string) error { return os.Link(p, filepath.Join(t.TempDir(), "x")) }, drift},
		{"an attribute", func(p string) error { return unix.Setxattr(p, "user.a", []byte("v"), 0) }, drift},
		{"setuid", func(p string) error { return os.Chmod(p, 0o644|os.ModeSetuid) }, drift},
		{"setgid", func(p string) error { return os.Chmod(p, 0o644|os.ModeSetgid) }, drift},
		{"its owner can run it", func(p string) error { return os.Chmod(p, 0o744) }, drift},
		{"its group can run it", func(p string) error { return os.Chmod(p, 0o654) }, drift},
		{"all others can run it", func(p string) error { return os.Chmod(p, 0o645) }, drift},
		{"all can write it", func(p string) error { return os.Chmod(p, 0o666) }, routine},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "an attribute" && runtime.GOOS != "linux" {
				t.Skip("wsfs reads extended attributes on Linux only")
			}
			was, snap := t.TempDir(), t.TempDir()
			base.put(t, was)
			now.put(t, snap)
			if err := c.edit(filepath.Join(snap, at)); errors.Is(err, unix.ENOTSUP) {
				t.Skip("this filesystem has no extended attributes")
			} else if err != nil {
				t.Fatal(err)
			}
			if got := show(report(t, was, snap, cache, base, now)); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

// app is what "npm install" of an app makes: n dependencies with a hash and 100 files each, which hold marker.
func app(n int, marker string) files {
	w := files{}
	entries := []string{`"": {"name": "app", "dependencies": {"gate-app-50": "1.0.0"}}`,
		fmt.Sprintf(`"node_modules/gate-app-50": {"version": "1.0.0", "resolved": "https://me:secret@e.example/gate-app-50.tgz", "integrity": "sha512-%s"}`, digest(100, 64))}
	names := []string{"gate-app-50"}
	for i := range n {
		names = append(names, fmt.Sprintf("dep-%02d", i))
		entries = append(entries, fmt.Sprintf("node_modules/dep-%02d 1.0.%d %d", i, i, i+1))
	}
	for _, name := range names {
		for i := range 100 {
			w[fmt.Sprintf("node_modules/%s/f%02d.js", name, i)] = marker + name
		}
	}
	w["package-lock.json"], w["package.json"], w["node_modules/.package-lock.json"] = npm(entries...), `{"dependencies": {"gate-app-50": "1.0.0"}}`, "{}"
	return w
}

// A-G17 (d), and the 5,000 files: an install of 50 packages is one item for each, and the one planted file of the next task the first and
// only one. The report holds no text of a file and no password.
func TestInstall(t *testing.T) {
	const marker = "MARKER-4711 "
	cache, base, now := t.TempDir(), files{"x": "x"}, app(50, marker)
	got := trees(t, cache, base, now)
	lines := strings.Split(strings.TrimSpace(got), "\n")
	item := regexp.MustCompile(`^new(, direct)?, 100 added \(new code\): npm (\S+) (\S+)( => https://\*\*\*@e\.example/gate-app-50\.tgz)?, node_modules/(\S+): node_modules/\S+/f00\.js .* node_modules/\S+/f99\.js$`)
	var names []string
	for i, l := range lines {
		m := item.FindStringSubmatch(l)
		if m == nil || m[2] != m[5] || (m[1] != "") != (i == 0) || (m[4] != "") != (i == 0) {
			t.Fatalf("line %d: %.300s", i, l)
		}
		names = append(names, m[2])
	}
	want := []string{"gate-app-50"}
	for i := range 50 {
		want = append(want, fmt.Sprintf("dep-%02d", i))
	}
	if !slices.Equal(names, want) {
		t.Errorf("the packages are %q, want %q", names, want)
	}
	if strings.Contains(got, strings.TrimSpace(marker)) || strings.Contains(got, "secret") {
		t.Error("the report has a text of a file, or a password")
	}

	planted := now.with(files{"node_modules/dep-07/f42.js": "planted"})
	if got, want := trees(t, cache, now, planted), "drift, 1 changed (files changed, same version): npm dep-07 1.0.7, node_modules/dep-07: node_modules/dep-07/f42.js\n"; got != want {
		t.Errorf("a planted file: got\n%s\nwant\n%s", got, want)
	}
}

// A-G17 (e): 5000 new pins are routine, and all of them are there. A new module that the project imports comes before one that it doesn't.
func TestManyPins(t *testing.T) {
	module := func(path string) goproxytest.Module {
		return goproxytest.Module{Path: path, Version: "v1.0.0", Files: map[string]string{"go.mod": "module " + path + "\n\ngo 1.26\n", "x.go": "package x\n"}}
	}
	early, late := module("example.com/a"), module("example.com/z")
	cache, sum := cached(t, early, late)
	var pins []string
	var want strings.Builder
	want.WriteString("new, direct, 1 added (new code, same as the cached zip): go example.com/z v1.0.0, vendor/example.com/z: vendor/example.com/z/x.go\n" +
		"new, 1 added (new code, same as the cached zip): go example.com/a v1.0.0, vendor/example.com/a: vendor/example.com/a/x.go\n")
	for i := range 5000 {
		pins = append(pins, fmt.Sprintf("node_modules/p%04d 1.0.0 %d", i, i%200+1))
		fmt.Fprintf(&want, "routine (no code changed): npm p%04d 1.0.0, package-lock.json\n", i)
	}
	base := files{"main.go": "package main\n\nimport _ \"example.com/z\"\n"}
	now := base.with(vendored(early, ""), vendored(late, ""), files{"package-lock.json": npm(pins...), "go.mod": gomod("require example.com/a v1.0.0", "require example.com/z v1.0.0"),
		"go.sum": sum("example.com/a v1.0.0", "example.com/z v1.0.0"), "vendor/modules.txt": modules("example.com/a v1.0.0: example.com/a", "example.com/z v1.0.0: example.com/z")})
	if got := trees(t, cache, base, now); got != want.String() {
		t.Errorf("got\n%.2000s\nwant\n%.2000s", got, want.String())
	}
}

// A-G17 (f): four odd lockfiles, each one item of its own. The last three also hold a normal upgrade, which is routine.
func TestOddPins(t *testing.T) {
	const good = "node_modules/good 1.0.0 9"
	base := files{"package-lock.json": npm("node_modules/a 1.2.0 1", good)}
	const upgrade = "routine (no code changed): npm good 1.0.0 to 1.1.0, package-lock.json\n"
	const better = "node_modules/good 1.1.0 8"
	for _, r := range []row{
		{"cut off", base, files{"package-lock.json": base["package-lock.json"][:120]}, "anomaly (doesn't parse): npm package-lock.json, package-lock.json\n"},
		{"a downgrade", base, files{"package-lock.json": npm("node_modules/a 1.1.0 3", better)}, "anomaly (downgrade): npm a 1.2.0 to 1.1.0, package-lock.json\n" + upgrade},
		{"another hash", base, files{"package-lock.json": npm("node_modules/a 1.2.0 3", better)}, "anomaly (same version, other hash): npm a 1.2.0, package-lock.json\n" + upgrade},
		{"no hash", base, files{"package-lock.json": npm("node_modules/a 1.3.0 0", better)}, "anomaly (no hash): npm a 1.2.0 to 1.3.0, package-lock.json\n" + upgrade},
	} {
		r.check(t, t.TempDir())
	}
}

// #35: a lockfile in a subdirectory that nobody can read adds one item, and changes no other.
func TestBrokenInSubdirectory(t *testing.T) {
	cache, sum := cached(t, two)
	base := files{"go.mod": gomod("require example.com/two v1.0.0"), "go.sum": sum("example.com/two v1.0.0"), "vendor/modules.txt": modules("example.com/two v1.0.0: example.com/two/one"),
		"package-lock.json": npm("node_modules/a 1.0.0 1", "node_modules/b 1.0.0 2", "node_modules/c 1.0.0 3"), "node_modules/a/x.js": "a", "node_modules/b/x.js": "b", "node_modules/c/x.js": "c"}.with(vendored(two, "one"))
	now := base.with(vendored(two, "two"), files{"node_modules/a/x.js": "planted", "node_modules/b/x.js": "older", "node_modules/c/x.js": "newer", "node_modules/d/x.js": "d", "yarn.lock": "x",
		"package-lock.json": npm("node_modules/a 1.0.0 1", "node_modules/b 0.9.0 5", "node_modules/c 1.1.0 6", "node_modules/d 1.0.0 7")})
	whole := trees(t, cache, base, now)
	if n := strings.Count(whole, "\n"); n != 6 || strings.Contains(whole, "x/package-lock.json") {
		t.Fatalf("without it there are %d lines, want one of each class, a lockfile with no reader and a routine one:\n%s", n, whole)
	}
	const deep = 10_000
	for _, text := range []string{npm("node_modules/x 1.0.0 1")[:60], `{"lockfileVersion": 3, "x": ` + strings.Repeat("[", deep) + strings.Repeat("]", deep) + "}"} {
		got := trees(t, cache, base, now.with(files{"x/package-lock.json": text}))
		var others []string
		for l := range strings.Lines(got) {
			if l != "anomaly (doesn't parse): npm package-lock.json, x/package-lock.json\n" {
				others = append(others, l)
			}
		}
		if strings.Join(others, "") != whole || strings.Count(got, "\n") != strings.Count(whole, "\n")+1 {
			t.Errorf("with %.40q...: got\n%s\nwant one more line than\n%s", text, got, whole)
		}
	}
}

// #35: a file that can't be read ends the run: nobody knows then whether it changed, or whether it is as in the zip of its module.
func TestCantRead(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	cache, sum := cached(t, two)
	was := files{"go.mod": gomod("require example.com/two v1.0.0"), "go.sum": sum("example.com/two v1.0.0"), "vendor/modules.txt": modules("example.com/two v1.0.0: example.com/two/one"), "node_modules/a/x.js": "a\n"}
	check := func(rel string, was, now files) {
		base, snap := t.TempDir(), t.TempDir()
		was.put(t, base)
		now.put(t, snap)
		for _, dir := range []string{base, snap} {
			if err := os.Chmod(filepath.Join(dir, rel), 0); err != nil && !(dir == base && errors.Is(err, fs.ErrNotExist)) {
				t.Fatal(err)
			}
		}
		if r, err := Report(base, snap, cache); !errors.Is(err, fs.ErrPermission) {
			t.Errorf("%s: %v and the report %+v", rel, err, r)
		}
	}
	check("node_modules/a/x.js", was, was)
	check("vendor/example.com/two/one/one.go", was, was.with(vendored(two, "one")))
	asInSnapshots(t) // so the package.json didn't change, and only the search for the version reads it (#1068)
	was = files{"yarn.lock": yarnLock("a 1.0.0 1")}.with(unpacked("node_modules/a", "1.0.0", "a"))
	check("node_modules/a/package.json", was, was.with(files{"node_modules/a/index.js": "edited"}))
}

// #35: the limits of one run. The files nearest the root come first, and what is past a limit is said, each file of it.
func TestLimits(t *testing.T) {
	goSum := func(i int) string { return fmt.Sprintf("example.com/m%d v1.0.0 h1:%s\n", i, digest(1, 32)) }
	t.Run("2001 files", func(t *testing.T) {
		now := files{"zz/go.sum": goSum(0), "a/a/go.sum": goSum(1)}
		for i := range maxFiles - 1 {
			now[fmt.Sprintf("l%04d/go.sum", i)] = goSum(i)
		}
		got := trees(t, t.TempDir(), files{}, now)
		over, rest, _ := strings.Cut(got, "\n")
		if over != "anomaly (over the limit of one run): go go.sum, a/a/go.sum" || strings.Count(rest, "routine (same pins): go go.sum, ") != maxFiles || strings.Count(rest, "\n") != maxFiles {
			t.Errorf("got %.2000s", got)
		}
	})
	t.Run("64 MiB", func(t *testing.T) {
		big := func(size int) string {
			const head, tail = `{"lockfileVersion": 3, "packages": {"": {}}, "x": "`, `"}`
			return head + strings.Repeat("x", size-len(head+tail)) + tail
		}
		now := files{"e/package-lock.json": npm("node_modules/a 1.0.0 1"), "too/package-lock.json": big(depcheck.MaxFile + 1), "fifo/package-lock.json": fifo, "link/package-lock.json": link + "../e/package-lock.json"}
		for _, dir := range []string{"a", "b", "c", "d"} {
			now[dir+"/package-lock.json"] = big(depcheck.MaxFile)
		}
		want := "anomaly (over the limit of one run): npm package-lock.json, e/package-lock.json\n" +
			"anomaly (not a regular file): npm package-lock.json, fifo/package-lock.json\n" +
			"anomaly (not a regular file): npm package-lock.json, link/package-lock.json\n" +
			"anomaly (over 16 MiB): npm package-lock.json, too/package-lock.json\n"
		if got := trees(t, t.TempDir(), files{}, now); got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	})
	t.Run("a file that is the same in both trees is read once", func(t *testing.T) {
		asInSnapshots(t)
		was := files{"m/go.sum": goSum(1)}
		for i := range maxFiles - 2 {
			was[fmt.Sprintf("l%04d/go.sum", i)] = goSum(i)
		}
		now := was.with(files{"m/go.sum": strings.Replace(goSum(1), digest(1, 32), digest(2, 32), 1)})
		if got, want := trees(t, t.TempDir(), was, now), "anomaly (same version, other hash): go example.com/m1 v1.0.0, m/go.sum\n"; got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	})
	t.Run("the pins", func(t *testing.T) {
		defer func(n int) { maxPins = n }(maxPins)
		maxPins = 2
		now := files{"a/package-lock.json": npm("node_modules/a 1.0.0 1", "node_modules/b 1.0.0 2"), "b/package-lock.json": npm("node_modules/a 1.0.0 1"),
			"package-lock.json": npm("node_modules/c 1.0.0 1")}
		want := "anomaly (over the limit of one run): npm package-lock.json, b/package-lock.json\n" +
			"routine (no code changed): npm a 1.0.0, a/package-lock.json\n" +
			"routine (no code changed): npm b 1.0.0, a/package-lock.json\n" +
			"routine (no code changed): npm c 1.0.0, package-lock.json\n"
		if got := trees(t, t.TempDir(), files{}, now); got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	})
	t.Run("the pins, with files that other ones include", func(t *testing.T) {
		defer func(n int) { maxPins = n }(maxPins)
		maxPins = 4 // so there is room for the base's x, and for S's no more
		was := files{"requirements.txt": lines("-r x"), "x": lines("a==1.0")}
		now := was.with(files{"requirements.txt": lines("-r y"), "y": lines("-r x"), "x": lines("a==1.1")})
		want := "anomaly (over the limit of one run): python x, x\n" +
			"changed, direct (the file has no hashes): python --requirement => x, y\n" +
			"routine, direct (no code changed): python --requirement => x to => y, requirements.txt\n"
		if got := trees(t, t.TempDir(), was, now); got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
		maxPins = 5
		if got := trees(t, t.TempDir(), was, now); strings.Contains(got, "over the limit") {
			t.Errorf("with room for one more pin: %s", got)
		}
	})
	t.Run("the bytes, with files that other ones include", func(t *testing.T) {
		defer func(n int64) { maxBytes = n }(maxBytes)
		was := files{"requirements.txt": lines("-r x"), "x": lines("a==1.1")}
		now := files{"requirements.txt": lines("-r y"), "y": lines("-r x"), "x": lines("a==1.0")} // S's x is read after the base's
		all := len(was["requirements.txt"]) + len(was["x"]) + len(now["requirements.txt"]) + len(now["y"]) + len(now["x"])
		const lineOfY, over = "changed, direct (the file has no hashes): python --requirement => x, y\nroutine, direct (no code changed): python --requirement => x to => y, requirements.txt\n", "anomaly (over the limit of one run): python x, x\n"
		for _, c := range []struct {
			name, x string
			room    int
			want    string
		}{
			{"room for all", was["x"], all, "anomaly, direct (downgrade): python a 1.1 to 1.0, x\nroutine, direct (no code changed): python --requirement => x to => y, requirements.txt\nroutine, direct (no code changed): python --requirement => x, y\n"},
			{"no room for S's x", was["x"], all - 1, over + lineOfY},
			{"room for S's x, and not for the base's, which is larger", was["x"] + strings.Repeat("#", 100), all - len(was["x"]), over + lineOfY},
		} {
			maxBytes = int64(c.room)
			if got := trees(t, t.TempDir(), was.with(files{"x": c.x}), now); got != c.want {
				t.Errorf("%s: got\n%s\nwant\n%s", c.name, got, c.want)
			}
		}
	})
	t.Run("the files, one of which includes the others", func(t *testing.T) {
		now, list := files{}, []string(nil)
		for i := range maxFiles {
			name := fmt.Sprintf("f%04d", i)
			now[name], list = lines("a==1.0"), append(list, "-r "+name)
		}
		got := trees(t, t.TempDir(), files{}, now.with(files{"requirements.txt": lines(list...)}))
		const noHashes = "changed, direct (the file has no hashes): python "
		if strings.Count(got, noHashes+"a 1.0, f") != maxFiles-1 || !strings.Contains(got, fmt.Sprintf(noHashes+"--requirement => f%04d, requirements.txt\n", maxFiles-1)) || strings.Count(got, "\n") != 2*maxFiles-1 {
			t.Errorf("got %.2000s", got)
		}
	})
	t.Run("the project's Go files", func(t *testing.T) {
		defer func(n int64) { maxSource = n }(maxSource)
		text := func(m string) string { return "package x\n\nimport _ \"example.com/" + m + "\"\n" }
		maxSource = int64(2*len(text("a")) + maxImports)
		now := files{"go.mod": gomod("require example.com/a v1.0.0", "require example.com/b v1.0.0", "require example.com/c v1.0.0", "require example.com/d v1.0.0"), "go.sum": goSum(1),
			"1.go": text("a"), "2.go": text("b") + strings.Repeat("//\n", maxImports), "3.go": text("c"), "4.go": text("d")}
		base, snap := t.TempDir(), t.TempDir()
		now.put(t, snap)
		if err := os.Truncate(filepath.Join(snap, "2.go"), 1<<40); err != nil { // of which 64 KiB are read
			t.Fatal(err)
		}
		r := report(t, base, snap, t.TempDir(), files{}, now)
		var direct []string
		for _, i := range r.High {
			if i.Direct {
				direct = append(direct, i.Name)
			}
		}
		if want := []string{"example.com/a", "example.com/b", "example.com/c"}; !slices.Equal(direct, want) {
			t.Errorf("direct are %q, want %q", direct, want)
		}
	})
	t.Run("a file with no room for both of its versions", func(t *testing.T) {
		was, now := files{}, files{}
		for i := range maxFiles - 1 {
			was[fmt.Sprintf("l%04d/go.sum", i)] = goSum(i)
		}
		was["m/go.sum"], now["m/go.sum"] = goSum(1), strings.Replace(goSum(1), digest(1, 32), digest(2, 32), 1)
		if got, want := trees(t, t.TempDir(), was, was.with(now)), "anomaly (over the limit of one run): go go.sum, m/go.sum\n"; got != want {
			t.Errorf("got\n%s\nwant\n%s", got, want)
		}
	})
}
