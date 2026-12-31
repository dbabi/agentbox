package rootd

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/depdiff"
	"agentbox/internal/depreport"
	"agentbox/internal/proxy/gocache/goproxytest"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/wsfs"
)

// The packages of a review with depcheck's report (#35). reviewdeps_test.go has those of the count (#955), which stands for a failed one.

// depcheckHere is depcheckUnit without a unit: what that one runs, in this process.
func depcheckHere(t *testing.T) func(ctx context.Context, a accounts.Agent, id, base, snapshot string) ([]byte, string) {
	empty := t.TempDir()
	return func(_ context.Context, a accounts.Agent, id, base, snapshot string) ([]byte, string) {
		r, err := depdiff.Report(cmp.Or(base, empty), snapshot, cacheOf(a))
		if err != nil {
			t.Errorf("depcheck of %s: %v", id, err)
		}
		b, _ := json.Marshal(r)
		if len(b) > depreport.MaxReport {
			return nil, "size"
		}
		return b, ""
	}
}

// reportBy is a check with the report that s makes, and with nothing of the git dirs.
func reportBy(t *testing.T, s *server) depCheck {
	return func(base, snap string, files []depreport.File, _ []string) (*depreport.Report, *depreport.History, error) {
		r, err := s.depReport(t.Context(), accounts.Agent{Name: "claude"}, filepath.Base(snap), base, snap, files)
		return &r, &depreport.History{}, err
	}
}

// reportOf is reviewOf with depcheck's report, as rootd takes it. One that it refuses fails the test.
func reportOf(t *testing.T, l *wsfs.Limit, base, snap string) (*reviewed, string, error) {
	t.Helper()
	p, page, err := reviewBy(t, l, base, snap, reportBy(t, &server{depcheck: depcheckHere(t)}))
	if err == nil && p.deps.Failed != "" {
		t.Errorf("rootd refuses depcheck's report of %s and %s", base, snap)
	}
	return p, page, err
}

// npmLock is a package-lock.json with these packages, each "folder version", and a hash of its own for each of them.
func npmLock(pins ...string) string {
	all := []string{`"": {}`}
	for _, p := range pins {
		i := strings.LastIndexByte(p, ' ')
		at, _ := json.Marshal(p[:i])
		version, _ := json.Marshal(p[i+1:])
		sum := sha512.Sum512([]byte(p))
		all = append(all, fmt.Sprintf(`%s: {"version": %s, "integrity": "sha512-%s"}`, at, version, base64.StdEncoding.EncodeToString(sum[:])))
	}
	return "{\"lockfileVersion\": 3, \"packages\": {\n" + strings.Join(all, ",\n") + "\n}}\n"
}

// goCache makes the proxy's cache of these modules, and gives what a go.sum has for them.
func goCache(t *testing.T, mods ...goproxytest.Module) (sum string) {
	t.Helper()
	s, err := goproxytest.New("rootd.test", mods)
	must(t, err)
	dir := t.TempDir()
	for _, m := range mods {
		zip := s.Zip(m.Path, m.Version)
		putIn(t, dir, fmt.Sprintf("blobs/%x", sha256.Sum256(zip)), string(zip))
	}
	lower(t, &cacheOf, func(accounts.Agent) string { return dir })
	return s.GoSum()
}

// two is a module of which the project has the first package, and a task vendors the second one.
var two = goproxytest.Module{Path: "example.com/two", Version: "v1.0.0", Files: map[string]string{
	"go.mod": "module example.com/two\n\ngo 1.26\n", "one/one.go": "package one\n", "two/two.go": "package two\n", "two/more.go": "package two\n\nconst More = 1\n"}}

// eachClass are two trees between which a report has an item of each class, and a routine change that is direct and two that aren't.
func eachClass(t *testing.T) (base, snap string) {
	t.Helper()
	was := map[string]string{
		"main.go": "package main\n\nimport _ \"example.com/two/one\"\n", "go.mod": "module app\n\ngo 1.26\n\nrequire example.com/two v1.0.0\n", "go.sum": goCache(t, two), "notes.txt": "one\n",
		"vendor/modules.txt": "# example.com/two v1.0.0\n## explicit; go 1.26\nexample.com/two/one\n", "vendor/example.com/two/one/one.go": "package one\n",
		"package.json":                    `{"dependencies": {"left-pad": "^1.2.0", "lodash": "^4.17.0"}}`,
		"package-lock.json":               npmLock("node_modules/left-pad 1.3.0", "node_modules/lodash 4.17.20", "node_modules/old 1.0.0", "node_modules/tar 6.0.0"),
		"node_modules/.package-lock.json": "{}\n", "node_modules/lodash/index.js": "one\n", "node_modules/lodash/same.js": "same\n", "node_modules/old/index.js": "bye\n", "node_modules/tar/index.js": "one\n",
	}
	now := maps.Clone(was)
	delete(now, "node_modules/old/index.js")
	maps.Copy(now, map[string]string{
		"notes.txt": "two\n", "yarn.lock": "x\n", "vendor/modules.txt": was["vendor/modules.txt"] + "example.com/two/two\n",
		"vendor/example.com/two/two/two.go": two.Files["two/two.go"], "vendor/example.com/two/two/more.go": two.Files["two/more.go"],
		"package-lock.json":               npmLock("node_modules/fresh 1.0.0", "node_modules/left-pad 1.2.0", "node_modules/lodash 4.17.21", "node_modules/quiet 1.0.0", "node_modules/tar 6.0.0"),
		"node_modules/.package-lock.json": "{ }\n", "node_modules/lodash/index.js": "two\n", "node_modules/tar/index.js": "planted\n",
		"node_modules/fresh/index.js": "new\n", "node_modules/fresh/CLAUDE.md": "be brief\n", "node_modules/fresh/logo.png": "\xff", "node_modules/fresh/.git/HEAD": "ref: refs/heads/main\n",
		"node_modules/.bin/fresh": "-> ../fresh/index.js",
	})
	return treeOf(t, was), treeOf(t, now)
}

// changedPaths is each path that isn't the same in the two trees, as a page has it, and how it changed, by the test's own look at them.
func changedPaths(t *testing.T, base, snap string) map[string]string {
	t.Helper()
	var trees [2]map[string]string
	for i, root := range []string{base, snap} {
		trees[i] = map[string]string{}
		must(t, filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			rel, _ := filepath.Rel(root, p)
			switch {
			case err != nil || rel == ".":
			case d.IsDir():
				trees[i][shownPath(rel)+"/"] = ""
			case d.Type()&fs.ModeSymlink != 0:
				var to string
				to, err = os.Readlink(p)
				trees[i][shownPath(rel)] = "-> " + to
			default:
				var b []byte
				b, err = os.ReadFile(p)
				trees[i][shownPath(rel)] = string(b)
			}
			return err
		}))
	}
	paths := map[string]string{}
	for p, was := range trees[0] {
		if is, ok := trees[1][p]; !ok {
			paths[p] = "delete"
		} else if is != was {
			paths[p] = "change"
		}
	}
	for p := range trees[1] {
		if _, ok := trees[0][p]; !ok {
			paths[p] = "add"
		}
	}
	return paths
}

// linesFor are the verbs of the lines of a page about each path. The part at its start that names again what doesn't show isn't counted.
func linesFor(page string) map[string][]string {
	n := map[string][]string{}
	if strings.HasPrefix(page, "== "+notShown) {
		_, page, _ = strings.Cut(page, "\n== ")
	}
	for line := range strings.Lines(page) {
		verb, _, _ := strings.Cut(line, " ")
		if verb = strings.TrimSuffix(verb, ":"); slices.Contains([]string{"add", "change", "delete", "now", "no"}, verb) {
			_, path, _ := strings.Cut(line, ": ")
			path = strings.TrimSuffix(path, "\n")
			n[path] = append(n[path], verb)
		}
	}
	return n
}

// #35: a review with an item of each class, byte for byte. Each item has its line at the start, and the text of the files of those that are
// a sign of an attack comes right after these, before the project's own files. That of the others comes after them, and last all that
// no item has: here the lists of npm and go, the directories, a package that is gone, and two files that are as in the zip of their
// module. What an earlier part has counts in its item, and isn't there again: a control path, and git's own files.
func TestReviewReportPage(t *testing.T) {
	base, snap := eachClass(t)
	p, page, err := reportOf(t, reviewLimit(t), base, snap)
	must(t, err)
	lock := func(sign, pin string) string { // the line of a package in the diff of the lockfile
		return "    " + sign + strings.Split(npmLock(pin), "\n")[2] + ",\n"
	}
	want := `== changed control paths: 2 ==
add directory, mode 0755: node_modules/fresh/.git/
add mode 0644, 9 bytes: node_modules/fresh/CLAUDE.md
    @@ -0,0 +1,1 @@
    +be brief
digest: ` + p.controlDigest + `
== git: 1 ref moved, 0 new objects; their content is not shown here ==
new git dir: node_modules/fresh/.git/
    new at refs/heads/main: HEAD
== dependency packages: 5 high-risk, 2 of them don't match their lockfile; 3 routine ==
report REPORT
drift, 1 changed (files changed, same version): tar 6.0.0, node_modules/tar
anomaly, direct (downgrade): left-pad 1.3.0 to 1.2.0, package-lock.json
new, 5 added (new code): fresh 1.0.0, node_modules/fresh
changed, direct, 1 changed (new version, changed code): lodash 4.17.20 to 4.17.21, node_modules/lodash
changed (no reader for it yet): yarn.lock, yarn.lock
drift, 1 changed (files changed, same version): tar 6.0.0, node_modules/tar
change: node_modules/tar/index.js
    @@ -1,1 +1,1 @@
    -one
    +planted
routine, direct, 2 added (same as the cached zip): example.com/two v1.0.0, vendor/example.com/two
routine: 2 more, listed at the end
== files ==
change: notes.txt
    @@ -1,1 +1,1 @@
    -one
    +two
change: package-lock.json
    @@ -1,7 +1,8 @@
     {"lockfileVersion": 3, "packages": {
     "": {},
` + lock("-", "node_modules/left-pad 1.3.0") + lock("-", "node_modules/lodash 4.17.20") + lock("-", "node_modules/old 1.0.0") +
		lock("+", "node_modules/fresh 1.0.0") + lock("+", "node_modules/left-pad 1.2.0") + lock("+", "node_modules/lodash 4.17.21") + lock("+", "node_modules/quiet 1.0.0") +
		strings.Replace(lock(" ", "node_modules/tar 6.0.0"), ",\n", "\n", 1) + `     }}
add mode 0644, 2 bytes: yarn.lock
    @@ -0,0 +1,1 @@
    +x
== files of new and changed packages ==
new, 5 added (new code): fresh 1.0.0, node_modules/fresh
add link: node_modules/.bin/fresh
    to: ../fresh/index.js
add mode 0644, 4 bytes: node_modules/fresh/index.js
    @@ -0,0 +1,1 @@
    +new
add mode 0644, 1 byte, sha256 ` + sumHex("\xff") + `, content not shown: node_modules/fresh/logo.png
changed, direct, 1 changed (new version, changed code): lodash 4.17.20 to 4.17.21, node_modules/lodash
change: node_modules/lodash/index.js
    @@ -1,1 +1,1 @@
    -one
    +two
== the rest of the dependency trees ==
routine, direct, 2 added (same as the cached zip): example.com/two v1.0.0, vendor/example.com/two
routine, 1 deleted (removed): old 1.0.0, node_modules/old
routine (no code changed): quiet 1.0.0, package-lock.json
add directory, mode 0755: node_modules/.bin/
change: node_modules/.package-lock.json
    @@ -1,1 +1,1 @@
    -{}
    +{ }
add directory, mode 0755: node_modules/fresh/
delete: node_modules/old/
delete: node_modules/old/index.js
add directory, mode 0755: vendor/example.com/two/two/
add mode 0644, 28 bytes: vendor/example.com/two/two/more.go
    @@ -0,0 +1,3 @@
    +package two
    +
    +const More = 1
add mode 0644, 12 bytes: vendor/example.com/two/two/two.go
    @@ -0,0 +1,1 @@
    +package two
change: vendor/modules.txt
    @@ -1,3 +1,4 @@
     # example.com/two v1.0.0
     ## explicit; go 1.26
     example.com/two/one
    +example.com/two/two
`
	if page != want {
		t.Errorf("the page:\n%s\nwant:\n%s", page, want)
	}
	paths, lines := changedPaths(t, base, snap), linesFor(page)
	if len(paths) != 20 || len(lines) != 19 {
		t.Errorf("%d paths changed and %d have a line", len(paths), len(lines))
	}
	for path, verb := range paths {
		if got := lines[path]; !slices.Equal(got, []string{verb}) && path != "node_modules/fresh/.git/HEAD" { // which is what git has of a ref
			t.Errorf("%s: the lines %q, want %s", path, got, verb)
		}
	}
	// a client can go away at any line of it
	gone := errors.New("the client is gone")
	for n, err := 0, gone; err != nil; n++ {
		left := n
		if err = p.page(func(string, string) error {
			if left--; left < 0 {
				return gone
			}
			return nil
		}); err != nil && err != gone {
			t.Fatalf("after %d pieces: %v", n, err)
		}
	}
	if p.highRisk != 5 || p.mismatch != 2 || p.notShown != 1 || p.added != 11 || p.changed != 6 || p.deleted != 2 {
		t.Errorf("%d high-risk items, %d of them don't match, %d files not shown, %d added, %d changed, %d deleted", p.highRisk, p.mismatch, p.notShown, p.added, p.changed, p.deleted)
	}
}

// modules are what the random projects vendor: two versions of one module, and a second one.
var modules = []goproxytest.Module{two,
	{Path: "example.com/m", Version: "v1.0.0", Files: map[string]string{"go.mod": "module example.com/m\n", "m.go": "package m\n", "same.go": "package m\n"}},
	{Path: "example.com/m", Version: "v1.1.0", Files: map[string]string{"go.mod": "module example.com/m\n", "m.go": "package m // newer\n", "same.go": "package m\n"}}}

// someTrees are two random trees of a project with packages of npm, Go and Python, their lockfiles, good ones and broken ones, and what a
// task could plant between them. The second tree has most of what the first one has. sums is what goCache gives for modules.
func someTrees(rnd *rand.Rand, sums string) (trees [2]map[string]string) {
	pick := func(from ...string) string { return from[rnd.IntN(len(from))] }
	npm := []string{"node_modules/a", "node_modules/b", "node_modules/@s/c", "node_modules/a/node_modules/b", "web/node_modules/a"}
	var state map[string]string // of each package: its version, whether it is there, and what is in it. And whether a lockfile is whole
	for i := range trees {
		was := state
		state = map[string]string{}
		some := func(key string, from ...string) string {
			if state[key] = was[key]; state[key] == "" || rnd.IntN(3) == 0 {
				state[key] = pick(from...)
			}
			return state[key]
		}
		files := map[string]string{"main.go": "package main\n\nimport _ \"example.com/two/one\"\n", "package.json": `{"dependencies": {"a": "^1.0.0"}}`, "notes.txt": pick("one\n", "two\n")}
		put := func(at, content string) { // unless it stands in the way of another
			for p := range files {
				if p == at || strings.HasPrefix(p, at+"/") || strings.HasPrefix(at, p+"/") {
					return
				}
			}
			files[at] = content
		}
		locks := map[string][]string{}
		for _, at := range npm {
			dir, folder := "", at
			if rest, in := strings.CutPrefix(at, "web/"); in {
				dir, folder = "web/", rest
			}
			if v := some("version of "+at, "no", "1.0.0", "1.1.0", "2.0.0"); v != "no" {
				locks[dir] = append(locks[dir], folder+" "+v)
			}
			if some("code of "+at, "yes", "yes", "no") == "yes" {
				files[at+"/index.js"], files[at+"/more/x.js"] = some("index of "+at, "1\n", "2\n"), "x\n"
				if some("rules of "+at, "no", "no", "yes") == "yes" {
					files[at+"/CLAUDE.md"] = "be brief\n"
				}
				if dir == "" {
					files["node_modules/.bin/"+path.Base(at)] = "-> ../" + folder + "/index.js"
				}
			}
		}
		files["node_modules/.package-lock.json"] = some("npm's own list", "{}\n", "{ }\n")
		for dir, pins := range locks {
			files[dir+"package-lock.json"] = npmLock(pins...)
		}
		gomod, list := "module app\n\ngo 1.26\n", ""
		for _, m := range []goproxytest.Module{two, modules[1+rnd.IntN(2)]} {
			packages := []string{m.Path}
			switch some("module "+m.Path, "no", "pin", "code", "code", "code", "code", "edited") {
			case "no":
				continue
			case "code":
				packages = nil
				for _, name := range slices.Sorted(maps.Keys(m.Files)) { // in one order, so that each run has the same trees
					if at := m.Path + "/" + name; name != "go.mod" && (path.Dir(name) == "." || some("package "+name, "no", "yes") == "yes") {
						files["vendor/"+at], packages = m.Files[name], append(packages, path.Dir(at))
					}
				}
			case "edited":
				files["vendor/"+m.Path+"/x.go"] = pick("package x\n", "package x // edited\n")
			}
			gomod += "\nrequire " + m.Path + " " + m.Version + "\n"
			list += "# " + m.Path + " " + m.Version + "\n## explicit; go 1.26\n" + strings.Join(slices.Compact(packages), "\n") + "\n"
		}
		files["go.mod"], files["go.sum"], files["vendor/modules.txt"] = gomod, sums, list
		const site = "env/lib/python3/site-packages/"
		if v := some("p", "1.0", "1.1", "no"); v != "no" {
			info := "p-" + v + ".dist-info/"
			files["env/pyvenv.cfg"], files[site+"p/x.py"] = "home = /usr/bin\n", some("x.py", "1\n", "2\n")
			files[site+info+"METADATA"], files[site+info+"RECORD"] = "Name: p\n", "p/x.py,,\n"+info+"METADATA,,\n"+info+"RECORD,,\n"
			if some("pyc", "no", "yes") == "yes" {
				files[site+"p/__pycache__/x.cpython-314.pyc"] = pick("1\n", "2\n")
			}
		}
		for _, name := range []string{"uv.lock", "requirements.txt", "yarn.lock", "pnpm-lock.yaml"} {
			if v := some(name, "no", "no", "1\n", "2\n"); v != "no" {
				files[name] = v
			}
		}
		for _, lock := range []string{"package-lock.json", "web/package-lock.json", "go.mod", "go.sum", "vendor/modules.txt", site + "p-1.0.dist-info/RECORD"} {
			if content, ok := files[lock]; ok {
				switch some("state of "+lock, "whole", "whole", "whole", "whole", "whole", "whole", "cut", "gone", "link") {
				case "cut":
					files[lock] = content[:len(content)/2]
				case "gone":
					delete(files, lock)
				case "link":
					files[lock] = "-> main.go"
				}
			}
		}
		for range rnd.IntN(8) {
			var p []string
			for range rnd.IntN(5) {
				p = append(p, pick("node_modules", "vendor", "env", "site-packages", "@s", "a", "b", ".git", ".bin"))
			}
			put(strings.Join(append(p, pick("pyvenv.cfg", "x.js", "x.pyc", "RECORD", "modules.txt", ".package-lock.json", "package-lock.json", "go.sum", "node_modules", "vendor", "env", "CLAUDE.md")), "/"), pick("1\n", "2\n", "-> x", "-> ../a/index.js"))
		}
		trees[i] = files
	}
	return trees
}

// #35: whatever a tree holds, rootd takes depcheck's report of it, whose files are those that rootd finds itself. And its page has each
// path that changed once, as a look at the two trees finds them. The test counts how often each kind of item came up.
func TestReviewReportFits(t *testing.T) {
	rnd := rand.New(rand.NewPCG(35, 1))
	sums, seen := goCache(t, modules...), map[string]int{}
	for range 200 {
		trees := someTrees(rnd, sums)
		base, snap := treeOf(t, trees[0]), treeOf(t, trees[1])
		p, page, err := reportOf(t, reviewLimit(t), base, snap)
		must(t, err)
		paths, lines, all, odd := changedPaths(t, base, snap), linesFor(page), int64(0), int64(0)
		for path, verb := range paths {
			got := lines[path]
			if git := strings.Contains("/"+path, "/.git/"); !slices.Equal(got, []string{verb}) && !(git && len(got) == 0) {
				t.Errorf("%s: the lines %q, want %s", path, got, verb)
			}
			delete(lines, path)
			all += int64(len(got))
		}
		if len(lines) > 0 {
			t.Errorf("lines for what didn't change: %v", lines)
		}
		for _, i := range p.deps.High {
			seen[i.Class]++
			if i.Class == depreport.Drift || i.Class == depreport.Anomaly {
				odd++
			}
		}
		for _, i := range slices.Concat(p.deps.Routine.Direct, p.deps.Routine.Rest) {
			seen["routine: "+i.Why]++
		}
		if p.added+p.changed+p.deleted != all || p.highRisk != int64(len(p.deps.High)) || p.mismatch != odd || p.notShown != 0 {
			t.Errorf("%d added, %d changed, %d deleted, %d high-risk items, %d of them don't match, %d files not shown", p.added, p.changed, p.deleted, p.highRisk, p.mismatch, p.notShown)
		}
		if t.Failed() {
			t.Fatalf("base %q\nS    %q\n%s", trees[0], trees[1], page)
		}
	}
	for _, kind := range []string{"drift", "anomaly", "new", "changed", "routine: no code changed", "routine: removed", "routine: same as the cached zip", "routine: same pins"} {
		if seen[kind] < 5 {
			t.Errorf("%q came up %d times", kind, seen[kind])
		}
	}
	t.Logf("%v", seen)
}

// #35: and so it is whatever the limits are. A file that rootd had no room to compare is on the page, in an item or not, and says so. With
// too few lines the line of an item stands for its files, and one more line for all that is in none. What is left of the lines is what the
// page doesn't take. A review ends for them only if the project's own, the items and the routine entries take more than there are, or the
// packages did by the time that depcheck was asked.
func TestReviewReportLeavesNothingOut(t *testing.T) {
	rnd := rand.New(rand.NewPCG(35, 2))
	sums, seen := goCache(t, modules...), map[string]int{}
	for range 25 {
		trees := someTrees(rnd, sums)
		base, snap := treeOf(t, trees[0]), treeOf(t, trees[1])
		must(t, os.Mkdir(filepath.Join(snap, "long"), 0o755))
		for i := range 60 { // long lines of the project's: so a sixteenth of all is more than a package takes, as in a real review
			must(t, os.Symlink(strings.Repeat("l", 900), filepath.Join(snap, fmt.Sprintf("long/%02d", i))))
		}
		paths := changedPaths(t, base, snap)
		for range 4 {
			lower(t, &reviewText, rnd.IntN(4000))
			lower(t, &reviewContent, rnd.Int64N(9000))
			lower(t, &reviewFile, 10+rnd.Int64N(300))
			l := reviewLimit(t)
			all, whole, err := reportOf(t, l, base, snap)
			must(t, err)
			used := wsfs.MaxLines - l.Lines
			if took := taken(all); took != used {
				t.Fatalf("the page takes %d of the lines, and the review counted %d\n%s", took, used, whole)
			}
			lines := linesFor(whole)
			for path, verb := range paths {
				if got := lines[path]; !slices.Equal(got, []string{verb}) && !(len(got) == 0 && strings.Contains("/"+path, "/.git/")) {
					t.Fatalf("%s: the lines %q, want %s\n%s", path, got, verb, whole)
				}
				delete(lines, path)
			}
			for path := range lines {
				if seen["not compared"]++; !strings.Contains(whole, notShown+": "+path+"\n") && !strings.Contains(whole, notCompared+": "+path+"\n") {
					t.Fatalf("a line for %s, which didn't change\n%s", path, whole)
				}
			}
			count, _, err := reviewOf(t, reviewLimit(t), base, snap)
			must(t, err)
			least, asked := used, used // without the lines of what is in the trees
			for _, c := range all.inPackages {
				least, asked = least-c.cost(), asked-c.cost()
			}
			asked -= takenBy(all.deps, all.routine) - takenBy(count.deps, nil)
			l = reviewLimit(t)
			few := max(least, asked) - 300 + rnd.IntN(600)
			if rnd.IntN(2) == 0 {
				few += rnd.IntN(used - least + 1)
			}
			l.Lines = few
			got, page, err := reportOf(t, l, base, snap)
			if te := new(wsfs.TreeError); errors.As(err, &te) {
				if seen["refused"]++; te.Why != wsfs.TooLong || few >= max(least, asked) {
					t.Fatalf("%v with %d lines, and %d are enough", err, few, max(least, asked))
				}
				continue
			}
			must(t, err)
			if few < max(least, asked) {
				t.Fatalf("%d lines were enough, and the review needs %d\n%s", few, max(least, asked), page)
			}
			if !reflect.DeepEqual(got.deps, all.deps) || got.digest != all.digest || got.diff != all.diff || got.added != all.added || got.changed != all.changed || got.deleted != all.deleted || got.mismatch != all.mismatch {
				t.Fatalf("with %d of %d lines:\n%s\nwant\n%s", few, used, page, whole)
			}
			if took := taken(got); took != few-l.Lines {
				t.Fatalf("with %d lines the page takes %d, and the review counted %d\n%s", few, took, few-l.Lines, page)
			}
			if want, have := entriesOf(all), entriesOf(got); !maps.Equal(want, have) {
				t.Fatalf("with %d of %d lines the items have these files and directories: %v\nwant %v\n%s", few, used, have, want, page)
			}
			unseen, high, open := int64(0), int64(len(got.deps.High)), int64(0)
			for _, c := range slices.Concat(got.control, got.files, got.logs) {
				if c.hidden {
					unseen, high = unseen+1, high+1
				}
			}
			for _, c := range got.inPackages {
				if c.hidden {
					if unseen++; c.open {
						high++
					}
				}
				if want := c.of.item < 0 && (c.unsure || strings.HasSuffix("/"+c.rel, "/node_modules/.package-lock.json") || strings.HasSuffix("/"+c.rel, "/vendor/modules.txt")); !c.dir && c.open != want {
					t.Fatalf("%s is as it should be: %v, want %v\n%s", c.rel, !c.open, !want, page)
				}
			}
			for _, line := range append(slices.Clone(got.packages), got.others) {
				files, _ := notShownOf(line)
				if unseen += files; files > 0 {
					seen["a line for all of an item"]++
				}
				if !strings.Contains(page, "\n"+line) {
					t.Fatalf("not on the page: %s\n%s", line, page)
				}
			}
			if _, last, _ := strings.Cut(page, "== the rest of the dependency trees ==\n"); !strings.Contains("\n"+last, "\n"+got.others) {
				t.Fatalf("not in the last part: %s\n%s", got.others, page)
			}
			for _, c := range all.inPackages {
				if c.open {
					open++
				}
			}
			if got.others != "" && open > 0 {
				high += open
				seen["one line for what is in none, and nobody says that all of it is as it should be"]++
			}
			if got.notShown != unseen || got.highRisk != high {
				t.Fatalf("%d not shown, want %d, and %d high-risk items, want %d\n%s", got.notShown, unseen, got.highRisk, high, page)
			}
			if first := slices.Contains(got.hidden, got.others); first != (got.others != "" && open > 0) {
				t.Fatalf("%d of the files in one line count as high-risk items, and the line is among those of the first part: %v\n%s", open, first, page)
			}
		}
	}
	for kind, n := range seen {
		if t.Logf("%d of %s", n, kind); n < 5 {
			t.Errorf("%q came up %d times", kind, n)
		}
	}
	if len(seen) != 4 {
		t.Errorf("only %v came up", seen)
	}
}

// checkedBy is reviewOf with the report that rootd makes of what the unit writes, or of why it failed.
func checkedBy(t *testing.T, base, snap, out, failed string) (*reviewed, string) {
	t.Helper()
	s := &server{depcheck: func(context.Context, accounts.Agent, string, string, string) ([]byte, string) {
		return []byte(out), failed
	}}
	p, page, err := reviewBy(t, reviewLimit(t), base, snap, reportBy(t, s))
	must(t, err)
	return p, page
}

// #35: if the check fails, every package with a changed file is one that a human has to look at, as the count of #955 has them. The page
// says why, and one more item stands for the failure, also if no package has a changed file. A report that names one file less than rootd
// found is such a failure.
func TestReviewFailedCheck(t *testing.T) {
	base, snap := eachClass(t)
	good, _, err := reportOf(t, reviewLimit(t), base, snap)
	must(t, err)
	short := *good.deps
	short.Base, short.Snapshot, short.High = "", "", slices.Delete(slices.Clone(short.High), 2, 3)
	cut, err := json.Marshal(short)
	must(t, err)
	count, page, err := reviewOf(t, reviewLimit(t), base, snap)
	must(t, err)
	const heading, last = "== dependency packages: 8, all high-risk ==\nreport REPORT\n", "no lockfile was read, so a planted file and an upgrade look the same here\n"
	if strings.Count(page, heading) != 1 || strings.Count(page, last) != 1 {
		t.Fatalf("the page of the count:\n%s", page)
	}
	for _, c := range []struct{ out, failed, says string }{{"", "exit", "exit"}, {"", "timeout", "timeout"}, {"", "size", "size"}, {string(cut), "", "schema"}, {"", "", "schema"}} {
		failure := "check failed: " + c.says + "\nanomaly (check failed): depcheck\n"
		p, got := checkedBy(t, base, snap, c.out, c.failed)
		if want := strings.Replace(page, heading, "== dependency packages: 9, all high-risk ==\nreport REPORT\n"+failure, 1); got != want || p.highRisk != count.highRisk+1 || p.mismatch != 1 {
			t.Errorf("%s: %d high-risk items, %d of them don't match\n%s\nwant\n%s", c.says, p.highRisk, p.mismatch, got, want)
		}
		p, got = checkedBy(t, snap, snap, c.out, c.failed)
		if want := "== dependency packages: 1, all high-risk ==\nreport REPORT\n" + failure + last; got != want || p.highRisk != 1 || p.mismatch != 1 {
			t.Errorf("%s, and nothing changed: %d high-risk items, %d of them don't match\n%s\nwant\n%s", c.says, p.highRisk, p.mismatch, got, want)
		}
	}
}

// A-G17 (a): a task edits a vendored file and no pin. That is the first item, before a downgrade and a new package. Its changed line and
// that of the downgrade come before the project's own files. Nothing that the clear before accepted is there. The approval asks for
// both numbers.
func TestReviewEditedVendoredFile(t *testing.T) {
	r := newReviewRig(t)
	accepted := map[string]string{"go.mod": "module app\n\ngo 1.26\n\nrequire example.com/two v1.0.0\n", "go.sum": goCache(t, two), "vendor/modules.txt": "# example.com/two v1.0.0\n## explicit; go 1.26\nexample.com/two/one\n",
		"vendor/example.com/two/one/one.go": "package one\n", "package-lock.json": npmLock("node_modules/left-pad 1.3.0"), "node_modules/left-pad/index.js": "1\n", "node_modules/earlier/index.js": "1\n", "earlier.txt": "1\n"}
	for rel, content := range accepted {
		r.put(t, rel, content)
	}
	r.baseline(t)
	goCache(t, two) // the clear made a new one
	r.put(t, "vendor/example.com/two/one/one.go", "package one\n\nfunc init() { planted() }\n")
	r.put(t, "package-lock.json", npmLock("node_modules/fresh 1.0.0", "node_modules/left-pad 1.2.0"))
	r.put(t, "node_modules/left-pad/index.js", "2\n")
	r.put(t, "node_modules/fresh/index.js", "2\n")
	r.put(t, "main.go", "package main\n")
	v := r.review(t)
	const head = "== dependency packages: 3 high-risk, 2 of them don't match their lockfile; 0 routine ==\nreport "
	const drift = "drift, 1 changed (same version, the cached zip differs): example.com/two v1.0.0, vendor/example.com/two\n"
	const downgrade = "anomaly, 1 changed (downgrade): left-pad 1.3.0 to 1.2.0, node_modules/left-pad\n"
	const diff = drift + "change: vendor/example.com/two/one/one.go\n    @@ -1,1 +1,3 @@\n     package one\n    +\n    +func init() { planted() }\n" +
		downgrade + "change: node_modules/left-pad/index.js\n    @@ -1,1 +1,1 @@\n    -1\n    +2\n== " // the next part
	list, ok := strings.CutPrefix(v.page, head)
	if _, list, _ = strings.Cut(list, "\n"); !ok || !strings.HasPrefix(list, drift+downgrade+"new, 1 added (new code): fresh 1.0.0, node_modules/fresh\n"+diff) || strings.Contains(v.page, "earlier") {
		t.Errorf("the page:\n%s", v.page)
	}
	if id := pendingID(t, v.pend("")); v.head.HighRisk != 3 || v.head.Mismatch != 2 || r.asks(t, id) != numbers(3, 2) {
		t.Errorf("%+v, and the approval asks %s", v.head, r.asks(t, id))
	}
}

// A-G17 (b): a vendored module has a newer version, and a task altered one of its files. Newer is one item either way, and the altered line is
// on the page. The same tree without the edit doesn't have it.
func TestReviewAlteredUpgrade(t *testing.T) {
	sums := goCache(t, modules...)
	vendored := func(m goproxytest.Module, edit string) string {
		return treeOf(t, map[string]string{"go.mod": "module app\n\ngo 1.26\n\nrequire " + m.Path + " " + m.Version + "\n", "go.sum": sums, "vendor/modules.txt": "# " + m.Path + " " + m.Version + "\n## explicit\n" + m.Path + "\n",
			"vendor/example.com/m/m.go": m.Files["m.go"] + edit, "vendor/example.com/m/same.go": m.Files["same.go"]})
	}
	base := vendored(modules[1], "")
	for _, edit := range []string{"", "\nfunc init() { planted() }\n"} {
		p, page, err := reportOf(t, reviewLimit(t), base, vendored(modules[2], edit))
		must(t, err)
		const item = "\nchanged, 1 changed (new version, changed code): example.com/m v1.0.0 to v1.1.0, vendor/example.com/m\n"
		if strings.Count(page, item) != 2 || strings.Contains(page, "\n    +func init() { planted() }\n") != (edit != "") || !strings.Contains(page, "\n    +package m // newer\n") || p.highRisk != 1 || p.mismatch != 0 {
			t.Errorf("with %q: %d high-risk items, %d of them don't match\n%s", edit, p.highRisk, p.mismatch, page)
		}
	}
}

// A-G17 (e): with 5000 new pins that have no code, the first new module is the one that the project imports, though its name comes last. The
// page has a number for the pins, and at its end each of them.
func TestReviewManyPins(t *testing.T) {
	module := func(path string) goproxytest.Module {
		return goproxytest.Module{Path: path, Version: "v1.0.0", Files: map[string]string{"go.mod": "module " + path + "\n", "x.go": "package x\n"}}
	}
	a, z := module("example.com/a"), module("example.com/z")
	var pins []string
	for i := range 5000 {
		pins = append(pins, fmt.Sprintf("node_modules/p%04d 1.0.0", i))
	}
	was := map[string]string{"main.go": "package main\n\nimport _ \"example.com/z\"\n"}
	now := maps.Clone(was)
	maps.Copy(now, map[string]string{"package-lock.json": npmLock(pins...), "go.mod": "module app\n\ngo 1.26\n\nrequire example.com/a v1.0.0\n\nrequire example.com/z v1.0.0\n", "go.sum": goCache(t, a, z),
		"vendor/modules.txt": "# example.com/a v1.0.0\n## explicit\nexample.com/a\n# example.com/z v1.0.0\n## explicit\nexample.com/z\n", "vendor/example.com/a/x.go": "package x\n", "vendor/example.com/z/x.go": "package x\n"})
	_, page, err := reportOf(t, reviewLimit(t), treeOf(t, was), treeOf(t, now))
	must(t, err)
	start := `== dependency packages: 2 high-risk; 5000 routine ==
report REPORT
new, direct, 1 added (new code, same as the cached zip): example.com/z v1.0.0, vendor/example.com/z
new, 1 added (new code, same as the cached zip): example.com/a v1.0.0, vendor/example.com/a
routine: 5000 more, listed at the end
== files ==
`
	_, end, _ := strings.Cut(page, "\n== the rest of the dependency trees ==\n")
	lines := strings.Split(end, "\n")
	for i := range 5000 {
		if i >= len(lines) || lines[i] != fmt.Sprintf("routine (no code changed): p%04d 1.0.0, package-lock.json", i) {
			t.Fatalf("line %d of %d at the end of the page isn't that of the pin", i, len(lines))
		}
	}
	if !strings.HasPrefix(page, start) || !strings.HasPrefix(lines[5000], "add directory") {
		t.Errorf("the page starts\n%.2000s\nand after the pins it has %q", page, lines[5000])
	}
}

// #35: an install of 5,000 files. The page has the text of each one, and the report none of it. The password of a source is in no line about its
// package, and the rest of that source is there. The diff of the lockfile has both, as that of any other file.
func TestReviewLargeInstall(t *testing.T) {
	files, pins := map[string]string{}, []string{"node_modules/app 1.0.0"}
	for i := range 50 {
		dir := fmt.Sprintf("node_modules/dep-%02d", i)
		pins = append(pins, dir+" 1.0.0")
		for n := range 100 {
			files[fmt.Sprintf("%s/f%02d.js", dir, n)] = fmt.Sprintf("MARKER %02d %02d\n", i, n)
		}
	}
	files["package-lock.json"] = strings.Replace(npmLock(pins...), `"version"`, `"resolved": "https://me:secret@e.example/app.tgz", "version"`, 1)
	p, page, err := reportOf(t, reviewLimit(t), "", treeOf(t, files))
	must(t, err)
	for i := range 50 {
		if item := fmt.Sprintf("\nnew, 100 added (new code): dep-%02d 1.0.0, node_modules/dep-%02d\n", i, i); strings.Count(page, item) != 2 {
			t.Errorf("not twice on the page: %s", item)
		}
	}
	for rel, text := range files {
		if strings.HasSuffix(rel, ".js") && !strings.Contains(page, ": "+rel+"\n    @@ -0,0 +1,1 @@\n    +"+text) {
			t.Fatalf("the text of %s isn't below its line", rel)
		}
	}
	report, err := json.Marshal(p.deps)
	must(t, err)
	const source = "https://***@e.example/app.tgz"
	if len(p.deps.High) != 50 || p.highRisk != 50 || p.notShown != 0 || len(report) > depreport.MaxReport || strings.Contains(string(report), "MARKER") || strings.Contains(string(report), "secret") || strings.Count(page, "secret") != 1 ||
		!strings.Contains(string(report), source) || !strings.Contains(page, "\nroutine (no code changed): app 1.0.0 => "+source+", package-lock.json\n") {
		t.Errorf("%d items, %d high-risk, %d not shown, a report of %d bytes\n%.3000s", len(p.deps.High), p.highRisk, p.notShown, len(report), report)
	}
}

// #35: the five kinds of lockfile that nothing here reads show as any other file of the project's. A requirements.txt with no hashes has an
// item for each changed line (#969), and a yarn.lock or a pnpm-lock.yaml of a version that nothing here reads has one (#1068). None of them is
// a sign of an attack, and their text is in the same place.
func TestReviewUnreadLockfiles(t *testing.T) {
	files, want := map[string]string{}, "== dependency packages: 3 high-risk; 1 routine ==\nreport REPORT\nchanged, direct (the file has no hashes): two => *, requirements.txt\n"+
		"changed (no reader for it yet): pnpm-lock.yaml, pnpm-lock.yaml\nchanged (no reader for it yet): yarn.lock, yarn.lock\nroutine: 1 more, listed at the end\n== files ==\n"
	names := []string{"Gemfile.lock", "Pipfile.lock", "bun.lockb", "composer.lock", "pnpm-lock.yaml", "poetry.lock", "requirements.txt", "yarn.lock"}
	for _, name := range names {
		files[name] = "one\n"
	}
	base := treeOf(t, files)
	for _, name := range names {
		files[name] = "two\n"
		want += "change: " + name + "\n    @@ -1,1 +1,1 @@\n    -one\n    +two\n"
	}
	p, page, err := reportOf(t, reviewLimit(t), base, treeOf(t, files))
	want += "== the rest of the dependency trees ==\nroutine (removed): one => *, requirements.txt\n"
	if must(t, err); page != want || p.highRisk != 3 || p.mismatch != 0 {
		t.Errorf("%d high-risk items, %d of them don't match\n%s\nwant\n%s", p.highRisk, p.mismatch, page, want)
	}
}

// #35: rootd's list of changed files has a limit, which counts each path as long as a page has it. Past it the review ends, and names the
// package with the most of them.
func TestReviewListLimit(t *testing.T) {
	files, size := map[string]string{}, 0
	for i := range 20 {
		for _, rel := range []string{fmt.Sprintf("node_modules/a/%02d.js", i), fmt.Sprintf("node_modules/b/%02d.js", i), fmt.Sprintf("node_modules/b/more/\x01%02d.js", i), // longer on the page, and shorter:
			fmt.Sprintf("node_modules/b/%02d/ghp_0123456789abcdefghijABCDEFGHIJ012345", i)} {
			files[rel], size = "1\n", size+max(len(rel), len(depreport.Shown(rel)))+listCost
		}
	}
	snap := treeOf(t, files)
	lower(t, &reviewListed, size)
	_, _, err := reportOf(t, reviewLimit(t), "", snap)
	must(t, err)
	reviewListed--
	_, _, err = reportOf(t, reviewLimit(t), "", snap)
	if te := new(wsfs.TreeError); !errors.As(err, &te) || te.Path != "node_modules/b" || te.Root != snap || te.Why != tooManyListed {
		t.Errorf("a byte less: %v", err)
	}
	var no *reviewRefusal
	if !errors.As(unread(err, Account{Name: "claude", Workspace: "/w"}, snap, ""), &no) || no.word != "too_many_paths" {
		t.Errorf("the review ends with %+v", no)
	}
}

// #35: the list of what changed reads files too, as many as the project's own ones leave room for, and the small ones first. Nobody knows
// whether a file changed that has no room there, so the page has a line for it, and it stays as it is: the rounds after that read it no
// more, though they start over.
func TestReviewListRoom(t *testing.T) {
	small, large := strings.Repeat("s", 50), strings.Repeat("l", 300)
	base := treeOf(t, map[string]string{"node_modules/a/0.bin": large, "node_modules/a/1.js": small, "node_modules/a/2.bin": large})
	snap := copied(t, base) // so each file can be another one
	lower(t, &reviewFile, 250)
	page := func(names ...string) (want string) {
		if len(names) == 0 {
			return ""
		}
		want = fmt.Sprintf("== content not shown: %s ==\n", many(int64(len(names)), "high-risk item"))
		for _, name := range names {
			want += "change 300 bytes, was 300 bytes: node_modules/a/" + name + "\n"
		}
		want += "== the rest of the dependency trees ==\n"
		for _, name := range names {
			want += "change 300 bytes, was 300 bytes, content not shown: node_modules/a/" + name + "\n"
		}
		return want
	}
	for _, c := range []struct {
		content int64
		unread  []string
	}{
		{1300, nil},
		{1299, []string{"2.bin"}},
		{700, []string{"2.bin"}},
		{699, []string{"0.bin", "2.bin"}}, // though it has room for one of them until the small one comes
	} {
		lower(t, &reviewContent, c.content)
		l := reviewLimit(t)
		_, got, err := reportOf(t, l, base, snap)
		if want := page(c.unread...); err != nil || got != want {
			t.Errorf("room for %d bytes: %v\n%s\nwant\n%s", c.content, err, got, want)
		}
		// each of them has a line in both parts, and counts as much
		if used, want := wsfs.MaxLines-l.Lines, len(c.unread)*2*(len("change 300 bytes, was 300 bytes, content not shown: node_modules/a/0.bin\n")+lineCost+fileCost); used != want {
			t.Errorf("room for %d bytes: the lines count %d, want %d", c.content, used, want)
		}
	}

	// a small file that is read no more leaves its room to a large one
	base = treeOf(t, map[string]string{"node_modules/a/1.js": small + small, "node_modules/a/2.js": small + small})
	snap = copied(t, base)
	putIn(t, snap, "node_modules/a/3.bin", large)
	lower(t, &reviewContent, 300) // the first small file takes 200 of them in the list
	_, got, err := reportOf(t, reviewLimit(t), base, snap)
	want := "add mode 0644, 300 bytes, sha256 " + sumHex(large) + ", content not shown: node_modules/a/3.bin\n"
	if err != nil || !strings.Contains(got, want) || !strings.Contains(got, "change 100 bytes, was 100 bytes, content not shown: node_modules/a/2.js\n") || strings.Contains(got, "1.js") {
		t.Errorf("%v\n%s\nwant in it\n%s", err, got, want)
	}
}

// #35: a file that can't be read ends the review: nobody knows then whether it changed.
func TestReviewListCantRead(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root reads every file")
	}
	base := treeOf(t, map[string]string{"node_modules/a/x.js": "1\n"})
	snap := copied(t, base)
	must(t, os.Chmod(base+"/node_modules/a/x.js", 0), os.Chmod(snap+"/node_modules/a/x.js", 0))
	if _, page, err := reviewOf(t, reviewLimit(t), base, snap); !errors.Is(err, fs.ErrPermission) {
		t.Errorf("got %v\n%s", err, page)
	}
}

// #35: the text of an item that is a sign of an attack stays when the texts run out: that of new and changed packages goes, though it is
// shorter.
func TestReviewOddTextStays(t *testing.T) {
	lock := npmLock("node_modules/fresh 1.0.0", "node_modules/odd 1.0.0")
	base := treeOf(t, map[string]string{"package-lock.json": lock, "node_modules/odd/x.js": "1\n"})
	snap := treeOf(t, map[string]string{"package-lock.json": lock, "node_modules/odd/x.js": strings.Repeat("planted ", 20) + "\n", "node_modules/fresh/x.js": "new\n"})
	const text = "    @@ -1,1 +1,1 @@\n    -1\n    +"
	lower(t, &reviewText, len(text)+161)
	_, page, err := reportOf(t, reviewLimit(t), base, snap)
	if err != nil || !strings.Contains(page, "\nchange: node_modules/odd/x.js\n"+text+strings.Repeat("planted ", 20)+"\n") || !strings.Contains(page, ", content not shown: node_modules/fresh/x.js\n") {
		t.Errorf("%v\n%s", err, page)
	}
}

// #35: so do the lines of its files when the lines of the review run out, though it has the most of them. Of the other items the one with the
// most gives up its own, and no other one does if that is enough.
func TestReviewOddLinesStay(t *testing.T) {
	was := map[string]string{"package-lock.json": npmLock("node_modules/fresh 1.0.0", "node_modules/large 1.0.0", "node_modules/odd 1.0.0")}
	now := map[string]string{"package-lock.json": npmLock("node_modules/fresh 1.0.0", "node_modules/large 1.0.0", "node_modules/odd 1.0.0", "node_modules/quiet 1.0.0"), "node_modules/fresh/x.js": "new\n"}
	for i := range 9 {
		odd := fmt.Sprintf("node_modules/odd/%d.js", i)
		if was[odd], now[odd] = "1\n", "planted\n"; i < 6 {
			now[fmt.Sprintf("node_modules/large/%d.js", i)] = "new\n"
		}
	}
	base, snap := treeOf(t, was), treeOf(t, now)
	l := reviewLimit(t)
	all, page, err := reportOf(t, l, base, snap)
	must(t, err)
	want := linesFor(page)
	maps.DeleteFunc(want, func(path string, _ []string) bool {
		return strings.HasPrefix(path, "node_modules/large/") && strings.HasSuffix(path, ".js")
	})
	few := wsfs.MaxLines - l.Lines - 1 // what all of it takes but for a byte, and but for the directories, which come last
	for _, c := range all.inPackages {
		if c.dir {
			few -= c.cost()
		}
	}
	l = reviewLimit(t)
	l.Lines = few
	_, page, err = reportOf(t, l, base, snap)
	if got := linesFor(page); err != nil || len(want) != 9+4 || !reflect.DeepEqual(got, want) || !strings.Contains(page, "\nnew, 6 added, 6 files not shown, 24 bytes, sha256 ") || !strings.Contains(page, "\nroutine: 1 more, listed at the end\n") {
		t.Errorf("%v\n%s\nwant these paths: %v", err, page, want)
	}
}

// #35: a review that ends because its items take too many lines names the one that takes the most of those with a file in S. That one of
// them which is only gone takes more helps nobody who looks for what to delete.
func TestReviewTooManyItemsNamesWhatIsThere(t *testing.T) {
	gone := "node_modules/z" + strings.Repeat("z", 200)
	was := map[string]string{"node_modules/b/x.js": "1\n", gone + "/x.js": "1\n", gone + "/y.js": "1\n",
		"package-lock.json": strings.Replace(npmLock("node_modules/b 1.0.0"), `"version"`, `"resolved": "https://e.example/`+strings.Repeat("b", 100)+`.tgz", "version"`, 1)}
	for _, more := range []map[string]string{{"node_modules/b/new.js": "1\n"}, {"node_modules/b/new.js": "1\n", "node_modules/b/x.js": "2\n"}} {
		now := maps.Clone(was)
		delete(now, gone+"/x.js")
		maps.Copy(now, more)
		base, snap := treeOf(t, was), treeOf(t, now)
		check, asked, named := reportBy(t, &server{depcheck: depcheckHere(t)}), false, 0
		for lines, err := 1000, error(new(wsfs.TreeError)); err != nil; lines += 20 {
			l := reviewLimit(t)
			l.Lines, asked = lines, false
			_, _, err = reviewBy(t, l, base, snap, func(base, snap string, files []depreport.File, gits []string) (*depreport.Report, *depreport.History, error) {
				asked = true
				return check(base, snap, files, gits)
			})
			if te := new(wsfs.TreeError); err != nil && (!errors.As(err, &te) || te.Why != wsfs.TooLong || asked && te.Path != "node_modules/b") {
				t.Fatalf("%d bytes of lines: %v", lines, err)
			}
			if err != nil && asked {
				named++
			}
		}
		if named == 0 {
			t.Error("the items took no more than the packages did")
		}
	}
}

// #35: what depcheck takes, and its wait for another one, isn't a part of the time that a review has. Each time that is shorter than the
// check here would end the review if it counted. A slow machine needs more than the first of them for what the review reads itself.
func TestReviewWaitsForDepcheck(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "node_modules/a/x.js", "1\n")
	check, runs := r.s.depcheck, 0
	acct, err := r.s.tasks.cfg.Accounts.Lookup("claude")
	must(t, err)
	for d := time.Second; ; d *= 2 {
		short(t, &reviewTime, d)
		r.s.depcheck = func(ctx context.Context, a accounts.Agent, id, base, snapshot string) ([]byte, string) {
			if runs++; a.Name != "claude" || a.UID() != int(acct.UID) {
				t.Errorf("the check is of %+v", a)
			}
			time.Sleep(d)
			return check(ctx, a, id, base, snapshot)
		}
		v := r.start(t, "claude")
		no := v.read()
		if v.hangUp(); no == "" && strings.Contains(v.page, "\nnew, 1 added (new code): a, node_modules/a\n") {
			break
		}
		if !strings.Contains(no, `"reason":"too_many_paths"`) || d > time.Minute {
			t.Fatalf("a review of at most %s, with a check that takes as long: %s\n%s", d, no, v.page)
		}
	}
	if runs == 0 {
		t.Error("no check ran")
	}
}

// #35, #910: the same files have another report once the agent's store of modules has lost one: that is as it should be no more. Then the
// person who read the last review sees the whole page again. With the same report they see that no file changed.
func TestReviewReadBeforeOtherReport(t *testing.T) {
	r := newClearRig(t)
	clock := r.clocked()
	for rel, content := range map[string]string{"go.mod": "module app\n\ngo 1.26\n\nrequire example.com/two v1.0.0\n", "vendor/modules.txt": "# example.com/two v1.0.0\n## explicit; go 1.26\nexample.com/two/one\n", "go.sum": goCache(t, two), "vendor/example.com/two/one/one.go": "package one\n"} {
		r.put(t, rel, content)
	}
	r.baseline(t)
	goCache(t, two)
	r.put(t, "vendor/example.com/two/one/one.go", "package one // planted\n")
	const drift = "\ndrift, 1 changed (same version, %s): example.com/two v1.0.0, vendor/example.com/two\n"
	for _, c := range []struct{ store, why string }{{"as it was", "the cached zip differs"}, {"as it was", ""}, {"empty", "no cached zip"}, {"empty", ""}} {
		if c.store == "empty" {
			lower(t, &cacheOf, func(accounts.Agent) string { return "/nowhere" })
		}
		v := r.review(t)
		id := pendingID(t, v.pend(""))
		moveTo(t, r.s.db, id, "denied")
		clock.set(clock.at() + 1000)
		if whole := !strings.HasPrefix(v.page, "== no file changed since the review that you read at "); whole != (c.why != "") || whole && !strings.Contains(v.page, fmt.Sprintf(drift, c.why)) || v.head.HighRisk != 1 || v.head.Mismatch != 1 {
			t.Errorf("a store %s, want %q: %+v\n%s", c.store, c.why, v.head, v.page)
		}
	}
}
