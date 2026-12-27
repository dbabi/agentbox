package depdiff

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

	"agentbox/internal/controlpaths"
	"agentbox/internal/depreport"
	"agentbox/internal/proxy/gocache/goproxytest"
)

// files are those of a tree by their path. A text can also be one of these.
type files map[string]string

const (
	gone = "\x00gone" // no file, in what changes a tree
	fifo = "\x00fifo"
	link = "\x00link " // and where it leads
	run  = "\x00run "  // and the text of a file that can run
)

func (w files) put(t testing.TB, dir string) {
	t.Helper()
	for rel, text := range w {
		p := filepath.Join(dir, rel)
		err := os.MkdirAll(filepath.Dir(p), 0o755)
		if err == nil {
			switch to, isLink := strings.CutPrefix(text, link); {
			case text == gone:
			case text == fifo:
				err = unix.Mkfifo(p, 0o644)
			case isLink:
				err = os.Symlink(to, p)
			case strings.HasPrefix(text, run):
				err = os.WriteFile(p, []byte(strings.TrimPrefix(text, run)), 0o755)
			default:
				err = os.WriteFile(p, []byte(text), 0o644)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// with is w with the files of each of more in place of its own.
func (w files) with(more ...files) files {
	w = maps.Clone(w)
	for _, m := range more {
		maps.Copy(w, m)
	}
	return w
}

// in is w with its files below dir.
func (w files) in(dir string) files {
	below := files{}
	for rel, text := range w {
		below[dir+"/"+rel] = text
	}
	return below
}

// digest is n bytes in base64, each of them c.
func digest(c byte, n int) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, n))
}

// npm is a lockfile of npm. Each entry is a folder, a version and the number of a hash, 0 for none, or JSON as it is.
func npm(entries ...string) string {
	all := []string{`"": {"name": "app"}`}
	for _, e := range entries {
		var at, version string
		var hash byte
		if n, _ := fmt.Sscan(e, &at, &version, &hash); n == 3 {
			e = fmt.Sprintf(`%q: {"version": %q`, at, version)
			if hash != 0 {
				e += fmt.Sprintf(`, "integrity": "sha512-%s"`, digest(hash, 64))
			}
			e += "}"
		}
		if strings.HasPrefix(e, `"": `) {
			all[0] = e
		} else {
			all = append(all, e)
		}
	}
	return "{\"lockfileVersion\": 3, \"packages\": {\n" + strings.Join(all, ",\n") + "\n}}\n"
}

// modules is a vendor/modules.txt. Each line is a module and its version, and after a ": " the packages of it.
func modules(lines ...string) string {
	var b strings.Builder
	for _, l := range lines {
		m, packages, _ := strings.Cut(l, ": ")
		fmt.Fprintf(&b, "# %s\n## explicit; go 1.26\n", m)
		for _, p := range strings.Fields(packages) {
			fmt.Fprintln(&b, p)
		}
	}
	return b.String()
}

// gomod is a go.mod with these lines below its own.
func gomod(lines ...string) string {
	return "module app\n\ngo 1.26\n\n" + strings.Join(lines, "\n") + "\n"
}

// record is the RECORD of a Python package with these files below its site-packages/.
func record(paths ...string) string { return strings.Join(paths, ",,\n") + ",,\n" }

// cached is a proxy's cache with these modules, and what a go.sum has for one of them, "path version".
func cached(t testing.TB, mods ...goproxytest.Module) (cache string, sum func(...string) string) {
	t.Helper()
	s, err := goproxytest.New("depdiff.test", mods)
	if err != nil {
		t.Fatal(err)
	}
	cache = t.TempDir()
	put := files{"index.db": "it lies"}
	for _, m := range mods {
		for _, b := range [][]byte{s.Zip(m.Path, m.Version), s.Mod(m.Path, m.Version)} {
			put[fmt.Sprintf("blobs/%x", sha256.Sum256(b))] = string(b)
		}
	}
	put.put(t, cache)
	return cache, func(of ...string) (lines string) {
		for l := range strings.Lines(s.GoSum()) {
			if f := strings.Fields(l); slices.Contains(of, f[0]+" "+strings.TrimSuffix(f[1], "/go.mod")) {
				lines += l
			}
		}
		return lines
	}
}

// vendored are the files of the packages of m as "go mod vendor" puts them, "" for the module's own directory.
func vendored(m goproxytest.Module, packages ...string) files {
	w := files{}
	for rel, text := range m.Files {
		if dir := filepath.Dir(rel); rel != "go.mod" && slices.Contains(packages, strings.TrimPrefix(dir, ".")) {
			w["vendor/"+m.Path+"/"+rel] = text
		}
	}
	return w
}

// changes is rootd's list of the changed files of the two trees, by what the test has put there.
func changes(t testing.TB, base, snap string, was, now files) (list []depreport.File) {
	t.Helper()
	venvs, roots := depreport.Venvs{}, [2]controlpaths.Roots{}
	for i, dir := range []string{base, snap} {
		var err error
		if roots[i], err = controlpaths.FindRootsIn(nil, dir, func(string, int) error { return nil }); err != nil {
			t.Fatal(err)
		}
		for _, v := range roots[i].Venvs {
			venvs[v] = true
		}
	}
	for _, rel := range slices.Sorted(maps.Keys(was.with(now))) {
		a, had := was[rel]
		b, has := now[rel]
		had, has = had && a != gone, has && b != gone
		verb, side := "change", 1
		switch {
		case had && !has:
			verb, side = "delete", 0
		case has && !had:
			verb = "add"
		case a == b && b != fifo:
			continue
		}
		if p, _, in := venvs.Of(roots[side], rel, false, had && strings.HasPrefix(a, link) || has && strings.HasPrefix(b, link)); in {
			list = append(list, depreport.File{Path: rel, Verb: verb, Of: &p})
		}
	}
	return list
}

// row is a tree, what changes in it, and the whole report in one line for each item and each routine entry.
type row struct {
	name       string
	base, then files
	want       string
}

func (r row) check(t *testing.T, cache string) {
	t.Run(r.name, func(t *testing.T) {
		base, snap := t.TempDir(), t.TempDir()
		now := r.base.with(r.then)
		r.base.put(t, base)
		now.put(t, snap)
		if got := show(report(t, base, snap, cache, r.base, now)); got != r.want {
			t.Errorf("got\n%s\nwant\n%s", got, r.want)
		}
	})
}

// report compares two trees, and sees that rootd takes the answer: it reads the report and finds each changed file in it.
func report(t testing.TB, base, snap, cache string, was, now files) *depreport.Report {
	t.Helper()
	r, err := Report(base, snap, cache)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if r, err = depreport.Parse(b); err == nil {
		_, err = r.Covers(changes(t, base, snap, was, now))
	}
	if err != nil {
		t.Fatalf("rootd refuses the report: %v\n%s", err, b)
	}
	return r
}

func show(r *depreport.Report) string {
	var b strings.Builder
	line := func(kind string, i depreport.Item) {
		b.WriteString(kind)
		if i.Direct {
			b.WriteString(", direct")
		}
		for _, n := range []struct {
			n    int64
			word string
		}{{i.Added, "added"}, {i.Changed, "changed"}, {i.Deleted, "deleted"}} {
			if n.n > 0 {
				fmt.Fprintf(&b, ", %d %s", n.n, n.word)
			}
		}
		fmt.Fprintf(&b, " (%s): %s %s", i.Why, i.Eco, i.Name)
		if i.From != "" {
			fmt.Fprintf(&b, " %s to", i.From)
		}
		if i.Version != "" {
			b.WriteString(" " + i.Version)
		}
		b.WriteString(", " + i.Dir)
		if len(i.Paths) > 0 {
			b.WriteString(": " + strings.Join(i.Paths, " "))
		}
		b.WriteByte('\n')
	}
	for _, i := range r.High {
		line(i.Class, i)
	}
	for _, i := range slices.Concat(r.Routine.Direct, r.Routine.Rest) {
		line("routine", i)
	}
	return b.String()
}

// #35: which package each changed file of npm's is of, and the class of each package and pin.
func TestNPM(t *testing.T) {
	const a, b = "node_modules/a/index.js", "node_modules/b/index.js"
	base := files{"package-lock.json": npm("node_modules/a 1.2.0 1", "node_modules/b 1.0.0 2"), a: "a", b: "b", "node_modules/a/lib/x.js": "x"}
	lock := func(entries ...string) files { return files{"package-lock.json": npm(entries...)} }
	const keepB = "node_modules/b 1.0.0 2"

	for _, r := range []row{
		{"nothing changed", base, files{}, ""},
		{"a changed file", base, files{a: "planted"},
			"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"files of each verb", base, files{a: "planted", "node_modules/a/lib/x.js": gone, "node_modules/a/y.js": "y"},
			"drift, 1 added, 1 changed, 1 deleted (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js node_modules/a/lib/x.js node_modules/a/y.js\n"},
		{"a new execute bit", base, files{a: run + "a"},
			"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"a link in a file's place", base, files{a: link + "../../evil.js"},
			"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"a deleted file of a package that is still there", base, files{a: gone},
			"drift, 1 deleted (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"a package that is gone, but not its pin", base, files{b: gone}, "routine, 1 deleted (removed): npm b 1.0.0, node_modules/b\n"},
		{"a package that is gone", base, files{b: gone}.with(lock("node_modules/a 1.2.0 1")), "routine, 1 deleted (removed): npm b 1.0.0, node_modules/b\n"},
		{"a pin that is gone, but not its package", base, lock("node_modules/a 1.2.0 1"), "changed (same pins, other text): npm package-lock.json, package-lock.json\n"},
		{"a package that no pin has any more", base, files{b: "planted"}.with(lock("node_modules/a 1.2.0 1")),
			"drift, 1 changed (files changed, same version): npm b 1.0.0, node_modules/b: node_modules/b/index.js\n"},
		{"a lockfile that is gone", base, files{"package-lock.json": gone, b: "planted"},
			"drift, 1 changed (files changed, same version): npm b 1.0.0, node_modules/b: node_modules/b/index.js\n"},
		{"a new package", base, files{"node_modules/c/index.js": "c"}.with(lock("node_modules/a 1.2.0 1", keepB, "node_modules/c 2.0.0 3")),
			"new, 1 added (new code): npm c 2.0.0, node_modules/c: node_modules/c/index.js\n"},
		{"the first install of a package that the lockfile had", lock("node_modules/a 1.2.0 1"), files{a: "a"},
			"new, 1 added (new code): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"a new package with no hash", base, files{"node_modules/c/index.js": "c"}.with(lock("node_modules/a 1.2.0 1", keepB, "node_modules/c 2.0.0 0")),
			"anomaly, 1 added (no hash): npm c 2.0.0, node_modules/c: node_modules/c/index.js\n"},

		{"an upgrade", base, files{a: "new"}.with(lock("node_modules/a 1.3.0 3", keepB)),
			"changed, 1 changed (new version, changed code): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/a/index.js\n"},
		{"an upgrade that adds a file and drops one", base, files{"node_modules/a/lib/x.js": gone, "node_modules/a/y.js": "y"}.with(lock("node_modules/a 1.3.0 3", keepB)),
			"changed, 1 added, 1 deleted (new version, changed code): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/a/lib/x.js node_modules/a/y.js\n"},
		{"a downgrade", base, files{a: "old"}.with(lock("node_modules/a 1.1.0 3", keepB)),
			"anomaly, 1 changed (downgrade): npm a 1.2.0 to 1.1.0, node_modules/a: node_modules/a/index.js\n"},
		{"another hash", base, files{a: "new"}.with(lock("node_modules/a 1.2.0 3", keepB)),
			"anomaly, 1 changed (same version, other hash): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"an upgrade with no hash", base, files{a: "new"}.with(lock("node_modules/a 1.3.0 0", keepB)),
			"anomaly, 1 changed (no hash): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/a/index.js\n"},
		{"the hash is gone", base, files{a: "new"}.with(lock("node_modules/a 1.2.0 0", keepB)),
			"anomaly, 1 changed (no hash): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"the hash is new", files{a: "a"}.with(lock("node_modules/a 1.2.0 0")), files{a: "new"}.with(lock("node_modules/a 1.2.0 3")),
			"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n" +
				"changed (same pins, other text): npm package-lock.json, package-lock.json\n"},
		{"another source", base, files{a: "new"}.with(lock(`"node_modules/a": {"version": "1.3.0", "resolved": "https://me:secret@e.example/a.tgz", "integrity": "sha512-`+digest(3, 64)+`"}`, keepB)),
			"anomaly, 1 changed (other source): npm a 1.2.0 to 1.3.0 => https://***@e.example/a.tgz, node_modules/a: node_modules/a/index.js\n"},
		{"another source with the same hash", base, files{a: "new"}.with(lock(`"node_modules/a": {"version": "1.2.0", "resolved": "https://e.example/a.tgz", "integrity": "sha512-`+digest(1, 64)+`"}`, keepB)),
			"drift, 1 changed (files changed, same version): npm a 1.2.0 to 1.2.0 => https://e.example/a.tgz, node_modules/a: node_modules/a/index.js\n" +
				"changed (same pins, other text): npm package-lock.json, package-lock.json\n"},
		{"a version that is no number", base, files{a: "new"}.with(lock("node_modules/a 1.3 3", keepB)),
			"anomaly, 1 changed (versions can't be compared): npm a 1.2.0 to 1.3, node_modules/a: node_modules/a/index.js\n"},
		{"a local folder, which needs no hash", base, files{"node_modules/c": link + "../lib/c", "lib/c/index.js": "c"}.with(
			lock("node_modules/a 1.2.0 1", keepB, `"node_modules/c": {"resolved": "lib/c", "link": true}`, `"lib/c": {"version": "0.1.0"}`)),
			"new, 1 added (new code): npm c => file:lib/c, node_modules/c: node_modules/c\n"},
		{"a bundled package, which needs none", base, files{"node_modules/a/node_modules/c/index.js": "c"}.with(
			lock("node_modules/a 1.2.0 1", keepB, `"node_modules/a/node_modules/c": {"version": "3.0.0", "inBundle": true}`)),
			"new, 1 added (new code): npm c 3.0.0 => bundled, node_modules/a/node_modules/c: node_modules/a/node_modules/c/index.js\n"},
		{"an alias", base, files{"node_modules/c/index.js": "c"}.with(lock("node_modules/a 1.2.0 1", keepB,
			`"node_modules/c": {"name": "real", "version": "3.0.0", "integrity": "sha512-`+digest(3, 64)+`"}`)),
			"new, 1 added (new code): npm real 3.0.0, node_modules/c: node_modules/c/index.js\n"},
		{"another package in a folder", base, files{a: "new"}.with(lock(`"node_modules/a": {"name": "real", "version": "1.3.0", "integrity": "sha512-`+digest(3, 64)+`"}`, keepB)),
			"anomaly, 1 changed (other source): npm real 1.2.0 to 1.3.0, node_modules/a: node_modules/a/index.js\n"},

		{"a package in no lockfile", base, files{"node_modules/@s/c/index.js": "c"}, "new, 1 added (new code): npm @s/c, node_modules/@s/c: node_modules/@s/c/index.js\n"},
		{"a changed package in no lockfile", files{"node_modules/@s/c/index.js": "c"}, files{"node_modules/@s/c/index.js": "d"},
			"drift, 1 changed (files changed, in no lockfile): npm @s/c, node_modules/@s/c: node_modules/@s/c/index.js\n"},
		{"files of no package", files{"node_modules/x.js": "x", "node_modules/z.js": "z"}, files{"node_modules/x.js": "planted", "node_modules/y.js": "y", "node_modules/z.js": gone},
			"drift, 1 changed (files changed, in no lockfile): npm x.js, node_modules/x.js: node_modules/x.js\n" +
				"new, 1 added (new code): npm y.js, node_modules/y.js: node_modules/y.js\n" +
				"routine, 1 deleted (removed): npm z.js, node_modules/z.js\n"},
		{"git's own files in a tree", files{"node_modules/.git/HEAD": "ref: refs/heads/main\n", "node_modules/.git/objects/x": "x"},
			files{"node_modules/.git/HEAD": "ref: refs/heads/next\n", "node_modules/.git/config": "[core]\n", "node_modules/.git/refs/heads/node_modules/a/x": "x"},
			"drift, 2 added, 1 changed (files changed, in no lockfile): npm .git, node_modules/.git: node_modules/.git/HEAD node_modules/.git/config node_modules/.git/refs/heads/node_modules/a/x\n"},

		{"the nearest lockfile that names a package", files{"app/package-lock.json": npm("node_modules/c 1.0.0 3"), "app/node_modules/c/x.js": "x", "app/node_modules/d/x.js": "x"}.with(
			lock("app/node_modules/c 9.0.0 4", "app/node_modules/d 2.0.0 5")), files{"app/node_modules/c/x.js": "y", "app/node_modules/d/x.js": "y"},
			"drift, 1 changed (files changed, same version): npm c 1.0.0, app/node_modules/c: app/node_modules/c/x.js\n" +
				"drift, 1 changed (files changed, same version): npm d 2.0.0, app/node_modules/d: app/node_modules/d/x.js\n"},
		{"npm-shrinkwrap.json goes before the file beside it", base.with(files{"npm-shrinkwrap.json": npm("node_modules/a 5.0.0 7")}), files{a: "planted"},
			"drift, 1 changed (files changed, same version): npm a 5.0.0, node_modules/a: node_modules/a/index.js\n"},
		{"a nearer lockfile that a task planted", files{"app/node_modules/c/x.js": "x"}.with(lock("app/node_modules/c 1.0.0 3")),
			files{"app/node_modules/c/x.js": "y", "app/package-lock.json": npm("node_modules/c 1.1.0 4")},
			"drift, 1 changed (files changed, same version): npm c 1.0.0, app/node_modules/c: app/node_modules/c/x.js\n"},

		{"what a tool made for a package", base, files{"node_modules/.bin/a": link + "../a/index.js", a: "new"}.with(lock("node_modules/a 1.3.0 3", keepB)),
			"changed, 1 added, 1 changed (new version, changed code): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/.bin/a node_modules/a/index.js\n"},
		{"a link of a tool to a package in no lockfile", files{}, files{"node_modules/.bin/c": link + "../c/index.js", "node_modules/c/index.js": "c"},
			"new, 2 added (new code): npm c, node_modules/c: node_modules/.bin/c node_modules/c/index.js\n"},
		{"a link out of the tree", files{}, files{"node_modules/.bin/c": link + "../../x", "node_modules/.bin/d": link + "/bin/sh", "node_modules/.bin/e": link + "../../../x"},
			"new, 3 added (new code): npm .bin, node_modules/.bin: node_modules/.bin/c node_modules/.bin/d node_modules/.bin/e\n"},
		{"npm's own list, and what it lists", base.with(files{"node_modules/.package-lock.json": "{}"}), files{"node_modules/.package-lock.json": "{ }", a: "new"}.with(lock("node_modules/a 1.3.0 3", keepB)),
			"changed, 1 changed (new version, changed code): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/a/index.js\n"},
		{"npm's own list alone", base.with(files{"node_modules/.package-lock.json": "{}"}), files{"node_modules/.package-lock.json": "{ }"},
			"drift, 1 changed (files changed, in no lockfile): npm .package-lock.json, node_modules/.package-lock.json: node_modules/.package-lock.json\n"},
	} {
		r.check(t, t.TempDir())
	}
}

// #35: a pin of npm's with no changed file, and what a lockfile says beside its pins.
func TestNPMPins(t *testing.T) {
	const a, b = "node_modules/a 1.2.0 1", "node_modules/b 1.0.0 2"
	lock := func(entries ...string) files { return files{"package-lock.json": npm(entries...)} }
	project := func(requests string) string { return `"": {"name": "app", "dependencies": {` + requests + `}}` }
	asks := func(folder, version string, hash byte, requests string) string {
		return fmt.Sprintf(`%q: {"version": %q, "integrity": "sha512-%s", "dependencies": {%s}}`, folder, version, digest(hash, 64), requests)
	}
	const text = "changed (same pins, other text): npm package-lock.json, package-lock.json\n"
	const git = `"c": "git+ssh://me:secret@e.example/c.git#0123456789012345678901234567890123456789"`
	const shown = "=> git+ssh://***@e.example/c.git#0123456789012345678901234567890123456789"

	for _, r := range []row{
		{"new", lock(a), lock(a, b), "routine (no code changed): npm b 1.0.0, package-lock.json\n"},
		{"new, in a new lockfile", files{}, lock(a), "routine (no code changed): npm a 1.2.0, package-lock.json\n"},
		{"changed", lock(a), lock("node_modules/a 1.3.0 3"), "routine (no code changed): npm a 1.2.0 to 1.3.0, package-lock.json\n"},
		{"gone", lock(a, b), lock(a), "routine (removed): npm b 1.0.0, package-lock.json\n"},
		{"gone with the lockfile", lock(a), files{"package-lock.json": gone}, "routine (removed): npm a 1.2.0, package-lock.json\n"},
		{"of a direct package", lock(a).with(files{"package.json": `{"dependencies": {"b": "1"}}`}), lock(a, b, "node_modules/c 1.0.0 3"),
			"routine, direct (no code changed): npm b 1.0.0, package-lock.json\n" +
				"routine (no code changed): npm c 1.0.0, package-lock.json\n"},
		{"a downgrade", lock(a), lock("node_modules/a 1.1.9 3"), "anomaly (downgrade): npm a 1.2.0 to 1.1.9, package-lock.json\n"},
		{"another hash", lock(a), lock("node_modules/a 1.2.0 3"), "anomaly (same version, other hash): npm a 1.2.0, package-lock.json\n"},
		{"no hash any more", lock(a), lock("node_modules/a 1.2.0 0"), "anomaly (no hash): npm a 1.2.0, package-lock.json\n"},
		{"new, with no hash", lock(a), lock(a, "node_modules/b 1.0.0 0"), "anomaly (no hash): npm b 1.0.0, package-lock.json\n"},
		{"another source", lock(a), lock(`"node_modules/a": {"version": "1.2.0", "resolved": "git+https://e.example/a.git#0123456789012345678901234567890123456789"}`),
			"anomaly (other source): npm a 1.2.0 to 1.2.0 => git+https://e.example/a.git#0123456789012345678901234567890123456789, package-lock.json\n"},
		{"a new local folder", lock(a), lock(a, `"node_modules/c": {"resolved": "lib/c", "link": true}`, `"lib/c": {"version": "0.1.0"}`),
			"routine (no code changed): npm c => file:lib/c, package-lock.json\n"},
		{"a new bundled package", lock(a), lock(a, `"node_modules/a/node_modules/c": {"version": "3.0.0", "inBundle": true}`),
			"changed (bundled, no code changed): npm c 3.0.0 => bundled, package-lock.json\n"},
		{"the same in two lockfiles", files{"app/x": "x"}, lock("app/node_modules/c 1.0.0 3").with(files{"app/package-lock.json": npm("node_modules/c 1.0.0 3")}),
			"routine (no code changed): npm c 1.0.0, app/package-lock.json\n"},
		{"another one in a second lockfile", lock("app/node_modules/c 1.0.0 3"), files{"app/package-lock.json": npm("node_modules/c 0.9.0 4")},
			"anomaly (downgrade): npm c 1.0.0 to 0.9.0, app/package-lock.json\n"},

		{"a new request for a source", lock(project(""), asks("node_modules/a", "1.2.0", 1, "")), lock(project(""), asks("node_modules/a", "1.2.0", 1, git)),
			"anomaly (no hash): npm c " + shown + " for node_modules/a, package-lock.json\n"},
		{"a request that is gone with what asked", lock(project(""), asks("node_modules/a", "1.2.0", 1, git), "node_modules/c 1.0.0 3"), lock(project("")),
			"routine (removed): npm a 1.2.0, package-lock.json\n" +
				"routine (removed): npm c 1.0.0, package-lock.json\n" +
				"routine (removed): npm c " + shown + " for node_modules/a, package-lock.json\n"},
		{"a request that is gone, but not what it was for", lock(project(`"c": "1"`), asks("node_modules/a", "1.2.0", 1, git), "node_modules/c 1.0.0 3"),
			lock(project(`"c": "1"`), asks("node_modules/a", "1.2.0", 1, ""), "node_modules/c 1.0.0 3"),
			"anomaly (other source): npm c " + shown + " for node_modules/a to 1.0.0, package-lock.json\n"},
		{"a request that another package still has", lock(project(`"c": "1"`), asks("node_modules/a", "1.2.0", 1, git), asks("node_modules/b", "1.0.0", 2, git), "node_modules/c 1.0.0 3"),
			lock(project(`"c": "1"`), asks("node_modules/a", "1.2.0", 1, ""), asks("node_modules/b", "1.0.0", 2, git), "node_modules/c 1.0.0 3"),
			"routine (removed): npm c " + shown + " for node_modules/a, package-lock.json\n"},
		{"a request that is gone, and what it was for changed", lock(project(`"c": "1"`), asks("node_modules/a", "1.2.0", 1, git), "node_modules/c 1.0.0 3"),
			lock(project(`"c": "1"`), asks("node_modules/a", "1.2.0", 1, ""), "node_modules/c 1.1.0 4"),
			"routine (no code changed): npm c 1.0.0 to 1.1.0, package-lock.json\n" +
				"routine (removed): npm c " + shown + " for node_modules/a, package-lock.json\n"},

		{"the same pins, other text", lock(project(`"a": "1"`), a), lock(project(`"a": "2"`), a), text},
		{"a bundleDependencies", lock(`"node_modules/a": {"version": "1.2.0"}`), lock(`"node_modules/a": {"version": "1.2.0", "bundleDependencies": ["b"]}`), text},
		{"another range that a changed pin explains", lock(project(`"a": "1", "b": "1"`), a, b), lock(project(`"a": "2", "b": "1"`), "node_modules/a 2.0.0 3", b),
			"routine (no code changed): npm a 1.2.0 to 2.0.0, package-lock.json\n"},
		{"another range that none explains", lock(project(`"a": "1", "b": "1"`), a, b), lock(project(`"a": "2", "b": "2"`), "node_modules/a 2.0.0 3", b),
			text + "routine (no code changed): npm a 1.2.0 to 2.0.0, package-lock.json\n"},
		{"only spaces", lock(a), files{"package-lock.json": npm(a) + "\n"}, text},
	} {
		r.check(t, t.TempDir())
	}
}

// #35: which module each changed file of a vendor/ is of, what a cached zip says of it, and the class of each module and pin.
func TestGo(t *testing.T) {
	module := func(path, version string) goproxytest.Module {
		name := filepath.Base(path)
		return goproxytest.Module{Path: path, Version: version, Files: map[string]string{"go.mod": "module " + path + "\n\ngo 1.26\n",
			name + ".go": "package " + name + "\n\nconst Version = \"" + version + "\"\n", "sub/sub.go": "package sub\n\nconst Version = \"" + version + "\"\n", "sub/more.go": "package sub\n"}}
	}
	m1, m2, n := module("example.com/m", "v1.0.0"), module("example.com/m", "v1.1.0"), module("example.com/n", "v1.0.0")
	cache, sum := cached(t, m1, m2, n)
	const m, sub = "vendor/example.com/m/m.go", "vendor/example.com/m/sub/sub.go"
	const isM = "go example.com/m v1.0.0, vendor/example.com/m"
	req := func(lines ...string) files { return files{"go.mod": gomod(lines...)} }
	list := func(lines ...string) files { return files{"vendor/modules.txt": modules(lines...)} }
	base := files{"go.sum": sum("example.com/m v1.0.0")}.with(req("require example.com/m v1.0.0"), list("example.com/m v1.0.0: example.com/m"), vendored(m1, ""))
	next := files{"go.sum": sum("example.com/m v1.0.0", "example.com/m v1.1.0"), m: vendored(m2, "")[m]}.with(req("require example.com/m v1.1.0"), list("example.com/m v1.1.0: example.com/m"))
	both := list("example.com/m v1.0.0: example.com/m example.com/m/sub")
	noSum := files{"go.sum": gone}

	for _, r := range []row{
		{"nothing changed", base, files{}, ""},
		{"a changed file", base, files{m: "package m // planted"}, "drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n"},
		{"a file that the module doesn't have", base, files{"vendor/example.com/m/x.go": "package m"}, "drift, 1 added (same version, the cached zip differs): " + isM + ": vendor/example.com/m/x.go\n"},
		{"a second package, as in the zip", base, vendored(m1, "sub").with(both), "routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"a second package, one file not as in the zip", base, vendored(m1, "sub").with(both, files{sub: "package sub // planted"}),
			"drift, 1 added (same version, the cached zip differs): " + isM + ": " + sub + "\n" +
				"routine, 1 added (same as the cached zip): " + isM + "\n"},
		{"the right bytes in a file that can run", base, vendored(m1, "sub").with(both, files{sub: run + m1.Files["sub/sub.go"]}),
			"drift, 1 added (files changed, same version): " + isM + ": " + sub + "\n" +
				"routine, 1 added (same as the cached zip): " + isM + "\n"},
		{"a file that could run before", base.with(files{m: run + "old"}), files{m: run + m1.Files["m.go"]}, "routine, 1 changed (same as the cached zip): " + isM + "\n"},
		{"a file that is as in the zip again", base.with(files{m: "package m // planted"}), files{m: m1.Files["m.go"]}, "routine, 1 changed (same as the cached zip): " + isM + "\n"},
		{"a link", base, vendored(m1, "sub").with(both, files{sub: link + "more.go"}),
			"drift, 1 added (same version, the cached zip differs): " + isM + ": " + sub + "\n" +
				"routine, 1 added (same as the cached zip): " + isM + "\n"},
		{"no hash in go.sum", base.with(noSum), vendored(m1, "sub").with(both), "drift, 2 added (files changed, same version): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a hash that go.sum didn't have", base.with(noSum), vendored(m1, "sub").with(both, files{"go.sum": sum("example.com/m v1.0.0")}),
			"drift, 2 added (same version, new hash): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"the hash of another zip", base.with(files{"go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"}), vendored(m1, "sub").with(both),
			"drift, 2 added (same version, no cached zip): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a modules.txt that names it no more", base, files{m: gone}.with(list(), vendored(m1, "sub")),
			"new, 2 added (new code): go example.com/m/sub, vendor/example.com/m/sub: vendor/example.com/m/sub/more.go " + sub + "\n" +
				"routine, 1 deleted (removed): " + isM + "\n"},

		{"the first code of a module, as in the zip", base.with(files{m: gone, "vendor/modules.txt": gone}), vendored(m1, "").with(list("example.com/m v1.0.0: example.com/m")),
			"new, 1 added (new code, same as the cached zip): " + isM + ": " + m + "\n"},
		{"the first code of a module, not as in the zip", base.with(files{m: gone, "vendor/modules.txt": gone}), files{m: "package m // planted"}.with(list("example.com/m v1.0.0: example.com/m")),
			"drift, 1 added (same version, the cached zip differs): " + isM + ": " + m + "\n"},
		{"the first code of a module with no zip", files{"go.mod": gomod("require example.com/m v1.0.0")}, files{m: "package m"}.with(list("example.com/m v1.0.0: example.com/m")),
			"new, 1 added (new code): " + isM + ": " + m + "\n"},
		{"a new module", base, vendored(n, "").with(files{"go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0")}, req("require example.com/m v1.0.0", "require example.com/n v1.0.0"),
			list("example.com/m v1.0.0: example.com/m", "example.com/n v1.0.0: example.com/n")),
			"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},

		{"an upgrade", base, next, "changed, 1 changed (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n"},
		{"files of the base's version after an upgrade", base, next.with(vendored(m1, "sub")),
			"changed, 2 added, 1 changed (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + " vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a downgrade", base.with(next), base, "anomaly, 1 changed (downgrade): go example.com/m v1.1.0 to v1.0.0, vendor/example.com/m: " + m + "\n"},
		{"an upgrade with no hash", base, next.with(files{"go.sum": sum("example.com/m v1.0.0")}),
			"anomaly, 1 changed (no hash): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n"},
		{"another hash", base, files{m: "package m // new", "go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"},
			"anomaly, 1 changed (same version, other hash): " + isM + ": " + m + "\n"},
		{"another source", base, files{m: n.Files["n.go"], "go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0")}.with(
			req("require example.com/m v1.0.0", "replace example.com/m => example.com/n v1.0.0"), list("example.com/m v1.0.0 => example.com/n v1.0.0: example.com/m")),
			"anomaly, 1 changed (other source): go example.com/m v1.0.0 to v1.0.0 => example.com/n v1.0.0, vendor/example.com/m: " + m + "\n"},
		{"a local folder in its place, new", files{"x": "x"}, files{m: "package m"}.with(req("require example.com/m v1.0.0", "replace example.com/m => ./m"), list("example.com/m v1.0.0 => ./m: example.com/m")),
			"new, 1 added (new code): go example.com/m v1.0.0 => ./m, vendor/example.com/m: " + m + "\n"},

		{"a deleted file with another one beside it", base.with(vendored(m1, "sub"), both), files{sub: gone}, "drift, 1 deleted (files changed, same version): " + isM + ": " + sub + "\n"},
		{"a deleted directory", base.with(vendored(m1, "sub"), both), files{sub: gone, "vendor/example.com/m/sub/more.go": gone}.with(list("example.com/m v1.0.0: example.com/m")),
			"routine, 2 deleted (removed): " + isM + "\n"},
		{"a deleted module", base, files{m: gone, "go.sum": gone}.with(req(), list()), "routine, 1 deleted (removed): " + isM + "\n"},
		{"a deleted vendor/", base, files{m: gone, "vendor/modules.txt": gone}, "routine, 1 deleted (removed): " + isM + "\n"},
		{"a deleted directory of a module that changed its version", base.with(vendored(m1, "sub"), both), next.with(files{sub: gone, "vendor/example.com/m/sub/more.go": gone}),
			"changed, 1 changed, 2 deleted (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + " vendor/example.com/m/sub/more.go " + sub + "\n"},

		{"files of no module", base.with(files{"vendor/x.go": "package x"}), files{"vendor/x.go": "package y", "vendor/example.com/q/q.go": "package q"},
			"drift, 1 changed (files changed, in no lockfile): go x.go, vendor/x.go: vendor/x.go\n" +
				"new, 1 added (new code): go example.com/q, vendor/example.com/q: vendor/example.com/q/q.go\n"},
		{"a modules.txt that doesn't parse", base, files{m: "package m // planted", "vendor/modules.txt": "example.com/m\n"},
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n"},
		{"a modules.txt that doesn't parse, and a file as in the zip", base.with(files{m: "package m // planted"}), files{m: m1.Files["m.go"], "vendor/modules.txt": "example.com/m\n"},
			"drift, 1 changed (files changed, same version): " + isM + ": " + m + "\n"},
		{"modules.txt alone", base, both, "drift, 1 changed (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"a new modules.txt alone", files{"x": "x"}, both, "new, 1 added (new code): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"a module that the project imports", base, vendored(m1, "sub").with(both, files{"main.go": "package main\n\nimport _ \"example.com/m/sub\"\n"}),
			"routine, direct, 2 added (same as the cached zip): " + isM + "\n"},
	} {
		r.check(t, cache)
	}
}

// #35: a pin of go's with no changed file, where its hash comes from, and what the other lines of a go.mod and a go.sum say.
func TestGoPins(t *testing.T) {
	sum := func(module string, c byte) string {
		return module + " h1:" + digest(c, 32) + "\n" + module + "/go.mod h1:" + digest(c+100, 32) + "\n"
	}
	req := func(lines ...string) files { return files{"go.mod": gomod(lines...)} }
	sums := func(lines ...string) files { return files{"go.sum": strings.Join(lines, "")} }
	const m, n, sameMod, sameSum = "example.com/m", "example.com/n", "routine (same pins): go go.mod, go.mod\n", "routine (same pins): go go.sum, go.sum\n"
	m1, m2 := sum(m+" v1.0.0", 1), sum(m+" v1.1.0", 2)
	base := sums(m1).with(req("require " + m + " v1.0.0"))
	code := files{"vendor/example.com/m/m.go": "package m", "vendor/modules.txt": modules(m + " v1.0.0: " + m)}

	for _, r := range []row{
		{"new", req(), base, "routine (no code changed): go example.com/m v1.0.0, go.mod\n"},
		{"changed", base, sums(m1, m2).with(req("require " + m + " v1.1.0")), "routine (no code changed): go example.com/m v1.0.0 to v1.1.0, go.mod\n"},
		{"gone", base, sums().with(req()), "routine (removed): go example.com/m v1.0.0, go.mod\n"},
		{"a direct one", files{"main.go": "package main\n\nimport (\n\t\"fmt\"\n\t\"example.com/m/sub/sub\"\n)\n"}.with(req()), sums(m1, sum(n+" v1.0.0", 3)).with(req("require "+m+" v1.0.0", "require "+n+" v1.0.0")),
			"routine, direct (no code changed): go example.com/m v1.0.0, go.mod\n" +
				"routine (no code changed): go example.com/n v1.0.0, go.mod\n"},
		{"a downgrade", sums(m1, m2).with(req("require " + m + " v1.1.0")), req("require " + m + " v1.0.0"), "anomaly (downgrade): go example.com/m v1.1.0 to v1.0.0, go.mod\n"},
		{"another hash", base, sums(sum(m+" v1.0.0", 9)), "anomaly (same version, other hash): go example.com/m v1.0.0, go.mod\n"},
		{"no hash", base, req("require " + m + " v1.1.0"), "anomaly (no hash): go example.com/m v1.0.0 to v1.1.0, go.mod\n"},
		{"the hash of its go.mod alone, which is all that go needs", base, sums(m1, n+" v1.0.0/go.mod h1:"+digest(3, 32)+"\n").with(req("require "+m+" v1.0.0", "require "+n+" v1.0.0")),
			"routine (no code changed): go example.com/n v1.0.0, go.mod\n"},
		{"the hash is gone", base, sums(), "anomaly (no hash): go example.com/m v1.0.0, go.mod\n"},
		{"another source", base, sums(m1, sum(n+" v1.0.0", 3)).with(req("require "+m+" v1.0.0", "replace "+m+" => "+n+" v1.0.0")),
			"anomaly (other source): go example.com/m v1.0.0 to v1.0.0 => example.com/n v1.0.0, go.mod\n"},
		{"a source for another version of it", base, req("require "+m+" v1.0.0", "replace "+m+" v1.1.0 => ./m"),
			"anomaly (other source): go example.com/m v1.1.0 => ./m, go.mod\n"},
		{"a source for a module that another one requires", base, req("require "+m+" v1.0.0", "replace "+n+" => ./n"),
			"anomaly (other source): go example.com/n => ./n, go.mod\n"},
		{"that source is gone", base.with(req("require "+m+" v1.0.0", "replace "+n+" => ./n")), req("require " + m + " v1.0.0"),
			"routine (removed): go example.com/n => ./n, go.mod\n"},
		{"the source for a version goes before the one for all", sums(sum(n+" v1.0.0", 3)).with(req("require "+m+" v1.0.0", "replace "+m+" v1.0.0 => "+n+" v1.0.0")),
			req("require "+m+" v1.0.0", "replace "+m+" => ./m", "replace "+m+" v1.0.0 => "+n+" v1.0.0"),
			"anomaly (other source): go example.com/m => ./m, go.mod\n"},

		{"a go.sum that gained another version", base, sums(m1, m2), sameSum},
		{"a go.sum that lost one", base.with(sums(m1, m2)), sums(m1), sameSum},
		{"a go.sum that gained the hash of a required version", base.with(sums()), sums(m1), sameSum},
		{"another hash of a version that nothing requires", base.with(sums(m1, m2)), sums(m1, sum(m+" v1.1.0", 9)),
			"anomaly (same version, other hash): go example.com/m v1.1.0, go.sum\n"},
		{"another line of a go.mod", base, files{"go.mod": base["go.mod"] + "\n// a comment\n"}, sameMod},
		{"a go.mod that is gone", base, files{"go.mod": gone, "go.sum": gone}, "routine (removed): go example.com/m v1.0.0, go.mod\n"},
		{"a pin that is gone, and code that isn't", base.with(code), req(), sameMod},

		{"the hashes of a workspace", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod()}, files{"app/go.mod": gomod("require " + m + " v1.0.0"), "go.work.sum": m1},
			"routine (no code changed): go example.com/m v1.0.0, app/go.mod\n" +
				"routine (same pins): go go.work.sum, go.work.sum\n"},
		{"the vendor/ of a workspace", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m1}.with(code), files{"vendor/example.com/m/m.go": "package m // planted"},
			"drift, 1 changed (same version, no cached zip): go example.com/m v1.0.0, vendor/example.com/m: vendor/example.com/m/m.go\n"},
		{"two hashes in a workspace, one of them planted", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m1}, files{"app/go.sum": sum(m+" v1.0.0", 9), "x/go.sum": m1},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.mod\n" +
				"routine (same pins): go go.sum, x/go.sum\n"},
		{"a module further down", files{"app/go.mod": gomod()}, files{"app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m1, "app/x.go": "package app\n\nimport _ \"example.com/m\"\n"},
			"routine, direct (no code changed): go example.com/m v1.0.0, app/go.mod\n"},
	} {
		r.check(t, t.TempDir())
	}
}

// #35: which package each changed file of a venv's is of, and the class of each.
func TestPython(t *testing.T) {
	const site = ".venv/lib/python3.14/site-packages/"
	dist := func(name, version string, paths ...string) files {
		dir := name + "-" + version + ".dist-info/"
		w := files{site + dir + "RECORD": record(append(paths, dir+"RECORD")...)}
		for _, p := range paths {
			w[filepath.Join(site, p)] = name + " " + version
		}
		return w
	}
	const a = site + "a/x.py"
	venv := files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.2\n", ".venv/bin/python": link + "/usr/bin/python3"}
	base := venv.with(dist("a", "1.0", "a/x.py", "../../../bin/a"), dist("My_b", "2.0", "b.py"))

	for _, r := range []row{
		{"nothing changed", base, files{}, ""},
		{"a changed file", base, files{a: "planted"}, "drift, 1 changed (files changed, same version): python a 1.0, .venv: " + a + "\n"},
		{"a script outside of site-packages/", base, files{".venv/bin/a": "planted"}, "drift, 1 changed (files changed, same version): python a 1.0, .venv: .venv/bin/a\n"},
		{"a file right in site-packages/", base, files{site + "b.py": "planted"}, "drift, 1 changed (files changed, same version): python my-b 2.0, .venv: " + site + "b.py\n"},
		{"a .pyc of a package", base, files{site + "a/__pycache__/x.cpython-314.pyc": "code", site + "__pycache__/b.cpython-314.opt-1.pyc": "code"},
			"drift, 1 added (files changed, same version): python a 1.0, .venv: " + site + "a/__pycache__/x.cpython-314.pyc\n" +
				"drift, 1 added (files changed, same version): python my-b 2.0, .venv: " + site + "__pycache__/b.cpython-314.opt-1.pyc\n"},
		{"a .pyc of the venv itself", base, files{site + "__pycache__/_virtualenv.cpython-314.pyc": "code"},
			"drift, 1 added (files changed, same version): python .venv 3.14.2 => /usr/bin, .venv: " + site + "__pycache__/_virtualenv.cpython-314.pyc\n"},
		{"a .pyc beside its source", base, files{site + "a/x.pyc": "code"}, "drift, 1 added (files changed, same version): python a 1.0, .venv: " + site + "a/x.pyc\n"},
		{"an upgrade", base, dist("a", "1.1", "a/x.py").with(files{site + "a-1.0.dist-info/RECORD": gone, ".venv/bin/a": gone}),
			"changed, 1 added, 1 changed, 2 deleted (new version, changed code): python a 1.0 to 1.1, .venv: .venv/bin/a " + site + "a-1.0.dist-info/RECORD " + site + "a-1.1.dist-info/RECORD " + a + "\n"},
		{"a second list for a package that was there", base, dist("a", "1.1", "a/x.py"),
			"drift, 1 added (files changed, same version): python a 1.0, .venv: " + site + "a-1.1.dist-info/RECORD\n" +
				"drift, 1 changed (files changed, in no lockfile): python a, " + site + "a: " + a + "\n"},
		{"a package that is gone", base, files{a: gone, ".venv/bin/a": gone, site + "a-1.0.dist-info/RECORD": gone}, "routine, 3 deleted (removed): python a 1.0, .venv\n"},
		{"a new package", base, dist("c", "3.0", "c/x.py"), "new, 2 added (new code): python c 3.0, .venv: " + site + "c-3.0.dist-info/RECORD " + site + "c/x.py\n"},
		{"a new venv", files{}, base,
			"new, 2 added (new code): python .venv 3.14.2 => /usr/bin, .venv: .venv/bin/python .venv/pyvenv.cfg\n" +
				"new, 3 added (new code): python a 1.0, .venv: .venv/bin/a " + site + "a-1.0.dist-info/RECORD " + a + "\n" +
				"new, 2 added (new code): python my-b 2.0, .venv: " + site + "My_b-2.0.dist-info/RECORD " + site + "b.py\n"},
		{"a RECORD that doesn't parse", base, files{a: "planted", site + "a-1.0.dist-info/RECORD": "a/x.py\n"},
			"drift, 1 changed (files changed, in no lockfile): python a, " + site + "a: " + a + "\n" +
				"drift, 1 changed (files changed, in no lockfile): python a-1.0.dist-info, " + site + "a-1.0.dist-info: " + site + "a-1.0.dist-info/RECORD\n"},
		{"files of no package", base, files{site + "c/x.py": "x", site + "d.py": "d"},
			"drift, 1 added (files changed, same version): python .venv 3.14.2 => /usr/bin, .venv: " + site + "d.py\n" +
				"new, 1 added (new code): python c, " + site + "c: " + site + "c/x.py\n"},
		{"the venv's own files", base, files{".venv/bin/python": link + "/tmp/python", ".venv/lib64": link + "lib"},
			"drift, 1 added, 1 changed (files changed, same version): python .venv 3.14.2 => /usr/bin, .venv: .venv/bin/python .venv/lib64\n"},
		{"another Python", base, files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.3\n"},
			"changed, 1 changed (new version, changed code): python .venv 3.14.2 => /usr/bin to 3.14.3 => /usr/bin, .venv: .venv/pyvenv.cfg\n"},
		{"a pyvenv.cfg that is gone", base, files{".venv/pyvenv.cfg": gone, a: "planted"},
			"drift, 1 deleted (files changed, same version): python .venv 3.14.2 => /usr/bin, .venv: .venv/pyvenv.cfg\n" +
				"drift, 1 changed (files changed, same version): python a 1.0, .venv: " + a + "\n"},
		{"a venv of the whole project", files{"main.py": "x"}, files{"pyvenv.cfg": venv[".venv/pyvenv.cfg"], "main.py": "y"},
			"changed, 1 added, 1 changed (new version, changed code): python . 3.14.2 => /usr/bin, .: main.py pyvenv.cfg\n"},
	} {
		r.check(t, t.TempDir())
	}
}

// #35: a changed lockfile that can't be read is a sign of an attack, and one of a kind with no reader an item too.
func TestLockfiles(t *testing.T) {
	const a = "node_modules/a 1.2.0 1"
	base := files{"package-lock.json": npm(a), "x/package-lock.json": npm("node_modules/x 1.0.0 2"), "x/go.sum": "", "x/x": "x"}
	for _, r := range []row{
		{"cut off", base, files{"x/package-lock.json": npm("node_modules/x 1.0.0 2")[:40]}, "anomaly (doesn't parse): npm package-lock.json, x/package-lock.json\n"},
		{"of an unknown version", base, files{"x/package-lock.json": `{"lockfileVersion": 4}`}, "anomaly (unknown lockfile version): npm package-lock.json, x/package-lock.json\n"},
		{"a FIFO", base, files{"x/package-lock.json": fifo}, "anomaly (not a regular file): npm package-lock.json, x/package-lock.json\n"},
		{"a link", base, files{"x/package-lock.json": link + "../package-lock.json"}, "anomaly (not a regular file): npm package-lock.json, x/package-lock.json\n"},
		{"of go's", base, files{"x/go.sum": "x\n", "go.mod": "!", "go.work": "!", "go.work.sum": "!"},
			"anomaly (doesn't parse): go go.mod, go.mod\nanomaly (doesn't parse): go go.work, go.work\nanomaly (doesn't parse): go go.work.sum, go.work.sum\nanomaly (doesn't parse): go go.sum, x/go.sum\n"},
		{"it was broken, and isn't any more", base.with(files{"x/package-lock.json": "{"}), base, "routine (no code changed): npm x 1.0.0, x/package-lock.json\n"},
		{"it was broken, and still is", files{"package-lock.json": "{"}, files{"package-lock.json": "{ "}, "anomaly (doesn't parse): npm package-lock.json, package-lock.json\n"},
		{"it is broken, and didn't change", files{"package-lock.json": "{", "node_modules/a/x": "x"}, files{"node_modules/a/x": "y"},
			"drift, 1 changed (files changed, in no lockfile): npm a, node_modules/a: node_modules/a/x\n"},
		{"a broken npm-shrinkwrap.json beside a good file", base, files{"npm-shrinkwrap.json": "{"}, "anomaly (doesn't parse): npm npm-shrinkwrap.json, npm-shrinkwrap.json\n"},
		{"a file that npm doesn't read", base.with(files{"npm-shrinkwrap.json": npm(a)}), files{"package-lock.json": npm("node_modules/a 9.0.0 0")},
			"routine (same pins): npm package-lock.json, package-lock.json\n"},
		{"kinds with no reader", base, files{"uv.lock": "x", "Cargo.lock": "x", "requirements.txt": "x", "app/requirements-dev.txt": "x", "yarn.lock": "x"},
			"changed (no reader for it yet): cargo Cargo.lock, Cargo.lock\n" +
				"changed (no reader for it yet): python requirements-dev.txt, app/requirements-dev.txt\n" +
				"changed (no reader for it yet): python requirements.txt, requirements.txt\n" +
				"changed (no reader for it yet): python uv.lock, uv.lock\n" +
				"changed (no reader for it yet): npm yarn.lock, yarn.lock\n"},
		{"one that is gone", base.with(files{"uv.lock": "x"}), files{"uv.lock": gone}, "changed (no reader for it yet): python uv.lock, uv.lock\n"},
		{"kinds that nothing here reads", base, files{"y/yarn.lock": "x", "pnpm-lock.yaml": "x", "poetry.lock": "x", "Pipfile.lock": "x", "Gemfile.lock": "x", "composer.lock": "x", "bun.lockb": "x"}, ""},
		{"files in a tree and in a git dir with such a name", files{"node_modules/a/x": "x", ".git/HEAD": "ref: refs/heads/main\n", ".git/objects/x": "x", ".git/refs/heads/go.sum": "x"},
			files{"node_modules/a/go.sum": "x", ".git/refs/heads/go.sum": "y", ".git/refs/heads/uv.lock": "y"},
			"drift, 1 added (files changed, in no lockfile): npm a, node_modules/a: node_modules/a/go.sum\n"},
	} {
		r.check(t, t.TempDir())
	}
}
