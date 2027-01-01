package depdiff

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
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
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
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
		if text == gone {
			continue
		}
		p := filepath.Join(dir, rel)
		err := os.MkdirAll(filepath.Dir(p), 0o755)
		if err == nil {
			switch to, isLink := strings.CutPrefix(text, link); {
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

// cachedBoth is a cache with the zips of two modules that have one path and version, and the go.sum lines of each.
func cachedBoth(t testing.TB, a, b goproxytest.Module) (cache, sumA, sumB string) {
	t.Helper()
	cache, ofA := cached(t, a)
	from, ofB := cached(t, b)
	blobs, err := os.ReadDir(filepath.Join(from, "blobs"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range blobs {
		if err := os.Rename(filepath.Join(from, "blobs", f.Name()), filepath.Join(cache, "blobs", f.Name())); err != nil {
			t.Fatal(err)
		}
	}
	return cache, ofA(a.Path + " " + a.Version), ofB(b.Path + " " + b.Version)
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

// check compares the two trees twice: each file written anew, and those with the same text one file in both, as in two snapshots.
func (r row) check(t *testing.T, cache string) {
	t.Run(r.name, func(t *testing.T) {
		base, snap := t.TempDir(), t.TempDir()
		now := r.base.with(r.then)
		r.base.put(t, base)
		now.put(t, snap)
		for _, how := range []string{"written anew", "as in snapshots"} {
			if got := show(report(t, base, snap, cache, r.base, now)); got != r.want {
				t.Errorf("%s: got\n%s\nwant\n%s", how, got, r.want)
			}
			asInSnapshots(t)
		}
	})
}

// asInSnapshots makes a file the same one in both trees if its text is, for the rest of the test: a snapshot keeps the inode number and the
// ctime of what didn't change.
func asInSnapshots(t testing.TB) {
	was := treediff.Stamp
	t.Cleanup(func() { treediff.Stamp = was })
	treediff.Stamp = func(e wsfs.Entry) (string, error) {
		f, err := e.Open()
		if err != nil {
			return e.Mode.Type().String(), nil
		}
		defer f.Close()
		h := sha256.New()
		_, err = io.Copy(h, io.NewSectionReader(f, 0, e.Size))
		return fmt.Sprintf("%x", h.Sum(nil)), err
	}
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
	const keepB, goneB = "node_modules/b 1.0.0 2", "routine, 1 deleted (removed): npm b 1.0.0, node_modules/b\n"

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
		{"another file in the place of all of a package's", base, files{b: gone, "node_modules/b/x.js": "planted"},
			"drift, 1 added, 1 deleted (files changed, same version): npm b 1.0.0, node_modules/b: node_modules/b/index.js node_modules/b/x.js\n"},
		{"a package that is gone", base, files{b: gone}.with(lock("node_modules/a 1.2.0 1")), goneB},
		{"a package that is gone, but not its pin", base, files{b: gone}, goneB},
		{"one whose pin has another hash", base, files{b: gone}.with(lock("node_modules/a 1.2.0 1", "node_modules/b 1.0.0 3")),
			"anomaly (same version, other hash): npm b 1.0.0, package-lock.json\n" + goneB},
		{"one whose pin is older", base, files{b: gone}.with(lock("node_modules/a 1.2.0 1", "node_modules/b 0.9.0 3")), "anomaly (downgrade): npm b 1.0.0 to 0.9.0, package-lock.json\n" + goneB},
		{"one whose pin is another package", base, files{b: gone}.with(lock("node_modules/a 1.2.0 1", `"node_modules/b": {"name": "real", "version": "1.0.0", "integrity": "sha512-`+digest(3, 64)+`"}`)),
			"anomaly (other source): npm real 1.0.0, package-lock.json\n" + goneB},
		{"one whose pin is newer", base, files{b: gone}.with(lock("node_modules/a 1.2.0 1", "node_modules/b 1.1.0 3")), goneB + "routine (no code changed): npm b 1.0.0 to 1.1.0, package-lock.json\n"},
		{"one with an odd pin in a second lockfile", files{"app/" + b: "b", "package-lock.json": npm("app/node_modules/b 1.0.0 2"), "app/package-lock.json": npm(keepB)}, files{"app/" + b: gone, "package-lock.json": npm("app/node_modules/b 1.0.0 3")},
			"anomaly (same version, other hash): npm b 1.0.0, package-lock.json\nroutine, 1 deleted (removed): npm b 1.0.0, app/node_modules/b\n"},
		{"one that no pin was for, and its first pin", base.with(lock("node_modules/a 1.2.0 1")), files{b: gone}.with(lock("node_modules/a 1.2.0 1", "node_modules/b 1.0.0 0")),
			"anomaly (no hash): npm b 1.0.0, package-lock.json\nroutine, 1 deleted (removed): npm b, node_modules/b\n"},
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

		{"another package of the same version, where there was no hash", files{a: "a"}.with(lock("node_modules/a 1.2.0 0")),
			files{a: "new"}.with(lock(`"node_modules/a": {"name": "real", "version": "1.2.0", "integrity": "sha512-` + digest(3, 64) + `"}`)),
			"anomaly, 1 changed (other source): npm real 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"another build of a version", base, files{a: "new"}.with(lock("node_modules/a 1.2.0+2 3", keepB)),
			"changed, 1 changed (new version, changed code): npm a 1.2.0 to 1.2.0+2, node_modules/a: node_modules/a/index.js\n"},

		{"a package in no lockfile", base, files{"node_modules/@s/c/index.js": "c"}, "drift, 1 added (files changed, in no lockfile): npm @s/c, node_modules/@s/c: node_modules/@s/c/index.js\n"},
		{"a package of a project that has none", files{"node_modules/a/x.js": "a"}, files{"node_modules/@s/c/index.js": "c"}, "new, 1 added (new code): npm @s/c, node_modules/@s/c: node_modules/@s/c/index.js\n"},
		{"a package in a node_modules/ of which the lockfile says nothing", base.with(files{"tools/node_modules/a/x.js": "a"}), files{"tools/node_modules/c/x.js": "c"},
			"new, 1 added (new code): npm c, tools/node_modules/c: tools/node_modules/c/x.js\n"},
		{"such a package below what was a file, and below what was a link", base.with(files{"f": "x", "l": link + "node_modules"}), files{"f": gone, "f/node_modules/c/x.js": "c", "l": gone, "l/node_modules/c/x.js": "c"},
			"new, 1 added (new code): npm c, f/node_modules/c: f/node_modules/c/x.js\nnew, 1 added (new code): npm c, l/node_modules/c: l/node_modules/c/x.js\n"},
		{"a file right in such a node_modules/ that is new, and one in a node_modules/ that is there", base.with(files{"tools/node_modules/a/x.js": "a"}), files{"data/node_modules/c.js": "c", "tools/node_modules/c.js": "c"},
			"drift, 1 added (files changed, in no lockfile): npm c.js, tools/node_modules/c.js: tools/node_modules/c.js\n" +
				"new, 1 added (new code): npm c.js, data/node_modules/c.js: data/node_modules/c.js\n"},
		{"a file in the folder of a package that had only others below it", base.with(files{"tools/node_modules/a/node_modules/b/x.js": "b"}), files{"tools/node_modules/a/x.js": "planted"},
			"drift, 1 added (files changed, in no lockfile): npm a, tools/node_modules/a: tools/node_modules/a/x.js\n"},
		{"a new package in one that no list names, one where a tool's links are, and what pnpm keeps", base.with(files{"node_modules/u/x.js": "u"}),
			files{"node_modules/u/node_modules/c/x.js": "planted", "node_modules/.bin/u/node_modules/c/x.js": "planted", "node_modules/.pnpm/c@1/node_modules/c/x.js": "c"},
			"drift, 1 added (files changed, in no lockfile): npm c, node_modules/.bin/u/node_modules/c: node_modules/.bin/u/node_modules/c/x.js\n" +
				"drift, 1 added (files changed, in no lockfile): npm c, node_modules/u/node_modules/c: node_modules/u/node_modules/c/x.js\n" +
				"new, 1 added (new code): npm c, node_modules/.pnpm/c@1/node_modules/c: node_modules/.pnpm/c@1/node_modules/c/x.js\n"},
		{"a link in the place of packages that pnpm keeps", base.with(files{"node_modules/.pnpm/c@1/node_modules/c/x.js": "c"}),
			files{"node_modules/.pnpm/c@1/node_modules/c/x.js": gone, "node_modules/.pnpm/c@1/node_modules": link + "../../../lib"},
			"drift, 1 added (files changed, in no lockfile): npm node_modules, node_modules/.pnpm/c@1/node_modules: node_modules/.pnpm/c@1/node_modules\n" +
				"routine, 1 deleted (removed): npm c, node_modules/.pnpm/c@1/node_modules/c\n"},
		{"a new file in the folder of a package that was part of another one", base.with(files{"node_modules/a/node_modules/c/x.js": "c"}), files{"node_modules/a/node_modules/c/y.js": "planted"}.with(lock(keepB)),
			"drift, 1 added (files changed, in no lockfile): npm c, node_modules/a/node_modules/c: node_modules/a/node_modules/c/y.js\n" +
				"changed (same pins, other text): npm package-lock.json, package-lock.json\n"},
		{"the first code of a package that the lockfile names no more", base.with(lock("node_modules/a 1.2.0 1", keepB, "node_modules/c 1.0.0 3")), files{"node_modules/c/x.js": "c"}.with(lock("node_modules/a 1.2.0 1", keepB)),
			"drift, 1 added (files changed, in no lockfile): npm c 1.0.0, node_modules/c: node_modules/c/x.js\n"},
		{"the first install, and what is in no lockfile", lock("node_modules/a 1.2.0 1"),
			files{a: "a", "node_modules/.bin/a": run + "planted", "node_modules/@s/d.js": "planted", "node_modules/b.js": "planted", "node_modules/c/x.js": "planted"},
			"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n" +
				"drift, 1 added (files changed, in no lockfile): npm d.js, node_modules/@s/d.js: node_modules/@s/d.js\n" +
				"drift, 1 added (files changed, in no lockfile): npm b.js, node_modules/b.js: node_modules/b.js\n" +
				"drift, 1 added (files changed, in no lockfile): npm c, node_modules/c: node_modules/c/x.js\n" +
				"new, 1 added (new code): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"what tools keep beside the packages", base, files{"node_modules/.vite/deps/a.js": "a", "node_modules/.modules.yaml": "x"},
			"new, 1 added (new code): npm .modules.yaml, node_modules/.modules.yaml: node_modules/.modules.yaml\n" +
				"new, 1 added (new code): npm .vite, node_modules/.vite: node_modules/.vite/deps/a.js\n"},
		{"what tools keep there, on the next day", base.with(files{"node_modules/.vite/deps/a.js": "a", "node_modules/.vite/deps/b.js": "b", "node_modules/.modules.yaml": "x", "node_modules/.cache/x": "x"}),
			files{"node_modules/.vite/deps/a.js": "b", "node_modules/.vite/deps/b.js": gone, "node_modules/.vite/deps/c.js": "c", "node_modules/.modules.yaml": "y", "node_modules/.cache/x": gone},
			"new, 1 changed (new code): npm .modules.yaml, node_modules/.modules.yaml: node_modules/.modules.yaml\n" +
				"new, 1 added, 1 changed (new code): npm .vite, node_modules/.vite: node_modules/.vite/deps/a.js node_modules/.vite/deps/c.js\n" +
				"routine, 1 deleted (removed): npm .cache, node_modules/.cache\n" +
				"routine, 1 deleted (removed): npm .vite, node_modules/.vite\n"},
		{"a new .git/ beside the packages", base, files{"node_modules/.git/HEAD": "ref: refs/heads/main\n"},
			"drift, 1 added (files changed, in no lockfile): npm .git, node_modules/.git: node_modules/.git/HEAD\n"},
		{"scripts that pnpm runs at each install", base, files{"node_modules/.hooks/install": run + "planted"},
			"drift, 1 added (files changed, in no lockfile): npm .hooks, node_modules/.hooks: node_modules/.hooks/install\n"},
		{"a command that leads into what a tool keeps", base.with(files{"node_modules/.bin/a": link + "../a/index.js", "node_modules/.vite/x.js": "x"}), files{"node_modules/.bin/a": link + "../.vite/x.js", "node_modules/.vite/x.js": "planted"},
			"drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n" +
				"new, 1 changed (new code): npm .vite, node_modules/.vite: node_modules/.vite/x.js\n"},
		{"a changed package in no lockfile", files{"node_modules/@s/c/index.js": "c"}, files{"node_modules/@s/c/index.js": "d"},
			"drift, 1 changed (files changed, in no lockfile): npm @s/c, node_modules/@s/c: node_modules/@s/c/index.js\n"},
		{"a package that no pin names, in one that a pin does", base.with(files{"node_modules/a/node_modules/c/x.js": "c"}), files{"node_modules/a/node_modules/c/x.js": "planted"},
			"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/node_modules/c/x.js\n"},
		{"a file in the place of a package's link", files{"node_modules/@s/c": link + "../../lib/c"}, files{"node_modules/@s/c": "c"},
			"drift, 1 changed (files changed, in no lockfile): npm @s/c, node_modules/@s/c: node_modules/@s/c\n"},
		{"a link in the place of a file of the tree", files{"node_modules/@s/c": "c"}, files{"node_modules/@s/c": link + "../../lib/c"},
			"drift, 1 changed (files changed, in no lockfile): npm @s/c, node_modules/@s/c: node_modules/@s/c\n"},
		{"packages that the project names", base.with(files{"package.json": `{"dependencies": {"b": "1", "x.js": "1"}}`}), files{a: "planted", b: "planted", "node_modules/x.js": "x"},
			"drift, direct, 1 changed (files changed, same version): npm b 1.0.0, node_modules/b: node_modules/b/index.js\n" +
				"drift, direct, 1 added (files changed, in no lockfile): npm x.js, node_modules/x.js: node_modules/x.js\n" +
				"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"one that a project further down names, whose lockfile is gone", files{"web/package.json": `{"dependencies": {"a": "1"}}`, "web/package-lock.json": npm("node_modules/a 1.2.0 1"), "web/node_modules/a/x.js": "a"},
			files{"web/package-lock.json": gone, "web/node_modules/a/x.js": "planted"},
			"drift, direct, 1 changed (files changed, same version): npm a 1.2.0, web/node_modules/a: web/node_modules/a/x.js\n"},
		{"files of no package", files{"node_modules/x.js": "x", "node_modules/z.js": "z"}, files{"node_modules/x.js": "planted", "node_modules/y.js": "y", "node_modules/z.js": gone},
			"drift, 1 changed (files changed, in no lockfile): npm x.js, node_modules/x.js: node_modules/x.js\n" +
				"drift, 1 added (files changed, in no lockfile): npm y.js, node_modules/y.js: node_modules/y.js\n" +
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
		{"two lockfiles of the base, the farther one with the version of now", files{"app/package-lock.json": npm("node_modules/c 2.0.0 3"), "app/node_modules/c/x.js": "x"}.with(lock("app/node_modules/c 1.1.0 4")),
			files{"app/package-lock.json": npm("node_modules/c 1.1.0 5"), "app/node_modules/c/x.js": "y"}.with(lock()),
			"anomaly, 1 changed (same version, other hash): npm c 1.1.0, app/node_modules/c: app/node_modules/c/x.js\n"},
		{"two lockfiles, each with an odd pin of it", files{"app/package-lock.json": npm("node_modules/c 2.0.0 3"), "app/node_modules/c/x.js": "x"}.with(lock("app/node_modules/c 2.0.0 3")),
			files{"app/package-lock.json": npm("node_modules/c 1.1.0 4"), "app/node_modules/c/x.js": "y"}.with(lock("app/node_modules/c 3.0.0 0")),
			"anomaly, 1 changed (downgrade): npm c 2.0.0 to 1.1.0, app/node_modules/c: app/node_modules/c/x.js\nanomaly (no hash): npm c 2.0.0 to 3.0.0, package-lock.json\n"},
		{"an edit, and an odd pin of it in the farther lockfile", files{"app/package-lock.json": npm("node_modules/c 2.0.0 3"), "app/node_modules/c/x.js": "x"}.with(lock("app/node_modules/c 2.0.0 3")),
			files{"app/node_modules/c/x.js": "y"}.with(lock("app/node_modules/c 1.1.0 4")),
			"drift, 1 changed (files changed, same version): npm c 2.0.0, app/node_modules/c: app/node_modules/c/x.js\nanomaly (downgrade): npm c 2.0.0 to 1.1.0, package-lock.json\n"},
		{"one new version in two lockfiles", files{"app/package-lock.json": npm("node_modules/c 2.0.0 3"), "app/node_modules/c/x.js": "x"}.with(lock("app/node_modules/c 2.0.0 3")),
			files{"app/package-lock.json": npm("node_modules/c 2.1.0 4"), "app/node_modules/c/x.js": "y"}.with(lock("app/node_modules/c 2.1.0 4")),
			"changed, 1 changed (new version, changed code): npm c 2.0.0 to 2.1.0, app/node_modules/c: app/node_modules/c/x.js\n"},
		{"but it is another package", files{"app/package-lock.json": npm("node_modules/c 2.0.0 3"), "app/node_modules/c/x.js": "x"}.with(
			lock(`"app/node_modules/c": {"name": "real", "version": "1.1.0", "integrity": "sha512-` + digest(4, 64) + `"}`)),
			files{"app/package-lock.json": npm("node_modules/c 1.1.0 5"), "app/node_modules/c/x.js": "y"}.with(lock()),
			"anomaly, 1 changed (downgrade): npm c 2.0.0 to 1.1.0, app/node_modules/c: app/node_modules/c/x.js\n"},
		{"a nearer lockfile that a task planted", files{"app/node_modules/c/x.js": "x"}.with(lock("app/node_modules/c 1.0.0 3")),
			files{"app/node_modules/c/x.js": "y", "app/package-lock.json": npm("node_modules/c 1.1.0 4")},
			"drift, 1 changed (files changed, same version): npm c 1.0.0, app/node_modules/c: app/node_modules/c/x.js\nroutine (no code changed): npm c 1.0.0 to 1.1.0, app/package-lock.json\n"},

		{"what a tool made for a package", base, files{"node_modules/.bin/a": link + "../a/index.js", a: "new"}.with(lock("node_modules/a 1.3.0 3", keepB)),
			"changed, 1 added, 1 changed (new version, changed code): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/.bin/a node_modules/a/index.js\n"},
		{"a script in the place of a tool's link", base.with(files{"node_modules/.bin/a": link + "../a/index.js"}), files{"node_modules/.bin/a": run + "planted"},
			"drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/a\n"},
		{"a new script beside the tools' links", base.with(files{"node_modules/.bin/a": link + "../a/index.js"}), files{"node_modules/.bin/c": run + "planted"},
			"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/c\n"},
		{"a link in the place of all packages", base, files{a: gone, b: gone, "node_modules/a/lib/x.js": gone, "node_modules": link + "lib"},
			"drift, 1 added (files changed, in no lockfile): npm node_modules, node_modules: node_modules\n" +
				"routine, 2 deleted (removed): npm a 1.2.0, node_modules/a\nroutine, 1 deleted (removed): npm b 1.0.0, node_modules/b\n"},
		{"a link to the packages of another directory, where there were none", files{"d/x": "x"}, files{"node_modules": link + "d", "d/node_modules": link + "../../main/node_modules"},
			"new, 1 added (new code): npm node_modules, d/node_modules: d/node_modules\nnew, 1 added (new code): npm node_modules, node_modules: node_modules\n"},
		{"such a link in the place of the packages that a lockfile names", files{"d/x": "x"}.with(lock("node_modules/a 1.2.0 1")), files{"node_modules": link + "d", "d/node_modules": link + "../../main/node_modules"},
			"drift, 1 added (files changed, in no lockfile): npm node_modules, node_modules: node_modules\nnew, 1 added (new code): npm node_modules, d/node_modules: d/node_modules\n"},
		{"a link in the place of a scope", files{"node_modules/@s/c/index.js": "c"}.with(lock("node_modules/@s/c 1.0.0 1")), files{"node_modules/@s/c/index.js": gone, "node_modules/@s": link + "../lib"},
			"drift, 1 added (files changed, in no lockfile): npm @s, node_modules/@s: node_modules/@s\n" +
				"routine, 1 deleted (removed): npm @s/c 1.0.0, node_modules/@s/c\n"},
		{"a link of a tool to a package in no lockfile", files{}, files{"node_modules/.bin/c": link + "../c/index.js", "node_modules/c/index.js": "c"},
			"new, 2 added (new code): npm c, node_modules/c: node_modules/.bin/c node_modules/c/index.js\n"},
		{"a link to a package's folder", base, files{"node_modules/.bin/c": link + "../c", "node_modules/c/index.js": "c"},
			"drift, 2 added (files changed, in no lockfile): npm c, node_modules/c: node_modules/.bin/c node_modules/c/index.js\n"},
		{"a link to a file right in the node_modules/, and one to the folder itself", base, files{"node_modules/.bin/c": link + "../c.js", "node_modules/c.js": "c", "x/node_modules": link + "../node_modules"},
			"drift, 1 added (files changed, in no lockfile): npm c.js, node_modules/c.js: node_modules/.bin/c\n" +
				"drift, 1 added (files changed, in no lockfile): npm c.js, node_modules/c.js: node_modules/c.js\n" +
				"new, 1 added (new code): npm node_modules, x/node_modules: x/node_modules\n"},
		{"a new command that leads to a new package elsewhere, of which no lockfile says anything", base, files{"node_modules/.bin/c": link + "../../data/node_modules/c/x.js", "data/node_modules/c/x.js": "planted"},
			"drift, 1 added (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/c\n" +
				"new, 1 added (new code): npm c, data/node_modules/c: data/node_modules/c/x.js\n"},
		{"the same with no lockfile at all, as yarn has it in a workspace", files{}, files{"app/node_modules/.bin/c": link + "../../../node_modules/c/x.js", "node_modules/c/x.js": "c"},
			"new, 2 added (new code): npm c, node_modules/c: app/node_modules/.bin/c node_modules/c/x.js\n"},
		{"a link out of the tree", files{}, files{"node_modules/.bin/c": link + "../../x", "node_modules/.bin/d": link + "/bin/sh", "node_modules/.bin/e": link + "../../../x",
			"node_modules/.bin/f": link + "/../c/x.js", "node_modules/.bin/g": link + "../../../node_modules/c/x.js", "node_modules/.bin/h": link + "../../vendor/example.com/m/m.go"},
			"new, 6 added (new code): npm .bin, node_modules/.bin: node_modules/.bin/c node_modules/.bin/d node_modules/.bin/e node_modules/.bin/f node_modules/.bin/g node_modules/.bin/h\n"},
		{"npm's own list, and what it lists", base.with(files{"node_modules/.package-lock.json": "{}"}), files{"node_modules/.package-lock.json": "{ }", a: "new"}.with(lock("node_modules/a 1.3.0 3", keepB)),
			"changed, 1 changed (new version, changed code): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/a/index.js\n"},
		{"npm's own list alone", base.with(files{"node_modules/.package-lock.json": "{}"}), files{"node_modules/.package-lock.json": "{ }"},
			"drift, 1 changed (files changed, in no lockfile): npm .package-lock.json, node_modules/.package-lock.json: node_modules/.package-lock.json\n"},
		{"npm's own list goes", base.with(files{"node_modules/.package-lock.json": "{}"}), files{"node_modules/.package-lock.json": gone}, ""},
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
	const other, others = `"c": "git+ssh://me:secret@f.example/c.git#0123456789012345678901234567890123456789"`, "=> git+ssh://***@f.example/c.git#0123456789012345678901234567890123456789"

	// a lockfile whose nested packages are 1,024 bytes deep below the target of a link, which is more below the link
	deep := func(version string) string {
		name := strings.Repeat("a", 200)
		return `{"lockfileVersion": 1, "dependencies": {"l": {"version": "file:lib", ` + strings.Repeat(`"dependencies": {"`+name+`": {"version": "1.0.0", `, 4) +
			`"dependencies": {"` + name[:150] + `": {"version": "1.0.0"}}` + strings.Repeat("}}", 4) + `}, "z": {"version": "` + version + `", "integrity": "sha512-` + digest(version[2], 64) + `"}}}`
	}

	for _, r := range []row{
		{"new", lock(a), lock(a, b), "routine (no code changed): npm b 1.0.0, package-lock.json\n"},
		{"new, in a new lockfile", files{}, lock(a), "routine (no code changed): npm a 1.2.0, package-lock.json\n"},
		{"changed", lock(a), lock("node_modules/a 1.3.0 3"), "routine (no code changed): npm a 1.2.0 to 1.3.0, package-lock.json\n"},
		{"changed, in npm's other lockfile", lock(a), files{"package-lock.json": gone, "npm-shrinkwrap.json": npm("node_modules/a 1.3.0 3")},
			"routine (no code changed): npm a 1.2.0 to 1.3.0, npm-shrinkwrap.json\n"},
		{"gone", lock(a, b), lock(a), "routine (removed): npm b 1.0.0, package-lock.json\n"},
		{"gone with the lockfile", lock(a), files{"package-lock.json": gone}, "routine (removed): npm a 1.2.0, package-lock.json\n"},
		{"of a direct package", lock(a).with(files{"package.json": `{"dependencies": {"b": "1"}}`}), lock(a, b, "node_modules/c 1.0.0 3"),
			"routine, direct (no code changed): npm b 1.0.0, package-lock.json\n" +
				"routine (no code changed): npm c 1.0.0, package-lock.json\n"},
		{"a downgrade", lock(a), lock("node_modules/a 1.1.9 3"), "anomaly (downgrade): npm a 1.2.0 to 1.1.9, package-lock.json\n"},
		{"another hash at the same address, and no version", lock(fmt.Sprintf(`"node_modules/a": {"version": "1.2.0", "resolved": "https://e.example/a.tgz", "integrity": "sha512-%s"}`, digest('1', 64))),
			lock(fmt.Sprintf(`"node_modules/a": {"resolved": "https://e.example/a.tgz", "integrity": "sha512-%s"}`, digest('2', 64))),
			"anomaly (versions can't be compared): npm a 1.2.0 => https://e.example/a.tgz to => https://e.example/a.tgz, package-lock.json\n"},
		{"another hash", lock(a), lock("node_modules/a 1.2.0 3"), "anomaly (same version, other hash): npm a 1.2.0, package-lock.json\n"},
		{"no hash any more", lock(a), lock("node_modules/a 1.2.0 0"), "anomaly (no hash): npm a 1.2.0, package-lock.json\n"},
		{"new, with no hash", lock(a), lock(a, "node_modules/b 1.0.0 0"), "anomaly (no hash): npm b 1.0.0, package-lock.json\n"},
		{"another source", lock(a), lock(`"node_modules/a": {"version": "1.2.0", "resolved": "git+https://e.example/a.git#0123456789012345678901234567890123456789"}`),
			"anomaly (other source): npm a 1.2.0 to 1.2.0 => git+https://e.example/a.git#0123456789012345678901234567890123456789, package-lock.json\n"},
		{"a new local folder", lock(a), lock(a, `"node_modules/c": {"resolved": "lib/c", "link": true}`, `"lib/c": {"version": "0.1.0"}`),
			"routine (no code changed): npm c => file:lib/c, package-lock.json\n"},
		{"a local folder that is gone", lock(a, `"node_modules/c": {"resolved": "lib/c", "link": true}`, `"lib/c": {"version": "0.1.0", "bin": {"c": "x.js"}}`), lock(a),
			"routine (removed): npm c => file:lib/c, package-lock.json\n"},
		{"a new bundled package", lock(a), lock(a, `"node_modules/a/node_modules/c": {"version": "3.0.0", "inBundle": true}`),
			"changed (bundled, no code changed): npm c 3.0.0 => bundled, package-lock.json\n"},
		{"an older bundled package", lock(a, `"node_modules/a/node_modules/c": {"version": "3.0.0", "inBundle": true}`), lock(a, `"node_modules/a/node_modules/c": {"version": "2.0.0", "inBundle": true}`),
			"anomaly (downgrade): npm c 3.0.0 => bundled to 2.0.0 => bundled, package-lock.json\n"},
		{"the same in two lockfiles", files{"app/x": "x"}, lock("app/node_modules/c 1.0.0 3").with(files{"app/package-lock.json": npm("node_modules/c 1.0.0 3")}),
			"routine (no code changed): npm c 1.0.0, app/package-lock.json\n"},
		{"another one in a second lockfile", lock("app/node_modules/c 1.0.0 3"), files{"app/package-lock.json": npm("node_modules/c 0.9.0 4")},
			"anomaly (downgrade): npm c 1.0.0 to 0.9.0, app/package-lock.json\n"},
		{"another hash for the version that a second lockfile has", lock("app/node_modules/c 1.0.0 3").with(files{"app/package-lock.json": npm("node_modules/c 1.1.0 4")}), lock("app/node_modules/c 1.1.0 5"),
			"anomaly (same version, other hash): npm c 1.1.0, package-lock.json\n"},

		{"a new request for a source", lock(project(""), asks("node_modules/a", "1.2.0", 1, "")), lock(project(""), asks("node_modules/a", "1.2.0", 1, git)),
			"anomaly (no hash): npm c " + shown + " for node_modules/a, package-lock.json\n"},
		{"a new request of the project itself", lock(project("")).with(files{"package.json": `{"dependencies": {` + git + `}}`}), lock(project(git)),
			"anomaly, direct (no hash): npm c " + shown + ", package-lock.json\n"},
		{"a request for another source", lock(project(""), asks("node_modules/a", "1.2.0", 1, git)), lock(project(""), asks("node_modules/a", "1.2.0", 1, other)),
			"anomaly (other source): npm c " + shown + " for node_modules/a to " + others + " for node_modules/a, package-lock.json\n"},
		{"a request in a lockfile that is gone", lock(project(""), asks("node_modules/a", "1.2.0", 1, git)), files{"package-lock.json": gone},
			"routine (removed): npm a 1.2.0, package-lock.json\n"},
		{"a request in a lockfile that nobody can read any more", lock(project(""), asks("node_modules/a", "1.2.0", 1, git)), files{"package-lock.json": "{"},
			"anomaly (doesn't parse): npm package-lock.json, package-lock.json\n"},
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
		{"a bundleDependencies in the file that npm goes by once npm-shrinkwrap.json is gone", lock(`"node_modules/a": {"version": "1.2.0", "bundleDependencies": ["b"]}`).with(files{"npm-shrinkwrap.json": npm(`"node_modules/a": {"version": "1.2.0"}`)}),
			files{"npm-shrinkwrap.json": gone}, text},
		{"the same text in the file that npm goes by then", lock(a).with(files{"npm-shrinkwrap.json": npm(a)}), files{"npm-shrinkwrap.json": gone}, ""},
		{"a change in the file that npm goes by then", lock(project(`"a": "2"`), a).with(files{"npm-shrinkwrap.json": npm(project(`"a": "1"`), a)}), lock(project(`"a": "2"`), a).with(files{"npm-shrinkwrap.json": gone, "package-lock.json": npm(project(`"a": "2"`), a) + "\n"}), text},
		{"another range that a changed pin explains", lock(project(`"a": "1", "b": "1"`), a, b), lock(project(`"a": "2", "b": "1"`), "node_modules/a 2.0.0 3", b),
			"routine (no code changed): npm a 1.2.0 to 2.0.0, package-lock.json\n"},
		{"another range that none explains", lock(project(`"a": "1", "b": "1"`), a, b), lock(project(`"a": "2", "b": "2"`), "node_modules/a 2.0.0 3", b),
			text + "routine (no code changed): npm a 1.2.0 to 2.0.0, package-lock.json\n"},
		{"a bundleDependencies beside a new request", lock(project("")), lock(`"": {"name": "app", "dependencies": {` + git + `}, "bundleDependencies": ["z"]}`),
			"anomaly (no hash): npm c " + shown + ", package-lock.json\n" + text},
		{"what a new local folder says", lock(a), lock(a, `"node_modules/c": {"resolved": "lib/c", "link": true}`, `"lib/c": {"version": "0.1.0", "bin": {"c": "x.js"}}`),
			"routine (no code changed): npm c => file:lib/c, package-lock.json\n"},
		{"what a local folder says that was there, beside a new link to it", lock(a, `"node_modules/c": {"resolved": "lib/c", "link": true}`, `"lib/c": {"bin": {"c": "x.js"}}`),
			lock(a, `"node_modules/c": {"resolved": "lib/c", "link": true}`, `"node_modules/d": {"resolved": "lib/c", "link": true}`, `"lib/c": {"bin": {"c": "y.js"}}`),
			text + "routine (no code changed): npm d => file:lib/c, package-lock.json\n"},
		{"a path that NPMRest can't take", files{"package-lock.json": deep("1.0.0")}, files{"package-lock.json": deep("1.1.0")},
			text + "routine (no code changed): npm z 1.0.0 to 1.1.0, package-lock.json\n"},
		{"only spaces", lock(a), files{"package-lock.json": npm(a) + "\n"}, text},
	} {
		r.check(t, t.TempDir())
	}
}

// #35: which module each changed file of a vendor/ is of, what a cached zip says of it, and the class of each module and pin.
func TestGo(t *testing.T) {
	module := func(path, version, goes string) goproxytest.Module {
		name := filepath.Base(path)
		return goproxytest.Module{Path: path, Version: version, Files: map[string]string{"cmd/first.go": "package main // before the go.mod in the zip\n", "go.mod": "module " + path + "\n\ngo " + goes + "\n",
			name + ".go": "package " + name + "\n\nconst Version = \"" + version + "\"\n", "sub/sub.go": "package sub\n\nconst Version = \"" + version + "\"\n", "sub/more.go": "package sub\n"}}
	}
	m1, m2, n := module("example.com/m", "v1.0.0", "1.26"), module("example.com/m", "v1.1.0", "1.21"), module("example.com/n", "v1.0.0", "1.26")
	inM := goproxytest.Module{Path: "example.com/m/sub", Version: "v1.0.0", Files: map[string]string{"go.mod": "module example.com/m/sub\n\ngo 1.26\n", "sub.go": "package sub // of its own\n", "more.go": m1.Files["sub/more.go"], "x/x.go": "package x\n"}}
	old, v2 := module("example.com/old", "v1.0.0", "1.16"), module("example.com/m/x/v2", "v2.0.0", "1.26")
	odd := module("example.com/odd", "v1.0.0", "1.26\n\nreplace example.com/x => \"./a//b\"")
	// inner lies in the path of outer, so go can take in/p from the one and in/q from the other
	outer := goproxytest.Module{Path: "example.com/o", Version: "v1.0.0", Files: map[string]string{"go.mod": "module example.com/o\n\ngo 1.26\n", "in/p/p.go": "package p\n", "in/r/r.go": "package r\n", "in/r/data/x": "x\n"}}
	inner := goproxytest.Module{Path: "example.com/o/in", Version: "v1.0.0", Files: map[string]string{"go.mod": "module example.com/o/in\n\ngo 1.26\n", "q/q.go": "package q\n", "r/r.go": "package r\n", "p/low/low.go": "package low\n"}}
	cache, sum := cached(t, m1, m2, n, inM, old, v2, odd, outer, inner)
	const m, sub, data = "vendor/example.com/m/m.go", "vendor/example.com/m/sub/sub.go", "vendor/example.com/m/data/x"
	const isM = "go example.com/m v1.0.0, vendor/example.com/m"
	req := func(lines ...string) files { return files{"go.mod": gomod(lines...)} }
	list := func(lines ...string) files { return files{"vendor/modules.txt": modules(lines...)} }
	base := files{"go.sum": sum("example.com/m v1.0.0")}.with(req("require example.com/m v1.0.0"), list("example.com/m v1.0.0: example.com/m"), vendored(m1, ""))
	// noted is the modules.txt of w with another note of the Go version for the modules in lines
	noted := func(w files, note string, lines ...string) files {
		text := w["vendor/modules.txt"]
		for _, l := range lines {
			text = strings.Replace(text, "# "+l+"\n## explicit; go 1.26\n", "# "+l+"\n## explicit"+note+"\n", 1)
		}
		return files{"vendor/modules.txt": text}
	}
	const older = "; go 1.21"
	// headed is the modules.txt of w as "go work vendor" writes it
	headed := func(w files) files { return files{"vendor/modules.txt": "## workspace\n" + w["vendor/modules.txt"]} }
	// inSpace is a workspace of w's module, in app/, and of one at its root that requires m in version
	inSpace := func(w files, version string) files {
		return w.with(headed(w), files{"go.work": "go 1.26\n\nuse .\nuse ./app\n", "app/go.mod": strings.Replace(w["go.mod"], "module app", "module app/in", 1), "app/go.sum": w["go.sum"], "go.sum": "example.com/m " + version + "/go.mod h1:" + digest(1, 32) + "\n"},
			req("require example.com/m "+version))
	}
	next := files{"go.sum": sum("example.com/m v1.0.0", "example.com/m v1.1.0"), m: vendored(m2, "")[m]}.with(req("require example.com/m v1.1.0"), noted(list("example.com/m v1.1.0: example.com/m"), older, "example.com/m v1.1.0"))
	// sameCode is next with the code of v1.0.0
	sameCode := next.with(files{m: base[m]})
	both := list("example.com/m v1.0.0: example.com/m example.com/m/sub")
	noSum := files{"go.sum": gone}
	ofM := files{"go.sum": sum("example.com/m v1.0.0", "example.com/m/sub v1.0.0")}.with(req("require example.com/m v1.0.0"), list("example.com/m v1.0.0: example.com/m/sub"), vendored(m1, "sub"))
	ofSub := req("require example.com/m/sub v1.0.0").with(list("example.com/m/sub v1.0.0: example.com/m/sub"))
	goMod := func(sum string) string { return strings.SplitAfter(sum, "\n")[1] } // the second line of a module
	const imports = "package x\n\nimport _ \"example.com/m/sub\"\n"
	const upgraded = "changed (no code changed): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m\n"
	const relisted = "drift, 1 changed (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"
	const x = "vendor/example.com/m/sub/x/x.go" // of the package that inTwo gives to the module above its own
	inTwo := base.with(vendored(m1, "sub"), files{"go.sum": ofM["go.sum"], x: inM.Files["x/x.go"]}, req("require example.com/m v1.0.0", "require example.com/m/sub v1.0.0"),
		noted(list("example.com/m v1.0.0: example.com/m example.com/m/sub/x", "example.com/m/sub v1.0.0: example.com/m/sub"), older, "example.com/m/sub v1.0.0"))
	// inOuter is a project with both modules, whose modules.txt gives them these packages
	inOuter := func(ofOuter, ofInner string) files {
		return files{"go.sum": sum("example.com/o v1.0.0", "example.com/o/in v1.0.0")}.with(req("require example.com/o v1.0.0", "require example.com/o/in v1.0.0"), list("example.com/o v1.0.0: "+ofOuter, "example.com/o/in v1.0.0: "+ofInner))
	}
	withN := func(version string, more ...string) files {
		return list("example.com/m v1.0.0: example.com/m "+strings.Join(more, " "), "example.com/n "+version+": example.com/n").with(req("require example.com/m v1.0.0", "require example.com/n "+version),
			files{"go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0") + "example.com/n v1.1.0 h1:" + digest(1, 32) + "\n"})
	}
	forGo := func(version string, w files) files {
		return w.with(files{"go.mod": strings.Replace(w["go.mod"], "go 1.26", "go "+version, 1)})
	}
	// for116 is w as a project for Go 1.16, whose modules.txt has no Go versions
	for116 := func(w files) files {
		return forGo("1.16", w.with(noted(w, "", "example.com/m v1.0.0", "example.com/n v1.0.0")))
	}

	for _, r := range []row{
		{"nothing changed", base, files{}, ""},
		{"a changed file", base, files{m: "package m // planted"}, "drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n"},
		{"a file that the module doesn't have", base, files{"vendor/example.com/m/x.go": "package m"}, "drift, 1 added (same version, the cached zip differs): " + isM + ": vendor/example.com/m/x.go\n"},
		{"a second package, as in the zip", base, vendored(m1, "sub").with(both), "routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"the same beside a link of the module's", base.with(files{"vendor/example.com/m/z.go": link + "m.go"}), vendored(m1, "sub").with(both), "routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"one that modules.txt doesn't name", base, vendored(m1, "sub"), "drift, 2 added (files changed, same version): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a second package, one file not as in the zip", base, vendored(m1, "sub").with(both, files{sub: "package sub // planted"}),
			"drift, 1 added (same version, the cached zip differs): " + isM + ": " + sub + "\n" +
				"routine, 1 added (same as the cached zip): " + isM + "\n"},
		{"a second package, as in the zip, and another Go version for the module", base, vendored(m1, "sub").with(noted(both, older, "example.com/m v1.0.0")),
			relisted + "routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"a second package in place of the first one, and another Go version", base, vendored(m1, "sub").with(files{m: gone}, noted(list("example.com/m v1.0.0: example.com/m/sub"), older, "example.com/m v1.0.0")),
			relisted + "routine, 2 added, 1 deleted (same as the cached zip): " + isM + "\n"},
		{"a second package of a module whose Go version was another one before too", base.with(noted(base, older, "example.com/m v1.0.0")), vendored(m1, "sub").with(noted(both, older, "example.com/m v1.0.0")),
			"routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"a second package, and no go.mod any more", base, vendored(m1, "sub").with(both, files{"go.mod": gone}), "routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"a package that goes to a module that was there, with another Go version", inTwo,
			files{m: "package m // planted"}.with(noted(list("example.com/m v1.0.0: example.com/m", "example.com/m/sub v1.0.0: example.com/m/sub example.com/m/sub/x"), older, "example.com/m/sub v1.0.0")),
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" + relisted},
		{"a package that two modules had, and that is the first one's now, with another Go version", inTwo.with(list("example.com/m v1.0.0: example.com/m/sub/x", "example.com/m/sub v1.0.0: example.com/m/sub example.com/m/sub/x"), files{m: gone}),
			noted(list("example.com/m v1.0.0: example.com/m/sub/x", "example.com/m/sub v1.0.0: example.com/m/sub"), older, "example.com/m v1.0.0"),
			relisted + "new (no code changed): " + isM + "\n"},
		{"a new package that modules.txt gives to the module above its own", inTwo.with(files{x: gone}, list("example.com/m v1.0.0: example.com/m", "example.com/m/sub v1.0.0: example.com/m/sub")), files{x: inTwo[x]}.with(list("example.com/m v1.0.0: example.com/m example.com/m/sub/x", "example.com/m/sub v1.0.0: example.com/m/sub")),
			"drift, 1 added (same version, the cached zip differs): " + isM + ": " + x + "\n"},
		{"a new package right at the path of another module, as in the zip of that one", inTwo.with(files{sub: gone, "vendor/example.com/m/sub/more.go": gone}, list("example.com/m v1.0.0: example.com/m", "example.com/m/sub v1.0.0: example.com/m/sub/x")),
			vendored(inM, "").with(list("example.com/m v1.0.0: example.com/m example.com/m/sub", "example.com/m/sub v1.0.0: example.com/m/sub/x")),
			relisted + "routine, 2 added (same as the cached zip): go example.com/m/sub v1.0.0, vendor/example.com/m/sub\n"},
		{"a new module whose path a package of another one lies in", inOuter("example.com/o/in/p", "").with(vendored(outer, "in/p")), inOuter("example.com/o/in/p", "example.com/o/in/q").with(vendored(inner, "q")),
			"new, 1 added (new code, same as the cached zip): go example.com/o/in v1.0.0, vendor/example.com/o/in: vendor/example.com/o/in/q/q.go\n"},
		{"a second package of the other one there", inOuter("example.com/o/in/p", "example.com/o/in/q").with(vendored(outer, "in/p"), vendored(inner, "q")), inOuter("example.com/o/in/p example.com/o/in/r", "example.com/o/in/q").with(vendored(outer, "in/r", "in/r/data")),
			"routine, 2 added (same as the cached zip): go example.com/o v1.0.0, vendor/example.com/o\n"},
		{"the same as of another version of that one", inOuter("example.com/o/in/p", "example.com/o/in/q").with(vendored(outer, "in/p"), vendored(inner, "q")),
			vendored(outer, "in/r").with(list("example.com/o v1.0.0: example.com/o/in/p", "example.com/o v1.1.0: example.com/o/in/r", "example.com/o/in v1.0.0: example.com/o/in/q")),
			"drift, 1 added (files changed, same version): go example.com/o v1.0.0, vendor/example.com/o: vendor/example.com/o/in/r/r.go\n" + relisted},
		{"a package below one of the other one", inOuter("example.com/o/in/p", "example.com/o/in/q").with(vendored(outer, "in/p"), vendored(inner, "q")), inOuter("example.com/o/in/p", "example.com/o/in/p/low example.com/o/in/q").with(vendored(inner, "p/low")),
			"routine, 1 added (same as the cached zip): go example.com/o/in v1.0.0, vendor/example.com/o/in\n"},
		{"the first code of the other one there, as in both zips", inOuter("example.com/o/in/r", "example.com/o/in/q").with(vendored(inner, "q")), vendored(outer, "in/r"),
			"new, 1 added (new code, same as the cached zip): go example.com/o v1.0.0, vendor/example.com/o: vendor/example.com/o/in/r/r.go\n"},
		{"a package that goes to a new module, with another Go version", base.with(vendored(m1, "sub"), both), files{m: "package m // planted"}.with(
			noted(list("example.com/m v1.0.0: example.com/m", "example.com/m/sub v1.0.0: example.com/m/sub"), older, "example.com/m/sub v1.0.0")),
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" +
				"anomaly (no hash): go example.com/m/sub v1.0.0, vendor/example.com/m/sub\n"},
		{"the same with a hash for that one", base.with(vendored(m1, "sub"), both), files{"go.sum": ofM["go.sum"]}.with(
			noted(list("example.com/m v1.0.0: example.com/m", "example.com/m/sub v1.0.0: example.com/m/sub"), older, "example.com/m/sub v1.0.0")),
			relisted + "new (no code changed): go example.com/m/sub v1.0.0, vendor/example.com/m/sub\n"},
		{"the right bytes in a file that can run", base, vendored(m1, "sub").with(both, files{sub: run + m1.Files["sub/sub.go"]}),
			"drift, 1 added (files changed, same version): " + isM + ": " + sub + "\n" +
				"routine, 1 added (same as the cached zip): " + isM + "\n"},
		{"a file that could run before", base.with(files{m: run + "old"}), files{m: run + m1.Files["m.go"]}, "routine, 1 changed (same as the cached zip): " + isM + "\n"},
		{"a file that is as in the zip again", base.with(files{m: "package m // planted"}), files{m: m1.Files["m.go"]}, "routine, 1 changed (same as the cached zip): " + isM + "\n"},
		{"a changed file, and a deleted one after it", base.with(vendored(m1, "sub"), both), files{m: "package m // planted", sub: gone},
			"drift, 1 changed, 1 deleted (same version, the cached zip differs): " + isM + ": " + m + " " + sub + "\n"},
		{"a module that only modules.txt names", base.with(files{m: "package m // planted"}, req()), files{m: m1.Files["m.go"]}, "routine, 1 changed (same as the cached zip): " + isM + "\n"},
		{"a module that nothing names any more, as in the zip", base.with(files{m: "package m // planted"}), files{m: m1.Files["m.go"]}.with(req(), list()),
			"drift, 1 changed (files changed, same version): " + isM + ": " + m + "\n" + relisted},
		{"another version with the hash that the base had for this one", base.with(files{m: "package m // planted", "go.sum": strings.ReplaceAll(sum("example.com/m v1.1.0"), "v1.1.0", "v1.0.0")}), next.with(files{"go.sum": sum("example.com/m v1.1.0")}),
			"drift, 1 changed (files changed, same version): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n" +
				"routine (same pins): go go.mod, go.mod\n" +
				"routine (same pins): go go.sum, go.sum\n"},
		{"a link", base, vendored(m1, "sub").with(both, files{sub: link + "more.go"}),
			"drift, 1 added (same version, the cached zip differs): " + isM + ": " + sub + "\n" +
				"routine, 1 added (same as the cached zip): " + isM + "\n"},
		{"a hash that goes from go.sum", base, files{"go.sum": goMod(sum("example.com/m v1.0.0"))}, "anomaly (no hash): " + isM + "\n"},
		{"the same of a module that only modules.txt names", base.with(req()), files{"go.sum": goMod(sum("example.com/m v1.0.0"))}, "anomaly (no hash): " + isM + "\n"},
		{"the same with no go.sum any more", base.with(req()), noSum, "anomaly (no hash): " + isM + "\n"},
		{"another hash of a module in a vendor/ with no modules.txt", base.with(files{"vendor/modules.txt": gone}), files{"go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"},
			"anomaly (same version, other hash): go example.com/m v1.0.0, go.mod\n"},
		{"a hash that goes from the go.sum of a workspace's module", inSpace(base, "v1.0.0"), files{"app/go.sum": goMod(sum("example.com/m v1.0.0"))}, "anomaly (no hash): " + isM + "\n"},
		{"a hash that goes with the go.sum of a workspace's module", inSpace(base, "v0.9.0"), files{"app/go.sum": gone}, "anomaly (no hash): " + isM + "\n"},
		{"another hash in a second go.sum of a workspace", inSpace(base, "v0.9.0"), files{"x/go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"},
			"anomaly (same version, other hash): " + isM + "\n" + "routine (same pins): go go.sum, x/go.sum\n"},
		{"the hash of a module without code that goes from go.sum", base.with(files{"go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0")}, list("example.com/m v1.0.0: example.com/m", "example.com/n v1.0.0")), files{"go.sum": sum("example.com/m v1.0.0") + goMod(sum("example.com/n v1.0.0"))},
			"routine (same pins): go go.sum, go.sum\n"},
		{"no hash in go.sum", base.with(noSum), vendored(m1, "sub").with(both), "drift, 2 added (files changed, same version): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a hash that go.sum didn't have", base.with(noSum), vendored(m1, "sub").with(both, files{"go.sum": sum("example.com/m v1.0.0")}),
			"drift, 2 added (same version, new hash): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"the hash of another zip", base.with(files{"go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"}), vendored(m1, "sub").with(both),
			"drift, 2 added (same version, no cached zip): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a modules.txt that names it no more", base, files{m: gone}.with(list(), vendored(m1, "sub")),
			"drift, 2 added (files changed, in no lockfile): go example.com/m/sub, vendor/example.com/m/sub: vendor/example.com/m/sub/more.go " + sub + "\n" +
				"routine, 1 deleted (removed): " + isM + "\n"},

		{"the first code of a module, as in the zip", base.with(files{m: gone, "vendor/modules.txt": gone}), vendored(m1, "").with(list("example.com/m v1.0.0: example.com/m")),
			"new, 1 added (new code, same as the cached zip): " + isM + ": " + m + "\n"},
		{"the first code of a module that modules.txt had with no package, as in the zip", base.with(files{m: gone}, list("example.com/m v1.0.0")), vendored(m1, "").with(list("example.com/m v1.0.0: example.com/m")),
			"new, 1 added (new code, same as the cached zip): " + isM + ": " + m + "\n"},
		{"the first code of a package that modules.txt had, as in the zip", base.with(files{m: gone}), vendored(m1, ""),
			"new, 1 added (new code, same as the cached zip): " + isM + ": " + m + "\n"},
		{"the first code of a module that had other files, as in the zip", base.with(files{m: gone, "vendor/example.com/m/LICENSE": "free", "vendor/example.com/m/x.go": link + "nowhere"}), vendored(m1, ""),
			"new, 1 added (new code, same as the cached zip): " + isM + ": " + m + "\n"},
		{"the first code of a module that had a link in its place, as in the zip", base.with(files{m: link + "nowhere"}), vendored(m1, ""),
			"new, 1 changed (new code, same as the cached zip): " + isM + ": " + m + "\n"},
		{"the first code of a module below another one, as in the zip", base.with(files{"vendor/example.com/m/x/x.go": "package x", "go.sum": sum("example.com/m v1.0.0", "example.com/m/x/v2 v2.0.0")}, req("require example.com/m v1.0.0", "require example.com/m/x/v2 v2.0.0"),
			list("example.com/m v1.0.0: example.com/m example.com/m/x", "example.com/m/x/v2 v2.0.0")),
			vendored(v2, "").with(list("example.com/m v1.0.0: example.com/m example.com/m/x", "example.com/m/x/v2 v2.0.0: example.com/m/x/v2")),
			"new, 1 added (new code, same as the cached zip): go example.com/m/x/v2 v2.0.0, vendor/example.com/m/x/v2: vendor/example.com/m/x/v2/v2.go\n"},
		{"a file more in a .git/ right in vendor/", base.with(files{"vendor/.git/HEAD": "ref: refs/heads/main\n"}), files{"vendor/.git/x": "x"},
			"drift, 1 added (files changed, in no lockfile): go .git, vendor/.git: vendor/.git/x\n"},
		{"an upgrade to a version that the base's modules.txt had too, as in the zip", base.with(files{"go.sum": next["go.sum"]}, noted(list("example.com/m v1.0.0: example.com/m", "example.com/m v1.1.0: example.com/m/sub"), older, "example.com/m v1.1.0")), next,
			"drift, 1 changed (files changed, same version): go example.com/m v1.1.0, vendor/example.com/m: " + m + "\n" + relisted +
				"routine (same pins): go go.mod, go.mod\n"},
		{"a file as in the zip of one of the two versions that modules.txt has now", base.with(files{m: "package m // planted"}), files{m: m1.Files["m.go"], "go.sum": next["go.sum"]}.with(list("example.com/m v1.0.0: example.com/m", "example.com/m v1.1.0: example.com/m/sub")),
			"drift, 1 changed (files changed, same version): " + isM + ": " + m + "\n" + relisted +
				"routine (same pins): go go.sum, go.sum\n"},
		{"a package of another version beside the first one", base.with(vendored(m1, "sub"), both, files{"go.sum": next["go.sum"]}), vendored(m2, "sub").with(noted(list("example.com/m v1.0.0: example.com/m", "example.com/m v1.1.0: example.com/m/sub"), older, "example.com/m v1.1.0")),
			"drift, 1 changed (files changed, in no lockfile): go example.com/m/sub, vendor/example.com/m/sub: " + sub + "\n" + relisted},
		{"code that no modules.txt named, and that is as in the zip now", base.with(files{m: "package m // planted", "vendor/modules.txt": gone}), files{m: m1.Files["m.go"]}.with(list("example.com/m v1.0.0: example.com/m")),
			"drift, 1 changed (files changed, same version): " + isM + ": " + m + "\n" +
				"drift, 1 added (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"the first code of a module, not as in the zip", base.with(files{m: gone, "vendor/modules.txt": gone}), files{m: "package m // planted"}.with(list("example.com/m v1.0.0: example.com/m")),
			"drift, 1 added (same version, the cached zip differs): " + isM + ": " + m + "\n"},
		{"the first code of a module with no zip", files{"go.mod": gomod("require example.com/m v1.0.0")}, files{m: "package m"}.with(list("example.com/m v1.0.0: example.com/m")),
			"new, 1 added (new code): " + isM + ": " + m + "\n"},
		{"a new module", base, vendored(n, "").with(files{"go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0")}, req("require example.com/m v1.0.0", "require example.com/n v1.0.0"),
			list("example.com/m v1.0.0: example.com/m", "example.com/n v1.0.0: example.com/n")),
			"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"a new module that only modules.txt names", base, vendored(n, "").with(files{"go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0")}, list("example.com/m v1.0.0: example.com/m", "example.com/n v1.0.0: example.com/n")),
			"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},

		{"a new module, and a modules.txt that names a package no more whose code is still there", base.with(vendored(m1, "sub"), both),
			vendored(n, "").with(withN("v1.0.0"), list("example.com/m v1.0.0: example.com/m", "example.com/n v1.0.0: example.com/n")),
			relisted + "new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"one that names a package whose code was there before", base.with(vendored(m1, "sub")), vendored(n, "").with(withN("v1.0.0", "example.com/m/sub")),
			relisted + "new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"a changed file, and no modules.txt any more", base, files{m: "package m // planted", "vendor/modules.txt": gone},
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" +
				"drift, 1 deleted (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"a new module with another Go version than in the zip", base, vendored(n, "").with(withN("v1.0.0"), noted(withN("v1.0.0"), older, "example.com/n v1.0.0")),
			relisted + "new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"a new vendor/ with such a module", files{"x": "x"}, vendored(n, "").with(files{"go.sum": sum("example.com/n v1.0.0")}, req("require example.com/n v1.0.0"), noted(list("example.com/n v1.0.0: example.com/n"), older, "example.com/n v1.0.0")),
			"drift, 1 added (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n" +
				"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"a new module with no Go version", base, vendored(n, "").with(withN("v1.0.0"), noted(withN("v1.0.0"), "", "example.com/n v1.0.0")),
			relisted + "new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"the same in a project for Go 1.16", for116(base), for116(base.with(vendored(n, ""), withN("v1.0.0"))),
			"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"another Go version than in the zip in such a project", for116(base), for116(base.with(vendored(n, ""), withN("v1.0.0"), noted(withN("v1.0.0"), older, "example.com/n v1.0.0"))),
			relisted + "new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"no Go version in a project for Go 1.17", forGo("1.17", base), forGo("1.17", base.with(vendored(n, ""), withN("v1.0.0"), noted(withN("v1.0.0"), "", "example.com/n v1.0.0"))),
			relisted + "new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"none in a project whose go.mod nobody can read", for116(base), for116(base.with(vendored(n, ""), withN("v1.0.0"))).with(files{"go.mod": "!"}),
			relisted + "anomaly (doesn't parse): go go.mod, go.mod\n" +
				"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"none in a project for Go 1.16 with the go.work of another one", for116(base).with(files{"go.work": "go 1.26\n\nuse ./x\n"}), for116(base.with(vendored(n, ""), withN("v1.0.0"))),
			"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"none in the vendor/ of a workspace", for116(base).with(headed(for116(base))), for116(base.with(vendored(n, ""), withN("v1.0.0"))).with(headed(for116(withN("v1.0.0")))),
			relisted + "new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"a project for Go 1.16 that is for Go 1.17 now, and a module for Go 1.16", files{"go.mod": gomod("require example.com/old v1.0.0"), "go.sum": sum("example.com/old v1.0.0")}.with(vendored(old, ""), noted(list("example.com/old v1.0.0: example.com/old"), "", "example.com/old v1.0.0")),
			vendored(old, "sub").with(forGo("1.17", req("require example.com/old v1.0.0")), noted(list("example.com/old v1.0.0: example.com/old example.com/old/sub"), "; go 1.16", "example.com/old v1.0.0")),
			"routine (same pins): go go.mod, go.mod\n" +
				"routine, 2 added (same as the cached zip): go example.com/old v1.0.0, vendor/example.com/old\n"},
		{"a new module whose go.mod has a // in quotes", base, vendored(odd, "").with(files{"go.sum": sum("example.com/m v1.0.0", "example.com/odd v1.0.0")}, req("require example.com/m v1.0.0", "require example.com/odd v1.0.0"),
			list("example.com/m v1.0.0: example.com/m", "example.com/odd v1.0.0: example.com/odd")),
			"new, 1 added (new code, same as the cached zip): go example.com/odd v1.0.0, vendor/example.com/odd: vendor/example.com/odd/odd.go\n"},
		{"a new module, one file not as in the zip", base, vendored(n, "", "sub").with(files{"go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0"), "vendor/example.com/n/n.go": "package n // planted"},
			req("require example.com/m v1.0.0", "require example.com/n v1.0.0"), list("example.com/m v1.0.0: example.com/m", "example.com/n v1.0.0: example.com/n example.com/n/sub")),
			"new, 3 added (new code): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go vendor/example.com/n/sub/more.go vendor/example.com/n/sub/sub.go\n"},
		{"a new module with the hash of its go.mod alone", base, vendored(n, "").with(files{"go.sum": sum("example.com/m v1.0.0") + goMod(sum("example.com/n v1.0.0"))},
			req("require example.com/m v1.0.0", "require example.com/n v1.0.0"), list("example.com/m v1.0.0: example.com/m", "example.com/n v1.0.0: example.com/n")),
			"anomaly, 1 added (no hash): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},

		{"an upgrade", base, next, "changed, 1 changed (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n"},
		{"an upgrade with another Go version than in the zip", base, next.with(list("example.com/m v1.1.0: example.com/m")),
			relisted + "changed, 1 changed (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n"},
		{"an upgrade with no changed code", base, sameCode, upgraded},
		{"another version with the hash of the old one, and no changed code", base, sameCode.with(files{"go.sum": strings.ReplaceAll(sum("example.com/m v1.0.0"), "v1.0.0", "v1.1.0")}), upgraded},
		{"such an upgrade of a module whose only code is a link", base.with(files{m: link + "../../../m.go", "m.go": "package m\n"}), next.with(files{m: link + "../../../m.go"}),
			"new (no code changed): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m\n"},
		{"such an upgrade, and a file more of another module", base.with(vendored(n, ""), withN("v1.0.0")), vendored(m1, "sub").with(withN("v1.1.0", "example.com/m/sub")),
			"changed (no code changed): go example.com/n v1.0.0 to v1.1.0, vendor/example.com/n\n" +
				"routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"such an upgrade with another Go version than in the zip", base, sameCode.with(list("example.com/m v1.1.0: example.com/m")), relisted + upgraded},
		{"an upgrade with a package less", base.with(vendored(m1, "sub"), both), sameCode.with(files{sub: gone, "vendor/example.com/m/sub/more.go": gone}),
			"changed, 2 deleted (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"such an upgrade with another Go version", base.with(vendored(m1, "sub"), both), sameCode.with(files{sub: gone, "vendor/example.com/m/sub/more.go": gone}, list("example.com/m v1.1.0: example.com/m")),
			relisted + "changed, 2 deleted (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"an upgrade that the go.mod had before", base.with(files{"go.mod": next["go.mod"], "go.sum": next["go.sum"]}), next,
			"changed, 1 changed (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n"},
		{"an upgrade with no changed code that the go.mod had before", base.with(sameCode, list("example.com/m v1.0.0: example.com/m")), sameCode, upgraded},
		{"one that the modules.txt had before, beside the old version", base.with(sameCode, noted(list("example.com/m v1.1.0: example.com/m/x", "example.com/m v1.0.0: example.com/m"), older, "example.com/m v1.1.0")), sameCode,
			relisted + "changed (no code changed): " + strings.Replace(isM, "v1.0.0", "v1.1.0", 1) + "\n"},
		{"such an upgrade in a workspace", base.with(files{"go.work": "go 1.26\n\nuse ./app\n", "go.mod": gone, "go.sum": gone, "app/go.mod": base["go.mod"], "app/go.sum": next["go.sum"]}),
			sameCode.with(files{"go.mod": gone, "go.sum": gone, "app/go.mod": sameCode["go.mod"]}),
			upgraded + "routine (no code changed): go example.com/m v1.0.0 to v1.1.0, app/go.mod\n"},
		{"an upgrade in a workspace, one module of which still requires an older version", inSpace(base, "v0.9.0"), inSpace(next, "v0.9.0"),
			"changed, 1 changed (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n" +
				"routine (no code changed): go example.com/m v1.0.0 to v1.1.0, app/go.mod\n"},
		{"the first vendor/ of such a workspace", inSpace(base, "v0.9.0").with(files{m: gone, "vendor/modules.txt": gone}), inSpace(base, "v0.9.0"),
			"new, 1 added (new code, same as the cached zip): go example.com/m v0.9.0 to v1.0.0, vendor/example.com/m: " + m + "\n"},
		{"the same, and a downgrade in the go.mod beside it", inSpace(base, "v1.0.0").with(files{m: gone, "vendor/modules.txt": gone}), inSpace(base, "v0.9.0"),
			"anomaly (downgrade): go example.com/m v1.0.0 to v0.9.0, go.mod\n" +
				"new, 1 added (new code, same as the cached zip): " + isM + ": " + m + "\n"},
		{"the first vendor/ of a module, in an older version than its go.mod had", next.with(files{m: gone, "vendor/modules.txt": gone}), base.with(files{"go.sum": next["go.sum"]}),
			"anomaly, 1 added (downgrade): go example.com/m v1.1.0 to v1.0.0, vendor/example.com/m: " + m + "\n"},
		{"an edit in such a workspace, without a modules.txt", inSpace(base, "v0.9.0"), files{m: "package m // planted", "vendor/modules.txt": gone},
			"drift, 1 changed (files changed, same version): go example.com/m v0.9.0, vendor/example.com/m: " + m + "\n" +
				"drift, 1 deleted (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"such an upgrade in a workspace, and a new require of an older version there", inSpace(base, "v0.9.0").with(req()), inSpace(sameCode, "v0.9.0"),
			upgraded + "routine (no code changed): go example.com/m v1.0.0 to v1.1.0, app/go.mod\nroutine (no code changed): go example.com/m v0.9.0, go.mod\n"},
		{"such a new require alone", inSpace(base, "v0.9.0").with(req()), inSpace(base, "v0.9.0"), "routine (no code changed): go example.com/m v0.9.0, go.mod\n"},
		{"such a new require with another source", inSpace(base, "v0.9.0").with(req()), inSpace(base, "v0.9.0").with(req("require example.com/m v0.9.0", "replace example.com/m => ./m")),
			"anomaly (other source): go example.com/m v1.0.0 to v0.9.0 => ./m, go.mod\n"},
		{"another source in one go.mod, for the version that vendor/ has", inSpace(base, "v0.9.0"), req("require example.com/m v1.0.0", "replace example.com/m => ./m"),
			"anomaly (other source): go example.com/m v0.9.0 to v1.0.0 => ./m, go.mod\n"},
		{"an upgrade in one go.mod to the version that vendor/ has", inSpace(base, "v0.9.0"), req("require example.com/m v1.0.0"), "routine (no code changed): go example.com/m v0.9.0 to v1.0.0, go.mod\n"},
		{"the same if the go.work gives vendor/ another source", inSpace(base, "v0.9.0").with(req("require example.com/m v0.9.0", "replace example.com/m => ./m"), headed(list("example.com/m v1.0.0 => ./x: example.com/m"))),
			req("require example.com/m v1.0.0", "replace example.com/m => ./m"), "routine (no code changed): go example.com/m v0.9.0 => ./m to v1.0.0 => ./m, go.mod\n"},
		{"such an upgrade in a workspace, and one of an older version there", inSpace(base, "v0.9.0"), inSpace(sameCode, "v0.9.5"),
			upgraded + "routine (no code changed): go example.com/m v1.0.0 to v1.1.0, app/go.mod\nroutine (no code changed): go example.com/m v0.9.0 to v0.9.5, go.mod\n"},
		{"such an upgrade of a module with no code", base.with(withN("v1.0.0")), vendored(m1, "sub").with(withN("v1.1.0", "example.com/m/sub")),
			relisted + "routine (no code changed): go example.com/n v1.0.0 to v1.1.0, go.mod\n" +
				"routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"such an upgrade, and another require of the module that is odd", base, sameCode.with(req("require example.com/m v1.1.0", "require example.com/m v0.9.0")),
			"anomaly (no hash): go example.com/m v1.0.0 to v0.9.0, go.mod\n" + upgraded},
		{"such a downgrade", base.with(sameCode), base, "anomaly (downgrade): go example.com/m v1.1.0 to v1.0.0, vendor/example.com/m\n"},
		{"such a downgrade to the version that another go.mod had", inSpace(next, "v1.0.0"), inSpace(base.with(files{m: next[m]}), "v1.0.0").with(files{"app/go.mod": gomod()}),
			"anomaly (downgrade): go example.com/m v1.1.0 to v1.0.0, vendor/example.com/m\nroutine (removed): go example.com/m v1.1.0, app/go.mod\n"},
		{"a new version that go takes no code of", inSpace(next, "v1.0.3"), inSpace(next, "v1.0.5"), "routine (no code changed): go example.com/m v1.0.3 to v1.0.5, go.mod\n"},
		{"such a downgrade of one", inSpace(next, "v1.0.5"), inSpace(next, "v1.0.3"), "anomaly (downgrade): go example.com/m v1.0.5 to v1.0.3, go.mod\n"},
		{"files of the base's version after an upgrade", base, next.with(vendored(m1, "sub")),
			"changed, 2 added, 1 changed (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + " vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a downgrade", base.with(next), base, "anomaly, 1 changed (downgrade): go example.com/m v1.1.0 to v1.0.0, vendor/example.com/m: " + m + "\n"},
		{"an upgrade with no hash", base, next.with(files{"go.sum": sum("example.com/m v1.0.0")}),
			"anomaly, 1 changed (no hash): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + "\n"},
		{"another hash", base, files{m: "package m // new", "go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"},
			"anomaly, 1 changed (same version, other hash): " + isM + ": " + m + "\n"},
		{"another hash, of a zip with another Go version than both modules.txt files say", base.with(files{m: "package m // old", "go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"}, noted(base, older, "example.com/m v1.0.0")),
			base.with(vendored(m1, "sub"), noted(both, older, "example.com/m v1.0.0")),
			relisted + "anomaly, 2 added, 1 changed (same version, other hash): " + isM + ": " + m + " vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"the same with no changed file, and a new module", base.with(files{"go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"}, noted(base, older, "example.com/m v1.0.0")), vendored(n, "").with(withN("v1.0.0"), noted(withN("v1.0.0"), older, "example.com/m v1.0.0")),
			relisted + "anomaly (same version, other hash): " + isM + "\n" +
				"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n"},
		{"another hash in a workspace, and a new module", inSpace(base.with(files{"go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"}), "v0.9.0"), inSpace(base.with(vendored(n, ""), withN("v1.0.0")), "v0.9.0"),
			"anomaly (same version, other hash): " + isM + "\n" +
				"new, 1 added (new code, same as the cached zip): go example.com/n v1.0.0, vendor/example.com/n: vendor/example.com/n/n.go\n" +
				"routine (no code changed): go example.com/n v1.0.0, app/go.mod\n"},
		{"another source", base, files{m: n.Files["n.go"], "go.sum": sum("example.com/m v1.0.0", "example.com/n v1.0.0")}.with(
			req("require example.com/m v1.0.0", "replace example.com/m => example.com/n v1.0.0"), list("example.com/m v1.0.0 => example.com/n v1.0.0: example.com/m")),
			"anomaly, 1 changed (other source): go example.com/m v1.0.0 to v1.0.0 => example.com/n v1.0.0, vendor/example.com/m: " + m + "\n"},
		{"a local folder in its place, new", files{"x": "x"}, files{m: "package m"}.with(req("require example.com/m v1.0.0", "replace example.com/m => ./m"), list("example.com/m v1.0.0 => ./m: example.com/m")),
			"new, 1 added (new code): go example.com/m v1.0.0 => ./m, vendor/example.com/m: " + m + "\n"},

		{"a deleted file with another one beside it", base.with(vendored(m1, "sub"), both), files{sub: gone}, "drift, 1 deleted (files changed, same version): " + isM + ": " + sub + "\n"},
		{"such a file of a module with no zip", base.with(vendored(m1, "sub"), both, files{"go.sum": "example.com/m v1.0.0 h1:" + digest(1, 32) + "\n"}), files{sub: gone},
			"drift, 1 deleted (files changed, same version): " + isM + ": " + sub + "\n"},
		{"a deleted directory", base.with(vendored(m1, "sub"), both), files{sub: gone, "vendor/example.com/m/sub/more.go": gone}.with(list("example.com/m v1.0.0: example.com/m")),
			"routine, 2 deleted (removed): " + isM + "\n"},
		{"a deleted directory whose package can embed it", base.with(files{data: "x"}), files{data: gone}, "drift, 1 deleted (files changed, same version): " + isM + ": " + data + "\n"},
		{"such a directory, deleted with its package", base.with(vendored(m1, "sub"), both, files{"vendor/example.com/m/sub/data/x": "x"}),
			files{sub: gone, "vendor/example.com/m/sub/more.go": gone, "vendor/example.com/m/sub/data/x": gone}.with(list("example.com/m v1.0.0: example.com/m")), "routine, 3 deleted (removed): " + isM + "\n"},
		{"a deleted package that leaves the license of its module", base.with(vendored(m1, "sub"), both, files{"vendor/example.com/m/LICENSE": "free"}), files{m: gone}.with(list("example.com/m v1.0.0: example.com/m/sub")),
			"routine, 1 deleted (removed): " + isM + "\n"},
		{"a deleted package, and the license above it, of a module with no Go file in its own directory", ofM.with(files{"vendor/example.com/m/x/LICENSE": "free", "vendor/example.com/m/x/y/y.go": "package y"}, list("example.com/m v1.0.0: example.com/m/sub example.com/m/x/y")),
			files{"vendor/example.com/m/x/LICENSE": gone, "vendor/example.com/m/x/y/y.go": gone}.with(list("example.com/m v1.0.0: example.com/m/sub")), "routine, 2 deleted (removed): " + isM + "\n"},
		{"a deleted package of a module, whose other one is another module's now", ofM.with(vendored(m1, ""), both), files{m: gone}.with(req("require example.com/m v1.0.0", "require example.com/m/sub v1.0.0"), list("example.com/m v1.0.0", "example.com/m/sub v1.0.0: example.com/m/sub")),
			"new (no code changed): go example.com/m/sub v1.0.0, vendor/example.com/m/sub\n" +
				"routine, 1 deleted (removed): " + isM + "\n"},
		{"a module with no code, that has another module's now", ofSub.with(vendored(inM, ""), list("example.com/m v1.0.0: example.com/m", "example.com/m/sub v1.0.0: example.com/m/sub")), list("example.com/m v1.0.0: example.com/m/sub"),
			"new (no code changed): go example.com/m v1.0.0, vendor/example.com/m\n"},
		{"a deleted module", base, files{m: gone, "go.sum": gone}.with(req(), list()), "routine, 1 deleted (removed): " + isM + "\n"},
		{"a deleted file of a module, whose others are another module's now", ofM, ofSub.with(files{"vendor/example.com/m/sub/more.go": gone}),
			"new (no code changed): go example.com/m/sub v1.0.0, vendor/example.com/m/sub\n" +
				"changed, 1 deleted (new version, changed code): " + isM + ": vendor/example.com/m/sub/more.go\n"},
		{"a changed file of a module, whose others are another module's now", ofM.with(vendored(m1, ""), both), ofSub.with(files{m: "package m // planted"}),
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" + relisted +
				"new (no code changed): go example.com/m/sub v1.0.0, vendor/example.com/m/sub\n"},
		{"a link in place of a module, and a Go file beside it, both gone", base.with(files{m: gone, "vendor/example.com/m": link + "../../m", "vendor/example.com/x.go": "package x"}),
			files{"vendor/example.com/m": gone, "vendor/example.com/x.go": gone, m: m1.Files["m.go"]},
			"new, 1 added, 1 deleted (new code): " + isM + ": vendor/example.com/m " + m + "\n" +
				"routine, 1 deleted (removed): go example.com, vendor/example.com\n"},
		{"a module that is another one's now, and as in its zip", ofM.with(req("require example.com/m v1.0.0", "require example.com/m/sub v1.0.0")), ofSub.with(files{sub: inM.Files["sub.go"]}),
			"drift, 1 changed (files changed, same version): go example.com/m/sub v1.0.0, vendor/example.com/m/sub: " + sub + "\n" +
				"routine (removed): go example.com/m v1.0.0, go.mod\n"},
		{"a changed file of a module that nothing names any more, and a new module below its directory", base.with(files{"go.sum": ofM["go.sum"]}), vendored(inM, "").with(ofSub, files{m: "package m // planted"}),
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" + relisted +
				"new, 2 added (new code, same as the cached zip): go example.com/m/sub v1.0.0, vendor/example.com/m/sub: vendor/example.com/m/sub/more.go " + sub + "\n"},
		{"a deleted module, and a new one below its directory", base.with(files{"go.sum": ofM["go.sum"]}), vendored(inM, "").with(ofSub, files{m: gone}),
			"new, 2 added (new code, same as the cached zip): go example.com/m/sub v1.0.0, vendor/example.com/m/sub: vendor/example.com/m/sub/more.go " + sub + "\n" +
				"routine, 1 deleted (removed): " + isM + "\n"},
		{"deleted files of a module that nothing names any more, and a new module in their directory", base.with(vendored(m1, "sub"), both, files{"go.sum": ofM["go.sum"]}),
			ofSub.with(files{sub: gone, "vendor/example.com/m/sub/more.go": gone, "vendor/example.com/m/sub/new.go": "package sub"}),
			"drift, 2 deleted (files changed, same version): " + isM + ": vendor/example.com/m/sub/more.go " + sub + "\n" + relisted +
				"new, 1 added (new code): go example.com/m/sub v1.0.0, vendor/example.com/m/sub: vendor/example.com/m/sub/new.go\n"},
		{"a deleted vendor/", base, files{m: gone, "vendor/modules.txt": gone}, "routine, 1 deleted (removed): " + isM + "\n"},
		{"a deleted vendor/, and a downgrade", next.with(files{"go.sum": sum("example.com/m v1.0.0", "example.com/m v1.1.0")}), files{m: gone, "vendor/modules.txt": gone}.with(req("require example.com/m v1.0.0")),
			"anomaly (downgrade): go example.com/m v1.1.0 to v1.0.0, go.mod\nroutine, 1 deleted (removed): go example.com/m v1.1.0, vendor/example.com/m\n"},
		{"a deleted vendor/, and another source", base, files{m: gone, "vendor/modules.txt": gone}.with(req("require example.com/m v1.0.0", "replace example.com/m => ./m")),
			"anomaly (other source): go example.com/m v1.0.0 to v1.0.0 => ./m, go.mod\nroutine, 1 deleted (removed): " + isM + "\n"},
		{"a deleted vendor/, and an upgrade", base, files{m: gone, "vendor/modules.txt": gone}.with(req("require example.com/m v1.1.0"), files{"go.sum": next["go.sum"]}),
			"routine (no code changed): go example.com/m v1.0.0 to v1.1.0, go.mod\nroutine, 1 deleted (removed): " + isM + "\n"},
		{"a deleted directory of a module that changed its version", base.with(vendored(m1, "sub"), both), next.with(files{sub: gone, "vendor/example.com/m/sub/more.go": gone}),
			"changed, 1 changed, 2 deleted (new version, changed code): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: " + m + " vendor/example.com/m/sub/more.go " + sub + "\n"},

		{"a changed file, and a go.sum with the same pins", base, files{m: "package m // planted", "go.sum": sum("example.com/m v1.0.0", "example.com/m v1.1.0")},
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" +
				"routine (same pins): go go.sum, go.sum\n"},
		{"a changed file of no module, and such a go.sum", base.with(files{"vendor/example.com/q/q.go": "package q"}), files{"vendor/example.com/q/q.go": "package q // planted", "go.sum": sum("example.com/m v1.0.0", "example.com/m v1.1.0")},
			"drift, 1 changed (files changed, in no lockfile): go example.com/q, vendor/example.com/q: vendor/example.com/q/q.go\n" +
				"routine (same pins): go go.sum, go.sum\n"},
		{"a changed file, and another hash of the module's go.mod", base, files{m: "package m // planted", "go.sum": strings.Replace(sum("example.com/m v1.0.0"), goMod(sum("example.com/m v1.0.0")), "example.com/m v1.0.0/go.mod h1:"+digest(1, 32)+"\n", 1)},
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" +
				"anomaly (same version, other hash): go example.com/m v1.0.0, go.sum\n"},
		{"a link to a package of npm's", files{"x": "x"}, files{"vendor/l": link + "../node_modules/a/x.js", "node_modules/a/x.js": "a"},
			"new, 1 added (new code): npm a, node_modules/a: node_modules/a/x.js\n" +
				"new, 1 added (new code): go l, vendor/l: vendor/l\n"},
		{"files of no module", base.with(files{"vendor/x.go": "package x"}), files{"vendor/x.go": "package y", "vendor/example.com/q/q.go": "package q"},
			"drift, 1 added (files changed, in no lockfile): go example.com/q, vendor/example.com/q: vendor/example.com/q/q.go\n" +
				"drift, 1 changed (files changed, in no lockfile): go x.go, vendor/x.go: vendor/x.go\n"},
		{"a new node_modules/ in a module", base, files{"vendor/example.com/m/node_modules/c/x.js": "x"},
			"drift, 1 added (files changed, in no lockfile): npm c, vendor/example.com/m/node_modules/c: vendor/example.com/m/node_modules/c/x.js\n"},
		{"a new file of no module, right beside them", base, files{"vendor/x.txt": "x"}, "drift, 1 added (files changed, in no lockfile): go x.txt, vendor/x.txt: vendor/x.txt\n"},
		{"a module of links alone that loses one", files{"vendor/example.com/q/a": link + "../x", "vendor/example.com/q/b": link + "../x"}, files{"vendor/example.com/q/a": gone},
			"drift, 1 deleted (files changed, in no lockfile): go example.com/q, vendor/example.com/q: vendor/example.com/q/a\n"},
		{"files of a vendor/ that isn't go's", files{"web/vendor/a/x.js": "x", "web/vendor/y.js": "y"}, files{"web/vendor/b/x.js": "x", "web/vendor/z.js": "z"},
			"new, 1 added (new code): go b, web/vendor/b: web/vendor/b/x.js\n" +
				"new, 1 added (new code): go z.js, web/vendor/z.js: web/vendor/z.js\n"},
		{"a modules.txt that doesn't parse", base, files{m: "package m // planted", "vendor/modules.txt": "example.com/m\n"},
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" + relisted},
		{"a link in place of modules.txt, and a changed file", base, files{m: "package m // planted", "vendor/modules.txt": link + "../x"},
			"drift, 1 changed (same version, the cached zip differs): " + isM + ": " + m + "\n" + relisted},
		{"a modules.txt that doesn't parse, and a file as in the zip", base.with(files{m: "package m // planted"}), files{m: m1.Files["m.go"], "vendor/modules.txt": "example.com/m\n"},
			"drift, 1 changed (files changed, same version): " + isM + ": " + m + "\n" + relisted},
		{"a modules.txt that doesn't parse, and a new file beside one of a package", base.with(vendored(m1, "sub"), both), files{"vendor/example.com/m/sub/x.go": "package sub // planted", "vendor/modules.txt": "example.com/m\n"},
			"drift, 1 added (files changed, in no lockfile): go example.com/m/sub, vendor/example.com/m/sub: vendor/example.com/m/sub/x.go\n" + relisted},
		{"a link in the place of a vendor/", base, files{m: gone, "vendor/modules.txt": gone, "vendor": link + "lib"},
			"drift, 1 added (files changed, in no lockfile): go vendor, vendor: vendor\nroutine, 1 deleted (removed): " + isM + "\n"},
		{"a link in the place of a directory of modules", base, files{m: gone, "vendor/example.com": link + "../lib"},
			"drift, 1 added (files changed, in no lockfile): go example.com, vendor/example.com: vendor/example.com\nroutine, 1 deleted (removed): " + isM + "\n"},
		{"a modules.txt that parses again, and a file as in the zip", base.with(files{m: "package m // planted", "vendor/modules.txt": "example.com/m\n"}), base,
			"drift, 1 changed (files changed, same version): " + isM + ": " + m + "\n" + relisted},
		{"a new modules.txt that doesn't parse, and a new module", files{"x": "x"}, vendored(m1, "").with(files{"vendor/modules.txt": "example.com/m\n"}),
			"drift, 1 added (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n" +
				"new, 1 added (new code): go example.com/m, vendor/example.com/m: " + m + "\n"},
		{"modules.txt alone", base, both, "drift, 1 changed (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"one that names a module no more whose code is still there", base, list().with(req()), relisted + "routine (same pins): go go.mod, go.mod\n"},
		{"the same, and another version in go.mod", base, list().with(req("require example.com/m v1.1.0"), files{"go.sum": next["go.sum"]}),
			relisted + "routine (no code changed): go example.com/m v1.0.0 to v1.1.0, go.mod\n"},
		{"a new modules.txt alone", files{"x": "x"}, list("example.com/m v1.0.0"), "new, 1 added (new code): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"a new one that names packages with no code", files{"x": "x"}, both, "drift, 1 added (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"one that doesn't parse", files{"x": "x"}, files{"vendor/modules.txt": "example.com/m\n"}, "drift, 1 added (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n"},
		{"one for code that was there without it", base.with(files{"vendor/modules.txt": gone}), base, "drift, 1 added (files changed, in no lockfile): go modules.txt, vendor/modules.txt: vendor/modules.txt\n" +
			"changed (no code changed): " + isM + "\n"},
		{"a modules.txt that names a package whose code goes", base.with(list()), files{m: gone}.with(list("example.com/m v1.0.0: example.com/m")), relisted + "routine, 1 deleted (removed): " + isM + "\n"},
		{"one that still names a package whose code goes, and a second package", base, vendored(m1, "sub").with(both, files{m: gone}), "routine, 2 added, 1 deleted (same as the cached zip): " + isM + "\n"},
		{"one that gives a package with no code another Go version, and a second package", base.with(withN("v1.0.0")), vendored(m1, "sub").with(noted(withN("v1.0.0", "example.com/m/sub"), older, "example.com/n v1.0.0")),
			relisted + "routine, 2 added (same as the cached zip): " + isM + "\n"},
		{"a module that the project imports", base, vendored(m1, "sub").with(both, files{"main.go": "package main\n\nimport _ \"example.com/m/sub\"\n"}),
			"routine, direct, 2 added (same as the cached zip): " + isM + "\n"},
		{"one that the project imported, and that other files name", base.with(files{"main.go": imports}), vendored(m1, "sub").with(both, files{"main.go": "package main\n", "notes.txt": imports, "vendor/example.com/q/q.go": imports}),
			"drift, 1 added (files changed, in no lockfile): go example.com/q, vendor/example.com/q: vendor/example.com/q/q.go\n" +
				"routine, 2 added (same as the cached zip): " + isM + "\n"},
	} {
		r.check(t, cache)
	}
}

// #35: two modules with one source, and the zips of its two hashes for two Go versions: the package that keeps the old hash says nothing of
// the new one's, whichever comes first.
func TestOneSource(t *testing.T) {
	const a, b = "vendor/example.com/a/", "vendor/example.com/b/"
	module := func(goes string) goproxytest.Module {
		return goproxytest.Module{Path: "example.com/m", Version: "v1.0.0", Files: map[string]string{"go.mod": "module example.com/m\n\ngo " + goes + "\n", "x.go": "package x // for " + goes + "\n", "data": "x"}}
	}
	old, next := module("1.25"), module("1.26")
	cache, sum, sumNext := cachedBoth(t, old, next)
	const inA, inB = "example.com/a v1.0.0 => example.com/m v1.0.0: example.com/a", "example.com/b v1.0.0 => example.com/m v1.0.0: example.com/b"
	base := files{"go.mod": gomod(), "go.sum": sum, "vendor/modules.txt": modules(inA, inB), a + "x.go": old.Files["x.go"], a + "data": "x", b + "x.go": old.Files["x.go"]}
	now := base.with(files{"go.sum": sumNext, "vendor/modules.txt": modules(inB), a + "x.go": gone, a + "data": "y", b + "x.go": next.Files["x.go"]})
	was, is := t.TempDir(), t.TempDir()
	base.put(t, was)
	now.put(t, is)
	const want = "drift, 1 changed (same version, the cached zip differs): go example.com/a v1.0.0 => example.com/m v1.0.0, vendor/example.com/a: vendor/example.com/a/data\n" +
		"anomaly, 1 changed (same version, other hash): go example.com/b v1.0.0 => example.com/m v1.0.0, vendor/example.com/b: vendor/example.com/b/x.go\n" +
		"routine, 1 deleted (removed): go example.com/a v1.0.0 => example.com/m v1.0.0, vendor/example.com/a\n"
	for range 100 { // a map with two keys starts with the second one in one of eight runs
		if got := show(report(t, was, is, cache, base, now)); got != want {
			t.Fatalf("got\n%s\nwant\n%s", got, want)
		}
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
		{"a direct one below another one", files{"main.go": "package main\n\nimport _ \"example.com/m/sub/x\"\n"}.with(req()), sums(m1, sum(m+"/sub v1.0.0", 3)).with(req("require "+m+" v1.0.0", "require "+m+"/sub v1.0.0")),
			"routine, direct (no code changed): go example.com/m/sub v1.0.0, go.mod\n" +
				"routine (no code changed): go example.com/m v1.0.0, go.mod\n"},
		{"a direct one of a project that is a venv", files{"pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.2\n", "main.go": "package main\n\nimport _ \"example.com/m\"\n"}.with(req()), base,
			"drift, 1 added, 1 changed (files changed, same version): python . 3.14.2 => /usr/bin, .: go.mod go.sum\n" +
				"routine, direct (no code changed): go example.com/m v1.0.0, go.mod\n"},
		{"a downgrade", sums(m1, m2).with(req("require " + m + " v1.1.0")), req("require " + m + " v1.0.0"), "anomaly (downgrade): go example.com/m v1.1.0 to v1.0.0, go.mod\n"},
		{"another hash", base, sums(sum(m+" v1.0.0", 9)), "anomaly (same version, other hash): go example.com/m v1.0.0, go.mod\n"},
		{"no hash", base, req("require " + m + " v1.1.0"), "anomaly (no hash): go example.com/m v1.0.0 to v1.1.0, go.mod\n"},
		{"the hash of its go.mod alone, which is all that go needs", base, sums(m1, n+" v1.0.0/go.mod h1:"+digest(3, 32)+"\n").with(req("require "+m+" v1.0.0", "require "+n+" v1.0.0")),
			"routine (no code changed): go example.com/n v1.0.0, go.mod\n"},
		{"the hash is gone", base, sums(), "anomaly (no hash): go example.com/m v1.0.0, go.mod\n"},
		{"another source", base, sums(m1, sum(n+" v1.0.0", 3)).with(req("require "+m+" v1.0.0", "replace "+m+" => "+n+" v1.0.0")),
			"anomaly (other source): go example.com/m v1.0.0 to v1.0.0 => example.com/n v1.0.0, go.mod\n"},
		{"the source is gone", sums(m1, sum(n+" v1.0.0", 3)).with(req("require "+m+" v1.0.0", "replace "+m+" => "+n+" v1.0.0")), base,
			"anomaly (other source): go example.com/m v1.0.0 => example.com/n v1.0.0 to v1.0.0, go.mod\n"},
		{"a source for another version of it", base, req("require "+m+" v1.0.0", "replace "+m+" v1.1.0 => ./m"),
			"anomaly (other source): go example.com/m v1.1.0 => ./m, go.mod\n"},
		{"a source for a module that another one requires", base, req("require "+m+" v1.0.0", "replace "+n+" => ./n"),
			"anomaly (other source): go example.com/n => ./n, go.mod\n"},
		{"that source is gone", base.with(req("require "+m+" v1.0.0", "replace "+n+" => ./n")), req("require " + m + " v1.0.0"),
			"routine (removed): go example.com/n => ./n, go.mod\n"},
		{"that source is for another version now", base.with(sums(m1, m2), req("require "+m+" v1.0.0", "replace "+n+" v1.0.0 => "+m+" v1.1.0")), req("require "+m+" v1.0.0", "replace "+n+" v1.2.0 => "+m+" v1.1.0"),
			"anomaly (other source): go example.com/n v1.2.0 => example.com/m v1.1.0, go.mod\n" +
				"routine (removed): go example.com/n v1.0.0 => example.com/m v1.1.0, go.mod\n"},
		{"that source has no hash any more, as after \"go mod tidy\" once nothing needs it", base.with(sums(m1, m2), req("require "+m+" v1.0.0", "replace "+n+" => "+m+" v1.1.0")), sums(m1), sameSum},
		{"that source has its first hash", base.with(req("require "+m+" v1.0.0", "replace "+n+" => "+m+" v1.1.0")), sums(m1, m2), sameSum},
		{"that source has the hash that it had", base.with(sums(m1, m2), req("require "+m+" v1.0.0", "replace "+n+" => "+m+" v1.1.0")), sums(m1, m2, sum(n+" v1.0.0", 3)), sameSum},
		{"that source has another hash", base.with(sums(m1, m2), req("require "+m+" v1.0.0", "replace "+n+" => "+m+" v1.1.0")), sums(m1, sum(m+" v1.1.0", 9)),
			"anomaly (same version, other hash): go example.com/n => example.com/m v1.1.0, go.mod\n"},
		{"the source in a go.work has another hash, and vendor/ has its code", files{"go.work": "go 1.26\n\nuse ./app\n\nreplace " + n + " => " + m + " v1.0.0\n", "app/go.mod": gomod("require " + n + " v1.0.0"), "app/go.sum": m1, "vendor/example.com/n/n.go": "package n", "vendor/modules.txt": modules(n + " v1.0.0 => " + m + " v1.0.0: " + n)},
			files{"app/go.sum": sum(m+" v1.0.0", 9)}, "anomaly (same version, other hash): go example.com/n v1.0.0 => example.com/m v1.0.0, vendor/example.com/n\n"},
		{"the same source in the go.work beside it", files{"go.mod": gomod("replace " + n + " => " + m + " v1.0.0"), "go.sum": m1, "go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod()}, files{"go.work": "go 1.26\n\nuse ./app\n\nreplace " + n + " => " + m + " v1.0.0\n"},
			"anomaly (other source): go example.com/n => example.com/m v1.0.0, go.work\n"},
		{"a source for the required version that is for all of them now", base.with(req("require "+m+" v1.0.0", "replace "+m+" v1.0.0 => ./m")), req("require "+m+" v1.0.0", "replace "+m+" => ./m"),
			"anomaly (other source): go example.com/m => ./m, go.mod\n"},
		{"a source for a version of a module that is required twice, which is for all of them now", base.with(req("require "+m+" v1.0.0", "replace "+m+" v1.0.0 => ./m")), req("require "+m+" v1.1.0", "require "+m+" v1.0.0", "replace "+m+" => ./m"),
			"routine (no code changed): go example.com/m v1.0.0 => ./m to v1.1.0 => ./m, go.mod\n"},
		{"that source is there, and another line isn't", base.with(req("require "+m+" v1.0.0", "replace "+n+" => ./n")), req("require "+m+" v1.0.0", "replace "+n+" => ./n", "// a comment"), sameMod},
		{"that source, in a go.mod that nobody can read any more", base.with(req("require "+m+" v1.0.0", "replace "+n+" => ./n")), req("!"), "anomaly (doesn't parse): go go.mod, go.mod\n"},
		{"the source for a version goes before the one for all", sums(sum(n+" v1.0.0", 3)).with(req("require "+m+" v1.0.0", "replace "+m+" v1.0.0 => "+n+" v1.0.0")),
			req("require "+m+" v1.0.0", "replace "+m+" => ./m", "replace "+m+" v1.0.0 => "+n+" v1.0.0"),
			"anomaly (other source): go example.com/m => ./m, go.mod\n"},

		{"a go.sum that nobody can read, and a new module", base, files{"go.sum": "!"}.with(req("require "+m+" v1.0.0", "require "+n+" v1.0.0")),
			"anomaly (doesn't parse): go go.sum, go.sum\n" +
				"routine (no code changed): go example.com/n v1.0.0, go.mod\n"},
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
		{"the first vendor/ of a workspace in a folder with no hash, beside a project that has one", files{"ws/go.work": "go 1.26\n\nuse ./app\n", "ws/app/go.mod": gomod("require " + m + " v1.0.0"), "x/go.sum": m1},
			files{"ws/vendor/example.com/m/m.go": "package m", "ws/vendor/modules.txt": code["vendor/modules.txt"]},
			"anomaly, 1 added (no hash): go example.com/m v1.0.0, ws/vendor/example.com/m: ws/vendor/example.com/m/m.go\n"},
		{"the vendor/ of a workspace", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m1}.with(code), files{"vendor/example.com/m/m.go": "package m // planted"},
			"drift, 1 changed (same version, no cached zip): go example.com/m v1.0.0, vendor/example.com/m: vendor/example.com/m/m.go\n"},
		{"the vendor/ of a workspace whose go.work.sum has the hash", files{"go.work": "go 1.26\n\nuse ./app\n", "go.work.sum": m1, "app/go.mod": gomod("require " + m + " v1.0.0")}.with(code), files{"vendor/example.com/m/m.go": "package m // planted"},
			"drift, 1 changed (same version, no cached zip): go example.com/m v1.0.0, vendor/example.com/m: vendor/example.com/m/m.go\n"},
		{"the same hash in two files of a workspace, and none in a third", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m1}.with(code),
			files{"vendor/example.com/m/m.go": "package m // planted", "x/go.sum": m1, "y/go.sum": sum(n+" v1.0.0", 3)},
			"drift, 1 changed (same version, no cached zip): go example.com/m v1.0.0, vendor/example.com/m: vendor/example.com/m/m.go\n" +
				"routine (same pins): go go.sum, x/go.sum\n" +
				"routine (same pins): go go.sum, y/go.sum\n"},
		{"two hashes in a workspace, each in the other file now", files{"go.work": "go 1.26\n\nuse ./app\n", "x/go.sum": m1, "y/go.sum": sum(m+" v1.0.0", 9)}.with(code),
			files{"vendor/example.com/m/m.go": "package m // planted", "x/go.sum": sum(m+" v1.0.0", 9), "y/go.sum": m1},
			"drift, 1 changed (same version, no cached zip): go example.com/m v1.0.0, vendor/example.com/m: vendor/example.com/m/m.go\n" +
				"anomaly (same version, other hash): go example.com/m v1.0.0, x/go.sum\n" +
				"anomaly (same version, other hash): go example.com/m v1.0.0, y/go.sum\n"},
		{"two hashes in a workspace, one of them planted", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m1}, files{"app/go.sum": sum(m+" v1.0.0", 9), "x/go.sum": m1},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.mod\n" +
				"routine (same pins): go go.sum, x/go.sum\n"},
		{"another hash in the go.work.sum of a workspace", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "go.work.sum": m1}, files{"go.work.sum": sum(m+" v1.0.0", 9)},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.mod\n"},
		{"the same with two modules that require it", files{"go.work": "go 1.26\n\nuse .\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "go.work.sum": m1}.with(req("require " + m + " v1.0.0")), files{"go.work.sum": sum(m+" v1.0.0", 9)},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.mod\n" +
				"anomaly (same version, other hash): go example.com/m v1.0.0, go.mod\n"},
		{"an upgrade with no hash in a workspace", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m1}.with(code),
			files{"app/go.mod": gomod("require " + m + " v1.1.0"), "vendor/example.com/m/m.go": "package m // next", "vendor/modules.txt": modules(m + " v1.1.0: " + m)},
			"anomaly (no hash): go example.com/m v1.0.0 to v1.1.0, app/go.mod\n" +
				"anomaly, 1 changed (no hash): go example.com/m v1.0.0 to v1.1.0, vendor/example.com/m: vendor/example.com/m/m.go\n"},
		{"a downgrade in a workspace to the version in vendor/, whose hash is gone", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.1.0"), "app/go.sum": m1 + m2}.with(code),
			files{"app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": m2},
			"anomaly (no hash): go example.com/m v1.1.0 to v1.0.0, app/go.mod\n" +
				"anomaly (no hash): go example.com/m v1.0.0, vendor/example.com/m\n"},
		{"the same with the hash of its go.mod", files{"go.work": "go 1.26\n\nuse ./app\n", "app/go.mod": gomod("require " + m + " v1.1.0"), "app/go.sum": m1 + m2}.with(code),
			files{"app/go.mod": gomod("require " + m + " v1.0.0"), "app/go.sum": strings.SplitAfter(m1, "\n")[1]},
			"anomaly (downgrade): go example.com/m v1.1.0 to v1.0.0, app/go.mod\n" +
				"anomaly (no hash): go example.com/m v1.0.0, vendor/example.com/m\n"},
		{"another hash of a vendored module, and of a package of npm with its name", files{"go.work": "go 1.26\n\nuse .\n", "go.sum": sum("a.b v1.0.0", 1), "vendor/a.b/b.go": "package b", "vendor/modules.txt": modules("a.b v1.0.0: a.b"), "package-lock.json": npm("node_modules/a.b v1.0.0 3")},
			files{"go.sum": sum("a.b v1.0.0", 9), "package-lock.json": npm("node_modules/a.b v1.0.0 4")},
			"anomaly (same version, other hash): npm a.b v1.0.0, package-lock.json\n" +
				"anomaly (same version, other hash): go a.b v1.0.0, vendor/a.b\n"},
		{"the same of a module that nothing requires", files{"go.work": "go 1.26\n\nuse .\n", "go.work.sum": sum("a.b v1.0.0", 1), "package-lock.json": npm("node_modules/a.b v1.0.0 3")}, files{"go.work.sum": sum("a.b v1.0.0", 9), "package-lock.json": npm("node_modules/a.b v1.0.0 4")},
			"anomaly (same version, other hash): go a.b v1.0.0, go.work.sum\n" +
				"anomaly (same version, other hash): npm a.b v1.0.0, package-lock.json\n"},
		{"another hash in two modules of a workspace, of a version that nothing requires", files{"go.work": "go 1.26\n\nuse .\nuse ./app\n", "go.sum": m1, "app/go.sum": m1}.with(req()), files{"go.sum": sum(m+" v1.0.0", 9), "app/go.sum": sum(m+" v1.0.0", 9)},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.sum\n"},
		{"the same with two other hashes", files{"go.work": "go 1.26\n\nuse ./app\n", "go.work.sum": m1, "app/go.sum": m1}, files{"go.work.sum": sum(m+" v1.0.0", 8), "app/go.sum": sum(m+" v1.0.0", 9)},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.sum\n" +
				"anomaly (same version, other hash): go example.com/m v1.0.0, go.work.sum\n"},
		{"the same with two other hashes of the zip and one of the go.mod", files{"go.work": "go 1.26\n\nuse ./app\n", "go.work.sum": m1, "app/go.sum": m1},
			files{"go.work.sum": m + " v1.0.0 h1:" + digest(8, 32) + "\n" + strings.SplitAfter(sum(m+" v1.0.0", 9), "\n")[1], "app/go.sum": sum(m+" v1.0.0", 9)},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.sum\n" +
				"anomaly (same version, other hash): go example.com/m v1.0.0, go.work.sum\n"},
		{"the same with another hash of the go.mod alone", files{"go.work": "go 1.26\n\nuse ./app\n", "go.work.sum": m1, "app/go.sum": m1},
			files{"go.work.sum": strings.SplitAfter(m1, "\n")[0] + strings.SplitAfter(sum(m+" v1.0.0", 9), "\n")[1], "app/go.sum": strings.SplitAfter(m1, "\n")[0] + strings.SplitAfter(sum(m+" v1.0.0", 9), "\n")[1]},
			"anomaly (same version, other hash): go example.com/m v1.0.0, app/go.sum\n"},
		{"a hash of a vendored module that is gone, and another one of its go.mod", base.with(code), sums(m + " v1.0.0/go.mod h1:" + digest(9, 32) + "\n"),
			"anomaly (same version, other hash): go example.com/m v1.0.0, go.sum\n" +
				"anomaly (no hash): go example.com/m v1.0.0, vendor/example.com/m\n"},
		{"the same in two projects", files{"a/go.sum": m1, "b/go.sum": m1}, files{"a/go.sum": sum(m+" v1.0.0", 9), "b/go.sum": sum(m+" v1.0.0", 9)},
			"anomaly (same version, other hash): go example.com/m v1.0.0, a/go.sum\n" +
				"anomaly (same version, other hash): go example.com/m v1.0.0, b/go.sum\n"},
		{"another hash in both files beside a go.work, of a version that nothing requires", files{"go.work": "go 1.26\n\nuse .\n", "go.sum": m1, "go.work.sum": m1}.with(req()), files{"go.sum": sum(m+" v1.0.0", 9), "go.work.sum": sum(m+" v1.0.0", 9)},
			"anomaly (same version, other hash): go example.com/m v1.0.0, go.sum\n"},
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
	node := dist("node", "1.0", "node/node_modules/npm/x.js", "node/node_modules/npm/node_modules/b/x.js", "node/node_modules/y.js") // as nodejs-wheel-binaries has npm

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
		{"a package that lost its list and another file", base.with(dist("a", "1.0", "a/x.py", "a/y.py")), files{a[:len(a)-len("x.py")] + "y.py": gone, site + "a-1.0.dist-info/RECORD": gone},
			"drift, 2 deleted (files changed, same version): python a 1.0, .venv: " + site + "a-1.0.dist-info/RECORD " + site + "a/y.py\n"},
		{"a package whose files another one has now", base.with(dist("a", "1.0", "a/x.py", "a/y.py", "a/z.py")), dist("a_slim", "1.0", "a/x.py", "a/z.py").with(files{site + "a/y.py": gone, site + "a/z.py": "a 1.0", site + "a-1.0.dist-info/RECORD": gone}),
			"changed, 2 deleted (new version, changed code): python a 1.0, .venv: " + site + "a-1.0.dist-info/RECORD " + site + "a/y.py\n" +
				"changed, 1 added, 1 changed (new version, changed code): python a-slim 1.0, .venv: " + a + " " + site + "a_slim-1.0.dist-info/RECORD\n"},
		{"a new package", base, dist("c", "3.0", "c/x.py"), "new, 2 added (new code): python c 3.0, .venv: " + site + "c-3.0.dist-info/RECORD " + site + "c/x.py\n"},
		{"a new venv", files{}, base,
			"new, 2 added (new code): python .venv 3.14.2 => /usr/bin, .venv: .venv/bin/python .venv/pyvenv.cfg\n" +
				"new, 3 added (new code): python a 1.0, .venv: .venv/bin/a " + site + "a-1.0.dist-info/RECORD " + a + "\n" +
				"new, 2 added (new code): python my-b 2.0, .venv: " + site + "My_b-2.0.dist-info/RECORD " + site + "b.py\n"},
		{"a RECORD that doesn't parse", base, files{a: "planted", site + "a-1.0.dist-info/RECORD": "a/x.py\n"},
			"drift, 1 changed (files changed, in no lockfile): python a, " + site + "a: " + a + "\n" +
				"drift, 1 changed (files changed, in no lockfile): python a-1.0.dist-info, " + site + "a-1.0.dist-info: " + site + "a-1.0.dist-info/RECORD\n"},
		{"new files that no list names, in the folders of packages that are there", base.with(dist("ns_c", "1.0", "ns/c.py"), dist("ns_d", "1.0", "ns/d.py")),
			files{site + "a/x.cpython-314-x86_64-linux-gnu.so": "planted", site + "a/x/__init__.py": "planted", site + "a/y.pyc": "planted", site + "a-1.0.dist-info/entry_points.txt": "planted", site + "ns/e.py": "planted"},
			"drift, 3 added (files changed, in no lockfile): python a, " + site + "a: " + site + "a/x.cpython-314-x86_64-linux-gnu.so " + site + "a/x/__init__.py " + site + "a/y.pyc\n" +
				"drift, 1 added (files changed, in no lockfile): python a-1.0.dist-info, " + site + "a-1.0.dist-info: " + site + "a-1.0.dist-info/entry_points.txt\n" +
				"drift, 1 added (files changed, in no lockfile): python ns, " + site + "ns: " + site + "ns/e.py\n"},
		{"files of no package", base, files{site + "c/x.py": "x", site + "d.py": "d", site + "b.txt": "b"},
			"drift, 2 added (files changed, same version): python .venv 3.14.2 => /usr/bin, .venv: " + site + "b.txt " + site + "d.py\n" +
				"drift, 1 added (files changed, in no lockfile): python c, " + site + "c: " + site + "c/x.py\n"},
		{"a new venv, with files of no package", files{}, venv.with(dist("a", "1.0", "a/x.py"), files{site + "_virtualenv.py": "x", site + "c/x.py": "x"}),
			"drift, 1 added (files changed, in no lockfile): python c, " + site + "c: " + site + "c/x.py\n" +
				"new, 3 added (new code): python .venv 3.14.2 => /usr/bin, .venv: .venv/bin/python " + site + "_virtualenv.py .venv/pyvenv.cfg\n" +
				"new, 2 added (new code): python a 1.0, .venv: " + site + "a-1.0.dist-info/RECORD " + a + "\n"},
		{"a new file of two new packages, in the folder of one that is there", base.with(dist("ns_c", "1.0", "ns/c.py")), dist("ns_d", "1.0", "ns/__init__.py", "ns/d.py").with(dist("ns_e", "1.0", "ns/__init__.py", "ns/e.py")),
			"new, 2 added (new code): python ns-d 1.0, .venv: " + site + "ns/d.py " + site + "ns_d-1.0.dist-info/RECORD\n" +
				"new, 2 added (new code): python ns-e 1.0, .venv: " + site + "ns/e.py " + site + "ns_e-1.0.dist-info/RECORD\n" +
				"new, 1 added (new code): python ns, " + site + "ns: " + site + "ns/__init__.py\n"},
		{"an upgrade of a package that has a node_modules/", base.with(node), dist("node", "1.1", "node/node_modules/npm/x.js", "node/node_modules/npm/node_modules/b/x.js", "node/node_modules/npm/node_modules/c/x.js", "node/node_modules/y.js", "node/node_modules/z.js").with(files{site + "node-1.0.dist-info/RECORD": gone}),
			"changed, 3 added, 3 changed, 1 deleted (new version, changed code): python node 1.0 to 1.1, .venv: " + site + "node-1.0.dist-info/RECORD " + site + "node-1.1.dist-info/RECORD " +
				site + "node/node_modules/npm/node_modules/b/x.js " + site + "node/node_modules/npm/node_modules/c/x.js " + site + "node/node_modules/npm/x.js " + site + "node/node_modules/y.js " + site + "node/node_modules/z.js\n"},
		{"an edit in its node_modules/", base.with(node), files{site + "node/node_modules/npm/x.js": "planted"},
			"drift, 1 changed (files changed, same version): python node 1.0, .venv: " + site + "node/node_modules/npm/x.js\n"},
		{"edits in its node_modules/, below a yarn.lock", base.with(node, dist("node", "1.0", "node/node_modules/npm/x.js", "node/node_modules/.bin/npm"), files{"yarn.lock": yarnLock("a 1.0.0 1")}), files{site + "node/node_modules/npm/x.js": "planted", site + "node/node_modules/.bin/npm": "planted"},
			"drift, 2 changed (files changed, same version): python node 1.0, .venv: " + site + "node/node_modules/.bin/npm " + site + "node/node_modules/npm/x.js\n"},
		{"new code there that its list doesn't name", base.with(node), files{site + "node/node_modules/npm/y.js": "planted", site + "node/node_modules/npm/node_modules/c/x.js": "planted", site + "node/node_modules/x.js": "planted"},
			"drift, 1 added (files changed, in no lockfile): npm npm, " + site + "node/node_modules/npm: " + site + "node/node_modules/npm/y.js\n" +
				"drift, 1 added (files changed, in no lockfile): npm c, " + site + "node/node_modules/npm/node_modules/c: " + site + "node/node_modules/npm/node_modules/c/x.js\n" +
				"drift, 1 added (files changed, in no lockfile): npm x.js, " + site + "node/node_modules/x.js: " + site + "node/node_modules/x.js\n"},
		{"the same with a new package", base, node.with(files{site + "node/node_modules/npm/node_modules/c/x.js": "planted"}),
			"drift, 1 added (files changed, in no lockfile): npm c, " + site + "node/node_modules/npm/node_modules/c: " + site + "node/node_modules/npm/node_modules/c/x.js\n" +
				"new, 4 added (new code): python node 1.0, .venv: " + site + "node-1.0.dist-info/RECORD " + site + "node/node_modules/npm/node_modules/b/x.js " + site + "node/node_modules/npm/x.js " + site + "node/node_modules/y.js\n"},
		{"a file there that two new packages have", base, node.with(dist("node_bin", "1.0", "node/node_modules/npm/x.js")),
			"new, 3 added (new code): python node 1.0, .venv: " + site + "node-1.0.dist-info/RECORD " + site + "node/node_modules/npm/node_modules/b/x.js " + site + "node/node_modules/y.js\n" +
				"new, 1 added (new code): python node-bin 1.0, .venv: " + site + "node_bin-1.0.dist-info/RECORD\n" +
				"new, 1 added (new code): npm npm, " + site + "node/node_modules/npm: " + site + "node/node_modules/npm/x.js\n"},
		{"a new node_modules/ in a package that has none, and a command in it that leads elsewhere", base,
			files{site + "a/node_modules/c/x.js": "planted", site + "a/node_modules/.bin/d": link + "../../../../../../../data/node_modules/d/x.js", "data/node_modules/d/x.js": "planted"},
			"drift, 1 added (files changed, in no lockfile): npm .bin, " + site + "a/node_modules/.bin: " + site + "a/node_modules/.bin/d\n" +
				"drift, 1 added (files changed, in no lockfile): npm c, " + site + "a/node_modules/c: " + site + "a/node_modules/c/x.js\n" +
				"new, 1 added (new code): npm d, data/node_modules/d: data/node_modules/d/x.js\n"},
		{"a new package where a package of Python's keeps others under a name with a dot", base.with(dist("w", "1.0", "w/node_modules/.x/node_modules/c/x.js")), files{site + "w/node_modules/.x/node_modules/d/x.js": "planted"},
			"drift, 1 added (files changed, in no lockfile): npm d, " + site + "w/node_modules/.x/node_modules/d: " + site + "w/node_modules/.x/node_modules/d/x.js\n"},
		{"a new package with a node_modules/ outside of site-packages/", base, dist("c", "3.0", "../../../share/c/node_modules/d/x.js"),
			"new, 1 added (new code): python c 3.0, .venv: " + site + "c-3.0.dist-info/RECORD\n" +
				"new, 1 added (new code): npm d, .venv/share/c/node_modules/d: .venv/share/c/node_modules/d/x.js\n"},
		{"a command of the project's that leads into a new package of Python's", base.with(files{"package-lock.json": npm("node_modules/p 1.0.0 1"), "node_modules/p/x.js": "p", "node_modules/.bin/p": link + "../p/x.js"}),
			node.with(files{"node_modules/.bin/p": link + "../../" + site + "node/node_modules/npm/x.js"}),
			"drift, 1 changed (files changed, in no lockfile): npm .bin, node_modules/.bin: node_modules/.bin/p\n" +
				"new, 4 added (new code): python node 1.0, .venv: " + site + "node-1.0.dist-info/RECORD " + site + "node/node_modules/npm/node_modules/b/x.js " + site + "node/node_modules/npm/x.js " + site + "node/node_modules/y.js\n"},
		{"a list of a planted venv that names an edited file of the project's own node_modules/", base.with(files{"package-lock.json": npm("node_modules/p 1.0.0 1"), "node_modules/p/x.js": "p"}),
			files{"package-lock.json": gone, "node_modules/p/x.js": "planted", "pyvenv.cfg": venv[".venv/pyvenv.cfg"], "lib/python3.14/site-packages/p-2.0.dist-info/RECORD": record("../../../node_modules/p/x.js", "p-2.0.dist-info/RECORD")},
			"drift, 1 changed (files changed, same version): npm p 1.0.0, node_modules/p: node_modules/p/x.js\n" +
				"new, 1 added (new code): python p 2.0, .: lib/python3.14/site-packages/p-2.0.dist-info/RECORD\n" +
				"changed, 1 added, 1 deleted (new version, changed code): python . 3.14.2 => /usr/bin, .: package-lock.json pyvenv.cfg\n"},
		{"two such lists, for new files that no list of npm's names", base.with(files{"package-lock.json": npm("node_modules/p 1.0.0 1"), "node_modules/p/x.js": "p"}),
			files{"node_modules/q.js": "planted", "node_modules/q/x.js": "planted", "pyvenv.cfg": venv[".venv/pyvenv.cfg"],
				"lib/python3.14/site-packages/p-2.0.dist-info/RECORD": record("../../../node_modules/q/x.js", "../../../node_modules/q.js", "p-2.0.dist-info/RECORD"),
				"lib/python3.14/site-packages/q-2.0.dist-info/RECORD": record("../../../node_modules/q/x.js", "../../../node_modules/q.js", "q-2.0.dist-info/RECORD")},
			"drift, 1 added (files changed, in no lockfile): npm q, node_modules/q: node_modules/q/x.js\n" +
				"drift, 1 added (files changed, in no lockfile): npm q.js, node_modules/q.js: node_modules/q.js\n" +
				"new, 1 added (new code): python p 2.0, .: lib/python3.14/site-packages/p-2.0.dist-info/RECORD\n" +
				"new, 1 added (new code): python q 2.0, .: lib/python3.14/site-packages/q-2.0.dist-info/RECORD\n" +
				"changed, 1 added (new version, changed code): python . 3.14.2 => /usr/bin, .: pyvenv.cfg\n"},
		{"its node_modules/ is another package's now", base.with(node), dist("node_bin", "1.0", "node/node_modules/npm/x.js", "node/node_modules/npm/node_modules/b/x.js").with(files{site + "node/node_modules/npm/node_modules/b/x.js": "node 1.0", site + "node/node_modules/y.js": gone, site + "node-1.0.dist-info/RECORD": gone}),
			"changed, 2 deleted (new version, changed code): python node 1.0, .venv: " + site + "node-1.0.dist-info/RECORD " + site + "node/node_modules/y.js\n" +
				"changed, 1 added, 1 changed (new version, changed code): python node-bin 1.0, .venv: " + site + "node/node_modules/npm/x.js " + site + "node_bin-1.0.dist-info/RECORD\n"},
		{"a package with a node_modules/ is gone", base.with(node), files{site + "node/node_modules/npm/x.js": gone, site + "node/node_modules/npm/node_modules/b/x.js": gone, site + "node/node_modules/y.js": gone, site + "node-1.0.dist-info/RECORD": gone},
			"routine, 4 deleted (removed): python node 1.0, .venv\n"},
		{"the venv's own files", base, files{".venv/bin/python": link + "/tmp/python", ".venv/lib64": link + "lib"},
			"drift, 1 added, 1 changed (files changed, same version): python .venv 3.14.2 => /usr/bin, .venv: .venv/bin/python .venv/lib64\n"},
		{"another Python", base, files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.3\n"},
			"changed, 1 changed (new version, changed code): python .venv 3.14.2 => /usr/bin to 3.14.3 => /usr/bin, .venv: .venv/pyvenv.cfg\n"},
		{"an older Python", base, files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.13.9\n"},
			"changed, 1 changed (new version, changed code): python .venv 3.14.2 => /usr/bin to 3.13.9 => /usr/bin, .venv: .venv/pyvenv.cfg\n"},
		{"another Python, and a package with a pyvenv.cfg of the one before", base, files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.3\n", site + "c/pyvenv.cfg": venv[".venv/pyvenv.cfg"]},
			"drift, 1 added (files changed, in no lockfile): python c, " + site + "c: " + site + "c/pyvenv.cfg\n" +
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
		{"a broken file that npm goes by once npm-shrinkwrap.json is gone", files{"npm-shrinkwrap.json": npm(a), "package-lock.json": "{"}, files{"npm-shrinkwrap.json": gone},
			"anomaly (doesn't parse): npm package-lock.json, package-lock.json\n"},
		{"a broken npm-shrinkwrap.json that didn't change, and the file beside it is gone", files{"npm-shrinkwrap.json": "{", "package-lock.json": npm(a)}, files{"package-lock.json": gone}, ""},
		{"a file that npm doesn't read", base.with(files{"npm-shrinkwrap.json": npm(a)}), files{"package-lock.json": npm("node_modules/a 9.0.0 0")},
			"routine (same pins): npm package-lock.json, package-lock.json\n"},
		{"of cargo's and python's", base, files{"uv.lock": "x", "Cargo.lock": "x", "requirements.txt": "--x", "app/requirements-dev.txt": "--x"},
			"anomaly (doesn't parse): cargo Cargo.lock, Cargo.lock\n" +
				"anomaly (doesn't parse): python requirements-dev.txt, app/requirements-dev.txt\n" +
				"anomaly (doesn't parse): python requirements.txt, requirements.txt\n" +
				"anomaly (doesn't parse): python uv.lock, uv.lock\n"},
		{"a kind with no reader", base, files{"yarn.lock": "x"}, "changed (no reader for it yet): npm yarn.lock, yarn.lock\n"},
		{"a yarn.lock beside a file of npm's that is new", files{"app/x": "x"}, files{"yarn.lock": "x", "package-lock.json": npm(a)},
			"changed (no reader for it yet): npm yarn.lock, yarn.lock\n" +
				"routine (no code changed): npm a 1.2.0, package-lock.json\n"},
		{"a yarn.lock beside one that is gone", base, files{"yarn.lock": "x", "package-lock.json": gone},
			"changed (no reader for it yet): npm yarn.lock, yarn.lock\n" +
				"routine (removed): npm a 1.2.0, package-lock.json\n"},
		{"one with no reader, and it is gone", base.with(files{"yarn.lock": "x"}), files{"yarn.lock": gone}, ""},
		{"files that are none of bun, pnpm and yarn 1", base, files{"bun.lock": "x", "pnpm-lock.yaml": "x", "y/yarn.lock": "x"},
			"anomaly (doesn't parse): npm bun.lock, bun.lock\nchanged (no reader for it yet): npm pnpm-lock.yaml, pnpm-lock.yaml\nchanged (no reader for it yet): npm yarn.lock, y/yarn.lock\n"},
		{"kinds that nothing here reads", base, files{"poetry.lock": "x", "Pipfile.lock": "x", "Gemfile.lock": "x", "composer.lock": "x", "bun.lockb": "x", "requirements.in": "x", "notes.txt": "x"}, ""},
		{"a project that is a venv", base.with(files{"pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.2\n"}), files{"package-lock.json": "{", "uv.lock": "x"},
			"drift, 1 added, 1 changed (files changed, same version): python . 3.14.2 => /usr/bin, .: package-lock.json uv.lock\n" +
				"anomaly (doesn't parse): npm package-lock.json, package-lock.json\n" +
				"anomaly (doesn't parse): python uv.lock, uv.lock\n"},
		{"files in a tree and in a git dir with such a name", files{"node_modules/a/x": "x", ".git/HEAD": "ref: refs/heads/main\n", ".git/objects/x": "x", ".git/refs/heads/go.sum": "x"},
			files{"node_modules/a/go.sum": "x", "node_modules/a/package-lock.json": npm("node_modules/b 1.0.0 1"), "node_modules/a/uv.lock": "x", ".git/refs/heads/go.sum": "y", ".git/refs/heads/uv.lock": "y"},
			"drift, 3 added (files changed, in no lockfile): npm a, node_modules/a: node_modules/a/go.sum node_modules/a/package-lock.json node_modules/a/uv.lock\n"},
	} {
		r.check(t, t.TempDir())
	}
}
