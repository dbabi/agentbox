package depdiff

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"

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
			err = os.RemoveAll(p)
		}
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

// digest is n bytes in base64, each of them c.
func digest(c byte, n int) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{c}, n))
}

// npm is a lockfile of npm. Each entry is a folder, a version and the number of a hash, 0 for none, or JSON as it is.
func npm(entries ...string) string {
	for i, e := range entries {
		var at, version string
		var hash byte
		if n, _ := fmt.Sscan(e, &at, &version, &hash); n < 2 || strings.HasPrefix(e, `"`) {
			continue
		}
		e = fmt.Sprintf(`"%s": {"version": "%s"`, at, version)
		if hash != 0 {
			e += `, "integrity": "sha512-` + digest(hash, 64) + `"`
		}
		entries[i] = e + "}"
	}
	return "{\"lockfileVersion\": 3, \"packages\": {\n" + strings.Join(append([]string{`"": {"name": "app"}`}, entries...), ",\n") + "\n}}\n"
}

// h1 is a hash as a go.sum has it.
func h1(c byte) string { return "h1:" + digest(c, 32) }

// modules is a vendor/modules.txt. Each line is a module and its version, and its packages are the module itself and the ones after it.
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

// cached is a proxy's cache with these modules, and the lines that a go.sum has for them.
func cached(t testing.TB, mods ...goproxytest.Module) (cache, sum string) {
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
	return cache, s.GoSum()
}

// report runs depcheck's comparison on two trees, and checks that rootd takes what it says.
func report(t testing.TB, base, snap, cache string) *depreport.Report {
	t.Helper()
	r, err := Report(base, snap, cache)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := depreport.Parse(b); err != nil {
		t.Fatalf("rootd refuses the report: %v\n%s", err, show(r))
	}
	return r
}

// show is a report in one line for each item and each routine entry, all of it.
func show(r *depreport.Report) string {
	var b strings.Builder
	line := func(kind string, i depreport.Item) {
		fmt.Fprintf(&b, "%s", kind)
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

// #35: which package each changed file is of, and which class each package, pin and lockfile gets. The whole report is compared, so
// one item too many fails too.
func TestClasses(t *testing.T) {
	const a, b = "node_modules/a/index.js", "node_modules/b/index.js"
	installed := files{"package-lock.json": npm("node_modules/a 1.2.0 1", "node_modules/b 1.0.0 2"), a: "a", b: "b", "node_modules/a/lib/x.js": "x"}

	for _, c := range []struct {
		name       string
		base, then files // then is what changes
		want       string
	}{
		{"nothing changed", installed, files{}, ""},
		{"a changed file", installed, files{a: "planted"},
			"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"files of each verb", installed, files{a: "planted", "node_modules/a/lib/x.js": gone, "node_modules/a/y.js": "y"},
			"drift, 1 added, 1 changed, 1 deleted (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js node_modules/a/lib/x.js node_modules/a/y.js\n"},
		{"a new execute bit", installed, files{a: run + "a"},
			"drift, 1 changed (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"a deleted file of a package that is still there", installed, files{a: gone},
			"drift, 1 deleted (files changed, same version): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"a package that is gone, but not its pin", installed, files{b: gone}, "routine, 1 deleted (removed): npm b 1.0.0, node_modules/b\n"},
		{"a package that is gone", installed, files{b: gone, "package-lock.json": npm("node_modules/a 1.2.0 1")}, "routine, 1 deleted (removed): npm b 1.0.0, node_modules/b\n"},

		{"an upgrade", installed, files{a: "new", "package-lock.json": npm("node_modules/a 1.3.0 3", "node_modules/b 1.0.0 2")},
			"changed, 1 changed (new version, changed code): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/a/index.js\n"},
		{"a downgrade", installed, files{a: "old", "package-lock.json": npm("node_modules/a 1.1.0 3", "node_modules/b 1.0.0 2")},
			"anomaly, 1 changed (downgrade): npm a 1.2.0 to 1.1.0, node_modules/a: node_modules/a/index.js\n"},
		{"another hash", installed, files{a: "new", "package-lock.json": npm("node_modules/a 1.2.0 3", "node_modules/b 1.0.0 2")},
			"anomaly, 1 changed (same version, other hash): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"an upgrade with no hash", installed, files{a: "new", "package-lock.json": npm("node_modules/a 1.3.0 0", "node_modules/b 1.0.0 2")},
			"anomaly, 1 changed (no hash): npm a 1.2.0 to 1.3.0, node_modules/a: node_modules/a/index.js\n"},
		{"the hash is gone", installed, files{a: "new", "package-lock.json": npm("node_modules/a 1.2.0 0", "node_modules/b 1.0.0 2")},
			"anomaly, 1 changed (no hash): npm a 1.2.0, node_modules/a: node_modules/a/index.js\n"},
		{"another source", installed, files{a: "new", "package-lock.json": npm(`"node_modules/a": {"version": "1.3.0", "resolved": "https://me:secret@e.example/a.tgz", "integrity": "sha512-`+digest(3, 64)+`"}`, "node_modules/b 1.0.0 2")},
			"anomaly, 1 changed (other source): npm a 1.2.0 to 1.3.0 => https://***@e.example/a.tgz, node_modules/a: node_modules/a/index.js\n"},
		{"another source with the same hash", installed, files{a: "new", "package-lock.json": npm(`"node_modules/a": {"version": "1.2.0", "resolved": "https://e.example/a.tgz", "integrity": "sha512-`+digest(1, 64)+`"}`, "node_modules/b 1.0.0 2")},
			"drift, 1 changed (files changed, same version): npm a 1.2.0 to 1.2.0 => https://e.example/a.tgz, node_modules/a: node_modules/a/index.js\n" +
				"changed (same pins, other text): npm package-lock.json, package-lock.json\n"},
		{"a version that is no number", installed, files{a: "new", "package-lock.json": npm("node_modules/a 1.3 3", "node_modules/b 1.0.0 2")},
			"anomaly, 1 changed (versions can't be compared): npm a 1.2.0 to 1.3, node_modules/a: node_modules/a/index.js\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			base, snap := t.TempDir(), t.TempDir()
			c.base.put(t, base)
			c.base.with(c.then).put(t, snap)
			if got := show(report(t, base, snap, t.TempDir())); got != c.want {
				t.Errorf("got\n%s\nwant\n%s", got, c.want)
			}
		})
	}
}

var (
	_ = errors.Is
	_ = runtime.GOOS
	_ = h1
	_ = modules
	_ = cached
)
