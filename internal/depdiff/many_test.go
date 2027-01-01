//go:build !race

package depdiff

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"agentbox/internal/depcheck"
)

// #969: a file can have any number of pins of one package. If each of these were compared with all others, it would take minutes. The
// race detector alone makes it up to ten times slower, and there is nothing here for it to find.
func TestManyPinsOfOnePackage(t *testing.T) {
	const n, site = 40000, ".venv/lib/python3.14/site-packages/"
	many := func(head, entry string) string { // n entries, with %[1]d for the number of each
		var b strings.Builder
		b.WriteString(head)
		for i := range n {
			fmt.Fprintf(&b, entry, i)
		}
		return b.String()
	}
	crates := func(host string) string {
		return many("version = 4\n", "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"git+https://"+host+".example/%[1]d#0123\"\n")
	}
	wheels := func(host string) string {
		return many("version = 1\nrequires-python = \">=3.14\"\n", "[[package]]\nname = \"a\"\nversion = \"1.0\"\nsource = { registry = \"https://"+host+"%[1]d.example/\" }\n"+
			"wheels = [{ url = \"https://"+host+"%[1]d.example/a-1.0-py3-none-any.whl\", hash = \"sha256:"+host+"%063[1]d\" }]\n")
	}
	venv := func(text string) files {
		return files{".venv/pyvenv.cfg": "home = /usr/bin\nversion_info = 3.14.2\n", site + "a-1.0.dist-info/RECORD": record("a/x.py", "a-1.0.dist-info/RECORD"), site + "a/x.py": text}
	}
	for _, r := range []struct {
		name     string
		was, now files
		items    int
	}{
		{"versions", files{"requirements.txt": many("", "a==1.%d\n")}, files{"requirements.txt": many("", "a==2.%d\n")}, n},
		{"ranges", files{"requirements.txt": many("", "a>=1.%d\n")}, files{"requirements.txt": many("", "a>=2.%d\n")}, n},
		{"hashes", files{"requirements.txt": many("", "a==1.0 --hash=sha256:%064d\n")}, files{"requirements.txt": many("", "a==1.0 --hash=sha256:a%063d\n")}, 1},
		{"files that aren't there", files{}, files{"requirements.txt": many("", "-r x%d\n")}, n},
		// each new one is compared with one of the base, and the others are gone
		{"sources of a crate", files{"Cargo.lock": crates("x")}, files{"Cargo.lock": crates("y")}, 2*n - 1},
		{"sources of an installed package", venv("x").with(files{"uv.lock": wheels("a")}), venv("y").with(files{"uv.lock": wheels("b")}), 2*n - 1},
	} {
		t.Run(r.name, func(t *testing.T) {
			base, snap := t.TempDir(), t.TempDir()
			r.was.put(t, base)
			r.now.put(t, snap)
			start := time.Now()
			got, err := Report(base, snap, t.TempDir())
			took := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			if items := len(got.High) + len(got.Routine.Direct) + len(got.Routine.Rest); items != r.items || took > 30*time.Second {
				t.Errorf("%d items after %v, want %d", items, took, r.items)
			}
			t.Log(took)
		})
	}
}

// #1068: a task can make any number of packages of one name, also each inside the one before, as deep as a walk goes. If the report looked at all
// of these again for each one, it would take minutes.
func TestManyJSPackages(t *testing.T) {
	inTime := func(t *testing.T, start time.Time) {
		if took := time.Since(start); took > 30*time.Second {
			t.Errorf("it took %v", took)
		} else {
			t.Log(took)
		}
	}
	t.Run("one inside the other", func(t *testing.T) {
		const chains, deep = 100, 120
		was, now := files{"yarn.lock": yarnLock("b 1.0.0 1")}, files{"yarn.lock": yarnLock("b 1.0.0 1")}
		for i := range chains {
			dir := fmt.Sprintf("x%02d", i)
			for range deep {
				dir += "/node_modules/a"
				now[dir+"/package.json"] = `{"name":"a","version":"1.0.0"}`
			}
		}
		base, snap := t.TempDir(), t.TempDir()
		was.put(t, base)
		now.put(t, snap)
		start := time.Now()
		got, err := Report(base, snap, t.TempDir())
		inTime(t, start)
		if err != nil || len(got.High) != chains*deep {
			t.Errorf("%d items, %v, want %d", len(got.High), err, chains*deep)
		}
	})
	t.Run("what each of these is part of", func(t *testing.T) {
		const chains, deep = 700, 120
		d := &diff{js: js{dirs: map[string]bool{".": true}, homes: map[string]string{}, manifests: [2]map[string]manifest{{}, {}}, archives: [2]map[string]map[string]bool{{}, {}}, brought: [2]map[string]bool{{}, {}}}}
		var all []string
		for i := range chains {
			at := fmt.Sprintf("x%03d", i)
			for range deep {
				at += "/node_modules/a"
				all = append(all, at)
				for k := range d.js.manifests {
					d.js.manifests[k][at] = manifest{Manifest: depcheck.Manifest{Version: "1.0.0"}, ok: true}
				}
			}
		}
		start := time.Now()
		for _, at := range all {
			if home := d.home(at); home != at || d.isBrought(0, at) { // no lockfile has it, and no package says that it came in its archive
				t.Fatal(at, home)
			}
		}
		inTime(t, start)
	})
	t.Run("one version from many sources", func(t *testing.T) {
		const sources, n = 100000, 10000
		var pins strings.Builder
		for i := range sources {
			fmt.Fprintf(&pins, "\n\"a@https://e.example/%05d.tgz\":\n  version \"1.0.0\"\n  resolved \"https://e.example/%05[1]d.tgz\"\n", i)
		}
		was, now := files{"yarn.lock": yarnLock(pins.String())}, files{"yarn.lock": yarnLock(pins.String())}
		for i := range n {
			now[fmt.Sprintf("p%04d/node_modules/a/package.json", i)] = `{"version": "1.0.0"}`
		}
		base, snap := t.TempDir(), t.TempDir()
		was.put(t, base)
		now.put(t, snap)
		start := time.Now()
		got, err := Report(base, snap, t.TempDir())
		inTime(t, start)
		if err != nil || len(got.High) != n {
			t.Errorf("%d items, %v, want %d", len(got.High), err, n)
		}
	})
	t.Run("each of another version", func(t *testing.T) {
		const n = 100000
		d := &diff{js: js{folders: map[string][]string{}, versions: map[[3]string][]string{}, manifests: [2]map[string]manifest{{}, {}}, brought: [2]map[string]bool{{}, {}}}}
		for i := range n {
			at := fmt.Sprintf("p%d/node_modules/a", i)
			d.js.folders["a"] = append(d.js.folders["a"], at)
			d.js.manifests[0][at] = manifest{Manifest: depcheck.Manifest{Version: fmt.Sprintf("1.0.%d", i)}, ok: true}
		}
		start := time.Now()
		for range n {
			if found, err := d.copies("node_modules/a", "2.0.0", pin{eco: "npm", name: "a", version: "2.0.0"}); found != noCopy || err != nil {
				t.Fatal(found, err)
			}
		}
		inTime(t, start)
	})
}
