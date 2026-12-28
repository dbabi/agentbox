package depreport

import (
	"crypto/sha256"
	"fmt"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/controlpaths"
)

// #955: which package a path belongs to, by its names, by whether a link is there, and by which directories are venvs.
func TestPackage(t *testing.T) {
	venvs := Venvs{"env-a": true, "node_modules": true, "node_modules/@scope": true, "node_modules/x/env": true, "vendor/github.com": true,
		"env-a/lib/python3/site-packages/p": true, "env-a/env-c": true, "env-a/vendor/env": true, "env-d": true, "env-d/lib/site-packages": true, "app/.git": true}
	const loose = true
	for _, c := range []struct {
		path string // ends in "@" for a link
		want Package
	}{
		// a tree is one of three kinds of directory, at any depth
		{"src/app.js", Package{}},
		{"env-b/lib/python3/site-packages/p/x.py", Package{}},
		{"node_modules", Package{}}, // a file of that name
		{"src/vendor", Package{}},
		{"my-vendor/a/x.go", Package{}},
		{"node_modules/a/index.js", Package{Eco: "npm", Name: "a", Dir: "node_modules/a"}},
		{"web/ui/node_modules/a/lib/deep/index.js", Package{Eco: "npm", Name: "a", Dir: "web/ui/node_modules/a"}},

		// npm: the first directory or link, or two names in a scope; every other file is the tree's
		{"node_modules/.package-lock.json", Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{"node_modules/.bin/tsc@", Package{Eco: "npm", Name: ".bin", Dir: "node_modules/.bin"}},
		{"node_modules/local@", Package{Eco: "npm", Name: "local", Dir: "node_modules/local"}},
		{"node_modules/@scope/tool/index.js", Package{Eco: "npm", Name: "@scope/tool", Dir: "node_modules/@scope/tool"}},
		{"node_modules/@scope/tool/lib/index.js", Package{Eco: "npm", Name: "@scope/tool", Dir: "node_modules/@scope/tool"}},
		{"node_modules/@scope/tool@", Package{Eco: "npm", Name: "@scope/tool", Dir: "node_modules/@scope/tool"}},
		{"node_modules/@scope/notes.txt", Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{"node_modules/@scope@", Package{Eco: "npm", Name: "@scope", Dir: "node_modules/@scope"}},
		{"web/node_modules@", Package{Eco: "npm", Name: "node_modules", Dir: "web/node_modules"}}, // a link in the tree's place

		// go: the first three directories, or fewer
		{"vendor/modules.txt", Package{Eco: "go", Name: "vendor", Dir: "vendor"}},
		{"vendor/README@", Package{Eco: "go", Name: "vendor", Dir: "vendor"}},
		{"vendor/github.com/x.go", Package{Eco: "go", Name: "github.com", Dir: "vendor/github.com"}},
		{"vendor/gopkg.in/yaml.v3/yaml.go", Package{Eco: "go", Name: "gopkg.in/yaml.v3", Dir: "vendor/gopkg.in/yaml.v3"}},
		{"vendor/github.com/a/b/b.go", Package{Eco: "go", Name: "github.com/a/b", Dir: "vendor/github.com/a/b"}},
		{"cmd/vendor/github.com/a/b/c/d/d.go", Package{Eco: "go", Name: "github.com/a/b", Dir: "cmd/vendor/github.com/a/b"}},
		{"cmd/vendor@", Package{Eco: "go", Name: "vendor", Dir: "cmd/vendor"}},

		// python: the first directory below site-packages/; the rest is the venv's, and what isn't below there is its own
		{"env-a/lib/python3/site-packages/p/x.py", Package{Eco: "python", Name: "p", Dir: "env-a/lib/python3/site-packages/p"}},
		{"env-a/lib/python3/site-packages/p/site-packages/q/x.py", Package{Eco: "python", Name: "p", Dir: "env-a/lib/python3/site-packages/p"}},
		{"env-a/lib/python3/site-packages/p-1.dist-info/RECORD", Package{Eco: "python", Name: "p-1.dist-info", Dir: "env-a/lib/python3/site-packages/p-1.dist-info"}},
		{"env-a/lib/python3/site-packages/six.py", Package{Eco: "python", Name: "env-a", Dir: "env-a"}},
		{"env-a/lib/python3/site-packages/p@", Package{Eco: "python", Name: "env-a", Dir: "env-a"}},
		{"env-a/pyvenv.cfg", Package{"python", "env-a", "env-a", loose}},
		{"env-a/bin/python@", Package{"python", "env-a", "env-a", loose}},
		{"env-a/lib/python3/site-packages@", Package{"python", "env-a", "env-a", loose}},
		{"env-a@", Package{"python", "env-a", "env-a", loose}},
		{"env-b@", Package{}},

		// the innermost tree owns a file
		{"node_modules/a/node_modules/b/index.js", Package{Eco: "npm", Name: "b", Dir: "node_modules/a/node_modules/b"}},
		{"vendor/github.com/a/b/node_modules/c/index.js", Package{Eco: "npm", Name: "c", Dir: "vendor/github.com/a/b/node_modules/c"}},
		{"env-a/lib/python3/site-packages/p/node_modules/c/index.js", Package{Eco: "npm", Name: "c", Dir: "env-a/lib/python3/site-packages/p/node_modules/c"}},
		{"env-a/vendor/github.com/a/b/b.go", Package{Eco: "go", Name: "github.com/a/b", Dir: "env-a/vendor/github.com/a/b"}},
		{"env-b/lib/python3/site-packages/p/vendor/x/x.go", Package{Eco: "go", Name: "x", Dir: "env-b/lib/python3/site-packages/p/vendor/x"}},

		// but a vendor/ in an installed package is that package's
		{"vendor/github.com/a/b/vendor/github.com/c/d/d.go", Package{Eco: "go", Name: "github.com/a/b", Dir: "vendor/github.com/a/b"}},
		{"vendor/gopkg.in/yaml.v3/vendor/x/x.go", Package{Eco: "go", Name: "gopkg.in/yaml.v3", Dir: "vendor/gopkg.in/yaml.v3"}},
		{"vendor/vendor/x/x.go", Package{Eco: "go", Name: "vendor", Dir: "vendor"}},
		{"node_modules/a/vendor/zlib/zlib.js", Package{Eco: "npm", Name: "a", Dir: "node_modules/a"}},
		{"node_modules/a/vendor@", Package{Eco: "npm", Name: "a", Dir: "node_modules/a"}},
		{"vendor/github.com/a/b/node_modules/c/vendor/d/d.js", Package{Eco: "npm", Name: "c", Dir: "vendor/github.com/a/b/node_modules/c"}},
		{"env-a/lib/python3/site-packages/pip/_vendor/idna/x.py", Package{Eco: "python", Name: "pip", Dir: "env-a/lib/python3/site-packages/pip"}},
		{"env-a/lib/python3/site-packages/p/vendor/x/x.py", Package{Eco: "python", Name: "p", Dir: "env-a/lib/python3/site-packages/p"}},

		// and a venv in another tree is that tree's, unless it is in what a venv has outside its site-packages/
		{"node_modules/pyvenv.cfg", Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{"node_modules/@scope/pyvenv.cfg", Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{"node_modules/x/env/lib/python3/site-packages/p/x.py", Package{Eco: "npm", Name: "x", Dir: "node_modules/x"}},
		{"vendor/github.com/pyvenv.cfg", Package{Eco: "go", Name: "github.com", Dir: "vendor/github.com"}},
		{"env-a/vendor/env/lib/python3/site-packages/p/x.py", Package{Eco: "go", Name: "env/lib/python3", Dir: "env-a/vendor/env/lib/python3"}},
		{"env-a/env-c/lib/python3/site-packages/six.py", Package{Eco: "python", Name: "env-c", Dir: "env-a/env-c"}},
		{"env-a/env-c/lib/python3/site-packages/p/x.py", Package{Eco: "python", Name: "p", Dir: "env-a/env-c/lib/python3/site-packages/p"}},
		{"env-a/env-c/bin/python@", Package{"python", "env-c", "env-a/env-c", loose}},
		{"env-d/lib/site-packages/pyvenv.cfg", Package{Eco: "python", Name: "site-packages", Dir: "env-d/lib/site-packages"}},
		{"env-d/lib/site-packages/p/x.py", Package{Eco: "python", Name: "p", Dir: "env-d/lib/site-packages/p"}},
		{"env-d/bin/python@", Package{"python", "env-d", "env-d", loose}},

		// .git/ is no tree and holds none, and it is part of what it is in
		{".git/refs/heads/vendor/x", Package{}},
		{".git/node_modules/a/index.js", Package{}},
		{"app/.git/lib/python3/site-packages/p/x.py", Package{}},
		{"vendor/github.com/a/b/.git/refs/heads/node_modules/x", Package{Eco: "go", Name: "github.com/a/b", Dir: "vendor/github.com/a/b"}},
		{"vendor/gopkg.in/yaml.v3/.git/config", Package{Eco: "go", Name: "gopkg.in/yaml.v3", Dir: "vendor/gopkg.in/yaml.v3"}},
		{"node_modules/.git/HEAD", Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{"node_modules/.git/x@", Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{"node_modules/@scope/.git/HEAD", Package{Eco: "npm", Name: "node_modules", Dir: "node_modules"}},
		{"env-a/lib/python3/site-packages/.git/HEAD", Package{Eco: "python", Name: "env-a", Dir: "env-a"}},
		{"env-a/.git/site-packages/p/x.py", Package{"python", "env-a", "env-a", loose}},
	} {
		rel, link := strings.CutSuffix(c.path, "@")
		if got, in := venvs.Package(rel, link); got != c.want || in != (c.want.Dir != "") {
			t.Errorf("%s: %+v, %v\nwant %+v", c.path, got, in, c.want)
		}
	}

	// a workspace that is a venv itself
	venvs = Venvs{".": true, ".venv": true}
	for rel, want := range map[string]Package{
		"src/app.js":                     {"python", ".", ".", loose},
		"node_modules/a/index.js":        {Eco: "npm", Name: "a", Dir: "node_modules/a"},
		"vendor/gopkg.in/yaml.v3/y.go":   {Eco: "go", Name: "gopkg.in/yaml.v3", Dir: "vendor/gopkg.in/yaml.v3"},
		"lib/python3/site-packages/p/x":  {Eco: "python", Name: "p", Dir: "lib/python3/site-packages/p"},
		".venv/lib/site-packages/q/x.py": {Eco: "python", Name: "q", Dir: ".venv/lib/site-packages/q"},
		".venv/lib/site-packages/six.py": {Eco: "python", Name: ".venv", Dir: ".venv"},
	} {
		if got, in := venvs.Package(rel, false); got != want || !in {
			t.Errorf("in a venv, %s: %+v, %v\nwant %+v", rel, got, in, want)
		}
	}
}

// #955: no task turns two items into one with one more pyvenv.cfg, wherever it writes it. A directory below the site-packages/ of
// what it made a venv is one package: only there two can become one.
func TestPlantedVenv(t *testing.T) {
	rnd := rand.New(rand.NewPCG(955, 2))
	random := func(most int) string {
		var names []string
		for range rnd.IntN(most) {
			names = append(names, []string{"node_modules", "vendor", "site-packages", ".git", "@s", "a", "b", "env"}[rnd.IntN(8)])
		}
		return path.Join(names...)
	}
	above := func(p string) (dirs []string) { // the root last
		for p != "." {
			p = path.Dir(p)
			dirs = append(dirs, p)
		}
		return dirs
	}
	two := 0
	for range 200_000 {
		top := random(4)
		one, other := path.Join(top, random(5), "x"), path.Join(top, random(5), "x")
		v := Venvs{}
		for _, dir := range slices.Concat(above(one), above(other)) {
			if rnd.IntN(4) == 0 {
				v[dir] = true
			}
		}
		dirs := func() [2]string {
			a, _ := v.Package(one, false)
			b, _ := v.Package(other, false)
			return [2]string{a.Dir, b.Dir}
		}
		was := dirs()
		if slices.Contains(was[:], "") || was[0] == was[1] {
			continue
		}
		two++
		for _, planted := range above(one) {
			if v[planted] {
				continue
			}
			v[planted] = true
			is := dirs()
			if delete(v, planted); is[0] == is[1] && path.Base(path.Dir(is[0])) != "site-packages" {
				t.Fatalf("with venvs %v, %s and %s were in %q; with %s/pyvenv.cfg both are in %s", v, one, other, was, planted, is[0])
			}
		}
	}
	if t.Logf("%d times the two were in two items", two); two < 10_000 {
		t.Error("too few")
	}
}

// #955: a clear binds the SHA-256 of this text, which is written by hand: the RFC 8785 form of a report. A name is printed as a
// review's lines have it.
func TestReport(t *testing.T) {
	const why = `"why":"changed since the last review; no lockfile was read"`
	token := "ghp_" + strings.Repeat("aB3dE6gH9k", 3) + "mN0pQr"
	a, _ := Venvs{}.Package("node_modules/@scope/tool/index.js", false)
	b, _ := Venvs{}.Package("web/vendor/"+token+"/a\nb<&>.go/x.go", false)
	r := New("snap_1", "snap_2", []Item{a.Item(12, 1, 0), b.Item(0, 0, 3)})
	want := `{"base":"snap_1","by":"count","high":[` +
		`{"added":12,"changed":1,"class":"tree","deleted":0,"dir":"node_modules/@scope/tool","eco":"npm","files":13,"name":"@scope/tool",` + why + `},` +
		`{"added":0,"changed":0,"class":"tree","deleted":3,"dir":"!web/vendor/(a name holding a github-pat)/a\\u{000A}b<&>.go","eco":"go","files":3,"name":"!(a name holding a github-pat)/a\\u{000A}b<&>.go",` + why + `}` +
		`],"routine":{"count":0,"direct":[]},"snapshot":"snap_2","v":"agentbox-depreport/v1"}`
	if got, err := r.Digest(); err != nil || got != fmt.Sprintf("%x", sha256.Sum256([]byte(want))) {
		t.Errorf("%s, %v is not the SHA-256 of\n%s\n%+v", got, err, want, r)
	}
	want = `{"base":"","by":"count","high":[],"routine":{"count":0,"direct":[]},"snapshot":"snap_2","v":"agentbox-depreport/v1"}`
	if got, err := New("", "snap_2", nil).Digest(); err != nil || got != fmt.Sprintf("%x", sha256.Sum256([]byte(want))) {
		t.Errorf("an empty one: %s, %v is not the SHA-256 of\n%s", got, err, want)
	}
}

// #35: the one rule by which rootd and depcheck say what is in a dependency tree: a directory is where its files would be, and what
// git keeps is where the git dir is, so a branch named vendor/x is no package.
func TestOf(t *testing.T) {
	ws := t.TempDir()
	for _, f := range []string{
		"bare/HEAD", "bare/objects/x", "bare/refs/heads/vendor/x", "bare/vendor/hook.go", "bare/node_modules/a/index.js",
		".git/HEAD", ".git/refs/heads/node_modules/x", ".git/hooks/node_modules/a/index.js",
		"node_modules/a/index.js", "node_modules/a/repo/HEAD", "node_modules/a/repo/objects/x", "node_modules/a/repo/refs/heads/node_modules/x",
		"env/pyvenv.cfg", "env/lib/site-packages/p/x.py",
		"site/node_modules/HEAD", "site/node_modules/objects/x", "site/node_modules/refs/heads/x",
	} {
		if err := os.MkdirAll(filepath.Join(ws, path.Dir(f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(ws, f), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	roots, err := controlpaths.FindRoots(ws, func(string, int) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	venvs := Venvs{"env": true}
	for _, c := range []struct {
		path string // ends in "/" for a directory, in "@" for a link
		want string // the package's directory and its tree's
	}{
		{"src/", ""},
		{"node_modules/", "node_modules in node_modules"},
		{"node_modules/a/", "node_modules/a in node_modules"},
		{"node_modules/@s/", "node_modules in node_modules"},
		{"node_modules/@s/a/", "node_modules/@s/a in node_modules"},
		{"node_modules/a/index.js", "node_modules/a in node_modules"},
		{"node_modules/local@", "node_modules/local in node_modules"},
		{"web/node_modules/a/lib/x.js", "web/node_modules/a in web/node_modules"},
		{"vendor/", "vendor in vendor"},
		{"vendor/github.com/a/b/c/d.go", "vendor/github.com/a/b in vendor"},
		{"vendor@", "vendor in vendor"},
		{"env/", "env in env"},
		{"env/lib/site-packages/p/", "env/lib/site-packages/p in env"},
		{"env/lib/site-packages/p/x.py", "env/lib/site-packages/p in env"},
		{"env/bin/python@", "env in env"},

		{".git/refs/heads/node_modules/x", ""},
		{".git/hooks/node_modules/a/index.js", ""}, // below .git/ nothing is a tree
		{"bare/refs/heads/vendor/x", ""},
		{"bare/refs/heads/vendor/", ""},
		{"bare/vendor/hook.go", "bare/vendor in bare/vendor"}, // git keeps nothing there
		{"bare/node_modules/a/index.js", "bare/node_modules/a in bare/node_modules"},
		{"node_modules/a/repo/refs/heads/node_modules/x", "node_modules/a in node_modules"},
		{"node_modules/a/repo/refs/heads/node_modules/", "node_modules/a in node_modules"},
		{"node_modules/a/repo/HEAD@", "node_modules/a in node_modules"},
		{"site/node_modules/refs/heads/x", "site/node_modules in site/node_modules"}, // a git dir in a tree's place
	} {
		rel, dir := strings.CutSuffix(c.path, "/")
		rel, link := strings.CutSuffix(rel, "@")
		p, tree, in := venvs.Of(roots, rel, dir, link)
		got := ""
		if in {
			got = p.Dir + " in " + tree
		}
		if got != c.want {
			t.Errorf("%s: %q, want %q", c.path, got, c.want)
		}
	}
	if _, tree, in := (Venvs{".": true}).Of(controlpaths.Roots{}, "src/x.py", false, false); !in || tree != "." {
		t.Errorf("in a workspace that is a venv: %q, %v", tree, in)
	}
}
