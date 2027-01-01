package rootd

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/iotest"

	"agentbox/internal/depreport"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// treeOf is a tree with these files. A content that starts with "-> " is the target of a link.
func treeOf(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		if to, link := strings.CutPrefix(content, "-> "); link {
			must(t, os.MkdirAll(filepath.Dir(filepath.Join(root, rel)), 0o755), os.Symlink(to, filepath.Join(root, rel)))
		} else {
			putIn(t, root, rel, content)
		}
	}
	return root
}

// itemsOf is the items of a review, each with the kind of its tree before its line.
func itemsOf(p *reviewed) (out []string) {
	for i, it := range p.deps.High {
		out = append(out, it.Eco+" "+strings.TrimSuffix(p.packages[i], "\n"))
	}
	return out
}

// #955: two small trees, and all the items of their review. What both trees have beside the changes shows that it gives none.
func TestReviewPackages(t *testing.T) {
	type files = map[string]string
	const token = "ghp_0123456789abcdefghijABCDEFGHIJ012345"
	bad := "a\nb\x1bc\u202e"
	badShown := `!a\u{000A}b\u{001B}c\u{202E}`
	if runtime.GOOS == "linux" { // a Mac's file system takes no name that isn't UTF-8
		bad, badShown = bad+"\xff", badShown+`\u{00FF}`
	}
	venv := func(dir string) files { return files{dir + "pyvenv.cfg": "home = /usr/bin\n"} }
	for _, c := range []struct {
		name             string
		both, base, snap files
		want             []string
	}{
		{"no tree", files{"src/a.js": "1"}, nil, files{"src/b.js": "1", "my-vendor/x.go": "1", "node_modules": "a file"}, nil},
		{"npm: a package, one in a scope, and a file of the tree's own", files{"node_modules/same/index.js": "1"},
			files{"node_modules/a/index.js": "1", "node_modules/a/old.js": "1"},
			files{"node_modules/a/index.js": "2", "node_modules/a/lib/new.js": "1", "node_modules/a/lib/deep/new.js": "1", "node_modules/@s/b/index.js": "1", "node_modules/@s/c/index.js": "1", "node_modules/.package-lock.json": "{}"},
			[]string{"npm 1 added: node_modules, node_modules", "npm 1 added: @s/b, node_modules/@s/b", "npm 1 added: @s/c, node_modules/@s/c",
				"npm 2 added, 1 changed, 1 deleted: a, node_modules/a"}},
		{"npm: links", nil, files{"node_modules/.bin/tsc": "-> ../a/tsc", "web/node_modules/old": "-> ../x"},
			files{"node_modules/.bin/tsc": "-> ../b/tsc", "node_modules/here": "-> ../here", "node_modules/@s/here": "-> ../../here", "web/node_modules": "-> ../node_modules"},
			[]string{"npm 1 changed: .bin, node_modules/.bin", "npm 1 added: @s/here, node_modules/@s/here", "npm 1 added: here, node_modules/here",
				"npm 1 added: node_modules, web/node_modules", "npm 1 deleted: old, web/node_modules/old"}},
		{"a file in place of a link", nil, files{"node_modules/a": "-> ../a", "node_modules/@s": "-> ../s", "web/node_modules": "-> ../deps", "cmd/vendor": "-> ../deps", "node_modules/old": "1", "src/node_modules": "1"},
			files{"node_modules/a": "1", "node_modules/@s": "1", "web/node_modules": "1", "cmd/vendor": "1", "node_modules/old": "-> ../old", "src/node_modules": "2"},
			[]string{"go 1 changed: vendor, cmd/vendor", "npm 1 changed: @s, node_modules/@s", "npm 1 changed: a, node_modules/a", "npm 1 changed: old, node_modules/old", "npm 1 changed: node_modules, web/node_modules"}},
		{"go: three directories, or fewer", nil, files{"vendor/modules.txt": "1"},
			files{"vendor/modules.txt": "2", "vendor/gopkg.in/yaml.v3/yaml.go": "1", "vendor/github.com/a/b/b.go": "1", "vendor/github.com/a/b/in/in.go": "1", "vendor/github.com/a/c/c.go": "1", "cmd/vendor/x/x.go": "1"},
			[]string{"go 1 added: x, cmd/vendor/x", "go 1 changed: vendor, vendor", "go 2 added: github.com/a/b, vendor/github.com/a/b", "go 1 added: github.com/a/c, vendor/github.com/a/c",
				"go 1 added: gopkg.in/yaml.v3, vendor/gopkg.in/yaml.v3"}},
		{"python: a venv of any name", venv("env-a/"), files{"env-a/lib/python3/site-packages/six.py": "1"},
			files{"env-a/lib/python3/site-packages/p/x.py": "1", "env-a/lib/python3/site-packages/p/y/x.py": "1", "env-a/lib/python3/site-packages/p-1.dist-info/RECORD": "1", "env-a/bin/p": "1", "env-a/lib64": "-> lib"},
			[]string{"python 2 added, 1 deleted: env-a, env-a", "python 2 added: p, env-a/lib/python3/site-packages/p", "python 1 added: p-1.dist-info, env-a/lib/python3/site-packages/p-1.dist-info"}},
		{"python: the workspace itself is one", venv(""), nil,
			files{"lib/python3/site-packages/p/x.py": "1", "src/a.py": "1", "node_modules/a/index.js": "1"},
			[]string{"python 1 added: ., .", "python 1 added: p, lib/python3/site-packages/p", "npm 1 added: a, node_modules/a"}},
		{"python: only the base has the pyvenv.cfg", nil, venv(".venv/"), files{".venv/lib/python3/site-packages/p/x.py": "1"},
			[]string{"python 1 deleted: .venv, .venv", "python 1 added: p, .venv/lib/python3/site-packages/p"}},
		{"python: the pyvenv.cfg leads out of the workspace", files{"env/pyvenv.cfg": "-> /usr/share/pyvenv.cfg"}, nil, files{"env/lib/python3/site-packages/p/x.py": "1"},
			[]string{"python 1 added: p, env/lib/python3/site-packages/p"}},
		{"python: no pyvenv.cfg", nil, nil, files{".venv/lib/python3/site-packages/p/x.py": "1"}, nil},
		{"python: a link in place of the venv", nil, files{"env/pyvenv.cfg": "1", "env/lib/python3/site-packages/p/x.py": "1"}, files{"env": "-> /tmp"},
			[]string{"python 1 added, 1 deleted: env, env", "python 1 deleted: p, env/lib/python3/site-packages/p"}},
		{"the innermost tree", venv("env/"), nil,
			files{"node_modules/a/node_modules/b/index.js": "1", "vendor/x/y/z/node_modules/c/index.js": "1", "env/lib/python3/site-packages/p/node_modules/d/index.js": "1", "env/vendor/e/e.go": "1"},
			[]string{"npm 1 added: d, env/lib/python3/site-packages/p/node_modules/d", "go 1 added: e, env/vendor/e", "npm 1 added: b, node_modules/a/node_modules/b", "npm 1 added: c, vendor/x/y/z/node_modules/c"}},
		{"a vendor/ in a package", venv("env/"), nil,
			files{"node_modules/a/vendor/z/z.js": "1", "vendor/x/y/z/vendor/github.com/c/d/d.go": "1", "env/lib/python3/site-packages/p/vendor/q/q.py": "1"},
			[]string{"python 1 added: p, env/lib/python3/site-packages/p", "npm 1 added: a, node_modules/a", "go 1 added: x/y/z, vendor/x/y/z"}},
		{"a venv in another tree", files{"node_modules/a/env/pyvenv.cfg": "1", "vendor/x/y/z/env/pyvenv.cfg": "1"}, nil,
			files{"node_modules/a/env/lib/python3/site-packages/p/x.py": "1", "vendor/x/y/z/env/lib/python3/site-packages/p/x.py": "1"},
			[]string{"npm 1 added: a, node_modules/a", "go 1 added: x/y/z, vendor/x/y/z"}},
		{"a planted pyvenv.cfg", files{"env/pyvenv.cfg": "1"}, nil,
			files{"node_modules/pyvenv.cfg": "1", "node_modules/a/1.js": "1", "node_modules/b/1.js": "1", "node_modules/@s/pyvenv.cfg": "1", "node_modules/@s/c/1.js": "1", "node_modules/@s/d/1.js": "1",
				"vendor/github.com/pyvenv.cfg": "1", "vendor/github.com/x/a/a.go": "1", "vendor/github.com/x/b/b.go": "1",
				"env/lib/python3/site-packages/pyvenv.cfg": "1", "env/lib/python3/site-packages/p/x.py": "1", "env/lib/python3/site-packages/q/x.py": "1"},
			[]string{"python 1 added: site-packages, env/lib/python3/site-packages", "python 1 added: p, env/lib/python3/site-packages/p", "python 1 added: q, env/lib/python3/site-packages/q",
				"npm 2 added: node_modules, node_modules", "npm 1 added: @s/c, node_modules/@s/c", "npm 1 added: @s/d, node_modules/@s/d", "npm 1 added: a, node_modules/a", "npm 1 added: b, node_modules/b",
				"go 1 added: github.com, vendor/github.com", "go 1 added: github.com/x/a, vendor/github.com/x/a", "go 1 added: github.com/x/b, vendor/github.com/x/b"}},
		{"a planted pyvenv.cfg above two venvs", files{"tools/a/.venv/pyvenv.cfg": "1", "tools/b/.venv/pyvenv.cfg": "1"}, nil,
			files{"tools/pyvenv.cfg": "1", "tools/a/.venv/lib/site-packages/x.py": "1", "tools/b/.venv/lib/site-packages/x.py": "1", "tools/b/.venv/bin/x": "1"},
			[]string{"python 1 added: tools, tools", "python 1 added: .venv, tools/a/.venv", "python 2 added: .venv, tools/b/.venv"}},
		{"a branch of that name", files{".git/HEAD": "ref: refs/heads/main\n", "bare/HEAD": "ref: refs/heads/main\n", "bare/objects/x": "1"}, nil,
			files{".git/refs/heads/vendor/x": strings.Repeat("a", 40) + "\n", "bare/refs/heads/node_modules/x": strings.Repeat("a", 40) + "\n"}, nil},
		{"a bare repository as a package", files{"node_modules/bare/HEAD": "ref: refs/heads/main\n", "node_modules/bare/objects/x": "1"}, nil,
			files{"node_modules/bare/refs/heads/x": strings.Repeat("a", 40) + "\n"}, []string{"npm 1 added: bare, node_modules/bare"}},
		{"byte order, not that of a walk", nil, nil, files{"a/node_modules/x/1": "1", "a-b/node_modules/x/1": "1", "a.b/node_modules/x/1": "1"},
			[]string{"npm 1 added: x, a-b/node_modules/x", "npm 1 added: x, a.b/node_modules/x", "npm 1 added: x, a/node_modules/x"}},
		{"names that a terminal reads", nil, nil, files{"node_modules/" + bad + "/1.js": "1", "node_modules/" + token + "/1.js": "1", "vendor/a, vendor/b/b.go": "1"},
			[]string{"npm 1 added: " + badShown + ", !node_modules/" + badShown[1:], `npm 1 added: !(a\u{0020}name\u{0020}holding\u{0020}a\u{0020}github-pat), node_modules/(a name holding a github-pat)`,
				`go 1 added: !a,\u{0020}vendor/b, vendor/a, vendor/b`}},
	} {
		for _, m := range []*files{&c.base, &c.snap} {
			all := maps.Clone(c.both)
			if all == nil {
				all = files{}
			}
			maps.Copy(all, *m)
			*m = all
		}
		p, page, err := reviewOf(t, reviewLimit(t), treeOf(t, c.base), treeOf(t, c.snap))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := itemsOf(p); !slices.Equal(got, c.want) || p.highRisk != int64(len(c.want)) || p.notShown != 0 {
			t.Errorf("%s: %d high-risk items\n%s\nwant\n%s\n%s", c.name, p.highRisk, strings.Join(got, "\n"), strings.Join(c.want, "\n"), page)
		}
		heading := fmt.Sprintf("== dependency packages: %d, all high-risk ==\nreport REPORT\n", len(c.want))
		if strings.Count(page, heading) != min(1, len(c.want)) {
			t.Errorf("%s: the heading isn't %q\n%s", c.name, heading, page)
		}
	}
}

// #955: a changed file is in one item if a dependency tree holds it, else in none: 1,000 pairs of trees with random paths. What a
// tree holds is told here by a rule of its own, in which item it is by depreport's, and the test counts how often each kind came up.
func TestReviewEachFileOnce(t *testing.T) {
	rnd := rand.New(rand.NewPCG(955, 1))
	pick := func(from ...string) string { return from[rnd.IntN(len(from))] }
	seen := map[string]int{}
	for range 1000 {
		var paths []string
		for range 2 + rnd.IntN(12) {
			var p []string
			for range rnd.IntN(5) {
				p = append(p, pick("node_modules", "vendor", "env", "site-packages", "@s", "a", "b", ".git"))
			}
			paths = append(paths, strings.Join(append(p, pick("pyvenv.cfg", "pyvenv.cfg", "x.js", "y.go", "z.py", "node_modules", "vendor", "env")), "/"))
		}
		var trees [2]map[string]string
		for i := range trees {
			trees[i] = map[string]string{}
			for _, p := range paths {
				under := func(q string) bool { return strings.HasPrefix(q, p+"/") || strings.HasPrefix(p, q+"/") }
				if rnd.IntN(3) > 0 && !slices.ContainsFunc(slices.Collect(maps.Keys(trees[i])), under) {
					trees[i][p] = pick("1", "2", "-> x")
				}
			}
		}
		venvs := depreport.Venvs{} // each directory with a pyvenv.cfg in one of the two
		for _, tree := range trees {
			for p := range tree {
				if path.Base(p) == "pyvenv.cfg" {
					venvs[path.Dir(p)] = true
				}
			}
		}
		holds := func(p, content string) (kind string) {
			if venvs["."] {
				kind = "a venv at the root"
			}
			names := strings.Split(p, "/")
			for i, n := range names {
				if i == len(names)-1 && !strings.HasPrefix(content, "-> ") || i < len(names)-1 && n == ".git" {
					break
				}
				if n == "node_modules" || n == "vendor" {
					return n
				}
				if kind == "" && venvs[strings.Join(names[:i+1], "/")] {
					kind = "a venv"
				}
			}
			return kind
		}
		want := map[string][3]int64{} // of each item, by its directory: added, changed and deleted
		for _, p := range slices.Compact(slices.Sorted(slices.Values(paths))) {
			was, a := trees[0][p]
			is, b := trees[1][p]
			if was == is && a == b {
				if a {
					seen["the same"]++
				}
				continue
			}
			i, kind := 1, holds(p, is)
			if !a {
				i = 0
			} else if !b {
				i = 2
			}
			if a && kind == "" { // it was in one, or it is only there no more
				kind = holds(p, was)
			}
			if seen[kind]++; kind != "" {
				in, _ := venvs.Package(p, strings.HasPrefix(was, "-> ") || strings.HasPrefix(is, "-> "))
				n := want[in.Dir]
				n[i]++
				want[in.Dir] = n
				seen[[]string{"added", "changed", "deleted"}[i]]++
			}
		}
		p, page, err := reviewOf(t, reviewLimit(t), treeOf(t, trees[0]), treeOf(t, trees[1]))
		if err != nil {
			t.Fatal(err)
		}
		got := map[string][3]int64{}
		for _, i := range p.deps.High {
			if _, twice := got[i.Dir]; twice || i.Files != i.Added+i.Changed+i.Deleted {
				t.Errorf("the item %+v", i)
			}
			got[i.Dir] = [3]int64{i.Added, i.Changed, i.Deleted}
		}
		if !maps.Equal(got, want) {
			t.Fatalf("added, changed and deleted in each item: %v, want %v\nbase %q\nS    %q\n%s", got, want, trees[0], trees[1], page)
		}
	}
	for _, kind := range []string{"node_modules", "vendor", "a venv", "a venv at the root", "", "added", "changed", "deleted", "the same"} {
		if seen[kind] < 50 {
			t.Errorf("%q came up %d times", kind, seen[kind])
		}
	}
	t.Logf("%v", seen)
}

// #1126: what a lockfile says of a version is one word for each part of it, so no text of a task's goes on as a line of ours does.
func TestVersionOf(t *testing.T) {
	for v, want := range map[string]string{
		"":                             "",
		"1.0.0":                        "1.0.0",
		"1.0.0 => https://npm.example": "1.0.0 => https://npm.example",
		"=> path":                      "=> path",
		"1.0.0 => npm:a":               "1.0.0 => npm:a",
		"1.0.0 => npm:@s/a from https://npm.example":           "1.0.0 => npm:@s/a from https://npm.example",
		"=> npm:a from https://e.example/a.tgz for b":          "=> npm:a from https://e.example/a.tgz for b",
		"1.0.0 => npm:a from https://e.example, 0 high-risk":   `1.0.0 => npm:a from !https://e.example,\u{0020}0\u{0020}high-risk`,
		"1.0.0 => npm:a b from https://e.example":              `1.0.0 => !npm:a\u{0020}b from https://e.example`,
		"1.0.0 => npm:a from https://e.example from elsewhere": `1.0.0 => npm:a from !https://e.example\u{0020}from\u{0020}elsewhere`,
		"1.0.0 => github:a from https://e.example":             `1.0.0 => !github:a\u{0020}from\u{0020}https://e.example`,
		`!1.0.0 => npm:a from https://e.example/\u{202E} x`:    `!1.0.0 => npm:a from https://e.example/\u{202E}\u{0020}x`,
	} {
		if got := versionOf(v); got != want {
			t.Errorf("%q prints as %q, want %q", v, got, want)
		}
	}
}

// #955: the packages of a review, byte for byte. Their list comes after git's part. A file that an earlier part has counts there and
// isn't on the page again: a control path, git's own files, and what a venv has outside its site-packages/. The files of the
// packages come last, in the order of the list, and one whose content doesn't show is no item of its own.
func TestReviewPackagesPage(t *testing.T) {
	base := treeOf(t, map[string]string{"main.go": "one\n", "node_modules/a/index.js": "one\n", "node_modules/a/same.js": "same\n", "node_modules/old/index.js": "bye\n",
		"vendor/x/y/z/z.go": "package z\n", "a.b/node_modules/n/1.js": "one\n", "a/node_modules/n/1.js": "one\n"})
	gitIn(t, base, "init", "-q", "-b", "main", "vendor/x/y/z")
	gitIn(t, base+"/vendor/x/y/z", "commit", "-q", "--allow-empty", "-m", "first")
	gitIn(t, base+"/vendor/x/y/z", "update-ref", "refs/heads/gone", "main")
	snap := copied(t, base)
	for rel, content := range map[string]string{"main.go": "two\n", "logo.png": "\xfe", "node_modules/a/index.js": "two\n", "node_modules/a/CLAUDE.md": "be brief\n", "node_modules/a/logo.png": "\xff",
		".venv/pyvenv.cfg": "home = /usr/bin\n", ".venv/share/man.1": "a manual\n", ".venv/lib/site-packages/six.py": "six\n", ".venv/lib/site-packages/p/x.py": "x\n",
		"a.b/node_modules/n/1.js": "two\n", "a/node_modules/n/1.js": "two\n"} {
		putIn(t, snap, rel, content)
	}
	must(t, os.RemoveAll(snap+"/node_modules/old"), os.Symlink("../b", snap+"/node_modules/b"), os.Chmod(snap+"/node_modules/a", 0o700))
	repo := snap + "/vendor/x/y/z"
	next := gitIn(t, repo, "commit-tree", "-p", "main", "-m", "next", "main^{tree}")
	gitIn(t, repo, "update-ref", "refs/heads/next", next)
	gitIn(t, repo, "update-ref", "-d", "refs/heads/gone")
	must(t, os.Chmod(repo+"/.git/refs/heads/main", 0o600))

	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf(`== content not shown: 1 high-risk item ==
add mode 0644, 1 byte, sha256 %[1]s: logo.png
== changed control paths: 2 ==
add mode 0644, 16 bytes: .venv/pyvenv.cfg
    @@ -0,0 +1,1 @@
    +home = /usr/bin
add mode 0644, 9 bytes: node_modules/a/CLAUDE.md
    @@ -0,0 +1,1 @@
    +be brief
digest: %[3]s
== git: 2 refs moved, 1 new object; their content is not shown here ==
git dir, 1 new object, also changed logs and refs: vendor/x/y/z/.git/
    new at %[4]s: refs/heads/next
    gone, was at %[6]s: refs/heads/gone
== dependency packages: 8, all high-risk ==
report REPORT
3 added: .venv, .venv
1 added: p, .venv/lib/site-packages/p
1 changed: n, a.b/node_modules/n
1 changed: n, a/node_modules/n
2 added, 1 changed: a, node_modules/a
1 added: b, node_modules/b
1 deleted: old, node_modules/old
3 added, 1 changed, 2 deleted: x/y/z, vendor/x/y/z
no lockfile was read, so a planted file and an upgrade look the same here
== files ==
add directory, mode 0755: .venv/
add directory, mode 0755: .venv/lib/
add directory, mode 0755: .venv/share/
add mode 0644, 9 bytes: .venv/share/man.1
    @@ -0,0 +1,1 @@
    +a manual
add mode 0644, 1 byte, sha256 %[1]s, content not shown: logo.png
change: main.go
    @@ -1,1 +1,1 @@
    -one
    +two
== git logs: 1 new line ==
log: vendor/x/y/z/.git/logs/refs/heads/next
    %[5]s %[4]s agent <agent@box> 1798099000 +0000
== files of dependency packages ==
add directory, mode 0755: .venv/lib/site-packages/
add mode 0644, 4 bytes: .venv/lib/site-packages/six.py
    @@ -0,0 +1,1 @@
    +six
add directory, mode 0755: .venv/lib/site-packages/p/
add mode 0644, 2 bytes: .venv/lib/site-packages/p/x.py
    @@ -0,0 +1,1 @@
    +x
change: a.b/node_modules/n/1.js
    @@ -1,1 +1,1 @@
    -one
    +two
change: a/node_modules/n/1.js
    @@ -1,1 +1,1 @@
    -one
    +two
change directory, mode 0700, was 0755: node_modules/a/
change: node_modules/a/index.js
    @@ -1,1 +1,1 @@
    -one
    +two
add mode 0644, 1 byte, sha256 %[2]s, content not shown: node_modules/a/logo.png
add link: node_modules/b
    to: ../b
delete: node_modules/old/
delete: node_modules/old/index.js
`, sumHex("\xfe"), sumHex("\xff"), p.controlDigest, next, zeros, gitIn(t, repo, "rev-parse", "main"))
	if page != want {
		t.Errorf("the page:\n%s\nwant:\n%s", page, want)
	}
	if p.highRisk != 9 || p.notShown != 2 || p.added != 13 || p.changed != 5 || p.deleted != 2 {
		t.Errorf("%d high-risk items, %d not shown, %d added, %d changed, %d deleted", p.highRisk, p.notShown, p.added, p.changed, p.deleted)
	}
	// the approval has the packages' paths last, so that the end of its 1 MiB takes theirs first
	if want := `add 5 entries, 1 control paths: .venv/
add node_modules/a/CLAUDE.md
git dir, 2 refs moved, 1 new object: vendor/x/y/z/.git/
add logo.png
change main.go
add 4 entries: .venv/lib/site-packages/
change a/node_modules/n/1.js
change a.b/node_modules/n/1.js
change node_modules/a
change node_modules/a/index.js
add node_modules/a/logo.png
add node_modules/b
delete 2 entries: node_modules/old/`; p.diff != want {
		t.Errorf("the approval's paths:\n%s\nwant:\n%s", p.diff, want)
	}
}

// linesOf is what the lines of a page count, but for those of its packages: 64 bytes each beside their own, and 192 more in the last
// part. A diff counts elsewhere (reviewText), and what a page says once counts nowhere.
func linesOf(page string) (n int) {
	part := ""
	for l := range strings.Lines(page) {
		switch {
		case strings.HasPrefix(l, "== "):
			part = l
		case strings.HasPrefix(part, "== dependency packages") || strings.HasPrefix(l, "    @@ ") || strings.HasPrefix(l, "    +") || strings.HasPrefix(l, "    -"):
		default:
			if n += len(l) + 64; strings.HasPrefix(part, "== files of dependency packages") && !strings.HasPrefix(l, "    ") {
				n += 192
			}
		}
	}
	return n
}

// #955: when the lines of a review run out, those of a package stand for its files, the largest package's first: their number, their
// bytes in S, and one SHA-256 of what each one's line would say. It is the same whenever that happens. All else is as it was, the
// other packages too. With no package left to give any up the review ends: the project's own lines are never cut.
func TestReviewPackageWithoutLines(t *testing.T) {
	base := treeOf(t, map[string]string{"node_modules/big/change.js": "one\n", "node_modules/big/gone.js": "bye\n", "node_modules/big/run.sh": "#!/bin/sh\n",
		"node_modules/big/node_modules/in/1.js": "in\n", "node_modules/small/same.js": "same\n"})
	snap := copied(t, base)
	for rel, content := range map[string]string{"main.go": "package main\n", "node_modules/big/change.js": "two\n", "node_modules/big/lib/new.js": "new\n", "node_modules/big/logo.png": "\xff",
		"node_modules/big/node_modules/in/1.js": "IN\n", "node_modules/small/1.js": "1\n"} {
		putIn(t, snap, rel, content)
	}
	must(t, os.Remove(snap+"/node_modules/big/gone.js"), os.Symlink("change.js", snap+"/node_modules/big/link"), os.Chmod(snap+"/node_modules/big/run.sh", 0o755))

	of := func(content string) string { return "sha256 " + sumHex(content) }
	big := sumHex(`"node_modules/big/change.js" change 4 bytes, ` + of("two\n") + `, was 4 bytes, ` + of("one\n") + `, content not shown: node_modules/big/change.js
"node_modules/big/gone.js" delete: node_modules/big/gone.js
"node_modules/big/lib" add directory, mode 0755: node_modules/big/lib/
"node_modules/big/lib/new.js" add mode 0644, 4 bytes, ` + of("new\n") + `, content not shown: node_modules/big/lib/new.js
"node_modules/big/link" add link: node_modules/big/link
    to: change.js
"node_modules/big/logo.png" add mode 0644, 1 byte, ` + of("\xff") + `, content not shown: node_modules/big/logo.png
"node_modules/big/run.sh" change mode 0755, was 0644, same bytes, 10 bytes, ` + of("#!/bin/sh\n") + `, content not shown: node_modules/big/run.sh
`)
	in := sumHex(`"node_modules/big/node_modules/in/1.js" change 3 bytes, ` + of("IN\n") + `, was 3 bytes, ` + of("in\n") + `, content not shown: node_modules/big/node_modules/in/1.js` + "\n")
	small := sumHex(`"node_modules/small/1.js" add mode 0644, 2 bytes, ` + of("1\n") + `, content not shown: node_modules/small/1.js` + "\n")
	const project = `no lockfile was read, so a planted file and an upgrade look the same here
== files ==
add mode 0644, 13 bytes: main.go
    @@ -0,0 +1,1 @@
    +package main
`
	const rest = `change: node_modules/big/node_modules/in/1.js
    @@ -1,1 +1,1 @@
    -in
    +IN
add mode 0644, 2 bytes: node_modules/small/1.js
    @@ -0,0 +1,1 @@
    +1
`
	const list, last = "== dependency packages: 3, all high-risk ==\nreport REPORT\n", "== files of dependency packages ==\n"
	const bigLine, inLine, smallLine = "3 added, 2 changed, 1 deleted%s: big, node_modules/big\n", "1 changed%s: in, node_modules/big/node_modules/in\n", "1 added%s: small, node_modules/small\n"
	noBig := list + fmt.Sprintf(bigLine, ", 6 files and 1 directory not shown, 19 bytes, sha256 "+big) + fmt.Sprintf(inLine, "") + fmt.Sprintf(smallLine, "") + project + last + rest
	none := list + fmt.Sprintf(bigLine, ", 6 files and 1 directory not shown, 19 bytes, sha256 "+big) + fmt.Sprintf(inLine, ", 1 file not shown, 3 bytes, sha256 "+in) +
		fmt.Sprintf(smallLine, ", 1 file not shown, 2 bytes, sha256 "+small) + project

	items := 3*1024 + 2*(len("big")+len("node_modules/big")+len("in")+len("node_modules/big/node_modules/in")+len("small")+len("node_modules/small"))
	review := func(lines int) (*reviewed, string, error) {
		l := reviewLimit(t)
		l.Lines = lines
		return reviewOf(t, l, base, snap)
	}
	p, all, err := review(wsfs.MaxLines)
	if err != nil || strings.Contains(all, " not shown, ") || !strings.Contains(all, fmt.Sprintf(bigLine, "")) || p.notShown != 1 {
		t.Fatalf("%v\n%s", err, all)
	}
	full := linesOf(all) + items
	atLeast := linesOf(none) + items
	for _, c := range []struct {
		name     string
		lines    int
		want     string
		notShown int64
	}{
		{"all lines fit", full, all, 1},
		{"a byte less", full - 1, noBig, 6},
		{"as many as the page then has", linesOf(noBig) + items, noBig, 6},
		{"no package has any", atLeast, none, 8},
	} {
		got, page, err := review(c.lines)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if page != c.want {
			t.Errorf("%s:\n%s\nwant:\n%s", c.name, page, c.want)
		}
		if got.notShown != c.notShown || got.highRisk != 3 || got.added != p.added || got.changed != p.changed || got.deleted != p.deleted || got.diff != p.diff || got.digest != p.digest {
			t.Errorf("%s: %d not shown, %+v\nwant all else as in %+v", c.name, got.notShown, got, p)
		}
	}
	var te *wsfs.TreeError
	if _, page, err := review(atLeast - 1); !errors.As(err, &te) || *te != (wsfs.TreeError{Root: snap, Path: "node_modules/big", Why: wsfs.TooLong}) {
		t.Errorf("a byte less than the project's lines and the packages' take: %v\n%s", err, page)
	}
}

// #955: a review with too many lines names what takes the most of them in S, for someone to delete: nothing that is gone already, be
// it files, git dirs or packages. Until it has seen something that is there it names the workspace.
func TestReviewTooLongNamesWhatIsThere(t *testing.T) {
	gone := map[string]string{"node_modules/a/x.js": "old\n", "old/a/.git/HEAD": "ref: refs/heads/main\n", "old/b/.git/HEAD": "ref: refs/heads/main\n"}
	for i := range 10 {
		gone[fmt.Sprintf("data/%d.txt", i)] = "old\n"
	}
	base, snap := treeOf(t, gone), treeOf(t, map[string]string{"note.txt": "new\n"})
	named := map[string]int{}
	for lines := 0; ; lines += 25 {
		l := reviewLimit(t)
		l.Lines = lines
		_, page, err := reviewOf(t, l, base, snap)
		if err == nil {
			break
		}
		var te *wsfs.TreeError
		if !errors.As(err, &te) || te.Root != snap || te.Path != "." && te.Path != "note.txt" || te.Why != wsfs.TooLong {
			t.Fatalf("%d bytes of lines: %v\n%s", lines, err, page)
		}
		named[te.Path]++
	}
	if named["note.txt"] < 1024/25 {
		t.Errorf("named %v times: too few for one that comes after the line of the package that is gone", named)
	}

	// a git dir that is there counts with its refs that moved, while the review lists them and after that
	refs := "# pack-refs with: peeled fully-peeled sorted \n"
	for i := range 100 {
		refs += fmt.Sprintf("%040x refs/heads/b%02d\n", i+1, i)
	}
	snap = treeOf(t, map[string]string{"app/.git/HEAD": "ref: refs/heads/main\n", "app/.git/packed-refs": refs, "app/logo.png": "\xff"})
	l := reviewLimit(t)
	if _, _, err := reviewOf(t, l, "", snap); err != nil {
		t.Fatal(err)
	}
	all := wsfs.MaxLines - l.Lines
	for _, lines := range []int{all / 2, all - 1} {
		l := reviewLimit(t)
		l.Lines = lines
		_, _, err := reviewOf(t, l, "", snap)
		var te *wsfs.TreeError
		if !errors.As(err, &te) || *te != (wsfs.TreeError{Root: snap, Path: "app/.git", Why: wsfs.TooLong}) {
			t.Errorf("%d of the %d bytes that a git dir with 100 new branches takes: %v", lines, all, err)
		}
	}
}

// #955: a package counts no less than its line and the two names in its item, also when the line has eight bytes for one of a name.
func TestReviewPackageCost(t *testing.T) {
	for _, name := range []string{"a", strings.Repeat("a", 255), strings.Repeat(" ", 255), strings.Repeat("\n", 255), strings.Repeat(strings.Repeat(" ", 255)+"/", 2) + "a"} {
		p, _ := depreport.Venvs{}.Package("vendor/"+name+"/x.go", false)
		g := &group{files: math.MaxInt64, dirs: math.MaxInt64, bytes: math.MaxInt64, unread: math.MaxInt64, sum: sha256.New()}
		i := p.Item(math.MaxInt64/3, math.MaxInt64/3, math.MaxInt64/3)
		if held := len(itemLine(i, g)) + len(i.Name) + len(i.Dir); countOf(i) < held {
			t.Errorf("%q counts %d bytes, and its line and its names have %d", name, countOf(i), held)
		}
	}
}

// #955: packages give up their lines until a sixteenth of all is free, and the text that showed below them makes room for that of the
// next ones. Once they have less than that to give, no file of theirs gets a line any more, also where one more would fit, and also in
// a package that an earlier part of the page has already: else a review that looks through all its paths for each of 60,000 small
// packages would never end. A directory still has its line: with no file in it, no package's line stands for it.
func TestReviewPackagesWithoutRoom(t *testing.T) {
	base := treeOf(t, map[string]string{"node_modules/a/same.js": "", "node_modules/b/same.js": "", "node_modules/y/same.js": "", "node_modules/z/same.js": ""})
	snap := copied(t, base)
	for i := range 300 {
		putIn(t, snap, "app/"+strings.Repeat("a", 200)+fmt.Sprint(i), "")
	}
	for i := range 12 {
		putIn(t, snap, fmt.Sprintf("node_modules/a/%02d.js", i), "1\n")
	}
	for _, f := range []string{"y/01.js", "z/01.js", "z/CLAUDE.md"} {
		putIn(t, snap, "node_modules/"+f, "1\n")
	}
	must(t, os.Mkdir(snap+"/node_modules/zz", 0o755))
	const text, dir = "    @@ -0,0 +1,1 @@\n    +1\n", "add directory, mode 0755: node_modules/zz/\n"
	file := len("add mode 0644, 2 bytes: node_modules/y/01.js\n") + 64 + 192
	y := 1024 + 2*(len("y")+len("node_modules/y"))
	zz := len(dir) + 64 + 192 // it makes no item
	for _, c := range []struct {
		name   string
		b      int // files
		listed string
	}{
		{"less than a sixteenth", 0, dir},
		{"a sixteenth, of two packages", 10, "add mode 0644, 2 bytes: node_modules/y/01.js\n" + text + "add mode 0644, 2 bytes: node_modules/z/01.js\n" + text + dir},
	} {
		for i := range c.b {
			putIn(t, snap, fmt.Sprintf("node_modules/b/%02d.js", i), "1\n")
		}
		l := reviewLimit(t)
		if _, _, err := reviewOf(t, l, base, snap); err != nil {
			t.Fatal(err)
		}
		l.Lines = wsfs.MaxLines - l.Lines - y - file - file - zz - 1 // a byte less than all takes that comes before y
		if free, a := (12+c.b)*file, 12*file; free < y+file+file+zz+1 || a > l.Lines/16 || (free > l.Lines/16) != (c.b > 0) {
			t.Fatalf("%s: the lines of a and b count %d, what comes after them %d, and all %d", c.name, free, y+file+file+zz, l.Lines)
		}
		lower(t, &reviewText, (1+12+c.b+1)*len(text)) // that of the control path, of a, of b and of y, whose text comes before its line
		p, page, err := reviewOf(t, l, base, snap)
		folded := 2 // y and z too
		if c.b > 0 {
			folded = 0
		}
		if err != nil || !strings.HasSuffix(page, "== files of dependency packages ==\n"+c.listed) || strings.Count(page, " not shown, ") != 1+min(1, c.b)+folded || p.notShown != int64(12+c.b+folded) {
			t.Errorf("%s: %v, %d not shown, items %+v\n%s", c.name, err, p.notShown, p.deps.High, page[max(0, strings.Index(page, "== files of")):])
		}
	}
}

// #955: the packages get what the project leaves of a review's text and content, and in each the longest files go first. A package's
// file that doesn't show has its size and its SHA-256 and counts as not shown, but it is no high-risk item of its own.
func TestReviewPackagesGetTheRest(t *testing.T) {
	const add, change = "    @@ -0,0 +1,1 @@\n    +", "    @@ -1,1 +1,1 @@\n    -one\n    +"
	long, short := strings.Repeat("l", 100)+"\n", strings.Repeat("s", 50)+"\n"
	base, snap := treeOf(t, map[string]string{"zz.txt": "one\n"}), treeOf(t, map[string]string{"node_modules/a/0.bin": strings.Repeat("x", 300), "node_modules/a/1.js": short,
		"node_modules/a/empty.js": "", "vendor/x/y/z/z.go": long, "vendor/x/y/z/zz.bin": strings.Repeat("y", 300), "zz.txt": strings.Repeat("z", 200) + "\n"})
	lower(t, &reviewFile, 250)
	texts, content := len(change)+201+2*len(add)+101+51, 4+201+51+101+300+300
	bin, unread := "add mode 0644, 300 bytes, sha256 "+sumHex(strings.Repeat("x", 300))+", content not shown: node_modules/a/0.bin\n", "add mode 0644, 300 bytes, content not shown: node_modules/a/0.bin\n"
	last, lastUnread := "add mode 0644, 300 bytes, sha256 "+sumHex(strings.Repeat("y", 300))+", content not shown: vendor/x/y/z/zz.bin\n", "add mode 0644, 300 bytes, content not shown: vendor/x/y/z/zz.bin\n"
	z := "add mode 0644, 101 bytes, sha256 " + sumHex(long) + ", content not shown: vendor/x/y/z/z.go\n"
	js := "add mode 0644, 51 bytes, sha256 " + sumHex(short) + ", content not shown: node_modules/a/1.js\n"
	for _, c := range []struct {
		name          string
		text, content int
		hidden        []string
	}{
		{"all fits", texts, content, []string{bin, last}},
		{"a byte of text less", texts - 1, content, []string{bin, z, last}},
		{"text for the project alone", len(change) + 201, content, []string{bin, js, z, last}},
		{"a byte of content less", texts, content - 1, []string{bin, lastUnread}},
		{"content for a large one, but not beside the small ones", texts, content - 301, []string{unread, lastUnread}},
		{"content for the small ones alone", texts, content - 600, []string{unread, lastUnread}},
		{"content for the first of them", texts, 4 + 201 + 51, []string{unread, "add mode 0644, 101 bytes, content not shown: vendor/x/y/z/z.go\n", lastUnread}},
	} {
		lower(t, &reviewText, c.text)
		lower(t, &reviewContent, int64(c.content))
		p, page, err := reviewOf(t, reviewLimit(t), base, snap)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var got []string
		for l := range strings.Lines(page) {
			if strings.Contains(l, notShown) {
				got = append(got, l)
			}
		}
		if !slices.Equal(got, c.hidden) || p.notShown != int64(len(got)) || p.highRisk != 2 || !strings.Contains(page, "\nchange: zz.txt\n"+change+strings.Repeat("z", 200)+"\n") {
			t.Errorf("%s: %+v\n%s\nwant these not shown:\n%s", c.name, p, page, strings.Join(c.hidden, ""))
		}
	}
	// the project's own files come first in this too: here nothing is left for a package
	putIn(t, snap, "zz.bin", strings.Repeat("x", 400))
	lower(t, &reviewContent, 4+201+400)
	l := reviewLimit(t)
	want := "add mode 0644, 400 bytes, sha256 " + sumHex(strings.Repeat("x", 400)) + ": zz.bin\n"
	p, page, err := reviewOf(t, l, base, snap)
	if err != nil || strings.Join(p.hidden, "") != want || p.notShown != 5 || p.highRisk != 3 || strings.Count(page, ", content not shown: ") != 5 {
		t.Fatalf("a large file of the project's: %v, not shown %q, want %q\n%s", err, p.hidden, want, page)
	}
	// and the line of a package says how many of its files the sum has nothing of
	own := "== files of dependency packages ==\n" // what the two packages can give
	for line := range strings.Lines(page) {
		if strings.Contains(line, ": node_modules/a/") || strings.Contains(line, ": vendor/x/y/z/") {
			own += line
		}
	}
	less := reviewLimit(t)
	less.Lines -= l.Lines + linesOf(own)
	a := sumHex(`"node_modules/a" add directory, mode 0755: node_modules/a/
"node_modules/a/0.bin" add mode 0644, 300 bytes, content not shown: node_modules/a/0.bin
"node_modules/a/1.js" add mode 0644, 51 bytes, content not shown: node_modules/a/1.js
"node_modules/a/empty.js" add mode 0644, 0 bytes, sha256 ` + sumHex("") + `, content not shown: node_modules/a/empty.js
`)
	z = sumHex(`"vendor/x/y/z" add directory, mode 0755: vendor/x/y/z/
"vendor/x/y/z/z.go" add mode 0644, 101 bytes, content not shown: vendor/x/y/z/z.go
"vendor/x/y/z/zz.bin" add mode 0644, 300 bytes, content not shown: vendor/x/y/z/zz.bin
`)
	want = "\n3 added, 3 files and 1 directory not shown, 351 bytes, 2 files not read, sha256 " + a + ": a, node_modules/a\n2 added, 2 files and 1 directory not shown, 401 bytes, 2 files not read, sha256 " + z + ": x/y/z, vendor/x/y/z\n"
	if p, page, err := reviewOf(t, less, base, snap); err != nil || !strings.Contains(page, want) || p.notShown != 6 || p.highRisk != 3 {
		t.Errorf("no lines and no content: %v, %+v\n%s\nwant\n%s", err, p, page, want)
	}
}

// #955: once a package has given up its lines, and its text with them, the longest text that is left is still the first to go.
func TestReviewLongestTextGoesFirst(t *testing.T) {
	base := treeOf(t, map[string]string{"node_modules/a/same.js": "", "node_modules/b/same.js": "", "node_modules/c/same.js": ""})
	snap := copied(t, base)
	for rel, n := range map[string]int{"a/0.js": 100, "b/1.js": 1, "b/2.js": 50, "c/1.js": 40, "c/2.js": 40, "c/3.js": 40} {
		putIn(t, snap, "node_modules/"+rel, strings.Repeat("x", n)+"\n")
	}
	must(t, os.Symlink(strings.Repeat("x", 1000), snap+"/node_modules/a/link")) // so the lines of a are enough for the rest
	l := reviewLimit(t)
	if _, _, err := reviewOf(t, l, base, snap); err != nil {
		t.Fatal(err)
	}
	l.Lines = wsfs.MaxLines - l.Lines - 2*(len("add mode 0644, 41 bytes: node_modules/c/2.js\n")+64+192) - 1 // they run out at c/1.js
	lower(t, &reviewText, 5*len("    @@ -0,0 +1,1 @@\n    +\n")+1+50+3*40-1)                                 // at c/3.js, for b and c alone
	_, page, err := reviewOf(t, l, base, snap)
	if err != nil || strings.Count(page, ", content not shown: ") != 1 || !strings.Contains(page, ", content not shown: node_modules/b/2.js\n") || !strings.Contains(page, "\n2 added, 2 files not shown, ") {
		t.Errorf("%v\n%s", err, page)
	}
}

// #955: a hole takes no room on the disk, so a task can make files whose sizes add up to more than an int64 holds. Two sides of one
// are too large to read, and the bytes of a package are then the most that fits.
func TestReviewHolesAddUp(t *testing.T) {
	const hole = int64(1) << 62
	r := &reading{l: reviewLimit(t), packages: packages{groups: map[string]*group{}, tight: true}}
	unread := iotest.ErrReader(errors.New("it was read"))
	if got, err := r.compare("a", &blob{hole, unread}, &blob{hole, unread}, aDiff); err != nil || !got.hidden || got.Size != [2]int64{hole, hole} || r.content != 0 {
		t.Errorf("two sides of 4 EiB: %+v, %v, and %d bytes counted as read", got, err, r.content)
	}
	p, _ := depreport.Venvs{}.Package("node_modules/a/0", false)
	g := r.group(p)
	g.fold = true
	for i, want := range []string{
		"1 added, 1 file not shown, 4611686018427387904 bytes, 1 file not read",
		"2 added, 2 files not shown, 9223372036854775807 bytes, 2 files not read",
		"3 added, 3 files not shown, 9223372036854775807 bytes, 3 files not read",
	} {
		r.tally(&pathChange{file: &sides{Size: [2]int64{-1, hole}}, inGroup: inGroup{of: g}})
		want += ", sha256 " + sumHex("") + ": a, node_modules/a\n"
		if got := itemLine(p.Item(int64(i+1), 0, 0), g); got != want {
			t.Errorf("%d files of 4 EiB: %q\nwant %q", i+1, got, want)
		}
	}
}

// #955: whatever the limits are, a page leaves nothing of a package out in silence: each file and directory has a line, or the line of
// its package counts it. The items stay the same, and what is left of the lines is what the page doesn't take. A review ends for its
// number of lines only if the project's own, the packages and the directories of a tree with no changed file take more than there are.
func TestReviewLeavesNothingOut(t *testing.T) {
	rnd := rand.New(rand.NewPCG(955, 2))
	seen := map[string]int{}
	for range 80 {
		roots := []string{"node_modules/a/", "node_modules/b/", "node_modules/@s/c/", "web/node_modules/a/", "vendor/x/y/z/", "env/lib/site-packages/p/", "env/share/", "src/"}
		var trees [2]string
		for i := range trees {
			files := map[string]string{"env/pyvenv.cfg": ""}
			for _, root := range roots {
				for range rnd.IntN(6) {
					name := []string{"", "sub/", "sub/deep/"}[rnd.IntN(3)] + []string{"1", "2", "3", "4", "CLAUDE.md"}[rnd.IntN(5)]
					files[root+name] = strings.Repeat("x", rnd.IntN(40)) + "\n"
				}
			}
			trees[i] = treeOf(t, files)
			for _, root := range append(roots, "web/node_modules/c/", "web/node_modules/d/", "web/node_modules/e/") { // three have nothing but directories
				if rnd.IntN(3) == 0 {
					must(t, os.MkdirAll(filepath.Join(trees[i], root, "empty"), 0o755))
				}
			}
		}
		for i := range 60 { // long lines of the project's: so a sixteenth of all is more than a package takes, as in a real review
			must(t, os.Symlink(strings.Repeat("l", 900), filepath.Join(trees[1], fmt.Sprintf("env/%02d", i))))
		}
		for range 4 {
			lower(t, &reviewText, rnd.IntN(2000))
			lower(t, &reviewContent, rnd.Int64N(3000))
			lower(t, &reviewFile, 10+rnd.Int64N(40))
			l := reviewLimit(t)
			all, whole, err := reviewOf(t, l, trees[0], trees[1])
			if err != nil {
				t.Fatal(err)
			}
			used := wsfs.MaxLines - l.Lines
			if took := taken(all); took != used {
				t.Fatalf("the page takes %d of the lines, and the review counted %d\n%.3000s", took, used, whole)
			}
			least := used // without the lines of each package that has a file there
			for _, c := range all.inPackages {
				if c.of.files > 0 {
					least -= c.cost()
				}
			}
			l = reviewLimit(t)
			lines := least - 300 + rnd.IntN(300+[]int{used, least + 300}[rnd.IntN(2)]-least+1)
			l.Lines = lines
			got, page, err := reviewOf(t, l, trees[0], trees[1])
			if te := new(wsfs.TreeError); errors.As(err, &te) {
				if seen["refused"]++; te.Why != wsfs.TooLong || lines >= least {
					t.Fatalf("%v with %d lines, and %d are enough", err, lines, least)
				}
				continue
			}
			if lines < least {
				t.Fatalf("%d lines were enough, and the page needs %d\n%.3000s", lines, least, page)
			}
			if err != nil || !reflect.DeepEqual(got.deps, all.deps) || got.digest != all.digest || got.diff != all.diff || got.added != all.added || got.changed != all.changed || got.deleted != all.deleted {
				t.Fatalf("with %d of %d lines: %v\n%.3000s\nwant\n%.3000s", lines, used, err, page, whole)
			}
			if took := taken(got); took != lines-l.Lines {
				t.Fatalf("with %d lines the page takes %d, and the review counted %d\n%.3000s", lines, took, lines-l.Lines, page)
			}
			want, have := entriesOf(all), entriesOf(got)
			if !maps.Equal(want, have) {
				t.Fatalf("with %d of %d lines the packages have these entries: %v\nwant %v\n%.3000s", lines, used, have, want, page)
			}
			unseen, own := int64(0), int64(0)
			for _, cs := range [][]*pathChange{got.control, got.files, got.logs} {
				for _, c := range cs {
					if c.hidden {
						own++
					}
				}
			}
			for _, c := range got.inPackages {
				if c.hidden {
					unseen++
				}
			}
			listed := map[string]bool{} // the packages with a line for a directory or a file
			for _, c := range got.inPackages {
				listed[shownPath(c.of.Dir)] = true
			}
			for i, item := range got.deps.High {
				files, _ := notShownOf(got.packages[i])
				unseen += files
				switch {
				case files == 0:
					seen["a line for each file"]++
				case listed[item.Dir]:
					t.Fatalf("%s has its line, and lines for some of what is in it\n%.3000s", item.Dir, page)
				default:
					seen["a line for the whole package"]++
				}
			}
			if got.notShown != own+unseen || got.highRisk != own+int64(len(got.deps.High)) {
				t.Fatalf("%d not shown, of which %d are the project's, and %d high-risk items\n%.3000s", own+unseen, own, len(got.deps.High), page)
			}
		}
	}
	for _, kind := range []string{"refused", "a line for each file", "a line for the whole package"} {
		if seen[kind] < 20 {
			t.Errorf("%q came up %d times", kind, seen[kind])
		}
	}
	t.Logf("%v", seen)
}

// taken is what the lines of p count.
func taken(p *reviewed) int {
	n := takenBy(p.deps, p.routine)
	for _, cs := range [][]*pathChange{p.control, p.files, p.logs, p.inPackages} {
		for _, c := range cs {
			n += c.cost()
		}
	}
	hidden, _ := hiddenLines(slices.Values(slices.Concat(p.control, p.files, p.logs))) // what they have of a package counts with its file
	for _, line := range slices.Concat(hidden, p.git) {
		n += cost(line)
	}
	return n
}

// takenBy is what the items of a report and the lines of its routine entries count.
func takenBy(r *depreport.Report, routine []string) (n int) {
	for _, i := range r.High {
		n += 1024 + 2*(len(i.Name)+len(i.Dir)+len(i.From)+len(i.Version))
	}
	for i, line := range routine {
		if n += cost(line); i < len(r.Routine.Direct) { // which is on the page twice
			n += cost(line)
		}
	}
	return n
}

// notShownOf is how many files and directories the line of a package stands for.
func notShownOf(line string) (files, dirs int64) {
	for _, word := range strings.Split(line, ", ") {
		if rest, is := strings.CutSuffix(word, " not shown"); is {
			var of string
			if n, _ := fmt.Sscanf(rest, "%d %s and %d", &files, &of, &dirs); n == 0 {
				panic(line)
			}
		}
	}
	return files, dirs
}

// entriesOf is how many files and directories of each item p tells of, by a line of their own or by the item's. What is in none is at -1.
func entriesOf(p *reviewed) map[int][2]int64 {
	in := map[int][2]int64{}
	add := func(item int, files, dirs int64) {
		if n := in[item]; files+dirs > 0 {
			in[item] = [2]int64{n[0] + files, n[1] + dirs}
		}
	}
	for _, c := range p.inPackages {
		if c.dir {
			add(c.of.item, 0, 1)
		} else {
			add(c.of.item, 1, 0)
		}
	}
	for i, line := range p.packages {
		files, dirs := notShownOf(line)
		add(i, files, dirs)
	}
	files, dirs := notShownOf(p.others)
	add(-1, files, dirs)
	return in
}

// #955: one pyvenv.cfg makes a venv of the whole project, which a task can plant. Its files count in the venv's item then, and
// each still shows as the project's own does: one whose content doesn't show is an item of its own, and none loses its line.
func TestReviewPlantedVenv(t *testing.T) {
	files := map[string]string{"logo.png": "\xff", "src/app.py": "import os\n", "lib/site-packages/p/logo.png": "\xfe"}
	snap := treeOf(t, files)
	putIn(t, snap, "pyvenv.cfg", "")
	l := reviewLimit(t)
	p, page, err := reviewOf(t, l, "", snap)
	if err != nil {
		t.Fatal(err)
	}
	start := "== content not shown: 1 high-risk item ==\nadd mode 0644, 1 byte, sha256 " + sumHex("\xff") + ": logo.png\n== changed control paths: 1 ==\nadd mode 0644, 0 bytes: pyvenv.cfg\ndigest: " + p.controlDigest +
		"\n== dependency packages: 2, all high-risk ==\nreport REPORT\n3 added: ., .\n1 added: p, lib/site-packages/p\nno lockfile"
	if !strings.HasPrefix(page, start) || !strings.Contains(page, "\nadd mode 0644, 10 bytes: src/app.py\n    @@ -0,0 +1,1 @@\n    +import os\n== files of dependency packages ==\nadd directory, mode 0755: lib/site-packages/\n") ||
		p.highRisk != 3 || p.notShown != 2 {
		t.Errorf("%+v\n%s\nwant it to start\n%s", p, page, start)
	}
	used := wsfs.MaxLines - l.Lines
	_, last, _ := strings.Cut(page, "lib/site-packages/\n") // the lines of the one package with a file: only they can go
	own := linesOf("== files of dependency packages ==\n" + last)
	for lines, fits := range map[int]bool{used - own: true, used - own - 1: false} {
		l := reviewLimit(t)
		l.Lines = lines
		p, page, err := reviewOf(t, l, "", snap)
		if (err == nil) != fits || fits && (!strings.HasPrefix(page, strings.Split(start, "\n1 added: p")[0]) || p.highRisk != 3) {
			t.Errorf("%d of %d lines: %v\n%s", lines, used, err, page)
		}
	}
}

// #955: the approval lists the project's own paths before those of the packages, so what its 1 MiB cuts are the packages'. A new
// directory of the project's is one line, which waits for all that is in it: it comes before them too.
func TestReviewApprovalCutsPackages(t *testing.T) {
	deep := "node_modules/a/" + strings.Repeat(strings.Repeat("d", 200)+"/", 4) // a path of 800 bytes, so 1,400 of them are enough
	base := treeOf(t, map[string]string{deep + "same": ""})
	snap := copied(t, base)
	const many = 1400
	for i := range many {
		must(t, os.Symlink("x", filepath.Join(snap, deep, fmt.Sprintf("%05d", i))))
	}
	putIn(t, snap, "zz/new.txt", "new\n")
	p, _, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(p.diff, "\n")
	n := len(lines) - 1
	if lines[0] != "add 2 entries: zz/" || lines[1] != "add "+deep+"00000" || lines[n] != fmt.Sprintf("and %d more lines, not shown: the diff stops at 1 MiB", many+1-n) || len(p.diff) > maxDiff || n < 1200 {
		t.Errorf("%d bytes, %d lines: %.40q, %.40q ... %q", len(p.diff), n, lines[0], lines[1], lines[n])
	}
}

// asks is what the approval of pending row id asks for: a yes, or the number of high-risk items and then that of those that don't match.
func (r *reviewRig) asks(t *testing.T, id string) string {
	t.Helper()
	var all []string
	for _, p := range r.shownFor(t, id).Prompts {
		all = append(all, p.Label+": "+p.Want)
	}
	return strings.Join(all, "; ")
}

// numbers is what an approval asks for if the review has high high-risk items, and mismatch of them don't match.
func numbers(high, mismatch int) string {
	s := fmt.Sprint("Type the number of high-risk items to sign: ", high)
	if mismatch > 0 {
		s += fmt.Sprint("; Type the number of items that don't match what they should be: ", mismatch)
	}
	return s
}

// #955: an install that writes the same bytes again adds no item, and the approval asks for yes. With one byte more it is one item.
// This compares as a box does, by inode and ctime (treediff.Stamp), and no file of the two snapshots shares either.
func TestReviewSamePackages(t *testing.T) {
	was := treediff.Stamp
	r := newReviewRig(t)
	files := map[string]string{"node_modules/a/index.js": "a\n", "node_modules/a/lib/b.js": "b\n", "node_modules/@s/c/index.js": "c\n", "main.js": "main\n"}
	install := func() {
		must(t, os.RemoveAll(filepath.Join(r.ws, "node_modules")))
		for rel, content := range files {
			r.put(t, rel, content)
		}
	}
	install()
	base := r.baseline(t)
	treediff.Stamp = was // the rig's compares the content, as the clear of a copied tree needs it, and would hide all of what follows
	for _, c := range []struct{ content, list, asks string }{
		{"a\n", "", "Type yes to approve: yes"},
		{"a\n\n", "drift, 1 changed (files changed, in no lockfile): a, node_modules/a\n", numbers(1, 1)},
	} {
		files["node_modules/a/index.js"] = c.content
		install()
		r.forget(t)
		v := r.review(t)
		id := pendingID(t, v.pend(""))
		for rel := range files {
			was, err := os.Stat(filepath.Join(r.snaps, base, rel))
			must(t, err)
			is, err := os.Stat(filepath.Join(r.snaps, v.head.Snapshot, rel))
			if must(t, err); os.SameFile(was, is) {
				t.Errorf("%s is one file in both snapshots", rel)
			}
		}
		n := min(1, len(c.list))
		heading := []string{"== dependency packages: 0 ==\n", "== dependency packages: 1 high-risk, 1 of them doesn't match its lockfile; 0 routine ==\n"}[n]
		if v.head.Base != base || v.head.HighRisk != int64(n) || v.head.Changed != int64(n) || v.head.Added+v.head.Deleted != 0 || !strings.HasPrefix(v.page, heading+"report ") ||
			!strings.Contains(v.page, "\n"+c.list) || r.asks(t, id) != c.asks {
			t.Errorf("with %q: %+v, the approval asks %q, want %q\n%s", c.content, v.head, r.asks(t, id), c.asks, v.page)
		}
	}
}

// #955, #35: a clear binds the SHA-256 of the report, which the review prints, how many of its items don't match their lockfile, and as
// the high-risk items those of the report and the project's file that doesn't show. The two reports are written by hand here. One more
// file of a package makes the second.
func TestReviewBindsPackages(t *testing.T) {
	r := newReviewRig(t)
	r.put(t, "node_modules/old/index.js", "old\n")
	r.put(t, "vendor/github.com/x/y/y.go", "package y\n")
	base := r.baseline(t)
	must(t, os.RemoveAll(filepath.Join(r.ws, "node_modules/old")))
	r.put(t, "vendor/github.com/x/y/y.go", "package y // and more\n")
	r.put(t, "web/node_modules/@scope/tool/a b.js", "1\n")
	r.put(t, "node_modules/logo/logo.png", "\xff") // no item of its own: its package is one
	r.put(t, "logo.png", "\xff")
	item := func(class, why, eco, name, dir string, added, changed int, files ...string) string {
		return fmt.Sprintf(`{"added":%d,"changed":%d,"class":"%s","deleted":0,"dir":"%s","eco":"%s","files":%d,"name":"%s","paths":["%s/%s"],"why":"%s"}`,
			added, changed, class, dir, eco, added+changed, name, dir, strings.Join(files, `","`+dir+"/"), why)
	}
	const drift, isNew = "files changed, in no lockfile", "new code"
	logo := []string{"logo.png"}
	for more := range 2 {
		if more == 1 { // one more file, and the report written by hand has another number
			r.put(t, "node_modules/logo/more.js", "1\n")
			logo = append(logo, "more.js")
		}
		v := r.review(t)
		report := sumHex(`{"base":"` + base + `","by":"depcheck","high":[` + item("drift", drift, "go", "github.com/x/y", "vendor/github.com/x/y", 0, 1, "y.go") + "," +
			item("new", isNew, "npm", "logo", "node_modules/logo", 1+more, 0, logo...) + "," + item("new", isNew, "npm", "@scope/tool", "web/node_modules/@scope/tool", 1, 0, "a b.js") +
			`],"routine":{"count":1,"direct":[],"rest":[{"added":0,"changed":0,"deleted":1,"dir":"node_modules/old","eco":"npm","files":1,"name":"old","why":"removed"}]},"snapshot":"` +
			v.head.Snapshot + `","v":"agentbox-depreport/v1"}`)
		list := fmt.Sprintf("== dependency packages: 3 high-risk, 1 of them doesn't match its lockfile; 1 routine ==\nreport %s\ndrift, 1 changed (%s): github.com/x/y, vendor/github.com/x/y\nnew, %d added (%s): logo, node_modules/logo\nnew, 1 added (%[4]s): @scope/tool, web/node_modules/@scope/tool\n",
			report, drift, 1+more, isNew)
		id := pendingID(t, v.pend(""))
		p := r.loaded(t, id)
		bound := func(k string) string { return fmt.Sprint(p.P.Bound[k]) }
		if v.head.Base != base || !strings.Contains(v.page, list) || bound("report") != report || v.head.HighRisk != 4 || bound("highRisk") != "4" || v.head.NotShown != 2 || bound("notShown") != "2" ||
			v.head.Mismatch != 1 || bound("mismatch") != "1" || r.asks(t, id) != numbers(4, 1) {
			t.Errorf("%+v\nbound %v\n%s\nwant\n%s", v.head, p.P.Bound, v.page, list)
		}
	}
}

// #955: changed packages refuse no clear: each kind of tree ends in one that waits, whose number is more than 0.
func TestReviewChangedPackagesPend(t *testing.T) {
	r := newReviewRig(t)
	const venv = ".venv/lib/python3/site-packages/p/x.py"
	files := []string{"node_modules/a/index.js", "vendor/x/y/z/z.go", venv}
	r.put(t, ".venv/pyvenv.cfg", "home = /usr/bin\n")
	for _, f := range files {
		r.put(t, f, "one\n")
	}
	r.baseline(t)
	for _, f := range files {
		r.put(t, f, "two\n")
		v := r.review(t)
		id := pendingID(t, v.pend(""))
		if want := []string{id + " pending"}; v.head.HighRisk != 1 || !slices.Equal(r.clears(t)[len(r.clears(t))-1:], want) || r.asks(t, id) != numbers(1, 1) {
			t.Errorf("%s: %+v, clears %q\n%s", f, v.head, r.clears(t), v.page)
		}
		r.put(t, f, "one\n")
	}
}
