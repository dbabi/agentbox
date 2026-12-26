package rootd

import (
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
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
	for i, it := range p.items {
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
			[]string{"python 1 added: env, env", "python 1 added: p, env/lib/python3/site-packages/p", "python 1 added: q, env/lib/python3/site-packages/q",
				"npm 2 added: node_modules, node_modules", "npm 1 added: @s/c, node_modules/@s/c", "npm 1 added: @s/d, node_modules/@s/d", "npm 1 added: a, node_modules/a", "npm 1 added: b, node_modules/b",
				"go 1 added: github.com, vendor/github.com", "go 1 added: github.com/x/a, vendor/github.com/x/a", "go 1 added: github.com/x/b, vendor/github.com/x/b"}},
		{"a branch of that name", files{".git/HEAD": "ref: refs/heads/main\n", "bare/HEAD": "ref: refs/heads/main\n", "bare/objects/x": "1"}, nil,
			files{".git/refs/heads/vendor/x": strings.Repeat("a", 40) + "\n", "bare/refs/heads/node_modules/x": strings.Repeat("a", 40) + "\n"}, nil},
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
// tree holds is told here by a rule of its own, and the test counts how often each kind came up.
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
		venv := map[string]bool{} // each directory with a pyvenv.cfg in one of the two
		for _, tree := range trees {
			for p := range tree {
				if dir, is := strings.CutSuffix("/"+p, "/pyvenv.cfg"); is {
					venv[strings.TrimPrefix(dir, "/")] = true
				}
			}
		}
		holds := func(p, content string) (kind string) {
			if venv[""] {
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
				if kind == "" && venv[strings.Join(names[:i+1], "/")] {
					kind = "a venv"
				}
			}
			return kind
		}
		var want [3]int64 // added, changed and deleted, in trees
		for _, p := range slices.Compact(slices.Sorted(slices.Values(paths))) {
			was, a := trees[0][p]
			is, b := trees[1][p]
			if was == is && a == b {
				if a {
					seen["the same"]++
				}
				continue
			}
			i := 1
			if !a {
				i = 0
			} else if !b {
				i, is = 2, was
			}
			kind := holds(p, is)
			if seen[kind]++; kind != "" {
				want[i]++
				seen[[]string{"added", "changed", "deleted"}[i]]++
			}
		}
		p, page, err := reviewOf(t, reviewLimit(t), treeOf(t, trees[0]), treeOf(t, trees[1]))
		if err != nil {
			t.Fatal(err)
		}
		var got [3]int64
		dirs := map[string]bool{}
		for _, i := range p.items {
			got[0], got[1], got[2] = got[0]+i.Added, got[1]+i.Changed, got[2]+i.Deleted
			if i.Files != i.Added+i.Changed+i.Deleted || i.Files == 0 || dirs[i.Dir] {
				t.Errorf("the item %+v", i)
			}
			dirs[i.Dir] = true
		}
		if got != want {
			t.Fatalf("%d added, changed and deleted in items, want %d\nbase %q\nS    %q\n%s", got, want, trees[0], trees[1], page)
		}
	}
	for _, kind := range []string{"node_modules", "vendor", "a venv", "a venv at the root", "", "added", "changed", "deleted", "the same"} {
		if seen[kind] < 50 {
			t.Errorf("%q came up %d times", kind, seen[kind])
		}
	}
	t.Logf("%v", seen)
}

// #955: the packages of a review, byte for byte. Their list comes after git's part. A file that an earlier part has counts there and
// isn't on the page again: a control path, git's own files, and what a venv has outside its site-packages/. The files of the
// packages come last, in the order of the list, and one whose content doesn't show is no item of its own.
func TestReviewPackagesPage(t *testing.T) {
	base := treeOf(t, map[string]string{"main.go": "one\n", "node_modules/a/index.js": "one\n", "node_modules/a/same.js": "same\n", "node_modules/old/index.js": "bye\n",
		"vendor/x/y/z/z.go": "package z\n", "a.b/node_modules/n/1.js": "one\n", "a/node_modules/n/1.js": "one\n"})
	gitIn(t, base, "init", "-q", "-b", "main", "vendor/x/y/z")
	gitIn(t, base+"/vendor/x/y/z", "commit", "-q", "--allow-empty", "-m", "first")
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
== git: 1 ref moved, 1 new object; their content is not shown here ==
git dir, 1 new object, also changed logs: vendor/x/y/z/.git/
    new at %[4]s: refs/heads/next
== dependency packages: 8, all high-risk ==
report REPORT
3 added: .venv, .venv
1 added: p, .venv/lib/site-packages/p
1 changed: n, a.b/node_modules/n
1 changed: n, a/node_modules/n
2 added, 1 changed: a, node_modules/a
1 added: b, node_modules/b
1 deleted: old, node_modules/old
3 added: x/y/z, vendor/x/y/z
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
`, sumHex("\xfe"), sumHex("\xff"), p.controlDigest, next, zeros)
	if page != want {
		t.Errorf("the page:\n%s\nwant:\n%s", page, want)
	}
	if p.highRisk != 9 || p.notShown != 2 || p.added != 13 || p.changed != 5 || p.deleted != 2 {
		t.Errorf("%d high-risk items, %d not shown, %d added, %d changed, %d deleted", p.highRisk, p.notShown, p.added, p.changed, p.deleted)
	}
	// the approval has the packages' paths last, so that the end of its 1 MiB takes theirs first
	if want := `add 5 entries, 1 control paths: .venv/
add node_modules/a/CLAUDE.md
git dir, 1 ref moved, 1 new object: vendor/x/y/z/.git/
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
