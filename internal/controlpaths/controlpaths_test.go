package controlpaths

import (
	"errors"
	"fmt"
	"iter"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"agentbox/internal/wsfs"
)

// free is a Spend with no end.
func free(string, int) error { return nil }

// A-G2: lockfile-only changes need no --ack-control-changes; a planted .mcp.json still does.
func TestChanged(t *testing.T) {
	if c := Changed([]string{"go.mod", "go.sum", "web/package-lock.json", "proj/go.sum", "src/agents.md.go", "env/bin/python"}); len(c) != 0 {
		t.Fatalf("lockfiles are control paths: %q", c)
	}
	got := Changed([]string{"go.sum", "proj/.mcp.json", ".claude/skills/x/SKILL.md", "p/.git/hooks/pre-commit", "CLAUDE.md", "a/AGENTS.md", ".envrc", "x/.devcontainer/devcontainer.json",
		"a/.agents/skills/s/SKILL.md", "sub/opencode.json", "opencode.jsonc", ".vscode/tasks.json", "p/.idea/workspace.xml", ".zed/settings.json", "sub/.git", "sub/.git/config",
		"AGENTS.override.md", "p/AGENTS.override.md", "CLAUDE.local.md", "AGENTS.override.md.bak", ".devcontainer.json", "p/.devcontainer.json", "devcontainer.json", ".devcontainer.json/x"})
	want := []string{"proj/.mcp.json", ".claude/skills/x/SKILL.md", "p/.git/hooks/pre-commit", "CLAUDE.md", "a/AGENTS.md", ".envrc", "x/.devcontainer/devcontainer.json",
		"a/.agents/skills/s/SKILL.md", "sub/opencode.json", "opencode.jsonc", ".vscode/tasks.json", "p/.idea/workspace.xml", ".zed/settings.json", "sub/.git", "sub/.git/config",
		"AGENTS.override.md", "p/AGENTS.override.md", "CLAUDE.local.md", ".devcontainer.json", "p/.devcontainer.json"}
	if !slices.Equal(got, want) {
		t.Fatalf("%q", got)
	}
}

// #123: a venv is found by its pyvenv.cfg whatever its name, and a gitdir: line names a git dir in the workspace.
func TestRoots(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{"env/pyvenv.cfg": "home = /usr/bin\n", "env/bin/activate": "", "env/lib/python3/site-packages/x.pth": "import os\n",
		"env/lib/python3/site-packages/m.py": "", "notvenv/bin/x": "", "wt/.git": "gitdir: ../meta\n", "meta/config": "", "meta/objects/ab": "",
		"abs/.git": "gitdir: /workspace/m2\n", "m2/hooks/post-checkout": "", "out/.git": "gitdir: ../../elsewhere\n", "big/.git": "gitdir: x\n",
		"env/bin/tool/pyvenv.cfg": "", "env/bin/tool/y.txt": "", "env/lib/tool/pyvenv.cfg": "", "env/lib/tool/y.txt": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	r, err := FindRoots(ws, free)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(r.GitDirs)
	slices.Sort(r.Venvs)
	if !slices.Equal(r.Venvs, []string{"env", "env/bin/tool", "env/lib/tool"}) || !slices.Equal(r.GitDirs, []string{"big/x", "m2", "meta"}) {
		t.Fatalf("roots %+v", r)
	}
	for p, want := range map[string]bool{"env/pyvenv.cfg": true, "env/bin": true, "env/bin/activate": true, "env/lib/python3/site-packages/x.pth": true,
		"env/lib/python3/site-packages/m.py": false, "notvenv/bin/x": false, "meta/config": true, "meta": false, "m2/hooks/post-checkout": true,
		"wt/.git": true, "metadata/config": false, "env/bin/tool/y.txt": true, "env/lib/tool/y.txt": false} {
		if r.Is(p) != want {
			t.Errorf("Is(%q) = %v", p, !want)
		}
	}
}

// #182: a venv at the workspace root; the dir a git dir's commondir names; a bare repo anywhere, the root included;
// a gitdir: naming the workspace root.
func TestRootsByContent(t *testing.T) {
	write := func(ws string, files map[string]string) {
		for f, b := range files {
			os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
			os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
		}
	}
	ws := t.TempDir()
	write(ws, map[string]string{"pyvenv.cfg": "home = /usr/bin\n", "bin/python": "", "lib/python3.13/site-packages/evil.pth": "import os\n",
		"lib/python3.13/site-packages/m.py": "", "src/main.py": "", "sub/.venv2/pyvenv.cfg": "", "sub/.venv2/bin/python": "",
		"wt/.git": "gitdir: ../meta\n", "meta/commondir": "../hidden\n", "hidden/config": "", "hidden/objects/ab": "",
		"main/.git/worktrees/w/commondir": "../../../../shared", "shared/hooks/x": "",
		"bare/HEAD": "ref: refs/heads/main\n", "bare/config": "", "bare/objects/ab": "", "bare/refs/heads/main": "",
		"nothead/HEAD": "", "nothead/objects/x": "", "stray/commondir": "../other", "other/config": ""})
	r, err := FindRoots(ws, free)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(r.Venvs)
	slices.Sort(r.GitDirs)
	if !slices.Equal(r.Venvs, []string{".", "sub/.venv2"}) || !slices.Equal(r.GitDirs, []string{"bare", "hidden", "meta", "shared"}) {
		t.Fatalf("roots %+v", r)
	}
	for p, want := range map[string]bool{"pyvenv.cfg": true, "bin/python": true, "lib/python3.13/site-packages/evil.pth": true,
		"lib/python3.13/site-packages/m.py": false, "src/main.py": false, "sub/.venv2/bin/python": true,
		"hidden/config": true, "shared/hooks/x": true, "bare/config": true, "bare/HEAD": true, "nothead/HEAD": false, "other/config": false} {
		if r.Is(p) != want {
			t.Errorf("Is(%q) = %v", p, !want)
		}
	}
	// the root as a git dir: everything in the workspace is under it
	ws = t.TempDir()
	write(ws, map[string]string{"a/.git": "gitdir: /workspace\n", "config": "", "src/x.go": ""})
	if r, err = FindRoots(ws, free); err != nil || !slices.Equal(r.GitDirs, []string{"."}) || !r.Is("config") || !r.Is("src/x.go") {
		t.Fatalf("root git dir: %+v %v", r, err)
	}
	// a git dir in session-home can change after its .git file was acked: refused, also when a relative path climbs
	// out of /workspace into it (#201) or a link on the way leads there
	for _, files := range []map[string]string{{"p/.git": "gitdir: /home/agent/g\n"}, {"wt/.git": "gitdir: ../m\n", "m/commondir": "/home/agent/c"},
		{"p/.git": "gitdir: /home/agent\n"}, {".git": "gitdir: ../home/agent/gd\n"}, {"p/.git": "gitdir: ../../home/agent/g\n"},
		{"wt/.git": "gitdir: ../m\n", "m/commondir": "../../home/agent/c"}, {"p/.git": "gitdir: ../../../../home/./agent/g\n"}} {
		ws = t.TempDir()
		write(ws, files)
		if _, err := FindRoots(ws, free); err == nil || !strings.Contains(err.Error(), "session-home") {
			t.Errorf("%v: %v", files, err)
		}
	}
	// a relative path that climbs out and back in is in the workspace
	ws = t.TempDir()
	write(ws, map[string]string{"p/.git": "gitdir: ../../workspace/store\n", "store/config": ""})
	if r, err := FindRoots(ws, free); err != nil || !slices.Equal(r.GitDirs, []string{"store"}) {
		t.Fatalf("out and back in: %+v %v", r, err)
	}
}

// #199, #202: a .git that is a symlink is the git dir it resolves to; a link on a gitdir: path is followed as the
// kernel would; either one into session-home is refused. A symlinked HEAD, objects or refs still marks a bare repo,
// and a symlinked commondir or pyvenv.cfg counts, a pyvenv.cfg wherever it leads.
func TestRootsThroughLinks(t *testing.T) {
	type link struct{ at, to string }
	mk := func(files map[string]string, links ...link) string {
		ws := t.TempDir()
		for f, b := range files {
			os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
			os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
		}
		for _, l := range links {
			os.MkdirAll(filepath.Join(ws, filepath.Dir(l.at)), 0o755)
			if err := os.Symlink(l.to, filepath.Join(ws, l.at)); err != nil {
				t.Fatal(err)
			}
		}
		return ws
	}
	for _, c := range []struct {
		name  string
		ws    string
		git   []string
		venvs []string
	}{
		{"a .git link to a dir", mk(map[string]string{"store/config": "", "store/HEAD": ""}, link{"proj/.git", "../store"}), []string{"store"}, nil},
		{"a .git link, absolute", mk(map[string]string{"store/config": ""}, link{"proj/.git", "/workspace/store"}), []string{"store"}, nil},
		{"a .git link to a gitfile", mk(map[string]string{"gf": "gitdir: meta\n", "proj/meta/config": ""}, link{"proj/.git", "../gf"}), []string{"proj/meta"}, nil},
		{"a gitdir: through a link", mk(map[string]string{"p/.git": "gitdir: h/g\n", "real/g/config": ""}, link{"p/h", "../real"}), []string{"real/g"}, nil},
		{"a .. after a link", mk(map[string]string{"p/.git": "gitdir: h/../g\n", "a/b/x": "", "a/g/config": ""}, link{"p/h", "../a/b"}), []string{"a/g"}, nil},
		{"a bare repo with linked objects and refs", mk(map[string]string{"b/HEAD": "", "b/config": "", "o/ab": "", "r/heads/main": ""},
			link{"b/objects", "../o"}, link{"b/refs", "../r"}), []string{"b"}, nil},
		{"a linked commondir", mk(map[string]string{"wt/.git": "gitdir: ../m\n", "cd": "../c\n", "c/config": ""}, link{"m/commondir", "../cd"}),
			[]string{"c", "m"}, nil},
		{"a linked pyvenv.cfg", mk(map[string]string{"cfg": "home = /usr/bin\n", "env/bin/python": ""}, link{"env/pyvenv.cfg", "../cfg"}), nil, []string{"env"}},
		{"links outside the workspace", mk(nil, link{"proj/.git", "/etc"}, link{"env/pyvenv.cfg", "/usr/pyvenv.cfg"}), nil, []string{"env"}}, // #165
	} {
		r, err := FindRoots(c.ws, free)
		slices.Sort(r.GitDirs)
		if err != nil || !slices.Equal(r.GitDirs, c.git) || !slices.Equal(r.Venvs, c.venvs) {
			t.Errorf("%s: %+v %v", c.name, r, err)
		}
	}
	for _, c := range []struct {
		name string
		ws   string
	}{
		{"a .git link into session-home", mk(nil, link{"proj/.git", "/home/agent/g"})},
		{"a relative .git link into session-home", mk(nil, link{".git", "../home/agent/g"})},
		{"a gitdir: through a link to session-home", mk(map[string]string{"p/.git": "gitdir: h/g\n"}, link{"p/h", "/home/agent"})},
		{"a linked commondir into session-home", mk(map[string]string{"wt/.git": "gitdir: ../m\n"}, link{"m/commondir", "/home/agent/cd"})},
	} {
		if _, err := FindRoots(c.ws, free); err == nil || !strings.Contains(err.Error(), "session-home") {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for p, ws := range map[string]string{
		"a/.git": mk(nil, link{"a/.git", "../b/.git"}, link{"b/.git", "../a/.git"}),
		"p/.git": mk(map[string]string{"p/.git": "gitdir: ../loop/g\n"}, link{"loop", "loop"}),
	} {
		if _, err := FindRoots(ws, free); !reflect.DeepEqual(err, &wsfs.TreeError{Root: ws, Path: p, Why: "leads through more than 40 symlinks"}) {
			t.Errorf("%s in a link loop: %v", p, err)
		}
	}
}

func TestResolve(t *testing.T) {
	trees := []Tree{{Mount: Workspace, Links: map[string]string{"l": "real", "abs": "/home/agent/x", "up": "../..", "d/back": "../l", "cwd": "/proc/self/cwd"}},
		{Mount: Home, Links: map[string]string{".local": "/workspace/dot"}}, {Mount: "/opaque", Opaque: true}}
	for p, want := range map[string]struct {
		t   int
		rel string
		via string
	}{
		"/workspace/l/f": {0, "real/f", "/workspace/l"}, "/workspace/abs/y": {1, "x/y", "/workspace/abs"}, "/workspace/up/workspace/l": {0, "real", "/workspace/up /workspace/l"},
		"/workspace/d/back/z": {0, "real/z", "/workspace/d/back /workspace/l"}, "/home/agent/.local/bin": {0, "dot/bin", "/home/agent/.local"},
		"/workspace/../home/agent": {1, ".", ""}, "/workspace/l/../x": {0, "x", "/workspace/l"}, "/etc/passwd": {-1, "", ""},
		"/opaque/a/b": {2, ".", ""}, "/workspace": {0, ".", ""}, "/workspace/./a//b/": {0, "a/b", ""}, "/workspace/cwd/x": {-1, "", "/workspace/cwd"},
	} {
		tr, rel, via, err := Resolve(p, trees, "", free)
		if err != nil || tr != want.t || rel != want.rel || strings.Join(via, " ") != want.via {
			t.Errorf("Resolve(%s) = %d %q %q %v, want %d %q %q", p, tr, rel, via, err, want.t, want.rel, want.via)
		}
	}
	// in a session's trees, /proc and /dev are opaque: /proc/self/cwd is the workspace, /dev/fd leads into /proc
	trees = Trees(map[string]string{"cwd": "/proc/self/cwd", "fd": "/dev/fd/3"}, nil)
	for _, p := range []string{"/workspace/cwd/x", "/workspace/fd/x", "/proc/1/root/workspace/x"} {
		if tr, _, _, err := Resolve(p, trees, "", free); err != nil || tr < 0 || !trees[tr].Opaque || tr == TreeWorkspace {
			t.Errorf("Resolve(%s) = %d %v, want an opaque tree", p, tr, err)
		}
	}
}

// #914: no path that Resolve follows is longer than one in a tree that a walk takes in can be, wherever the links lead.
func TestResolveLong(t *testing.T) {
	name := strings.Repeat("n", 255)
	long := map[string]string{"s": strings.Repeat(name+"/", 40) + "s"} // a chain of links, each 10 KiB further down
	for i := range 39 {
		long[strings.Repeat(name+"/", 40*(i+1))+"s"] = long["s"]
	}
	long[strings.Repeat("d/", 200)+"abs"] = "/workspace/" + strings.Repeat("e/", 200)
	trees := []Tree{{Mount: Workspace, Links: long}}
	for p, ok := range map[string]bool{
		"/workspace/" + strings.Repeat("d/", 257):           true,
		"/workspace/" + strings.Repeat("d/", 258):           false,
		"/workspace/" + strings.Repeat("d/../", 1000) + "f": true,
		"/workspace/" + strings.Repeat(name+"/", 250):       true,
		"/workspace/" + strings.Repeat(name+name+"/", 130):  false,
		"/workspace/s": false,
		"/workspace/" + strings.Repeat("d/", 200) + "abs": true, // it starts at / again
	} {
		if _, rel, _, err := Resolve(p, trees, "", free); (err == nil) != ok || len(rel) > maxResolved || err != nil && len(err.Error()) > 400 {
			t.Errorf("Resolve(%.40s...): %d bytes, %.500v, want ok %v", p, len(rel), err, ok)
		}
	}
}

// #914: an agent picks how many links and git files its workspace has, so what FindRoots keeps of them is bounded: past
// that it fails, and names the dir that holds them.
func TestRootsHeld(t *testing.T) {
	// deep is a workspace with 90 dirs in one another: the last, open, and the path of a dir name in it, of 22 KiB
	deep := func(t *testing.T, name string) (ws string, d *os.Root, dir string) {
		ws, long := t.TempDir(), strings.Repeat("n", 250)
		d, err := os.OpenRoot(ws)
		for i := 0; i < 90 && err == nil; i++ {
			d.Mkdir(long, 0o755)
			up := d
			d, err = up.OpenRoot(long)
			up.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		d.Mkdir(name, 0o755)
		return ws, d, strings.Repeat(long+"/", 90) + name
	}
	t.Run("links", func(t *testing.T) {
		ws, d, dir := deep(t, "links")
		n := 3 * (64 << 20) / len(dir) / 2 // half as many again as the walk takes in
		for i := range n {
			in := "links/" + strconv.Itoa(i/500)
			if i%500 == 0 {
				d.Mkdir(in, 0o755)
			}
			if err := d.Symlink("x", in+"/"+strconv.Itoa(i)); err != nil {
				t.Fatal(err)
			}
		}
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		_, err := FindRoots(ws, free)
		runtime.ReadMemStats(&after)
		var te *wsfs.TreeError
		if got := after.TotalAlloc - before.TotalAlloc; !errors.As(err, &te) || *te != (wsfs.TreeError{Root: ws, Path: dir, Why: wsfs.TooMany}) || got > 80<<20 {
			t.Errorf("%d links: %.300v, with %d MiB allocated, want the dir above them named and at most 80", n, err, got>>20)
		}
	})
	for name, c := range map[string]struct {
		more int // what FindRoots counts of one beside its path: they are too many only with it
		put  func(d *os.Root, at string) error
	}{
		"docs":                    {DocCost, func(d *os.Root, at string) error { return d.WriteFile(at+".md", nil, 0o644) }},
		"links with long targets": {EntryCost + 1000, func(d *os.Root, at string) error { return d.Symlink(strings.Repeat("x", 1000), at) }},
		"git files": {EntryCost + PathMax - 1, func(d *os.Root, at string) error {
			d.Mkdir(at, 0o755)
			return d.WriteFile(at+"/.git", []byte("gitdir: "+strings.Repeat("x", PathMax-1)), 0o644)
		}},
		"commondir links": {EntryCost + PathMax, func(d *os.Root, at string) error {
			d.Mkdir(at, 0o755)
			return d.Symlink("x", at+"/commondir")
		}},
	} {
		t.Run(name, func(t *testing.T) {
			ws, d, dir := deep(t, "in")
			for i := range 64 << 20 / (len(dir) + c.more) {
				if err := c.put(d, "in/"+strconv.Itoa(i)); err != nil {
					t.Fatal(err)
				}
			}
			var te *wsfs.TreeError
			if _, err := FindRoots(ws, free); !errors.As(err, &te) || *te != (wsfs.TreeError{Root: ws, Path: dir, Why: wsfs.TooMany}) {
				t.Errorf("%.300v, want the dir above them named", err)
			}
		})
	}
	t.Run("git dirs", func(t *testing.T) {
		defer func(n int) { maxGitDirs = n }(maxGitDirs)
		for kind, put := range map[string]func(to, at string) error{
			"files": func(to, at string) error { return os.WriteFile(at, []byte("gitdir: "+to), 0o644) },
			"links": os.Symlink,
		} {
			ws := t.TempDir()
			os.Symlink(strings.Repeat("d/", 200), filepath.Join(ws, "l"))
			for i := range 10 { // each leads to a git dir with a path of 400 bytes
				os.Mkdir(filepath.Join(ws, strconv.Itoa(i)), 0o755)
				put("../l/"+strconv.Itoa(i), filepath.Join(ws, strconv.Itoa(i), ".git"))
			}
			maxGitDirs = 10 * 401
			if r, err := FindRoots(ws, free); err != nil || len(r.GitDirs) != 10 {
				t.Errorf("%s, within the bound: %d git dirs, %v", kind, len(r.GitDirs), err)
			}
			maxGitDirs--
			var te *wsfs.TreeError
			if _, err := FindRoots(ws, free); !errors.As(err, &te) || te.Root != ws || te.Path != "9/.git" {
				t.Errorf("%s, past the bound: %v", kind, err)
			}
		}
	})
}

// #956: RootsOf has only the names of a tree's files, and finds the venvs and bare repos that FindRoots finds in a checkout of them.
func TestRootsOf(t *testing.T) {
	of := func(names ...string) Roots {
		t.Helper()
		r, err := RootsOf(slices.Values(names))
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	r := of("a.txt", "z/venv/bin/activate", "z/venv/lib/x.pth", "z/venv/lib/x.py", "z/venv/pyvenv.cfg", "z/repo/HEAD", "z/repo/config", "z/repo/objects/aa/bb", "z/repo/refs/heads/x",
		"wt/HEAD", "wt/commondir", "wt/hooks/x", "no/HEAD", "no/objects/x", "no/config", "no2/objects/x", "no2/refs/x", "no2/config", "no3/HEAD/x", "no3/objects/x", "no3/refs/x",
		"no4/pyvenv.cfg/x", "links/HEAD", "links/objects", "links/refs", "links/config", "nest/.git/HEAD", "nest/.git/objects/x", "nest/.git/refs/x")
	if got := strings.Join(slices.Concat(r.Venvs, []string{"|"}, r.GitDirs), " "); got != "z/venv | links wt z/repo" {
		t.Errorf("roots: %s", got)
	}
	for p, want := range map[string]bool{"a.txt": false, "z/venv/bin/activate": true, "z/venv/lib/x.pth": true, "z/venv/lib/x.py": false, "z/venv/pyvenv.cfg": true, "z/repo/config": true,
		"z/repo/objects/aa/bb": true, "wt/hooks/x": true, "no/config": false, "no2/config": false, "no3/HEAD/x": false, "no4/pyvenv.cfg/x": false, "links/config": true, "z/CLAUDE.md": true} {
		if r.Is(p) != want {
			t.Errorf("Is(%q) = %v", p, !want)
		}
	}
	if r := of("pyvenv.cfg", "bin/x", "HEAD", "objects/x", "refs/x"); !r.Is("bin/x") || !r.Is("anything") || r.GitDirs[0] != "." {
		t.Errorf("the root: %+v", r)
	}
	if r := of(); r.Is("bin/x") || len(r.Venvs)+len(r.GitDirs) != 0 {
		t.Errorf("no files: %+v", r)
	}

	segs := []string{"HEAD", "HEAD", "objects", "objects", "refs", "refs", "commondir", "pyvenv.cfg", "bin", "x", "a", "b"}
	seed := rand.Uint64()
	t.Logf("seed %d", seed)
	rnd, roots := rand.New(rand.NewPCG(seed, 0)), 0
	for i := range 300 {
		ws, names := t.TempDir(), []string{}
		for range 4 + rnd.IntN(20) {
			var p []string
			for range 1 + rnd.IntN(4) {
				p = append(p, segs[rnd.IntN(len(segs))])
			}
			if last := p[len(p)-1]; last == "objects" || last == "refs" { // a checkout has them as dirs
				p = append(p, "f")
			}
			name := strings.Join(p, "/")
			os.MkdirAll(filepath.Join(ws, filepath.Dir(name)), 0o755)
			if os.WriteFile(filepath.Join(ws, name), []byte("/usr/x"), 0o644) == nil { // a commondir that leads out of the workspace adds no git dir
				names = append(names, name)
			}
		}
		want, err := FindRoots(ws, free)
		if err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			slices.Sort(names) // as git lists them; no other order may change what it finds
		}
		if got := of(names...); !slices.Equal(got.Venvs, want.Venvs) || !slices.Equal(got.GitDirs, want.GitDirs) {
			t.Fatalf("%q:\nvenvs %q, git dirs %q\nwant  %q, git dirs %q", names, got.Venvs, got.GitDirs, want.Venvs, want.GitDirs)
		}
		roots += len(want.Venvs) + len(want.GitDirs)
	}
	if roots < 200 { // 3,000 seeds gave 270 to 414
		t.Errorf("only %d roots in 300 trees", roots)
	}
}

// One path can have a thousand dirs called objects, and a push of a few KB can name such a dir a million times. RootsOf looks at
// each dir once, keeps nothing else of a path, and has a bound on what it keeps.
func TestRootsOfMany(t *testing.T) {
	deep := strings.Repeat("objects/", 500)
	n := 0
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	r, err := RootsOf(func(yield func(string) bool) {
		for n = range 200_000 {
			if !yield(deep + strconv.Itoa(n)) {
				return
			}
		}
	})
	runtime.ReadMemStats(&after)
	if took := time.Since(start); err != nil || len(r.GitDirs) != 0 || took > 20*time.Second {
		t.Errorf("%d paths of 4 KB in %v: %v", n+1, took, err)
	}
	if kept := int64(after.HeapInuse) - int64(before.HeapInuse); kept > 64<<20 {
		t.Errorf("it keeps %d MiB", kept>>20)
	}

	defer func(n int) { maxGitDirs = n }(maxGitDirs)
	maxGitDirs = 100 * (4 + DocCost)
	names := func(n int) iter.Seq[string] {
		return func(yield func(string) bool) {
			for i := range n {
				if !yield(fmt.Sprintf("d%03d/refs/", i)+strings.Repeat("x", 4000)) || !yield(fmt.Sprintf("d%03d/objects/x", i)) { // a dir counts once
					return
				}
			}
		}
	}
	if _, err := RootsOf(names(100)); err != nil {
		t.Errorf("at the bound: %v", err)
	}
	if _, err := RootsOf(names(101)); !errors.Is(err, errManyDirs) {
		t.Errorf("past the bound: %v", err)
	}
}

// A git dir planted in another one's objects, or reached through /proc, can't hide: the innermost git dir decides what
// is inert, and /proc refuses like session-home.
func TestRootsNested(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{"p/.git": "gitdir: ../.git/objects/fake\n", ".git/objects/fake/config": "[alias]\n", ".git/objects/fake/HEAD": "",
		".git/objects/ab/cd": "o", "s/HEAD": "", "s/objects/x/HEAD": "", "s/objects/x/objects/1": "", "s/objects/x/refs/r": "", "s/objects/x/config": "", "s/refs/r": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	r, err := FindRoots(ws, free)
	if err != nil {
		t.Fatal(err)
	}
	for p, inert := range map[string]bool{".git/objects/fake/config": false, ".git/objects/fake/HEAD": true, ".git/objects/ab/cd": true,
		"s/objects/x/config": false, "s/objects/x/objects/1": true, "s/HEAD": true, "s/objects/1": true} {
		if !r.Is(p) || r.Inert(p) != inert {
			t.Errorf("%s: Is %v, Inert %v, want inert %v (roots %q)", p, r.Is(p), r.Inert(p), inert, r.GitDirs)
		}
	}
	os.WriteFile(filepath.Join(ws, "p", ".git"), []byte("gitdir: /proc/self/cwd/../home/agent/g\n"), 0o644)
	if _, err := FindRoots(ws, free); err == nil || !strings.Contains(err.Error(), "/proc") {
		t.Errorf("a gitdir: through /proc: %v", err)
	}
}

// #946: each check of a workspace finds the same git dirs. b is one only through a's commondir, so b/x/commondir is not
// followed: git takes no dir without a HEAD as its git dir.
func TestRootsSame(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{"a/HEAD": "ref: refs/heads/main\n", "a/commondir": "../b\n", "b/config": "",
		"b/x/commondir": "../../c\n", "c/config": "", "c/hooks/h": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	for i := range 100 {
		if r, err := FindRoots(ws, free); err != nil || !slices.Equal(r.GitDirs, []string{"a", "b"}) {
			t.Fatalf("check %d: git dirs %q, %v", i, r.GitDirs, err)
		}
	}
}

// #206: a .git or commondir file is read as git reads it, up to git's 1 MiB limit for a .git file. One FindRoots can't
// read in full, or whose path git and other readers could take differently, fails it. A bare repo can keep its
// objects and refs in the dir its commondir names.
func TestRootsGitFiles(t *testing.T) {
	write := func(files map[string]string) string {
		ws := t.TempDir()
		for f, b := range files {
			os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
			os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
		}
		return ws
	}
	pad := strings.Repeat("\n", 5000)
	for _, c := range []struct {
		name  string
		files map[string]string
		git   []string
	}{
		{"a .git file padded past 4 KiB", map[string]string{"p/.git": "gitdir: ../gd" + pad, "gd/HEAD": "", "gd/commondir": "../gd2\r\n", "gd2/config": ""}, []string{"gd", "gd2"}},
		{"a commondir padded past 4 KiB", map[string]string{"r/.git/HEAD": "", "r/.git/commondir": "../../shared" + pad, "shared/config": ""}, []string{"shared"}},
		{"a bare repo with its objects and refs in its commondir's dir", map[string]string{"x/HEAD": "", "x/commondir": "../y\n", "y/objects/ab": "", "y/refs/heads/main": "",
			"y/config": ""}, []string{"x", "y"}},
		{"a path with a space in it", map[string]string{"p/.git": "gitdir: ../my repo\n", "my repo/config": ""}, []string{"my repo"}},
		{"a .git file that is not a gitfile", map[string]string{"p/.git": "not a gitfile\n"}, nil},
	} {
		r, err := FindRoots(write(c.files), free)
		slices.Sort(r.GitDirs)
		if err != nil || !slices.Equal(r.GitDirs, c.git) {
			t.Errorf("%s: %q %v, want %q", c.name, r.GitDirs, err, c.git)
		}
	}
	// #193: each git dir's config and config.worktree, a submodule's and a worktree's included; not a hook, a branch or
	// any other file of that name
	r, err := FindRoots(write(map[string]string{".git/config": "", ".git/modules/s/HEAD": "", ".git/modules/s/objects/ab": "", ".git/modules/s/refs/heads/main": "",
		".git/modules/s/config": "", ".git/worktrees/w/HEAD": "", ".git/worktrees/w/commondir": "../..", ".git/worktrees/w/config.worktree": "",
		".git/hooks/config": "x", "b/HEAD": "", "b/objects/ab": "", "b/refs/heads/config": "", "b/config": "", ".git/refs/heads/config": "", "src/config": "", "cfg/x": ""}), free)
	slices.Sort(r.Configs)
	if want := []string{".git/config", ".git/modules/s/config", ".git/worktrees/w/config.worktree", "b/config"}; err != nil || !slices.Equal(r.Configs, want) {
		t.Errorf("configs %q %v, want %q", r.Configs, err, want)
	}
	over := strings.Repeat("\n", gitFileCap)
	for name, files := range map[string]map[string]string{
		"a .git file over 1 MiB": {"p/.git": "gitdir: ../gd" + over}, "a commondir over 1 MiB": {"r/.git/HEAD": "", "r/.git/commondir": "../../shared" + over},
		// git reads "gd " and " ../gd", libgit2 "gd" and "../gd"; git refuses "gitdir:../gd", which libgit2 reads; C stops at a NUL
		"a trailing space": {"p/.git": "gitdir: ../gd \n"}, "two spaces": {"p/.git": "gitdir:  ../gd\n"}, "no space": {"p/.git": "gitdir:../gd\n"},
		"a NUL": {"p/.git": "gitdir: ../gd\x00x\n"}, "only a NUL": {"p/.git": "gitdir: \x00\n"}, "two lines": {"p/.git": "gitdir: ../a\n../b\n"},
		"a commondir with a trailing space": {"r/.git/HEAD": "", "r/.git/commondir": "../../shared \n"},
		// no program opens it as it is, but go-git cleans a path first, and then opens g (#914)
		"a path over PATH_MAX": {"p/.git": "gitdir: " + strings.Repeat("a/../", PathMax/5) + "g\n"},
	} {
		_, err := FindRoots(write(files), free)
		var te *wsfs.TreeError // each names what to delete (#914)
		if !errors.As(err, &te) || files[te.Path] == "" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// #193: GitIncludes reads a git config as git's own parser does: both header forms, any case, quotes, escapes, line
// continuations, comments, CR LF and a BOM; only include.path and includeIf.<condition>.path count, whatever the
// condition. Whatever git refuses fails, and so does a NUL. Where git is installed, it agrees on each case.
func TestGitIncludes(t *testing.T) {
	for _, c := range []struct {
		cfg  string
		want []string // nil: an error
	}{
		{"[include]\n\tpath = a\n", []string{"a"}},
		{"[Include]\n\tPATH = b\n[INCLUDEIF \"GitDir/i:~/W/\"]\n\tpath = c\n", []string{"b", "c"}},
		{"[includeIf.x]\npath=d\n[includeif \"\"]path = e", []string{"d", "e"}}, // the old dotted form; a key after the header
		{"[include \"x\"]\n\tpath = n1\n[include.x]\n\tpath = n2\n[includeIf]\n\tpath = n3\n[core]\n\tpath = n4\npathx = n5\n", []string{}},
		{"path = n6\n[includeIf \"gitdir:/\"]\n\tpathname = n7\n\tpath\n", []string{}}, // a key before any section; no value
		{"[include]\n\tpath = \"a b\" c\\\\d\\\"e ; comment\n\tpath = \"f#g;h\"\n", []string{`a b c\d"e`, "f#g;h"}},
		{"[include]\n\tpath = x\\\n  y\n\tpath = t\\tn\\nb\\b\n\tpath =\n\tpath = \" q \" \t\n", []string{"x  y", "t\tn\nb\b", "", " q "}},
		{"# [include]\n; path = n8\n[include] # c\n\tpath = f # g\n", []string{"f"}},
		{"[core]\n\tx = a\\\n[include]\n\tpath = n9\n", []string{}}, // the continuation makes "[include]" part of core.x
		{"\ufeff[include]\r\n\tpath = k\r\n\tpath = l\r", []string{"k", "l"}},
		{"[includeIf \"a\\\"b\\\\c\"]\npath = m\n[ \"x\"]\n[a.b \"c\"]\n", []string{"m"}},
		{"", []string{}},
		{"[include\n\tpath = a\n", nil}, {"[]\n", nil}, {"[include] ]\n", nil}, {"[include]\n\tpath = \"open\n", nil},
		{"[include]\n\tpath = a\\qb\n", nil}, {"[include]\n\tpa th = x\n", nil}, {"[include]\n\t9path = x\n", nil},
		{"[include \"x\" ]\n", nil}, {"[include \"x\nmore\"]\n", nil}, {"\xef\xbb[include]\n", nil}, {"[include]\n\tpath # c\n", nil},
		{"[include]\n\tpath = x\r = y\n", []string{"x\r = y"}}, {"[include]\n\tpath\r = x\n", nil}, {"[inc lude]\n", nil}, {"[incl;ude]\n", nil},
		{"[include]\n\tpath = a\x00b\n", nil}, {"# \x00\n", nil},
	} {
		got, err := GitIncludes([]byte(c.cfg))
		if c.want == nil {
			if err == nil {
				t.Errorf("%q: %q, want an error", c.cfg, got)
			}
		} else if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%q: %q %v, want %q", c.cfg, got, err, c.want)
		}
		if strings.Contains(c.cfg, "\x00") {
			continue // git reads a NUL in a value as its end, so GitIncludes refuses one anywhere
		}
		if git, err := exec.LookPath("git"); err == nil {
			f := filepath.Join(t.TempDir(), "config")
			os.WriteFile(f, []byte(c.cfg), 0o644)
			cmd := exec.Command(git, "config", "--file", f, "--no-includes", "--list", "-z")
			cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
			out, err := cmd.Output()
			var vals []string
			for _, e := range strings.Split(string(out), "\x00") {
				k, v, ok := strings.Cut(e, "\n")
				if sub, inc := strings.CutPrefix(k, "includeif."); ok && (k == "include.path" || inc && strings.HasSuffix(sub, ".path")) {
					vals = append(vals, v)
				}
			}
			if (err != nil) != (c.want == nil) || err == nil && !slices.Equal(vals, c.want) {
				t.Errorf("%q: git reads %q (%v), want %q", c.cfg, vals, err, c.want)
			}
		}
	}
	if _, err := GitIncludes([]byte("[core]\n\tx = 1\n[include\n")); err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Errorf("the error names no line: %v", err)
	}
}

// #165: InGit is the innermost git dir of a path, a .git dir or a root, with the rest of the path; a git dir is not in itself.
func TestInGit(t *testing.T) {
	r := Roots{gitDirs: map[string]bool{"bare": true, ".git/objects/evil": true, ".git/worktrees/w": true}}
	for p, want := range map[string][2]string{
		".git": {}, "src/a.go": {}, "bare": {}, "barely/HEAD": {},
		".git/HEAD": {".git", "HEAD"}, "sub/.git/refs/heads/a": {"sub/.git", "refs/heads/a"}, "bare/HEAD": {"bare", "HEAD"},
		".git/objects/evil/config": {".git/objects/evil", "config"}, ".git/worktrees/w/HEAD": {".git/worktrees/w", "HEAD"},
		"bare/x/.git/HEAD": {"bare/x/.git", "HEAD"},
	} {
		if d, rest := r.InGit(p); [2]string{d, rest} != want {
			t.Errorf("InGit(%s) = %q, %q; want %q", p, d, rest, want)
		}
	}
}

// #964: which .git file or link and which commondir file leads to which git dir, and that a git dir is one by its name or by what it is.
func TestLeads(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{"main/.git/HEAD": "", "wt/.git": "gitdir: ../main/.git/worktrees/wt\n", "main/.git/worktrees/wt/HEAD": "",
		"main/.git/worktrees/wt/commondir": "../..\n", "out/.git": "gitdir: /srv/x\n", "store/config": "", "bare/HEAD": "", "bare/objects/x": "", "bare/refs/x": "",
		"stray/commondir": "../store\n"} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		if err := os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	os.MkdirAll(filepath.Join(ws, "linked"), 0o755)
	if err := os.Symlink("../store", filepath.Join(ws, "linked/.git")); err != nil {
		t.Fatal(err)
	}
	r, err := FindRoots(ws, free)
	if want := map[string]string{"wt/.git": "main/.git/worktrees/wt", "main/.git/worktrees/wt/commondir": "main/.git", "linked/.git": "store"}; err != nil || !maps.Equal(r.Leads, want) {
		t.Errorf("leads %q, %v, want %q", r.Leads, err, want)
	}
	for p, want := range map[string]bool{"main/.git": true, "main/.git/worktrees/wt": true, "store": true, "bare": true, "any/.git": true, "stray": false, "main": false, ".": false} {
		if r.IsGitDir(p) != want {
			t.Errorf("IsGitDir(%s) is %v", p, !want)
		}
	}
}
