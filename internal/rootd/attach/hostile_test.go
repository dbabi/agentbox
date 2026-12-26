package attach

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/controlpaths"
	"agentbox/internal/wsfs"
)

// TestHostileWorkspace is #107's fixture: links to /etc/shadow and to an approvers stand-in outside the tree, a
// symlinked .claude/, a FIFO package-lock.json and a 2 GiB sparse go.sum, and the same tricks in session-home. Every
// reader (the token scan, the session-home token read, the control-path manifest and its roots) refuses or caps:
// none blocks, and none reads anything outside the tree.
func TestHostileWorkspace(t *testing.T) {
	// #468: the 60 s below is for a reader that blocks, which never returns. A capped reader's work grows with its cap,
	// and a file past the cap shows that the cap holds whatever its size: with hashCap's 64 MiB, the import read of
	// AGENTS.md ran Go's regexp over 64 MiB, 45 of the 60 s under -race, and a loaded host ran out of the rest.
	defer func(n int64) { hashCap = n }(hashCap)
	hashCap = 1 << 20
	const outTok = "gate-oauth-outside-OOOOOOOOOOOOOOOOOOOO"
	out, ws, home := t.TempDir(), t.TempDir(), t.TempDir()
	cred := `{"claudeAiOauth":{"accessToken":"` + outTok + `"}}`
	os.WriteFile(filepath.Join(out, "approvers"), []byte(cred), 0o600)
	os.MkdirAll(filepath.Join(out, "claude"), 0o700)
	os.WriteFile(filepath.Join(out, "claude", "settings.json"), []byte(cred), 0o600)
	os.WriteFile(filepath.Join(out, "pyvenv.cfg"), nil, 0o600)

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Symlink("/etc/shadow", filepath.Join(ws, "shadow")))
	must(os.Symlink(filepath.Join(out, "approvers"), filepath.Join(ws, "approvers")))
	must(os.Symlink(filepath.Join(out, "claude"), filepath.Join(ws, ".claude")))
	must(syscall.Mkfifo(filepath.Join(ws, "package-lock.json"), 0o644))
	must(syscall.Mkfifo(filepath.Join(ws, ".mcp.json"), 0o644))
	for _, f := range []string{"go.sum", "AGENTS.md"} { // AGENTS.md: a control path the manifest would hash
		g, err := os.Create(filepath.Join(ws, f))
		must(err)
		must(g.Truncate(2 << 30))
		g.Close()
	}
	must(os.MkdirAll(filepath.Join(ws, "venv"), 0o755))
	must(os.Symlink(filepath.Join(out, "pyvenv.cfg"), filepath.Join(ws, "venv", "pyvenv.cfg")))
	must(os.WriteFile(filepath.Join(ws, "venv", "x.pth"), nil, 0o644))
	must(os.MkdirAll(filepath.Join(home, ".claude", "rules"), 0o700))
	must(os.MkdirAll(filepath.Join(home, ".codex"), 0o700))
	must(os.Symlink(filepath.Join(out, "approvers"), filepath.Join(home, ".claude", ".credentials.json")))
	must(syscall.Mkfifo(filepath.Join(home, ".codex", "auth.json"), 0o600))
	must(os.Symlink(filepath.Join(out, "claude"), filepath.Join(home, ".claude", "rules", "r")))

	done := make(chan struct{})
	go func() {
		defer close(done)
		if got, err := Tokens(home); len(got) != 0 || err == nil {
			t.Errorf("Tokens read through a link or FIFO, or gave no error for them: %q %v", got, err)
		}
		hits, err := Scan(ws, time.Time{}, []string{outTok})
		if err != nil || len(hits) != 0 {
			t.Errorf("Scan = %v, %v; want no hit (nothing outside is read)", hits, err)
		}
		m, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home})
		if err != nil {
			t.Errorf("Controls: %v", err)
			return
		}
		want := map[string]string{
			".claude":                 "link " + filepath.Join(out, "claude"),
			".mcp.json":               "special p---------",
			Home + "/.claude/rules/r": "link " + filepath.Join(out, "claude"),
			"venv/pyvenv.cfg":         "link " + filepath.Join(out, "pyvenv.cfg"), // a venv, wherever its pyvenv.cfg is (#165)
		}
		for k, v := range want {
			if m[k] != v {
				t.Errorf("Controls[%s] = %q, want %q", k, m[k], v)
			}
		}
		if !strings.HasPrefix(m["AGENTS.md"], "-rw-r--r-- large 2147483648 ") {
			t.Errorf("Controls[AGENTS.md] = %q: a 2 GiB control file is recorded by size and ctime, not hashed", m["AGENTS.md"])
		}
		for k := range m {
			if strings.HasPrefix(k, ".claude/") || k == "package-lock.json" || k == "go.sum" {
				t.Errorf("Controls has %s: through a link, or not a control path", k)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("a reader blocked on the hostile workspace")
	}
}

// free is a controlpaths.Spend with no end.
func free(string, int) error { return nil }

// heapPeak is the most memory that Go's heap took from the kernel while f ran, garbage included, in MiB. Go has one CPU
// meanwhile. With more, a busy machine can stop the garbage collector while f goes on, and the garbage piles up (#935).
func heapPeak(f func()) uint64 {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	held := func() uint64 {
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapSys - m.HeapReleased
	}
	debug.FreeOSMemory()
	before, done := held(), make(chan struct{})
	peak := before
	go func() { defer close(done); f() }()
	for {
		select {
		case <-done:
			return (max(peak, held()) - before) >> 20
		case <-time.After(time.Millisecond):
			peak = max(peak, held())
		}
	}
}

// #914: an agent picks how many links its workspace and session-home have, and how long the paths are that they lead to.
func TestHostileLinks(t *testing.T) {
	t.Run("what is kept of them", func(t *testing.T) { // of 1,000 links of a few bytes to paths of 60 KB, and of 60,000 to one path
		long := strings.Repeat("n", 60_000)
		links := map[string]string{"h": long}
		for i := range 1000 {
			links["d/"+strconv.Itoa(i)] = "../h/" + strconv.Itoa(i)
		}
		for i := range 60_000 {
			links["e/"+strconv.Itoa(i)+"/l"] = "../../one"
		}
		held := func() int64 {
			var m runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m)
			return int64(m.HeapAlloc)
		}
		before := held()
		linkDirs := linkParents(controlpaths.Trees(links, nil), free)
		got := held() - before
		ds, ok := linkDirs(Workspace + "/" + long + "/7")
		if _, many := linkDirs(Workspace + "/one"); many || !ok || !slices.Equal(ds, []string{Workspace + "/d"}) || got > 1<<20 {
			t.Errorf("%q, %t, %t, with %d KiB held, want %s/d, true, false and at most 1 MiB", ds, ok, many, got>>10, Workspace)
		}
	})
	t.Run("that lead nowhere", func(t *testing.T) { // each refusal names the file or link to delete
		const loop, far = "leads through more than 40 symlinks", "leads to a path of more than 258 names or 66048 bytes"
		for _, c := range []struct{ tree, at, why, link, to, file, body string }{
			{"ws", ".claude", loop, ".claude", ".claude", "", ""},
			{"ws", ".claude/x", far, ".claude/x", strings.Repeat("d/", 300), "", ""},
			{"ws", ".git/config", loop, ".git/config", "config", "", ""},
			{"ws", ".git/config", loop, "l", "l", ".git/config", "[include]\npath = ../l/x\n"},
			{"ws", "sub/.git", loop, "l", "l", "sub/.git", "gitdir: ../l/x\n"},
			{"ws", "", "", "l", "l", "CLAUDE.md", "@l/x"},        // an import of nothing
			{"home", ".local", loop, ".local", ".local", "", ""}, // what ~/.local/bin leads through
		} {
			root := t.TempDir()
			for _, p := range []string{"ws", "home", c.tree + "/" + path.Dir(c.link), c.tree + "/" + path.Dir(c.file)} {
				os.MkdirAll(filepath.Join(root, p), 0o755)
			}
			os.Symlink(c.to, filepath.Join(root, c.tree, c.link))
			if c.file != "" {
				os.WriteFile(filepath.Join(root, c.tree, c.file), []byte(c.body), 0o644)
			}
			want := error(nil)
			if c.at != "" {
				want = &wsfs.TreeError{Root: filepath.Join(root, c.tree), Path: c.at, Why: c.why}
			}
			if _, err := controls(t.Context(), filepath.Join(root, "ws"), filepath.Join(root, "home")); !reflect.DeepEqual(err, want) {
				t.Errorf("%s -> %.20s, %q: %v, want %v", c.link, c.to, c.body, err, want)
			}
		}
	})
	t.Run("too many in session-home", func(t *testing.T) { // and too many .md files
		for kind, c := range map[string]struct {
			more int // what index counts of one beside its path: they are too many only with it
			put  func(d *os.Root, at string) error
		}{
			"links": {controlpaths.EntryCost + 1000, func(d *os.Root, at string) error { return d.Symlink(strings.Repeat("x", 1000), at) }},
			"docs":  {controlpaths.DocCost, func(d *os.Root, at string) error { return d.WriteFile(at+".md", nil, 0o644) }},
		} {
			home, name := t.TempDir(), strings.Repeat("n", 250)
			d, err := os.OpenRoot(home)
			for i := 0; i < 90 && err == nil; i++ { // 22 KiB of path for each
				d.Mkdir(name, 0o755)
				up := d
				d, err = up.OpenRoot(name)
				up.Close()
			}
			if err != nil {
				t.Fatal(err)
			}
			defer d.Close()
			rel := strings.TrimSuffix(strings.Repeat(name+"/", 90), "/")
			for i := range 64 << 20 / (len(rel) + c.more) {
				if err := c.put(d, strconv.Itoa(i)); err != nil {
					t.Fatal(err)
				}
			}
			var te *wsfs.TreeError
			if _, _, err := index(home, free); !errors.As(err, &te) || *te != (wsfs.TreeError{Root: home, Path: rel, Why: wsfs.TooMany}) {
				t.Errorf("%s: %.300v, want the last dir named", kind, err)
			}
		}
	})
	t.Run("too many to one path", func(t *testing.T) { // an import there can mean a file in the dir of each of them
		ws := t.TempDir()
		os.Mkdir(filepath.Join(ws, "sub"), 0o755)
		for i := range maxExtra + 1 {
			os.MkdirAll(filepath.Join(ws, "d", strconv.Itoa(i)), 0o755)
			os.Symlink("../../CLAUDE.md", filepath.Join(ws, "d", strconv.Itoa(i), "f"))
			os.Symlink("../../sub", filepath.Join(ws, "d", strconv.Itoa(i), "s"))
		}
		const dirs = "has an import that can mean a file in more than 1000 dirs, through links to the dirs above it"
		for _, c := range []struct{ file, imp, why, gone string }{
			{"CLAUDE.md", "@x", "has an import, and more than 1000 links lead to it: each gives the import another meaning", ""},
			{"sub/CLAUDE.md", "@../x", dirs, ""},
			{"sub/CLAUDE.md", "@../x", dirs, "d/0/s"}, // now 1000 links, as many as may be: the dir's own parent is one too many
		} {
			if c.gone != "" {
				os.Remove(filepath.Join(ws, c.gone))
			}
			for body, want := range map[string]error{"no import": nil, c.imp: &wsfs.TreeError{Root: ws, Path: c.file, Why: c.why}} {
				os.WriteFile(filepath.Join(ws, c.file), []byte(body), 0o644)
				if _, err := Manifest(ws); !reflect.DeepEqual(err, want) {
					t.Errorf("%q in %s: %v, want %v", body, c.file, err, want)
				}
			}
			os.Remove(filepath.Join(ws, c.file))
		}
	})
}

// #915: a file's imports and a git config's includes cost rootd the same however often they are repeated, and each bound on
// them names what to delete.
func TestHostileImports(t *testing.T) {
	write := func(t *testing.T, files map[string]string) string {
		ws := t.TempDir()
		for f, body := range files {
			os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
			if err := os.WriteFile(filepath.Join(ws, f), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return ws
	}
	lines := func(format string, n int) string {
		var b strings.Builder
		for i := range n {
			fmt.Fprintf(&b, format+"\n", i)
		}
		return b.String()
	}
	const claude, config = "CLAUDE.md", ".git/config"

	repeated, configs := write(t, map[string]string{claude: strings.Repeat("@docs/notes.md ", 16<<20/15)}), map[string]string{}
	for i := range 100 {
		configs[fmt.Sprintf("%d/%s", i, config)] = "[include]\n" + lines("path = /usr/"+strings.Repeat("n", 4000)+"%d", 250)
	}
	// names too long for a file, which no one keeps: 6 MiB of them in each of the six ways to read the text
	long := write(t, map[string]string{claude: lines(`@"`+effort+strings.Repeat("x", 1<<20)+`%d"`, 6)})
	for _, c := range []struct {
		name, ws string
		most     uint64
	}{{"one import repeated", repeated, 100}, {"100 configs", write(t, configs), 90}, {"long names", long, 45}} {
		var err error
		got := heapPeak(func() { _, err = Manifest(c.ws) })
		for n := 1; n < 3 && got > c.most; n++ { // chance only adds garbage, so the least of three peaks counts
			got = min(got, heapPeak(func() { _, err = Manifest(c.ws) }))
		}
		if err != nil || got > c.most {
			t.Errorf("%s: %d MiB, %v, want at most %d", c.name, got, err, c.most)
		}
	}

	chain := map[string]string{claude: "@d/18.md"}
	for i := range maxRounds + 2 { // each names one that the round is past
		chain[fmt.Sprintf("d/%02d.md", i+1)] = fmt.Sprintf("@%02d.md", i)
	}
	many := map[string]string{claude: lines("@x%d", 400)}
	for i := range 400 {
		many[fmt.Sprintf("x%d", i)] = ""
	}
	for i := range 700 {
		many[fmt.Sprintf("docs/%d/%s", i, claude)], many[fmt.Sprintf("docs/%d/y", i)] = "@y", ""
	}
	for _, c := range []struct {
		name, at, why string
		files         map[string]string
	}{
		{"maxExtra different imports, twice", "", "", map[string]string{claude: strings.Repeat(lines("@%d/../CLAUDE.md", maxExtra), 2)}},
		{"one more", claude, "has more than 1000 different imports", map[string]string{claude: lines("@%d/../CLAUDE.md", maxExtra+1)}},
		{"any number in the image", "", "", map[string]string{claude: lines("@/usr/%d", 3*maxExtra)}},
		{"many files", "docs", "brings what control-path links, imports and includes lead to over 1000 paths", many},
		{"a chain", "d/03.md", "is at the end of a chain of control-path links, imports and includes more than 16 deep", chain},
		{"a config of 1 MiB", "", "", map[string]string{config: strings.Repeat("#", 1<<20)}},
		{"one byte more", config, "is over 1 MiB, more than agentbox reads of a git config, so what it includes is not known", map[string]string{config: strings.Repeat("#", 1<<20+1)}},
		{"an include of 4096 bytes", config, "includes a path of more than 4095 bytes", map[string]string{config: "[include]\npath = " + strings.Repeat("./", 2047) + "xy\n"}},
		{"many includes", "a/" + config, "brings what git configs include over 1000 names", map[string]string{
			"a/" + config: "[include]\n" + lines("path = /usr/a%d", 501), "b/" + config: "[include]\n" + lines("path = /usr/b%d", 500)}},
	} {
		ws, want := write(t, c.files), error(nil)
		if c.at != "" {
			want = &wsfs.TreeError{Root: ws, Path: c.at, Why: c.why}
		}
		if _, err := Manifest(ws); !reflect.DeepEqual(err, want) {
			t.Errorf("%s: %.300v, want %v", c.name, err, want)
		}
	}
}
