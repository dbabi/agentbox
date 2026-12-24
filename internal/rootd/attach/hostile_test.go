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
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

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
		m, err := Controls(Paths{Workspace: ws, SessionHome: home})
		if err != nil {
			t.Errorf("Controls: %v", err)
			return
		}
		want := map[string]string{
			".claude":                 "link " + filepath.Join(out, "claude"),
			".mcp.json":               "special p---------",
			Home + "/.claude/rules/r": "link " + filepath.Join(out, "claude"),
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
			if strings.HasPrefix(k, ".claude/") || strings.HasPrefix(k, "venv/") || k == "package-lock.json" || k == "go.sum" {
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

// heapPeak is the most memory that Go's heap took from the kernel while f ran, garbage included, in MiB.
func heapPeak(f func()) uint64 {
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
	// deep makes 90 dirs in one another in dir and returns the last, with its path, of 22 KiB. The link h in dir leads to it,
	// through one in each third dir.
	name := strings.Repeat("n", 250)
	deep := func(t *testing.T, dir string) (*os.Root, string) {
		d, err := os.OpenRoot(dir)
		for i := 0; i < 90 && err == nil; i++ {
			if i%3 == 0 {
				d.Symlink(strings.Repeat(name+"/", 3)+"h", "h")
			}
			d.Mkdir(name, 0o755)
			up := d
			d, err = up.OpenRoot(name)
			up.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { d.Close() })
		return d, strings.TrimSuffix(strings.Repeat(name+"/", 90), "/")
	}
	t.Run("to long paths", func(t *testing.T) { // 66 MB of paths, from links of 20 bytes
		ws := t.TempDir()
		last, _ := deep(t, ws)
		last.Mkdir("h", 0o755)
		os.Mkdir(filepath.Join(ws, "d"), 0o755)
		for i := range 3000 {
			os.Symlink("../h/"+strconv.Itoa(i), filepath.Join(ws, "d", strconv.Itoa(i)))
		}
		var err error
		if got := heapPeak(func() { _, err = Manifest(ws) }); err != nil || got > 64 {
			t.Errorf("%d MiB, %v, want at most 64", got, err)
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
			{"ws", "CLAUDE.md", loop, "l", "l", "CLAUDE.md", "@l/x"},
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
			want := &wsfs.TreeError{Root: filepath.Join(root, c.tree), Path: c.at, Why: c.why}
			if _, err := controls(filepath.Join(root, "ws"), filepath.Join(root, "home")); !reflect.DeepEqual(err, want) {
				t.Errorf("%s -> %.20s, %q: %v, want %v", c.link, c.to, c.body, err, want)
			}
		}
	})
	t.Run("too many in session-home", func(t *testing.T) {
		home := t.TempDir()
		last, rel := deep(t, home)
		for i := range 64 << 20 / len(rel) {
			last.Symlink("x", strconv.Itoa(i))
		}
		var te *wsfs.TreeError
		if _, _, err := index(home); !errors.As(err, &te) || *te != (wsfs.TreeError{Root: home, Path: rel, Why: wsfs.TooMany}) {
			t.Errorf("%.300v, want the last dir named", err)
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
		for _, c := range []struct{ file, imp, why string }{
			{"CLAUDE.md", "@x", "has an import, and more than 1000 links lead to it: each gives the import another meaning"},
			{"sub/CLAUDE.md", "@../x", "has an import that can mean a file in more than 1000 dirs, through links to the dirs above it"},
		} {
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
	for ws, most := range map[string]uint64{repeated: 100, write(t, configs): 64} {
		var err error
		if got := heapPeak(func() { _, err = Manifest(ws) }); err != nil || got > most {
			t.Errorf("%d MiB, %v, want at most %d", got, err, most)
		}
	}

	chain := map[string]string{claude: "@d/18.md"}
	for i := range maxRounds + 2 { // each names one that the round is past
		chain[fmt.Sprintf("d/%02d.md", i+1)] = fmt.Sprintf("@%02d.md", i)
	}
	many := map[string]string{claude: lines("@x%d", 400)}
	for i := range 700 {
		many[fmt.Sprintf("docs/%d/%s", i, claude)] = "@y"
	}
	for _, c := range []struct {
		name, at, why string
		files         map[string]string
	}{
		{"maxExtra different imports, twice", "", "", map[string]string{claude: strings.Repeat(lines("@/usr/%d", maxExtra), 2)}},
		{"one more", claude, "has more than 1000 different imports", map[string]string{claude: lines("@/usr/%d", maxExtra+1)}},
		{"an import of 4095 bytes", "", "", map[string]string{claude: "@" + strings.Repeat("./", 2047) + "x"}},
		{"of 4096", claude, "imports a path of more than 4095 bytes", map[string]string{claude: "@" + strings.Repeat("./", 2047) + "xy"}},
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
