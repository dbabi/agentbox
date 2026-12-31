package build

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/task"
	"agentbox/internal/taskenv"
)

const repo = "../../../"

var update = flag.Bool("update", false, "rewrite image/task/opencode.json with the one internal/task writes now")

// release is a release dir as far as a build reads it: the repo's image/task, apt/ and a SHA256SUMS of the former. edit
// changes a context file before it is summed, and removes one it gives "" for.
func release(t *testing.T, edit map[string]string) string {
	t.Helper()
	rel := t.TempDir()
	files := map[string]string{}
	es, err := os.ReadDir(repo + Dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		b, err := os.ReadFile(repo + Dir + "/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		files[e.Name()] = string(b)
	}
	for n, s := range edit {
		files[n] = s
	}
	sums := strings.Repeat("0", 64) + "  bin/linux-arm64/agentbox\n"
	if err := errors.Join(os.MkdirAll(filepath.Join(rel, Dir), 0o755), os.CopyFS(filepath.Join(rel, "apt"), os.DirFS(repo+"apt"))); err != nil {
		t.Fatal(err)
	}
	for n, s := range files {
		if s == "" {
			continue
		}
		if err := os.WriteFile(filepath.Join(rel, Dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
		sums += sha256Hex([]byte(s)) + "  " + Dir + "/" + n + "\n"
	}
	if err := os.WriteFile(filepath.Join(rel, "SHA256SUMS"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
	return rel
}

func readContext(t *testing.T, edit map[string]string) *Context {
	t.Helper()
	c, err := ReadContext(release(t, edit))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A context with one byte more in any file is refused, whatever the file. A file SHA256SUMS doesn't list never gets into
// the build, and other bytes, listed, are another image.
func TestReadContext(t *testing.T) {
	rel := release(t, nil)
	c, err := ReadContext(rel)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rel, Dir, "extra"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if d, err := ReadContext(rel); err != nil || d.ID != c.ID || d.Files["extra"] != nil || len(d.Files) != len(c.Files) {
		t.Errorf("with a file the release doesn't list: %v", err)
	}
	for name, b := range c.Files {
		p := filepath.Join(rel, Dir, name)
		if err := os.WriteFile(p, append(slices.Clone(b), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := ReadContext(rel)
		var r *image.Refused
		if !errors.As(err, &r) || r.Code != image.ReleaseSha256 || !strings.Contains(err.Error(), Dir+"/"+name) {
			t.Errorf("%s with one byte more: %v", name, err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if d := readContext(t, map[string]string{Containerfile: string(c.Files[Containerfile]) + "\n"}); d.ID == c.ID || !reUnitID.MatchString(d.ID) {
		t.Errorf("another Containerfile's image is %s too", d.ID)
	}
	for name, edit := range map[string]func(rel string) error{
		"a listed file is gone": func(rel string) error { return os.Remove(filepath.Join(rel, Dir, "packages")) },
		"a listed file is a symlink": func(rel string) error {
			p := filepath.Join(rel, Dir, "packages")
			return errors.Join(os.Rename(p, p+".x"), os.Symlink("packages.x", p))
		},
		"SHA256SUMS names a file outside": func(rel string) error { // with its own sum: only the name is wrong
			f, err := os.OpenFile(filepath.Join(rel, "SHA256SUMS"), os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(f, "%s  %s/../../outside\n", sha256Hex([]byte("x")), Dir)
			return errors.Join(err, f.Close(), os.WriteFile(filepath.Join(rel, "outside"), []byte("x"), 0o644))
		},
		"no SHA256SUMS": func(rel string) error { return os.Remove(filepath.Join(rel, "SHA256SUMS")) },
	} {
		rel := release(t, nil)
		if err := edit(rel); err != nil {
			t.Fatal(err)
		}
		if _, err := ReadContext(rel); err == nil {
			t.Errorf("%s: read", name)
		}
	}
	for size, ok := range map[int]bool{maxFile: true, maxFile + 1: false} {
		if _, err := ReadContext(release(t, map[string]string{"x": strings.Repeat("x", size)})); (err == nil) != ok {
			t.Errorf("a listed file of %d bytes: %v", size, err)
		}
	}
	for _, n := range []string{Containerfile, miseLock, archivesFile, packagesFile, sourcesFile, releasesFile} {
		if _, err := ReadContext(release(t, map[string]string{n: ""})); err == nil {
			t.Errorf("a release with no %s: read", n)
		}
	}
}

// #757, §13, §10 Supply chain: what the task image holds, and a pin for each byte it takes. The base is the release's own
// by digest; the .debs come from one snapshot of the Ubuntu archive, whose InRelease files are pinned; mise.lock and
// archives give each archive's SHA-256 on both architectures. The Containerfile fetches nothing, and has no line that
// rootd's ArchiveCheck would refuse.
func TestImagePins(t *testing.T) {
	if *update {
		if err := os.WriteFile(repo+Dir+"/opencode.json", []byte(task.OpencodeJSON()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c := readContext(t, nil)
	cf := string(c.Files[Containerfile])
	if from := regexp.MustCompile(`(?m)^FROM .*`).FindAllString(cf, -1); len(from) != 1 || from[0] != "FROM "+task.Base {
		t.Errorf("FROM lines %q, want the release's base alone, %s", from, task.Base)
	}
	for _, re := range []string{`(?im)^(ADD|USER|ENV|LABEL|VOLUME|HEALTHCHECK|ONBUILD|SHELL|ENTRYPOINT)\s`, `https?://`, `(?m)(^|[;&|(]|RUN)\s*(curl|wget|npm|mise)\s`, `apt-get\s+(update|upgrade|download)`} {
		if m := regexp.MustCompile(re).FindString(cf); m != "" {
			t.Errorf("Containerfile: %q", m)
		}
	}
	sums, err := os.ReadFile(repo + "hack/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	// §13's tools, each from exactly one pinned archive, or from apt
	for _, arch := range []string{"amd64", "arm64"} {
		as, err := c.Archives(arch)
		if err != nil {
			t.Fatal(err)
		}
		npm := map[string]string{"amd64": "x64-baseline", "arm64": "arm64"}[arch] // the baseline build is for a CPU without AVX2
		for tool, re := range map[string]string{"claude": `^claude-linux-`, "codex": `^codex-package-`, "opencode": `^cli-linux-` + npm + `-[0-9.]+\.tgz$`, "uv": `^uv-`, "ast-grep": `^app-.*-linux-gnu\.zip$`, "go": `^go[0-9.]+\.linux-` + arch,
			"Chromium": `^chrome-headless-shell-linux`, "playwright-mcp": `^mcp-[0-9]`, "markitdown": `^markitdown-[0-9].*\.whl$`, "npm": `^npm-[0-9]`} {
			if n := len(slices.DeleteFunc(slices.Clone(as), func(a Archive) bool { return !regexp.MustCompile(re).MatchString(a.Name) })); n != 1 {
				t.Errorf("%s: %d archives for %s, want one", arch, n, tool)
			}
		}
		// opencode's policies cover web search from 2.2.6 on (#164). The gates run the arm64 archive that boxes do
		for _, a := range as {
			var v [3]int
			if n, _ := fmt.Sscanf(a.Name, "cli-linux-"+npm+"-%d.%d.%d.tgz", &v[0], &v[1], &v[2]); n != 3 {
				continue
			}
			if slices.Compare(v[:], []int{2, 2, 6}) < 0 {
				t.Errorf("%s: opencode %v, whose policies don't cover web search, want 2.2.6 or later", arch, v)
			}
			if arch == "arm64" && !strings.Contains(string(sums), a.SHA256+"  opencode-"+a.Name+"\n") {
				t.Errorf("hack/SHA256SUMS has no opencode-%s with its SHA-256, which hack/cli-gate.sh runs", a.Name)
			}
		}
	}
	// mise.toml, which a person edits, names the versions the lock holds; the agent CLIs' are the ones the CLI gate pins
	_, tools, _ := strings.Cut(string(c.Files["mise.toml"]), "\n[tools]\n")
	pins := regexp.MustCompile(`(?m)^(\S+) = "(.+)"$`).FindAllStringSubmatch(tools, -1)
	for _, p := range pins {
		if !strings.Contains(string(c.Files[miseLock]), "\n[[tools."+p[1]+"]]\nversion = \""+p[2]+"\"\n") {
			t.Errorf("mise.lock has no %s %s", p[1], p[2])
		}
		if (p[1] == "claude" || p[1] == "codex") && !regexp.MustCompile(`(?m)  \S*`+p[1]+`\S*-`+regexp.QuoteMeta(p[2])+`\b`).Match(sums) {
			t.Errorf("hack/SHA256SUMS has no %s %s, which hack/cli-gate.sh runs", p[1], p[2])
		}
	}
	if len(pins) != strings.Count(string(c.Files[miseLock]), "\n[[tools.") || len(pins) != 5 {
		t.Errorf("mise.toml pins %d tools, mise.lock %d", len(pins), strings.Count(string(c.Files[miseLock]), "\n[[tools."))
	}
	ps, err := c.Packages()
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range strings.Fields("git ripgrep fd-find fzf jq tmux build-essential python3 python3-venv nodejs sqlite3 ocrmypdf tesseract-ocr ffmpeg whisper.cpp ca-certificates curl") {
		if !slices.Contains(ps, p) {
			t.Errorf("packages has no %s", p)
		}
	}
	// #1097: the programs that git starts in the terminal of an attach session, each with its package
	from := map[string]string{"less": "less", "vi": "vim-tiny"}
	starts := 0
	for i, e := range attach.GitEnv {
		if !regexp.MustCompile(`^GIT_CONFIG_KEY_\d+=(core\.pager|core\.editor|sequence\.editor)$`).MatchString(e) {
			continue
		}
		starts++
		if _, prog, _ := strings.Cut(attach.GitEnv[i+1], "="); !slices.Contains(ps, from[prog]) {
			t.Errorf("%s is %q, which the image doesn't have", e, prog)
		}
	}
	if starts != 3 {
		t.Errorf("a session's git is told %d of its pager and its two editors", starts)
	}
	srcs, sha, err := c.Sources("/k.gpg")
	if err != nil {
		t.Fatal(err)
	}
	if len(srcs) != 4 || len(sha) != 4 {
		t.Errorf("%d sources and %d InRelease pins, want 4", len(srcs), len(sha))
	}
	for _, s := range srcs {
		if !regexp.MustCompile(`^https://snapshot\.ubuntu\.com/ubuntu/\d{8}T\d{6}Z/$`).MatchString(s.URI) || s.Key != ops.UbuntuArchiveKey || s.Keyring != "/k.gpg" ||
			!reSum.MatchString(sha[s.Suite]) || len(s.Components) != 4 {
			t.Errorf("source %+v, InRelease %q", s, sha[s.Suite])
		}
	}
	// the policy files and resolv.conf are the bytes the Go code holds (§4.2), each where its reader looks
	for f, want := range map[string]string{"claude-code/managed-settings.json": task.ClaudeManagedJSON(), "codex/requirements.toml": task.CodexRequirements,
		"opencode/opencode.json": task.OpencodeJSON(), "resolv.conf": taskenv.ResolvConf} {
		n := filepath.Base(f)
		if string(c.Files[n]) != want {
			t.Errorf("%s is %q, the code has %q (opencode.json: -run TestImagePins -update writes it)", n, c.Files[n], want)
		}
		if !strings.Contains(cf, "\nCOPY --chmod=0644 "+n+" /etc/"+f+"\n") {
			t.Errorf("the Containerfile doesn't put %s at /etc/%s, mode 0644", n, f)
		}
	}
}

// The pin files' readers take only the lines they know: a pin that isn't an https URL and a SHA-256, a tool with no
// archive for the architecture, a name twice and every other line fails.
func TestPinSyntax(t *testing.T) {
	sum := strings.Repeat("a", 64)
	lock := func(tool, plat, sum, url string) string {
		return "[[tools." + tool + "]]\nversion = \"1\"\nbackend = \"x:y\"\n\n[tools." + tool + ".\"platforms." + plat + "\"]\nchecksum = \"sha256:" + sum + "\"\nurl = \"" + url + "\"\n"
	}
	good := "lockfile_version = 4\n" + lock("go", "linux-arm64", sum, "https://e.example/go.tar.gz") + lock("uv", "linux-arm64", sum, "https://e.example/uv.tar.gz")
	for _, c := range []struct {
		name, lock, archives, packages string
		archs                          []string // the ones it is good for
	}{
		{"both", good, sum + " all https://e.example/a.whl\n# c\n" + sum + " amd64 https://e.example/b.whl\n", "git\ng++\n", []string{"arm64"}},
		{"another platform's tool", lock("go", "linux-x64", sum, "https://e.example/go.tar.gz"), sum + " all https://e.example/a.whl\n", "git\n", []string{"amd64"}},
		{"no tools", "lockfile_version = 4\n", "", "git\n", nil},
		{"a tool with no archive", good + "[[tools.x]]\nversion = \"1\"\n", "", "git\n", nil},
		{"a tool twice", good + lock("go", "linux-arm64", sum, "https://e.example/2.tar.gz"), "", "git\n", nil},
		{"a platform out of place", good + "[tools.go.\"platforms.linux-arm64\"]\nurl = \"https://e.example/2\"\n", "", "git\n", nil},
		{"no SHA-256", lock("go", "linux-arm64", "", "https://e.example/go.tar.gz"), "", "git\n", nil},
		{"a short SHA-256", lock("go", "linux-arm64", sum[1:], "https://e.example/go.tar.gz"), "", "git\n", nil},
		{"plain http", lock("go", "linux-arm64", sum, "http://e.example/go.tar.gz"), "", "git\n", nil},
		{"a query", lock("go", "linux-arm64", sum, "https://e.example/go.tar.gz?x=1"), "", "git\n", nil},
		{"a user", lock("go", "linux-arm64", sum, "https://u@e.example/go.tar.gz"), "", "git\n", nil},
		{"no file name", lock("go", "linux-arm64", sum, "https://e.example/"), "", "git\n", nil},
		{"a dot name", lock("go", "linux-arm64", sum, "https://e.example/a/.."), "", "git\n", nil},
		{"an option for a name", lock("go", "linux-arm64", sum, "https://e.example/-x"), "", "git\n", nil},
		{"another line", good + "[env]\n", "", "git\n", nil},
		{"one name twice", good, sum + " all https://f.example/uv.tar.gz\n", "git\n", nil},
		{"an archive for another architecture", good, sum + " riscv64 https://e.example/a.whl\n", "git\n", nil},
		{"an archive with no architecture", good, sum + " https://e.example/a.whl\n", "git\n", nil},
	} {
		x := &Context{Files: map[string][]byte{miseLock: []byte(c.lock), archivesFile: []byte(c.archives), packagesFile: []byte(c.packages)}}
		for _, arch := range []string{"arm64", "amd64", "riscv64"} {
			if as, err := x.Archives(arch); (err == nil) != slices.Contains(c.archs, arch) {
				t.Errorf("%s, %s: %v, %v", c.name, arch, as, err)
			}
		}
	}
	for _, p := range []string{"", "# none\n", "git\ngit\n", "git=1:2.5\n", "-o\n", "git/resolute\n", "Git\n", "./x.deb\n"} {
		x := &Context{Files: map[string][]byte{packagesFile: []byte(p)}}
		if ps, err := x.Packages(); err == nil {
			t.Errorf("packages %q: %q", p, ps)
		}
	}
	src := "Types: deb\nURIs: https://s.example/u/1/\nSuites: r r-updates\nComponents: main\nSigned-By: /k.gpg\n"
	rels := sum + "  r\n" + sum + "  r-updates\n"
	for _, c := range []struct {
		name, src, rels string
		ok              bool
	}{
		{"two suites", src, rels, true},
		{"a suite with no pin", src, sum + "  r\n", false},
		{"a pin with no suite", src, rels + sum + "  r-security\n", false},
		{"a suite pinned twice", src, rels + sum + "  r\n", false},
		{"a suite twice", strings.Replace(src, "r r-updates", "r r r-updates", 1), rels, false},
		{"a bad pin", src, "x  r\n" + sum + "  r-updates\n", false},
		{"no signature", strings.Replace(src, "Signed-By: /k.gpg\n", "", 1), rels, false},
		{"plain http", strings.Replace(src, "https", "http", 1), rels, false},
		{"an option", src + "Trusted: yes\n", rels, false},
		{"a second source", src + src, rels, false},
		{"source packages", strings.Replace(src, "deb", "deb-src", 1), rels, false},
	} {
		x := &Context{Files: map[string][]byte{sourcesFile: []byte(c.src), releasesFile: []byte(c.rels)}}
		if _, _, err := x.Sources("/k.gpg"); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}
