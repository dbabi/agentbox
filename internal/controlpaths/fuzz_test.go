package controlpaths

import (
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// FuzzFindRoots: a task writes the .git files, commondir files, git configs and links that FindRoots and its callers
// read as root, so they hold any bytes. FindRoots never panics, each git dir it returns is a clean path inside the
// workspace, and a bare repo's config is one of its configs. GitIncludes (#193) reads both files as configs too: it
// never panics, and once it reads a file, an include appended after it reads back as written.
func FuzzFindRoots(f *testing.F) {
	f.Add([]byte("gitdir: ../g\n"), []byte("../shared\n"), "g")
	f.Add([]byte("gitdir: /workspace/g"), []byte("/home/agent/x"), "/proc/self/cwd")
	f.Add([]byte("gitdir:"+strings.Repeat("../", 40)+"g"), []byte(".."), "lnk/../../g")
	f.Add([]byte("gitdir: lnk/x"), []byte("lnk"), "lnk")
	f.Add([]byte("[include]\n\tpath = \"a\\\\b\" ; c\n[includeIf.x]path=y"), []byte("\ufeff[INCLUDEIF \"gitdir:/w/\"]\r\n\tPath = x\\\n y #z\n"), "")
	f.Fuzz(func(t *testing.T, gitfile, commondir []byte, link string) {
		for _, b := range [][]byte{gitfile, commondir} {
			ps, err := GitIncludes(b)
			if err != nil {
				continue
			}
			// two LFs end a value the file's last line continues; inside quotes \, " and LF are escaped
			q := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(string(b))
			if got, err := GitIncludes([]byte(string(b) + "\n\n[include]\n\tpath = \"" + q + "\"\n")); err != nil || !slices.Equal(got, append(ps, string(b))) {
				t.Fatalf("%q: %q, then with an include of itself appended %q %v", b, ps, got, err)
			}
		}
		ws := t.TempDir()
		for name, b := range map[string][]byte{"sub/.git": gitfile, "g/commondir": commondir, "g/HEAD": []byte("ref: refs/heads/main\n"), "g/config": commondir} {
			os.MkdirAll(filepath.Join(ws, filepath.Dir(name)), 0o755)
			if err := os.WriteFile(filepath.Join(ws, name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		os.MkdirAll(filepath.Join(ws, "g", "objects"), 0o755)
		os.MkdirAll(filepath.Join(ws, "g", "refs"), 0o755)
		os.Symlink(link, filepath.Join(ws, "lnk")) // a link the gitdir: or commondir path can pass through; "" makes none
		r, err := FindRoots(ws, free)
		if err != nil {
			return
		}
		for _, g := range r.GitDirs {
			if g != path.Clean(g) || path.IsAbs(g) || g == ".." || strings.HasPrefix(g, "../") {
				t.Fatalf("git dir %q is not a clean workspace path (.git %q, commondir %q, link %q)", g, gitfile, commondir, link)
			}
		}
		if !slices.Contains(r.Configs, "g/config") {
			t.Fatalf("configs %q lack the bare repo's (.git %q, commondir %q, link %q)", r.Configs, gitfile, commondir, link)
		}
	})
}
