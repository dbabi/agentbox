package rootd

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/rootd/attach"
	"agentbox/internal/wsfs"

	"golang.org/x/sys/unix"
)

// reviewLimit is a limit that no test's trees come near.
func reviewLimit(t *testing.T) *wsfs.Limit {
	return &wsfs.Limit{Ctx: t.Context(), Entries: wsfs.MaxEntries, Lines: wsfs.MaxLines}
}

// reviewOf reads the review of the tree at snap against the one at base, "" for the empty one, within l, and gives its page too.
func reviewOf(t *testing.T, l *wsfs.Limit, base, snap string) (*reviewed, string, error) {
	t.Helper()
	var trees [2]attach.Tree
	for i, root := range []string{base, snap} {
		if root == "" {
			continue
		}
		var err error
		if trees[i], err = attach.ReviewTree(l, root); err != nil {
			return nil, "", err
		}
	}
	p, err := readReview(l, base, snap, trees)
	if err != nil {
		return nil, "", err
	}
	var b strings.Builder
	p.page(func(_, text string) error { b.WriteString(text); return nil })
	return p, b.String(), nil
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=agent", "-c", "user.email=agent@box", "-c", "commit.gpgsign=false"}, args...)...)
	c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TEMPLATE_DIR="+t.TempDir(),
		"GIT_AUTHOR_DATE=1798099000 +0000", "GIT_COMMITTER_DATE=1798099000 +0000")
	b, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("git %q: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// putIn writes a file of mode 0644 at rel below root, with its dirs.
func putIn(t *testing.T, root, rel, content string) {
	t.Helper()
	p := filepath.Join(root, rel)
	must(t, os.MkdirAll(filepath.Dir(p), 0o755), os.WriteFile(p, []byte(content), 0o644))
}

// copied is a copy of the tree at root, in which no file keeps its inode number or its ctime.
func copied(t *testing.T, root string) string {
	t.Helper()
	to := filepath.Join(t.TempDir(), "snap")
	if out, err := exec.Command("cp", "-Rp", root, to).CombinedOutput(); err != nil {
		t.Fatalf("cp: %v: %s", err, out)
	}
	return to
}

const zeros = "0000000000000000000000000000000000000000"

// #165: a workspace with a change of each kind gives, byte for byte, this page, and these paths for the approval. The control path
// that sorts last comes before every other file. Each file whose content doesn't show has a twin whose text does: full.txt has 1
// MiB a side and over.txt a byte more, nul.txt holds a NUL and img/logo.png a byte that is no UTF-8. keep.txt, which didn't
// change, and same.txt, which was written again, aren't there.
func TestReviewPage(t *testing.T) {
	base := t.TempDir()
	must(t, os.Chmod(base, 0o755))
	full := strings.Repeat("0123456789abcde\n", 1<<16)
	logo := "\x89PNG\r\n\x1a\n"
	for rel, content := range map[string]string{
		"keep.txt": "keep\n", "same.txt": "same\n", "old.txt": "bye\n", "olddir/a": "a\n", "swap": "a file\n", "run.sh": "#!/bin/sh\n",
		"main.go":     "package main\n\nfunc main() {\n\tprintln(1)\n}\n",
		"docs/was.md": "was\n", "docs/now.md": "now\n", "z/CLAUDE.md": "be brief\n@../docs/was.md\n",
		"full.txt": full, "over.txt": full + "!", "nul.txt": "a\x00b\n", "img/logo.png": logo + "1",
	} {
		putIn(t, base, rel, content)
	}
	must(t, os.Symlink("main.go", filepath.Join(base, "link")))
	gitIn(t, base, "init", "-q", "-b", "main")
	gitIn(t, base, "commit", "-q", "--allow-empty", "-m", "first")

	snap := copied(t, base)
	in := func(rel string) string { return filepath.Join(snap, rel) }
	full2 := strings.TrimSuffix(full, "e\n") + "X\n"
	must(t, os.Remove(in("old.txt")), os.RemoveAll(in("olddir")), os.Remove(in("swap")), os.Remove(in("link")), os.Remove(in("same.txt")))
	for rel, content := range map[string]string{
		"same.txt": "same\n", "swap/in": "x\n", "main.go": "package main\n\nfunc main() {\n\tprintln(2)\n}\n",
		"z/CLAUDE.md": "be brief\n@../docs/now.md\n", ".vscode/tasks.json": `{"version":"2.0.0"}` + "\n",
		"full.txt": full2, "over.txt": full2 + "!", "nul.txt": "a\x00c\n", "img/logo.png": logo + "2", "new.txt": "new\n", "empty.txt": "", "open": "no newline",
	} {
		putIn(t, snap, rel, content)
	}
	must(t, os.Symlink("run.sh", in("link")), os.Chmod(in("run.sh"), 0o755), os.Mkdir(in("emptydir"), 0o755), unix.Mkfifo(in("pipe"), 0o644))
	next := gitIn(t, snap, "commit-tree", "-p", "main", "-m", "next", "main^{tree}")
	gitIn(t, snap, "update-ref", "refs/heads/next", next)

	p, page, err := reviewOf(t, reviewLimit(t), base, snap)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := treeDigest(snap)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	file := func(content string) string { return "-rw-r--r-- " + sumHex(content) }
	for _, c := range [][2]string{{".vscode", "dir drwxr-xr-x"}, {".vscode/tasks.json", file(`{"version":"2.0.0"}` + "\n")}, {"docs/now.md", file("now\n")},
		{"docs/was.md", ""}, {"z/CLAUDE.md", file("be brief\n@../docs/now.md\n")}} {
		fmt.Fprintf(h, "%q %q %t\n", c[0], c[1], c[1] != "")
	}
	fmt.Fprintf(h, "%q\n%s", ".git/: new at "+next+": refs/heads/next", digest)
	want := fmt.Sprintf(`== content not shown: 2 high-risk items ==
change 9 bytes, sha256 %[1]s, was 9 bytes, sha256 %[2]s: img/logo.png
change 1048577 bytes, sha256 %[3]s, was 1048577 bytes, sha256 %[4]s: over.txt
== changed control paths: 5 ==
add directory, mode 0755: .vscode/
add mode 0644, 20 bytes: .vscode/tasks.json
    @@ -0,0 +1,1 @@
    +{"version":"2.0.0"}
same bytes, now a control path: docs/now.md
    @@ -0,0 +1,1 @@
    +now
same bytes, no longer a control path: docs/was.md
change: z/CLAUDE.md
    @@ -1,2 +1,2 @@
     be brief
    -@../docs/was.md
    +@../docs/now.md
digest of this list: %[5]s
== git: 1 ref moved, 1 new object; their content is not shown here ==
git dir, 1 new object, also changed logs: .git/
    new at %[6]s: refs/heads/next
== files ==
add mode 0644, 0 bytes: empty.txt
add directory, mode 0755: emptydir/
change: full.txt
    @@ -65533,4 +65533,4 @@
     0123456789abcde
     0123456789abcde
     0123456789abcde
    -0123456789abcde
    +0123456789abcdX
change 9 bytes, sha256 %[1]s, was 9 bytes, sha256 %[2]s, content not shown: img/logo.png
change link: link
    to: run.sh
    was to: main.go
change: main.go
    @@ -1,5 +1,5 @@
     package main
     
     func main() {
    -→       println(1)
    +→       println(2)
     }
add mode 0644, 4 bytes: new.txt
    @@ -0,0 +1,1 @@
    +new
change: nul.txt
    @@ -1,1 +1,1 @@
    -a\u{0000}b
    +a\u{0000}c
delete: old.txt
delete: olddir/
delete: olddir/a
add mode 0644, 10 bytes: open
    @@ -0,0 +1,1 @@
    +no newline
    \ No newline at end of file
change 1048577 bytes, sha256 %[3]s, was 1048577 bytes, sha256 %[4]s, content not shown: over.txt
add FIFO, mode 0644: pipe
change mode 0755, was 0644, same bytes: run.sh
delete: swap
add directory, mode 0755: swap/
add mode 0644, 2 bytes: swap/in
    @@ -0,0 +1,1 @@
    +x
== git logs: 1 new line ==
.git/logs/refs/heads/next
    %[7]s %[6]s agent <agent@box> 1798099000 +0000
`, sumHex(logo+"2"), sumHex(logo+"1"), sumHex(full2+"!"), sumHex(full+"!"), hex.EncodeToString(h.Sum(nil)), next, zeros)
	if page != want {
		t.Errorf("the page:\n%s\nwant:\n%s\n%+v", page, want, p)
	}
	if want := `add 2 entries, 2 control paths: .vscode/
now a control path: docs/now.md
no longer a control path: docs/was.md
change z/CLAUDE.md
git dir, 1 ref moved, 1 new object: .git/
add empty.txt
add 1 entries: emptydir/
change full.txt
change img/logo.png
change link
change main.go
add new.txt
change nul.txt
delete old.txt
delete 2 entries: olddir/
add open
change over.txt
add pipe
change run.sh
delete swap
add 2 entries: swap/`; p.diff != want {
		t.Errorf("the approval's paths:\n%s\nwant:\n%s", p.diff, want)
	}
	if got := [...]int64{p.added, p.changed, p.deleted, p.notShown, p.moves, p.objects}; got != [...]int64{9, 8, 4, 2, 1, 1} {
		t.Errorf("added, changed, deleted, not shown, moves, new objects: %v", got)
	}
	if p.digest != digest {
		t.Errorf("the tree digest %s, want %s", p.digest, digest)
	}
}
