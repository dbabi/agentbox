package attach

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/wsfs"
)

var checkShare = 1 // TestCheckEnds has this part of the budget (race_test.go)

// #920: an agent can make a workspace of a few MiB whose check reads or follows links for hours. Each ends within 10 s, and
// one that is refused names the dir that took most.
func TestCheckEnds(t *testing.T) {
	defer func(n int) { budget = n }(budget)
	budget /= checkShare
	cpu := func() time.Duration { // a busy host stretches a check by the clock, not by this
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
			t.Fatal(err)
		}
		return time.Duration(u.Utime.Nano() + u.Stime.Nano())
	}
	for _, c := range []struct {
		name, most string // the dir named, or "" if the check gets through
		put        func(ws *os.Root) error
	}{
		{"10,000 instruction files, each a hole of 64 MiB", "", func(ws *os.Root) (err error) {
			for i := 0; i < 10_000 && err == nil; i++ {
				dir := fmt.Sprintf("docs/%d", i)
				err = ws.MkdirAll(dir, 0o755)
				if f, ferr := ws.Create(dir + "/CLAUDE.md"); ferr == nil {
					err = errors.Join(err, f.Truncate(64<<20), f.Close())
				}
			}
			return err
		}},
		{"10,000 names of one text of 64 MiB", ".claude/rules", func(ws *os.Root) error {
			err := errors.Join(ws.MkdirAll(".claude/rules", 0o755), ws.WriteFile("text", []byte(strings.Repeat("all work and no play\n", 64<<20/21)), 0o644))
			for i := 0; i < 10_000 && err == nil; i++ {
				err = ws.Link("text", fmt.Sprintf(".claude/rules/%d.md", i))
			}
			return err
		}},
		{"20,000 links that each go through 40, up and down a path of 250 dirs", "l", func(ws *os.Root) error {
			down := strings.Repeat("d/", 250)
			err := ws.MkdirAll(strings.TrimSuffix(down, "/"), 0o755)
			for i := range 20 {
				next := fmt.Sprintf("h%d", i+1)
				err = errors.Join(err, ws.Symlink(down+next, fmt.Sprintf("h%d", i)), ws.Symlink(strings.Repeat("../", 250)+next, down+next))
			}
			for i := 0; i < 20_000 && err == nil; i++ {
				dir := fmt.Sprintf("l/%d", i/1000)
				err = errors.Join(ws.MkdirAll(dir, 0o755), ws.Symlink("../../h0", fmt.Sprintf("%s/%d", dir, i)))
			}
			return err
		}},
		{"3,000 links that each go through 40 with 500 names that nobody gets to", "", func(ws *os.Root) error {
			err := errors.Join(ws.Mkdir("l", 0o755), ws.Symlink("/dev"+strings.Repeat("/a", 500), "h39"))
			for i := range 39 {
				err = errors.Join(err, ws.Symlink(fmt.Sprintf("h%d", i+1)+strings.Repeat("/a", 500), fmt.Sprintf("h%d", i)))
			}
			for i := 0; i < 3_000 && err == nil; i++ {
				err = ws.Symlink("../h0", fmt.Sprintf("l/%d", i))
			}
			return err
		}},
		{"500 links of a control dir that each go through 38, down 152 dirs of long names", ".claude/l", func(ws *os.Root) error {
			down, at := strings.Repeat(strings.Repeat("n", 240)+"/", 4), ".claude/"
			err := ws.MkdirAll(".claude/l", 0o755)
			for i := range 38 {
				err = errors.Join(err, ws.Symlink(fmt.Sprintf("%sh%d", down, i+1), fmt.Sprintf("%sh%d", at, i)))
				at += down
				err = errors.Join(err, ws.MkdirAll(strings.TrimSuffix(at, "/"), 0o755))
			}
			for i := 0; i < 500 && err == nil; i++ {
				err = ws.Symlink("../h0", fmt.Sprintf(".claude/l/%d", i))
			}
			return errors.Join(err, ws.WriteFile(at+"h38", nil, 0o644))
		}},
		{"10 imports from 1,300 dirs up, each of which 50 links lead to", "w/0/CLAUDE.md", func(ws *os.Root) (err error) {
			for i := 0; i < 2_500 && err == nil; i++ {
				dir := fmt.Sprintf("w/%d", i/50)
				err = errors.Join(ws.MkdirAll(dir, 0o755), ws.Symlink(fmt.Sprintf("../%d", i%50), fmt.Sprintf("%s/l%d", dir, i%50)))
			}
			text := ""
			for i := range 10 {
				text += fmt.Sprintf("@%sx%d\n", strings.Repeat("../", 1300), i)
			}
			return errors.Join(err, ws.WriteFile("w/0/CLAUDE.md", []byte(text), 0o644))
		}},
		{"400,000 names of dirs in a file below 240 dirs of long names", "", func(ws *os.Root) error {
			dir, text := strings.TrimSuffix(strings.Repeat(strings.Repeat("n", 240)+"/", 240), "/"), []byte(nil)
			for i := range 400_000 {
				text = fmt.Appendf(text, "@/%d/\n", i)
			}
			return errors.Join(ws.MkdirAll(dir, 0o755), ws.WriteFile(dir+"/CLAUDE.md", text, 0o644))
		}},
	} {
		dir := t.TempDir()
		ws, err := os.OpenRoot(dir)
		if err == nil {
			err = errors.Join(c.put(ws), ws.Close())
		}
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		want := error(nil)
		if c.most != "" {
			want = &wsfs.TreeError{Root: dir, Path: c.most, Why: overBudget}
		}
		start := cpu()
		_, err = Manifest(dir)
		took := cpu() - start
		if t.Logf("%s: %v", c.name, took); !reflect.DeepEqual(err, want) || took > 10*time.Second {
			t.Errorf("%s: %v after %v, want %v within 10 s", c.name, err, took, want)
		}
	}
}

// What counts as work, and whom a check that it ends blames: a file is hashed once for all its names, and a hole isn't read.
func TestCheckBudget(t *testing.T) {
	defer func(n int) { budget = n }(budget)
	budget = 16 << 20
	put := func(p string, body []byte) string {
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, body, 0o644); err != nil {
			t.Fatal(err)
		}
		return p
	}
	mib := make([]byte, 1<<20)

	names := t.TempDir()
	one := put(filepath.Join(names, ".claude", "hook"), mib)
	for i := range 100 {
		if err := os.Link(one, fmt.Sprintf("%s-%d", one, i)); err != nil {
			t.Fatal(err)
		}
	}
	m, err := Manifest(names)
	if err != nil || len(m) != 101 {
		t.Errorf("101 names of one file: %d, %v", len(m), err)
	}
	for f, v := range m {
		if v != "-rw-r--r-- 30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58" { // sha256sum of 1 MiB of zeros
			t.Errorf("%s: %s", f, v)
		}
	}

	// the largest dir of three alike is chance, so no one of them is named; a tree is
	for _, c := range []struct {
		tree, most string
		dirs       []string
	}{
		{"ws", ".claude/big", []string{".claude/big"}},
		{"ws", ".claude", []string{".claude/a", ".claude/b", ".claude/c"}},
		{"ws", ".", []string{"a/.claude", "b/.claude", "c/.claude"}},
		{"home", ".claude/rules", []string{".claude/rules"}},
	} {
		root := t.TempDir()
		ws, home := filepath.Join(root, "ws"), filepath.Join(root, "home")
		os.Mkdir(ws, 0o755)
		os.Mkdir(home, 0o755)
		for i := range 18 {
			put(filepath.Join(root, c.tree, c.dirs[i%len(c.dirs)], fmt.Sprint(i)), mib)
		}
		want := &wsfs.TreeError{Root: filepath.Join(root, c.tree), Path: c.most, Why: overBudget}
		if m, err := controls(t.Context(), ws, home); m != nil || !reflect.DeepEqual(err, want) {
			t.Errorf("18 MiB in %q: %d paths, %v, want %v", c.dirs, len(m), err, want)
		}
	}

	// a text counts for each look at it, not only for its bytes: at each "@", in each way to read it, and at each name
	for _, text := range []string{strings.Repeat("a@", 1<<18) + effort, "@/dev/" + strings.Repeat("a/", 2000)} {
		ws := t.TempDir()
		put(filepath.Join(ws, memory), []byte(text))
		want := &wsfs.TreeError{Root: ws, Path: memory, Why: overBudget}
		if m, err := Manifest(ws); !reflect.DeepEqual(err, want) {
			t.Errorf("%d KiB of %.10q...: %d paths, %v, want %v", len(text)>>10, text, len(m), err, want)
		}
	}

	// nothing of a hole is read, but where the data is and how long the file is are in the value
	seen := map[string]string{}
	for _, c := range []struct {
		name     string
		size, at int64
		data     string
	}{{"a", 64 << 20, 1 << 20, "x"}, {"the same", 64 << 20, 1 << 20, "x"}, {"another byte", 64 << 20, 1 << 20, "y"}, {"another place", 64 << 20, 2 << 20, "x"},
		{"a byte shorter", 64<<20 - 1, 1 << 20, "x"}, {"empty", 64 << 20, 0, ""}} {
		ws := t.TempDir()
		f, err := os.Create(filepath.Join(ws, ".mcp.json"))
		if err == nil {
			_, werr := f.WriteAt([]byte(c.data), c.at)
			err = errors.Join(werr, f.Truncate(c.size), f.Close())
		}
		m, merr := Manifest(ws)
		v := m[".mcp.json"]
		if was, same := seen[v]; err != nil || merr != nil || !strings.HasPrefix(v, "-rw-r--r-- sparse ") || same != (c.name == "the same") {
			t.Errorf("%s: %v, %v, %q, as %q", c.name, err, merr, v, was)
		}
		seen[v] = c.name
	}

	// nor is it read for the names in it
	ws := t.TempDir()
	put(filepath.Join(ws, "evil.md"), nil)
	f, err := os.Create(filepath.Join(ws, memory))
	if err == nil {
		_, err = f.WriteAt([]byte(" @evil.md\n"), 32<<20)
		err = errors.Join(err, f.Close())
	}
	if m, merr := Manifest(ws); err != nil || merr != nil || m["evil.md"] == "" {
		t.Errorf("an import after a hole of 32 MiB: %v, %v, %v", err, merr, m)
	}
}

// looks is a context that is done after n looks at it.
type looks struct {
	context.Context
	n int
}

func (l *looks) Err() error {
	if l.n--; l.n < 0 {
		return context.Canceled
	}
	return nil
}

// A check whose person is gone stops where it is, whatever it was at.
func TestCheckGone(t *testing.T) {
	ws, home := t.TempDir(), t.TempDir()
	for f, body := range map[string]string{"CLAUDE.md": "@l/a.md @b.md", "d/a.md": "**@../b.md**", "b.md": "", ".git/config": "[include]\npath = ../c\n", "c": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(body), 0o644)
	}
	os.Symlink("d", filepath.Join(ws, "l"))
	all := &looks{t.Context(), 1 << 30}
	want, err := controls(all, ws, home)
	n := 1<<30 - all.n
	if len(want) != 6 || err != nil || n < 100 {
		t.Fatalf("%v, %v after %d looks", want, err, n)
	}
	for i := range n {
		l := &looks{t.Context(), i}
		if m, err := controls(l, ws, home); m != nil || err != errGone || l.n != -1 {
			t.Fatalf("gone after %d of %d looks: %v, %v, and %d looks more", i, n, m, err, -1-l.n)
		}
	}
}

// late is a context whose deadline is over after n looks at it.
type late struct{ looks }

func (l *late) Err() error {
	if l.looks.Err() != nil {
		return context.DeadlineExceeded
	}
	return nil
}

// #165: a review reads the control paths that an attach does, and each dir that their rules name, an empty one too, with its
// mode. A check past the review's time names what took most of it, and one that nobody waits for ends with that cause.
func TestReviewTree(t *testing.T) {
	defer func(n int) { budget = n }(budget)
	budget = 64 << 20 // so a file of 1 MiB is a few samples
	ws := t.TempDir()
	for _, d := range []string{".claude/hooks", ".claude/skills/big", "app/.git/hooks", "app/.git/objects/ab", "docs/more"} {
		os.MkdirAll(filepath.Join(ws, d), 0o755)
	}
	for f, body := range map[string]string{"CLAUDE.md": "@docs/more/a.md", "docs/more/a.md": "", "docs/more/b.md": "", "app/.git/HEAD": "", "app/.git/config": ""} {
		os.WriteFile(filepath.Join(ws, f), []byte(body), 0o644)
	}
	for i := range 18 {
		os.WriteFile(filepath.Join(ws, ".claude/skills/big", fmt.Sprint(i)), make([]byte, 1<<20), 0o644)
	}
	if err := os.Chmod(filepath.Join(ws, "app/.git/hooks"), 0o750|fs.ModeSetgid); err != nil {
		t.Fatal(err)
	}
	review := func(ctx context.Context) (Tree, error) {
		return ReviewTree(&wsfs.Limit{Ctx: ctx, Entries: 100, Lines: 100}, ws)
	}
	all := &late{looks{t.Context(), 1 << 30}}
	got, err := review(all)
	want, merr := Manifest(ws)
	if err != nil || merr != nil || len(want) != 21 || !maps.Equal(got.Paths, want) { // CLAUDE.md, what it imports, git's config and the 18
		t.Errorf("the control paths are %d, %v, want 21 and as an attach's %d, %v", len(got.Paths), err, len(want), merr)
	}
	const dir = "dir drwxr-xr-x"
	if want := map[string]string{".claude": dir, ".claude/hooks": dir, ".claude/skills": dir, ".claude/skills/big": dir, "app/.git": dir,
		"app/.git/hooks": "dir dgrwxr-x---"}; !maps.Equal(got.Dirs, want) {
		t.Errorf("their dirs are %v, want %v", got.Dirs, want)
	}
	if in, rest := got.Roots.InGit("app/.git/HEAD"); in != "app/.git" || rest != "HEAD" {
		t.Errorf("app/.git/HEAD is %q of %q", rest, in)
	}

	n := 1<<30 - all.n
	for _, i := range []int{0, 1, n / 2, n - 1} {
		got, err := review(&late{looks{t.Context(), i}})
		var te *wsfs.TreeError
		if !errors.As(err, &te) || te.Root != ws || te.Why != wsfs.TooSlow || got.Paths != nil || i == n-1 && te.Path != ".claude/skills/big" {
			t.Errorf("late at look %d of %d: %v, with %d control paths", i, n, err, len(got.Paths))
		}
	}
	gone, stop := context.WithCancelCause(t.Context())
	bye := errors.New("bye")
	stop(bye)
	if _, err := review(gone); err != bye {
		t.Errorf("nobody waits: %v", err)
	}
}
