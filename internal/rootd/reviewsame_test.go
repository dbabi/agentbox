package rootd

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/shown"
	"agentbox/internal/wsfs"
)

// sameRig is a refRig whose agent pushed the commit y of project app to a branch too, and left a clone of it in its workspace.
type sameRig struct {
	*refRig
	y string // the subject of the branch
}

func newSameRig(t *testing.T, files map[string]string) *sameRig {
	t.Helper()
	r := &sameRig{refRig: newRefRig(t)}
	must(t, os.Remove(filepath.Join(r.ws, "a.txt")))
	maps.Copy(r.oids, commitsIn(t, r.dir, made{name: "root"}, made{name: "y", parents: []string{"root"}, files: files}))
	gitIn(t, r.dir, "update-ref", "refs/heads/root", r.oids["root"])
	r.y = r.push(t, "app", claudeRef+"y", r.oids["y"], r.oids["y"])
	return r
}

// clone leaves a clone at rel in the workspace, with its HEAD at the branch y.
func (r *sameRig) clone(t *testing.T, rel string) (dir string) {
	t.Helper()
	dir = filepath.Join(r.ws, rel)
	gitIn(t, r.ws, "clone", "-q", "-b", "agent/claude/y", r.dir, dir)
	return dir
}

// clears has y reviewed and its clear signed, on December 24.
func (r *sameRig) clears(t *testing.T) {
	t.Helper()
	id := pendingID(t, r.reviewOfRef(t, r.y, nil).pend(""))
	if rep := r.approve(t, id); rep["state"] != "executed" {
		t.Fatalf("the clear of y: %v", rep)
	}
	_, err := r.s.db.Exec(`UPDATE pending SET approved_at=? WHERE id=?`, time.Date(2026, 12, 24, 23, 59, 59, 0, time.UTC).UnixMilli(), id)
	must(t, err)
}

// as is the line on n files in dir that are as in y, which a human has read when.
func (r *sameRig) as(n, when, dir string) string {
	return n + ", the same as at commit " + r.oids["y"] + " of ref:claude/app:refs/heads/agent/claude/y, " + when + ": " + dir + "\n"
}

const onChristmasEve = "cleared on 2026-12-24"

// filesOf is the part of a page with the files that are no control paths, but for the directories: the lines with a count, and the names
// that it shows.
func filesOf(page string) (counts string, names []string) {
	_, page, _ = strings.Cut(page, "== files ==\n")
	page, _, _ = strings.Cut(page, "\n== ")
	for l := range strings.Lines(page) {
		words, name, _ := strings.Cut(strings.TrimSuffix(l, "\n"), ": ")
		switch {
		case strings.HasPrefix(l, "    "), strings.HasPrefix(words, "add directory"):
		case strings.Contains(words, "the same as at commit"):
			counts += l
		default:
			names = append(names, name)
		}
	}
	return counts, names
}

// #959: a file in the workspace that a human has read in the review of a branch, in a work tree whose HEAD stands at its commit, isn't
// shown again: it is one of a count. A signed clear of the branch counts as read, and so does the review that the same command has just
// shown, but for the files whose content that one left out. What differs from the commit by a byte, by its mode or by its name shows, and
// so does each control path. The approval is the same with and without the count, but for the content that no page shows.
func TestReviewSameFiles(t *testing.T) {
	files := map[string]string{"100755 run.sh": "echo run\n", "100644 logo.png": "\x89PNG\r\n\x1a\n", "100644 big.txt": strings.Repeat("0123456789abcde\n", 1<<16) + "!",
		"100644 empty": "", "100644 byte.txt": "one\n", "100644 mode.sh": "echo mode\n", "100644 CLAUDE.md": "be brief\n"}
	for i := range 36 {
		files[fmt.Sprintf("100644 src/%d/f.txt", i)] = fmt.Sprint("file ", i, "\n")
	}
	r := newSameRig(t, files)
	dir := r.clone(t, "website")
	r.put(t, "website/byte.txt", "onE\n")
	must(t, os.Chmod(filepath.Join(dir, "mode.sh"), 0o755))
	r.put(t, "website/new.txt", "file 1\n") // which another path of y has
	differ := []string{"website/byte.txt", "website/mode.sh", "website/new.txt"}
	left := []string{"website/big.txt", "website/byte.txt", "website/logo.png", "website/mode.sh", "website/new.txt"}
	type seen struct {
		head  ReviewHead
		bound map[string]any
	}
	review := func(when, counts string, show []string) seen {
		t.Helper()
		v := r.review(t)
		got, names := filesOf(v.page)
		if show == nil && len(names) == 43 {
			names = nil // all of them
		}
		if got != counts || !slices.Equal(names, show) || !strings.Contains(v.page, "website/CLAUDE.md\n    @@ -0,0 +1,1 @@\n    +be brief\n") {
			t.Errorf("%s: %q and %q, want %q and %q", when, got, names, counts, show)
		}
		p := r.loaded(t, pendingID(t, v.pend(v.head.ControlDigest)))
		r.forget(t)
		return seen{v.head, p.bound}
	}
	same := func(when string, a, b seen, notShown, commits int64) {
		t.Helper()
		if b.head.NotShown != notShown || b.head.HighRisk != notShown || *b.head.Commits != commits {
			t.Errorf("%s, %d files don't show, of %d items, and %d commits are listed, want %d and %d", when, b.head.NotShown, b.head.HighRisk, *b.head.Commits, notShown, commits)
		}
		b.head.NotShown, b.head.HighRisk, b.head.Commits, b.head.Snapshot, b.head.Branches = a.head.NotShown, a.head.HighRisk, a.head.Commits, a.head.Snapshot, a.head.Branches
		b.bound["notShown"], b.bound["highRisk"], b.bound["commits"], b.bound["report"] = a.bound["notShown"], a.bound["highRisk"], a.bound["commits"], a.bound["report"]
		if !reflect.DeepEqual(a.head, b.head) || !reflect.DeepEqual(a.bound, b.bound) || len(a.bound) < 14 {
			t.Errorf("%s:\n%+v\nand without a count\n%+v", when, b, a)
		}
	}
	lower(t, &outMax, 2)
	r.pid = 7
	whole := review("nothing is read", "", nil)
	vy := r.reviewOfRef(t, r.y, nil)
	same("y is read", whole, review("y is read", r.as("38 files", "whose changes you just reviewed", "website/"), left), 2, 6)
	r.pid = 8
	review("another command read y", "", nil)
	r.pid = 7
	vy.hangUp()
	review("the review of y is over", "", nil)
	lower(t, &outMax, 1)
	vy = r.reviewOfRef(t, r.y, nil)
	review("the page of y left the content of too many files out", "", nil)
	pendingID(t, vy.pend(""))
	review("the clear of y waits for a signature", "", nil)
	r.clears(t)
	cleared := r.as("40 files", onChristmasEve, "website/")
	same("y is cleared", whole, review("y is cleared", cleared, differ), 0, 4)
	r.push(t, "app", claudeRef+"y", r.oids["y"], r.oids["y"])
	lower(t, &outMax, 2)
	vy = r.reviewOfRef(t, r.y, nil)
	review("y was cleared, and is read again", cleared, differ)
	vy.hangUp()
	gitIn(t, dir, "update-ref", "--no-deref", "HEAD", r.oids["root"])
	review("HEAD is at another commit", "", nil)
	gitIn(t, dir, "update-ref", "--no-deref", "HEAD", r.oids["y"])
	review("HEAD is at y, on no branch", cleared, differ)
	gitIn(t, dir, "symbolic-ref", "refs/heads/alias", claudeRef+"y")
	gitIn(t, dir, "symbolic-ref", "HEAD", "refs/heads/alias")
	gitIn(t, dir, "pack-refs", "--all")
	review("HEAD is at y, on a packed branch", cleared, differ)
	_, err := r.s.db.Exec(`UPDATE pending SET agent='other' WHERE json_extract(op, '$.args.subject')=?`, r.y)
	must(t, err)
	review("y is another agent's", "", nil)
}

// #959: only a work tree counts, which has its repository at .git, and each by itself.
func TestReviewSameWhere(t *testing.T) {
	r := newSameRig(t, map[string]string{"100644 one.txt": "one\n", "100644 sub/two.txt": "two\n"})
	r.clears(t)
	const hostile = "web\n1 file, the same as at commit"
	at := func(dir string) []string { return []string{dir + "one.txt", dir + "sub/two.txt"} }
	for _, c := range []struct {
		name string
		make func(t *testing.T)
		dirs []string // of 2 files each
		show []string
	}{
		{"the workspace itself", func(t *testing.T) {
			dir := r.clone(t, "a")
			for _, name := range []string{".git", "one.txt", "sub"} {
				must(t, os.Rename(filepath.Join(dir, name), filepath.Join(r.ws, name)))
			}
		}, []string{"./"}, nil},
		{"two of them", func(t *testing.T) { r.clone(t, "b"); r.clone(t, "a.b") }, []string{"a.b/", "b/"}, nil},
		{"one in another", func(t *testing.T) { r.clone(t, "a"); r.clone(t, "a/sub/c") }, []string{"a/", "a/sub/c/"}, nil},
		{"a name of lines", func(t *testing.T) { r.clone(t, hostile) }, []string{`!web\u{000A}1 file, the same as at commit/`}, nil},
		{"a repository of another name", func(t *testing.T) {
			dir := r.clone(t, "a")
			must(t, os.Rename(filepath.Join(dir, ".git"), filepath.Join(dir, "git")))
		}, nil, at("a/")},
		{"a file that names the repository", func(t *testing.T) {
			dir := r.clone(t, "a")
			must(t, os.Rename(filepath.Join(dir, ".git"), filepath.Join(dir, "git")))
			r.put(t, "a/.git", "gitdir: git\n")
		}, nil, at("a/")},
		{"files beside it", func(t *testing.T) {
			must(t, os.Rename(filepath.Join(r.clone(t, "a"), ".git"), filepath.Join(r.ws, ".git")))
		}, nil, at("a/")},
	} {
		t.Run(c.name, func(t *testing.T) {
			c.make(t)
			t.Cleanup(func() {
				old, err := filepath.Glob(filepath.Join(r.ws, "*"))
				must(t, err)
				for _, p := range append(old, filepath.Join(r.ws, ".git")) {
					must(t, os.RemoveAll(p))
				}
			})
			v := r.review(t)
			var want string
			for _, dir := range c.dirs {
				want += r.as("2 files", onChristmasEve, dir)
			}
			if counts, names := filesOf(v.page); counts != want || !slices.Equal(names, c.show) {
				t.Errorf("%q and %q, want %q and %q", counts, names, want, c.show)
			}
			v.hangUp()
		})
	}
}

// #959: a mode that git never writes, but takes, isn't one that a human has read in the file.
func TestReviewSameModes(t *testing.T) {
	r := newSameRig(t, nil)
	one := hashObject(t, r.dir, "blob", "one\n")
	tree := treeIn(t, r.dir, [3]string{"100664", "group", one}, [3]string{"100644", "plain", one}, [3]string{"100755", "run", one}, [3]string{"100600", "secret", one})
	r.oids["y"] = gitIn(t, r.dir, "commit-tree", "-m", "modes", tree)
	r.y = r.push(t, "app", claudeRef+"y", r.oids["y"], r.oids["y"])
	r.clears(t)
	dir := r.clone(t, "a")
	must(t, os.Chmod(filepath.Join(dir, "group"), 0o664), os.Chmod(filepath.Join(dir, "secret"), 0o600))
	v := r.review(t)
	defer v.hangUp()
	if counts, names := filesOf(v.page); counts != r.as("2 files", onChristmasEve, "a/") || !slices.Equal(names, []string{"a/group", "a/secret"}) {
		t.Errorf("%q and %q", counts, names)
	}
}

// #959: the files of the count need no room on the page, and none is counted that didn't change since the clear of the workspace. The part
// on what changed since the last review has a count of its own.
func TestReviewSameRoom(t *testing.T) {
	files := map[string]string{}
	for i := range 9 {
		files[fmt.Sprintf("100644 %d.txt", i)] = strings.Repeat(fmt.Sprint(i, "\n"), 500)
	}
	r := newSameRig(t, files)
	r.clears(t)
	dir := r.clone(t, "a")
	r.put(t, "a/0.txt", "old\n")
	r.put(t, "a/1.txt", "old\n")
	lower(t, &reviewText, 1<<12)
	if v := r.review(t); v.head.NotShown != 0 || !strings.Contains(v.page, r.as("7 files", onChristmasEve, "a/")) {
		t.Errorf("%d files don't show:\n%s", v.head.NotShown, v.page)
	}
	reviewText = 1 << 20
	r.baseline(t)
	r.put(t, "a/3b.txt", files["100644 3.txt"]) // the bytes of a file that didn't change, which comes right before it
	must(t, os.WriteFile(filepath.Join(dir, "0.txt"), []byte(files["100644 0.txt"]), 0o644))
	first := r.review(t)
	id := pendingID(t, first.pend(first.head.ControlDigest))
	moveTo(t, r.s.db, id, "refused")
	must(t, os.WriteFile(filepath.Join(dir, "1.txt"), []byte(files["100644 1.txt"]), 0o644))
	r.put(t, "a/2.txt", "new\n")
	v := r.review(t)
	since, all, _ := strings.Cut(v.page, "== tainted branches")
	if _, lines, _ := strings.Cut(since, " ==\n"); lines != r.as("1 file", onChristmasEve, "a/")+"change: a/2.txt\n    @@ -1,500 +1,1 @@\n"+strings.Repeat("    -2\n", 500)+"    +new\n" {
		t.Errorf("since the last review:\n%s", since)
	}
	if counts, names := filesOf(all); counts != r.as("2 files", onChristmasEve, "a/") || !slices.Equal(names, []string{"a/2.txt", "a/3b.txt"}) || v.head.Changed != 3 || v.head.Added != 1 {
		t.Errorf("since the clear: %q and %q, %d changed and %d added", counts, names, v.head.Changed, v.head.Added)
	}
}

// #959: what agentbox-git doesn't say in time, or says wrong, shows. The review ends as it would without it.
func TestReviewSameGitFails(t *testing.T) {
	r := newSameRig(t, map[string]string{"100644 1.txt": "one\n", "100644 2.txt": "two\n", "100644 3.txt": "three\n", "100644 4.txt": "four\n"})
	r.clears(t)
	r.clone(t, "a")
	all := []string{"a/1.txt", "a/2.txt", "a/3.txt", "a/4.txt"}
	silent := func(t *testing.T) []byte { <-t.Context().Done(); return nil }
	for _, c := range []struct {
		name   string
		call   string // the one that goes wrong, of the calls for what a workspace has of y
		nth    int    // on the connection
		answer func(t *testing.T) []byte
		counts string
		show   []string
	}{
		{"no answer to the list", "ref.files", 1, silent, "", all},
		{"no list", "ref.files", 1, func(*testing.T) []byte { return nil }, "", all},
		{"an error for a list", "ref.files", 1, func(*testing.T) []byte { return []byte(`{"ok":false,"error":"no"}` + "\n") }, "", all},
		{"no answer to a file", "ref.blob", 4, silent, r.as("2 files", onChristmasEve, "a/"), all[2:]},
		{"the end at a file", "ref.blob", 4, func(*testing.T) []byte { return nil }, r.as("2 files", onChristmasEve, "a/"), all[2:]},
		{"another file's content", "ref.blob", 3, func(*testing.T) []byte { return []byte(`{"ok":true,"size":4,"data":"b25lCg=="}` + "\n") }, r.as("3 files", onChristmasEve, "a/"), all[1:2]},
	} {
		t.Run(c.name, func(t *testing.T) {
			var wrong atomic.Bool
			gitVia(t, func(asked map[string]any, answer []byte) []byte {
				if asked["call"] == c.call && asked["nth"] == c.nth {
					wrong.Store(true)
					return c.answer(t)
				}
				return answer
			})
			wait := sameWait
			if strings.HasPrefix(c.name, "no answer") {
				wait = time.Second
			}
			runsOut(t, &sameWait, wait, func() bool {
				began := time.Now()
				v := r.review(t)
				defer v.hangUp()
				came := wrong.Load()
				if counts, names := filesOf(v.page); came && (counts != c.counts || !slices.Equal(names, c.show) || time.Since(began) > 30*time.Second) {
					t.Errorf("%q and %q after %s, want %q and %q", counts, names, time.Since(began), c.counts, c.show)
				}
				return came
			})
		})
	}
	t.Run("all of them", func(t *testing.T) {
		var ends atomic.Int32
		gitVia(t, func(asked map[string]any, answer []byte) []byte {
			if last, over := asked["closed"].(map[string]any); over && last["call"] == "ref.blob" {
				ends.Add(1)
			}
			return answer
		})
		v := r.review(t)
		if counts, names := filesOf(v.page); counts != r.as("4 files", onChristmasEve, "a/") || names != nil {
			t.Errorf("%q and %q", counts, names)
		}
		waitFor(t, func() bool { return ends.Load() == 1 }) // the review is open still
		v.hangUp()
	})
	t.Run("no agentbox-git", func(t *testing.T) {
		lower(t, &svcDir, sockDir(t))
		v := r.review(t)
		if counts, names := filesOf(v.page); counts != "" || !slices.Equal(names, all) {
			t.Errorf("%q and %q", counts, names)
		}
		v.hangUp()
	})
}

// #959: a file with anything out of the ordinary shows, whatever its bytes are. agentbox-git isn't even asked.
func TestAsRead(t *testing.T) {
	r := &reading{owner: [2]uint32{2003, 2003}}
	r.inCommit = map[string]sameFile{"a": {&sameTree{}, 0o644, ids.New(ids.Snap)}, "run": {&sameTree{}, 0o755, ids.New(ids.Snap)}}
	of := func(mode fs.FileMode, change ...func(*meta)) *meta {
		m := &meta{Mode: mode, UID: 2003, GID: 2003}
		for _, f := range change {
			f(m)
		}
		return m
	}
	for _, c := range []struct {
		name string
		j    job
		m    *meta
		sum  string
	}{
		{"not in the commit", job{rel: "b"}, of(0), "sum"},
		{"unread", job{rel: "a"}, of(0o644), ""},
		{"executable", job{rel: "a"}, of(0o755), "sum"},
		{"not executable", job{rel: "run"}, of(0o644), "sum"},
		{"the group can write", job{rel: "a"}, of(0o664), "sum"},
		{"setuid", job{rel: "run"}, of(0o755 | fs.ModeSetuid), "sum"},
		{"another user's", job{rel: "a"}, of(0o644, func(m *meta) { m.UID = 0 }), "sum"},
		{"another group's", job{rel: "a"}, of(0o644, func(m *meta) { m.GID = 0 }), "sum"},
		{"an attribute", job{rel: "a"}, of(0o644, func(m *meta) { m.Attrs = []shown.Attribute{{}} }), "sum"},
		{"turned into another", job{rel: "a", turned: asBefore + 1}, of(0o644), "sum"},
	} {
		if r.asRead(&c.j, c.m, c.sum) != nil {
			t.Errorf("%s: it counts as read", c.name)
		}
	}
}

// #959: the line of a count takes room as any other does: a task can leave a work tree in each of many directories.
func TestReviewSameLine(t *testing.T) {
	const line = "3 files, the same as at commit c of b, read: a/\n"
	for room, want := range map[int][]string{len(line) + 64: {line}, len(line) + 63: nil} {
		r := &reading{l: &wsfs.Limit{Lines: room}}
		r.sameTrees = []*sameTree{{dir: "a", at: "commit c of b, read", files: 3}}
		if err := r.finish(""); strings.Contains(fmt.Sprint(err), wsfs.TooLong) != (want == nil) || !slices.Equal(r.page.same, want) {
			t.Errorf("%d bytes of room: %q, %v", room, r.page.same, err)
		}
	}
}
