package githistory

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/depreport"
)

// gits puts a git first in PATH that logs what it runs, and first does what script says. calls is what report made of it since the last call:
// a line for each git, and the lines that each git which gives objects was asked.
func (b *box) gits(script string) (calls func() []string) {
	b.t.Helper()
	git, err := exec.LookPath("git")
	b.no(err)
	dir := b.t.TempDir()
	log := filepath.Join(dir, "log")
	b.no(os.WriteFile(filepath.Join(dir, "git"), []byte(`#!/bin/sh
echo "$GIT_OBJECT_DIRECTORY $*" >> '`+log+`'
`+script+`
case "$*" in
*"cat-file --batch"|*"cat-file --batch-check") tee -a '`+log+`' | '`+git+`' "$@" ;;
*) exec '`+git+`' "$@" ;;
esac
`), 0o755))
	path := os.Getenv("PATH")
	return func() []string {
		b.t.Setenv("PATH", dir+":"+path)
		defer b.t.Setenv("PATH", path)
		b.no(os.WriteFile(log, nil, 0o644))
		b.report()
		s, err := os.ReadFile(log)
		b.no(err)
		return strings.Split(strings.TrimSuffix(string(s), "\n"), "\n")
	}
}

// count is how many of l have text in them.
func count(l []string, text string) (n int) {
	for _, s := range l {
		if strings.Contains(s, text) {
			n++
		}
	}
	return n
}

// #964: a pack that git needs too long for takes only its own repo with it, and only once, though the base has it too. A small repo is read
// first, and a run ends by itself before systemd ends it, with an answer.
func TestRunTime(t *testing.T) {
	b := newBox(t)
	b.repo("a")
	b.repo("b")
	b.repo("small")
	b.git("a", "gc", "-q")
	b.git("b", "gc", "-q")
	b.reviewed()
	b.commit("a", "x", "x\n")
	id := b.commit("small", "x", "x\n")
	small := lists("small/.git", 0, "", 1, b.says("small", id, added("x", "x\n")), 0)

	calls := b.gits("")()
	first := func(text string) int {
		return slices.IndexFunc(calls, func(s string) bool { return strings.Contains(s, text) })
	}
	if n := count(calls, "index-pack"); n != 2 || first("small/.git/objects cat-file --batch-all") > first("index-pack") {
		t.Errorf("%d checks of two packs that the base has too:\n%s", n, strings.Join(calls, "\n"))
	}

	lower(t, &gitTime, time.Second)
	run := b.gits(`case "$*" in *index-pack*) exec sleep 60 ;; esac`)
	if n := count(run(), "index-pack"); n != 2 {
		t.Errorf("%d checks of two packs, which git needs too long for", n)
	}
	slow := func(lines int, want ...string) {
		t.Helper()
		h, said := b.report()
		shows(t, h, 0, want...)
		if n := strings.Count(said, "snapshot "); n != lines {
			t.Errorf("%d lines of the log are about the snapshot, want %d:\n%s", n, lines, said)
		}
	}
	unread := []string{"== a/.git unread: git \n", "== b/.git unread: git \n", "== small/.git unread: git \n"}
	gitTime = 2 * time.Minute
	lower(t, &checkTime, 0)
	slow(3, unread...)
	checkTime = time.Hour
	lower(t, &readTime, 0)
	slow(1, unread...) // one try, and not one for each repo
	readTime = time.Hour
	slow(0, lists("a/.git", 0, "", 1, b.says("a", b.git("a", "rev-parse", "HEAD"), added("x", "x\n")), 0), lists("b/.git", 0, "", 0, "", 0), small)
	lower(t, &textTime, 0)
	h, _ := b.report()
	if a, s := h.Dirs[0], h.Dirs[2]; a.Other.Commits != 1 || s.Other.Commits != 1 || a.Other.Text+s.Other.Text != "" || !slices.Equal(s.Left, []depreport.LeftOut{{OID: id}}) {
		t.Errorf("with no time for a text: %+v and %+v", a, s)
	}
}

// #964: the page has the commits of all repos in one order. git starts anew for each repo, and not for each commit.
func TestGitStarts(t *testing.T) {
	const repos, commits = 6, 6
	b := newBox(t)
	name := func(i int) string { return fmt.Sprintf("r%02d", i) }
	for i := range repos {
		b.repo(name(i))
	}
	b.reviewed()
	for c := range commits {
		for i := range repos {
			b.commit(name(i), "f", fmt.Sprintln(c))
		}
	}
	for i := range repos { // half of them hidden
		b.git(name(i), "reset", "-q", "--hard", fmt.Sprint("HEAD~", commits/2))
	}
	calls := b.gits("")()
	if n := count(calls, "cat-file --batch") - count(calls, "cat-file --batch-all"); n == 0 || n > repos*2*4 { // two for what is new, what is staged, and each list
		t.Errorf("%d gits give the objects of %d repos", n, repos)
	}
}

// #964: once nothing more can show, no more is read of the commits that a branch reaches.
func TestNothingFits(t *testing.T) {
	const commits = 200
	b := newBox(t)
	b.repo("")
	b.reviewed()
	b.chain("", "main", commits, 1)
	run := b.gits("")
	for _, c := range []struct{ room, most, lines int }{ // one line for each commit to put them in order, and then a few for each one that it tries
		{500, 10, 150},    // no text fits, so the ten newest
		{5000, 1000, 250}, // those that fit, and the next one
	} {
		lower(t, &maxText, 1<<20+c.room)
		lower(t, &maxShown, c.most)
		calls := run()
		if n := len(calls); n < commits || n > commits+c.lines {
			t.Errorf("%d lines for %d commits with room for %d bytes:\n%s", n, commits, c.room, strings.Join(calls, "\n"))
		}
	}
}
