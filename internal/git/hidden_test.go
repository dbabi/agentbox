package git

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// object writes an object of kind with body text into the repo at dir, and returns its id.
func object(t *testing.T, dir, kind, text string) string {
	t.Helper()
	c := exec.Command("git", "-C", dir, "hash-object", "-w", "-t", kind, "--stdin")
	c.Env, c.Stdin = Env(), strings.NewReader(text)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object: %v\n%s", err, out)
	}
	return strings.TrimSpace(string(out))
}

// treeOf is the text of a tree with one entry.
func treeOf(t *testing.T, mode, name, id string) string {
	t.Helper()
	raw, err := hex.DecodeString(id)
	if err != nil {
		t.Fatal(err)
	}
	return mode + " " + name + "\x00" + string(raw)
}

// packed runs git pack-objects in w: args are its options, and in what it reads.
func packed(t *testing.T, w string, in []string, args ...string) string {
	t.Helper()
	c := exec.Command("git", append([]string{"-C", w, "pack-objects", "--stdout", "-q"}, args...)...)
	c.Env = Env()
	if len(in) > 0 {
		c.Stdin = strings.NewReader(strings.Join(in, "\n") + "\n")
	}
	out, err := c.Output()
	if err != nil {
		t.Fatalf("pack-objects: %v", err)
	}
	return string(out)
}

// pushRaw sends the box a push made by hand: a new branch at each tip, the commits whose history the pusher cut, and the
// pack as it is. It returns the reply, with what the hook printed.
func pushRaw(t *testing.T, b *httpBox, pack string, tips map[string]string, cut ...string) string {
	t.Helper()
	body, caps := "", "\x00report-status side-band-64k"
	for _, id := range cut {
		body += pkt("shallow " + id)
	}
	for _, name := range []string{"x", "y"} {
		if tips[name] != "" {
			body += pkt(strings.Repeat("0", 40) + " " + tips[name] + " refs/heads/agent/claude/" + name + caps)
			caps = ""
		}
	}
	r, err := httpClient.Post(b.url+"/app/git-receive-pack", "application/x-git-receive-pack-request", strings.NewReader(body+"0000"+pack))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	out, err := io.ReadAll(r.Body)
	if err != nil || r.StatusCode != 200 {
		t.Fatalf("the push: %d %v %s", r.StatusCode, err, out)
	}
	// each packet of the reply has its length and its band before its text, and can end inside a word
	text := ""
	for rest := string(out); len(rest) > 4; {
		n, err := strconv.ParseUint(rest[:4], 16, 16)
		if err != nil || n < 5 || int(n) > len(rest) {
			t.Fatalf("the push's reply: %q", out)
		}
		text, rest = text+rest[5:n], rest[n:]
	}
	return text
}

// A push can hold objects that none of its branches show. Git would keep them and serve each by its id, so the hook
// refuses the push, and none of it stays. The same push without the hidden object goes through.
func TestHookHiddenObjects(t *testing.T) {
	for _, c := range []struct {
		label string
		push  func(t *testing.T, w, base string) (hidden string, pack []string, tips map[string]string)
	}{
		{"a file beside a commit", func(t *testing.T, w, base string) (string, []string, map[string]string) {
			next := commit(t, w, "b.txt", "b\n")
			return object(t, w, "blob", "a note\n"), newObjects(t, w, next, base), map[string]string{"x": next}
		}},
		{"a commit beside a commit", func(t *testing.T, w, base string) (string, []string, map[string]string) {
			next := commit(t, w, "b.txt", "b\n")
			return gitIn(t, w, "commit-tree", "-p", base, "-m", "a note", base+"^{tree}"), newObjects(t, w, next, base), map[string]string{"x": next}
		}},
		{"a tag of the pushed commit", func(t *testing.T, w, base string) (string, []string, map[string]string) {
			next := commit(t, w, "b.txt", "b\n")
			return object(t, w, "tag", "object "+next+"\ntype commit\ntag note\ntagger t <t@t> 1 +0000\n\na note\n"), newObjects(t, w, next, base), map[string]string{"x": next}
		}},
		{"a directory whose files the repo has", func(t *testing.T, w, base string) (string, []string, map[string]string) {
			next := commit(t, w, "b.txt", "b\n")
			return object(t, w, "tree", treeOf(t, "100644", "a note", gitIn(t, w, "rev-parse", base+":a.txt"))), newObjects(t, w, next, base), map[string]string{"x": next}
		}},
		{"a file beside a branch at a commit that the repo has", func(t *testing.T, w, base string) (string, []string, map[string]string) {
			return object(t, w, "blob", "a note\n"), nil, map[string]string{"x": base}
		}},
		{"the commit of a submodule", func(t *testing.T, w, base string) (string, []string, map[string]string) {
			note := gitIn(t, w, "commit-tree", "-m", "a note", base+"^{tree}")
			gitIn(t, w, "update-index", "--add", "--cacheinfo", "160000,"+note+",sub")
			gitIn(t, w, "commit", "-q", "-m", "a submodule")
			next := gitIn(t, w, "rev-parse", "HEAD")
			return note, newObjects(t, w, next, base), map[string]string{"x": next}
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			b, w, repo, base := basedBox(t)
			hidden, pack, tips := c.push(t, w, base)
			before := gitIn(t, repo, "count-objects", "-v")
			out := pushRaw(t, b, packed(t, w, append([]string{hidden}, pack...)), tips)
			if !strings.Contains(out, "ng refs/heads/agent/claude/x pre-receive hook declined") || !strings.Contains(out, "agentbox: pre-receive: the push holds "+hidden+", which is in no commit of its branches") {
				t.Errorf("the push with it: %q", out)
			}
			if rec := denies(t, b, 1)[0]; !strings.Contains(out, "agentbox INVALID_ARGS: ") || rec["code"] != "INVALID_ARGS" || rec["by"] != "git" || !strings.Contains(fmt.Sprint(rec["detail"]), hidden) {
				t.Errorf("its denial: %q, and the record %v", out, rec)
			}
			kept(t, repo, before, append([]string{hidden}, pack...)...)
			if out := pushRaw(t, b, packed(t, w, pack), tips); !strings.Contains(out, "ok refs/heads/agent/claude/x") {
				t.Errorf("the push without it: %q", out)
			}
			if got := gitIn(t, repo, "rev-parse", "refs/heads/agent/claude/x"); got != tips["x"] {
				t.Errorf("the branch is at %s", got)
			}
		})
	}
}

// Git itself refuses a branch at anything but a commit, but only after the hook: the push's objects would stay. One whose
// history the pusher cut never gets past the hook's own list of commits, which misses the parent.
func TestHookOddTips(t *testing.T) {
	b, w, repo, base := basedBox(t)
	next := commit(t, w, "b.txt", "b\n")
	objs := newObjects(t, w, next, base)
	tag := object(t, w, "tag", "object "+next+"\ntype commit\ntag note\ntagger t <t@t> 1 +0000\n\na note\n")
	outer := object(t, w, "tag", "object "+tag+"\ntype tag\ntag outer\ntagger t <t@t> 1 +0000\n\na note\n")
	blob := object(t, w, "blob", "a note\n")
	tree := object(t, w, "tree", treeOf(t, "100644", "a note", blob))
	other := gitIn(t, w, "commit-tree", "-p", base, "-m", "a note", tree)
	cut := object(t, w, "commit", "tree "+gitIn(t, w, "rev-parse", base+"^{tree}")+"\nparent "+strings.Repeat("ab", 20)+
		"\nauthor t <t@t> 1 +0000\ncommitter t <t@t> 1 +0000\n\na note\n")
	const declined, unpacker, shallow = "pre-receive hook declined", "unpacker error", "shallow update not allowed"
	for _, c := range []struct {
		label string
		pack  []string
		tips  map[string]string
		cut   []string
		says  map[string]string
		odd   string
	}{
		{"a branch at a tag", append(slices.Clone(objs), tag), map[string]string{"x": tag}, nil, map[string]string{"x": declined}, "tag " + tag},
		{"a branch at a tag of a tag", append(slices.Clone(objs), tag, outer), map[string]string{"x": outer}, nil, map[string]string{"x": declined}, "tag " + outer},
		{"a branch at a file", []string{blob}, map[string]string{"x": blob}, nil, map[string]string{"x": declined}, "blob " + blob},
		{"a branch at a directory", []string{tree, blob}, map[string]string{"x": tree}, nil, map[string]string{"x": declined}, "tree " + tree},
		{"a branch at a file, beside one at a commit", append(slices.Clone(objs), blob), map[string]string{"x": next, "y": blob}, nil,
			map[string]string{"x": declined, "y": declined}, "blob " + blob},
		{"a second branch that lacks a file", append(slices.Clone(objs), other, tree), map[string]string{"x": next, "y": other}, nil,
			map[string]string{"x": unpacker, "y": unpacker}, ""},
		{"a branch with a cut history", []string{cut}, map[string]string{"x": cut}, []string{cut}, map[string]string{"x": shallow}, ""},
		{"a second branch with a cut history", append(slices.Clone(objs), cut), map[string]string{"x": next, "y": cut}, []string{cut},
			map[string]string{"x": declined, "y": shallow}, ""},
	} {
		before := gitIn(t, repo, "count-objects", "-v")
		out := pushRaw(t, b, packed(t, w, c.pack), c.tips, c.cut...)
		if odd := c.odd != ""; odd != strings.Contains(out, "agentbox: pre-receive: the push has a branch at the "+c.odd+", not at a commit") || odd != strings.Contains(out, "agentbox INVALID_ARGS: ") {
			t.Errorf("%s: %q", c.label, out)
		}
		for name, why := range c.says {
			if !strings.Contains(out, "ng refs/heads/agent/claude/"+name+" "+why) {
				t.Errorf("%s: %q", c.label, out)
			}
		}
		kept(t, repo, before, c.pack...)
	}
	// with its file the second branch is one like any other
	if out := pushRaw(t, b, packed(t, w, append(slices.Clone(objs), other, tree, blob)), map[string]string{"x": next, "y": other}); strings.Count(out, "ok refs/heads/agent/claude/") != 2 {
		t.Errorf("two whole branches: %q", out)
	}
}

// What the repo holds already isn't hidden: the bases that a thin pack leaves out, which git puts back into it, and an
// object that the pusher can't know to be there, also one that a deleted branch left.
func TestHookKnownObjects(t *testing.T) {
	b, w, repo, base := basedBox(t)
	long := strings.Repeat("a line of a long file\n", 2000)
	first := commit(t, w, "long.txt", long)
	if out := pushRaw(t, b, packed(t, w, newObjects(t, w, first, base)), map[string]string{"x": first}); !strings.Contains(out, "ok refs/") {
		t.Fatalf("the first push: %q", out)
	}
	next := commit(t, w, "long.txt", long+"one more\n")
	thin := packed(t, w, []string{next, "^" + first}, "--revs", "--thin")
	c := exec.Command("git", "index-pack", "--stdin")
	c.Dir, c.Env, c.Stdin = work(t, "a.txt", "a\n"), Env(), strings.NewReader(thin)
	if out, err := c.CombinedOutput(); err == nil || !strings.Contains(string(out), "unresolved delta") {
		t.Fatalf("the pack isn't thin: %v %s", err, out)
	}
	if out := pushRaw(t, b, thin, map[string]string{"y": next}); !strings.Contains(out, "ok refs/heads/agent/claude/y") {
		t.Errorf("a thin pack: %q", out)
	}
	gitIn(t, repo, "update-ref", "-d", "refs/heads/agent/claude/x")
	gitIn(t, repo, "update-ref", "-d", "refs/heads/agent/claude/y")
	last := gitIn(t, w, "commit-tree", "-p", base, "-m", "beside", base+"^{tree}")
	if out := pushRaw(t, b, packed(t, w, append(newObjects(t, w, next, ""), last)), map[string]string{"x": last}); !strings.Contains(out, "ok refs/heads/agent/claude/x") {
		t.Errorf("a push that brings a deleted branch's objects again: %q", out)
	}
}

// The hook asks the repo about each object that no branch shows, not only about the first one: here the repo has that one.
func TestHookHiddenAfterKnown(t *testing.T) {
	b, w, repo, base := basedBox(t)
	next := commit(t, w, "b.txt", "b\n")
	objs, known, hidden := newObjects(t, w, next, base), gitIn(t, w, "rev-parse", base+":a.txt"), ""
	for i := 1; hidden <= known; i++ { // git lists a pack's objects by their ids
		hidden = object(t, w, "blob", strings.Repeat("a note\n", i))
	}
	before := gitIn(t, repo, "count-objects", "-v")
	out := pushRaw(t, b, packed(t, w, append([]string{known, hidden}, objs...)), map[string]string{"x": next})
	if !strings.Contains(out, "agentbox: pre-receive: the push holds "+hidden+", which is in no commit of its branches") {
		t.Errorf("%q", out)
	}
	kept(t, repo, before, append(objs, hidden)...)
}

// A push whose objects can't be listed is refused, and so is one for which the git that knows the repo's own objects dies.
func TestHookListFails(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	b := newPushBox(t, 1<<20, "")
	w := work(t, "a.txt", "a\n")
	if out, err := b.push(w, "refs/heads/agent/claude/x"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	update := strings.Repeat("0", 40) + " " + gitIn(t, w, "rev-parse", "HEAD") + " refs/heads/agent/claude/y\n"
	q := t.TempDir() // a quarantine with one file, which no commit holds
	c := exec.Command("git", "-C", w, "hash-object", "-w", "--stdin")
	c.Env, c.Stdin = append(Env(), "GIT_OBJECT_DIRECTORY="+q), strings.NewReader("a note\n")
	id, err := c.Output()
	if err != nil {
		t.Fatal(err)
	}
	t.Chdir(b.bare)
	bin := t.TempDir()
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	const unlisted = "agentbox: pre-receive: the pushed objects can't be listed: "
	for _, c := range []struct{ label, quarantine, does, want string }{
		{"no quarantine", "", "", ""},
		{"a quarantine that is gone", filepath.Join(q, "gone"), "", unlisted + "exit status 128\n"},
		{"one hidden file", q, "", "agentbox: pre-receive: the push holds " + strings.TrimSpace(string(id)) + ", which is in no commit of its branches\n"},
		{"the second git reads the ids and dies", q, "cat >/dev/null; exit 3", unlisted + "exit status 3\n"},
		{"the second git is killed", q, "cat >/dev/null; kill -9 $$", unlisted + "signal: killed\n"},
	} {
		sh := "#!/bin/sh\ncase \"$*\" in *--batch-all-objects*) ;; *--batch-check=*) " + c.does + ";; esac\nexec '" + git + "' \"$@\"\n"
		if c.does == "" {
			sh = "#!/bin/sh\nexec '" + git + "' \"$@\"\n"
		}
		if err := os.WriteFile(filepath.Join(bin, "git"), []byte(sh), 0o755); err != nil {
			t.Fatal(err)
		}
		var stdout, stderr strings.Builder
		code := Hook(strings.NewReader(update), &stdout, &stderr,
			func(k string) string {
				return map[string]string{HookEnv: b.req, "GIT_QUARANTINE_PATH": c.quarantine}[k]
			}, time.Now())
		if (code == 0) != (c.want == "") || stderr.String() != c.want || strings.HasPrefix(stdout.String(), "agentbox INVALID_ARGS: ") != (c.label == "one hidden file") {
			t.Errorf("%s: %d %q %q", c.label, code, stdout.String(), stderr.String())
		}
	}
}

// Whatever a git client pushes goes through: it sends no object that its branches don't show.
func TestHookHonestPushes(t *testing.T) {
	b, w, repo, _ := basedBox(t)
	gitIn(t, w, "remote", "add", "box", b.url+"/app")
	push := func(label string, refs ...string) {
		t.Helper()
		if out, err := gitTry(w, []string{"GIT_TERMINAL_PROMPT=0"}, append([]string{"push", "box"}, refs...)...); err != nil {
			t.Fatalf("%s: %v\n%s", label, err, out)
		}
	}
	at := func(name string) string { return gitIn(t, repo, "rev-parse", "refs/heads/agent/claude/"+name) }
	long := strings.Repeat("a line of a long file\n", 2000)
	old := commit(t, w, "long.txt", long)
	push("a first branch", "HEAD:refs/heads/agent/claude/x")
	commit(t, w, "long.txt", long+"one more\n")
	push("a change of a long file", "HEAD:refs/heads/agent/claude/x")
	gitIn(t, w, "mv", "long.txt", "b.txt")
	gitIn(t, w, "commit", "-q", "-m", "a new name")
	push("a new name", "HEAD:refs/heads/agent/claude/x")
	gitIn(t, w, "checkout", "-q", old, "--", "long.txt")
	gitIn(t, w, "commit", "-q", "-m", "the old file again")
	push("an old file again", "HEAD:refs/heads/agent/claude/x")
	gitIn(t, w, "commit", "-q", "--allow-empty", "-m", "nothing")
	push("a commit that changes nothing", "HEAD:refs/heads/agent/claude/x")
	push("a branch at an old commit", old+":refs/heads/agent/claude/y")
	gitIn(t, w, "checkout", "-q", "-b", "side", old)
	commit(t, w, "side.txt", "side\n")
	gitIn(t, w, "merge", "-q", "-m", "a merge", "main")
	push("a merge", "HEAD:refs/heads/agent/claude/side")
	gitIn(t, w, "commit", "-q", "--amend", "-m", "the merge again")
	push("a branch that moves back and on", "+HEAD:refs/heads/agent/claude/side")
	gone := at("side")
	push("a deleted branch", ":refs/heads/agent/claude/side")
	push("the commit of a deleted branch, and one more deleted", gone+":refs/heads/agent/claude/again", ":refs/heads/agent/claude/y")
	gitIn(t, w, "update-index", "--add", "--cacheinfo", "160000,"+strings.Repeat("ab", 20)+",sub")
	gitIn(t, w, "commit", "-q", "-m", "a submodule")
	push("a submodule whose commit the repo lacks", "HEAD:refs/heads/agent/claude/x", "+main:refs/heads/agent/claude/again")
	if got := at("x"); got != gitIn(t, w, "rev-parse", "HEAD") {
		t.Errorf("x is at %s", got)
	}
	// a clone without the history
	d := filepath.Join(t.TempDir(), "shallow")
	if out, err := gitTry(t.TempDir(), []string{"GIT_TERMINAL_PROMPT=0"}, "clone", "-q", "--depth", "1", "-b", "agent/claude/again", b.url+"/app", d); err != nil {
		t.Fatalf("a shallow clone: %v\n%s", err, out)
	}
	tip := commit(t, d, "c.txt", "c\n")
	if out, err := gitTry(d, []string{"GIT_TERMINAL_PROMPT=0"}, "push", "origin", "HEAD:refs/heads/agent/claude/again"); err != nil || at("again") != tip {
		t.Errorf("a push from a shallow clone: %v\n%s", err, out)
	}
}

// Git writes a push's certificate into the repo before it runs the hook, so the service refuses one before it runs git.
func TestServePushCert(t *testing.T) {
	b := newHTTPBox(t)
	repo := Repo(b.s.Root, "claude", "app")
	w := work(t, "a.txt", "a\n")
	tip := gitIn(t, w, "rev-parse", "HEAD")
	head := pkt("push-cert\x00report-status\n") + pkt("certificate version 0.1\n") + pkt("pusher a note 1 +0000\n") + pkt("nonce x\n") + pkt("\n") +
		pkt(strings.Repeat("0", 40)+" "+tip+" refs/heads/agent/claude/x\n") + pkt("-----BEGIN PGP SIGNATURE-----\n") + pkt("push-cert-end\n") + "0000"
	r, err := httpClient.Post(b.url+"/app/git-receive-pack", "application/x-git-receive-pack-request", strings.NewReader(head+packed(t, w, newObjects(t, w, tip, ""))))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if out, _ := io.ReadAll(r.Body); r.StatusCode != 400 || string(out) != "agentbox-git: signed pushes are not taken here\n" {
		t.Errorf("%d %q", r.StatusCode, out)
	}
	noObjects(t, repo, "refs/heads/agent/claude/x", "a push with a certificate")
	if left, err := os.ReadDir(filepath.Join(b.s.Root, ".spool")); err != nil || len(left) != 0 {
		t.Errorf("the spool dir: %v %v", left, err)
	}
	line := strings.Repeat("0", 40) + " " + tip + " "
	for head, want := range map[string]error{
		pkt("push-cert") + "0000":                              errPushCert,
		pkt(line+"refs/heads/x\n") + pkt("push-cert\n"):        errPushCert,
		pkt("shallow "+tip) + pkt("push-cert\x00x\n") + "0000": errPushCert,
		pkt(line+"push-cert\n") + "0000":                       nil,
		pkt("push-cert-end\n") + "0000":                        nil,
		pkt(line+"refs/heads/x\n") + "0000" + pkt("push-cert"): nil,
	} {
		if _, err := readHead(strings.NewReader(head)); !errors.Is(err, want) {
			t.Errorf("%q: %v", head, err)
		}
	}
}

// basedBox is a box whose app has the branch agent/claude/base, with the work tree w that it came from.
func basedBox(t *testing.T) (b *httpBox, w, repo, base string) {
	t.Helper()
	b, w = newHTTPBox(t), work(t, "a.txt", "a\n")
	repo, base = Repo(b.s.Root, "claude", "app"), gitIn(t, w, "rev-parse", "HEAD")
	gitIn(t, w, "push", "-q", b.url+"/app", "HEAD:refs/heads/agent/claude/base")
	return b, w, repo, base
}

// newObjects lists what tip reaches in w and base doesn't.
func newObjects(t *testing.T, w, tip, base string) []string {
	t.Helper()
	args := []string{"rev-list", "--objects", "--no-object-names", tip}
	if base != "" {
		args = append(args, "^"+base)
	}
	return strings.Fields(gitIn(t, w, args...))
}

// kept fails t if a refused push left anything in repo: one of ids, any other object since before, a branch x or y, or
// its quarantine.
func kept(t *testing.T, repo, before string, ids ...string) {
	t.Helper()
	for _, id := range ids {
		if _, err := gitTry(repo, nil, "cat-file", "-e", id); err == nil {
			t.Errorf("%s is in the repo", id)
		}
	}
	if after := gitIn(t, repo, "count-objects", "-v"); after != before {
		t.Errorf("the repo held\n%s\nand now\n%s", before, after)
	}
	if refs := gitIn(t, repo, "for-each-ref", "--format=%(refname)"); refs != "refs/heads/agent/claude/base" {
		t.Errorf("the branches are %q", refs)
	}
	if q, _ := filepath.Glob(filepath.Join(repo, "objects", "*incoming-*")); len(q) != 0 {
		t.Errorf("a quarantine is left: %v", q)
	}
}
