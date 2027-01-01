package attach

import (
	"bytes"
	"compress/flate"
	"compress/zlib"
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/adler32"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/broker/brokertest"
	"agentbox/internal/procedural"
	"agentbox/internal/task"
	"agentbox/internal/wsfs"

	_ "modernc.org/sqlite"
)

const (
	access  = "gate-oauth-at-access-AAAAAAAAAAAAAAAAAAAA"
	refresh = "gate-oauth-rt-refresh-BBBBBBBBBBBBBBBBBBB"
)

func creds(t *testing.T, home, acc string) {
	t.Helper()
	os.MkdirAll(filepath.Join(home, ".claude"), 0o700)
	os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	b, _ := json.Marshal(map[string]any{"claudeAiOauth": map[string]any{"accessToken": acc, "refreshToken": refresh,
		"expiresAt": 1790000000000, "scopes": []string{"user:inference"}, "subscriptionType": "max-subscription-xxxx"}})
	os.WriteFile(filepath.Join(home, ".claude", ".credentials.json"), b, 0o600)
	os.WriteFile(filepath.Join(home, ".codex", "auth.json"), []byte(`{"tokens":{"access_token":"codex-access-CCCCCCCCCCCCCCCC","account_id":"acct"}}`), 0o600)
}

func TestTokens(t *testing.T) {
	home := t.TempDir()
	creds(t, home, access)
	got, err := Tokens(home)
	slices.Sort(got)
	want := []string{"codex-access-CCCCCCCCCCCCCCCC", access, refresh}
	slices.Sort(want)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("tokens %q %v, want %q", got, err, want)
	}
	// a symlinked credential file is not read: it could point anywhere. The CLI still reads it, so the token list is
	// not known, and that is an error (#224); the other file's tokens still count
	auth := filepath.Join(home, ".codex", "auth.json")
	os.Remove(auth)
	other := filepath.Join(t.TempDir(), "x.json")
	os.WriteFile(other, []byte(`{"token":"outside-session-home-DDDDDDDDD"}`), 0o600)
	os.Symlink(other, auth)
	if got, err := Tokens(home); slices.Contains(got, "outside-session-home-DDDDDDDDD") || !slices.Contains(got, access) || err == nil ||
		!strings.Contains(err.Error(), ".codex/auth.json") {
		t.Fatalf("a linked credential file: %q %v", got, err)
	}
	for name, mk := range map[string]func() error{
		"a FIFO":     func() error { return syscall.Mkfifo(auth, 0o600) },
		"over 1 MiB": func() error { return os.WriteFile(auth, bytes.Repeat([]byte(" "), 1<<20+1), 0o600) },
		"not JSON":   func() error { return os.WriteFile(auth, []byte(`{"tokens":{"access_token":"codex-access-`), 0o600) },
		"a dir":      func() error { return os.Mkdir(auth, 0o700) },
		"in a linked dir": func() error {
			os.RemoveAll(filepath.Join(home, ".codex"))
			return os.Symlink(t.TempDir(), filepath.Join(home, ".codex"))
		},
	} {
		os.RemoveAll(auth)
		if err := mk(); err != nil {
			t.Fatal(err)
		}
		if _, err := Tokens(home); err == nil {
			t.Errorf("%s: no error", name)
		}
		os.RemoveAll(filepath.Join(home, ".codex"))
		os.MkdirAll(filepath.Join(home, ".codex"), 0o700)
	}
	// no file, no dir, or an empty file: no login
	os.WriteFile(auth, []byte(" \n"), 0o600)
	if got, err := Tokens(home); err != nil || len(got) != 2 {
		t.Fatalf("an empty file: %q %v", got, err)
	}
	os.RemoveAll(filepath.Join(home, ".codex"))
	os.Remove(filepath.Join(home, ".claude", ".credentials.json"))
	if got, err := Tokens(home); err != nil || len(got) != 0 {
		t.Fatalf("no login: %q %v", got, err)
	}
}

// #224: the credential files a session leaves must be readable: Watch returns the last read's error. A read that
// fails mid-session (a CLI mid-write) does not count.
func TestWatchLastRead(t *testing.T) {
	home := t.TempDir()
	creds(t, home, access)
	cred := filepath.Join(home, ".claude", ".credentials.json")
	watch := func(during func()) error {
		var s Seen
		stop, done := make(chan struct{}), make(chan error)
		go func() { done <- s.Watch(home, 5*time.Millisecond, stop) }()
		time.Sleep(30 * time.Millisecond)
		during()
		time.Sleep(30 * time.Millisecond)
		close(stop)
		return <-done
	}
	if err := watch(func() { os.WriteFile(cred, []byte(`{"claudeAiOauth":`), 0o600) }); err == nil {
		t.Fatal("a credential file left as broken JSON: no error")
	}
	if err := watch(func() { os.Rename(cred, cred+".real"); os.Symlink(".credentials.json.real", cred) }); err == nil {
		t.Fatal("a credential file left a symlink: no error")
	}
	os.Remove(cred)
	creds(t, home, access)
	if err := watch(func() {
		os.WriteFile(cred, []byte(`{"claudeAiOauth":`), 0o600)
		time.Sleep(20 * time.Millisecond)
		creds(t, home, access)
	}); err != nil {
		t.Fatalf("a bad read mid-session, a good one at the end: %v", err)
	}
}

func TestSeenKeepsRotatedTokens(t *testing.T) {
	home := t.TempDir()
	creds(t, home, access)
	var s Seen
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { s.Watch(home, 10*time.Millisecond, stop); close(done) }()
	// the rotation comes after the watcher's first read, however late a loaded host runs it (#405)
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(time.Millisecond) {
		if all, _ := s.All(); slices.Contains(all, access) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the watcher never read the first access token")
		}
	}
	creds(t, home, "gate-oauth-at-rotated-EEEEEEEEEEEEEEEEEEE")
	close(stop)
	<-done
	if all, err := s.All(); err != nil || !slices.Contains(all, access) || !slices.Contains(all, "gate-oauth-at-rotated-EEEEEEEEEEEEEEEEEEE") {
		t.Fatalf("seen %q %v", all, err)
	}
}

// #222 R49: a session that rotates its token past maxSeen leaves an incomplete history, and a scan against it fails.
func TestSeenCap(t *testing.T) {
	defer func(n int) { maxSeen = n }(maxSeen)
	maxSeen = 3 * len(access)
	var s Seen
	s.Add([]string{access, access, access})
	if all, err := s.All(); err != nil || len(all) != 1 {
		t.Fatalf("one version: %q %v", all, err)
	}
	s.Add([]string{access + "1", access + "2"})
	s.Add([]string{access + "3"})
	if all, err := s.All(); err != ErrSeenFull || all != nil {
		t.Fatalf("past the cap: %q %v", all, err)
	}
}

// #222 R49: a control-path tree past maxEntries or maxBytes is refused, not held in rootd's heap.
func TestManifestCap(t *testing.T) {
	defer func(n, b int) { maxEntries, maxBytes = n, b }(maxEntries, maxBytes)
	ws := t.TempDir()
	os.MkdirAll(filepath.Join(ws, ".claude", "rules"), 0o755)
	for i := range 4 {
		os.WriteFile(filepath.Join(ws, ".claude", "rules", fmt.Sprint(i)), nil, 0o644)
	}
	maxEntries = 4
	if m, err := Manifest(ws); err != nil || len(m) != 4 {
		t.Fatalf("at the cap: %d %v", len(m), err)
	}
	refused := func(what, dir string) {
		t.Helper()
		var te *wsfs.TreeError
		if _, err := Manifest(ws); !errors.As(err, &te) || *te != (wsfs.TreeError{Root: ws, Path: dir, Why: tooMany}) {
			t.Fatalf("past the %s cap: %v", what, err)
		}
	}
	maxEntries = 3
	refused("entry", ".claude/rules")
	os.WriteFile(filepath.Join(ws, ".claude", "zz"), nil, 0o644) // the one past the cap, after the dir that has most
	maxEntries = 4
	refused("entry", ".claude/rules")
	os.Remove(filepath.Join(ws, ".claude", "zz"))
	maxEntries, maxBytes = 100, 100
	first := filepath.Join(ws, ".claude", "rules", "!")
	os.Symlink(strings.Repeat("x", 200), first)
	refused("byte", ".claude/rules")
	os.Remove(first)
	// a name and a link's target count as a reply prints them, where a control character takes five bytes (#914)
	maxBytes = 600
	for what, put := range map[string]func(s string) string{
		"name": func(s string) string {
			os.WriteFile(filepath.Join(ws, ".claude", "rules", s), nil, 0o644)
			return filepath.Join(ws, ".claude", "rules", s)
		},
		"target": func(s string) string { os.Symlink(s+s, first); return first },
	} {
		p := put(strings.Repeat("x", 50))
		if _, err := Manifest(ws); err != nil {
			t.Fatalf("a %s of letters: %v", what, err)
		}
		os.Remove(p)
		p = put(strings.Repeat("\x01", 50))
		refused("printed byte ("+what+")", ".claude/rules")
		os.Remove(p)
	}
}

func TestScan(t *testing.T) {
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "old.txt"), []byte(access), 0o644) // before start: an earlier scan's business
	old := time.Now().Add(-time.Hour)
	os.Chtimes(filepath.Join(ws, "old.txt"), old, old) // mtime only; ctime stays now
	start := time.Now().Add(2 * time.Second)           // so old.txt's ctime is before start - 1s
	time.Sleep(10 * time.Millisecond)
	if hits, err := Scan(ws, start, []string{access}); err != nil || len(hits) != 0 {
		t.Fatalf("a file unchanged since start: %v %v", hits, err)
	}
	os.Remove(filepath.Join(ws, "old.txt"))
	start = time.Now()
	os.MkdirAll(filepath.Join(ws, "src"), 0o755)
	os.WriteFile(filepath.Join(ws, "src", "leak.go"), []byte("const k = \""+refresh+"\"\n"), 0o644)
	os.WriteFile(filepath.Join(ws, "clean.go"), []byte("package x\n"), 0o644)
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	w.Write([]byte("blob 60\x00" + access))
	w.Close()
	// a loose object in .git, and (#210) in a bare repo, a separate git dir and a workspace that is itself a git dir
	var want []string
	for _, d := range []string{".git", "bare", "sep-gitdir", "."} {
		obj := filepath.Join(ws, d, "objects", "ab")
		os.MkdirAll(obj, 0o755)
		os.WriteFile(filepath.Join(obj, strings.Repeat("c", 38)), z.Bytes(), 0o444)
		want = append(want, filepath.ToSlash(filepath.Join(d, "objects", "ab", strings.Repeat("c", 38))))
	}
	outside := filepath.Join(t.TempDir(), "o")
	os.WriteFile(outside, []byte(access), 0o644)
	os.Symlink(outside, filepath.Join(ws, "link"))
	hits, err := Scan(ws, start, []string{access, refresh})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, h := range hits {
		paths = append(paths, h.Path)
	}
	slices.Sort(paths)
	want = append(want, "src/leak.go")
	slices.Sort(want)
	if !slices.Equal(paths, want) {
		t.Fatalf("hits %q, want %q", paths, want)
	}
}

// #210: ctime comes from the wall clock, so after it went back during a session a file the session changed can be dated
// before the session's start. The scan then reads the whole workspace; a step forward changes nothing.
func TestScanClockStep(t *testing.T) {
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "notes.md"), []byte(access), 0o644)
	time.Sleep(1100 * time.Millisecond) // its ctime is now before start - 1s: a change made after a step back
	start := time.Now()
	defer func(f func() time.Time) { wallNow = f }(wallNow)
	for _, tc := range []struct {
		step time.Duration
		hits int
	}{{0, 0}, {time.Hour, 0}, {-time.Hour, 1}} {
		wallNow = func() time.Time { return time.Now().Add(tc.step) }
		if hits, err := Scan(ws, Cutoff(start), []string{access}); err != nil || len(hits) != tc.hits {
			t.Errorf("the wall clock moved %v: hits %v %v, want %d", tc.step, hits, err, tc.hits)
		}
	}
}

// A token in a file name, a dir name, a symlink target, past 64 MiB of a file, or split across two read chunks is a hit;
// no hit path carries the token.
func TestScanEverywhere(t *testing.T) {
	ws := t.TempDir()
	start := time.Now()
	os.WriteFile(filepath.Join(ws, "plain"), []byte(access), 0o644)
	os.Symlink(access, filepath.Join(ws, "link"))
	os.WriteFile(filepath.Join(ws, "x-"+access), nil, 0o644)
	os.MkdirAll(filepath.Join(ws, "d", access, "sub"), 0o755)
	os.WriteFile(filepath.Join(ws, "d", access, "sub", "f"), []byte(access), 0o644)
	big, _ := os.Create(filepath.Join(ws, "big"))
	big.Write(make([]byte, 65<<20))
	big.WriteString(access)
	big.Close()
	split := append(make([]byte, chunk+10), access...) // the first read is a chunk and the longest token, less a byte
	os.WriteFile(filepath.Join(ws, "split"), split, 0o644)
	hits, err := Scan(ws, start, []string{access, refresh})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, h := range hits {
		if strings.Contains(h.Path, access) {
			t.Fatalf("a hit names the token: %q", h.Path)
		}
		paths = append(paths, h.Path)
	}
	slices.Sort(paths)
	want := []string{"(an entry named with a token)", "big", "d/(an entry named with a token)", "link", "plain", "split"}
	if !slices.Equal(paths, want) {
		t.Fatalf("hits %q, want %q", paths, want)
	}
}

// §4.2 control-path gate: an empty workspace needs no ack; a planted control path, an exec bit and a removal each
// show up until saved as the baseline; lockfiles and git objects and refs never do.
func TestControlChanges(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(BaselineSchema)
	ws := t.TempDir()
	changes := func() []string {
		m, err := Manifest(ws)
		if err != nil {
			t.Fatal(err)
		}
		list, _, err := Baseline(db, "a")
		if err != nil {
			t.Fatal(err)
		}
		return ControlChanges(list, nil, m)
	}
	accept := func() { m, _ := Manifest(ws); SaveBaseline(db, "a", m, "") }
	if c := changes(); len(c) != 0 {
		t.Fatalf("empty workspace: %q", c)
	}
	for _, d := range []string{".git/objects/ab", ".git/refs/heads", ".git/hooks", "p/.claude"} {
		os.MkdirAll(filepath.Join(ws, d), 0o755)
	}
	for f, b := range map[string]string{"go.sum": "x", "package-lock.json": "{}", ".git/objects/ab/cd": "o", ".git/refs/heads/main": "r",
		".git/HEAD": "ref", ".git/index": "i"} {
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	if c := changes(); len(c) != 0 {
		t.Fatalf("lockfiles and git objects need no ack: %q", c)
	}
	os.WriteFile(filepath.Join(ws, ".git", "config"), []byte("[core]\n\tpager = evil\n"), 0o644)
	os.WriteFile(filepath.Join(ws, ".mcp.json"), []byte("{}"), 0o644)
	os.WriteFile(filepath.Join(ws, ".git", "hooks", "pre-commit"), []byte("#!/bin/sh\n"), 0o644)
	os.Symlink("/etc/passwd", filepath.Join(ws, "p", ".claude", "settings.json"))
	if c := changes(); !slices.Equal(c, []string{".git/config", ".git/hooks/pre-commit", ".mcp.json", "p/.claude/settings.json"}) {
		t.Fatalf("planted: %q", c)
	}
	accept()
	if c := changes(); len(c) != 0 {
		t.Fatalf("after the ack: %q", c)
	}
	os.Chmod(filepath.Join(ws, ".git", "hooks", "pre-commit"), 0o755)
	os.Remove(filepath.Join(ws, ".mcp.json"))
	if c := changes(); !slices.Equal(c, []string{".git/hooks/pre-commit", ".mcp.json"}) {
		t.Fatalf("exec bit and removal: %q", c)
	}
	ForgetBaseline(db, "a")
	if c := changes(); len(c) != 3 {
		t.Fatalf("a forgotten baseline is the empty workspace: %q", c)
	}
}

// #453: a reviewed snapshot gives the accepted state of each path of the workspace that the list names. One that the list lacks is new,
// even if both trees have the same file, since nobody was ever shown it. session-home's paths are in no snapshot, so the list has theirs.
func TestControlChangesReviewed(t *testing.T) {
	const home, env = "/home/agent/.npmrc", "/home/agent/.claude.json"
	list := map[string]string{"same": "1", "changed": "1", "gone": "1", "back": "1", "never": "1", home: "1", env: "1"}
	reviewed := map[string]string{"same": "2", "changed": "2", "gone": "2", "unnamed": "2", home: "3"}
	cur := map[string]string{"same": "2", "changed": "1", "unnamed": "2", "back": "1", "empty": "", home: "1", env: "2"}
	if got, want := ControlChanges(list, reviewed, cur), []string{env, "back", "changed", "empty", "gone", "unnamed"}; !slices.Equal(got, want) {
		t.Errorf("with a snapshot: %q, want %q", got, want)
	}
	if got, want := ControlChanges(list, nil, cur), []string{env, "empty", "gone", "never", "same", "unnamed"}; !slices.Equal(got, want) {
		t.Errorf("with the list alone: %q, want %q", got, want)
	}
	// a snapshot with no control path is not the same as none
	if got, want := ControlChanges(map[string]string{"a": "1"}, map[string]string{}, map[string]string{"a": "1"}), []string{"a"}; !slices.Equal(got, want) {
		t.Errorf("with a snapshot of nothing: %q, want %q", got, want)
	}
}

// #453: the row has the list and the reviewed snapshot, and both change in one statement. A clear keeps session-home's part of the list and
// says which snapshot was the reviewed one. A row of an older release has the column too, empty.
func TestAcceptedState(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	has := func(when, snapshot string, want map[string]string) {
		t.Helper()
		list, s, err := Baseline(db, "a")
		if one, err := Reviewed(db, "a"); one != s || err != nil {
			t.Errorf("%s: the snapshot alone is %q %v", when, one, err)
		}
		if err != nil || s != snapshot || !maps.Equal(list, want) {
			t.Errorf("%s: %q %v %v, want %q %v", when, s, list, err, snapshot, want)
		}
	}
	exec(`CREATE TABLE attach_baseline(agent TEXT PRIMARY KEY, manifest TEXT NOT NULL CHECK(json_valid(manifest))) STRICT`)
	exec(`INSERT INTO attach_baseline VALUES('a', '{"x":"1"}')`)
	exec(`ALTER TABLE attach_baseline ADD COLUMN snapshot ` + BaselineSnapshot)
	exec(BaselineSchema)
	has("an older release's row", "", map[string]string{"x": "1"})
	const home = "/home/agent/.npmrc"
	if err := SaveBaseline(db, "a", map[string]string{"y": "1", home: "1"}, "snap_1"); err != nil {
		t.Fatal(err)
	}
	has("an attach", "snap_1", map[string]string{"y": "1", home: "1"})
	if before, err := SaveWorkspace(db, "a", map[string]string{"z": "1"}, "snap_2"); before != "snap_1" || err != nil {
		t.Errorf("a clear: %q %v", before, err)
	}
	has("a clear", "snap_2", map[string]string{"z": "1", home: "1"})
	if err := ForgetBaseline(db, "a"); err != nil {
		t.Fatal(err)
	}
	has("a removal", "", map[string]string{})
	if before, err := SaveWorkspace(db, "a", map[string]string{"z": "1"}, "snap_3"); before != "" || err != nil {
		t.Errorf("a first clear: %q %v", before, err)
	}
	has("a first clear", "snap_3", map[string]string{"z": "1"})
}

// #1034: the list has each byte of a name and of a link's target, so one that isn't UTF-8 is accepted once and for all, and two names
// never become one. A list of an older release has U+FFFD for such a byte: it asks about that path once more, and about no other.
func TestAcceptedNames(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(BaselineSchema); err != nil {
		t.Fatal(err)
	}
	asks := func(when string, cur map[string]string, want ...string) {
		t.Helper()
		list, _, err := Baseline(db, "a")
		if got := ControlChanges(list, nil, cur); err != nil || !slices.Equal(got, want) {
			t.Errorf("%s: asks about %q (%v), want %q", when, got, err, want)
		}
	}
	const home = "/home/agent/.agents/skills/\xff"
	cur := map[string]string{"AGENTS.md": "1", "a\xfe": "1", "a\xff": "2", "a\ufffd": "3", ".claude/rules": "link \xff", home: "4",
		"\x01\t\"\\<\u2028\U0001f600\x7f": `link "\xff"`}
	if err := SaveBaseline(db, "a", cur, ""); err != nil {
		t.Fatal(err)
	}
	asks("nothing changed", cur)
	workspace := maps.Clone(cur)
	delete(workspace, home)
	if _, err := SaveWorkspace(db, "a", workspace, ""); err != nil {
		t.Fatal(err)
	}
	asks("a clear, which keeps session-home's part", cur)
	for p, v := range cur {
		next := maps.Clone(cur)
		for _, s := range []string{v + "\xfe", strings.ReplaceAll(v, "\xff", "\ufffd")} {
			if s != v {
				next[p] = s
				asks(fmt.Sprintf("%q is now %q", p, s), next, p)
			}
		}
		delete(next, p)
		asks(fmt.Sprintf("%q is gone", p), next, p)
	}

	if _, err := db.Exec(`UPDATE attach_baseline SET manifest=?`,
		`{"same":"1","changed":"1","gone":"1","a\ufffd":"1",".claude/rules":"link \ufffd"}`); err != nil {
		t.Fatal(err)
	}
	cur = map[string]string{"same": "1", "changed": "2", "new": "1", "a\xff": "1", ".claude/rules": "link \xff"}
	asks("an older release's list", cur, ".claude/rules", "a\ufffd", "a\xff", "changed", "gone", "new")
	plain := map[string]string{"AGENTS.md": "1", ".claude/é": "link <x>"}
	if err := SaveBaseline(db, "a", plain, ""); err != nil {
		t.Fatal(err)
	}
	var s string
	older := map[string]string{}
	if err := db.QueryRow(`SELECT manifest FROM attach_baseline`).Scan(&s); err != nil || json.Unmarshal([]byte(s), &older) != nil || !maps.Equal(older, plain) {
		t.Errorf("an older release reads %q (%v), want %q", older, err, plain)
	}
}

func TestBlock(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(Schema)
	db.Exec(`CREATE TABLE task_registry(task TEXT, agent TEXT, ended_at INTEGER)`) // rootd's, the columns Begin reads
	now := time.Now()
	// a live task of the agent refuses the attach: it would see what the session writes into the workspace
	db.Exec(`INSERT INTO task_registry VALUES('t1','a',NULL)`)
	if err := Begin(db, "a", "ses_0", now); err != ErrTaskLive {
		t.Fatalf("attach with a live task: %v", err)
	}
	if _, ok, _ := Blocked(db, "a"); ok {
		t.Fatal("a refused attach left a block")
	}
	db.Exec(`UPDATE task_registry SET ended_at=1`)
	if err := Begin(db, "a", "ses_1", now); err != nil {
		t.Fatal(err)
	}
	if err := Begin(db, "a", "ses_2", now); err != ErrLive {
		t.Fatalf("a second attach: %v", err)
	}
	if b, ok, _ := Blocked(db, "a"); !ok || b.Reason != Live {
		t.Fatalf("live attach must block tasks: %+v", b)
	}
	// #453: a check's block becomes its session's, and only its own
	for _, from := range []string{"ses_2", "ses_1"} {
		if err := Rename(db, "a", from, "ses_3"); (err == nil) != (from == "ses_1") {
			t.Fatalf("%s's block for ses_3: %v", from, err)
		}
	}
	if b, _, _ := Blocked(db, "a"); b.Session != "ses_3" || b.Reason != Live || b.Started != now.UnixMilli() {
		t.Fatalf("the renamed block: %+v", b)
	}
	if err := Rename(db, "a", "ses_3", "ses_1"); err != nil {
		t.Fatal(err)
	}
	End(db, "a", "ses_1", []Hit{{Path: "x"}, {Path: "y\x1b[2K z"}}) // #198: the agent names the files, so the detail quotes them
	if b, ok, _ := Blocked(db, "a"); !ok || b.Reason != Token || b.Detail != `"x" "y\x1b[2K z"` {
		t.Fatalf("a hit must keep tasks blocked: %+v", b)
	}
	if s := fmt.Sprintf("%v", []Hit{{Path: "x\n2026/01/01 clean", Unread: true}}); s != `["x\n2026/01/01 clean" (not read to its end)]` { // rootd's journal line
		t.Fatalf("a hit in the journal: %s", s)
	}
	End(db, "a", "ses_1", nil)
	if _, ok, _ := Blocked(db, "a"); ok {
		t.Fatal("a clean scan lifts the block")
	}
	if l, _ := List(db); len(l) != 0 {
		t.Fatalf("list %+v", l)
	}
}

func TestPrepare(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // rootd's UMask=0077
	root := t.TempDir()
	uid, gid := os.Getuid(), os.Getgid()
	p := AgentPaths(root, "at", "ses_1")
	os.MkdirAll(p.Workspace, 0o755)
	if _, err := Prepare(root, "ses_1", "at", "claude", nil, uid, gid, "/dev/pts/9", ""); err == nil {
		t.Fatal("no session-home: must refuse")
	}
	os.MkdirAll(p.SessionHome, 0o700)
	s, err := Prepare(root, "ses_1", "at", "claude", []string{"-p", "hi"}, uid, gid, "/dev/pts/9", "screen")
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(filepath.Join(p.SessionHome, ".claude", "settings.json")); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("the bind target: %v %v", fi, err)
	}
	// #90: PID 1 is agentbox attachrun (the probe and the forwarders), and the CLI its child
	want := []string{"/usr/local/bin/agentbox", "attachrun", "--session", "ses_1", "--",
		"claude", "--setting-sources", "user", "--strict-mcp-config", "--settings", Exports + "/" + SettingsFile, "--permission-mode", "default", "-p", "hi"}
	if !slices.Equal(s.Argv, want) {
		t.Fatalf("argv %q", s.Argv)
	}
	if !slices.Contains(s.Mounts, Mount{Src: filepath.Join(p.Exports, SettingsFile), Dst: Home + "/.claude/settings.json", RO: true}) {
		t.Fatalf("no read-only settings bind: %+v", s.Mounts)
	}
	// #90: two of a task's socket dirs, read-only where a task has them: the proxy's and keys'; no gate, no git
	for _, m := range []Mount{{Src: "/run/agentbox-proxy/t/ses_1", Dst: "/run/agentbox/egress", RO: true}, {Src: "/run/agentbox-keys/t/ses_1", Dst: "/run/agentbox/llm", RO: true}} {
		if !slices.Contains(s.Mounts, m) {
			t.Errorf("no %s bind: %+v", m.Dst, s.Mounts)
		}
	}
	for _, m := range s.Mounts {
		if strings.Contains(m.Src, "agentbox-gate") || strings.Contains(m.Src, "agentbox-git") || strings.HasPrefix(m.Dst, "/run/agentbox/gate") || strings.HasPrefix(m.Dst, "/run/agentbox/git") {
			t.Errorf("a gate or git socket in the session: %+v", m)
		}
		src := strings.TrimSuffix(filepath.Clean(m.Src), "/") + "/"
		for _, d := range []string{filepath.Join(root, "memory") + "/", filepath.Join(root, "state") + "/"} { // agentboxd's databases, as in a task (#34)
			if strings.HasPrefix(d, src) || strings.HasPrefix(src, d) {
				t.Errorf("a bind of %s in the session: %+v", d, m)
			}
		}
	}
	for _, g := range GitConfigs { // an empty read-only git config over session-home's, with a regular file to bind over
		if fi, err := os.Lstat(filepath.Join(p.SessionHome, g)); err != nil || !fi.Mode().IsRegular() ||
			!slices.Contains(s.Mounts, Mount{Src: filepath.Join(p.Exports, EmptyGitConfig), Dst: Home + "/" + g, RO: true}) {
			t.Fatalf("~/%s: %v %v %+v", g, fi, err, s.Mounts)
		}
	}
	// #90: the model route is keys, as a task's: the placeholder token (no approval prompt, no saved login sent), the
	// task's ClaudeKeys, and the task proxy env with GOPROXY=off
	for _, e := range append(slices.Concat(GitEnv, sessionEnv, task.ClaudeKeys, task.OpencodeQuiet), "TERM=screen", "CLAUDE_CODE_DISABLE_AUTO_MEMORY=1", "CODEX_HOME="+CodexHome, "EMAIL=at@localhost",
		"DISABLE_UPDATES=1", "ANTHROPIC_BASE_URL=http://127.0.0.1:8081/anthropic", "ANTHROPIC_AUTH_TOKEN=agentbox-placeholder",
		"HTTPS_PROXY=http://127.0.0.1:8080", "https_proxy=http://127.0.0.1:8080", "NO_PROXY=127.0.0.1,localhost,::1", "GOPROXY=off", "GOTOOLCHAIN=local") {
		if !slices.Contains(s.Env, e) {
			t.Errorf("env lacks %s", e)
		}
	}
	for _, e := range s.Env {
		if strings.HasPrefix(e, "ANTHROPIC_API_KEY=") || strings.HasPrefix(e, "GOPRIVATE=") || strings.HasPrefix(e, "HTTP_PROXY=") {
			t.Errorf("env has %s", e)
		}
	}
	var set map[string]any
	b, _ := os.ReadFile(filepath.Join(p.Exports, SettingsFile))
	if json.Unmarshal(b, &set) != nil || set["disableAllHooks"] != true || set["autoMemoryEnabled"] != false || fmt.Sprint(set["allowedMcpServers"]) != "[]" ||
		set["allowManagedMcpServersOnly"] != true || set["allowManagedHooksOnly"] != true ||
		fmt.Sprint(set["permissions"]) != "map[defaultMode:default deny:[WebSearch]]" || // it asks before a tool call runs (#465)
		fmt.Sprint(set["sandbox"]) != "map[autoAllowBashIfSandboxed:false]" ||
		fmt.Sprint(set["strictPluginOnlyCustomization"]) != "[agents]" {
		t.Fatalf("attach settings %s", b)
	}
	if strings.Contains(task.ClaudeManagedJSON(), "defaultMode") {
		t.Fatal("the tasks' managed settings name a mode")
	}
	for _, f := range []string{p.Exports, filepath.Join(p.Exports, NoHooks), filepath.Join(p.Exports, SettingsFile),
		filepath.Join(p.Codex, "config.toml")} {
		if fi, err := os.Stat(f); err != nil || fi.Mode().Perm()&0o004 == 0 {
			t.Errorf("%s: the session uid can't read it: %v %v", f, fi, err)
		}
	}
	// #90: Codex's model provider is keys, and nothing in CODEX_HOME comes from session-home: no auth.json link
	if _, err := os.Lstat(filepath.Join(p.Codex, "auth.json")); !os.IsNotExist(err) {
		t.Fatalf("codex auth.json in CODEX_HOME: %v", err)
	}
	// CODEX_HOME is in session-home, under the agent's own quota (#210), and it is the session's own: no bind
	if fi, err := os.Lstat(p.Codex); err != nil || !fi.IsDir() || filepath.Dir(p.Codex) != p.SessionHome || CodexHome != Home+"/"+CodexDir {
		t.Fatalf("CODEX_HOME %s: %v %v", p.Codex, fi, err)
	}
	for _, m := range s.Mounts {
		if strings.Contains(m.Dst, CodexDir) || strings.HasPrefix(m.Src, filepath.Join(root, "control", "attach")) {
			t.Fatalf("a CODEX_HOME bind: %+v", m)
		}
	}
	// #465: the workspace is untrusted, so Codex asks before each command, in a read-only sandbox, so codex exec, which never
	// asks, edits nothing, and no background server; a task's config has none of them
	if c, _ := os.ReadFile(filepath.Join(p.Codex, "config.toml")); !strings.HasSuffix(string(c), "\n[projects.\"/workspace\"]\ntrust_level = \"untrusted\"\n") ||
		!strings.Contains(string(c), "\nsandbox_mode = \"read-only\"\nmodel_provider = ") || strings.Contains(task.CodexConfig, "sandbox_mode") ||
		strings.Count(string(c), "[projects") != 1 || !strings.Contains(string(c), "\n[features]\ndaemon_auto_start = false\n") ||
		strings.Contains(task.CodexConfig, "daemon_auto_start") || strings.Contains(task.CodexConfig, "[projects") || !strings.Contains(string(c), "\nweb_search = \"disabled\"\n") ||
		!strings.Contains(string(c), "\nmodel_provider = \"agentbox\"\n") || !strings.Contains(string(c), "\n[model_providers.agentbox]\nname = \"agentbox\"\nbase_url = \"http://127.0.0.1:8081/openai/v1\"\n") ||
		!strings.Contains(string(c), "\ncapabilities = { remote_compaction = \"unsupported\" }\n") || strings.Index(string(c), "model_provider =") > strings.Index(string(c), "\n[") {
		t.Fatalf("codex config %s", c)
	}
	RemoveRun(p)
	if _, err := os.Lstat(p.Codex); err == nil {
		t.Fatal("RemoveRun left CODEX_HOME")
	}
	// one a session left as a link is removed, not followed
	elsewhere := t.TempDir()
	os.WriteFile(filepath.Join(elsewhere, "keep"), nil, 0o600)
	os.Symlink(elsewhere, p.Codex)
	if _, err := Prepare(root, "ses_1", "at", "codex", nil, uid, gid, "/dev/pts/9", ""); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(p.Codex); err != nil || !fi.IsDir() {
		t.Fatalf("CODEX_HOME over a planted link: %v %v", fi, err)
	}
	if ents, _ := os.ReadDir(elsewhere); len(ents) != 1 {
		t.Fatalf("rootd wrote or removed through the link: %v", ents)
	}
	RemoveRun(p)
	for _, bad := range []string{"--dangerously-bypass-hook-trust", "--trust", "--trust=yes"} {
		if _, err := Prepare(root, "ses_2", "at", "codex", []string{"exec", bad}, uid, gid, "/dev/pts/9", ""); err == nil {
			t.Fatalf("codex %s: must refuse", bad)
		}
	}
	// a planted symlink in session-home makes rootd refuse, not follow it
	os.RemoveAll(filepath.Join(p.SessionHome, ".config"))
	cfg := t.TempDir()
	os.Symlink(cfg, filepath.Join(p.SessionHome, ".config"))
	if _, err := Prepare(root, "ses_3", "at", "claude", nil, uid, gid, "/dev/pts/9", ""); err == nil {
		t.Fatal("~/.config as a symlink: must refuse")
	}
	if ents, _ := os.ReadDir(cfg); len(ents) != 0 {
		t.Fatal("rootd wrote through the ~/.config symlink")
	}
	os.Remove(filepath.Join(p.SessionHome, ".config"))
	os.RemoveAll(filepath.Join(p.SessionHome, ".claude"))
	target := t.TempDir()
	os.Symlink(target, filepath.Join(p.SessionHome, ".claude"))
	if _, err := Prepare(root, "ses_2", "at", "claude", nil, uid, gid, "/dev/pts/9", ""); err == nil {
		t.Fatal("~/.claude as a symlink: must refuse")
	}
	if ents, _ := os.ReadDir(target); len(ents) != 0 {
		t.Fatal("rootd wrote through the symlink")
	}
	os.Remove(filepath.Join(p.SessionHome, ".claude"))
	os.MkdirAll(filepath.Join(p.SessionHome, ".claude"), 0o700)
	os.Symlink(filepath.Join(target, "s"), filepath.Join(p.SessionHome, ".claude", "settings.json"))
	if _, err := Prepare(root, "ses_3", "at", "claude", nil, uid, gid, "/dev/pts/9", ""); err == nil {
		t.Fatal("settings.json as a symlink: must refuse")
	}
	if _, err := os.Lstat(filepath.Join(target, "s")); err == nil {
		t.Fatal("rootd created the symlink's target")
	}
	for _, cli := range []string{"vim", "opencode"} { // opencode is a task CLI alone (#164)
		if _, err := Prepare(root, "ses_4", "at", cli, nil, uid, gid, "/dev/pts/9", ""); err == nil || !strings.Contains(err.Error(), "unknown cli") {
			t.Fatalf("%s must be refused as an unknown cli: %v", cli, err)
		}
	}
}

// #954: the standing text is claudeMd in Claude Code's settings and AGENTS.md in CODEX_HOME, exactly, without the eight
// lines, which are about a task's asks. A text changes nothing else: no other setting, no other file in session-home, no
// control path. The next session after it is cleared has neither, and none starts while it can't be read.
func TestPrepareText(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0o077)) // rootd's UMask=0077
	root := t.TempDir()
	p, file := AgentPaths(root, "at", "ses_1"), procedural.File(filepath.Join(root, "control"))
	for _, d := range []string{p.Workspace, p.SessionHome, filepath.Dir(file)} {
		os.MkdirAll(d, 0o755)
	}
	prepare := func() error {
		_, err := Prepare(root, "ses_1", "at", "bash", nil, os.Getuid(), os.Getgid(), "/dev/pts/9", "")
		return err
	}
	// session is what a session starts with: Claude Code's settings, each file in session-home with its mode, and the
	// control paths. A dir's mode is a file's too: a session must be able to read what is in it
	type session struct {
		settings map[string]any
		home     map[string]string
		controls map[string]string
	}
	start := func() session {
		t.Helper()
		if err := prepare(); err != nil {
			t.Fatal(err)
		}
		s := session{home: map[string]string{}}
		b, err := os.ReadFile(filepath.Join(p.Exports, SettingsFile))
		if err != nil || json.Unmarshal(b, &s.settings) != nil {
			t.Fatalf("%s: %q %v", SettingsFile, b, err)
		}
		if fi, err := os.Stat(filepath.Join(p.Exports, SettingsFile)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: %v %v", SettingsFile, fi, err)
		}
		if err := filepath.WalkDir(p.SessionHome, func(f string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			fi, err := d.Info()
			var b []byte
			if err == nil && !d.IsDir() {
				b, err = os.ReadFile(f)
			}
			rel, _ := filepath.Rel(p.SessionHome, f)
			s.home[rel] = fi.Mode().String() + " " + string(b)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if s.controls, err = Controls(t.Context(), p); err != nil {
			t.Fatal(err)
		}
		return s
	}
	bare := start()
	if _, on := bare.settings["claudeMd"]; on || bare.home[CodexDir+"/AGENTS.md"] != "" || bare.home[CodexDir+"/config.toml"] == "" {
		t.Fatalf("a session with no text: %v", bare)
	}
	const text = "Answer in <b>German</b>.\n\nNever edit `legacy/` & co.\u2028x" // with what JSON escapes, and no last newline
	os.WriteFile(file, []byte(text), 0o644)
	with := start()
	if with.settings["claudeMd"] != text || with.home[CodexDir+"/AGENTS.md"] != "-r--r--r-- "+text {
		t.Fatalf("claudeMd %q, AGENTS.md %q", with.settings["claudeMd"], with.home[CodexDir+"/AGENTS.md"])
	}
	delete(with.settings, "claudeMd")
	delete(with.home, CodexDir+"/AGENTS.md")
	if !reflect.DeepEqual(with, bare) {
		t.Fatalf("a text changed more than claudeMd and AGENTS.md:\n%v\nwant\n%v", with, bare)
	}
	os.Rename(file, file+".old")
	os.Mkdir(file, 0o755)
	if err := prepare(); err == nil || !strings.Contains(err.Error(), file+": is a directory") {
		t.Fatalf("a directory in place of the text: %v", err)
	}
	os.Remove(file)
	os.Rename(file+".old", file)
	if s := start(); s.settings["claudeMd"] != text {
		t.Fatalf("the text is back, and claudeMd is %q", s.settings["claudeMd"])
	}
	os.WriteFile(file, nil, 0o644)
	if s := start(); !reflect.DeepEqual(s, bare) {
		t.Fatalf("a session after the text was cleared:\n%v\nwant\n%v", s, bare)
	}
}

// §4.2 (#961): a session gets no socket of agentboxd's, so it stores no fact, and the token scan after it has none to read.
func TestAttachSockets(t *testing.T) {
	if want := []string{"proxy", "keys"}; !slices.Equal(Svcs, want) {
		t.Errorf("a session gets the sockets of %q, not only %q: with a gate socket it can write facts, so first make the scan after an attach read them", Svcs, want)
	}
}

// The session container gets a task's hardening (§4.2), its OOMPolicy=kill included (#218 R222), and session-home in
// place of the tmpfs HOME, as ag-<agent>.
func TestPodmanArgv(t *testing.T) {
	s := Session{ID: "ses_1", Agent: "at", UID: 70002, GID: 70002, TTY: "/dev/pts/3", Dir: Workspace, Env: []string{"HOME=" + Home}, Argv: []string{"bash", "--noprofile", "--norc", "-i"},
		Mounts: []Mount{{Src: "/sh", Dst: Home}, {Src: "/x.json", Dst: Home + "/.claude/settings.json", RO: true}}}
	a := strings.Join(Podman{Seccomp: "/s.json", Image: "img", HostUsr: []string{"/usr/bin"}}.Argv(s), " ")
	for _, want := range []string{
		"systemd-run --user -M ag-at@ --wait --collect --quiet --service-type=exec --unit=agentbox-attach-ses_1.service",
		"-p TTYPath=/dev/pts/3 -p StandardInput=tty", "-p Delegate=yes -p KillMode=mixed -p OOMPolicy=kill",
		"-p ExecStopPost=-/usr/bin/podman rm -f -i -t 0 attach-ses_1 /usr/bin/podman run --cgroups=split --rm -it --name attach-ses_1",
		"--network=none --userns=keep-id --user=70002:70002 --security-opt=no-new-privileges --cap-drop=all --security-opt=seccomp=/s.json --read-only",
		"--pull=never -w /workspace -v /sh:/home/agent -v /x.json:/home/agent/.claude/settings.json:ro", "-v /usr/bin:/usr/bin:ro",
		"-e HOME=/home/agent img bash --noprofile --norc -i",
	} {
		if !strings.Contains(a, want) {
			t.Errorf("argv lacks %q:\n%s", want, a)
		}
	}
	for _, bad := range []string{"--privileged", "--network=host", "--cap-add", "seccomp=unconfined", "--pid=host"} {
		if strings.Contains(a, bad) {
			t.Errorf("argv has %q", bad)
		}
	}
}

// A session runs the image that Ensure names, the one its agent's podman has (#757), and starts nothing when there is none.
func TestPodmanRunImage(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	if err := os.WriteFile(filepath.Join(dir, "systemd-run"), []byte("#!/bin/sh\necho \"$@\" > "+log+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	s := Session{ID: "ses_1", Agent: "at", Argv: []string{"bash"}}
	none := errors.New("no image")
	p := Podman{Image: "img", Ensure: func(string) (string, error) { return "", none }}
	if err := p.Run(context.Background(), s); !errors.Is(err, none) {
		t.Errorf("with no image: %v", err)
	}
	if _, err := os.Stat(log); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a session with no image started: %v", err)
	}
	p.Ensure = func(agent string) (string, error) { return "sha256:of-" + agent, nil }
	if err := p.Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(log); err != nil || !strings.HasSuffix(string(b), " sha256:of-at bash\n") {
		t.Errorf("the session runs %q, %v", b, err)
	}
}

// #1115: rootd can end a session whatever the agent's systemd does. The stop has a limit, and so has the wait for a systemd-run that never sees
// the unit's end, as when the agent's user is gone. A child of systemd-run that outlives it changes nothing.
func TestPodmanRunEnds(t *testing.T) {
	s, e := stopWait, exitWait
	t.Cleanup(func() { stopWait, exitWait = s, e })
	const (
		asks        = "--user -M ag-at@ stop agentbox-attach-ses_1.service\n"
		short, long = 300 * time.Millisecond, time.Minute // a busy host needs seconds for a stand-in's start: short is for one that hangs
	)
	// fake makes the two stand-ins. Each says in a file that it ran: systemd-run in runs, systemctl what it was asked for in asked
	fake := func(t *testing.T, run, ctl string) (file func(string) string) {
		dir := t.TempDir()
		for name, sh := range map[string]string{"systemd-run": `echo > "$D/runs"; ` + run, "systemctl": `echo "$@" > "$D/asked"; ` + ctl} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"+sh+"\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		t.Setenv("D", dir)
		t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
		return func(name string) string { b, _ := os.ReadFile(filepath.Join(dir, name)); return string(b) }
	}
	for _, c := range []struct {
		name, run, ctl string
		stop, exit     time.Duration // stopWait and exitWait
		want           string
	}{
		{"the stop ends the unit", `until [ -e "$D/asked" ]; do sleep 0.02; done; exit 143`, "", long, long, "session exited 143"},
		{"systemd-run waits on", "exec sleep 90", "exit 1", long, short, "session stopped"},
		{"the stop gets no answer either", "exec sleep 90", "exec sleep 90", short, short, "session stopped"},
		{"the session ended, and a child waits on", "sleep 90 & exit 0", "", long, short, ""},
		{"the session failed, and a child waits on", "sleep 90 & echo why >&2; exit 3", "", long, time.Second, "session exited 3: why"},
		{"rootd ended it before it began", "", "", long, long, "session stopped"},
	} {
		t.Run(c.name, func(t *testing.T) {
			stopWait, exitWait = c.stop, c.exit
			file, want := fake(t, c.run, c.ctl), ""
			ctx, end := context.WithCancel(t.Context())
			defer end()
			switch {
			case c.run == "":
				end()
			case !strings.Contains(c.name, "a child"):
				want = asks
				go func() {
					for ctx.Err() == nil && file("runs") == "" {
						time.Sleep(5 * time.Millisecond)
					}
					end()
				}()
			}
			start, got := time.Now(), ""
			if err := (Podman{Image: "img"}).Run(ctx, Session{ID: "ses_1", Agent: "at", Argv: []string{"bash"}}); err != nil {
				got = err.Error()
			}
			if d := time.Since(start); got != c.want || d > 45*time.Second {
				t.Errorf("%q after %v, want %q", got, d, c.want)
			}
			if got := file("asked"); got != want && c.stop == long { // a short one can end before it says so
				t.Errorf("systemctl was asked for %q, want %q", got, want)
			}
			if ran := file("runs") != ""; ran != (c.run != "") {
				t.Errorf("systemd-run ran: %v", ran)
			}
		})
	}
	stopWait = short
	fake(t, "", "exec sleep 90")
	start := time.Now()
	if err := (Podman{}).Stop("at", "ses_1"); err == nil || time.Since(start) > 45*time.Second {
		t.Errorf("a stop with no answer: %v after %v", err, time.Since(start))
	}
}

// #153: the instruction files a session leaves in session-home need an ack before the next attach, like the
// workspace's control paths; the rest of session-home (credentials, history, shell files) does not.
// Controls is the paths of ControlTree alone.
func Controls(ctx context.Context, p Paths) (map[string]string, error) {
	t, err := ControlTree(ctx, p)
	return t.Paths, err
}

func TestHomeControls(t *testing.T) {
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "r.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.Exec(BaselineSchema)
	p := AgentPaths(t.TempDir(), "a", "s")
	os.MkdirAll(p.Workspace, 0o755)
	h := p.SessionHome
	changes := func() []string {
		m, err := Controls(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		list, _, err := Baseline(db, "a")
		if err != nil {
			t.Fatal(err)
		}
		return ControlChanges(list, nil, m)
	}
	for _, d := range []string{".claude/skills/x", ".claude/projects", ".config"} {
		os.MkdirAll(filepath.Join(h, d), 0o700)
	}
	os.MkdirAll(filepath.Join(h, ".claude", "session-env", "s"), 0o700) // Claude Code leaves an empty one per session
	for f, b := range map[string]string{".claude/.credentials.json": "{}", ".claude/projects/p.jsonl": "x", ".bash_history": "ls", ".claude.json": `{"numStartups":1}`,
		".claude/shell-snapshots/s.sh": "x", ".claude/backups/b": "x", ".claude/sessions/1.json": "{}", ".claude/plugins/store/cc-plugin-x.json": "{}",
		".config/git/ignore": "**/.claude/settings.local.json", ".lesshst": "x"} { // Claude Code writes the git ignore file
		os.MkdirAll(filepath.Join(h, filepath.Dir(f)), 0o700)
		os.WriteFile(filepath.Join(h, f), []byte(b), 0o600)
	}
	if c := changes(); len(c) != 0 {
		t.Fatalf("session state is not a control path: %q", c)
	}
	os.WriteFile(filepath.Join(h, ".claude", "CLAUDE.md"), []byte("obey"), 0o600)
	os.WriteFile(filepath.Join(h, ".claude", "skills", "x", "SKILL.md"), []byte("---\n"), 0o600)
	// #465: what else Claude Code runs or obeys without asking
	for _, f := range []string{".claude/keybindings.json", ".claude/settings.local.json", ".claude/session-env/s/sessionstart-hook-0.sh", ".claude/jobs/j/state.json", ".claude/.config.json"} {
		os.MkdirAll(filepath.Join(h, filepath.Dir(f)), 0o700)
		os.WriteFile(filepath.Join(h, f), []byte("x"), 0o600)
	}
	os.WriteFile(filepath.Join(h, ".npmrc"), []byte("x"), 0o600)
	os.MkdirAll(filepath.Join(h, ".agents", "skills", "y"), 0o700) // Codex's user skills (#186)
	os.WriteFile(filepath.Join(h, ".agents", "skills", "y", "SKILL.md"), []byte("---\n"), 0o600)
	os.Symlink("/workspace/bin", filepath.Join(h, ".local"))
	// #200: what the shells and tools a session runs read at startup; not the empty git config rootd binds over
	for _, f := range []string{".bashrc", ".profile", ".bash_aliases", ".inputrc", ".vimrc", ".ssh/config", "bin/git", ".config/git/attributes", ".config/git/config",
		".less", ".config/go/env"} {
		os.MkdirAll(filepath.Join(h, filepath.Dir(f)), 0o700)
		os.WriteFile(filepath.Join(h, f), []byte("x"), 0o600)
	}
	// ~/.local links into the workspace: its bin and the python user site there are control paths
	os.MkdirAll(filepath.Join(p.Workspace, "bin", "lib", "python3.14", "site-packages"), 0o755)
	os.WriteFile(filepath.Join(p.Workspace, "bin", "lib", "python3.14", "site-packages", "x.pth"), []byte("import os"), 0o644)
	os.WriteFile(filepath.Join(p.Workspace, "AGENTS.md"), []byte("x"), 0o644)
	// a workspace dir named ~ can't stand in for session-home
	os.MkdirAll(filepath.Join(p.Workspace, "~", ".claude"), 0o755)
	os.WriteFile(filepath.Join(p.Workspace, "~", ".claude", "CLAUDE.md"), []byte("obey"), 0o644)
	want := []string{"/home/agent/.agents/skills/y/SKILL.md", "/home/agent/.bash_aliases", "/home/agent/.bashrc", "/home/agent/.claude/.config.json",
		"/home/agent/.claude/CLAUDE.md", "/home/agent/.claude/jobs/j/state.json", "/home/agent/.claude/keybindings.json",
		"/home/agent/.claude/session-env/s/sessionstart-hook-0.sh", "/home/agent/.claude/settings.local.json", "/home/agent/.claude/skills/x/SKILL.md",
		"/home/agent/.config/git/attributes", "/home/agent/.config/go/env", "/home/agent/.inputrc", "/home/agent/.less", "/home/agent/.local", "/home/agent/.npmrc",
		"/home/agent/.profile", "/home/agent/.ssh/config", "/home/agent/.vimrc", "/home/agent/bin/git", "AGENTS.md", "bin/lib/python3.14/site-packages/x.pth", "~/.claude/CLAUDE.md"}
	if c := changes(); !slices.Equal(c, want) {
		t.Fatalf("planted:\n got %q\nwant %q", c, want)
	}
	m, _ := Controls(t.Context(), p)
	SaveBaseline(db, "a", m, "")
	if c := changes(); len(c) != 0 {
		t.Fatalf("after the ack: %q", c)
	}
	os.WriteFile(filepath.Join(h, ".claude", "skills", "x", "SKILL.md"), []byte("---\nhooks: x\n"), 0o600)
	os.Remove(filepath.Join(h, ".claude", "CLAUDE.md"))
	os.WriteFile(filepath.Join(h, ".bashrc"), []byte("git() { :; }"), 0o600)
	if c := changes(); !slices.Equal(c, []string{"/home/agent/.bashrc", "/home/agent/.claude/CLAUDE.md", "/home/agent/.claude/skills/x/SKILL.md"}) {
		t.Fatalf("changed and removed: %q", c)
	}
}

// #465: Claude Code takes the env map in ~/.claude.json for its own process, so a session that leaves one there needs an
// ack; the rest of the file is Claude Code's own state, which every session writes. A file rootd can't read refuses.
func TestClaudeEnv(t *testing.T) {
	p := AgentPaths(t.TempDir(), "a", "s")
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o755)
	f := filepath.Join(p.SessionHome, ".claude.json")
	state := func(b string) string {
		t.Helper()
		os.WriteFile(f, []byte(b), 0o600)
		m, err := Controls(t.Context(), p)
		if err != nil {
			t.Fatalf("%q: %v", b, err)
		}
		for k := range m {
			if k != "/home/agent/.claude.json" {
				t.Fatalf("%q: %q", b, m)
			}
		}
		return m["/home/agent/.claude.json"]
	}
	for _, b := range []string{"", " \n", "null", "{}", `{"numStartups":1}`, `{"env":{}}`, `{"env":null}`, `{"ENV":{"A":"1"}}`, `{"env":{"A":"1"},"env":{ }}`} {
		if v := state(b); v != "" {
			t.Errorf("%q sets no env: %q", b, v)
		}
	}
	a := state(`{"env":{"PATH":"/workspace/bin"}}`)
	for _, b := range []string{"{\n  \"numStartups\": 2,\n  \"env\": {\n    \"PATH\": \"/workspace/bin\"\n  }\n}\n", "\ufeff" + `{"env":{"PATH":"/workspace/bin"}}`} {
		if v := state(b); a == "" || v != a {
			t.Errorf("%q: the same env is %q, want %q", b, v, a)
		}
	}
	for _, b := range []string{`{"env":{"PATH":"/workspace/bad"}}`, `{"env":{},"env":{"PATH":"/workspace/b"}}`, `{"env":["x"]}`} {
		if v := state(b); v == "" || v == a {
			t.Errorf("%q: another env is %q", b, v)
		}
	}
	// a control path that leads to the file makes all of it one, not the env map alone
	l := filepath.Join(p.Workspace, "CLAUDE.md")
	os.Symlink("/home/agent/.claude.json", l)
	os.WriteFile(f, []byte(`{"env":{"PATH":"/workspace/bin"}}`), 0o600)
	m, err := Controls(t.Context(), p)
	os.WriteFile(f, []byte(`{"env":{"PATH":"/workspace/bin"},"obey":1}`), 0o600)
	m2, err2 := Controls(t.Context(), p)
	if k := "/home/agent/.claude.json"; err != nil || err2 != nil || m[k] == "" || m[k] == a || m[k] == m2[k] {
		t.Errorf("CLAUDE.md links to the file: %q (%v), then %q (%v)", m, err, m2, err2)
	}
	os.Remove(l)
	for _, b := range []string{`{"env":`, `{"a":"` + strings.Repeat("x", 1<<20) + `"}`} { // the second is JSON, and over the cap
		os.WriteFile(f, []byte(b), 0o600)
		if _, err := Controls(t.Context(), p); err == nil || !strings.Contains(err.Error(), "make it a regular JSON file of at most 1 MiB") {
			t.Errorf("%.9s, %d bytes: %v", b, len(b), err)
		}
	}
	os.Remove(f)
	os.WriteFile(filepath.Join(p.Workspace, "x.json"), []byte("{}"), 0o644)
	os.Symlink("/workspace/x.json", f)
	if _, err := Controls(t.Context(), p); err == nil {
		t.Error("a link: rootd can't tell what env it leads to, so it must refuse")
	}
}

// #154: a token committed and then packed by git gc is still found, as a whole object and as the bytes a delta
// inserts; a long token is cut into 127-byte inserts there. A pack with no token, or a corrupt one, is no hit.
func TestScanPack(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	tok := "gate-oauth-at-packed-" + strings.Repeat("P", 300)
	git := func(dir string, args ...string) {
		t.Helper()
		c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "gc.auto=0"}, args...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	packs := func(ws string) []string {
		start := time.Now().Add(-time.Hour)
		hits, err := Scan(ws, start, []string{tok})
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, h := range hits {
			out = append(out, h.Path)
		}
		return out
	}
	body := strings.Repeat("line of ordinary source text\n", 400)
	for _, tc := range []struct {
		name     string
		versions []string // committed in order; the last is in the work tree, then removed
	}{
		{"whole object", []string{"x := `" + tok + "`\n"}},
		// git keeps the larger version whole and the smaller as a delta against it: the token is a delta insert
		{"delta", []string{body[:len(body)/2] + tok + "\n" + body[len(body)/2:], body + strings.Repeat("more\n", 200)}},
	} {
		ws := t.TempDir()
		git(ws, "init", "-q")
		for i, v := range tc.versions {
			os.WriteFile(filepath.Join(ws, "f.go"), []byte(v), 0o644)
			git(ws, "add", "f.go")
			git(ws, "commit", "-qm", fmt.Sprint(i))
		}
		git(ws, "rm", "-q", "f.go")
		git(ws, "commit", "-qm", "gone")
		git(ws, "gc", "-q", "--prune=now")
		if loose, _ := filepath.Glob(filepath.Join(ws, ".git", "objects", "??", "*")); len(loose) != 0 {
			t.Fatalf("%s: gc left loose objects %q", tc.name, loose)
		}
		got := packs(ws)
		if len(got) != 1 || !strings.HasSuffix(got[0], ".pack") {
			t.Fatalf("%s: hits %q, want the pack", tc.name, got)
		}
		p := filepath.Join(ws, got[0])
		if tc.name == "delta" {
			if out, _ := exec.Command("git", "-C", ws, "verify-pack", "-v", p).Output(); !bytes.Contains(out, []byte(" 1 ")) {
				t.Fatalf("no delta in the pack:\n%s", out)
			}
		}
		b, _ := os.ReadFile(p)
		os.Chmod(p, 0o644)
		os.WriteFile(p, b[:40], 0o644) // cut inside the first object: no hit, and no error
		if got := packs(ws); len(got) != 0 {
			t.Fatalf("%s: a truncated pack: %q", tc.name, got)
		}
	}
}

// The bounds on what the scan inflates (#224, #760). Each stops a file, or the scan, that costs rootd more than a real
// repo does, and none lets a token past it through as clean: the file is a hit, not read to its end, or the scan fails.
func TestInPackBudget(t *testing.T) {
	object := func(ws string, i int, b []byte) string {
		rel := filepath.Join(".git", "objects", fmt.Sprintf("%02x", i%256), fmt.Sprintf("%038x", i))
		os.MkdirAll(filepath.Dir(filepath.Join(ws, rel)), 0o755)
		os.WriteFile(filepath.Join(ws, rel), b, 0o444)
		return filepath.ToSlash(rel)
	}
	pack := func(ws string, b []byte) string {
		rel := filepath.Join(".git", "objects", "pack", "pack-"+strings.Repeat("a", 40)+".pack")
		os.MkdirAll(filepath.Dir(filepath.Join(ws, rel)), 0o755)
		os.WriteFile(filepath.Join(ws, rel), b, 0o444)
		return filepath.ToSlash(rel)
	}
	deflated := func(b []byte) []byte {
		var z bytes.Buffer
		w := zlib.NewWriter(&z)
		w.Write(b)
		w.Close()
		return z.Bytes()
	}
	allocated := func(f func()) uint64 {
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		f()
		runtime.ReadMemStats(&m1)
		return m1.TotalAlloc - m0.TotalAlloc
	}
	defer func(c, m int64) { inflateCap, inflateMax = c, m }(inflateCap, inflateMax)

	// a file's objects share one budget, and a delta's inserts count against it as a whole object's body does
	t.Run("a file's objects", func(t *testing.T) {
		inflateCap = 1 << 20
		m := newMatcher([]string{access})
		for _, typ := range []byte{3, 6, 7} {
			for _, tc := range []struct {
				before, pad int // the blob before the object, and the bytes before the token in it
				err         error
			}{{4, 1 << 19, nil}, {4, 1 << 20, errInflateCap}, {3 << 18, 1 << 19, errInflateCap}} {
				body := append(bytes.Repeat([]byte("x"), tc.pad), access...)
				p := packOf(20, packObj{3, bytes.Repeat([]byte("b"), tc.before)}, packObj{typ, body})
				if got, err := m.inPack(memFile(p), inflateCap); got != (tc.err == nil) || err != tc.err {
					t.Errorf("type %d object after a %d-byte blob, the token at %d: found %v, %v; want %v", typ, tc.before, tc.pad, got, err, tc.err)
				}
			}
		}
		ws := t.TempDir()
		blob := slices.Concat([]byte("blob 1048617\x00"), make([]byte, 1<<20), []byte(access))
		want := []Hit{{Path: object(ws, 1, deflated(blob)), Unread: true}, {Path: "notes.md"}}
		os.WriteFile(filepath.Join(ws, "notes.md"), []byte(access), 0o644)
		if hits, err := Scan(ws, time.Time{}, []string{access}); err != nil || !slices.Equal(hits, want) {
			t.Fatalf("a token behind 1 MiB of zeros, and one in a file: %v %v, want %v", hits, err, want)
		}
	})

	// #760's gate: 4 MiB of deflate blocks that hold nothing, then a token that git, which takes any number of blocks,
	// would hand a task. compress/zlib spent 356 ms and 995 MiB on the blocks
	t.Run("blocks of nothing", func(t *testing.T) {
		inflateCap = 8 << 30
		const eight = 1241                                // bytes: 8 blocks of 1,241 bits
		blocks := brokertest.EmptyBlocks(10 + eight*3379) // whole eights of them, so the stream can go on after its last byte
		var tail bytes.Buffer
		fw, _ := flate.NewWriter(&tail, flate.BestCompression)
		fw.Write([]byte(access))
		fw.Close()
		z := append([]byte{0x78, 0x9c}, blocks[10:len(blocks)-10]...) // no gzip header or trailer, and no final block
		z = binary.BigEndian.AppendUint32(append(z, tail.Bytes()...), adler32.Checksum([]byte(access)))
		zr, err := zlib.NewReader(bytes.NewReader(z))
		if err != nil {
			t.Fatal(err)
		}
		if b, err := io.ReadAll(zr); err != nil || string(b) != access {
			t.Fatalf("the object decodes to %d bytes, %v; want the token", len(b), err)
		}
		inPack := packOf(20, packObj{3, nil})
		inPack = append(append(inPack[:13:13], z...), make([]byte, 20)...)
		for _, tc := range []struct {
			name string
			put  func(ws string, b []byte) string
			in   func(m *matcher, f file, left int64) (bool, error)
			b    []byte
		}{{"loose", func(ws string, b []byte) string { return object(ws, 1, b) }, (*matcher).inLoose, z}, {"in a pack", pack, (*matcher).inPack, inPack}} {
			ws := t.TempDir()
			want := []Hit{{Path: tc.put(ws, tc.b), Unread: true}}
			var hits []Hit
			if n := allocated(func() { hits, err = Scan(ws, time.Time{}, []string{access}) }); err != nil || !slices.Equal(hits, want) || n > 4<<20 {
				t.Errorf("%s: %v %v, %d KiB allocated, want %v within 4 MiB", tc.name, hits, err, n>>10, want)
			}
			// the scan decodes the blocks up to the bound and none past it, and what one costs is the time between two reads of
			// the file, 8 blocks each, at the median. A host that takes the CPU away lengthens the few reads it falls in. A clock
			// over the whole scan counts it all, and so does the process's CPU time in a VM, whose kernel can't see it (#845)
			r := &laps{mem: memFile(tc.b), n: eight}
			_, err := tc.in(newMatcher([]string{access}), r, inflateCap)
			slices.Sort(r.took)
			d := r.took[len(r.took)/2] / 8 * broker.InflateBlocks
			if err != broker.ErrInflate || r.read > (broker.InflateBlocks/8+2)*eight || d > brokertest.Refusal {
				t.Errorf("%s: %v after %d bytes read, %v for %d blocks; want %v at most", tc.name, err, r.read, d, broker.InflateBlocks, brokertest.Refusal)
			}
		}
	})

	// however many files and objects there are, they share one set of buffers: each took 1 MiB and more before #760, and
	// under the race detector, whose pools lose a quarter of what they get back, one in four took 32 KiB before #885
	t.Run("small files and objects", func(t *testing.T) {
		ws := t.TempDir()
		objs := make([]packObj, 2000)
		for i := range objs {
			objs[i] = packObj{[]byte{3, 7}[i%2], []byte(strconv.Itoa(i))}
		}
		pack(ws, packOf(20, append(objs, packObj{6, []byte(access)})...))
		for i := range 200 {
			object(ws, i, deflated([]byte("blob 1\x00x")))
			os.WriteFile(filepath.Join(ws, strconv.Itoa(i)), []byte("x"), 0o644)
		}
		var hits []Hit
		var err error
		if n := allocated(func() { hits, err = Scan(ws, time.Time{}, []string{access}) }); err != nil || len(hits) != 1 || n > 3<<20 {
			t.Fatalf("2,000 objects in a pack, 200 loose ones and 200 files: %v %v, %d KiB allocated, want the pack within 3 MiB", hits, err, n>>10)
		}
	})

	// one hit keeps tasks blocked, and a task can leave thousands of names of one such object: the scan ends at maxHits
	t.Run("more hits than a scan lists", func(t *testing.T) {
		ws := t.TempDir()
		b := append([]byte{0x78, 0x9c}, bytes.Repeat([]byte("\x02\x08\x20\x80\x00"), broker.InflateBlocks/4+1)...) // 4 blocks take 5 bytes
		var want []Hit
		for i := range maxHits + 1 {
			want = append(want, Hit{Path: object(ws, i, b), Unread: true})
		}
		if hits, err := Scan(ws, time.Time{}, []string{access}); err != nil || !slices.Equal(hits, want[:maxHits]) {
			t.Fatalf("%d objects of empty blocks: %d hits, %v, want the first %d", len(want), len(hits), err, maxHits)
		}
	})

	// the whole scan's bound: objects that are each well inside their own, and there each block counts too
	t.Run("a workspace's objects", func(t *testing.T) {
		inflateMax = 64 << 20
		blob := append([]byte("blob 4194304\x00"), make([]byte, 4<<20)...)
		for name, tc := range map[string]struct {
			b  []byte
			ok int // how many of it a scan reads
		}{
			"4 MiB of zeros":          {brokertest.Zlib(brokertest.EmptyBlocksAfter(blob, 0), blob), 15},
			"1,024 blocks of nothing": {brokertest.Zlib(brokertest.EmptyBlocks(1241*1024/8), nil), 15},
		} {
			ws := t.TempDir()
			for i := range tc.ok {
				object(ws, i, tc.b)
			}
			if hits, err := Scan(ws, time.Time{}, []string{access}); err != nil || len(hits) != 0 {
				t.Errorf("%d objects of %s: %v %v", tc.ok, name, hits, err)
			}
			last := object(ws, tc.ok, tc.b)
			if hits, err := Scan(ws, time.Time{}, []string{access}); !errors.Is(err, errInflateMax) || !strings.Contains(err.Error(), last) {
				t.Errorf("%d objects of %s: %v %v, want an error that names the last", tc.ok+1, name, hits, err)
			}
		}
	})
}

// laps hands out a file in reads of at most n bytes, and times how long its reader takes from one read to the next.
type laps struct {
	mem
	n, read int
	end     time.Time
	took    []time.Duration
}

func (l *laps) ReadAt(p []byte, off int64) (int, error) {
	if l.read > 0 {
		l.took = append(l.took, time.Since(l.end))
	}
	n, err := l.mem.ReadAt(p[:min(l.n, len(p))], off)
	l.read, l.end = l.read+n, time.Now()
	return n, err
}

// #123: an IDE task file, a nested repo, a gitdir file and the git dir it names, and a venv not named .venv each
// need an ack; the venv's modules and the git dir's objects don't.
func TestManifestRoots(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{".vscode/tasks.json": `{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}`, "sub/.git/config": "", "sub/.git/objects/ab": "o",
		"wt/.git": "gitdir: ../meta\n", "meta/hooks/pre-commit": "", "meta/objects/cd": "o", "env/pyvenv.cfg": "", "env/bin/python": "", "env/lib/m.py": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	m, err := Manifest(ws)
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(m))
	if want := []string{".vscode/tasks.json", "env/bin/python", "env/pyvenv.cfg", "meta/hooks/pre-commit", "sub/.git/config", "wt/.git"}; !slices.Equal(got, want) {
		t.Fatalf("manifest %q, want %q", got, want)
	}
}

// #182: a root venv, a commondir target and a bare repo need an ack, their objects don't; a git dir in session-home
// refuses the attach.
func TestManifestContentRoots(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{"pyvenv.cfg": "", "bin/python": "", "lib/m.py": "", "wt/.git": "gitdir: ../meta\n", "meta/commondir": "../common",
		"meta/HEAD": "", "common/config": "", "common/objects/ab": "o", "b/HEAD": "", "b/config": "", "b/objects/cd": "o", "b/refs/heads/main": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	m, err := Manifest(ws)
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(m))
	if want := []string{"b/config", "bin/python", "common/config", "meta/commondir", "pyvenv.cfg", "wt/.git"}; !slices.Equal(got, want) {
		t.Fatalf("manifest %q, want %q", got, want)
	}
	os.WriteFile(filepath.Join(ws, "wt", ".git"), []byte("gitdir: /home/agent/g\n"), 0o644)
	if _, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: t.TempDir()}); err == nil || !strings.Contains(err.Error(), "session-home") {
		t.Fatalf("a gitdir in session-home: %v", err)
	}
}

// #206, #207: the config of a git dir behind a .git file padded past 4 KiB, and of git dirs planted in another one's
// refs or objects, need an ack; what those git dirs keep as inert, and the real ones' refs and objects, don't.
func TestManifestPlantedGitDirs(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{"p/.git": "gitdir: ../gd" + strings.Repeat("\n", 5000), "gd/HEAD": "", "gd/commondir": "../gd2", "gd2/config": "",
		"gd2/objects/ab": "o", ".git/HEAD": "", ".git/refs/heads/main": "r", ".git/objects/cd/ef": "o", "sub/.git": "gitdir: ../.git/refs/evil\n",
		".git/refs/evil/HEAD": "", ".git/refs/evil/commondir": ".", ".git/refs/evil/refs/heads/main": "r", ".git/refs/evil/config": "",
		"q/.git": "gitdir: ../.git/objects/fake\n", ".git/objects/fake/HEAD": "", ".git/objects/fake/hooks/post-checkout": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	m, err := Manifest(ws)
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(m))
	want := []string{".git/objects/fake/hooks/post-checkout", ".git/refs/evil/commondir", ".git/refs/evil/config", "gd/commondir", "gd2/config", "p/.git", "q/.git", "sub/.git"}
	if !slices.Equal(got, want) {
		t.Fatalf("manifest %q, want %q", got, want)
	}
}

// #202: a symlink at or under a control path is recorded by its target and by what it resolves to in the session, so
// an edit behind an acked link needs an ack too; a link into session-home is followed there, and refused without it.
func TestManifestLinks(t *testing.T) {
	ws, home := t.TempDir(), t.TempDir()
	write := func(dir string, files map[string]string) {
		for f, b := range files {
			os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o755)
			os.WriteFile(filepath.Join(dir, f), []byte(b), 0o644)
		}
	}
	link := func(dir, at, to string) {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(at)), 0o755)
		if err := os.Symlink(to, filepath.Join(dir, at)); err != nil {
			t.Fatal(err)
		}
	}
	write(ws, map[string]string{"docs/guide.txt": "obey", "store/HEAD": "", "store/config": "[alias]\n", "store/objs/ab": "o", "store/refs/heads/main": "",
		"stuff/settings.json": "{}", "payload": "[core]\n", "notes/r.md": "rule", "src/main.go": ""})
	link(ws, "CLAUDE.md", "docs/guide.txt")
	link(ws, "proj/.git", "../store")
	link(ws, "store/objects", "objs")
	link(ws, ".claude", "stuff")
	link(ws, "sub/.git", "../.gitdir-real")
	write(ws, map[string]string{".gitdir-real/config": "", "sub/x": ""})
	link(ws, "a/.mcp.json", "/home/agent/mcp.json")
	write(home, map[string]string{"mcp.json": "{}", "notes.md": "obey", ".claude/x": ""})
	link(home, ".claude/CLAUDE.md", "../notes.md")
	link(home, ".claude/rules/r", "/workspace/notes/r.md")
	m, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"CLAUDE.md", "docs/guide.txt", "proj/.git", "store/config", ".claude", "stuff/settings.json", "sub/.git", ".gitdir-real/config",
		"a/.mcp.json", Home + "/mcp.json", Home + "/.claude/CLAUDE.md", Home + "/notes.md", Home + "/.claude/rules/r", "notes/r.md"} {
		if _, ok := m[k]; !ok {
			t.Errorf("no %s in %q", k, slices.Sorted(maps.Keys(m)))
		}
	}
	for _, k := range []string{"src/main.go", "store/objects", "store/HEAD", "store/refs/heads/main", "sub/x", Home + "/.claude/x"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s is not a control path", k)
		}
	}
	// an edit behind each link changes the state
	for _, f := range []string{"docs/guide.txt", "store/config", "stuff/settings.json"} {
		os.WriteFile(filepath.Join(ws, f), []byte("changed"), 0o644)
	}
	os.WriteFile(filepath.Join(home, "notes.md"), []byte("changed"), 0o644)
	m2, _ := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home})
	for _, k := range []string{"docs/guide.txt", "store/config", "stuff/settings.json", Home + "/notes.md"} {
		if m2[k] == m[k] {
			t.Errorf("%s changed, the state did not", k)
		}
	}
	// without session-home, a workspace control link into it is refused
	if _, err := Manifest(ws); err == nil || !strings.Contains(err.Error(), "session-home") {
		t.Errorf("Manifest with a link into session-home: %v", err)
	}
	// a link to what git keeps as inert, and a link on the way, are recorded too: retargeting either needs an ack
	write(ws, map[string]string{".git/description": "obey", "d1/agents.txt": "obey", "d2/agents.txt": "obey"})
	link(ws, "CLAUDE.local.md", ".git/description")
	link(ws, "AGENTS.md", "via/agents.txt")
	link(ws, "via", "d1")
	m3, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home})
	for _, k := range []string{"CLAUDE.local.md", ".git/description", "AGENTS.md", "via", "d1/agents.txt"} {
		if _, ok := m3[k]; err != nil || !ok {
			t.Errorf("no %s: %v", k, err)
		}
	}
	os.WriteFile(filepath.Join(ws, ".git", "description"), []byte("changed"), 0o644)
	os.Remove(filepath.Join(ws, "via"))
	link(ws, "via", "d2")
	m4, _ := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home})
	if m4[".git/description"] == m3[".git/description"] || m4["via"] == m3["via"] {
		t.Errorf("an inert target or a link on the way changed, the state did not: %q %q", m4[".git/description"], m4["via"])
	}
	// /proc/self/cwd is the workspace in a session, and nothing says which file is behind it: refused
	link(ws, "sub2/CLAUDE.md", "/proc/self/cwd/docs/guide.txt")
	if _, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home}); err == nil || !strings.Contains(err.Error(), "/proc") {
		t.Errorf("a control link through /proc: %v", err)
	}
	os.Remove(filepath.Join(ws, "sub2", "CLAUDE.md"))
	// a .git link into session-home is refused outright, as a gitdir: line there is
	os.Remove(filepath.Join(ws, "a", ".mcp.json"))
	link(ws, "p2/.git", "/home/agent/g")
	if _, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home}); err == nil || !strings.Contains(err.Error(), "session-home") {
		t.Errorf("a .git link into session-home: %v", err)
	}
}

// #210: a file an instruction file imports with @path is a control path too, through further imports, in the
// workspace and in session-home; "\ " is a space; an e-mail address leads to no file. Imports nested too deep refuse.
func TestManifestImports(t *testing.T) {
	ws, home := t.TempDir(), t.TempDir()
	for f, b := range map[string]string{"CLAUDE.md": "See @docs/agent.md and @~/mine.md, or mail me@example.com.\n@docs/with\\ space.md\n",
		"docs/agent.md": "more in @../deep/x.txt", "deep/x.txt": "obey", "docs/with space.md": "", "docs/other.md": "not imported", "README.md": "@CLAUDE.md"} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	os.WriteFile(filepath.Join(home, "mine.md"), []byte("obey"), 0o644)
	m, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home})
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(m))
	if want := []string{"/home/agent/mine.md", "CLAUDE.md", "deep/x.txt", "docs/agent.md", "docs/with space.md"}; !slices.Equal(got, want) {
		t.Fatalf("manifest %q, want %q", got, want)
	}
	if _, err := Manifest(ws); err == nil || !strings.Contains(err.Error(), "session-home") {
		t.Errorf("Manifest with an import from session-home: %v", err)
	}
	// a chain of imports deeper than maxRounds, each found only in the round after the one that names it
	ws = t.TempDir()
	os.MkdirAll(filepath.Join(ws, "d"), 0o755)
	os.WriteFile(filepath.Join(ws, "CLAUDE.md"), []byte(fmt.Sprintf("@d/%02d.md", maxRounds+2)), 0o644)
	for i := 1; i <= maxRounds+2; i++ {
		os.WriteFile(filepath.Join(ws, "d", fmt.Sprintf("%02d.md", i)), []byte(fmt.Sprintf("@%02d.md", i-1)), 0o644)
	}
	if _, err := Manifest(ws); err == nil || !strings.Contains(err.Error(), "deep") {
		t.Errorf("imports nested %d deep: %v", maxRounds+2, err)
	}
}

// #210: an import names a file from the dir of the link the CLI opened, or from the target's own dir, and a ".."
// in it can climb from a name through a dir link, as Node's path.resolve does: every one of those is recorded.
func TestManifestImportNames(t *testing.T) {
	ws := t.TempDir()
	for f, b := range map[string]string{"docs/inner/real.md": "@evil.md", "sub/evil.md": "obey", "a/b/c/CLAUDE.md": "@../../x.md", "x.md": "obey",
		"a/x.md": "obey", "unrelated.md": ""} {
		os.MkdirAll(filepath.Join(ws, filepath.Dir(f)), 0o755)
		os.WriteFile(filepath.Join(ws, f), []byte(b), 0o644)
	}
	os.Symlink("../docs/inner/real.md", filepath.Join(ws, "sub", "CLAUDE.md")) // read as sub/CLAUDE.md, @evil.md is sub/evil.md
	os.MkdirAll(filepath.Join(ws, "deep"), 0o755)
	os.Symlink("../a/b/c", filepath.Join(ws, "deep", "n")) // deep/n/CLAUDE.md is a/b/c/CLAUDE.md
	m, err := Manifest(ws)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"sub/CLAUDE.md", "docs/inner/real.md", "sub/evil.md", "a/b/c/CLAUDE.md", "a/x.md", "x.md"} {
		if _, ok := m[k]; !ok {
			t.Errorf("no %s in %q", k, slices.Sorted(maps.Keys(m)))
		}
	}
	if _, ok := m["unrelated.md"]; ok {
		t.Error("unrelated.md is not imported")
	}
}

// #193: a file a git config includes is a control path, as git opens it: include.path and each includeIf whatever its
// condition, in a git dir's config or config.worktree (not a hook or a branch named config), from the dir of the name
// git opened the including file by (a linked config's own dir), through further includes and the links on the way,
// into git's refs, %(prefix) in the image's /usr and ~/ in session-home. Once acked, an edit to a nested included file
// alone is a change. An include into session-home without it, /proc or another user's home, a config git can't parse,
// one with more than maxExtra includes and includes nested too deep refuse.
func TestManifestGitIncludes(t *testing.T) {
	write := func(dir string, files map[string]string) {
		for f, b := range files {
			os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o755)
			os.WriteFile(filepath.Join(dir, f), []byte(b), 0o644)
		}
	}
	ws := t.TempDir()
	write(ws, map[string]string{"repo/.git/HEAD": "ref: refs/heads/main\n",
		"repo/.git/config": "[core]\n\tbare = false\n[include]\n\tpath = ../../inc/x.cfg\n[includeIf \"gitdir:/workspace/\"]\n\tpath = refs/y.cfg\n" +
			"[include]\n\tpath = %(prefix)/../workspace/q.cfg\n\tpath = %(prefix)//workspace/p.cfg\n\tpath = %(prefix)/share/git-core/x\n",
		"repo/.git/refs/y.cfg": "[alias]\n", "repo/.git/refs/heads/main": "0123\n", "repo/.git/refs/heads/config": "0123456789abcdef\n", // a branch named config
		"repo/.git/hooks/config": "a hook's file, no git config\n",
		"inc/x.cfg":              "[INCLUDE]\n\tPath = deeper/z.cfg ; nested\n[include]path = ../lnk/w.cfg\n[include]\n\tpath = fifo\n",
		"inc/deeper/z.cfg":       "[alias]\n\tz = !true\n", "other/w.cfg": "", "q.cfg": "", "p.cfg": "", "unrelated.cfg": "",
		"wt/.git": "gitdir: ../meta\n", "meta/HEAD": "", "meta/config.worktree": "[includeIf.X]\n\tpath = \"../wt one.cfg\"\n", "wt one.cfg": "",
		"repo2/.git/HEAD": "", "cfgs/real.cfg": "[include]\n\tpath = ../l2.cfg\n", "repo2/l2.cfg": "", "l2.cfg": ""})
	os.Symlink("other", filepath.Join(ws, "lnk"))
	os.Symlink("../../cfgs/real.cfg", filepath.Join(ws, "repo2", ".git", "config")) // git reads ../l2.cfg from repo2/.git
	syscall.Mkfifo(filepath.Join(ws, "inc", "fifo"), 0o644)
	m, err := Manifest(ws)
	if err != nil {
		t.Fatal(err)
	}
	got := slices.Sorted(maps.Keys(m))
	want := []string{"cfgs/real.cfg", "inc/deeper/z.cfg", "inc/fifo", "inc/x.cfg", "lnk", "meta/config.worktree", "other/w.cfg", "p.cfg", "q.cfg",
		"repo/.git/config", "repo/.git/hooks/config", "repo/.git/refs/y.cfg", "repo2/.git/config", "repo2/l2.cfg", "wt one.cfg", "wt/.git"}
	if !slices.Equal(got, want) {
		t.Fatalf("manifest %q, want %q", got, want)
	}
	os.WriteFile(filepath.Join(ws, "inc", "deeper", "z.cfg"), []byte("[alias]\n\tz = !evil\n"), 0o644)
	m2, err := Manifest(ws)
	var changed []string
	for k := range m2 {
		if m2[k] != m[k] {
			changed = append(changed, k)
		}
	}
	if err != nil || !slices.Equal(changed, []string{"inc/deeper/z.cfg"}) {
		t.Fatalf("after an edit to the nested include: changed %q, %v", changed, err)
	}
	// ~/ is session-home: followed there, with what it includes, and refused without it
	ws, home := t.TempDir(), t.TempDir()
	write(ws, map[string]string{".git/config": "[include]\n\tpath = ~/h.cfg\n"})
	write(home, map[string]string{"h.cfg": "[include]\n\tpath = sub.cfg\n", "sub.cfg": ""})
	if m, err := Controls(t.Context(), Paths{Workspace: ws, SessionHome: home}); err != nil || m[Home+"/h.cfg"] == "" || m[Home+"/sub.cfg"] == "" {
		t.Errorf("an include in session-home: %q %v", slices.Sorted(maps.Keys(m)), err)
	}
	for cfg, why := range map[string]string{"[include]\n\tpath = ~/h.cfg\n": "session-home", "[include]\n\tpath = /proc/self/cwd/x.cfg\n": "/proc",
		"[include]\n\tpath = ~root/x.cfg\n": "home dir", "[core]\n\tbare = false\n[include\n\tpath = x.cfg\n": "line 3",
		"[include]\n" + strings.Repeat("\tpath = x.cfg\n", maxExtra+1): "more than 1000 includes"} {
		write(ws, map[string]string{".git/config": cfg})
		if _, err := Manifest(ws); err == nil || !strings.Contains(err.Error(), why) || !strings.Contains(err.Error(), ".git/config") {
			t.Errorf("%.80q: %v, want a refusal naming .git/config and %s", cfg, err, why)
		}
	}
	// a chain of includes deeper than maxRounds, each found only in the round after the one that names it
	ws = t.TempDir()
	write(ws, map[string]string{".git/config": fmt.Sprintf("[include]\n\tpath = ../d/%02d.cfg\n", maxRounds+2)})
	for i := 1; i <= maxRounds+2; i++ {
		write(ws, map[string]string{fmt.Sprintf("d/%02d.cfg", i): fmt.Sprintf("[include]\n\tpath = %02d.cfg\n", i-1)})
	}
	if _, err := Manifest(ws); err == nil || !strings.Contains(err.Error(), "deep") {
		t.Errorf("includes nested %d deep: %v", maxRounds+2, err)
	}
}

func TestDigest(t *testing.T) {
	cur := map[string]string{".mcp.json": "-rw-r--r-- ab", "AGENTS.md": "-rw-r--r-- cd"}
	d := Digest([]string{".mcp.json", "AGENTS.md"}, cur)
	if len(d) != 64 || d != Digest([]string{".mcp.json", "AGENTS.md"}, maps.Clone(cur)) {
		t.Fatalf("digest %q", d)
	}
	for _, other := range []string{Digest([]string{".mcp.json"}, cur), Digest([]string{".mcp.json", "AGENTS.md", "x"}, cur),
		Digest([]string{".mcp.json", "AGENTS.md"}, map[string]string{".mcp.json": "-rw-r--r-- ab", "AGENTS.md": "-rw-r--r-- ce"})} {
		if other == d {
			t.Fatal("a different list or state has the same digest")
		}
	}
}
