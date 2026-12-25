package attach

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/keys"
	"agentbox/internal/task"
)

const (
	loginA = "sk-ant-oat01-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz-A"
	loginB = "sk-ant-oat01-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz-B"
)

func loginDB(t *testing.T) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.Exec(LoginSchema); err != nil {
		t.Fatal(err)
	}
	return db
}

// #370: the login is in one file of session-home that only the agent's account reads, and rootd's db has its hash. The
// token scan takes it from that file and reports it in the workspace, in a git object too. attach status names the agent
// and the time alone. A second save replaces the first, and a removal leaves neither file nor row, whatever was there.
func TestSavedLogin(t *testing.T) {
	db, home, uid, gid := loginDB(t), t.TempDir(), os.Getuid(), os.Getgid()
	p := filepath.Join(home, task.LoginFile)
	if l, ok, err := SavedLogin(db, home, "a"); ok || err != nil {
		t.Fatalf("no login: %+v %v", l, err)
	}
	at := time.UnixMilli(1_798_000_000_000)
	for i, tok := range []string{loginA, loginB} {
		if err := SaveLogin(db, home, "a", tok, uid, gid, at.Add(time.Duration(i)*time.Hour)); err != nil {
			t.Fatal(err)
		}
		l, ok, err := SavedLogin(db, home, "a")
		if !ok || err != nil || l.Hash != keys.LoginHash(tok) || l.Saved != at.Add(time.Duration(i)*time.Hour).UnixMilli() {
			t.Errorf("login %d: %+v %v %v", i, l, ok, err)
		}
		if fi, err := os.Lstat(p); err != nil || fi.Mode() != 0o600 {
			t.Errorf("the file's mode: %v %v", fi.Mode(), err)
		}
		if ts, err := Tokens(home); err != nil || !slices.Equal(ts, []string{tok}) {
			t.Errorf("the token scan looks for %d token(s), %v", len(ts), err)
		}
	}
	ws, note := t.TempDir(), "token: "+loginB+"\n"
	object := filepath.Join(".git", "objects", blobID(note)[:2], blobID(note)[2:])
	for rel, b := range map[string][]byte{"note": []byte(note), object: deflate(fmt.Appendf(nil, "blob %d\x00%s", len(note), note), 6), "other": []byte(loginA)} {
		if err := errors.Join(os.MkdirAll(filepath.Dir(filepath.Join(ws, rel)), 0o755), os.WriteFile(filepath.Join(ws, rel), b, 0o644)); err != nil {
			t.Fatal(err)
		}
	}
	ts, _ := Tokens(home)
	if hits, err := Scan(ws, time.Time{}, ts); err != nil || !slices.Equal(hits, []Hit{{Path: object}, {Path: "note"}}) {
		t.Errorf("the token scan reports %v, %v", hits, err)
	}
	ls, err := Logins(db)
	if b, _ := json.Marshal(ls); err != nil || string(b) != fmt.Sprintf(`[{"agent":"a","saved_ms":%d}]`, at.Add(time.Hour).UnixMilli()) {
		t.Errorf("attach status: %s %v", b, err)
	}
	if _, ok, err := SavedLogin(db, home, "b"); ok || err != nil {
		t.Errorf("another agent has the login: %v %v", ok, err)
	}
	for range 2 { // the second time there is nothing left to remove
		if err := RemoveLogin(db, home, "a"); err != nil {
			t.Fatal(err)
		}
		_, ok, err := SavedLogin(db, home, "a")
		if _, serr := os.Lstat(p); ok || err != nil || !os.IsNotExist(serr) {
			t.Errorf("after the removal: %v %v, the file %v", ok, err, serr)
		}
	}
	os.WriteFile(p, []byte(`{"token":"`+loginA+`"}`), 0o600) // rootd stopped between the file and the row
	if err := RemoveLogin(db, home, "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("a login with no row stays: %v", err)
	}
	if err := RemoveLogin(db, filepath.Join(home, "none"), "a"); err != nil {
		t.Errorf("no session-home: %v", err)
	}
	// a removal that a power cut can undo keeps its row: the file could be back, and nobody would know
	if err := SaveLogin(db, home, "a", loginA, uid, gid, at); err != nil {
		t.Fatal(err)
	}
	sync := syncDir
	syncDir = func(string) error { return errors.New("not on disk") }
	err = RemoveLogin(db, home, "a")
	syncDir = sync
	if ls, lerr := Logins(db); err == nil || len(ls) != 1 || lerr != nil {
		t.Errorf("a removal that is not on disk: %v, rows %v %v", err, ls, lerr)
	}
	// a session put a dir at the file's name: no login is there, and the dir keeps no agent from being removed. A save
	// says what is in the way
	if err := SaveLogin(db, home, "a", loginA, uid, gid, at); err != nil {
		t.Fatal(err)
	}
	os.Remove(p)
	os.MkdirAll(filepath.Join(p, "x"), 0o700)
	if err := RemoveLogin(db, home, "a"); err != nil {
		t.Errorf("a removal with a dir in its place: %v", err)
	}
	if err := SaveLogin(db, home, "a", loginA, uid, gid, at); err == nil || !strings.Contains(err.Error(), task.LoginFile) {
		t.Errorf("a save with a dir in its place: %v", err)
	}
	if ls, err := Logins(db); len(ls) != 0 || err != nil {
		t.Errorf("rows after a removal and a save that failed: %v %v", ls, err)
	}
}

// #370: session-home is the agent's to write. A save never writes through what a session left at the file's name, and a
// login that a session took away, broke or swapped for another is an error with no byte of it, never no login: the
// attach would go on with the box's key.
func TestSavedLoginHostile(t *testing.T) {
	db, home, uid, gid := loginDB(t), t.TempDir(), os.Getuid(), os.Getgid()
	p, out := filepath.Join(home, task.LoginFile), filepath.Join(t.TempDir(), "outside")
	os.WriteFile(out, []byte("untouched"), 0o600)
	plant := map[string]func() error{
		"a link outside":  func() error { return os.Symlink(out, p) },
		"another name":    func() error { return os.Link(out, p) },
		"a directory":     func() error { return os.Mkdir(p, 0o700) },
		"a dangling link": func() error { return os.Symlink("nowhere", p) },
		"another's login": func() error { return os.WriteFile(p, []byte(`{"token":"`+loginB+`"}`), 0o600) },
		"no JSON":         func() error { return os.WriteFile(p, []byte(loginA), 0o600) },
		"an API key": func() error {
			return os.WriteFile(p, []byte(`{"token":"sk-ant-api03-`+strings.Repeat("a", 90)+`"}`), 0o600)
		},
		"nothing in it":     func() error { return os.WriteFile(p, nil, 0o600) },
		"nothing":           func() error { return nil },
		"two logins in one": func() error { return os.WriteFile(p, []byte(`{"token":"`+loginA+`"}{"token":"`+loginB+`"}`), 0o600) },
	}
	for name, f := range plant {
		if err := SaveLogin(db, home, "a", loginA, uid, gid, time.Now()); err != nil {
			t.Fatal(err)
		}
		os.Remove(p)
		if err := f(); err != nil {
			t.Fatal(err)
		}
		if l, ok, err := SavedLogin(db, home, "a"); ok || err == nil || strings.Contains(err.Error(), "MADEUP") || !strings.Contains(err.Error(), task.LoginFile) {
			t.Errorf("%s: %+v %v %v", name, l, ok, err)
		}
		if err := SaveLogin(db, home, "a", loginA, uid, gid, time.Now()); err != nil {
			t.Errorf("%s: a new save: %v", name, err)
		}
		if _, ok, err := SavedLogin(db, home, "a"); !ok || err != nil {
			t.Errorf("%s: after a new save: %v %v", name, ok, err)
		}
		if fi, err := os.Lstat(p); err != nil || fi.Mode() != 0o600 {
			t.Errorf("%s: the file after a new save: %v %v", name, fi, err)
		}
		if b, _ := os.ReadFile(out); string(b) != "untouched" {
			t.Fatalf("%s: a save wrote outside session-home: %d bytes", name, len(b))
		}
	}
	if err := SaveLogin(db, home, "a", loginA, uid+1, gid, time.Now()); err == nil {
		t.Error("a session-home of another account takes the login")
	}
	db.Exec(`DROP TABLE attach_logins`)
	if err := SaveLogin(db, home, "a", loginB, uid, gid, time.Now()); err == nil {
		t.Error("a save with no row passes")
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Errorf("a login whose row could not be written stays: %v", err)
	}
	if _, ok, err := SavedLogin(db, home, "a"); ok || err == nil {
		t.Errorf("a db that can't answer: %v %v", ok, err)
	}
}

// #370: a session on a login starts Claude Code without the gateway token, which it would send in the login's place, and
// attachrun knows to hand it the login. The rest of the session is the same, and nothing on its command line is secret.
func TestUseLogin(t *testing.T) {
	id := "ses_01JAAAAAAAAAAAAAAAAAAAAAAA"
	s := Session{ID: id, Agent: "a", TTY: "/dev/pts/1", Dir: Workspace, Env: []string{"HOME=/home/agent", "ANTHROPIC_BASE_URL=u", "ANTHROPIC_AUTH_TOKEN=" + task.LLMKey, "Z=1"},
		Argv: []string{"/usr/local/bin/agentbox", "attachrun", "--session", id, "--", "claude", "--", "--login"}}
	was := s
	s.UseLogin()
	if !slices.Equal(s.Env, []string{"HOME=/home/agent", "ANTHROPIC_BASE_URL=u", "Z=1"}) {
		t.Errorf("env %v", s.Env)
	}
	if !slices.Equal(s.Argv, []string{"/usr/local/bin/agentbox", "attachrun", "--session", id, "--login", "--", "claude", "--", "--login"}) {
		t.Errorf("argv %v", s.Argv)
	}
	if !slices.Contains(was.Env, "ANTHROPIC_AUTH_TOKEN="+task.LLMKey) || slices.Contains(was.Argv[:4], "--login") {
		t.Errorf("a copy of the session changed too: %v %v", was.Env, was.Argv)
	}
}

// #370: a session's processes can hold the login, so a core of one keeps no memory page: apport or systemd-coredump would
// keep the login outside session-home.
func TestSessionCore(t *testing.T) {
	if a := strings.Join(Podman{}.Argv(Session{ID: "ses_1", Agent: "a"}), " "); !strings.Contains(a, " -p CoredumpFilter=elf-headers ") {
		t.Errorf("a core of the session keeps its memory: %s", a)
	}
}
