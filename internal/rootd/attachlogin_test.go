package rootd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/keys"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/task"
)

const (
	loginA = "sk-ant-oat01-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz-A"
	loginB = "sk-ant-oat01-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz-B"
)

// loginRig is a server with agent claude, whose session-home is empty: every audit record and log line lands in out.
func loginRig(t *testing.T) (s *server, home string, out *bytes.Buffer) {
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := accounts.Add(db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	quickStop(t, os.Getuid(), os.Getgid())
	p := attach.AgentPaths(root, "claude", "")
	for _, d := range []string{p.SessionHome, p.Workspace} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	out = &bytes.Buffer{}
	log.SetOutput(out)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	s = &server{db: db, cfg: Config{AttachRoot: root}, audit: func(m map[string]any) error {
		b, _ := json.Marshal(m)
		fmt.Fprintf(out, "%s\n", b)
		return nil
	}}
	return s, p.SessionHome, out
}

// adminOp is one request on the admin socket.
func adminOp(s *server, r request) reply { return s.handle(sockAdmin, peer{}, r) }

// #370: attach login and attach logout are admin ops with an INTENT and a RESULT that name the agent alone. The token is
// in session-home's one file and nowhere else: not in rootd.db, a record, a log line or a reply. attach status says
// whose login is saved, and nothing about logins where there is none. A rescan still looks for a login that was
// replaced or removed: a session can have copied it.
func TestAttachLogin(t *testing.T) {
	s, home, out := loginRig(t)
	const none = `{"blocks":[],"ok":true}`
	if rep := jsonOf(adminOp(s, request{Op: "attach.status"})); rep != none {
		t.Fatalf("attach status with no login: %s", rep)
	}
	replies := ""
	for _, tok := range []string{loginA, loginB} {
		rep := adminOp(s, request{Op: "attach.login", Name: "claude", Value: ptr(tok)})
		replies += jsonOf(rep)
		if l, ok, err := attach.SavedLogin(s.db, home, "claude"); rep["ok"] != true || !ok || err != nil || l.Hash != keys.LoginHash(tok) {
			t.Fatalf("attach login: %v; saved %v %v", rep, ok, err)
		}
	}
	st := adminOp(s, request{Op: "attach.status"})
	if ls, _ := st["logins"].([]attach.LoginRow); len(ls) != 1 || ls[0].Agent != "claude" || time.Since(time.UnixMilli(ls[0].Saved)) > time.Minute {
		t.Errorf("attach status: %v", st)
	}
	replies += jsonOf(st)
	if rep := adminOp(s, request{Op: "attach.logout", Name: "claude"}); rep["ok"] != true {
		t.Fatalf("attach logout: %v", rep)
	}
	if _, err := os.Lstat(filepath.Join(home, task.LoginFile)); !os.IsNotExist(err) {
		t.Errorf("the login after a logout: %v", err)
	}
	if rep := jsonOf(adminOp(s, request{Op: "attach.status"})); rep != none {
		t.Errorf("attach status after a logout: %s", rep)
	}
	if rep := adminOp(s, request{Op: "attach.logout", Name: "claude"}); rep["ok"] != true {
		t.Errorf("a logout with no login: %v", rep)
	}
	if ts, err := s.agentSeen("claude").All(); err != nil || !slices.Contains(ts, loginA) || !slices.Contains(ts, loginB) {
		t.Errorf("a rescan looks for %d of the 2 logins that went, %v", len(ts), err)
	}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil && m["type"] == "INTENT" && jsonOf(m["args"]) != `{"name":"claude"}` {
			t.Errorf("the INTENT's args: %s", l)
		}
	}
	db := ""
	for _, f := range []string{"rootd.db", "rootd.db-wal"} {
		b, _ := os.ReadFile(filepath.Join(s.cfg.AttachRoot, f))
		db += string(b)
	}
	for where, text := range map[string]string{"a reply": replies, "the audit or the journal": out.String(), "rootd.db": db} {
		if text == "" || strings.Contains(text, "MADEUP") {
			t.Errorf("%s holds a login, or is empty", where)
		}
	}
	if n := strings.Count(out.String(), `"type":"INTENT"`); n != 4 || strings.Count(out.String(), `"status":"executed"`) != n {
		t.Errorf("records:\n%s", out)
	}
}

// #370: what attach login refuses, with no record and nothing saved, and never with a byte of the value: anything but a
// token of claude setup-token's, an agent that isn't there or was removed, and an agent whose attach lives, since the
// session's requests must carry the login it started with. With auditd down it changes nothing either.
func TestAttachLoginRefused(t *testing.T) {
	s, home, out := loginRig(t)
	key := "sk-ant-api03-MADEUP" + strings.Repeat("k", 80)
	for name, c := range map[string]struct {
		r    request
		want string
	}{
		"no value":       {request{Op: "attach.login", Name: "claude"}, "claude setup-token"},
		"an API key":     {request{Op: "attach.login", Name: "claude", Value: &key}, "agentbox secret set --name anthropic-api-key"},
		"half a token":   {request{Op: "attach.login", Name: "claude", Value: ptr("sk-ant-oat01-MADEUP")}, "claude setup-token"},
		"two lines":      {request{Op: "attach.login", Name: "claude", Value: ptr(loginA + "\n" + loginB)}, "claude setup-token"},
		"a bad name":     {request{Op: "attach.login", Name: "../claude", Value: ptr(loginA)}, "bad agent name"},
		"no such agent":  {request{Op: "attach.login", Name: "other", Value: ptr(loginA)}, accounts.ErrNotFound.Error()},
		"no agent named": {request{Op: "attach.logout"}, "bad agent name"},
	} {
		if rep := adminOp(s, c.r); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), c.want) || strings.Contains(fmt.Sprint(rep), "MADEUP") {
			t.Errorf("%s: %v", name, rep)
		}
	}
	for _, id := range []string{ids.New(ids.Session), "undo:snap_01KAXH6QW3V9B6M6T8B4N2J5RC"} {
		if err := attach.Begin(s.db, "claude", id, time.Now()); err != nil {
			t.Fatal(err)
		}
		for _, r := range []request{{Op: "attach.login", Name: "claude", Value: ptr(loginA)}, {Op: "attach.logout", Name: "claude"}} {
			if rep := adminOp(s, r); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), attach.ErrLive.Error()) {
				t.Errorf("%s while %s holds the agent: %v", r.Op, id, rep)
			}
		}
		attach.End(s.db, "claude", id, nil)
	}
	if out.Len() != 0 {
		t.Errorf("a refused login left records or log lines:\n%s", out)
	}
	audit := s.audit
	s.audit = func(map[string]any) error { return errors.New("auditd down") }
	if rep := adminOp(s, request{Op: "attach.login", Name: "claude", Value: ptr(loginA)}); rep["ok"] != false {
		t.Errorf("with auditd down: %v", rep)
	}
	if _, err := os.Lstat(filepath.Join(home, task.LoginFile)); !os.IsNotExist(err) {
		t.Errorf("a refused login saved its file: %v", err)
	}
	s.audit = audit
	// a save that fails says so in the RESULT, the reply and the journal, with no byte of the login in any
	os.Chmod(home, 0o500)
	defer os.Chmod(home, 0o700)
	if os.Getuid() != 0 { // root writes there all the same
		rep := adminOp(s, request{Op: "attach.login", Name: "claude", Value: ptr(loginA)})
		if rep["ok"] != false || !strings.Contains(out.String(), `"status":"failed"`) || strings.Contains(out.String()+fmt.Sprint(rep), "MADEUP") {
			t.Errorf("a save that fails: %v\n%s", rep, out)
		}
	}
	// a person's own login never becomes the box's key, which runs tasks
	if rep := adminOp(s, request{Op: "secret.set", Name: "anthropic-api-key", Value: ptr(" " + loginA)}); rep["ok"] != false ||
		!strings.Contains(fmt.Sprint(rep["error"]), "agentbox attach login") || strings.Contains(fmt.Sprint(rep), "MADEUP") {
		t.Errorf("secret set with a Claude login: %v", rep)
	}
}

// #370: agent.remove takes the saved login away before anything else: the OS half keeps session-home in the archive, and
// no login may stay there. If it can't, the agent stays. A new agent of the name has no login.
func TestAgentRemoveLogin(t *testing.T) {
	g, dir := agentRig(t)
	s := g.s
	s.cfg.AttachRoot = dir
	quickStop(t, os.Getuid(), os.Getgid())
	home := attach.AgentPaths(dir, "claude", "").SessionHome
	file := filepath.Join(home, task.LoginFile)
	os.MkdirAll(home, 0o700)
	if rep := adminOp(s, request{Op: "attach.login", Name: "claude", Value: ptr(loginA)}); rep["ok"] != true {
		t.Fatal(rep)
	}
	if os.Getuid() != 0 {
		os.Chmod(home, 0o500)
		rep := agentCall(s, "agent.remove", "claude")
		if _, err := accounts.Lookup(s.db, "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "the agent stays") || err != nil {
			t.Errorf("a removal that can't delete the login: %v, the agent %v", rep, err)
		}
		os.Chmod(home, 0o700)
	}
	s.applyOS = func() error {
		if _, err := os.Lstat(file); !os.IsNotExist(err) {
			t.Errorf("the OS half finds the login: %v", err)
		}
		return nil
	}
	for _, op := range []string{"agent.remove", "agent.add"} {
		if rep := agentCall(s, op, "claude"); rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
	}
	if l, err := attach.Logins(s.db); len(l) != 0 || err != nil {
		t.Errorf("the new agent's logins: %v %v", l, err)
	}
}
