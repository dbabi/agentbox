package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/task"
)

// fakeSvcs stands in for svc-<svc>.sock: each call as "<svc> <call> <task>" in events (shared with the audit records
// a test logs there), and each trace a register carried. refuse names a service whose register is refused.
type fakeSvcs struct {
	mu     sync.Mutex
	events []string
	traces []string
	refuse string
	noSvc  string // ErrNoSvc for this one, as on a box without it
}

func (f *fakeSvcs) add(e string) { f.mu.Lock(); f.events = append(f.events, e); f.mu.Unlock() }

func (f *fakeSvcs) call(svc string, req map[string]any) (map[string]any, error) {
	if svc == f.noSvc {
		return nil, ErrNoSvc
	}
	f.add(fmt.Sprintf("%s %s %s", svc, req["call"], req["task"]))
	f.mu.Lock()
	defer f.mu.Unlock()
	if tr, ok := req["trace"]; ok {
		f.traces = append(f.traces, svc+" "+tr.(string))
	}
	if req["call"] == "register" && svc == f.refuse {
		return map[string]any{"ok": false, "error": "refused by the test"}, nil
	}
	return map[string]any{"ok": true}, nil
}

func (f *fakeSvcs) log() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.events) }

func (f *fakeSvcs) reset() { f.mu.Lock(); f.events, f.traces = nil, nil; f.mu.Unlock() }

// listed is what task.list_live on sock gives.
func listed(t *testing.T, s *server, sock string) []liveRow {
	t.Helper()
	rep := s.handle(sock, peer{}, request{Op: "task.list_live"})
	l, ok := rep["tasks"].([]liveRow)
	if rep["ok"] != true || !ok {
		t.Fatalf("task.list_live on %s: %v", sock, rep)
	}
	return l
}

// #90: an attach session gets the proxy's and keys' socket dirs, made as a task's are (§2.1), and is registered with
// both; keys alone gets the trace rootd mints for it. task.list_live gives it to the proxy and keys, with that trace and
// no canary, and never to the gate or git. Its end revokes both and removes the dirs. A refused register closes what was
// opened, and a service that is not installed is skipped, as task.start skips it.
func TestSessionSockets(t *testing.T) {
	r := newRig(t)
	f := &fakeSvcs{}
	var dirs []string
	r.t.cfg.Svc = f.call
	r.t.cfg.MakeDir = func(p, owner string, gid uint32) error {
		dirs = append(dirs, fmt.Sprintf("%s %s %d", p, owner, gid))
		return nil
	}
	s := &server{db: r.db, tasks: r.t}
	id := ids.New(ids.Session)
	if err := r.t.openSession(id, "claude"); err != nil {
		t.Fatal(err)
	}
	g := os.Getgid() // fakeAccounts' gid for claude
	if want := []string{fmt.Sprintf("%s agentbox-proxy %d", task.SockDir("proxy", id), g), fmt.Sprintf("%s agentbox-keys %d", task.SockDir("keys", id), g)}; !slices.Equal(dirs, want) {
		t.Fatalf("dirs %q, want %q", dirs, want)
	}
	if want := []string{"proxy register " + id, "keys register " + id}; !slices.Equal(f.log(), want) {
		t.Fatalf("calls %q, want %q", f.log(), want)
	}
	trace, _ := strings.CutPrefix(f.traces[0], "keys ")
	if len(f.traces) != 1 || !ids.Is(ids.Trace, trace) {
		t.Fatalf("traces %q: want one, for keys", f.traces)
	}
	for _, sock := range []string{"resolve-proxy", "resolve-keys"} {
		if l := listed(t, s, sock); len(l) != 1 || l[0].Task != id || l[0].Agent != "claude" || l[0].Trace != trace || l[0].Canary != "" || len(l[0].Chain) != 0 {
			t.Errorf("%s: %+v", sock, l)
		}
	}
	for _, sock := range []string{sockGate, "resolve-git"} {
		if l := listed(t, s, sock); len(l) != 0 {
			t.Errorf("%s lists the session: %+v", sock, l)
		}
	}
	f.reset()
	r.t.closeSession(id)
	if want := []string{"proxy revoke " + id, "keys revoke " + id}; !slices.Equal(f.log(), want) {
		t.Fatalf("calls %q, want %q", f.log(), want)
	}
	if l := listed(t, s, "resolve-keys"); len(l) != 0 {
		t.Fatalf("a closed session is listed: %+v", l)
	}

	f.reset()
	f.refuse = "keys"
	id = ids.New(ids.Session)
	if err := r.t.openSession(id, "claude"); err == nil || !strings.Contains(err.Error(), "keys register: refused: refused by the test") {
		t.Fatalf("a refused register: %v", err)
	}
	if want := []string{"proxy register " + id, "keys register " + id, "proxy revoke " + id, "keys revoke " + id}; !slices.Equal(f.log(), want) {
		t.Fatalf("calls %q, want %q", f.log(), want)
	}
	if l := listed(t, s, "resolve-proxy"); len(l) != 0 {
		t.Fatalf("a refused session is listed: %+v", l)
	}

	f.reset()
	f.refuse, f.noSvc = "", "proxy"
	id = ids.New(ids.Session)
	if err := r.t.openSession(id, "claude"); err != nil {
		t.Fatalf("no proxy on the box: %v", err)
	}
	if want := []string{"keys register " + id}; !slices.Equal(f.log(), want) || len(listed(t, s, "resolve-keys")) != 1 {
		t.Fatalf("calls %q, want %q", f.log(), want)
	}
	// the dirs' group is the agent's account's, as a task's: an agent rootd has no account for gets none
	f.reset()
	if err := r.t.openSession(ids.New(ids.Session), "nobody"); err == nil || len(f.log()) != 0 || len(listed(t, s, "resolve-keys")) != 1 {
		t.Fatalf("an agent with no account: %v, calls %q", err, f.log())
	}
}

type stopRunner struct{ stopped []string }

func (*stopRunner) Run(context.Context, attach.Session) error {
	return errors.New("no session runs here")
}
func (s *stopRunner) Stop(_, id string) error { s.stopped = append(s.stopped, id); return nil }

// #90: at rootd's start each attach_live session is one this process doesn't hold, so the start sweep revokes its proxy
// and keys sockets; a token block's session ended in a rootd that revoked them. attach.rescan of a live block revokes
// them too, once it has stopped the session.
func TestSessionSweep(t *testing.T) {
	r := newRig(t)
	f := &fakeSvcs{}
	r.t.cfg.Svc = f.call
	live, hit := ids.New(ids.Session), ids.New(ids.Session)
	attach.Begin(r.db, "claude", live, time.Now())
	attach.Begin(r.db, "other", hit, time.Now())
	attach.End(r.db, "other", hit, []attach.Hit{{Path: "x"}})
	r.t.sweepSessions()
	want := []string{"proxy revoke " + live, "keys revoke " + live}
	for i := 0; i < 250 && len(f.log()) < len(want); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	if !slices.Equal(f.log(), want) {
		t.Fatalf("start sweep: %q, want %q", f.log(), want)
	}

	f.reset()
	sr := &stopRunner{}
	s := &server{db: r.db, tasks: r.t, cfg: Config{AttachRoot: t.TempDir(), Attach: sr}, audit: func(map[string]any) error { return nil }}
	s.rescan("claude", false)
	if !slices.Equal(sr.stopped, []string{live}) || !slices.Equal(f.log(), want) {
		t.Fatalf("rescan of a live block: stopped %q, calls %q", sr.stopped, f.log())
	}
}

// §9: attach.rescan's change to a task block is an admin op, against the real auditd: INTENT (the sink takes it), its
// ACK, the change, RESULT with the hit count and never a hit's name. With auditd down a clean rescan, --ack-restart
// included, leaves the block; a rescan that changes nothing sends nothing.
func TestRescanIsAudited(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	a := &audit.Server{Dir: dir, Seal: plainSeal{dir}, ReserveBytes: 1 << 20, Logf: t.Logf}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	up := true
	s := &server{db: db, cfg: Config{AttachRoot: root}, audit: func(r map[string]any) error {
		if !up {
			return errors.New("connect: no such file or directory")
		}
		b, _ := json.Marshal(r)
		if rep := a.Handle("rootd", 0, 1, b); !rep.OK {
			return &auditNACK{rep.Code, rep.Detail}
		}
		return nil
	}}
	seg := func() string { b, _ := os.ReadFile(filepath.Join(dir, audit.SegName(1))); return string(b) }
	const tok = "gate-oauth-at-rescan-HHHHHHHHHHHHHHHHHHHHHH"
	p := attach.AgentPaths(root, "at", "ses_old")
	os.MkdirAll(filepath.Join(p.SessionHome, ".claude"), 0o700)
	os.MkdirAll(p.Workspace, 0o755)
	os.WriteFile(filepath.Join(p.SessionHome, ".claude", ".credentials.json"), []byte(`{"claudeAiOauth":{"accessToken":"`+tok+`"}}`), 0o600)
	leak := filepath.Join(p.Workspace, "hit-name-JJJJ.txt")
	os.WriteFile(leak, []byte(tok), 0o644)
	// the block an attach before a rootd restart left: its scan found the token, which is still in the workspace
	attach.Begin(db, "at", "ses_old", time.Now())
	attach.End(db, "at", "ses_old", []attach.Hit{{Path: "hit-name-JJJJ.txt"}})
	blocked := func() bool { _, on, _ := attach.Blocked(db, "at"); return on }

	if rep := s.rescan("at", false); rep["ok"] != true || rep["blocked"] != true {
		t.Fatalf("rescan with the token in the workspace: %v", rep)
	}
	if c := seg(); strings.Count(c, `"name":"attach.rescan"`) != 1 || !strings.Contains(c, `"args":{"ackRestart":false,"name":"at"}`) ||
		!strings.Contains(c, `"outputs":{"hits":1}`) || strings.Contains(c, "hit-name") || strings.Contains(c, tok) {
		t.Fatalf("chain after a hit: %s", c)
	}
	os.Remove(leak)
	up = false
	if rep := s.rescan("at", true); rep["ok"] != false || rep["blocked"] != true || !strings.Contains(rep["error"].(string), "INTENT was not ACKed") || !blocked() {
		t.Fatalf("clean rescan --ack-restart with auditd down: %v, blocked %v", rep, blocked())
	}
	up = true
	if rep := s.rescan("at", false); rep["blocked"] != true || !strings.Contains(rep["error"].(string), "--ack-restart") ||
		strings.Count(seg(), `"name":"attach.rescan"`) != 1 {
		t.Fatalf("clean rescan after a restart, no ack: %v, chain %s", rep, seg())
	}
	if rep := s.rescan("at", true); rep["ok"] != true || rep["blocked"] != false || blocked() {
		t.Fatalf("clean rescan --ack-restart: %v, blocked %v", rep, blocked())
	}
	if c := seg(); strings.Count(c, `"name":"attach.rescan"`) != 2 || !strings.Contains(c, `"args":{"ackRestart":true,"name":"at"}`) ||
		!strings.Contains(c, `"outputs":{"hits":0}`) || strings.Count(c, `"status":"executed"`) != 2 {
		t.Fatalf("chain after the lift: %s", c)
	}
}
