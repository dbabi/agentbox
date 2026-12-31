package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/task"
)

// fakeSvcs stands in for svc-<svc>.sock: each call as "<svc> <call> <task>" in events (shared with the audit records
// a test logs there), and each trace and each login's hash (#370) a register carried. refuse names a service whose
// register is refused.
type fakeSvcs struct {
	mu     sync.Mutex
	events []string
	traces []string
	logins []string
	refuse string
	noSvc  string        // ErrNoSvc for this one, as on a box without it
	hang   string        // this one's calls get no answer until held closes, as a broker that can't start
	held   chan struct{} // set with hang
}

func (f *fakeSvcs) add(e string) { f.mu.Lock(); f.events = append(f.events, e); f.mu.Unlock() }

func (f *fakeSvcs) call(svc string, req map[string]any) (map[string]any, error) {
	if svc == f.noSvc {
		return nil, ErrNoSvc
	}
	f.add(fmt.Sprintf("%s %s %s", svc, req["call"], req["task"]))
	f.mu.Lock()
	hang, held := f.hang, f.held
	f.mu.Unlock()
	if svc == hang {
		<-held
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if tr, ok := req["trace"]; ok {
		f.traces = append(f.traces, svc+" "+tr.(string))
	}
	if l, ok := req["login"]; ok {
		f.logins = append(f.logins, svc+" "+l.(string))
	}
	if req["call"] == "register" && svc == f.refuse {
		return map[string]any{"ok": false, "error": "refused by the test"}, nil
	}
	return map[string]any{"ok": true}, nil
}

func (f *fakeSvcs) log() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.events) }

func (f *fakeSvcs) reset() { f.mu.Lock(); f.events, f.traces, f.logins = nil, nil, nil; f.mu.Unlock() }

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
// no canary, and never to the gate or git. Its end revokes both and removes the dirs. A service that is not installed
// is skipped, as task.start skips it. #531: so is a register that is refused, or that gets no answer in sessionSvcWait,
// as from a broker that can't start: the session goes on without that socket, and openSession names it. #370: the hash
// of the Claude login a session uses goes to keys alone, in the register and in task.list_live, so a keys that restarts
// still asks for it. The test's clock moves only while every goroutine waits, so no answer is late on a busy machine.
func TestSessionSockets(t *testing.T) { synctest.Test(t, testSessionSockets) }

func testSessionSockets(t *testing.T) {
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
	if missing, err := r.t.openSession(id, "claude", ""); err != nil || len(missing) != 0 {
		t.Fatal(missing, err)
	}
	g := os.Getgid() // fakeAccounts' gid for claude
	if want := []string{fmt.Sprintf("%s agentbox-proxy %d", task.SockDir("proxy", id), g), fmt.Sprintf("%s agentbox-keys %d", task.SockDir("keys", id), g)}; !slices.Equal(dirs, want) {
		t.Fatalf("dirs %q, want %q", dirs, want)
	}
	if want := []string{"proxy register " + id, "keys register " + id}; !slices.Equal(f.log(), want) {
		t.Fatalf("calls %q, want %q", f.log(), want)
	}
	trace, _ := strings.CutPrefix(f.traces[0], "keys ")
	if len(f.traces) != 1 || !ids.Is(ids.Trace, trace) || len(f.logins) != 0 {
		t.Fatalf("traces %q, want one, for keys; logins %q, want none", f.traces, f.logins)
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
	id = ids.New(ids.Session)
	hash := strings.Repeat("a1", 32)
	if missing, err := r.t.openSession(id, "claude", hash); err != nil || len(missing) != 0 || !slices.Equal(f.logins, []string{"keys " + hash}) {
		t.Fatalf("a session with a login: %q %v, logins %q", missing, err, f.logins)
	}
	for sock, want := range map[string]string{"resolve-keys": hash, "resolve-proxy": ""} {
		if l := listed(t, s, sock); len(l) != 1 || l[0].Task != id || l[0].Login != want {
			t.Errorf("%s: %+v, want login %q", sock, l, want)
		}
	}
	r.t.closeSession(id)

	f.reset()
	f.refuse = "keys"
	id = ids.New(ids.Session)
	if missing, err := r.t.openSession(id, "claude", ""); err != nil || !slices.Equal(missing, []string{"keys register: refused: refused by the test"}) {
		t.Fatalf("a refused register: %q %v", missing, err)
	}
	if want := []string{"proxy register " + id, "keys register " + id}; !slices.Equal(f.log(), want) || len(listed(t, s, "resolve-proxy")) != 1 {
		t.Fatalf("calls %q, want %q, and the session listed", f.log(), want)
	}
	r.t.closeSession(id)

	f.reset()
	f.refuse, f.hang, f.held = "", "keys", make(chan struct{})
	answer := sync.OnceFunc(func() { close(f.held) })
	defer answer() // a check that fails must not leave keys' calls waiting: synctest panics on them
	id = ids.New(ids.Session)
	t0 := time.Now()
	missing, err := r.t.openSession(id, "claude", "")
	if err != nil || !slices.Equal(missing, []string{"keys register: no answer in 5s"}) || time.Since(t0) >= 2*sessionSvcWait {
		t.Fatalf("a register that keys never answers: %q %v after %v", missing, err, time.Since(t0))
	}
	r.t.closeSession(id) // keys' revoke gets no answer either: the close waits for it no longer than the register did
	answer()
	if want := []string{"proxy register " + id, "keys register " + id, "proxy revoke " + id, "keys revoke " + id}; !slices.Equal(f.log(), want) {
		t.Fatalf("calls %q, want %q", f.log(), want)
	}
	if l := listed(t, s, "resolve-keys"); len(l) != 0 {
		t.Fatalf("a closed session is listed: %+v", l)
	}

	f.reset()
	f.hang, f.noSvc = "", "proxy"
	id = ids.New(ids.Session)
	if missing, err := r.t.openSession(id, "claude", ""); err != nil || len(missing) != 0 {
		t.Fatalf("no proxy on the box: %q %v", missing, err)
	}
	if want := []string{"keys register " + id}; !slices.Equal(f.log(), want) || len(listed(t, s, "resolve-keys")) != 1 {
		t.Fatalf("calls %q, want %q", f.log(), want)
	}
	// the dirs' group is the agent's account's, as a task's: an agent rootd has no account for gets none
	f.reset()
	if _, err := r.t.openSession(ids.New(ids.Session), "nobody", ""); err == nil || len(f.log()) != 0 || len(listed(t, s, "resolve-keys")) != 1 {
		t.Fatalf("an agent with no account: %v, calls %q", err, f.log())
	}
}

// stopRunner records each Stop and returns err: systemctl's exit, which says nothing either way (#210).
type stopRunner struct {
	mu      sync.Mutex
	stopped []string
	err     error
}

func (*stopRunner) Run(context.Context, attach.Session) error {
	return errors.New("no session runs here")
}

func (s *stopRunner) Stop(_, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.stopped = append(s.stopped, id)
	return s.err
}

func (s *stopRunner) calls() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.stopped)
}

// sessionCgroup is attach session id's unit cgroup under the cgroup2 root cg, in uid's user manager: where systemd
// puts a unit that systemd-run --user starts (#210).
func sessionCgroup(cg string, uid int, id string) string {
	u := strconv.Itoa(uid)
	return filepath.Join(cg, "user.slice", "user-"+u+".slice", "user@"+u+".service", "app.slice", "agentbox-attach-"+id+".service")
}

// populate makes cg a cgroup whose cgroup.events says p ("populated 1" or "populated 0").
func populate(t *testing.T, cg, p string) {
	t.Helper()
	if err := os.MkdirAll(cg, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte(p+"\nfrozen 0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// quickStop makes every agent's user uid and gid for the test, and the check after a session's stop give up at once.
func quickStop(t *testing.T, uid, gid int) {
	look, wait, removed := lookupAgent, sessionWait, removedWait
	lookupAgent = func(string) (int, int, error) { return uid, gid, nil }
	sessionWait, removedWait = 0, 0
	t.Cleanup(func() { lookupAgent, sessionWait, removedWait = look, wait, removed })
}

// writerDels is the holders of the WRITER_DEL records r's audit got, once n of them came or 5 s passed.
func writerDels(r *rig, n int) []string {
	var out []string
	for i := 0; i < 250; i++ {
		out = nil
		for _, m := range r.recs() {
			if m["type"] == "WRITER_DEL" {
				out = append(out, m["holder"].(string))
			}
		}
		if len(out) >= n {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return out
}

// #90, #210: at rootd's start each attach_live session is one this process doesn't hold. The start sweep revokes its
// proxy and keys sockets and stops its unit. Once the unit's cgroup is empty it removes the session's CODEX_HOME and
// drops it as a writer of the workspace; the block stays, for attach rescan --ack-restart. A session whose cgroup
// still has processes stays a writer, with its CODEX_HOME. An undo's hold is no session, and a token block's session
// ended in a rootd that revoked its sockets. attach.rescan of a live block does the same as the start sweep.
func TestSessionSweep(t *testing.T) {
	r := newRig(t)
	quickStop(t, 70001, 70001)
	f := &fakeSvcs{}
	r.t.cfg.Svc = f.call
	root := t.TempDir()
	sr := &stopRunner{err: errors.New("Unit not loaded")} // stopping a unit that is gone fails
	s := &server{db: r.db, tasks: r.t, cfg: Config{AttachRoot: root, Attach: sr, Tasks: r.t.cfg}, audit: func(map[string]any) error { return nil }}
	busy, live, hit := ids.New(ids.Session), ids.New(ids.Session), ids.New(ids.Session)
	attach.Begin(r.db, "busy", busy, time.Now()) // the sweep takes the agents in order: busy's session ends first
	attach.Begin(r.db, "claude", live, time.Now())
	attach.Begin(r.db, "other", hit, time.Now())
	attach.End(r.db, "other", hit, []attach.Hit{{Path: "x"}})
	attach.Begin(r.db, "undoer", "undo:snap_01KAXH6QW3V9B6M6T8B4N2J5RC", time.Now())
	populate(t, sessionCgroup(r.t.cfg.Cgroup, 70001, busy), "populated 1")
	codex := map[string]string{}
	for agent, id := range map[string]string{"busy": busy, "claude": live} {
		codex[id] = attach.AgentPaths(root, agent, id).Codex
		os.MkdirAll(codex[id], 0o700)
	}
	s.sweepSessions()
	if got := writerDels(r, 1); !slices.Equal(got, []string{"session:" + live}) {
		t.Fatalf("start sweep: WRITER_DEL for %q, want only session:%s (session:%s still has processes)", got, live, busy)
	}
	time.Sleep(50 * time.Millisecond)
	want := []string{"proxy revoke " + busy, "keys revoke " + busy, "proxy revoke " + live, "keys revoke " + live}
	if !slices.Equal(f.log(), want) || !slices.Equal(sr.calls(), []string{busy, live}) {
		t.Fatalf("start sweep: calls %q, want %q; stopped %q", f.log(), want, sr.calls())
	}
	if _, err := os.Stat(codex[live]); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the ended session's CODEX_HOME: %v", err)
	}
	if _, err := os.Stat(codex[busy]); err != nil {
		t.Fatalf("the CODEX_HOME of a session that still has processes: %v", err)
	}
	for agent, id := range map[string]string{"busy": busy, "claude": live, "undoer": "undo:snap_01KAXH6QW3V9B6M6T8B4N2J5RC"} {
		if b, on, _ := attach.Blocked(r.db, agent); !on || b.Reason != attach.Live || b.Session != id {
			t.Fatalf("%s's block after the start sweep: %+v %v", agent, b, on)
		}
	}

	f.reset()
	r.reset()
	s.rescan("claude", false)
	if got := writerDels(r, 1); !slices.Equal(sr.calls(), []string{busy, live, live}) || !slices.Equal(f.log(), want[2:]) || !slices.Equal(got, []string{"session:" + live}) {
		t.Fatalf("rescan of a live block: stopped %q, calls %q, WRITER_DEL %q", sr.calls(), f.log(), got)
	}

	// a sweep that comes to claude's session late: a rescan has lifted its block, and the next session's CODEX_HOME is there
	attach.End(r.db, "claude", live, nil)
	attach.Begin(r.db, "claude", ids.New(ids.Session), time.Now())
	os.MkdirAll(codex[live], 0o700)
	if err := s.endSession("claude", live); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(codex[live]); err != nil {
		t.Fatalf("the next session's CODEX_HOME after the end of an earlier one: %v", err)
	}

	r.db.Close()
	if err := s.endSession("claude", live); err == nil {
		t.Fatal("rootd can't tell whose CODEX_HOME it is, and the end is no error: a rescan would lift the block")
	}
}

// #210: attach.rescan of a session that outlived a rootd restart keeps the block, even with --ack-restart, while the
// session's unit cgroup still has processes or can't be read, whatever its Stop returned: a session that still runs
// can write a token after the scan. It stays a writer of the workspace, and nothing is audited as changed. Once the
// cgroup is gone the rescan drops the writer and lifts the block.
func TestRescanStopFails(t *testing.T) {
	r := newRig(t)
	quickStop(t, 70001, 70001)
	root := t.TempDir()
	sr := &stopRunner{err: errors.New("Failed to connect to bus: No such file or directory")}
	s := &server{db: r.db, tasks: r.t, cfg: Config{AttachRoot: root, Attach: sr, Tasks: r.t.cfg}, audit: r.t.audit}
	id := ids.New(ids.Session)
	p := attach.AgentPaths(root, "claude", id)
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.Codex, 0o700)
	attach.Begin(r.db, "claude", id, time.Now())
	cg := sessionCgroup(r.t.cfg.Cgroup, 70001, id)
	populate(t, cg, "populated 1")
	kept := func(what string, rep reply, why string) {
		t.Helper()
		if rep["blocked"] != true || !strings.Contains(fmt.Sprint(rep["error"]), why) {
			t.Fatalf("rescan --ack-restart, %s: %v", what, rep)
		}
		if b, on, _ := attach.Blocked(r.db, "claude"); !on || b.Reason != attach.Live || b.Session != id {
			t.Fatalf("the block after a rescan, %s: %+v %v", what, b, on)
		}
		time.Sleep(50 * time.Millisecond)
		if got := r.types(); len(got) != 0 {
			t.Fatalf("audited after a rescan, %s: %v", what, got)
		}
		if _, err := os.Stat(p.Codex); err != nil {
			t.Fatalf("CODEX_HOME after a rescan, %s: %v", what, err)
		}
	}
	kept("a session whose Stop failed and whose cgroup has processes", s.rescan("claude", true), "still has processes")
	os.Remove(filepath.Join(cg, "cgroup.events"))
	os.Mkdir(filepath.Join(cg, "cgroup.events"), 0o755) // a read fails (EISDIR), also as root
	kept("a cgroup that can't be read", s.rescan("claude", true), "cgroup.events")
	if !slices.Equal(sr.calls(), []string{id, id}) {
		t.Fatalf("stopped %q", sr.calls())
	}

	os.RemoveAll(cg) // the session's processes are gone
	if rep := s.rescan("claude", true); rep["ok"] != true || rep["blocked"] != false {
		t.Fatalf("rescan --ack-restart once the cgroup is gone: %v", rep)
	}
	if got := writerDels(r, 1); !slices.Equal(got, []string{"session:" + id}) {
		t.Fatalf("WRITER_DEL %q, want session:%s", got, id)
	}
	if _, on, _ := attach.Blocked(r.db, "claude"); on {
		t.Fatal("still blocked")
	}
	if _, err := os.Stat(p.Codex); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CODEX_HOME once the session ended: %v", err)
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
			return &auditNACK{code: rep.Code, detail: rep.Detail, moved: rep.Moved}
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
