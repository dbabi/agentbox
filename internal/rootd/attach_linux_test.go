package rootd

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/broker/brokertest"
	"agentbox/internal/ids"
	"agentbox/internal/keys"
	"agentbox/internal/procedural"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/rmtree/rmtreetest"
	"agentbox/internal/task"
)

// fakeRunner stands in for the container: it is the session, writing to and reading from the PTY slave rootd made.
type fakeRunner struct {
	run     func(s attach.Session) error
	stopped []string
}

func (f *fakeRunner) Run(_ context.Context, s attach.Session) error { return f.run(s) }
func (f *fakeRunner) Stop(_, id string) error                       { f.stopped = append(f.stopped, id); return nil }

const leaked = "gate-oauth-at-gate-FFFFFFFFFFFFFFFFFFFFFFFF"

// §4.2: the session's output reaches the admin filtered, input reaches the session, the session is a tainted writer
// of its workspace for exactly its lifetime, and a token it wrote into the workspace leaves tasks blocked and alerts,
// even after the CLI rotated it.
func TestAttach(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lookupAgent = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	p := attach.AgentPaths(root, "at", "x")
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(filepath.Join(p.SessionHome, ".claude"), 0o700)
	writeCreds := func(tok string) {
		os.WriteFile(filepath.Join(p.SessionHome, ".claude", ".credentials.json"), []byte(`{"claudeAiOauth":{"accessToken":"`+tok+`"}}`), 0o600)
	}
	writeCreds(leaked)
	var mu sync.Mutex
	var recs []string
	var alerts []string
	fr := &fakeRunner{}
	logAudit := func(r map[string]any) error {
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(r)
		recs = append(recs, string(b))
		return nil
	}
	// a box with no broker installed: the session's sockets are skipped, as on one without the proxy or keys
	tk := &tasks{db: db, audit: logAudit, query: auditAnswers, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())},
		Svc: func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }, MakeDir: func(string, string, uint32) error { return nil }}}
	s := &server{db: db, tasks: tk, audit: logAudit, cfg: Config{AttachRoot: root, Attach: fr, Tasks: TaskConfig{Cgroup: filepath.Join(root, "cg")},
		Alert: func(_, m string) error { alerts = append(alerts, m); return nil }}}
	attachable(t, s)
	fr.run = func(sess attach.Session) error {
		if b, ok, _ := attach.Blocked(db, "at"); !ok || b.Reason != attach.Live {
			t.Error("tasks must be blocked while the attach is live")
		}
		tty, err := os.OpenFile(sess.TTY, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer tty.Close()
		tty.Write([]byte("hello \x1b]52;c;ZXZpbA==\x07\x1b[6n\x1bPq\x1b\\world\r\n"))
		line, _ := bufio.NewReader(tty).ReadString('\n')
		tty.Write([]byte("got " + strings.TrimSpace(line) + "\r\n"))
		os.WriteFile(filepath.Join(p.Workspace, "notes.md"), []byte("token: "+leaked+"\n"), 0o644)
		writeCreds("gate-oauth-at-rotated-GGGGGGGGGGGGGGGGGGGGG") // the CLI refreshed: the old one is still a hit
		return nil
	}
	cli, srv := pair(t)
	done := make(chan struct{})
	go func() {
		s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, []byte("typed input\n"))
		close(done)
	}()
	out, _ := io.ReadAll(cli)
	cli.CloseWrite()
	<-done
	got := string(out)
	for _, want := range []string{`"ok":true`, "hello world", "got typed input", "tasks blocked"} {
		if !strings.Contains(got, want) {
			t.Errorf("admin output lacks %q:\n%q", want, got)
		}
	}
	for _, bad := range []string{"ZXZpbA", "\x1b]", "\x1b[6n", "\x1bP"} {
		if strings.Contains(got, bad) {
			t.Errorf("admin output has %q", bad)
		}
	}
	if b, ok, _ := attach.Blocked(db, "at"); !ok || b.Reason != attach.Token || b.Detail != `"notes.md"` {
		t.Fatalf("block %+v %v", b, ok)
	}
	if len(alerts) != 1 {
		t.Fatalf("alerts %q", alerts)
	}
	var types []string
	for _, r := range recs {
		var m map[string]any
		json.Unmarshal([]byte(r), &m)
		types = append(types, m["type"].(string))
		if strings.Contains(r, leaked) {
			t.Fatalf("a token reached audit: %s", r)
		}
	}
	if strings.Join(types, " ") != "INTENT WRITER_ADD TAINT WRITER_DEL RESULT" {
		t.Fatalf("audit %q", recs)
	}
	if _, err := os.Stat(filepath.Join(root, "control", "attach")); err == nil {
		if ents, _ := os.ReadDir(filepath.Join(root, "control", "attach")); len(ents) != 0 {
			t.Fatalf("session dirs left: %v", ents)
		}
	}

	// a second attach is refused while the block stands; rescan keeps it until the token is gone
	cli, srv = pair(t)
	go s.attach(srv, request{Op: "agent.attach", Name: "at"}, nil)
	if l, _ := bufio.NewReader(cli).ReadString('\n'); !strings.Contains(l, `"ok":false`) {
		t.Fatalf("attach over a block: %s", l)
	}
	writeCreds(leaked) // the admin's session-home still holds it, or the admin re-logged with it
	if rep := s.rescan("at", false); rep["blocked"] != true {
		t.Fatalf("rescan with the token still there: %v", rep)
	}
	os.Remove(filepath.Join(p.Workspace, "notes.md"))
	if rep := s.rescan("at", false); rep["ok"] != true || rep["blocked"] != false {
		t.Fatalf("rescan after removal: %v", rep)
	}
	if _, ok, _ := attach.Blocked(db, "at"); ok {
		t.Fatal("still blocked")
	}

	// rootd stopped mid-attach: a restarted rootd lost the session's token versions, so a clean rescan keeps the block
	// until the admin acks it
	attach.Begin(db, "at", "ses_old", time.Now())
	s2 := &server{db: db, cfg: s.cfg, audit: s.audit}
	if rep := s2.rescan("at", false); rep["blocked"] != true || !strings.Contains(rep["error"].(string), "--ack-restart") {
		t.Fatalf("clean rescan after a restart: %v", rep)
	}
	if rep := s2.rescan("at", true); rep["blocked"] != false {
		t.Fatalf("rescan --ack-restart: %v", rep)
	}

	// the control-path gate: a planted .mcp.json refuses the attach, with no block left, until --ack-control-changes
	// quotes the digest of that list (#210): a change made after the refusal needs a new one
	refused := func(ack string) (line, digest string) {
		t.Helper()
		cli, srv := pair(t)
		go s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash", AckControlChanges: ack}, nil)
		l, _ := bufio.NewReader(cli).ReadString('\n')
		if !strings.Contains(l, "control paths changed") || !strings.Contains(l, ".mcp.json") {
			t.Fatalf("attach, ack %q: %s", ack, l)
		}
		if _, ok, _ := attach.Blocked(db, "at"); ok {
			t.Fatal("a refused attach left a block")
		}
		_, d, _ := strings.Cut(l, "--ack-control-changes=")
		return l, d[:min(len(d), 64)]
	}
	os.WriteFile(filepath.Join(p.Workspace, ".mcp.json"), []byte(`{"mcpServers":{}}`), 0o644)
	// #198: each path is quoted, so a name with terminal controls or a ", " can't drive the terminal or forge the list
	os.MkdirAll(filepath.Join(p.Workspace, ".claude", "rules"), 0o755)
	os.WriteFile(filepath.Join(p.Workspace, ".claude", "rules", "a\x1b[2K\x1b]52;c;ZXZpbA==\x07, b\u202e.md"), nil, 0o644)
	l0, d := refused("")
	var rep struct{ Error string }
	json.Unmarshal([]byte(l0), &rep)
	if !strings.Contains(rep.Error, `".mcp.json"`) || !strings.Contains(rep.Error, `".claude/rules/a\x1b[2K\x1b]52;c;ZXZpbA==\a, b\u202e.md"`) ||
		strings.ContainsAny(rep.Error, "\x1b\a\u202e") {
		t.Fatalf("the refusal does not quote each name: %q", rep.Error)
	}
	os.WriteFile(filepath.Join(p.Workspace, "AGENTS.md"), []byte("planted after the refusal"), 0o644)
	l, d2 := refused(d)
	if d2 == d || len(d2) != 64 || !strings.Contains(l, "AGENTS.md") || !strings.Contains(l, "digest does not match this list") {
		t.Fatalf("a change after the refusal, acked with the old digest %s: %s", d, l)
	}
	d = d2
	fr.run = func(attach.Session) error { return nil }
	ran := func(ack string) {
		t.Helper()
		cli, srv := pair(t)
		go s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash", AckControlChanges: ack}, nil)
		if l, _ := bufio.NewReader(cli).ReadString('\n'); !strings.Contains(l, `"ok":true`) {
			t.Fatalf("attach, ack %q: %s", ack, l)
		}
		io.ReadAll(cli)
		for i := 0; i < 100; i++ {
			if _, ok, _ := attach.Blocked(db, "at"); !ok {
				break
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	for _, ack := range []string{d, ""} { // acked once, the next attach needs no flag
		ran(ack)
	}
	mu.Lock()
	intent := slices.ContainsFunc(recs, func(r string) bool { // #210: the ack is audited with the digest it quoted
		return strings.Contains(r, `"type":"INTENT"`) && strings.Contains(r, `"args":{"ackControlChanges":"`+d+`","name":"at","workspace":"at"}`)
	})
	mu.Unlock()
	if !intent {
		t.Errorf("no INTENT records the acked digest %s", d)
	}

	// #210: the digest covers every changed path, so a refusal that lists only the first 50 prints none, and attach
	// status --changes lists them all, quoted, with the digest
	for i := range 51 {
		os.WriteFile(filepath.Join(p.Workspace, ".claude", "rules", fmt.Sprintf("r%02d.md", i)), nil, 0o644)
	}
	cli, srv = pair(t)
	go s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil)
	l, _ = bufio.NewReader(cli).ReadString('\n')
	var cut struct{ Error string }
	if json.Unmarshal([]byte(l), &cut) != nil || !strings.Contains(cut.Error, `".claude/rules/r49.md", ... 1 more;`) || strings.Contains(cut.Error, "r50.md") ||
		strings.Contains(cut.Error, "--ack-control-changes=") || !strings.Contains(cut.Error, "agentbox attach status --agent at --changes") {
		t.Fatalf("a refusal of 51 changed paths: %s", l)
	}
	ch := s.admin(request{Op: "attach.changes", Name: "at"}, peer{})
	if names, _ := ch["changes"].([]string); ch["ok"] != true || len(names) != 51 || names[0] != `".claude/rules/r00.md"` || names[50] != `".claude/rules/r50.md"` ||
		len(fmt.Sprint(ch["digest"])) != 64 {
		t.Fatalf("attach status --changes: %v", ch)
	}
	ran(ch["digest"].(string))

	// #224: a credential file the token scan can't read refuses the attach, with no block left. A session that leaves
	// it so fails the scan: tasks stay blocked, with an alert, and rescan keeps the block until the file is regular.
	cred := filepath.Join(p.SessionHome, ".claude", ".credentials.json")
	link := func() { os.Rename(cred, cred+".real"); os.Symlink(".credentials.json.real", cred) }
	link()
	fr.run = func(attach.Session) error { t.Error("a session ran with a linked credential file"); return nil }
	cli, srv = pair(t)
	go s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil)
	if l, _ := bufio.NewReader(cli).ReadString('\n'); !strings.Contains(l, ".credentials.json can't be read for the token scan") {
		t.Fatalf("a linked credential file: %s", l)
	}
	if _, ok, _ := attach.Blocked(db, "at"); ok {
		t.Fatal("a refused attach left a block")
	}
	os.Remove(cred)
	os.Rename(cred+".real", cred)
	alerts = nil
	fr.run = func(attach.Session) error { link(); return nil }
	cli, srv = pair(t)
	done = make(chan struct{})
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	out, _ = io.ReadAll(cli)
	cli.CloseWrite()
	<-done
	if !strings.Contains(string(out), "token scan failed, tasks stay blocked") {
		t.Fatalf("a session that linked its credential file: %q", out)
	}
	if b, ok, _ := attach.Blocked(db, "at"); !ok || b.Reason != attach.Live || len(alerts) != 1 {
		t.Fatalf("after it: block %+v %v, alerts %q", b, ok, alerts)
	}
	if rep := s.rescan("at", false); rep["blocked"] != true || !strings.Contains(rep["error"].(string), ".credentials.json") {
		t.Fatalf("rescan with the link: %v", rep)
	}
	os.Remove(cred)
	os.Rename(cred+".real", cred)
	if rep := s.rescan("at", false); rep["blocked"] != false {
		t.Fatalf("rescan once it is regular: %v", rep)
	}

	// #760: so does a git object that the scan can't read to its end, which may hold a token: attach status and rescan
	// name it, until it is gone
	const objRel = ".git/objects/ab/cdef0123456789abcdef0123456789abcdef01"
	obj := filepath.Join(p.Workspace, objRel)
	os.MkdirAll(filepath.Dir(obj), 0o755)
	alerts = nil
	fr.run = func(attach.Session) error {
		return os.WriteFile(obj, brokertest.Zlib(brokertest.EmptyBlocks(1<<20), nil), 0o444)
	}
	cli, srv = pair(t)
	done = make(chan struct{})
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	out, _ = io.ReadAll(cli)
	cli.CloseWrite()
	<-done
	if !strings.Contains(string(out), "1 workspace file(s) hold a session-home token, or can't be read to their end: tasks blocked") {
		t.Fatalf("a session that left an object of empty deflate blocks: %q", out)
	}
	if b, ok, _ := attach.Blocked(db, "at"); !ok || b.Detail != `"`+objRel+`" (not read to its end)` || len(alerts) != 1 {
		t.Fatalf("after it: block %+v %v, alerts %q", b, ok, alerts)
	}
	if rep := s.rescan("at", false); rep["blocked"] != true || !slices.Equal(rep["hits"].([]attach.Hit), []attach.Hit{{Path: objRel, Unread: true}}) {
		t.Fatalf("rescan with the object: %v", rep)
	}
	os.Remove(obj)
	if rep := s.rescan("at", false); rep["blocked"] != false {
		t.Fatalf("rescan once it is gone: %v", rep)
	}

	// auditd down: no session, no block left behind, and (#210) an ack the INTENT never recorded accepts nothing
	os.WriteFile(filepath.Join(p.Workspace, "CLAUDE.md"), []byte("planted"), 0o644)
	cur := s.changes("at", nil)
	s.audit = func(map[string]any) error { return io.ErrUnexpectedEOF }
	cli, srv = pair(t)
	go s.attach(srv, request{Op: "agent.attach", Name: "at", AckControlChanges: cur["digest"].(string)}, nil)
	if l, _ := bufio.NewReader(cli).ReadString('\n'); !strings.Contains(l, "INTENT was not ACKed") {
		t.Fatalf("auditd down: %s", l)
	}
	if _, ok, _ := attach.Blocked(db, "at"); ok {
		t.Fatal("a refused attach left a block")
	}
	if c := s.changes("at", nil); !slices.Equal(c["changes"].([]string), []string{`"CLAUDE.md"`}) || c["digest"] != cur["digest"] {
		t.Fatalf("after an ack with auditd down, the changes are %q, want CLAUDE.md still", c)
	}
}

// #90: the session's proxy and keys sockets exist for exactly its lifetime. rootd registers them once the session's
// TAINT is ACKed and before it runs; the container mounts them where a task has them, under agentbox attachrun; the
// proxy and keys get the session from task.list_live while it runs; and its end revokes them before the WRITER_DEL.
func TestAttachSessionSockets(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	lookupAgent = func(string) (int, int, error) { return os.Getuid(), os.Getgid(), nil }
	p := attach.AgentPaths(root, "at", "x")
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o700)
	f := &fakeSvcs{}
	tk := &tasks{db: db, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())}, Svc: f.call,
		MakeDir: func(string, string, uint32) error { return nil }}}
	fr := &fakeRunner{}
	s := &server{db: db, tasks: tk, cfg: Config{AttachRoot: root, Attach: fr},
		audit: func(r map[string]any) error {
			st, _ := r["status"].(string)
			f.add(strings.TrimSpace("audit " + r["type"].(string) + " " + st))
			return nil
		}}
	attachable(t, s)
	var during []liveRow
	fr.run = func(sess attach.Session) error {
		if !slices.Equal(sess.Argv[:5], []string{"/usr/local/bin/agentbox", "attachrun", "--session", sess.ID, "--"}) ||
			!slices.Contains(sess.Mounts, attach.Mount{Src: task.SockDir("keys", sess.ID), Dst: "/run/agentbox/llm", RO: true}) ||
			!slices.Contains(sess.Mounts, attach.Mount{Src: task.SockDir("proxy", sess.ID), Dst: "/run/agentbox/egress", RO: true}) {
			t.Errorf("session %+v", sess)
		}
		during = listed(t, s, "resolve-keys")
		if l := listed(t, s, sockGate); len(l) != 0 {
			t.Errorf("the gate gets the session: %+v", l)
		}
		f.add("run")
		return nil
	}
	cli, srv := pair(t)
	done := make(chan struct{})
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	out, _ := io.ReadAll(cli)
	cli.CloseWrite() // as agentbox attach does once it has read the end, or rootd waits 5 s for it
	<-done
	if !strings.Contains(string(out), "token scan: clean") || len(during) != 1 || !ids.Is(ids.Session, during[0].Task) || !ids.Is(ids.Trace, during[0].Trace) {
		t.Fatalf("output %q; listed while it ran: %+v", out, during)
	}
	id := during[0].Task
	if want := []string{"audit INTENT", "audit WRITER_ADD", "audit TAINT", "proxy register " + id, "keys register " + id, "run",
		"proxy revoke " + id, "keys revoke " + id, "audit WRITER_DEL", "audit RESULT executed"}; !slices.Equal(f.log(), want) {
		t.Fatalf("events %q, want %q", f.log(), want)
	}
	if l := listed(t, s, "resolve-proxy"); len(l) != 0 {
		t.Fatalf("listed after it ended: %+v", l)
	}

	// #531: keys refuses the register, as a broker that can't take the session does: the bash attach still runs,
	// without the keys socket, and the admin's screen says so before the session's first byte
	f.reset()
	f.refuse = "keys"
	fr.run = func(attach.Session) error { f.add("run"); return nil }
	cli, srv = pair(t)
	done = make(chan struct{})
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	out, _ = io.ReadAll(cli)
	cli.CloseWrite()
	<-done
	note := "\n[agentbox] session sockets: keys register: refused: refused by the test; the session runs without it: its requests there get 503 BROKER_UNAVAILABLE\r\n"
	if l, _, _ := strings.Cut(string(out), "\n"); !strings.Contains(l, `"ok":true`) || !strings.Contains(string(out), note) || !strings.Contains(string(out), "token scan: clean") {
		t.Fatalf("an attach whose keys register was refused: %q", out)
	}
	ev := f.log()
	id, _ = strings.CutPrefix(ev[min(3, len(ev)-1)], "proxy register ")
	if want := []string{"audit INTENT", "audit WRITER_ADD", "audit TAINT", "proxy register " + id, "keys register " + id, "run",
		"proxy revoke " + id, "keys revoke " + id, "audit WRITER_DEL", "audit RESULT executed"}; !ids.Is(ids.Session, id) || !slices.Equal(ev, want) {
		t.Fatalf("events %q, want %q", ev, want)
	}
}

// #370: a claude and a bash session use the agent's saved Claude login. keys gets its hash, the session starts without the
// gateway token, and its first line says which credential is in use, as every session's does. The token is in no
// argument, variable, record or line. Saving a login makes no session ask for an acknowledgement. A codex session has no
// use for it. A login that can't be used refuses the attach: it never goes on with the box's key. A copy of the login in
// the workspace blocks tasks, also one of a login that was removed since, until it is gone.
func TestAttachWithLogin(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	s, home, out := loginRig(t)
	f := &fakeSvcs{}
	fr := &fakeRunner{}
	s.cfg.Attach, s.cfg.Tasks = fr, TaskConfig{Cgroup: filepath.Join(s.cfg.AttachRoot, "cg")}
	s.tasks = &tasks{db: s.db, cfg: TaskConfig{Accounts: anyAccount{Name: "claude", GID: uint32(os.Getgid())}, Svc: f.call,
		MakeDir: func(string, string, uint32) error { return nil }}}
	attachable(t, s)
	ws, file := attach.AgentPaths(s.cfg.AttachRoot, "claude", "").Workspace, filepath.Join(home, task.LoginFile)
	var sess attach.Session
	fr.run = func(x attach.Session) error { sess = x; return nil }
	attachWith := func(cli string) string {
		t.Helper()
		f.reset()
		sess = attach.Session{}
		c, srv := pair(t)
		done := make(chan struct{})
		go func() {
			s.attach(srv, request{Op: "agent.attach", Name: "claude", CLI: cli}, nil)
			srv.Close()
			close(done)
		}()
		b, _ := io.ReadAll(c)
		c.CloseWrite()
		<-done
		if text := fmt.Sprint(string(b), sess, f.log(), f.logins, out); strings.Contains(text, "MADEUP") {
			t.Errorf("a %s attach shows a byte of the login", cli)
		}
		return string(b)
	}
	// check runs an attach that must use login, or the box's key if it is ""
	check := func(cli, login string) {
		t.Helper()
		got := attachWith(cli)
		line := credentialLine(attach.LoginRow{}, false)
		var hashes []string
		if login != "" {
			l, _, err := attach.SavedLogin(s.db, home, "claude")
			if err != nil {
				t.Fatal(err)
			}
			line, hashes = credentialLine(l, true), []string{"keys " + keys.LoginHash(login)}
		}
		if _, after, _ := strings.Cut(got, "}\n"); !strings.HasPrefix(after, line) || !strings.Contains(got, "token scan: clean") {
			t.Errorf("a %s attach: %q, want the line %q", cli, got, line)
		}
		if !slices.Equal(f.logins, hashes) || slices.Contains(sess.Argv, "--login") != (login != "") ||
			slices.Contains(sess.Env, "ANTHROPIC_AUTH_TOKEN="+task.LLMKey) != (login == "") {
			t.Errorf("a %s attach: keys got %q, argv %q, env %q", cli, f.logins, sess.Argv, sess.Env)
		}
	}
	op := func(r request) {
		t.Helper()
		r.Name = "claude"
		if rep := adminOp(s, r); rep["ok"] != true {
			t.Fatalf("%s: %v", r.Op, rep)
		}
	}
	check("claude", "")
	os.WriteFile(file, []byte(`{"token":"`+loginA+`"}`), 0o600) // a file that attach login didn't write is no login
	check("claude", "")
	for _, tok := range []string{loginA, loginB} {
		op(request{Op: "attach.login", Value: ptr(tok)})
		for _, cli := range attach.LoginCLIs {
			check(cli, tok)
		}
		check("codex", "")
	}
	for what, spoil := range map[string]func(){
		"gone":    func() { os.Remove(file) },
		"swapped": func() { os.WriteFile(file, []byte(`{"token":"`+loginA+`"}`), 0o600) },
		"broken":  func() { os.WriteFile(file, []byte(loginB), 0o600) },
	} {
		spoil()
		for _, cli := range attach.LoginCLIs {
			got := attachWith(cli)
			if !strings.HasPrefix(got, `{"error":`) || !strings.Contains(got, "agentbox attach login --agent claude") || !strings.Contains(got, "agentbox attach logout --agent claude") ||
				len(f.log()) != 0 || sess.ID != "" {
				t.Errorf("a %s attach with its login %s: %q, calls %q", cli, what, got, f.log())
			}
		}
		if b, on, _ := attach.Blocked(s.db, "claude"); on {
			t.Fatalf("a refused attach left a block: %+v", b)
		}
		op(request{Op: "attach.login", Value: ptr(loginB)})
	}
	check("bash", loginB)

	// the session copies its login into the workspace, and the person logs out
	leak := filepath.Join(ws, "notes.md")
	fr.run = func(attach.Session) error { return os.WriteFile(leak, []byte("export X="+loginB+"\n"), 0o644) }
	if got := attachWith("bash"); !strings.Contains(got, "1 workspace file(s) hold a session-home token") || !strings.Contains(got, "tasks blocked") {
		t.Errorf("a login in the workspace: %q", got)
	}
	op(request{Op: "attach.logout"})
	if rep := s.rescan("claude", false); rep["blocked"] != true {
		t.Errorf("a rescan after the logout: %v", rep)
	}
	os.Remove(leak)
	if rep := s.rescan("claude", false); rep["blocked"] != false {
		t.Errorf("a rescan of the clean workspace: %v", rep)
	}
	fr.run = func(x attach.Session) error { sess = x; return nil }
	check("claude", "")
}

// #210: systemd-run's exit is no proof that the session ended (a lost user bus, a killed client). After every Run,
// rootd stops the session's unit and checks its cgroup. One that still has processes keeps the attach_live block with
// no token scan, alerts, and keeps the session a writer of the workspace. Once the cgroup is gone, attach rescan drops
// the writer and, since this rootd watched the session, lifts the block.
func TestAttachSessionNotGone(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	p := attach.AgentPaths(root, "at", "x")
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o700)
	f := &fakeSvcs{}
	logAudit := func(r map[string]any) error {
		st, _ := r["status"].(string)
		f.add(strings.TrimSpace("audit " + r["type"].(string) + " " + st))
		return nil
	}
	tk := &tasks{db: db, audit: logAudit, query: auditAnswers, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())}, Svc: f.call,
		MakeDir: func(string, string, uint32) error { return nil }}}
	var alerts []string
	cgRoot := filepath.Join(root, "cg")
	fr := &fakeRunner{}
	s := &server{db: db, tasks: tk, audit: logAudit, cfg: Config{AttachRoot: root, Attach: fr, Tasks: TaskConfig{Cgroup: cgRoot},
		Alert: func(_, m string) error { alerts = append(alerts, m); return nil }}}
	attachable(t, s)
	var cg string
	fr.run = func(sess attach.Session) error {
		cg = sessionCgroup(cgRoot, os.Getuid(), sess.ID)
		populate(t, cg, "populated 1") // systemd-run is gone, the unit is not
		f.add("run")
		return errors.New("session exited 1: Failed to wait for the unit")
	}
	cli, srv := pair(t)
	done := make(chan struct{})
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	out, _ := io.ReadAll(cli)
	cli.CloseWrite() // as agentbox attach does once it has read the end, or rootd waits 5 s for it
	<-done
	b, on, _ := attach.Blocked(db, "at")
	id := b.Session
	if !on || b.Reason != attach.Live || !ids.Is(ids.Session, id) || !strings.Contains(string(out), "tasks stay blocked") ||
		strings.Contains(string(out), "token scan: clean") || len(alerts) != 1 {
		t.Fatalf("a session whose cgroup has processes after its stop: block %+v %v, output %q, alerts %q", b, on, out, alerts)
	}
	if !slices.Equal(fr.stopped, []string{id}) {
		t.Fatalf("stopped %q, want %q", fr.stopped, id)
	}
	if want := []string{"audit INTENT", "audit WRITER_ADD", "audit TAINT", "proxy register " + id, "keys register " + id, "run",
		"proxy revoke " + id, "keys revoke " + id, "audit RESULT executed"}; !slices.Equal(f.log(), want) {
		t.Fatalf("events %q, want %q (no WRITER_DEL: the session may still write)", f.log(), want)
	}
	if _, err := os.Stat(p.Codex); err != nil {
		t.Fatalf("the CODEX_HOME of a session that still has processes: %v", err)
	}

	os.RemoveAll(cg) // its processes are gone
	f.reset()
	if rep := s.rescan("at", false); rep["ok"] != true || rep["blocked"] != false {
		t.Fatalf("rescan once the cgroup is gone: %v", rep)
	}
	for i := 0; i < 250 && !slices.Contains(f.log(), "audit WRITER_DEL"); i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if ev := f.log(); !slices.Equal(fr.stopped, []string{id, id}) || !slices.Contains(ev, "audit WRITER_DEL") || !slices.Contains(ev, "audit RESULT executed") {
		t.Fatalf("rescan: stopped %q, events %q", fr.stopped, ev)
	}
	if _, err := os.Stat(p.Codex); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CODEX_HOME once the session ended: %v", err)
	}
}

// #213: rootd ends the stream with one line that carries the token scan's result and the session's exit, and writes it
// only once its relay of the session's output has stopped: agentbox attach's exit status rests on that last line, and
// a copy the session printed comes before it. A terminal that another process holds open never drains: at the drain
// timeout rootd closes the PTY master, so that terminal is hung up and nothing it writes reaches the admin. #508: the
// line ends with the nonce of rootd's reply, which reaches no part of the session.
func TestAttachEndLine(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	wait := drainWait
	t.Cleanup(func() { drainWait = wait })
	p := attach.AgentPaths(root, "at", "x")
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o700)
	tk := &tasks{db: db, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())},
		Svc: func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }, MakeDir: func(string, string, uint32) error { return nil }}}
	fr := &fakeRunner{}
	s := &server{db: db, tasks: tk, audit: func(map[string]any) error { return nil },
		cfg: Config{AttachRoot: root, Attach: fr, Tasks: TaskConfig{Cgroup: filepath.Join(root, "cg")}}}
	attachable(t, s)
	var held *os.File
	var got string // what the session got: its argv, env, mounts
	// session runs one attach whose session writes out on its terminal, keeps it open in held if hold, and returns err. With
	// hold it returns only once the admin has read out, for rootd then drops what it has not relayed at its drain timeout.
	session := func(out string, hold bool, err error) string {
		t.Helper()
		read := make(chan struct{})
		if drainWait = time.Minute; hold {
			drainWait = 200 * time.Millisecond
		}
		fr.run = func(sess attach.Session) error {
			got = fmt.Sprintf("%+v", sess)
			tty, e := os.OpenFile(sess.TTY, os.O_RDWR, 0)
			if e != nil {
				return e
			}
			tty.Write([]byte(out))
			if hold {
				held = tty
				<-read
			} else {
				tty.Close()
			}
			return err
		}
		cli, srv := pair(t)
		done := make(chan struct{})
		go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
		r := bufio.NewReader(cli)
		var b []byte
		for hold && !strings.HasSuffix(string(b), out) {
			c, err := r.ReadByte()
			if err != nil {
				break
			}
			b = append(b, c)
		}
		close(read)
		rest, _ := io.ReadAll(r)
		cli.CloseWrite()
		<-done
		return string(b) + string(rest)
	}
	out := session("hello\r\n", false, nil)
	n := nonce(t, out)
	if clean := "\r\n" + AttachClean + AttachEnd(n); !strings.Contains(out, "hello") || !strings.HasSuffix(out, clean) {
		t.Errorf("a clean session: the stream does not end with %q: %q", clean, out)
	}
	if strings.Contains(got, n) {
		t.Errorf("the session got the nonce %s: %s", n, got)
	}
	out = session("\r\n"+AttachClean+"\r\n", false, errors.New("session exited 3"))
	if n2 := nonce(t, out); n2 == n || !strings.HasSuffix(out,
		"\r\n[agentbox] session ended; token scan: clean, tasks may start; session exited 3"+AttachEnd(n2)) {
		t.Errorf("a session that printed the clean line and exited 3: the stream does not end with rootd's line for it, with a new nonce: %q", out)
	}
	out = session("held", true, nil)
	defer held.Close()
	if clean := "\r\n" + AttachClean + AttachEnd(nonce(t, out)); !strings.Contains(out, "held") || !strings.HasSuffix(out, clean) {
		t.Errorf("a session whose terminal stays open: the stream does not end with %q: %q", clean, out)
	}
	if _, err := held.Write([]byte("late\r\n")); err == nil {
		t.Error("the held terminal still writes after the attach: rootd left the PTY master open, and its relay running")
	}

	// an admin that reads nothing while the session floods its terminal: the relay is stuck in its write, and rootd
	// cuts that too, so the session still ends and lifts the block before the admin reads a byte
	drainWait = 200 * time.Millisecond
	var flood *os.File
	ran := make(chan struct{})
	fr.run = func(sess attach.Session) error {
		defer close(ran)
		tty, e := os.OpenFile(sess.TTY, os.O_RDWR, 0)
		flood = tty
		if e == nil {
			go tty.Write(make([]byte, 4<<20)) // more than the PTY and the socket hold: it blocks until the hangup
		}
		return e
	}
	cli, srv := pair(t)
	done := make(chan struct{})
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	select {
	case <-ran:
	case <-time.After(10 * time.Second):
		t.Fatal("the flooding session never ran")
	}
	lifted := false
	for i := 0; i < 250 && !lifted; i++ {
		time.Sleep(20 * time.Millisecond)
		_, on, _ := attach.Blocked(db, "at")
		lifted = !on
	}
	b, _ := io.ReadAll(cli)
	cli.CloseWrite()
	<-done
	flood.Close()
	if !lifted || !strings.HasSuffix(string(b), "\r\n"+AttachClean+AttachEnd(nonce(t, string(b)))) {
		t.Errorf("an admin that read nothing: block lifted %v; the stream ends %q", lifted, b[max(0, len(b)-200):])
	}

	// one that never reads: the attach is over all the same, and the agent isn't live any more
	lower(t, &replyTimeout, 100*time.Millisecond)
	ran, done = make(chan struct{}), make(chan struct{})
	cli, srv = pair(t)
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Error("an admin that never reads keeps the attach from its end")
		cli.Close()
		<-done
	}
	if _, live := s.live.Load("at"); live {
		t.Error("the attach is over, and the agent still has a live session")
	}
	flood.Close()
}

// nonce is the nonce of the reply that starts out, an attach's stream (#508).
func nonce(t *testing.T, out string) string {
	t.Helper()
	l, _, _ := strings.Cut(out, "\n")
	var rep struct{ Nonce string }
	if json.Unmarshal([]byte(l), &rep) != nil || len(rep.Nonce) < 26 {
		t.Fatalf("no nonce in the reply %q", l)
	}
	return rep.Nonce
}

// #497: the session's UTF-8 reaches the admin as sent only when agentbox attach saw the admin's terminal decode UTF-8.
// Otherwise each character past ASCII arrives as '?', so a terminal outside UTF-8 mode gets no byte it reads as C1.
func TestAttachASCII(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	p := attach.AgentPaths(root, "at", "x")
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o700)
	tk := &tasks{db: db, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())},
		Svc: func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }, MakeDir: func(string, string, uint32) error { return nil }}}
	fr := &fakeRunner{run: func(sess attach.Session) error {
		tty, err := os.OpenFile(sess.TTY, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer tty.Close()
		_, err = tty.Write([]byte("u8: \u011b6n \u00e9 end\r\n")) // ě is C4 9B: a CSI in a Latin-1 terminal
		return err
	}}
	s := &server{db: db, tasks: tk, audit: func(map[string]any) error { return nil },
		cfg: Config{AttachRoot: root, Attach: fr, Tasks: TaskConfig{Cgroup: filepath.Join(root, "cg")}}}
	attachable(t, s)
	for _, u8 := range []bool{true, false} {
		cli, srv := pair(t)
		done := make(chan struct{})
		go func() {
			s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash", UTF8: u8}, nil)
			close(done)
		}()
		b, _ := io.ReadAll(cli)
		cli.CloseWrite()
		<-done
		want := map[bool]string{true: "u8: \u011b6n \u00e9 end", false: "u8: ?6n ? end"}[u8]
		if !strings.Contains(string(b), want) || !u8 && strings.ContainsFunc(string(b), func(r rune) bool { return r > 0x7f }) {
			t.Errorf("utf8 %v: the admin got %q, want %q in it", u8, b, want)
		}
	}
}

// #979: a session makes dirs of any depth in its CODEX_HOME, far more than rootd may have files open, and one that can't be
// deleted. The attach ends as any other: once all that can go is gone, so that the next session has room on the agent's
// disk, or after codexWait, and then the next one starts while rootd still deletes the tree.
func TestAttachDeepCodexHome(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	defer func(d time.Duration) { codexWait = d }(codexWait)
	codexWait = 5 * time.Minute
	t.Run("waits", func(t *testing.T) { attachDeepCodexHome(t, 50_000, 0) })
	codexWait = time.Millisecond
	t.Run("goes on", func(t *testing.T) { attachDeepCodexHome(t, 200_000, 3*time.Minute) })
}

// attachDeepCodexHome has a session leave so many levels, all gone no later than after once the next session ended.
func attachDeepCodexHome(t *testing.T, levels int, after time.Duration) {
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	p := attach.AgentPaths(root, "at", "x")
	must(t, os.MkdirAll(p.Workspace, 0o755), os.MkdirAll(p.SessionHome, 0o700))
	tk := &tasks{db: db, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())},
		Svc: func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }, MakeDir: func(string, string, uint32) error { return nil }}}
	deep := filepath.Join(root, "deep")
	must(t, os.MkdirAll(filepath.Join(deep, "stuck"), 0o700), os.WriteFile(filepath.Join(deep, "stuck", "f"), nil, 0o600), os.Chmod(filepath.Join(deep, "stuck"), 0o500))
	rmtreetest.Chain(t, deep, levels, 1)
	sessions := 0
	fr := &fakeRunner{run: func(attach.Session) error {
		if sessions++; sessions == 1 {
			return os.Rename(deep, filepath.Join(p.Codex, "deep"))
		}
		return nil
	}}
	s := &server{db: db, tasks: tk, audit: func(map[string]any) error { return nil },
		cfg: Config{AttachRoot: root, Attach: fr, Tasks: TaskConfig{Cgroup: filepath.Join(root, "cg")}}}
	attachable(t, s)
	rmtreetest.FewFiles(t, 1024)
	for i := range 2 {
		cli, srv := pair(t)
		go func() {
			s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil)
			srv.Close()
		}()
		out, _ := io.ReadAll(cli)
		if !strings.Contains(string(out), AttachClean) || sessions != i+1 {
			t.Fatalf("attach %d: %q", i+1, out)
		}
	}
	left, _ := asides(t, p.SessionHome)
	t.Logf("as the second session ends: %q", left)
	for end := time.Now().Add(after); ; time.Sleep(20 * time.Millisecond) {
		if fds, err := os.ReadDir("/proc/self/fd"); err != nil || len(fds) > 500 {
			t.Fatalf("%d open files: %v", len(fds), err)
		}
		left, others := asides(t, p.SessionHome)
		if len(left) > 1 || slices.Contains(others, attach.CodexDir) {
			t.Fatalf("session-home holds %q and %q", left, others)
		} else if len(left) == 0 { // root deletes stuck too
			break
		}
		aside := filepath.Join(p.SessionHome, left[0])
		es, _ := os.ReadDir(aside)
		if in, err := os.ReadDir(filepath.Join(aside, "deep")); err == nil && len(es) == 1 && len(in) == 1 && in[0].Name() == "stuck" {
			must(t, os.Chmod(filepath.Join(aside, "deep", "stuck"), 0o700)) // for t.TempDir's own removal
			break
		} else if time.Now().After(end) {
			t.Fatalf("%v later %s holds %q with %d entries: %v", after, aside, es, len(in), err)
		}
	}
}

// ctxRunner is a session that sees the ctx rootd cancels to stop it.
type ctxRunner func(context.Context, attach.Session) error

func (f ctxRunner) Run(ctx context.Context, s attach.Session) error { return f(ctx, s) }
func (ctxRunner) Stop(string, string) error                         { return nil }

// #464: a session idle at its prompt writes nothing, so no failed output write tells rootd that its admin is gone.
// rootd ends the session once the admin's connection hangs up, and the clean token scan lifts the block. A half-close,
// which agentbox attach makes when its stdin ends, ends input only: the session runs on. An attach with no session yet ends
// too.
func TestAttachHangUp(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	p := attach.AgentPaths(root, "at", "x")
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o700)
	tk := &tasks{db: db, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())},
		Svc: func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }, MakeDir: func(string, string, uint32) error { return nil }}}
	var end chan struct{}        // closed: the session ends by itself
	ended := make(chan error, 1) // nil when it ended by itself, else rootd stopped it
	run := ctxRunner(func(ctx context.Context, sess attach.Session) error {
		tty, err := os.OpenFile(sess.TTY, os.O_RDWR, 0)
		if err != nil {
			return err
		}
		defer tty.Close()
		tty.Write([]byte("$ ")) // its prompt, then nothing
		select {
		case <-end:
			ended <- nil
			return nil
		case <-ctx.Done():
			ended <- ctx.Err()
			return errors.New("session exited 143")
		}
	})
	s := &server{db: db, tasks: tk, audit: func(map[string]any) error { return nil },
		cfg: Config{AttachRoot: root, Attach: run, Tasks: TaskConfig{Cgroup: filepath.Join(root, "cg")}}}
	attachable(t, s)
	// idle starts an attach and returns once the session sits at its prompt; l is rootd's reply
	var l string
	idle := func() (*net.UnixConn, *bufio.Reader, chan struct{}) {
		t.Helper()
		end = make(chan struct{})
		cli, srv := pair(t)
		done := make(chan struct{})
		go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
		r := bufio.NewReader(cli)
		if l, _ = r.ReadString('\n'); !strings.Contains(l, `"ok":true`) {
			t.Fatalf("attach: %q", l)
		}
		if c, _ := r.ReadString('\n'); c != credentialLine(attach.LoginRow{}, false) {
			t.Fatalf("before the session's first byte: %q", c)
		}
		b := make([]byte, 2)
		if _, err := io.ReadFull(r, b); err != nil || string(b) != "$ " {
			t.Fatalf("no prompt: %q %v", b, err)
		}
		return cli, r, done
	}

	cli, r, done := idle()
	cli.CloseWrite()
	select {
	case err := <-ended:
		t.Fatalf("a half-close ended the session: %v", err)
	case <-time.After(2 * time.Second):
	}
	close(end)
	out, _ := io.ReadAll(r)
	<-done
	if err := <-ended; err != nil || !strings.HasSuffix(string(out), "\r\n"+AttachClean+AttachEnd(nonce(t, l))) {
		t.Fatalf("a half-closed attach: stopped %v; the stream ends %q", err, out)
	}

	cli, _, done = idle()
	cli.Close() // agentbox attach exits or is killed, as when the admin's SSH connection drops
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the session ended by itself (%v), not by rootd's stop", err)
		}
	case <-time.After(10 * time.Second):
		close(end)
		<-done
		t.Fatal("the session outlived its admin's connection by 10 s")
	}
	<-done
	if b, on, _ := attach.Blocked(db, "at"); on {
		t.Fatalf("the block stands after the clean token scan: %+v", b)
	}

	// #920: so does the attach that waits for another control-path check of the agent to end, and no session starts
	defer s.checks.lock("at")()
	cli, srv := pair(t)
	done = make(chan struct{})
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); close(done) }()
	cli.Close()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the wait for a control-path check outlived its admin's connection by 10 s")
	}
	if b, on, _ := attach.Blocked(db, "at"); on || len(ended) > 0 {
		t.Fatalf("after it: block %+v, %d sessions", b, len(ended))
	}
}

func pair(t *testing.T) (cli, srv *net.UnixConn) {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	sc, err := ln.AcceptUnix()
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(30 * time.Second))
	t.Cleanup(func() { c.Close(); sc.Close() })
	return c, sc
}

// #79: while the qgroup fence is up, agent.attach is refused BUSY before any session starts.
func TestAttachFenced(t *testing.T) {
	fr := &fakeRunner{run: func(attach.Session) error { t.Error("an attach ran while fenced"); return nil }}
	s := &server{cfg: Config{Attach: fr}}
	s.fenced.Store(true)
	cli, srv := pair(t)
	go func() { s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil); srv.Close() }()
	out, _ := io.ReadAll(cli)
	if !strings.Contains(string(out), `"code":"BUSY"`) || !strings.Contains(string(out), `"ok":false`) {
		t.Fatalf("got %s", out)
	}
}

// #954: no session runs without the standing text that rootd can't read. The refusal names the file and leaves no block, and
// the same attach runs once the file is back.
func TestAttachTextUnreadable(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	p, file := attach.AgentPaths(root, "at", "x"), procedural.File(filepath.Join(root, "control"))
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o700)
	os.MkdirAll(file, 0o755)
	ran, results := 0, []string{}
	audit := func(r map[string]any) error {
		if r["type"] == "RESULT" {
			results = append(results, r["status"].(string))
		}
		return nil
	}
	tk := &tasks{db: db, audit: audit, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())},
		Svc: func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }, MakeDir: func(string, string, uint32) error { return nil }}}
	s := &server{db: db, tasks: tk, audit: audit, cfg: Config{AttachRoot: root, Tasks: TaskConfig{Cgroup: filepath.Join(root, "cg")},
		Attach: &fakeRunner{run: func(attach.Session) error { ran++; return nil }}}}
	attachable(t, s)
	run := func() string {
		cli, srv := pair(t)
		done := make(chan struct{})
		go func() {
			s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil)
			srv.Close()
			close(done)
		}()
		out, _ := io.ReadAll(cli)
		cli.CloseWrite()
		<-done
		if b, on, err := attach.Blocked(db, "at"); on || err != nil {
			t.Fatalf("the attach left block %+v, %v", b, err)
		}
		return string(out)
	}
	if out := run(); ran != 0 || !strings.Contains(out, `"ok":false`) || !strings.Contains(out, file+": is a directory") || !slices.Equal(results, []string{"failed"}) {
		t.Fatalf("a directory in place of the text: %d sessions, results %q, %s", ran, results, out)
	}
	os.Remove(file)
	os.WriteFile(file, []byte("Answer in German.\n"), 0o644)
	if out := run(); ran != 1 || !strings.Contains(out, `"ok":true`) || !slices.Equal(results, []string{"failed", "executed"}) {
		t.Fatalf("with the text back: %d sessions, results %q, %s", ran, results, out)
	}
}

// #954: an attach that is over takes nothing from the agent's next one, which can start as soon as the block is gone: not its
// CODEX_HOME, with the standing text in it, and not its mark as live, without which an attach rescan would stop it.
func TestAttachKeepsNextSession(t *testing.T) {
	if _, err := os.Stat("/dev/ptmx"); err != nil {
		t.Skip("no /dev/ptmx")
	}
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	p, file := attach.AgentPaths(root, "at", "x"), procedural.File(filepath.Join(root, "control"))
	os.MkdirAll(p.Workspace, 0o755)
	os.MkdirAll(p.SessionHome, 0o700)
	os.MkdirAll(filepath.Dir(file), 0o755)
	os.WriteFile(file, []byte("Answer in German.\n"), 0o644)
	// the first session ends at once. Its RESULT, which comes once its block is gone, waits until the second session runs.
	// A refused attach's RESULT doesn't wait, so start can report it
	var once sync.Once
	unblocked, running, end := make(chan bool), make(chan bool), make(chan bool)
	release := make(chan bool)
	audit := func(r map[string]any) error {
		if r["type"] == "RESULT" && r["status"] == "executed" {
			once.Do(func() { unblocked <- true; <-release })
		}
		return nil
	}
	tk := &tasks{db: db, audit: audit, cfg: TaskConfig{Accounts: anyAccount{Name: "at", GID: uint32(os.Getgid())},
		Svc: func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }, MakeDir: func(string, string, uint32) error { return nil }}}
	n := 0
	s := &server{db: db, tasks: tk, audit: audit, cfg: Config{AttachRoot: root, Tasks: TaskConfig{Cgroup: filepath.Join(root, "cg")},
		Attach: &fakeRunner{run: func(attach.Session) error {
			if n++; n == 2 {
				running <- true
				<-end
			}
			return nil
		}}}}
	attachable(t, s)
	start := func(ready chan bool) (over func()) {
		t.Helper()
		cli, srv := pair(t)
		done := make(chan bool)
		go func() {
			s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil)
			srv.Close()
			close(done)
		}()
		select {
		case <-ready:
		case <-done:
			out, _ := io.ReadAll(cli)
			t.Fatalf("attach: %s", out)
		}
		return func() {
			io.Copy(io.Discard, cli)
			cli.CloseWrite()
			<-done
		}
	}
	first := start(unblocked)
	second := start(running)
	close(release)
	first()
	if b, err := os.ReadFile(filepath.Join(p.Codex, "AGENTS.md")); string(b) != "Answer in German.\n" {
		t.Errorf("once the first attach is over, the second session's standing text is %q, %v", b, err)
	}
	if rep := s.rescan("at", false); rep["error"] != "the attach is live: rescan after it ends" {
		t.Errorf("a rescan while the second session runs: %v", rep)
	}
	close(end)
	second()
	if _, err := os.Lstat(p.Codex); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("CODEX_HOME after both sessions: %v", err)
	}
	if rep := s.rescan("at", false); rep["ok"] != true || rep["blocked"] != false {
		t.Errorf("a rescan after both sessions: %v", rep)
	}
}

// An attach before the box has a task image for the agent is refused with task_image_pending (#757), one on a test box that
// builds none too, even if its tasks start with no launch (#970), and one on a kernel that no agent may start on with
// kernel_stale (#116), before the session blocks the agent's tasks or registers a writer.
func TestAttachImagePending(t *testing.T) {
	r := newImageRig(t, "claude")
	quickStop(t, os.Getuid(), os.Getgid())
	fr := &fakeRunner{run: func(attach.Session) error { t.Error("a refused attach ran"); return nil }}
	s := &server{db: r.db, tasks: r.t, audit: r.t.audit, cfg: Config{AttachRoot: t.TempDir(), Attach: fr}}
	fb := &copyBtrfs{}
	r.t.cfg.Btrfs = fb
	for _, tc := range []struct {
		kernel, reason, has string
		none                bool
	}{
		{"", "task_image_pending", "agentbox status", false},
		{"", "task_image_pending", "AGENTBOX_TEST_NO_IMAGE_BUILD", true},
		{"no agent starts until agentbox os update", "kernel_stale", "agentbox os update", false},
	} {
		r.t.kernel = func() string { return tc.kernel }
		r.t.images, r.t.cfg.NoImage, r.t.cfg.NoLaunch = r.m, tc.none, tc.none
		if tc.none {
			r.t.images = nil
		}
		cli, srv := pair(t)
		go func() {
			s.attach(srv, request{Op: "agent.attach", Name: "claude", CLI: "bash"}, nil)
			srv.Close()
		}()
		out, _ := io.ReadAll(cli)
		if !strings.Contains(string(out), `"reason":"`+tc.reason+`"`) || !strings.Contains(string(out), `"ok":false`) || !strings.Contains(string(out), tc.has) {
			t.Errorf("%s: got %s", tc.reason, out)
		}
		if b, on, err := attach.Blocked(r.db, "claude"); on || err != nil || len(r.recs()) != 0 || fb.count("") != 0 {
			t.Errorf("%s: a refused attach left block %+v, %v, records %v, and called btrfs %d times", tc.reason, b, err, r.recs(), fb.count(""))
		}
	}
}

// #744: an attach while a nightly update waits to reboot the box is refused os_reboot_pending. It leaves no task block, no
// session and no record.
func TestAttachRebootPending(t *testing.T) {
	root := t.TempDir()
	db, err := OpenDB(filepath.Join(root, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	quickStop(t, os.Getuid(), os.Getgid())
	fr := &fakeRunner{run: func(attach.Session) error { t.Error("an attach ran while the box waits to reboot"); return nil }}
	s := &server{db: db, tasks: &tasks{db: db, cfg: TaskConfig{Accounts: anyAccount{Name: "at"}}}, audit: func(r map[string]any) error { t.Errorf("a record: %v", r); return nil },
		cfg: Config{AttachRoot: root, Attach: fr}}
	fb := attachable(t, s)
	s.rebooting.Store(true)
	cli, srv := pair(t)
	go func() {
		s.attach(srv, request{Op: "agent.attach", Name: "at", CLI: "bash"}, nil)
		srv.Close()
	}()
	out, _ := io.ReadAll(cli)
	if !strings.Contains(string(out), `"reason":"os_reboot_pending"`) || !strings.Contains(string(out), `"ok":false`) || !strings.Contains(string(out), "nightly OS update") {
		t.Errorf("got %s", out)
	}
	_, live := s.live.Load("at")
	if b, on, err := attach.Blocked(db, "at"); on || err != nil || live || fb.count("snapshot") != 0 {
		t.Errorf("a refused attach left block %+v, %v, live %v, and took %d snapshots", b, err, live, fb.count("snapshot"))
	}
}
