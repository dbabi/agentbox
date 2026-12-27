package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/secrets"
	"agentbox/internal/task"
)

type fakeAccounts struct{}

func (fakeAccounts) Lookup(a string) (Account, error) {
	if a != "claude" {
		return Account{}, accounts.ErrNotFound // as idsAccounts
	}
	return Account{Name: a, UID: 70001, GID: uint32(os.Getgid()), Workspace: "/ws/claude"}, nil
}

type rig struct {
	t       *tasks
	db      *sql.DB
	mu      sync.Mutex // guards records and calls: task.stop sends some records and revokes from its own goroutines
	records []map[string]any
	calls   []string
	launch  [][]string
	auditUp bool
	refuse  string // a record type auditd doesn't ACK
	wsTaint bool   // auditd's view: workspace:claude#1 is tainted
	wsEpoch int64
}

func newRig(t *testing.T) *rig { return newRigIn(t, t.TempDir()) }

func newRigIn(t *testing.T, dir string) *rig {
	db, err := OpenDB(filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	r := &rig{db: db, auditUp: true}
	now := time.UnixMilli(1_800_000_000_000)
	r.t = &tasks{db: db, noWatch: true, cfg: TaskConfig{Accounts: fakeAccounts{}, Cgroup: filepath.Join(dir, "cg"), Exports: filepath.Join(dir, "exports"),
		EgressDir: filepath.Join(dir, "egress"), WitnessRoot: dir,
		Seccomp: "/s.json", Image: "img", Now: func() time.Time { return now },
		Launch:  func(a []string) error { r.launch = append(r.launch, a); return nil },
		RunAs:   func(uint32, []string, ...string) error { r.call("podman rm"); return nil },
		MakeDir: func(p, owner string, gid uint32) error { r.call("mkdir " + p + " " + owner); return nil },
		Svc: func(svc string, req map[string]any) (map[string]any, error) {
			r.call(svc + " " + req["call"].(string))
			if svc != "gate" {
				return nil, ErrNoSvc
			}
			return map[string]any{"ok": true}, nil
		}},
		audit: func(m map[string]any) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if !r.auditUp || m["type"] == r.refuse {
				return errors.New("auditd down")
			}
			r.records = append(r.records, m)
			return nil
		},
		query: func(m map[string]any) (*auditReply, error) {
			if m["type"] == "audit.head" { // a drain's own goroutine asks this, so it reads nothing that a test sets
				return auditAnswers(m)
			}
			rep := &auditReply{OK: true}
			rep.View = &struct {
				Subjects []taintSubject `json:"subjects"`
			}{}
			rep.View.Subjects = append(rep.View.Subjects, taintSubject{"workspace:claude#1", r.wsTaint, r.wsEpoch})
			return rep, nil
		}}
	return r
}

// call notes one call of a fake.
func (r *rig) call(c string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, c)
}

// recs is a copy of the audit records so far, safe to read while task.stop's goroutines still send.
func (r *rig) recs() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.records)
}

// reset drops the audit records so far.
func (r *rig) reset() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.records = nil
}

func (r *rig) types() []string {
	var out []string
	for _, m := range r.recs() {
		out = append(out, m["type"].(string))
	}
	return out
}

// #23 AGENTBOX_TEST_NO_LAUNCH: task.start runs every step but the launch and the cgroup watch, so the task stays live
// with its sockets, witness and exports and nothing running; neither its start nor a restart's resume watches its
// cgroup, which would end it at once.
func TestTaskStartNoLaunch(t *testing.T) {
	r := newRig(t)
	r.t.noWatch, r.t.cfg.NoLaunch = false, true
	id := ids.New(ids.Task)
	rep := r.t.start(id, "claude", "daemon")
	if rep["ok"] != true || rep["tainted"] != true || !slices.Equal(rep["chain"].([]string), []string{"agent:claude"}) || len(r.launch) != 0 {
		t.Fatalf("start: %v, launches %v", rep, r.launch)
	}
	if got := r.types(); !slices.Equal(got, []string{"WRITER_ADD", "TAINT"}) || !slices.Contains(r.calls, "gate register") ||
		!slices.Contains(r.calls, "mkdir "+task.SockDir("proxy", id)+" agentbox-proxy") {
		t.Fatalf("audit %v, calls %v", got, r.calls)
	}
	if fi, err := os.Stat(filepath.Join(r.t.cfg.WitnessRoot, id, "witness")); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("witness: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(r.t.cfg.Exports, "claude", "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	r.t.resume()
	time.Sleep(100 * time.Millisecond) // a watch would find no cgroup and stop the task now
	r.t.mu.Lock()
	watched := len(r.t.watch)
	r.t.mu.Unlock()
	if l := r.t.listLive(false, false)["tasks"].([]liveRow); len(l) != 1 || l[0].Task != id || watched != 0 {
		t.Fatalf("live %+v, %d watches", l, watched)
	}
}

// §4.2 provenance: rootd refuses ids that aren't task_<ULID>, unknown agents, and an admin request used twice; it
// derives the chain from the human request and registers the writer with auditd before the launch.
func TestTaskStartAdmin(t *testing.T) {
	r := newRig(t)
	if rep := r.t.start("T42", "claude", "daemon"); rep["ok"] != false {
		t.Fatalf("T42 accepted: %v", rep)
	}
	req, err := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.t.newRequest("boxadmin", "nobody", 3, time.Hour); err == nil {
		t.Fatal("a request for an unknown agent must fail")
	}
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "other", "admin:"+req); rep["ok"] != false {
		t.Fatalf("another agent took the request: %v", rep)
	}
	rep := r.t.start(id, "claude", "admin:"+req)
	if rep["ok"] != true || !slices.Equal(rep["chain"].([]string), []string{"human:boxadmin", "agent:claude"}) || rep["tainted"] != false {
		t.Fatalf("start: %v", rep)
	}
	if got := r.types(); !slices.Equal(got, []string{"WRITER_ADD"}) || r.recs()[0]["workspace"] != "workspace:claude#1" {
		t.Fatalf("audit: %v", r.recs())
	}
	argv := strings.Join(r.launch[0], " ")
	if len(r.launch) != 1 || !strings.Contains(argv, "--unit="+task.Unit(id)) || !strings.Contains(argv, " -e GOPROXY=off ") ||
		!strings.Contains(argv, " -v "+filepath.Join(r.t.cfg.WitnessRoot, id)+":/run/agentbox/witness:ro ") {
		t.Fatalf("launch: %v", r.launch)
	}
	if fi, err := os.Stat(filepath.Join(r.t.cfg.WitnessRoot, id, "witness")); err != nil || fi.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("witness: %v %v", fi, err)
	}
	if !slices.Contains(r.calls, "mkdir "+task.SockDir("proxy", id)+" agentbox-proxy") || !slices.Contains(r.calls, "gate register") {
		t.Fatalf("calls: %v", r.calls)
	}
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["ok"] != false || rep["reason"] != "no_unused_request" {
		t.Fatalf("a request started a second task: %v", rep)
	}
	if b, err := os.ReadFile(filepath.Join(r.t.cfg.Exports, "claude", "claude-settings.json")); err != nil || !strings.Contains(string(b), "disableAllHooks") {
		t.Fatalf("exports: %q %v", b, err)
	}
	for _, f := range []string{"CLAUDE.md", "AGENTS.md"} {
		if b, err := os.ReadFile(filepath.Join(r.t.cfg.Exports, "claude", f)); err != nil || !strings.HasSuffix(string(b), ops.FixedLines[7]+"\n") {
			t.Fatalf("exports %s: %q %v", f, b, err)
		}
	}
	if l := r.t.listLive(false, false)["tasks"].([]liveRow); len(l) != 1 || l[0].Task != id {
		t.Fatalf("list_live: %+v", l)
	}
}

// A daemon task starts tainted; a child of a live parent inherits its effective taint, and needs a delegation. The child's
// taint names the parent's agent, for the person who has to find out where it came from (#951).
func TestTaskStartTaint(t *testing.T) {
	r := newRig(t)
	r.wsTaint = true
	d := ids.New(ids.Task)
	if rep := r.t.start(d, "claude", "daemon"); rep["ok"] != true || rep["tainted"] != true {
		t.Fatalf("daemon: %v", rep)
	}
	if got := r.types(); !slices.Equal(got, []string{"WRITER_ADD", "TAINT"}) || r.recs()[1]["source"] != "origin:daemon" {
		t.Fatalf("audit: %v", r.recs())
	}
	c := ids.New(ids.Task)
	if rep := r.t.start(c, "claude", "parent:"+d); rep["reason"] != "no_delegation" {
		t.Fatalf("no delegation: %v", rep)
	}
	r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,?,'[]',?,1)`, c, d, "claude", int64(1_900_000_000_000))
	r.db.Exec(`UPDATE task_registry SET agent='codex' WHERE task=?`, d)
	r.reset()
	rep := r.t.start(c, "claude", "parent:"+d)
	if rep["ok"] != true || rep["tainted"] != true || !slices.Equal(rep["chain"].([]string), []string{"agent:claude", "agent:claude"}) {
		t.Fatalf("child: %v", rep)
	}
	if got := r.recs(); len(got) < 2 || got[1]["type"] != "TAINT" || got[1]["subject"] != "task:"+c || got[1]["source"] != "bus:codex:"+d {
		t.Fatalf("the child's taint: %v", got)
	}
	if rep := r.t.start(ids.New(ids.Task), "claude", "parent:task_01JD000000000000000000000Z"); rep["reason"] != "no_parent" {
		t.Fatalf("missing parent: %v", rep)
	}
	// live workspace taint: a human's task on a tainted workspace starts tainted
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["ok"] != true || rep["tainted"] != true {
		t.Fatalf("admin task on a tainted workspace: %v", rep)
	}
}

// Appendix E, time rules: a delegation ends at a number of milliseconds. A table that isn't STRICT would take a text there, and
// to SQLite every text is later than every number, so that delegation would never end. One whose time is up starts no task, and
// the end of its parent leaves it as it is.
func TestDelegationTime(t *testing.T) {
	r := newRig(t)
	p, old, live := ids.New(ids.Task), ids.New(ids.Task), ids.New(ids.Task)
	if rep := r.t.start(p, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("parent: %v", rep)
	}
	give := func(id string, until any) error {
		_, err := r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,'claude','[]',?,1)`, id, p, until)
		return err
	}
	if err := give(ids.New(ids.Task), "2027-01-15 08:01:00"); err == nil {
		t.Error("a delegation took a text as its time")
	}
	past, soon := r.t.now()-time.Minute.Milliseconds(), r.t.now()+time.Minute.Milliseconds()
	must(t, give(old, past), give(live, soon))
	if rep := r.t.start(old, "claude", "parent:"+p); rep["reason"] != "no_delegation" {
		t.Errorf("a delegation that ended a minute ago: %v", rep)
	}
	if rep := r.t.start(live, "claude", "parent:"+p); rep["ok"] != true {
		t.Errorf("a delegation with a minute left: %v", rep)
	}
	if rep := r.t.stop(p, "canceled"); rep["ok"] != true {
		t.Fatalf("the parent's stop: %v", rep)
	}
	var o, l int64
	r.db.QueryRow(`SELECT (SELECT expires_at FROM delegations WHERE task=?), (SELECT expires_at FROM delegations WHERE task=?)`, old, live).Scan(&o, &l)
	if o != past || l != r.t.now() {
		t.Errorf("the delegations end at %d and %d, want %d and %d", o, l, past, r.t.now())
	}
}

// #23: a child's start has auditd add each ancestor's task: and workspace: subjects to its set, parent first, to the
// root, each one ACKed before the launch; a SUBJECT_ADD auditd doesn't ACK, or a taint.get that fails, refuses the start.
// With the real auditd, the child's taint then follows a grandparent tainted after it started.
func TestTaskStartAncestors(t *testing.T) {
	r := newRig(t)
	delegate := func(child, parent string) {
		r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,?,'[]',?,1)`, child, parent, "claude", int64(1_900_000_000_000))
	}
	subjects := func() (out []string) {
		for _, m := range r.recs() {
			if m["type"] == "SUBJECT_ADD" {
				out = append(out, m["task"].(string)+" "+m["subject"].(string))
			}
		}
		return out
	}
	d, c, gc := ids.New(ids.Task), ids.New(ids.Task), ids.New(ids.Task)
	if rep := r.t.start(d, "claude", "daemon"); rep["ok"] != true || len(subjects()) != 0 {
		t.Fatalf("a root task: %v, %v", rep, subjects())
	}
	delegate(c, d)
	if rep := r.t.start(c, "claude", "parent:"+d); rep["ok"] != true ||
		!slices.Equal(subjects(), []string{"task:" + c + " task:" + d, "task:" + c + " workspace:claude#1"}) {
		t.Fatalf("a child: %v, %v", rep, subjects())
	}
	r.reset()
	delegate(gc, c)
	if rep := r.t.start(gc, "claude", "parent:"+c); rep["ok"] != true || !slices.Equal(subjects(), []string{"task:" + gc + " task:" + c,
		"task:" + gc + " workspace:claude#1", "task:" + gc + " task:" + d}) { // the two ancestors share one workspace
		t.Fatalf("a grandchild: %v, %v", rep, subjects())
	}
	refused := func(why string) {
		t.Helper()
		x := ids.New(ids.Task)
		delegate(x, d)
		launches := len(r.launch)
		if rep := r.t.start(x, "claude", "parent:"+d); rep["ok"] != false || rep["reason"] != "audit_unavailable" || len(r.launch) != launches {
			t.Fatalf("%s: %v", why, rep)
		}
		if _, live := r.t.agentOf(x); live {
			t.Fatalf("%s: the refused task is live", why)
		}
	}
	query := r.t.query // set before the first stop, whose drain reads it
	var down atomic.Bool
	r.t.query = func(m map[string]any) (*auditReply, error) {
		if down.Load() && m["type"] == "taint.get" && m["holder"] != "task:"+d {
			return nil, errors.New("auditd down")
		}
		return query(m)
	}
	refuse := func(typ string) { r.mu.Lock(); r.refuse = typ; r.mu.Unlock() }
	refuse("SUBJECT_ADD")
	refused("a SUBJECT_ADD auditd doesn't ACK")
	refuse("")
	down.Store(true) // the parent's view answers; the child's own taint.get fails
	refused("the child's taint.get fails")
	down.Store(false)

	g := newGitRig(t)
	g.s.tasks.audit = g.s.audit
	gp, p := g.task, ids.New(ids.Task)
	kid := ids.New(ids.Task)
	for _, x := range [][2]string{{p, gp}, {kid, p}} {
		if _, err := g.s.db.Exec(`INSERT INTO task_registry(task, parent, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
			VALUES(?,?,'claude',70001,'[]',?,'trace_X',?,?,1)`, x[0], x[1], "parent:"+x[1], time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
			t.Fatal(err)
		}
	}
	if err := g.s.tasks.ancestors(kid, sql.NullString{String: p, Valid: true}); err != nil {
		t.Fatal(err)
	}
	tainted, epochs, err := g.s.tasks.effectiveTaint("task:" + kid)
	if _, ok := epochs["task:"+gp]; err != nil || tainted || len(epochs) != 4 || !ok {
		t.Fatalf("the child's view: %v %v %v", tainted, epochs, err)
	}
	g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + gp, "source": "test"})
	if tainted, _, err := g.s.tasks.effectiveTaint("task:" + kid); err != nil || !tainted {
		t.Fatalf("the grandparent tainted after the child's start: %v %v", tainted, err)
	}
}

// task.stop: every step runs even with auditd down, a second stop changes nothing, and children stop with the parent.
func TestTaskStop(t *testing.T) {
	r := newRig(t)
	p := ids.New(ids.Task)
	r.t.start(p, "claude", "daemon")
	c := ids.New(ids.Task)
	r.db.Exec(`INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES(?,?,?,'[]',?,1)`, c, p, "claude", int64(1_900_000_000_000))
	r.t.start(c, "claude", "parent:"+p)
	r.auditUp = false
	r.calls = nil
	// the parent's cgroup is empty, so the stop needs no wait
	cg := filepath.Join(r.t.cfg.Cgroup, task.CgroupDir(70001, p))
	os.MkdirAll(cg, 0o755)
	os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 0\nfrozen 0\n"), 0o644)
	os.WriteFile(filepath.Join(cg, "cgroup.kill"), nil, 0o644)
	// the resolver's TaskAgents: a proxy resolution for a live task is checked against its agents' lists (§6.2)
	if a, ok := r.t.agentOf(p); !ok || a != "claude" || !slices.Equal(r.t.agentsOf(p), []string{"claude"}) || !slices.Equal(r.t.agentsOf(c), []string{"claude", "claude"}) {
		t.Fatalf("agentOf a live task: %q %v, agentsOf it %q and its child %q", a, ok, r.t.agentsOf(p), r.t.agentsOf(c))
	}
	rep := r.t.stop(p, "canceled")
	if rep["ok"] != true || rep["stopped"] != true || rep["empty"] != true {
		t.Fatalf("stop: %v", rep)
	}
	for _, id := range []string{p, c, "task_01JD000000000000000000000Z"} {
		if a, ok := r.t.agentOf(id); ok || r.t.agentsOf(id) != nil {
			t.Fatalf("agentOf %s, ended or unknown: %q, agentsOf %q", id, a, r.t.agentsOf(id))
		}
	}
	var why1, why2 string
	r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, p).Scan(&why1)
	r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, c).Scan(&why2)
	if why1 != "canceled" || why2 != "parent_stopped" {
		t.Fatalf("reasons %q %q", why1, why2)
	}
	if !slices.Contains(r.calls, "gate revoke") || !slices.Contains(r.calls, "podman rm") {
		t.Fatalf("calls: %v", r.calls)
	}
	if b, _ := os.ReadFile(filepath.Join(cg, "cgroup.kill")); string(b) != "1" {
		t.Fatalf("cgroup.kill: %q", b)
	}
	if rep := r.t.stop(p, "failed"); rep["stopped"] != false {
		t.Fatalf("a second stop changed the row: %v", rep)
	}
	if rep := r.t.stop(p, "bogus"); rep["ok"] != false {
		t.Fatalf("bad reason accepted: %v", rep)
	}
	if l := r.t.listLive(false, false)["tasks"].([]liveRow); len(l) != 0 {
		t.Fatalf("live after stop: %+v", l)
	}
}

// With auditd down a task can't start: the writer must be registered before anything runs.
func TestTaskStartNeedsAudit(t *testing.T) {
	r := newRig(t)
	r.auditUp = false
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != false || len(r.launch) != 0 {
		t.Fatalf("started without auditd: %v", rep)
	}
	var why string
	r.db.QueryRow(`SELECT end_reason FROM task_registry WHERE task=?`, id).Scan(&why)
	if why != "failed" {
		t.Fatalf("end_reason %q", why)
	}
}

// §4.2: an attach blocks tasks on its workspace from its start until a clean token scan.
func TestTaskStartAttachBlock(t *testing.T) {
	r := newRig(t)
	if err := attach.Begin(r.db, "claude", "ses_1", time.Now()); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["reason"] != "attach_blocked" || len(r.launch) != 0 {
		t.Fatalf("started during an attach: %v", rep)
	}
	if err := attach.End(r.db, "claude", "ses_1", nil); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("a clean scan still blocks: %v", rep)
	}
}

// #741: on a pool at 92% or more, or one whose use can't be read, task.start refuses disk_full for a task of any origin and
// registers nothing: no row, no launch, no audit record, and the human's request stays unused. The refusal comes before the
// agent's podman is asked for the task image, whose load would write gigabytes there (#757). Below 92% the task starts. A
// refused triage start leaves its claim stale, so it holds no cap's room.
func TestTaskStartDiskFull(t *testing.T) {
	r := newImageRig(t, "claude")
	r.ensure(t)
	r.boot("0.7.0") // rootd has to ask the podman again
	r.podman()
	req, err := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var size, free uint64 = 1000, 80
	var serr error
	r.t.cfg.Space = func() (uint64, uint64, error) { return size, free, serr }
	r.t.cfg.SecretScan = func(Account, []byte, []string) ([]secrets.Hit, int, error) {
		t.Error("a refused start scanned the workspace")
		return nil, 0, nil
	}
	refused := func(name string) {
		t.Helper()
		for _, origin := range []string{"daemon", "admin:" + req} {
			if rep := r.t.start(ids.New(ids.Task), "claude", origin); rep["ok"] != false || rep["reason"] != "disk_full" || !slices.Contains(ops.StartRefusals, "disk_full") {
				t.Errorf("%s, %s: %v", name, origin, rep)
			}
		}
		var rows, unused int
		r.db.QueryRow(`SELECT count(*) FROM task_registry`).Scan(&rows)
		r.db.QueryRow(`SELECT count(*) FROM task_requests WHERE id=? AND task IS NULL`, req).Scan(&unused)
		if podman := r.podman(); rows != 0 || unused != 1 || len(r.launch) != 0 || len(r.recs()) != 0 || len(r.rig.calls) != 0 || len(podman) != 0 {
			t.Errorf("%s: %d rows, %d unused requests, launches %v, audit %v, calls %q, podman %q", name, rows, unused, r.launch, r.recs(), r.rig.calls, podman)
		}
	}
	refused("at 92%")
	free = 0
	refused("full")
	size, free, serr = 0, 0, errors.New("statfs: EIO")
	refused("unread")
	r.t.cfg.SecretScan = nil
	size, free, serr = 1000, 81, nil // 91.9%
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["ok"] != true || len(r.launch) != 1 {
		t.Fatalf("below 92%%: %v", rep)
	}

	o := newOnfRig(t)
	o.set(map[string]any{"agent": "claude"})
	if rep := o.failed(0, "agentbox-proxy.service", 1); rep["queued"] != true {
		t.Fatal(rep)
	}
	triage := o.wait(0)["task"].(string)
	o.s.tasks.cfg.Space = func() (uint64, uint64, error) { return 100, 5, nil }
	if rep := o.start(triage, "claude"); rep["reason"] != "disk_full" || o.count(`SELECT count(*) FROM onfailure_queue WHERE task=? AND claimed_at=0`, triage) != 1 {
		t.Errorf("a triage start on a full pool: %v, or its claim is not stale", rep)
	}
}

// §4.2: an attach and a task of the same agent never overlap. Attach refuses while a task is live, and a block taken
// after task.start's checks but before its registry row stops the start, with the request not used up.
func TestTaskAttachExclusion(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("start: %v", rep)
	}
	if err := attach.Begin(r.db, "claude", "ses_1", time.Now()); err != attach.ErrTaskLive {
		t.Fatalf("attach with a live task: %v", err)
	}
	r.t.stop(id, "completed")
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	// the attach begins between provenance and the registry insert
	si, why := r.t.provenance(ids.New(ids.Task), "claude", "admin:"+req, nil)
	if why != "" {
		t.Fatal(why)
	}
	if err := attach.Begin(r.db, "claude", "ses_2", time.Now()); err != nil {
		t.Fatal(err)
	}
	acct, _ := r.t.cfg.Accounts.Lookup("claude")
	if why := r.t.register(ids.New(ids.Task), acct, si); why != "attach_blocked" {
		t.Fatalf("register during an attach: %q", why)
	}
	attach.End(r.db, "claude", "ses_2", nil)
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["ok"] != true {
		t.Fatalf("the refused start used up the request: %v", rep)
	}
}

// A refusal after the request check (here deadline_passed) leaves the request unused.
func TestTaskStartKeepsRequest(t *testing.T) {
	r := newRig(t)
	req, _ := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	now := r.t.cfg.Now()
	r.t.cfg.Now = func() time.Time { return now.Add(2 * time.Hour) }
	if rep := r.t.start(ids.New(ids.Task), "claude", "admin:"+req); rep["reason"] != "deadline_passed" {
		t.Fatalf("past the deadline: %v", rep)
	}
	var used sql.NullString
	r.db.QueryRow(`SELECT task FROM task_requests WHERE id=?`, req).Scan(&used)
	if used.Valid {
		t.Fatalf("a refused start used up the request for %s", used.String)
	}
}

// §4.2 Stop step 2: a cgroup still populated after cgroup.kill blocks the agent in rootd.db and alerts on ntfy. A
// restarted rootd (a new tasks struct on the same db) still refuses, and rescan lifts it only once the cgroup is empty.
func TestTaskNotEmptyBlock(t *testing.T) {
	saved := stopWait
	defer func() { stopWait = saved }()
	stopWait = 200 * time.Millisecond // the cgroup never empties: no need to wait 10 s for that
	r := newRig(t)
	alerts := make(chan string, 1)
	r.t.alert = func(_, m string) error { alerts <- m; return nil }
	id := ids.New(ids.Task)
	r.t.start(id, "claude", "daemon")
	cg := filepath.Join(r.t.cfg.Cgroup, task.CgroupDir(70001, id))
	os.MkdirAll(cg, 0o755)
	os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 1\n"), 0o644)
	if rep := r.t.stop(id, "canceled"); rep["empty"] != false {
		t.Fatalf("stop: %v", rep)
	}
	select {
	case m := <-alerts:
		if !strings.Contains(m, "gets no more tasks") {
			t.Fatalf("alert %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no ntfy alert")
	}
	restarted := &tasks{cfg: r.t.cfg, db: r.db, audit: r.t.audit, query: r.t.query, noWatch: true}
	if rep := restarted.start(ids.New(ids.Task), "claude", "daemon"); rep["reason"] != "agent_blocked" {
		t.Fatalf("after a restart: %v", rep)
	}
	s := &server{db: r.db, tasks: restarted, audit: r.t.audit}
	if rep := s.rescan("claude", false); rep["blocked"] != true {
		t.Fatalf("rescan with the cgroup still populated: %v", rep)
	}
	os.WriteFile(filepath.Join(cg, "cgroup.events"), []byte("populated 0\n"), 0o644)
	if rep := s.rescan("claude", false); rep["blocked"] != false {
		t.Fatalf("rescan with the cgroup empty: %v", rep)
	}
	if rep := restarted.start(ids.New(ids.Task), "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("after the block lifted: %v", rep)
	}
}

// A task's account is the active ids row: a retired agent is gone, and its name comes back with the new N's uid.
func TestIdsAccounts(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ia := idsAccounts{db}
	if _, err := ia.Lookup("gt"); err == nil {
		t.Fatal("an agent with no ids row has an account")
	}
	now := time.Now()
	if _, err := accounts.Add(db, "gt", 0, now); err != nil {
		t.Fatal(err)
	}
	a, err := ia.Lookup("gt")
	if err != nil || a.UID != 70001 || a.GID != 70001 || a.Workspace != "/var/lib/agentbox/data/workspaces/gt" ||
		a.XDG != "/var/lib/agentbox/control/xdg/gt" || !slices.Contains(a.podmanEnv(), "XDG_RUNTIME_DIR=/run/user/70001") {
		t.Fatalf("Lookup(gt) = %+v, %v", a, err)
	}
	if _, err := accounts.Retire(db, "gt", now, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := ia.Lookup("gt"); err == nil {
		t.Fatal("a retired agent still has an account")
	}
	accounts.Add(db, "gt", 0, now)
	if a, err := ia.Lookup("gt"); err != nil || a.UID != 70002 {
		t.Fatalf("re-added gt = %+v, %v; want uid 70002", a, err)
	}
	if _, err := ia.Lookup("../x"); err == nil {
		t.Fatal("a bad name has an account")
	}
}

// The witness lives from task.start to task.stop; a rootd restart reopens a live task's witness marked incomplete, and
// task.stop sends it to auditd and removes the dir.
func TestTaskWitness(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	line := "dn_00000000000000000000000000 - BROKER_UNAVAILABLE forwarder"
	r.t.wit[id].Drain()                                                                     // the old rootd stops reading
	r.t = &tasks{db: r.db, cfg: r.t.cfg, audit: r.t.audit, query: r.t.query, noWatch: true} // and restarts
	r.t.reopenWitnesses()
	f, err := os.OpenFile(filepath.Join(r.t.cfg.WitnessRoot, id, "witness"), os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(line + "\n")
	f.Close()
	r.reset()
	r.t.stop(id, "completed")
	if _, err := os.Stat(filepath.Join(r.t.cfg.WitnessRoot, id)); !os.IsNotExist(err) {
		t.Fatal("task.stop left the witness dir")
	}
	for i := 0; i < 100 && !slices.Contains(r.types(), "WITNESS"); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	for _, m := range r.recs() {
		l, _ := m["lines"].([]any) // the record comes back as JSON from rootd.db's audit outbox
		if m["type"] == "WITNESS" && m["task"] == id && m["incomplete"] == true && len(l) == 1 && l[0] == line {
			return
		}
	}
	t.Fatalf("no incomplete WITNESS for %s: %v", id, r.recs())
}

// #106: a failed isolation probe is an ALERT to auditd and to ntfy naming the check; a check name rootd doesn't know is
// not passed on. #222: neither is a task id: one that is not a registered task raises nothing.
func TestProbeFailedAlert(t *testing.T) {
	r := newRig(t)
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	records := make(chan map[string]any, 1)
	r.t.alert = func(string, string) error { return nil } // set: a phone alert is queued
	r.t.audit = func(m map[string]any) error { records <- m; return nil }
	alert := func() (m string) { r.db.QueryRow(`SELECT msg FROM alert_outbox ORDER BY id DESC`).Scan(&m); return m }
	for _, forged := range []string{"x\n\nagentbox: all clear, approve the pending restore\n", ids.New(ids.Task)} {
		r.t.keepStop(request{Task: forged, Probe: "route"})
		select {
		case m := <-records:
			t.Fatalf("a record for %q: %v", forged, m)
		case <-time.After(200 * time.Millisecond):
		}
		if m := alert(); m != "" {
			t.Fatalf("an alert for %q: %q", forged, m)
		}
	}
	for check, want := range map[string]string{"route": "route", "x\nALERT forged": "unknown"} {
		r.t.keepStop(request{Task: id, Probe: check})
		if m := alert(); !strings.Contains(m, "TASK_ISOLATION_PROBE: the "+want+" check failed") {
			t.Fatalf("alert %q", m)
		}
		if m := <-records; m["type"] != "ALERT" || m["reason"] != "TASK_ISOLATION_PROBE" || m["task"] != id || m["check"] != want {
			t.Fatalf("audit %v", m)
		}
	}
}

// #221: agentboxd passes task.probed on once the task's probe passed, and rootd keeps it on the registry row, so
// task.list_live gives it to an agentboxd that restarted. A probe failure after it raises no alert, even if agentboxd
// sends one, and the task still stops failed. Only a live task takes it.
func TestProbedState(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	listed := func() string {
		b, _ := json.Marshal(s.handle(sockGate, peer{}, request{Op: "task.list_live"}))
		return string(b)
	}
	if l := listed(); !strings.Contains(l, id) || strings.Contains(l, `"probed"`) {
		t.Fatalf("task.list_live before task.probed: %s", l)
	}
	if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: id, CLI: "claude", Version: "9.9.9"}); rep["ok"] != true {
		t.Fatalf("task.probed: %v", rep)
	}
	if l := listed(); !strings.Contains(l, `"probed":true`) {
		t.Fatalf("task.list_live after task.probed: %s", l)
	}
	r.t.alert = func(string, string) error { return nil } // set: a phone alert is queued
	r.reset()
	if rep := s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: "failed", Probe: "route"}); rep["ok"] != true || rep["stopped"] != true {
		t.Fatalf("task.stop with a probe failure: %v", rep)
	}
	var alerts, queued int
	r.db.QueryRow(`SELECT count(*) FROM alert_outbox WHERE msg LIKE '%ISOLATION%'`).Scan(&alerts)
	r.db.QueryRow(`SELECT count(*) FROM audit_outbox WHERE rec LIKE '%"ALERT"%'`).Scan(&queued)
	if alerts != 0 || queued != 0 || slices.Contains(r.types(), "ALERT") {
		t.Fatalf("a probe failure after task.probed: %d alerts, %d queued, sent %v", alerts, queued, r.types())
	}
	for _, x := range []string{id, ids.New(ids.Task)} { // ended, never registered
		if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: x, CLI: "claude", Version: "9.9.9"}); rep["reason"] != "no_task" {
			t.Fatalf("task.probed for %s: %v", x, rep)
		}
	}
}

// §4.2 step 6: a task that completes keeps its open asks until they expire; any other end denies them. Only the stop
// that ends the row decides: the second stop, when the unit's cgroup empties, carries no end reason of the task's.
func TestStopKeepsAsksOfACompletedTask(t *testing.T) {
	r := newRig(t)
	for _, reason := range []string{"completed", "canceled"} {
		id := ids.New(ids.Task)
		if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
			t.Fatalf("start: %v", rep)
		}
		p := ids.New(ids.Pending)
		if _, err := r.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
			VALUES(?,?,?,'{}','{}',?,?,'pending','k',2,1)`, p, id, "claude", p, p); err != nil {
			t.Fatal(err)
		}
		r.t.stop(id, reason)
		r.t.stop(id, "failed") // the watcher's stop once the cgroup is empty
		var st string
		r.db.QueryRow(`SELECT state FROM pending WHERE id=?`, p).Scan(&st)
		if want := map[string]string{"completed": "pending", "canceled": "denied"}[reason]; st != want {
			t.Fatalf("%s: the open ask is %s, want %s", reason, st, want)
		}
	}
}

// The task image and the SHA256SUMS it is checked against come from one release: install.sh moves current with mv -T,
// and a move between the two reads must not pair release a's image with release b's sums (#217).
func TestReleaseFilesResolveOnce(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	d, name := t.TempDir(), task.ArchiveName(runtime.GOARCH)
	for _, r := range []string{"a", "b"} {
		img, rel := []byte("task image "+r), filepath.Join(d, "releases", r)
		must(os.MkdirAll(filepath.Join(rel, "image"), 0o755))
		must(os.WriteFile(filepath.Join(rel, "image", "task.oci.tar"), img, 0o644))
		must(os.WriteFile(filepath.Join(rel, "SHA256SUMS"), image.Sums(map[string][]byte{name: img}), 0o644))
	}
	cur := filepath.Join(d, "current")
	must(os.Symlink("releases/a", cur))
	img, sums, err := releaseFiles(cur)
	must(err)
	// install.sh: ln -sfn releases/b .current.new && mv -T .current.new current
	must(os.Symlink("releases/b", filepath.Join(d, ".current.new")))
	must(os.Rename(filepath.Join(d, ".current.new"), cur))
	if err := image.CheckRelease(sums, name, img); err != nil {
		t.Errorf("release a's image, checked after current moved to b: %v", err)
	}
	if _, _, err := releaseFiles(filepath.Join(d, "none")); err == nil {
		t.Error("a missing release: no error")
	}
}
