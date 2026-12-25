package rootd

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// plainSeal creates segments without chattr, so the real auditd runs unprivileged in a test.
type plainSeal struct{ dir string }

func (p plainSeal) Create(seg uint64) error {
	return os.WriteFile(filepath.Join(p.dir, audit.SegName(seg)), nil, 0o600)
}
func (plainSeal) Seal(uint64, string) error { return nil }

// auditQ is a taint.get on the real auditd a, as rootd's tasks ask it.
func auditQ(a *audit.Server) func(map[string]any) (*auditReply, error) {
	return func(r map[string]any) (*auditReply, error) {
		b, _ := json.Marshal(r)
		rb, _ := json.Marshal(a.Handle("rootd", 0, 1, b))
		var ar auditReply
		return &ar, json.Unmarshal(rb, &ar)
	}
}

// register registers task as live for agent with chain, as task.start does.
func register(t *testing.T, db *sql.DB, task, agent string, chain ...string) {
	t.Helper()
	c, _ := json.Marshal(chain)
	if _, err := db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,?,70001,?,'admin:x',?,?,?,3)`, task, agent, string(c), ids.New(ids.Trace), time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
}

// rootd's executor against the real auditd: INTENT (classes applied) is ACKed before the effect; an INTENT that
// carries an unhashed body is NACKed by the sink and the effect never runs; a request that fails its schema writes
// nothing at all.
func TestTaskOpIntentBeforeEffect(t *testing.T) {
	dir := t.TempDir()
	a := &audit.Server{Dir: dir, Seal: plainSeal{dir}, ReserveBytes: 1 << 20, Logf: t.Logf}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	db, err := OpenDB(filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	t1 := ids.New(ids.Task) // a task id P takes (#351)
	register(t, db, t1, "claude", "human:boxadmin", "agent:claude")
	testApp(t, db, "claude", "a") // the app the write names (#746)
	ran := 0
	s := &server{db: db, cfg: Config{TestWrite: func(string, map[string]any) (map[string]any, error) {
		ran++
		return nil, nil
	}, UpdatePolicy: filepath.Join(dir, "update-policy"), Version: "0.6.0", EgressDir: dir}, auditQ: func(r map[string]any) (map[string]any, error) {
		b, _ := json.Marshal(r)
		rb, _ := json.Marshal(a.Handle("rootd", 0, 1, b))
		var m map[string]any
		return m, json.Unmarshal(rb, &m) // a run row's P names auditd's head (#351)
	}, audit: func(r map[string]any) error {
		b, _ := json.Marshal(r)
		if rep := a.Handle("rootd", 0, 1, b); !rep.OK {
			return &auditNACK{code: rep.Code, detail: rep.Detail, moved: rep.Moved}
		}
		return nil
	}}
	s.tasks = &tasks{db: db, query: auditQ(a)}
	s.policy.Store(mustLoad(t, ""))
	if err := s.audit(map[string]any{"type": "WRITER_DEL", "holder": "task:none"}); err != nil { // a record for audit.head to name
		t.Fatal(err)
	}
	seg := func() string { b, _ := os.ReadFile(filepath.Join(dir, audit.SegName(1))); return string(b) }
	req := request{Op: "task.op", Name: "file.write", Task: t1, Agent: "claude", Args: json.RawMessage(`{"path":"/srv/a/x","content":"top secret body"}`)}
	// code is the denial's code, once it passes the in-task check (§5.6) for the request that got it. Only an op an agent
	// may call reaches rootd from the gate, and the in-task check refuses the floor's denial of any other, which names no
	// op (#355).
	code := func(r request, rep reply) string {
		d, ok := rep["denial"].(ops.Denial)
		if !ok {
			return ""
		}
		_, _, ok = ops.CheckDenial(r.Name, r.Args, ops.Sent{}, d.JSON())
		if o, _ := ops.Lookup(r.Name); ok != o.AgentCallable() {
			t.Fatalf("%+v: the in-task check passes %v: %s", r, ok, d.JSON())
		}
		return d.Code
	}

	if rep := s.taskOp(runOp(s, req)); rep["ok"] != true || ran != 1 {
		t.Fatalf("clean op: %v, ran %d", rep, ran)
	}
	if strings.Contains(seg(), "top secret") || !strings.Contains(seg(), `"content":{"len":15,"sha256":"`) || !strings.Contains(seg(), `"status":"executed"`) ||
		!strings.Contains(seg(), `"chain":["human:boxadmin","agent:claude"]`) {
		t.Fatalf("chain: %s", seg())
	}

	// a RESULT auditd does not ACK: the effect ran, but the op is not executed, so the agent is not told ok
	ack := s.audit
	s.audit = func(r map[string]any) error {
		if r["type"] == "RESULT" {
			return &auditNACK{code: audit.CodeUnavailable, detail: ""}
		}
		return ack(r)
	}
	if rep := s.taskOp(runOp(s, req)); rep["ok"] != false || code(req, rep) != "EFFECT_FAILED" || ran != 2 {
		t.Fatalf("RESULT not ACKed: %v, ran %d", rep, ran)
	}
	s.audit = ack

	s.cfg.RawAudit = true
	if rep := s.taskOp(runOp(s, req)); rep["ok"] != false || code(req, rep) != "EFFECT_FAILED" || ran != 2 {
		t.Fatalf("unhashed body: %v, ran %d", rep, ran)
	}
	if strings.Contains(seg(), "top secret") {
		t.Fatal("the NACKed body reached the chain")
	}
	s.cfg.RawAudit = false

	before := seg()
	for _, c := range []struct {
		r    request
		want string
	}{
		{request{Op: "task.op", Name: "file.write", Task: t1, Agent: "claude", Args: json.RawMessage(`{"path":"/srv/a/x"}`)}, "INVALID_ARGS"},
		{request{Op: "task.op", Name: "file.write", Task: t1, Agent: "claude", Args: json.RawMessage(`{"path":"p","content":"c","x":1}`)}, "INVALID_ARGS"},
		// #23: no live registry row of (task, agent) is TASK_ENDED, whatever the op
		{request{Op: "task.op", Name: "file.write", Task: "../" + t1, Agent: "claude", Args: req.Args}, "TASK_ENDED"},
		{request{Op: "task.op", Name: "file.write", Task: t1, Agent: "codex", Args: req.Args}, "TASK_ENDED"},
		// UNKNOWN_OP is the gate's code: what the floor never runs (an op the gate should have refused, or one with no
		// effect yet) is FLOOR_NEVER{never_available}, by floor
		{request{Op: "task.op", Name: "secret.set", Task: t1, Agent: "claude", Args: json.RawMessage(`{"name":"k","value":"v"}`)}, "FLOOR_NEVER"},
		{request{Op: "task.op", Name: "workbench.add_package", Task: t1, Agent: "claude", Args: json.RawMessage(`{"packages":["pandoc"]}`)}, "FLOOR_NEVER"},
		// a send has no handler until agentboxd has its part (#953, #33), and a claim none while no agent's list of tools has
		// it (#949)
		{request{Op: "task.op", Name: "bus.task.send", Task: t1, Agent: "claude", Args: json.RawMessage(`{"to":"claude","message":{"parts":[{"text":"hi"}]}}`)}, "FLOOR_NEVER"},
		{request{Op: "task.op", Name: "bus.task.claim", Task: t1, Agent: "claude", Args: json.RawMessage(`{"taskId":"` + t1 + `"}`)}, "FLOOR_NEVER"},
		// C-G3: an LLM vendor host is never on a proxy list, whatever its case or a trailing dot
		{request{Op: "task.op", Name: "net.allow_domain", Task: t1, Agent: "claude", Args: json.RawMessage(`{"host":"API.anthropic.com.","port":443,"reason":"r"}`)}, "FLOOR_NEVER vendor_host"},
		{request{Op: "task.op", Name: "net.allow_domain", Task: t1, Agent: "claude", Args: json.RawMessage(`{"host":"api.openai.com","port":443,"reason":"r"}`)}, "FLOOR_NEVER vendor_host"},
		// A-G15 (#359): only a human asks for a deputy host
		{request{Op: "task.op", Name: "net.allow_domain", Task: t1, Agent: "claude", Args: json.RawMessage(`{"host":"Proxy.Golang.org","port":443,"reason":"r"}`)}, "HUMAN_ONLY deputy_host"},
	} {
		rep := s.taskOp(runOp(s, c.r))
		want, what, _ := strings.Cut(c.want, " ")
		if what == "" && want == "FLOOR_NEVER" {
			what = "never_available"
		}
		if code(c.r, rep) != want {
			t.Fatalf("%+v: %v, want %s", c.r, rep, c.want)
		}
		if d := rep["denial"].(ops.Denial); d.By != "floor" || d.What != what || strings.Contains(string(d.JSON()), "sk-") || strings.Contains(string(d.JSON()), "anthropic") {
			t.Fatalf("%+v: %s", c.r, d.JSON())
		}
	}
	if seg() != before || ran != 2 {
		t.Fatalf("a refused request wrote to the chain or ran (ran %d)", ran)
	}
}
