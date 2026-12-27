package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
)

// busValue is a value of each kind that an arg of a bus or memory op has (#949), where its type's alone doesn't pass.
var busValue = map[ops.Kind]any{ops.KindTask: "task_01JF0000000000000000000000", ops.KindMessage: "msg_01JF0000000000000000000000",
	ops.KindFact: "fact_01JF0000000000000000000000", ops.KindScope: "agent/claude", ops.KindCLI: "claude", ops.KindTime: 1_800_000_000_000,
	ops.KindUpdateState: "TASK_STATE_WORKING", ops.KindWaitMs: 0, ops.KindParts: []any{map[string]any{"text": "hi"}},
	ops.KindBusMessage: map[string]any{"parts": []any{map[string]any{"text": "hi"}}},
	ops.KindArtifacts:  []any{map[string]any{"parts": []any{map[string]any{"text": "hi"}}}}}

// argsFor is a request's params for o that pass its schema where its types, or a bus or memory op's kinds, decide: each
// field set.
func argsFor(o ops.Op) json.RawMessage {
	m := map[string]any{}
	for _, f := range o.Args {
		m[f.Name] = map[string]any{"string": "a", "integer": 1, "boolean": true, "array": []any{"a"}, "object": map[string]any{}}[f.Type]
		if v, ok := busValue[f.Kind]; ok {
			m[f.Name] = v
		}
	}
	b, _ := json.Marshal(m)
	return b
}

// stub is a Decide that records each Input and answers d.
type stub struct {
	mu  sync.Mutex
	d   policy.Decision
	ins []policy.Input
	set []*policy.Set
}

func (st *stub) decide(set *policy.Set, in policy.Input) policy.Decision {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.ins, st.set = append(st.ins, in), append(st.set, set)
	return st.d
}

func (st *stub) reset(d policy.Decision) {
	st.mu.Lock()
	st.d, st.ins, st.set = d, nil, nil
	st.mu.Unlock()
}

// #348: routing over every op, with a stub evaluator. taskrun's calls, ops no agent may call and ops agentboxd doesn't
// run yet skip Cedar; every other op is decided once per request (once per resource) and goes to rootd with Cedar's
// object, but for a Read or Coordination Deny, which the gate answers itself as Cedar's denial, and for an op that agentboxd
// runs (own.go), of which only bus.task.send reaches rootd. A schema failure is the gate's for a Read or Coordination op, and
// goes to rootd with outcome run, no Cedar pass and no taint epochs for a Safe, live or os one.
func TestCedarRouting(t *testing.T) {
	var fwd map[string]any
	st := &stub{}
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd = r
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`), nil
	},
		func(s *Server) { s.Decide, s.Audit = st.decide, func(map[string]any) error { return nil } }, clean, useMemory(t)) // without an ACK a memory.write is decided on twice (#961)
	deny := policy.Decision{Outcome: policy.Deny, Code: ops.DeniedPolicy, Rule: "cedar.custom", Diag: "member agent:claude approved=true: forbid gate-x"}
	routed := 0
	for _, o := range ops.Registry {
		params := argsFor(o)
		_, aerr := o.ValidateArgs(params)
		floorClass := o.Class == ops.Safe || o.Class == ops.Live || o.Class == ops.OS
		for _, d := range []policy.Decision{{Outcome: policy.Run}, {Outcome: policy.Ask, Cause: "review"}, deny} {
			fwd = nil
			st.reset(d)
			r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"`+o.Name+`","params":`+string(params)+`}`)
			var den ops.Denial
			if r.Error != nil {
				json.Unmarshal(r.Error.Data, &den)
			}
			c, _ := fwd["cedar"].(map[string]any)
			switch {
			case own[o.Name] != nil:
				routed++
				sent := o.Rootd && d.Outcome != policy.Deny // bus.task.send
				if (den.By == "cedar") != (d.Outcome == policy.Deny) || den.Code == "UNKNOWN_OP" || len(st.ins) != 1 || st.ins[0].Op != o.Name || (fwd != nil) != sent {
					t.Errorf("%s, Cedar %s: %+v, %d Cedar passes, forwarded %v", o.Name, d.Outcome, r, len(st.ins), fwd)
				}
			case !o.AgentCallable() || !o.Rootd && aerr == nil:
				if den.Code != "UNKNOWN_OP" || len(st.ins) != 0 || fwd != nil {
					t.Errorf("%s: %s, %d Cedar passes, forwarded %v", o.Name, r.Error.Data, len(st.ins), fwd)
				}
			case aerr != nil && !(floorClass && o.Rootd):
				if den.Code != "INVALID_ARGS" || den.By != "gate" || len(st.ins) != 0 || fwd != nil {
					t.Errorf("%s with %s: %s, %d Cedar passes, forwarded %v", o.Name, params, r.Error.Data, len(st.ins), fwd)
				}
			case aerr != nil:
				if fwd == nil || c["outcome"] != "run" || c["cause"] != "" || c["denial"] != nil || fmt.Sprint(c["taintEpochs"]) != "map[]" || len(st.ins) != 0 {
					t.Errorf("%s with %s: forwarded %v after %d Cedar passes", o.Name, params, c, len(st.ins))
				}
			case len(st.ins) == 0:
				t.Errorf("%s, Cedar %s: no Cedar pass", o.Name, d.Outcome)
			case d.Outcome == policy.Deny && !floorClass:
				routed++
				if fwd != nil || den.Code != "DENIED_POLICY" || den.By != "cedar" || den.Rule != "cedar.custom" || den.Op != o.Name {
					t.Errorf("%s, a %s op Cedar denies: forwarded %v, answered %s", o.Name, o.Class, fwd, r.Error.Data)
				}
			default:
				routed++
				dd, _ := c["denial"].(ops.Denial)
				relayed := r.Error == nil || o.Name == "ask.status" // its reply passes CheckStatusReply, which the stand-in's fails
				if fwd == nil || !relayed || c["outcome"] != string(d.Outcome) || c["cause"] != d.Cause || (d.Outcome == policy.Deny) != (dd.Code == "DENIED_POLICY") ||
					d.Outcome != policy.Deny && c["denial"] != nil || st.ins[0].Op != o.Name || st.set[0] != s.Policy.Load() {
					t.Errorf("%s, Cedar %s: forwarded %v, reply %+v", o.Name, d.Outcome, c, r)
				}
			}
		}
	}
	if routed < 60 {
		t.Fatalf("only %d requests reached a Cedar outcome", routed)
	}
	// #292: once agentboxd has a handler for an op, the op runs after one pass, and stays in agentboxd
	ran := 0
	serveOps(t, map[string]entry{"bus.task.get": {executedBy(nil), func(*ownCall) (any, *ops.Denial) { ran++; return nil, nil }}})
	get, _ := ops.Lookup("bus.task.get")
	fwd = nil
	st.reset(policy.Decision{Outcome: policy.Run})
	if r := call(t, s, tk, req(get.Name, string(argsFor(get)))); r.Error != nil || ran != 1 || len(st.ins) != 1 || fwd != nil {
		t.Errorf("an op with a handler: %+v, it ran %d times after %d Cedar passes, forwarded %v", r, ran, len(st.ins), fwd)
	}
}

// #348: Cedar's context from its sources, and each source's failure value. taint.get{task:<id>} gives tainted: any
// error, refusal, view of another holder or view without the task's own subject is tainted. The cedar object carries
// the epochs of that one view, as auditd gave them, and none for a read that failed (#639). budget.left gives
// budgetLeftCents exactly: any error or refusal is 0. The chain gives hop, the registration the executor and skills,
// AGENTBOX_TEST_RISK_OPS riskEscalated (never for ask.quote or ask.batch), and approved is false. Each request reads
// each source once, and decides under the one set it read first, though a reload swaps the set meanwhile.
func TestCedarContext(t *testing.T) {
	st := &stub{d: policy.Decision{Outcome: policy.Run}}
	var fwd map[string]any
	var taints, budgets []string
	taint, budget := `{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":false,"epoch":0}],"writers":[]}}`, `{"ok":true,"cents":1234}`
	var taintErr, budgetErr error
	var reload *policy.Set
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd = r
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`), nil
	},
		func(s *Server) {
			s.Decide = st.decide
			s.TaintGet = func(h string) ([]byte, error) {
				taints = append(taints, h)
				if reload != nil {
					s.Policy.Store(reload) // policy.reload while the request waits on its sources
				}
				return []byte(taint), taintErr
			}
			s.BudgetLeft = func(task string) ([]byte, error) { budgets = append(budgets, task); return []byte(budget), budgetErr }
			s.RiskOps = []string{"file.write", "ask.quote", "ask.batch"}
		})
	ctx := func(method, params string) ops.Ctx {
		t.Helper()
		st.reset(st.d)
		taints, budgets = nil, nil
		call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`)
		if len(st.ins) == 0 || len(taints) != 1 || taints[0] != "task:T1" || len(budgets) != 1 || budgets[0] != "T1" {
			t.Fatalf("%s: %d Cedar passes, taint.get %q, budget.left %q", method, len(st.ins), taints, budgets)
		}
		in := st.ins[0]
		if in.Op != method || strings.Join(in.Chain, " ") != strings.Join(tk.chain, " ") || in.Ctx.Executor != "claude" || in.Ctx.Approved || !in.Ctx.Made() {
			t.Fatalf("%s: input %+v", method, in)
		}
		return in.Ctx
	}
	write := `{"path":"/srv/claude/a","content":"c"}`
	epochs := func() string {
		c, _ := fwd["cedar"].(map[string]any)
		e, _ := c["taintEpochs"].(map[string]int64)
		return fmt.Sprint(e == nil, e)
	}
	if c := ctx("file.write", write); c.Tainted || c.WorkspaceBound || c.BudgetLeftCents != 1234 || c.Hop != 0 || !c.RiskEscalated || epochs() != "false map[task:T1:0]" {
		t.Errorf("clean, 1234 cents, risk on: %+v, taintEpochs %s", c, epochs())
	}
	if c := ctx("repo.create", `{"name":"lib"}`); c.RiskEscalated {
		t.Errorf("an op outside the risk list: %+v", c)
	}
	push := `{"name":"repo.push","args":{"remote":"r","ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}}`
	for op, params := range map[string]string{"ask.quote": `{"ops":[` + push + `]}`, "ask.batch": `{"shape":"push+pr","ops":[` + push + `]}`} {
		if c := ctx(op, params); c.RiskEscalated {
			t.Errorf("%s on the risk list: %+v", op, c)
		}
	}
	for _, c := range []struct {
		taint string
		err   error
	}{
		{`{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":false,"epoch":2},{"subject":"workspace:claude#1","tainted":true,"epoch":5}],"writers":[]}}`, nil},
		{taint, errors.New("dial unix /run/agentbox-audit/agentboxd.sock: connect: no such file or directory")},
		{`{"ok":false,"code":"NOT_ALLOWED"}`, nil}, {`{"ok":true}`, nil}, {`not json`, nil},
		{`{"ok":true,"view":{"holder":"task:T2","subjects":[{"subject":"task:T2","tainted":false}],"writers":[]}}`, nil},
		{`{"ok":true,"view":{"holder":"task:T2","subjects":[{"subject":"task:T1","tainted":false}],"writers":[]}}`, nil},
		{`{"ok":true,"view":{"holder":"task:T1","subjects":[],"writers":[]}}`, nil},
	} {
		taint, taintErr = c.taint, c.err
		want := "false map[]" // a read that failed: none
		if strings.Contains(c.taint, "workspace:claude#1") {
			want = "false map[task:T1:2 workspace:claude#1:5]"
		}
		if got := ctx("file.write", write); !got.Tainted || got.WorkspaceBound || epochs() != want {
			t.Errorf("taint.get %s %v: %+v, taintEpochs %s", c.taint, c.err, got, epochs())
		}
	}
	taint, taintErr = `{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":false}],"writers":[]}}`, nil
	for _, c := range []struct {
		budget string
		err    error
		want   int64
	}{{`{"ok":true,"cents":9223372036854775807}`, nil, math.MaxInt64}, {`{"ok":true,"cents":0}`, nil, 0}, {budget, errors.New("i/o timeout"), 0},
		{`{"ok":false,"reason":"unavailable"}`, nil, 0}, {`{"ok":true,"cents":-5}`, nil, 0}, {`{"ok":true,"cents":1.5}`, nil, 0},
		{`{"ok":true,"cents":9223372036854775808}`, nil, 0}, {`{"ok":true}`, nil, 0}} {
		budget, budgetErr = c.budget, c.err
		if got := ctx("file.write", write); got.BudgetLeftCents != c.want || got.Tainted {
			t.Errorf("budget.left %s %v: %+v, want %d", c.budget, c.err, got, c.want)
		}
	}
	s.BudgetLeft, s.TaintGet = nil, nil // no source at all: tainted, and 0
	st.reset(st.d)
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"file.write","params":`+write+`}`)
	if c := st.ins[0].Ctx; !c.Tainted || c.BudgetLeftCents != 0 {
		t.Errorf("no sources: %+v", c)
	}
	// the one snapshot: the set read before the sources decides, and its digest goes to rootd, though a reload swaps it
	custom, err := policy.Load([]byte(`@id("no-create") forbid(principal, action == Agentbox::Action::"repo.create", resource);`))
	if err != nil {
		t.Fatal(err)
	}
	s.TaintGet = func(string) ([]byte, error) { s.Policy.Store(custom); return []byte(taint), nil }
	st.reset(st.d)
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"lib"}}`)
	c, _ := fwd["cedar"].(map[string]any)
	if st.set[0] != appendixD() || c["policyDigest"] != appendixD().Digest() || s.Policy.Load() != custom {
		t.Errorf("a reload mid-request: decided under %v, digest %v", st.set[0], c["policyDigest"])
	}
	// hop: the number of agent members less one, from rootd's chain at register
	s.revoke("T1")
	if err := s.Rebind([]byte(`{"ok":true,"tasks":[{"task":"T1","agent":"claude","chain":["human:boxadmin","agent:lead","agent:claude"],"skills":["review"]}]}`)); err != nil {
		t.Fatal(err)
	}
	tk = s.tasks["T1"]
	s.TaintGet = func(h string) ([]byte, error) { taints = append(taints, h); return []byte(taint), nil }
	s.BudgetLeft = func(task string) ([]byte, error) { budgets = append(budgets, task); return []byte(budget), nil }
	if got := ctx("repo.create", `{"name":"lib"}`); got.Hop != 1 || strings.Join(st.ins[0].Skills, ",") != "review" {
		t.Errorf("a child task: %+v, skills %v", got, st.ins[0].Skills)
	}
}

// #953: Appendix D itself, with no stand-in for Cedar, ends the send of a task with 5 agents in its chain: BUS_REFUSED{hop}
// by cedar.hop-limit, before rootd, which has the same limit for a gate that is broken. With 4 agents the send reaches rootd.
func TestCedarHopLimit(t *testing.T) {
	forwarded := 0
	s, _ := newServer(t, func(r map[string]any) ([]byte, error) {
		if r["op"] != "task.op" { // the start of the child, in the background
			return []byte(`{"ok":false}`), nil
		}
		forwarded++
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS","result":{"taskId":"` + ids.New(ids.Task) + `","deadline":1798142400000},"n":2}`), nil
	})
	for agents, want := range map[int]string{4: "", 5: "BUS_REFUSED{hop} cedar cedar.hop-limit"} {
		s.revoke("T1")
		if err := s.Rebind([]byte(`{"ok":true,"tasks":[{"task":"T1","agent":"claude","chain":["human:boxadmin"` + strings.Repeat(`,"agent:claude"`, agents) + `]}]}`)); err != nil {
			t.Fatal(err)
		}
		forwarded = 0
		r := call(t, s, s.tasks["T1"], `{"jsonrpc":"2.0","id":1,"method":"bus.task.send","params":{"to":"codex","cli":"codex","message":{"parts":[{"text":"hi"}]}}}`)
		got := ""
		if r.Error != nil {
			var d ops.Denial
			json.Unmarshal(r.Error.Data, &d)
			got = fmt.Sprintf("%s{%s} %s %s", d.Code, d.What, d.By, d.Rule)
		}
		if got != want || (forwarded == 1) != (want == "") {
			t.Errorf("%d agents: %q, forwarded %d times, want %q", agents, got, forwarded, want)
		}
	}
}

// #951, B-G11: auditd tells agentboxd since when each subject of a task's set is tainted, and no task learns it. The replies to
// ask.status and ask.quote, a refusal of the gate's own and one that rootd sends back hold neither the word nor the time, in
// ms or in s, though agentboxd asked auditd for each of them and got it.
func TestNoTaskLearnsSince(t *testing.T) {
	const s0 = "1798099200" // in s, so in ms too
	set, err := policy.Load([]byte(`@id("gate-no-taint") forbid(principal, action in [Agentbox::Action::"repo.create", Agentbox::Action::"app.status"], resource) when { context.tainted };`))
	if err != nil {
		t.Fatal(err)
	}
	asked := 0
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		switch r["name"] {
		case "ask.status":
			return []byte(`{"ok":true,"result":{"asks":{"max":3,"used":0,"granted":0,"open":0,"openBatch":0,"left":3},"taint":{"tainted":true,"workspaceBound":true},"open":[]}}`), nil
		case "ask.quote":
			return quoteReply(1), nil
		}
		b, _ := json.Marshal(map[string]any{"ok": false, "denial": r["cedar"].(map[string]any)["denial"]})
		return b, nil
	}, func(s *Server) {
		s.TaintGet = func(string) ([]byte, error) {
			asked++
			return []byte(`{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":true,"epoch":1,"since":` + s0 + `123},` +
				`{"subject":"workspace:claude#1","tainted":true,"epoch":5,"since":` + s0 + `456}],"writers":[{"holder":"task:T1","kind":"task","workspace":"workspace:claude#1"}]}}`), nil
		}
	})
	s.Policy.Store(set)
	for _, c := range []struct{ method, params, holds string }{
		{"ask.status", `{}`, `"tainted":true`},
		{"ask.quote", `{"ops":[{"name":"repo.create","args":{"name":"lib"}}]}`, `"items":[`},
		{"app.status", `{"app":"web"}`, `"DENIED_POLICY"`},
		{"repo.create", `{"name":"lib"}`, `"DENIED_POLICY"`},
	} {
		asked = 0
		b := string(s.call(tk, []byte(`{"jsonrpc":"2.0","id":1,"method":"`+c.method+`","params":`+c.params+`}`)))
		if asked != 1 || !strings.Contains(b, c.holds) {
			t.Errorf("%s: %d taint.get, reply %s", c.method, asked, b)
		}
		if strings.Contains(b, "since") || strings.Contains(b, s0) {
			t.Errorf("%s tells the task since when it is tainted: %s", c.method, b)
		}
	}
}

// #348: Cedar's resources as the gate builds them: ResourcesFor's and a Domain lowercased with one trailing dot
// removed. #746: every named app is the executor's own, App::"<executor>/<app>", whatever its name, and a clean path's
// app under /srv/<app>/ too; on a test box the names in MissingApps (AGENTBOX_TEST_MISSING_APPS) are the missing app,
// owned by Agent::"", and no other. #736: a path that is not clean, and an empty package list, fail their kinds, so
// Cedar's pass never sees them: the gate sends the os or live op on to rootd with Cedar's Run, and the floor refuses it
// INVALID_ARGS.
func TestCedarResources(t *testing.T) {
	st := &stub{d: policy.Decision{Outcome: policy.Run}}
	var fwd map[string]any
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd = r
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`), nil
	},
		func(s *Server) { s.Decide = st.decide })
	res := func(method, params string) policy.Resource {
		t.Helper()
		st.reset(st.d)
		call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`)
		if len(st.ins) != 1 {
			t.Fatalf("%s %s: %d Cedar passes", method, params, len(st.ins))
		}
		return st.ins[0].Resource
	}
	for host, want := range map[string]string{"Reg.Example.COM.": "reg.example.com", "reg.example.com..": "reg.example.com.", "a.b": "a.b"} {
		if r := res("net.allow_domain", `{"host":"`+host+`","port":443,"reason":"r"}`); r.Type != "Domain" || r.ID != want {
			t.Errorf("host %q: %+v, want %q", host, r, want)
		}
	}
	owner := func(a policy.Resource) string { return a.ID + " " + a.Attrs["owner"].(policy.Ref).ID }
	app := func(r policy.Resource) string {
		a, ok := r.Attrs["app"].(policy.Resource)
		if !ok {
			return "none"
		}
		return owner(a)
	}
	for _, c := range []struct {
		path          string
		own, missing  string
		missingListed bool
	}{{"/srv/claude/a", "claude/claude claude", "claude/claude claude", false}, {"/srv/other/a", "claude/other claude", "claude/other ", true},
		{"/srv/claude/d/a", "claude/claude claude", "claude/claude claude", false}, {"/srv/web/a", "claude/web claude", "claude/web ", true}} {
		for _, hook := range []bool{false, true} {
			s.MissingApps = nil
			want := c.own
			if hook {
				s.MissingApps, want = []string{"other", "web"}, c.missing
			}
			if got := app(res("file.write", `{"path":"`+c.path+`","content":"c"}`)); got != want {
				t.Errorf("%s, missing apps %v: app %q, want %q", c.path, s.MissingApps, got, want)
			}
		}
	}
	for _, hook := range []bool{false, true} {
		s.MissingApps = nil
		want := "claude/web claude"
		if hook {
			s.MissingApps, want = []string{"web"}, "claude/web "
		}
		for _, op := range []string{"app.status", "app.start", "app.deploy"} {
			params := `{"app":"web"}`
			if op == "app.deploy" {
				params = `{"app":"web","context":"."}`
			}
			if r := res(op, params); r.Type != "App" || owner(r) != want || r.Attrs["manifestChanged"] != true || r.Attrs["exposureChanged"] != true {
				t.Errorf("%s, missing apps %v: %+v, want %q", op, s.MissingApps, r, want)
			}
		}
	}
	s.MissingApps = nil
	for _, req := range []string{`"file.write","params":{"path":"/srv/claude/../x/a","content":"c"}`, `"file.write","params":{"path":"/srv/claude/","content":"c"}`,
		`"os.pkg.install","params":{"packages":[]}`} {
		st.reset(st.d)
		fwd = nil
		r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":`+req+`}`)
		c, _ := fwd["cedar"].(map[string]any)
		if len(st.ins) != 0 || r.Error != nil || c["outcome"] != "run" || c["denial"] != nil {
			t.Errorf("%s: %d passes, %v, %+v", req, len(st.ins), c, r)
		}
	}
}

// #348, #961: workspaceBound comes from auditd's answer for the task and from what the lookup found. It is true for a memory.write
// to agent/<executor>, and for a memory.forget of a fact that is bound to the same epoch of the same workspace. The task must be
// the one writer of its own agent's workspace, which is tainted. Another agent's task may have sent it: that one's workspace
// never counts. It is false for every other op, scope, fact and view.
func TestCedarWorkspaceBound(t *testing.T) {
	s, tk := &Server{}, &task{id: "T1", agent: "claude", uid: accounts.UIDBase + 1, chain: []string{"agent:codex", "T0", "agent:claude"}}
	const codex = "workspace:codex#2"
	view := func(claude, parent bool, writers ...ops.Writer) taintView {
		t.Helper()
		v := map[string]any{"holder": "task:T1", "writers": writers, "subjects": []ops.TaintRow{{Subject: "task:T0", Tainted: parent}, {Subject: codex, Tainted: parent, Epoch: 5, Since: 1},
			{Subject: "task:T1"}, {Subject: ws, Tainted: claude, Epoch: 5, Since: 1}, {Subject: "workspace:claude#2", Tainted: true, Epoch: 5, Since: 1}}}
		s.TaintGet = func(string) ([]byte, error) { return json.Marshal(map[string]any{"ok": true, "view": v}) }
		return s.taintOf(tk)
	}
	mine := ops.Writer{Holder: "task:T1", Workspace: ws}
	good := view(true, false, mine)
	own := map[string]any{"scope": "agent/claude"}
	fact := func(ws string, epoch int64) *memory.Fact { return &memory.Fact{BoundTo: ws, BoundEpoch: epoch} }
	for i, c := range []struct {
		op   string
		args map[string]any
		item any
		v    taintView
		want bool
	}{
		{"memory.write", own, memory.Used{}, good, true},
		{"memory.write", map[string]any{}, memory.Used{}, good, true}, // only in a quote: its own scope
		{"memory.write", map[string]any{"scope": "agent/other"}, nil, good, false},
		{"memory.write", map[string]any{"scope": "agent/codex"}, nil, view(true, true, mine), false},
		{"memory.write", map[string]any{"scope": "project/app"}, nil, good, false},
		{"memory.write", own, nil, view(false, false, mine), false},
		{"memory.write", own, nil, view(false, true, mine), false}, // only the parent and its workspace
		{"memory.write", own, nil, view(true, true, mine), true},
		{"memory.write", own, nil, view(true, true, ops.Writer{Holder: "task:T0", Workspace: codex}), false},
		{"memory.write", own, nil, view(true, true, ops.Writer{Holder: "task:T1", Workspace: codex}), false},
		{"memory.write", own, nil, view(true, false), false},
		{"memory.write", own, nil, view(true, false, mine, ops.Writer{Holder: "task:T2", Workspace: ws}), false},
		{"memory.write", own, nil, view(true, false, ops.Writer{Holder: "session:T1", Workspace: ws}), false},
		{"memory.write", own, nil, view(true, false, ops.Writer{Holder: "task:T2", Workspace: ws}), false},
		{"memory.write", own, nil, view(true, false, ops.Writer{Holder: "task:T1", Workspace: "workspace:claude#2"}), false}, // an earlier agent of the name
		{"memory.write", own, nil, taintView{tainted: true}, false},
		{"memory.forget", nil, fact(ws, 5), good, true},
		{"memory.forget", nil, fact(ws, 4), good, false},
		{"memory.forget", nil, fact(codex, 5), view(true, true, mine), false},
		{"memory.forget", nil, &memory.Fact{}, good, false},
		{"memory.forget", nil, &memory.Fact{}, view(false, false, mine), false},
		{"memory.forget", nil, fact(ws, 5), view(false, false, mine), false},
		{"memory.forget", nil, nil, good, false},
		{"memory.read", own, nil, good, false},
		{"file.write", own, nil, good, false},
	} {
		o, ok := ops.Lookup(c.op)
		if !ok {
			t.Fatal(c.op)
		}
		if got := workspaceBound(o, c.args, c.item, tk, c.v); got != c.want {
			t.Errorf("case %d: %s %v of %+v with %+v is bound: %v", i, c.op, c.args, c.item, c.v, got)
		}
	}
}

// #348: each Cedar denial is one DENY record through the coalescer: by cedar, the task, agent and op, the request's
// subject, and the policy ids and diagnostics in detail only, never in the denial the task sees, which carries the
// record's id; a repeat within the window gets the first id. At the task's revoke, its count past 500 records goes
// as one DENY_FLOOD{by: cedar}.
func TestCedarDenyRecords(t *testing.T) {
	custom, err := policy.Load([]byte(`@id("gate-no-tainted-create") forbid(principal, action == Agentbox::Action::"repo.create", resource) when { context.tainted };`))
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var recs []map[string]any
	co := &audit.Coalescer{Send: func(r map[string]any) error { mu.Lock(); recs = append(recs, r); mu.Unlock(); return nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go co.Run(ctx)
	var fwd map[string]any
	s, _ := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd = r
		c := r["cedar"].(map[string]any)
		b, _ := json.Marshal(map[string]any{"ok": false, "denial": c["denial"]}) // rootd returns Cedar's denial at its step
		return b, nil
	}, func(s *Server) { s.Deny, s.Revoked = co.Deny, co.Flush })
	s.Policy.Store(custom)
	// a task with a minted id: auditd's sink takes no other as a record's task
	const id = "task_01JF0000000000000000000000"
	td := filepath.Join(s.Dir, "t", id)
	if err := os.MkdirAll(td, 0o700); err != nil {
		t.Fatal(err)
	}
	os.Chown(td, -1, os.Getgid())
	os.Chmod(td, os.ModeSetgid|0o750)
	if rep := s.Control([]byte(`{"call":"register","task":"` + id + `","agent":"claude","chain":["agent:claude"]}`)); rep["ok"] != true {
		t.Fatalf("register: %v", rep)
	}
	tk := s.tasks[id]
	r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"lib"}}`) // no TaintGet: tainted
	var d ops.Denial
	json.Unmarshal(r.Error.Data, &d)
	if d.Code != "DENIED_POLICY" || d.By != "cedar" || d.Rule != "cedar.custom" || strings.Contains(string(r.Error.Data), "gate-no-tainted-create") || fwd == nil {
		t.Fatalf("a tainted repo.create under the forbid: %s, forwarded %v", r.Error.Data, fwd != nil)
	}
	again := call(t, s, tk, `{"jsonrpc":"2.0","id":2,"method":"repo.create","params":{"name":"lib"}}`)
	var d2 ops.Denial
	json.Unmarshal(again.Error.Data, &d2)
	s.MissingApps = []string{"theirs"} // #746: a Read miss of Cedar's, which only the strict test hook makes now, the gate answers
	miss := call(t, s, tk, `{"jsonrpc":"2.0","id":3,"method":"app.status","params":{"app":"theirs"}}`)
	s.MissingApps = nil
	var d3 ops.Denial
	json.Unmarshal(miss.Error.Data, &d3)
	if d2.ID != d.ID || d3.Code != "NOT_FOUND_OR_NOT_OWNED" || d3.By != "cedar" {
		t.Fatalf("the repeat %s, the miss %s", d2.ID, miss.Error.Data)
	}
	wait := func(n int) []map[string]any {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			mu.Lock()
			l := len(recs)
			mu.Unlock()
			if l >= n {
				break
			}
		}
		mu.Lock()
		defer mu.Unlock()
		return append([]map[string]any(nil), recs...)
	}
	got := wait(2)
	if len(got) != 2 {
		t.Fatalf("records %v", got)
	}
	b0, _ := json.Marshal(got[0])
	b1, _ := json.Marshal(got[1])
	if got[0]["id"] != d.ID || got[0]["by"] != "cedar" || got[0]["code"] != "DENIED_POLICY" || got[0]["task"] != id || got[0]["agent"] != "claude" ||
		got[0]["op"] != "repo.create" || !strings.Contains(fmt.Sprint(got[0]["detail"]), "gate-no-tainted-create") || got[0]["subject"] != nil {
		t.Errorf("the forbid's record %s", b0)
	}
	if got[1]["id"] != d3.ID || got[1]["code"] != "NOT_FOUND_OR_NOT_OWNED" || got[1]["subject"] != (ops.Subject{App: "theirs"}) {
		t.Errorf("the miss's record %s", b1)
	}
	for _, rec := range got {
		b, _ := json.Marshal(rec)
		var body map[string]any
		json.Unmarshal(b, &body)
		delete(body, "type")
		b, _ = json.Marshal(body)
		if err := ops.CheckDenyRecord("DENY", b); err != nil {
			t.Errorf("auditd's sink refuses %s: %v", b, err)
		}
	}
	// 500 records a task (these two and 498 more misses), then only the count, sent at its revoke after the repeat's
	for i := range 503 {
		s.MissingApps = append(s.MissingApps, fmt.Sprintf("a%d", i))
	}
	for i := range 503 {
		call(t, s, tk, fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"app.status","params":{"app":"a%d"}}`, i))
	}
	s.MissingApps = nil
	s.revoke(id)
	all := wait(502)
	ids := map[any]bool{}
	for _, r := range all[:len(all)-1] {
		ids[r["id"]] = r["type"] == "DENY"
	}
	flood := all[len(all)-1]
	if len(all) != 502 || len(ids) != 500 || all[500]["id"] != d.ID || fmt.Sprint(all[500]["count"]) != "2" ||
		flood["type"] != "DENY_FLOOD" || flood["by"] != "cedar" || flood["task"] != id || fmt.Sprint(flood["count"]) != "5" {
		t.Fatalf("%d records of %d ids, then %v and %v", len(all), len(ids), all[min(500, len(all)-1)], flood)
	}
}

// #348: a denial the gate answers leaves at its reply floor, as rootd's do: a Read miss at receipt + 200 ms and an
// ask.quote reply at receipt + 2 s; a Safe denial that goes to rootd is rootd's to hold.
func TestCedarReplyFloors(t *testing.T) {
	st := &stub{}
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		b, _ := json.Marshal(map[string]any{"ok": false, "denial": r["cedar"].(map[string]any)["denial"]})
		return b, nil
	}, func(s *Server) { s.Decide = st.decide })
	missFloor, sigFloor = 60*time.Millisecond, 150*time.Millisecond
	for _, c := range []struct {
		method, params string
		d              policy.Decision
		floor          time.Duration
	}{
		{"app.status", `{"app":"a"}`, policy.Decision{Outcome: policy.Deny, Code: ops.NotFoundOrNotOwned}, missFloor},
		{"ask.quote", `{"ops":[{"name":"repo.push","args":{"remote":"r"}}]}`, policy.Decision{Outcome: policy.Deny, Code: ops.DeniedPolicy, Rule: "cedar.custom"}, sigFloor},
		{"app.status", `{"app":"a"}`, policy.Decision{Outcome: policy.Deny, Code: ops.DeniedPolicy, Rule: "cedar.custom"}, 0},
		{"app.start", `{"app":"a"}`, policy.Decision{Outcome: policy.Deny, Code: ops.NotFoundOrNotOwned}, 0},
	} {
		st.reset(c.d)
		if c.floor == 0 {
			missFloor, sigFloor = time.Minute, time.Minute // so a slow machine doesn't look like a held reply
		}
		t0 := time.Now()
		r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"`+c.method+`","params":`+c.params+`}`)
		took := time.Since(t0)
		if r.Error == nil || took < c.floor || c.floor == 0 && took >= missFloor {
			t.Errorf("%s, Cedar %s: %+v after %v, floor %v", c.method, c.d.Code, r.Error, took, c.floor)
		}
	}
}

// #348: an agentboxd restart rebinds every live task from task.list_live with its trace and skills, and Cedar decides
// its requests with the same provenance as before: the chain, the executor and the skills rootd registered. rootd's
// register after the rebind keeps the one registration.
func TestCedarRebind(t *testing.T) {
	st := &stub{d: policy.Decision{Outcome: policy.Run}}
	s, tk := newServer(t, func(map[string]any) ([]byte, error) {
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`), nil
	},
		func(s *Server) { s.Decide = st.decide })
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"lib"}}`)
	before := st.ins[0]
	s.revoke("T1") // the restart: a new process knows only rootd's list
	if err := s.Rebind([]byte(`{"ok":true,"tasks":[{"task":"T1","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"` + trace +
		`","skills":[],"canary":"","probed":true}]}`)); err != nil {
		t.Fatal(err)
	}
	tk = s.tasks["T1"]
	if tk == nil || tk.trace != trace || !tk.probed {
		t.Fatalf("not rebound: %+v", tk)
	}
	st.reset(st.d)
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"lib"}}`)
	after := st.ins[0]
	if fmt.Sprint(after.Chain, after.Skills, after.Ctx.Executor, after.Ctx.Hop) != fmt.Sprint(before.Chain, before.Skills, before.Ctx.Executor, before.Ctx.Hop) {
		t.Fatalf("after the rebind %+v, before %+v", after, before)
	}
	if rep := s.Control([]byte(`{"call":"register","task":"T1","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"` + trace + `","skills":[]}`)); rep["ok"] != true || s.tasks["T1"] != tk {
		t.Fatalf("rootd's register after the rebind: %v", rep)
	}
	// the chains Cedar can't take are refused at register, for the gate only: a broker's sockets take any
	for _, c := range []string{`["agent:a","agent:b","agent:c","agent:d","agent:e","agent:f","agent:claude"]`, `["agent:claude","human:boxadmin"]`, `[]`,
		`["human:boxadmin","agent:codex"]`} {
		if rep := s.Control([]byte(`{"call":"register","task":"T2","agent":"claude","chain":` + c + `}`)); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "chain") {
			t.Errorf("chain %s: %v", c, rep)
		}
	}
	if rep := s.Control([]byte(`{"call":"register","task":"T2","agent":"claude","chain":["agent:claude"],"trace":"trace_1"}`)); rep["ok"] != false ||
		!strings.Contains(fmt.Sprint(rep["error"]), "trace") {
		t.Errorf("a trace that is no trace id: %v", rep)
	}
}

// #348: a broker on gate.Server (the proxy, a broker-stub) takes the task.list_live rows' trace and skills, which are
// the gate's, and keeps neither: rootd's register to it after the rebind is the same registration, with no trace (the
// proxy's) or with the task's trace, which rootd sends the keys stand-in as it does keys.
func TestCedarRebindBroker(t *testing.T) {
	s, _ := newServer(t, nil, func(s *Server) { s.Conn = func(string, string, []string, net.Conn) {} })
	s.revoke("T1")
	if err := s.Rebind([]byte(`{"ok":true,"tasks":[{"task":"T1","agent":"claude","chain":["agent:claude"],"trace":"` + trace + `","skills":[]}]}`)); err != nil {
		t.Fatal(err)
	}
	if tk := s.tasks["T1"]; tk == nil || tk.trace != "" || tk.skills != nil || !slices.Equal(tk.chain, []string{"agent:claude"}) { // the proxy reads the chain (#953)
		t.Fatalf("rebound %+v", tk)
	}
	if rep := s.Control([]byte(`{"call":"register","task":"T1","agent":"claude","chain":["agent:claude"]}`)); rep["ok"] != true {
		t.Fatalf("rootd's register after the rebind: %v", rep)
	}
	if rep := s.Control([]byte(`{"call":"register","task":"T1","agent":"claude","chain":["agent:claude"],"trace":"` + trace + `"}`)); rep["ok"] != true {
		t.Fatalf("rootd's register with the task's trace after the rebind: %v", rep)
	}
	if rep := s.Control([]byte(`{"call":"register","task":"T3","agent":"claude"}`)); strings.Contains(fmt.Sprint(rep["error"]), "chain") {
		t.Fatalf("a broker checked an attach session's missing chain: %v", rep)
	}
}

// #348: a Deny that carries no code is no decision: the gate denies with POLICY_ERROR, and still by cedar.
func TestCedarDenyNoCode(t *testing.T) {
	st := &stub{d: policy.Decision{Outcome: policy.Deny}}
	s, tk := newServer(t, nil, func(s *Server) { s.Decide = st.decide })
	r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"app.status","params":{"app":"a"}}`)
	var d ops.Denial
	json.Unmarshal(r.Error.Data, &d)
	if d.Code != "POLICY_ERROR" || d.By != "cedar" || d.Op != "app.status" {
		t.Fatalf("a Deny with no code: %s", r.Error.Data)
	}
}
