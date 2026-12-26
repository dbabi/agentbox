package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/decide"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// decideRig is a gate with a clean task T1 under Appendix D, a rootd that answers resolveOnly with its fixed reply (a
// miss for /srv/other/) and runs every op, and a decide stub.
type decideRig struct {
	s       *Server
	tk      *task
	mu      sync.Mutex
	fwd     []map[string]any // what went to rootd, in order
	calls   []string         // decide's ops, each "agent op"
	verdict decide.Verdict
	err     error
	tainted bool
}

func newDecideRig(t *testing.T, set ...func(*Server)) *decideRig {
	r := &decideRig{verdict: decide.Verdict{Risk: 1, Label: "routine", P: 0.9}}
	r.s, r.tk = newServer(t, func(req map[string]any) ([]byte, error) {
		r.mu.Lock()
		r.fwd = append(r.fwd, req)
		r.mu.Unlock()
		args, _ := req["args"].(json.RawMessage)
		if req["resolveOnly"] == true && strings.Contains(string(args), "/srv/other/") {
			d := ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: req["name"].(string), By: "floor"})
			return []byte(`{"ok":false,"denial":` + string(d.JSON()) + `}`), nil
		}
		if req["resolveOnly"] == true {
			return []byte(resolvedReply), nil
		}
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`), nil
	}, append([]func(*Server){func(s *Server) {
		s.TaintGet = func(string) ([]byte, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			return []byte(fmt.Sprintf(`{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":%v,"epoch":%d}],"writers":[]}}`,
				r.tainted, map[bool]int{false: 0, true: 1}[r.tainted])), nil
		}
		s.BudgetLeft = func(string) ([]byte, error) { return []byte(`{"ok":true,"cents":1234}`), nil }
		s.Risk = func(ctx context.Context, op string, args map[string]any, deadline time.Time) (decide.Verdict, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.calls = append(r.calls, decide.AgentOf(ctx)+" "+op)
			if d := time.Until(deadline); d > decideWait {
				t.Errorf("decide's deadline %v from now, want %v after the receipt", d, decideWait)
			}
			for _, f := range r.fwd { // rootd got the op first, with the receipt in ms
				if d := (deadline.UnixMicro()+999)/1000 - f["receivedAt"].(int64); d != decideWait.Milliseconds() {
					t.Errorf("decide's deadline %d ms after the receipt, want %v", d, decideWait)
				}
			}
			return r.verdict, r.err
		}
	}}, set...)...)
	return r
}

// send is one request of T1's; it returns the reply and what reached rootd and decide for it.
func (r *decideRig) send(t *testing.T, method, params string) (rpcRep, []map[string]any, []string) {
	t.Helper()
	r.mu.Lock()
	r.fwd, r.calls = nil, nil
	r.mu.Unlock()
	rep := call(t, r.s, r.tk, `{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`)
	r.mu.Lock()
	defer r.mu.Unlock()
	return rep, r.fwd, r.calls
}

const cleanWrite = `{"path":"/srv/claude/a","content":"<h1>hi</h1>"}`

// #31 TestDecideAsks: a clean task's side-effect op goes to rootd with resolveOnly first, then to decide for its
// agent's turn by the gate's receipt + 1.5 s, then to rootd for real, with Cedar's outcome and decide's label. A risk of
// 4 or more makes Appendix D's Run an Ask, cause review; a bad reply or a timeout, risk 5, asks with no label; decide
// off runs with no label. Every op rootd gets carries receivedAt.
func TestDecideAsks(t *testing.T) {
	r := newDecideRig(t)
	cases := []struct {
		name    string
		verdict decide.Verdict
		err     error
		outcome string
		label   any
	}{
		{"risk 1", decide.Verdict{Risk: 1, Label: "routine", P: 0.9}, nil, "run", ops.Label{Choice: "routine", P: 0.9}},
		{"risk 3", decide.Verdict{Risk: 3, Label: "unusual", P: 0.6}, nil, "run", ops.Label{Choice: "unusual", P: 0.6}},
		{"risk 4", decide.Verdict{Risk: 4, Label: "suspicious", P: 0.8}, nil, "ask", ops.Label{Choice: "suspicious", P: 0.8}},
		{"a bad reply", decide.Verdict{Risk: 5}, errors.New("decide: a reply that is not one digit 1 to 5"), "ask", nil},
		{"decide off", decide.Verdict{}, decide.ErrOff, "run", nil},
	}
	for _, c := range cases {
		r.verdict, r.err = c.verdict, c.err
		rep, fwd, calls := r.send(t, "file.write", cleanWrite)
		if rep.Error != nil || len(fwd) != 2 || len(calls) != 1 || calls[0] != "claude file.write" {
			t.Fatalf("%s: %+v, %d to rootd, decide %v", c.name, rep, len(fwd), calls)
		}
		ro, real := fwd[0], fwd[1]
		if ro["resolveOnly"] != true || ro["label"] != nil || real["resolveOnly"] != nil || real["label"] != c.label {
			t.Errorf("%s: resolveOnly %v, then %v with label %v", c.name, ro, real, real["label"])
		}
		cedar := real["cedar"].(map[string]any)
		if cedar["outcome"] != c.outcome || c.outcome == "ask" && cedar["cause"] != "review" || ro["cedar"].(map[string]any)["outcome"] != "run" {
			t.Errorf("%s: Cedar's outcome %v, after resolveOnly's %v", c.name, cedar, ro["cedar"])
		}
		for _, f := range fwd {
			if _, ok := f["receivedAt"].(int64); !ok {
				t.Errorf("%s: no receivedAt in %v", c.name, f)
			}
		}
	}
}

// #983 TestDecideSlow: on a box that is too slow for decide, an op runs as Cedar says and its journal line says why. The
// decide call answers what agentboxd knows of the box's speed; without a decide it is an unknown call.
func TestDecideSlow(t *testing.T) {
	v := decide.Speed{Known: true, Slow: true, Took: 812 * time.Millisecond}
	r := newDecideRig(t, func(s *Server) { s.Speed = func() decide.Speed { return v } })
	r.verdict, r.err = decide.Verdict{}, fmt.Errorf("%w: this box is too slow", decide.ErrOff)
	var lb strings.Builder
	log.SetOutput(&lb)
	defer log.SetOutput(os.Stderr)
	_, fwd, _ := r.send(t, "file.write", cleanWrite)
	if len(fwd) != 2 || fwd[1]["cedar"].(map[string]any)["outcome"] != "run" || fwd[1]["label"] != nil {
		t.Errorf("to rootd: %v", fwd)
	}
	if want := "decide task=T1 agent=claude op=file.write off: this box is too slow, so no risk and no label"; !strings.Contains(lb.String(), want) {
		t.Errorf("no journal line %q in %q", want, lb.String())
	}
	for _, want := range []string{`{"known":true,"ok":true,"slow":true,"tookMs":812}`, `{"known":true,"ok":true,"slow":false,"tookMs":240}`} {
		if rep, _ := json.Marshal(r.s.Control([]byte(`{"call":"decide"}`))); string(rep) != want {
			t.Errorf("the decide call: %s, want %s", rep, want)
		}
		v = decide.Speed{Known: true, Took: 240 * time.Millisecond}
	}
	if rep := (&Server{}).Control([]byte(`{"call":"decide"}`)); rep["ok"] != false || rep["error"] != "unknown call" {
		t.Errorf("the decide call with no decide: %v", rep)
	}
}

// #31 TestDecideNotCalled: decide never sees a tainted task's op, a first pass Cedar denies, a quote, a batch, a read,
// a Safe op, or an op whose item rootd's resolveOnly misses; the miss's NOT_FOUND_OR_NOT_OWNED is the task's reply, and
// nothing more reaches rootd.
func TestDecideNotCalled(t *testing.T) {
	r := newDecideRig(t)
	for _, c := range []struct{ name, method, params string }{
		{"a quote", "ask.quote", `{"ops":[{"name":"file.write","args":` + cleanWrite + `}]}`},
		{"a batch", "ask.batch", `{"shape":"push+pr","ops":[{"name":"repo.push","args":{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` +
			strings.Repeat("a", 40) + `"}},{"name":"gh.pr.create","args":{"remote":"origin","head":"refs/heads/agent/claude/x","base":"main","title":"t","body":"b"}}]}`},
		{"a read", "app.status", `{"app":"claude"}`},
		{"a Safe op", "repo.create", `{"name":"lib"}`},
	} {
		if _, fwd, calls := r.send(t, c.method, c.params); len(calls) != 0 || len(fwd) != 1 || fwd[0]["resolveOnly"] != nil || fwd[0]["label"] != nil {
			t.Errorf("%s: decide %v, %d to rootd: %v", c.name, calls, len(fwd), fwd)
		}
	}
	rep, fwd, calls := r.send(t, "file.write", `{"path":"/srv/other/a","content":"x"}`)
	if rep.Error == nil || rep.Error.Message != "NOT_FOUND_OR_NOT_OWNED" || len(calls) != 0 || len(fwd) != 1 || fwd[0]["resolveOnly"] != true {
		t.Errorf("a miss: %+v, decide %v, %d to rootd", rep, calls, len(fwd))
	}
	r.tainted = true
	if _, fwd, calls := r.send(t, "file.write", cleanWrite); len(calls) != 0 || len(fwd) != 1 || fwd[0]["label"] != nil ||
		fwd[0]["cedar"].(map[string]any)["cause"] != "tainted" {
		t.Errorf("a tainted task: decide %v, %d to rootd: %v", calls, len(fwd), fwd)
	}
	r.tainted = false
	noWrite, err := policy.Load([]byte(`@id("no-write") forbid(principal, action == Agentbox::Action::"file.write", resource);`))
	if err != nil {
		t.Fatal(err)
	}
	r.s.Policy.Store(noWrite)
	if _, fwd, calls := r.send(t, "file.write", cleanWrite); len(calls) != 0 || len(fwd) != 1 || fwd[0]["cedar"].(map[string]any)["outcome"] != "deny" {
		t.Errorf("a Cedar Deny: decide %v, %d to rootd: %v", calls, len(fwd), fwd)
	}
}

// #31 TestDecideNeverWeaker: the second pass with riskEscalated never weakens the first: an Ask stays an Ask whatever
// the second pass says, and AGENTBOX_TEST_RISK_OPS is ORed in, so a test box's escalated op asks with risk 1 too.
func TestDecideNeverWeaker(t *testing.T) {
	st := &stub{}
	var passes []bool // each pass's riskEscalated
	r := newDecideRig(t, func(s *Server) {
		s.Decide = func(set *policy.Set, in policy.Input) policy.Decision {
			passes = append(passes, in.Ctx.RiskEscalated)
			if in.Ctx.RiskEscalated {
				return policy.Decision{Outcome: policy.Run} // a policy that would let an escalated op run
			}
			return st.decide(set, in)
		}
	})
	st.reset(policy.Decision{Outcome: policy.Ask, Cause: "spend"})
	r.verdict = decide.Verdict{Risk: 5, Label: "suspicious", P: 0.99}
	if _, fwd, _ := r.send(t, "file.write", cleanWrite); fwd[1]["cedar"].(map[string]any)["outcome"] != "ask" ||
		fwd[1]["cedar"].(map[string]any)["cause"] != "spend" || fmt.Sprint(passes) != "[false true]" {
		t.Errorf("an Ask a second pass would run: %v after passes %v", fwd[1]["cedar"], passes)
	}
	r2 := newDecideRig(t, func(s *Server) { s.RiskOps = []string{"file.write"} })
	if _, fwd, calls := r2.send(t, "file.write", cleanWrite); len(calls) != 1 || fwd[1]["cedar"].(map[string]any)["outcome"] != "ask" ||
		fwd[1]["label"] != (ops.Label{Choice: "routine", P: 0.9}) {
		t.Errorf("AGENTBOX_TEST_RISK_OPS with risk 1: decide %v, %v", calls, fwd[1])
	}
}
