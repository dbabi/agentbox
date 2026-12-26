package gate

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// #357: agentboxd authorizes an ask.batch and each member as its own action, per chain member, from the request's one
// snapshot (one taint.get, one budget.left, one policy set), with no decide (riskEscalated false, whatever
// AGENTBOX_TEST_RISK_OPS lists), and forwards task.op with membersCedar, one {outcome, cause, denial} per member. A
// member's Deny is Cedar's denial of that op, by cedar with its rule, and gets Cedar's DENY record, with the policy ids
// in its detail only, under the id membersCedar carries. Only ask.batch carries membersCedar, and a quote's items still
// get no DENY record. A member that agentboxd runs has no price: rootd refuses the batch, for its shape (#34).
func TestGateBatchMembers(t *testing.T) {
	var mu sync.Mutex
	var fwd map[string]any
	var denies []ops.DenyRecord
	var taints, budgets int
	dec := map[string]policy.Decision{}
	var ins []policy.Input
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd = r
		if r["name"] == "ask.quote" {
			return quoteReply(2), nil
		}
		return json.Marshal(map[string]any{"ok": false, "denial": ops.Deny(ops.FloorNever, "never_available", ops.Slots{Op: "ask.batch", By: "floor"})})
	}, func(s *Server) {
		s.Decide = func(_ *policy.Set, in policy.Input) policy.Decision {
			mu.Lock()
			defer mu.Unlock()
			ins = append(ins, in)
			if d, ok := dec[in.Op]; ok {
				return d
			}
			return policy.Decision{Outcome: policy.Run}
		}
		s.RiskOps = []string{"repo.push", "gh.pr.create", "ask.batch"}
		s.TaintGet = func(string) ([]byte, error) {
			taints++
			return []byte(`{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":false}],"writers":[]}}`), nil
		}
		s.BudgetLeft = func(string) ([]byte, error) { budgets++; return []byte(`{"ok":true,"cents":0}`), nil }
		s.Deny = func(r ops.DenyRecord) string { denies = append(denies, r); return "dn_01M7YTS6V13PDAY7ZA2V14TKFS" }
	}, useMemory(t))
	dec["gh.pr.create"] = policy.Decision{Outcome: policy.Deny, Code: ops.DeniedPolicy, Rule: "cedar.custom", Diag: "forbid gate-no-pr"}
	push := `{"name":"repo.push","args":{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}}`
	pr := `{"name":"gh.pr.create","args":{"remote":"origin","head":"refs/heads/agent/claude/x","base":"main","title":"t","body":"b"}}`
	r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"ask.batch","params":{"shape":"push+pr","ops":[`+push+`,`+pr+`]}}`)
	if r.Error == nil || taints != 1 || budgets != 1 || fwd["name"] != "ask.batch" {
		t.Fatalf("reply %+v, %d taint.get, %d budget.left, forwarded %v", r, taints, budgets, fwd)
	}
	b, _ := json.Marshal(fwd["membersCedar"])
	var members []map[string]json.RawMessage
	json.Unmarshal(b, &members)
	if len(members) != 2 || string(members[0]["outcome"]) != `"run"` || string(members[1]["outcome"]) != `"deny"` || len(members[1]) != 3 || fwd["itemsCedar"] != nil {
		t.Fatalf("membersCedar %s", b)
	}
	var d ops.Denial
	json.Unmarshal(members[1]["denial"], &d)
	if d.Code != "DENIED_POLICY" || d.By != "cedar" || d.Rule != "cedar.custom" || d.Op != "gh.pr.create" || d.ID != "dn_01M7YTS6V13PDAY7ZA2V14TKFS" ||
		strings.Contains(string(b), "gate-no-pr") {
		t.Fatalf("the PR's outcome: %s", b)
	}
	if len(denies) != 1 || denies[0].Op != "gh.pr.create" || denies[0].By != "cedar" || denies[0].Detail != "forbid gate-no-pr" || denies[0].Task != "T1" ||
		denies[0].Subject == nil || denies[0].Subject.Remote != "origin" {
		t.Fatalf("DENY records %+v", denies)
	}
	// the batch's own pass, then each member's, all from the one snapshot, with the task's chain and no decide
	if len(ins) != 3 || ins[0].Op != "ask.batch" || ins[1].Op != "repo.push" || ins[2].Op != "gh.pr.create" {
		t.Fatalf("inputs %+v", ins)
	}
	for _, in := range ins {
		if in.Ctx.RiskEscalated || in.Ctx.Tainted || strings.Join(in.Chain, " ") != strings.Join(tk.chain, " ") {
			t.Errorf("%s: %+v, chain %v", in.Op, in.Ctx, in.Chain)
		}
	}
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"ask.batch","params":{"shape":"push+pr","ops":[`+push+
		`,{"name":"memory.write","args":{"scope":"project/app","title":"t","body":"b"}}]}}`)
	if ms, _ := fwd["membersCedar"].([]map[string]any); len(ms) != 2 || len(ms[1]) != 3 {
		t.Errorf("a fact in a batch: forwarded %v", fwd["membersCedar"])
	}
	// a quote's items are prices: no DENY record
	denies = nil
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"ask.quote","params":{"ops":[`+push+`,`+pr+`]}}`)
	if fwd["membersCedar"] != nil || fwd["itemsCedar"] == nil || len(denies) != 0 {
		t.Fatalf("a quote forwarded %v, DENY records %v", fwd, denies)
	}
	// only ask.batch carries membersCedar
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"lib"}}`)
	if _, has := fwd["membersCedar"]; has {
		t.Errorf("repo.create forwarded %v", fwd)
	}
}

// #357, §5.2 Batches: every ask.batch reply leaves at receipt + 2 s, the gate's own refusals too: rootd's denial at a
// member's pointer, relayed as the in-task check re-encodes it; a denial that fails that check; rootd unreachable; and
// args that fail the schema, which go on to rootd. The member's denial is relayed with its pointer and nothing else.
func TestGateBatchReplies(t *testing.T) {
	var rootd func() ([]byte, error)
	st := &stub{d: policy.Decision{Outcome: policy.Run}}
	s, tk := newServer(t, func(map[string]any) ([]byte, error) { return rootd() }, func(s *Server) { s.Decide = st.decide })
	sigFloor = 150 * time.Millisecond
	push := `{"name":"repo.push","args":{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}}`
	line := `{"jsonrpc":"2.0","id":1,"method":"ask.batch","params":{"shape":"push+pr","ops":[` + push + `]}}`
	at := func(d ops.Denial) ([]byte, error) { return json.Marshal(map[string]any{"ok": false, "denial": d}) }
	miss := ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: "ask.batch", By: "floor", Subject: ops.Subject{Pointer: "/ops/1"}})
	for _, c := range []struct {
		name, line string
		rootd      func() ([]byte, error)
		code       string
	}{
		{"rootd's refusal of a member", line, func() ([]byte, error) { return at(miss) }, "NOT_FOUND_OR_NOT_OWNED"},
		{"a member's refusal naming its ref", line, func() ([]byte, error) {
			return at(ops.Deny(ops.RefOutsideNamespace, "", ops.Slots{Op: "ask.batch", By: "floor", Subject: ops.Subject{Ref: "refs/heads/main"}}))
		}, "BROKER_UNAVAILABLE"},
		{"a denial for another op", line, func() ([]byte, error) {
			return at(ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: "repo.push", By: "floor"}))
		}, "BROKER_UNAVAILABLE"},
		{"rootd unreachable", line, func() ([]byte, error) { return nil, errors.New("down") }, "BROKER_UNAVAILABLE"},
		{"args that fail the schema", `{"jsonrpc":"2.0","id":1,"method":"ask.batch","params":{"shape":"push+pr","ops":[]}}`, func() ([]byte, error) {
			return at(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: "ask.batch", By: "floor", Subject: ops.Subject{Pointer: "/ops"}, Expect: "array"}))
		}, "INVALID_ARGS"},
	} {
		rootd = c.rootd
		t0 := time.Now()
		r := call(t, s, tk, c.line)
		took := time.Since(t0)
		var d ops.Denial
		if r.Error != nil {
			json.Unmarshal(r.Error.Data, &d)
		}
		if d.Code != c.code || took < sigFloor || took > sigFloor+10*time.Second {
			t.Errorf("%s: %+v after %v", c.name, r, took)
		}
		if c.name == "rootd's refusal of a member" && (d.Subject == nil || *d.Subject != (ops.Subject{Pointer: "/ops/1"}) || d.ID != miss.ID) {
			t.Errorf("%s: relayed %s", c.name, r.Error.Data)
		}
	}
}

// #357, #615: the gate's line cap per method. An ask.batch or ask.quote line may be MaxAskRequest (lines() takes that
// much); every other method's, taskrun's own calls too, MaxRequest: one byte past it is CAP_REACHED{body_bytes} with that
// limit and the request's id, before anything reaches rootd. But a Safe, live or os op's line within MaxAskRequest goes
// to rootd as one that fails the schema does, with no Cedar pass and Cedar's Run, so the floor's own cap check answers it
// and rootd keeps the denial the witness check looks for (#615). Every task.op carries its line's length.
func TestGateRequestCaps(t *testing.T) {
	var fwd []map[string]any
	st := &stub{d: policy.Decision{Outcome: policy.Run}}
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd = append(fwd, r)
		name, _ := r["name"].(string)
		if n, _ := r["lineLen"].(int); n > RequestCap(name) { // rootd's floor
			limit := int64(RequestCap(name))
			return json.Marshal(map[string]any{"ok": false, "denial": ops.Deny(ops.CapReached, "body_bytes", ops.Slots{Op: name, By: "floor", Limit: &limit})})
		}
		return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`), nil
	}, func(s *Server) { s.Decide = st.decide })
	if RequestCap("ask.batch") != 512<<10 || RequestCap("ask.quote") != 512<<10 || RequestCap("file.write") != 64<<10 || RequestCap("task.result") != 64<<10 ||
		MaxRequest != 64<<10 || MaxPrompt != MaxRequest-1<<10 {
		t.Fatal("the caps")
	}
	// pad is a request line of method with params, n bytes long: JSON whitespace before its last brace
	pad := func(method, params string, n int) string {
		l := `{"jsonrpc":"2.0","id":7,"method":"` + method + `","params":` + params + `}`
		return l[:len(l)-1] + strings.Repeat(" ", n-len(l)) + "}"
	}
	// capped checks the reply to a line of n bytes: CAP_REACHED{body_bytes} by its enforcer with limit and the request's id,
	// which passes the in-task check
	capped := func(method, params string, n int, by string, limit int) {
		t.Helper()
		line := pad(method, params, n)
		out := s.call(tk, []byte(line))
		var r struct {
			ID    json.RawMessage `json:"id"`
			Error struct {
				Message string          `json:"message"`
				Data    json.RawMessage `json:"data"`
			} `json:"error"`
		}
		json.Unmarshal(out, &r)
		var d ops.Denial
		json.Unmarshal(r.Error.Data, &d)
		if d.Code != "CAP_REACHED" || d.What != "body_bytes" || d.By != by || d.Limit == nil || *d.Limit != int64(limit) || string(r.ID) != "7" ||
			!inTask([]byte(line), r.Error.Message, r.Error.Data) {
			t.Errorf("%s, a line of %d bytes: %s", method, n, out)
		}
	}
	pr := `{"remote":"origin","head":"refs/heads/agent/claude/x","base":"main","title":"t","body":"b"}`
	for _, c := range []struct {
		method, params string
		rootd          bool // a Safe, live or os op: past the cap, its line goes to rootd
	}{
		{"repo.create", `{"name":"lib"}`, true},
		{"gh.pr.create", pr, true},
		{"os.pkg.install", `{"packages":["jq"]}`, true},
		{"task.result", `{"exit":0,"output":"x"}`, false},
		{"ask.status", `{}`, false},
	} {
		fwd = nil
		st.reset(st.d)
		if !c.rootd {
			capped(c.method, c.params, MaxRequest+1, "gate", MaxRequest)
			if len(fwd) != 0 {
				t.Errorf("%s, a byte past MaxRequest, reached rootd: %v", c.method, fwd)
			}
		} else {
			capped(c.method, c.params, MaxRequest+1, "floor", MaxRequest)
			if len(fwd) != 1 || len(st.ins) != 0 {
				t.Fatalf("%s, a byte past MaxRequest: forwarded %v after %d Cedar passes", c.method, fwd, len(st.ins))
			}
			cd, _ := fwd[0]["cedar"].(map[string]any)
			if args, _ := fwd[0]["args"].(json.RawMessage); fwd[0]["op"] != "task.op" || fwd[0]["name"] != c.method || string(args) != c.params ||
				fwd[0]["lineLen"] != MaxRequest+1 || cd["outcome"] != "run" || cd["cause"] != "" || cd["denial"] != nil || fmt.Sprint(cd["taintEpochs"]) != "map[]" {
				t.Errorf("%s, a byte past MaxRequest: forwarded %v", c.method, fwd[0])
			}
		}
		fwd = nil
		st.reset(st.d)
		if r := call(t, s, tk, pad(c.method, c.params, MaxRequest)); r.Error != nil && strings.Contains(string(r.Error.Data), "body_bytes") {
			t.Errorf("%s at MaxRequest: %s", c.method, r.Error.Data)
		}
		if c.rootd && (len(fwd) != 1 || fwd[0]["lineLen"] != MaxRequest || len(st.ins) == 0) {
			t.Errorf("%s at MaxRequest: forwarded %v after %d Cedar passes", c.method, fwd, len(st.ins))
		}
	}
	// a line past MaxAskRequest, which a task socket never passes to call (lines()), is the gate's own for any method
	fwd = nil
	capped("repo.create", `{"name":"lib"}`, MaxAskRequest+1, "gate", MaxRequest)
	capped("ask.batch", `{"shape":"push+pr","ops":[]}`, MaxAskRequest+1, "gate", MaxAskRequest)
	if len(fwd) != 0 {
		t.Errorf("a line past MaxAskRequest reached rootd: %v", fwd)
	}
	push := `{"name":"repo.push","args":{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}}`
	if r := call(t, s, tk, pad("ask.batch", `{"shape":"push+pr","ops":[`+push+`]}`, 300<<10)); len(fwd) != 1 || fwd[0]["lineLen"] != 300<<10 ||
		r.Error != nil && strings.Contains(string(r.Error.Data), "body_bytes") {
		t.Errorf("a 300 KiB ask.batch: %+v, forwarded %v", r, fwd)
	}
}
