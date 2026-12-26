package gate

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// quoteReply is a valid ask.quote reply from rootd for n items that run.
func quoteReply(n int) []byte {
	items := make([]ops.QuoteItem, n)
	for i := range items {
		items[i] = ops.QuoteItem{Cost: "run", Exact: true}
	}
	r := ops.QuoteReply{Items: items, Asks: ops.Asks{Max: 3, Left: 3}}
	if n >= 2 {
		r.Batch = &ops.QuoteBatch{What: "batch_shape"}
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "result": r})
	return b
}

// quoteFrom is rootd's reply to a quote whose items have the outcomes cs, itemsCedar: an op that agentboxd runs costs what its
// price says (#34), and any other what Cedar's outcome alone makes of it.
func quoteFrom(cs []map[string]any) []byte {
	res := ops.QuoteReply{Items: make([]ops.QuoteItem, len(cs)), Asks: ops.Asks{Max: 3, Left: 3}}
	for i, c := range cs {
		res.Items[i] = map[any]ops.QuoteItem{"run": {Cost: "run", Exact: true}, "ask": {Cost: "ask_cli", Reason: "signed", Exact: true}}[c["outcome"]]
		if d, ok := c["denial"].(ops.Denial); ok {
			res.Items[i] = ops.QuoteItem{Cost: "deny", Reason: d.Code, Exact: true}
		}
		if p, ok := c["price"].(map[string]any); ok {
			res.Items[i] = ops.QuoteItem{Cost: p["cost"].(string), Reason: p["reason"].(string), Exact: true}
		}
	}
	if len(cs) >= 2 {
		res.Batch = &ops.QuoteBatch{What: "batch_shape"}
	}
	b, _ := json.Marshal(map[string]any{"ok": true, "result": res})
	return b
}

// #356: agentboxd prices each item of an ask.quote with the submit's own function, from the request's one snapshot (one
// taint.get, one budget.left, one policy set), with no decide (riskEscalated false, whatever AGENTBOX_TEST_RISK_OPS
// lists) and a resource the item's partial args leave out as the caller's own at its worst case; and forwards task.op
// with itemsCedar, one {outcome, cause, denial} per item. An item's Cedar Deny is by cedar and its op, a price: no
// DENY record. Only ask.quote carries itemsCedar.
func TestGateQuoteItems(t *testing.T) {
	var mu sync.Mutex
	var fwd map[string]any
	var denies []ops.DenyRecord
	var taints, budgets int
	dec := map[string]policy.Decision{}
	var ins []policy.Input
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd = r
		var a struct{ Ops []any }
		json.Unmarshal(r["args"].(json.RawMessage), &a)
		if r["name"] != "ask.quote" {
			return []byte(`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`), nil
		}
		return quoteReply(len(a.Ops)), nil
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
		s.RiskOps = []string{"repo.push", "file.write"}
		s.TaintGet = func(string) ([]byte, error) {
			taints++
			return []byte(`{"ok":true,"view":{"holder":"task:T1","subjects":[{"subject":"task:T1","tainted":false}],"writers":[]}}`), nil
		}
		s.BudgetLeft = func(string) ([]byte, error) { budgets++; return []byte(`{"ok":true,"cents":0}`), nil }
		s.Deny = func(r ops.DenyRecord) string { denies = append(denies, r); return r.ID }
	})
	dec["gh.pr.comment"] = policy.Decision{Outcome: policy.Deny, Code: ops.DeniedPolicy, Rule: "cedar.custom", Diag: "forbid gate-x"}
	dec["repo.create"] = policy.Decision{Outcome: policy.Ask, Cause: "spend"}
	push := `{"name":"repo.push","args":{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}}`
	params := `{"ops":[` + push + `,{"name":"gh.pr.comment","args":{"remote":"origin","number":7,"body":"b"}},{"name":"repo.create","args":{"name":"lib"}},` +
		`{"name":"app.start","args":{}},{"name":"file.write","args":{"content":"c"}}]}`
	r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"ask.quote","params":`+params+`}`)
	if r.Error != nil || taints != 1 || budgets != 1 || len(denies) != 0 {
		t.Fatalf("reply %+v, %d taint.get, %d budget.left, DENY records %v", r, taints, budgets, denies)
	}
	b, _ := json.Marshal(fwd["itemsCedar"])
	var items []map[string]json.RawMessage
	json.Unmarshal(b, &items)
	if len(items) != 5 || fwd["name"] != "ask.quote" {
		t.Fatalf("forwarded %v", fwd)
	}
	for i, want := range []string{`"run"`, `"deny"`, `"ask"`, `"run"`, `"run"`} {
		if string(items[i]["outcome"]) != want || len(items[i]) != 3 {
			t.Errorf("item %d: %s", i, b)
		}
	}
	var d ops.Denial
	json.Unmarshal(items[1]["denial"], &d)
	if d.Code != "DENIED_POLICY" || d.By != "cedar" || d.Rule != "cedar.custom" || d.Op != "gh.pr.comment" || string(items[2]["cause"]) != `"spend"` ||
		strings.Contains(string(b), "gate-x") {
		t.Errorf("itemsCedar %s", b)
	}
	// the quote's own pass, then one per item, each from the one snapshot: no item escalated risk
	if len(ins) != 6 || ins[0].Op != "ask.quote" {
		t.Fatalf("inputs %+v", ins)
	}
	for _, in := range ins[1:] {
		if in.Ctx.RiskEscalated || in.Ctx.BudgetLeftCents != 0 || in.Ctx.Tainted {
			t.Errorf("%s: %+v", in.Op, in.Ctx)
		}
	}
	// a resource left out is the caller's own at its worst case
	if a := ins[4].Resource; ins[4].Op != "app.start" || a.ID != "claude/" || a.Attrs["owner"] != (policy.Ref{Type: "Agent", ID: "claude"}) ||
		a.Attrs["manifestChanged"] != true || a.Attrs["exposureChanged"] != true {
		t.Errorf("app.start with no app: %+v", ins[4])
	}
	if p := ins[5].Resource; ins[5].Op != "file.write" || p.Attrs["path"] != "/srv/claude/" || p.Attrs["app"].(policy.Resource).Attrs["owner"] != (policy.Ref{Type: "Agent", ID: "claude"}) {
		t.Errorf("file.write with no path: %+v", ins[5])
	}
	// Appendix D decides them, with no spend left: a push asks spend; an app left out is the executor's own, which
	// safe-own-app runs, and so is a named app (#746): rootd, not Cedar, answers a name the executor has no app of. A
	// name the strict test hook makes missing is NOT_FOUND_OR_NOT_OWNED
	set, _ := policy.Load(nil)
	s.Decide = nil
	s.Policy.Store(set)
	quote := `{"jsonrpc":"2.0","id":1,"method":"ask.quote","params":{"ops":[` + push + `,{"name":"app.start","args":{}},{"name":"app.start","args":{"app":"web"}}]}}`
	call(t, s, tk, quote)
	b, _ = json.Marshal(fwd["itemsCedar"])
	if want := `[{"cause":"spend","denial":null,"outcome":"ask"},{"cause":"","denial":null,"outcome":"run"},{"cause":"","denial":null,"outcome":"run"}]`; string(b) != want {
		t.Errorf("under Appendix D, no budget left: %s", b)
	}
	s.MissingApps = []string{"web"}
	call(t, s, tk, quote)
	s.MissingApps = nil
	b, _ = json.Marshal(fwd["itemsCedar"])
	if want := `[{"cause":"spend","denial":null,"outcome":"ask"},{"cause":"","denial":null,"outcome":"run"},{"cause":"","denial":`; !strings.HasPrefix(string(b), want) ||
		!strings.Contains(string(b), `"code":"NOT_FOUND_OR_NOT_OWNED"`) {
		t.Errorf("under Appendix D, no budget left, with web missing: %s", b)
	}
	// only ask.quote carries itemsCedar
	call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"lib"}}`)
	if _, has := fwd["itemsCedar"]; has {
		t.Errorf("repo.create forwarded %v", fwd)
	}
}

// #356: agentboxd relays rootd's quote only as ops.CheckQuoteReply re-encodes it, and holds every ask.quote reply to
// receipt + 2 s: a relayed quote, rootd's denial, a reply that fails the check, rootd unreachable, its own schema
// refusal, and Cedar's Deny of the quote itself.
func TestGateQuoteReplies(t *testing.T) {
	var rootd func(n int) ([]byte, error)
	st := &stub{d: policy.Decision{Outcome: policy.Run}}
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		var a struct{ Ops []any }
		json.Unmarshal(r["args"].(json.RawMessage), &a)
		return rootd(len(a.Ops))
	}, func(s *Server) { s.Decide = st.decide })
	sigFloor = 150 * time.Millisecond
	one := `{"jsonrpc":"2.0","id":1,"method":"ask.quote","params":{"ops":[{"name":"repo.create","args":{"name":"lib"}}]}}`
	busy, _ := json.Marshal(map[string]any{"ok": false, "denial": ops.Deny(ops.Busy, "", ops.Slots{Op: "ask.quote", By: "floor"})})
	for _, c := range []struct {
		name, line string
		rootd      func(int) ([]byte, error)
		d          policy.Decision
		code       string
	}{
		{"a quote", one, func(n int) ([]byte, error) { return quoteReply(n), nil }, policy.Decision{Outcome: policy.Run}, ""},
		{"rootd's denial", one, func(int) ([]byte, error) { return busy, nil }, policy.Decision{Outcome: policy.Run}, "BUSY"},
		{"a reply with a field the check refuses", one, func(n int) ([]byte, error) {
			return []byte(strings.Replace(string(quoteReply(n)), `"exact":true`, `"exact":true,"note":"x"`, 1)), nil
		}, policy.Decision{Outcome: policy.Run}, "BROKER_UNAVAILABLE"},
		{"a reply for another count", one, func(int) ([]byte, error) { return quoteReply(2), nil }, policy.Decision{Outcome: policy.Run}, "BROKER_UNAVAILABLE"},
		{"rootd unreachable", one, func(int) ([]byte, error) { return nil, errors.New("down") }, policy.Decision{Outcome: policy.Run}, "BROKER_UNAVAILABLE"},
		{"the gate's schema refusal", `{"jsonrpc":"2.0","id":1,"method":"ask.quote","params":{"ops":[]}}`, nil, policy.Decision{Outcome: policy.Run}, "INVALID_ARGS"},
		{"Cedar's Deny of the quote", one, nil, policy.Decision{Outcome: policy.Deny, Code: ops.DeniedPolicy, Rule: "cedar.custom"}, "DENIED_POLICY"},
	} {
		rootd = c.rootd
		st.reset(c.d)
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
		if c.code == "" {
			var q ops.QuoteReply
			b, _ := json.Marshal(r.Result)
			if err := json.Unmarshal(b, &q); err != nil || len(q.Items) != 1 || q.Items[0].Cost != "run" {
				t.Errorf("%s: result %s", c.name, r.Result)
			}
		}
	}
}

// #356 D-G2's open clause, the gate's half (rootd's is TestQuoteControlChars): for every quotable op, ESC/CSI, U+009B,
// U+202E, U+2066-U+2069 and U+E0001 at the end of each string arg leave the gate's reply byte-identical. One quote has
// 8 items of the op, item i with payload i in the field; Cedar's outcome for each item is the same but for its denial
// id; and the reply the task gets, here a price rootd's stand-in makes from each item's outcome, is the bytes of a
// quote of 8 copies of the first item, or, for a free-text field, of the op with no payload. An op that agentboxd runs has
// its price beside the outcome (#34).
func TestGateQuoteControlChars(t *testing.T) {
	payloads := []string{"\x1b[31m", "\u009b2J", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\U000E0001"}
	var fwd []map[string]any
	s, tk := newServer(t, func(r map[string]any) ([]byte, error) {
		fwd, _ = r["itemsCedar"].([]map[string]any)
		var a struct{ Ops []struct{ Name string } }
		json.Unmarshal(r["args"].(json.RawMessage), &a)
		for i, c := range fwd {
			if o, _ := ops.Lookup(a.Ops[i].Name); (c["price"] != nil) == o.Rootd {
				t.Errorf("rootd got %v of %s", c, o.Name)
			}
		}
		return quoteFrom(fwd), nil
	}, useMemory(t))
	value := map[string]any{"string": "x", "integer": 7, "boolean": false, "array": []any{"curl"}, "object": map[string]any{}}
	// #736: a field with a kind gets a value in its grammar
	kindValue := map[ops.Kind]any{ops.KindPath: "/srv/web/x", ops.KindDigest: strings.Repeat("d", 64), ops.KindUnit: "x.service",
		ops.KindScope: "agent/claude", ops.KindFact: "fact_01JF0000000000000000000000"}
	valueOf := func(f ops.Field) any {
		if v, ok := kindValue[f.Kind]; ok {
			return v
		}
		return value[f.Type]
	}
	// quote is the gate's reply to a quote of items, and Cedar's outcome for each, its denial id taken out
	quote := func(items []any) ([]byte, []string) {
		t.Helper()
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "ask.quote", "params": map[string]any{"ops": items}})
		out := s.call(tk, b)
		var cs []string
		for _, c := range fwd {
			if d, ok := c["denial"].(ops.Denial); ok {
				d.ID = ""
				c = maps.Clone(c)
				c["denial"] = d
			}
			j, _ := json.Marshal(c)
			cs = append(cs, string(j))
		}
		return out, cs
	}
	n := 0
	for _, o := range ops.Registry {
		if !o.Quotable {
			continue
		}
		// each quotable op once with every field in its grammar: a priced item
		whole := map[string]any{}
		for _, g := range o.Args {
			whole[g.Name] = valueOf(g)
		}
		if got, _ := quote([]any{map[string]any{"name": o.Name, "args": whole}}); !bytes.Contains(got, []byte(`"result":{"items":[`)) {
			t.Errorf("%s: %s", o.Name, got)
		}
		for _, f := range o.Args {
			if f.Type != "string" {
				continue
			}
			n++
			args := func(p string) map[string]any {
				a := map[string]any{}
				for _, g := range o.Args {
					a[g.Name] = valueOf(g)
				}
				a[f.Name] = fmt.Sprint(valueOf(f)) + p
				return a
			}
			if f.Kind != "" && f.Kind != ops.KindTitle { // a title takes any character (#949)
				// a rune in a field with a kind fails the gate's schema check, before Cedar or rootd: INVALID_ARGS at the
				// field, which holds no byte of it, and the gate forwards nothing
				for _, p := range payloads {
					fwd = nil
					got, _ := quote([]any{map[string]any{"name": o.Name, "args": args(p)}})
					if len(fwd) != 0 || !bytes.Contains(got, []byte(`"message":"INVALID_ARGS"`)) ||
						!bytes.Contains(got, []byte(`"pointer":"/ops/0/args/`+f.Name+`"`)) || bytes.Contains(got, []byte(p)) {
						t.Errorf("%s %s with %q: %s", o.Name, f.Name, p, got)
					}
				}
				continue
			}
			var marked, first, bare []any
			for _, p := range payloads {
				marked, first, bare = append(marked, map[string]any{"name": o.Name, "args": args(p)}),
					append(first, map[string]any{"name": o.Name, "args": args(payloads[0])}), append(bare, map[string]any{"name": o.Name, "args": args("")})
			}
			got, cs := quote(marked)
			if len(cs) != len(payloads) || slices.ContainsFunc(cs, func(c string) bool { return c != cs[0] }) {
				t.Errorf("%s %s: Cedar's outcomes %v", o.Name, f.Name, cs)
			}
			want, _ := quote(first)
			if slices.Contains(o.FreeText, f.Name) {
				want, _ = quote(bare)
			}
			if !bytes.Equal(got, want) || !bytes.Contains(got, []byte(`"result":{"items":[`)) {
				t.Errorf("%s %s:\n got %s\nwant %s", o.Name, f.Name, got, want)
			}
		}
	}
	if n < 30 {
		t.Fatalf("only %d string fields", n)
	}
}
