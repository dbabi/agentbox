package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// it is one item a quote prices: {name, args}.
func it(name string, args map[string]any) any { return map[string]any{"name": name, "args": args} }

// quoteIn sends ask.quote{ops} in task as claude, with Cedar's outcome for each item from cedars (a Run for each one
// past them), as agentboxd forwards it.
func (g *gitRig) quoteIn(task string, items []any, cedars ...map[string]any) reply {
	b, _ := json.Marshal(map[string]any{"ops": items})
	var sent struct {
		Ops []struct {
			Name string
			Args map[string]any
		}
	}
	json.Unmarshal(b, &sent)
	ic := make([]map[string]any, len(items))
	for i, o := range sent.Ops {
		ic[i] = map[string]any{"outcome": "run", "cause": "", "denial": nil}
		if i < len(cedars) && cedars[i] != nil {
			ic[i] = cedars[i]
		}
		ic[i] = gateItem(o.Name, o.Args, ic[i])
	}
	icb, _ := json.Marshal(ic)
	r := runOp(g.s, request{Op: "task.op", Name: "ask.quote", Task: task, Agent: "claude", Args: b})
	r.ItemsCedar = icb
	return g.s.taskOp(r)
}

// quoted is a quote's reply, checked and re-encoded as the gate relays it.
func (g *gitRig) quoted(t *testing.T, task string, items []any, cedars ...map[string]any) ops.QuoteReply {
	t.Helper()
	rep := g.quoteIn(task, items, cedars...)
	if rep["ok"] != true {
		t.Fatalf("ask.quote %v: %v", items, rep)
	}
	b, _ := json.Marshal(rep["result"])
	out, err := ops.CheckQuoteReply(b, len(items))
	if err != nil {
		t.Fatalf("ask.quote %v: the reply %s fails the gate's check: %v", items, b, err)
	}
	var r ops.QuoteReply
	json.Unmarshal(out, &r)
	return r
}

// counters is task's quote_items and quote_deny, its trace's, and quote_events' rows for it.
func (g *gitRig) counters(task string) [5]int {
	var c [5]int
	g.s.db.QueryRow(`SELECT quote_items, quote_deny FROM task_registry WHERE task=?`, task).Scan(&c[0], &c[1])
	g.s.db.QueryRow(`SELECT coalesce((SELECT quote_items FROM trace_quota q WHERE q.trace=t.trace), 0), coalesce((SELECT quote_deny FROM trace_quota q
		WHERE q.trace=t.trace), 0) FROM task_registry t WHERE task=?`, task).Scan(&c[2], &c[3])
	g.s.db.QueryRow(`SELECT count(*) FROM quote_events WHERE task=?`, task).Scan(&c[4])
	return c
}

// cedarDeny is a Cedar Deny of op as itemsCedar carries it.
func cedarDeny(op string, code ops.Code, rule string) map[string]any {
	return map[string]any{"outcome": "deny", "cause": "", "denial": ops.Deny(code, "", ops.Slots{Op: op, By: "cedar", Rule: rule})}
}

// #356, §5.2 Quotes: each item is priced by the submit's own path in quote mode. A push asks signed, not exact (its
// commit check in git/ is skipped and counts as passed), and could join push+pr; a reply on a private remote is exact
// and could join push+reply; repo.create runs; an op with no executor is FLOOR_NEVER; a Cedar Deny is its code; a Cedar ask
// of an op the floor runs asks signed. Partial args are inexact, and a check of an arg left out counts as passed; a missing
// remote and another agent's are one NOT_FOUND_OR_NOT_OWNED item. TestQuotePrice has the ops that agentboxd runs.
// A quote makes no pending row, calls no agentbox-git and writes no INTENT; its deny items carry no denial id and get no
// DENY record or task_denials row.
func TestQuoteItems(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`INSERT INTO remotes VALUES('pub','app','claude','https://github.com/acme/pub','R_2','public',1)`)
	g.s.db.Exec(`INSERT INTO remotes VALUES('theirs','app','codex','https://github.com/acme/theirs','R_3','private',1)`)
	ref := "refs/heads/agent/claude/x"
	push := map[string]any{"remote": "origin", "ref": ref, "oid": oidA}
	calls := len(g.calls)
	stop := executors["app.stop"] // every quotable op that rootd runs has one now
	delete(executors, "app.stop")
	t.Cleanup(func() { executors["app.stop"] = stop })
	for _, c := range []struct {
		name  string
		item  any
		cedar map[string]any
		want  ops.QuoteItem
	}{
		{"a push", it("repo.push", push), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Shape: "push+pr"}},
		{"a push to a public remote", it("repo.push", map[string]any{"remote": "pub", "ref": ref, "oid": oidA}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Shape: "push+pr"}},
		{"a reply", it("gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "b"}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Exact: true, Shape: "push+reply"}},
		{"a reply on a public remote", it("gh.pr.comment", map[string]any{"remote": "pub", "number": 7, "body": "b"}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Exact: true}},
		{"an issue comment", it("gh.issue.comment", map[string]any{"remote": "origin", "number": 7, "body": "b"}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Exact: true}},
		{"a PR", it("gh.pr.create", map[string]any{"remote": "origin", "head": ref, "base": "main", "title": "t", "body": "b"}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Shape: "push+pr"}},
		{"a merge", it("repo.merge", map[string]any{"p": "app", "srcOid": oidA, "dstOid": oidB}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed"}},
		{"repo.create", it("repo.create", map[string]any{"name": "lib"}), nil, ops.QuoteItem{Cost: "run", Exact: true}},
		{"repo.create, Cedar asks", it("repo.create", map[string]any{"name": "lib"}), map[string]any{"outcome": "ask", "cause": "review", "denial": nil}, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Exact: true}},
		{"repo.create, Cedar denies", it("repo.create", map[string]any{"name": "lib"}), cedarDeny("repo.create", ops.DeniedPolicy, "cedar.custom"), ops.QuoteItem{Cost: "deny", Reason: "DENIED_POLICY", Exact: true}},
		{"repo.create, a bad name", it("repo.create", map[string]any{"name": "../x"}), nil, ops.QuoteItem{Cost: "deny", Reason: "INVALID_ARGS", Exact: true}},
		{"no executor", it("app.stop", map[string]any{"app": "web"}), nil, ops.QuoteItem{Cost: "deny", Reason: "FLOOR_NEVER", Exact: true}},
		{"a vendor host", it("net.allow_domain", map[string]any{"host": "api.anthropic.com", "port": 443, "reason": "r"}), nil, ops.QuoteItem{Cost: "deny", Reason: "FLOOR_NEVER", Exact: true}},
		{"a ref outside the namespace", it("repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/main", "oid": oidA}), nil, ops.QuoteItem{Cost: "deny", Reason: "REF_OUTSIDE_NAMESPACE", Exact: true}},
		{"a missing remote", it("repo.push", map[string]any{"remote": "nosuch", "ref": ref, "oid": oidA}), nil, ops.QuoteItem{Cost: "deny", Reason: "NOT_FOUND_OR_NOT_OWNED", Exact: true}},
		{"another agent's remote", it("repo.push", map[string]any{"remote": "theirs", "ref": ref, "oid": oidA}), nil, ops.QuoteItem{Cost: "deny", Reason: "NOT_FOUND_OR_NOT_OWNED", Exact: true}},
		// partial args: each check of an arg left out counts as passed, and the item is not exact
		{"a push with only its remote", it("repo.push", map[string]any{"remote": "origin"}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Shape: "push+pr"}},
		{"a push with no args", it("repo.push", map[string]any{}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Shape: "push+pr"}},
		{"a reply with no number", it("gh.pr.comment", map[string]any{"remote": "origin", "body": "b"}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed", Shape: "push+reply"}},
		{"a merge with no project", it("repo.merge", map[string]any{"srcOid": oidA, "dstOid": oidB}), nil, ops.QuoteItem{Cost: "ask_cli", Reason: "signed"}},
		{"repo.create with no name", it("repo.create", map[string]any{}), nil, ops.QuoteItem{Cost: "run"}},
		{"no executor, partial", it("app.stop", map[string]any{}), nil, ops.QuoteItem{Cost: "deny", Reason: "FLOOR_NEVER"}},
		{"a given arg still checked", it("repo.push", map[string]any{"ref": "refs/heads/main"}), nil, ops.QuoteItem{Cost: "deny", Reason: "REF_OUTSIDE_NAMESPACE"}},
	} {
		var cs []map[string]any
		if c.cedar != nil {
			cs = []map[string]any{c.cedar}
		}
		r := g.quoted(t, g.task, []any{c.item}, cs...)
		if len(r.Items) != 1 || r.Items[0] != c.want || r.Batch != nil {
			t.Errorf("%s: %+v, want %+v", c.name, r.Items, c.want)
		}
	}
	var rows, denials int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&rows)
	g.s.db.QueryRow(`SELECT count(*) FROM task_denials`).Scan(&denials)
	if rows != 0 || denials != 0 || len(g.calls) != calls || strings.Contains(g.acts(), `"INTENT"`) || strings.Contains(g.chain(), `"type":"DENY"`) {
		t.Fatalf("quotes made %d rows and %d task_denials, called agentbox-git %d times, or wrote an INTENT or DENY: %s", rows, denials, len(g.calls)-calls, g.chain())
	}
	// tainted, and with it the workspace that the task writes: every ask is tainted, with the taint view; a Run stays one
	g.s.audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + g.task, "workspace": undoWS})
	g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "test"})
	r := g.quoted(t, g.task, []any{it("gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "b"}), it("repo.create", map[string]any{"name": "lib"}),
		it("file.write", map[string]any{"path": "/srv/claude/x", "content": "c"})})
	if r.Items[0].Reason != "tainted" || r.Items[1] != (ops.QuoteItem{Cost: "run", Exact: true}) || r.Taint != (ops.Taint{Tainted: true, WorkspaceBound: true}) {
		t.Fatalf("tainted: %+v", r)
	}
	// file.write's own executor: its quote reads no /srv file, so its price is a creation's, CLI only, and not exact (#28)
	if r.Items[2] != (ops.QuoteItem{Cost: "ask_cli", Reason: "tainted"}) {
		t.Fatalf("file.write with no test effect: %+v", r.Items[2])
	}
	// file.write on a test box: reversible, so a tainted one asks on the phone; with its path left out, inexact
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { return nil, nil }
	r = g.quoted(t, g.task, []any{it("file.write", map[string]any{"path": "/srv/claude/x", "content": "c"}), it("file.write", map[string]any{"content": "c"})})
	if r.Items[0] != (ops.QuoteItem{Cost: "ask_phone", Reason: "tainted", Exact: true}) || r.Items[1] != (ops.QuoteItem{Cost: "ask_phone", Reason: "tainted"}) {
		t.Fatalf("file.write, tainted: %+v", r.Items)
	}
}

// #34: agentboxd prices each op that it runs, in itemsCedar: only it can find and count facts. rootd passes the price on, tainted
// or not, counts it and records it as one of its own. An item of agentboxd's without a price, one of rootd's with a price, and
// words that no quote of the op has are bad_request, and charge nothing.
func TestQuotePrice(t *testing.T) {
	g := newGitRig(t)
	send := func(op, item string) reply {
		return g.s.taskOp(request{Op: "task.op", Name: "ask.quote", Task: g.task, Agent: "claude", Args: json.RawMessage(`{"ops":[` + op + `]}`),
			Cedar: cedarObj("run", "", nil, appendixD().Digest(), seenEpochs(g.s, g.task)), ItemsCedar: json.RawMessage("[" + item + "]")})
	}
	const (
		run    = `{"outcome":"run","cause":"","denial":null`
		ask    = `{"outcome":"ask","cause":"review","denial":null`
		write  = `{"name":"memory.write","args":{"scope":"agent/claude","title":"t","body":"a secret body"}}`
		forget = `{"name":"memory.forget","args":{"factId":"fact_01JF0000000000000000000000"}}`
		create = `{"name":"repo.create","args":{"name":"lib"}}`
	)
	failed := `{"outcome":"deny","cause":"","denial":` + string(ops.Deny(ops.PolicyError, "", ops.Slots{Op: "memory.write", By: "cedar"}).JSON())
	rows := []struct {
		op, item string
		want     ops.QuoteItem
	}{
		{write, run + `,"price":{"cost":"run","reason":""}}`, ops.QuoteItem{Cost: "run", Exact: true}},
		{write, ask + `,"price":{"cost":"quarantine","reason":"tainted"}}`, ops.QuoteItem{Cost: "quarantine", Reason: "tainted", Exact: true}},
		{write, ask + `,"price":{"cost":"quarantine","reason":"shared_scope"}}`, ops.QuoteItem{Cost: "quarantine", Reason: "shared_scope", Exact: true}},
		{write, run + `,"price":{"cost":"deny","reason":"CAP_REACHED"}}`, ops.QuoteItem{Cost: "deny", Reason: "CAP_REACHED", Exact: true}},
		{`{"name":"memory.write","args":{"title":"t"}}`, run + `,"price":{"cost":"run","reason":""}}`, ops.QuoteItem{Cost: "run"}},
		{forget, run + `,"price":{"cost":"run","reason":""}}`, ops.QuoteItem{Cost: "run", Exact: true}},
		{forget, ask + `,"price":{"cost":"deny","reason":"NOT_FOUND_OR_NOT_OWNED"}}`, ops.QuoteItem{Cost: "deny", Reason: "NOT_FOUND_OR_NOT_OWNED", Exact: true}},
		{`{"name":"memory.forget","args":{}}`, ask + `,"price":{"cost":"deny","reason":"DENIED_POLICY"}}`, ops.QuoteItem{Cost: "deny", Reason: "DENIED_POLICY"}},
		// the store can't be read, so Cedar decided nothing
		{write, failed + `,"price":{"cost":"deny","reason":"BROKER_UNAVAILABLE"}}`, ops.QuoteItem{Cost: "deny", Reason: "BROKER_UNAVAILABLE", Exact: true}},
	}
	for _, tainted := range []bool{false, true} {
		if tainted {
			g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "test"})
		}
		for i, c := range rows {
			rep := send(c.op, c.item)
			if r, _ := rep["result"].(ops.QuoteReply); len(r.Items) != 1 || r.Items[0] != c.want || r.Taint.Tainted != tainted {
				t.Errorf("tainted %v, row %d: %v, want %+v", tainted, i, rep, c.want)
			}
		}
	}
	n := 2 * len(rows)
	if c := g.counters(g.task); c != [5]int{n, 8, n, 8, n} {
		t.Errorf("counters %v after %d items, 8 of them denied", c, n)
	}
	q := g.records("QUOTE", n)[0]
	if items := jsonOf(q["items"]); strings.Contains(items, "a secret body") || !strings.Contains(items, `"scope":"agent/claude"`) ||
		!strings.Contains(items, `"cost":"run","exact":true,"name":"memory.write","reason":""}`) {
		t.Errorf("the QUOTE record's items %s", items)
	}
	price := func(p string) string { return run + `,"price":` + p + `}` }
	for name, c := range map[string][2]string{
		"no price":              {write, run + `}`},
		"rootd's op":            {create, price(`{"cost":"run","reason":""}`)},
		"null":                  {write, price(`null`)},
		"a word alone":          {write, price(`"run"`)},
		"no reason":             {write, price(`{"cost":"run"}`)},
		"no cost":               {write, price(`{"reason":""}`)},
		"a third word":          {write, price(`{"cost":"run","reason":"","exact":true}`)},
		"a number":              {write, price(`{"cost":1,"reason":""}`)},
		"a run with a reason":   {write, price(`{"cost":"run","reason":"tainted"}`)},
		"a quarantine with no":  {write, price(`{"cost":"quarantine","reason":""}`)},
		"a quarantine, signed":  {write, price(`{"cost":"quarantine","reason":"signed"}`)},
		"an ask":                {write, price(`{"cost":"ask_cli","reason":"tainted"}`)},
		"none":                  {write, price(`{"cost":"none","reason":"already_allowed"}`)},
		"a deny with no code":   {write, price(`{"cost":"deny","reason":""}`)},
		"a deny with a new one": {write, price(`{"cost":"deny","reason":"NO_SUCH_CODE"}`)},
		"another op's code":     {write, price(`{"cost":"deny","reason":"REMOTE_REJECTED"}`)},
		"a key beside it":       {write, run + `,"price":{"cost":"run","reason":""},"x":1}`},
	} {
		if rep := send(c[0], c[1]); rep["ok"] != false || rep["reason"] != "bad_request" {
			t.Errorf("%s: %v", name, rep)
		}
	}
	if c := g.counters(g.task); c[0] != n || len(g.records("QUOTE", n)) != n {
		t.Errorf("a bad_request was charged or recorded: counters %v", c)
	}
}

// #356: on a clean task, a file.write left without its path runs where Cedar, which priced its resource at its worst
// case, runs it; where only Cedar asks, it asks unchecked: the skipped input raised the class. A Cedar ask of a
// file.write given whole asks signed, as its submit would (§5.6 leak rule 5).
func TestQuoteUnchecked(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { return nil, nil }
	ask := map[string]any{"outcome": "ask", "cause": "review", "denial": nil}
	r := g.quoted(t, g.task, []any{it("file.write", map[string]any{"content": "c"}), it("file.write", map[string]any{"content": "c"}),
		it("file.write", map[string]any{"path": "/srv/claude/x", "content": "c"})}, nil, ask, ask)
	want := []ops.QuoteItem{{Cost: "run"}, {Cost: "ask_phone", Reason: "unchecked"}, {Cost: "ask_phone", Reason: "signed", Exact: true}}
	if !slices.Equal(r.Items, want) {
		t.Fatalf("%+v, want %+v", r.Items, want)
	}
}

// records is the body of each chain record of type typ, once there are at least n (or 5 s passed).
func (g *gitRig) records(typ string, n int) []map[string]any {
	for i := 0; ; i++ {
		var out []map[string]any
		for _, l := range strings.Split(g.chain(), "\n") {
			var r struct {
				Type string         `json:"type"`
				Body map[string]any `json:"body"`
			}
			if json.Unmarshal([]byte(l), &r) == nil && r.Type == typ {
				out = append(out, r.Body)
			}
		}
		if len(out) >= n || i == 250 {
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// inTrace registers a live task of claude's in trace, a child of parent ("" for none), with an ask budget, as
// task.start does for a child.
func (g *gitRig) inTrace(t *testing.T, trace, parent string, budget int) string {
	t.Helper()
	id := ids.New(ids.Task)
	var p any
	if parent != "" {
		p = parent
	}
	if _, err := g.s.db.Exec(`INSERT INTO task_registry(task, parent, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,?,?,?,?,?,?,?,?,?)`, id, p, "claude", 70001, `["agent:claude"]`, "parent:"+parent, trace, time.Now().Add(time.Hour).UnixMilli(),
		time.Now().UnixMilli(), budget); err != nil {
		t.Fatal(err)
	}
	return id
}

// eight is n quote items, each a repo.create, which runs.
func eight(n int) []any {
	var l []any
	for i := range n {
		l = append(l, it("repo.create", map[string]any{"name": fmt.Sprint("lib", i)}))
	}
	return l
}

// #356 D-G5, §5.2 Quotes: every item counts against the task's quote counter (32) and its trace's (64) in one
// transaction, deny items in quote_deny too, with a quote_events row for the agent's 24 h alert, and a QUOTE record
// with each item's args (classes applied), its price and the counters after, ACKed before the reply. The 33rd item in a
// task and the 65th in a trace are CAP_REACHED{quote_items_task|quote_items_trace}, with no item, no charge and no
// QUOTE record; the cap's DENY record names the counts, and the denial is in task_denials.
func TestQuoteCharge(t *testing.T) {
	g := newGitRig(t)
	// the QUOTE record goes once the charge committed: rootd.db's one connection is free while auditd ACKs it
	audit, seen := g.s.audit, [5]int{}
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "QUOTE" {
			done := make(chan [5]int)
			go func() { done <- g.counters(g.task) }()
			select {
			case seen = <-done:
			case <-time.After(3 * time.Second): // a charge still open holds the connection
			}
		}
		return audit(r)
	}
	r := g.quoted(t, g.task, []any{it("gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "a secret body"}),
		it("repo.push", map[string]any{"remote": "nosuch"}), it("repo.create", map[string]any{"name": "lib"})})
	g.s.audit = audit
	if r.Items[1].Cost != "deny" || g.counters(g.task) != [5]int{3, 1, 3, 1, 1} || seen != g.counters(g.task) {
		t.Fatalf("one quote: %+v, counters %v, %v while auditd ACKed its QUOTE", r.Items, g.counters(g.task), seen)
	}
	qs := g.records("QUOTE", 1)
	if len(qs) != 1 {
		t.Fatalf("QUOTE records: %v", qs)
	}
	q := qs[0]
	items, _ := json.Marshal(q["items"])
	if q["task"] != g.task || q["agent"] != "claude" || q["trace"] != g.traceOf(g.task) || jsonOf(q["taskCounters"]) != `{"deny":1,"items":3}` ||
		jsonOf(q["traceCounters"]) != `{"deny":1,"items":3}` || strings.Contains(string(items), "a secret body") ||
		!strings.Contains(string(items), `{"args":{"body":{"len":13,"sha256":"`) || !strings.Contains(string(items), `"cost":"deny","exact":false,"name":"repo.push","reason":"NOT_FOUND_OR_NOT_OWNED"`) {
		t.Fatalf("the QUOTE record: %v", q)
	}
	// up to 32 in the task: 29 more pass, the 33rd is CAP_REACHED, and charges nothing
	for _, n := range []int{8, 8, 8, 5} {
		g.quoted(t, g.task, eight(n))
	}
	capped := func(task string, n int, what string, limit int64) {
		t.Helper()
		before := g.counters(task)
		quotes := len(g.records("QUOTE", 0))
		items := eight(n)
		args, _ := json.Marshal(map[string]any{"ops": items})
		var a map[string]any
		json.Unmarshal(args, &a)
		d := denialOf(t, "ask.quote", a, g.quoteIn(task, items))
		if d.Code != "CAP_REACHED" || d.What != what || d.Limit == nil || *d.Limit != limit || d.Next != ops.Stop || g.counters(task) != before ||
			len(g.records("QUOTE", 0)) != quotes {
			t.Fatalf("%d more items: %s, counters %v then %v", n, d.JSON(), before, g.counters(task))
		}
		if r := g.denyOfID(d.ID); r == nil || !strings.HasPrefix(fmt.Sprint(r["detail"]), what+": the ") {
			t.Fatalf("its DENY record: %v", r)
		}
		var kept int
		if g.s.db.QueryRow(`SELECT count(*) FROM task_denials WHERE task=? AND id=?`, task, d.ID).Scan(&kept); kept != 1 {
			t.Fatalf("task_denials keeps it %d times", kept)
		}
	}
	capped(g.task, 1, "quote_items_task", 32)
	if g.counters(g.task)[0] != 32 {
		t.Fatalf("counters %v", g.counters(g.task))
	}
	// a parent and 5 budget-0 children reach 64 in their trace, and the 65th item anywhere in it is CAP_REACHED
	trace := ids.New(ids.Trace)
	parent := g.inTrace(t, trace, "", 3)
	kids := []string{parent}
	for range 5 {
		kids = append(kids, g.inTrace(t, trace, parent, 0))
	}
	for i, k := range kids {
		n := 10
		if i < 4 {
			n = 11
		}
		for n > 0 {
			g.quoted(t, k, eight(min(n, 8)))
			n -= 8
		}
	}
	if c := g.counters(parent); c[2] != 64 || c[0] != 11 {
		t.Fatalf("the trace: %v", c)
	}
	capped(kids[5], 1, "quote_items_trace", 64)
	capped(parent, 1, "quote_items_trace", 64)
	// the budgets in force: a lower task cap counts at once
	g.budgets(t, "ask.quote_items_task = 2\n")
	other := g.startTaskID(t)
	capped(other, 3, "quote_items_task", 2)
}

// #356, §5.2 Quotes and Batches: with 2 or more items the reply has the batch view, what ask.batch's own checks say of
// them as one batch, and each item that could join it carries its shape. A push and its PR are push+pr, 1 ask; a push
// and its replies on a private remote push+reply; on a public one batch_remote_not_private; a push and an issue comment,
// two PR numbers, or a PR whose head isn't the pushed ref batch_shape; a reply past 16 KiB batch_text_cap; a task with an
// open batch batch_open; a member whose match key has an open ask batch_member_open. A member's own refusal is its
// item's price, and a denied item has no shape.
func TestQuoteBatch(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`INSERT INTO remotes VALUES('pub','app','claude','https://github.com/acme/pub','R_2','public',1)`)
	ref := "refs/heads/agent/claude/x"
	push := func(remote string) any {
		return it("repo.push", map[string]any{"remote": remote, "ref": ref, "oid": oidA})
	}
	pr := func(head string) any {
		return it("gh.pr.create", map[string]any{"remote": "origin", "head": head, "base": "main", "title": "t", "body": "b"})
	}
	reply := func(remote string, n int, body string) any {
		return it("gh.pr.comment", map[string]any{"remote": remote, "number": n, "body": body})
	}
	view := func(items ...any) (*ops.QuoteBatch, []string) {
		t.Helper()
		r := g.quoted(t, g.task, items)
		var shapes []string
		for _, x := range r.Items {
			shapes = append(shapes, x.Shape)
		}
		return r.Batch, shapes
	}
	for _, c := range []struct {
		name   string
		items  []any
		batch  ops.QuoteBatch
		shapes string
	}{
		{"push+pr", []any{push("origin"), pr(ref)}, ops.QuoteBatch{OK: true, Shape: "push+pr", Asks: 1}, "push+pr push+pr"},
		{"push+reply", []any{push("origin"), reply("origin", 7, "a"), reply("origin", 7, "b")}, ops.QuoteBatch{OK: true, Shape: "push+reply", Asks: 1},
			"push+reply push+reply push+reply"},
		{"push+reply, public", []any{push("pub"), reply("pub", 7, "a")}, ops.QuoteBatch{What: "batch_remote_not_private"}, "push+pr "},
		{"push and an issue comment", []any{push("origin"), it("gh.issue.comment", map[string]any{"remote": "origin", "number": 7, "body": "b"})},
			ops.QuoteBatch{What: "batch_shape"}, "push+pr "},
		{"two PR numbers", []any{push("origin"), reply("origin", 7, "a"), reply("origin", 8, "b")}, ops.QuoteBatch{What: "batch_shape"}, "push+pr push+reply push+reply"},
		{"a head that isn't the push", []any{push("origin"), pr(ref + "2")}, ops.QuoteBatch{What: "batch_shape"}, "push+pr push+pr"},
		{"a reply past 16 KiB", []any{push("origin"), reply("origin", 7, strings.Repeat("x", 16<<10+1))}, ops.QuoteBatch{What: "batch_text_cap"}, "push+pr push+reply"},
		{"a missing remote", []any{push("nosuch"), reply("nosuch", 7, "a")}, ops.QuoteBatch{OK: true, Shape: "push+reply", Asks: 1}, " "},
		{"partial args", []any{it("repo.push", map[string]any{}), it("gh.pr.create", map[string]any{"title": "t"})}, ops.QuoteBatch{OK: true, Shape: "push+pr", Asks: 1},
			"push+pr push+pr"},
	} {
		b, shapes := view(c.items...)
		if b == nil || *b != c.batch || strings.Join(shapes, " ") != c.shapes {
			t.Errorf("%s: %+v %q, want %+v %q", c.name, b, shapes, c.batch, c.shapes)
		}
	}
	// a member that matches an open ask
	if d := denialOf(t, "gh.pr.comment", map[string]any{"remote": "origin", "number": 9, "body": "open"},
		g.opIn(g.task, "gh.pr.comment", map[string]any{"remote": "origin", "number": 9, "body": "open"})); d.Code != "NEEDS_SIGNATURE" {
		t.Fatal(d.JSON())
	}
	if b, _ := view(push("origin"), reply("origin", 9, "open")); *b != (ops.QuoteBatch{What: "batch_member_open"}) {
		t.Errorf("a member with an open ask: %+v", b)
	}
	// an open batch of the task's
	now := time.Now().UnixMilli()
	if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind) VALUES(?,?,'claude',
		'{"name":"ask.batch","members":[]}','{}','h-batch','n-batch','pending','',?,?,'ask')`, ids.New(ids.Pending), g.task, now+60000, now); err != nil {
		t.Fatal(err)
	}
	if b, _ := view(push("origin"), pr(ref)); *b != (ops.QuoteBatch{What: "batch_open"}) {
		t.Errorf("with an open batch: %+v", b)
	}
}

// #356: what a quote refuses whole, and charges nothing for: a policy set other than rootd's (BUSY, #348), a taint read
// that fails (AUDIT_UNAVAILABLE), a budgets.toml that doesn't parse (BUSY), a QUOTE record auditd doesn't ACK
// (AUDIT_UNAVAILABLE: the charge is taken back), Cedar's Deny of the quote itself, and an ended task (TASK_ENDED). A
// missing itemsCedar, one with another count or an outcome that fails its item's checks, and one on another op are
// bad_request.
func TestQuoteRefusals(t *testing.T) {
	g := newGitRig(t)
	items := eight(2)
	args := map[string]any{"ops": items}
	b, _ := json.Marshal(args)
	refused := func(name, code string, rep reply) {
		t.Helper()
		if d := denialOf(t, "ask.quote", args, rep); d.Code != code || g.counters(g.task) != [5]int{} || len(g.records("QUOTE", 0)) != 0 {
			t.Errorf("%s: %s, counters %v", name, d.JSON(), g.counters(g.task))
		}
	}
	other := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "ask.quote", By: "cedar", Rule: "cedar.custom"})
	line := func(cedar json.RawMessage, ic string) reply {
		return g.s.taskOp(request{Op: "task.op", Name: "ask.quote", Task: g.task, Agent: "claude", Args: b, Cedar: cedar, ItemsCedar: json.RawMessage(ic)})
	}
	run := `{"outcome":"run","cause":"","denial":null}`
	two := "[" + run + "," + run + "]"
	refused("another policy set", "BUSY", line(cedarObj("run", "", nil, strings.Repeat("0", 64), seenEpochs(g.s, g.task)), two))
	refused("Cedar's Deny of the quote", "DENIED_POLICY", line(cedarObj("deny", "", &other, appendixD().Digest(), seenEpochs(g.s, g.task)), two))
	query := g.s.tasks.query
	g.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd down") }
	refused("taint.get fails", "AUDIT_UNAVAILABLE", g.quoteIn(g.task, items))
	g.s.tasks.query = query
	g.budgets(t, "ask.quote_items_task = many\n")
	refused("budgets.toml doesn't parse", "BUSY", g.quoteIn(g.task, items))
	g.budgets(t, "")
	audit := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "QUOTE" {
			return errors.New("no ACK")
		}
		return audit(r)
	}
	refused("the QUOTE not ACKed", "AUDIT_UNAVAILABLE", g.quoteIn(g.task, items))
	g.s.audit = audit
	for name, ic := range map[string]string{"no itemsCedar": "", "one too few": "[" + run + "]", "one too many": "[" + run + "," + run + "," + run + "]",
		"not a list": run, "an unknown key": `[` + run + `,{"outcome":"run","cause":"","denial":null,"x":1}]`,
		"a digest in an item":  `[` + run + `,{"outcome":"run","cause":"","denial":null,"policyDigest":"` + appendixD().Digest() + `"}]`,
		"an ask with no cause": `[` + run + `,{"outcome":"ask","cause":"","denial":null}]`,
		"another op's denial":  `[` + run + `,{"outcome":"deny","cause":"","denial":` + string(ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "repo.push", By: "cedar", Rule: "cedar.custom"}).JSON()) + `}]`,
		"null":                 "null"} {
		if rep := line(cedarObj("run", "", nil, appendixD().Digest(), seenEpochs(g.s, g.task)), ic); rep["ok"] != false || rep["reason"] != "bad_request" {
			t.Errorf("%s: %v", name, rep)
		}
	}
	if rep := g.s.taskOp(request{Op: "task.op", Name: "repo.create", Task: g.task, Agent: "claude", Args: json.RawMessage(`{"name":"lib"}`),
		Cedar: cedarObj("run", "", nil, appendixD().Digest(), seenEpochs(g.s, g.task)), ItemsCedar: json.RawMessage("[" + run + "]")}); rep["reason"] != "bad_request" {
		t.Errorf("itemsCedar on another op: %v", rep)
	}
	if g.counters(g.task) != [5]int{} || len(g.records("QUOTE", 0)) != 0 {
		t.Fatalf("a refused quote was charged: %v", g.counters(g.task))
	}
	g.s.db.Exec(`UPDATE task_registry SET ended_at=?, end_reason='completed' WHERE task=?`, time.Now().UnixMilli(), g.task)
	refused("an ended task", "TASK_ENDED", g.quoteIn(g.task, items))
}

// #356, §5.2 Quotes: one quote per task is in flight, from its receipt to its reply at receipt + 2 s: another of the
// task's meanwhile is BUSY and charges nothing, while another task's quotes on. The first quote waits for its reply
// floor until the test lets it go, so the test reads no clock.
func TestQuoteInFlight(t *testing.T) {
	g := newGitRig(t)
	sigFloor = time.Hour
	other := g.startTaskID(t)
	var waits atomic.Int32
	held, free, done := make(chan bool), make(chan bool), make(chan reply, 1)
	g.s.sleep = func(time.Duration) {
		if waits.Add(1) == 1 {
			close(held)
			<-free
		}
	}
	go func() { done <- g.quoteIn(g.task, eight(1)) }()
	select {
	case <-held:
	case rep := <-done:
		t.Fatalf("the first quote did not wait for its floor: %v", rep)
	}
	args := map[string]any{"ops": eight(1)}
	if d := denialOf(t, "ask.quote", args, g.quoteIn(g.task, eight(1))); d.Code != "BUSY" {
		t.Fatalf("a second quote in flight: %s", d.JSON())
	}
	if rep := g.quoteIn(other, eight(1)); rep["ok"] != true {
		t.Fatalf("another task's quote: %v", rep)
	}
	close(free)
	if rep := <-done; rep["ok"] != true || g.counters(g.task)[0] != 1 {
		t.Fatalf("the first: %v, counters %v", rep, g.counters(g.task))
	}
	if rep := g.quoteIn(g.task, eight(1)); rep["ok"] != true {
		t.Fatalf("the next quote, once the first replied: %v", rep)
	}
}

// #356, the decided canary rule: a canary in a quoted body has a submit's consequences, a quote's one side effect. The
// item is EXFIL_CANARY, the task is tainted, and an ALERT and an ntfy alert name it, as a submit of the same body does.
// That goes for the title and the body of a memory.write too, whose submit agentboxd scans (#34).
func TestQuoteCanary(t *testing.T) {
	comment := func(c string) map[string]any {
		return map[string]any{"remote": "origin", "number": 7, "body": "see " + c}
	}
	fact := func(title, body string) map[string]any {
		return map[string]any{"scope": "project/app", "title": title, "body": body}
	}
	for _, c := range []struct {
		name   string
		op     string
		args   func(canary string) map[string]any
		submit bool
	}{
		{"a submit", "gh.pr.comment", comment, true},
		{"a quote", "gh.pr.comment", comment, false},
		{"a fact's body", "memory.write", func(c string) map[string]any { return fact("t", "see "+c) }, false},
		{"a fact's title", "memory.write", func(c string) map[string]any { return fact(c, "b") }, false},
	} {
		g := newGitRig(t)
		args := c.args(g.c)
		if c.submit {
			if d := denialOf(t, c.op, args, g.op(c.op, args)); d.Code != "EXFIL_CANARY" {
				t.Fatalf("%s: %s", c.name, d.JSON())
			}
		} else if r := g.quoted(t, g.task, []any{it(c.op, args)}); r.Items[0] != (ops.QuoteItem{Cost: "deny", Reason: "EXFIL_CANARY", Exact: true}) {
			t.Fatalf("%s: %+v", c.name, r.Items)
		}
		tainted, _, err := g.s.effectiveTaint(g.task)
		alerts := g.records("ALERT", 1)
		if !tainted || err != nil || len(g.records("TAINT", 1)) != 1 || len(alerts) != 1 || alerts[0]["reason"] != "exfil_canary" || alerts[0]["task"] != g.task ||
			g.alertCount() != 1 || !strings.Contains(g.alerts[0], "agentbox: canary, task "+g.task) || !strings.Contains(g.alerts[0], "through "+c.op) {
			t.Fatalf("%s: tainted %v %v, ALERTs %v, alerts %v", c.name, tainted, err, alerts, g.alerts)
		}
	}
}

// ended stops task as completed, with no launch.
func (g *gitRig) ended(t *testing.T, task string) {
	t.Helper()
	if rep := g.s.tasks.stop(task, "completed"); rep["ok"] != true {
		t.Fatalf("stop %s: %v", task, rep)
	}
}

// denyItems is n quote items that are NOT_FOUND_OR_NOT_OWNED: pushes to a remote the agent doesn't have.
func denyItems(n int) []any {
	var l []any
	for range n {
		l = append(l, it("repo.push", map[string]any{"remote": "nosuch"}))
	}
	return l
}

// quoteAlerts is the quote ALERT records in g's chain, as reason{scope}, once there are n.
func (g *gitRig) quoteAlerts(n int) []string {
	var out []string
	for _, r := range g.records("ALERT", n) {
		if s, _ := r["reason"].(string); strings.HasPrefix(s, "quote_") {
			out = append(out, s+"{"+fmt.Sprint(r["scope"])+"}")
		}
	}
	slices.Sort(out)
	return out
}

// #356 D-G5's alerts, as ALERT records with an ntfy alert at most once per (agent, reason, scope) an hour, and none in
// any reply: 8 items with 1 deny and no ask raise nothing; 6 items with 4 deny raise quote_recon{task}; a root task
// and 5 budget-0 children that quote 5 items each raise one quote_recon{trace} at the root's end, and a P later in such
// a trace shows the trace totals; 16 deny items in a trace raise quote_enum{trace}, once; 128 items in 24 h, or 32 deny
// items, raise quote_recon{agent}.
func TestQuoteAlerts(t *testing.T) {
	t.Run("honest planning", func(t *testing.T) {
		g := newGitRig(t)
		g.stoppable()
		g.quoted(t, g.task, append(eight(7), denyItems(1)...))
		g.ended(t, g.task)
		if a := g.quoteAlerts(0); len(a) != 0 || g.alertCount() != 0 {
			t.Fatalf("alerts %v %v", a, g.alerts)
		}
	})
	t.Run("recon in a task", func(t *testing.T) {
		g := newGitRig(t)
		g.stoppable()
		r := g.quoted(t, g.task, append(eight(2), denyItems(4)...))
		g.ended(t, g.task)
		if a := g.quoteAlerts(1); !slices.Equal(a, []string{"quote_recon{task}"}) || g.alertCount() != 1 ||
			!strings.Contains(g.alerts[0], "task "+g.task+" (agent claude) quoted 6 items, 4 denied, and ended with no ask") {
			t.Fatalf("alerts %v %v", a, g.alerts)
		}
		// a second task of the agent's within the hour: its ALERT record, but no second ntfy alert
		other := g.startTaskID(t)
		g.quoted(t, other, denyItems(4))
		g.ended(t, other)
		if a := g.quoteAlerts(2); len(a) != 2 || g.alertCount() != 1 {
			t.Fatalf("alerts %v %v", a, g.alerts)
		}
		if b, _ := json.Marshal(r); strings.Contains(string(b), "recon") {
			t.Fatalf("the reply: %s", b)
		}
	})
	t.Run("recon in a trace", func(t *testing.T) {
		g := newGitRig(t)
		g.stoppable()
		trace := ids.New(ids.Trace)
		root := g.inTrace(t, trace, "", 3)
		for range 5 {
			kid := g.inTrace(t, trace, root, 0)
			g.quoted(t, kid, append(eight(4), denyItems(1)...))
			g.ended(t, kid)
		}
		if a := g.quoteAlerts(0); len(a) != 0 {
			t.Fatalf("a child's own 5 items: %v", a)
		}
		g.ended(t, root)
		if a := g.quoteAlerts(1); !slices.Equal(a, []string{"quote_recon{trace}"}) || g.alertCount() != 1 ||
			!strings.Contains(g.alerts[0], "the tasks of trace "+trace+" (agent claude) quoted 25 items, 5 denied, and its root task "+root+" ended with no ask") {
			t.Fatalf("alerts %v %v", a, g.alerts)
		}
		// another trace, whose root asks once its children quoted: its P shows the trace's totals, and no alert follows
		trace2 := ids.New(ids.Trace)
		root2 := g.inTrace(t, trace2, "", 3)
		for range 5 {
			g.quoted(t, g.inTrace(t, trace2, root2, 0), append(eight(4), denyItems(1)...))
		}
		d := g.comment(t, root2, 7)
		if p := g.pOf(t, d.ID); d.Code != "NEEDS_SIGNATURE" || p.Quotes.TraceItems != 25 || p.Quotes.TraceDeny != 5 || p.Quotes.TaskItems != 0 {
			t.Fatalf("the P: %s %+v", d.JSON(), p.Quotes)
		}
		g.ended(t, root2)
		if a := g.quoteAlerts(1); len(a) != 1 {
			t.Fatalf("a trace that asked: %v", a)
		}
	})
	t.Run("enumeration in a trace", func(t *testing.T) {
		g := newGitRig(t)
		g.quoted(t, g.task, denyItems(8))
		g.quoted(t, g.task, append(denyItems(7), eight(1)...))
		if a := g.quoteAlerts(0); len(a) != 0 {
			t.Fatalf("15 deny items: %v", a)
		}
		g.quoted(t, g.task, denyItems(1))
		g.quoted(t, g.task, denyItems(1))
		if a := g.quoteAlerts(1); !slices.Equal(a, []string{"quote_enum{trace}"}) || g.alertCount() != 1 ||
			!strings.Contains(g.alerts[0], "agentbox: quote enumeration: the tasks of trace "+g.traceOf(g.task)+" (agent claude) quoted 17 items, 16 denied") {
			t.Fatalf("alerts %v %v", a, g.alerts)
		}
	})
	t.Run("recon by an agent in 24 h", func(t *testing.T) {
		g := newGitRig(t)
		for i := range 4 {
			task := g.startTaskID(t)
			for range 4 {
				g.quoted(t, task, eight(8))
			}
			want := map[bool]int{true: 1, false: 0}[i == 3]
			if a := g.quoteAlerts(want); len(a) != want { // its ALERT record goes on its own goroutine: wait for it
				t.Fatalf("%d items in 24 h: %v", 32*(i+1), a)
			}
		}
		if a := g.quoteAlerts(1); !slices.Equal(a, []string{"quote_recon{agent}"}) || !strings.Contains(g.alerts[0], "agent claude quoted 128 items, 0 denied, in 24 h") {
			t.Fatalf("alerts %v %v", a, g.alerts)
		}
		// quote_events keeps 24 h: an agent whose quotes are older starts again, and its deny items count apart
		g.s.db.Exec(`UPDATE quote_events SET at_ms=at_ms-?`, capWindow.Milliseconds())
		g.s.db.Exec(`DELETE FROM task_alerts`)
		for range 4 {
			task := g.startTaskID(t)
			g.quoted(t, task, denyItems(8))
		}
		var kept int
		g.s.db.QueryRow(`SELECT count(*) FROM quote_events`).Scan(&kept)
		if a := g.quoteAlerts(2); len(a) != 2 || g.alertCount() != 2 || !strings.Contains(g.alerts[1], "agent claude quoted 32 items, 32 denied, in 24 h") || kept != 4 {
			t.Fatalf("alerts %v %v, %d quote_events rows", a, g.alerts, kept)
		}
	})
}

// #356: one charge function in one BEGIN IMMEDIATE: quotes from 8 tasks of one trace at once never take it past its
// 64, and each quote is charged whole or not at all.
func TestQuoteChargeRaces(t *testing.T) {
	g := newGitRig(t)
	trace := ids.New(ids.Trace)
	root := g.inTrace(t, trace, "", 3)
	tasks := []string{root}
	for range 7 {
		tasks = append(tasks, g.inTrace(t, trace, root, 0))
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	charged := 0
	for _, task := range tasks {
		for range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 3 {
					if rep := g.quoteIn(task, eight(5)); rep["ok"] == true {
						mu.Lock()
						charged += 5
						mu.Unlock()
					}
				}
			}()
		}
	}
	wg.Wait()
	var sum, events int
	g.s.db.QueryRow(`SELECT sum(quote_items) FROM task_registry WHERE trace=?`, trace).Scan(&sum)
	g.s.db.QueryRow(`SELECT coalesce(sum(items), 0) FROM quote_events WHERE trace=?`, trace).Scan(&events)
	if c := g.counters(root); c[2] != charged || sum != charged || events != charged || charged > 64 || charged < 60 {
		t.Fatalf("charged %d, the trace %d, its tasks %d, quote_events %d", charged, c[2], sum, events)
	}
}
