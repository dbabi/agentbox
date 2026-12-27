package policy

import (
	"strings"
	"testing"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"

	"agentbox/internal/ops"
)

var (
	chain1 = []string{"agent:a"}
	chain2 = []string{"human:h", "agent:a"}
	chain3 = []string{"human:h", "agent:p", "agent:a"}
	host   = Resource{Type: "Host", ID: hostID}
)

// cleanCtx and tainted are a context for chain: tainted with bound set has workspaceBound too.
func cleanCtx(t testing.TB, chain []string) ops.Ctx { return goldenCtx(t, "clean", hopOf(chain)) }

func tainted(t testing.TB, chain []string, bound bool) ops.Ctx {
	return mustCtx(t, false, true, bound, false, hopOf(chain), 1000, "a")
}

// agentVisible is what a denial or rootd's ask_reason can carry: everything but Diag.
func agentVisible(d Decision) Decision { d.Diag = ""; return d }

func want(t *testing.T, name string, d Decision, outcome Outcome, code ops.Code, what, rule string) {
	t.Helper()
	if d.Outcome != outcome || d.Code != code || d.What != what || d.Rule != rule {
		t.Errorf("%s: %+v, want %s %s %s %s", name, d, outcome, code, what, rule)
	}
}

// TestActionEntities: the set holds every Cedar action's entity in its group, and a request's entity map holds them.
// Without them cedar-go misses every group policy, the forbids among them: a tainted write to an own app would run.
func TestActionEntities(t *testing.T) {
	s := mustLoad(t, "")
	groups := []ops.Group{ops.GRead, ops.GSafe, ops.GSideEffect, ops.GCoord}
	for _, g := range groups {
		if e, ok := s.actions[uid("Action", string(g))]; !ok || e.Parents.Len() != 0 {
			t.Errorf("group %s: %+v, %v", g, e, ok)
		}
	}
	n := len(groups)
	for _, o := range cedarOps() {
		n++
		e, ok := s.actions[uid("Action", o.Name)]
		if !ok || e.Parents.Len() != 1 || !e.Parents.Contains(uid("Action", string(o.Group))) || e.Attributes.Len() != 0 {
			t.Errorf("%s: %+v, %v; want one parent, its group %s", o.Name, e, ok, o.Group)
		}
	}
	if len(s.actions) != n {
		t.Fatalf("%d action entities, want %d", len(s.actions), n)
	}
	in := goldenInput(t, "file.write", chain1, tainted(t, chain1, false), variants("Path")[0].r)
	if d := s.Authorize(in); d.Outcome != Ask || d.Cause != "tainted" {
		t.Fatalf("a tainted write to an own app: %+v", d)
	}
	ents := mustEntities(t, s, in)
	for u, e := range s.actions {
		if got, ok := (requestEntities{ents, s.actions}).Get(u); !ok || !got.Equal(e) {
			t.Fatalf("the request's entity map lacks %s", u)
		}
		if _, ok := ents[u]; ok {
			t.Fatalf("a request copies %s", u)
		}
	}
	dec, _ := cedar.Authorize(s.ps, ents, cedar.Request{Principal: uid("Agent", "a"), Action: uid("Action", "file.write"),
		Resource: uid("Path", in.Resource.ID), Context: record(in.Ctx, false)}) // the request's own entities alone
	if dec != cedar.Allow {
		t.Fatal("cedar-go found tainted-ask with no action entities: this test no longer shows why they are needed")
	}
}

// TestChains: Read, Safe and SideEffect ops pass once per member and the strictest wins; ownership is the executor's,
// so no ancestor blocks the executor on its own items; Coordination ops pass for the executor alone. The 2-agent and
// 3-agent cases are §5.1's golden set. A chain must be 1 to 6 human: and agent: members ending with the executor, with
// hop+1 agents.
func TestChains(t *testing.T) {
	s, custom := mustLoad(t, ""), mustLoad(t, `@id("parent-only") forbid(principal == Agentbox::Agent::"p", action, resource);`)
	two, three := []string{"agent:p", "agent:a"}, []string{"agent:g", "agent:p", "agent:a"}
	for _, ch := range [][]string{two, three, chain3} {
		c := cleanCtx(t, ch)
		for _, x := range []struct {
			op string
			r  Resource
		}{{"app.logs", app("a/web", "a", false)}, {"app.restart", app("a/web", "a", false)}, {"memory.read", memScope("agent/a")}, {"bus.inbox.read", inbox("a")}} {
			want(t, x.op+" by the child", s.Authorize(goldenInput(t, x.op, ch, c, x.r)), Run, ops.Code{}, "", "")
		}
		if d := s.Authorize(goldenInput(t, "file.write", ch, tainted(t, ch, false), variants("Path")[0].r)); d.Outcome != Ask {
			t.Errorf("%v: a tainted file.write by the child: %+v", ch, d)
		}
		want(t, "the parent's app", s.Authorize(goldenInput(t, "app.status", ch, c, app("p/web", "p", false))), Deny, ops.NotFoundOrNotOwned, "", "")
		want(t, "the parent's scope", s.Authorize(goldenInput(t, "memory.read", ch, c, memScope("agent/p"))), Deny, ops.NotFoundOrNotOwned, "", "")
		want(t, "a tainted bound own-scope write", s.Authorize(goldenInput(t, "memory.write", ch, tainted(t, ch, true), memScope("agent/a"))), Run, ops.Code{}, "", "")
		// a forbid on the parent blocks the child's Read, Safe and SideEffect ops, never its Coordination ops
		want(t, "a parent's block", custom.Authorize(goldenInput(t, "system.info", ch, c, host)), Deny, ops.DeniedPolicy, "", "cedar.chain")
		want(t, "a parent's block on a push", custom.Authorize(goldenInput(t, "repo.push", ch, c, Resource{Type: "Repo", ID: "a/r"})), Deny, ops.DeniedPolicy, "", "cedar.chain")
		want(t, "a parent's block on a send", custom.Authorize(goldenInput(t, "bus.task.send", ch, c, Resource{Type: "Agent", ID: "o", Attrs: map[string]any{"skills": []string{}}})),
			Run, ops.Code{}, "", "")
	}
	// the human's pass is one more member: a tainted side effect asks in it too
	if d := s.Authorize(goldenInput(t, "repo.push", chain2, tainted(t, chain2, false), Resource{Type: "Repo", ID: "a/r"})); d.Outcome != Ask || !strings.HasPrefix(d.Diag, "agent:a ") {
		t.Errorf("a tainted push: %+v, want the executor's ask in Diag", d)
	}
	six := []string{"human:h", "agent:a1", "agent:a2", "agent:a3", "agent:a4", "agent:a"}
	want(t, "six members", s.Authorize(goldenInput(t, "system.info", six, mustCtx(t, false, false, false, false, 4, 1, "a"), host)), Run, ops.Code{}, "", "")
	// each refused by the input check alone: the hop matches the chain's agents, but for the hop case
	for name, ch := range map[string][]string{
		"no chain":                     nil,
		"seven members":                {"human:h", "human:i", "agent:a1", "agent:a2", "agent:a3", "agent:a4", "agent:a"},
		"not ending with the agent":    {"agent:a", "human:h"},
		"another executor":             {"agent:b"},
		"an ancestor task id":          {"task_00000000000000000000000000", "agent:a"},
		"an upper-case agent":          {"agent:A", "agent:a"},
		"an upper-case human":          {"human:Root", "agent:a"},
		"no kind":                      {"a", "agent:a"},
		"a root member":                {"root:x", "agent:a"},
		"a hop the chain doesn't have": {"agent:p", "agent:a"},
	} {
		hop := min(max(hopOf(ch), 0), 4)
		if name == "a hop the chain doesn't have" {
			hop = 0
		}
		d := s.Authorize(goldenInput(t, "system.info", ch, mustCtx(t, false, false, false, false, hop, 1, "a"), host))
		if want(t, name, d, Deny, ops.PolicyError, "", ""); !strings.HasPrefix(d.Diag, "input: ") {
			t.Errorf("%s: %q is not the input check's", name, d.Diag)
		}
	}
}

// TestDenyCodes: each code Authorize returns, and the first that matches: POLICY_ERROR, then no permit in the
// executor's pass, hop-limit, memory-procedural-never, any other forbid, an ancestor's block. Then the ask causes, and
// Diag's bounds.
func TestDenyCodes(t *testing.T) {
	s := mustLoad(t, "")
	custom := mustLoad(t, `@id("no-push") forbid(principal, action == Agentbox::Action::"repo.push", resource);
@id("no-parent-push") forbid(principal == Agentbox::Agent::"p", action == Agentbox::Action::"repo.merge", resource);
@id("no-other-status") forbid(principal, action == Agentbox::Action::"app.status", resource is Agentbox::App) when { resource.owner == Agentbox::Agent::"o" };
@id("no-sends") forbid(principal, action == Agentbox::Action::"bus.task.send", resource);
@id("no-memory-writes") forbid(principal, action == Agentbox::Action::"memory.write", resource);
@id("ask-disk") forbid(principal, action == Agentbox::Action::"disk.usage", resource) unless { context.approved };
@id("ask-lease") forbid(principal, action == Agentbox::Action::"bus.lease.acquire", resource) unless { context.approved };
@id("no-batch") forbid(principal, action == Agentbox::Action::"ask.batch", resource);
@id("no-quote") forbid(principal, action == Agentbox::Action::"ask.quote", resource);`)
	c1, c3 := cleanCtx(t, chain1), cleanCtx(t, chain3)
	repo, other := Resource{Type: "Repo", ID: "a/r"}, app("o/web", "o", false)
	for name, x := range map[string]struct {
		s    *Set
		in   Input
		code ops.Code
		what string
		rule string
	}{
		"an unknown op":              {s, goldenInput(t, "repo.delete", chain1, c1, host), ops.PolicyError, "", ""},
		"an admin op":                {s, goldenInput(t, "policy.set", chain1, c1, host), ops.PolicyError, "", ""},
		"an unmarked Ctx":            {s, goldenInput(t, "system.info", chain1, ops.Ctx{Executor: "a"}, host), ops.PolicyError, "", ""},
		"a resource type off the op": {s, goldenInput(t, "app.status", chain1, c1, host), ops.PolicyError, "", ""},
		"a Human-only op":            {s, goldenInput(t, "os.update", chain2, cleanCtx(t, chain2), host), ops.PolicyError, "", ""},
		"an entity off the schema":   {s, goldenInput(t, "app.status", chain1, c1, Resource{Type: "App", ID: "a/web"}), ops.PolicyError, "", ""},
		"an owner of the wrong type": {s, goldenInput(t, "app.status", chain1, c1, Resource{Type: "App", ID: "a/web",
			Attrs: map[string]any{"owner": "a", "manifestChanged": false, "exposureChanged": false}}), ops.PolicyError, "", ""},
		"an attribute the schema lacks": {s, goldenInput(t, "app.status", chain1, c1, Resource{Type: "App", ID: "a/web",
			Attrs: map[string]any{"owner": agent("a"), "manifestChanged": false, "exposureChanged": false, "admin": true}}), ops.PolicyError, "", ""},
		"no permit":                 {s, goldenInput(t, "app.status", chain1, c1, other), ops.NotFoundOrNotOwned, "", ""},
		"no permit beside a forbid": {custom, goldenInput(t, "app.status", chain1, c1, other), ops.NotFoundOrNotOwned, "", ""},
		"hop-limit": {s, goldenInput(t, "bus.task.send", []string{"agent:a1", "agent:a2", "agent:a3", "agent:a4", "agent:a"},
			mustCtx(t, false, false, false, false, 4, 1, "a"), variants("Agent")[1].r), ops.BusRefused, "hop", "cedar.hop-limit"},
		"hop-limit beside a custom forbid": {custom, goldenInput(t, "bus.task.send", []string{"agent:a1", "agent:a2", "agent:a3", "agent:a4", "agent:a"},
			mustCtx(t, false, false, false, false, 4, 1, "a"), variants("Agent")[1].r), ops.BusRefused, "hop", "cedar.hop-limit"},
		"memory-procedural-never": {s, goldenInput(t, "memory.write", chain1, c1, memScope("procedural")), ops.DeniedPolicy, "", "cedar.memory-procedural-never"},
		"memory-procedural-never beside a custom forbid": {custom, goldenInput(t, "memory.write", chain3, c3, memScope("procedural")), ops.DeniedPolicy, "",
			"cedar.memory-procedural-never"},
		"a custom forbid": {custom, goldenInput(t, "repo.push", chain1, c1, repo), ops.DeniedPolicy, "", "cedar.custom"},
		"a custom forbid on the executor and its parent": {custom, goldenInput(t, "repo.push", chain3, c3, repo), ops.DeniedPolicy, "", "cedar.custom"},
		"a forbid on the parent alone":                   {custom, goldenInput(t, "repo.merge", chain3, c3, repo), ops.DeniedPolicy, "", "cedar.chain"},
		"a custom forbid on a send":                      {custom, goldenInput(t, "bus.task.send", chain1, c1, variants("Agent")[1].r), ops.DeniedPolicy, "", "cedar.custom"},
		"a Read ask":                                     {custom, goldenInput(t, "disk.usage", chain3, c3, host), ops.DeniedPolicy, "", "cedar.custom"},
		"a Coordination ask":                             {custom, goldenInput(t, "bus.lease.acquire", chain3, c3, variants("Lease")[0].r), ops.DeniedPolicy, "", "cedar.custom"},
		"a human forbid on ask.batch":                    {custom, goldenInput(t, "ask.batch", chain2, cleanCtx(t, chain2), host), ops.DeniedPolicy, "", "cedar.custom"},
		"a human forbid on ask.quote":                    {custom, goldenInput(t, "ask.quote", chain2, cleanCtx(t, chain2), host), ops.DeniedPolicy, "", "cedar.custom"},
	} {
		d := x.s.Authorize(x.in)
		want(t, name, d, Deny, x.code, x.what, x.rule)
		if name == "a resource type off the op" && !strings.HasPrefix(d.Diag, "input: resource type") {
			t.Errorf("%s: %q is not the input check's", name, d.Diag)
		}
		if d.Diag == "" || d.Cause != "" {
			t.Errorf("%s: Diag %q, Cause %q", name, d.Diag, d.Cause)
		}
	}
	// POLICY_ERROR before no permit: a broken context in a request no permit allows
	in := goldenInput(t, "app.status", chain1, c1, other)
	if d := s.decide(ops.Op{Name: "app.status", Group: ops.GRead}, in, mustEntities(t, s, in), drop(in.Ctx, "tainted")); d.Code != ops.PolicyError {
		t.Errorf("a context with no tainted, no permit: %+v", d)
	}
	for _, c := range []struct {
		ctx   ops.Ctx
		cause string
	}{
		{mustCtx(t, false, true, false, true, 0, 0, "a"), "tainted"},
		{mustCtx(t, false, false, false, true, 0, 0, "a"), "spend"},
		{mustCtx(t, false, false, false, true, 0, -5, "a"), "spend"},
		{mustCtx(t, false, false, false, true, 0, 1, "a"), "review"},
		{c1, "review"}, // no own-app permit for a missing app
	} {
		r := app("a/web", "a", false)
		if c.ctx == c1 {
			r = MissingApp("a/web")
		}
		if d := s.Authorize(goldenInput(t, "app.deploy", chain1, c.ctx, r)); d.Outcome != Ask || d.Cause != c.cause || d.Code != (ops.Code{}) {
			t.Errorf("%+v: %+v, want an ask for %s", c.ctx, d, c.cause)
		}
	}
	// Authorize owns approved: a Ctx that says approved still asks
	if d := s.Authorize(goldenInput(t, "repo.push", chain1, mustCtx(t, true, true, false, false, 0, 1, "a"), repo)); d.Outcome != Ask {
		t.Errorf("approved=true from the caller: %+v", d)
	}
	// Diag: printable ASCII, at most MaxDiag bytes, whatever the ids and messages hold
	long := Resource{Type: "Path", ID: "a/\x1b[2J" + strings.Repeat("\u00e9\u202e", 2000), Attrs: map[string]any{"path": 1.5}}
	d := s.Authorize(goldenInput(t, "file.write", chain1, c1, long))
	if d.Code != ops.PolicyError || len(d.Diag) != MaxDiag || strings.ContainsFunc(d.Diag, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		t.Errorf("a hostile id: %d-byte Diag %q", len(d.Diag), d.Diag[:min(len(d.Diag), 80)])
	}
}

func mustEntities(t testing.TB, s *Set, in Input) types.EntityMap {
	t.Helper()
	ents, err := s.entities(in)
	if err != nil {
		t.Fatal(err)
	}
	return ents
}

// drop is a context function with key removed and add's keys added.
func drop(c ops.Ctx, key string, add ...string) func(bool) types.Record {
	return func(approved bool) types.Record {
		m := record(c, approved).Map()
		delete(m, types.String(key))
		for _, k := range add {
			m[types.String(k)] = types.Boolean(true)
		}
		return types.NewRecord(m)
	}
}

// TestContextKeys (PLAN-G11): a context with no tainted, no workspaceBound, the misspelled taintd or an extra key is
// POLICY_ERROR. cedar-go alone skips tainted-ask on the missing key, and the tainted write would run.
func TestContextKeys(t *testing.T) {
	s := mustLoad(t, "")
	in := goldenInput(t, "file.write", chain2, tainted(t, chain2, false), variants("Path")[0].r)
	o, _ := ops.Lookup(in.Op)
	ents := mustEntities(t, s, in)
	if d := s.decide(o, in, ents, func(a bool) types.Record { return record(in.Ctx, a) }); d.Outcome != Ask {
		t.Fatalf("the whole context: %+v", d)
	}
	for name, f := range map[string]func(bool) types.Record{
		"no tainted":        drop(in.Ctx, "tainted"),
		"no workspaceBound": drop(in.Ctx, "workspaceBound"),
		"taintd":            drop(in.Ctx, "tainted", "taintd"),
		"an extra key":      drop(in.Ctx, "", "approvedByHuman"),
	} {
		if d := s.decide(o, in, ents, f); d.Outcome != Deny || d.Code != ops.PolicyError || !strings.Contains(d.Diag, "request: context") {
			t.Errorf("%s: %+v", name, d)
		}
	}
	dec, dg := cedar.Authorize(s.ps, requestEntities{ents, s.actions}, cedar.Request{Principal: uid("Agent", "a"), Action: uid("Action", "file.write"),
		Resource: uid("Path", in.Resource.ID), Context: drop(in.Ctx, "tainted")(false)})
	if dec != cedar.Allow || len(dg.Errors) == 0 {
		t.Fatalf("cedar-go: %v, %d errors; this test no longer shows the fail-open it guards", dec, len(dg.Errors))
	}
}

// TestMissingEntity (PLAN-G11): an entity map with no Repo, no principal or no Path App is POLICY_ERROR. cedar-go
// alone skips memory-procedural-never on a missing scope, and the procedural write would be signable.
func TestMissingEntity(t *testing.T) {
	s := mustLoad(t, "")
	path := variants("Path")[0].r
	for name, x := range map[string]struct {
		in   Input
		gone types.EntityUID
	}{
		"no Repo":     {goldenInput(t, "repo.push", chain2, cleanCtx(t, chain2), Resource{Type: "Repo", ID: "a/r"}), uid("Repo", "a/r")},
		"no executor": {goldenInput(t, "repo.push", chain2, cleanCtx(t, chain2), Resource{Type: "Repo", ID: "a/r"}), uid("Agent", "a")},
		"no human":    {goldenInput(t, "repo.push", chain2, cleanCtx(t, chain2), Resource{Type: "Repo", ID: "a/r"}), uid("Human", "h")},
		"no parent":   {goldenInput(t, "system.info", chain3, cleanCtx(t, chain3), host), uid("Agent", "p")},
		"no Path App": {goldenInput(t, "file.write", chain1, cleanCtx(t, chain1), path), uid("App", "a/web")},
		"no Inbox":    {goldenInput(t, "bus.inbox.read", chain1, cleanCtx(t, chain1), inbox("a")), uid("Inbox", "a")},
		"no scope":    {goldenInput(t, "memory.write", chain1, cleanCtx(t, chain1), memScope("procedural")), uid("MemoryScope", "procedural")},
	} {
		o, _ := ops.Lookup(x.in.Op)
		ents := mustEntities(t, s, x.in)
		if d := s.decide(o, x.in, ents, func(a bool) types.Record { return record(x.in.Ctx, a) }); d.Outcome == Deny && d.Code == ops.PolicyError {
			t.Fatalf("%s: POLICY_ERROR before the entity is gone: %+v", name, d)
		}
		if _, ok := ents[x.gone]; !ok {
			t.Fatalf("%s: the map has no %s", name, x.gone)
		}
		delete(ents, x.gone)
		if d := s.decide(o, x.in, ents, func(a bool) types.Record { return record(x.in.Ctx, a) }); d.Code != ops.PolicyError || !strings.Contains(d.Diag, "no entity") {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// a Path's App named but not in the map: file-own-app's evaluation errors, and cedar-go would skip it
	byRef := srvPath("/srv/web/x", Resource{})
	byRef.Attrs["app"] = Ref{"App", "a/web"}
	if d := s.Authorize(goldenInput(t, "file.write", chain1, cleanCtx(t, chain1), byRef)); d.Code != ops.PolicyError || !strings.Contains(d.Diag, "policy file-own-app") {
		t.Errorf("a Path App by reference only: %+v", d)
	}
	in := goldenInput(t, "memory.write", chain1, cleanCtx(t, chain1), memScope("procedural"))
	ents := mustEntities(t, s, in)
	delete(ents, uid("MemoryScope", "procedural"))
	if dec, dg := cedar.Authorize(s.ps, requestEntities{ents, s.actions}, cedar.Request{Principal: uid("Agent", "a"), Action: uid("Action", "memory.write"),
		Resource: uid("MemoryScope", "procedural"), Context: record(in.Ctx, true)}); dec != cedar.Allow || len(dg.Errors) == 0 {
		t.Fatalf("cedar-go: %v, %d errors; this test no longer shows the fail-open it guards", dec, len(dg.Errors))
	}
}

// TestBoundContext (B-G1): while tainted, an own-scope memory.write runs with workspaceBound and asks without it or
// with riskEscalated; workspaceBound leaves every other scope and op an ask.
func TestBoundContext(t *testing.T) {
	s := mustLoad(t, "")
	for _, ch := range [][]string{chain1, chain2, chain3} {
		hop := hopOf(ch)
		bound, unbound := tainted(t, ch, true), tainted(t, ch, false)
		risky := mustCtx(t, false, true, true, true, hop, 1000, "a")
		own := memScope("agent/a")
		want(t, "bound", s.Authorize(goldenInput(t, "memory.write", ch, bound, own)), Run, ops.Code{}, "", "")
		for name, c := range map[string]ops.Ctx{"unbound": unbound, "bound and riskEscalated": risky} {
			if d := s.Authorize(goldenInput(t, "memory.write", ch, c, own)); d.Outcome != Ask || d.Cause != "tainted" {
				t.Errorf("%v %s: %+v", ch, name, d)
			}
		}
		for name, x := range map[string]struct {
			op string
			r  Resource
		}{
			"a project scope":         {"memory.write", memScope("project/x")},
			"another agent's scope":   {"memory.write", memScope("agent/o")},
			"file.write":              {"file.write", variants("Path")[0].r},
			"repo.push":               {"repo.push", Resource{Type: "Repo", ID: "a/r"}},
			"workspace.restore":       {"workspace.restore", Resource{Type: "WorkspaceSnap", ID: "a/s"}},
			"app.deploy":              {"app.deploy", app("a/web", "a", false)},
			"memory.forget elsewhere": {"memory.forget", memScope("project/x")},
		} {
			if d := s.Authorize(goldenInput(t, x.op, ch, bound, x.r)); d.Outcome != Ask {
				t.Errorf("%v %s with workspaceBound: %+v, want Ask", ch, name, d)
			}
		}
	}
}

// TestBoundDiff (B-G2): over every action, chain and golden resource, with tainted set, the stricter of each floor
// outcome F and Cedar's is the same for workspaceBound true and false, except own-scope memory.write and
// memory.forget, where the binding runs.
func TestBoundDiff(t *testing.T) {
	floors := []Decision{{Outcome: Run}, {Outcome: Ask, Cause: "tainted"}, {Outcome: Deny, Code: ops.FloorNever, What: "never_available"}}
	n, bound := 0, 0
	for _, s := range []*Set{mustLoad(t, ""), mustLoad(t, goldenCustom)} {
		for _, o := range cedarOps() {
			for _, typ := range o.Resource {
				for _, v := range variants(typ) {
					for _, ch := range goldenChains {
						for _, risk := range []bool{false, true} {
							for _, budget := range []int64{0, 1000} {
								f := s.Authorize(goldenInput(t, o.Name, ch, mustCtx(t, false, true, false, risk, hopOf(ch), budget, "a"), v.r))
								b := s.Authorize(goldenInput(t, o.Name, ch, mustCtx(t, false, true, true, risk, hopOf(ch), budget, "a"), v.r))
								own := (o.Name == "memory.write" || o.Name == "memory.forget") && v.name == "own"
								for _, fl := range floors {
									n++
									x, y := agentVisible(Strictest(fl, f)), agentVisible(Strictest(fl, b))
									switch {
									case own && fl.Outcome == Run && !risk && budget > 0:
										if x.Outcome != Ask || y.Outcome != Run {
											t.Errorf("%s %v own scope: unbound %+v, bound %+v; want Ask and Run", o.Name, ch, x, y)
										}
										bound++
									case !own && x != y:
										t.Errorf("%s %v %s:%s risk=%v budget=%d floor %s: unbound %+v, bound %+v", o.Name, ch, typ, v.name, risk, budget, fl.Outcome, x, y)
									}
								}
							}
						}
					}
				}
			}
		}
	}
	if bound != 2*2*len(goldenChains) || n < 10000 {
		t.Fatalf("%d comparisons, %d bound runs", n, bound)
	}
}

// TestNoExistenceBit: a forbid on agent o's item tells agent a nothing. a's request on o's item gets the answer it gets
// on a missing item, with or without the forbid, because no permit beats a forbid; and the builder names only a's own
// owned items.
func TestNoExistenceBit(t *testing.T) {
	base := mustLoad(t, "")
	forbid := mustLoad(t, `@id("hide-o") forbid(principal, action, resource is Agentbox::Task) when { resource has executor && resource.executor == Agentbox::Agent::"o" };
@id("hide-o-app") forbid(principal, action, resource is Agentbox::App) when { resource.owner == Agentbox::Agent::"o" };
@id("hide-o-scope") forbid(principal, action, resource is Agentbox::MemoryScope) when { resource has owner && resource.owner == Agentbox::Agent::"o" };
@id("hide-o-lease") forbid(principal, action, resource is Agentbox::Lease) when { resource has holder && resource.holder == Agentbox::Agent::"o" };
@id("hide-o-inbox") forbid(principal, action, resource is Agentbox::Inbox) when { resource.owner == Agentbox::Agent::"o" };`)
	others := map[string][2]Resource{ // o's item, and the missing one
		"Task":        {variants("Task")[3].r, task("task_other", nil)},
		"App":         {app("o/web", "o", false), MissingApp("o/web")},
		"MemoryScope": {memScope("agent/o"), memScope("agent/zz")},
		"Lease":       {variants("Lease")[2].r, Resource{Type: "Lease", ID: "repo:x:main"}},
		"Inbox":       {inbox("o"), inbox("zz")},
	}
	checked := 0
	for _, o := range cedarOps() {
		// a side effect names an owned item by the executor's id, and acquire's Lease never has a holder: see below
		pair, ok := others[o.Resource[0]]
		if !ok || o.Group == ops.GSideEffect || o.Name == "bus.lease.acquire" {
			continue
		}
		for _, ch := range goldenChains {
			for _, cn := range ctxNames {
				c := goldenCtx(t, cn, hopOf(ch))
				missing := agentVisible(base.Authorize(goldenInput(t, o.Name, ch, c, pair[1])))
				for _, s := range []*Set{base, forbid} {
					checked++
					if got := agentVisible(s.Authorize(goldenInput(t, o.Name, ch, c, pair[0]))); got != missing {
						t.Errorf("%s %v %s on o's item: %+v; on a missing one %+v", o.Name, ch, cn, got, missing)
					}
				}
			}
		}
	}
	if checked < 400 {
		t.Fatalf("%d checks", checked)
	}
	for _, op := range []string{"app.deploy", "app.status", "repo.push", "workspace.restore", "bus.lease.release", "file.write"} {
		o, _ := ops.Lookup(op)
		rs, err := ResourcesFor(op, map[string]any{o.ResourceFrom: "o/web"}, "a", nil)
		if op == "file.write" {
			rs, err = ResourcesFor(op, map[string]any{"path": "/srv/web/x"}, "a", nil)
		}
		if err != nil || !strings.HasPrefix(rs[0].ID, "a/") {
			t.Errorf("%s: %+v, %v; want an id under a/", op, rs, err)
		}
	}
	if rs, err := ResourcesFor("bus.lease.acquire", map[string]any{"resource": "repo:x:main", "ttlMs": 1}, "a", nil); err != nil || len(rs[0].Attrs) != 0 {
		t.Errorf("acquire: %+v, %v; want a Lease with no holder", rs, err)
	}
}

// TestSyntheticTask: a bus task id with no row is a Task with no executor, skill or originator, which the schema takes,
// so get, claim, update and cancel miss on it exactly as on another agent's task.
func TestSyntheticTask(t *testing.T) {
	s := mustLoad(t, "")
	for _, op := range []string{"bus.task.get", "bus.task.claim", "bus.task.update", "bus.task.cancel"} {
		rs, err := ResourcesFor(op, map[string]any{"taskId": "task_01J00000000000000000000000"}, "a", []string{"go"})
		if err != nil || len(rs) != 1 || rs[0].Type != "Task" || rs[0].ID != "task_01J00000000000000000000000" || len(rs[0].Attrs) != 0 {
			t.Fatalf("%s: %+v, %v", op, rs, err)
		}
		for _, ch := range goldenChains {
			c := cleanCtx(t, ch)
			miss := s.Authorize(Input{Op: op, Chain: ch, Ctx: c, Skills: []string{"go"}, Resource: rs[0]})
			want(t, op+" on a missing task", miss, Deny, ops.NotFoundOrNotOwned, "", "")
			other := variants("Task")[3].r
			if d := s.Authorize(goldenInput(t, op, ch, c, other)); agentVisible(d) != agentVisible(miss) {
				t.Errorf("%s: another agent's task %+v, a missing one %+v", op, d, miss)
			}
		}
	}
}

// TestCapability: a bus task's claim and update need the delegation capability for that task and its executor, except a
// claim from the skills board; without one they miss. Other ops ignore a Delegation. A cancel is one of them: it belongs to
// the agent that sent the task, and misses for everybody else (#957).
func TestCapability(t *testing.T) {
	s := mustLoad(t, "")
	c := cleanCtx(t, chain3)
	own := task("task_own", map[string]any{"executor": agent("a"), "originatorAgent": agent("p")})
	sent := task("task_sent", map[string]any{"executor": agent("o"), "originatorAgent": agent("a")})
	others := task("task_others", map[string]any{"executor": agent("o"), "originatorAgent": agent("p")})
	human := task("task_human", map[string]any{"executor": agent("a"), "originatorHuman": Ref{Type: "Human", ID: "boxadmin"}})
	board := task("task_board", map[string]any{"skill": "go"})
	cap := func(id, ex string) *Delegation { return &Delegation{Task: id, Executor: ex} }
	for _, x := range []struct {
		name, op string
		r        Resource
		d        *Delegation
		skills   []string
		out      Outcome
	}{
		{"claim", "bus.task.claim", own, cap("task_own", "a"), nil, Run},
		{"claim with none", "bus.task.claim", own, nil, nil, Deny},
		{"claim with another task's", "bus.task.claim", own, cap("task_sent", "a"), nil, Deny},
		{"claim with another executor's", "bus.task.claim", own, cap("task_own", "o"), nil, Deny},
		{"update", "bus.task.update", own, cap("task_own", "a"), nil, Run},
		{"update with none", "bus.task.update", own, nil, nil, Deny},
		{"cancel by the originator", "bus.task.cancel", sent, nil, nil, Run},
		{"cancel ignores one", "bus.task.cancel", sent, cap("task_x", "a"), nil, Run},
		{"cancel by the executor", "bus.task.cancel", own, cap("task_own", "a"), nil, Deny},
		{"cancel of another agent's task", "bus.task.cancel", others, nil, nil, Deny},
		{"cancel of the agent's task that a person started", "bus.task.cancel", human, nil, nil, Deny},
		{"cancel of a task that isn't there", "bus.task.cancel", task("task_none", nil), nil, nil, Deny},
		{"a board claim", "bus.task.claim", board, nil, []string{"go"}, Run},
		{"a board claim without the skill", "bus.task.claim", board, nil, []string{"rust"}, Deny},
		{"a board update", "bus.task.update", board, nil, []string{"go"}, Deny},
		{"a board cancel", "bus.task.cancel", board, nil, []string{"go"}, Deny},
		{"get needs none", "bus.task.get", own, nil, nil, Run},
		{"get ignores one", "bus.task.get", own, cap("task_x", "o"), nil, Run},
	} {
		d := s.Authorize(Input{Op: x.op, Chain: chain3, Ctx: c, Skills: x.skills, Resource: x.r, Delegation: x.d})
		if d.Outcome != x.out || x.out == Deny && d.Code != ops.NotFoundOrNotOwned {
			t.Errorf("%s: %+v, want %s", x.name, d, x.out)
		}
	}
	send := Input{Op: "bus.task.send", Chain: chain3, Ctx: c, Resource: variants("Agent")[1].r}
	with := send
	with.Delegation = cap("task_own", "a")
	if a, b := s.Authorize(send), s.Authorize(with); a != b || a.Outcome != Run {
		t.Errorf("bus.task.send: %+v without a Delegation, %+v with one", a, b)
	}
}
