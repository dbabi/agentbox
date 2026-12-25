package policy

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"agentbox/internal/ops"
)

// TestResourcesFor: each Cedar op's resources from its registry entry and args, every one of which Authorize takes;
// and each arg the builder refuses.
func TestResourcesFor(t *testing.T) {
	s := mustLoad(t, "")
	hostR := []Resource{host}
	// #746: every named app is the executor's own, with both changed flags, so a forbid on a changed manifest holds for
	// it and app-identical never runs a deploy; the missing app of the strict test hook has no owner
	if a := OwnApp("a/web", "a"); !reflect.DeepEqual(a, Resource{Type: "App", ID: "a/web",
		Attrs: map[string]any{"owner": Ref{"Agent", "a"}, "manifestChanged": true, "exposureChanged": true}}) {
		t.Fatalf("an own app: %+v", a)
	}
	if a := MissingApp("a/web"); !reflect.DeepEqual(a, Resource{Type: "App", ID: "a/web",
		Attrs: map[string]any{"owner": Ref{"Agent", ""}, "manifestChanged": true, "exposureChanged": true}}) {
		t.Fatalf("the missing app: %+v", a)
	}
	pkg := func(n string) Resource { return Resource{Type: "Package", ID: n, Attrs: map[string]any{"name": n}} }
	cases := map[string]struct {
		args map[string]any
		want []Resource
	}{
		"app.deploy":          {map[string]any{"app": "web", "context": "."}, []Resource{OwnApp("a/web", "a")}},
		"app.logs":            {map[string]any{"app": "web"}, []Resource{OwnApp("a/web", "a")}},
		"app.remove":          {map[string]any{"app": "web"}, []Resource{OwnApp("a/web", "a")}},
		"app.restart":         {map[string]any{"app": "web"}, []Resource{OwnApp("a/web", "a")}},
		"app.rollback":        {map[string]any{"app": "web", "imageDigest": "sha256:x"}, []Resource{OwnApp("a/web", "a")}},
		"app.start":           {map[string]any{"app": "web"}, []Resource{OwnApp("a/web", "a")}},
		"app.status":          {map[string]any{"app": "web"}, []Resource{OwnApp("a/web", "a")}},
		"app.stop":            {map[string]any{"app": "web"}, []Resource{OwnApp("a/web", "a")}},
		"ask.batch":           {map[string]any{"shape": "push+pr", "ops": []any{}}, hostR},
		"ask.quote":           {map[string]any{"ops": []any{}}, hostR},
		"ask.status":          {map[string]any{}, hostR},
		"bus.agents.list":     {nil, hostR},
		"bus.inbox.ack":       {map[string]any{"messageId": "msg_x"}, []Resource{inbox("a")}},
		"bus.inbox.read":      {map[string]any{}, []Resource{inbox("a")}},
		"bus.lease.acquire":   {map[string]any{"resource": "repo:x:main", "ttlMs": json.Number("1000")}, []Resource{{Type: "Lease", ID: "repo:x:main"}}},
		"bus.lease.heartbeat": {map[string]any{"resource": "repo:x:main"}, []Resource{{Type: "Lease", ID: "a/repo:x:main"}}},
		"bus.lease.release":   {map[string]any{"resource": "repo:x:main"}, []Resource{{Type: "Lease", ID: "a/repo:x:main"}}},
		"bus.message.send":    {map[string]any{"to": "o", "parts": []any{}}, []Resource{inbox("o")}},
		"bus.task.cancel":     {map[string]any{"taskId": "task_1"}, []Resource{{Type: "Task", ID: "task_1"}}},
		"bus.task.claim":      {map[string]any{"taskId": "task_1"}, []Resource{{Type: "Task", ID: "task_1"}}},
		"bus.task.get":        {map[string]any{"taskId": "task_1"}, []Resource{{Type: "Task", ID: "task_1"}}},
		"bus.task.send":       {map[string]any{"to": "o", "message": map[string]any{}}, []Resource{{Type: "Agent", ID: "o", Attrs: map[string]any{"skills": []string(nil)}}}},
		"bus.task.update":     {map[string]any{"taskId": "task_1", "state": "working"}, []Resource{{Type: "Task", ID: "task_1"}}},
		"disk.usage":          {nil, hostR},
		"file.write":          {map[string]any{"path": "/srv/web/a/b", "content": "x"}, []Resource{srvPath("/srv/web/a/b", OwnApp("a/web", "a"))}},
		"gh.issue.comment":    {map[string]any{"remote": "gh", "number": json.Number("1"), "body": "x"}, []Resource{{Type: "Repo", ID: "a/gh"}}},
		"gh.issue.read":       {map[string]any{"remote": "gh", "number": json.Number("1")}, hostR},
		"gh.pr.comment":       {map[string]any{"remote": "gh", "number": json.Number("1"), "body": "x"}, []Resource{{Type: "Repo", ID: "a/gh"}}},
		"gh.pr.create":        {map[string]any{"remote": "gh"}, []Resource{{Type: "Repo", ID: "a/gh"}}},
		"gh.pr.read":          {map[string]any{"remote": "gh", "number": json.Number("1")}, hostR},
		"memory.read":         {map[string]any{"scope": "agent/o"}, []Resource{memScope("agent/o")}},
		"memory.write":        {map[string]any{"scope": "project/x-1"}, []Resource{{Type: "MemoryScope", ID: "project/x-1", Attrs: map[string]any{"kind": "project"}}}},
		"net.allow_domain":    {map[string]any{"host": "example.com", "port": json.Number("443"), "reason": "x"}, []Resource{{Type: "Domain", ID: "example.com"}}},
		"os.generations":      {nil, hostR},
		// #736: a pinned version is no part of the package Cedar sees, so a forbid by name holds for curl=8.14.1-2 too
		"os.pkg.install":        {map[string]any{"packages": []any{"curl=8.14.1-2", "jq"}}, []Resource{pkg("curl"), pkg("jq")}},
		"os.pkg.remove":         {map[string]any{"packages": []any{"curl"}}, []Resource{pkg("curl")}},
		"os.rollback":           {map[string]any{"gen": json.Number("7")}, []Resource{{Type: "Generation", ID: "7"}}},
		"os.unit.disable":       {map[string]any{"unit": "x.service"}, []Resource{{Type: "Unit", ID: "x.service", Attrs: map[string]any{"name": "x.service"}}}},
		"os.unit.enable":        {map[string]any{"unit": "x.service"}, []Resource{{Type: "Unit", ID: "x.service", Attrs: map[string]any{"name": "x.service"}}}},
		"os.update":             {nil, hostR},
		"pkg.search":            {map[string]any{"query": "x"}, hostR},
		"repo.create":           {map[string]any{"name": "x"}, hostR},
		"repo.merge":            {map[string]any{"p": "x", "srcOid": "1", "dstOid": "2"}, []Resource{{Type: "Repo", ID: "a/x"}}},
		"repo.push":             {map[string]any{"remote": "gh", "ref": "r", "oid": "1"}, []Resource{{Type: "Repo", ID: "a/gh"}}},
		"system.info":           {nil, hostR},
		"workbench.add_package": {map[string]any{"packages": []any{"curl"}}, []Resource{pkg("curl")}},
		"workspace.restore":     {map[string]any{"id": "snap_1"}, []Resource{{Type: "WorkspaceSnap", ID: "a/snap_1"}}},
		"workspace.snapshot":    {nil, hostR},
	}
	for _, o := range cedarOps() {
		c, ok := cases[o.Name]
		if o.Name == "memory.forget" {
			continue // its scope is its fact's: an error below
		}
		if !ok {
			t.Errorf("%s: no case", o.Name)
			continue
		}
		delete(cases, o.Name)
		got, err := ResourcesFor(o.Name, c.args, "a", []string{"go"})
		if err != nil || !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, %v\nwant %+v", o.Name, got, err, c.want)
			continue
		}
		for _, r := range got {
			chain := chain2
			if o.Human {
				continue // os.update: no agent may ask
			}
			if d := s.Authorize(Input{Op: o.Name, Chain: chain, Ctx: cleanCtx(t, chain), Skills: []string{"go"}, Resource: r}); d.Code == ops.PolicyError {
				t.Errorf("%s %+v: %+v", o.Name, r, d)
			}
		}
	}
	for n := range cases {
		t.Errorf("%s: a case for no Cedar op", n)
	}
	for _, x := range []struct {
		op   string
		args map[string]any
		want Resource
	}{
		{"bus.task.send", map[string]any{"skills": []any{"go"}, "message": map[string]any{}}, Resource{Type: "Agent", ID: "", Attrs: map[string]any{"skills": []string(nil)}}},
		{"bus.task.send", map[string]any{"to": "a", "message": map[string]any{}}, Resource{Type: "Agent", ID: "a", Attrs: map[string]any{"skills": []string{"go"}}}},
		{"memory.read", map[string]any{"scope": "procedural"}, Resource{Type: "MemoryScope", ID: "procedural", Attrs: map[string]any{"kind": "procedural"}}},
		{"memory.write", map[string]any{"scope": "agent/a"}, Resource{Type: "MemoryScope", ID: "agent/a", Attrs: map[string]any{"kind": "agent", "owner": agent("a")}}},
		{"os.rollback", map[string]any{"gen": int64(12)}, Resource{Type: "Generation", ID: "12"}},
		{"os.rollback", map[string]any{"gen": 3}, Resource{Type: "Generation", ID: "3"}},
		{"file.write", map[string]any{"path": "/srv/web/x"}, srvPath("/srv/web/x", OwnApp("a/web", "a"))},
		// an app only under a clean /srv/<app>/
		{"file.write", map[string]any{"path": "/srv/web"}, srvPath("/srv/web", Resource{})},
		{"file.write", map[string]any{"path": "/srv/web/"}, srvPath("/srv/web/", Resource{})},
		{"file.write", map[string]any{"path": "/srv/web/../o/x"}, srvPath("/srv/web/../o/x", Resource{})},
		{"file.write", map[string]any{"path": "/srv//web/x"}, srvPath("/srv//web/x", Resource{})},
		{"file.write", map[string]any{"path": "/srv/./web/x"}, srvPath("/srv/./web/x", Resource{})},
		{"file.write", map[string]any{"path": "/srv/Web/x"}, srvPath("/srv/Web/x", Resource{})},
		{"file.write", map[string]any{"path": "srv/web/x"}, srvPath("srv/web/x", Resource{})},
		{"file.write", map[string]any{"path": "/etc/passwd"}, srvPath("/etc/passwd", Resource{})},
	} {
		got, err := ResourcesFor(x.op, x.args, "a", []string{"go"})
		if err != nil || len(got) != 1 || !reflect.DeepEqual(got[0], x.want) {
			t.Errorf("%s %v: %+v, %v\nwant %+v", x.op, x.args, got, err, x.want)
		}
	}
	for _, x := range []struct {
		op   string
		args map[string]any
		want string
	}{
		{"repo.delete", nil, "no Cedar action"},
		{"policy.set", nil, "no Cedar action"},
		{"app.status", map[string]any{}, "app is not a string"},
		{"app.status", map[string]any{"app": 1}, "app is not a string"},
		{"os.pkg.install", map[string]any{"packages": []any{}}, "not a list of packages"},
		{"os.pkg.install", map[string]any{"packages": "curl"}, "not a list of packages"},
		{"os.pkg.install", map[string]any{"packages": []any{"curl", 1}}, "a package that is not a string"},
		{"os.rollback", map[string]any{"gen": json.Number("1.5")}, "is not an integer"},
		{"os.rollback", map[string]any{"gen": "7"}, "not an integer"},
		{"memory.write", map[string]any{"scope": "agent/"}, "is not agent/<name>"},
		{"memory.write", map[string]any{"scope": "agent/A"}, "is not agent/<name>"},
		{"memory.write", map[string]any{"scope": "agent/a/b"}, "is not agent/<name>"},
		{"memory.write", map[string]any{"scope": "project/../agent/o"}, "is not agent/<name>"},
		{"memory.write", map[string]any{"scope": "procedural/x"}, "is not agent/<name>"},
		{"memory.read", map[string]any{"scope": "session/x"}, "is not agent/<name>"},
		{"memory.forget", map[string]any{"factId": "fact_1"}, "needs agentboxd's fact lookup"},
	} {
		if got, err := ResourcesFor(x.op, x.args, "a", nil); err == nil || got != nil || !strings.Contains(err.Error(), x.want) {
			t.Errorf("%s %v: %+v, %v; want an error with %q", x.op, x.args, got, err, x.want)
		}
	}
	for _, ex := range []string{"", "A", "agent:a", "a/b"} {
		if got, err := ResourcesFor("app.status", map[string]any{"app": "web"}, ex, nil); err == nil || got != nil || !strings.Contains(err.Error(), "not an agent name") {
			t.Errorf("executor %q: %+v, %v", ex, got, err)
		}
	}
}

// #949: memory.read takes exactly the scopes that Cedar gets a resource for: one that only its args took would be a
// POLICY_ERROR, and one that they refuse without need could never be read.
func TestScopeKind(t *testing.T) {
	o, _ := ops.Lookup("memory.read")
	taken := 0
	scopes := []string{"", "human", "procedural", "procedural/", "procedural/x", "agent", "agent/", "agent/a", "agent/a-1", "agent/A", "agent/1a", "agent/a/b",
		"agent/" + strings.Repeat("a", 32), "agent/" + strings.Repeat("a", 33), "project", "project/", "project/x", "project/X_1.y-z", "project/.", "project/..",
		"project/.x", "project/-x", "project/x/y", "project/" + strings.Repeat("p", 64), "project/" + strings.Repeat("p", 65), "session/x", "agent/a\n", " agent/a"}
	for _, s := range scopes {
		args := map[string]any{"scope": s}
		raw, _ := json.Marshal(args)
		_, bad := o.ValidateArgs(raw)
		_, err := ResourcesFor("memory.read", args, "a", nil)
		if (bad == nil) != (err == nil) {
			t.Errorf("scope %q: its args %v, its resource %v", s, bad, err)
		}
		if err == nil {
			taken++
		}
	}
	if taken < 6 || taken == len(scopes) {
		t.Errorf("%d of %d scopes are taken: this test compares nothing", taken, len(scopes))
	}
}

// TestStrictest: Deny over Ask over Run, POLICY_ERROR over any other Deny, the first of equals; nothing, or an unknown
// outcome, is POLICY_ERROR.
func TestStrictest(t *testing.T) {
	run, ask, review := Decision{Outcome: Run}, Decision{Outcome: Ask, Cause: "tainted"}, Decision{Outcome: Ask, Cause: "review"}
	miss, custom := deny(ops.NotFoundOrNotOwned, "", "", "x"), deny(ops.DeniedPolicy, "", "cedar.custom", "y")
	perr := policyError("z")
	for _, c := range []struct {
		in   []Decision
		want Decision
	}{
		{[]Decision{run}, run},
		{[]Decision{run, run}, run},
		{[]Decision{run, ask, review}, ask},
		{[]Decision{review, ask}, review},
		{[]Decision{ask, miss, custom}, miss},
		{[]Decision{custom, miss}, custom},
		{[]Decision{miss, perr, custom}, perr},
		{[]Decision{run, ask, perr}, perr},
	} {
		if got := Strictest(c.in...); got != c.want {
			t.Errorf("Strictest(%+v) = %+v, want %+v", c.in, got, c.want)
		}
	}
	for _, in := range [][]Decision{nil, {{}}, {run, {Outcome: "maybe\x1b"}}} {
		if got := Strictest(in...); got.Outcome != Deny || got.Code != ops.PolicyError || strings.ContainsRune(got.Diag, 0x1b) {
			t.Errorf("Strictest(%+v) = %+v", in, got)
		}
	}
	// #348: Failed is agentboxd's POLICY_ERROR when it can't build the input, its why cleaned as Authorize's Diag, and
	// Strictest keeps it over every other Deny
	f := Failed("resources: scope \"\x1b[2J" + strings.Repeat("é", MaxDiag) + "\"")
	if f.Outcome != Deny || f.Code != ops.PolicyError || f.Rule != "" || f.Cause != "" || len(f.Diag) != MaxDiag ||
		!strings.HasPrefix(f.Diag, `resources: scope "?[2J??`) || Strictest(custom, f, miss) != f {
		t.Errorf("Failed: %+v", f)
	}
}

// #746: every app a request names is the executor's own, so the default set runs a clean task's reads and Safe ops on
// it and its write under /srv/<app>/, and asks for every deploy, remove and rollback: both changed flags are set, so
// app-identical never runs one. Another agent's app of the name and a missing one are the same App, so Cedar's answer
// can't tell them apart; rootd's resolver answers a name the executor has no app of. The strict hook's missing app
// keeps the old answers: no permit, so a read or Safe op is NOT_FOUND_OR_NOT_OWNED and a write asks.
func TestOwnApps(t *testing.T) {
	s := mustLoad(t, "")
	c := cleanCtx(t, chain2)
	decide := func(op string, args map[string]any, missing bool) Decision {
		t.Helper()
		rs, err := ResourcesFor(op, args, "a", nil)
		if err != nil || len(rs) != 1 {
			t.Fatalf("%s: %v %v", op, rs, err)
		}
		r := rs[0]
		if missing {
			if r.Type == "App" {
				r = MissingApp(r.ID)
			} else if app, ok := r.Attrs["app"].(Resource); ok {
				r.Attrs["app"] = MissingApp(app.ID)
			}
		}
		return s.Authorize(Input{Op: op, Chain: chain2, Ctx: c, Resource: r})
	}
	for _, x := range []struct {
		op         string
		args       map[string]any
		own, miss  Outcome
		missedCode ops.Code
	}{
		{"app.status", map[string]any{"app": "web"}, Run, Deny, ops.NotFoundOrNotOwned},
		{"app.logs", map[string]any{"app": "web"}, Run, Deny, ops.NotFoundOrNotOwned},
		{"app.start", map[string]any{"app": "web"}, Run, Deny, ops.NotFoundOrNotOwned},
		{"app.stop", map[string]any{"app": "web"}, Run, Deny, ops.NotFoundOrNotOwned},
		{"app.restart", map[string]any{"app": "web"}, Run, Deny, ops.NotFoundOrNotOwned},
		{"app.deploy", map[string]any{"app": "web", "context": "."}, Ask, Ask, ops.Code{}},
		{"app.remove", map[string]any{"app": "web"}, Ask, Ask, ops.Code{}},
		{"app.rollback", map[string]any{"app": "web", "imageDigest": "x"}, Ask, Ask, ops.Code{}},
		{"file.write", map[string]any{"path": "/srv/web/x", "content": "c"}, Run, Ask, ops.Code{}},
		{"file.write", map[string]any{"path": "/srv/other/x", "content": "c"}, Run, Ask, ops.Code{}},
	} {
		if d := decide(x.op, x.args, false); d.Outcome != x.own {
			t.Errorf("%s %v on the executor's own app: %+v, want %s", x.op, x.args, d, x.own)
		}
		if d := decide(x.op, x.args, true); d.Outcome != x.miss || d.Code != x.missedCode {
			t.Errorf("%s %v on the missing app: %+v, want %s %s", x.op, x.args, d, x.miss, x.missedCode)
		}
	}
	// a tainted task's write to its own app still asks: the taint forbid holds whatever the owner
	rs, _ := ResourcesFor("file.write", map[string]any{"path": "/srv/web/x", "content": "c"}, "a", nil)
	if d := s.Authorize(Input{Op: "file.write", Chain: chain2, Ctx: tainted(t, chain2, false), Resource: rs[0]}); d.Outcome != Ask || d.Cause != "tainted" {
		t.Errorf("a tainted write to its own app: %+v", d)
	}
}
