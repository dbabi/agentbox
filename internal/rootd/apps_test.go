package rootd

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"agentbox/internal/apprun"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// testApp gives agent its app name, as the AGENTBOX_TEST_APPS hook does on a test box (#746): the agent's ids row
// first, unless it has one, then the app's rows, stopped. The rigs' tasks run as uid 70001, so the agent is N 1.
func testApp(t *testing.T, db *sql.DB, agent, name string) accounts.App {
	t.Helper()
	o, err := accounts.Add(db, agent, 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	a, err := accounts.Alloc(tx, o.N, agent, name)
	if err == nil {
		_, err = tx.Exec(`UPDATE apps SET state='stopped' WHERE m=?`, a.M)
	}
	if err != nil || tx.Commit() != nil {
		t.Fatalf("%s's app %s: %v", agent, name, err)
	}
	a.State = "stopped"
	return a
}

// otherApp gives another agent than the rig's claude its app.
func otherApp(t *testing.T, g *gitRig, agent, app string) accounts.App {
	t.Helper()
	a := testApp(t, g.s.db, agent, app)
	if o, _ := accounts.Lookup(g.s.db, agent); o.N == 1 {
		t.Fatalf("%s is N 1, the rig's claude", agent)
	}
	return a
}

// #746: app.status is rootd's own read of the caller's app row, with no INTENT: its seven agentbox-written fields,
// the optional ones once they are set, and no M, uid or port, so app M=1 and app M=7 give the same bytes. The app
// resolves in the caller's namespace only: another agent's app of the name and a missing one get one
// NOT_FOUND_OR_NOT_OWNED, byte for byte but the id, 200 ms or more after the request, and so does a retired app.
// Cedar's Deny refuses it as it refuses any op, another policy set is BUSY, and a Cedar Ask for a read is a lie
// refused FLOOR_NEVER.
func TestAppStatus(t *testing.T) {
	sig, miss := sigFloor, missFloor // floor.go's floors, before newGitRig zeroes them
	h1, h2, h3 := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	// status is claude's app.status of its app a in a rig where a is app M, with the same row values in every rig
	status := func(m int) []byte {
		t.Helper()
		g := newGitRig(t) // claude's a is M 1, its claude M 2
		if m > 1 {
			for i := 3; i < m; i++ {
				otherApp(t, g, "codex", fmt.Sprint("x", i))
			}
			g.s.db.Exec(`UPDATE ids SET state='retired' WHERE kind='app' AND n=1`)
			g.s.db.Exec(`UPDATE apps SET state='retired' WHERE m=1`)
			if a := testApp(t, g.s.db, "claude", "a"); a.M != m {
				t.Fatalf("claude's a is M %d, want %d", a.M, m)
			}
		}
		if _, err := g.s.db.Exec(`UPDATE apps SET state='running', image_digest=?, prev_image_digest=?, ctx_digest=?, manifest_hash=?, port=45001,
			exposure='tailnet', egress='["pypi.org:443"]', deployed_at=1800000000000, updated_at=1800000000001 WHERE owner_n=1 AND name='a' AND state!='retired'`,
			h1, h2, h3, h3); err != nil {
			t.Fatal(err)
		}
		rt := withRuntime(t, g.s, g.dir)
		a, _ := accounts.LookupApp(g.s.db, 1, "a")
		rt.setLive(a, apprun.AppUnit(a), true) // its app container runs: the live state is the row's
		before := g.chain()
		rep := g.op("app.status", map[string]any{"app": "a"})
		if rep["ok"] != true || g.chain() != before {
			t.Fatalf("app.status of M %d: %v, audit records %q", m, rep, strings.TrimPrefix(g.chain(), before))
		}
		// the live state, from the cgroups: a running row whose app container ended is failed, and a stopped one whose
		// app container still runs is running
		rt.setLive(a, apprun.AppUnit(a), false)
		if r := g.op("app.status", map[string]any{"app": "a"}); r["result"].(map[string]any)["state"] != "failed" {
			t.Errorf("a running row with no process: %v", r)
		}
		rt.setLive(a, apprun.AppUnit(a), true)
		g.s.db.Exec(`UPDATE apps SET state='stopped' WHERE m=?`, a.M)
		if r := g.op("app.status", map[string]any{"app": "a"}); r["result"].(map[string]any)["state"] != "running" {
			t.Errorf("a stopped row whose container runs: %v", r)
		}
		b, _ := json.Marshal(rep)
		return b
	}
	one, seven := status(1), status(7)
	want := `{"ok":true,"result":{"context":"` + h3 + `","deployedAt":1800000000000,"exposure":"tailnet","image":"` + h1 + `","previous":"` + h2 +
		`","state":"running","updatedAt":1800000000001}}`
	if string(one) != want || string(seven) != want {
		t.Fatalf("app.status of M 1:\n%s\nof M 7:\n%s\nwant\n%s", one, seven, want)
	}
	if !ops.KindApp.Valid("a") {
		t.Fatal("a is no app name")
	}
	// a new app has only its state, exposure and time; its reply passes the in-task check, as the recorder checks
	g := newGitRig(t)
	sigFloor, missFloor = sig, miss
	rep := g.op("app.status", map[string]any{"app": "claude"})
	if r, _ := rep["result"].(map[string]any); rep["ok"] != true || len(r) != 3 || r["state"] != "stopped" || r["exposure"] != "none" || r["updatedAt"] == nil {
		t.Fatalf("a stopped app with no image: %v", rep)
	}
	otherApp(t, g, "codex", "web")
	old := otherApp(t, g, "codex", "old")
	g.s.db.Exec(`UPDATE ids SET state='retired' WHERE kind='app' AND n=?`, old.M)
	g.s.db.Exec(`UPDATE apps SET state='retired' WHERE m=?`, old.M)
	testApp(t, g.s.db, "claude", "gone")
	g.s.db.Exec(`UPDATE ids SET state='retired' WHERE kind='app' AND name='claude/gone'`)
	g.s.db.Exec(`UPDATE apps SET state='retired' WHERE owner_n=1 AND name='gone'`)
	var first string
	for _, name := range []string{"web", "nosuch", "old", "gone"} { // codex's, none, codex's retired, claude's retired
		start := time.Now()
		rep := g.op("app.status", map[string]any{"app": name})
		took := time.Since(start)
		d := denialOf(t, "app.status", map[string]any{"app": name}, rep)
		masked := strings.ReplaceAll(strings.ReplaceAll(string(d.JSON()), d.ID, "dn_ID"), name, "NAME")
		if d.Code != "NOT_FOUND_OR_NOT_OWNED" || d.By != "floor" || took < 200*time.Millisecond {
			t.Errorf("app.status of %s: %s after %v", name, d.JSON(), took)
		}
		if first == "" {
			first = masked
		} else if masked != first {
			t.Errorf("app.status of %s: %s, not the bytes of web's %s", name, masked, first)
		}
	}
	sigFloor, missFloor = 0, 0
	digest := g.s.policy.Load().Digest()
	den := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "app.status", By: "cedar", Rule: "cedar.custom"})
	for _, c := range []struct {
		outcome, cause string
		d              *ops.Denial
		digest, code   string
	}{{"deny", "", &den, digest, "DENIED_POLICY"}, {"run", "", nil, strings.Repeat("0", 64), "BUSY"}, {"ask", "review", nil, digest, "FLOOR_NEVER"}} {
		before := g.chain()
		d := denialOf(t, "app.status", map[string]any{"app": "claude"}, g.cedarOp("app.status", map[string]any{"app": "claude"}, c.outcome, c.cause, c.d, c.digest))
		if d.Code != c.code || strings.Contains(strings.TrimPrefix(g.chain(), before), `"type":"INTENT"`) {
			t.Errorf("app.status of its own app, Cedar %s: %s", c.outcome, d.JSON())
		}
	}
}

// #746: the resolver's app kind, for every app op and file.write's path: the caller's own live app resolves to its
// row; another agent's app of the name, a missing name and a retired app are one NOT_FOUND_OR_NOT_OWNED, the same
// bytes but the id, but for app.deploy, where a miss is a new app with no denial. A new agent of a removed agent's
// name has none of its apps: apps are looked up by the owner's N.
func TestAppResolver(t *testing.T) {
	g := newGitRig(t)
	web := testApp(t, g.s.db, "claude", "web")
	otherApp(t, g, "codex", "theirs")
	gone := testApp(t, g.s.db, "claude", "gone")
	tx, _ := g.s.db.Begin()
	tx.Exec(`UPDATE ids SET state='retired' WHERE kind='app' AND n=?`, gone.M)
	tx.Exec(`UPDATE apps SET state='retired' WHERE m=?`, gone.M)
	tx.Commit()
	row, _ := g.s.liveTask(g.task, "claude", "app.status")
	resolve := func(op string, args map[string]any) (accounts.App, reply) {
		c := &bindCtx{row: row}
		rep := g.s.resolve(c, op, args)
		return c.res.app, rep
	}
	argsOf := func(op, app string) map[string]any {
		switch op {
		case "file.write":
			return map[string]any{"path": "/srv/" + app + "/f", "content": "c"}
		case "app.deploy":
			return map[string]any{"app": app, "context": "."}
		case "app.rollback":
			return map[string]any{"app": app, "imageDigest": strings.Repeat("d", 64)}
		}
		return map[string]any{"app": app}
	}
	for _, op := range []string{"app.deploy", "app.logs", "app.remove", "app.restart", "app.rollback", "app.start", "app.status", "app.stop", "file.write"} {
		if a, rep := resolve(op, argsOf(op, "web")); rep != nil || a.M != web.M || a.Name != "web" || a.Owner != "claude" {
			t.Errorf("%s of claude's web: %+v %v", op, a, rep)
		}
		var first string
		for _, name := range []string{"theirs", "nosuch", "gone"} {
			a, rep := resolve(op, argsOf(op, name))
			if op == "app.deploy" {
				if rep != nil || a.M != 0 {
					t.Errorf("app.deploy of %s, a new app: %+v %v", name, a, rep)
				}
				continue
			}
			d := denialOf(t, op, argsOf(op, name), rep)
			masked := strings.ReplaceAll(strings.ReplaceAll(string(d.JSON()), d.ID, "dn_ID"), name, "NAME")
			if d.Code != "NOT_FOUND_OR_NOT_OWNED" || d.By != "floor" || a.M != 0 {
				t.Errorf("%s of %s: %s", op, name, d.JSON())
			}
			if first == "" {
				first = masked
			} else if masked != first {
				t.Errorf("%s of %s: %s, not theirs' %s", op, name, masked, first)
			}
		}
	}
	// a quote's item with the app left out skips the lookup, which could only refuse
	c := &bindCtx{row: row, quote: true}
	if rep := g.s.resolve(c, "app.start", map[string]any{}); rep != nil || c.res.app.M != 0 {
		t.Errorf("a quote of app.start with no app: %v", rep)
	}
	// claude removed and added again: a new N, with none of the old claude's apps
	if _, err := accounts.Retire(g.s.db, "claude", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if a, err := accounts.Add(g.s.db, "claude", 0, time.Now()); err != nil || a.N == 1 {
		t.Fatalf("claude again: %+v %v", a, err)
	}
	g.s.db.Exec(`UPDATE task_registry SET uid=? WHERE task=?`, 70000+3, g.task) // the new claude's task: N 3, after codex
	row, _ = g.s.liveTask(g.task, "claude", "app.status")
	if _, rep := resolve("app.status", argsOf("app.status", "web")); rep == nil {
		t.Error("the new claude resolves the removed claude's web")
	}
}

// #746: agent.remove's retire retires every live app of the agent in its transaction, with their ids rows, and no other
// agent's; the OS half (reconcile) then takes their accounts down. AGENTBOX_TEST_APPS makes the apps it names, as a
// deploy's Alloc does, at rootd's start for every agent and in each agent.add for the new one, each with its stores in
// the owner's 1/N, then the OS half once; it skips an agent that isn't there and an app that is, and a rerun makes
// nothing.
func TestAppAccountSteps(t *testing.T) {
	g, _ := agentRig(t) // claude: a (M 1), claude (M 2)
	s := g.s
	var steps []string
	s.storeApp = func(a accounts.App, limit uint64) error {
		steps = append(steps, fmt.Sprint("store ", a.User(), " ", a.Owner, " ", limit))
		return nil
	}
	s.applyOS = func() error { steps = append(steps, "os"); return nil }
	s.store = func(a accounts.Agent, limit uint64) error { steps = append(steps, "store ag-"+a.Name); return nil }
	s.cfg.TestApps = []string{"claude/web", "codex/web", "claude/a", "nobody/web"}
	if made := s.testApps("", true); !made || fmt.Sprint(steps) != "[store app-3 claude 0 os]" {
		t.Fatalf("at start: made %v, steps %q", made, steps)
	}
	if a, err := accounts.LookupApp(s.db, 1, "web"); err != nil || a.M != 3 || a.State != "stopped" {
		t.Fatalf("claude's web: %+v %v", a, err)
	}
	steps = nil
	if made := s.testApps("", true); made || len(steps) != 0 {
		t.Fatalf("a rerun: made %v, steps %q", made, steps)
	}
	if rep := s.admin(request{Op: "agent.add", Args: json.RawMessage(`{"name":"codex","diskBytes":67108864}`)}, peer{}); rep["ok"] != true ||
		fmt.Sprint(steps) != "[store ag-codex store app-4 codex 67108864 os]" {
		t.Fatalf("agent.add codex: %v, steps %q", rep, steps)
	}
	codexWeb, _ := accounts.LookupApp(s.db, 2, "web")
	steps = nil
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true || fmt.Sprint(steps) != "[os]" {
		t.Fatalf("agent.remove claude: %v, steps %q", rep, steps)
	}
	all, _ := accounts.ListApps(s.db)
	var states []string
	for _, a := range all {
		states = append(states, fmt.Sprint(a.User(), " ", a.Owner, " ", a.State))
	}
	if got := strings.Join(states, ", "); got != "app-1 claude retired, app-2 claude retired, app-3 claude retired, app-4 codex stopped" {
		t.Fatalf("after agent.remove claude: %s", got)
	}
	var active int
	s.db.QueryRow(`SELECT count(*) FROM ids WHERE kind='app' AND state='active'`).Scan(&active)
	if a, err := accounts.LookupApp(s.db, 2, "web"); err != nil || !reflect.DeepEqual(a, codexWeb) || active != 1 {
		t.Fatalf("codex's web after claude's removal: %+v %v, %d active app ids", a, err, active)
	}
	// the new claude gets the hook's apps again, with new numbers: an M is never reused
	steps = nil
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || fmt.Sprint(steps) != "[store ag-claude store app-5 claude 0 store app-6 claude 0 os]" {
		t.Fatalf("agent.add claude again: %v, steps %q", rep, steps)
	}
	// the account step finds an app's owner by its N, not by its name alone: the removed claude's web is no app of the
	// new claude's, so its stores never get the new claude's limit, and no step runs
	steps = nil
	if err := s.appStep(accounts.App{M: 3, Owner: "claude", OwnerN: 1, Name: "web", State: "retired"}, true); err == nil || len(steps) != 0 {
		t.Errorf("the removed claude's web, with a new claude: %v, steps %q", err, steps)
	}
}
