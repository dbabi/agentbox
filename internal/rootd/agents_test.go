package rootd

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/rootd/accounts"
)

// #480: agent.remove has agentbox-keys book the agent's spend to <name>#<N> once the OS half has stopped its tasks, so a
// new agent of the name starts its day share with nothing spent. agent add of the name asks again, for a removal whose
// call failed; a keys failure fails neither.
func TestAgentRetireSpend(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	var calls []string
	keysErr := errors.New("connect: connection refused")
	s.applyOS = func() error { calls = append(calls, "os"); return nil }
	s.tasks.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if svc != "keys" {
			return map[string]any{"ok": true}, nil
		}
		calls = append(calls, svc+" "+jsonOf(req))
		return map[string]any{"ok": keysErr == nil}, keysErr
	}
	const retire = `keys {"agent":"claude","call":"agent.retire","n":1}`
	revoke := `keys {"call":"revoke","task":"` + g.task + `"}`
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true || !slices.Equal(calls, []string{"os", revoke, retire}) {
		t.Fatalf("remove with agentbox-keys down: %v, calls %q", rep, calls)
	}
	calls = nil // and keys is still down
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 2 ||
		!slices.Equal(calls, []string{retire, "os"}) {
		t.Fatalf("add claude again: %v, calls %q", rep, calls)
	}
}

// #1014: rootd asks agentbox-git and agentboxd to clean up after a removed agent until each one has: at its start, with the
// agent's old number, and never again after that. agentbox status says so meanwhile. What a rootd killed in agent.remove left
// running ends first. An agent.add of the name asks too, makes no agent before both have done it, and leaves the rest to rootd's
// next rounds. No agent.add runs during a call, and while the quota fence is up rootd asks and stops nothing.
func TestAgentCleanup(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	var asked []string // and each stop of a task
	down := map[string]error{}
	ask := func(svc string, req map[string]any) (map[string]any, error) {
		asked = append(asked, fmt.Sprint(svc, " ", req["agent"], "#", req["n"]))
		if s.agentOpMu.TryLock() {
			s.agentOpMu.Unlock()
			t.Errorf("%s is asked while an agent.add could take the name", svc)
		}
		return map[string]any{"ok": down[svc] == nil}, down[svc]
	}
	s.tasks.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if svc == "gate" && req["call"] == "agent.retire" {
			return ask(svc, req)
		}
		if svc == "keys" && req["call"] == "revoke" {
			asked = append(asked, "stop")
			s.fenced.Store(true) // the stop took so long that the quota fence came up
		}
		return map[string]any{"ok": true}, nil
	}
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "agent.retire" {
			return ask("git", m)
		}
		return g.fakeGit(m)
	}
	start := func(want ...string) { // rootd's, as far as its first round
		t.Helper()
		asked = nil
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		s.cleanupLoop(ctx)
		if !slices.Equal(asked, want) {
			t.Errorf("rootd's start asks %q, want %q", asked, want)
		}
	}
	status := func(want string) {
		t.Helper()
		st := s.cleanupStatus()
		if got := regexp.MustCompile(`removed 20[0-9-]{8}T[0-9:]{8}Z`).ReplaceAllString(fmt.Sprint(st), "removed @"); got != want {
			t.Errorf("agentbox status: %s\nwant %s", got, want)
		}
	}
	status("map[]")
	start()

	down["gate"], down["git"] = errors.New("memory.db is damaged"), errors.New("connect: connection refused")
	if _, _, err := s.retire("claude"); err != nil { // as far as a rootd got that was killed then: its task still runs
		t.Fatal(err)
	}
	const (
		gitRow, gateRow = "the git service has not confirmed that its repos are moved away", "agentboxd has not confirmed that its facts and messages are deleted"
		again           = "; rootd keeps trying"
	)
	status("map[claude#1:removed @, but " + gitRow + ", and " + gateRow + again + "]")
	s.fenced.Store(true)
	start()
	s.fenced.Store(false)
	start("stop")
	s.fenced.Store(false)
	start("git claude#1", "gate claude#1")
	delete(down, "git")
	start("git claude#1", "gate claude#1")
	status("map[claude#1:removed @, but " + gateRow + again + "]")
	start("gate claude#1")
	delete(down, "gate")
	start("gate claude#1")
	status("map[]")
	start()

	// an agent.add that fails there leaves what isn't done to the next rounds, also when no row was there before
	down["git"] = errors.New("no room")
	refused := func(want string) {
		t.Helper()
		if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), want) {
			t.Fatalf("add claude: %v, want %q", rep, want)
		}
		if _, err := accounts.Lookup(s.db, "claude"); !errors.Is(err, accounts.ErrNotFound) {
			t.Fatalf("a refused add made claude: %v", err)
		}
	}
	refused("no room")
	status("map[claude#1:removed @, but " + gitRow + again + "]")
	delete(down, "git")
	start("git claude#1")
	status("map[]")
	if _, err := s.db.Exec(`CREATE TRIGGER stuck BEFORE DELETE ON agent_cleanup BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	refused("disk full") // rootd would ask again for a row that stays, and then take what the new agent has
	if _, err := s.db.Exec(`DROP TRIGGER stuck`); err != nil {
		t.Fatal(err)
	}
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 2 {
		t.Fatalf("add claude again: %v", rep)
	}
	status("map[]")
	start()

	// a second agent of the name, whose removal fails in the git service alone. The add of a third does what is left
	down["git"], s.removed, asked = errors.New("no room"), make(chan struct{}, 1), nil
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != false || !slices.Equal(asked, []string{"git claude#2", "gate claude#2"}) || len(s.removed) != 1 {
		t.Fatalf("remove: %v, asked %q, %d word to the loop", rep, asked, len(s.removed))
	}
	status("map[claude#2:removed @, but " + gitRow + again + "]")
	old, err := s.cleanups()
	if err != nil || len(old) != 1 {
		t.Fatalf("the rows: %v %v", old, err)
	}
	asked = nil
	if err := s.cleanupRow(old[0]); err == nil || !slices.Equal(asked, []string{"git claude#2"}) {
		t.Errorf("its row alone: asked %q, %v", asked, err)
	}
	delete(down, "git")
	start("git claude#2")
	asked = nil
	if err := s.cleanupRow(old[0]); err != nil || asked != nil {
		t.Errorf("a round that read the row before it went: asked %q, %v", asked, err)
	}
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 3 {
		t.Fatalf("add claude a third time: %v", rep)
	}
	asked = nil // a round that read its rows before this add asks nothing more: the name is the new agent's
	if err := s.cleanupRow(old[0]); err != nil || asked != nil {
		t.Errorf("a round that began before the add: asked %q, %v", asked, err)
	}
	// rows of a rootd that had this table, before a rollback to one that hasn't: that one added the new agent, and asked both
	if _, err := s.db.Exec(`INSERT INTO agent_cleanup VALUES(1, 'git'), (2, 'gate')`); err != nil {
		t.Fatal(err)
	}
	start()
	status("map[]")
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true { // the loop hasn't read its first word yet
		t.Fatalf("remove: %v", rep)
	}
	status("map[]")
	start()
	if _, err := s.db.Exec(`DROP TABLE agent_cleanup`); err != nil {
		t.Fatal(err)
	}
	if st := s.cleanupStatus(); len(st) != 1 || st["error"] == "" {
		t.Errorf("a list that can't be read: %v", st)
	}
}

// #1014: how often rootd asks: at its start, after a minute, then each time after twice as long, up to a day. A removal
// starts that from the minute again.
func TestCleanupLoop(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		_, aerr := accounts.Add(db, "claude", 0, time.Now())
		_, rerr := accounts.Retire(db, "claude", time.Now(), nil)
		_, err = db.Exec(`INSERT INTO agent_cleanup VALUES(1, 'gate')`)
		must(t, aerr, rerr, err)
		var at []int // minutes
		t0 := time.Now()
		s := &server{db: db, removed: make(chan struct{}, 1), tasks: &tasks{db: db, cfg: TaskConfig{Svc: func(string, map[string]any) (map[string]any, error) {
			at = append(at, int(time.Since(t0)/time.Minute))
			return nil, ErrNoSvc
		}}}}
		ctx, cancel := context.WithCancel(t.Context())
		go s.cleanupLoop(ctx)
		time.Sleep(4 * day)
		synctest.Wait()
		if want := []int{0, 1, 3, 7, 15, 31, 63, 127, 255, 511, 1023, 2047, 2047 + 1440, 2047 + 2*1440}; !slices.Equal(at, want) {
			t.Errorf("asked after %v minutes, want %v", at, want)
		}
		at, t0 = nil, time.Now()
		s.removed <- struct{}{}
		time.Sleep(8 * time.Minute)
		cancel()
		synctest.Wait()
		if want := []int{1, 3, 7}; !slices.Equal(at, want) {
			t.Errorf("asked %v minutes after a removal, want %v", at, want)
		}
	})
}

// #1013: what a removed agent sent to other agents ends with it, before agentbox-keys books its spend: it would go on with
// the day share and the allowlist of the next agent of the name. agent.add ends what the removal couldn't, and makes no agent
// while it can't. During each stop agentMu is free, as the start that the stop waits for may wait for it, and no other agent.add
// or agent.remove runs or holds it. A removal that fails there still leaves the day shares to the agents that are left.
func TestAgentRemoveEndsSentWork(t *testing.T) {
	g, dir := agentRig(t)
	s := g.s
	var calls []string
	during := func() {} // in each stop
	g.budgets(t, "keys.day_cap_cents = 1000\n")
	s.cfg.Shares = filepath.Join(dir, "day-shares.json")
	s.applyOS = func() error { calls = append(calls, "os"); return nil }
	s.tasks.cfg.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		if svc != "keys" {
			return map[string]any{"ok": true}, nil
		}
		if req["call"] == "agent.retire" {
			calls = append(calls, fmt.Sprint("retire ", req["agent"], "#", req["n"]))
			return map[string]any{"ok": true}, nil
		}
		calls = append(calls, fmt.Sprint(req["call"], " ", req["task"]))
		if s.agentMu.TryLock() {
			s.agentMu.Unlock()
		} else {
			t.Errorf("%s with agentMu held", calls[len(calls)-1])
		}
		if s.agentOpMu.TryLock() {
			s.agentOpMu.Unlock()
			t.Errorf("%s while another agent.add could run", calls[len(calls)-1])
		}
		during()
		return map[string]any{"ok": true}, nil
	}
	if rep := agentCall(s, "agent.add", "codex"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 2 {
		t.Fatalf("add codex: %v", rep)
	}
	calls = nil
	row := func(agent, parent string, chain ...string) string {
		t.Helper()
		id := ids.New(ids.Task)
		if _, err := s.db.Exec(`INSERT INTO task_registry(task, parent, agent, uid, chain, origin, trace, deadline, asks_budget)
			VALUES(?,nullif(?,''),?,70009,?,'daemon',?,?,0)`, id, parent, agent, jsonOf(chain), ids.New(ids.Trace), time.Now().Add(time.Hour).UnixMilli()); err != nil {
			t.Fatal(err)
		}
		return id
	}
	child := row("codex", g.task, "agent:claude", "agent:codex")
	grandchild := row("helper", child, "agent:claude", "agent:codex", "agent:helper")
	left := row("codex", ids.New(ids.Task), "human:ann", "agent:claude", "agent:codex") // its parent's stop left it running
	other := row("codex", "", "agent:codex")
	person := row("codex", "", "human:claude", "agent:codex")
	ends := func(want ...string) {
		t.Helper()
		var got []string
		for _, id := range []string{g.task, child, grandchild, left, other, person} {
			var why string
			if err := s.db.QueryRow(`SELECT coalesce(end_reason, 'live') FROM task_registry WHERE task=?`, id).Scan(&why); err != nil {
				t.Fatal(err)
			}
			got = append(got, why)
		}
		if !slices.Equal(got, want) {
			t.Errorf("the tasks: %q, want %q", got, want)
		}
	}
	if _, err := s.db.Exec(`CREATE TRIGGER stuck BEFORE UPDATE OF ended_at ON task_registry BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	stuck := "work of claude#1 still runs: task " + g.task + ": registry"
	tried := []string{"revoke " + g.task, "revoke " + child, "revoke " + grandchild} // also what runs below it
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), stuck) ||
		!slices.Equal(calls, append([]string{"os"}, tried...)) {
		t.Fatalf("a removal whose stop fails: %v, calls %q", rep, calls)
	}
	if left, err := s.cleanups(); err != nil || len(left) != 2 {
		t.Errorf("its repos moved or its facts went while its work still ran: %v %v", left, err)
	}
	s.cleanupAgain() // a round of cleanupLoop, whose stops fail too
	if left, err := s.cleanups(); err != nil || len(left) != 2 {
		t.Errorf("a round moved its repos or had its facts deleted while its work still ran: %v %v", left, err)
	}
	if sh, err := budgets.ReadShares(s.cfg.Shares); err != nil || !maps.Equal(sh.Agents, map[string]int64{"codex": 1000}) {
		t.Errorf("the day shares after it: %+v %v", sh, err)
	}
	calls = nil
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), stuck) ||
		!slices.Equal(calls, tried) {
		t.Fatalf("an add whose stop fails: %v, calls %q", rep, calls)
	}
	if _, err := accounts.Lookup(s.db, "claude"); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("a refused add made claude: %v", err)
	}
	ends("live", "live", "live", "live", "live", "live")
	if _, err := s.db.Exec(`DROP TRIGGER stuck`); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 3 ||
		!slices.Equal(calls, []string{"revoke " + g.task, "revoke " + child, "revoke " + grandchild, "revoke " + left, "retire claude#1", "os"}) {
		t.Fatalf("an add once the stop works: %v, calls %q", rep, calls)
	}
	ends("failed", "parent_stopped", "parent_stopped", "parent_stopped", "live", "live")

	// a removal that stops the work itself, and an agent.add that waits for it without agentMu, which the removal takes back
	sent := row("codex", "", "agent:claude", "agent:codex")
	calls = nil
	reps := map[string]chan reply{"agent.remove claude": make(chan reply, 1), "agent.add helper": make(chan reply, 1)}
	call := func(op, name string) { reps[op+" "+name] <- agentCall(s, op, name) }
	during = func() {
		go call("agent.add", "helper")
		for range 50 { // 50 ms
			time.Sleep(time.Millisecond)
			if !s.agentMu.TryLock() {
				t.Error("the agent.add holds agentMu while it waits")
				return
			}
			s.agentMu.Unlock()
		}
	}
	go call("agent.remove", "claude")
	for op, c := range reps {
		select {
		case rep := <-c:
			if rep["ok"] != true {
				t.Errorf("%s: %v", op, rep)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("%s hangs", op)
		}
	}
	if want := []string{"os", "revoke " + sent, "retire claude#3", "os"}; !slices.Equal(calls, want) {
		t.Errorf("calls %q, want %q", calls, want)
	}
}

// #480, #763: rootd counts an agent's reads of the hour, and its asks and quotes of 24 h, per agent N, not per name. A new
// agent of a removed agent's name, added within the hour, starts with none of them: its first read and its first ask are
// not refused at the caps the old agent reached, and its own quotes up to the line raise its recon alerts, which the old
// agent's alerts of that hour don't hold back.
func TestAgentReAddCounts(t *testing.T) {
	g, dir := agentRig(t)
	s := g.s
	s.cfg.Shares = filepath.Join(dir, "day-shares.json")
	g.budgets(t, "git.gh_reads_hour = 1\nask.agent_24h = 2\nask.agent_recon_items_24h = 8\nask.recon_items = 8\n")
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "gh.read" {
			return map[string]any{"ok": true, "outputs": map[string]any{"issue": map[string]any{"number": 7}}}, nil
		}
		return g.fakeGit(m)
	}
	args := map[string]any{"remote": "origin", "number": 7}
	recon := func() []string {
		g.mu.Lock()
		defer g.mu.Unlock()
		return slices.DeleteFunc(slices.Clone(g.alerts), func(a string) bool { return !strings.Contains(a, "quote recon") })
	}
	const alert = "agentbox: quote recon: agent claude quoted 8 items, 0 denied, in 24 h"
	reach := func(who string, alerts int) { // every cap, one step at a time
		if rep := g.op("gh.issue.read", args); rep["ok"] != true {
			t.Fatalf("%s's first read of the hour: %v", who, rep)
		}
		if d := denialOf(t, "gh.issue.read", args, g.op("gh.issue.read", args)); d.Code != "CAP_REACHED" {
			t.Fatalf("%s's second: %s", who, d.JSON())
		}
		for n, want := range []string{"NEEDS_SIGNATURE", "NEEDS_SIGNATURE", "ASK_CAP"} {
			if d := g.comment(t, g.task, n+1); d.Code != want {
				t.Fatalf("%s's ask %d of 2 in 24 h: %s, want %s", who, n+1, d.JSON(), want)
			}
		}
		g.quoted(t, g.task, eight(7))
		if a := recon(); len(a) != alerts {
			t.Fatalf("%s's first 7 quotes: alerts %q", who, a)
		}
		g.quoted(t, g.task, eight(1))
		if a := recon(); len(a) != alerts+1 || a[alerts] != alert {
			t.Fatalf("%s's 8 quotes: alerts %q, want one more: %q", who, a, alert)
		}
		s.db.Exec(`UPDATE task_registry SET asks_created=0 WHERE task=?`, g.task) // the end of a task that only quoted has its own alert
		s.quoteEnded(g.task)
		if a := recon(); len(a) != alerts+2 || !strings.Contains(a[alerts+1], "task "+g.task+" (agent claude) quoted 8 items") {
			t.Fatalf("%s's task ended with 8 quotes and no ask: alerts %q", who, a)
		}
	}
	reach("claude", 0)
	for _, op := range []string{"agent.remove", "agent.add"} {
		if rep := agentCall(s, op, "claude"); rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
	}
	// the new claude (N 2, uid 70002), with a task and a remote of its own
	g.task = ids.New(ids.Task)
	if _, err := s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,'claude',70002,'["human:boxadmin","agent:claude"]','admin:y',?,?,?,3)`, g.task, ids.New(ids.Trace),
		time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO remotes VALUES('origin','app','claude','https://github.com/acme/app','R_1','private',1)`); err != nil {
		t.Fatal(err)
	}
	reach("the new claude", 2)
}

// #402: cache.purge holds agentMu from its agent lookup to its RESULT. An agent.remove sent while the purge's INTENT
// waits for its ACK runs after the purge, so the purge never re-makes the stores of an agent the removal tore down. A
// purge after the removal finds no active agent and makes nothing.
func TestCachePurgeBesideRemove(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	var made []bool // at each EnsureStore: is the agent still active
	s.store = func(a accounts.Agent, _ uint64) error {
		_, err := accounts.Lookup(s.db, a.Name)
		made = append(made, err == nil)
		return nil
	}
	s.recreateCache = func(a accounts.Agent) error { return s.store(a, 0) } // the proxy is stopped: rootd re-makes the store
	in, out := make(chan struct{}), make(chan struct{})
	audit := s.audit
	s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" && r["name"] == "cache.purge" {
			close(in)
			<-out
		}
		return audit(r)
	}
	purged, removed := make(chan reply, 1), make(chan reply, 1)
	go func() { purged <- s.cachePurge(request{Agent: "claude"}) }()
	<-in
	go func() { removed <- agentCall(s, "agent.remove", "claude") }()
	select {
	case rep := <-removed:
		close(out)
		<-purged
		t.Fatalf("agent.remove ran while cache.purge waited for its INTENT's ACK: %v; active at each store call: %v", rep, made)
	case <-time.After(200 * time.Millisecond): // the removal waits for the purge
	}
	close(out)
	if rep := <-purged; rep["ok"] != true {
		t.Fatalf("purge: %v", rep)
	}
	if rep := <-removed; rep["ok"] != true {
		t.Fatalf("remove: %v", rep)
	}
	if !slices.Equal(made, []bool{true}) {
		t.Fatalf("active at each store call: %v", made)
	}
	if rep := s.cachePurge(request{Agent: "claude"}); rep["ok"] != false || len(made) != 1 {
		t.Fatalf("a purge after the removal: %v, active at each store call: %v", rep, made)
	}
}

// #471: agent.remove ends the agent's cache alert window. A new agent of the name sends its first cache alert to ntfy at
// once, with only its own count, not the old agent's.
func TestAgentReAddCacheAlert(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	var alerts []string
	s.cfg.Alert = func(title, msg string) error { alerts = append(alerts, msg); return nil }
	for range 2 { // the second waits, counted, for the next alert of the window
		s.cacheAlert(request{Agent: "claude", Reason: "sum_mismatch"})
	}
	for _, op := range []string{"agent.remove", "agent.add"} {
		if rep := agentCall(s, op, "claude"); rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
	}
	s.cacheAlert(request{Agent: "claude", Reason: "blob_corrupt"})
	if want := []string{"agent claude: sum_mismatch 1 (details in audit)", "agent claude: blob_corrupt 1 (details in audit)"}; !slices.Equal(alerts, want) {
		t.Fatalf("ntfy alerts %q, want %q", alerts, want)
	}
}

// #657: on a box that never had an egress list, control/egress doesn't exist. agent add of a removed agent's name
// still gets a new N, then and at every later add: a missing dir holds no list for a power cut to bring back.
func TestAgentReAddNoEgressDir(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	if err := os.RemoveAll(s.cfg.EgressDir); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 3} {
		if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true {
			t.Fatalf("remove: %v", rep)
		}
		if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != n {
			t.Fatalf("add claude again, with no egress dir: %v", rep)
		}
	}
}
