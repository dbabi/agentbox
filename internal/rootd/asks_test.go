package rootd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/gens"
)

// opIn sends op name with args as task's, agent claude's, as agentboxd forwards it.
func (g *gitRig) opIn(task, name string, args map[string]any) reply {
	b, _ := json.Marshal(args)
	return g.s.taskOp(runOp(g.s, request{Op: "task.op", Name: name, Task: task, Agent: "claude", Args: b}))
}

// taskOf registers a live task of claude's with origin and an ask budget, as task.start does.
func (g *gitRig) taskOf(t *testing.T, origin string, budget int) string {
	t.Helper()
	id := ids.New(ids.Task)
	if _, err := g.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,?,?,?,?,?,?,?,?)`, id, "claude", 70001, `["agent:claude"]`, origin, ids.New(ids.Trace), time.Now().Add(time.Hour).UnixMilli(),
		time.Now().UnixMilli(), budget); err != nil {
		t.Fatal(err)
	}
	return id
}

// comment is gh.pr.comment number n in task, which always asks: its denial, checked as the task's binary checks it.
func (g *gitRig) comment(t *testing.T, task string, n int) ops.Denial {
	t.Helper()
	args := map[string]any{"remote": "origin", "number": n, "body": fmt.Sprint("comment ", n)}
	return denialOf(t, "gh.pr.comment", args, g.opIn(task, "gh.pr.comment", args))
}

// budgets writes budgets.toml for rootd to read at each ask.
func (g *gitRig) budgets(t *testing.T, toml string) {
	t.Helper()
	g.s.cfg.Budgets = filepath.Join(g.dir, "budgets.toml")
	if err := os.WriteFile(g.s.cfg.Budgets, []byte(toml), 0o600); err != nil {
		t.Fatal(err)
	}
}

// counts is task's asks_used and asks_created, its trace's trace_quota.asks_created, and its pending rows.
func (g *gitRig) counts(task string) [4]int {
	var c [4]int
	g.s.db.QueryRow(`SELECT asks_used, asks_created FROM task_registry WHERE task=?`, task).Scan(&c[0], &c[1])
	g.s.db.QueryRow(`SELECT coalesce((SELECT asks_created FROM trace_quota q WHERE q.trace=t.trace), 0) FROM task_registry t WHERE task=?`, task).Scan(&c[2])
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, task).Scan(&c[3])
	return c
}

// alertCount is how many ntfy alerts rootd queued.
func (g *gitRig) alertCount() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.alerts)
}

// age moves the times of the rows where matches back by d.
func (g *gitRig) age(t *testing.T, d time.Duration, where string, args ...any) {
	t.Helper()
	ms := d.Milliseconds()
	if _, err := g.s.db.Exec(`UPDATE pending SET created_at=created_at-?, expires_at=expires_at-?, approved_at=approved_at-? WHERE `+where,
		append([]any{ms, ms, ms}, args...)...); err != nil {
		t.Fatal(err)
	}
}

// denies is every DENY and DENY_FLOOD record body in the chain, each with its type, once there are at least n (or 5 s
// passed): the coalescers send them from their own goroutines.
func (g *gitRig) denies(n int) []map[string]any {
	for i := 0; ; i++ {
		var out []map[string]any
		for _, l := range strings.Split(g.chain(), "\n") {
			var r struct {
				Type string         `json:"type"`
				Body map[string]any `json:"body"`
			}
			if json.Unmarshal([]byte(l), &r) == nil && (r.Type == "DENY" || r.Type == "DENY_FLOOD") {
				r.Body["type"] = r.Type
				out = append(out, r.Body)
			}
		}
		if len(out) >= n || i == 250 {
			return out
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// denyOfID is the one DENY record with id, or nil.
func (g *gitRig) denyOfID(id string) map[string]any {
	for i := 0; i < 250; i++ {
		for _, r := range g.denies(0) {
			if r["type"] == "DENY" && r["id"] == id {
				return r
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	return nil
}

// stoppable gives the rig's task registry what task.stop needs.
func (g *gitRig) stoppable() {
	g.s.tasks.cfg.Accounts = fakeAccounts{}
	g.s.tasks.cfg.RunAs = func(uint32, []string, ...string) error { return nil }
	g.s.tasks.cfg.Svc = func(string, map[string]any) (map[string]any, error) { return nil, ErrNoSvc }
	g.s.tasks.audit = g.s.audit
}

// §5.4 Ask budget and caps (#349), each cap alone: the task's budget, its 3 open asks (listing them), its open batch
// for a batch, the agent's asks and reviewed ops in 24 h (with resetsAt), and the daemon pool, which the task sees as
// BUSY. A refused ask writes no row, moves no counter and sends no alert; its DENY record's detail names the cap.
func TestAskCaps(t *testing.T) {
	g := newGitRig(t)
	refused := func(task string, n int, code, what, cap string) ops.Denial {
		t.Helper()
		before, alerts := g.counts(task), g.alertCount()
		d := g.comment(t, task, n)
		if d.Code != code || d.What != what || g.counts(task) != before || g.alertCount() != alerts {
			t.Fatalf("%s: %s, counts %v then %v, %d new alerts", cap, d.JSON(), before, g.counts(task), g.alertCount()-alerts)
		}
		if r := g.denyOfID(d.ID); r == nil || !strings.HasPrefix(fmt.Sprint(r["detail"]), cap+":") || r["task"] != task {
			t.Fatalf("%s: its DENY record %v", cap, r)
		}
		return d
	}
	// the task's budget: 2 asks, then ASK_CAP{task_budget}
	a := g.taskOf(t, "admin:x", 2)
	g.comment(t, a, 1)
	g.comment(t, a, 2)
	refused(a, 3, "ASK_CAP", "task_budget", "task_budget")
	// 3 open asks: the 4th lists them
	b := g.taskOf(t, "admin:x", 10)
	var open []string
	for n := 1; n <= 3; n++ {
		open = append(open, g.comment(t, b, n).ID)
	}
	if d := refused(b, 4, "ASK_CAP", "task_open", "task_open"); !slices.Equal(slices.Sorted(slices.Values(d.Open)), slices.Sorted(slices.Values(open))) {
		t.Fatalf("task_open lists %v, not the open %v", d.Open, open)
	}
	// an open batch refuses a second batch, and only a batch (#357 submits them)
	c := g.taskOf(t, "admin:x", 10)
	batchRow(t, g, c, 2)
	tx, _ := g.s.db.Begin()
	o, _ := ops.Lookup("ask.batch")
	row := taskRow{task: c, agent: "claude", uid: 70001, origin: "admin:x"}
	rep := askCaps(tx, o, row, nil, 2, true, time.Now().UnixMilli())
	single := askCaps(tx, o, row, nil, 1, false, time.Now().UnixMilli())
	tx.Rollback()
	if d, _ := rep["denial"].(ops.Denial); d.Code != "ADMISSION_REJECTED" || d.What != "batch_open" || !strings.HasPrefix(fmt.Sprint(rep["detail"]), "batch_open:") || single != nil {
		t.Fatalf("a batch beside an open batch: %v; a single: %v", rep, single)
	}
	// the agent's asks in 24 h, every task's (6: a's 2, b's 3 and the batch): ASK_CAP{agent_24h}, resetting when the
	// oldest leaves the window
	g.budgets(t, "ask.agent_24h = 6\nask.agent_ops_24h = 100\n")
	d1 := g.taskOf(t, "admin:x", 10)
	var first int64
	g.s.db.QueryRow(`SELECT min(created_at) FROM pending WHERE agent='claude'`).Scan(&first)
	d := refused(d1, 1, "ASK_CAP", "agent_24h", "agent_24h")
	if want := (first + capWindow.Milliseconds() + 15*60_000 - 1) / (15 * 60_000) * (15 * 60_000); d.ResetsAt == nil || *d.ResetsAt != want {
		t.Fatalf("agent_24h resets at %v, want %d (the oldest ask's created_at + 24 h, rounded up to 15 min)", d.ResetsAt, want)
	}
	// reviewed ops: the batch holds 2, so 7 ops, at a cap of 7 with asks to spare
	g.budgets(t, "ask.agent_24h = 100\nask.agent_ops_24h = 7\n")
	if d := refused(d1, 1, "ASK_CAP", "agent_ops_24h", "agent_ops_24h"); d.ResetsAt == nil {
		t.Fatalf("agent_ops_24h has no resetsAt: %s", d.JSON())
	}
	// the daemon pool: daemon tasks' asks, box-wide; the 3rd of a pool of 2 is BUSY, its record names the pool
	g.budgets(t, "ask.daemon_per_day = 2\n")
	for n := 1; n <= 2; n++ {
		if d := g.comment(t, g.taskOf(t, "daemon", 1), n); d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("daemon ask %d: %s", n, d.JSON())
		}
	}
	if d := refused(g.taskOf(t, "daemon", 1), 3, "BUSY", "", "daemon_pool"); d.AfterMs == nil || *d.AfterMs != 60000 {
		t.Fatalf("the pool's BUSY: %s", d.JSON())
	}
}

// #975: agentbox status's section asks has a line for an agent with at most 5 asks, or 5 asked operations, left of its caps. It counts
// as the caps do: claude asks until rootd refuses, and its line then says that every ask is used.
func TestCapStatus(t *testing.T) {
	g := newGitRig(t)
	if _, err := accounts.Add(g.s.db, "codex", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	section := func() map[string]string {
		rows, _, err := g.s.activeRows("")
		return g.s.capStatus(rows, err)
	}
	lines := func(when string, want map[string]string) {
		t.Helper()
		if got := section(); !maps.Equal(got, want) {
			t.Errorf("%s: %v, want %v", when, got, want)
		}
	}
	lines("no ask yet", nil)
	g.budgets(t, "ask.agent_24h = 3\nask.agent_ops_24h = 3\n")
	lines("no ask yet, with caps of 3", nil)
	g.budgets(t, "")
	asked := 0
	for {
		d := g.comment(t, g.taskOf(t, "admin:x", 1), asked+1)
		if d.Code == "ASK_CAP" && d.What == "agent_24h" {
			break
		}
		if d.Code != "NEEDS_SIGNATURE" || asked == 20 {
			t.Fatalf("ask %d: %s", asked+1, d.JSON())
		}
		asked++
		var want map[string]string
		if asked >= 15 {
			want = map[string]string{"claude": fmt.Sprintf("%d of 20 asks in 24 h", asked)}
		}
		lines(fmt.Sprintf("ask %d", asked), want)
	}
	lines("a refused ask", map[string]string{"claude": "20 of 20 asks in 24 h"})
	g.age(t, capWindow+time.Minute, "1")
	lines("the asks of the day before", nil)

	// asks makes an ask of each of sizes operations, in one task of agent's
	asks := func(agent string, uid int, sizes ...int) {
		t.Helper()
		task := g.taskOf(t, "admin:x", 10)
		for _, n := range sizes {
			batchRow(t, g, task, n)
		}
		for _, q := range []string{`UPDATE pending SET agent=?1 WHERE task=?3`, `UPDATE task_registry SET agent=?1, uid=?2 WHERE task=?3`} {
			if _, err := g.s.db.Exec(q, agent, uid, task); err != nil {
				t.Fatal(err)
			}
		}
	}
	asks("codex", 70002, 8, 8, 8, 8, 2)
	lines("34 operations", nil)
	asks("codex", 70002, 1)
	lines("35 operations", map[string]string{"codex": "35 of 40 asked operations in 24 h"})
	g.age(t, capWindow+time.Minute, "1")
	asks("claude", 70009, slices.Repeat([]int{2}, 20)...)
	lines("a removed agent's asks, under claude's name", nil)
	asks("claude", 70001, slices.Repeat([]int{1}, 17)...)
	asks("codex", 70002, append(slices.Repeat([]int{1}, 13), 8, 8, 7)...)
	want := map[string]string{"claude": "17 of 20 asks in 24 h", "codex": "16 of 20 asks in 24 h; 36 of 40 asked operations in 24 h"}
	lines("one agent near one cap, one near both", want)

	// the reply that agentbox status prints has the section
	lower(t, &booted, func() (string, string, error) { return "gen-3", genKernel, nil })
	lower(t, &committedEntry, func() (string, error) { return gens.Entry("gen-3", genKernel), nil })
	g.s.cfg.Systemctl = func(...string) ([]byte, error) { return []byte("ActiveState=inactive\n"), nil }
	g.s.cfg.Model, g.s.cfg.DecideSock, g.s.cfg.Tasks.Image = filepath.Join(g.dir, "none.gguf"), filepath.Join(g.dir, "llama.sock"), "stub"
	if got, _ := g.s.admin(request{Op: "status"}, peer{})["asks"].(map[string]string); !maps.Equal(got, want) {
		t.Errorf("status has %v, want %v", got, want)
	}
	g.budgets(t, "ask.agent_24h = 30\n")
	lines("once a person has raised a cap", map[string]string{"codex": "36 of 40 asked operations in 24 h"})
	// what rootd can't read isn't "no line"
	g.budgets(t, "ask.agent_24h = many\n")
	if got := section(); len(got) != 1 || !strings.HasPrefix(got["error"], "budgets.toml does not parse, so every ask is refused: ") {
		t.Errorf("with a budgets.toml that doesn't parse: %v", got)
	}
	g.budgets(t, "ask.agent_24h = 30\n")
	for _, q := range []string{`PRAGMA ignore_check_constraints=1`, `UPDATE pending SET op='{' WHERE id=(SELECT id FROM pending WHERE agent='claude' ORDER BY created_at DESC LIMIT 1)`} {
		if _, err := g.s.db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if got := section()["claude"]; !strings.HasPrefix(got, "unknown: ") || !strings.Contains(got, "malformed JSON") {
		t.Errorf("a row in the middle that SQLite can't read: %q", got)
	}
	if d := g.comment(t, g.taskOf(t, "admin:x", 1), 99); d.Code != "EFFECT_FAILED" {
		t.Errorf("an ask then: %s", d.JSON())
	}
	g.s.rdb.Close()
	lines("a closed database", map[string]string{"claude": "unknown: sql: database is closed", "codex": "unknown: sql: database is closed"})
	if got := g.s.capStatus(nil, sql.ErrConnDone)["error"]; got != sql.ErrConnDone.Error() {
		t.Errorf("without the list of agents: %q", got)
	}
}

// batchRow inserts an open ask.batch row of n members into task, as #357 will: one ask, n reviewed ops.
func batchRow(t *testing.T, g *gitRig, task string, n int) {
	t.Helper()
	m := make([]map[string]any, n)
	for i := range m {
		m[i] = map[string]any{"idx": i, "name": "repo.push", "h": strings.Repeat("a", 64)}
	}
	op, _ := json.Marshal(map[string]any{"name": "ask.batch", "shape": "push+pr", "members": m})
	now := time.Now().UnixMilli()
	if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
		VALUES(?,?,'claude',?,'{}',?,?,'pending','',?,?,'ask')`, ids.New(ids.Pending), task, string(op), ids.New(ids.Pending), ids.New(ids.Pending),
		now+askTTL.Milliseconds(), now); err != nil {
		t.Fatal(err)
	}
}

// §5.4's order (#349): an ask over several caps gets the first: the task's budget, its open asks, the agent's asks,
// the agent's ops, then the pool.
func TestAskCapOrder(t *testing.T) {
	g := newGitRig(t)
	g.budgets(t, "ask.agent_24h = 3\nask.agent_ops_24h = 3\nask.daemon_per_day = 3\n")
	spent := g.taskOf(t, "daemon", 3)
	for n := 1; n <= 3; n++ {
		g.comment(t, spent, n)
	}
	// spent, 3 open, and over every agent and pool cap: task_budget
	if d := g.comment(t, spent, 4); d.What != "task_budget" {
		t.Fatalf("all caps at once: %s", d.JSON())
	}
	// a fresh budget, still 3 open: task_open before the agent's caps
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, spent)
	if d := g.comment(t, spent, 4); d.What != "task_open" {
		t.Fatalf("open and agent caps: %s", d.JSON())
	}
	// another daemon task: the agent's asks before its ops and the pool
	other := g.taskOf(t, "daemon", 3)
	if d := g.comment(t, other, 5); d.What != "agent_24h" {
		t.Fatalf("agent and pool caps: %s", d.JSON())
	}
	g.budgets(t, "ask.agent_24h = 10\nask.agent_ops_24h = 3\nask.daemon_per_day = 3\n")
	if d := g.comment(t, other, 5); d.What != "agent_ops_24h" {
		t.Fatalf("ops and pool caps: %s", d.JSON())
	}
	g.budgets(t, "ask.daemon_per_day = 3\n")
	if d := g.comment(t, other, 5); d.Code != "BUSY" {
		t.Fatalf("the pool alone: %s", d.JSON())
	}
}

// §5.4 steps 3 and 4 (D-G9, #349): the per-agent caps and the daemon pool count the last 24 h, rolling. The pool counts
// kind ask rows of tasks whose own origin is daemon: an admin task, a parent-origin child of a daemon task and a
// re-offer use none of it. Backdated past 24 h, the pool's asks leave it.
func TestAskWindows(t *testing.T) {
	g := newGitRig(t)
	g.budgets(t, "ask.daemon_per_day = 2\nask.agent_24h = 4\n")
	var daemon []string
	for n := 1; n <= 2; n++ {
		daemon = append(daemon, g.taskOf(t, "daemon", 1))
		g.comment(t, daemon[n-1], n)
	}
	if d := g.comment(t, g.taskOf(t, "daemon", 1), 3); d.Code != "BUSY" {
		t.Fatalf("the 3rd daemon ask of a pool of 2: %s", d.JSON())
	}
	admin := g.taskOf(t, "admin:x", 3)
	child := g.taskOf(t, "parent:"+daemon[0], 1)
	for _, task := range []string{admin, child} {
		if d := g.comment(t, task, 4); d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("%s beside a full pool: %s", task, d.JSON())
		}
	}
	// a re-offer is kind free: it counts in no pool or agent cap
	g.s.db.Exec(`UPDATE pending SET kind='free' WHERE task=?`, admin)
	g.age(t, capWindow+time.Minute, `task=?`, daemon[0])
	if d := g.comment(t, g.taskOf(t, "daemon", 1), 5); d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("a daemon ask once one left the window: %s", d.JSON())
	}
	// the agent's window: 3 asks of claude's in 24 h (the backdated one is out, the free one isn't counted), 1 left
	if d := g.comment(t, g.taskOf(t, "admin:x", 3), 6); d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("the 4th of 4 in 24 h: %s", d.JSON())
	}
	if d := g.comment(t, g.taskOf(t, "admin:x", 3), 7); d.What != "agent_24h" {
		t.Fatalf("the 5th of 4 in 24 h: %s", d.JSON())
	}
}

// §4.2 and App. E (#349): a task's budget comes from budgets.toml at its start: an admin task's from its request, which
// task.new fills with ask.per_task unless --asks names one; a daemon task's from ask.per_daemon_task; a child's from its
// parent's grant. A file that doesn't parse starts no task and makes no ask (BUSY, its record naming the file).
func TestAskBudgets(t *testing.T) {
	r := newRig(t)
	path := filepath.Join(t.TempDir(), "budgets.toml")
	os.WriteFile(path, []byte("ask.per_task = 5\nask.per_daemon_task = 2\n"), 0o600)
	s := &server{db: r.db, tasks: r.t, cfg: Config{Budgets: path}}
	r.t.budgets = func() (budgets.Budgets, error) { return budgets.Read(path) }
	me := peer{uid: uint32(os.Getuid())}
	asks := func() (n int) {
		r.db.QueryRow(`SELECT asks FROM task_requests ORDER BY created_at DESC, rowid DESC LIMIT 1`).Scan(&n)
		return n
	}
	if rep := s.taskAdmin(request{Op: "task.new", Agent: "claude"}, me); rep["ok"] != true || asks() != 5 {
		t.Fatalf("task.new with no --asks: %v, asks %d", rep, asks())
	}
	four := 4
	if rep := s.taskAdmin(request{Op: "task.new", Agent: "claude", Asks: &four}, me); rep["ok"] != true || asks() != 4 {
		t.Fatalf("task new --asks 4: %v, asks %d", rep, asks())
	}
	d := ids.New(ids.Task)
	if rep := r.t.start(d, "claude", "daemon"); rep["ok"] != true {
		t.Fatalf("a daemon start: %v", rep)
	}
	var budget int
	if r.db.QueryRow(`SELECT asks_budget FROM task_registry WHERE task=?`, d).Scan(&budget); budget != 2 {
		t.Fatalf("a daemon task's budget %d, want ask.per_daemon_task 2", budget)
	}
	// a file that doesn't parse
	os.WriteFile(path, []byte("ask.per_task = 11\n"), 0o600)
	var before int
	r.db.QueryRow(`SELECT count(*) FROM task_requests`).Scan(&before)
	if rep := s.taskAdmin(request{Op: "task.new", Agent: "claude"}, me); rep["ok"] != false || rep["reason"] != "budgets" {
		t.Fatalf("task.new with a bad budgets.toml: %v", rep)
	}
	if rep := r.t.start(ids.New(ids.Task), "claude", "daemon"); rep["ok"] != false || rep["reason"] != "budgets" {
		t.Fatalf("task.start with a bad budgets.toml: %v", rep)
	}
	var after int
	if r.db.QueryRow(`SELECT count(*) FROM task_requests`).Scan(&after); after != before {
		t.Fatalf("a refused task.new recorded %d requests", after-before)
	}
	g := newGitRig(t)
	g.budgets(t, "keys.nosuch = 1\n")
	before4 := g.counts(g.task)
	dn := g.comment(t, g.task, 1)
	if rec := g.denyOfID(dn.ID); dn.Code != "BUSY" || g.counts(g.task) != before4 || rec == nil || !strings.Contains(fmt.Sprint(rec["detail"]), "budgets.toml") {
		t.Fatalf("an ask with a bad budgets.toml: %s, record %v", dn.JSON(), rec)
	}
}

// budget.set{task, asks} (§4.2, #349): a live task's budget, from used + granted to 10, between an INTENT and a RESULT
// that name the task; refused before the INTENT for another value or a task that isn't live. The file form's INTENT
// carries the file as rootd renders it.
func TestBudgetSetTask(t *testing.T) {
	g := newGitRig(t)
	g.comment(t, g.task, 1)
	g.comment(t, g.task, 2)
	g.s.db.Exec(`UPDATE task_registry SET asks_granted=1 WHERE task=?`, g.task)
	set := func(task string, n int) reply { return g.s.budgetSet(request{Op: "budget.set", Task: task, Asks: &n}) }
	intents := func() int { return strings.Count(g.chain(), `"name":"budget.set"`) }
	for _, bad := range []struct {
		task string
		n    int
	}{{g.task, 2}, {g.task, 11}, {ids.New(ids.Task), 5}, {"task_x", 5}} {
		before := intents()
		if rep := set(bad.task, bad.n); rep["ok"] != false || intents() != before {
			t.Errorf("budget.set{%s, %d}: %v", bad.task, bad.n, rep)
		}
	}
	if rep := set(g.task, 3); rep["ok"] != true {
		t.Fatalf("budget.set to used + granted: %v", rep)
	}
	if d := g.comment(t, g.task, 3); d.What != "task_budget" {
		t.Fatalf("an ask with used + granted = 3 of 3: %s", d.JSON())
	}
	if rep := set(g.task, 10); rep["ok"] != true || !strings.Contains(g.chain(), `"args":{"asks":10,"task":"`+g.task+`"}`) {
		t.Fatalf("budget.set to 10: %v; chain %s", rep, g.chain())
	}
	if d := g.comment(t, g.task, 3); d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("an ask after budget.set: %s", d.JSON())
	}
	both := "x"
	if rep := g.s.budgetSet(request{Op: "budget.set", Task: g.task, Budgets: &both}); rep["ok"] != false {
		t.Fatalf("budget.set with both forms: %v", rep)
	}
	// the file form: its INTENT is the file rootd wrote, an integer per key, not the text it was sent
	g.s.cfg.Shares = filepath.Join(g.dir, "shares.json")
	g.s.cfg.Budgets = filepath.Join(g.dir, "budgets.toml")
	text := "# set by hand\nask.per_task = 4\nask.agent_24h   =   12\n"
	if rep := g.s.budgetSet(request{Op: "budget.set", Budgets: &text}); rep["ok"] != true {
		t.Fatalf("budget.set of a file: %v", rep)
	}
	written, _ := os.ReadFile(g.s.cfg.Budgets)
	parsed, _ := budgets.Read(g.s.cfg.Budgets)
	b, _ := json.Marshal(map[string]any{"budgets": parsed})
	if !strings.Contains(g.chain(), `"args":`+string(b)) || strings.Contains(g.chain(), "set by hand") || !strings.Contains(string(written), "ask.agent_24h = 12") {
		t.Fatalf("the INTENT of %q: %s; file %s", text, g.chain(), written)
	}
}

// §5.4 step 5 (#349): the match key over every ask row of the task with it, by the first rule any row matches: an
// open row is its NEEDS_SIGNATURE; a denied key stays ASK_DENIED; an executed row returns its result; an indeterminate
// row is INDETERMINATE; a failed row returns its code unless its next is retry; else a new ask, counted.
func TestMatchKeyOutcomes(t *testing.T) {
	g := newGitRig(t)
	set := func(id, state, reason, result string) {
		t.Helper()
		moveTo(t, g.s.db, id, state)
		if _, err := g.s.db.Exec(`UPDATE pending SET reason=nullif(?, ''), result=nullif(?, '') WHERE id=?`, reason, result, id); err != nil {
			t.Fatal(err)
		}
	}
	// a second row of the same key, older than the first: the first rule any row of the key matches wins. It starts
	// pending, as every ask row does, and set moves it
	twin := func(id string) string {
		t2 := ids.New(ids.Pending)
		if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
			SELECT ?, task, agent, op, bound, ?, ?, 'pending', match_key, expires_at, created_at-1, kind FROM pending WHERE id=?`, t2, ids.New(ids.Pending), ids.New(ids.Pending), id); err != nil {
			t.Fatal(err)
		}
		return t2
	}
	n := 0
	ask := func() ops.Denial { n++; g.task = g.startTaskID(t); return g.comment(t, g.task, n) } // a task of its own, budget 3
	again := func() reply {
		args := map[string]any{"remote": "origin", "number": n, "body": fmt.Sprint("comment ", n)}
		return g.opIn(g.task, "gh.pr.comment", args)
	}
	code := func(rep reply) string {
		if d, ok := rep["denial"].(ops.Denial); ok {
			return d.Code + "{" + d.What + "}"
		}
		return fmt.Sprint(rep["ok"])
	}
	// open: the same ask, whatever an older row of the key holds
	d := ask()
	set(twin(d.ID), "denied", "ASK_DENIED", "")
	if r := again(); r["denial"].(ops.Denial).ID != d.ID {
		t.Fatalf("an open row beside a denied one: %v", code(r))
	}
	// denied: final, ahead of an executed row
	d = ask()
	set(d.ID, "denied", "ASK_DENIED", "")
	set(twin(d.ID), "executed", "", `{"remote":"origin"}`)
	if r := again(); code(r) != "ASK_DENIED{}" || r["denial"].(ops.Denial).Pending != d.ID {
		t.Fatalf("a denied key: %v", code(r))
	}
	// executed: its result, ahead of an indeterminate row
	d = ask()
	set(d.ID, "executed", "", `{"remote":"origin","id":99,"url":"https://github.com/acme/app/issues/7"}`)
	set(twin(d.ID), "indeterminate", "INDETERMINATE", "")
	if r := again(); r["ok"] != true || r["opId"] != d.ID || jsonOf(r["result"]) != `{"remote":"origin"}` {
		t.Fatalf("an executed key: %v", r)
	}
	// indeterminate: ahead of a failed row, until op.resolve
	d = ask()
	set(d.ID, "indeterminate", "INDETERMINATE", "")
	set(twin(d.ID), "failed", "REMOTE_REJECTED:ruleset", "")
	if r := again(); code(r) != "INDETERMINATE{}" {
		t.Fatalf("an indeterminate key: %v", code(r))
	}
	// failed: its code unless next is retry, which makes a new ask; expired and refused rows make one too
	for _, c := range []struct {
		state, reason, want string
	}{{"failed", "REMOTE_REJECTED:ruleset", "REMOTE_REJECTED{ruleset}"}, {"failed", "REMOTE_REJECTED:rate_limited", "NEEDS_SIGNATURE{}"},
		{"expired", "ASK_EXPIRED", "NEEDS_SIGNATURE{}"}, {"refused", "STALE:remote_changed", "NEEDS_SIGNATURE{}"},
		{"denied", "TASK_ENDED", "NEEDS_SIGNATURE{}"}} {
		d = ask()
		set(d.ID, c.state, c.reason, "")
		before := g.counts(g.task)
		r := again()
		if code(r) != c.want || c.want == "NEEDS_SIGNATURE{}" && (g.counts(g.task)[0] != before[0]+1 || r["denial"].(ops.Denial).ID == d.ID) {
			t.Errorf("a %s %s row: %v, counts %v then %v", c.state, c.reason, code(r), before, g.counts(g.task))
		}
	}
}

// §5.4 Expiry (#349): every read path counts a stale row expired before the 30 s timer moves it: the match key and the
// caps, NEEDS_SIGNATURE's asksLeft, pending.list and pending.get. The timer moves a pending row with ASK_EXPIRED and an
// approval that never started with STALE:approval_expired, and clears their text.
func TestAskExpiryEveryPath(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	p1, p2 := g.comment(t, g.task, 1), g.comment(t, g.task, 2)
	g.s.db.Exec(`UPDATE pending SET state='approved', signer='x:admin', approved_at=? WHERE id=?`, time.Now().UnixMilli(), p2.ID)
	g.age(t, 16*time.Minute, `id IN (?,?)`, p1.ID, p2.ID)
	// pending.list and pending.get, with the rows still pending and approved in rootd.db
	if l, _ := g.s.pendingAdmin(request{Op: "pending.list"}, "")["pending"].([]pendingRow); len(l) != 0 {
		t.Fatalf("pending.list shows stale rows: %v", l)
	}
	for id, why := range map[string]string{p1.ID: "ASK_EXPIRED", p2.ID: "STALE:approval_expired"} {
		if rep := g.s.pendingGet(id); rep["state"] != "expired" || rep["reason"] != why || len(rep["plaintext"].(map[string]string)) != 0 {
			t.Fatalf("pending.get of a stale row: %v", rep)
		}
	}
	// asksLeft counts them out: 10 budget, 2 used, 1 open after this one
	if d := g.comment(t, g.task, 3); d.AsksLeft == nil || *d.AsksLeft != 2 {
		t.Fatalf("asksLeft beside two stale rows: %s", d.JSON())
	}
	// the timer moves them, with their reasons, and their text goes: two rows of another task, which no ask sweeps
	t2 := g.startTaskID(t)
	p3, p4 := g.comment(t, t2, 1), g.comment(t, t2, 2)
	moveTo(t, g.s.db, p4.ID, "approved")
	g.age(t, 16*time.Minute, `id IN (?,?)`, p3.ID, p4.ID)
	g.s.expireAll()
	for id, why := range map[string]string{p3.ID: "ASK_EXPIRED", p4.ID: "STALE:approval_expired"} {
		var st, reason string
		var pt *string
		g.s.db.QueryRow(`SELECT state, coalesce(reason, ''), plaintext FROM pending WHERE id=?`, id).Scan(&st, &reason, &pt)
		if st != "expired" || reason != why || pt != nil {
			t.Errorf("%s after the timer: %s %s %v", id, st, reason, pt)
		}
	}
}

// §5.4 and App. E (#349): one insert helper. A kind ask row adds to the task's asks_used and asks_created; a kind free
// row (a re-offer) to asks_created only; both to their trace's trace_quota.asks_created.
func TestAskCounters(t *testing.T) {
	g := newGitRig(t)
	if c := g.counts(g.task); c != [4]int{} {
		t.Fatalf("a new task's counters: %v", c)
	}
	g.comment(t, g.task, 1)
	if c := g.counts(g.task); c != [4]int{1, 1, 1, 1} {
		t.Fatalf("after an ask: %v", c)
	}
	// a re-offer, as reconcile makes one after an indeterminate gh.* write
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec":
			return map[string]any{"ok": false, "unknown": true}, nil
		case "reconcile":
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}
	d := g.comment(t, g.task, 2)
	if ap := g.approve(t, d.ID); ap["state"] != "indeterminate" {
		t.Fatalf("approve: %v", ap)
	}
	if c := g.counts(g.task); c != [4]int{2, 3, 3, 3} {
		t.Fatalf("after an ask and its re-offer: %v", c)
	}
}

// §5.6 Asks (#349): NEEDS_SIGNATURE carries asksLeft, the one taint view, the op's channel, the row's expiresAt and
// whether its ntfy alert went out, which pending.notified keeps, so a resubmission says the same.
func TestNeedsSignatureFields(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.Alert = func(string, string) error { return errors.New("ntfy down") }
	d := g.comment(t, g.task, 1)
	var exp int64
	var notified bool
	g.s.db.QueryRow(`SELECT expires_at, notified FROM pending WHERE id=?`, d.ID).Scan(&exp, &notified)
	if d.Notified == nil || *d.Notified || notified || d.ExpiresAt == nil || *d.ExpiresAt != exp || d.Channel != "cli" ||
		d.Taint == nil || *d.Taint != (ops.Taint{}) || d.AsksLeft == nil || *d.AsksLeft != 2 {
		t.Fatalf("an ask whose alert failed: %s", d.JSON())
	}
	g.s.cfg.Alert = func(string, string) error { return nil }
	if again := g.comment(t, g.task, 1); again.ID != d.ID || again.Notified == nil || *again.Notified {
		t.Fatalf("its resubmission: %s", again.JSON())
	}
	d2 := g.comment(t, g.task, 2)
	if g.s.db.QueryRow(`SELECT notified FROM pending WHERE id=?`, d2.ID).Scan(&notified); !notified || d2.Notified == nil || !*d2.Notified || *d2.AsksLeft != 1 {
		t.Fatalf("an ask whose alert went out: %s, stored %v", d2.JSON(), notified)
	}
	if again := g.comment(t, g.task, 2); again.Notified == nil || !*again.Notified {
		t.Fatalf("its resubmission: %s", again.JSON())
	}
}

// §5.4 step 5's renderer flag (#349): related is true for a row of the task when another row was denied ASK_DENIED with
// the same op and Target values (a new body for the same PR); not for another PR, another op or another task.
func TestRelated(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	ask := func(task string, number int, body string) string {
		args := map[string]any{"remote": "origin", "number": number, "body": body}
		return denialOf(t, "gh.pr.comment", args, g.opIn(task, "gh.pr.comment", args)).ID
	}
	denied := ask(g.task, 7, "first words")
	same := ask(g.task, 7, "second words")
	other := ask(g.task, 8, "second words")
	elsewhere := ask(g.startTaskID(t), 7, "second words")
	for _, id := range []string{same, other, elsewhere} {
		if g.s.pendingGet(id)["related"] != false {
			t.Fatalf("%s is related before any denial", id)
		}
	}
	g.s.pendingAdmin(request{Op: "pending.deny", ID: denied}, "boxadmin:admin")
	issue := map[string]any{"remote": "origin", "number": 7, "body": "second words"}
	onIssue := denialOf(t, "gh.issue.comment", issue, g.opIn(g.task, "gh.issue.comment", issue)).ID
	for id, want := range map[string]bool{same: true, other: false, onIssue: false, elsewhere: false, denied: false} {
		if got := g.s.pendingGet(id)["related"]; got != want {
			t.Errorf("%s: related %v, want %v", id, got, want)
		}
	}
}

// startTaskID is startTask's task id.
func (g *gitRig) startTaskID(t *testing.T) string { id, _ := g.startTask(t); return id }

// §9 (#349, F1.39): every denial rootd returns to a task op gets a DENY record, through the coalescers: a repeat
// within 60 s is the first one's, under its id, which the reply carries; a NEEDS_SIGNATURE's is under its pending id.
// A live task's records are capped at 500, and task.stop sends one DENY_FLOOD{task, by: floor} for the rest; a denial
// that names no live task names no task. Cedar's denials have agentboxd's records, so rootd writes none.
func TestFloorDenyRecords(t *testing.T) {
	g := newGitRig(t)
	g.stoppable()
	push := map[string]any{"remote": "origin", "ref": "refs/heads/main", "oid": oidA}
	d1 := denialOf(t, "repo.push", push, g.op("repo.push", push))
	d2 := denialOf(t, "repo.push", push, g.op("repo.push", push))
	if d1.Code != "REF_OUTSIDE_NAMESPACE" || d2.ID != d1.ID {
		t.Fatalf("a repeat in the window: %s, then %s", d1.JSON(), d2.JSON())
	}
	var kept int
	if g.s.db.QueryRow(`SELECT count(*) FROM task_denials WHERE task=? AND id=?`, g.task, d1.ID).Scan(&kept); kept != 1 {
		t.Fatalf("task_denials keeps the reply's id %d times", kept)
	}
	r := g.denyOfID(d1.ID)
	if r == nil || r["task"] != g.task || r["agent"] != "claude" || r["by"] != "floor" || r["op"] != "repo.push" || fmt.Sprint(r["subject"]) != "map[oid:"+oidA+" ref:refs/heads/main remote:origin]" {
		t.Fatalf("its record: %v", r)
	}
	ask := g.comment(t, g.task, 1)
	if r := g.denyOfID(ask.ID); r == nil || r["code"] != "NEEDS_SIGNATURE" {
		t.Fatalf("a NEEDS_SIGNATURE's record: %v", r)
	}
	// no live task: TASK_ENDED, in the hourly bucket, naming no task
	ghost := ids.New(ids.Task)
	dg := g.s.taskOp(runOp(g.s, request{Op: "task.op", Name: "repo.push", Task: ghost, Agent: "claude", Args: json.RawMessage(`{"remote":"origin","ref":"refs/heads/main","oid":"` + oidA + `"}`)}))
	gd := denialOf(t, "repo.push", push, dg)
	if r := g.denyOfID(gd.ID); r == nil || r["code"] != "TASK_ENDED" || r["task"] != nil || r["detail"] != "task "+ghost+" is not live" {
		t.Fatalf("a denial of no live task: %v", r)
	}
	// Cedar's denial: no record, and the reply keeps agentboxd's id
	cedar := deny(ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "repo.push", By: "cedar"}), "cedar")
	id := cedar["denial"].(ops.Denial).ID
	g.s.denyAudit(request{Name: "repo.push", Task: g.task, Agent: "claude", Args: json.RawMessage(`{}`)}, cedar)
	if cedar["denial"].(ops.Denial).ID != id || g.denyOfIDNow(id) {
		t.Fatalf("a Cedar denial got a floor record")
	}
	// a window's repeats are counted when it ends: task.stop's flush, here
	g.s.denyTask.Flush(g.task)
	counted := false
	for i := 0; i < 250 && !counted; i++ {
		for _, r := range g.denies(0) {
			counted = counted || r["id"] == d1.ID && r["count"] == float64(2)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if !counted {
		t.Fatalf("no count of the repeat: %v", g.denies(0))
	}
	// 500 records a task, then one DENY_FLOOD at its stop (into memory here: 501 auditd fsyncs take a while)
	got := make(chan map[string]any, 2048)
	g.s.denyTask = &audit.Coalescer{Send: func(r map[string]any) error { got <- r; return nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go g.s.denyTask.Run(ctx)
	g.s.tasks.flushDeny = g.s.denyTask.Flush
	for i := 0; i < 501; i++ {
		ref := fmt.Sprintf("refs/heads/x%d", i)
		rep := floorDeny(ops.RefOutsideNamespace, "", "repo.push", ops.Subject{Ref: ref}, "refs/heads/agent/<name>/*")
		g.s.denyAudit(request{Name: "repo.push", Task: g.task, Agent: "claude", Args: json.RawMessage(`{"remote":"origin","ref":"` + ref + `"}`)}, rep)
	}
	if rep := g.s.tasks.stop(g.task, "completed"); rep["ok"] != true {
		t.Fatalf("stop: %v", rep)
	}
	var recs []map[string]any
	for len(recs) == 0 || recs[len(recs)-1]["type"] != "DENY_FLOOD" {
		select {
		case r := <-got:
			recs = append(recs, r)
		case <-time.After(10 * time.Second):
			t.Fatalf("no DENY_FLOOD after %d records", len(recs))
		}
	}
	sinkCheck(t, recs)
	f := recs[len(recs)-1]
	if len(recs) != 501 || f["task"] != g.task || f["by"] != "floor" || f["count"] != 1 {
		t.Fatalf("%d records, then %v; want 500 and DENY_FLOOD{task, by: floor, count: 1}", len(recs)-1, f)
	}
}

// denyOfIDNow reports whether the chain holds a DENY record with id, after a short wait for the coalescers.
func (g *gitRig) denyOfIDNow(id string) bool {
	time.Sleep(200 * time.Millisecond)
	for _, r := range g.denies(0) {
		if r["id"] == id {
			return true
		}
	}
	return false
}

// status is ask.status{args} in task as claude: its view, checked and re-encoded as the gate relays it, and the reply.
func (g *gitRig) status(t *testing.T, task string, args map[string]any) (ops.StatusReply, reply) {
	t.Helper()
	rep := g.opIn(task, "ask.status", args)
	if rep["ok"] != true {
		return ops.StatusReply{}, rep
	}
	b, _ := json.Marshal(rep["result"])
	out, err := ops.CheckStatusReply(b)
	if err != nil {
		t.Fatalf("ask.status %v: the view %s fails the gate's check: %v", args, b, err)
	}
	var v ops.StatusReply
	json.Unmarshal(out, &v)
	return v, rep
}

// ask.status (§5.3, §5.4 Budget view, #349): rootd answers for the caller's task only, with its budget view, rootd's
// taint view and its open ids; with id, the row: its state as every read path shows it, its code bare with its what,
// next, its op's channel and only its agentbox-generated outputs. Every view passes ops.CheckStatusReply. Another
// task's id and a missing one are one NOT_FOUND_OR_NOT_OWNED, at receipt + 200 ms, whatever waitMs says. No call writes
// an audit record. auditd down: tainted, and no workspace bound.
func TestAskStatus(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=5 WHERE task=?`, g.task)
	before := g.acts()
	v, _ := g.status(t, g.task, map[string]any{})
	if v.Asks != (ops.Asks{Max: 5, Left: 3}) || v.Taint != (ops.Taint{}) || len(v.Open) != 0 || v.Ask != nil {
		t.Fatalf("a new task's view: %+v", v)
	}
	a1, a2, a3 := g.comment(t, g.task, 1), g.comment(t, g.task, 2), g.comment(t, g.task, 3)
	moveTo(t, g.s.db, a1.ID, "executed")
	moveTo(t, g.s.db, a2.ID, "refused")
	g.s.db.Exec(`UPDATE pending SET result=? WHERE id=?`, `{"remote":"origin","id":99,"url":"https://github.com/acme/app/issues/7#c99"}`, a1.ID)
	g.s.db.Exec(`UPDATE pending SET reason='STALE:taint_moved', next=? WHERE id=?`, a3.ID, a2.ID)
	v, _ = g.status(t, g.task, map[string]any{"id": a1.ID})
	want := `{"id":"` + a1.ID + `","op":"gh.pr.comment","state":"executed","channel":"cli","expiresAt":` + fmt.Sprint(*a1.ExpiresAt) + `,"result":{"remote":"origin"}}`
	if v.Asks != (ops.Asks{Max: 5, Used: 3, Open: 1, Left: 2}) || !slices.Equal(v.Open, []string{a3.ID}) || jsonOf(v.Ask) != want {
		t.Fatalf("an executed row's view: %+v %+v", v, v.Ask)
	}
	if v, _ = g.status(t, g.task, map[string]any{"id": a2.ID}); v.Ask.Code != "STALE" || v.Ask.What != "taint_moved" || v.Ask.Next != a3.ID {
		t.Fatalf("a re-pended row's view: %+v", v.Ask)
	}
	// stale: expired, ASK_EXPIRED, before the timer moves it
	g.age(t, 16*time.Minute, `id=?`, a3.ID)
	if v, _ = g.status(t, g.task, map[string]any{"id": a3.ID}); v.Ask.State != "expired" || v.Ask.Code != "ASK_EXPIRED" || len(v.Open) != 0 || v.Asks.Open != 0 {
		t.Fatalf("a stale row's view: %+v", v)
	}
	// another task's row and a missing one: one miss, 200 ms or more after receipt (§5.6 leak rule 3)
	miss := missFloor
	missFloor = 200 * time.Millisecond
	other := g.comment(t, g.startTaskID(t), 9)
	var bodies, missed []string
	for _, id := range []string{other.ID, ids.New(ids.Pending), "T42"} {
		args, start := map[string]any{"id": id, "waitMs": 20000}, time.Now() // no miss waits: that would tell that the ask is there
		_, rep := g.status(t, g.task, args)
		d := denialOf(t, "ask.status", args, rep)
		if took := time.Since(start); d.Code != "NOT_FOUND_OR_NOT_OWNED" || took < 200*time.Millisecond || took > 10*time.Second {
			t.Errorf("ask.status of %s: %s after %v", id, d.JSON(), took)
		}
		missed = append(missed, d.ID)
		d.ID = ""
		bodies = append(bodies, string(d.JSON()))
	}
	missFloor = miss
	if bodies[0] != bodies[1] || bodies[1] != bodies[2] {
		t.Errorf("the misses differ: %q", bodies)
	}
	// no audit record, the misses' DENY records included; a miss in a later turn (1 s apart) is no PAD_OVERRUN
	statusGap = 600 * time.Millisecond // past the 200 ms floor: a turn after the receipt would leave the miss late
	missFloor = 200 * time.Millisecond
	start := time.Now()
	for range 2 {
		_, rep := g.status(t, g.task, map[string]any{"id": other.ID})
		missed = append(missed, denialOf(t, "ask.status", map[string]any{"id": other.ID}, rep).ID)
	}
	missFloor, statusGap = miss, 0
	if took := time.Since(start); took < 750*time.Millisecond {
		t.Fatalf("two misses in a row took %v: no turn between them", took)
	}
	if after := g.acts(); after != before || g.denyOfIDNow(missed[0]) || g.denyOfIDNow(missed[4]) || strings.Contains(after, "PAD_OVERRUN") {
		t.Fatalf("ask.status wrote to the chain: %s", strings.TrimPrefix(after, before))
	}
	g.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd down") }
	if v, _ = g.status(t, g.task, map[string]any{}); v.Taint != (ops.Taint{Tainted: true}) {
		t.Fatalf("auditd down: %+v", v.Taint)
	}
	// a batch row's members, each with its bare code
	batchRow(t, g, g.task, 2)
	var bid string
	g.s.db.QueryRow(`SELECT id FROM pending WHERE task=? AND json_extract(op, '$.name')='ask.batch'`, g.task).Scan(&bid)
	for i, st := range []string{"executed", "refused"} {
		m := ids.New(ids.Pending)
		g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, reason, match_key, batch, batch_idx, expires_at, created_at, kind)
			SELECT ?, task, agent, '{"name":"repo.push"}', '{}', ?, ?, 'pending', ?, '', id, ?, expires_at, created_at, 'ask' FROM pending WHERE id=?`,
			m, ids.New(ids.Pending), ids.New(ids.Pending), []string{"", "BATCH_ABORTED"}[i], i, bid)
		moveTo(t, g.s.db, m, st)
	}
	if v, _ = g.status(t, g.task, map[string]any{"id": bid}); v.Asks.OpenBatch != 1 || len(v.Ask.Members) != 2 || v.Ask.Members[1].Code != "BATCH_ABORTED" {
		t.Fatalf("a batch's view: %+v %+v", v.Asks, v.Ask)
	}
}

// B-G11, X-G1 (#961): ask.status, ask.quote and each NEEDS_SIGNATURE show a task the same taint view, byte for byte. Its
// workspaceBound says whether the task's facts are bound to its workspace: they are while the workspace of its own agent is tainted,
// and never for a session or by a parent's. With auditd down only ask.status answers, and no workspace is bound then.
func TestTaintViewBound(t *testing.T) {
	g := newGitRig(t)
	record := func(typ string, more ...string) {
		t.Helper()
		rec := map[string]any{"type": typ}
		for i := 0; i < len(more); i += 2 {
			rec[more[i]] = more[i+1]
		}
		if err := g.s.audit(rec); err != nil {
			t.Fatalf("%v: %v", rec, err)
		}
	}
	// writes is a new task of claude's, with its workspace and those of its parents as rootd's task.start gives them to auditd
	writes := func(parents ...string) string {
		t.Helper()
		id := g.startTaskID(t)
		record("WRITER_ADD", "holder", "task:"+id, "workspace", undoWS)
		for _, p := range parents {
			record("SUBJECT_ADD", "task", "task:"+id, "subject", p)
		}
		return id
	}
	shape := regexp.MustCompile(`"taint":{[^}]*}`)
	create, n := []any{it("repo.create", map[string]any{"name": "lib"})}, 0
	shows := func(who, task, want string) {
		t.Helper()
		n++
		comment := map[string]any{"remote": "origin", "number": n, "body": "b"}
		batch := []any{bpush("origin", fmt.Sprint("refs/heads/agent/claude/x", n), oidA), breply("origin", 1000+n, "b")}
		for _, a := range []struct {
			name string
			rep  reply
		}{{"ask.status", g.opIn(task, "ask.status", map[string]any{})}, {"ask.quote", g.quoteIn(task, create)}, {"a new ask", g.opIn(task, "gh.pr.comment", comment)},
			{"the ask again", g.opIn(task, "gh.pr.comment", comment)}, {"a batch", g.batchIn(task, "push+reply", batch)}} {
			if got := shape.FindAllString(jsonOf(a.rep), -1); !slices.Equal(got, []string{`"taint":` + want}) {
				t.Errorf("%s: %s shows %q, want %s", who, a.name, got, want)
			}
		}
	}
	const clean, bound, tainted = `{"tainted":false,"workspaceBound":false}`, `{"tainted":true,"workspaceBound":true}`, `{"tainted":true,"workspaceBound":false}`
	const parents = "workspace:codex#2"
	shows("a clean task", writes(), clean)
	record("TAINT", "subject", parents, "source", "net")
	shows("a clean task with a tainted parent", writes(parents), tainted)
	record("TAINT", "subject", undoWS, "source", "net") // as after one CONNECT
	one := writes()
	shows("a task in a tainted workspace", one, bound)
	shows("a task in a tainted workspace with a tainted parent", writes(parents), bound)
	elsewhere := g.startTaskID(t)
	record("WRITER_ADD", "holder", "task:"+elsewhere, "workspace", parents)
	shows("a task that writes in another agent's tainted workspace, by auditd's answer", elsewhere, tainted)

	// no session can ask, so here a task gets the answer that auditd has for a session of the same workspace
	session, sent, query := "session:"+ids.New(ids.Session), writes(), g.s.tasks.query
	record("WRITER_ADD", "holder", session, "workspace", undoWS)
	g.s.tasks.query = func(m map[string]any) (*auditReply, error) {
		if m["holder"] == "task:"+sent {
			m["holder"] = session
		}
		return query(m)
	}
	shows("a session in the tainted workspace", sent, tainted)
	shows("a task beside it", writes(), bound)

	g.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd down") }
	if got := jsonOf(g.opIn(one, "ask.status", map[string]any{})); !strings.Contains(got, `"taint":`+tainted) {
		t.Errorf("with auditd down ask.status is %s", got)
	}
	for _, rep := range []reply{g.quoteIn(one, create), g.opIn(one, "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "b"})} {
		if got := jsonOf(rep); !strings.Contains(got, `"AUDIT_UNAVAILABLE"`) || shape.MatchString(got) {
			t.Errorf("with auditd down: %s", got)
		}
	}
}

// #26 (C-G7): ask.status's floor counts from the call's receipt, before the lookup that finds its task live. A miss
// that waits 150 ms for rootd.db's writer, another request's commit, still leaves at receipt + 200 ms, not 350. The
// test times it on the floor's clock (#667): it moves the clock 150 ms while the miss waits for the writer, and the
// floor's sleep moves it the rest. A late wake-up on a busy runner then adds nothing to the 200 ms.
func TestAskStatusReceipt(t *testing.T) {
	g := newGitRig(t)
	miss := missFloor
	missFloor = 200 * time.Millisecond
	t.Cleanup(func() { missFloor = miss })
	clk := g.clocked()
	g.s.sleep = func(d time.Duration) { clk.add(d.Milliseconds()) }
	tx, err := g.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE task_registry SET asks_budget=asks_budget WHERE task=?`, g.task); err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"id": ids.New(ids.Pending)}
	waits, start := g.s.db.Stats().WaitCount, clk.now()
	done := make(chan reply, 1)
	go func() { done <- g.opIn(g.task, "ask.status", args) }()
	for g.s.db.Stats().WaitCount == waits { // until the miss waits for the one connection, which tx holds
		select {
		case rep := <-done:
			t.Fatalf("a miss left without waiting for the writer: %v", rep)
		case <-time.After(time.Millisecond):
		}
	}
	clk.add(150)
	tx.Rollback()
	rep := <-done
	if d, took := denialOf(t, "ask.status", args, rep), clk.now().Sub(start); d.Code != "NOT_FOUND_OR_NOT_OWNED" || took != missFloor {
		t.Errorf("a miss behind a held writer: %s after %v, want %v", d.JSON(), took, missFloor)
	}
}

// #26 (C-G7): a miss's reads, its live row, its task's canary, the item it names and the live check of its DENY
// record, come from rootd.db's read pool. A miss then waits on the one writer once, for its task_denials row, and not
// behind every other request's commit for each read. A git op's canary once came from the writer, which made one
// repo.push miss in seven late on a slow disk (#623).
func TestMissReadsUnlocked(t *testing.T) {
	g := newGitRig(t)
	tx, err := g.s.db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`UPDATE task_registry SET asks_budget=asks_budget WHERE task=?`, g.task); err != nil {
		t.Fatal(err)
	}
	done := make(chan []string, 1)
	go func() {
		var bad []string
		if !g.s.liveOf(g.task, "claude") {
			bad = append(bad, "liveOf")
		}
		if _, ok := g.s.remote("origin", "claude"); !ok {
			bad = append(bad, "remote")
		}
		for name, args := range map[string]map[string]any{
			"ask.status":        {"id": ids.New(ids.Pending)},
			"repo.push":         {"remote": "nosuch", "ref": "refs/heads/agent/claude/x", "oid": strings.Repeat("a", 40)},
			"gh.pr.comment":     {"remote": "nosuch", "number": 1, "body": "a"},
			"app.restart":       {"app": "nosuch"},
			"workspace.restore": {"id": ids.New(ids.Snap)},
		} {
			b, _ := json.Marshal(args)
			r := runOp(g.s, request{Op: "task.op", Name: name, Task: g.task, Agent: "claude", Args: b})
			cedar, digest, _ := parseCedar(name, r.Args, r.Cedar)
			if d, _ := g.s.floorOp(r, time.Now(), cedar, digest, nil, nil)["denial"].(ops.Denial); d.Code != "NOT_FOUND_OR_NOT_OWNED" {
				bad = append(bad, name+": "+string(d.JSON()))
			}
		}
		done <- bad
	}()
	select {
	case bad := <-done:
		if len(bad) > 0 {
			t.Errorf("with the writer held: %v", bad)
		}
	case <-time.After(5 * time.Second):
		t.Errorf("a miss's reads waited for the writer's transaction")
		tx.Rollback()
		<-done
	}
}

// ask.status's waits (§5.3, #349): waitMs, 0 to 25000, returns early once the row leaves the open states (with no id,
// once the open list changes); a second wait of the task releases the first; one task's calls start 1 s apart.
func TestAskStatusWaits(t *testing.T) {
	g := newGitRig(t)
	var looks atomic.Int64 // a call reads the clock each time it looks at rootd.db
	g.s.now = func() time.Time { looks.Add(1); return time.Now() }
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	for _, w := range []int{-1, 25001} {
		args := map[string]any{"waitMs": w}
		if d := denialOf(t, "ask.status", args, g.opIn(g.task, "ask.status", args)); d.Code != "INVALID_ARGS" || d.Subject == nil || d.Subject.Pointer != "/waitMs" {
			t.Errorf("waitMs %d: %s", w, d.JSON())
		}
	}
	a := g.comment(t, g.task, 1)
	type res struct {
		v    ops.StatusReply
		took time.Duration
	}
	wait := func(args map[string]any) chan res {
		c := make(chan res, 1)
		go func() { start := time.Now(); v, _ := g.status(t, g.task, args); c <- res{v, time.Since(start)} }()
		return c
	}
	// waits is wait, and returns once the call waits: it took the task's slot, looked at rootd.db and looks again
	waits := func(args map[string]any) chan res {
		slot := g.s.statusSlot(g.task)
		release := func() chan struct{} { slot.mu.Lock(); defer slot.mu.Unlock(); return slot.release }
		before, c := release(), wait(args)
		for release() == before && len(c) == 0 {
			time.Sleep(time.Millisecond)
		}
		for n := looks.Load(); looks.Load() < n+2 && len(c) == 0; {
			time.Sleep(time.Millisecond)
		}
		return c
	}
	// the row leaves the open states: the wait ends at once, with its new state
	w1 := waits(map[string]any{"id": a.ID, "waitMs": 20000})
	g.s.pendingAdmin(request{Op: "pending.deny", ID: a.ID}, "boxadmin:admin")
	if r := <-w1; r.v.Ask.State != "denied" || r.took > 5*time.Second {
		t.Fatalf("a wait whose row was denied: %s after %v", r.v.Ask.State, r.took)
	}
	// a second wait releases the first, which answers the open row as it is
	b := g.comment(t, g.task, 2)
	w2 := waits(map[string]any{"id": b.ID, "waitMs": 20000})
	w3 := wait(map[string]any{"id": b.ID, "waitMs": 300})
	if r := <-w2; r.v.Ask.State != "pending" || r.took > 5*time.Second {
		t.Fatalf("the first of two waits: %s after %v", r.v.Ask.State, r.took)
	}
	if r := <-w3; r.took < 300*time.Millisecond {
		t.Fatalf("the second wait ended after %v, before its 300 ms", r.took)
	}
	// with no id: until the open list changes
	w4 := waits(map[string]any{"waitMs": 20000})
	g.s.pendingAdmin(request{Op: "pending.deny", ID: b.ID}, "boxadmin:admin")
	if r := <-w4; len(r.v.Open) != 0 || r.took > 5*time.Second {
		t.Fatalf("a wait with no id: %v after %v", r.v.Open, r.took)
	}
	// 1 s apart: of three calls at once, the second waits 1 s for its turn and the third 2 s. The clock stands still here,
	// and the sleeps are only written down: on a busy machine a call that comes late waits less.
	statusGap = time.Second
	g.clocked()
	var mu sync.Mutex
	var slept []time.Duration
	g.s.sleep = func(d time.Duration) { mu.Lock(); slept = append(slept, d); mu.Unlock() }
	var c []chan res
	for range 3 {
		c = append(c, wait(map[string]any{}))
	}
	for _, ch := range c {
		<-ch
	}
	slices.Sort(slept)
	if !slices.Equal(slept, []time.Duration{time.Second, 2 * time.Second}) {
		t.Fatalf("three calls at once waited %v for their turns", slept)
	}
}
