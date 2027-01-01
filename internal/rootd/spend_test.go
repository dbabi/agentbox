package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/keys"
)

// keysService is an agentbox-keys with its spend ledger, for rootd's calls on svc-keys.sock until stop.
func keysService(t *testing.T, lim keys.Limits) (l *keys.Ledger, stop func()) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "rd") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	old, wait := svcDir, budgetWait
	svcDir, budgetWait = dir, time.Minute // so a slow machine's answers count
	t.Cleanup(func() { svcDir, budgetWait = old, wait })
	if l, err = keys.OpenLedger(filepath.Join(dir, "spend.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	ks := &keys.Server{Ledger: l, Limits: func(string) (keys.Limits, error) { return lim, nil }}
	b := &broker.Server{Name: "keys", Dir: dir, By: "keys", Peer: func(net.Conn) (uint32, error) { return 0, nil }, Spend: ks.Spend, TraceSpend: ks.TraceSpend}
	sock, err := net.Listen("unix", filepath.Join(dir, "svc-keys.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sock.Close() })
	go b.ServeControl(sock)
	return l, func() { sock.Close() }
}

// pays books a request that cost cents, or that still runs with so much held for it.
func pays(t *testing.T, l *keys.Ledger, id, agent, trace, task string, cents int64, ended bool) {
	t.Helper()
	if err := l.Reserve(id, agent, trace, task, "m", keys.Cents(cents), keys.Limits{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ended {
		if err := l.Settle(id, keys.Cents(cents)); err != nil {
			t.Fatal(err)
		}
	}
}

// #1132: budget.show has the limits that budgets.toml sets, the active agents, and agentbox-keys' report of the last days as it is. If keys is away
// or refuses, noSpend says why, and the rest stands. A budgets.toml that doesn't parse is the answer. agentboxd can't ask.
func TestBudgetShow(t *testing.T) {
	x := newCacheFix(t) // the agents ga and gb, and gc was removed
	l, stop := keysService(t, keys.Limits{Capped: true, Split: map[string]int64{"ga": keys.Cents(600), "gb": keys.Cents(400)}})
	pays(t, l, "r1", "ga", "trace_1", "task_1", 5, true)
	pays(t, l, "r2", "ga", "trace_1", "task_1", 7, false)
	show := func(days string) map[string]json.RawMessage {
		t.Helper()
		var rep map[string]json.RawMessage
		if err := json.Unmarshal(x.s.line(sockAdmin, []byte(`{"op":"budget.show"`+days+`}`)), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	day := time.Now().UTC().Unix() / 86400
	rep := show(`,"days":2`)
	var got keys.Report
	if err := json.Unmarshal(rep["spend"], &got); err != nil || string(rep["ok"]) != "true" || string(rep["limits"]) != "{}" || string(rep["agents"]) != `["ga","gb"]` || rep["noSpend"] != nil {
		t.Fatalf("no budgets.toml: %s, %v", jsonOf(rep), err)
	}
	if want := []keys.DaySpend{{Day: got.Today, Agent: "ga", Cost: keys.Cost{Spent: keys.Cents(5), Held: keys.Cents(7)}}}; got.Today-day > 1 || fmt.Sprint(got.Days) != fmt.Sprint(want) ||
		fmt.Sprint(got.May) != fmt.Sprint(map[string]int64{"ga": keys.Cents(600), "gb": keys.Cents(400)}) {
		t.Errorf("the report %+v, want today %d with %+v", got, day, want)
	}

	file := "keys.day_cap_cents = 1000\nkeys.agent_day_share.ga = 600\n"
	if err := os.WriteFile(x.s.cfg.Budgets, []byte(file), 0o644); err != nil {
		t.Fatal(err)
	}
	if rep := show(`,"days":31`); string(rep["limits"]) != `{"keys.agent_day_share.ga":600,"keys.day_cap_cents":1000}` || rep["spend"] == nil {
		t.Errorf("a budgets.toml: %s", jsonOf(rep))
	}
	for _, days := range []string{"", `,"days":32`, `,"days":-1`} {
		if rep := show(days); string(rep["ok"]) != "true" || rep["spend"] != nil || !strings.Contains(string(rep["noSpend"]), "the days go from 1 to 31") || string(rep["agents"]) != `["ga","gb"]` {
			t.Errorf("days %q: %s", days, jsonOf(rep))
		}
	}
	stop()
	if rep := show(`,"days":1`); string(rep["ok"]) != "true" || rep["spend"] != nil || len(rep["noSpend"]) < 5 || !strings.Contains(string(rep["limits"]), `"keys.day_cap_cents":1000`) {
		t.Errorf("agentbox-keys is down: %s", jsonOf(rep))
	}
	if len(x.recs) != 0 {
		t.Errorf("a read left records: %v", x.recs)
	}

	if err := os.WriteFile(x.s.cfg.Budgets, []byte("keys.day_cap = 1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if rep := show(`,"days":1`); string(rep["ok"]) != "false" || !strings.Contains(string(rep["error"]), "line 1: unknown key keys.day_cap") {
		t.Errorf("a budgets.toml with a typo: %s", jsonOf(rep))
	}
	if got := string(x.s.line(sockGate, []byte(`{"op":"budget.show","days":1}`))); !strings.Contains(got, `"ok":false`) {
		t.Errorf("on agentboxd's socket: %s", got)
	}
}

// #1132: budget.set{limits} changes only the keys that it names and answers what the file had for them. The checks, the records, the day shares and
// the caches' limits are those of budget.set{budgets}: the INTENT has the whole file as it will be. What is refused leaves the file and the log as
// they are.
func TestBudgetSetLimits(t *testing.T) {
	x := newCacheFix(t)
	set := func(limits string) map[string]any {
		t.Helper()
		x.recs = nil
		var rep map[string]any
		if err := json.Unmarshal(x.s.line(sockAdmin, []byte(`{"op":"budget.set",`+limits+`}`)), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	file := func() string {
		b, err := os.ReadFile(x.s.cfg.Budgets)
		if err != nil {
			return err.Error()
		}
		_, after, _ := strings.Cut(string(b), "\n") // the line that says who wrote it
		return after
	}
	for _, c := range []struct{ name, limits, was, file string }{
		{"no file yet", `"limits":{"keys.day_cap_cents":1000}`, `{}`, "keys.day_cap_cents = 1000\n"},
		{"two more, a share with the cap that it is a part of", `"limits":{"keys.agent_day_share.ga":600,"cache.agent_max_bytes":1073741824}`, `{"keys.day_cap_cents":1000}`,
			"cache.agent_max_bytes = 1073741824\nkeys.agent_day_share.ga = 600\nkeys.day_cap_cents = 1000\n"},
		{"no share, so nothing of the cap", `"limits":{"keys.trace_cents":40}`, `{}`,
			"cache.agent_max_bytes = 1073741824\nkeys.agent_day_share.ga = 600\nkeys.day_cap_cents = 1000\nkeys.trace_cents = 40\n"},
		{"back from that", `"limits":{"keys.trace_cents":null}`, `{"keys.trace_cents":40}`, "cache.agent_max_bytes = 1073741824\nkeys.agent_day_share.ga = 600\nkeys.day_cap_cents = 1000\n"},
		{"new values", `"limits":{"keys.day_cap_cents":2000,"keys.trace_cents":50}`, `{"keys.day_cap_cents":1000}`,
			"cache.agent_max_bytes = 1073741824\nkeys.agent_day_share.ga = 600\nkeys.day_cap_cents = 2000\nkeys.trace_cents = 50\n"},
		{"back to the default, also the share of an agent that isn't there", `"limits":{"keys.trace_cents":null,"keys.agent_day_share.ga":null,"keys.agent_day_share.gz":null}`,
			`{"keys.agent_day_share.ga":600,"keys.day_cap_cents":2000,"keys.trace_cents":50}`, "cache.agent_max_bytes = 1073741824\nkeys.day_cap_cents = 2000\n"},
	} {
		rep := set(c.limits)
		if jsonOf(rep) != `{"ok":true,"was":`+c.was+`}` || file() != c.file {
			t.Fatalf("%s: %s, and the file is\n%s\nwant was %s and\n%s", c.name, jsonOf(rep), file(), c.was, c.file)
		}
		b, _ := budgets.Parse(c.file)
		if x.types() != "INTENT RESULT" || jsonOf(x.recs[0]["args"]) != `{"budgets":`+jsonOf(b)+`}` || x.recs[0]["name"] != "budget.set" || x.recs[0]["origin"] != "admin" || x.recs[1]["status"] != "executed" {
			t.Fatalf("%s: the records %v, want the file's values", c.name, x.recs)
		}
	}
	if sh, err := budgets.ReadShares(x.s.cfg.Shares); err != nil || sh.CapCents != 2000 || sh.Agents["ga"] != 1000 || sh.Agents["gb"] != 1000 {
		t.Errorf("the day shares %+v, %v", sh, err)
	}
	if len(x.limits) != 2 {
		t.Errorf("the caches' limits %v", x.limits)
	}

	last := file()
	task := ids.New(ids.Task)
	for _, c := range []struct{ name, limits, err string }{
		{"a typo", `"limits":{"keys.day_cap":5}`, "budgets: unknown key keys.day_cap"},
		{"a good one and a typo", `"limits":{"keys.trace_cents":5,"keys.day_cap":5}`, "budgets: unknown key keys.day_cap"},
		{"a typo in an agent's name", `"limits":{"keys.agent_day_share.gz":600}`, "budgets: keys.agent_day_share.gz: there is no agent gz. agentbox agent list shows their names"},
		{"a removed agent", `"limits":{"keys.agent_day_share.ga":600,"keys.agent_day_share.gc":600}`, "there is no agent gc."},
		{"two of them, past the cap too", `"limits":{"keys.agent_day_share.gz":2001,"keys.agent_day_share.gy":5}`, "there is no agent gy."},
		{"out of range", `"limits":{"bus.keep_days":0}`, "bus.keep_days is out of range: 1 to 365"},
		{"a share past the cap", `"limits":{"keys.agent_day_share.ga":2001}`, "day shares sum above keys.day_cap_cents 2000"},
		{"a share without a cap", `"limits":{"keys.agent_day_share.ga":5,"keys.day_cap_cents":null}`, "day shares need keys.day_cap_cents"},
		{"no key", `"limits":{}`, "budget.set needs budgets, or limits, or task and asks"},
		{"nothing", `"limits":null`, "budget.set needs budgets, or limits, or task and asks"},
		{"a file and a key", `"budgets":"","limits":{"keys.trace_cents":5}`, "budget.set needs budgets, or limits, or task and asks"},
		{"a task and a key", `"task":"` + task + `","asks":3,"limits":{"keys.trace_cents":5}`, "budget.set takes budgets, or limits, or a task id and asks"},
	} {
		if rep := set(c.limits); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), c.err) || file() != last || len(x.recs) != 0 {
			t.Errorf("%s: %s with the records %v and the file\n%s\nwant %q", c.name, jsonOf(rep), x.recs, file(), c.err)
		}
	}
	for _, v := range []string{`"5"`, "1.5", "1e30", "true", "9223372036854775808"} { // the request itself doesn't decode
		if rep := set(`"limits":{"keys.trace_cents":` + v + `}`); rep["ok"] != false || file() != last || len(x.recs) != 0 {
			t.Errorf("a value of %s: %s", v, jsonOf(rep))
		}
	}
	// a file that somebody broke by hand isn't read as if it were empty, which would take its limits away
	broken := "# mine\nkeys.day_cap_cents = a lot\n"
	if err := os.WriteFile(x.s.cfg.Budgets, []byte(broken), 0o644); err != nil {
		t.Fatal(err)
	}
	if rep := set(`"limits":{"keys.trace_cents":5}`); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "line 2: not key = <integer>") || file() != "keys.day_cap_cents = a lot\n" {
		t.Errorf("a broken file: %s, and it is now %q", jsonOf(rep), file())
	}
}

// #1132: a whole budgets.toml may name an agent that isn't there yet, as before. If a step after the file fails, the answer and the RESULT say that the
// limits changed, and the next change does that step again.
func TestBudgetSetSteps(t *testing.T) {
	x := newCacheFix(t)
	set := func(req string) map[string]any {
		t.Helper()
		x.recs = nil
		var rep map[string]any
		if err := json.Unmarshal(x.s.line(sockAdmin, []byte(`{"op":"budget.set",`+req+`}`)), &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	}
	if rep := set(`"budgets":"keys.day_cap_cents = 1000\nkeys.agent_day_share.later = 600\n"`); rep["ok"] != true || rep["was"] != nil {
		t.Errorf("a file with an agent that isn't there yet: %s", jsonOf(rep))
	}
	good := x.s.limitCache
	x.s.limitCache = func(string, uint64) error { return errors.New("no such quota group") }
	const said = "the budgets changed, but not everything follows them yet, and the next budget.set tries that again: ga: no such quota group"
	for _, req := range []string{`"limits":{"keys.day_cap_cents":2000}`, `"budgets":"keys.day_cap_cents = 2000\n"`} {
		rep := set(req)
		b, err := budgets.Read(x.s.cfg.Budgets)
		sh, _ := budgets.ReadShares(x.s.cfg.Shares)
		if rep["ok"] != false || !strings.HasPrefix(fmt.Sprint(rep["error"]), said) || err != nil || b.Get("keys.day_cap_cents") != 2000 || sh.CapCents != 2000 {
			t.Errorf("%s, and a cache's limit fails: %s, with the file %v and the shares %+v", req, jsonOf(rep), b, sh)
		}
		if x.types() != "INTENT RESULT" || x.recs[1]["status"] != "failed" || !strings.HasPrefix(fmt.Sprint(x.recs[1]["detail"]), said) {
			t.Errorf("%s: the records %v", req, x.recs)
		}
	}
	x.s.limitCache = good
	if rep := set(`"limits":{"bus.keep_days":8}`); rep["ok"] != true || len(x.limits) != 2 {
		t.Errorf("the next change: %s, and the caches' limits %v", jsonOf(rep), x.limits)
	}
	// the file itself can't be written: nothing changed, and nothing says that it did
	x.s.cfg.Budgets = filepath.Join(x.s.cfg.Budgets, "no-dir", "budgets.toml")
	if rep := set(`"budgets":"bus.keep_days = 9\n"`); rep["ok"] != false || strings.Contains(fmt.Sprint(rep["error"]), "changed") || x.recs[1]["status"] != "failed" {
		t.Errorf("no file: %s, %v", jsonOf(rep), x.recs)
	}
}

// #1132: two changes of single keys at once are both in the file: each reads it after the other one is through.
func TestBudgetSetLimitsSerialized(t *testing.T) {
	x := newCacheFix(t)
	held, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	x.s.audit = func(map[string]any) error {
		if calls.Add(1) == 1 { // the first one's INTENT: it has read the file, and not written it
			close(held)
			<-release
		}
		return nil
	}
	n := int64(1)
	done := make(chan reply, 2)
	set := func(k string) { done <- x.s.budgetSet(request{Limits: map[string]*int64{k: &n}}) }
	go set("keys.trace_cents")
	<-held
	go set("cache.max_idle_days")
	time.Sleep(300 * time.Millisecond) // run at once, it would write the file here, and the first one would write its own over it
	close(release)
	for range 2 {
		if rep := <-done; rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	if b, err := budgets.Read(x.s.cfg.Budgets); err != nil || len(b) != 2 {
		t.Errorf("the file has %v, %v; want both keys", b, err)
	}
}

// #1132: agentbox task result gets what the task cost, and for the task that started others the cost of all of them. A task that asked no vendor has
// none. If keys is away, the answer says that the cost isn't known, and is the same but for that.
func TestTaskCost(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	l, stop := keysService(t, keys.Limits{})
	r.t.cfg.Svc = func(string, map[string]any) (map[string]any, error) {
		return map[string]any{"ok": true, "state": "completed"}, nil
	}
	trace, other := ids.New(ids.Trace), ids.New(ids.Trace)
	row := func(trace string, parent any) string {
		t.Helper()
		id := ids.New(ids.Task)
		if _, err := r.db.Exec(`INSERT INTO task_registry(task, parent, agent, uid, chain, origin, trace, deadline, asks_budget) VALUES(?,?,'claude',70001,'[]','admin',?,1,0)`, id, parent, trace); err != nil {
			t.Fatal(err)
		}
		return id
	}
	first := row(trace, nil)
	child := row(trace, first)
	grandchild, idle := row(trace, child), row(trace, first)
	alone, silent := row(other, nil), row(ids.New(ids.Trace), nil)
	boss := row(ids.New(ids.Trace), nil) // it sent nothing itself, and its child did
	var bossTrace string
	r.db.QueryRow(`SELECT trace FROM task_registry WHERE task=?`, boss).Scan(&bossTrace)
	helper := row(bossTrace, boss)
	pays(t, l, "r1", "claude", trace, first, 5, true)
	pays(t, l, "r2", "claude", trace, first, 2, false)
	pays(t, l, "r3", "claude", trace, child, 30, true)
	pays(t, l, "r4", "claude", trace, grandchild, 100, false)
	pays(t, l, "r5", "claude", other, alone, 9, true)
	pays(t, l, "r6", "claude", bossTrace, helper, 4, true)
	const ok = `{"ok":true,"state":"completed"}`
	cost := func(spent, held int64) string {
		return fmt.Sprintf(`{"spent":%d,"held":%d}`, keys.Cents(spent), keys.Cents(held))
	}
	result := func(id string) string {
		return strings.TrimSpace(string(s.line(sockAdmin, []byte(`{"op":"task.result","id":"`+id+`"}`))))
	}
	for _, c := range []struct{ name, id, want string }{
		{"a task that started others", first, `{"cost":` + cost(5, 2) + `,"costOfAll":` + cost(35, 102) + `,"ok":true,"state":"completed"}`},
		{"a child that has one of its own", child, `{"cost":` + cost(30, 0) + `,"ok":true,"state":"completed"}`},
		{"a request that still runs", grandchild, `{"cost":` + cost(0, 100) + `,"ok":true,"state":"completed"}`},
		{"a child that asked no vendor", idle, ok},
		{"a task that started none", alone, `{"cost":` + cost(9, 0) + `,"ok":true,"state":"completed"}`},
		{"a task that asked no vendor", silent, ok},
		{"only its child asked one", boss, `{"cost":` + cost(0, 0) + `,"costOfAll":` + cost(4, 0) + `,"ok":true,"state":"completed"}`},
		{"no row, a task of an imported box", ids.New(ids.Task), ok},
	} {
		if got := result(c.id); got != c.want {
			t.Errorf("%s: %s\nwant %s", c.name, got, c.want)
		}
	}
	r.t.cfg.Svc = func(string, map[string]any) (map[string]any, error) {
		return map[string]any{"ok": false, "reason": "no_task"}, nil
	}
	if got := result(first); got != `{"ok":false,"reason":"no_task"}` {
		t.Errorf("a refusal: %s", got)
	}
	r.t.cfg.Svc = func(string, map[string]any) (map[string]any, error) {
		return map[string]any{"ok": true, "state": "completed"}, nil
	}
	stop()
	for name, c := range map[string]struct{ id, want string }{
		"a task that asked":                  {first, `{"noCost":true,"ok":true,"state":"completed"}`},
		"one that didn't, as far as we know": {silent, `{"noCost":true,"ok":true,"state":"completed"}`},
		"no row, a task of an imported box":  {ids.New(ids.Task), ok},
	} {
		if got := result(c.id); got != c.want {
			t.Errorf("agentbox-keys is down, %s: %s, want %s", name, got, c.want)
		}
	}
}
