package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/rootd/accounts"
)

type cacheFix struct {
	s      *server
	recs   []map[string]any
	alerts []string
	svc    []map[string]any
	svcRep map[string]any
	svcErr error
	remade []string
	limits map[string]uint64
	nested map[string][]string
}

func newCacheFix(t *testing.T) *cacheFix {
	t.Helper()
	dir := t.TempDir()
	db, err := OpenDB(filepath.Join(dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, n := range []string{"ga", "gb", "gc"} {
		if _, err := accounts.Add(db, n, 0, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	accounts.Retire(db, "gc", time.Now(), nil)
	x := &cacheFix{limits: map[string]uint64{}, nested: map[string][]string{}}
	x.s = &server{db: db, cfg: Config{Budgets: filepath.Join(dir, "budgets.toml"), Shares: filepath.Join(dir, "day-shares.json"),
		Alert: func(title, msg string) error { x.alerts = append(x.alerts, title+": "+msg); return nil }},
		audit:       func(r map[string]any) error { x.recs = append(x.recs, r); return nil },
		proxyActive: func() (bool, error) { return x.svcRep != nil || x.svcErr != nil, nil },
		recreateCache: func(a accounts.Agent) error {
			x.remade = append(x.remade, a.Name)
			return nil
		},
		limitCache: func(p string, max uint64) error { x.limits[p] = max; return nil },
		nested:     func(p string) ([]string, error) { return x.nested[p], nil }}
	x.s.tasks = &tasks{cfg: TaskConfig{Svc: func(svc string, req map[string]any) (map[string]any, error) {
		x.svc = append(x.svc, req)
		return x.svcRep, x.svcErr
	}}}
	return x
}

func (x *cacheFix) types() string {
	var t []string
	for _, r := range x.recs {
		t = append(t, r["type"].(string))
	}
	return strings.Join(t, " ")
}

// cache.purge (§5.3, A-G12): INTENT, then the running proxy's purge, or with the proxy stopped rootd re-makes the
// store, and also when the proxy answers that its purge failed: it has canceled the agent's fills by then (#910). A proxy
// that gives no answer is CACHE_PURGE_FAILED, and nothing is re-made behind its back.
func TestCachePurge(t *testing.T) {
	x := newCacheFix(t)
	if rep := x.s.cachePurge(request{Agent: "gz"}); rep["ok"] != false || len(x.recs) != 0 {
		t.Fatalf("an unknown agent: %v %v", rep, x.recs)
	}
	if rep := x.s.cachePurge(request{Agent: "ga"}); rep["ok"] != true || strings.Join(x.remade, ",") != "ga" || len(x.svc) != 0 {
		t.Fatalf("proxy stopped: %v, re-made %v, svc %v", rep, x.remade, x.svc)
	}
	x.svcRep = map[string]any{"ok": true}
	if rep := x.s.cachePurge(request{Agent: "gb"}); rep["ok"] != true || len(x.remade) != 1 || x.svc[0]["call"] != "cache.purge" || x.svc[0]["agent"] != "gb" {
		t.Fatalf("proxy running: %v, svc %v", rep, x.svc)
	}
	x.svcRep, x.svcErr = nil, errors.New("i/o timeout")
	if rep := x.s.cachePurge(request{Agent: "gb"}); rep["ok"] != false || rep["code"] != "CACHE_PURGE_FAILED" || len(x.remade) != 1 {
		t.Fatalf("proxy hung: %v, re-made %v", rep, x.remade)
	}
	if got := x.types(); got != "INTENT RESULT INTENT RESULT INTENT RESULT" {
		t.Fatalf("records %s", got)
	}
	if last := x.recs[len(x.recs)-1]; last["status"] != "failed" {
		t.Fatalf("the failed purge's RESULT: %v", last)
	}
	x.svcRep, x.svcErr = map[string]any{"ok": false, "error": "disk quota exceeded"}, nil
	if rep := x.s.cachePurge(request{Agent: "gb"}); rep["ok"] != true || strings.Join(x.remade, ",") != "ga,gb" {
		t.Fatalf("a proxy whose purge failed: %v, re-made %v", rep, x.remade)
	}
	if last := x.recs[len(x.recs)-1]; last["status"] != "executed" {
		t.Fatalf("that purge's RESULT: %v", last)
	}
}

// cache.alert (§6.2 Alerts): only the three reasons no task can cause, an ALERT record each, and at most one ntfy
// alert per agent per 24 h with a count per reason since the last.
func TestCacheAlert(t *testing.T) {
	x := newCacheFix(t)
	for _, r := range []request{{Agent: "ga", Reason: "withdrawn"}, {Agent: "Bad", Reason: "sum_mismatch"}} {
		if rep := x.s.cacheAlert(r); rep["ok"] != false {
			t.Errorf("%+v: %v", r, rep)
		}
	}
	for _, reason := range []string{"sum_mismatch", "sum_mismatch", "blob_corrupt"} {
		if rep := x.s.cacheAlert(request{Agent: "ga", Reason: reason}); rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	x.s.cacheAlert(request{Agent: "gb", Reason: "sumdb_security"})
	if len(x.alerts) != 2 || x.alerts[0] != "agentbox: Go module cache: agent ga: sum_mismatch 1 (details in audit)" {
		t.Fatalf("alerts %q", x.alerts)
	}
	if n := strings.Count(x.types(), "ALERT"); n != 4 {
		t.Fatalf("%d ALERT records, want 4", n)
	}
	x.s.db.Exec(`UPDATE cache_alerts SET sent_at = sent_at - ?`, (25 * time.Hour).Milliseconds())
	x.s.cacheAlert(request{Agent: "ga", Reason: "sumdb_security"})
	if len(x.alerts) != 3 || x.alerts[2] != "agentbox: Go module cache: agent ga: sum_mismatch 1, sumdb_security 1, blob_corrupt 1 (details in audit)" {
		t.Fatalf("after 24 h: %q", x.alerts)
	}
}

// budget.set (C-G4): refused, with nothing written, when explicit shares pass the box cap or a value is outside its key's
// range, whose ends the error names (#949); otherwise the file, each active agent's cache limit and the recomputed day
// shares.
func TestBudgetSet(t *testing.T) {
	x := newCacheFix(t)
	over := "keys.day_cap_cents = 1000\nkeys.agent_day_share.ga = 700\nkeys.agent_day_share.gb = 400\n"
	if rep := x.s.budgetSet(request{Budgets: &over}); rep["ok"] != false || len(x.recs) != 0 {
		t.Fatalf("shares above the cap: %v", rep)
	}
	short := "bus.keep_days = 0\n"
	if rep := x.s.budgetSet(request{Budgets: &short}); rep["ok"] != false || len(x.recs) != 0 || !strings.Contains(fmt.Sprint(rep["error"]), "bus.keep_days is out of range: 1 to 365") {
		t.Fatalf("a value below its key's range: %v", rep)
	}
	if _, err := os.Stat(x.s.cfg.Budgets); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a refused budget.set wrote the file")
	}
	ok := "keys.day_cap_cents = 1000\nkeys.agent_day_share.ga = 700\ncache.agent_max_bytes = 1073741824\n"
	t0 := time.Now().UnixMilli()
	if rep := x.s.budgetSet(request{Budgets: &ok}); rep["ok"] != true {
		t.Fatal(rep)
	}
	if got := x.types(); got != "INTENT RESULT" {
		t.Fatalf("records %s", got)
	}
	ga, _ := accounts.Lookup(x.s.db, "ga")
	if x.limits[ga.Cache()] != 1<<30 || len(x.limits) != 2 {
		t.Fatalf("cache limits %v", x.limits)
	}
	sh, err := budgets.ReadShares(x.s.cfg.Shares)
	if err != nil || sh.CapCents != 1000 || sh.Agents["ga"] != 700 || sh.Agents["gb"] != 300 || len(sh.Agents) != 2 {
		t.Fatalf("shares %+v %v", sh, err)
	}
	// #364: the shares say when rootd split the cap, so keys keeps the spend before a split made during the day
	if t1 := time.Now().UnixMilli(); sh.At < t0 || sh.At > t1 {
		t.Fatalf("split at %d, want the budget.set's time, %d to %d", sh.At, t0, t1)
	}
	accounts.Add(x.s.db, "gd", 0, time.Now())
	t0 = time.Now().UnixMilli()
	x.s.refreshShares()
	if sh, _ = budgets.ReadShares(x.s.cfg.Shares); sh.Agents["gb"] != 150 || sh.Agents["gd"] != 150 || sh.Agents["ga"] != 700 || sh.At < t0 {
		t.Fatalf("after agent.add: %+v", sh)
	}
	// the same shares written again, by a rootd start or a budget.set that leaves them alone, are no new split: the
	// time stays, or keys would share out the cap's rest again from that moment's spend, and one agent's spend after
	// the split would move another's share
	sh.At = 1
	if err := os.WriteFile(x.s.cfg.Shares, sh.JSON(), 0o644); err != nil {
		t.Fatal(err)
	}
	x.s.refreshShares()
	same := "keys.day_cap_cents = 1000\nkeys.agent_day_share.ga = 700\ncache.agent_max_bytes = 2147483648\n"
	if rep := x.s.budgetSet(request{Budgets: &same}); rep["ok"] != true {
		t.Fatal(rep)
	}
	if got, _ := budgets.ReadShares(x.s.cfg.Shares); got.At != 1 || !maps.Equal(got.Agents, sh.Agents) {
		t.Fatalf("the same shares again: %+v, want %+v", got, sh)
	}
	t0 = time.Now().UnixMilli()
	moved := "keys.day_cap_cents = 1000\nkeys.agent_day_share.ga = 600\n"
	if rep := x.s.budgetSet(request{Budgets: &moved}); rep["ok"] != true {
		t.Fatal(rep)
	}
	if got, _ := budgets.ReadShares(x.s.cfg.Shares); got.Agents["ga"] != 600 || got.At < t0 {
		t.Fatalf("a new split: %+v", got)
	}
}

// F2.25+F2.36 (#362): budget.set's INTENT logs the values it parsed, not the file's text, so a valid budgets.toml over
// 1 KiB applies. Its RESULT detail is cut to 1 KiB, so auditd ACKs a long failure too.
func TestBudgetSetAuditsValues(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.Budgets, g.s.cfg.Shares = filepath.Join(g.dir, "budgets.toml"), filepath.Join(g.dir, "day-shares.json")
	text := "# the box's caps: no audit record keeps this line\nkeys.day_cap_cents = 100000\n"
	for i := range 40 {
		text += fmt.Sprintf("# agent-%02d's share\nkeys.agent_day_share.agent-%02d = 500\n", i, i)
	}
	if rep := g.s.budgetSet(request{Budgets: &text}); rep["ok"] != true || len(text) < 2048 {
		t.Fatalf("a valid %d-byte file: %v", len(text), rep)
	}
	if b, err := budgets.Read(g.s.cfg.Budgets); err != nil || len(b) != 41 || b.Get("keys.agent_day_share.agent-39") != 500 {
		t.Fatalf("budgets.toml: %v %v", b, err)
	}
	if c := g.chain(); strings.Contains(c, "no audit record keeps") || !strings.Contains(c, `"args":{"budgets":{"keys.agent_day_share.agent-00":500,`) ||
		!strings.Contains(c, `"keys.day_cap_cents":100000}}`) || !strings.Contains(c, `"status":"executed"`) {
		t.Fatalf("the INTENT and its RESULT: %s", c)
	}
	g.s.limitCache = func(string, uint64) error { return errors.New(strings.Repeat("x", 2000)) }
	if rep := g.s.budgetSet(request{Budgets: &text}); rep["ok"] != false {
		t.Fatalf("a failed cache limit: %v", rep)
	}
	const begins = "the budgets changed, but not everything follows them yet, and the next budget.set tries that again: claude: "
	if c := g.chain(); !strings.Contains(c, `"detail":"`+begins+strings.Repeat("x", 1024-len(begins))+`","opId":`) {
		t.Fatalf("no RESULT with the failure's first 1 KiB: %s", c[max(0, len(c)-3000):])
	}
}

// F2.40 (#362): budget.set, agent.add and agent.remove run one at a time, and each writes the day shares from the file
// and the agents it leaves, so keys never enforces a cap or a list of agents that budgets.toml and rootd.db no longer
// hold.
func TestBudgetSetSerialized(t *testing.T) {
	x := newCacheFix(t)
	x.s.tasks = nil // no task scan at agent.add
	x.s.store, x.s.applyOS = func(accounts.Agent, uint64) error { return nil }, func() error { return nil }
	var mu sync.Mutex
	x.s.audit = func(r map[string]any) error { mu.Lock(); defer mu.Unlock(); x.recs = append(x.recs, r); return nil }
	held, release := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	x.s.limitCache = func(string, uint64) error {
		if calls.Add(1) == 1 { // the first budget.set, after its file and its read of the agents
			close(held)
			<-release
		}
		return nil
	}
	first, second := "keys.day_cap_cents = 1000\n", "keys.day_cap_cents = 100\n"
	done := make(chan reply, 3)
	go func() { done <- x.s.budgetSet(request{Budgets: &first}) }()
	<-held
	go func() { done <- x.s.budgetSet(request{Budgets: &second}) }()
	go func() { done <- x.s.agentOp(request{Op: "agent.add", Args: json.RawMessage(`{"name":"gd"}`)}) }()
	time.Sleep(300 * time.Millisecond) // run at once, both would end here
	close(release)
	for range 3 {
		if rep := <-done; rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	b, _ := budgets.Read(x.s.cfg.Budgets)
	sh, err := budgets.ReadShares(x.s.cfg.Shares)
	if c := b.Get("keys.day_cap_cents"); err != nil || sh.CapCents != c || len(sh.Agents) != 3 || sh.Agents["gd"] != c/3 || sh.Agents["ga"] != c/3 {
		t.Fatalf("budgets.toml's cap is %d for ga, gb and gd, but keys reads %+v %v", c, sh, err)
	}
}

// F1.23 (#362): cache.alerts the proxy sends at once for one agent queue one ntfy alert, and the rest keep their count.
func TestCacheAlertConcurrent(t *testing.T) {
	x := newCacheFix(t)
	var mu sync.Mutex
	x.s.audit = func(r map[string]any) error { mu.Lock(); defer mu.Unlock(); x.recs = append(x.recs, r); return nil }
	x.s.cfg.Alert = func(title, msg string) error {
		time.Sleep(5 * time.Millisecond) // the outbox insert's fsync
		mu.Lock()
		defer mu.Unlock()
		x.alerts = append(x.alerts, msg)
		return nil
	}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() { x.s.cacheAlert(request{Agent: "ga", Reason: "sum_mismatch"}) })
	}
	wg.Wait()
	var counts string
	x.s.db.QueryRow(`SELECT counts FROM cache_alerts WHERE agent='ga'`).Scan(&counts)
	if len(x.alerts) != 1 || counts != `{"sum_mismatch":9}` {
		t.Fatalf("10 alerts at once: %d ntfy alerts %q, and %s held", len(x.alerts), x.alerts, counts)
	}
}

// The hourly sweep (§4.1, A-G13): a subvolume nested in an active agent's cache alerts; a clean store doesn't.
func TestSweepCaches(t *testing.T) {
	x := newCacheFix(t)
	x.s.sweepCaches()
	if len(x.alerts) != 0 {
		t.Fatalf("clean stores alerted: %q", x.alerts)
	}
	gb, _ := accounts.Lookup(x.s.db, "gb")
	x.nested[gb.Cache()] = []string{"data/cache/gb/sub"}
	x.s.sweepCaches()
	if len(x.alerts) != 1 || !strings.Contains(x.alerts[0], "agent gb: 1 nested subvolume") || x.types() != "ALERT" {
		t.Fatalf("alerts %q, records %s", x.alerts, x.types())
	}
}
