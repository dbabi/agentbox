package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
)

// casWrite is file.write's test executor with a CAS binder, as #28's will bind: admission of kind file for the
// content, the content kept as the replaced file's bytes, then testWrite's binding. Content "refuse" refuses after
// its Put, as a binder whose later check fails; content "big" stands for a replaced file one byte over the cap, which
// no request can carry under the 64 KiB args cap; content "swept" drops the ticket's reservation after its Put, as a
// sweep would have.
type casWrite struct{ testWrite }

func (w casWrite) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	content := str(args, "content")
	n := int64(len(content))
	if content == "big" {
		n = cas.FileMax + 1
	}
	t, rep := s.admitCAS(c, "file.write", cas.File, n)
	if rep != nil {
		return binding{}, rep
	}
	if t != nil {
		st, err := t.Stage()
		if err == nil {
			err = os.WriteFile(filepath.Join(st, "prev"), []byte(content), 0o600)
		}
		if err == nil {
			_, err = t.Put(filepath.Join(st, "prev"))
		}
		if err == nil && content == "swept" {
			_, err = s.db.Exec(`DELETE FROM cas_reservations WHERE holder=?`, c.id)
		}
		if err != nil {
			return binding{}, deny(floor(ops.EffectFailed, "", "file.write"), "test.cas")
		}
	}
	if content == "refuse" {
		return binding{}, deny(floor(ops.EffectFailed, "", "file.write"), "test.refuse")
	}
	return w.testWrite.Bind(s, c, args)
}

// casRig is the git rig with a content store under its dir and casWrite as file.write's executor, whose effect fails
// on content "fail"; ran counts the effects that ran, and atRun is what the store held for the last one's row while it
// ran.
type casRig struct {
	*gitRig
	ran, atRun int
	runMu      sync.Mutex // ran and atRun's; the git rig's own mu guards its alerts
}

func newCASRig(t *testing.T) *casRig {
	t.Helper()
	g := &casRig{gitRig: newGitRig(t)}
	g.withCAS(t)
	real := executors["file.write"]
	executors["file.write"] = casWrite{testWrite{func(id string, args map[string]any) (map[string]any, error) {
		held := g.held(t, id)
		g.runMu.Lock()
		g.ran, g.atRun = g.ran+1, held
		g.runMu.Unlock()
		if args["content"] == "fail" {
			return nil, errors.New("the test effect fails")
		}
		return nil, nil
	}}}
	t.Cleanup(func() { executors["file.write"] = real })
	return g
}

// withCAS gives the rig a content store in its dir, cas/, on a pool with room, and budgets.toml's defaults.
func (g *gitRig) withCAS(t *testing.T) string {
	t.Helper()
	d := filepath.Join(g.dir, "cas")
	if err := os.Mkdir(d, 0o755); err != nil {
		t.Fatal(err)
	}
	g.s.cas = &cas.Store{DB: g.s.db, Dir: d, Budgets: func() (budgets.Budgets, error) { return budgets.Read(g.s.budgetsPath()) },
		Space: func() (uint64, uint64, error) { return 100 << 30, 50 << 30, nil }, Fenced: g.s.fenced.Load, Full: g.s.casFull}
	if err := g.s.cas.Init(); err != nil {
		t.Fatal(err)
	}
	g.s.cfg.Budgets = filepath.Join(g.dir, "budgets.toml") // none yet: the defaults
	t.Cleanup(func() {
		filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
			if err == nil && e.IsDir() {
				os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	return d
}

// taskFor registers a live task of agent's, as the agent's own uid, with an ask budget, adding the agent if it is new.
// The agent gets the app its writes name, web, as AGENTBOX_TEST_APPS gives it on a test box: the resolver finds a
// path's app among the task's agent's own, by the task's uid (#746).
func (g *casRig) taskFor(t *testing.T, agent string, budget int) string {
	t.Helper()
	a, err := accounts.Lookup(g.s.db, agent)
	if err == nil {
		_, err = accounts.LookupApp(g.s.db, a.N, "web")
	}
	if err != nil {
		testApp(t, g.s.db, agent, "web") // the agent first, if it is new
		if a, err = accounts.Lookup(g.s.db, agent); err != nil {
			t.Fatal(err)
		}
	}
	id := ids.New(ids.Task)
	if _, err := g.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,?,?,?,?,?,?,?,?)`, id, agent, a.UID(), `["agent:`+agent+`"]`, "admin:x", ids.New(ids.Trace), time.Now().Add(time.Hour).UnixMilli(),
		time.Now().UnixMilli(), budget); err != nil {
		t.Fatal(err)
	}
	return id
}

// write is agent's file.write of content in task, with Cedar's outcome ("ask" asks, for review).
func (g *casRig) write(task, agent, content, outcome string) reply {
	b, _ := json.Marshal(map[string]any{"path": "/srv/web/a", "content": content})
	cause := ""
	if outcome == "ask" {
		cause = "review"
	}
	return g.s.taskOp(request{Op: "task.op", Name: "file.write", Task: task, Agent: agent, Args: b,
		Cedar: cedarObj(outcome, cause, nil, g.s.policy.Load().Digest(), seenEpochs(g.s, task))})
}

func (g *casRig) n(t *testing.T, q string, args ...any) int {
	t.Helper()
	var n int
	if err := g.s.db.QueryRow(q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// held is what the store holds for id: its reservations and refs.
func (g *casRig) held(t *testing.T, id string) int {
	return g.n(t, `SELECT count(*) FROM cas_reservations WHERE holder=?`, id) + g.n(t, `SELECT count(*) FROM cas_refs WHERE holder=?`, id)
}

func codeOf(rep reply) (string, string) {
	d, _ := rep["denial"].(ops.Denial)
	return d.Code, d.What
}

// TestAdmitRace: 100 concurrent bindings of one agent leave one open ask, of 10 agents three (§5.2: one pending
// CAS-binding P per agent, three per box), each in its own task, so no ask cap stands between. Every other binding
// gets own_cas_pending or BUSY and leaves nothing in the store.
func TestAdmitRace(t *testing.T) {
	for _, agents := range []int{1, 10} {
		t.Run(fmt.Sprint(agents, " agents"), func(t *testing.T) {
			g := newCASRig(t)
			names := []string{"claude"}
			for i := 1; i < agents; i++ {
				names = append(names, fmt.Sprintf("a%d", i))
			}
			type call struct{ task, agent string }
			calls := make([]call, 100)
			for i := range calls {
				calls[i].agent = names[i%agents]
				calls[i].task = g.taskFor(t, calls[i].agent, 3)
			}
			reps := make([]reply, len(calls))
			var wg sync.WaitGroup
			for i, c := range calls {
				wg.Add(1)
				go func() {
					defer wg.Done()
					reps[i] = g.write(c.task, c.agent, fmt.Sprint("content ", i), "ask")
				}()
			}
			wg.Wait()
			want := min(agents, cas.BoxPending)
			asked := 0
			for i, rep := range reps {
				switch code, what := codeOf(rep); {
				case code == "NEEDS_SIGNATURE":
					asked++
				case code == "ADMISSION_REJECTED" && what == "own_cas_pending", code == "BUSY":
				default:
					t.Errorf("binding %d: %v", i, rep)
				}
			}
			open := g.n(t, `SELECT count(*) FROM pending WHERE state='pending'`)
			if asked != want || open != want || g.n(t, `SELECT count(DISTINCT agent) FROM pending WHERE state='pending'`) != want {
				t.Fatalf("%d asks and %d open rows, want %d", asked, open, want)
			}
			if r, refs := g.n(t, `SELECT count(*) FROM cas_reservations`), g.n(t, `SELECT count(*) FROM cas_refs`); r != want || refs != want ||
				g.n(t, `SELECT count(*) FROM cas_reservations r JOIN pending p ON p.id = r.holder AND r.agent LIKE p.agent || '#%'`) != want {
				t.Fatalf("%d reservations and %d refs, not one per open ask", r, refs)
			}
			if st, _ := os.ReadDir(filepath.Join(g.s.cas.Dir, ".stage")); len(st) != 0 {
				t.Fatalf("staging leftovers: %v", st)
			}
		})
	}
}

// The ticket on every exit (#738): a binder that refuses after its Put, an ask the task's budget refuses, a quote,
// an ask that a human denies, and a run that executes or fails each leave the store holding nothing for the binding,
// and its slot free; an open ask holds its reservation and its object until its final move.
func TestCASTicketExits(t *testing.T) {
	g := newCASRig(t)
	empty := func(what string) {
		t.Helper()
		if n := g.n(t, `SELECT count(*) FROM cas_reservations`) + g.n(t, `SELECT count(*) FROM cas_refs`); n != 0 {
			t.Fatalf("%s: the store still holds %d rows", what, n)
		}
		if st, _ := os.ReadDir(filepath.Join(g.s.cas.Dir, ".stage")); len(st) != 0 {
			t.Fatalf("%s: staging leftovers %v", what, st)
		}
		if _, err := g.s.cas.Collect(); err != nil || g.n(t, `SELECT count(*) FROM cas`) != 0 {
			t.Fatalf("%s: an object stayed (%v)", what, err)
		}
	}
	task := g.taskFor(t, "claude", 3)
	if code, _ := codeOf(g.write(task, "claude", "refuse", "ask")); code != "EFFECT_FAILED" {
		t.Fatalf("a binder's refusal after its Put: %s", code)
	}
	empty("a binder's refusal")
	broke := g.taskFor(t, "claude", 0)
	if code, what := codeOf(g.write(broke, "claude", "one", "ask")); code != "ASK_CAP" || what != "task_budget" {
		t.Fatalf("an ask past the task's budget: %s %s", code, what)
	}
	empty("an ask the budget refused")
	q, _ := json.Marshal(map[string]any{"name": "file.write", "args": map[string]any{"path": "/srv/web/a", "content": "q"}})
	if qr := g.quoted(t, task, []any{json.RawMessage(q)}); len(qr.Items) != 1 || qr.Items[0].Exact {
		t.Fatalf("a quote: %+v", qr)
	}
	empty("a quote")
	// an open ask holds its slot, its reservation and the object it bound
	rep := g.write(task, "claude", "kept", "ask")
	d, _ := rep["denial"].(ops.Denial)
	if d.Code != "NEEDS_SIGNATURE" || g.held(t, d.ID) != 2 || g.n(t, `SELECT count(*) FROM cas_reservations WHERE holder=? AND agent='claude#1'`, d.ID) != 1 {
		t.Fatalf("an open ask: %v, holds %d", rep, g.held(t, d.ID))
	}
	if code, what := codeOf(g.write(g.taskFor(t, "claude", 3), "claude", "second", "ask")); code != "ADMISSION_REJECTED" || what != "own_cas_pending" {
		t.Fatalf("the agent's second binding: %s %s", code, what)
	}
	if rep := g.s.pendingAdmin(request{Op: "pending.deny", ID: d.ID}, "boxadmin"); rep["ok"] != true {
		t.Fatalf("pending.deny: %v", rep)
	}
	empty("a denied ask")
	// an ask past its window holds no slot before a tick moves it: the next binding, from another task, expires it first
	late, _ := g.write(task, "claude", "late", "ask")["denial"].(ops.Denial)
	g.s.db.Exec(`UPDATE pending SET created_at=created_at-960000, expires_at=expires_at-960000 WHERE id=?`, late.ID)
	rep = g.write(g.taskFor(t, "claude", 3), "claude", "after", "ask")
	if d, _ = rep["denial"].(ops.Denial); d.Code != "NEEDS_SIGNATURE" || g.n(t, `SELECT count(*) FROM pending WHERE id=? AND state='expired'`, late.ID) != 1 ||
		g.held(t, late.ID) != 0 {
		t.Fatalf("a binding after an ask's window: %v; that ask holds %d", rep, g.held(t, late.ID))
	}
	if rep := g.s.pendingAdmin(request{Op: "pending.deny", ID: d.ID}, "boxadmin"); rep["ok"] != true {
		t.Fatalf("pending.deny: %v", rep)
	}
	empty("an ask past its window")
	// a run: its own row holds the ref and the reservation while it executes, and its final move drops them, executed
	// or failed
	for _, c := range []struct{ content, code string }{{"runs", ""}, {"fail", "EFFECT_FAILED"}} {
		before := g.ran
		if code, _ := codeOf(g.write(task, "claude", c.content, "run")); code != c.code || g.ran != before+1 || g.atRun != 2 {
			t.Fatalf("a run of %q: %s, ran %d, its row held %d", c.content, code, g.ran-before, g.atRun)
		}
		empty("a run of " + c.content)
	}
	// a reservation a sweep dropped before the row binds no row, asked or run
	rows := g.n(t, `SELECT count(*) FROM pending`)
	for _, outcome := range []string{"ask", "run"} {
		if code, _ := codeOf(g.write(task, "claude", "swept", outcome)); code != "EFFECT_FAILED" || g.n(t, `SELECT count(*) FROM pending`) != rows {
			t.Fatalf("a %s with its reservation gone: %s", outcome, code)
		}
		empty("a " + outcome + " whose reservation went")
	}
}

// pendingCAS over the whole move table (#738): on each move it lists, a final one drops the row's refs and
// reservation and copies them to the row next names while that one is open or not inserted yet (a re-pend inserts it
// after the move), not to a final one; a move to an open state or to indeterminate keeps them; a move the table
// refuses changes nothing.
func TestCASTrigger(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	digest := strings.Repeat("ab", 32)
	if _, err := db.Exec(`INSERT INTO cas VALUES('debs', ?, 1, 1)`, digest); err != nil {
		t.Fatal(err)
	}
	row := func(state string) string {
		id, now := ids.New(ids.Pending), time.Now().UnixMilli()
		start, kind := "pending", "ask"
		if state == "executing" || state == "indeterminate" {
			start, kind = "executing", "run"
		}
		if _, err := db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
			VALUES(?,'task_x','claude','{}','{}',?,?,?,'',?,?,?)`, id, id, id, start, now+900000, now, kind); err != nil {
			t.Fatal(err)
		}
		if state != start {
			if _, err := db.Exec(`UPDATE pending SET state=? WHERE id=?`, state, id); err != nil {
				t.Fatal(err)
			}
		}
		return id
	}
	hold := func(id string) {
		if err := cas.Ref(db, cas.Debs, digest, id); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(`INSERT INTO cas_reservations VALUES(?, 'debs', 'claude', 7, 1)`, id); err != nil {
			t.Fatal(err)
		}
	}
	held := func(id string) (refs, res int) {
		db.QueryRow(`SELECT count(*) FROM cas_refs WHERE holder=?`, id).Scan(&refs)
		db.QueryRow(`SELECT count(*) FROM cas_reservations WHERE holder=? AND agent='claude' AND bytes=7`, id).Scan(&res)
		return refs, res
	}
	moves := strings.Split("pending>approved pending>denied pending>expired approved>executing approved>denied approved>expired "+
		"approved>refused executing>executed executing>failed executing>refused executing>indeterminate indeterminate>executed indeterminate>failed", " ")
	if !strings.Contains(strings.Join(strings.Fields(pendingMoves), " "), "'"+strings.Join(moves, "', '")+"'") {
		t.Fatalf("the move table is not the one this test walks: %s", pendingMoves)
	}
	final := map[string]bool{"executed": true, "failed": true, "refused": true, "denied": true, "expired": true}
	for _, m := range moves {
		from, to, _ := strings.Cut(m, ">")
		for _, next := range []string{"none", "open", "final", "later"} {
			id := row(from)
			hold(id)
			var n any
			switch next {
			case "open":
				n = row("pending")
			case "final":
				n = row("pending")
				db.Exec(`UPDATE pending SET state='expired' WHERE id=?`, n)
			case "later": // a re-pend: the next row comes after the move, in its transaction
				n = ids.New(ids.Pending)
			}
			if _, err := db.Exec(`UPDATE pending SET state=?, next=coalesce(?, next) WHERE id=?`, to, n, id); err != nil {
				t.Fatalf("%s: %v", m, err)
			}
			refs, res := held(id)
			if final[to] != (refs == 0 && res == 0) || !final[to] && (refs != 1 || res != 1) {
				t.Errorf("%s, next %s: the row holds %d refs and %d reservations", m, next, refs, res)
			}
			if s, ok := n.(string); ok {
				refs, res := held(s)
				copied := final[to] && next != "final"
				if copied != (refs == 1 && res == 1) || !copied && (refs != 0 || res != 0) {
					t.Errorf("%s, next %s: next holds %d refs and %d reservations", m, next, refs, res)
				}
			}
		}
	}
	// a move the table refuses aborts, and the row keeps what it holds
	id := row("pending")
	hold(id)
	if _, err := db.Exec(`UPDATE pending SET state='executed' WHERE id=?`, id); err == nil {
		t.Fatal("pending>executed moved")
	}
	if refs, res := held(id); refs != 1 || res != 1 {
		t.Fatal("a refused move dropped the row's holds")
	}
	// an update that leaves the state alone fires nothing
	db.Exec(`UPDATE pending SET notified=1 WHERE id=?`, id)
	if refs, res := held(id); refs != 1 || res != 1 {
		t.Fatal("a non-move dropped the row's holds")
	}
}

// Each admission refusal writes DENY with what and limit (#738): own_cas_pending with limit 1 and file_too_large
// with 65536 in the reply and the record; a box-wide refusal is BUSY with no reason or limit in the reply, and its
// record holds both. A store at its limit sends ALERT cas_full and one ntfy alert, at most once an hour.
func TestCASDeny(t *testing.T) {
	g := newCASRig(t)
	g.budgets(t, "cas.max_bytes = 100\n")
	refusal := func(rep reply) (ops.Denial, map[string]any) {
		t.Helper()
		d, ok := rep["denial"].(ops.Denial)
		if !ok || rep["detail"] != nil || rep["limit"] != nil {
			t.Fatalf("a reply holds more than its denial: %v", rep)
		}
		r := g.denyOfID(d.ID)
		if r == nil {
			t.Fatalf("no DENY record of %s", d.ID)
		}
		return d, r
	}
	task := g.taskFor(t, "claude", 3)
	d, r := refusal(g.write(task, "claude", "big", "ask"))
	if d.Code != "ADMISSION_REJECTED" || d.What != "file_too_large" || d.Limit == nil || *d.Limit != cas.FileMax ||
		r["what"] != "file_too_large" || r["limit"] != float64(cas.FileMax) {
		t.Fatalf("file_too_large: %s, its record %v", d.JSON(), r)
	}
	if rep := g.write(task, "claude", "fits", "ask"); rep["denial"].(ops.Denial).Code != "NEEDS_SIGNATURE" {
		t.Fatalf("an ask under the limit: %v", rep)
	}
	d, r = refusal(g.write(g.taskFor(t, "claude", 3), "claude", "more", "ask"))
	if d.What != "own_cas_pending" || *d.Limit != 1 || r["what"] != "own_cas_pending" || r["limit"] != float64(1) {
		t.Fatalf("own_cas_pending: %s, its record %v", d.JSON(), r)
	}
	ntfy := func() []string { g.mu.Lock(); defer g.mu.Unlock(); return append([]string(nil), g.alerts...) }
	alerts := len(ntfy())
	d, r = refusal(g.write(g.taskFor(t, "codex", 3), "codex", strings.Repeat("y", 97), "ask")) // 4 stored + 97 > 100
	if d.Code != "BUSY" || d.What != "" || d.Limit != nil || r["limit"] != float64(100) || !strings.Contains(fmt.Sprint(r["detail"]), "under the limit") {
		t.Fatalf("the store's limit: %s, its record %v", d.JSON(), r)
	}
	if a := g.records("ALERT", 1); len(a) != 1 || a[0]["reason"] != "cas_full" {
		t.Fatalf("ALERT cas_full: %v", a)
	}
	for i := 0; i < 100 && len(ntfy()) == alerts; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if got := ntfy()[alerts:]; len(got) != 1 || !strings.HasPrefix(got[0], "agentbox: content store full: ") {
		t.Fatalf("one ntfy alert: %q", got)
	}
	// within the hour, another refusal at the limit alerts neither
	refusal(g.write(g.taskFor(t, "gemini", 3), "gemini", strings.Repeat("z", 97), "ask"))
	time.Sleep(100 * time.Millisecond)
	if a := g.records("ALERT", 2); len(a) != 1 || len(ntfy()) != alerts+1 {
		t.Fatalf("a second alert within the hour: %v, %d ntfy", a, len(ntfy())-alerts)
	}
	// the box's three: a fourth agent's binding is BUSY, its record names the cap
	g.budgets(t, "")
	for _, a := range []string{"codex", "gemini"} {
		if rep := g.write(g.taskFor(t, a, 3), a, "fits", "ask"); rep["denial"].(ops.Denial).Code != "NEEDS_SIGNATURE" {
			t.Fatalf("%s: %v", a, rep)
		}
	}
	d, r = refusal(g.write(g.taskFor(t, "cursor", 3), "cursor", "fourth", "ask"))
	if d.Code != "BUSY" || r["limit"] != float64(3) || !strings.Contains(fmt.Sprint(r["detail"]), "3 CAS-binding") {
		t.Fatalf("the box's three: %s, its record %v", d.JSON(), r)
	}
}

// budget.set applies cas.max_bytes to cas/ (#738), with the cache limits and the day shares.
func TestBudgetSetCAS(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.Budgets, g.s.cfg.Shares = filepath.Join(g.dir, "budgets.toml"), filepath.Join(g.dir, "shares.json")
	var got []uint64
	g.s.limitCAS = func(b budgets.Budgets) error { got = append(got, b.CASMax(1000)); return nil }
	for _, c := range []struct {
		file string
		want uint64
	}{{"cas.max_bytes = 1073741824\n", 1 << 30}, {"", 100}} {
		if rep := g.s.budgetSet(request{Budgets: &c.file}); rep["ok"] != true {
			t.Fatalf("budget.set %q: %v", c.file, rep)
		}
		if len(got) == 0 || got[len(got)-1] != c.want {
			t.Fatalf("budget.set %q applied %v", c.file, got)
		}
	}
	g.s.limitCAS = func(budgets.Budgets) error { return errors.New("btrfs qgroup limit: no such qgroup") }
	text := "cas.max_bytes = 5\n"
	if rep := g.s.budgetSet(request{Budgets: &text}); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "cas/") {
		t.Fatalf("a limit that fails: %v", rep)
	}
}

// #363 for the store's slots: an agent's slot is its name and N, so a new agent of a removed agent's name doesn't wait
// on the removed one's indeterminate row, which keeps its own slot and object until op.resolve.
func TestCASNameReuse(t *testing.T) {
	g := newCASRig(t)
	rep := g.write(g.taskFor(t, "codex", 3), "codex", "old", "ask")
	d, _ := rep["denial"].(ops.Denial)
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("codex's ask: %v", rep)
	}
	for _, st := range []string{"approved", "executing", "indeterminate"} { // a final state holds no plaintext
		if _, err := g.s.db.Exec(`UPDATE pending SET state=:st, plaintext=CASE WHEN :st='indeterminate' THEN NULL ELSE plaintext END WHERE id=:id`,
			sql.Named("st", st), sql.Named("id", d.ID)); err != nil {
			t.Fatal(err)
		}
	}
	if code, what := codeOf(g.write(g.taskFor(t, "codex", 3), "codex", "again", "ask")); code != "ADMISSION_REJECTED" || what != "own_cas_pending" {
		t.Fatalf("the same agent, its row indeterminate: %s %s", code, what)
	}
	if _, err := accounts.Retire(g.s.db, "codex", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if rep := g.write(g.taskFor(t, "codex", 3), "codex", "new", "ask"); rep["denial"].(ops.Denial).Code != "NEEDS_SIGNATURE" {
		t.Fatalf("a new agent of the name: %v", rep)
	}
	if g.held(t, d.ID) != 2 {
		t.Fatal("the removed agent's indeterminate row lost its holds")
	}
}
