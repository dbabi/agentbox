package rootd

import (
	"database/sql"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/git"
	"agentbox/internal/rootd/accounts"

	"golang.org/x/crypto/ssh"
)

// moveTo walks row id along the move table to state, the way rootd's own moves take a row there: approved with a
// signer and approved_at, executing through approved, and executed, failed, refused and indeterminate through
// executing; a final state ends the row's plaintext.
func moveTo(t testing.TB, db *sql.DB, id, state string) {
	t.Helper()
	path := map[string][]string{"pending": nil, "approved": {"approved"}, "executing": {"approved", "executing"}, "denied": {"denied"},
		"expired": {"expired"}}
	steps, ok := path[state]
	if !ok {
		steps = []string{"approved", "executing", state}
	}
	for _, st := range steps {
		q, args := `UPDATE pending SET state=:st WHERE id=:id`, []any{sql.Named("st", st), sql.Named("id", id)}
		switch {
		case st == "approved":
			q = `UPDATE pending SET state=:st, signer=coalesce(signer, 'boxadmin:ssh'), approved_at=coalesce(approved_at, :now) WHERE id=:id`
			args = append(args, sql.Named("now", time.Now().UnixMilli()))
		case !openState(st):
			q = `UPDATE pending SET state=:st, plaintext=NULL WHERE id=:id`
		}
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s to %s: %v", id, st, err)
		}
	}
}

// earlier runs q on db as a release before the move table did: the rows it writes are the ones an upgrade finds.
func earlier(t testing.TB, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(`DROP TRIGGER pending_start; DROP TRIGGER pending_move`); err != nil {
		t.Fatal(err)
	}
	_, err := db.Exec(q, args...)
	if _, err2 := db.Exec(pendingMoves); err != nil || err2 != nil {
		t.Fatalf("%v; the move table again: %v", err, err2)
	}
}

// hold makes the runner wait before each claim until the returned release, as AGENTBOX_TEST_CLAIM_HOLD does. Call it
// before anything runs: the runner reads the path.
func (g *gitRig) hold(t *testing.T) (release func()) {
	t.Helper()
	if g.s.cfg.ClaimHold == "" {
		g.s.cfg.ClaimHold = filepath.Join(g.dir, "claim-hold")
	}
	if err := os.WriteFile(g.s.cfg.ClaimHold, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return func() { os.Remove(g.s.cfg.ClaimHold) }
}

// approveOnly is k's approval of id with no wait for the runner: the reply at commit.
func (g *gitRig) approveOnly(t *testing.T, k ssh.Signer, id string) reply {
	t.Helper()
	return g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: g.sign(t, k, id, approval.Namespace)}, "boxadmin:admin")
}

// intents is how many INTENT records the chain holds for op id.
func (g *gitRig) intents(id string) int {
	n := 0
	for _, l := range strings.Split(g.chain(), "\n") {
		if strings.Contains(l, `"type":"INTENT"`) && strings.Contains(l, `"opId":"`+id+`"`) {
			n++
		}
	}
	return n
}

// rowOf is row id's state, reason, signer, approved_at and whether it holds plaintext, and the box's used nonces.
func (g *gitRig) rowOf(id string) string {
	var st, reason, signer, sig string
	var at int64
	var plain bool
	var nonces int
	g.s.db.QueryRow(`SELECT state, coalesce(reason, ''), coalesce(signer, ''), coalesce(sig, ''), coalesce(approved_at, 0), plaintext IS NOT NULL,
		(SELECT count(*) FROM used_nonces) FROM pending WHERE id=?`, id).Scan(&st, &reason, &signer, &sig, &at, &plain, &nonces)
	return fmt.Sprint(st, " ", reason, " ", signer, " ", sig != "", " ", at, " ", plain, " ", nonces)
}

// fakeClock is a clock s.now reads, for the time rules.
type fakeClock struct{ ms atomic.Int64 }

func (c *fakeClock) now() time.Time { return time.UnixMilli(c.ms.Load()) }
func (c *fakeClock) set(ms int64)   { c.ms.Store(ms) }
func (c *fakeClock) add(ms int64)   { c.ms.Add(ms) }
func (c *fakeClock) at() (ms int64) { return c.ms.Load() }
func (g *gitRig) clocked() *fakeClock {
	c := &fakeClock{}
	c.set(time.Now().UnixMilli())
	g.s.now = c.now
	return c
}

// #350 TestStateGraph: rootd.db holds one move table. A row starts pending (kind ask or free) or executing (kind run),
// moves only as the table lists, and any other insert or move aborts; a write that keeps the state is no move. settle
// makes every final move and no other; the one statement that moves a row to approved is approve's, and the one that
// moves it to executing the claim's.
func TestStateGraph(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	n := 0
	insert := func(state, kind string) (string, error) {
		n++
		id := fmt.Sprint("pnd_", n)
		_, err := db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
			VALUES(?,'t','a','{}','{}',?,?,?,'k',2,1,?)`, id, id, id, state, kind)
		return id, err
	}
	states := []string{"pending", "approved", "executing", "executed", "refused", "failed", "indeterminate", "denied", "expired"}
	for _, st := range states {
		for _, kind := range []string{"ask", "free", "run"} {
			_, err := insert(st, kind)
			if want := st == "pending" && kind != "run" || st == "executing" && kind == "run"; (err == nil) != want {
				t.Errorf("a new %s row of kind %s: %v", st, kind, err)
			}
		}
	}
	moves := map[string][]string{"pending": {"approved", "denied", "expired"}, "approved": {"executing", "denied", "expired", "refused"},
		"executing": {"executed", "failed", "refused", "indeterminate"}, "indeterminate": {"executed", "failed"}}
	for _, from := range states {
		for _, to := range states {
			id, err := insert("pending", "ask")
			if err != nil {
				t.Fatal(err)
			}
			moveTo(t, db, id, from)
			_, err = db.Exec(`UPDATE pending SET state=? WHERE id=?`, to, id)
			if want := from == to || slices.Contains(moves[from], to); (err == nil) != want {
				t.Errorf("%s to %s: %v", from, to, err)
			}
		}
	}
	if id, _ := insert("pending", "free"); settle(db, final{state: "approved"}, `id=:id`, sql.Named("id", id)) == nil {
		t.Error("settle made a move to an open state")
	}
	// the statements in rootd that move a row: settle's, approve's and the claim's
	upd := regexp.MustCompile("UPDATE pending SET ([^`]*?)\\s+WHERE")
	var moving []string
	filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		b, _ := os.ReadFile(p)
		for _, m := range upd.FindAllStringSubmatch(string(b), -1) {
			if strings.Contains(m[1], "state=") {
				moving = append(moving, p+": "+strings.Fields(m[1][strings.Index(m[1], "state="):])[0])
			}
		}
		return nil
	})
	slices.Sort(moving)
	if want := []string{"state.go: state='approved',", "state.go: state='executing'", "state.go: state=:state,"}; !slices.Equal(moving, want) {
		t.Errorf("the statements that move a pending row: %q, want %q", moving, want)
	}
}

// #350 TestTimeRules: every instant comes from one Go clock. No rootd SQL reads the database's clock, and every time
// column of rootd.db is INTEGER. approve and the claim decide by s.clock(): an approval at P.expiresAt is
// approval_stale and one 1 ms before it approves, at approved_at :now_ms; a claim at P.expiresAt, or 15 min after
// approved_at, ends the row expired STALE:approval_expired, and one 1 ms before it claims.
func TestTimeRules(t *testing.T) {
	dbClock := regexp.MustCompile(`(?i)datetime\(|current_timestamp|strftime\(|julianday\(`)
	files := 0
	filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		files++
		if b, _ := os.ReadFile(p); dbClock.Match(b) {
			t.Errorf("%s reads the database's clock: %q", p, dbClock.FindAllString(string(b), -1))
		}
		return nil
	})
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	rows, err := db.Query(`SELECT m.name, p.name, p.type FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type='table'`)
	if err != nil {
		t.Fatal(err)
	}
	times := 0
	for rows.Next() {
		var table, col, typ string
		rows.Scan(&table, &col, &typ)
		if strings.HasSuffix(col, "_at") || strings.HasSuffix(col, "_ms") || col == "deadline" {
			times++
			if typ != "INTEGER" {
				t.Errorf("%s.%s is %s", table, col, typ)
			}
		}
	}
	rows.Close()
	if files < 20 || times < 20 {
		t.Fatalf("%d files, %d time columns: the walk read nothing", files, times)
	}

	g := newGitRig(t)
	c := g.clocked()
	n := 0
	ask := func() (string, int64) {
		n++
		id, _ := g.addP(t, fmt.Sprint("t", n))
		return id, g.pOf(t, id).ExpiresAt
	}
	id, exp := ask()
	c.set(exp)
	if rep := g.approveOnly(t, g.key, id); rep["reason"] != "approval_stale" {
		t.Errorf("an approval at P.expiresAt: %v", rep)
	}
	g.s.reqs.Lock() // no runner: the claims below are the test's
	id, exp = ask()
	c.set(exp - 1)
	if rep := g.approveOnly(t, g.key, id); rep["ok"] != true || !strings.Contains(g.rowOf(id), fmt.Sprint(" ", exp-1, " ")) {
		t.Errorf("an approval 1 ms before P.expiresAt: %v, row %s", rep, g.rowOf(id))
	}
	g.s.reqs.Unlock()
	if rep := g.s.execute(id); rep["state"] != "executed" {
		t.Errorf("a claim 1 ms before P.expiresAt: %v", rep)
	}
	// P.expiresAt at the claim, its approval 5 ms old
	g.s.reqs.Lock()
	id, exp = ask()
	c.add(5)
	g.approveOnly(t, g.key, id)
	g.s.reqs.Unlock()
	c.set(exp)
	if rep := g.s.execute(id); rep["state"] != "expired" || rep["reason"] != "STALE:approval_expired" || g.intents(id) != 0 {
		t.Errorf("a claim at P.expiresAt: %v", rep)
	}
	// 15 min after approved_at, with P's own window still open (its approved_at moved back past the ask's creation)
	for _, c2 := range []struct {
		back  int64
		state string
	}{{900_000, "expired"}, {899_999, "executed"}} {
		g.s.reqs.Lock()
		id, _ = ask()
		g.approveOnly(t, g.key, id)
		g.s.reqs.Unlock()
		g.s.db.Exec(`UPDATE pending SET approved_at=? WHERE id=?`, c.at()-c2.back, id)
		if rep := g.s.execute(id); rep["state"] != c2.state {
			t.Errorf("a claim %d ms after approved_at: %v", c2.back, rep)
		}
	}
	// a task's ask and ask.status read the same clock: at P.expiresAt the ask shows expired, 1 ms before it pending
	d := g.comment(t, g.task, 1)
	for _, c2 := range []struct {
		at    int64
		state string
	}{{*d.ExpiresAt - 1, "pending"}, {*d.ExpiresAt, "expired"}} {
		c.set(c2.at)
		if v, err := g.s.statusOf(g.task, d.ID); err != nil || v.Ask == nil || v.Ask.State != c2.state {
			t.Errorf("ask.status at %d, the ask expiring at %d: %+v %v", c2.at, *d.ExpiresAt, v.Ask, err)
		}
	}
}

// #350 TestApprove: the approval transaction. A signer no longer live at commit (revoked since its signature verified,
// another approver's name, an admin, or a passkey the lookup doesn't hold, #25) is refused. An approval at
// another h, of a row whose nonce is used, or of a row in any state but pending is approval_stale. None changes the
// row or uses a nonce. A valid one moves exactly that row to approved with its signer, signature and approved_at,
// uses P's nonce once, and replies {ok, state: approved} at commit.
func TestApprove(t *testing.T) {
	g := newGitRig(t)
	c := g.clocked()
	g.s.reqs.Lock() // no runner: the rows stay as the approval leaves them
	defer g.s.reqs.Unlock()
	hOf := func(id string) (h string) {
		g.s.db.QueryRow(`SELECT h FROM pending WHERE id=?`, id).Scan(&h)
		return h
	}
	g.approver(t, "gone")
	g.s.db.Exec(`UPDATE approvers SET revoked_at=1 WHERE name='gone'`)
	id, _ := g.addP(t, "p-dead")
	before := g.rowOf(id)
	for _, signer := range []string{"gone:ssh", "boxadmin:pk:cred1", "nobody:ssh", "boxadmin:admin", "boxadmin"} {
		if rep := g.s.approve(id, hOf(id), signer, sigJSON("x"), nil); fmt.Sprint(rep) != "map[ok:false reason:refused]" || g.rowOf(id) != before {
			t.Errorf("signer %s: %v, row %s, was %s", signer, rep, g.rowOf(id), before)
		}
	}
	for _, st := range []string{"approved", "executing", "executed", "failed", "refused", "indeterminate", "denied", "expired"} {
		id, _ := g.addP(t, "p-"+st)
		moveTo(t, g.s.db, id, st)
		before := g.rowOf(id)
		if rep := g.s.approve(id, hOf(id), "boxadmin:ssh", sigJSON("x"), nil); rep["reason"] != "approval_stale" || rep["state"] != st || g.rowOf(id) != before {
			t.Errorf("a row %s: %v, row %s, was %s", st, rep, g.rowOf(id), before)
		}
	}
	if rep := g.s.approve(id, strings.Repeat("0", 64), "boxadmin:ssh", sigJSON("x"), nil); rep["reason"] != "approval_stale" || g.rowOf(id) != before {
		t.Errorf("another h: %v, row %s", rep, g.rowOf(id))
	}
	// Go's check of P's own expiresAt: the column a root edit moved later approves nothing at P's expiry
	idx, _ := g.addP(t, "p-late")
	g.s.db.Exec(`UPDATE pending SET expires_at=expires_at+600000 WHERE id=?`, idx)
	c.set(g.pOf(t, idx).ExpiresAt)
	before = g.rowOf(idx)
	if rep := g.s.approve(idx, hOf(idx), "boxadmin:ssh", sigJSON("x"), nil); rep["reason"] != "approval_stale" || g.rowOf(idx) != before {
		t.Errorf("an approval at P.expiresAt, its column later: %v, row %s", rep, g.rowOf(idx))
	}
	idn, _ := g.addP(t, "p-nonce") // a pending row, at the clock as it is now, whose nonce is used
	g.s.db.Exec(`INSERT INTO used_nonces VALUES(?, 1)`, g.pOf(t, idn).Nonce)
	before = g.rowOf(idn)
	if rep := g.s.approve(idn, hOf(idn), "boxadmin:ssh", sigJSON("x"), nil); rep["reason"] != "approval_stale" || rep["state"] != "pending" ||
		rep["error"] != "approval_stale: its nonce is used" || g.rowOf(idn) != before {
		t.Errorf("a used nonce: %v, row %s", rep, g.rowOf(idn))
	}
	id, _ = g.addP(t, "p-good")
	c.add(7)
	var nonces int
	g.s.db.QueryRow(`SELECT count(*) FROM used_nonces`).Scan(&nonces)
	rep := g.approveOnly(t, g.key, id)
	var st, signer, sig string
	var at, used int64
	var after int
	g.s.db.QueryRow(`SELECT state, signer, sig, approved_at FROM pending WHERE id=?`, id).Scan(&st, &signer, &sig, &at)
	g.s.db.QueryRow(`SELECT used_at, (SELECT count(*) FROM used_nonces) FROM used_nonces WHERE nonce=?`, g.pOf(t, id).Nonce).Scan(&used, &after)
	if fmt.Sprint(rep) != "map[ok:true state:approved]" || st != "approved" || signer != "boxadmin:ssh" || sig != sigJSON(g.sign(t, g.key, id, approval.Namespace)) ||
		at != c.at() || used != c.at() || after != nonces+1 {
		t.Errorf("a valid approval: %v, row %s %s %s at %d, nonce used at %d (now %d), %d nonces (was %d)", rep, st, signer, sig, at, used, c.at(), after, nonces)
	}
}

// #350 TestApproveRaces: 50 approvals of one row at once give one approved, 49 approval_stale, one nonce and one
// effect. 50 approvals each racing a deny, a stop of the row's task and the removal of its signer never run an op a
// human denied, one whose task ended before its claim, or one whose key was removed before its claim: each row ends
// denied or refused with no INTENT, still pending, or executed once.
func TestApproveRaces(t *testing.T) {
	g := newGitRig(t)
	id, _ := g.addP(t, "racer")
	sig := g.sign(t, g.key, id, approval.Namespace)
	var wg sync.WaitGroup
	var ok, stale atomic.Int32
	start := make(chan struct{})
	for range 50 {
		wg.Go(func() {
			<-start
			switch rep := g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: sig}, ""); {
			case rep["ok"] == true:
				ok.Add(1)
			case rep["reason"] == "approval_stale":
				stale.Add(1)
			}
		})
	}
	close(start)
	wg.Wait()
	g.wait()
	var nonces, added int
	g.s.db.QueryRow(`SELECT count(*) FROM used_nonces`).Scan(&nonces)
	g.s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name='racer'`).Scan(&added)
	if st, _ := g.state(id); ok.Load() != 1 || stale.Load() != 49 || nonces != 1 || added != 1 || st != "executed" || g.intents(id) != 1 {
		t.Fatalf("50 at once: %d approved, %d stale, %d nonces, %d adds, row %s, %d INTENTs", ok.Load(), stale.Load(), nonces, added, st, g.intents(id))
	}
	// race runs other from just before the approval to well after it, by i
	race := func(what string, i int, id string, k ssh.Signer, other func()) string {
		t.Helper()
		sig := g.sign(t, k, id, approval.Namespace)
		var wg sync.WaitGroup
		wg.Go(func() { g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: sig}, "") })
		wg.Go(func() { time.Sleep(time.Duration(i%25) * 200 * time.Microsecond); other() })
		wg.Wait()
		g.wait()
		st, reason := g.state(id)
		want := 0
		if st == "executed" {
			want = 1
		}
		if n := g.intents(id); n != want {
			t.Errorf("%s: the row is %s %s with %d INTENTs", what, st, reason, n)
		}
		return st + " " + reason
	}
	seen := map[string]int{}
	g.budgets(t, "ask.agent_24h = 100\nask.agent_ops_24h = 100\n") // 50 tasks of one agent ask once each
	for i := range 50 {
		id, _ := g.addP(t, fmt.Sprint("d", i))
		seen["deny: "+race("a deny", i, id, g.key, func() { g.s.pendingAdmin(request{Op: "pending.deny", ID: id}, "boxadmin:admin") })]++
		task := g.startTaskID(t)
		d := g.comment(t, task, i+1)
		if d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("the stop race's ask: %s", d.JSON())
		}
		seen["stop: "+race("a stop", i, d.ID, g.key, func() { g.s.tasks.end(task, "claude", "canceled", false) })]++
		name := fmt.Sprint("r", i)
		k := g.approver(t, name)
		id, _ = g.addP(t, fmt.Sprint("a", i))
		seen["remove: "+race("a removal", i, id, k, func() { g.remove(name) })]++
	}
	for k := range seen {
		if !slices.Contains([]string{"deny: denied ASK_DENIED", "deny: executed ", "stop: denied TASK_ENDED", "stop: refused TASK_ENDED", "stop: executed ",
			"remove: pending ", "remove: denied STALE:signer_revoked", "remove: refused STALE:signer_revoked", "remove: executed "}, k) {
			t.Errorf("a race ended %q", k)
		}
	}
	t.Logf("outcomes: %v", seen)
}

// #350 TestClaim: the runner's claim, one BEGIN IMMEDIATE. An approved row is claimed and runs once, also with 20 claims
// of it at once. A signer whose revoked_at was written directly, and a passkey signer no credential of the lookup holds
// (#25), end the row refused STALE:signer_revoked; an approval past its 15 min ends it expired
// STALE:approval_expired; a stored P whose args root edited ends it refused EFFECT_FAILED (PLAN-G1), and so does a
// pending.bound that is no longer P's bound inputs. A row denied before the claim is not claimed. None writes an INTENT
// or runs. A stopping rootd claims nothing, and its drain waits for the runner held before its claim
// (AGENTBOX_TEST_CLAIM_HOLD), which then claims nothing either.
func TestClaim(t *testing.T) {
	g := newGitRig(t)
	approved := func(name string, k ssh.Signer) string {
		t.Helper()
		id, _ := g.addP(t, name)
		g.s.reqs.Lock() // no runner: each claim below is the test's
		rep := g.approveOnly(t, k, id)
		g.s.reqs.Unlock()
		if rep["ok"] != true {
			t.Fatalf("approve %s: %v", name, rep)
		}
		return id
	}
	added := func(name string) (n int) {
		g.s.db.QueryRow(`SELECT count(*) FROM approvers WHERE name=?`, name).Scan(&n)
		return n
	}
	id := approved("c-ok", g.key)
	var wg sync.WaitGroup
	var ran atomic.Int32
	for range 20 {
		wg.Go(func() {
			if g.s.execute(id)["ok"] == true { // a claim after the run also reads "executed", with ok false
				ran.Add(1)
			}
		})
	}
	wg.Wait()
	// a claim that comes once the row has run says executed too: the one INTENT and the one add show one run
	if st, _ := g.state(id); ran.Load() == 0 || st != "executed" || g.intents(id) != 1 || added("c-ok") != 1 {
		t.Errorf("20 claims at once: %d say executed, row %s, %d INTENTs, %d adds", ran.Load(), st, g.intents(id), added("c-ok"))
	}
	k := g.approver(t, "rev")
	for _, c := range []struct {
		what, edit, state, reason string
		k                         ssh.Signer
	}{
		{"its signer's revoked_at written", `UPDATE approvers SET revoked_at=1 WHERE name='rev'`, "refused", "STALE:signer_revoked", k},
		{"a passkey signer", `UPDATE pending SET signer='boxadmin:pk:cred1' WHERE id=:id`, "refused", "STALE:signer_revoked", g.key},
		{"approved 15 min ago", `UPDATE pending SET approved_at=approved_at-900000 WHERE id=:id`, "expired", "STALE:approval_expired", g.key},
		{"its stored args edited", `UPDATE pending SET op=replace(op, 'c-', 'x-') WHERE id=:id`, "refused", "EFFECT_FAILED", g.key},
		// the effect reads the row's bound inputs, which must be P's own
		{"pending.bound edited", `UPDATE pending SET bound=replace(bound, 'c-', 'x-') WHERE id=:id`, "refused", "EFFECT_FAILED", g.key},
		{"denied before its claim", `UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=:id`, "denied", "ASK_DENIED", g.key},
	} {
		name := "c-" + strings.ReplaceAll(c.what[:6], " ", "")
		id := approved(name, c.k)
		if _, err := g.s.db.Exec(c.edit, sql.Named("id", id)); err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		rep := g.s.execute(id)
		if st, reason := g.state(id); st != c.state || reason != c.reason || rep["state"] != c.state || g.intents(id) != 0 || added(name) != 0 {
			t.Errorf("%s: %v; row %s %s, %d INTENTs", c.what, rep, st, reason, g.intents(id))
		}
	}
	id = approved("c-stop", g.key)
	g.s.stopping.Store(true)
	if rep := g.s.execute(id); rep["state"] != "approved" || g.intents(id) != 0 {
		t.Errorf("a stopping rootd's claim: %v", rep)
	}
	// the drain waits for the runner held before its claim, which then claims nothing: rootd is stopping
	g.s.stopping.Store(false)
	release := g.hold(t)
	id, _ = g.addP(t, "c-held")
	if rep := g.approveOnly(t, g.key, id); rep["ok"] != true {
		t.Fatalf("approve: %v", rep)
	}
	done := make(chan bool, 1)
	go func() { done <- g.s.drain(time.Minute) }()
	select {
	case <-done:
		t.Fatal("the drain ended with the runner still held")
	case <-time.After(300 * time.Millisecond):
	}
	release()
	if !<-done {
		t.Fatal("the drain timed out")
	}
	if st, _ := g.state(id); st != "approved" || g.intents(id) != 0 || added("c-held") != 0 {
		t.Errorf("held through the drain: row %s, %d INTENTs", st, g.intents(id))
	}
	g.s.reqs.Unlock() // the drain's lock, which a stopping rootd keeps
	g.s.stopping.Store(false)
}

// #350 TestRecheck: before its INTENT, in order: the task is live or ended completed (a task of "" skips it), else
// TASK_ENDED; P's policyDigest and floorVersion are the live ones, else STALE{policy_changed}, also for a P made before
// a policy set that adds a forbid; the executor's Recheck, where a repo.merge onto a moved main is STALE{ref_moved}
// and main keeps its tip; the taint epochs, else STALE{taint_moved}, also for a subject that joined the task's set
// tainted. Each failure ends the row refused with its code and writes no INTENT or effect; with every check failing,
// the first in that order decides. A task's INTENT is origin gate, a human-started P's origin admin. A completed
// task's op still runs once its tainted workspace has left the task's view with its writer.
func TestRecheck(t *testing.T) {
	g := newGitRig(t)
	sent := map[string]int{} // the INTENTs rootd sent, ACKed or not, by op id: a re-check refuses before any
	send := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" {
			g.mu.Lock()
			sent[fmt.Sprint(r["opId"])]++
			g.mu.Unlock()
		}
		return send(r)
	}
	n := 0
	ask := func(task string) string { // approved, with no runner: each claim below is the test's
		t.Helper()
		n++
		d := g.comment(t, task, n)
		g.s.reqs.Lock()
		rep := g.approveOnly(t, g.key, d.ID)
		g.s.reqs.Unlock()
		if rep["ok"] != true {
			t.Fatalf("approve: %v", rep)
		}
		return d.ID
	}
	taint := func(sub string) {
		if err := g.s.audit(map[string]any{"type": "TAINT", "subject": sub, "source": "connect:example.com:443"}); err != nil {
			t.Fatal(err)
		}
	}
	refused := func(what, id, reason string) {
		t.Helper()
		execs := g.execs()
		rep := g.s.execute(id)
		g.mu.Lock()
		tried := sent[id]
		g.mu.Unlock()
		if st, r := g.state(id); st != "refused" || r != reason || rep["reason"] != reason || tried != 0 || g.execs() != execs {
			t.Errorf("%s: %v; row %s %s, %d INTENTs sent, %d execs", what, rep, st, r, tried, g.execs()-execs)
		}
	}
	// every check fails: the task ended (its end's step 6 not run yet), the policy set, the remote and the taint
	t1 := g.startTaskID(t)
	id := ask(t1)
	g.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='canceled' WHERE task=?`, t1)
	g.s.policy.Store(mustLoad(t, testForbid))
	g.node = "R_other"
	taint("task:" + t1)
	refused("every check failing", id, "TASK_ENDED")
	// with the task live: a P made before a policy set that adds a forbid
	g.s.policy.Store(mustLoad(t, ""))
	id = ask(g.startTaskID(t))
	g.s.policy.Store(mustLoad(t, testForbid))
	refused("a forbid added since", id, "STALE:policy_changed")
	g.s.policy.Store(mustLoad(t, ""))
	g.s.cfg.Version = "0.6.1"
	id = ask(g.startTaskID(t))
	g.s.cfg.Version = "0.6.0"
	refused("another release", id, "STALE:policy_changed")
	// the executor's Recheck before the taint
	t2 := g.startTaskID(t)
	id = ask(t2)
	taint("task:" + t2)
	refused("a moved remote and taint", id, "STALE:remote_changed")
	g.node = "R_1"
	t3 := g.startTaskID(t)
	id = ask(t3)
	taint("task:" + t3)
	refused("a moved epoch", id, "STALE:taint_moved")
	t3 = g.startTaskID(t)
	id = ask(t3)
	ref := git.RefSubject("claude", "app", "refs/heads/agent/claude/t")
	taint(ref)
	if err := g.s.audit(map[string]any{"type": "SUBJECT_ADD", "task": "task:" + t3, "subject": ref}); err != nil {
		t.Fatal(err)
	}
	refused("a tainted subject joined the set", id, "STALE:taint_moved")
	// a merge onto a moved main, then one onto the main it was bound to
	t4 := g.startTaskID(t)
	merge := func() string {
		args := map[string]any{"p": "app", "srcOid": oidB, "dstOid": oidA}
		d := denialOf(t, "repo.merge", args, g.opIn(t4, "repo.merge", args))
		g.s.reqs.Lock()
		g.approveOnly(t, g.key, d.ID)
		g.s.reqs.Unlock()
		return d.ID
	}
	id = merge()
	oidC := strings.Repeat("c", 40)
	g.repos["app"] = []string{oidC, oidA, oidB}
	refused("a merge onto a moved main", id, "STALE:ref_moved")
	g.repos["app"] = []string{oidA, oidB}
	if rep := g.s.execute(merge()); rep["state"] != "executed" || g.execs() != 1 {
		t.Errorf("a merge onto the bound main: %v, %d execs", rep, g.execs())
	}
	// the INTENT's origin: gate for a task's op, admin for a human-started P, which has no task to check
	id = ask(g.startTaskID(t))
	if rep := g.s.execute(id); rep["state"] != "executed" || !strings.Contains(g.record("INTENT", id), `"origin":"gate"`) {
		t.Errorf("a task's op: %v, INTENT %s", rep, g.record("INTENT", id))
	}
	id, _ = g.addP(t, "human")
	g.s.reqs.Lock()
	g.approveOnly(t, g.key, id)
	g.s.reqs.Unlock()
	if rep := g.s.execute(id); rep["state"] != "executed" || !strings.Contains(g.record("INTENT", id), `"origin":"admin"`) {
		t.Errorf("a human-started P: %v, INTENT %s", rep, g.record("INTENT", id))
	}
	// a completed task's approved op runs once the task's writer is gone: its tainted workspace leaves the task's view,
	// and the INTENT still binds the workspace's epoch, which auditd checks
	t5 := g.startTaskID(t)
	ws := accounts.WorkspaceSubject("claude", 70001)
	for _, r := range []map[string]any{{"type": "WRITER_ADD", "holder": "task:" + t5, "workspace": ws}, {"type": "TAINT", "subject": ws, "source": "connect:example.com:443"}} {
		if err := g.s.audit(r); err != nil {
			t.Fatal(err)
		}
	}
	id = ask(t5)
	g.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed' WHERE task=?`, t5)
	if err := g.s.audit(map[string]any{"type": "WRITER_DEL", "holder": "task:" + t5}); err != nil {
		t.Fatal(err)
	}
	if rep := g.s.execute(id); rep["state"] != "executed" || !strings.Contains(g.record("INTENT", id), `"`+ws+`":1`) {
		t.Errorf("a completed task's op, its workspace gone from its view: %v, INTENT %s", rep, g.record("INTENT", id))
	}
}

// #350 TestPRHeadLock: one lock per (remote, ref). A gh.pr.create holds its head's from its Recheck, which reads the
// head, through its effect; a repo.push of that ref waits for it before its effect, and a push of another ref doesn't.
// agentbox-git's headOid is GitHub's head.sha: one that isn't the signed OID raises one ALERT and one ntfy alert and
// stays out of the row's result and ask.status, and the signed one raises none. No lock outlives its holders.
func TestPRHeadLock(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	inRecheck, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	head := oidA
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch {
		case m["call"] == "remote.ref":
			once.Do(func() { close(inRecheck); <-release })
		case m["call"] == "exec" && m["name"] == "gh.pr.create":
			return map[string]any{"ok": true, "outputs": map[string]any{"remote": "origin", "headOid": head, "number": 7, "url": "u"}}, nil
		}
		return g.fakeGit(m)
	}
	pr := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
	push := func(ref string) string {
		args := map[string]any{"remote": "origin", "ref": ref, "oid": oidA}
		return denialOf(t, "repo.push", args, g.op("repo.push", args)).ID
	}
	dp, p1, p2 := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr)).ID, push("refs/heads/agent/claude/x"), push("refs/heads/agent/claude/y")
	execOf := func(id string) int {
		g.mu.Lock()
		defer g.mu.Unlock()
		return slices.IndexFunc(g.calls, func(c map[string]any) bool { return c["call"] == "exec" && c["id"] == id })
	}
	g.approveOnly(t, g.key, dp)
	<-inRecheck
	g.approveOnly(t, g.key, p1)
	g.approveOnly(t, g.key, p2)
	for i := 0; i < 500 && (g.intents(p1) == 0 || execOf(p2) < 0); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // p1's effect waits on the lock now, past its INTENT
	if st, _ := g.state(p2); st != "executed" || execOf(p1) >= 0 || g.intents(p1) != 1 {
		t.Errorf("with the PR between its head check and its POST: the other ref's push is %s; this ref's push exec at %d", st, execOf(p1))
	}
	close(release)
	g.wait()
	if a, b := execOf(dp), execOf(p1); a < 0 || b < a {
		t.Errorf("the PR's exec at %d, the push of its head at %d", a, b)
	}
	alerts := func() (n int) {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, a := range g.alerts {
			if strings.HasPrefix(a, "agentbox: pull request head: ") {
				n++
			}
		}
		return n
	}
	if alerts() != 0 || strings.Contains(g.chain(), `"reason":"pr_head"`) {
		t.Errorf("a PR at the signed head alerted: %v", g.alerts)
	}
	head = oidB // GitHub opened the second PR at another head
	pr["head"] = "refs/heads/agent/claude/z"
	d2 := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr)).ID
	if rep := g.approve(t, d2); rep["state"] != "executed" {
		t.Fatalf("the second PR: %v", rep)
	}
	for i := 0; i < 100 && !strings.Contains(g.chain(), `"reason":"pr_head"`); i++ {
		time.Sleep(20 * time.Millisecond) // the ALERT record goes out on its own goroutine
	}
	if alerts() != 1 || strings.Count(g.chain(), `"reason":"pr_head"`) != 1 || !strings.Contains(g.chain(), `"headOid":"`+oidB+`"`) {
		t.Errorf("a PR at another head: %d alerts, chain %s", alerts(), g.chain())
	}
	// the OID GitHub chose reaches no task (§5.3 Op outputs): the row keeps headOid "", and ask.status shows none
	var res string
	g.s.db.QueryRow(`SELECT result FROM pending WHERE id=?`, d2).Scan(&res)
	if v, err := g.s.statusOf(g.task, d2); err != nil || v.Ask == nil || v.Ask.Result != nil && v.Ask.Result.HeadOID != "" ||
		!strings.Contains(res, `"headOid":""`) || strings.Contains(res, oidB) {
		t.Errorf("a PR at another head: result %s, ask.status %+v %v", res, v.Ask, err)
	}
	var signedRes string
	g.s.db.QueryRow(`SELECT result FROM pending WHERE id=?`, dp).Scan(&signedRes)
	if !strings.Contains(signedRes, `"headOid":"`+oidA+`"`) {
		t.Errorf("a PR at the signed head: result %s", signedRes)
	}
	g.s.refs.mu.Lock()
	left := len(g.s.refs.m)
	g.s.refs.mu.Unlock()
	if left != 0 {
		t.Errorf("%d locks left", left)
	}
}

// #350 TestTaskStopDenies: task.stop's step 6 goes through settle. A task that ends other than completed has its pending
// and approved rows denied TASK_ENDED with no plaintext, and the runner held before the approved row's claim then claims
// nothing; its executing row stays for the effect in flight. A completed task's asks stay until they expire, and its
// approved row runs.
func TestTaskStopDenies(t *testing.T) {
	g := newGitRig(t)
	release := g.hold(t)
	p1, p2, p3 := g.comment(t, g.task, 1), g.comment(t, g.task, 2), g.comment(t, g.task, 3)
	g.approveOnly(t, g.key, p2.ID)
	moveTo(t, g.s.db, p3.ID, "executing")
	if n, err := g.s.tasks.end(g.task, "claude", "canceled", false); n != 1 || err != nil {
		t.Fatalf("end: %d %v", n, err)
	}
	for id, want := range map[string]string{p1.ID: "denied TASK_ENDED false", p2.ID: "denied TASK_ENDED false", p3.ID: "executing - true"} {
		var st, reason string
		var plain bool
		g.s.db.QueryRow(`SELECT state, coalesce(reason, '-'), plaintext IS NOT NULL FROM pending WHERE id=?`, id).Scan(&st, &reason, &plain)
		if got := fmt.Sprint(st, " ", reason, " ", plain); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
	release()
	g.wait()
	if st, _ := g.state(p2.ID); st != "denied" || g.intents(p2.ID) != 0 {
		t.Errorf("the held runner after the stop: row %s, %d INTENTs", st, g.intents(p2.ID))
	}
	t2 := g.startTaskID(t)
	q1, q2 := g.comment(t, t2, 1), g.comment(t, t2, 2)
	release = g.hold(t)
	g.approveOnly(t, g.key, q2.ID)
	if n, err := g.s.tasks.end(t2, "claude", "completed", false); n != 1 || err != nil {
		t.Fatalf("end: %d %v", n, err)
	}
	if st, _ := g.state(q1.ID); st != "pending" {
		t.Errorf("a completed task's ask: %s", st)
	}
	release()
	g.wait()
	if st, _ := g.state(q2.ID); st != "executed" {
		t.Errorf("a completed task's approved row: %s", st)
	}
}
