package accounts

import (
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// alloc is Alloc in a transaction of its own.
func alloc(t *testing.T, db *sql.DB, ownerN int, owner, app string) (App, error) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	a, err := Alloc(tx, ownerN, owner, app)
	if err != nil {
		return a, err
	}
	return a, tx.Commit()
}

// idsRow is the ids row of app m: its name and state.
func idsRow(t *testing.T, db *sql.DB, m int) string {
	t.Helper()
	var name, state string
	if err := db.QueryRow(`SELECT name, state FROM ids WHERE kind='app' AND n=?`, m).Scan(&name, &state); err != nil {
		return err.Error()
	}
	return name + " " + state
}

// #746: M is one more than the largest app id, retired ones included, so an app's uid and sub-id range never come back.
// Each new app is its owner's ids row <owner>/<app> and an apps row in state building; names are per owner, so two
// agents each have a web, and an owner gets one live app of a name. Only an active agent, by its N and name, owns one.
func TestAlloc(t *testing.T) {
	db := openDB(t)
	now := time.Now()
	a, _ := Add(db, "claude", 0, now)
	b, _ := Add(db, "codex", 0, now)
	w1, err := alloc(t, db, a.N, "claude", "web")
	if err != nil || w1.M != 1 || w1.State != "building" || w1.Owner != "claude" || w1.OwnerN != a.N || w1.UID() != 71001 {
		t.Fatalf("claude's web: %+v %v", w1, err)
	}
	if w2, err := alloc(t, db, b.N, "codex", "web"); err != nil || w2.M != 2 {
		t.Fatalf("codex's web: %+v %v", w2, err)
	}
	if got := idsRow(t, db, 1) + ", " + idsRow(t, db, 2); got != "claude/web active, codex/web active" {
		t.Errorf("ids rows: %s", got)
	}
	if _, err := alloc(t, db, a.N, "claude", "web"); err != ErrAppExists {
		t.Errorf("a second live web of claude's: %v", err)
	}
	for _, c := range []struct {
		n           int
		owner, name string
	}{{a.N, "codex", "api"}, {9, "claude", "api"}, {a.N, "nobody", "api"}} {
		if _, err := alloc(t, db, c.n, c.owner, c.name); err != ErrNotFound {
			t.Errorf("an app of %s (N %d), which is no active agent of that N: %v", c.owner, c.n, err)
		}
	}
	for _, bad := range []string{"", "Web", "my-app", "1web", strings.Repeat("a", 33), "a/b", "web\n"} {
		if _, err := alloc(t, db, a.N, "claude", bad); err == nil {
			t.Errorf("app name %q allocated", bad)
		}
	}
	if _, err := Retire(db, "claude", now, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := alloc(t, db, a.N, "claude", "api"); err != ErrNotFound {
		t.Errorf("an app of the retired claude: %v", err)
	}
	a2, _ := Add(db, "claude", 0, now) // a new claude, a new N: none of the old claude's apps is its
	if _, err := LookupApp(db, a2.N, "web"); err != ErrNoApp {
		t.Errorf("the new claude has the old one's web: %v", err)
	}
	if w3, err := alloc(t, db, a2.N, "claude", "web"); err != nil || w3.M != 3 || idsRow(t, db, 1) != "claude/web retired" ||
		idsRow(t, db, 3) != "claude/web active" {
		t.Errorf("the new claude's web: %+v %v, ids %s, %s", w3, err, idsRow(t, db, 1), idsRow(t, db, 3))
	}
	if _, err := db.Exec(`INSERT INTO ids(kind, n, name, state, created_at) VALUES('app', 999, 'x/last', 'retired', 0)`); err != nil {
		t.Fatal(err)
	}
	if _, err := alloc(t, db, a2.N, "claude", "api"); err != ErrAppsFull {
		t.Errorf("past M=999: %v", err)
	}
	all, err := ListApps(db)
	if err != nil || len(all) != 3 || all[0].Live() || !all[1].Live() || !all[2].Live() || all[2].OwnerN != a2.N {
		t.Errorf("apps: %+v %v", all, err)
	}
}

// #746: the resolver's app kind looks only in the caller's own rows, so another agent's app of the name, a retired one
// and a missing one are each the same miss. agent.remove's retire retires every live app of the agent, its ids rows
// with them, in its transaction, and no other agent's.
func TestRetireApps(t *testing.T) {
	db := openDB(t)
	now := time.Now()
	a, _ := Add(db, "claude", 0, now)
	b, _ := Add(db, "codex", 0, now)
	alloc(t, db, a.N, "claude", "web")
	alloc(t, db, a.N, "claude", "api")
	alloc(t, db, b.N, "codex", "web")
	if got, err := LookupApp(db, a.N, "api"); err != nil || got.M != 2 || got.Name != "api" || got.State != "building" || got.Exposure != "none" {
		t.Fatalf("claude's api: %+v %v", got, err)
	}
	for _, c := range []struct {
		n    int
		name string
	}{{a.N, "nope"}, {b.N, "api"}, {a.N + b.N + 1, "web"}} {
		if _, err := LookupApp(db, c.n, c.name); err != ErrNoApp {
			t.Errorf("app %s of N %d: %v", c.name, c.n, err)
		}
	}
	// the retire's also fails: nothing is retired, its apps neither
	if _, err := Retire(db, "claude", now, func(*sql.Tx) error { return errors.New("boom") }); err == nil {
		t.Fatal("a failed retire")
	}
	if _, err := LookupApp(db, a.N, "web"); err != nil {
		t.Fatalf("after a failed retire claude's web is gone: %v", err)
	}
	if _, err := Retire(db, "claude", now, nil); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web", "api"} {
		if _, err := LookupApp(db, a.N, name); err != ErrNoApp {
			t.Errorf("the retired claude's %s: %v", name, err)
		}
	}
	if got, err := LookupApp(db, b.N, "web"); err != nil || got.M != 3 {
		t.Errorf("codex's web after claude's removal: %+v %v", got, err)
	}
	if got := idsRow(t, db, 1) + ", " + idsRow(t, db, 2) + ", " + idsRow(t, db, 3); got != "claude/web retired, claude/api retired, codex/web active" {
		t.Errorf("ids rows: %s", got)
	}
	var state string
	var at sql.NullInt64
	db.QueryRow(`SELECT state, retired_at FROM ids WHERE kind='app' AND n=2`).Scan(&state, &at)
	if state != "retired" || at.Int64 != now.UnixMilli() {
		t.Errorf("claude's api's ids row: %s at %v", state, at)
	}
	// a second retire of codex, as a rerun, changes nothing of the apps it retired before
	if _, err := Retire(db, "codex", now, nil); err != nil {
		t.Fatal(err)
	}
	if err := func() error {
		tx, _ := db.Begin()
		defer tx.Rollback()
		return RetireApps(tx, b.N, now)
	}(); err != nil {
		t.Errorf("retiring retired apps again: %v", err)
	}
}

// #752: app.remove retires one app, its ids row with it, and queues its teardown in the same transaction; its owner's
// other app stays, and a new app of the name gets the next M. An app that is retired or was never there is ErrNoApp, by
// its number too, and queues nothing. agent.remove's retire queues each app it retires, and none it retired before.
func TestRetireApp(t *testing.T) {
	db := openDB(t)
	now := time.Now()
	a, _ := Add(db, "claude", 0, now)
	alloc(t, db, a.N, "claude", "web")
	alloc(t, db, a.N, "claude", "api")
	retire := func(m int, commit bool) error {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if err := RetireApp(tx, m, now); err != nil || !commit {
			return err
		}
		return tx.Commit()
	}
	queued := func() (ms []int) {
		as, err := Teardowns(db)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range as {
			if a.Live() {
				t.Errorf("a live app is queued: %+v", a)
			}
			ms = append(ms, a.M)
		}
		return ms
	}
	if err := retire(1, false); err != nil || len(queued()) != 0 {
		t.Fatalf("a rolled back removal: %v, queue %v", err, queued())
	}
	if got, err := AppByM(db, 1); err != nil || got.Name != "web" || got.OwnerN != a.N {
		t.Fatalf("app 1: %+v %v", got, err)
	}
	if err := retire(1, true); err != nil {
		t.Fatal(err)
	}
	for _, m := range []int{1, 9} {
		if err := retire(m, true); err != ErrNoApp {
			t.Errorf("retiring app %d, which is not live: %v", m, err)
		}
		if _, err := AppByM(db, m); err != ErrNoApp {
			t.Errorf("app %d, which is not live: %v", m, err)
		}
	}
	if got := idsRow(t, db, 1) + ", " + idsRow(t, db, 2); got != "claude/web retired, claude/api active" || !slices.Equal(queued(), []int{1}) {
		t.Errorf("ids rows: %s, queue %v", got, queued())
	}
	if w, err := alloc(t, db, a.N, "claude", "web"); err != nil || w.M != 3 {
		t.Errorf("claude's new web: %+v %v", w, err)
	}
	if _, err := db.Exec(`DELETE FROM app_teardown WHERE m=1`); err != nil { // its teardown is done
		t.Fatal(err)
	}
	if _, err := Retire(db, "claude", now, nil); err != nil || !slices.Equal(queued(), []int{2, 3}) {
		t.Errorf("claude's removal: %v, queue %v", err, queued())
	}
}

// #746: apps rows are never deleted, renumbered, moved to another owner, renamed or brought back, as ids rows aren't,
// and the table takes only well-formed values: an app name, a state of its words, digests of 64 lowercase hex, a port
// of 1024 to 65535 but 8080, an exposure of its words and egress as a JSON list.
func TestAppsSchema(t *testing.T) {
	db := openDB(t)
	a, _ := Add(db, "claude", 0, time.Now())
	alloc(t, db, a.N, "claude", "web")
	tx, _ := db.Begin()
	if err := RetireApps(tx, a.N, time.Now()); err != nil || tx.Commit() != nil {
		t.Fatal(err)
	}
	if w, err := alloc(t, db, a.N, "claude", "web"); err != nil || w.M != 2 {
		t.Fatalf("claude's web again: %+v %v", w, err)
	}
	if n, err := LiveApps(db); err != nil || n != 1 { // the retired one has no part of RAM
		t.Errorf("%d live apps, want 1: %v", n, err)
	}
	for _, q := range []string{`DELETE FROM apps WHERE m=2`, `UPDATE apps SET m=9 WHERE m=2`, `UPDATE apps SET owner='codex' WHERE m=2`,
		`UPDATE apps SET owner_n=2 WHERE m=2`, `UPDATE apps SET name='api' WHERE m=2`, `UPDATE apps SET created_at=1 WHERE m=2`,
		`UPDATE apps SET state='running' WHERE m=1`, `UPDATE apps SET updated_at=1 WHERE m=1`,
		`UPDATE apps SET state='retired' WHERE m=1`} {
		if _, err := db.Exec(q); err == nil {
			t.Errorf("%s: allowed", q)
		}
	}
	h := strings.Repeat("a", 64)
	for _, q := range []string{`UPDATE apps SET state='running', image_digest='` + h + `', prev_image_digest='` + h + `', ctx_digest='` + h +
		`', manifest_hash='` + h + `', containerfile_digest='` + h + `', base_digest='` + h + `', port=1024, exposure='service', egress='["pypi.org:443"]', deployed_at=1 WHERE m=2`,
		`UPDATE apps SET port=65535, exposure='tailnet' WHERE m=2`} {
		if _, err := db.Exec(q); err != nil {
			t.Errorf("%s: %v", q, err)
		}
	}
	for _, q := range []string{`UPDATE apps SET state='gone' WHERE m=2`, `UPDATE apps SET image_digest='` + strings.Repeat("A", 64) + `' WHERE m=2`,
		`UPDATE apps SET ctx_digest='` + h[:63] + `' WHERE m=2`, `UPDATE apps SET prev_base_digest='sha256:` + h[:57] + `' WHERE m=2`,
		`UPDATE apps SET port=8080 WHERE m=2`, `UPDATE apps SET port=80 WHERE m=2`, `UPDATE apps SET port=65536 WHERE m=2`,
		`UPDATE apps SET exposure='funnel' WHERE m=2`, `UPDATE apps SET egress='{}' WHERE m=2`, `UPDATE apps SET egress='[' WHERE m=2`,
		`UPDATE apps SET port='a' WHERE m=2`, `UPDATE apps SET deployed_at='2026-12-17T00:00:00Z' WHERE m=2`,
		`INSERT INTO apps(m, owner, owner_n, name, state, created_at, updated_at) VALUES(3, 'claude', 1, 'web', 'stopped', 0, 0)`,
		`INSERT INTO apps(m, owner, owner_n, name, state, created_at, updated_at) VALUES(1000, 'claude', 1, 'x', 'stopped', 0, 0)`,
		`INSERT INTO apps(m, owner, owner_n, name, state, created_at, updated_at) VALUES(4, 'claude', 1, 'my-app', 'stopped', 0, 0)`,
		`INSERT INTO apps(m, owner, owner_n, name, state, created_at, updated_at) VALUES(5, 'claude', 1, 'Web', 'stopped', 0, 0)`,
		`INSERT INTO apps(m, owner, owner_n, name, state, created_at, updated_at) VALUES(6, 'claude', 1, '` + strings.Repeat("a", 33) + `', 'stopped', 0, 0)`} {
		if _, err := db.Exec(q); err == nil {
			t.Errorf("%s: allowed", q)
		}
	}
	got, err := LookupApp(db, a.N, "web")
	if err != nil || got.M != 2 || got.State != "running" || got.Image != h || got.Previous != h || got.Context != h || got.Exposure != "tailnet" ||
		got.DeployedAt != 1 {
		t.Errorf("the deployed web: %+v %v", got, err)
	}
}

// #746: EnsureAppStore checks that uid and gid 71000+M are free, or app-<M>'s, before it makes or chowns anything. uid 0
// stands in for a taken uid: it is root on every box.
func TestEnsureAppStoreChecksIDsFirst(t *testing.T) {
	err := EnsureAppStore(App{M: -AppUIDBase, OwnerN: 1, Name: "web", State: "stopped"}, 0)
	if err == nil || err.Error() != "accounts: uid 0 belongs to root, not app--71000" {
		t.Fatalf("EnsureAppStore with a taken uid: %v", err)
	}
}
