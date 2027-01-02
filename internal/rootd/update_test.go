package rootd

import (
	"database/sql"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBeforeUpdate: what stops an update of agentbox (#1167), and the numbers that it needs, come from the box with no daemon.
func TestBeforeUpdate(t *testing.T) {
	m := newOSSim(t)
	saved := hostOS
	t.Cleanup(func() { hostOS = saved })
	hostOS, m.s.cfg.AttachRoot = *m.s.osb, t.TempDir()
	path := filepath.Join(m.dir, "rootd.db")
	look := func(when string, want UpdateState) {
		t.Helper()
		if u, err := m.s.beforeUpdate(path); err != nil || u != want {
			t.Errorf("%s: %+v, %v; want %+v", when, u, err, want)
		}
	}
	look("a box where one task runs", UpdateState{Tasks: 1})
	if u, err := BeforeUpdate(path); err != nil || u != (UpdateState{Tasks: 1}) {
		t.Errorf("as the command asks: %+v, %v", u, err)
	}
	for _, q := range []string{"1, NULL", "1, 2", "NULL, NULL"} { // one more runs, one has ended, and one never started
		if _, err := m.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, asks_budget, started_at, ended_at) VALUES('task_' || hex(randomblob(8)), 'claude', 70001, '[]', 'admin', 'x', 1, 0, ` + q + `)`); err != nil {
			t.Fatal(err)
		}
	}
	look("two", UpdateState{Tasks: 2})

	m.bootFree = m.bootDir - 1
	look("/bootpart is full", UpdateState{Room: "an update takes 209715200 bytes of /bootpart, which has 209715199 free", Tasks: 2})
	m.free = 3<<30 - 1
	look("the disk is full", UpdateState{Room: "an update takes 1073741824 bytes, and the pool has 3221225471 free with 2147483648 in reserve", Tasks: 2})
	m.free, m.bootFree = 3<<30, m.bootDir
	look("room for just one", UpdateState{Tasks: 2})

	if err := os.Mkdir(m.s.importDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	look("an import runs", UpdateState{Busy: "an agentbox import isn't finished", Tasks: 2})
	m.bootFree = 0
	look("an import runs, and /bootpart is full", UpdateState{Busy: "an agentbox import isn't finished", Room: "an update takes 209715200 bytes of /bootpart, which has 0 free", Tasks: 2})
	os.Remove(m.s.importDir())

	m.free, m.bootFree = 50<<30, 3<<30
	id := m.askFor(t, "claude", "hello") // whose task runs too
	m.during = func(string) { m.s.stopping.Store(true) }
	m.approve(t, id)
	look("a build", UpdateState{Busy: id + " holds the OS lock for gen-4 (built)", LastGen: 4, Tasks: 3})

	none := filepath.Join(m.dir, "none.db")
	if u, err := BeforeUpdate(none); err == nil || !strings.Contains(err.Error(), none) {
		t.Errorf("no rootd.db: %+v, %v", u, err)
	}
	if _, err := os.Stat(none); err == nil {
		t.Error("it made a rootd.db")
	}
}

// TestBeforeUpdateOlder: the database stays as the older release made it: the new one's tables come after the restart.
func TestBeforeUpdateOlder(t *testing.T) {
	m := newOSSim(t)
	path := filepath.Join(t.TempDir(), "rootd.db")
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, q := range []string{`CREATE TABLE os_lock(id INTEGER PRIMARY KEY, op TEXT, plan TEXT, gen INTEGER, state TEXT, taken_at INTEGER)`,
		`CREATE TABLE gen_counter(id INTEGER PRIMARY KEY, last INTEGER)`, `INSERT INTO gen_counter VALUES(1, 7)`,
		`CREATE TABLE task_registry(task TEXT, started_at INTEGER, ended_at INTEGER)`} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	if u, err := m.s.beforeUpdate(path); err != nil || u != (UpdateState{LastGen: 7}) {
		t.Errorf("%+v, %v", u, err)
	}
	rows, err := db.Query(`SELECT name FROM sqlite_master ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		names = append(names, n)
	}
	if !slices.Equal(names, []string{"gen_counter", "os_lock", "task_registry"}) {
		t.Errorf("the tables are %q", names)
	}
}
