package bus

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// open is a new state.db in a temp dir, with its table.
func open(t *testing.T) *DB {
	t.Helper()
	d, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	exec(t, d, Schema)
	return d
}

func exec(t *testing.T, d *DB, q string, args ...any) {
	t.Helper()
	if err := d.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(q, args...); return err }); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

// #950: each connection of both pools has the settings of rootd.db and the ones the caller adds, the read pool can't
// write, and the file is 0600 even if it was there as 0644.
func TestOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o644); err != nil {
		t.Fatal(err)
	}
	d, err := Open(p, "secure_delete=ON", "temp_store=MEMORY")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	exec(t, d, Schema)
	for _, s := range []string{"", "-wal", "-shm"} {
		if fi, err := os.Stat(p + s); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("state.db%s: %v %v, want 0600", s, fi, err)
		}
	}
	want := map[string]string{"journal_mode": "wal", "synchronous": "2", "busy_timeout": "10000", "secure_delete": "1", "temp_store": "2"}
	for _, c := range []struct {
		name      string
		db        *sql.DB
		n         int
		queryOnly string
	}{{"write", d.w, 1, "0"}, {"read", d.r, 4, "1"}} {
		want["query_only"] = c.queryOnly
		for i := range c.n { // each holds a connection of its own until the pool is done
			tx, err := c.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			for k, v := range want {
				var got string
				if err := tx.QueryRow("PRAGMA " + k).Scan(&got); err != nil || got != v {
					t.Errorf("%s connection %d: %s = %q (%v), want %s", c.name, i, k, got, err, v)
				}
			}
		}
		if n := c.db.Stats(); n.OpenConnections != c.n || n.MaxOpenConnections != c.n {
			t.Errorf("the %s pool has %d connections of %d, want %d", c.name, n.OpenConnections, n.MaxOpenConnections, c.n)
		}
	}
}

func TestReadPoolCantWrite(t *testing.T) {
	d := open(t)
	if _, err := d.Read().Exec(`DELETE FROM swept`); err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Fatalf("a write through the read pool: %v", err)
	}
	exec(t, d, `DELETE FROM swept`) // the control: the same statement as a write
}

// What a start's journal line tells a person: the file and, where that mends it, agentbox reconcile or the wiki.
func TestOpenErrors(t *testing.T) {
	dir := t.TempDir()
	damaged := filepath.Join(dir, "state.db")
	if err := os.WriteFile(damaged, []byte(strings.Repeat("not a database ", 100)), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, path string
		more       []string
		want       []string
		setting    bool
	}{
		{"no directory", filepath.Join(dir, "none", "state.db"), nil, []string{"/none/state.db", "agentbox reconcile"}, false},
		{"a damaged file", damaged, nil, []string{damaged, "When things fail"}, false},
		{"a setting that another one undoes", filepath.Join(dir, "other.db"), []string{"synchronous=OFF"}, []string{"other.db", "synchronous is 0"}, true},
	} {
		d, err := Open(c.path, c.more...)
		if err == nil {
			d.Close()
			t.Errorf("%s: opened", c.name)
			continue
		}
		for _, w := range c.want {
			if !strings.Contains(err.Error(), w) {
				t.Errorf("%s: %q lacks %q", c.name, err, w)
			}
		}
		if errors.Is(err, ErrSetting) != c.setting {
			t.Errorf("%s: ErrSetting is %v: %v", c.name, !c.setting, err)
		}
	}
	if os.Getuid() == 0 {
		return // root opens any file
	}
	mine := filepath.Join(dir, "mine")
	if err := os.Mkdir(mine, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"none yet", "there"} { // the second is for SQLite to refuse: the file itself opens
		if err := os.Chmod(mine, 0o500); err != nil {
			t.Fatal(err)
		}
		if _, err := Open(filepath.Join(mine, "state.db")); err == nil || !strings.Contains(err.Error(), "agentbox reconcile") {
			t.Errorf("a directory it can't write, the file %s: %v", file, err)
		}
		if err := errors.Join(os.Chmod(mine, 0o700), os.WriteFile(filepath.Join(mine, "state.db"), nil, 0o600)); err != nil {
			t.Fatal(err)
		}
	}
}

// A page that is damaged later than the header shows at a query: Write names the wiki then too.
func TestWriteNamesDamage(t *testing.T) {
	d := open(t)
	for range 200 {
		exec(t, d, `INSERT INTO tasks(id, chain, hop, executor, originator_kind, originator_id, prompt, state, created_at, updated_at)
			VALUES(hex(randomblob(8)), '[]', 0, 'gt#1', 'human', 'me', hex(randomblob(2000)), 'working', 1, 1)`)
	}
	exec(t, d, `DELETE FROM swept`)
	d.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	path := d.path
	d.Close()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for i := 5 * 4096; i < len(b); i++ {
		b[i] = 0xff
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if d, err = Open(path); err == nil {
		defer d.Close()
		err = d.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(`UPDATE tasks SET hop = hop + 1`); return err })
	}
	if err == nil || !strings.Contains(err.Error(), "When things fail") {
		t.Fatalf("a query on damaged pages: %v", err)
	}
}

// #950: the table refuses what its CHECKs and STRICT name. Each case is a row that is stored but for one value.
func TestTableRefuses(t *testing.T) {
	d := open(t)
	good := map[string]any{"id": "t1", "chain": `["human:me","agent:gt"]`, "hop": 0, "executor": "gt#1", "skill": nil, "originator_kind": "human",
		"originator_id": "me", "state": "working", "a2a": nil, "result": nil, "result_taint": 0, "deadline": 5, "created_at": 1, "updated_at": 1, "ended_at": nil}
	insert := func(set map[string]any) error {
		var cols, marks []string
		var args []any
		for k, v := range good {
			if x, ok := set[k]; ok {
				v = x
			}
			cols, marks, args = append(cols, k), append(marks, "?"), append(args, v)
		}
		return d.Write(context.Background(), func(tx *sql.Tx) error {
			if _, err := tx.Exec(`DELETE FROM tasks`); err != nil {
				return err
			}
			_, err := tx.Exec(`INSERT INTO tasks(`+strings.Join(cols, ",")+`) VALUES(`+strings.Join(marks, ",")+`)`, args...)
			return err
		})
	}
	for name, set := range map[string]map[string]any{"as it is": nil, "a skill and no executor": {"executor": nil, "skill": "review"},
		"ended": {"state": "failed", "ended_at": 9}, "with a result": {"result": `{"exit":0}`, "a2a": `{}`}} {
		if err := insert(set); err != nil {
			t.Fatalf("a row %s: %v", name, err)
		}
	}
	for name, set := range map[string]map[string]any{
		"no executor and no skill": {"executor": nil}, "a time as text": {"deadline": "2026-12-25"}, "an unknown state": {"state": "running"},
		"a final state with no end": {"state": "completed"}, "an open state with an end": {"ended_at": 9}, "a broken chain": {"chain": `["a"`},
		"a broken a2a": {"a2a": `{`}, "a broken result": {"result": `{"exit":`}, "an unknown originator": {"originator_kind": "robot"},
		"a taint that is no flag": {"result_taint": 2}, "no chain": {"chain": nil}} {
		if err := insert(set); err == nil {
			t.Errorf("a row with %s was stored", name)
		}
	}
}

// #950: a row that a registration makes takes its originator and hop from rootd's chain. A row that is there already keeps
// its prompt, byte for byte, and what it has of chain, trace and deadline; it gets rootd's where it has none.
func TestRegister(t *testing.T) {
	d := open(t)
	register := func(r Task) Task {
		t.Helper()
		if err := d.Write(context.Background(), func(tx *sql.Tx) error { return Register(tx, r) }); err != nil {
			t.Fatal(err)
		}
		got, err := Get(d.Read(), r.ID)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for _, c := range []struct {
		chain    []string
		kind, id string
		hop      int
	}{
		{[]string{"human:boxadmin", "agent:gt"}, "human", "boxadmin", 0},
		{[]string{"human:boxadmin", "agent:lead", "agent:gt"}, "agent", "lead", 1},
		{[]string{"agent:gt"}, "system", "onfailure", 0},
		{[]string{"T0", "agent:gt"}, "agent", "T0", 0},
	} {
		got := register(Task{ID: strings.Join(c.chain, ","), Executor: "gt#1", Chain: c.chain, Trace: "tr", Deadline: 7})
		if got.OriginatorKind != c.kind || got.OriginatorID != c.id || got.Hop != c.hop || got.State != Working || got.Trace != "tr" || got.Deadline != 7 || !slices.Equal(got.Chain, c.chain) {
			t.Errorf("a new row for the chain %q: %+v", c.chain, got)
		}
	}
	row := Task{ID: "t", Executor: "gt#1", OriginatorKind: "human", OriginatorID: "me", CLI: "sh", Prompt: "a\x00b<\u2028\r\n", State: Submitted}
	if err := d.Write(context.Background(), func(tx *sql.Tx) error { return Insert(tx, row) }); err != nil {
		t.Fatal(err)
	}
	want := row
	want.Chain, want.Trace, want.Deadline = []string{"human:me", "agent:gt"}, "tr", 7
	for _, r := range []Task{{ID: "t", Executor: "gt#1", Chain: want.Chain, Trace: "tr", Deadline: 7}, {ID: "t", Executor: "gt#1", Chain: []string{"agent:gt"}, Trace: "other", Deadline: 8}} {
		got := register(r)
		want.Created, want.Updated = got.Created, got.Updated
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("after a registration with the trace %s: %+v, want %+v", r.Trace, got, want)
		}
	}
}

// A stored result is in Stops until Stopped, or until its row goes. Drop deletes the rows that ended before a time, and no
// open one.
func TestStopsAndDrop(t *testing.T) {
	d := open(t)
	write := func(f func(*sql.Tx) error) {
		t.Helper()
		if err := d.Write(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"a", "b", "c", "open"} {
		write(func(tx *sql.Tx) error {
			err := Insert(tx, Task{ID: id, Executor: "gt#1", OriginatorKind: "human", OriginatorID: "me", State: Working})
			if err == nil && id != "open" {
				if _, err = End(tx, id, map[string]Ending{id: {State: Completed}}); err == nil {
					err = Answered(tx, id, Result{Output: id}, false)
				}
			}
			return err
		})
	}
	stops := func() string {
		t.Helper()
		ids, err := Stops(d.Read())
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(ids)
		return strings.Join(ids, " ")
	}
	if got := stops(); got != "a b c" {
		t.Fatalf("Stops: %q", got)
	}
	write(func(tx *sql.Tx) error { return Stopped(tx, "b") })
	if got := stops(); got != "a c" {
		t.Fatalf("Stops after rootd answered for b: %q", got)
	}
	exec(t, d, `UPDATE tasks SET ended_at = CASE id WHEN 'c' THEN 101 ELSE 99 END WHERE id <> 'open'`)
	exec(t, d, `UPDATE tasks SET created_at = 1, updated_at = 1`)
	write(func(tx *sql.Tx) error { return Drop(tx, 100) })
	for id, want := range map[string]bool{"a": false, "b": false, "c": true, "open": true} {
		if _, err := Get(d.Read(), id); (err == nil) != want {
			t.Errorf("%s after Drop: %v, want it there: %v", id, err, want)
		}
	}
	if got := stops(); got != "c" {
		t.Errorf("Stops after Drop: %q", got)
	}
}

// InUse leaves out the free pages: a delete makes it lower, though the file is as large as before.
func TestInUse(t *testing.T) {
	d := open(t)
	for range 64 {
		exec(t, d, `INSERT INTO tasks(id, chain, hop, executor, originator_kind, originator_id, prompt, state, created_at, updated_at)
			VALUES(hex(randomblob(8)), '[]', 0, 'gt#1', 'human', 'me', hex(randomblob(16384)), 'working', 1, 1)`)
	}
	size := func() int64 {
		if _, err := d.w.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
			t.Fatal(err)
		}
		fi, err := os.Stat(d.path)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Size()
	}
	full, err := d.InUse()
	if err != nil || full != size() || full < 64*32768 {
		t.Fatalf("64 rows of 32 KiB: %d bytes in use of %d (%v), want all of them", full, size(), err)
	}
	exec(t, d, `DELETE FROM tasks WHERE rowid % 2 = 0`)
	half, err := d.InUse()
	if err != nil || size() != full || half > full*6/10 || half < full*4/10 {
		t.Fatalf("after a delete of half the rows: %d bytes in use of %d (%v), %d before", half, size(), err, full)
	}
}

// A write after Close says so. One that fails before that says something else.
func TestWriteAfterClose(t *testing.T) {
	d := open(t)
	none := func(*sql.Tx) error { return nil }
	gone, stop := context.WithCancel(context.Background())
	stop()
	if err := d.Write(gone, none); err == nil || errors.Is(err, ErrClosed) {
		t.Errorf("a write whose time is over: %v", err)
	}
	d.Close()
	if err := d.Write(context.Background(), none); !errors.Is(err, ErrClosed) {
		t.Errorf("a write after Close: %v", err)
	}
}

// #958: a call that another connection keeps from the database says that with ErrBusy: an empty log while one reads, and any
// change while one writes. Once that has ended each works, and a Vacuum gives back the free pages.
func TestBusy(t *testing.T) {
	d := open(t)
	if _, err := d.w.Exec(`PRAGMA busy_timeout = 20`); err != nil {
		t.Fatal(err)
	}
	exec(t, d, `CREATE TABLE x(y)`)
	exec(t, d, `INSERT INTO x VALUES(randomblob(1 << 20))`)
	other, err := sql.Open("sqlite", "file:"+d.path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	write := func() error {
		return d.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(`DELETE FROM x`); return err })
	}
	for _, c := range []struct {
		name string
		does string
		stop []func() error
	}{
		{"a read", `SELECT count(*) FROM x`, []func() error{d.Truncate}},
		{"a write", `INSERT INTO x VALUES(1)`, []func() error{d.Truncate, d.Vacuum, write}},
	} {
		tx, err := other.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(c.does); err != nil {
			t.Fatal(err)
		}
		for i, f := range c.stop {
			if err := f(); !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), d.path) {
				t.Errorf("%s: call %d: %v, want ErrBusy with the file's name", c.name, i, err)
			}
		}
		if err := tx.Rollback(); err != nil {
			t.Fatal(err)
		}
	}
	for i, f := range []func() error{write, d.Vacuum, d.Truncate} {
		if err := f(); err != nil {
			t.Errorf("call %d after them: %v", i, err)
		}
	}
	if fi, err := os.Stat(d.path); err != nil || fi.Size() > 1<<20 {
		t.Errorf("the file after a Vacuum: %d bytes, %v", fi.Size(), err)
	}
}

// Sweep's guard against a wrong clock: at the first sweep, at one before the last one's time and at one more than 48 hours
// after it, a day starts in which no sweep deletes. Each sweep counts from the time that the one before it stored.
func TestSweepGuard(t *testing.T) {
	d := open(t)
	t0 := time.UnixMilli(1_800_000_000_000)
	for i, c := range []struct {
		at   time.Duration // from t0
		runs bool
	}{{0, false}, {0, false}, {24*time.Hour - time.Millisecond, false}, {24 * time.Hour, true}, {24 * time.Hour, true}, {72 * time.Hour, true},
		{72*time.Hour - time.Millisecond, false}, {96*time.Hour - 2*time.Millisecond, false}, {96*time.Hour - time.Millisecond, true},
		{144 * time.Hour, false}, {145 * time.Hour, false}, {168 * time.Hour, true}} {
		ran := false
		if err := d.Sweep(t0.Add(c.at), func(*sql.Tx) error { ran = true; return nil }); err != nil {
			t.Fatal(err)
		}
		if ran != c.runs {
			t.Errorf("sweep %d, %v after the first: ran %v", i, c.at, ran)
		}
	}
	// one that fails stores no time either: the next is as far from the last good one
	if err := d.Sweep(t0.Add(169*time.Hour), func(*sql.Tx) error { return errors.New("no") }); err == nil {
		t.Fatal("a sweep that fails")
	}
	var at int64
	if err := d.Read().QueryRow(`SELECT at FROM swept`).Scan(&at); err != nil || at != t0.Add(168*time.Hour).UnixMilli() {
		t.Fatalf("the last sweep is %d (%v)", at, err)
	}
}

// #292: what the gate keeps until auditd and rootd have it. An operation is not done until its write says so, and saying
// it twice changes nothing. Until then its row can say why it isn't, and from then on it has the outputs (#1048). A cancel's INTENT
// (#957) is there until auditd has it. A task has one report for each operation.
func TestOwnRows(t *testing.T) {
	d := open(t)
	write := func(f func(*sql.Tx) error) {
		t.Helper()
		if err := d.Write(context.Background(), f); err != nil {
			t.Fatal(err)
		}
	}
	cancel := OwnOp{ID: "op_2", Name: "bus.task.cancel", Task: "T1", Done: true, More: json.RawMessage(`{"more":1}`), Intent: json.RawMessage(`{"type":"INTENT"}`)}
	for _, o := range []OwnOp{{ID: "op_1", Name: "memory.write", Task: "T1"}, cancel} {
		write(func(tx *sql.Tx) error { return PutOp(tx, o) })
		if got, err := GetOp(d.Read(), o.ID); err != nil || !reflect.DeepEqual(got, o) {
			t.Errorf("%+v, %v, want %+v", got, err, o)
		}
	}
	exec(t, d, `UPDATE own_ops SET at = 1 WHERE op_id = 'op_2'`)
	if ids, err := OpIDs(d.Read()); err != nil || !slices.Equal(ids, []string{"op_2", "op_1"}) {
		t.Errorf("%v, %v, want the oldest first", ids, err)
	}
	row := func(id string, done bool, more string) {
		t.Helper()
		if got, err := GetOp(d.Read(), id); err != nil || got.Done != done || string(got.More) != more || got.Intent != nil {
			t.Errorf("%s: %+v, %v, want done %v with %s", id, got, err, done, more)
		}
	}
	write(func(tx *sql.Tx) error { return OpFailed(tx, "op_1", json.RawMessage(`{"errorCode":"X"}`)) })
	row("op_1", false, `{"errorCode":"X"}`)
	write(func(tx *sql.Tx) error { return OpDone(tx, "op_1", json.RawMessage(`{"outputs":{}}`)) })
	row("op_1", true, `{"outputs":{}}`)
	write(func(tx *sql.Tx) error {
		return errors.Join(OpDone(tx, "op_1", nil), OpFailed(tx, "op_1", json.RawMessage(`{"errorCode":"X"}`)))
	})
	row("op_1", true, `{"outputs":{}}`)
	write(func(tx *sql.Tx) error { return IntentSent(tx, "op_2") })
	row("op_2", true, `{"more":1}`)
	write(func(tx *sql.Tx) error {
		return errors.Join(PutOp(tx, OwnOp{ID: "op_3"}), OpFailed(tx, "op_3", json.RawMessage(`{"errorCode":"X"}`)), OpDone(tx, "op_3", nil))
	})
	row("op_3", true, "") // it wrote after all, and its RESULT has no code
	for _, id := range []string{"op_1", "op_2", "op_3"} {
		write(func(tx *sql.Tx) error { return DropOp(tx, id) })
		if _, err := GetOp(d.Read(), id); !errors.Is(err, sql.ErrNoRows) {
			t.Errorf("%s: %v, want no row", id, err)
		}
	}
	a := Hit{"T1", "memory.write"}
	for _, h := range []Hit{a, a, {"T1", "task.result"}, {"T2", "memory.write"}} {
		write(func(tx *sql.Tx) error { return PutHit(tx, h) })
	}
	if hits, err := Hits(d.Read()); err != nil || len(hits) != 3 {
		t.Errorf("%v, %v, want one for each task and operation", hits, err)
	}
	write(func(tx *sql.Tx) error { return DropHit(tx, a) })
	if hits, err := Hits(d.Read()); err != nil || len(hits) != 2 || slices.Contains(hits, a) {
		t.Errorf("%v, %v, want all but %v", hits, err, a)
	}
}
