package bus

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// otherBox is another box's state.db, and what puts a copy of its files where d's import looks for it. The copy is as a snapshot has it: the
// file is open, so most of its rows are in the log alone.
func otherBox(t *testing.T, d *DB) (old *DB, snap func()) {
	t.Helper()
	old = open(t)
	return old, func() {
		t.Helper()
		dir := filepath.Join(filepath.Dir(d.path), ImportDir)
		if err := os.RemoveAll(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(dir, os.DirFS(filepath.Dir(old.path))); err != nil {
			t.Fatal(err)
		}
	}
}

// all is each row of query, a query for one column.
func all(t *testing.T, d *DB, query string) []string {
	t.Helper()
	got, err := column(d.Read(), query)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// #117: an import takes the tasks and messages of another box as they are, but all of them are tainted, and what was open there has failed.
// A second call starts over. An undo takes back these rows and no other.
func TestImport(t *testing.T) {
	d, now := open(t), time.UnixMilli(1_800_000_000_000)
	old, snap := otherBox(t, d)
	const ahead = int64(1) << 42 // the clock of that box was wrong
	put(t, old,
		Task{ID: "z", Trace: "tr", Chain: []string{"human:me", "agent:a", "agent:b"}, Parent: "p", Hop: 1, Executor: "b#2", OriginatorKind: "agent", OriginatorID: "a#1",
			CLI: "claude", Prompt: "do it", State: Submitted, Said: text(3), Deadline: 7},
		Task{ID: "skill", Skill: "s", OriginatorKind: "human", OriginatorID: "me", State: Submitted},
		Task{ID: "open", Executor: "a#1", OriginatorKind: "human", OriginatorID: "me", State: Working, Said: text(2)},
		Task{ID: "asks", Executor: "a#1", OriginatorKind: "human", OriginatorID: "me", State: InputRequired})
	exec(t, old, `UPDATE tasks SET state = 'completed', reason = 'why', result = '{"output":"o"}', created_at = 1, updated_at = 2, ended_at = 3 WHERE id = 'z'`)
	exec(t, old, `UPDATE tasks SET created_at = 4, updated_at = 5 WHERE id <> 'z'`)
	exec(t, old, `UPDATE tasks SET updated_at = ? WHERE id = 'asks'`, ahead)
	// enough for more than three transactions of tasks, and for five of messages: over 20 MiB
	exec(t, old, `WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < 200)
		INSERT INTO tasks(id, chain, hop, executor, originator_kind, originator_id, state, result, created_at, updated_at, ended_at)
		SELECT 'bulk' || (1000 - x), '[]', 0, 'a#1', 'human', 'me', 'canceled', '"' || hex(zeroblob(50000)) || '"', x, x, x FROM i`)
	exec(t, old, `WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < 300)
		INSERT INTO messages(n, id, task_id, sender, recipient, a2a, taint, created_at, acked_at)
		SELECT 2 * x, 'm' || (1000 - x), 'z', 'a#1', 'b#2', json_object('x', x), x % 2, x, iif(x % 3 = 0, x + 1, NULL) FROM i`)
	exec(t, old, `INSERT INTO stops VALUES('z'); INSERT INTO own_ops(op_id, name, task, at, done) VALUES('op', 'bus.task.send', 'z', 1, 0);
		INSERT INTO canary_hits VALUES('z', 'x', 1); INSERT INTO bus_days VALUES('a#1', 'a', 1, 500)`)
	snap()

	imported := func(what string) {
		t.Helper()
		tasks, messages, err := Import(t.Context(), d, false, now)
		if err != nil || tasks != 204 || messages != 300 {
			t.Fatalf("%s: %d tasks and %d messages, %v", what, tasks, messages, err)
		}
		for _, id := range []string{"z", "skill", "open", "asks", "bulk800", "bulk999"} {
			want := get(t, old, id)
			want.ResultTaint = true
			if want.Ended == 0 {
				want.State, want.Reason, want.Updated, want.Ended = Failed, "agentboxd_restart", now.UnixMilli(), now.UnixMilli()
			}
			if id == "asks" {
				want.Updated = ahead + 1
			}
			if got := get(t, d, id); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %+v, want %+v", what, got, want)
			}
		}
		for table, row := range map[string]string{"tasks": "rowid, id", "messages": "n, id, task_id, sender, recipient, a2a, created_at, acked_at"} {
			q := `SELECT json_array(` + row + `) FROM ` + table + ` ORDER BY rowid`
			if got, want := all(t, d, q), all(t, old, q); !slices.Equal(got, want) {
				t.Errorf("%s: %s are not those of the other box: %d rows, want %d", what, table, len(got), len(want))
			}
		}
		if n := all(t, d, `SELECT id FROM tasks WHERE result_taint = 0 UNION ALL SELECT id FROM messages WHERE taint = 0`); n != nil {
			t.Errorf("%s: not tainted are %v", what, n)
		}
		if n := all(t, d, `SELECT task FROM stops UNION ALL SELECT op_id FROM own_ops UNION ALL SELECT task FROM canary_hits UNION ALL SELECT agent FROM bus_days`); n != nil {
			t.Errorf("%s: rows of that box's agentboxd came too: %v", what, n)
		}
	}
	imported("the first import")
	if log, err := os.Stat(d.path + "-wal"); err != nil || log.Size() > 10<<20 {
		t.Errorf("the log took %v bytes, %v: the rows didn't come in steps", log.Size(), err)
	}
	imported("the second import")

	put(t, d, Task{ID: "mine", Executor: "a#1", OriginatorKind: "human", OriginatorID: "me", State: Working})
	post(t, d, Mail{ID: "mine", Task: "mine"})
	for range 2 { // again, when the answer got lost
		if tasks, messages, err := Import(t.Context(), d, true, now); err != nil || tasks != 0 || messages != 0 {
			t.Fatalf("undo: %d, %d, %v", tasks, messages, err)
		}
		if got := all(t, d, `SELECT 'task ' || id FROM tasks UNION ALL SELECT 'message ' || id FROM messages`); !slices.Equal(got, []string{"task mine", "message mine"}) {
			t.Errorf("after the undo there are %.200q", got)
		}
	}
	if get(t, d, "mine").State != Working {
		t.Error("an import ended a task of this box")
	}

	// the connection that had the other file is gone, and the one after it is as Open made the first
	if err := readBack(d.w, []string{"busy_timeout=10000", "journal_mode=WAL", "synchronous=FULL"}); err != nil {
		t.Error(err)
	}
	if got, err := column(d.w, `SELECT name FROM pragma_database_list`); err != nil || !slices.Equal(got, []string{"main"}) {
		t.Errorf("the writer has %v open, %v", got, err)
	}
}

// #117: what an import does with a file that isn't as this release writes one: it takes one without a table, or none at all. A damaged one
// fails the import with that file's name. Whatever had come by then an undo takes back, and it needs no file where nothing came.
func TestImportFiles(t *testing.T) {
	now := time.UnixMilli(1_800_000_000_000)
	const table = `CREATE TABLE tasks(id TEXT PRIMARY KEY, trace_id, chain, parent_id, hop, executor, skill, originator_kind, originator_id, cli, prompt, state, reason, a2a,
		result, result_taint, deadline, created_at, updated_at, ended_at)`
	const row = `WITH RECURSIVE i(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM i WHERE x < 100)
		INSERT INTO tasks(id, chain, hop, executor, originator_kind, originator_id, state, a2a, created_at, updated_at, ended_at)
		SELECT x, '[]', 0, 'a#1', 'human', 'me', 'failed', %s, x, x, x FROM i`
	for _, c := range []struct {
		name  string
		file  []string // the statements that make it, or its text
		tasks int
		want  string // of the error
		left  int    // rows that had come by then
	}{
		{name: "no file"},
		{name: "a file of a release without messages", file: []string{table, fmt.Sprintf(row, "NULL")}, tasks: 100},
		{name: "a file that is no database", file: []string{strings.Repeat("no database", 1000)}, want: "is damaged"},
		{name: "a row that this release refuses", file: []string{table, fmt.Sprintf(row, `iif(x = 80, '{', '{}')`)}, want: "json_valid(a2a)", left: 64},
	} {
		d := open(t)
		dir := filepath.Join(filepath.Dir(d.path), ImportDir)
		if _, _, err := Import(t.Context(), d, false, now); err == nil || !strings.Contains(err.Error(), ImportDir) {
			t.Errorf("without a directory: %v", err)
		}
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "state.db")
		if len(c.file) == 1 {
			if err := os.WriteFile(path, []byte(c.file[0]), 0o600); err != nil {
				t.Fatal(err)
			}
		} else if len(c.file) > 1 {
			f, err := sql.Open("sqlite", path)
			if err != nil {
				t.Fatal(err)
			}
			for _, q := range c.file {
				if _, err := f.Exec(q); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
		tasks, _, err := Import(context.Background(), d, false, now)
		if err == nil && tasks != c.tasks || (err == nil) != (c.want == "") || err != nil && (!strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), path)) {
			t.Errorf("%s: %d tasks, %v; want %d and %q", c.name, tasks, err, c.tasks, c.want)
		}
		if n := len(all(t, d, `SELECT id FROM tasks`)); err != nil && n != c.left {
			t.Errorf("%s: %d tasks had come, want %d", c.name, n, c.left)
		}
		if _, _, err := Import(t.Context(), d, true, now); err != nil {
			t.Errorf("%s: the undo: %v", c.name, err)
		}
		if n := all(t, d, `SELECT id FROM tasks`); n != nil {
			t.Errorf("%s: after the undo there are %d tasks", c.name, len(n))
		}
	}
}
