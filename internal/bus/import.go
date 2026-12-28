package bus

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"path/filepath"
	"time"
)

// ImportDir is where rootd puts another box's copy of a database while it imports an export of that box (#117): in this directory beside
// the database, under the same name.
const ImportDir = ".import"

// Import has f copy what it wants from another box's database. f gets a Write of d's, in whose transactions the SQL name old is that one.
// It has the tables of schema, and a file that isn't there counts as one without rows.
func (d *DB) Import(ctx context.Context, schema string, f func(write func(func(*sql.Tx) error) error) error) error {
	path := filepath.Join(filepath.Dir(d.path), ImportDir, filepath.Base(d.path))
	old, err := Open(path) // and with it what is still in its write-ahead log
	if err != nil {
		return err
	}
	err = old.Write(ctx, func(tx *sql.Tx) error { _, err := tx.Exec(schema); return err })
	if err = errors.Join(err, old.Close()); err != nil {
		return err
	}
	c, err := d.w.Conn(ctx)
	if err != nil {
		return explain(d.path, err)
	}
	defer c.Raw(func(any) error { return driver.ErrBadConn }) // so that it is closed, and the other file with it: the next Write opens a new one
	if _, err := c.ExecContext(ctx, `ATTACH DATABASE ? AS old`, path); err != nil {
		return explain(path, err)
	}
	return f(func(g func(*sql.Tx) error) error { return d.write(ctx, c, path, g) })
}

// InSteps has write run query in one transaction after the other, until one takes fewer than step rows, and returns how many it took in
// all. query takes at most :step rows whose number is over :last, the lowest first, and returns the numbers. All that a transaction changes
// goes through the write-ahead log, which only a commit lets start over, and the log needs its room on the disk too.
func InSteps(write func(func(*sql.Tx) error) error, step int, query string, args ...any) (all int, err error) {
	last := int64(0)
	for n := step; n == step; all += n {
		n = 0
		if err := write(func(tx *sql.Tx) error {
			rows, err := tx.Query(query, append(args, sql.Named("last", last), sql.Named("step", step))...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for ; rows.Next(); n++ {
				var x int64
				if err := rows.Scan(&x); err != nil {
					return err
				}
				last = max(last, x)
			}
			return rows.Err()
		}); err != nil {
			return all, err
		}
	}
	return all, nil
}

// Import gives d the tasks and the messages of another box, and returns how many. All their texts count as tainted. A task that was open
// there has failed, as one does that agentboxd finds open when it starts and rootd doesn't have. What an earlier call gave goes first, and
// with undo that is all. An undo in a d without rows doesn't look at the other box's file, which may be the reason why the import failed.
func Import(ctx context.Context, d *DB, undo bool, now time.Time) (tasks, messages int, err error) {
	var some bool
	if err := d.r.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tasks) OR EXISTS(SELECT 1 FROM messages)`).Scan(&some); err != nil {
		return 0, 0, explain(d.path, err)
	}
	if undo && !some {
		return 0, 0, nil
	}
	err = d.Import(ctx, Schema, func(write func(func(*sql.Tx) error) error) error {
		if err := write(func(tx *sql.Tx) error {
			_, err := tx.Exec(`DELETE FROM main.messages WHERE id IN (SELECT id FROM old.messages); DELETE FROM main.tasks WHERE id IN (SELECT id FROM old.tasks)`)
			return err
		}); err != nil || undo {
			return err
		}
		const step = 64 // a row can have most of a MiB
		if tasks, err = InSteps(write, step, `INSERT INTO main.tasks(rowid, id, trace_id, chain, parent_id, hop, executor, skill, originator_kind, originator_id,
				cli, prompt, state, reason, a2a, result, result_taint, deadline, created_at, updated_at, ended_at)
			SELECT rowid, id, trace_id, chain, parent_id, hop, executor, skill, originator_kind, originator_id, cli, prompt,
				iif(ended_at IS NULL, 'failed', state), iif(ended_at IS NULL, 'agentboxd_restart', reason), a2a, result, 1, deadline, created_at,
				iif(ended_at IS NULL, `+later(":now")+`, updated_at), coalesce(ended_at, :now)
			FROM old.tasks WHERE rowid > :last ORDER BY rowid LIMIT :step RETURNING rowid`, sql.Named("now", now.UnixMilli())); err != nil {
			return err
		}
		messages, err = InSteps(write, step, `INSERT INTO main.messages(n, id, task_id, sender, recipient, a2a, taint, created_at, acked_at)
			SELECT n, id, task_id, sender, recipient, a2a, 1, created_at, acked_at FROM old.messages WHERE n > :last ORDER BY n LIMIT :step RETURNING n`)
		return err
	})
	return tasks, messages, err
}
