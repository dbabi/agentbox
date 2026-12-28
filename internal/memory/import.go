package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"agentbox/internal/bus"
)

// Import gives s the facts of another box (bus.DB.Import), all of them tainted, and returns how many. taint gets the id of each before s has
// it. One that is active though nobody released it is its author's own: it is bound to the author's workspace at the epoch that epoch gives,
// as a fact is that a tainted task writes, and without one it waits in quarantine. Those that wait have their 30 days from now (Sweep), and
// one that was bound, and whose epoch had ended, needs nothing here either. A fact that the other box had begun to purge stays away. What
// an earlier call gave goes first, and with undo that is all: in an s without facts it doesn't look at the other box's file.
func (s *Store) Import(ctx context.Context, undo bool, now time.Time, epoch func(workspace string) (n int64, tainted bool, err error), taint func(id string) error) (n int, err error) {
	db, done, err := s.use()
	if err != nil {
		return 0, err
	}
	defer done()
	var some bool
	if err := db.Read().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM facts)`).Scan(&some); err != nil || undo && !some {
		return 0, err
	}
	defer empty(db)
	err = db.Import(ctx, schema, func(write func(func(*sql.Tx) error) error) error {
		if err := drop(write, `id IN (SELECT id FROM old.facts)`); err != nil || undo {
			return err
		}
		const alone, kept = `(state = 'active' AND approved_by IS NULL)`, `FROM old.facts WHERE id NOT IN (SELECT id FROM old.purges)`
		var ids []string
		epochs := map[string]int64{} // of a workspace: -1 until auditd has said it
		if err := write(func(tx *sql.Tx) error {
			rows, err := tx.Query(`SELECT id, iif(` + alone + `, 'workspace:' || author, '') ` + kept + ` ORDER BY n`)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var id, workspace string
				if err := rows.Scan(&id, &workspace); err != nil {
					return err
				}
				if ids = append(ids, id); workspace != "" {
					epochs[workspace] = -1
				}
			}
			return rows.Err()
		}); err != nil {
			return err
		}
		for w := range epochs {
			n, tainted, err := epoch(w)
			if err != nil {
				return err
			}
			if epochs[w] = n; !tainted {
				delete(epochs, w)
			}
		}
		for _, id := range ids {
			if err := taint(id); err != nil {
				return err
			}
		}
		present, err := json.Marshal(epochs)
		if err != nil {
			return err
		}
		n, err = bus.InSteps(write, dropStep, `INSERT INTO main.facts(n, id, scope, state, taint, author, first, approved_by, expires_at, title, body, meta,
				created_at, changed_at, ws_subject, ws_epoch)
			SELECT n, id, scope, iif(waits, 'quarantined', state), 1, author, first, approved_by, expires_at, title, body,
				iif(`+alone+` AND ws_epoch IS NULL, json_set(meta, '$.imported', json('true')), meta),
				created_at, iif(waits, :now, changed_at), iif(epoch IS NULL, NULL, 'workspace:' || author), epoch
			FROM (SELECT *, epoch IS NULL AND (`+alone+` OR state = 'quarantined') AS waits
				FROM (SELECT *, CASE WHEN `+alone+` THEN (SELECT value FROM json_each(:epochs) WHERE key = 'workspace:' || author)
					WHEN state = 'quarantined' AND ws_epoch IS NOT NULL THEN 0 END AS epoch `+kept+` AND n > :last))
			ORDER BY n LIMIT :step RETURNING n`, sql.Named("epochs", string(present)), sql.Named("now", now.UnixMilli()))
		return err
	})
	return n, err
}
