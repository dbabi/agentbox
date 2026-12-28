package memory

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/fault"
)

// What a person does with a fact (ARCHITECTURE.md §8, #958): look at it, release or reject it, and purge it.

// ErrNoFact: no fact has the id, or its body isn't the one that the person saw.
var ErrNoFact = errors.New("no such fact")

// Expired is the state that a person sees of an active or quarantined fact whose time is over. Its row keeps its own.
const Expired = "expired"

// StateError is the state of a fact (Shown) that doesn't allow what a person asked for.
type StateError string

func (e StateError) Error() string { return "the fact is " + string(e) }

// Incomplete says that a purge has deleted the fact, and that the file may still hold bytes of it. Why is one of Whys, or
// empty where nobody has just tried to end the purge.
type Incomplete struct {
	Why string
	err error
}

func (e Incomplete) Error() string { return fmt.Sprintf("a purge has begun and isn't done: %v", e.err) }

// Whys are the reasons why a purge can't end now.
var Whys = []string{"another process reads memory.db", "memory.db has over 128 MiB in use", "SQLite failed"}

// VacuumMax is the most bytes in use for which a purge writes the file anew. That takes about twice as much memory, and
// agentboxd, the gate of every task, may use 512 MiB. A var: tests lower it.
var VacuumMax int64 = 128 << 20

// Shown is f's state as a person sees it at now.
func (f Fact) Shown(now time.Time) string {
	if f.State != Forgotten && f.Expires != 0 && f.Expires <= now.UnixMilli() {
		return Expired
	}
	return f.State
}

// BodyHash is the SHA-256 of f's body, by which a person's decision names what they saw.
func (f Fact) BodyHash() string { return hashOf(f.Body) }

func hashOf(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// imported is the condition of a fact that an agent kept for itself on another box, for good, and that Import has bound. Once its epoch is
// over it waits for a person: the list has to name it, or the box deletes what the agent knew and nobody hears of it.
const imported = `json_extract(meta, '$.imported') IS NOT NULL`

// ended is the condition of any other note whose epoch is over (Bound): it needs no decision, and goes by itself.
const ended = `state = 'quarantined' AND ws_epoch IS NOT NULL AND NOT (` + imported + `)`

// List gives show the facts that wait for a person at now, or with all every fact, until it returns false: more says that.
// The oldest comes first. agent, if it isn't empty, is the name of the agent that wrote them, and after the last fact of the
// page before. show gets a fact without its body, and the length of that. notes counts those that ended names.
func (s *Store) List(agent string, all bool, after string, now time.Time, show func(f Fact, size int64) bool) (more bool, notes int, err error) {
	db, done, err := s.use()
	if err != nil {
		return false, 0, err
	}
	defer done()
	var last int64
	if after != "" {
		if err := db.Read().QueryRow(`SELECT n FROM facts WHERE id = ?`, after).Scan(&last); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				err = ErrNoFact
			}
			return false, 0, err
		}
	}
	// $ is the character after #, so this is every author with that name, whatever its number
	const wrote = `(:agent = '' OR author > :agent || '#' AND author < :agent || '$')`
	if err := db.Read().QueryRow(`SELECT count(*) FROM facts WHERE `+ended+` AND `+wrote, sql.Named("agent", agent)).Scan(&notes); err != nil {
		return false, 0, err
	}
	rows, err := db.Read().Query(`SELECT id, scope, state, taint, author, coalesce(expires_at, 0), title, octet_length(body), meta, created_at
		FROM facts WHERE n > :last AND `+wrote+` AND (:all OR `+waits+`) ORDER BY n`+map[bool]string{true: ` DESC`}[fault.On("list-order")],
		sql.Named("last", last), sql.Named("agent", agent), sql.Named("all", all), sql.Named("now_ms", now.UnixMilli()))
	if err != nil {
		return false, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var f Fact
		var size int64
		var meta string
		if err := rows.Scan(&f.ID, &f.Scope, &f.State, &f.Tainted, &f.Author, &f.Expires, &f.Title, &size, &meta, &f.Created); err != nil {
			return false, 0, err
		}
		if err := json.Unmarshal([]byte(meta), &f.Meta); err != nil {
			return false, 0, fmt.Errorf("%s: its meta: %w", f.ID, err)
		}
		f.Tainted = f.Tainted && !fault.On("list-clean")
		if !show(f, size) {
			return true, notes, nil
		}
	}
	return false, notes, rows.Err()
}

// waits is the condition of a fact that waits for a person.
const waits = `(state = 'quarantined' AND (ws_epoch IS NULL OR ` + imported + `) AND (expires_at IS NULL OR expires_at > :now_ms))`

// Get is the fact id in any state. An Incomplete says that a purge has deleted it and has to be ended.
func (s *Store) Get(id string) (Fact, error) {
	db, done, err := s.use()
	if err != nil {
		return Fact{}, err
	}
	defer done()
	return get(db.Read(), id)
}

func get(q bus.Row, id string) (Fact, error) {
	f, err := scan(q.QueryRow(`SELECT `+columns+` FROM facts WHERE id = ?`, id))
	if !errors.Is(err, sql.ErrNoRows) {
		return f, err
	}
	var begun bool
	if err := q.QueryRow(`SELECT EXISTS(SELECT 1 FROM purges WHERE id = ?)`, id).Scan(&begun); err != nil {
		return Fact{}, err
	}
	if begun {
		return Fact{}, Incomplete{err: errors.New("it has to be ended")}
	}
	return Fact{}, ErrNoFact
}

// Note is a fact with a binding as a person's page or phone has it (#963): the hashes and the lengths of its title and its body,
// and no word of them, because a task wrote those.
type Note struct {
	ID          string `json:"id"`
	BodySHA256  string `json:"bodySha256"`
	BodyLen     int    `json:"bodyLen"`
	TitleSHA256 string `json:"titleSha256"`
	TitleLen    int    `json:"titleLen"`
	State       string `json:"state"`
	CreatedAt   int64  `json:"createdAt"`
}

// String is n's line on a page.
func (n Note) String() string {
	return fmt.Sprintf("%s %s body %s %d bytes title %s %d bytes", n.ID, n.State, n.BodySHA256, n.BodyLen, n.TitleSHA256, n.TitleLen)
}

// maxCount is the highest number of facts that an answer to rootd gives, and the most that memory.agent_max_rows can be.
const maxCount = 20_000

const (
	epochNotes   = `SELECT 0, id, title, body, state, created_at FROM facts WHERE ` + ofEpoch + ` ORDER BY n DESC`
	epochImports = `SELECT min(count(*), :most) FROM facts WHERE ws_subject = :ws AND ws_epoch = :epoch AND state = 'active' AND (expires_at IS NULL OR expires_at > :now_ms)
		AND ` + imported
)

// Notes are the facts that count for epoch of workspace (Used), the newest first. imports is how many are bound to it beside them
// because they came with an import (Import): those that wait for a person once the epoch ends, so active ones whose time isn't over at now.
func (s *Store) Notes(workspace string, epoch int64, now time.Time) (all []Note, imports int64, err error) {
	db, done, err := s.use()
	if err != nil {
		return nil, 0, err
	}
	defer done()
	ws, at := sql.Named("ws", workspace), sql.Named("epoch", epoch)
	if err := db.Read().QueryRow(epochImports, ws, at, sql.Named("now_ms", now.UnixMilli()), sql.Named("most", maxCount)).Scan(&imports); err != nil {
		return nil, 0, err
	}
	query := epochNotes
	if fault.On("notes-order") {
		query = strings.Replace(query, `ORDER BY n DESC`, `ORDER BY n`, 1)
	}
	if fault.On("notes-old") {
		query = strings.Replace(query, `ws_epoch = :epoch AND state <> 'quarantined'`, `ws_epoch <= :epoch AND state IN ('active', 'forgotten', 'quarantined')`, 1)
	}
	if fault.On("notes-active") {
		query = strings.Replace(query, `state <> 'quarantined'`, `state = 'active'`, 1)
	}
	_, all, err = noted(db, query, ws, at)
	if fault.On("notes-old") {
		for i := range all { // rootd takes no other state
			all[i].State = Active
		}
	}
	return all, imports, err
}

// since is the condition of a fact with a binding to a workspace that was stored after the fact :after. If that one is gone, the
// times in the ids say it, to the millisecond: an id is made as its fact is stored, and created_at is from before that. So one that
// was stored since then by a clock that had gone back isn't counted. The epoch 0 is of a note that had ended on another box (Import).
const since = `ws_subject = :ws AND ws_epoch > 0 AND NOT (` + imported + `)
	AND CASE WHEN EXISTS(SELECT 1 FROM facts WHERE id = :after)
	THEN n > (SELECT n FROM facts WHERE id = :after) ELSE substr(id, 1, 15) >= substr(:after, 1, 15) END`

const newNotes = `SELECT (SELECT min(count(*), :most) FROM facts WHERE ` + since + `), id, title, body, state, created_at FROM facts
	WHERE n IN (SELECT n FROM facts WHERE ` + since + ` ORDER BY n DESC LIMIT 20) ORDER BY n DESC`

// NewNotes counts the notes of workspace that were stored after the fact after, or all if that is empty: in every state and of
// every epoch of this box, but without those that a person has released, and without the facts that Import has marked. newest are the
// last 20 of them, the newest first.
func (s *Store) NewNotes(workspace, after string) (n int64, newest []Note, err error) {
	db, done, err := s.use()
	if err != nil {
		return 0, nil, err
	}
	defer done()
	return noted(db, newNotes, sql.Named("ws", workspace), sql.Named("after", after), sql.Named("most", maxCount))
}

// noted are the rows of query: a number that all have, and what a Note is made of.
func noted(db *bus.DB, query string, args ...any) (n int64, all []Note, err error) {
	rows, err := db.Read().Query(query, args...)
	if err != nil {
		return 0, nil, err
	}
	defer rows.Close()
	all = []Note{} // JSON has [] for none
	for rows.Next() {
		var x Note
		var title, body string
		if err := rows.Scan(&n, &x.ID, &title, &body, &x.State, &x.CreatedAt); err != nil {
			return 0, nil, err
		}
		x.BodySHA256, x.BodyLen, x.TitleSHA256, x.TitleLen = hashOf(body), len(body), hashOf(title), len(title)
		all = append(all, x)
	}
	return n, all, rows.Err()
}

// Count is what one author, <name>#<N>, has in the file. Rows and Bytes are what its limits count, so those of its own tasks
// (Limits).
type Count struct {
	Waiting int64 `json:"waiting"`
	Rows    int64 `json:"rows"`
	Bytes   int64 `json:"bytes"`
}

// Counts is the Count of each author that has a fact, of a removed agent too.
func (s *Store) Counts(now time.Time) (map[string]Count, error) {
	db, done, err := s.use()
	if err != nil {
		return nil, err
	}
	defer done()
	const own = `(author = first || substr(author, instr(author, '#')))` // no other agent's task sent the work
	rows, err := db.Read().Query(`SELECT author, min(sum(`+waits+`), :most), sum(`+own+`), sum(`+own+` * (octet_length(title) + octet_length(body)))
		FROM facts GROUP BY author`, sql.Named("now_ms", now.UnixMilli()), sql.Named("most", maxCount))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	all := map[string]Count{}
	for rows.Next() {
		var author string
		var c Count
		if err := rows.Scan(&author, &c.Waiting, &c.Rows, &c.Bytes); err != nil {
			return nil, err
		}
		all[author] = c
	}
	return all, rows.Err()
}

// Release makes the quarantined fact id active, with approver as who released it, and ends its binding. Its taint stays. may
// says no with an error, or gives the scope that the fact then has: it sees the fact as this transaction does.
func (s *Store) Release(ctx context.Context, id, hash, approver string, now time.Time, may func(Fact) (scope string, err error)) error {
	return s.decide(ctx, id, hash, now, []string{Quarantined}, func(tx *sql.Tx, f Fact) error {
		scope, err := may(f)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`UPDATE facts SET state = 'active', approved_by = :by, scope = :scope, changed_at = :now_ms, ws_subject = NULL, ws_epoch = NULL WHERE id = :id`,
			sql.Named("by", approver+map[bool]string{true: "x"}[fault.On("release-approver")]), sql.Named("scope", scope), sql.Named("now_ms", now.UnixMilli()), sql.Named("id", id))
		return err
	})
}

// Reject takes the fact id from every reader, for good. A binding stays, so the fact still counts for its epoch.
func (s *Store) Reject(ctx context.Context, id, hash string, now time.Time) error {
	return s.decide(ctx, id, hash, now, map[bool][]string{false: {Quarantined, Active}, true: {Quarantined}}[fault.On("reject-waiting")], func(tx *sql.Tx, _ Fact) error {
		_, err := tx.Exec(`UPDATE facts SET state = 'forgotten', changed_at = ? WHERE id = ?`, now.UnixMilli(), id)
		return err
	})
}

// decide runs f on the fact id in one transaction, if its body has hash and its state is one of from.
func (s *Store) decide(ctx context.Context, id, hash string, now time.Time, from []string, f func(*sql.Tx, Fact) error) error {
	db, done, err := s.use()
	if err != nil {
		return err
	}
	defer done()
	return db.Write(ctx, func(tx *sql.Tx) error {
		fact, err := get(tx, id)
		if err != nil {
			return err
		}
		if fact.BodyHash() != hash {
			return ErrNoFact
		}
		if st := fact.Shown(now); !slices.Contains(from, st) {
			return StateError(st)
		}
		return f(tx, fact)
	})
}

// Purge deletes the fact id, if its body has hash, and then every byte of it that the file still holds. An Incomplete says that
// the second step isn't done. The file remembers that, and Purge or EndPurges does it later. With no hash Purge does only
// the second step, of a purge that has begun. If ctx ends before the first step, that isn't done either.
//
// A fact that is missing gets both steps: the daily sweep may have deleted it since the person signed, and that leaves bytes too.
func (s *Store) Purge(ctx context.Context, id, hash string, now time.Time) error {
	db, done, err := s.alone(ctx)
	if err != nil {
		return err
	}
	defer done()
	if err := db.Write(ctx, func(tx *sql.Tx) error { return begin(tx, id, hash, now) }); err != nil {
		return err
	}
	return s.clean(db)
}

// alone is use for a purge: it waits for the uses that run and lets no new one start.
func (s *Store) alone(ctx context.Context) (db *bus.DB, done func(), err error) {
	if s == nil {
		return nil, nil, errNone
	}
	select {
	case s.door <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("%w: %w", ErrNoUse, ctx.Err())
	}
	s.file.Lock()
	done = func() { s.file.Unlock(); <-s.door }
	if err = ctx.Err(); err == nil {
		db, err = s.open()
	}
	if err != nil {
		done()
		return nil, nil, fmt.Errorf("%w: %w", ErrNoUse, err)
	}
	return db, done, nil
}

// begin is a purge's first step.
func begin(tx *sql.Tx, id, hash string, now time.Time) error {
	f, err := get(tx, id)
	switch {
	case errors.As(err, new(Incomplete)):
		return nil
	case err != nil && !errors.Is(err, ErrNoFact):
		return err
	case hash == "", err == nil && f.BodyHash() != hash:
		return ErrNoFact
	}
	if _, err := tx.Exec(`DELETE FROM facts WHERE id = ?`, id); err != nil {
		return err
	}
	_, err = tx.Exec(`INSERT INTO purges(id, at) VALUES(?, ?)`, id, now.UnixMilli())
	return err
}

// clean is the second step of every purge that has begun. A delete overwrites the row, but SQLite has moved rows between
// pages before, and some of their bytes stay behind. So the file is written anew, and the log is emptied.
func (s *Store) clean(db *bus.DB) error {
	if s.Hold != nil {
		s.Hold()
	}
	n, err := db.InUse()
	if err == nil && n > VacuumMax {
		return Incomplete{Whys[1], fmt.Errorf("%d bytes are in use, over %d", n, VacuumMax)}
	}
	if err == nil && !fault.On("purge-memory") {
		err = db.Vacuum()
	}
	if err == nil && !fault.On("purge-memory") {
		err = db.Truncate()
	}
	if err == nil {
		err = db.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(`DELETE FROM purges`); return err })
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(err, bus.ErrBusy):
		return Incomplete{Whys[0], err}
	}
	return Incomplete{Whys[2], err}
}

// EndPurges ends the purges that have begun, and says whose if it can't.
func (s *Store) EndPurges(ctx context.Context) (ids []string, err error) {
	db, done, err := s.use()
	if err != nil {
		return nil, err
	}
	ids, err = begun(db)
	done()
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	if db, done, err = s.alone(ctx); err != nil {
		return ids, err
	}
	defer done()
	return ids, s.clean(db)
}

func begun(db *bus.DB) (ids []string, err error) {
	rows, err := db.Read().Query(`SELECT id FROM purges ORDER BY at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
