// Package memory is shared memory (ARCHITECTURE.md §8): facts that a task writes and that a later one finds by their words.
// They are in memory.db, which only agentboxd opens: no task and no attach session has the file. agentboxd's gate decides
// which new facts are active. The others wait in quarantine until a human releases them. A read finds active facts alone, so
// none that waits and none that a task has forgotten.
package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/fault"
	"agentbox/internal/ops"
)

// schema is memory.db's tables: the facts, and the purges that have begun (Purge). Times are Unix ms, and a higher n is
// newer. n counts the facts of every agent, so it never leaves this package. The first two indexes keep the time of a read
// or a write from showing how many facts others have. facts_op is for OfOp: a start may ask for thousands of ops. Without
// its condition, one damaged meta would stop every clean-up. With it, the entry of such a fact stays, which misleads nobody:
// no op is asked about after a clean-up. There is no index of the text: each search builds its own (search.go).
const schema = `
CREATE TABLE IF NOT EXISTS facts(
  n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, scope TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('quarantined','active','forgotten')),
  taint INTEGER NOT NULL CHECK(taint IN (0,1)), author TEXT NOT NULL, first TEXT NOT NULL, approved_by TEXT, expires_at INTEGER,
  title TEXT NOT NULL, body TEXT NOT NULL, meta TEXT NOT NULL CHECK(json_valid(meta)),
  created_at INTEGER NOT NULL, changed_at INTEGER NOT NULL, ws_subject TEXT, ws_epoch INTEGER,
  CHECK((ws_subject IS NULL) = (ws_epoch IS NULL)),
  CHECK(ws_epoch IS NULL OR (taint = 1 AND scope LIKE 'agent/%' AND ws_subject LIKE 'workspace:%')),
  CHECK(state <> 'active' OR approved_by IS NOT NULL
    OR (scope = 'agent/' || author AND (taint = 0 OR ws_epoch IS NOT NULL)))) STRICT;
CREATE INDEX IF NOT EXISTS facts_scope ON facts(scope, state);
CREATE INDEX IF NOT EXISTS facts_author ON facts(author, first);
CREATE INDEX IF NOT EXISTS facts_ws ON facts(ws_subject, ws_epoch) WHERE ws_epoch IS NOT NULL;
CREATE INDEX IF NOT EXISTS facts_op ON facts(json_extract(meta, '$.opId')) WHERE json_valid(meta);
CREATE TRIGGER IF NOT EXISTS facts_taint BEFORE UPDATE OF taint ON facts WHEN NEW.taint <> OLD.taint
  BEGIN SELECT RAISE(ABORT, 'taint never changes'); END;
CREATE TABLE IF NOT EXISTS purges(id TEXT PRIMARY KEY, at INTEGER NOT NULL) STRICT;
`

// The states of a fact.
const (
	Active      = "active"
	Quarantined = "quarantined"
	Forgotten   = "forgotten"
)

// Fact is one row of facts. An empty string or 0 is NULL.
type Fact struct {
	ID          string
	Scope       string // project/<p>, agent/<name>#<N>, or agent/<name> for what another agent sent there
	State       string
	Tainted     bool   // its writer was, or may have been
	Author      string // <name>#<N>
	First       string // the name of the first agent in the chain of the writer's task
	ApprovedBy  string // who released it
	Expires     int64
	Title, Body string
	Meta        Meta
	Created     int64
	Changed     int64  // the last change of State
	BoundTo     string // the workspace whose taint epoch BoundEpoch the fact belongs to
	BoundEpoch  int64
}

// Bound reports whether f belongs to one taint epoch of a workspace. Such a fact is tainted, but only tasks of that
// workspace and epoch can read it, and they are tainted by it already.
func (f Fact) Bound() bool { return f.BoundTo != "" }

// Meta says where a fact comes from. OpID is that of its last write or forget, so that agentboxd can tell after a crash
// whether an operation took place (OfOp).
type Meta struct {
	Task  string   `json:"task"`
	Trace string   `json:"trace"`
	Chain []string `json:"chain"`
	OpID  string   `json:"opId"`
}

// ErrNoUse marks a call that got no use of the file, so it read and changed nothing: the file doesn't open, or a purge has it.
var ErrNoUse = errors.New("memory.db can't be used now")

// errNone is what a nil Store answers.
var errNone = fmt.Errorf("%w: there is no memory store", ErrNoUse)

// Store is memory.db. A nil one is a file that never opens.
type Store struct {
	path string
	mu   sync.Mutex
	db   *bus.DB // nil until the file has opened
	// A use of the file holds file shared (use), and a purge holds it alone (alone). The purge has the one place at the door
	// too, and a use only passes there: so none starts while a purge waits or runs, and no use waits longer than useWait.
	door chan struct{}
	file sync.RWMutex
	// Hold is a test's wait between the two steps of a purge
	Hold func()
	// the turns of searches (turn): two at once, and one of each agent
	searches chan struct{}
	agents   sync.Map // its name -> chan struct{}
}

// Open is the store in the file at path. An error says why that can't be opened now. The Store is there all the same, and
// each use of it tries once more.
func Open(path string) (*Store, error) {
	s := &Store{path: path, door: make(chan struct{}, 1), searches: make(chan struct{}, 2)}
	_, err := s.open()
	return s, err
}

// useWait is how long a use waits for a purge to end. A var: tests shorten it.
var useWait = 10 * time.Second

// use is the open file, for as long as its caller doesn't call done. A caller that waits for anything else calls that first,
// or a purge waits too.
func (s *Store) use() (db *bus.DB, done func(), err error) {
	if s == nil {
		return nil, nil, errNone
	}
	select {
	case s.door <- struct{}{}:
	case <-time.After(useWait):
		return nil, nil, fmt.Errorf("%w: a purge has %s since %v", ErrNoUse, s.path, useWait)
	}
	s.file.RLock() // at once: a purge that has it is at the door
	<-s.door
	if db, err = s.open(); err != nil {
		s.file.RUnlock()
		return nil, nil, fmt.Errorf("%w: %w", ErrNoUse, err)
	}
	return db, s.file.RUnlock, nil
}

func (s *Store) open() (*bus.DB, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db != nil {
		return s.db, nil
	}
	// what a delete frees is overwritten, and no text gets into a temporary file
	db, err := bus.Open(s.path, "secure_delete=ON", "temp_store=MEMORY")
	if err != nil {
		return nil, err
	}
	if err := db.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(schema); return err }); err != nil {
		db.Close()
		return nil, err
	}
	s.db = db
	return db, nil
}

// Close closes the file, if it is open.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// Used is what the limits on a write count: the facts that its task has stored, those of its author and the first agent of
// its chain, with the bytes of their titles and bodies, and the bytes of the file in use. A fact counts in every state. Bound
// is the facts with the binding that the write would have (§8): the active ones, also if they have expired, and the forgotten.
type Used struct{ Task, Rows, Bytes, File, Bound int64 }

// Limits are those that count for more than the task. Rows and Bytes hold for the pair of author and first agent, so work
// that another agent sent uses up a count of its own. Bound holds for one epoch of a workspace, whoever writes.
type Limits struct{ Rows, Bytes, File, Bound int64 }

// Cap is a limit that one more fact would pass: a what of CAP_REACHED, and its number.
type Cap struct {
	What  string
	Limit int64
}

// Cap is the first limit that one more fact with size bytes of title and body would pass, or nil. Without l only the
// task's own limit counts.
func (u Used) Cap(size int, l *Limits) *Cap {
	switch {
	case u.Task >= ops.MaxTaskFacts:
		return &Cap{"memory_writes_task", ops.MaxTaskFacts}
	case l == nil:
	case u.Rows >= l.Rows:
		return &Cap{"memory_rows", l.Rows}
	case u.Bytes+int64(size) > l.Bytes:
		return &Cap{"memory_bytes", l.Bytes}
	case u.File >= l.File:
		return &Cap{"memory_bytes", l.File}
	}
	return nil
}

// ofEpoch is the condition of a fact that counts for the epoch :epoch of a workspace. No tainted task wrote the imported ones, and an agent
// may have thousands of them: they would leave its tasks no place for a new one.
const ofEpoch = `ws_subject = :ws AND ws_epoch = :epoch AND state <> 'quarantined' AND NOT (` + imported + `)`

// Used counts for a write by task, one of author with the first agent first in its chain, that would be bound to workspace at
// epoch, or to nothing.
func (s *Store) Used(author, first, task, workspace string, epoch int64) (Used, error) {
	db, done, err := s.use()
	if err != nil {
		return Used{}, err
	}
	defer done()
	return used(db.Read(), author, first, task, workspace, epoch)
}

func used(q bus.Row, author, first, task, workspace string, epoch int64) (u Used, err error) {
	if u.File, err = bus.InUse(q); err != nil {
		return u, err
	}
	counts := ofEpoch
	if fault.On("cap-active") {
		counts = strings.Replace(counts, `state <> 'quarantined'`, `state = 'active'`, 1)
	}
	if err = q.QueryRow(`SELECT count(*) FROM facts WHERE `+counts, sql.Named("ws", workspace), sql.Named("epoch", epoch)).Scan(&u.Bound); err != nil {
		return u, err
	}
	err = q.QueryRow(`SELECT count(*), coalesce(sum(octet_length(title) + octet_length(body)), 0), coalesce(sum(json_extract(meta, '$.task') = ?), 0)
		FROM facts WHERE author = ? AND first = ?`, task, author, first).Scan(&u.Rows, &u.Bytes, &u.Task)
	return u, err
}

// ErrNoPlace is Put's answer for a fact whose binding l.Bound others have already.
var ErrNoPlace = errors.New("the epoch has no place for one more bound fact")

// Put stores f as the newest fact, unless it would pass a limit: then it stores nothing and returns that. It counts again,
// because two tasks of one agent can write at once.
func (s *Store) Put(f Fact, l Limits) (*Cap, error) {
	db, done, err := s.use()
	if err != nil {
		return nil, err
	}
	defer done()
	meta, err := json.Marshal(f.Meta)
	if err != nil {
		return nil, err
	}
	var full *Cap
	err = db.Write(context.Background(), func(tx *sql.Tx) error {
		u, err := used(tx, f.Author, f.First, f.Meta.Task, f.BoundTo, f.BoundEpoch)
		if err != nil {
			return err
		}
		if full = u.Cap(len(f.Title)+len(f.Body), &l); full != nil {
			return nil
		}
		if f.Bound() && u.Bound >= l.Bound && !fault.On("cap-none") {
			return ErrNoPlace
		}
		_, err = tx.Exec(`INSERT INTO facts(id, scope, state, taint, author, first, approved_by, expires_at, title, body, meta, created_at, changed_at,
			ws_subject, ws_epoch) VALUES(?,?,?,?,?,?,nullif(?,''),nullif(?,0),?,?,?,?,?,nullif(?,''),?)`,
			map[bool]string{false: f.ID, true: strings.ToLower(f.ID)}[fault.On("id-form")], f.Scope, f.State, f.Tainted, f.Author, f.First, f.ApprovedBy, f.Expires, f.Title, f.Body, string(meta), f.Created, f.Changed,
			f.BoundTo, sql.NullInt64{Int64: f.BoundEpoch, Valid: f.Bound()})
		return err
	})
	return full, err
}

// Forget has f, which Find returned, say that op forgot it. The row stays, and its binding. false: r can't read it any more.
// It goes by the id, because SQLite gives the n of a row that is gone to a later one.
func (s *Store) Forget(f Fact, r Reader, op string) (bool, error) {
	db, done, err := s.use()
	if err != nil {
		return false, err
	}
	defer done()
	var n int64
	err = db.Write(context.Background(), func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE facts SET state = 'forgotten', changed_at = :now_ms, meta = json_set(meta, '$.opId', :op)
			WHERE id = :id AND `+readable(), r.args(sql.Named("id", f.ID), sql.Named("op", op))...)
		if err == nil {
			n, err = res.RowsAffected()
		}
		return err
	})
	return n == 1 && err == nil, err
}

// ofOp finds the facts whose last operation is :op. SQLite takes facts_op only for a query with that index's own condition.
const ofOp = `json_valid(meta) AND json_extract(meta, '$.opId') = :op`

// OfOp is the fact that op was the last to write or to forget, or nil. It has its ID, its State and its workspace alone.
func (s *Store) OfOp(op string) (*Fact, error) {
	db, done, err := s.use()
	if err != nil {
		return nil, err
	}
	defer done()
	var f Fact
	err = db.Read().QueryRow(`SELECT id, state, coalesce(ws_subject, '') FROM facts WHERE `+ofOp, sql.Named("op", op)).Scan(&f.ID, &f.State, &f.BoundTo)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &f, nil
}

// Workspaces are those that a fact is bound to, or with active those that an active fact is. With an id only that fact counts.
func (s *Store) Workspaces(active bool, id string) (all []string, err error) {
	db, done, err := s.use()
	if err != nil {
		return nil, err
	}
	defer done()
	rows, err := db.Read().Query(`SELECT DISTINCT ws_subject FROM facts WHERE ws_epoch IS NOT NULL AND (state = 'active' OR NOT :active)
		AND :id IN ('', id) ORDER BY ws_subject`, sql.Named("active", active), sql.Named("id", id))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var w string
		if err := rows.Scan(&w); err != nil {
			return nil, err
		}
		all = append(all, w)
	}
	return all, rows.Err()
}

// over is the condition of an active fact whose epoch ended before :epoch, the one that its workspace has now. A fact of a later
// epoch isn't over: the caller's epoch is old then.
const over = `state = 'active' AND ws_subject = :ws AND ws_epoch < :epoch`

// End puts each fact that is bound to an epoch of workspace before epoch, and still active, into quarantine at now (§8). It keeps
// its binding. Most of the time there is none, and then End writes nothing.
func (s *Store) End(workspace string, epoch int64, now time.Time) error {
	if fault.On("end-none") {
		return nil
	}
	db, done, err := s.use()
	if err != nil {
		return err
	}
	defer done()
	args := []any{sql.Named("ws", workspace), sql.Named("epoch", epoch)}
	var some bool
	if err := db.Read().QueryRow(`SELECT EXISTS(SELECT 1 FROM facts WHERE `+over+`)`, args...).Scan(&some); err != nil || !some {
		return err
	}
	return db.Write(context.Background(), func(tx *sql.Tx) error {
		set := ``
		if fault.On("end-approver") {
			set = `, approved_by = 'nobody'`
		}
		_, err := tx.Exec(`UPDATE facts SET state = 'quarantined', changed_at = :now_ms`+set+` WHERE `+over, append(args, sql.Named("now_ms", now.UnixMilli()))...)
		return err
	})
}

// Sweep deletes each fact that was quarantined or forgotten, or that expired, more than ops.KeepFactDays before now. One with a
// binding goes only once its epoch has ended, by the present ones of the workspaces in epochs, and its expiry doesn't count:
// what a task has left for others of its workspace stays there for a person to see. bus.DB.Sweep says when a sweep deletes
// nothing. The log is emptied all the same: an earlier clean-up may have found a read in its way.
func (s *Store) Sweep(now time.Time, epochs map[string]int64) error {
	db, done, err := s.use()
	if err != nil {
		return err
	}
	defer done()
	defer empty(db)
	present, err := json.Marshal(epochs)
	if err != nil {
		return err
	}
	return drop(func(f func(*sql.Tx) error) error { return db.Sweep(now, f) },
		`(ws_epoch IS NULL AND expires_at < :old OR state <> 'active' AND changed_at < :old
			AND (ws_epoch IS NULL OR ws_epoch < (SELECT value FROM json_each(:epochs) WHERE key = ws_subject)))`,
		sql.Named("old", now.Add(-ops.KeepFactDays*24*time.Hour).UnixMilli()), sql.Named("epochs", string(present)))
}

// Retire deletes the facts in the scope of a removed agent: its own, and those that others sent to its name. executor is
// <agent>#<N>. What it wrote elsewhere stays.
func (s *Store) Retire(agent, executor string) error {
	db, done, err := s.use()
	if err != nil {
		return err
	}
	defer done()
	defer empty(db)
	return drop(func(f func(*sql.Tx) error) error { return db.Write(context.Background(), f) },
		`scope IN ('agent/' || :agent, 'agent/' || :executor)`, sql.Named("agent", agent), sql.Named("executor", executor))
}

// empty ends a clean-up: the text of what it deleted is then in neither file. An error is no reason to refuse the clean-up,
// because the next sweep does this again.
func empty(db *bus.DB) {
	if err := db.Truncate(); err != nil {
		log.Printf("deleted facts can still be read in the file until the next sweep: %v", err)
	}
}

// dropStep is how many facts one transaction deletes, or copies.
const dropStep = 256

// drop deletes the facts that meet cond, at most dropStep in each transaction that write runs. SQLite overwrites what it
// frees, all of that goes through the WAL, and only a commit lets the WAL start over.
func drop(write func(func(*sql.Tx) error) error, cond string, args ...any) error {
	_, err := bus.InSteps(write, dropStep, `DELETE FROM facts WHERE n IN (SELECT n FROM facts WHERE n > :last AND `+cond+` ORDER BY n LIMIT :step) RETURNING n`, args...)
	return err
}
