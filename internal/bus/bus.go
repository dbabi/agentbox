// Package bus holds agentboxd's own databases (ARCHITECTURE.md §7, §8). state.db keeps each task's prompt, state and
// result, so a restart of agentboxd loses none of them. Only agentboxd opens such a file: no task and no other service.
package bus

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
)

// TextMax is the bytes in use from which a database takes no more text of agents. The rest of its 1 GiB on disk
// (quota.StoreMax) is for what must always find room: a person's prompt, a result, the end of a task, a purge.
const TextMax = 768 << 20

// maxGap is the longest time between two sweeps on a right clock: a day, and a day more for a box that was off. settled is
// how long the sweeps must follow one another before one deletes.
const maxGap, settled = 48 * time.Hour, 24 * time.Hour

// ErrSetting marks a database that reads one of its settings back as another value. The next start would find the same.
var ErrSetting = errors.New("a database setting reads back wrong")

// ErrBusy marks a call that another connection kept from the database for all of busy_timeout.
var ErrBusy = errors.New("another connection still uses it")

// ErrClosed marks a write after Close.
var ErrClosed = errors.New("the database is closed")

// DB is one database: a connection that writes, and a pool that only reads.
type DB struct {
	path   string
	w, r   *sql.DB
	closed atomic.Bool

	mu      sync.Mutex
	changed chan struct{} // closed at the next commit; nil if nobody asked since the last one
}

// Open opens the database at path as rootd.OpenDB opens rootd.db: mode 0600, WAL, synchronous=FULL, and one connection
// whose every transaction is BEGIN IMMEDIATE. Reads go through a pool of 4 query_only connections, so they wait for no
// writer. more are further settings of every connection, such as "secure_delete=ON". Each setting is read back. Open makes
// no directory: under agentboxd's umask it would make one that nobody can enter.
func Open(path string, more ...string) (*DB, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600) // SQLite gives -wal and -shm the mode of the file
	if err == nil {
		err = errors.Join(f.Chmod(0o600), f.Close())
	}
	if err != nil {
		return nil, explain(path, err)
	}
	d := &DB{path: path}
	set := append([]string{"busy_timeout=10000", "journal_mode=WAL", "synchronous=FULL"}, more...)
	if d.w, err = pool(path, 1, url.Values{"_txlock": {"immediate"}, "_pragma": set}); err == nil {
		d.r, err = pool(path, 4, url.Values{"_pragma": append(set, "query_only=ON")})
	}
	if err != nil {
		d.Close()
		return nil, explain(path, err)
	}
	if err := d.Write(context.Background(), func(tx *sql.Tx) error {
		_, err := tx.Exec(`CREATE TABLE IF NOT EXISTS swept(id INTEGER PRIMARY KEY CHECK(id = 1), since INTEGER NOT NULL, at INTEGER NOT NULL) STRICT`)
		return err
	}); err != nil {
		d.Close()
		return nil, err
	}
	return d, nil
}

// pool opens up to n connections to the database at path, and reads back each of q's settings.
func pool(path string, n int, q url.Values) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?"+q.Encode())
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(n)
	if err := readBack(db, q["_pragma"]); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// asRead is how SQLite reads back a setting that is written as a word.
var asRead = map[string]string{"WAL": "wal", "FULL": "2", "ON": "1", "MEMORY": "2"}

// readBack checks that each of set, a setting as name=value, is in force on q's connection.
func readBack(q Row, set []string) error {
	for _, s := range set {
		name, want, _ := strings.Cut(s, "=")
		if v, ok := asRead[want]; ok {
			want = v
		}
		var got string
		if err := q.QueryRow(`PRAGMA ` + name).Scan(&got); err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%w: %s is %s after %s", ErrSetting, name, got, s)
		}
	}
	return nil
}

// explain names path in err, and what a person does about it: reconcile mends a directory that is missing or isn't
// agentbox's, and a damaged file is moved away by hand.
func explain(path string, err error) error {
	code := 0
	if e := (*sqlite.Error)(nil); errors.As(err, &e) {
		code = e.Code() & 0xff // the primary code of an extended one
	}
	const busy, readOnly, corrupt, cantOpen, notADB = 5, 8, 11, 14, 26 // sqlite.org/rescode.html
	switch {
	case code == busy:
		return fmt.Errorf("%s: %w: %w", path, ErrBusy, err)
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, fs.ErrPermission), code == readOnly, code == cantOpen:
		return fmt.Errorf("%s: %w: run agentbox reconcile, which makes its directory and gives it to agentbox; chown a file in it that isn't agentbox's", path, err)
	case code == corrupt, code == notADB:
		return fmt.Errorf("%s is damaged: %w: the wiki's Architecture page, section \"When things fail\", says how to move it away and what that loses", path, err)
	}
	return fmt.Errorf("%s: %w", path, err)
}

// Close closes both pools.
func (d *DB) Close() error {
	d.closed.Store(true)
	var errs []error
	for _, p := range []*sql.DB{d.w, d.r} {
		if p != nil {
			errs = append(errs, p.Close())
		}
	}
	return errors.Join(errs...)
}

// Write runs f in one BEGIN IMMEDIATE transaction, and commits it unless f fails.
func (d *DB) Write(ctx context.Context, f func(*sql.Tx) error) error {
	return d.write(ctx, d.w, d.path, f)
}

// beginner is a *sql.DB or a *sql.Conn.
type beginner interface {
	BeginTx(context.Context, *sql.TxOptions) (*sql.Tx, error)
}

// write is Write on c. What SQLite can't do is about the file at path.
func (d *DB) write(ctx context.Context, c beginner, path string, f func(*sql.Tx) error) error {
	tx, err := c.BeginTx(ctx, nil)
	if err != nil && d.closed.Load() {
		return ErrClosed
	}
	if err == nil {
		defer tx.Rollback()
		if err = f(tx); err == nil {
			err = tx.Commit()
		}
		d.mu.Lock()
		if d.changed != nil {
			close(d.changed)
			d.changed = nil
		}
		d.mu.Unlock()
	}
	if e := (*sqlite.Error)(nil); errors.As(err, &e) {
		return explain(path, err)
	}
	return err
}

// Truncate brings what the write-ahead log holds into the file, and empties the log. Until then both can hold the text of a
// row that a write has deleted, whatever secure_delete says. It waits for the reads that run, up to busy_timeout.
func (d *DB) Truncate() error { return Truncate(d.path, d.w) }

// Truncate is DB's for the database at path that db writes: rootd.db.
func Truncate(path string, db *sql.DB) error {
	var busy, frames, done int
	if err := db.QueryRow(`PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &frames, &done); err != nil {
		return explain(path, err)
	}
	if busy != 0 {
		return fmt.Errorf("%s-wal isn't emptied: %w", path, ErrBusy)
	}
	return nil
}

// Vacuum writes the file anew, and that goes through the write-ahead log, which Truncate empties. secure_delete overwrites
// what a delete frees, but SQLite moves rows between pages and leaves some bytes of them behind. A new file has none. It
// needs memory for about twice what is in use.
func (d *DB) Vacuum() error {
	if _, err := d.w.Exec(`VACUUM`); err != nil {
		return explain(d.path, err)
	}
	return nil
}

// Changed is closed once a Write has ended. A wait for a row takes it before it reads the row, so it misses no change.
func (d *DB) Changed() <-chan struct{} {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.changed == nil {
		d.changed = make(chan struct{})
	}
	return d.changed
}

// Read is the pool for reads outside a write.
func (d *DB) Read() *sql.DB { return d.r }

// InUse is the bytes of the pages in use. The file itself never shrinks: its free pages are the next rows'.
func (d *DB) InUse() (int64, error) { return InUse(d.r) }

// InUse is DB.InUse on q's connection. A Write asks its own transaction, or it would wait for a read to end.
func InUse(q Row) (n int64, err error) {
	err = q.QueryRow(`SELECT (p.page_count - f.freelist_count) * s.page_size
		FROM pragma_page_count p, pragma_freelist_count f, pragma_page_size s`).Scan(&n)
	return n, err
}

// Sweep runs f, which deletes what is too old at now, unless the clock may have jumped. The file keeps the time of its last
// sweep, and since when its sweeps follow one another. That starts again at the first sweep of a file, at one before the
// last one's time, and at one more than maxGap after it, and f runs only once it is a day ago. So a wall clock that jumps
// further than that has to be wrong for a day before a row goes, however often agentboxd starts in that time.
// shortcut: a jump of up to maxGap passes as time gone by, so a row goes that much sooner, and after a longer one so does
// a second jump of a day or two; tell them apart by the time since boot if a box ever has such a clock.
func (d *DB) Sweep(now time.Time, f func(*sql.Tx) error) error {
	return d.Write(context.Background(), func(tx *sql.Tx) error {
		var since, last int64
		at := now.UnixMilli()
		err := tx.QueryRow(`SELECT since, at FROM swept`).Scan(&since, &last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err != nil || at < last || at-last > maxGap.Milliseconds() {
			since = at
		}
		if at-since >= settled.Milliseconds() {
			if err := f(tx); err != nil {
				return err
			}
		}
		_, err = tx.Exec(`INSERT INTO swept(id, since, at) VALUES(1, ?, ?) ON CONFLICT(id) DO UPDATE SET since = excluded.since, at = excluded.at`, since, at)
		return err
	})
}
