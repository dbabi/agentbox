package memory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode"

	"agentbox/internal/fault"
	"agentbox/internal/ops"
)

const (
	maxWords = 32               // words of a query that a search looks for
	maxEach  = ops.MaxFacts / 2 // facts with a binding in one read, and facts without one
	maxRead  = 64 << 10         // bytes of titles and bodies in one read
)

// Reader is who reads, and what decides beside the scope which facts that is.
type Reader struct {
	Agent     string           // whose searches run one at a time
	Now       func() time.Time // asked once the search has its turn, so no fact that expired meanwhile is in it
	Workspace string           // the one that the task writes in, or ""
	Tainted   bool             // whether that is tainted, and Epoch since when
	Epoch     int64
	Clean     bool // the task gets no fact that would taint it
}

// readable is the condition of every read, beside the scope. A forget has it too, so a task forgets only what it could read.
const readableNow = `state = 'active' AND (expires_at IS NULL OR expires_at > :now_ms)
	AND (ws_epoch IS NULL OR (ws_subject = :ws AND :ws_tainted = 1 AND ws_epoch = :ws_epoch))`

func readable() string {
	cond := readableNow
	if fault.On("read-forgotten") {
		cond = strings.Replace(cond, `state = 'active'`, `state IN ('active', 'forgotten')`, 1)
	}
	if fault.On("read-waiting") {
		cond = strings.Replace(cond, `state = 'active'`, `state IN ('active', 'quarantined')`, 1)
	}
	if fault.On("read-epochs") {
		cond = strings.Replace(cond, `ws_subject = :ws AND :ws_tainted = 1 AND ws_epoch = :ws_epoch`, `(ws_subject = :ws OR :ws = '') AND :ws_tainted IN (0, 1) AND (ws_epoch <= :ws_epoch OR :ws_epoch = 0)`, 1)
	}
	if fault.On("read-agents") {
		cond = strings.Replace(cond, `ws_subject = :ws AND :ws_tainted = 1 AND ws_epoch = :ws_epoch`, `:ws IS NOT NULL AND :ws_tainted IN (0, 1) AND :ws_epoch >= 0`, 1)
	}
	return cond
}

// args are the values of readable, and more.
func (r Reader) args(more ...any) []any {
	return append(more, sql.Named("now_ms", r.Now().UnixMilli()), sql.Named("ws", r.Workspace), sql.Named("ws_tainted", r.Tainted), sql.Named("ws_epoch", r.Epoch))
}

const columns = `id, scope, state, taint, author, first, coalesce(approved_by, ''), coalesce(expires_at, 0), title, body, meta, created_at, changed_at,
	coalesce(ws_subject, ''), coalesce(ws_epoch, 0)`

func scan(row *sql.Row) (f Fact, err error) {
	var meta string
	if err = row.Scan(&f.ID, &f.Scope, &f.State, &f.Tainted, &f.Author, &f.First, &f.ApprovedBy, &f.Expires, &f.Title, &f.Body, &meta, &f.Created,
		&f.Changed, &f.BoundTo, &f.BoundEpoch); err != nil {
		return Fact{}, err
	}
	return f, json.Unmarshal([]byte(meta), &f.Meta)
}

// Find is the fact id if r may read it in the scope own or in a project, also where r is Clean and the fact would taint
// it. It has its ID, its Scope and its binding alone: policy may still hide it, so no error about the rest of its row may show
// that it is there. nil: there is none.
func (s *Store) Find(id, own string, r Reader) (*Fact, error) {
	db, done, err := s.use()
	if err != nil {
		return nil, err
	}
	defer done()
	var f Fact
	err = db.Read().QueryRow(`SELECT id, scope, coalesce(ws_subject, ''), coalesce(ws_epoch, 0) FROM facts
		WHERE id = :id AND (scope = :own OR scope LIKE 'project/%') AND `+readable(),
		r.args(sql.Named("id", id), sql.Named("own", own))...).Scan(&f.ID, &f.Scope, &f.BoundTo, &f.BoundEpoch)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return nil, nil
	case err != nil:
		return nil, err
	}
	return &f, nil
}

// Page is what one read returns.
type Page struct {
	Facts    []Fact
	More     bool // the read would return further facts, but for its size
	QueryCut bool // the query had more words than a search looks for
	// Taints is a tainted fact without a binding, if r may read one in this scope. It had a part in the order and in More,
	// also if it isn't among Facts, so the caller taints the reader with it before anything of the page leaves.
	Taints string
}

// Read is what r may read in scope: the facts that match query, the best ones first, or the newest ones for a query with no
// word (Match). Facts with a binding come newest first, and by turns with the others.
func (s *Store) Read(ctx context.Context, scope string, r Reader, query string) (p Page, err error) {
	if s == nil {
		return p, errNone
	}
	var match string
	match, p.QueryCut = Match(query)
	var x *index
	text := `'', ''`
	if match != "" {
		end, err := s.turn(ctx, r.Agent)
		if err != nil {
			return p, err
		}
		defer end()
		if x, err = newIndex(); err != nil {
			return p, err
		}
		defer x.close()
		text = `title, body`
	}
	db, done, err := s.use() // after the turn: a purge waits for no search that only waits
	if err != nil {
		return p, err
	}
	defer done()
	tx, err := db.Read().BeginTx(ctx, nil) // all of this read sees one state of the file
	if err != nil {
		return p, err
	}
	defer tx.Rollback()
	inScope, unseen, cond := `scope = :scope`, `:clean = 1 AND taint = 1 AND ws_epoch IS NULL`, readable()
	if fault.On("read-agents") {
		inScope = `(scope = :scope OR scope LIKE 'agent/%' AND :scope LIKE 'agent/%')`
	}
	hidden := map[int64]bool{} // what is in the index alone
	extra := `, 0`
	if x != nil && fault.On("index-tainted") {
		extra = `, (:clean = 1 AND taint = 1 AND ws_epoch IS NULL)`
		unseen = `:clean = 2`
	}
	if x != nil && fault.On("index-agents") {
		extra = `, (scope <> :scope)`
		inScope = `(scope = :scope OR scope LIKE 'agent/%' AND :scope LIKE 'agent/%')`
		cond = strings.Replace(cond, `ws_subject = :ws AND :ws_tainted = 1 AND ws_epoch = :ws_epoch`, `:ws IS NOT NULL AND :ws_tainted IN (0, 1) AND :ws_epoch >= 0`, 1)
	}
	rows, err := tx.QueryContext(ctx, `SELECT n, id, taint, ws_epoch IS NOT NULL, `+text+extra+` FROM facts WHERE `+inScope+`
		AND NOT (`+unseen+`) AND `+cond+` ORDER BY n`, r.args(sql.Named("scope", scope), sql.Named("clean", r.Clean))...)
	if err != nil {
		return p, err
	}
	defer rows.Close()
	var found [2][]int64 // what the read may return: facts with a binding, and facts without one
	for rows.Next() {
		var n int64
		var id, title, body string
		var tainted, bound, out bool
		if err := rows.Scan(&n, &id, &tainted, &bound, &title, &body, &out); err != nil {
			return p, err
		}
		of := 1
		if out {
			hidden[n] = true
		} else if bound {
			of = 0
			if fault.On("bound-taints") {
				p.Taints = id
			}
		} else if tainted {
			p.Taints = id
		}
		if x == nil {
			found[of] = append(found[of], n)
		} else if _, err := x.add[of].Exec(n, title, body); err != nil {
			return p, err
		}
	}
	if err := rows.Err(); err != nil {
		return p, err
	}
	if x == nil {
		slices.Reverse(found[0])
		slices.Reverse(found[1])
	} else if found, err = x.search(ctx, match); err != nil {
		return p, err
	}
	for i := range found {
		found[i] = slices.DeleteFunc(found[i], func(n int64) bool { return hidden[n] })
	}
	var turns []int64
	for i := range maxEach {
		for _, l := range found {
			if i < len(l) {
				turns = append(turns, l[i])
			}
		}
	}
	size := 0
	for _, n := range turns {
		f, err := scan(tx.QueryRowContext(ctx, `SELECT `+columns+` FROM facts WHERE n = ?`, n))
		if err != nil {
			return p, err
		}
		if size += len(f.Title) + len(f.Body); size > maxRead {
			break
		}
		p.Facts = append(p.Facts, f)
	}
	p.More = len(p.Facts) < len(found[0])+len(found[1])
	if fault.On("read-more") && r.Clean {
		var some bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM facts WHERE scope = ? AND state = 'active' AND taint = 1 AND ws_epoch IS NULL)`, scope).Scan(&some); err != nil {
			return p, err
		}
		p.More = p.More || some
	}
	return p, nil
}

// turn waits until agent may search. Each search holds an index of a whole scope in memory, so an agent gets one at a time,
// and all agents together two. An error says that ctx has ended.
func (s *Store) turn(ctx context.Context, agent string) (end func(), err error) {
	mine, _ := s.agents.LoadOrStore(agent, make(chan struct{}, 1))
	turns := []chan struct{}{mine.(chan struct{}), s.searches}
	for i, t := range turns {
		select {
		case t <- struct{}{}:
		case <-ctx.Done():
			for _, t := range turns[:i] {
				<-t
			}
			return nil, ctx.Err()
		}
	}
	return func() {
		for _, t := range turns {
			<-t
		}
	}, nil
}

// Match is text as a query of FTS5: its first maxWords words, each as a quoted string, with OR between them. cut says that
// it had more. Text without a letter, a number or a private-use character has no word that FTS5 could find, and gives "".
func Match(text string) (match string, cut bool) {
	if !strings.ContainsFunc(text, func(r rune) bool { return unicode.In(r, unicode.L, unicode.N, unicode.Co) }) {
		return "", false
	}
	words := strings.FieldsFunc(text, func(r rune) bool { return r == 0 || unicode.IsSpace(r) }) // FTS5 stops at a NUL
	if cut = len(words) > maxWords; cut {
		words = words[:maxWords]
	}
	for i, w := range words {
		words[i] = `"` + strings.ReplaceAll(w, `"`, `""`) + `"`
	}
	return strings.Join(words, " OR "), cut
}

// index is the full-text index of one read, over exactly the facts that the read may return: an index with others in it
// would show them by the order it gives. It is private to its connection, and in memory.
type index struct {
	db  *sql.DB
	tx  *sql.Tx
	add [2]*sql.Stmt // to each of tables
}

// tables has facts with a binding in a table of their own, so that they never change the order of the rest.
var tables = [2]struct{ name, order string }{{"bound", "rowid DESC"}, {"others", "rank, rowid DESC"}}

func newIndex() (x *index, err error) {
	x = &index{}
	if x.db, err = sql.Open("sqlite", ":memory:?_pragma=temp_store%3DMEMORY"); err != nil {
		return nil, err
	}
	x.db.SetMaxOpenConns(1) // each connection has a database of its own
	if x.tx, err = x.db.Begin(); err != nil {
		x.db.Close()
		return nil, err
	}
	for i, t := range tables {
		if _, err = x.tx.Exec(`CREATE VIRTUAL TABLE ` + t.name + ` USING fts5(title, body, content='', tokenize='porter unicode61')`); err == nil {
			x.add[i], err = x.tx.Prepare(`INSERT INTO ` + t.name + `(rowid, title, body) VALUES(?, ?, ?)`)
		}
		if err != nil {
			x.close()
			return nil, err
		}
	}
	return x, nil
}

func (x *index) close() {
	x.tx.Rollback()
	x.db.Close()
}

// search is the facts of each table that match, one more than a read returns if there are so many.
func (x *index) search(ctx context.Context, match string) (found [2][]int64, err error) {
	if err := x.tx.Commit(); err != nil {
		return found, err
	}
	for i, t := range tables {
		rows, err := x.db.QueryContext(ctx, `SELECT rowid FROM `+t.name+` WHERE `+t.name+` MATCH ? ORDER BY `+t.order+` LIMIT ?`, match, maxEach+1)
		if err != nil {
			return found, err
		}
		defer rows.Close()
		for rows.Next() {
			var n int64
			if err := rows.Scan(&n); err != nil {
				return found, err
			}
			found[i] = append(found[i], n)
		}
		if err := rows.Err(); err != nil {
			return found, err
		}
	}
	return found, nil
}
