package audit

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"

	_ "modernc.org/sqlite"

	"agentbox/internal/fault"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// taint.db (Appendix E). Taint rows are never deleted, so a subject's epochs never repeat. ops is auditd's own index of
// the INTENTs it ACKed, so a RESULT can be matched to its INTENT (a clear applies only to a taint.clear whose INTENT is
// already in the chain, §9) and rootd's recovery can reconcile by op id. reads has the source's epoch at each reader's
// newest READ_INTENT record for that source, so a repeat that says nothing new writes none (#843). open_clears lets each
// TAINT find a clear of its subject that is on its way, without a scan of ops (raise, #951).
const schema = `
CREATE TABLE IF NOT EXISTS taint(subject TEXT PRIMARY KEY, tainted INTEGER NOT NULL, epoch INTEGER NOT NULL DEFAULT 0, source TEXT, since INTEGER,
                   cleared_by TEXT, cleared_at INTEGER, content_id TEXT) STRICT;
CREATE TABLE IF NOT EXISTS writers(holder TEXT PRIMARY KEY, workspace TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS task_subjects(task TEXT NOT NULL, subject TEXT NOT NULL, PRIMARY KEY(task, subject)) STRICT;
CREATE TABLE IF NOT EXISTS reads(reader TEXT NOT NULL, source TEXT NOT NULL, epoch INTEGER NOT NULL, PRIMARY KEY(reader, source)) STRICT;
CREATE TABLE IF NOT EXISTS ops(op_id TEXT PRIMARY KEY, producer TEXT NOT NULL, name TEXT NOT NULL, origin TEXT, signer TEXT,
                   target TEXT, content_id TEXT, epochs TEXT NOT NULL CHECK(json_valid(epochs)),
                   intent_seq INTEGER NOT NULL, result_seq INTEGER, status TEXT) STRICT;
CREATE INDEX IF NOT EXISTS open_clears ON ops(target) WHERE name='taint.clear' AND result_seq IS NULL;
CREATE TRIGGER IF NOT EXISTS taint_never_deleted BEFORE DELETE ON taint BEGIN SELECT RAISE(ABORT, 'taint rows are never deleted'); END;
`

// openSQLite opens the database at path. The path is escaped, since a '#' in a file: URI ends the file's name: a fuzz seed's
// directory has one, and all of them would share one database. With no "//", a relative path's first part is no host.
func openSQLite(path string, pragmas ...string) (*sql.DB, error) {
	u := url.URL{Scheme: "file", OmitHost: true, Path: path, RawQuery: url.Values{"_pragma": pragmas}.Encode()}
	return sql.Open("sqlite", u.String())
}

// openTaintReader opens a pool that only reads taint.db, beside openTaintDB's one writer: in WAL mode its reads don't
// wait for a record's commit, so question answers while another record is on its way to the disk (#26).
func openTaintReader(path string) (*sql.DB, error) {
	db, err := openSQLite(path, "busy_timeout(5000)", "query_only(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	return db, nil
}

// openTaintDB opens taint.db, and makes it on a box with no chain yet. Beside a chain it must exist and hold its
// tables: a new one would clear every taint the chain records, so auditd does not start (fail closed).
func openTaintDB(path string, chain bool) (*sql.DB, error) {
	lost := errors.New("taint.db is missing or empty beside the audit chain: restore taint.db together with its chain; auditd does not start with every taint cleared")
	if _, err := os.Stat(path); chain && err != nil {
		return nil, fmt.Errorf("%w (%v)", lost, err)
	}
	db, err := openSQLite(path, "journal_mode(WAL)", "synchronous(FULL)", "busy_timeout(5000)", "foreign_keys(ON)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // auditd is the only writer, and every record runs under its one lock
	var mode string
	if err := db.QueryRow("PRAGMA journal_mode").Scan(&mode); err != nil || mode != "wal" {
		db.Close()
		return nil, fmt.Errorf("taint.db: journal_mode %q, want wal: %v", mode, err)
	}
	var sync int
	if err := db.QueryRow("PRAGMA synchronous").Scan(&sync); err != nil || sync != 2 {
		db.Close()
		return nil, fmt.Errorf("taint.db: synchronous %d, want 2 (FULL): %v", sync, err)
	}
	var tables int // counted before the schema: a zero-byte file opens as an empty database
	if err := db.QueryRow("SELECT count(*) FROM sqlite_master").Scan(&tables); err != nil {
		db.Close()
		return nil, fmt.Errorf("taint.db: %v", err)
	}
	if chain && tables == 0 {
		db.Close()
		return nil, lost
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

// rekeyWorkspaces moves the workspace subjects of earlier releases, keyed by name only (workspace:<name>), to
// workspace:<name>#<N> (#95). A name goes to the agent that holds it now, the fail-closed choice; a name with no
// agent keeps its old row, which nothing names again. An op ACKed before the move still binds the old subject, so a
// pending taint.clear on it is not applied and the workspace stays tainted.
func rekeyWorkspaces(db *sql.DB, uid func(string) (int, error)) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT subject FROM taint WHERE subject LIKE 'workspace:%' AND instr(subject, '#') = 0
		UNION SELECT workspace FROM writers WHERE workspace LIKE 'workspace:%' AND instr(workspace, '#') = 0
		UNION SELECT subject FROM task_subjects WHERE subject LIKE 'workspace:%' AND instr(subject, '#') = 0`)
	if err != nil {
		return err
	}
	var old []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return err
		}
		old = append(old, s)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range old {
		name := strings.TrimPrefix(o, "workspace:")
		u, err := uid(name)
		if err != nil {
			continue
		}
		n := accounts.WorkspaceSubject(name, u)
		for _, q := range []string{"UPDATE OR IGNORE taint SET subject=? WHERE subject=?", "UPDATE writers SET workspace=? WHERE workspace=?",
			"UPDATE OR IGNORE task_subjects SET subject=? WHERE subject=?"} {
			if _, err := tx.Exec(q, n, o); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

var subjectKinds = []string{"task:", "session:", "workspace:", "ref:", "snap:", "fact:"}

func validSubject(s string) bool {
	if len(s) > 1024 || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return false
	}
	for _, k := range subjectKinds {
		if strings.HasPrefix(s, k) && len(s) > len(k) {
			return true
		}
	}
	return false
}

// isHolder reports whether subject s is a task or a session: it may write a workspace, and nothing clears it.
func isHolder(s string) bool {
	return strings.HasPrefix(s, "task:") || strings.HasPrefix(s, "session:")
}

type taintRow struct {
	Subject string `json:"subject"`
	Tainted bool   `json:"tainted"`
	Epoch   int64  `json:"epoch"`
	Since   int64  `json:"since,omitempty"` // Unix ms, only while tainted: a cleared row keeps the old one
}

// SubjectView is taint.subject's answer (#951): one subject's row. Its source and since are there only while it is tainted; who
// cleared it last, when, and with which content id stay when it is tainted again. Times are Unix ms.
type SubjectView struct {
	Subject   string `json:"subject"`
	Tainted   bool   `json:"tainted"`
	Epoch     int64  `json:"epoch"`
	Source    string `json:"source,omitempty"`
	Since     int64  `json:"since,omitempty"`
	ClearedBy string `json:"clearedBy,omitempty"`
	ClearedAt int64  `json:"clearedAt,omitempty"`
	ContentID string `json:"contentId,omitempty"`
}

// get reads a subject; a missing row is clean at epoch 0 (§5.2).
func get(tx *sql.Tx, subject string) (taintRow, error) {
	r := taintRow{Subject: subject}
	err := tx.QueryRow("SELECT tainted, epoch, iif(tainted, coalesce(since, 0), 0) FROM taint WHERE subject=?", subject).
		Scan(&r.Tainted, &r.Epoch, &r.Since)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return r, err
}

// lookup answers taint.subject. A task's or a session's id says nothing to a person, so the source of a workspace that its
// writer tainted, writer:<holder>, is given as the holder's own, if it has one.
func lookup(tx *sql.Tx, subject string) (*SubjectView, error) {
	v := SubjectView{Subject: subject}
	err := tx.QueryRow(`SELECT t.tainted, t.epoch, iif(t.tainted, coalesce(h.source, t.source, ''), ''), iif(t.tainted, coalesce(t.since, 0), 0),
		coalesce(t.cleared_by, ''), coalesce(t.cleared_at, 0), coalesce(t.content_id, '')
		FROM taint t LEFT JOIN taint h ON substr(t.source, 1, 7)='writer:' AND h.subject=substr(t.source, 8) WHERE t.subject=?`, subject).
		Scan(&v.Tainted, &v.Epoch, &v.Source, &v.Since, &v.ClearedBy, &v.ClearedAt, &v.ContentID)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return &v, err
}

// changes counts the rows that this connection has changed: the same before and after a request that changes nothing.
func changes(tx *sql.Tx) (n int64, err error) {
	err = tx.QueryRow("SELECT total_changes()").Scan(&n)
	return n, err
}

// raise taints subject: a tainted one stays as it is, so re-tainting never NACKs pending approvals (§5.2). Only while a clear
// of it is between its INTENT and its RESULT does its epoch move, once, so that the RESULT doesn't apply: nobody reviewed what
// taints it now (#951). Its source and since stay, as it was never clean in between.
// Tainting a task or session also taints every workspace it writes, in the same transaction.
func raise(tx *sql.Tx, subject, source string, now int64) error {
	if _, err := tx.Exec(`INSERT INTO taint(subject, tainted, epoch, source, since) VALUES(?, 1, 1, ?, ?) ON CONFLICT(subject) DO UPDATE SET
		tainted=1, epoch=epoch+1, source=iif(tainted, source, excluded.source), since=iif(tainted, since, excluded.since)
		WHERE tainted=0 OR EXISTS(SELECT 1 FROM ops, json_each(ops.epochs) e WHERE ops.name='taint.clear' AND ops.result_seq IS NULL
			AND ops.target=taint.subject AND e.key=taint.subject AND e.value=taint.epoch)`, subject, source, now); err != nil {
		return err
	}
	if !isHolder(subject) {
		return nil
	}
	var ws string
	err := tx.QueryRow("SELECT workspace FROM writers WHERE holder=?", subject).Scan(&ws)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return raise(tx, ws, "writer:"+subject, now)
}

// clear is the only way down: the RESULT of a taint.clear on rootd's socket (§9). It applies only while the epoch is
// still the one the INTENT was ACKed at, and it moves the epoch, so the row stays and the old epoch never matches again.
func clear(tx *sql.Tx, subject string, epoch int64, by, contentID string, now int64) (bool, error) {
	r, err := get(tx, subject)
	if err != nil || r.Epoch != epoch {
		return false, err
	}
	_, err = tx.Exec(`INSERT INTO taint(subject, tainted, epoch, cleared_by, cleared_at, content_id) VALUES(?, 0, ?, ?, ?, ?)
		ON CONFLICT(subject) DO UPDATE SET tainted=0, epoch=epoch+1, cleared_by=excluded.cleared_by, cleared_at=excluded.cleared_at,
		content_id=excluded.content_id`, subject, epoch+1, by, now, contentID)
	return err == nil, err
}

// restore applies a signed workspace.restore: the workspace takes max(current, snapshot) and its epoch moves by 1 (§5.2).
func restore(tx *sql.Tx, ws, snap, source string, now int64) error {
	s, err := get(tx, snap)
	if err != nil {
		return err
	}
	w, err := get(tx, ws)
	if err != nil {
		return err
	}
	t := w.Tainted || s.Tainted
	_, err = tx.Exec(`INSERT INTO taint(subject, tainted, epoch, source, since) VALUES(?, ?, 1, ?, ?) ON CONFLICT(subject) DO UPDATE SET
		tainted=excluded.tainted, epoch=epoch+1, source=CASE WHEN excluded.tainted=1 AND tainted=0 THEN excluded.source ELSE source END,
		since=CASE WHEN excluded.tainted=1 AND tainted=0 THEN excluded.since ELSE since END`, ws, t, source, now)
	return err
}

// epochsMatch reports the subjects whose epoch moved since the caller evaluated them.
func epochsMatch(tx *sql.Tx, want map[string]int64) (map[string]int64, error) {
	moved := map[string]int64{}
	for s, e := range want {
		r, err := get(tx, s)
		if err != nil {
			return nil, err
		}
		if r.Epoch != e {
			moved[s] = r.Epoch
		}
	}
	return moved, nil
}

// boundIntent says why INTENT r, a write or a forget of a fact that is bound to a tainted workspace (§8, #961), is refused: ""
// if it isn't, or if r is another INTENT. A bound one names its workspace alone, where any other view has the task's own subject
// too. The workspace must be tainted, at the epoch that epochsMatch has compared, and r's task must be a writer of it. It is no
// violation: a task can end between the view and the INTENT.
func boundIntent(tx *sql.Tx, r *request) (why string, err error) {
	if o, _ := ops.Lookup(r.Name); !o.WorkspaceBindable || len(r.TaintEpochs) != 1 || fault.On("session-bound") {
		return "", nil
	}
	for ws := range r.TaintEpochs {
		if !strings.HasPrefix(ws, "workspace:") {
			return "", nil
		}
		w, err := get(tx, ws)
		if err != nil {
			return "", err
		}
		if !w.Tainted {
			return "a bound fact: its workspace is not tainted", nil
		}
		var n int
		if err := tx.QueryRow("SELECT count(*) FROM writers WHERE holder=? AND workspace=?", "task:"+r.Task, ws).Scan(&n); err != nil {
			return "", err
		}
		if n != 1 {
			return "a bound fact: its task is not a writer of its workspace", nil
		}
	}
	return "", nil
}

type writer struct {
	Holder    string `json:"holder"`
	Kind      string `json:"kind"` // task or session
	Workspace string `json:"workspace"`
}

type taintView struct {
	Holder   string     `json:"holder"`
	Subjects []taintRow `json:"subjects"`
	Writers  []writer   `json:"writers"`
}

// view answers taint.get: the holder's effective subjects with {tainted, epoch}, and W from writers with the holder kind.
func view(tx *sql.Tx, holder string) (*taintView, error) {
	v := &taintView{Holder: holder, Subjects: []taintRow{}, Writers: []writer{}}
	seen := map[string]bool{}
	add := func(s string) error {
		if seen[s] {
			return nil
		}
		seen[s] = true
		r, err := get(tx, s)
		v.Subjects = append(v.Subjects, r)
		return err
	}
	if err := add(holder); err != nil {
		return nil, err
	}
	rows, err := tx.Query("SELECT holder, workspace FROM writers WHERE holder=?", holder)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var w writer
		if err := rows.Scan(&w.Holder, &w.Workspace); err != nil {
			rows.Close()
			return nil, err
		}
		w.Kind, _, _ = strings.Cut(w.Holder, ":")
		v.Writers = append(v.Writers, w)
	}
	if err := closeRows(rows); err != nil { // a read that stops early is not a clean view
		return nil, err
	}
	var subs []string
	rows, err = tx.Query("SELECT subject FROM task_subjects WHERE task=? ORDER BY subject", holder)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			rows.Close()
			return nil, err
		}
		subs = append(subs, s)
	}
	if err := closeRows(rows); err != nil { // a read that stops early is not a clean view
		return nil, err
	}
	for _, w := range v.Writers {
		subs = append(subs, w.Workspace)
	}
	for _, s := range subs {
		if err := add(s); err != nil {
			return nil, err
		}
	}
	return v, nil
}

// closeRows reports the error that ended a rows.Next loop, or the one closing it.
func closeRows(rows *sql.Rows) error {
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	return rows.Close()
}

func epochsJSON(m map[string]int64) string {
	if m == nil {
		m = map[string]int64{}
	}
	b, _ := json.Marshal(m)
	return string(b)
}
