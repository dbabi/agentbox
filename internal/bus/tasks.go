package bus

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/taskrun"
)

// Schema is state.db's table of tasks, one row for each task that a person, the triage loop or an agent started. Times
// are Unix ms. An index on ended_at finds the open rows and the old ones without reading past every prompt, and three more
// find a task's children and what an agent wrote. stops has the tasks whose result rootd may not have yet. own_ops and
// canary_hits have what auditd and rootd may not have yet (own.go). bus_days counts the writes of a Pair on a UTC day, which
// is the Unix ms of its start. messages is the inbox of every agent (messages.go).
const Schema = `
CREATE TABLE IF NOT EXISTS tasks(
  id TEXT PRIMARY KEY, trace_id TEXT, chain TEXT NOT NULL CHECK(json_valid(chain)), parent_id TEXT, hop INTEGER NOT NULL,
  executor TEXT, skill TEXT,
  originator_kind TEXT NOT NULL CHECK(originator_kind IN ('human','agent','system')), originator_id TEXT NOT NULL,
  cli TEXT, prompt TEXT,
  state TEXT NOT NULL CHECK(state IN ('submitted','working','input_required','completed','failed','canceled')), reason TEXT,
  a2a TEXT CHECK(json_valid(a2a)), result TEXT CHECK(json_valid(result)), result_taint INTEGER NOT NULL DEFAULT 0 CHECK(result_taint IN (0,1)),
  deadline INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, ended_at INTEGER,
  CHECK(executor IS NOT NULL OR skill IS NOT NULL),
  CHECK((ended_at IS NOT NULL) = (state IN ('completed','failed','canceled')))) STRICT;
CREATE INDEX IF NOT EXISTS tasks_ended ON tasks(ended_at);
CREATE INDEX IF NOT EXISTS tasks_parent ON tasks(parent_id);
CREATE INDEX IF NOT EXISTS tasks_executor ON tasks(executor);
CREATE INDEX IF NOT EXISTS tasks_originator ON tasks(originator_id);
CREATE TABLE IF NOT EXISTS bus_days(agent TEXT, first TEXT, day INTEGER, n INTEGER NOT NULL, PRIMARY KEY(agent, first, day)) STRICT;
CREATE TABLE IF NOT EXISTS stops(task TEXT PRIMARY KEY) STRICT;
CREATE TABLE IF NOT EXISTS own_ops(op_id TEXT PRIMARY KEY, name TEXT, task TEXT, at INTEGER, done INTEGER CHECK(done IN (0,1)), more TEXT, intent TEXT) STRICT;
CREATE TABLE IF NOT EXISTS canary_hits(task TEXT, name TEXT, at INTEGER, PRIMARY KEY(task, name)) STRICT;
CREATE TABLE IF NOT EXISTS messages(
  n INTEGER PRIMARY KEY, id TEXT NOT NULL UNIQUE, task_id TEXT NOT NULL,
  sender TEXT NOT NULL, recipient TEXT NOT NULL, a2a TEXT NOT NULL CHECK(json_valid(a2a)),
  taint INTEGER NOT NULL CHECK(taint IN (0,1)), created_at INTEGER NOT NULL, acked_at INTEGER) STRICT;
CREATE INDEX IF NOT EXISTS messages_inbox ON messages(recipient, acked_at, n);
CREATE INDEX IF NOT EXISTS messages_sender ON messages(sender);
`

// Create makes state.db's tables. A file from before #1048 has own_ops without the column more.
func Create(tx *sql.Tx) error {
	if _, err := tx.Exec(Schema); err != nil {
		return err
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info('own_ops') WHERE name = 'more'`).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := tx.Exec(`ALTER TABLE own_ops ADD COLUMN more TEXT`)
	return err
}

// The states that agentboxd sets. The last three are final: a row in one of them never changes again.
const (
	Submitted     = "submitted"
	Working       = "working"
	InputRequired = "input_required"
	Completed     = "completed"
	Failed        = "failed"
	Canceled      = "canceled"
)

// Task is one row of tasks. An empty string, 0 or nil is NULL.
type Task struct {
	ID, Trace                    string
	Chain                        []string
	Parent                       string
	Hop                          int
	Executor, Skill              string // Executor is <agent>#<N>
	OriginatorKind, OriginatorID string // an agent that sent a bus task is <agent>#<N> too
	CLI, Prompt                  string
	State, Reason                string
	Said                         Said
	Result                       json.RawMessage
	ResultTaint                  bool
	Deadline, Created, Updated   int64
	Ended                        int64

	// Origin is what task.start tells rootd, admin:<request>, daemon or parent:<task>. No column holds it.
	Origin string
}

// Result is what a task answered, as its row keeps it. Output is the end of what the CLI printed, and OutputLen how much
// that was. Withheld says that it held the task's canary, so Output is empty. SHA256 and Len are those of the bytes the
// task posted. Probe is the isolation check that failed, and CLIBelowFloor the CLI that taskrun did not run (#122), if
// rootd must alert on it.
type Result struct {
	Exit          int              `json:"exit"`
	Output        string           `json:"output"`
	OutputLen     int64            `json:"outputLen"`
	Withheld      bool             `json:"withheld,omitempty"`
	SHA256        string           `json:"sha256"`
	Len           int              `json:"len"`
	Denials       []ops.Reported   `json:"denials"`
	Probe         string           `json:"probe,omitempty"`
	CLIBelowFloor *taskrun.CLISeen `json:"cliBelowFloor,omitempty"`
}

// Row is a *sql.DB or a *sql.Tx.
type Row interface {
	QueryRow(query string, args ...any) *sql.Row
}

// Insert stores a new row, with now as the time it was made.
func Insert(tx *sql.Tx, t Task) error {
	chain, now := []byte("[]"), time.Now().UnixMilli()
	if len(t.Chain) > 0 {
		chain, _ = json.Marshal(t.Chain)
	}
	_, err := tx.Exec(`INSERT INTO tasks(id, trace_id, chain, parent_id, hop, executor, skill, originator_kind, originator_id, cli, prompt, state,
		deadline, created_at, updated_at) VALUES(?,nullif(?,''),?,nullif(?,''),?,nullif(?,''),nullif(?,''),?,?,nullif(?,''),nullif(?,''),?,nullif(?,0),?,?)`,
		t.ID, t.Trace, string(chain), t.Parent, t.Hop, t.Executor, t.Skill, t.OriginatorKind, t.OriginatorID, t.CLI, t.Prompt, t.State,
		t.Deadline, now, now)
	return err
}

// Get reads task's row; sql.ErrNoRows if it has none.
func Get(q Row, task string) (Task, error) {
	return read(q, task, `coalesce(prompt,''), coalesce(a2a,''), coalesce(result,'')`)
}

// Head is Get without the texts of agents, which a task may read only once it counts as tainted: Prompt, Said and Result.
func Head(q Row, task string) (Task, error) { return read(q, task, `'', '', ''`) }

// read is task's row with texts, the columns of its prompt, a2a and result.
func read(q Row, task, texts string) (Task, error) {
	t := Task{ID: task}
	var chain, said, result string
	err := q.QueryRow(`SELECT coalesce(trace_id,''), chain, coalesce(parent_id,''), hop, coalesce(executor,''), coalesce(skill,''), originator_kind,
		originator_id, coalesce(cli,''), state, coalesce(reason,''), result_taint, coalesce(deadline,0), created_at, updated_at, coalesce(ended_at,0), `+
		texts+` FROM tasks WHERE id = ?`, task).
		Scan(&t.Trace, &chain, &t.Parent, &t.Hop, &t.Executor, &t.Skill, &t.OriginatorKind, &t.OriginatorID, &t.CLI, &t.State, &t.Reason,
			&t.ResultTaint, &t.Deadline, &t.Created, &t.Updated, &t.Ended, &t.Prompt, &said, &result)
	if err != nil {
		return Task{}, err
	}
	if result != "" {
		t.Result = json.RawMessage(result)
	}
	if said != "" {
		err = json.Unmarshal([]byte(said), &t.Said)
	}
	return t, errors.Join(err, json.Unmarshal([]byte(chain), &t.Chain))
}

// ErrEnded and ErrOther are Register's refusals: the row is final, or it is another agent's. Such a task gets no socket.
var (
	ErrEnded = errors.New("the task has ended")
	ErrOther = errors.New("the task is another agent's")
)

// Register takes over what rootd knows of a task it registered: t's chain, trace and deadline, for an open row that has
// none yet. If the row has them, as a bus task's does, nothing changes. A task with no row gets one as working: a release
// before this table started it, or a script did.
func Register(tx *sql.Tx, t Task) error {
	var executor, state string
	switch err := tx.QueryRow(`SELECT coalesce(executor,''), state FROM tasks WHERE id = ?`, t.ID).Scan(&executor, &state); {
	case errors.Is(err, sql.ErrNoRows):
		t.State, t.Hop = Working, -1
		for _, m := range t.Chain {
			if strings.HasPrefix(m, "agent:") {
				t.Hop++
			}
		}
		t.OriginatorKind, t.OriginatorID = "system", "onfailure" // rootd starts no other task without a person or a parent
		if n := len(t.Chain); n > 1 {
			var named bool
			if t.OriginatorKind, t.OriginatorID, named = strings.Cut(t.Chain[n-2], ":"); !named { // an ancestor's task id
				t.OriginatorKind, t.OriginatorID = "agent", t.Chain[n-2]
			}
		}
		return Insert(tx, t)
	case err != nil:
		return err
	case executor != t.Executor:
		return fmt.Errorf("%w: %s, not %s", ErrOther, executor, t.Executor)
	case state == Completed || state == Failed || state == Canceled:
		return fmt.Errorf("%w (%s)", ErrEnded, state)
	}
	chain, _ := json.Marshal(t.Chain)
	_, err := tx.Exec(`UPDATE tasks SET chain = CASE chain WHEN '[]' THEN ?1 ELSE chain END, trace_id = coalesce(trace_id, nullif(?2,'')),
		deadline = coalesce(deadline, nullif(?3,0)), updated_at = `+later("?4")+`
		WHERE id = ?5 AND (chain = '[]' OR trace_id IS NULL AND ?2 <> '' OR deadline IS NULL AND ?3 <> 0)`,
		string(chain), t.Trace, t.Deadline, time.Now().UnixMilli(), t.ID)
	return err
}

// later is the new updated_at of a row that changes at now. It always rises, so a wait can tell each change from the last.
func later(now string) string { return `max(` + now + `, updated_at + 1)` }

// one reports whether a statement changed one row.
func one(r sql.Result, err error) (bool, error) {
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// Started moves a submitted row to working: rootd started the task.
func Started(tx *sql.Tx, task string) error {
	_, err := tx.Exec(`UPDATE tasks SET state = ?, updated_at = `+later("?")+` WHERE id = ? AND state = ?`, Working, time.Now().UnixMilli(), task, Submitted)
	return err
}

// Move moves a task that executor runs from one open state to another, and reports whether it did: its row may have changed
// since the caller read it.
func Move(tx *sql.Tx, task, executor, from, to string) (bool, error) {
	return one(tx.Exec(`UPDATE tasks SET state = ?, updated_at = `+later("?")+` WHERE id = ? AND executor = ? AND state = ?`,
		to, time.Now().UnixMilli(), task, executor, from))
}

// Say stores said as all that a working task of executor has said, {} for nothing, and raises its taint if tainted. It reports
// whether it did.
func Say(tx *sql.Tx, task, executor string, said Said, tainted bool) (bool, error) {
	return one(tx.Exec(`UPDATE tasks SET a2a = coalesce(nullif(?,''), '{}'), result_taint = max(result_taint, ?), updated_at = `+later("?")+`
		WHERE id = ? AND executor = ? AND state = ?`, said.encode(), tainted, time.Now().UnixMilli(), task, executor, Working))
}

// Ending is how a task ended: a final state of its row, and why (empty: no reason).
type Ending struct{ State, Reason string }

// openTree is ?1 and each task below it whose row is open, ?1 first, and nothing if ?1's own row isn't. It goes on below a row
// that is final: an agentboxd from before #957 ended the rows one at a time, and may have left an open one there.
const openTree = `WITH RECURSIVE tree(id) AS (SELECT id FROM tasks WHERE id = ?1 AND ended_at IS NULL
		UNION SELECT tasks.id FROM tree JOIN tasks ON parent_id = tree.id)
	SELECT id FROM tree JOIN tasks USING(id) WHERE ended_at IS NULL ORDER BY id <> ?1`

// End ends task's row, and in the same transaction every open row below it, at any depth: what ends a task ends the work that
// it gave to others. Each row ends as ends says, and one that ends doesn't name as canceled, with reason parent_stopped. It
// returns the tasks that it ended, task first. The first end wins: none says that task's row was final already, or that there
// is none.
func End(tx *sql.Tx, task string, ends map[string]Ending) ([]string, error) {
	open, err := column(tx, openTree, task)
	if err != nil {
		return nil, err
	}
	now := time.Now().UnixMilli()
	for _, id := range open {
		e, ok := ends[id]
		if !ok {
			e = Ending{Canceled, "parent_stopped"}
		}
		if _, err := tx.Exec(`UPDATE tasks SET state = ?, reason = nullif(?,''), updated_at = `+later("?")+`, ended_at = ? WHERE id = ?`,
			e.State, e.Reason, now, now, id); err != nil {
			return nil, err
		}
	}
	return open, nil
}

// Answered stores the result of the task that this transaction ended, and raises the row's taint if the task was tainted
// then. The task is in Stops from here on, until Stopped: rootd may end it by itself while agentboxd is down, and must get
// its result still.
func Answered(tx *sql.Tx, task string, r Result, tainted bool) error {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // else each '<' of the output takes 6 bytes
	if err := e.Encode(r); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET result = ?, result_taint = max(result_taint, ?) WHERE id = ?`, strings.TrimSpace(b.String()), tainted, task); err != nil {
		return err
	}
	_, err := tx.Exec(`INSERT INTO stops(task) VALUES(?)`, task)
	return err
}

// Stopped says that rootd answered the task.stop with task's result.
func Stopped(tx *sql.Tx, task string) error {
	_, err := tx.Exec(`DELETE FROM stops WHERE task = ?`, task)
	return err
}

// Stops are the tasks with a result whose task.stop rootd hasn't answered.
func Stops(db *sql.DB) ([]string, error) { return column(db, `SELECT task FROM stops`) }

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	Query(query string, args ...any) (*sql.Rows, error)
}

// column is the one column of query's rows.
func column(q querier, query string, args ...any) ([]string, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// NotStarted gives task's row the reason start_refused where rootd's revoke for the same start ended it first, as failed.
// A row that a person canceled or that has a result keeps its end, and so does that of a task that has updated it.
func NotStarted(tx *sql.Tx, task string) error {
	_, err := tx.Exec(`UPDATE tasks SET reason = 'start_refused' WHERE id = ? AND state = ? AND reason IS NULL AND result IS NULL AND a2a IS NULL`, task, Failed)
	return err
}

// Unended is each open row that has an executor: its id, state and executor.
func Unended(tx *sql.Tx) ([]Task, error) {
	return states(tx, `ended_at IS NULL AND executor IS NOT NULL`)
}

// Children is each task that task sent, the oldest first: its id, state and executor.
func Children(db *sql.DB, task string) ([]Task, error) {
	return states(db, `parent_id = ? ORDER BY created_at, id`, task)
}

// states is the id, state and executor of each row that where finds.
func states(q querier, where string, args ...any) ([]Task, error) {
	rows, err := q.Query(`SELECT id, state, coalesce(executor,'') FROM tasks WHERE `+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Task
	for rows.Next() {
		var t Task
		if err := rows.Scan(&t.ID, &t.State, &t.Executor); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// Drop deletes the rows of tasks that ended before the time before, in Unix ms, and the messages about them.
func Drop(tx *sql.Tx, before int64) error {
	_, err := tx.Exec(`DELETE FROM tasks WHERE ended_at < ?`, before)
	if err == nil {
		_, err = tx.Exec(`DELETE FROM stops WHERE task NOT IN (SELECT id FROM tasks)`)
	}
	if err == nil {
		_, err = tx.Exec(`DELETE FROM messages WHERE task_id NOT IN (SELECT id FROM tasks)`)
	}
	return err
}

// Pair is whom a limit of the bus counts for: an agent, as <agent>#<N>, in work whose chain the agent First began. So the
// work that others send to an agent uses up no limit of its own tasks.
type Pair struct{ Agent, First string }

// PairOf is agent's pair in a task with chain.
func PairOf(agent string, chain []string) Pair {
	p := Pair{Agent: agent}
	for _, m := range chain {
		if first, ok := strings.CutPrefix(m, "agent:"); ok && p.First == "" {
			p.First = first
		}
	}
	return p
}

// Bytes is what the pair has stored: the prompts that it sent, what its tasks said, for which {}, of 2 bytes, is nothing, and
// the messages that it sent, each in the work that its task belongs to. It reads no text, only its length: octet_length of a
// column alone takes that from the row's header.
func (p Pair) Bytes(q Row) (n int64, err error) {
	const first = `(SELECT value FROM json_each(tasks.chain) WHERE value LIKE 'agent:%' ORDER BY key LIMIT 1) = 'agent:' || ?2`
	err = q.QueryRow(`SELECT coalesce((SELECT sum(iif(octet_length(a2a) > 2, octet_length(a2a), 0)) FROM tasks WHERE executor = ?1 AND `+first+`), 0) +
		coalesce((SELECT sum(octet_length(prompt)) FROM tasks WHERE originator_kind = 'agent' AND originator_id = ?1 AND `+first+`), 0) +
		coalesce((SELECT sum(octet_length(messages.a2a)) FROM messages JOIN tasks ON tasks.id = task_id WHERE sender = ?1 AND `+first+`), 0)`,
		p.Agent, p.First).Scan(&n)
	return n, err
}

// Writes is how often the pair has written on the UTC day that starts at day.
func (p Pair) Writes(q Row, day int64) (n int64, err error) {
	err = q.QueryRow(`SELECT coalesce(max(n), 0) FROM bus_days WHERE agent = ? AND first = ? AND day = ?`, p.Agent, p.First, day).Scan(&n)
	return n, err
}

// Wrote counts one more write.
func (p Pair) Wrote(tx *sql.Tx, day int64) error {
	_, err := tx.Exec(`INSERT INTO bus_days(agent, first, day, n) VALUES(?,?,?,1) ON CONFLICT DO UPDATE SET n = n + 1`, p.Agent, p.First, day)
	return err
}

// DropDays deletes the counts of the days before day.
func DropDays(tx *sql.Tx, day int64) error {
	_, err := tx.Exec(`DELETE FROM bus_days WHERE day < ?`, day)
	return err
}
