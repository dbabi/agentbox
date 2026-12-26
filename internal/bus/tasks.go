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
// are Unix ms. An index on ended_at finds the open rows and the old ones without reading past every prompt. stops has the
// tasks whose result rootd may not have yet. own_ops and canary_hits have what auditd and rootd may not have yet (own.go).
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
CREATE TABLE IF NOT EXISTS stops(task TEXT PRIMARY KEY) STRICT;
CREATE TABLE IF NOT EXISTS own_ops(op_id TEXT PRIMARY KEY, name TEXT, task TEXT, at INTEGER, done INTEGER CHECK(done IN (0,1)), intent TEXT) STRICT;
CREATE TABLE IF NOT EXISTS canary_hits(task TEXT, name TEXT, at INTEGER, PRIMARY KEY(task, name)) STRICT;
`

// The states that agentboxd sets. The last three are final: a row in one of them never changes again.
const (
	Submitted = "submitted"
	Working   = "working"
	Completed = "completed"
	Failed    = "failed"
	Canceled  = "canceled"
)

// Task is one row of tasks. An empty string, 0 or nil is NULL.
type Task struct {
	ID, Trace                    string
	Chain                        []string
	Parent                       string
	Hop                          int
	Executor, Skill              string // Executor is <agent>#<N>
	OriginatorKind, OriginatorID string
	CLI, Prompt                  string
	State, Reason                string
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
	t := Task{ID: task}
	var chain, result string
	err := q.QueryRow(`SELECT coalesce(trace_id,''), chain, coalesce(parent_id,''), hop, coalesce(executor,''), coalesce(skill,''), originator_kind,
		originator_id, coalesce(cli,''), coalesce(prompt,''), state, coalesce(reason,''), coalesce(result,''), result_taint,
		coalesce(deadline,0), created_at, updated_at, coalesce(ended_at,0) FROM tasks WHERE id = ?`, task).
		Scan(&t.Trace, &chain, &t.Parent, &t.Hop, &t.Executor, &t.Skill, &t.OriginatorKind, &t.OriginatorID, &t.CLI, &t.Prompt, &t.State, &t.Reason,
			&result, &t.ResultTaint, &t.Deadline, &t.Created, &t.Updated, &t.Ended)
	if err != nil {
		return Task{}, err
	}
	if result != "" {
		t.Result = json.RawMessage(result)
	}
	return t, json.Unmarshal([]byte(chain), &t.Chain)
}

// ErrEnded and ErrOther are Register's refusals: the row is final, or it is another agent's. Such a task gets no socket.
var (
	ErrEnded = errors.New("the task has ended")
	ErrOther = errors.New("the task is another agent's")
)

// Register takes over what rootd knows of a task it registered: t's chain, trace and deadline, for an open row that has
// none yet. A task with no row gets one as working: a release before this table started it, or a script did.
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
	_, err := tx.Exec(`UPDATE tasks SET chain = CASE chain WHEN '[]' THEN ? ELSE chain END, trace_id = coalesce(trace_id, nullif(?,'')),
		deadline = coalesce(deadline, nullif(?,0)), updated_at = ? WHERE id = ?`, string(chain), t.Trace, t.Deadline, time.Now().UnixMilli(), t.ID)
	return err
}

// Started moves a submitted row to working: rootd started the task.
func Started(tx *sql.Tx, task string) error {
	_, err := tx.Exec(`UPDATE tasks SET state = ?, updated_at = ? WHERE id = ? AND state = ?`, Working, time.Now().UnixMilli(), task, Submitted)
	return err
}

// End ends task's row in state, one of the final ones, with reason (empty: none). The first end wins: false says that the
// row was final already, or that there is none.
func End(tx *sql.Tx, task, state, reason string) (bool, error) {
	now := time.Now().UnixMilli()
	r, err := tx.Exec(`UPDATE tasks SET state = ?, reason = nullif(?,''), updated_at = ?, ended_at = ? WHERE id = ? AND ended_at IS NULL`,
		state, reason, now, now, task)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// Answered stores the result of the task that this transaction ended, and whether the task was tainted then. The task is in
// Stops from here on, until Stopped: rootd may end it by itself while agentboxd is down, and must get its result still.
func Answered(tx *sql.Tx, task string, r Result, tainted bool) error {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false) // else each '<' of the output takes 6 bytes
	if err := e.Encode(r); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE tasks SET result = ?, result_taint = ? WHERE id = ?`, strings.TrimSpace(b.String()), tainted, task); err != nil {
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

// column is the one column of query's rows.
func column(db *sql.DB, query string) ([]string, error) {
	rows, err := db.Query(query)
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
// A row that a person canceled or that has a result keeps its end.
func NotStarted(tx *sql.Tx, task string) error {
	_, err := tx.Exec(`UPDATE tasks SET reason = 'start_refused' WHERE id = ? AND state = ? AND reason IS NULL AND result IS NULL`, task, Failed)
	return err
}

// Unended is each open row that has an executor: its id, state and executor.
func Unended(tx *sql.Tx) ([]Task, error) {
	rows, err := tx.Query(`SELECT id, state, executor FROM tasks WHERE ended_at IS NULL AND executor IS NOT NULL`)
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

// Drop deletes the rows of tasks that ended before the time before, in Unix ms.
func Drop(tx *sql.Tx, before int64) error {
	_, err := tx.Exec(`DELETE FROM tasks WHERE ended_at < ?`, before)
	if err == nil {
		_, err = tx.Exec(`DELETE FROM stops WHERE task NOT IN (SELECT id FROM tasks)`)
	}
	return err
}
