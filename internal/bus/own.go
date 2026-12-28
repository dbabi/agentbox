package bus

import (
	"database/sql"
	"encoding/json"
	"time"
)

// OwnOp is one row of own_ops: an operation that agentboxd runs itself, from before its INTENT until auditd has its RESULT
// or takes none (ARCHITECTURE.md §9). Done says that the operation wrote, so its RESULT is executed. More is an object with the
// other keys of that RESULT: the outputs, or why the operation wrote nothing. Intent is the INTENT record of an operation that ran
// before auditd had one, until auditd has it.
type OwnOp struct {
	ID, Name, Task string
	Done           bool
	More, Intent   json.RawMessage
}

// PutOp stores a new row.
func PutOp(tx *sql.Tx, o OwnOp) error {
	_, err := tx.Exec(`INSERT INTO own_ops(op_id, name, task, at, done, more, intent) VALUES(?,?,?,?,?,nullif(?,''),nullif(?,''))`,
		o.ID, o.Name, o.Task, time.Now().UnixMilli(), o.Done, string(o.More), string(o.Intent))
	return err
}

// OpDone says that the operation wrote, and what more its RESULT has. One that writes state.db says so in the transaction of that
// write.
func OpDone(tx *sql.Tx, id string, more json.RawMessage) error {
	_, err := tx.Exec(`UPDATE own_ops SET done = 1, more = nullif(?,'') WHERE op_id = ? AND done = 0`, string(more), id)
	return err
}

// OpFailed says why the operation wrote nothing, as far as its row knows.
func OpFailed(tx *sql.Tx, id string, more json.RawMessage) error {
	_, err := tx.Exec(`UPDATE own_ops SET more = ? WHERE op_id = ? AND done = 0`, string(more), id)
	return err
}

// IntentSent says that auditd has the row's INTENT.
func IntentSent(tx *sql.Tx, id string) error {
	_, err := tx.Exec(`UPDATE own_ops SET intent = NULL WHERE op_id = ?`, id)
	return err
}

// DropOp deletes the row: auditd has the RESULT, or takes none, because it has no such INTENT.
func DropOp(tx *sql.Tx, id string) error {
	_, err := tx.Exec(`DELETE FROM own_ops WHERE op_id = ?`, id)
	return err
}

// GetOp reads one row; sql.ErrNoRows if there is none.
func GetOp(q Row, id string) (OwnOp, error) {
	o := OwnOp{ID: id}
	err := q.QueryRow(`SELECT name, task, done, more, intent FROM own_ops WHERE op_id = ?`, id).
		Scan(&o.Name, &o.Task, &o.Done, (*[]byte)(&o.More), (*[]byte)(&o.Intent))
	return o, err
}

// OpIDs are the ids of the rows, the oldest first.
func OpIDs(db *sql.DB) ([]string, error) {
	return column(db, `SELECT op_id FROM own_ops ORDER BY at, op_id`)
}

// Hit is one row of canary_hits: a report for rootd that an operation of a task, or its result (task.result), held the
// task's planted credential.
type Hit struct{ Task, Name string }

// PutHit stores h, unless it is there already.
func PutHit(tx *sql.Tx, h Hit) error {
	_, err := tx.Exec(`INSERT OR IGNORE INTO canary_hits(task, name, at) VALUES(?,?,?)`, h.Task, h.Name, time.Now().UnixMilli())
	return err
}

// DropHit deletes h: rootd has it.
func DropHit(tx *sql.Tx, h Hit) error {
	_, err := tx.Exec(`DELETE FROM canary_hits WHERE task = ? AND name = ?`, h.Task, h.Name)
	return err
}

// Hits are the rows of canary_hits.
func Hits(db *sql.DB) ([]Hit, error) {
	rows, err := db.Query(`SELECT task, name FROM canary_hits`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Hit
	for rows.Next() {
		var h Hit
		if err := rows.Scan(&h.Task, &h.Name); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}
