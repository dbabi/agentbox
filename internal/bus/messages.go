package bus

import (
	"database/sql"
	"encoding/json"
	"time"

	"agentbox/internal/ops"
)

// Mail is one row of messages: what an agent said to another one about Task, which links the two. Sender and Recipient are
// <agent>#<N>, so a new agent with an old name gets nothing of the old one. A2A is a Message as a reply encodes it.
type Mail struct {
	ID, Task, Sender, Recipient string
	A2A                         json.RawMessage
	Tainted                     bool // as the task that sent it was then
	Created                     int64
}

// Reply is the message as bus.inbox.read has it. Its sender is a name there, without the number.
func (m Mail) Reply() json.RawMessage {
	b, _ := json.Marshal(struct {
		From    string          `json:"from"`
		At      int64           `json:"at"`
		TaskID  string          `json:"taskId"`
		Message json.RawMessage `json:"message"`
	}{Name(m.Sender), m.Created, m.Task, m.A2A}) // the store has only valid JSON
	return b
}

// Links are the open tasks that link the agents a and b, each <agent>#<N>, the newest first: one of the two sent it, and the
// other one runs it. With a task that isn't "" only that one counts.
func Links(q querier, a, b, task string) ([]string, error) {
	return column(q, `SELECT id FROM tasks WHERE ended_at IS NULL AND originator_kind = 'agent' AND (?3 = '' OR id = ?3) AND
		(executor = ?1 AND originator_id = ?2 OR executor = ?2 AND originator_id = ?1) ORDER BY rowid DESC`, a, b, task)
}

// Post stores a new message.
func Post(tx *sql.Tx, m Mail) error {
	_, err := tx.Exec(`INSERT INTO messages(id, task_id, sender, recipient, a2a, taint, created_at) VALUES(?,?,?,?,?,?,?)`,
		m.ID, m.Task, m.Sender, m.Recipient, string(m.A2A), m.Tainted, m.Created)
	return err
}

// mine is the messages to the agent ?1. With a trace in ?2 only those count whose task is of that trace.
const mine = `recipient = ?1 AND (?2 IS NULL OR EXISTS (SELECT 1 FROM tasks WHERE tasks.id = messages.task_id AND trace_id = ?2))`

// Inbox is what one read gives of the messages to the agent to that have no acknowledgement, the oldest first: at most
// ops.MaxMessages, and at most ops.MaxInbox bytes of a reply. The first one is there even if it is bigger: held back, it would
// block the inbox for good, because its reader never gets the id that an acknowledgement needs. Without tainted the read
// leaves out those that are.
func Inbox(q querier, to string, trace sql.NullString, tainted bool) ([]Mail, error) {
	rows, err := q.Query(`SELECT id, task_id, sender, a2a, taint, created_at FROM messages WHERE `+mine+` AND acked_at IS NULL AND (?3 OR taint = 0)
		ORDER BY n LIMIT ?4`, to, trace, tainted, ops.MaxMessages)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var page []Mail
	for size := len("["); rows.Next(); {
		m, a2a := Mail{Recipient: to}, ""
		if err := rows.Scan(&m.ID, &m.Task, &m.Sender, &a2a, &m.Tainted, &m.Created); err != nil {
			return nil, err
		}
		m.A2A = json.RawMessage(a2a)
		if size += len(m.Reply()) + len(","); size > ops.MaxInbox && page != nil {
			break
		}
		page = append(page, m)
	}
	return page, rows.Err()
}

// Acked reports whether message id has an acknowledgement. sql.ErrNoRows says that it isn't one of mine.
func Acked(q Row, id, to string, trace sql.NullString) (ok bool, err error) {
	err = q.QueryRow(`SELECT acked_at IS NOT NULL FROM messages WHERE id = ?3 AND `+mine, to, trace, id).Scan(&ok)
	return ok, err
}

// Ack acknowledges message id for the agent to. A second time changes nothing.
func Ack(tx *sql.Tx, id, to string) error {
	_, err := tx.Exec(`UPDATE messages SET acked_at = ? WHERE id = ? AND recipient = ? AND acked_at IS NULL`, time.Now().UnixMilli(), id, to)
	return err
}

// DropMail deletes the messages that agent got or sent. A reader sees only the name of a sender, and a new agent may get it.
func DropMail(tx *sql.Tx, agent string) error {
	_, err := tx.Exec(`DELETE FROM messages WHERE recipient = ?1 OR sender = ?1`, agent)
	return err
}
