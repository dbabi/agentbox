package bus

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ops"
)

// post stores messages. One without a text, a sender or a recipient gets one.
func post(t *testing.T, d *DB, mail ...Mail) {
	t.Helper()
	for _, m := range mail {
		if m.A2A == nil {
			m.A2A = json.RawMessage(`{}`)
		}
		if m.Sender == "" {
			m.Sender = "a#1"
		}
		if m.Recipient == "" {
			m.Recipient = "b#2"
		}
		if err := d.Write(context.Background(), func(tx *sql.Tx) error { return Post(tx, m) }); err != nil {
			t.Fatal(err)
		}
	}
}

// list is the messages of a page as a reply has them.
func list(t *testing.T, page []Mail) string {
	t.Helper()
	out := []json.RawMessage{}
	for _, m := range page {
		out = append(out, m.Reply())
	}
	b, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// #960: one read has the oldest messages, as many as fit in 64 KiB of the reply to the last byte, and never more than 512.
func TestInbox(t *testing.T) {
	d := open(t)
	page := func() []Mail {
		t.Helper()
		p, err := Inbox(d.Read(), "b#2", sql.NullString{}, true)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	// sized is a message that takes n bytes in the list, and < takes 6 of them
	sized := func(id string, n int) Mail {
		m := Mail{ID: id, Task: "t", Sender: "a#1", Created: 1, A2A: json.RawMessage(`{"parts":[{"text":"\u003c"}]}`)}
		m.A2A = json.RawMessage(strings.Replace(string(m.A2A), `\u003c`, `\u003c`+strings.Repeat("x", n-len(m.Reply())), 1))
		return m
	}
	const rest = ops.MaxInbox - len("[,]")
	for _, c := range []struct {
		name  string
		sizes []int
		want  int
	}{
		{"none", nil, 0},
		{"one of a byte more than all", []int{ops.MaxInbox - 1}, 1},
		{"a first one that is far too big", []int{5 * ops.MaxInbox, 100}, 1},
		{"two that just fit", []int{rest - 1000, 1000, 100}, 2},
		{"two with a byte too many", []int{rest - 1000, 1001}, 1},
		{"a small one behind one that doesn't fit", []int{100, ops.MaxInbox, 100}, 1}, // the order stays
	} {
		exec(t, d, `DELETE FROM messages`)
		for i, n := range c.sizes {
			post(t, d, sized(fmt.Sprint("m", i), n))
		}
		p := page()
		var ids []string
		for i, m := range p {
			if ids = append(ids, m.ID); m.ID != fmt.Sprint("m", i) || len(m.Reply()) != c.sizes[i] {
				t.Errorf("%s: message %d is %s, of %d bytes", c.name, i, m.ID, len(m.Reply()))
			}
		}
		if got := list(t, p); len(p) != c.want || len(p) > 1 && len(got) > ops.MaxInbox {
			t.Errorf("%s: a read has %q, %d bytes, want %d messages", c.name, ids, len(got), c.want)
		}
		if c.name == "two that just fit" && len(list(t, p)) != ops.MaxInbox {
			t.Errorf("%s: the list has %d bytes, so it doesn't show where the limit is", c.name, len(list(t, p)))
		}
	}

	exec(t, d, `DELETE FROM messages`)
	for i := range ops.MaxMessages + 1 {
		post(t, d, Mail{ID: fmt.Sprint(i), Task: "t"})
	}
	if p := page(); len(p) != 512 || p[0].ID != "0" || p[511].ID != "511" {
		t.Errorf("of 513 small messages a read has %d", len(p))
	}
}

// #960: the table refuses a message without all of its parts, a second one with the same id, and what its CHECKs name.
func TestMessagesRefuse(t *testing.T) {
	d := open(t)
	good := map[string]any{"id": "m", "task_id": "t", "sender": "a#1", "recipient": "b#2", "a2a": "{}", "taint": 0, "created_at": 1}
	insert := func(col string, v any) error {
		var cols, marks []string
		var args []any
		for k, old := range good {
			if k == col {
				old = v
			}
			cols, marks, args = append(cols, k), append(marks, "?"), append(args, old)
		}
		return d.Write(context.Background(), func(tx *sql.Tx) error {
			_, err := tx.Exec(`INSERT INTO messages(`+strings.Join(cols, ",")+`) VALUES(`+strings.Join(marks, ",")+`)`, args...)
			return err
		})
	}
	if err := insert("", nil); err != nil {
		t.Fatal(err)
	}
	if insert("", nil) == nil {
		t.Error("a second message with the same id was stored")
	}
	exec(t, d, `DELETE FROM messages`)
	for col := range good {
		if insert(col, nil) == nil {
			t.Errorf("a message with no %s was stored", col)
		}
	}
	if insert("taint", 2) == nil || insert("a2a", `{"parts":`) == nil {
		t.Error("a taint that is no flag, or a broken text, was stored")
	}
}

// #960: a message goes with the row of its task, and with the agent that got or sent it.
func TestDropMail(t *testing.T) {
	d := open(t)
	put(t, d, Task{ID: "old", Executor: "b#2", OriginatorKind: "agent", OriginatorID: "a#1", State: Working},
		Task{ID: "open", Executor: "b#2", OriginatorKind: "agent", OriginatorID: "a#1", State: Working})
	exec(t, d, `UPDATE tasks SET state = 'completed', ended_at = 5 WHERE id = 'old'`)
	left := func() string {
		t.Helper()
		ids, err := column(d.Read(), `SELECT id FROM messages ORDER BY n`)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Join(ids, " ")
	}
	post(t, d, Mail{ID: "1", Task: "old"}, Mail{ID: "2", Task: "open"}, Mail{ID: "3", Task: "open", Sender: "b#2", Recipient: "a#1"},
		Mail{ID: "4", Task: "open", Sender: "c#3", Recipient: "a#1"}, Mail{ID: "5", Task: "open", Sender: "b#20", Recipient: "b#1"})
	for _, c := range []struct {
		do   func(tx *sql.Tx) error
		want string
	}{
		{func(tx *sql.Tx) error { return Drop(tx, 5) }, "1 2 3 4 5"}, // it ended at 5, not before
		{func(tx *sql.Tx) error { return Drop(tx, 6) }, "2 3 4 5"},
		{func(tx *sql.Tx) error { return DropMail(tx, "b#2") }, "4 5"},
	} {
		if err := d.Write(context.Background(), c.do); err != nil {
			t.Fatal(err)
		}
		if got := left(); got != c.want {
			t.Errorf("there are the messages %q, want %q", got, c.want)
		}
	}
}

// #960: only the agent that got a message acknowledges it, and a second time keeps the first one.
func TestAck(t *testing.T) {
	d := open(t)
	post(t, d, Mail{ID: "m", Task: "t"})
	ack := func(to string) (at int64) {
		t.Helper()
		if err := d.Write(context.Background(), func(tx *sql.Tx) error { return Ack(tx, "m", to) }); err != nil {
			t.Fatal(err)
		}
		if err := d.Read().QueryRow(`SELECT coalesce(acked_at, 0) FROM messages`).Scan(&at); err != nil {
			t.Fatal(err)
		}
		return at
	}
	if at := ack("b#20"); at != 0 {
		t.Errorf("another agent acknowledged it at %d", at)
	}
	if at := ack("b#2"); at == 0 {
		t.Error("its own agent did not")
	}
	exec(t, d, `UPDATE messages SET acked_at = 5`)
	if at := ack("b#2"); at != 5 {
		t.Errorf("the second time made it %d", at)
	}
}

// #960: the newest open task between two agents comes first. Neither its age by the clock nor its id says which one that is.
// A task that a person of an agent's name started links nobody.
func TestLinksOrder(t *testing.T) {
	d := open(t)
	for i, id := range []string{"m", "z", "a", "k"} {
		put(t, d, Task{ID: id, Executor: "b#2", OriginatorKind: "agent", OriginatorID: "a#1", State: Working})
		exec(t, d, `UPDATE tasks SET created_at = ? WHERE id = ?`, 100-i, id)
	}
	exec(t, d, `UPDATE tasks SET state = 'failed', ended_at = 5 WHERE id = 'a'`)
	put(t, d, Task{ID: "h", Executor: "b#2", OriginatorKind: "human", OriginatorID: "a#1", State: Working})
	for _, c := range [][2]string{{"a#1", "b#2"}, {"b#2", "a#1"}} {
		if got, err := Links(d.Read(), c[0], c[1], ""); err != nil || !slices.Equal(got, []string{"k", "z", "m"}) {
			t.Errorf("the links of %v are %q (%v)", c, got, err)
		}
	}
}
