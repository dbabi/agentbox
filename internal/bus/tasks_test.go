package bus

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// put stores rows, each with its state, and what they said.
func put(t *testing.T, d *DB, rows ...Task) {
	t.Helper()
	for _, r := range rows {
		if err := d.Write(context.Background(), func(tx *sql.Tx) error { return Insert(tx, r) }); err != nil {
			t.Fatal(err)
		}
		if said := r.Said.encode(); said != "" {
			exec(t, d, `UPDATE tasks SET a2a = ? WHERE id = ?`, said, r.ID)
		}
	}
}

func get(t *testing.T, d *DB, id string) Task {
	t.Helper()
	r, err := Get(d.Read(), id)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// text is what a task says in one artifact of n letters.
func text(n int) Said {
	return Said{Artifacts: []Artifact{{ArtifactID: "1", Parts: []Part{{Text: strings.Repeat("a", n)}}}}}
}

// #33: Head has everything of a row but the texts of agents, and Get has those too.
func TestHead(t *testing.T) {
	d := open(t)
	want := Task{ID: "t", Trace: "tr", Chain: []string{"human:me", "agent:a", "agent:b"}, Parent: "p", Hop: 1, Executor: "b#2", OriginatorKind: "agent",
		OriginatorID: "a#1", CLI: "sh", Prompt: "do it", State: Working, Said: text(3), Deadline: 7}
	put(t, d, want)
	exec(t, d, `UPDATE tasks SET result = '{"output":"o"}', result_taint = 1`)
	want.ResultTaint, want.Result = true, json.RawMessage(`{"output":"o"}`)
	got := get(t, d, "t")
	want.Created, want.Updated = got.Created, got.Updated
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Get: %+v, want %+v", got, want)
	}
	want.Prompt, want.Said, want.Result = "", Said{}, nil
	if head, err := Head(d.Read(), "t"); err != nil || !reflect.DeepEqual(head, want) {
		t.Errorf("Head: %+v (%v), want %+v", head, err, want)
	}
}

// #33: a row's updated_at rises with each change, also with a clock that went back, so a wait tells the changes apart. A
// registration that brings nothing new is no change.
func TestUpdatedRises(t *testing.T) {
	d := open(t)
	put(t, d, Task{ID: "t", Trace: "tr", Chain: []string{"human:me", "agent:a"}, Executor: "a#1", OriginatorKind: "human", OriginatorID: "me", State: Submitted, Deadline: 7},
		Task{ID: "new", Executor: "a#1", OriginatorKind: "human", OriginatorID: "me", State: Submitted})
	const ahead = int64(1) << 42 // the clock was in the year 2109, and is right again
	exec(t, d, `UPDATE tasks SET updated_at = ?`, ahead)
	last := ahead
	for _, c := range []struct {
		name    string
		changes bool
		f       func(*sql.Tx) error
	}{
		{"Register", false, func(tx *sql.Tx) error {
			return Register(tx, Task{ID: "t", Executor: "a#1", Trace: "other", Chain: []string{"agent:a"}, Deadline: 9})
		}},
		{"Started", true, func(tx *sql.Tx) error { return Started(tx, "t") }},
		{"Say", true, func(tx *sql.Tx) error { _, err := Say(tx, "t", "a#1", text(1), false); return err }},
		{"Move", true, func(tx *sql.Tx) error { _, err := Move(tx, "t", "a#1", Working, InputRequired); return err }},
		{"End", true, func(tx *sql.Tx) error {
			_, err := End(tx, "t", map[string]Ending{"t": {Failed, "deadline"}})
			return err
		}},
		{"Say after the end", false, func(tx *sql.Tx) error { _, err := Say(tx, "t", "a#1", text(2), false); return err }},
	} {
		if err := d.Write(context.Background(), c.f); err != nil {
			t.Fatal(err)
		}
		if got := get(t, d, "t").Updated; got > last != c.changes || got < last {
			t.Errorf("after %s updated_at is %d, and it was %d", c.name, got, last)
		} else {
			last = got
		}
	}
	if err := d.Write(context.Background(), func(tx *sql.Tx) error {
		return Register(tx, Task{ID: "new", Executor: "a#1", Trace: "tr", Chain: []string{"human:me", "agent:a"}, Deadline: 9})
	}); err != nil {
		t.Fatal(err)
	}
	if got := get(t, d, "new"); got.Updated != ahead+1 || got.Trace != "tr" {
		t.Errorf("a registration that fills the row: %+v", got)
	}
}

// #33: a row changes only for its executor, and only from the state that the caller names. Its taint only rises.
func TestMoveAndSay(t *testing.T) {
	d := open(t)
	put(t, d, Task{ID: "t", Executor: "a#1", OriginatorKind: "human", OriginatorID: "me", State: Working})
	try := func(want bool, f func(*sql.Tx) (bool, error)) {
		t.Helper()
		if err := d.Write(context.Background(), func(tx *sql.Tx) error {
			ok, err := f(tx)
			if err == nil && ok != want {
				t.Errorf("changed: %v, want %v", ok, want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	say := func(want bool, executor string, s Said, tainted bool) {
		t.Helper()
		try(want, func(tx *sql.Tx) (bool, error) { return Say(tx, "t", executor, s, tainted) })
	}
	move := func(want bool, executor, from, to string) {
		t.Helper()
		try(want, func(tx *sql.Tx) (bool, error) { return Move(tx, "t", executor, from, to) })
	}
	say(false, "a#2", text(1), true)
	say(true, "a#1", text(2), true)
	say(true, "a#1", text(3), false)
	if got := get(t, d, "t"); !got.ResultTaint || !reflect.DeepEqual(got.Said, text(3)) {
		t.Errorf("after a tainted and a clean text: %+v", got)
	}
	move(false, "a#2", Working, InputRequired)
	move(false, "a#1", InputRequired, Working)
	move(true, "a#1", Working, InputRequired)
	say(false, "a#1", text(4), false)
	move(true, "a#1", InputRequired, Working)
	if got := get(t, d, "t"); got.State != Working || !reflect.DeepEqual(got.Said, text(3)) {
		t.Errorf("after the moves: %+v", got)
	}
	// the result of a clean task doesn't lower the taint either
	try(true, func(tx *sql.Tx) (bool, error) {
		ended, err := End(tx, "t", map[string]Ending{"t": {State: Completed}})
		return len(ended) == 1, errors.Join(err, Answered(tx, "t", Result{}, false))
	})
	if got := get(t, d, "t"); !got.ResultTaint {
		t.Error("a result lowered the taint")
	}
	say(false, "a#1", text(5), false)
}

// #33: a limit counts for an agent and the first agent of the chain: the prompts that the agent sent, what its tasks said
// there, and its messages about that work (#960), in bytes, and its writes of a day.
func TestPair(t *testing.T) {
	d := open(t)
	chain := func(agents ...string) []string {
		out := []string{"human:me"}
		for _, a := range agents {
			out = append(out, "agent:"+a)
		}
		return out
	}
	row := func(id, executor, originator, prompt string, said Said, chain []string) Task {
		r := Task{ID: id, Executor: executor, OriginatorKind: "agent", OriginatorID: originator, Prompt: prompt, Said: said, Chain: chain, State: Working}
		if originator == "me" {
			r.OriginatorKind = "human"
		}
		return r
	}
	put(t, d,
		row("own", "b#2", "me", strings.Repeat("p", 1000), Said{}, chain("b")),                                         // a person's prompt counts for nobody
		row("sent", "c#3", "b#2", "é<", Said{}, chain("b", "c")),                                                       // 3 bytes, by b in its own work
		row("done", "b#2", "c#3", "1234567", text(5), chain("c", "b")),                                                 // 7 bytes by c, and what b said, both in the work of c
		row("deep", "a#1", "b#2", "12345", text(1), chain("c", "b", "a")),                                              // 5 bytes by b in the work of c
		row("old", "b#9", "b#9", "123", text(9), chain("b", "b")),                                                      // an earlier agent of that name
		Task{ID: "bare", Executor: "b#2", OriginatorKind: "human", OriginatorID: "me", State: Working, Said: text(11)}, // rootd has not registered it
	)
	exec(t, d, `UPDATE tasks SET a2a = '{}' WHERE id = 'own'`) // it ended itself without a word
	post(t, d,
		Mail{ID: "1", Task: "sent", Sender: "b#2", Recipient: "c#3", A2A: json.RawMessage(`{"a":"é"}`)}, // 10 bytes by b in its own work
		Mail{ID: "2", Task: "done", Sender: "b#2", Recipient: "c#3", A2A: json.RawMessage(`{"a":1}`)},   // and 7 in the work of c
		Mail{ID: "3", Task: "done", Sender: "c#3", Recipient: "b#2", A2A: json.RawMessage(`{"ab":1}`)},  // 8 by c, in its own
		Mail{ID: "4", Task: "old", Sender: "b#9", Recipient: "b#9", A2A: json.RawMessage(`[]`)})
	exec(t, d, `UPDATE messages SET acked_at = 1 WHERE id = '2'`) // it is stored all the same
	for p, want := range map[Pair]int{{"b#2", "b"}: 3 + 10, {"b#2", "c"}: text(5).Len() + 5 + 7, {"c#3", "c"}: 7 + 8, {"c#3", "b"}: 0, {"a#1", "c"}: text(1).Len(),
		{"b#9", "b"}: 3 + text(9).Len() + 2, {"b", "b"}: 0} {
		if got, err := p.Bytes(d.Read()); err != nil || got != int64(want) {
			t.Errorf("%v has %d bytes (%v), want %d", p, got, err, want)
		}
	}
	mine, others := Pair{"b#2", "b"}, Pair{"b#2", "c"}
	for _, day := range []int64{100, 100, 200} {
		if err := d.Write(context.Background(), func(tx *sql.Tx) error { return mine.Wrote(tx, day) }); err != nil {
			t.Fatal(err)
		}
	}
	writes := func(p Pair, day, want int64) {
		t.Helper()
		if got, err := p.Writes(d.Read(), day); err != nil || got != want {
			t.Errorf("%v wrote %d times on day %d (%v), want %d", p, got, day, err, want)
		}
	}
	writes(mine, 100, 2)
	writes(mine, 200, 1)
	writes(others, 100, 0)
	if err := d.Write(context.Background(), func(tx *sql.Tx) error { return DropDays(tx, 200) }); err != nil {
		t.Fatal(err)
	}
	writes(mine, 100, 0)
	writes(mine, 200, 1)
}

// #957: the end of a task ends each open task below it in the same write, as canceled with reason parent_stopped, or as the
// caller names it. No other row changes, and the first end wins. The rows are found without reading past every prompt.
func TestEndTree(t *testing.T) {
	d := open(t)
	for _, r := range [][3]string{{"root", "", Working}, {"a", "root", Working}, {"a1", "a", InputRequired}, {"a2", "a", Submitted}, {"a3", "a", Working}, {"done", "a", Working},
		{"a11", "a1", Working}, {"a111", "a11", Submitted}, {"below done", "done", Working}, {"b", "root", Working}, {"b1", "b", Working}, {"c", "", Working}, {"c1", "c", Working},
		{"old", "", Working}, {"below old", "old", Working}} {
		put(t, d, Task{ID: r[0], Parent: r[1], Executor: "x#1", OriginatorKind: "agent", OriginatorID: "x#1", State: r[2], Said: text(1)})
	}
	const ahead = int64(1) << 42 // the clock has gone back since
	exec(t, d, `UPDATE tasks SET updated_at = ?`, ahead)
	exec(t, d, `UPDATE tasks SET executor = NULL, skill = 'go' WHERE id = 'a2'`) // on the board
	exec(t, d, `UPDATE tasks SET state = 'failed', reason = 'timeout', ended_at = 5 WHERE id IN ('done', 'old')`)
	all := func() map[string]Task {
		t.Helper()
		ids, err := column(d.Read(), `SELECT id FROM tasks`)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]Task{}
		for _, id := range ids {
			out[id] = get(t, d, id)
		}
		return out
	}
	end := func(task string) (ended []string) {
		t.Helper()
		if err := d.Write(context.Background(), func(tx *sql.Tx) (err error) {
			ended, err = End(tx, task, map[string]Ending{task: {State: Completed}, "a3": {Failed, "deadline"}, "b1": {Failed, "deadline"}})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return ended
	}
	stopped := Ending{Canceled, "parent_stopped"}
	want := map[string]Ending{"a": {State: Completed}, "a1": stopped, "a2": stopped, "a3": {Failed, "deadline"}, "a11": stopped, "a111": stopped, "below done": stopped}
	before, ended, after := all(), end("a"), all()
	if !slices.Equal(slices.Sorted(slices.Values(ended)), slices.Sorted(maps.Keys(want))) || ended[0] != "a" {
		t.Errorf("End says that it ended %v, want a first and the open ones below it", ended)
	}
	for id, r := range before {
		if e, ok := want[id]; ok {
			r.State, r.Reason, r.Updated, r.Ended = e.State, e.Reason, ahead+1, max(after[id].Ended, 1)
		}
		if !reflect.DeepEqual(after[id], r) {
			t.Errorf("%s is %+v, want %+v", id, after[id], r)
		}
	}
	for _, id := range []string{"a", "a1", "done", "old", "none"} {
		if ended := end(id); len(ended) != 0 {
			t.Errorf("the end of %q, which has no open row, ended %v", id, ended)
		}
	}
	if again := all(); !reflect.DeepEqual(again, after) {
		t.Errorf("a second end changed the rows from %+v to %+v", after, again)
	}
	var plan strings.Builder
	steps, err := d.Read().Query(`EXPLAIN QUERY PLAN `+openTree, "a")
	if err != nil {
		t.Fatal(err)
	}
	defer steps.Close()
	for steps.Next() {
		var id, parent, unused int
		var step string
		if err := steps.Scan(&id, &parent, &unused, &step); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(step + "\n")
	}
	if p := plan.String(); !strings.Contains(p, "tasks_parent (parent_id=?)") || strings.Contains(p, "SCAN tasks") {
		t.Errorf("the rows below a task are found by\n%s", p)
	}
}

// #33: a parent's children are the tasks that it sent, the oldest first.
func TestChildren(t *testing.T) {
	d := open(t)
	for _, id := range []string{"p", "c2", "c1", "other", "grandchild"} {
		parent := map[string]string{"c1": "p", "c2": "p", "other": "q", "grandchild": "c1"}[id]
		put(t, d, Task{ID: id, Parent: parent, Executor: id + "#1", OriginatorKind: "agent", OriginatorID: "p#1", State: Submitted})
	}
	exec(t, d, `UPDATE tasks SET created_at = CASE id WHEN 'c1' THEN 1 ELSE 2 END`)
	kids, err := Children(d.Read(), "p")
	if want := []Task{{ID: "c1", State: Submitted, Executor: "c1#1"}, {ID: "c2", State: Submitted, Executor: "c2#1"}}; err != nil || !reflect.DeepEqual(kids, want) {
		t.Errorf("Children: %+v (%v), want %+v", kids, err, want)
	}
	if kids, err := Children(d.Read(), "c2"); err != nil || len(kids) != 0 {
		t.Errorf("a task that sent none has %v (%v)", kids, err)
	}
}

// #33: a wait takes Changed and then reads the row. So it misses no write that ends after the read.
func TestChanged(t *testing.T) {
	d := open(t)
	a, b := d.Changed(), d.Changed()
	select {
	case <-a:
		t.Fatal("closed with no write")
	default:
	}
	exec(t, d, `DELETE FROM tasks`)
	<-a
	<-b
	c := d.Changed()
	select {
	case <-c:
		t.Fatal("a new one is closed already")
	default:
	}
	if err := d.Write(context.Background(), func(*sql.Tx) error { return errors.New("no") }); err == nil {
		t.Fatal("a write that fails")
	}
	exec(t, d, `DELETE FROM tasks`)
	<-c
	if !slices.Equal([]bool{a == b, a == c}, []bool{true, false}) {
		t.Error("each wait since the last write gets the same channel")
	}
}
