package gate

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"agentbox/internal/bus"
	"agentbox/internal/ids"
)

// #967 (C-G1): every id that agentboxd mints for the bus and for shared memory is <kind>_<ULID>, and an artifact's is its place
// in the task's list. A message and an artifact may hold ids of the client's own: none of them is stored or comes back.
func TestMintedIDs(t *testing.T) {
	b := newBusRig(t)
	useMemory(t)(b.s)
	const own = "OWNID"
	const mine = `"messageId":"` + own + `","taskId":"` + own + `","contextId":"` + own + `","role":"ROLE_USER"`
	a := b.human("claude")
	r := call(t, b.s, a, req("bus.task.send", `{"to":"codex","message":{`+mine+`,"parts":[{"text":"do it"}]}}`))
	res, _ := r.Result["result"].(map[string]any)
	child, _ := res["taskId"].(string)
	if said(r) != "ok" {
		t.Fatalf("the send got %+v", r)
	}
	eventually(t, "the start", func() bool { return row(t, b.s, child).State == bus.Working })
	x := b.live(child)
	if r := b.update(x, child, "INPUT_REQUIRED", `,"message":{`+mine+`,"parts":[{"text":"which one?"}]},"artifacts":[{"artifactId":"`+own+`","parts":[{"text":"half"}]}]`); said(r) != "ok" {
		t.Fatalf("the update got %+v", r)
	}
	r, msg := b.say(a, "codex", "the second", about(x))
	if said(r) != "ok" {
		t.Fatalf("the message got %+v", r)
	}
	w := call(t, b.s, a, req("memory.write", `{"scope":"agent/claude","title":"t","body":"a note"}`))
	res, _ = w.Result["result"].(map[string]any)
	fact, _ := res["id"].(string)
	if said(w) != "ok" {
		t.Fatalf("the write got %+v", w)
	}
	miss := denial(b.cancel(a, ids.New(ids.Task)))

	_, task := b.get(a, child, "")
	if m := task.Status.Message; m == nil || len(task.Artifacts) != 1 || task.Artifacts[0].ArtifactID != "1" {
		t.Fatalf("the task is %+v", task)
	}
	var stored struct{ msg, about, up string }
	for q, to := range map[string]*string{`SELECT id FROM messages`: &stored.msg, `SELECT task_id FROM messages`: &stored.about,
		`SELECT parent_id FROM tasks WHERE parent_id IS NOT NULL`: &stored.up} {
		if err := b.s.state.Read().QueryRow(q).Scan(to); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	if stored.msg != msg || stored.about != child || stored.up != a.id {
		t.Errorf("the message %s about %s is stored as %+v", msg, child, stored)
	}
	for _, c := range []struct{ what, kind, id string }{{"the sender", ids.Task, a.id}, {"the child", ids.Task, task.ID}, {"the trace", ids.Trace, task.ContextID},
		{"the child's message", ids.Message, task.Status.Message.MessageID}, {"the sender's message", ids.Message, msg}, {"the note", ids.Fact, fact},
		{"the miss", ids.Denial, miss.ID}, {"the send's op", ids.Op, r.Result["opId"].(string)}} {
		if !ids.Is(c.kind, c.id) {
			t.Errorf("%s has the id %q, which is no %s id", c.what, c.id, c.kind)
		}
	}

	// every byte of the two databases: the texts are there, and no id of the client's
	var all []byte
	for _, name := range []string{"state.db", "state.db-wal", "memory.db", "memory.db-wal"} {
		f, err := os.ReadFile(filepath.Join(b.s.Dir, name))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, f...)
	}
	for _, text := range []string{"do it", "which one?", "half", "the second", "a note", msg, fact, task.Status.Message.MessageID} {
		if !bytes.Contains(all, []byte(text)) {
			t.Errorf("%q isn't stored", text)
		}
	}
	if bytes.Contains(all, []byte(own)) {
		t.Error("an id of the client's own is stored")
	}
}
