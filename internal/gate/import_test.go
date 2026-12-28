package gate

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/bus"
	"agentbox/internal/memory"
)

// #117: agentboxd takes the tasks and the facts of another box, and all of them count as tainted here: who reads what a person released there
// is tainted by it, and an agent's own facts are bound to its tainted workspace. A call that fails, or whose rootd is gone, can be undone and
// made again.
func TestImportBox(t *testing.T) {
	old, r := newMemRig(t), newMemRig(t)
	was := old.task(t, "claude")
	if rep := old.write(t, was, "agent/claude", "mine", "a kestrel"); said(rep) != "ok" {
		t.Fatal(said(rep))
	}
	old.write(t, old.task(t, "gemini"), "agent/gemini", "nobody's", "a kestrel") // whose workspace rootd doesn't taint
	shared := old.shared(t, was, "project/app", "ours", "a kestrel")
	old.write(t, was, "project/app", "waits", "a kestrel")
	exec(t, old.s, `INSERT INTO tasks(id, chain, hop, executor, originator_kind, originator_id, state, result, created_at, updated_at, ended_at) VALUES
		('task_1', '[]', 0, 'claude#1', 'human', 'me', 'completed', '{"output":"done"}', 1, 1, 1), ('task_2', '[]', 0, 'claude#1', 'human', 'me', 'working', NULL, 1, 1, NULL)`)
	exec(t, old.s, `INSERT INTO messages(id, task_id, sender, recipient, a2a, taint, created_at) VALUES('msg_1', 'task_1', 'codex#2', 'claude#1', '{}', 0, 1)`)
	if err := os.CopyFS(filepath.Join(r.dir, bus.ImportDir), os.DirFS(old.dir)); err != nil {
		t.Fatal(err)
	}
	r.taint(t, "workspace:claude#1")

	count := func() string {
		t.Helper()
		var tasks, messages int
		if err := r.s.state.Read().QueryRow(`SELECT (SELECT count(*) FROM tasks), (SELECT count(*) FROM messages)`).Scan(&tasks, &messages); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(tasks, messages, len(r.facts(t)))
	}
	undo := map[string]any{"undo": true}
	r.l.setGone(true)
	if rep := r.human(t, "box.import", nil); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "taint.subject") {
		t.Errorf("without auditd: %v", rep)
	}
	r.l.setGone(false)
	r.l.set(func(rec map[string]any, send func() error) error {
		if rec["subject"] == "fact:"+shared.ID {
			return fmt.Errorf("no room")
		}
		return send()
	})
	if rep := r.human(t, "box.import", nil); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "no room") {
		t.Errorf("without a record of one fact: %v", rep)
	}
	r.l.set(nil)
	if got := count(); got != "2 1 0" {
		t.Errorf("a call that failed left %s tasks, messages and facts", got)
	}
	if rep := r.human(t, "box.import", undo); rep["ok"] != true || count() != "0 0 0" {
		t.Errorf("the undo: %v, and there are %s", rep, count())
	}
	if rep := r.rootd(t, "box.import", nil, func() bool { return true }); rep["ok"] != false || count() != "0 0 0" {
		t.Errorf("a call whose rootd is gone: %v, and there are %s", rep, count())
	}

	if rep := r.human(t, "box.import", nil); rep["ok"] != true || rep["tasks"] != 2.0 || rep["messages"] != 1.0 || rep["facts"] != 4.0 {
		t.Fatalf("the import: %v", rep)
	}
	states := map[string]string{}
	for _, f := range r.facts(t) {
		states[f.Title] = f.State
		if want := f.Title == "mine"; f.Bound() != want || !f.Tainted {
			t.Errorf("bound %t, tainted %t: %+v", f.Bound(), f.Tainted, f)
		}
		if row := r.l.subject(t, "fact:"+f.ID); !row.Tainted {
			t.Errorf("auditd has the fact %s as clean", f.Title)
		}
	}
	if want := map[string]string{"mine": memory.Active, "ours": memory.Active, "waits": memory.Quarantined, "nobody's": memory.Quarantined}; fmt.Sprint(states) != fmt.Sprint(want) {
		t.Errorf("the facts are %v, want %v", states, want)
	}
	// #963: claude's own fact is bound, but no tainted task wrote it, so it is only counted, and no digest is about it
	epoch := r.l.subject(t, "workspace:claude#1").Epoch
	if rep := r.human(t, "memory.bound", map[string]any{"agent": "claude", "n": 1, "epoch": epoch}); fmt.Sprint(rep) != "map[facts:[] imported:1 ok:true]" {
		t.Errorf("the notes of claude: %v", rep)
	}
	if rep := r.human(t, "memory.digest", map[string]any{"agent": "claude", "n": 1}); rep["count"] != 0.0 {
		t.Errorf("the new notes of claude: %v", rep)
	}
	if got := r.own(t, r.task(t, "claude"), false); !slices.Equal(got, []string{"mine"}) {
		t.Errorf("a task of claude finds %q in its own scope", got)
	}
	reader := r.task(t, "codex")
	if got := r.l.tainted(t, "task:"+reader.id); got != nil {
		t.Fatalf("codex starts tainted: %v", got)
	}
	if got := titles(t, r.do(t, reader, "memory.read", map[string]any{"scope": "project/app", "query": "kestrel", "raise": true})); !slices.Equal(got, []string{"ours"}) {
		t.Errorf("codex reads %q", got)
	}
	if got := r.l.tainted(t, "task:"+reader.id); !slices.Contains(got, "workspace:codex#2") {
		t.Errorf("after it read a fact of the other box, tainted are %v", got)
	}
	if rep := r.human(t, "task.result", map[string]any{"task": "task_1"}); rep["state"] != "completed" || rep["result"] == nil {
		t.Errorf("the result of a task: %v", rep)
	}
	if rep := r.human(t, "task.result", map[string]any{"task": "task_2"}); rep["state"] != "failed" || rep["reason"] != "agentboxd_restart" {
		t.Errorf("the task that was open: %v", rep)
	}

	if rep := (&Server{}).Control([]byte(`{"call":"box.import"}`)); rep["ok"] != false || rep["error"] != "unknown call" {
		t.Errorf("a broker: %v", rep)
	}
}
