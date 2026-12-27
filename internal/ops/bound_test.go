package ops

import "testing"

// #961: a task's facts are bound to its own agent's workspace at its present epoch, by auditd's answer alone. Each other answer
// differs from the one that binds in one thing, and binds nothing.
func TestBoundTo(t *testing.T) {
	const ws, parent = "workspace:claude#1", "workspace:codex#2"
	type answer struct {
		task, ws string
		rows     []TaintRow
		writers  []Writer
	}
	good := func() answer {
		return answer{"T1", ws, []TaintRow{{"task:T1", false, 0, 0}, {"task:T0", true, 1, 5}, {parent, true, 9, 5}, {ws, true, 7, 1234}},
			[]Writer{{"task:T1", ws}}}
	}
	ask := func(a answer) (TaintRow, bool) { return BoundTo(a.task, a.ws, a.rows, a.writers) }
	for name, edit := range map[string]func(*answer){
		"the workspace is clean, and only a parent's is tainted": func(a *answer) { a.rows[3].Tainted = false },
		"no row for the workspace":                               func(a *answer) { a.rows = a.rows[:3] },
		"no answer":                                              func(a *answer) { a.rows, a.writers = nil, nil },
		"no writer":                                              func(a *answer) { a.writers = nil },
		"two writers":                                            func(a *answer) { a.writers = append(a.writers, Writer{"task:T1", parent}) },
		"another task is the writer":                             func(a *answer) { a.writers[0].Holder = "task:T2" },
		"a session is the writer":                                func(a *answer) { a.writers[0].Holder = "session:T1" },
		"the writer has another tainted workspace":               func(a *answer) { a.writers[0].Workspace = parent },
		"the task's agent has another workspace":                 func(a *answer) { a.ws = parent },
		"an agent of the same name, removed before":              func(a *answer) { a.ws = "workspace:claude#4" },
	} {
		a := good()
		edit(&a)
		if r, ok := ask(a); ok || r != (TaintRow{}) {
			t.Errorf("%s: bound to %+v", name, r)
		}
	}
	a := good()
	if r, ok := ask(a); !ok || r != a.rows[3] {
		t.Errorf("a task with a tainted workspace: %+v %v, want %+v", r, ok, a.rows[3])
	}
}
