package audit

import (
	"fmt"
	"strings"
	"testing"
)

// boundRec is agentboxd's INTENT, its nth, of a write or a forget of a fact that is bound to ws at epoch (#961): it names this
// workspace alone.
func boundRec(n int, name, task, ws string, epoch int64) string {
	args := `{"factId":"fact_01JF0000000000000000000000"}`
	if name == "memory.write" {
		args = `{"scope":"agent/claude","title":{"sha256":"` + h1 + `","len":9},"body":{"sha256":"` + h2 + `","len":40}}`
	}
	return fmt.Sprintf(`{"type":"INTENT","opId":"op_01JF0000000000000000B%05d","name":%q,"agent":"claude","task":%q,"args":%s,"taintEpochs":{%q:%d}}`,
		n, name, task, args, ws, epoch)
}

// #961: auditd ACKs the INTENT of a bound write or forget only if the workspace that it names is tainted and the INTENT's task
// writes it. Each copy that is refused differs in one thing from a record that passes after it. A refusal has the fixed text of
// its check, and leaves no violation: a task can end between the view and the INTENT. No other INTENT is checked this way.
func TestBoundIntent(t *testing.T) {
	const claude, codex = "workspace:claude#1", "workspace:codex#2"
	const clean, notWriter = "a bound fact: its workspace is not tainted", "a bound fact: its task is not a writer of its workspace"
	for _, name := range []string{"memory.write", "memory.forget"} {
		b, n := newBox(t), 0
		rec := func(task, ws string, epoch int64) string { n++; return boundRec(n, name, task, ws, epoch) }
		refused := func(what, r, code, detail string) {
			t.Helper()
			if rep := b.nack("agentboxd", r, code); rep.Detail != detail {
				t.Errorf("%s, %s: %q, want %q", name, what, rep.Detail, detail)
			}
		}
		for holder, ws := range map[string]string{"task:T1": claude, "session:S1": claude, "task:T2": codex} {
			b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"`+holder+`","workspace":"`+ws+`"}`)
		}
		refused("a workspace that was never tainted", rec("T1", claude, 0), CodeBadRecord, clean)
		for _, ws := range []string{claude, codex} {
			b.ok("proxy", `{"type":"TAINT","subject":"`+ws+`","source":"s"}`)
		}
		b.clear(clearID(1), claude)
		refused("a workspace that is clean again", rec("T1", claude, 2), CodeBadRecord, clean)
		b.ok("proxy", `{"type":"TAINT","subject":"`+claude+`","source":"s"}`)

		refused("the epoch before the clear", rec("T1", claude, 1), CodeStale, "taint_moved")
		refused("another agent's task", rec("T2", claude, 3), CodeBadRecord, notWriter)
		refused("a task that is no writer", rec("T9", claude, 3), CodeBadRecord, notWriter)
		refused("a session", rec("S1", claude, 3), CodeBadRecord, notWriter)
		refused("no task", rec("", claude, 3), CodeBadRecord, notWriter)
		refused("another agent's workspace", rec("T1", codex, 1), CodeBadRecord, notWriter)
		b.ok("agentboxd", rec("T1", claude, 3))

		// every other view has the task's own subject: a clean task's, and that of another agent's child, whose own workspace is
		// clean. And no other operation is checked: rootd binds a human's snapshot to one workspace too
		view := func(r, epochs string) string { return r[:strings.Index(r, `{"workspace:`)] + epochs + "}" }
		b.ok("agentboxd", view(rec("T4", claude, 0), `{"task:T4":0,"workspace:gemini#3":0}`))
		b.ok("agentboxd", view(rec("T5", claude, 0), `{"task:T1":0,"task:T5":0,"workspace:claude#1":3,"workspace:gemini#3":0}`))
		b.ok("agentboxd", view(rec("T5", claude, 0), `{"task:T5":0}`))
		b.ok("agentboxd", view(rec("T5", claude, 0), `{}`))
		b.ok(rootdProducer, `{"type":"INTENT","opId":"op_01JF0000000000000000B00090","name":"workspace.snapshot","origin":"admin","agent":"gemini",`+
			`"args":{},"taintEpochs":{"workspace:gemini#3":0}}`)
		if v := b.reasons(TypeViolation); len(v) != 0 {
			t.Errorf("%s: violations %q", name, v)
		}
		if b.nack("proxy", rec("T1", claude, 3), CodeViolation); len(b.reasons(TypeViolation)) != 1 {
			t.Errorf("%s: the proxy's record left no violation, so the count above says nothing", name)
		}
		b.verify()
	}
}
