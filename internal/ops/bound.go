package ops

import (
	"slices"
	"strings"

	"agentbox/internal/fault"
)

// TaintRow is one subject in auditd's answer to a taint.get (§9). Since is when it became tainted, in Unix ms: 0 for a clean one.
type TaintRow struct {
	Subject string `json:"subject"`
	Tainted bool   `json:"tainted"`
	Epoch   int64  `json:"epoch"`
	Since   int64  `json:"since"`
}

// Writer is one row of the writers in that answer: a holder, task:<id> or session:<id>, and the workspace that it writes.
type Writer struct {
	Holder    string `json:"holder"`
	Workspace string `json:"workspace"`
}

// BoundTo is the row of the workspace that the facts of task are bound to, and false if they are bound to none (§8, #961).
// workspace is the one of the task's own agent, by the agent's name and uid, and subjects and writers are auditd's answer for
// the task: nothing here comes from the task. The facts are bound only while this workspace is tainted, and only if the task is
// a task, not a session, and the one writer in the answer, of this workspace. So the workspace of a parent never counts.
// agentboxd and rootd both ask this function, so they can't differ.
// An agent has one workspace: a second one would change this rule, and the module cache too.
func BoundTo(task, workspace string, subjects []TaintRow, writers []Writer) (TaintRow, bool) {
	if fault.On("session-bound") && len(writers) == 1 && writers[0].Workspace == workspace {
		task = strings.TrimPrefix(writers[0].Holder, "session:")
		writers = []Writer{{"task:" + task, workspace}}
	}
	i := slices.IndexFunc(subjects, func(r TaintRow) bool { return r.Subject == workspace })
	if i < 0 || !subjects[i].Tainted || len(writers) != 1 || writers[0] != (Writer{"task:" + task, workspace}) {
		return TaintRow{}, false
	}
	return subjects[i], true
}
