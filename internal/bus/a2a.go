package bus

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// The objects of the agent bus are those of A2A v1, with its camelCase names (ARCHITECTURE.md §7). agentboxd fills them
// from what it knows, and drops an id, a role or a time that an agent sent.

// Part is one text of a message or an artifact. The box takes no file and no data.
type Part struct {
	Text     string   `json:"text"`
	Metadata Metadata `json:"metadata,omitempty"`
}

// Metadata is what the writer of a text says about it. agentbox reads none of it.
type Metadata map[string]json.RawMessage // raw, so a number keeps each digit

// Message is what a task or its sender says.
type Message struct {
	MessageID string   `json:"messageId"`
	Role      string   `json:"role"`
	Parts     []Part   `json:"parts"`
	Metadata  Metadata `json:"metadata,omitempty"`
}

// The roles of a message's writer: the task's executor, and its sender.
const (
	RoleAgent = "ROLE_AGENT"
	RoleUser  = "ROLE_USER"
)

// Artifact is one result of a task. Its id is its place in the task's list, from "1" on, or output for the output that
// the task posted.
type Artifact struct {
	ArtifactID  string   `json:"artifactId"`
	Name        string   `json:"name,omitempty"`
	Description string   `json:"description,omitempty"`
	Parts       []Part   `json:"parts"`
	Metadata    Metadata `json:"metadata,omitempty"`
}

// Said is what a task has said with bus.task.update: its status message and its artifacts. The column a2a holds it as a
// reply encodes it, and is NULL until the task's first update.
type Said struct {
	Message   *Message   `json:"message,omitempty"`
	Artifacts []Artifact `json:"artifacts,omitempty"`
}

// Add has the task say more as well: a message replaces the one before, and artifacts come after those that are there.
func (s *Said) Add(more Said) {
	if m := more.Message; m != nil {
		s.Message = &Message{ids.New(ids.Message), RoleAgent, m.Parts, m.Metadata}
	}
	for _, a := range more.Artifacts {
		a.ArtifactID = strconv.Itoa(len(s.Artifacts) + 1)
		s.Artifacts = append(s.Artifacts, a)
	}
}

// encode is s as a reply has it, "" for a task that has said nothing.
func (s Said) encode() string {
	if s.Message == nil && s.Artifacts == nil {
		return ""
	}
	b, _ := json.Marshal(s) // strings, and JSON that was read already
	return string(b)
}

// Len is the bytes of s as a reply encodes them.
func (s Said) Len() int { return len(s.encode()) }

// A2ATask is a bus task as a reply has it.
type A2ATask struct {
	ID        string                `json:"id"`
	ContextID string                `json:"contextId"` // the trace
	Status    Status                `json:"status"`
	Artifacts []Artifact            `json:"artifacts,omitempty"`
	Metadata  map[string]Provenance `json:"metadata"` // one key, ops.Provenance
}

// Status is where a task is. Timestamp is the time of its last change.
type Status struct {
	State     string   `json:"state"`
	Timestamp string   `json:"timestamp"`
	Message   *Message `json:"message,omitempty"`
}

// Provenance says where a task comes from: the names of its chain, with human for a person, and the agent that runs it.
type Provenance struct {
	Chain    []string `json:"chain"`
	Executor string   `json:"executor,omitempty"`
	Deadline int64    `json:"deadline"`
	Reason   string   `json:"reason,omitempty"`
	Tainted  bool     `json:"tainted,omitempty"`
	Withheld bool     `json:"withheld,omitempty"`
}

// statePrefix starts the name of a state in A2A.
const statePrefix = "TASK_STATE_"

// StateOf is the column's word for an A2A state.
func StateOf(a2a string) string { return strings.ToLower(strings.TrimPrefix(a2a, statePrefix)) }

// A2AState is the A2A name of a row's state.
func A2AState(state string) string { return statePrefix + strings.ToUpper(state) }

// A2A is the row as a reply shows it. It makes the provenance from the row alone, whatever the metadata of a text says.
// With text it has what the task said and its posted output. raised is for a reader that asked for a tainted text: only
// that one learns whether the row is tainted, and whether its output was withheld.
func (t Task) A2A(text, raised bool) A2ATask {
	p := Provenance{Chain: []string{}, Executor: Name(t.Executor), Deadline: t.Deadline, Reason: t.Reason}
	for _, m := range t.Chain {
		switch kind, name, _ := strings.Cut(m, ":"); kind {
		case "human":
			p.Chain = append(p.Chain, kind)
		case "agent":
			p.Chain = append(p.Chain, name)
		}
	}
	a := A2ATask{ID: t.ID, ContextID: t.Trace, Status: Status{State: A2AState(t.State), Timestamp: time.UnixMilli(t.Updated).UTC().Format("2006-01-02T15:04:05.000Z")}}
	out := t.Posted()
	if text {
		a.Status.Message, a.Artifacts = t.Said.Message, t.Said.Artifacts
		if out.Output != "" {
			a.Artifacts = append(a.Artifacts[:len(a.Artifacts):len(a.Artifacts)], Artifact{ArtifactID: "output", Name: "output", Parts: []Part{{Text: out.Output}}})
		}
	}
	if raised {
		p.Tainted, p.Withheld = t.ResultTaint, out.Withheld
	}
	a.Metadata = map[string]Provenance{ops.Provenance: p}
	return a
}

// Posted is the result that the task posted at its end, a zero one if there is none.
func (t Task) Posted() (r Result) {
	if t.Result != nil {
		json.Unmarshal(t.Result, &r) // the store wrote it
	}
	return r
}

// HasText reports whether the row holds a text of its task.
func (t Task) HasText() bool {
	return t.Said.Message != nil || t.Said.Artifacts != nil || t.Posted().Output != ""
}

// Name is the agent of <agent>#<N>.
func Name(numbered string) string {
	name, _, _ := strings.Cut(numbered, "#")
	return name
}

// StripReserved removes every key that starts with agentbox.dev/, at any depth of v, a decoded JSON value, and says how many
// there were (§7 Provenance). It leaves v itself as it is.
func StripReserved(v any) (out any, n int) {
	switch x := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			e, inner := StripReserved(e)
			n += inner
			if strings.HasPrefix(k, ops.Reserved) {
				n++
				continue
			}
			m[k] = e
		}
		return m, n
	case []any:
		l := make([]any, len(x))
		for i, e := range x {
			e, inner := StripReserved(e)
			l[i], n = e, n+inner
		}
		return l, n
	}
	return v, 0
}
