package ops

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ids"
)

// A message, an artifact, a bus task and a fact with every key that each may have (#949).
var (
	busMeta     = map[string]any{"k": "v"}
	busPart     = map[string]any{"text": "look at it", "metadata": busMeta}
	busMessage  = map[string]any{"parts": []any{busPart}, "metadata": busMeta, "role": "user", "messageId": "m", "taskId": "t", "contextId": "c"}
	busArtifact = map[string]any{"parts": []any{busPart}, "metadata": busMeta, "name": "report", "description": "what it found", "artifactId": "a"}
	busStored   = map[string]any{"messageId": ids.New(ids.Message), "role": "ROLE_AGENT", "parts": []any{busPart}, "metadata": busMeta}

	busTaskReply = map[string]any{"id": ids.New(ids.Task), "contextId": ids.New(ids.Trace),
		"status":    map[string]any{"state": "TASK_STATE_COMPLETED", "timestamp": "2026-12-24T19:00:00.000Z", "message": busStored},
		"artifacts": []any{with(busArtifact, "artifactId", "a-1_B")},
		"metadata": map[string]any{"agentbox.dev/provenance/v1": map[string]any{"chain": []any{"human", "claude", "codex"}, "executor": "codex",
			"deadline": json.Number("1766600000000"), "reason": "deadline_passed", "tainted": true, "withheld": false}}}
	busReceived = map[string]any{"from": "claude", "at": json.Number("1766600000000"), "taskId": ids.New(ids.Task), "message": busStored}
	memoryFact  = map[string]any{"id": ids.New(ids.Fact), "scope": "agent/claude", "title": "Port 8080 is taken", "body": "by the proxy", "author": "claude",
		"createdAt": json.Number("1766600000000"), "expiresAt": json.Number("1782152000000"), "tainted": true, "approved": false, "bound": false}
)

// with is m with key k set to v; without is m without k.
func with(m map[string]any, k string, v any) map[string]any {
	out := map[string]any{}
	maps.Copy(out, m)
	out[k] = v
	return out
}

func without(m map[string]any, k string) map[string]any {
	m = maps.Clone(m)
	delete(m, k)
	return m
}

// walk calls f for v and for each value in it, with its path and a function that copies v with that value changed.
func walk(v any, at string, f func(at string, x any, with func(any) any)) {
	f(at, v, func(n any) any { return n })
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			walk(e, at+"/"+k, func(at string, y any, in func(any) any) { f(at, y, func(n any) any { return with(x, k, in(n)) }) })
		}
	case []any:
		for i, e := range x {
			walk(e, fmt.Sprintf("%s/%d", at, i), func(at string, y any, in func(any) any) {
				f(at, y, func(n any) any { a := slices.Clone(x); a[i] = in(n); return a })
			})
		}
	}
}

// metaOf is a metadata object whose JSON has n bytes; <, > and & count as one each.
func metaOf(n int) map[string]any {
	return map[string]any{"k": strings.Repeat("<", n-len(`{"k":""}`))}
}

// deep is metadata of n levels.
func deep(n int) map[string]any {
	var v any = map[string]any{}
	for range n - 2 {
		v = []any{v}
	}
	return map[string]any{"k": v}
}

// TestMilestone8Limits pins the limits that a store and the in-task check share (#949).
func TestMilestone8Limits(t *testing.T) {
	got := []int{MaxText, MaxParts, MaxArtifacts, MaxName, MaxDescription, MaxMetadata, MaxMetadataDepth, MaxBusTask, MaxMessages, MaxAgents, MaxChain,
		MaxAsks, MaxWaitMs, MaxSubject, MaxTitle, MaxBody, MaxFacts, MaxTaskFacts, MaxTTLDays, DefaultTTLDays, KeepFactDays}
	want := []int{65536, 16, 16, 200, 1024, 4096, 4, 524288, 512, 999, 6, 10, 25000, 512, 200, 16384, 40, 20, 3650, 180, 30}
	if !slices.Equal(got, want) {
		t.Errorf("limits %v, want %v", got, want)
	}
}

// TestMilestone8Registry pins what every part of milestone 8 builds against (#949): each arg and result of an op with its
// kind, or its type when it has none, a ? where it may be missing and hash where the log has only its hash. It also
// holds what the docs say a signature binds to the bound fields of the op's approval.
func TestMilestone8Registry(t *testing.T) {
	list := func(fs []Field) string {
		var out []string
		for _, f := range fs {
			s := f.Name
			if f.Opt {
				s += "?"
			}
			if f.Kind != "" {
				s += " " + string(f.Kind)
			} else {
				s += " " + f.Type
			}
			if f.Audit != Keep {
				s += " " + string(f.Audit)
			}
			out = append(out, s)
		}
		return strings.Join(out, ", ")
	}
	for op, want := range map[string]string{
		"bus.task.send":    "to agent, message busmessage hash, cli? cli, deadline? time, asks? asks -> taskId task, deadline time",
		"bus.task.get":     "taskId task, raise? bool, waitMs? waitms -> task bustask hash",
		"bus.task.update":  "taskId task, state updatestate, message? busmessage hash, artifacts? artifacts hash -> state busstate",
		"bus.task.cancel":  "taskId task -> state busstate",
		"bus.message.send": "to agent, taskId? task, parts parts hash -> messageId message",
		"bus.inbox.read":   "raise? bool, waitMs? waitms -> messages busmessages hash",
		"bus.inbox.ack":    "messageId message -> ",
		"bus.agents.list":  " -> agents agentrows",
		"memory.read":      "scope scope, query? string hash, raise? bool -> facts facts hash, more? bool, queryCut? bool",
		"memory.write":     "scope scope, title title hash, body string hash, ttlDays? ttldays -> id fact, state factstate, bound bool",
		"memory.forget":    "factId fact -> ",
		"taint.clear":      "subject subject, contentId contentid -> ",
		"memory.review":    "factId fact, decision decision, bodyHash digest -> ",
		"memory.purge":     "factId fact -> ",
		"agent.attach":     "name string, workspace string, ackControlChanges? string, ackDependencyChanges? digest -> ",
		"procedural.set":   "body string hash -> ",
	} {
		if o := mustOp(op); list(o.Args)+" -> "+list(o.Out) != want {
			t.Errorf("%s is\n     %s -> %s\nwant %s", op, list(o.Args), list(o.Out), want)
		}
	}
	for _, op := range []string{"taint.clear", "memory.review", "memory.purge"} {
		var bound []string
		for _, f := range mustOp(op).Fields {
			if f.From == FromBound {
				bound = append(bound, f.Name)
			}
		}
		if got := mustOp(op).Bound; len(bound) == 0 || !slices.Equal(got, bound) {
			t.Errorf("%s: the docs say it binds %v, its approval binds %v", op, got, bound)
		}
	}
	if b := mustOp("repo.merge").Bound; !slices.Contains(b, "taintsMain") {
		t.Errorf("repo.merge: the docs say it binds %v, without taintsMain", b)
	}
}

// m8Args are the values of each arg that milestone 8 declares (#949): the good ones have both ends of its range, and the
// bad ones are one step outside, or have one thing wrong. FuzzCheckArgs has them as seeds.
func m8Args() []m8Arg {
	text := func(n int) string { return strings.Repeat("t", n) }
	task, msg, fact, snap := ids.New(ids.Task), ids.New(ids.Message), ids.New(ids.Fact), ids.New(ids.Snap)
	name31, digest := strings.Repeat("b", 31), strings.Repeat("0", 64)
	branch := func(n int) string { s := "ref:claude/app:refs/heads/"; return s + text(n-len(s)) }

	agents := m8Arg{good: []any{"a", "a" + name31}, bad: []any{"", "a" + name31 + "b", "Claude"}}
	tasks := m8Arg{good: []any{task}, bad: []any{"", task + "0", msg, strings.ToLower(task)}}
	waits := m8Arg{good: []any{0, MaxWaitMs}, bad: []any{-1, MaxWaitMs + 1}}
	raises := m8Arg{good: []any{true, false}, bad: []any{"true", 1}, expect: "boolean"}
	scopes := m8Arg{good: []any{"agent/a" + name31, "project/" + text(64), "procedural"},
		bad: []any{"", "agent/a" + name31 + "b", "project/" + text(65), "agent/", "procedural/x", "human", "agent/Claude", "project/a/b"}}
	facts := m8Arg{good: []any{fact}, bad: []any{"", fact + "0", msg}}

	part := func(k string, v any) any { return []any{with(busPart, k, v)} }
	texts := m8Arg{ // the parts of a message or an artifact
		good: []any{[]any{busPart}, []any{map[string]any{"text": ""}}, part("text", text(MaxText)), slices.Repeat([]any{busPart}, MaxParts),
			part("metadata", map[string]any{}), part("metadata", metaOf(MaxMetadata)), part("metadata", deep(MaxMetadataDepth)),
			part("metadata", map[string]any{"agentbox.dev/provenance/v1": 1})}, // agentboxd takes it out and counts it (#33)
		bad: []any{[]any{}, slices.Repeat([]any{busPart}, MaxParts+1), []any{"text"}, []any{map[string]any{}}, part("text", 7), part("text", text(MaxText+1)),
			part("kind", "text"), part("metadata", metaOf(MaxMetadata+1)), part("metadata", deep(MaxMetadataDepth+1)), part("metadata", []any{}),
			part("metadata", nil)}}
	inMessage := func(vs []any) (out []any) {
		for _, v := range vs {
			out = append(out, map[string]any{"parts": v})
		}
		return out
	}
	messages := m8Arg{good: append(inMessage(texts.good), busMessage, with(busMessage, "role", ""), with(busMessage, "metadata", metaOf(MaxMetadata))),
		bad: append(inMessage(texts.bad), without(busMessage, "parts"), with(busMessage, "kind", "message"), with(busMessage, "role", 7),
			with(busMessage, "messageId", 7), with(busMessage, "taskId", 7), with(busMessage, "contextId", 7),
			with(busMessage, "metadata", metaOf(MaxMetadata+1)))}
	artifact := func(k string, v any) any { return []any{with(busArtifact, k, v)} }
	artifacts := m8Arg{good: []any{[]any{busArtifact}, slices.Repeat([]any{busArtifact}, MaxArtifacts), []any{map[string]any{"parts": []any{busPart}}},
		artifact("name", text(MaxName)), artifact("description", text(MaxDescription)), artifact("artifactId", "a b")},
		bad: []any{[]any{}, slices.Repeat([]any{busArtifact}, MaxArtifacts+1), []any{without(busArtifact, "parts")}, artifact("name", text(MaxName+1)),
			artifact("description", text(MaxDescription+1)), artifact("artifactId", 7), artifact("metadata", metaOf(MaxMetadata+1)),
			artifact("parts", []any{}), artifact("uri", "x")}}

	send := map[string]any{"to": "claude", "message": map[string]any{"parts": []any{busPart}}}
	update := map[string]any{"taskId": task, "state": "TASK_STATE_WORKING"}
	write := map[string]any{"scope": "agent/claude", "title": "t", "body": "b"}
	clearing := map[string]any{"subject": "workspace:claude#1", "contentId": snap}
	review := map[string]any{"factId": fact, "decision": "release", "bodyHash": digest}
	attach := map[string]any{"name": "claude", "workspace": "claude"}
	of := func(op, arg string, base map[string]any, a m8Arg) m8Arg {
		a.op, a.arg, a.base = op, arg, base
		return a
	}
	return []m8Arg{
		of("bus.task.send", "to", send, agents),
		of("bus.task.send", "message", send, messages),
		of("bus.task.send", "cli", send, m8Arg{good: []any{"claude", "codex", "opencode"}, bad: []any{"", "gemini", "Claude"}}),
		of("bus.task.send", "deadline", send, m8Arg{good: []any{1000000000000, 4102444800000}, bad: []any{999999999999, 4102444800001}}),
		of("bus.task.send", "asks", send, m8Arg{good: []any{0, 10}, bad: []any{-1, 11}}),
		of("bus.task.get", "taskId", nil, tasks),
		of("bus.task.get", "raise", map[string]any{"taskId": task}, raises),
		of("bus.task.get", "waitMs", map[string]any{"taskId": task}, waits),
		of("bus.task.update", "taskId", update, tasks),
		of("bus.task.update", "state", update, m8Arg{good: []any{"TASK_STATE_WORKING", "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_COMPLETED", "TASK_STATE_FAILED"},
			bad: []any{"", "TASK_STATE_SUBMITTED", "TASK_STATE_CANCELED", "TASK_STATE_REJECTED", "completed"}}),
		of("bus.task.update", "message", update, messages),
		of("bus.task.update", "artifacts", update, artifacts),
		of("bus.task.cancel", "taskId", nil, tasks),
		of("bus.message.send", "to", map[string]any{"parts": []any{busPart}}, agents),
		of("bus.message.send", "taskId", map[string]any{"to": "claude", "parts": []any{busPart}}, tasks),
		of("bus.message.send", "parts", map[string]any{"to": "claude"}, texts),
		of("bus.inbox.read", "raise", nil, raises),
		of("bus.inbox.read", "waitMs", nil, waits),
		of("bus.inbox.ack", "messageId", nil, m8Arg{good: []any{msg}, bad: []any{"", msg + "0", task}}),
		of("memory.read", "scope", nil, scopes),
		of("memory.read", "query", map[string]any{"scope": "procedural"}, m8Arg{good: []any{"", "port 8080", text(40 << 10)}}),
		of("memory.read", "raise", map[string]any{"scope": "procedural"}, raises),
		of("memory.write", "scope", write, scopes),
		of("memory.write", "title", write, m8Arg{good: []any{"t", text(200), strings.Repeat("\u00e9", 100)},
			bad: []any{"", text(201), strings.Repeat("\u00e9", 101)}}), // bytes, not characters
		of("memory.write", "body", write, m8Arg{good: []any{"", text(MaxBody + 1)}}), // too long is CAP_REACHED{body_bytes}, by the handler (#34)
		of("memory.write", "ttlDays", write, m8Arg{good: []any{1, 3650}, bad: []any{0, 3651}}),
		of("memory.forget", "factId", nil, facts),
		of("taint.clear", "subject", clearing, m8Arg{good: []any{"workspace:claude#1", "workspace:a" + name31 + "#999", "ref:claude/app_1:refs/heads/agent/claude/x",
			"ref:claude/app:refs/heads/_", branch(512)},
			bad: []any{"", "workspace:claude#0", "workspace:claude#01", "workspace:claude#1000", "workspace:Claude#1", branch(513),
				"ref:claude/app:refs/heads/a..b", "ref:claude/app:refs/heads/x.lock", "ref:claude/app:refs/heads/a b"}}),
		of("taint.clear", "contentId", clearing, m8Arg{good: []any{snap, strings.Repeat("a", 40), strings.Repeat("a", 64)},
			bad: []any{"", snap + "0", strings.Repeat("a", 39), strings.Repeat("a", 41), strings.Repeat("a", 63), strings.Repeat("a", 65)}}),
		of("memory.review", "factId", review, facts),
		of("memory.review", "decision", review, m8Arg{good: []any{"release", "reject"}, bad: []any{"", "approve", "Release"}}),
		of("memory.review", "bodyHash", review, m8Arg{good: []any{digest}, bad: []any{"", digest[1:], digest + "0"}}),
		of("memory.purge", "factId", nil, facts),
		of("agent.attach", "ackDependencyChanges", attach, m8Arg{good: []any{digest}, bad: []any{"", digest[1:], digest + "0"}}),
	}
}

// m8Arg is one arg of op with good and bad values; base has the op's other args. expect is what a refusal says of the arg
// where that is not valid: another type.
type m8Arg struct {
	op, arg, expect string
	base            map[string]any
	good, bad       []any
}

// args are op's args with v for the arg.
func (a m8Arg) args(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(with(a.base, a.arg, v))
	return b.Bytes()
}

// TestMilestone8Args: each arg takes its good values, and refuses a bad one at its own pointer without ever naming it. The
// schema that a tool's caller sees says the same, but for the limits it can't hold, which its description has.
func TestMilestone8Args(t *testing.T) {
	var doc struct{ Args map[string]map[string]any }
	b, err := os.ReadFile(filepath.Join(genDir, SchemaFile))
	if err != nil || json.Unmarshal(b, &doc) != nil {
		t.Fatal(err)
	}
	schema := func(op string, args []byte) string {
		var v any
		json.Unmarshal(args, &v)
		return schemaErr(doc.Args[op], v, "")
	}
	covered := map[string]bool{}
	for _, a := range m8Args() {
		o := mustOp(a.op)
		covered[a.op+" "+a.arg] = true
		for _, v := range a.good {
			args := a.args(v)
			if _, e := o.ValidateArgs(args); e != nil {
				t.Errorf("%s %s: refuses %.80s: %v", a.op, a.arg, args, e)
			}
			if e := schema(a.op, args); e != "" {
				t.Errorf("%s %s: its schema refuses %.80s at %s", a.op, a.arg, args, e)
			}
		}
		for _, v := range a.bad {
			args, expect := a.args(v), cmp.Or(a.expect, "valid")
			if n, ok := v.(int); ok && n < 0 {
				expect = "integer" // no arg is a negative number (#342)
			}
			_, e := o.ValidateArgs(args)
			if e == nil || e.Field != "/"+a.arg || e.Expect != expect {
				t.Errorf("%s %s: %.80s: %v, want /%s: expected %s", a.op, a.arg, args, e, a.arg, expect)
				continue
			}
			for _, by := range []string{"gate", "floor"} {
				d := e.Denial(a.op, by)
				id := d.ID
				d.ID = ""
				if val, _ := json.Marshal(v); len(val) > 2 && bytes.Contains(d.JSON(), bytes.Trim(val, `"`)) {
					t.Errorf("%s %s: the denial names the value: %s", a.op, a.arg, d.JSON())
				}
				if d.ID = id; o.AgentCallable() {
					if got, _, ok := CheckDenial(a.op, args, Sent{}, d.JSON()); !ok || got.Subject == nil || got.Subject.Pointer != "/"+a.arg {
						t.Errorf("%s %s: the in-task check refuses %s", a.op, a.arg, d.JSON())
					}
				}
			}
			// what a schema can't say: a depth, a length in bytes and not in characters, or in bytes of JSON, a branch's rules
			s := string(args)
			if schema(a.op, args) == "" && !strings.Contains(s, "[[[") && !strings.Contains(s, "\u00e9") && !strings.Contains(s, "<<<<") &&
				!strings.Contains(s, "..") && !strings.Contains(s, ".lock") {
				t.Errorf("%s %s: its schema passes %.80s", a.op, a.arg, args)
			}
		}
	}
	// every arg of the bus, of shared memory and of a clear is in the table, but the ones their own issues give a kind
	for _, o := range Registry {
		if !strings.HasPrefix(o.Name, "bus.") && !strings.HasPrefix(o.Name, "memory.") && o.Name != "taint.clear" {
			continue
		}
		for _, f := range o.Args {
			if !covered[o.Name+" "+f.Name] && !o.Hidden {
				t.Errorf("%s: no test has values of %s", o.Name, f.Name)
			}
		}
	}
}

// m8Results are a whole result of each op of the bus and of shared memory (#949), with every key it may have, and how the
// in-task check takes a reply with it.
func m8Results() map[string]map[string]any {
	return map[string]map[string]any{
		"bus.agents.list":  {"agents": []any{map[string]any{"name": "claude"}}},
		"bus.inbox.ack":    {},
		"bus.inbox.read":   {"messages": []any{busReceived}},
		"bus.message.send": {"messageId": ids.New(ids.Message)},
		"bus.task.cancel":  {"state": "TASK_STATE_CANCELED"},
		"bus.task.get":     {"task": busTaskReply},
		"bus.task.send":    {"taskId": ids.New(ids.Task), "deadline": json.Number("1766600000000")},
		"bus.task.update":  {"state": "TASK_STATE_COMPLETED"},
		"memory.forget":    {},
		"memory.read":      {"facts": []any{memoryFact}, "more": true, "queryCut": true},
		"memory.write":     {"id": ids.New(ids.Fact), "state": "active", "bound": false},
	}
}

func reply(result any) []byte {
	b, _ := json.Marshal(map[string]any{"opId": "", "result": result})
	return b
}

// TestMilestone8Results: a whole reply passes the in-task check unchanged, also at its limits, and one with an unknown
// key, a wrong value, a list one over its limit or a metadata key of agentbox's own is BROKER_UNAVAILABLE{gate}.
func TestMilestone8Results(t *testing.T) {
	passes := func(op, what string, result any) {
		t.Helper()
		in := reply(result)
		if out, _, w, ok := CheckResult(op, in); !ok || !bytes.Equal(out, in) || w != "" {
			t.Errorf("%s: %s: %v, %d bytes of %d come back", op, what, ok, len(out), len(in))
		}
	}
	refused := func(op, what string, result any) {
		t.Helper()
		out, d, w, ok := CheckResult(op, reply(result))
		if ok || out != nil || d.Code != "BROKER_UNAVAILABLE" || d.What != "gate" || d.By != "forwarder" || !strings.HasSuffix(w, " malformed") {
			t.Errorf("%s: %s: %v %s, witness %q", op, what, ok, d.JSON(), w)
		}
	}
	text := func(n int) string { return strings.Repeat("t", n) }
	n := func(s string) json.Number { return json.Number(s) }

	// the keys that may be missing, and the lists with their limits: 0 for none of its own
	optional := regexp.MustCompile(`^/(task/artifacts|task/status/message|task/artifacts/0/(name|description)|facts/0/expiresAt|more|queryCut|` +
		`task/metadata/agentbox\.dev/provenance/v1/(executor|reason|tainted|withheld)|(task/status/message|messages/0/message|task/artifacts/0)(/parts/0)?/metadata)$`)
	limits := map[string]int{"/task/status/message/parts": 16, "/task/artifacts": 0, "/task/artifacts/0/parts": 16, "/messages": 512,
		"/messages/0/message/parts": 16, "/task/metadata/agentbox.dev/provenance/v1/chain": 6, "/agents": 999, "/facts": 40}
	// values one step outside each text and number, by key; any other string is wrong with one more character in front
	outside := map[string][]any{"text": {text(MaxText + 1)}, "name": {text(MaxName + 1)}, "description": {text(MaxDescription + 1)},
		"title": {"", text(MaxTitle + 1)}, "body": {text(MaxBody + 1)}, "deadline": {n("999999999999"), n("4102444800001")},
		"at": {n("999999999999"), n("4102444800001")}, "createdAt": {n("999999999999")}, "expiresAt": {n("4102444800001")},
		"timestamp": {"2026-12-24T19:00:00Z", "2026-12-24T19:00:00.000+00:00", "2026-02-30T19:00:00.000Z", "2026-12-24T24:00:00.000Z"},
		"reason":    {"ab", "a" + text(31), "Budget"}, "artifactId": {"", text(65), "a b"}}
	// and the first and the last one inside; an agent's name has a kind of its own
	inside := map[string][]any{"text": {"", text(MaxText)}, "name": {"", text(MaxName)}, "description": {"", text(MaxDescription)},
		"title": {"t", text(MaxTitle)}, "body": {"", text(MaxBody)}, "deadline": {n("1000000000000"), n("4102444800000")},
		"at": {n("1000000000000"), n("4102444800000")}, "createdAt": {n("1000000000000"), n("4102444800000")},
		"expiresAt": {n("1000000000000"), n("4102444800000")}, "reason": {"abc", "a" + text(30)}, "artifactId": {"a", text(64)}}
	free, seen := regexp.MustCompile(`/metadata/k$`), map[string]bool{}
	for op, whole := range m8Results() {
		passes(op, "a whole reply", whole)
		refused(op, "an unknown result", with(whole, "x", 1))
		walk(whole, "", func(at string, x any, set func(any) any) {
			if at == "" || free.MatchString(at) {
				return
			}
			key := at[strings.LastIndex(at, "/")+1:]
			for _, v := range outside[key] {
				refused(op, fmt.Sprintf("%s = %.40v", at, v), set(v))
			}
			for _, v := range inside[key] {
				if at != "/agents/0/name" {
					passes(op, fmt.Sprintf("%s = %.40v", at, v), set(v))
				}
			}
			switch v := x.(type) {
			case map[string]any:
				refused(op, at+" is no object", set("x"))
				if _, ok := v["k"]; ok { // free metadata
					passes(op, at+" at its limits", set(metaOf(MaxMetadata)))
					passes(op, at+" with 4 levels", set(deep(MaxMetadataDepth)))
					refused(op, at+" over its limit", set(metaOf(MaxMetadata+1)))
					refused(op, at+" with 5 levels", set(deep(MaxMetadataDepth+1)))
					refused(op, at+" with a key of agentbox", set(with(v, "agentbox.dev/provenance/v1", 1)))
					refused(op, at+" with one inside", set(with(v, "k", []any{map[string]any{"agentbox.dev/x": 1}})))
					return
				}
				refused(op, at+" with an unknown key", set(with(v, "x", 1)))
				refused(op, at+" with a foreign key of agentbox", set(with(v, "agentbox.dev/x", 1)))
				for k := range v {
					if optional.MatchString(at + "/" + k) {
						passes(op, at+" without "+k, set(without(v, k)))
					} else {
						refused(op, at+" without "+k, set(without(v, k)))
					}
				}
			case []any:
				hi, ok := limits[at]
				if !ok {
					t.Errorf("%s: no limit of %s here", op, at)
				}
				seen[at] = true
				refused(op, at+" is no list", set("x"))
				if hi == 0 { // only the store limits it (#33), at MaxBusTask: 12,000 of the smallest artifacts take about as much
					passes(op, at+" with no item", set([]any{}))
					small := map[string]any{"artifactId": "a", "parts": []any{map[string]any{"text": ""}}}
					passes(op, at+" with 12,000 items", set(slices.Repeat([]any{small}, 12000)))
					return
				}
				passes(op, at+" at its limit", set(slices.Repeat(v[:1], hi)))
				refused(op, at+" one over its limit", set(slices.Repeat(v[:1], hi+1)))
				if key == "parts" || key == "chain" {
					refused(op, at+" with no item", set([]any{}))
				} else {
					passes(op, at+" with no item", set([]any{}))
				}
			case string:
				refused(op, at+" is a number", set(1))
				if !regexp.MustCompile(`/(text|description|title|body|artifacts/0/name)$`).MatchString(at) {
					refused(op, at+" with one more character", set("~"+v))
				}
			case json.Number:
				refused(op, at+" is a string", set(v.String()))
			case bool:
				refused(op, at+" is a string", set("true"))
			}
		})
	}
	if len(seen) != len(limits) {
		t.Errorf("lists seen %v, want %v", slices.Sorted(maps.Keys(seen)), slices.Sorted(maps.Keys(limits)))
	}

	// the largest replies that a store may make: a limit that is too low shows only here
	long := map[string]any{"text": text(MaxText), "metadata": busMeta}
	// a bus task whose last artifact has a text of last bytes, and the bytes of its message and artifacts, as #33 counts them
	busTaskOf := func(last int) (map[string]any, int) {
		message := with(busStored, "parts", []any{long})
		artifacts := append(slices.Repeat([]any{with(busArtifact, "parts", []any{long})}, 6), with(busArtifact, "parts", []any{map[string]any{"text": text(last)}}))
		m, _ := json.Marshal(message)
		a, _ := json.Marshal(artifacts)
		return with(with(busTaskReply, "status", with(busTaskReply["status"].(map[string]any), "message", message)), "artifacts", artifacts), len(m) + len(a)
	}
	_, rest := busTaskOf(0)
	big, size := busTaskOf(MaxBusTask - rest)
	if size != MaxBusTask {
		t.Fatalf("a bus task of %d bytes, want %d", size, MaxBusTask)
	}
	passes("bus.task.get", "MaxBusTask bytes of texts", map[string]any{"task": big})
	msgs := slices.Repeat([]any{with(busReceived, "message", with(busStored, "parts", []any{map[string]any{"text": text(500)}}))}, MaxMessages)
	msgs[0] = with(busReceived, "message", with(busStored, "parts", []any{long}))
	passes("bus.inbox.read", "512 messages", map[string]any{"messages": msgs})
	fact := with(with(memoryFact, "body", text(MaxBody)), "title", text(MaxTitle))
	passes("memory.read", "40 facts of 16 KiB", map[string]any{"facts": slices.Repeat([]any{fact}, MaxFacts), "more": true})
	passes("bus.agents.list", "999 agents", map[string]any{"agents": slices.Repeat([]any{map[string]any{"name": "a" + strings.Repeat("b", 31)}}, MaxAgents)})
	// text of any kind comes through as it is, and nothing in it can end the JSON
	odd := "\x1b[2J\u202e\u2028</script>\"}\\\x00"
	passes("memory.read", "odd text", map[string]any{"facts": []any{with(with(memoryFact, "body", odd), "title", odd)}})
}

// TestMilestone8Codes (X-G2, #949): each op of the bus and of shared memory declares exactly the codes it can get back, and
// a denial of each, with each reason it uses, passes the in-task check. UNKNOWN_OP is none of them since each has its handler
// (#967), so that answer is forged. Deny puts a code's first sender in place of one that isn't its own, so the sender is read
// from the denial.
func TestMilestone8Codes(t *testing.T) {
	type row struct {
		by   string // who sends it for this op
		what []string
	}
	every := map[string]row{"INVALID_ARGS": {by: "gate"}, "TASK_ENDED": {by: "gate"}, "CAP_REACHED": {"gate", []string{"body_bytes"}},
		"DENIED_POLICY": {by: "cedar"}, "POLICY_ERROR": {by: "cedar"}, "BROKER_UNAVAILABLE": {"forwarder", []string{"gate"}}}
	rootd := map[string]row{"NOT_FOUND_OR_NOT_OWNED": {by: "cedar"}, "BUS_REFUSED": {"floor", []string{"hop", "children", "cycle", "deadline", "parent_ended"}},
		"BUSY": {by: "floor"}, "FLOOR_NEVER": {"floor", []string{"never_available"}}, "EFFECT_FAILED": {by: "floor"}}
	notOwned, audit, caps := row{by: "gate"}, row{by: "gate"}, row{"gate", []string{"bus_messages", "artifacts", "body_bytes"}}
	for op, own := range map[string]map[string]row{
		"bus.agents.list": rootd,
		"bus.task.send": {"NOT_FOUND_OR_NOT_OWNED": {by: "cedar"}, "BUS_REFUSED": rootd["BUS_REFUSED"], "BUSY": {by: "floor"},
			"FLOOR_NEVER": rootd["FLOOR_NEVER"], "EFFECT_FAILED": {by: "floor"}, "AUDIT_UNAVAILABLE": {by: "floor"},
			"ASK_CAP": {"floor", []string{"task_budget"}}, "CAP_REACHED": {"floor", []string{"bus_messages", "artifacts"}}, "EXFIL_CANARY": {by: "floor"}},
		"bus.task.get":     {"NOT_FOUND_OR_NOT_OWNED": notOwned, "AUDIT_UNAVAILABLE": audit},
		"bus.task.update":  {"NOT_FOUND_OR_NOT_OWNED": notOwned, "AUDIT_UNAVAILABLE": audit, "CAP_REACHED": caps, "EXFIL_CANARY": {by: "gate"}},
		"bus.message.send": {"NOT_FOUND_OR_NOT_OWNED": notOwned, "AUDIT_UNAVAILABLE": audit, "CAP_REACHED": caps, "EXFIL_CANARY": {by: "gate"}},
		"bus.task.cancel":  {"NOT_FOUND_OR_NOT_OWNED": notOwned, "BUS_REFUSED": {"gate", []string{"not_cancelable"}}},
		"bus.inbox.read":   {"AUDIT_UNAVAILABLE": audit},
		"bus.inbox.ack":    {"NOT_FOUND_OR_NOT_OWNED": notOwned},
		"memory.read":      {"NOT_FOUND_OR_NOT_OWNED": notOwned, "AUDIT_UNAVAILABLE": audit},
		"memory.forget":    {"NOT_FOUND_OR_NOT_OWNED": notOwned, "AUDIT_UNAVAILABLE": audit},
		"memory.write": {"MEMORY_QUARANTINED": {by: "gate"}, "EXFIL_CANARY": {by: "gate"},
			"CAP_REACHED": {"gate", []string{"memory_writes_task", "memory_rows", "memory_bytes", "body_bytes"}}},
	} {
		want := maps.Clone(every)
		maps.Copy(want, own)
		o := mustOp(op)
		if got := slices.Sorted(slices.Values(o.Codes)); !slices.Equal(got, slices.Sorted(maps.Keys(want))) {
			t.Errorf("%s declares %v, want %v", op, got, slices.Sorted(maps.Keys(want)))
		}
		for _, named := range []string{"", op} {
			forged := Deny(UnknownOp, "", Slots{Op: named, By: "gate"})
			if got, line, ok := CheckDenial(op, []byte(`{}`), Sent{}, forged.JSON()); ok || got.Code != "BROKER_UNAVAILABLE" || got.What != "gate" || line != WitnessMalformed(got) {
				t.Errorf("%s: UNKNOWN_OP that names %q passes as %s, witness %q", op, named, got.JSON(), line)
			}
		}
		for code, r := range want {
			c, ok := LookupCode(code)
			if !ok {
				t.Fatalf("%s: no code %s", op, code)
			}
			if r.what == nil {
				r.what = []string{""}
			}
			for _, what := range r.what {
				limit := int64(1)
				s := Slots{Op: op, By: r.by, Limit: &limit}
				if code == "INVALID_ARGS" {
					s.Subject, s.Expect = Subject{Pointer: "/" + argOf(o)}, "valid"
				}
				d := Deny(c, what, s)
				got, _, ok := CheckDenial(op, []byte(`{}`), Sent{}, d.JSON())
				if !ok || got.By != r.by || got.What != what || got.Code != code {
					t.Errorf("%s: %s{%s} by %s: %v %s", op, code, what, r.by, ok, d.JSON())
				}
			}
		}
	}

	// who may send the two codes that got a sender: the first one stands in for a sender that isn't listed, so it stays
	for code, want := range map[string]string{"BUS_REFUSED": "gate cedar floor", "AUDIT_UNAVAILABLE": "floor proxy keys git gate"} {
		if by := strings.Join(codeDefs[code].By, " "); by != want {
			t.Errorf("%s comes from %q, want %q", code, by, want)
		}
	}
	// a sender that a code doesn't list is swapped for its first one, without an error
	if by := Deny(Busy, "", Slots{Op: "memory.write", By: "gate"}).By; by != "floor" {
		t.Errorf("BUSY by gate comes out by %s: is gate one of its senders now?", by)
	}
	if m := Deny(BusRefused, "not_cancelable", Slots{Op: "bus.task.cancel", By: "gate"}).Msg; m != "bus.task.cancel: TaskNotCancelableError: the task has ended." {
		t.Errorf("not_cancelable says %q", m)
	}
	// EGRESS_NOT_ALLOWLISTED{chain} answers a CONNECT, so no op declares it: its strict parse and its header keep the what
	d := Deny(EgressNotAllowlisted, "chain", Slots{Op: "net.connect", By: "proxy", Subject: Subject{Host: "x.example", Port: 443}})
	if p, err := ParseDenial(d.JSON()); err != nil || p.What != "chain" || p.Next != Stop || p.By != "proxy" || len(p.Remedy) != 1 || p.Remedy[0].Kind != RemNone ||
		p.Msg != "An agent above this task may not reach this host:port, so this task may not either." {
		t.Errorf("EGRESS_NOT_ALLOWLISTED{chain}: %v %s", err, d.JSON())
	}
	if c, h, ok := ParseDenialHeader(DenialHeader(d)); !ok || c != EgressNotAllowlisted || h.What != "chain" || h.Next != Stop {
		t.Errorf("EGRESS_NOT_ALLOWLISTED{chain}'s header: %v %+v", ok, h)
	}
}

// argOf is an arg of o, for a refusal that names one; an op with no args is refused at a field it doesn't have.
func argOf(o Op) string {
	if len(o.Args) == 0 {
		return "~x"
	}
	return o.Args[0].Name
}

// TestMilestone8Hidden: the four ops that a later issue builds are on no agent's tool list. Everything else about them
// stays: their args, their codes, their Cedar actions, and that an agent may call one, which the gate or rootd refuses.
func TestMilestone8Hidden(t *testing.T) {
	cedar, err := os.ReadFile(filepath.Join(genDir, CedarFile))
	if err != nil {
		t.Fatal(err)
	}
	var tools struct{ Tools []struct{ Name string } }
	b, err := os.ReadFile(filepath.Join(genDir, MCPFile))
	if err != nil || json.Unmarshal(b, &tools) != nil {
		t.Fatal(err)
	}
	if len(tools.Tools) != 44 || len(toolOps(Registry)) != 44 {
		t.Errorf("%d tools in %s, %d in the registry, want 44", len(tools.Tools), MCPFile, len(toolOps(Registry)))
	}
	lease := "CAP_REACHED INVALID_ARGS TASK_ENDED UNKNOWN_OP"
	for op, want := range map[string]struct{ args, codes string }{
		"bus.task.claim": {"taskId string", "BROKER_UNAVAILABLE BUSY BUS_REFUSED CAP_REACHED DENIED_POLICY EFFECT_FAILED FLOOR_NEVER INVALID_ARGS " +
			"NOT_FOUND_OR_NOT_OWNED POLICY_ERROR TASK_ENDED"},
		"bus.lease.acquire":   {"resource string, ttlMs integer", lease},
		"bus.lease.heartbeat": {"resource string, epoch integer, ttlMs integer", lease},
		"bus.lease.release":   {"resource string, epoch integer", lease},
	} {
		o := mustOp(op)
		var args []string
		for _, f := range o.Args {
			args = append(args, f.Name+" "+f.Type)
			if f.Opt || f.Kind != "" {
				t.Errorf("%s: %s is optional or has a kind: %+v", op, f.Name, f)
			}
		}
		if got := strings.Join(args, ", "); !o.Hidden || !o.AgentCallable() || got != want.args {
			t.Errorf("%s: hidden %v, callable %v, args %q, want %q", op, o.Hidden, o.AgentCallable(), got, want.args)
		}
		if got := strings.Join(slices.Sorted(slices.Values(o.Codes)), " "); got != want.codes {
			t.Errorf("%s declares %s, want %s", op, got, want.codes)
		}
		if !bytes.Contains(cedar, []byte(`action "`+op+`" in [Coordination]`)) {
			t.Errorf("%s has no action %s", CedarFile, op)
		}
		for _, tl := range tools.Tools {
			if tl.Name == op {
				t.Errorf("%s is on the tool list", op)
			}
		}
	}
}

// TestMilestone8ToolTexts pins what an agent reads about the bus and memory, in the file that the gate and agentbox mcp
// serve its tools from (#949).
func TestMilestone8ToolTexts(t *testing.T) {
	want := map[string]string{
		"bus.agents.list": "Never asks a human. List the names of the agents on this box.",
		"bus.inbox.ack":   "Never asks a human. Acknowledge a message in your inbox.",
		"bus.inbox.read": "Never asks a human. Read your inbox. The oldest messages without an acknowledgement come first, and bus.inbox.ack makes room " +
			"for the next ones. waitMs waits for a change. Tainted messages taint this task first, so a clean task gets no message of a tainted one " +
			"unless it passes raise: true.",
		"bus.message.send": "Never asks a human. Send a message to an agent linked to you by a live task.",
		"bus.task.cancel":  "Never asks a human. Cancel a task you originated.",
		"bus.task.get": "Never asks a human. Get a task you execute or originated. waitMs waits for a change. To wait longer than one call can, run " +
			"agentbox bus wait <task id> in the shell. A task you sent stops when yours ends. A tainted child result taints this task first, so a " +
			"clean task skips it unless it passes raise: true: a finished task with no text may need that.",
		"bus.task.send": "Never asks a human. Send a task to an agent. It sees only this message, not your files or repositories. For a review of " +
			"your code, send to your own agent, which works in the same workspace, with another cli for a second opinion. The task stops when yours " +
			"ends. To wait for it longer than one call of bus.task.get can, run agentbox bus wait <task id> in the shell.",
		"bus.task.update": "Never asks a human. Update your own task: its state, with a message or artifacts. It is only for a task that another " +
			"task sent. TASK_STATE_COMPLETED and TASK_STATE_FAILED end your task at once.",
		"memory.forget": "Never asks a human. Forget a fact you could read now. A forget is refused where policy would ask.",
		"memory.read": "Never asks a human. Read facts from a memory scope. A query finds whole words only. Tainted facts taint this task first, so a " +
			"clean task skips them unless it passes raise: true.",
		"memory.write": "Never uses your task's ask budget; a tainted or shared-scope write may be quarantined until a human reviews it. Write a fact " +
			"to a memory scope. It expires after 180 days unless ttlDays gives another time.",
	}
	var tools struct {
		Tools []struct{ Name, Description string }
	}
	b, err := os.ReadFile(filepath.Join(genDir, MCPFile))
	if err != nil || json.Unmarshal(b, &tools) != nil {
		t.Fatal(err)
	}
	for _, tl := range tools.Tools {
		if !strings.HasPrefix(tl.Name, "bus.") && !strings.HasPrefix(tl.Name, "memory.") {
			continue
		}
		if tl.Description != want[tl.Name] {
			t.Errorf("%s says\n     %s\nwant %s", tl.Name, tl.Description, want[tl.Name])
		}
		delete(want, tl.Name)
	}
	if len(want) > 0 {
		t.Errorf("no tool %v", slices.Sorted(maps.Keys(want)))
	}
	if s := fmt.Sprintf("after %d days", DefaultTTLDays); !strings.Contains(mustOp("memory.write").Desc, s) {
		t.Errorf("memory.write doesn't say %q", s)
	}
}
