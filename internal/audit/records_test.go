package audit

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// #736: each milestone 7 ALERT reason comes from rootd only, with exactly its keys: another producer is NOT_ALLOWED,
// with a journal line, and a key missing, added or in another case is BAD_RECORD. An earlier reason keeps its
// producers.
func TestAlertReasons(t *testing.T) {
	b := newBox(t)
	var logged []string
	b.s.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	if len(alertKeys) != 18 {
		t.Fatalf("%d milestone 7 ALERT reasons, want 18", len(alertKeys))
	}
	rec := func(reason string, keys []string) string {
		m := map[string]any{"type": "ALERT", "reason": reason}
		for i, k := range keys {
			m[k] = map[bool]any{true: "x", false: i}[i%2 == 0]
		}
		r, _ := json.Marshal(m)
		return string(r)
	}
	for _, reason := range slices.Sorted(maps.Keys(alertKeys)) {
		keys := alertKeys[reason]
		b.ok(rootdProducer, rec(reason, keys))
		for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
			n := len(logged)
			b.nack(p, rec(reason, keys), CodeNotAllowed)
			if len(logged) == n || !strings.Contains(logged[len(logged)-1], "comes only from rootd") {
				t.Errorf("ALERT %s from %s: refused with no journal line", reason, p)
			}
		}
		b.nack(rootdProducer, rec(reason, append(slices.Clone(keys), "extra")), CodeBadRecord)
		if len(keys) > 0 {
			b.nack(rootdProducer, rec(reason, keys[1:]), CodeBadRecord)
			b.nack(rootdProducer, rec(reason, append(slices.Clone(keys[1:]), strings.ToUpper(keys[0][:1])+keys[0][1:])), CodeBadRecord)
		}
	}
	// os_update_held's own reason is why: a second reason key would repeat the record's
	b.nack(rootdProducer, `{"type":"ALERT","reason":"os_update_held","held":["hello"],"closureHash":"x","reason":"disk"}`, CodeBadRecord)
	b.ok("keys", `{"type":"ALERT","source":"keys","reason":"reflect","task":"task:T1","agent":"a","where":"body"}`)
	if n := len(b.reasons("ALERT")); n != len(alertKeys)+1 {
		t.Errorf("%d ALERT records in the log, want %d", n, len(alertKeys)+1)
	}
	b.verify()
}

// #736, w3-auditd's CONNECT check: an app's tunnel is a CONNECT record {app, owner, host, port, class: untrusted} from
// the proxy only. It raises no taint row: an app is no taint subject.
func TestConnectRecord(t *testing.T) {
	b := newBox(t)
	const good = `{"type":"CONNECT","app":7,"owner":"claude#3","host":"api.example.com","port":443,"class":"untrusted"}`
	rows := func() int {
		var n int
		if err := b.s.db.QueryRow("SELECT count(*) FROM taint").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := rows()
	b.ok("proxy", good)
	for _, p := range []string{rootdProducer, "agentboxd", "keys", "git"} {
		b.nack(p, good, CodeNotAllowed)
	}
	for _, bad := range []string{
		strings.Replace(good, `"untrusted"`, `"trusted"`, 1),
		strings.Replace(good, `"app":7`, `"app":0`, 1),
		strings.Replace(good, `"app":7`, `"app":1000`, 1),
		strings.Replace(good, `"app":7`, `"app":"7"`, 1),
		strings.Replace(good, `"claude#3"`, `"claude"`, 1),
		strings.Replace(good, `"claude#3"`, `"Claude#3"`, 1),
		strings.Replace(good, `"api.example.com"`, `"10.0.0.1"`, 1),
		strings.Replace(good, `"port":443`, `"port":0`, 1),
		strings.Replace(good, `"port":443`, `"port":443.5`, 1),
		strings.Replace(good, `,"class":"untrusted"`, ``, 1),
		strings.Replace(good, `}`, `,"task":"task:T1"}`, 1),
		strings.Replace(good, `"host"`, `"Host"`, 1),
	} {
		b.nack("proxy", bad, CodeBadRecord)
	}
	if n := rows(); n != before {
		t.Errorf("a CONNECT record raised taint: %d rows, %d before", n, before)
	}
	if n := len(b.reasons("CONNECT")); n != 1 {
		t.Errorf("%d CONNECT records in the log, want 1", n)
	}
	b.verify()
}

// #736: keys' local LLM record is ACKed, and NACKed when it says requestTainted: false for a task the ledger has
// tainted, by its own row or through a workspace it writes, so keys never serves a tainted task's request as a clean
// one's. A vendor record has no requestTainted and is not checked.
func TestLLMRequestTainted(t *testing.T) {
	b := newBox(t)
	clean, dirty, viaWS, ses := ids.New(ids.Task), ids.New(ids.Task), ids.New(ids.Task), ids.New(ids.Session)
	llm := func(task string, rt any) string {
		m := map[string]any{"type": "LLM", "task": task, "agent": "ga", "vendor": "local", "endpoint": "/v1/chat/completions", "model": "local"}
		if rt != nil {
			m["requestTainted"] = rt
		}
		r, _ := json.Marshal(m)
		return string(r)
	}
	b.ok("proxy", `{"type":"TAINT","subject":"task:`+dirty+`","source":"connect:example.com"}`)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","workspace":"workspace:ga#1","holder":"task:`+viaWS+`"}`)
	b.ok("proxy", `{"type":"TAINT","subject":"workspace:ga#1","source":"connect:example.com"}`)
	b.ok("keys", llm(clean, false))
	b.ok("keys", llm(ses, false))
	b.ok("keys", llm(dirty, true))
	b.ok("keys", llm(dirty, nil)) // a vendor request's record
	for _, task := range []string{dirty, viaWS} {
		if r := b.nack("keys", llm(task, false), CodeBadRecord); !strings.Contains(r.Detail, "ledger has tainted") {
			t.Errorf("%s: %+v", task, r)
		}
	}
	b.nack("keys", llm("task:T1", false), CodeBadRecord)
	b.nack("keys", llm(clean, "false"), CodeBadRecord)
	b.nack("keys", strings.Replace(llm(clean, false), "requestTainted", "RequestTainted", 1), CodeBadRecord)
	b.nack("proxy", llm(clean, false), CodeNotAllowed)
	if n := len(b.reasons("LLM")); n != 4 {
		t.Errorf("%d LLM records in the log, want 4", n)
	}
	b.verify()
}

// #949: auditd takes the INTENT and RESULT of each op of the bus and memory that agentboxd logs. A key that says how an op
// was approved is rootd's: with any of them the same INTENT is refused, and the reason names that key.
func TestAgentboxdOps(t *testing.T) {
	b := newBox(t)
	task, fact, text := ids.New(ids.Task), ids.New(ids.Fact), `{"sha256":"`+h1+`","len":40960}`
	const pending = "h, bound, sig, batch, batchH and policyId belong to a pending op's records"
	for _, c := range []struct{ name, args, outputs string }{
		{"bus.task.update", `{"taskId":"` + task + `","state":"TASK_STATE_COMPLETED","message":` + text + `,"artifacts":` + text + `}`,
			`{"state":"TASK_STATE_COMPLETED"}`},
		{"bus.task.cancel", `{"taskId":"` + task + `"}`, `{"state":"TASK_STATE_CANCELED"}`},
		{"bus.message.send", `{"to":"codex","taskId":"` + task + `","parts":` + text + `}`, `{"messageId":"` + ids.New(ids.Message) + `"}`},
		{"memory.write", `{"scope":"agent/claude","title":` + text + `,"body":` + text + `,"ttlDays":30}`, `{"id":"` + fact + `","state":"active","bound":true}`},
		{"memory.forget", `{"factId":"` + fact + `"}`, ``},
	} {
		epochs := `{"task:` + task + `":0}`
		if c.name == "bus.task.cancel" {
			epochs = `{}` // it goes out after the cancel, whatever the caller's taint is by then (#957)
		}
		intent := func(id, more string) string {
			return `{"type":"INTENT","opId":"` + id + `","name":"` + c.name + `","agent":"claude","task":"` + task + `","chain":["human","claude"],"args":` +
				c.args + `,"taintEpochs":` + epochs + more + `}`
		}
		for _, k := range []struct{ key, value, code, reason string }{
			{"origin", `"gate"`, CodeViolation, "origin is rootd's only"},
			{"signer", `"boxadmin:ssh"`, CodeViolation, "signer is rootd's only"},
			{"signer", `""`, CodeViolation, "signer is rootd's only"},
			{"signer", `null`, CodeViolation, "signer is rootd's only"},
			{"h", `"` + h1 + `"`, CodeBadRecord, pending},
			{"bound", `{"factId":"` + fact + `"}`, CodeBadRecord, pending},
			{"sig", `{"kind":"ssh","armored":"x"}`, CodeBadRecord, pending},
		} {
			if r := b.nack("agentboxd", intent(ids.New(ids.Op), `,"`+k.key+`":`+k.value), k.code); r.Detail != k.reason {
				t.Errorf("%s with %s: the reason is %q, want %q", c.name, k.key, r.Detail, k.reason)
			}
		}
		for _, status := range []string{"executed", "failed"} {
			id, out := ids.New(ids.Op), ""
			if status == "executed" && c.outputs != "" {
				out = `,"outputs":` + c.outputs
			}
			b.ok("agentboxd", intent(id, ""))
			b.ok("agentboxd", `{"type":"RESULT","opId":"`+id+`","name":"`+c.name+`","status":"`+status+`"`+out+`}`)
		}
	}
	b.ok(rootdProducer, `{"type":"INTENT","opId":"`+ids.New(ids.Op)+`","name":"agent.attach","origin":"admin","args":{"name":"claude",`+
		`"workspace":"/srv/ws/claude/app","ackControlChanges":"`+h1+`","ackDependencyChanges":"`+h2+`"}}`)
	b.verify()
}

// #949: what taints a task that reads the bus or shared memory. A text of another agent does at once, and a fact only when
// the fact itself is tainted. A read of a fact that the ledger has as clean gets no ACK (#292): agentboxd asks only for one
// that it has as tainted, and an ACK would let the text out to a reader that stays clean.
func TestAgentboxdTaints(t *testing.T) {
	b := newBox(t)
	subject := func(typ, id string) string { return typ + ":" + ids.New(id) }
	bus, memory, clean := subject("task", ids.Task), subject("task", ids.Task), subject("task", ids.Task)
	fact, tainted := subject("fact", ids.Fact), subject("fact", ids.Fact)
	b.ok("agentboxd", `{"type":"TAINT","subject":"`+bus+`","source":"bus:codex:`+ids.New(ids.Message)+`"}`)
	b.ok("agentboxd", `{"type":"TAINT","subject":"`+tainted+`","source":"`+bus+`"}`)
	b.ok("agentboxd", `{"type":"READ_INTENT","reader":"`+memory+`","source":"`+tainted+`"}`)
	if r := b.nack("agentboxd", `{"type":"READ_INTENT","reader":"`+clean+`","source":"`+fact+`"}`, CodeBadRecord); r.Detail != "READ_INTENT: the ledger has this fact as clean" {
		t.Errorf("a read of a clean fact: the reason is %q", r.Detail)
	}
	if n := len(b.reasons("READ_INTENT")); n != 1 {
		t.Errorf("%d READ_INTENT records in the log, want the tainted fact's alone", n)
	}
	for s, want := range map[string]bool{bus: true, tainted: true, memory: true, clean: false, fact: false} {
		if got := b.taint(s); got.Tainted != want {
			t.Errorf("%s: tainted %v, want %v", s, got.Tainted, want)
		}
	}
	b.clear("op-c", tainted) // from now on it is as clean as the other
	b.nack("agentboxd", `{"type":"READ_INTENT","reader":"`+clean+`","source":"`+tainted+`"}`, CodeBadRecord)
	b.verify()
}

// #949: a reply that left late and the metadata keys that agentboxd took out of a text are records with exactly their
// keys, each in its grammar. The log has each one, also two of the same text within a minute.
func TestExactRecords(t *testing.T) {
	b := newBox(t)
	b.gap = 0
	for _, c := range []struct {
		typ, reason string
		good        map[string]any
		bad         map[string][]any
	}{
		{"PAD_OVERRUN", "PAD_OVERRUN is {op, code, ms}, each in its grammar",
			map[string]any{"op": "bus.task.get", "code": "NOT_FOUND_OR_NOT_OWNED", "ms": 7},
			map[string][]any{"op": {"", "no.such.op", 7}, "code": {"", "LATE", 7}, "ms": {-1, 0.5, "7", nil}}},
		{"BUS_STRIP", "BUS_STRIP is {task, op, count}, each in its grammar",
			map[string]any{"task": ids.New(ids.Task), "op": "bus.task.update", "count": 1},
			map[string][]any{"task": {"", "task:T1", ids.New(ids.Message)}, "op": {"", "no.such.op", 7}, "count": {0, -1, 0.5, "1", nil}}},
	} {
		rec := func(change func(map[string]any)) string {
			m := maps.Clone(c.good)
			m["type"] = c.typ
			change(m)
			r, _ := json.Marshal(m)
			return string(r)
		}
		refused := func(rec string) {
			t.Helper()
			if r := b.nack("agentboxd", rec, CodeBadRecord); r.Detail != c.reason {
				t.Errorf("%s: the reason is %q, want %q", rec, r.Detail, c.reason)
			}
		}
		for k, vs := range c.bad {
			refused(rec(func(m map[string]any) { delete(m, k) }))
			if k != "task" { // a key of request: checkKeys names its case variant first
				refused(rec(func(m map[string]any) { delete(m, k); m[strings.ToUpper(k[:1])+k[1:]] = c.good[k] }))
			}
			for _, v := range vs {
				refused(rec(func(m map[string]any) { m[k] = v }))
			}
		}
		refused(rec(func(m map[string]any) { m["agent"] = "claude" }))
		for range 2 {
			b.ok("agentboxd", rec(func(map[string]any) {}))
		}
		if n := len(b.reasons(c.typ)); n != 2 {
			t.Errorf("%d %s records in the log, want 2", n, c.typ)
		}
	}
	b.ok("agentboxd", `{"type":"PAD_OVERRUN","op":"bus.task.get","code":"ok","ms":0}`) // a reply that is no denial
	b.verify()
}

// #949: a text of 40 KiB fits each arg that is hashed now, and the log has its length and SHA-256 and no part of the
// text itself. The text as it is, or a keep text over 1 KiB, stays refused.
func TestLogHoldsNoText(t *testing.T) {
	b := newBox(t)
	b.gap = 0
	const marker = "zqxwvyjkz" // no three letters of it stand in a key, an id or a hash
	text := strings.Repeat("t", 20<<10) + marker + strings.Repeat("t", 20<<10)
	parts, task := []any{map[string]any{"text": text}}, ids.New(ids.Task)
	message := map[string]any{"parts": parts}
	for _, c := range []struct {
		op, arg string
		args    map[string]any
	}{
		{"bus.task.send", "message", map[string]any{"to": "codex", "message": message}},
		{"bus.message.send", "parts", map[string]any{"to": "codex", "parts": parts}},
		{"bus.task.update", "message", map[string]any{"taskId": task, "state": "TASK_STATE_WORKING", "message": message}},
		{"bus.task.update", "artifacts", map[string]any{"taskId": task, "state": "TASK_STATE_WORKING", "artifacts": []any{message}}},
		{"procedural.set", "body", map[string]any{"body": text}},
		{"memory.read", "query", map[string]any{"scope": "procedural", "query": text}}, // it has no INTENT: agentboxd only reads
	} {
		o, _ := ops.Lookup(c.op)
		raw, _ := json.Marshal(c.args)
		args, bad := o.ValidateArgs(raw)
		if bad != nil {
			t.Errorf("%s refuses a text of 40 KiB: %v", c.op, bad)
			continue
		}
		if c.op == "memory.read" {
			continue
		}
		from := map[bool]string{true: rootdProducer, false: "agentboxd"}[o.Rootd || o.Class == ops.Admin]
		id := ids.New(ids.Op)
		rec := func(args any) string {
			r, _ := json.Marshal(map[string]any{"type": "INTENT", "opId": id, "name": c.op, "args": args})
			return string(r)
		}
		plain := b.nack(from, rec(c.args), CodeBadRecord)
		if !strings.Contains(plain.Detail, "keep-class string over 1024 bytes") {
			t.Errorf("%s with the text itself: %+v", c.op, plain)
		}
		a, _ := json.Marshal(c.args[c.arg])
		var same any // the arg in its own shape, with a text that fits a keep-class string
		json.Unmarshal([]byte(strings.ReplaceAll(string(a), text, "look")), &same)
		for _, v := range []any{"look", same} {
			short := ops.Classify(o.Args, args)
			short[c.arg] = v
			if r := b.nack(from, rec(short), CodeBadRecord); r.Detail != "/args/"+c.arg+": hash-class field not in {sha256, len} form" {
				t.Errorf("%s with a short text itself, %v: %+v", c.op, v, r)
			}
		}
		b.ok(from, rec(ops.Classify(o.Args, args)))
		want := []byte(text)
		if c.arg != "body" {
			want, _ = json.Marshal(c.args[c.arg])
		}
		intent := `"opId":"` + id + `"`
		line := ""
		for _, l := range strings.Split(b.chain(), "\n") {
			if strings.Contains(l, intent) {
				line = l
			}
		}
		if hashed := fmt.Sprintf(`"%s":{"len":%d,"sha256":"%x"}`, c.arg, len(want), sha256.Sum256(want)); !strings.Contains(line, hashed) {
			t.Errorf("%s: the log's INTENT %q has no %s", c.op, line, hashed)
		}
	}
	for i := range len(marker) - 2 {
		if part := marker[i : i+3]; strings.Contains(b.chain(), part) {
			t.Errorf("the log has %q, a part of the marker word", part)
		}
	}
	b.verify()
}
