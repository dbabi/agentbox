package gate

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/canary"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/taskrun"
)

func quietLog(f *testing.F) {
	log.SetOutput(io.Discard)
	f.Cleanup(func() { log.SetOutput(os.Stderr) })
}

// FuzzCall is a task's request line on its gate socket and rootd's reply line (issue #10). The reply is one JSON-RPC
// object; a refusal carries an agentbox-denial/v1 that passes the in-task check for that request; only an
// agent-callable, rootd-run op reaches rootd, with the socket's provenance and Cedar's object under the set in force
// (#348): a Deny only for a Safe, live or os op, with its denial by cedar, and args that fail the registry schema or a
// line past its cap only for those ops, with outcome run (#615), each with the line's length. Only an ask.quote carries
// itemsCedar, one outcome for each item it prices (#356), and only an ask.batch membersCedar, one for each member (#357).
// Each line finds T1's row open (#950). Only a task.result ends it: with a result that is valid JSON and at most 20
// denials of five fields, and one task.stop of the task itself. The four bus ops that write for another task run in agentboxd
// (#292), three with a handler whose result is the reply line, and bus.task.send with rootd's part: whatever the reply is,
// a result that leaves is the one that the in-task check gives. No text with the task's canary in it reaches the handler of a
// write. The row keeps the output as the task sent it, or, if the canary is in it, none of it and withheld. The ops on memory run on a
// real memory.db (#34), and the reply line says how auditd answers: c, the task is clean; t, it is tainted; b, so is its
// workspace, which binds its facts (#961); n, it is clean, but no record is ACKed; and anything else, there is no auditd. The one
// fact that a write or a forget changes is what the task was told, and an answer with bound: true has a row with this binding. A
// read gives only active facts of its scope, a tainted one only to a task that is tainted by then, and a bound one only to a task
// in that workspace; one without a query gives all of them.
func FuzzCall(f *testing.F) {
	quietLog(f)
	var fwd map[string]any
	var stops []map[string]any
	var reply []byte
	s, tk := newServer(f, func(req map[string]any) ([]byte, error) {
		switch req["op"] {
		case "task.stop":
			stops = append(stops, req)
			return []byte(okReply), nil // else it goes out again
		case "canary.hit":
			return []byte(okReply), nil
		}
		fwd = req
		return reply, nil
	})
	exec(f, s, `UPDATE tasks SET cli = 'claude', prompt = 'do it' WHERE id = 'T1'`)
	useMemory(f)(s)
	facts, err := bus.Open(filepath.Join(s.Dir, "memory.db"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { facts.Close() })
	auditd := func() byte { return append(bytes.Clone(reply), 0)[0] }
	marked := false // T1 is, by its own reads
	home := accounts.WorkspaceSubject("claude", int(tk.uid))
	s.TaintGet = func(holder string) ([]byte, error) {
		if auditd() == 'b' {
			return fmt.Appendf(nil, `{"ok":true,"view":{"holder":%q,"subjects":[{"subject":%[1]q,"tainted":false,"epoch":1},{"subject":%q,"tainted":true,"epoch":7,"since":%d}],"writers":[{"holder":%[1]q,"kind":"task","workspace":%[2]q}]}}`,
				holder, home, time.Now().UnixMilli()), nil
		}
		if !strings.ContainsRune("ctn", rune(auditd())) {
			return nil, audit.ErrNotSent
		}
		return fmt.Appendf(nil, `{"ok":true,"view":{"holder":%q,"subjects":[{"subject":%[1]q,"tainted":%v,"epoch":1}],"writers":[]}}`, holder, auditd() == 't'), nil
	}
	s.BudgetLeft = func(string) ([]byte, error) { return []byte(`{"ok":true,"cents":1234}`), nil }
	s.Audit = func(rec map[string]any) error {
		if rec["type"] == "PAD_OVERRUN" { // it leaves on its own, on a slow host while the next case runs
			return nil
		}
		if !strings.ContainsRune("ctb", rune(auditd())) {
			return audit.ErrNotSent
		}
		marked = marked || rec["type"] == "READ_INTENT"
		return nil
	}
	const mine, site, waits, note = "fact_01JF0000000000000000000001", "fact_01JF0000000000000000000002", "fact_01JF0000000000000000000003", "fact_01JF0000000000000000000004"
	me := executor("claude", tk.uid)
	tk.canary = canary.Prefix + strings.Repeat("a", canary.Len-len(canary.Prefix)-2) + "AA"
	defer func(d time.Duration) { canaryWait = d }(canaryWait)
	canaryWait = time.Minute // a host that stalls sends the reply no sooner
	var ran bool
	var holds func(v any) bool // whether one of the strings or keys in v has the canary, in any form that is scanned for
	holds = func(v any) bool {
		switch v := v.(type) {
		case string:
			return canary.Scan([]byte(v), tk.canary)
		case []any:
			return slices.ContainsFunc(v, holds)
		case map[string]any:
			return holds(slices.Collect(maps.Values(v))) || slices.ContainsFunc(slices.Collect(maps.Keys(v)), func(k string) bool { return holds(k) })
		}
		return false
	}
	handle := func(run ownFunc) ownFunc {
		return func(c *ownCall) (any, *ops.Denial) {
			if ran = true; c.o.Name != "memory.read" && holds(c.args) { // whose query goes nowhere, so nothing scans it
				panic(fmt.Sprint("the handler of ", c.o.Name, " got the task's canary: ", c.args))
			}
			return run(c)
		}
	}
	echo := handle(func(*ownCall) (any, *ops.Denial) { return json.RawMessage(reply), nil })
	tasks := executedBy(map[string]string{busItem: "claude", other: "codex"})
	serveOps(f, map[string]entry{"bus.message.send": {inbox, echo}, "bus.task.update": {tasks, echo}, "bus.task.cancel": {tasks, echo},
		"bus.task.send": {func(_ *Server, _ *task, args map[string]any, _ taintView) (policy.Resource, *policy.Delegation, any, error) {
			return policy.Resource{Type: "Agent", ID: args["to"].(string), Attrs: map[string]any{"skills": []string{}}}, nil, nil, nil
		}, handle(func(c *ownCall) (any, *ops.Denial) { res, d := forward(c); return res, d })},
		"memory.write": {lookups["memory.write"], handle(own["memory.write"])}, "memory.read": {lookups["memory.read"], handle(own["memory.read"])},
		"memory.forget": {lookups["memory.forget"], handle(own["memory.forget"])}})
	// stored is each fact, as id: state, taint, scope and what it is bound to
	stored := func(t testing.TB) map[string]string {
		rows, err := facts.Read().Query(`SELECT id, state || ' ' || taint || ' ' || scope || coalesce(' ' || ws_subject || ' ' || ws_epoch, '') FROM facts`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		out := map[string]string{}
		for rows.Next() {
			var id, is string
			if err := rows.Scan(&id, &is); err != nil {
				t.Fatal(err)
			}
			out[id] = is
		}
		return out
	}
	tied := " 1 agent/" + me + " " + home + " 7" // a bound fact, behind its state
	begin := map[string]string{mine: "active 0 agent/" + me, site: "active 1 project/site", waits: "quarantined 1 agent/" + me, note: "active" + tied}
	run := func(t testing.TB, line, rep []byte) []byte {
		if stops != nil { // the last line ended the row
			exec(t, s, `UPDATE tasks SET state = 'working', ended_at = NULL, result = NULL, result_taint = 0 WHERE id = 'T1'`)
		}
		if !maps.Equal(stored(t), begin) { // the last line changed one
			if err := facts.Write(context.Background(), func(tx *sql.Tx) error {
				_, err := tx.Exec(`DELETE FROM facts; INSERT INTO facts(id, scope, state, taint, author, first, approved_by, title, body, meta, created_at, changed_at, ws_subject, ws_epoch) VALUES
					(?1, 'agent/' || ?4, 'active', 0, ?4, 'claude', NULL, 'mine', 'a kestrel', '{}', 1800000000000, 1800000000000, NULL, NULL),
					(?2, 'project/site', 'active', 1, 'codex#2', 'codex', 'boxadmin:ssh', 'site', 'a kestrel', '{}', 1800000000000, 1800000000000, NULL, NULL),
					(?3, 'agent/' || ?4, 'quarantined', 1, ?4, 'claude', NULL, 'waits', 'a kestrel', '{}', 1800000000000, 1800000000000, NULL, NULL),
					(?5, 'agent/' || ?4, 'active', 1, ?4, 'claude', NULL, 'note', 'a kestrel', '{}', 1800000000000, 1800000000000, ?6, 7)`, mine, site, waits, me, note, home)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		fwd, stops, reply, tk.probed, ran, marked = nil, nil, rep, false, false, len(rep) > 0 && (rep[0] == 't' || rep[0] == 'b')
		tk.struck.Store(false) // the last line can have held the canary
		return s.call(tk, line)
	}
	d := ops.Deny(ops.AuditUnavailable, "", ops.Slots{Op: "file.write", By: "floor"}).JSON()
	limit := int64(MaxRequest)
	for _, c := range [][2]string{
		{`{"jsonrpc":"2.0","id":"a","method":"file.write","params":{"path":"/srv/a/x","content":"c"}}`, `{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS","result":{"n":1}}`},
		{`{"jsonrpc":"2.0","id":1,"method":"file.write","params":{"path":"p","content":"c"}}`, `{"ok":false,"denial":` + string(d) + `}`},
		{`{"jsonrpc":"2.0","id":1,"method":"file.write","params":{"path":"p","content":"c","task":"T2"}}`, `garbage`},
		{`{"jsonrpc":"2.0","id":-1,"method":"os.update"}`, `{"ok":false,"denial":{"v":1,"code":"X"}}`},
		{`{"jsonrpc":"2.0","id":null,"method":"file.write"}{"x":1}`, `{"ok":true}`},
		// Cedar: a Read miss the gate answers, a Safe miss and a Domain host for rootd, a Safe run and a Read run
		{`{"jsonrpc":"2.0","id":2,"method":"app.status","params":{"app":"theirs"}}`, `{"ok":true}`},
		{`{"jsonrpc":"2.0","id":3,"method":"app.start","params":{"app":"a"}}`, `{"ok":false,"denial":` + string(d) + `}`},
		{`{"jsonrpc":"2.0","id":4,"method":"net.allow_domain","params":{"host":"Reg.Example.COM.","port":443,"reason":"r"}}`, `{"ok":true}`},
		{`{"jsonrpc":"2.0","id":5,"method":"repo.create","params":{"name":"lib"}}`, `{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}`},
		{`{"jsonrpc":"2.0","id":6,"method":"gh.pr.read","params":{"remote":"r","number":7}}`, `{"ok":true}`},
		{`{"jsonrpc":"2.0","id":7,"method":"os.pkg.install","params":{"packages":[]}}`, `{"ok":true}`},
		// #356: a quote, its items' Cedar outcomes, and rootd's reply: one that passes the check, one for another count
		{`{"jsonrpc":"2.0","id":8,"method":"ask.quote","params":{"ops":[{"name":"repo.create","args":{"name":"lib"}},{"name":"app.start","args":{}}]}}`,
			`{"ok":true,"result":{"items":[{"cost":"run","exact":true},{"cost":"deny","reason":"FLOOR_NEVER","exact":false}],"batch":{"ok":false,` +
				`"what":"batch_shape"},"asks":{"max":3,"used":0,"granted":0,"open":0,"openBatch":0,"left":3},"taint":{"tainted":false,"workspaceBound":false}}}`},
		{`{"jsonrpc":"2.0","id":9,"method":"ask.quote","params":{"ops":[{"name":"gh.pr.comment","args":{"remote":"theirs","body":"\u001b[2J"}}]}}`,
			`{"ok":true,"result":{"items":[],"asks":{"max":3,"used":0,"granted":0,"open":0,"openBatch":0,"left":3},"taint":{"tainted":true,"workspaceBound":false}}}`},
		{`{"jsonrpc":"2.0","id":10,"method":"ask.quote","params":{"ops":[{"name":"memory.write","args":{"scope":"agent/claude"}}]}}`, `{"ok":false,"denial":` + string(d) + `}`},
		// #357: a batch, its members' Cedar outcomes, and rootd's refusal at a member's pointer
		{`{"jsonrpc":"2.0","id":11,"method":"ask.batch","params":{"shape":"push+pr","ops":[{"name":"repo.push","args":{"remote":"r","ref":"refs/heads/agent/claude/x","oid":"` +
			strings.Repeat("a", 40) + `"}},{"name":"gh.issue.comment","args":{"remote":"r","number":7,"body":"b"}}]}}`,
			`{"ok":false,"denial":` + string(ops.Deny(ops.AdmissionRejected, "batch_shape", ops.Slots{Op: "ask.batch", By: "floor"}).JSON()) + `}`},
		{`{"jsonrpc":"2.0","id":12,"method":"ask.batch","params":{"shape":"push+reply","ops":[{"name":"repo.push","args":{"remote":"theirs","ref":"refs/heads/agent/claude/x","oid":"` +
			strings.Repeat("a", 40) + `"}},{"name":"gh.pr.comment","args":{"remote":"theirs","number":7,"body":"\u001b[2J"}}]}}`,
			`{"ok":false,"denial":` + string(ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: "ask.batch", By: "floor", Subject: ops.Subject{Pointer: "/ops/0"}}).JSON()) + `}`},
		// #615: a Safe op's line a byte past its cap, and the floor's refusal
		{`{"jsonrpc":"2.0","id":13,"method":"repo.create","params":{"name":"lib"}` + strings.Repeat(" ", MaxRequest-71) + `}`,
			`{"ok":false,"denial":` + string(ops.Deny(ops.CapReached, "body_bytes", ops.Slots{Op: "repo.create", By: "floor", Limit: &limit}).JSON()) + `}`},
		// #292: each op that agentboxd runs itself, with a result that passes its check, with one that doesn't and with the canary
		{req("bus.message.send", `{"to":"claude","parts":[{"text":"<b>","metadata":{"k":["v"]}},{"text":""}]}`), `{"messageId":"msg_01JF0000000000000000000000"}`},
		{req("bus.message.send", `{"to":"claude","parts":[{"text":"`+tk.canary[:9]+`"},{"text":"`+tk.canary[9:]+`"}]}`), `{}`},
		{req("bus.message.send", `{"to":"claude","parts":[{"text":"t","metadata":{"`+hex.EncodeToString([]byte(tk.canary))+`":1}}]}`), `{"messageId":"msg_x","messageId":"msg_01JF0000000000000000000000"}`},
		{req("bus.message.send", `{"to":"claude","parts":[{"text":"t"}]}`), `{"messageId":"msg_x","messageId":"msg_01JF0000000000000000000000"}`},
		{req("bus.task.update", `{"taskId":"`+busItem+`","state":"TASK_STATE_COMPLETED","artifacts":[{"parts":[{"text":"t"}],"name":"n","description":"d"}]}`), `{"state":"done"}`},
		{req("bus.task.update", `{"taskId":"`+busItem+`","state":"TASK_STATE_FAILED","message":{"parts":[{"text":"t"}],"metadata":{"`+tk.canary+`":1}}}`), `{}`},
		{req("bus.task.update", `{"taskId":"`+other+`","state":"TASK_STATE_FAILED"}`), `{}`},
		{req("bus.task.cancel", `{"taskId":"`+busItem+`"}`), `{"state":"TASK_STATE_CANCELED"}`},
		{req("bus.task.cancel", `{"taskId":"`+busItem+`"}`), `{"state":"done","state":"TASK_STATE_CANCELED"}`},
		{req("bus.task.cancel", `{"taskId":"`+other+`"}`), `{"state":"TASK_STATE_CANCELED"}`},
		{req("memory.write", `{"scope":"agent/claude","title":"t","body":"\u0073`+tk.canary[1:]+`"}`), `c`},
		{req("bus.task.send", `{"to":"codex","message":{"parts":[{"text":"<b>"}],"role":"user"}}`),
			`{"ok":true,"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS","result":{"taskId":"` + other + `","deadline":1800000000000}}`},
		{req("bus.task.send", `{"to":"codex","message":{"parts":[{"text":"t"}]},"asks":1}`), `{"ok":true,"opId":"x","result":{"taskId":"` + other + `"}}`},
		{req("bus.task.send", `{"to":"codex","message":{"parts":[{"text":"`+tk.canary+`"}]}}`), `{"ok":true}`},
	} {
		f.Add([]byte(c[0]), []byte(c[1]))
	}
	// #950: the prompt, the CLI that starts, and results: with a denial, with more than 20 of them and one with text of its
	// own, with a failed probe, with a CLI below its floor, and with text that needs escapes
	f.Add([]byte(`{"jsonrpc":"2.0","id":14,"method":"task.fetch","params":{}}`), []byte(`{"ok":true}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":14,"method":"task.probed","params":{"cli":"claude","version":"2.1.90"}}`), []byte(`{"ok":true}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":14,"method":"task.output","params":{"at":0,"text":"$ make\n"}}`), []byte(`{"ok":true}`))
	many := strings.TrimSuffix(strings.Repeat(string(d)+",", 25), ",")
	itsOwn := strings.Replace(string(d), `"msg":"`, `"msg":"x `, 1)
	for _, p := range []string{`{"exit":0,"output":"done","outputLen":4,"probeMs":3,"denials":[` + string(d) + `]}`, `{"exit":3,"output":"","outputLen":0,"denials":[` + itsOwn + `,` + many + `]}`,
		`{"exit":1,"output":"route","outputLen":5,"probe":"route","probeMs":3}`, `{"exit":1,"output":"old","outputLen":3,"cliBelowFloor":{"cli":"claude","version":"1.0.0"}}`,
		`{"exit":255,"output":"<\u0000\u001b\ud800>","outputLen":-9,"denials":[1]}`, `{"exit":0,"output":"key: ` + tk.canary + `","outputLen":113}`} {
		line := []byte(`{"jsonrpc":"2.0","id":15,"method":"task.result","params":` + p + `}`)
		if run(f, line, nil); row(f, s, "T1").Result == nil {
			f.Fatalf("the seed %s stores no result", line)
		}
		f.Add(line, []byte(`{"ok":true}`))
	}
	// #34: each op on memory, one of each that must run, and quotes of them
	for _, c := range []struct{ op, params, rep, want string }{
		{"memory.write", `{"scope":"agent/claude","title":"t","body":"b\u0000","ttlDays":1}`, "c", "ok"},
		{"memory.write", `{"scope":"agent/claude","title":"t","body":"b"}`, "n", "MEMORY_QUARANTINED gate"},
		{"memory.write", `{"scope":"project/site","title":"t","body":""}`, "t", "MEMORY_QUARANTINED gate"},
		{"memory.write", `{"scope":"procedural","title":"t","body":"b"}`, "c", "DENIED_POLICY cedar"},
		{"memory.read", `{"scope":"agent/claude","query":"kestrel \"NEAR( -x"}`, "c", "ok"},
		{"memory.read", `{"scope":"project/site","query":"kestrel","raise":true}`, "c", "ok"},
		{"memory.read", `{"scope":"project/site"}`, "t", "ok"},
		{"memory.read", `{"scope":"project/site","raise":true}`, "n", "AUDIT_UNAVAILABLE gate"},
		{"memory.read", `{"scope":"agent/codex"}`, "c", "NOT_FOUND_OR_NOT_OWNED cedar"},
		{"memory.forget", `{"factId":"` + mine + `"}`, "c", "ok"},
		{"memory.forget", `{"factId":"` + mine + `"}`, "t", "DENIED_POLICY cedar"},
		{"memory.forget", `{"factId":"` + waits + `"}`, "c", "NOT_FOUND_OR_NOT_OWNED gate"},
		{"ask.quote", `{"ops":[{"name":"memory.write","args":{}},{"name":"memory.forget","args":{"factId":"` + site + `"}},{"name":"memory.forget","args":{"factId":"` + mine + `"}}]}`, "c", ""},
		// #961: the same in a tainted workspace
		{"memory.write", `{"scope":"agent/claude","title":"t","body":"b"}`, "b", "ok"},
		{"memory.write", `{"scope":"project/site","title":"t","body":"b"}`, "b", "MEMORY_QUARANTINED gate"},
		{"memory.read", `{"scope":"agent/claude"}`, "b", "ok"},
		{"memory.forget", `{"factId":"` + note + `"}`, "b", "ok"},
		{"memory.forget", `{"factId":"` + note + `"}`, "t", "NOT_FOUND_OR_NOT_OWNED gate"},
		{"memory.forget", `{"factId":"` + mine + `"}`, "b", "DENIED_POLICY cedar"},
		{"ask.quote", `{"ops":[{"name":"memory.write","args":{}},{"name":"memory.forget","args":{"factId":"` + note + `"}}]}`, "b", ""},
	} {
		line := []byte(req(c.op, c.params))
		var r rpcRep
		out := run(f, line, []byte(c.rep))
		if err := json.Unmarshal(out, &r); err != nil || c.want != "" && said(r) != c.want {
			f.Fatalf("the seed %s: %s (%v), want %s", line, said(r), err, c.want)
		}
		if c.op == "memory.write" && c.want == "ok" && bytes.Contains(out, []byte(`"bound":true`)) != (c.rep == "b") {
			f.Fatalf("the seed %s with %s: %s", line, c.rep, out)
		}
		f.Add(line, []byte(c.rep))
	}
	digest := s.Policy.Load().Digest()
	f.Fuzz(func(t *testing.T, line, rep []byte) {
		out := run(t, line, rep)
		var r struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Result  json.RawMessage `json:"result"`
			Error   *struct {
				Code    int             `json:"code"`
				Message string          `json:"message"`
				Data    json.RawMessage `json:"data"`
			} `json:"error"`
		}
		if err := json.Unmarshal(out, &r); err != nil || r.JSONRPC != "2.0" || (r.Error == nil) == (r.Result == nil) {
			t.Fatalf("reply %s: %v", out, err)
		}
		if r.Error != nil && r.Error.Code == ops.RPCDenial && !inTask(line, r.Error.Message, r.Error.Data) {
			t.Fatalf("%s: the denial fails the in-task check: %s", line, out)
		}
		var q rpcReq
		json.NewDecoder(bytes.NewReader(line)).Decode(&q)
		if r.Result != nil && own[q.Method] != nil {
			again, _, _, ok := ops.CheckResult(q.Method, r.Result)
			if !ok || !ran || !bytes.Equal(again, r.Result) { // so it is what the check gave, not what the handler did
				t.Fatalf("%s with %s: the result %s, the handler ran: %v", line, rep, out, ran)
			}
		}
		if r.Error != nil && r.Error.Message == ops.ExfilCanary.String() && fwd == nil && ran {
			t.Fatalf("%s: the handler ran, and the task got %s", line, out)
		}
		is := stored(t)
		code, changed := "", ""
		if r.Error != nil {
			code = r.Error.Message
		}
		for id, v := range is {
			if begin[id] != v {
				changed += begin[id] + " -> " + v + "; "
			}
		}
		for id, v := range begin {
			if is[id] == "" {
				changed += v + " is gone; "
			}
		}
		var got struct {
			Result struct {
				Bound bool
				Facts []struct {
					ID             string
					Tainted, Bound bool
				}
			}
		}
		json.Unmarshal(r.Result, &got)
		as := " 0 agent/" + me
		if auditd() == 'b' {
			as = tied
		}
		wrote := map[string]string{"memory.write": " -> active" + as + "; ", "memory.forget": "active" + as + " -> forgotten" + as + "; "}[q.Method]
		switch {
		case r.Result != nil && wrote != "" && changed == wrote && got.Result.Bound == (q.Method == "memory.write" && as == tied), changed == "" && code != "MEMORY_QUARANTINED" && (r.Result == nil || wrote == ""):
		case q.Method == "memory.write" && code == "MEMORY_QUARANTINED" && strings.HasPrefix(changed, " -> quarantined ") && strings.Count(changed, ";") == 1 && !strings.Contains(changed, home):
		default:
			t.Fatalf("%s with %s: the task got %s, and the facts changed: %s", line, rep, out, changed)
		}
		if r.Result != nil && q.Method == "memory.read" {
			o, _ := ops.Lookup("memory.read")
			sent, _ := o.ValidateArgs(q.Params)
			scope := sent["scope"].(string)
			if scope == "agent/claude" {
				scope = "agent/" + me
			}
			raise, _ := sent["raise"].(bool)
			due := map[string]bool{}                     // what the read may give, and whether it is tainted
			taints := auditd() == 't' || auditd() == 'b' // whether the task is tainted after it
			for id, v := range is {
				if v == "active 0 "+scope || (raise || taints) && v == "active 1 "+scope || auditd() == 'b' && scope == "agent/"+me && v == "active"+tied {
					due[id] = v != "active 0 "+scope
				}
			}
			taints = taints || slices.Contains(slices.Collect(maps.Values(due)), true)
			query, _ := sent["query"].(string)
			match, _ := memory.Match(query)
			all := match == "" || slices.Contains(strings.Split(match, " OR "), `"kestrel"`) // each fact has that word
			if marked != taints || all && len(got.Result.Facts) != len(due) {
				t.Fatalf("%s with %s gives %s, want %v, and the task is tainted: %v, want %v", line, rep, out, due, marked, taints)
			}
			for _, g := range got.Result.Facts {
				if tainted, ok := due[g.ID]; !ok || g.Tainted != tainted || g.Bound != (is[g.ID] == "active"+tied) {
					t.Fatalf("%s with %s gives %s, which is %q, with the reader tainted: %v", line, rep, g.ID, is[g.ID], marked)
				}
			}
		}
		if r.Result != nil && q.Method == "task.result" && len(stops) != 1 {
			t.Fatalf("%s: rootd got %v, and the task %s", line, stops, out)
		}
		if kept := row(t, s, "T1"); (kept.Result != nil) != (len(stops) == 1) || (kept.Ended != 0) != (len(stops) == 1) || len(stops) > 1 {
			t.Fatalf("%s: the row is %s with the result %s, sent %v", line, kept.State, kept.Result, stops)
		} else if len(stops) == 1 {
			var res struct {
				Exit, Len     int
				Output, Probe string
				Withheld      bool
				OutputLen     int64
				SHA256        string
				Denials       []struct {
					ID, Code, What, Op string
					Subject            *ops.Subject
				}
				CLIBelowFloor *taskrun.CLISeen
			}
			d := json.NewDecoder(bytes.NewReader(kept.Result))
			d.DisallowUnknownFields()
			if err := d.Decode(&res); err != nil || !json.Valid(kept.Result) || len(res.Denials) > 20 || stops[0]["task"] != "T1" || stops[0]["reason"] != kept.State || fwd != nil {
				t.Fatalf("%s: the result %s (%v), sent %v and %v", line, kept.Result, err, stops, fwd)
			}
			var sent struct{ Output string }
			json.Unmarshal(q.Params, &sent)
			hit := canary.Scan([]byte(sent.Output), tk.canary)
			if hit {
				sent.Output = ""
			}
			if res.Withheld != hit || res.Output != sent.Output || hit && !kept.ResultTaint {
				t.Fatalf("%s: canary %v, and the row has the result %s, tainted %v", line, hit, kept.Result, kept.ResultTaint)
			}
			return
		}
		if fwd == nil {
			return
		}
		if fwd["op"] == "task.probed" {
			if len(fwd) != 4 || fwd["task"] != "T1" || !(taskrun.CLISeen{CLI: fwd["cli"].(string), Version: fwd["version"].(string)}).Valid() {
				t.Fatalf("%s forwarded %v", line, fwd)
			}
			return
		}
		o, ok := ops.Lookup(fwd["name"].(string))
		if !ok || !o.AgentCallable() || !o.Rootd || fwd["task"] != "T1" || fwd["agent"] != "claude" {
			t.Fatalf("%s forwarded %v", line, fwd)
		}
		args, _ := json.Marshal(fwd["args"])
		c, _ := fwd["cedar"].(map[string]any)
		floorClass := o.Class == ops.Safe || o.Class == ops.Live || o.Class == ops.OS
		// outcome: Run or Ask with no denial, or a Deny by cedar that passes the in-task check for op with args
		outcome := func(op string, args json.RawMessage, c map[string]any) (bool, bool) {
			den, isDenial := c["denial"].(ops.Denial)
			switch c["outcome"] {
			case "run", "ask":
				return c["denial"] == nil, false
			case "deny":
				_, _, valid := ops.CheckDenial(op, args, ops.Sent{}, den.JSON())
				return isDenial && valid && den.By == "cedar", true
			}
			return false, false
		}
		ok, isDeny := outcome(o.Name, args, c)
		if e, _ := c["taintEpochs"].(map[string]int64); !ok || isDeny && !floorClass || len(c) != 5 || c["policyDigest"] != digest || e == nil {
			t.Fatalf("%s forwarded the cedar object %v", line, c)
		}
		items, has := fwd["itemsCedar"].([]map[string]any)
		members, hasMembers := fwd["membersCedar"].([]map[string]any)
		_, aerr := o.ValidateArgs(args)
		if has != (o.Name == "ask.quote") || hasMembers != (o.Name == "ask.batch" && aerr == nil) {
			t.Fatalf("%s forwarded itemsCedar %v, membersCedar %v", line, fwd["itemsCedar"], fwd["membersCedar"])
		}
		if hasMembers {
			items, has = members, true
		}
		var held struct {
			Ops []struct {
				Name string          `json:"name"`
				Args json.RawMessage `json:"args"`
			} `json:"ops"`
		}
		json.Unmarshal(args, &held)
		if has && len(items) != len(held.Ops) {
			t.Fatalf("%s forwarded %d item outcomes", line, len(items))
		}
		for i, ic := range items {
			ok, deny := outcome(held.Ops[i].Name, held.Ops[i].Args, ic)
			io, _ := ops.Lookup(held.Ops[i].Name)
			keys := 3
			if !io.Rootd && !hasMembers { // agentboxd runs it, and prices it
				keys = 4
				p, _ := ic["price"].(map[string]any)
				cost, _ := p["cost"].(string)
				reason, _ := p["reason"].(string)
				ok = ok && len(p) == 2 && (!deny || cost == "deny" && reason == ic["denial"].(ops.Denial).Code) && (cost == "run" && reason == "" ||
					cost == "quarantine" && (reason == "tainted" || reason == "shared_scope") ||
					cost == "deny" && slices.Contains(io.Codes, reason))
			}
			if !ok || len(ic) != keys {
				t.Fatalf("%s forwarded item %d's outcome %v", line, i, ic)
			}
		}
		if aerr != nil && (!floorClass || c["outcome"] != "run" || c["cause"] != "") {
			t.Fatalf("%s forwarded args that fail the schema with %v: %v", line, c, aerr)
		}
		if over := len(line) > RequestCap(o.Name); fwd["lineLen"] != len(line) || over && (!floorClass || len(line) > MaxAskRequest || c["outcome"] != "run" || c["cause"] != "") {
			t.Fatalf("%s forwarded lineLen %v with %v", line, fwd["lineLen"], c)
		}
	})
}

// FuzzSmallGrammars is each short text that two readers must take alike (#34): what a task searches for, a memory scope, and a
// subject whose taint a human clears. SQLite runs every query that a search text gives, and outside its quoted strings that
// has only OR, so no word is an operator or names a column. Behind a word that a fact has, the text still finds the fact. The
// registry takes a scope exactly if Cedar has a resource for it, and both see the same owner. auditd has an answer for each
// subject that the registry takes.
func FuzzSmallGrammars(f *testing.F) {
	quietLog(f)
	m, err := memory.Open(filepath.Join(f.TempDir(), "memory.db"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { m.Close() })
	if full, err := m.Put(memory.Fact{ID: fact, Scope: "agent/claude#1", State: memory.Active, Author: "claude#1", First: "claude", Title: "t", Body: "a kestrel"},
		memory.Limits{Rows: 1, Bytes: 100, File: fileMax}); full != nil || err != nil {
		f.Fatal(full, err)
	}
	l, tk := newLedger(f), &task{agent: "claude", uid: accounts.UIDBase + 1}
	read, _ := ops.Lookup("memory.read")
	clear, _ := ops.Lookup("taint.clear")
	quoted := regexp.MustCompile(`"([^"]|"")*"`)
	// check reports whether text is a scope, and whether it is a subject
	check := func(t testing.TB, text string) (scope, subject bool) {
		match, cut := memory.Match(text)
		words := len(quoted.FindAllString(match, -1))
		if rest := quoted.ReplaceAllString(match, ""); words > 32 || cut && words != 32 || rest != strings.Repeat(" OR ", max(words-1, 0)) || strings.Contains(match, "\x00") {
			t.Fatalf("%q gives the query %s, cut: %v", text, match, cut)
		}
		for _, query := range []string{text, "kestrel " + text} {
			p, err := m.Read(context.Background(), "agent/claude#1", memory.Reader{Now: time.Now}, query)
			if err != nil || query != text && len(p.Facts) != 1 {
				t.Fatalf("a search for %q gives %d facts (%v)", query, len(p.Facts), err)
			}
		}

		_, bad := read.ValidateArgs([]byte(params(map[string]any{"scope": text})))
		rs, err := policy.ResourcesFor("memory.read", map[string]any{"scope": text}, "claude", nil)
		if scope = bad == nil; scope != (err == nil) {
			t.Fatalf("the registry takes the scope %q: %v, and Cedar's resource: %v", text, scope, err)
		}
		if scope {
			name, isAgent := strings.CutPrefix(text, "agent/")
			owner, _ := rs[0].Attrs["owner"].(policy.Ref)
			stored := map[bool]string{true: "agent/claude#1", false: text}[name == "claude" && isAgent]
			if rs[0].ID != text || isAgent != (owner == policy.Ref{Type: "Agent", ID: name}) || storedScope(tk, text) != stored || unnumbered(stored) != text {
				t.Fatalf("the scope %q is Cedar's %+v and stored as %s", text, rs[0], storedScope(tk, text))
			}
		}

		if _, bad := clear.ValidateArgs([]byte(params(map[string]any{"subject": text, "contentId": "snap_01JF0000000000000000000000"}))); bad == nil {
			subject = true
			if rep := l.Handle("agentboxd", uint32(os.Getuid()), 1, []byte(params(map[string]any{"type": "taint.subject", "subject": text}))); !rep.OK {
				t.Fatalf("the registry takes the subject %q, and auditd says %+v", text, rep)
			}
		}
		return scope, subject
	}
	for _, c := range []struct {
		text           string
		scope, subject bool
	}{
		{"agent/claude", true, false}, {"agent/a-1", true, false}, {"project/app_1", true, false}, {"procedural", true, false},
		{"workspace:claude#1", false, true}, {"ref:claude/app_1:refs/heads/agent/claude/x", false, true},
		{"restart the site", false, false}, {`"NEAR(a b, 2)" title: -x * ^y AND NOT`, false, false}, {"a\x00b\xff\u2003c", false, false}, {strings.Repeat("\" ", 40) + "x", false, false},
		{"agent/Claude", false, false}, {"project/", false, false}, {"agent/claude#1", false, false}, {"procedural ", false, false},
		{"workspace:claude", false, false}, {"ref:claude/app:refs/heads/../x", false, false}, {"task:x", false, false},
	} {
		if scope, subject := check(f, c.text); scope != c.scope || subject != c.subject {
			f.Fatalf("%q is a scope: %v, a subject: %v", c.text, scope, subject)
		}
		f.Add(c.text)
	}
	f.Fuzz(func(t *testing.T, text string) { check(t, text) })
}

// FuzzControl is rootd's line on svc-gate.sock: nothing but a well-formed register, revoke, list, agent.retire,
// task.result or call about facts succeeds, and only one that names a fact by its id, and a decision also by its body (#958).
func FuzzControl(f *testing.F) {
	quietLog(f)
	s := &Server{Dir: f.TempDir(), AgentIDs: func(string) (uint32, uint32, error) { return 0, 0, os.ErrNotExist }}
	s.Policy.Store(appendixD())
	useState(f, s)
	useMemory(f)(s)
	insert(f, s, "T1")
	const note = "fact_01JF0000000000000000000005" // of claude's workspace (#963)
	facts := []string{"fact_01JF0000000000000000000001", "fact_01JF0000000000000000000002", "fact_01JF0000000000000000000003", "fact_01JF0000000000000000000004", note}
	// stock puts back the fact id as it was
	stock := func(t testing.TB, id string) {
		if err := s.memory.Purge(context.Background(), id, sum("b"), time.Now()); err != nil {
			t.Fatal(err)
		}
		fact := memory.Fact{ID: id, Scope: "project/site", State: memory.Quarantined, Author: "claude#1", First: "claude", Title: "t", Body: "b",
			Meta: memory.Meta{Task: id, Trace: trace, Chain: []string{"agent:claude"}}}
		if id == note {
			fact.Scope, fact.State, fact.Tainted, fact.BoundTo, fact.BoundEpoch = "agent/claude#1", memory.Active, true, "workspace:claude#1", 7
		}
		if full, err := s.memory.Put(fact, memory.Limits{Rows: 9, Bytes: 100, File: fileMax, Bound: 1}); full != nil || err != nil {
			t.Fatal(full, err)
		}
	}
	for _, id := range facts {
		stock(f, id)
	}
	for _, l := range []string{`{"call":"register","task":"T1","agent":"claude","chain":["T0"]}`, `{"call":"revoke","task":"T1"}`,
		`{"call":"setup","request":"req_1","human":"boxadmin","agent":"claude","prompt":"make"}`, // #132
		`{"call":"list"}`, `{"call":"register","task":"../x","agent":"a"}`, `{"call":"list","x":1}`,
		// #348: the provenance Cedar takes, and chains it can't
		`{"call":"register","task":"T1","agent":"claude","chain":["human:boxadmin","agent:claude"],"trace":"trace_01JF0000000000000000000000","skills":[]}`,
		`{"call":"register","task":"T1","agent":"claude","chain":["agent:a","agent:b","agent:c","agent:d","agent:e","agent:f","agent:claude"]}`,
		`{"call":"register","task":"T1","agent":"claude","chain":["agent:claude","human:root"],"trace":"x","skills":["a",1]}`,
		// #950: an end's reason, a removed agent, and a task's result
		`{"call":"revoke","task":"T1","reason":"parent_stopped"}`, `{"call":"revoke","task":"T9","reason":"x"}`,
		`{"call":"agent.retire","agent":"claude","n":1}`, `{"call":"agent.retire","agent":"claude","n":-1}`,
		`{"call":"task.result","task":"T1"}`, `{"call":"task.result","task":"T9"}`, `{"call":"task.output","task":"T1","from":3}`} {
		f.Add([]byte(l))
	}
	// written waits until state.db has each end that a revoke named. agentboxd writes those in the background. Thousands of revokes in a
	// row, which only a fuzzer sends, otherwise leave as many writes behind, and a later call waits for its turn among them (#1091).
	written := func() {
		for named := 1; named > 0; time.Sleep(20 * time.Microsecond) {
			s.mu.Lock()
			named = len(s.ends)
			s.mu.Unlock()
		}
	}
	check := func(t testing.TB, line []byte) (ok bool) {
		rep := s.Control(line)
		written()
		var r struct {
			Call, Task, Agent                   string
			N                                   int
			FactID, BodyHash, ApprovedBy, After string
			Epoch                               int64
		}
		json.NewDecoder(bytes.NewReader(line)).Decode(&r)
		has := func(key string) bool { _, ok := rep[key]; return ok }
		fact, _ := rep["fact"].(factPage)
		there := slices.Contains(facts, r.FactID)
		right := there && r.BodyHash == sum("b")
		switch ok = rep["ok"] == true; {
		case r.Call == "agent.retire" && r.Agent == "claude" && r.N == 1: // its note goes with it, even if the answer is an error
			stock(t, note)
		case !ok, r.Call == "list" && has("tasks"), r.Call == "agent.retire" && agentRe.MatchString(r.Agent) && r.N >= 0,
			(r.Call == "task.result" || r.Call == "task.output") && r.Task == "T1" && rep["state"] != "",
			r.Call == "memory.list" && has("facts") && (r.Agent == "" || agentRe.MatchString(r.Agent)), r.Call == "memory.counts" && has("authors"),
			r.Call == "memory.bound" && agentRe.MatchString(r.Agent) && r.N >= 1 && r.N <= 999 && r.Epoch >= 1 && has("facts"),
			r.Call == "memory.digest" && agentRe.MatchString(r.Agent) && r.N >= 1 && r.N <= 999 && (r.After == "" || ops.KindFact.Valid(r.After)) && has("count") && has("facts"),
			r.Call == "memory.get" && there && fact.ID == r.FactID,
			r.Call == "memory.purge" && !there && ops.KindFact.Valid(r.FactID) && ops.KindDigest.Valid(r.BodyHash): // as one that the sweep took
		case r.Call == "memory.release" && right && strings.HasSuffix(r.ApprovedBy, ":ssh"), r.Call == "memory.reject" && right, r.Call == "memory.purge" && right:
			stock(t, r.FactID)
		default:
			t.Fatalf("%q: %v", line, rep)
		}
		if _, err := json.Marshal(rep); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	of, hash := func(i int) string { return `"factId":"` + facts[i] + `"` }, `"bodyHash":"`+sum("b")+`"`
	for _, l := range []string{`{"call":"memory.list","agent":"claude","all":true,"after":"` + facts[0] + `"}`, `{"call":"memory.counts"}`, `{"call":"memory.get",` + of(0) + `}`,
		`{"call":"memory.bound","agent":"claude","n":1,"epoch":7}`, `{"call":"memory.digest","agent":"claude","n":1}`, `{"call":"memory.digest","agent":"claude","n":1,"after":"` + facts[0] + `"}`,
		`{"call":"memory.release",` + of(1) + `,` + hash + `,"approvedBy":"boxadmin:ssh"}`, `{"call":"memory.reject",` + of(2) + `,` + hash + `}`, `{"call":"memory.purge",` + of(3) + `,` + hash + `}`,
		`{"call":"memory.reject",` + of(4) + `,` + hash + `}`, `{"call":"memory.purge",` + of(4) + `,` + hash + `}`, `{"call":"agent.retire","agent":"claude","n":1}`} {
		if !check(f, []byte(l)) { // a seed that is refused covers nothing
			f.Fatalf("%s is refused", l)
		}
		f.Add([]byte(l))
	}
	f.Fuzz(func(t *testing.T, line []byte) { check(t, line) })
}
