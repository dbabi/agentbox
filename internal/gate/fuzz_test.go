package gate

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/canary"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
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
// denials of five fields, and one task.stop of the task itself. The four ops that write for another task run in agentboxd
// (#292), three with a handler whose result is the reply line, and bus.task.send with rootd's part: whatever the reply is,
// a result that leaves is the one that the in-task check gives. No text with the task's canary in it reaches a handler. The
// row keeps the output as the task sent it, or, if the canary is in it, none of it and withheld.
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
	handle := func(run func(c *ownCall) (json.RawMessage, *ops.Denial)) ownFunc {
		return func(c *ownCall) (any, *ops.Denial) {
			if ran = true; holds(c.args) {
				panic(fmt.Sprint("the handler of ", c.o.Name, " got the task's canary: ", c.args))
			}
			res, d := run(c)
			return res, d
		}
	}
	echo := handle(func(*ownCall) (json.RawMessage, *ops.Denial) { return reply, nil })
	serveOps(f, map[string]entry{"bus.message.send": {inbox, echo}, "bus.task.update": {executedBy(map[string]string{busItem: "claude", other: "codex"}), echo},
		"memory.write": {scopeOf, echo}, "bus.task.send": {func(_ *Server, _ *task, args map[string]any, _ taintView) (policy.Resource, *policy.Delegation, any, error) {
			return policy.Resource{Type: "Agent", ID: args["to"].(string), Attrs: map[string]any{"skills": []string{}}}, nil, nil, nil
		}, handle(forward)}})
	run := func(t testing.TB, line, rep []byte) []byte {
		if stops != nil { // the last line ended the row
			exec(t, s, `UPDATE tasks SET state = 'working', ended_at = NULL, result = NULL, result_taint = 0 WHERE id = 'T1'`)
		}
		fwd, stops, reply, tk.probed, ran = nil, nil, rep, false, false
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
		{req("memory.write", `{"scope":"agent/claude","title":"t","body":"b"}`), `{"id":"` + fact + `","state":"active","bound":false}`},
		{req("memory.write", `{"scope":"agent/claude","title":"t","body":"\u0073`+tk.canary[1:]+`"}`), `null`},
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
			if ok, _ := outcome(held.Ops[i].Name, held.Ops[i].Args, ic); !ok || len(ic) != 3 {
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

// FuzzControl is rootd's line on svc-gate.sock: nothing but a well-formed register, revoke, list, agent.retire or
// task.result succeeds.
func FuzzControl(f *testing.F) {
	quietLog(f)
	s := &Server{Dir: f.TempDir(), AgentIDs: func(string) (uint32, uint32, error) { return 0, 0, os.ErrNotExist }}
	useState(f, s)
	insert(f, s, "T1")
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
		`{"call":"task.result","task":"T1"}`, `{"call":"task.result","task":"T9"}`} {
		f.Add([]byte(l))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		rep := s.Control(line)
		var r struct {
			Call, Task, Agent string
			N                 int
		}
		json.NewDecoder(bytes.NewReader(line)).Decode(&r)
		_, list := rep["tasks"]
		switch {
		case rep["ok"] != true, r.Call == "list" && list, r.Call == "agent.retire" && agentRe.MatchString(r.Agent) && r.N >= 0,
			r.Call == "task.result" && r.Task == "T1" && rep["state"] != "":
		default:
			t.Fatalf("%q: %v", line, rep)
		}
		if _, err := json.Marshal(rep); err != nil {
			t.Fatal(err)
		}
	})
}
