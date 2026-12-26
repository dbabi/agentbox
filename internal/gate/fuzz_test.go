package gate

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"os"
	"strings"
	"testing"

	"agentbox/internal/ops"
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
// denials of five fields, and one task.stop of the task itself.
func FuzzCall(f *testing.F) {
	quietLog(f)
	var fwd map[string]any
	var stops []map[string]any
	var reply []byte
	s, tk := newServer(f, func(req map[string]any) ([]byte, error) {
		if req["op"] == "task.stop" {
			stops = append(stops, req)
			return []byte(`{"ok":true}`), nil // else it goes out again
		}
		fwd = req
		return reply, nil
	})
	exec(f, s, `UPDATE tasks SET cli = 'claude', prompt = 'do it' WHERE id = 'T1'`)
	run := func(t testing.TB, line, rep []byte) []byte {
		if stops != nil { // the last line ended the row
			exec(t, s, `UPDATE tasks SET state = 'working', ended_at = NULL, result = NULL, result_taint = 0 WHERE id = 'T1'`)
		}
		fwd, stops, reply, tk.probed = nil, nil, rep, false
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
	} {
		f.Add([]byte(c[0]), []byte(c[1]))
	}
	// #950: the prompt, the CLI that starts, and results: with a denial, with more than 20 of them and one with text of its
	// own, with a failed probe, with a CLI below its floor, and with text that needs escapes
	f.Add([]byte(`{"jsonrpc":"2.0","id":14,"method":"task.fetch","params":{}}`), []byte(`{"ok":true}`))
	f.Add([]byte(`{"jsonrpc":"2.0","id":14,"method":"task.probed","params":{"cli":"claude","version":"2.1.90"}}`), []byte(`{"ok":true}`))
	many := strings.TrimSuffix(strings.Repeat(string(d)+",", 25), ",")
	own := strings.Replace(string(d), `"msg":"`, `"msg":"x `, 1)
	for _, p := range []string{`{"exit":0,"output":"done","outputLen":4,"probeMs":3,"denials":[` + string(d) + `]}`, `{"exit":3,"output":"","outputLen":0,"denials":[` + own + `,` + many + `]}`,
		`{"exit":1,"output":"route","outputLen":5,"probe":"route","probeMs":3}`, `{"exit":1,"output":"old","outputLen":3,"cliBelowFloor":{"cli":"claude","version":"1.0.0"}}`,
		`{"exit":255,"output":"<\u0000\u001b\ud800>","outputLen":-9,"denials":[1]}`} {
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
		if kept := row(t, s, "T1"); (kept.Result != nil) != (len(stops) == 1) || (kept.Ended != 0) != (len(stops) == 1) || len(stops) > 1 {
			t.Fatalf("%s: the row is %s with the result %s, sent %v", line, kept.State, kept.Result, stops)
		} else if len(stops) == 1 {
			var res struct {
				Exit, Len     int
				Output, Probe string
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
		ok, isDeny := outcome(o.Name, fwd["args"].(json.RawMessage), c)
		if e, _ := c["taintEpochs"].(map[string]int64); !ok || isDeny && !floorClass || len(c) != 5 || c["policyDigest"] != digest || e == nil {
			t.Fatalf("%s forwarded the cedar object %v", line, c)
		}
		items, has := fwd["itemsCedar"].([]map[string]any)
		members, hasMembers := fwd["membersCedar"].([]map[string]any)
		_, aerr := o.ValidateArgs(fwd["args"].(json.RawMessage))
		if has != (o.Name == "ask.quote") || hasMembers != (o.Name == "ask.batch" && aerr == nil) {
			t.Fatalf("%s forwarded itemsCedar %v, membersCedar %v", line, fwd["itemsCedar"], fwd["membersCedar"])
		}
		if hasMembers {
			items, has = members, true
		}
		var q struct {
			Ops []struct {
				Name string          `json:"name"`
				Args json.RawMessage `json:"args"`
			} `json:"ops"`
		}
		json.Unmarshal(fwd["args"].(json.RawMessage), &q)
		if has && len(items) != len(q.Ops) {
			t.Fatalf("%s forwarded %d item outcomes", line, len(items))
		}
		for i, ic := range items {
			if ok, _ := outcome(q.Ops[i].Name, q.Ops[i].Args, ic); !ok || len(ic) != 3 {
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
