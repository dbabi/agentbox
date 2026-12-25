package ops

import (
	"bytes"
	"encoding/json"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func TestValidateArgs(t *testing.T) {
	for _, c := range []struct{ op, args, field, expect string }{
		{"file.write", `{"path":"/srv/a/x","content":"hi"}`, "", ""},
		{"file.write", `{"path":"/srv/a/x"}`, "/content", "present"},
		{"file.write", `{"path":"/srv/a/x","content":1}`, "/content", "string"},
		{"file.write", `{"path":"/srv/a/x","content":null}`, "/content", "string"},
		{"file.write", `{"path":"/srv/a/x","content":"hi","task":"T2"}`, "/task", "absent"},
		{"file.write", `{"path":"/srv/a/x","content":"hi","\u001b[31m":1}`, "/~x", "absent"},
		{"file.write", `[1]`, "", "object"},
		{"file.write", `{"path":"a","content":"b"} {}`, "", "object"},
		{"file.write", `{"path":"a","content":"b"}}`, "", "object"},
		{"file.write", `{"path":"a","content":"b"}]`, "", "object"},
		{"file.write", "{\"path\":\"/srv/a/x\",\"content\":\"b\"} \t\r\n", "", ""},
		{"file.write", `{"path":"/srv/a/x","content":"hi","content":"ho"}`, "", "object"},
		{"file.write", `{"path":"` + strings.Repeat("p", MaxKeep+1) + `","content":"hi"}`, "/path", "valid"},
		{"file.write", `{"path":"/srv/a/x","content":"` + strings.Repeat("c", MaxKeep+1) + `"}`, "", ""},
		{"ask.quote", `{"ops":[{"name":"file.write","args":{"path":"` + strings.Repeat("p", MaxKeep+1) + `","content":"c"}}]}`, "/ops/0/args/path", "valid"},
		{"app.logs", `{"app":"a","lines":1.5}`, "/lines", "integer"},
		// #342: an integer is 0 to 2^53-1 in digits only, since JCS reads numbers as doubles; in quote and batch members too.
		// lines is a number, so 0 is no lines (#736)
		{"app.logs", `{"app":"a","lines":0}`, "/lines", "valid"},
		{"app.logs", `{"app":"a","lines":1}`, "", ""},
		{"app.logs", `{"app":"a","lines":9007199254740991}`, "", ""},
		{"app.logs", `{"app":"a","lines":9007199254740992}`, "/lines", "integer"},
		{"app.logs", `{"app":"a","lines":-1}`, "/lines", "integer"},
		{"app.logs", `{"app":"a","lines":-0}`, "/lines", "integer"},
		{"app.logs", `{"app":"a","lines":1.0}`, "/lines", "integer"},
		{"app.logs", `{"app":"a","lines":1e2}`, "/lines", "integer"},
		{"app.logs", `{"app":"a","lines":1e400}`, "", "object"}, // past float64's range: Decode refuses the body
		{"ask.quote", `{"ops":[{"name":"gh.pr.comment","args":{"number":-1}}]}`, "/ops/0/args/number", "integer"},
		{"ask.quote", `{"ops":[{"name":"gh.pr.comment","args":{"number":9007199254740992}}]}`, "/ops/0/args/number", "integer"},
		{"ask.batch", `{"shape":"push+reply","ops":[{"name":"gh.pr.comment","args":{"remote":"o","number":1e2,"body":"b"}}]}`, "/ops/0/args/number", "integer"},
		{"ask.batch", `{"shape":"push+reply","ops":[{"name":"gh.pr.comment","args":{"remote":"o","number":7,"body":"b"}}]}`, "", ""},
		{"attach.rescan", `{"name":"a","ackRestart":true}`, "", ""},
		{"attach.rescan", `{"name":"a","ackRestart":"yes"}`, "/ackRestart", "boolean"},
		{"gh.pr.comment", `{"remote":"r","number":1,"body":"x agentbox-op: y"}`, "/body", "valid"},
		{"ask.quote", `{"ops":[{"name":"file.write","args":{"path":"/srv/a/x","content":"c"}}]}`, "", ""},
		{"ask.quote", `{"ops":[]}`, "/ops", "array"},
		{"ask.quote", `{"ops":[7]}`, "/ops/0", "object"},
		{"ask.quote", `{"ops":[{"NAME":"file.write","Args":{"path":"p","content":"c"}}]}`, "/ops/0/name", "valid"},
		{"ask.quote", `{"ops":[{"name":"secret.set","args":{"name":"n","value":"v"}}]}`, "/ops/0/name", "valid"},
		{"ask.quote", `{"ops":[{"name":"ask.quote","args":{"ops":[]}}]}`, "/ops/0/name", "valid"},
		// #221: a quote's member args may be partial (§5.2 Quotes); every other check still holds. A batch member's may not.
		{"ask.quote", `{"ops":[{"name":"file.write","args":{"path":"/srv/a/x"}}]}`, "", ""},
		{"ask.quote", `{"ops":[{"name":"file.write","args":{"path":"p"}}]}`, "/ops/0/args/path", "valid"},
		{"ask.quote", `{"ops":[{"name":"repo.push","args":{"remote":"r"}}]}`, "", ""},
		{"ask.quote", `{"ops":[{"name":"repo.push","args":{}}]}`, "", ""},
		{"ask.quote", `{"ops":[{"name":"repo.push","args":{"ref":7}}]}`, "/ops/0/args/ref", "string"},
		{"ask.quote", `{"ops":[{"name":"repo.push","args":{"remote":"r","token":"t"}}]}`, "/ops/0/args/token", "absent"},
		{"ask.quote", `{"ops":[{"name":"gh.pr.comment","args":{"body":"x agentbox-op: y"}}]}`, "/ops/0/args/body", "valid"},
		{"ask.quote", `{"ops":[{"name":"repo.push","args":null}]}`, "/ops/0/args", "object"},
		{"ask.quote", `{}`, "/ops", "present"},
		{"ask.batch", `{"shape":"push+pr","ops":[{"name":"repo.push","args":{"remote":"o","oid":"x"}}]}`, "/ops/0/args/ref", "present"},
		// #221: the keep cap covers object keys too
		{"budget.set", `{"budgets":{"` + strings.Repeat("k", MaxKeep+1) + `":1}}`, "/budgets", "valid"},
		{"budget.set", `{"budgets":{"` + strings.Repeat("k", MaxKeep) + `":1}}`, "", ""},
		{"ask.quote", `{"ops":[{"name":"os.pkg.install","args":{"packages":[{"` + strings.Repeat("k", MaxKeep+1) + `":1}]}}]}`, "/ops/0/args/packages", "valid"},
		// #221: a member is an op the quote check prices (§5.1). #357: an ask.batch member is any op an agent may call, with
		// that op's whole args: its role, order and count are ops.CheckBatch's, at admission
		{"ask.quote", `{"ops":[{"name":"app.logs","args":{"app":"a"}}]}`, "/ops/0/name", "valid"},
		{"ask.quote", `{"ops":[{"name":"ask.status","args":{}}]}`, "/ops/0/name", "valid"},
		{"ask.batch", `{"shape":"push+pr","ops":[{"name":"repo.push","args":{"remote":"o","ref":"refs/heads/agent/a/x","oid":"x"}}]}`, "", ""},
		{"ask.batch", `{"shape":"x","ops":[{"name":"os.pkg.install","args":{"packages":["hello"]}}]}`, "", ""},
		{"ask.batch", `{"shape":"x","ops":[{"name":"memory.write","args":{"scope":"procedural","title":"t","body":"b"}}]}`, "", ""},
		{"ask.batch", `{"shape":"push+pr","ops":[{"name":"gh.issue.comment","args":{"remote":"o","number":7,"body":"b"}},{"name":"app.logs","args":{"app":"a"}}]}`, "", ""},
		{"ask.batch", `{"shape":"x","ops":[{"name":"memory.write","args":{"scope":"procedural"}}]}`, "/ops/0/args/title", "present"},
		{"ask.batch", `{"shape":"x","ops":[{"name":"secret.set","args":{"name":"n","value":"v"}}]}`, "/ops/0/name", "valid"},
		{"ask.batch", `{"shape":"x","ops":[{"name":"os.update","args":{}}]}`, "/ops/0/name", "valid"},
		{"ask.batch", `{"shape":"x","ops":[{"name":"ask.quote","args":{"ops":[]}}]}`, "/ops/0/name", "valid"},
		{"ask.batch", `{"shape":"x","ops":[{"name":"ask.batch","args":{"shape":"x","ops":[]}}]}`, "/ops/0/name", "valid"},
		// #221: a clean reader opts in to tainted rows with raise: true (§5.3)
		{"memory.read", `{"scope":"agent/a","raise":true}`, "", ""},
		{"memory.read", `{"scope":"agent/a"}`, "", ""},
		{"bus.inbox.read", `{"raise":false}`, "", ""},
		{"bus.task.get", `{"taskId":"task_01JF0000000000000000000000","raise":true}`, "", ""},
		{"bus.task.get", `{"taskId":"task_01JF0000000000000000000000","raise":"yes"}`, "/raise", "boolean"},
		{"bus.inbox.ack", `{"messageId":"msg_01JF0000000000000000000000","raise":true}`, "/raise", "absent"},
		// #736: an arg with a kind passes its grammar, or INVALID_ARGS names its field with expect valid, at the gate for
		// a read (w4-agentboxd's app.status) and at the floor too
		{"app.status", `{"app":"Bad-Name"}`, "/app", "valid"},
		{"app.status", `{"app":"web2"}`, "", ""},
		{"app.status", `{"app":"my-app"}`, "/app", "valid"}, // no hyphen: svc:<agent>-<app> splits one way
		{"app.deploy", `{"app":"web","context":"."}`, "", ""},
		{"app.deploy", `{"app":"web","context":"apps/web_1/v1.2"}`, "", ""},
		{"app.deploy", `{"app":"web","context":"../web"}`, "/context", "valid"},
		{"app.deploy", `{"app":"web","context":"/abs"}`, "/context", "valid"},
		{"app.deploy", `{"app":"web","context":"a//b"}`, "/context", "valid"},
		{"app.deploy", `{"app":"web","context":"a/.git"}`, "/context", "valid"},
		{"app.deploy", `{"app":"web","context":"` + strings.Repeat("a/", 15) + `a"}`, "", ""},
		{"app.deploy", `{"app":"web","context":"` + strings.Repeat("a/", 16) + `a"}`, "/context", "valid"},
		{"file.write", `{"path":"/srv/web/a b","content":"x"}`, "/path", "valid"},
		{"file.write", `{"path":"/srv/web/../other/x","content":"x"}`, "/path", "valid"},
		{"file.write", `{"path":"/srv/web/./x","content":"x"}`, "/path", "valid"},
		{"file.write", `{"path":"/srv/web","content":"x"}`, "/path", "valid"},
		{"file.write", `{"path":"/srv/web/x/","content":"x"}`, "/path", "valid"},
		{"file.write", `{"path":"/srv/web/.well-known/a~b=c","content":"x"}`, "", ""},
		{"file.write", `{"path":"/srv/Web/x","content":"x"}`, "/path", "valid"},
		{"file.write", `{"path":"/srv/web/` + strings.Repeat("x", 256) + `","content":"x"}`, "/path", "valid"},
		{"os.pkg.install", `{"packages":["hello","pandoc=3.1.11-1"]}`, "", ""},
		{"os.pkg.install", `{"packages":["pandoc","hello"]}`, "/packages", "valid"},
		{"os.pkg.install", `{"packages":["hello","hello=2"]}`, "/packages", "valid"},
		{"os.pkg.install", `{"packages":[]}`, "/packages", "valid"},
		{"os.pkg.remove", `{"packages":["hello=2"]}`, "/packages", "valid"},
		{"os.pkg.remove", `{"packages":["hello","hello"]}`, "/packages", "valid"},
		{"workbench.add_package", `{"packages":["pandoc"]}`, "", ""},
		{"workbench.add_package", `{"package":"pandoc"}`, "/package", "absent"},
		{"os.unit.enable", `{"unit":"nginx.service"}`, "", ""},
		{"os.unit.enable", `{"unit":"nginx"}`, "/unit", "valid"},
		{"os.unit.disable", `{"unit":"-.mount"}`, "", ""},
		{"os.rollback", `{"gen":0}`, "/gen", "valid"},
		{"pkg.search", `{"query":"Hello world"}`, "/query", "valid"},
		{"pkg.search", `{"query":"libssl3"}`, "", ""},
		{"app.rollback", `{"app":"web","imageDigest":"` + strings.Repeat("a", 40) + `"}`, "/imageDigest", "valid"},
		{"workbench.plan", `{"agent":"Bad","packages":["hello"]}`, "/agent", "valid"},
	} {
		o, _ := Lookup(c.op)
		_, e := o.ValidateArgs([]byte(c.args))
		if c.field == "" && c.expect == "" {
			if e != nil {
				t.Errorf("%s %s: %v", c.op, c.args, e)
			}
			continue
		}
		if e == nil || e.Field != c.field || e.Expect != c.expect {
			t.Errorf("%s %s: got %v, want %s: %s", c.op, c.args, e, c.field, c.expect)
			continue
		}
		// the gate's and the floor's denial for it: schema-valid, the pointer and the expect, never a value
		for _, by := range []string{"gate", "floor"} {
			d := e.Denial(c.op, by)
			if _, err := ParseDenial(d.JSON()); err != nil || d.Code != "INVALID_ARGS" || d.By != by || d.Remedy[0].Expect != c.expect {
				t.Errorf("%s %s by %s: %v: %s", c.op, c.args, by, err, d.JSON())
			}
			if bytes.Contains(d.JSON(), []byte("/srv/a/x")) || bytes.Contains(d.JSON(), []byte("agentbox-op")) {
				t.Errorf("%s: the denial echoes a value: %s", c.op, d.JSON())
			}
		}
	}
	// memberOK is the whole member rule, so a quotable op must be one an agent may call, with no members of its own
	for _, o := range Registry {
		if o.Quotable && (!o.AgentCallable() || slices.ContainsFunc(o.Args, func(f Field) bool { return f.Audit == Members })) {
			t.Errorf("%s is quotable but no agent may call it, or it has members", o.Name)
		}
	}
}

// sample gives every field of fs a value of its type, so Classify then CheckAudit runs over every registry op.
func sample(fs []Field) map[string]any {
	m := map[string]any{}
	for _, f := range fs {
		switch {
		case f.Audit == Members:
			m[f.Name] = []any{map[string]any{"name": "gh.pr.create", "args": sample(mustOp("gh.pr.create").Args)}}
		case f.Type == "string":
			m[f.Name] = "secret-value-" + f.Name
		case f.Type == "integer":
			m[f.Name] = json.Number("7")
		case f.Type == "boolean":
			m[f.Name] = true
		case f.Type == "array":
			m[f.Name] = []any{"secret-value-" + f.Name}
		default:
			m[f.Name] = map[string]any{"k": "secret-value-" + f.Name}
		}
	}
	return m
}

func mustOp(n string) Op { o, _ := Lookup(n); return o }

// Every op's args and outputs, with classes applied, pass the sink check, and no hash or drop value survives; the
// unclassified args of any op with a hash or drop field fail it.
func TestClassifyPassesSink(t *testing.T) {
	for _, o := range Registry {
		for _, fs := range [][]Field{o.Args, o.Out} {
			raw := sample(fs)
			b, _ := json.Marshal(Classify(fs, raw))
			v, _ := Decode(b)
			if err := CheckAudit(o, fs, v, ""); err != nil {
				t.Errorf("%s: classified %s fails the sink: %v", o.Name, b, err)
			}
			secret := false
			for _, f := range fs {
				if f.Audit == Hash || f.Audit == Drop || f.Audit == Members {
					secret = true
					if strings.Contains(string(b), "secret-value-"+f.Name) {
						t.Errorf("%s: %s survived classification: %s", o.Name, f.Name, b)
					}
				}
			}
			b, _ = json.Marshal(raw)
			v, _ = Decode(b)
			if err := CheckAudit(o, fs, v, ""); secret && err == nil {
				t.Errorf("%s: unclassified %s passes the sink", o.Name, b)
			}
		}
	}
}

// #221: a task chooses how deep a keep value nests. A passing value costs CheckKeep no allocation, so its time and memory
// stay linear in the request; a failing string still gets its whole pointer.
func TestCheckKeepDeep(t *testing.T) {
	const depth = 9000
	var v any = "x"
	for range depth {
		v = []any{v}
	}
	if n := testing.AllocsPerRun(5, func() { CheckKeep(v, "/packages") }); n != 0 {
		t.Fatalf("CheckKeep of a passing value %d deep: %v allocations", depth, n)
	}
	raw := []byte(`{"packages":` + strings.Repeat("[", depth) + `"x"` + strings.Repeat("]", depth) + `}`)
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	if _, e := mustOp("os.pkg.install").ValidateArgs(raw); e == nil || e.Field != "/packages" || e.Expect != "valid" { // its kind, not its depth
		t.Fatal(e)
	}
	runtime.ReadMemStats(&after)
	if n := after.TotalAlloc - before.TotalAlloc; n > 16<<20 {
		t.Fatalf("ValidateArgs of %d bytes %d deep allocated %d MiB", len(raw), depth, n>>20)
	}
	var big any = strings.Repeat("b", MaxKeep+1)
	for range 3 {
		big = []any{"ok", big}
	}
	for _, c := range []struct {
		v        any
		at, want string
	}{{big, "/a", "/a/1/1/1"}, {map[string]any{"k": []any{big}}, "", "/k/0/1/1/1"}, {strings.Repeat("b", MaxKeep+1), "", "/"},
		// #221: a key is a keep string too
		{map[string]any{strings.Repeat("k", MaxKeep+1): "x"}, "", "/~x"},
		{map[string]any{"a": []any{"ok", map[string]any{strings.Repeat("k", MaxKeep+1): 1}}}, "/packages", "/packages/a/1/~x"}} {
		if err := CheckKeep(c.v, c.at); err == nil || err.Error() != c.want+": keep-class string over 1024 bytes" {
			t.Errorf("CheckKeep at %q: %v, want the pointer %s", c.at, err, c.want)
		}
	}
}
