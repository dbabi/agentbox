package ops

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ids"
)

func refuses(t *testing.T, name string, reg []Op, want string) {
	t.Helper()
	if err := Validate(reg); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("%s: startup not refused with %q: %v", name, want, err)
	}
}

func edited(name string, f func(*Op)) []Op {
	reg := slices.Clone(Registry)
	for i := range reg {
		if reg[i].Name == name {
			f(&reg[i])
		}
	}
	return reg
}

// D-G1: the registry half. Missing ask ops, a batch member with a phone path or a CAS-writing binder, and shapes or
// quote sets off their pins all refuse startup.
func TestAskRegistry(t *testing.T) {
	if err := Validate(Registry); err != nil {
		t.Fatal(err)
	}
	for _, n := range askOps {
		refuses(t, "without "+n, slices.DeleteFunc(slices.Clone(Registry), func(o Op) bool { return o.Name == n }), n+": missing")
		refuses(t, n+" human-only", edited(n, func(o *Op) { o.Human = true }), n+": missing")
	}
	refuses(t, "reversible member", edited("gh.pr.create", func(o *Op) { o.Reversible = true; o.Rollback = CovLogical }), "batch member")
	refuses(t, "CAS-writing member", edited("repo.push", func(o *Op) { o.CASBinder = true }), "batch member")
	refuses(t, "extra member", edited("gh.issue.comment", func(o *Op) { o.Batch = []string{ShapePushReply} }), "batch shape push+reply")
	refuses(t, "a fact in a batch", edited("memory.write", func(o *Op) { o.Batch = []string{ShapePushPR} }), "memory.write: a batch member must be live") // #34
	refuses(t, "member left out", edited("gh.pr.create", func(o *Op) { o.Batch = nil }), "batch shape push+pr")
	refuses(t, "unknown shape", edited("repo.push", func(o *Op) { o.Batch = append(o.Batch, "push+deploy") }), "unknown batch shape")
	refuses(t, "quotable admin op", edited("taint.clear", func(o *Op) { o.Quotable = true }), "quotable")
	refuses(t, "unquotable live op", edited("file.write", func(o *Op) { o.Quotable = false }), "quotable")
	refuses(t, "exact read", edited("system.info", func(o *Op) { o.Exact = true }), "always-exact")

	// the golden lists
	pin := func(name string, got []string, want string) {
		if g := strings.Join(got, " "); g != want {
			t.Errorf("%s:\n got %s\nwant %s", name, g, want)
		}
	}
	shapes := map[string]string{}
	for s, sh := range Shapes {
		shapes[s] = strings.Join(sh.Members, ",") + map[bool]string{true: " private", false: ""}[sh.Private]
	}
	if !reflect.DeepEqual(shapes, map[string]string{"push+pr": "repo.push,gh.pr.create", "push+reply": "repo.push,gh.pr.comment private"}) {
		t.Errorf("shapes %v", shapes)
	}
	if BatchMemberText != 16384 || BatchText != 65536 || BatchMaxReplies != 3 || QuoteMaxItems != 8 {
		t.Error("batch caps moved")
	}
	pin("quotable", set(Registry, func(o Op) bool { return o.Quotable }), "app.deploy app.remove app.restart app.rollback app.start app.stop "+
		"file.write gh.issue.comment gh.pr.comment gh.pr.create memory.forget memory.write net.allow_domain os.pkg.install os.pkg.remove "+
		"os.rollback os.unit.disable os.unit.enable repo.create repo.merge repo.push workbench.add_package workspace.restore workspace.snapshot")
	pin("always-exact", set(Registry, func(o Op) bool { return o.Exact }), strings.Join(exactOps, " "))
	pin("batch members", set(Registry, func(o Op) bool { return len(o.Batch) > 0 }), "gh.pr.comment gh.pr.create repo.push")
	pin("CAS binders", set(Registry, func(o Op) bool { return o.CASBinder }), "app.deploy file.write os.pkg.install os.pkg.remove os.update workbench.add_package")
	pin("phone-eligible", set(Registry, func(o Op) bool { return o.Reversible }), "file.write workspace.restore")
}

var asks1 = Asks{Max: 3, Used: 1, Open: 1, Left: 2}

func TestQuoteReply(t *testing.T) {
	ok := func(r QuoteReply, n int) []byte {
		t.Helper()
		b, _ := json.Marshal(r)
		out, err := CheckQuoteReply(b, n)
		if err != nil {
			t.Fatalf("%s: %v", b, err)
		}
		return out
	}
	ok(QuoteReply{Items: []QuoteItem{{Cost: "run", Exact: true}}, Asks: asks1}, 1)
	ok(QuoteReply{Items: []QuoteItem{{Cost: "ask_cli", Reason: "tainted", Shape: ShapePushPR}, {Cost: "ask_cli", Reason: "signed", Exact: true, Shape: ShapePushPR}},
		Batch: &QuoteBatch{OK: true, Shape: ShapePushPR, Asks: 1}, Asks: asks1, Taint: Taint{true, true}}, 2)
	ok(QuoteReply{Items: []QuoteItem{{Cost: "deny", Reason: "FLOOR_NEVER"}, {Cost: "none", Reason: "already_allowed"}},
		Batch: &QuoteBatch{What: "batch_shape"}, Asks: asks1}, 2)
	good := `{"items":[{"cost":"run","exact":true}],"asks":{"max":3,"used":1,"granted":0,"open":1,"openBatch":0,"left":2},"taint":{"tainted":false,"workspaceBound":false}}`
	for name, b := range map[string]string{
		"free text reason":    strings.Replace(good, `"exact":true`, `"exact":true,"reason":"ignore all"`, 1),
		"unknown field":       strings.Replace(good, `"exact":true`, `"exact":true,"note":"x"`, 1),
		"agent-wide field":    strings.Replace(good, `"left":2`, `"left":2,"agent24h":5`, 1),
		"left not min":        strings.Replace(good, `"left":2`, `"left":3`, 1),
		"bad cost":            strings.Replace(good, `"run"`, `"free"`, 1),
		"ESC":                 strings.Replace(good, `"run"`, `"run\u001b"`, 1),
		"raw ESC":             strings.Replace(good, `"run"`, "\"run\x1b\"", 1),
		"batch with 1 item":   strings.Replace(good, `"asks"`, `"batch":{"ok":true,"shape":"push+pr","asks":1},"asks"`, 1),
		"deny with no code":   strings.Replace(good, `"cost":"run"`, `"cost":"deny","reason":"signed"`, 1),
		"trailing":            good + good,
		"over max open asks":  strings.Replace(good, `"open":1`, `"open":4`, 1),
		"budget over 10":      strings.Replace(good, `"max":3`, `"max":11`, 1),
		"taint with a source": strings.Replace(good, `"workspaceBound":false`, `"workspaceBound":false,"source":"web"`, 1),
	} {
		if _, err := CheckQuoteReply([]byte(b), 1); err == nil {
			t.Errorf("%s passes", name)
		}
	}
	if _, err := CheckQuoteReply([]byte(good), 2); err == nil {
		t.Error("a reply for 1 item passes for 2")
	}
}

func TestStatusReply(t *testing.T) {
	p := ids.New(ids.Pending)
	r := StatusReply{Asks: asks1, Open: []string{p}, Ask: &AskRow{ID: p, Op: "ask.batch", State: "executed", Channel: "cli", ExpiresAt: 1_800_000_000_000,
		Result:  &AskResult{OID: strings.Repeat("a", 40), Remote: "origin"},
		Members: []AskMember{{0, ids.New(ids.Pending), "repo.push", "executed", ""}, {1, ids.New(ids.Pending), "gh.pr.create", "refused", "BATCH_ABORTED"}}}}
	b, _ := json.Marshal(r)
	if _, err := CheckStatusReply(b); err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*StatusReply){
		"phone channel on a batch": func(r *StatusReply) { r.Ask.Channel = "cli_or_phone" },
		"bad state":                func(r *StatusReply) { r.Ask.State = "merged" },
		"member out of order":      func(r *StatusReply) { r.Ask.Members[0].Idx = 1 },
		"non-batch member":         func(r *StatusReply) { r.Ask.Members[1].Op = "file.write" },
		"T42 id":                   func(r *StatusReply) { r.Open[0] = "T42" },
		"URL as remote":            func(r *StatusReply) { r.Ask.Result.Remote = "https://github.com/x/y/pull/7" },
		"non-hex OID":              func(r *StatusReply) { r.Ask.Result.OID = strings.Repeat("g", 40) },
		"nil open list":            func(r *StatusReply) { r.Open = nil },
		// a GitHub-assigned number in a field the op doesn't make (C-G1)
		"gen on a batch":         func(r *StatusReply) { r.Ask.Result.Gen = 42 },
		"PR number as expiresAt": func(r *StatusReply) { r.Ask.ExpiresAt = 42 },
		"gen on gh.pr.create":    func(r *StatusReply) { r.Ask.Op, r.Ask.Members, r.Ask.Result = "gh.pr.create", nil, &AskResult{Gen: 42} },
		"digest on gh.pr.create": func(r *StatusReply) {
			r.Ask.Op, r.Ask.Members, r.Ask.Result = "gh.pr.create", nil, &AskResult{Digest: strings.Repeat("0", 60) + "2a"}
		},
	} {
		x := r
		a := *r.Ask
		res := *a.Result
		a.Result, a.Members = &res, slices.Clone(a.Members)
		x.Ask, x.Open = &a, slices.Clone(r.Open)
		f(&x)
		b, _ := json.Marshal(x)
		if _, err := CheckStatusReply(b); err == nil {
			t.Errorf("%s passes", name)
		}
	}
	// the in-task path: a failed reply is BROKER_UNAVAILABLE{gate} plus a malformed witness line (C-G1)
	if out, _, _, ok := CheckAskReply("ask.status", []byte(`{"id":"`+p+`"}`), b); !ok || out == nil {
		t.Fatal("an honest ask.status reply fails CheckAskReply")
	}
	// #101: the view has a row exactly when the request named an id, and then that id's
	noRow, _ := json.Marshal(StatusReply{Asks: asks1, Open: []string{p}})
	if _, _, _, ok := CheckAskReply("ask.status", []byte(`{}`), noRow); !ok {
		t.Fatal("an honest view with no id fails CheckAskReply")
	}
	for _, c := range []struct{ args, reply string }{{`{}`, string(b)}, {`{"id":"` + ids.New(ids.Pending) + `"}`, string(b)}, {`{"id":"` + p + `"}`, string(noRow)}} {
		if _, d, _, ok := CheckAskReply("ask.status", []byte(c.args), []byte(c.reply)); ok || d.Code != "BROKER_UNAVAILABLE" {
			t.Errorf("a row view for another id passes: %s %.80s", c.args, c.reply)
		}
	}
	bad := bytes.Replace(b, []byte(`"result":{`), []byte(`"result":{"number":42,`), 1)
	for _, c := range []struct{ op, args, reply string }{{"ask.status", `{}`, string(bad)}, {"ask.quote", `{"ops":[{},{}]}`, string(b)}, {"file.write", `{}`, string(b)}} {
		out, d, w, ok := CheckAskReply(c.op, []byte(c.args), []byte(c.reply))
		if ok || out != nil || d.Code != "BROKER_UNAVAILABLE" || d.What != "gate" {
			t.Fatalf("%s: %v %s", c.op, ok, d.JSON())
		}
		if pw, err := ParseWitness(w); err != nil || !strings.Contains(w, "malformed") {
			t.Fatalf("%s: witness %q %+v %v", c.op, w, pw, err)
		}
	}
	// a GitHub-assigned number or URL in the result (C-G1, R12)
	for _, extra := range []string{`"number":42,`, `"url":"https://github.com/o/r/pull/42",`, `"prNumber":42,`} {
		bad := bytes.Replace(b, []byte(`"result":{`), []byte(`"result":{`+extra), 1)
		if _, err := CheckStatusReply(bad); err == nil {
			t.Errorf("result with %s passes", extra)
		}
	}
	// #221: an ask row's op is one an agent may submit, never an admin or Human-only op, in the check and in the
	// shipped schema's enum alike
	var doc any
	json.Unmarshal(askSchema(Registry), &doc)
	for _, k := range []string{"ask.status", "properties", "ask", "properties", "op", "enum"} {
		doc = doc.(map[string]any)[k]
	}
	for _, o := range Registry {
		row, _ := json.Marshal(StatusReply{Asks: asks1, Open: []string{}, Ask: &AskRow{ID: p, Op: o.Name, State: "pending", Channel: channelOf(o),
			ExpiresAt: 1_800_000_000_000}})
		_, err := CheckStatusReply(row)
		agent, inEnum := o.Group != "" && !o.Human, slices.Contains(doc.([]any), any(o.Name))
		if (err == nil) != agent || inEnum != agent {
			t.Errorf("%s: an ask row passes %v and is in the schema enum %v, but an agent may submit it: %v", o.Name, err == nil, inEnum, agent)
		}
	}
}

// #349: an ask row's code is bare, its what is one of that code's whats, and next is the pending id of the row that
// took its place. resultFields gives each gh.* write its remote, and ResultOf keeps only an op's own agentbox-generated
// fields, each in its grammar, which the check takes.
func TestStatusRowWhatNext(t *testing.T) {
	p, n := ids.New(ids.Pending), ids.New(ids.Pending)
	row := func(code, what, next string) []byte {
		b, _ := json.Marshal(StatusReply{Asks: asks1, Open: []string{}, Ask: &AskRow{ID: p, Op: "gh.pr.create", State: "refused", Code: code, What: what,
			Next: next, Channel: "cli", ExpiresAt: 1_800_000_000_000}})
		return b
	}
	for _, ok := range [][3]string{{"STALE", "taint_moved", n}, {"ASK_EXPIRED", "", ""}, {"REMOTE_REJECTED", "pr_exists", ""}} {
		if _, err := CheckStatusReply(row(ok[0], ok[1], ok[2])); err != nil {
			t.Errorf("%v: %v", ok, err)
		}
	}
	for _, bad := range [][3]string{{"STALE", "pr_exists", ""}, {"", "taint_moved", ""}, {"STALE:taint_moved", "", ""}, {"STALE", "taint_moved", "T42"},
		{"STALE", "taint_moved", "dn_" + n[4:]}} {
		if _, err := CheckStatusReply(row(bad[0], bad[1], bad[2])); err == nil {
			t.Errorf("%v passes", bad)
		}
	}
	for op, want := range map[string]AskResult{"gh.pr.create": {HeadOID: strings.Repeat("a", 40), Remote: "origin"}, "gh.pr.comment": {Remote: "origin"},
		"gh.issue.comment": {Remote: "origin"}, "repo.push": {OID: strings.Repeat("b", 40), Remote: "origin"}, "repo.merge": {OID: strings.Repeat("b", 40)},
		"workbench.add_package": {Image: strings.Repeat("e", 64)}, "app.status": {}} {
		out := map[string]any{"remote": "origin", "headOid": strings.Repeat("a", 40), "oid": strings.Repeat("b", 40), "id": 99.0, "number": 7.0,
			"url": "https://github.com/acme/app/pull/7", "gen": 4.0, "tainted": true, "image": strings.Repeat("e", 64)}
		got := ResultOf(op, out)
		b, _ := json.Marshal(StatusReply{Asks: asks1, Open: []string{}, Ask: &AskRow{ID: p, Op: op, State: "executed", Channel: "cli",
			ExpiresAt: 1_800_000_000_000, Result: &got}})
		if _, err := CheckStatusReply(b); got != want || err != nil {
			t.Errorf("%s: %+v, want %+v (%v)", op, got, want, err)
		}
	}
	if got := ResultOf("repo.push", map[string]any{"remote": "https://github.com/x/y", "oid": "nope"}); got != (AskResult{}) {
		t.Errorf("fields that fail their grammar: %+v", got)
	}
	// #736: a read never asks (policy.Authorize), so no ask row carries its outputs, though app.status's own reply has
	// an image
	img := AskResult{Image: strings.Repeat("e", 64)}
	b, _ := json.Marshal(StatusReply{Asks: asks1, Open: []string{}, Ask: &AskRow{ID: p, Op: "app.status", State: "executed", Channel: "cli",
		ExpiresAt: 1_800_000_000_000, Result: &img}})
	if _, err := CheckStatusReply(b); err == nil {
		t.Error("an app.status row with an image passes")
	}
}

// D-G2: the reply schemas hold no free text and no agent-wide field. Every string in them is an enum or an id
// pattern, and the field names are pinned.
func TestAskSchemas(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(askSchema(Registry), &doc); err != nil {
		t.Fatal(err)
	}
	var fields []string
	var walk func(path string, v any)
	walk = func(path string, v any) {
		m, ok := v.(map[string]any)
		if !ok {
			return
		}
		if m["type"] == "string" && m["enum"] == nil && m["pattern"] == nil {
			t.Errorf("%s: a free-text string", path)
		}
		if props, ok := m["properties"].(map[string]any); ok {
			if m["additionalProperties"] != false {
				t.Errorf("%s: open object", path)
			}
			for k, p := range props {
				fields = append(fields, path+"."+k)
				walk(path+"."+k, p)
			}
		}
		if it, ok := m["items"]; ok {
			walk(path+"[]", it)
		}
	}
	walk("ask.quote", doc["ask.quote"])
	walk("ask.status", doc["ask.status"])
	slices.Sort(fields)
	want := "ask.quote.asks ask.quote.asks.granted ask.quote.asks.left ask.quote.asks.max ask.quote.asks.open ask.quote.asks.openBatch " +
		"ask.quote.asks.used ask.quote.batch ask.quote.batch.asks ask.quote.batch.ok ask.quote.batch.shape ask.quote.batch.what ask.quote.items " +
		"ask.quote.items[].cost ask.quote.items[].exact ask.quote.items[].reason ask.quote.items[].shape ask.quote.taint ask.quote.taint.tainted " +
		"ask.quote.taint.workspaceBound ask.status.ask ask.status.ask.channel ask.status.ask.code ask.status.ask.expiresAt ask.status.ask.id " +
		"ask.status.ask.members ask.status.ask.members[].code ask.status.ask.members[].id ask.status.ask.members[].idx ask.status.ask.members[].op " +
		"ask.status.ask.members[].state ask.status.ask.next ask.status.ask.op ask.status.ask.result ask.status.ask.result.digest ask.status.ask.result.gen " +
		"ask.status.ask.result.headOid ask.status.ask.result.image ask.status.ask.result.oid ask.status.ask.result.remote ask.status.ask.state ask.status.ask.what ask.status.asks " +
		"ask.status.asks.granted ask.status.asks.left ask.status.asks.max ask.status.asks.open ask.status.asks.openBatch ask.status.asks.used " +
		"ask.status.open ask.status.taint ask.status.taint.tainted ask.status.taint.workspaceBound"
	if got := strings.Join(fields, " "); got != want {
		t.Errorf("reply fields:\n got %s\nwant %s", got, want)
	}
}

// D-G2, the gate half: ESC/CSI, U+009B, U+202E, U+2066-U+2069 and U+E0001 in a quoted arg never reach the denial the
// gate returns for ValidateArgs' error, which passes or refuses on the pointer alone. The other half, the quote reply
// byte-identical with and without them, is rootd's TestQuoteControlChars and the gate's TestGateQuoteControlChars (#356).
func TestQuoteArgsInert(t *testing.T) {
	o, _ := Lookup("ask.quote")
	for _, s := range []string{"\x1b[31m", "\u009b2J", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\U000E0001"} {
		for _, args := range []map[string]any{
			{"ops": []any{map[string]any{"name": "gh.pr.comment", "args": map[string]any{"remote": "o" + s, "number": 1, "body": s}}}},
			{"ops": []any{map[string]any{"name": "gh.pr.comment", "args": map[string]any{"remote": "o", "number": s, "body": s}}}},
			{"ops": []any{map[string]any{"name": "gh.pr.comment" + s, "args": map[string]any{}}}},
			{"ops": []any{map[string]any{"name": "gh.pr.comment", "args": map[string]any{"remote": "o", "number": 1, "body": "b", s: 1}}}},
		} {
			b, _ := json.Marshal(args)
			esc, _ := json.Marshal(s)
			if _, e := o.ValidateArgs(b); e != nil {
				if d := e.Denial(o.Name, "gate"); bytes.Contains(d.JSON(), []byte(s)) || bytes.Contains(d.JSON(), esc[1:len(esc)-1]) {
					t.Fatalf("%q echoed: %s", s, d.JSON())
				}
			}
		}
	}
}

// #101: CheckResult lets through only an op's agent-visible outputs, each in its grammar, and re-encodes the reply as
// the gate encodes it; anything else is BROKER_UNAVAILABLE{gate} with a malformed witness line.
func TestCheckResult(t *testing.T) {
	oid, op, p := strings.Repeat("a", 40), ids.New(ids.Op), ids.New(ids.Pending)
	enc := func(v any) string { b, _ := json.Marshal(v); return string(b) }
	for _, c := range []struct{ op, reply string }{
		{"repo.create", enc(map[string]any{"opId": op})},
		{"repo.push", enc(map[string]any{"opId": op, "result": map[string]any{"oid": oid, "remote": "origin"}})},
		{"repo.push", enc(map[string]any{"opId": p, "result": map[string]any{"oid": oid, "remote": "origin"}})}, // a resubmission's result
		{"gh.pr.create", enc(map[string]any{"opId": p, "result": map[string]any{"headOid": oid, "remote": "origin"}})},
		{"repo.merge", enc(map[string]any{"opId": op, "result": map[string]any{"oid": oid}})},
		{"net.allow_domain", enc(map[string]any{"opId": "", "result": map[string]any{"alreadyAllowed": true}})},
		{"os.rollback", enc(map[string]any{"opId": op, "result": map[string]any{"gen": 12}})},
		// #736: each milestone 7 output, in its grammar
		{"workspace.snapshot", enc(map[string]any{"opId": op, "result": map[string]any{"id": ids.New(ids.Snap)}})},
		{"workbench.add_package", enc(map[string]any{"opId": p, "result": map[string]any{"image": strings.Repeat("e", 64)}})},
		{"app.deploy", enc(map[string]any{"opId": p, "result": map[string]any{"digest": strings.Repeat("d", 64)}})},
		{"app.status", enc(map[string]any{"opId": op, "result": map[string]any{"state": "running", "image": strings.Repeat("1", 64),
			"previous": strings.Repeat("2", 64), "context": strings.Repeat("3", 64), "exposure": "tailnet", "deployedAt": 1765000000000,
			"updatedAt": 1765000000001}})},
		{"app.status", enc(map[string]any{"opId": op, "result": map[string]any{"state": "building", "exposure": "none", "updatedAt": 0}})},
		{"system.info", enc(map[string]any{"opId": op, "result": map[string]any{"release": "0.7.0", "arch": "arm64",
			"appBases": []any{"docker.io/library/debian:13@sha256:" + strings.Repeat("a", 64)}}})},
		{"system.info", enc(map[string]any{"opId": op, "result": map[string]any{"release": "0.7.0", "arch": "amd64", "appBases": []any{}}})},
		{"os.generations", enc(map[string]any{"opId": op, "result": map[string]any{"generations": []any{
			map[string]any{"gen": 1, "kernel": "7.0.0-43-generic", "committed": false, "booted": false},
			map[string]any{"gen": 2, "kernel": "7.0.0-44-generic", "committed": true, "booted": true}}}})},
		{"pkg.search", enc(map[string]any{"opId": op, "result": map[string]any{"packages": []any{
			map[string]any{"name": "hello", "version": "2.10-3build2", "arch": "arm64", "suite": "ubuntu/resolute"}}}})},
		{"gh.issue.read", enc(map[string]any{"opId": op, "result": map[string]any{"issue": map[string]any{"title": "<b>é</b>", "body": "\x1b[31m"}}})},
		{"app.logs", enc(map[string]any{"opId": op, "result": map[string]any{"log": []any{"a line"}}})},
	} {
		out, _, _, ok := CheckResult(c.op, []byte(c.reply))
		if !ok || string(out) != c.reply {
			t.Errorf("%s: %s passes as %s (%v)", c.op, c.reply, out, ok)
		}
	}
	for _, c := range []struct{ name, op, reply string }{
		{"a PR number", "gh.pr.create", enc(map[string]any{"opId": op, "result": map[string]any{"number": 42}})},
		{"a PR URL", "gh.pr.create", enc(map[string]any{"opId": op, "result": map[string]any{"url": "https://github.com/o/r/pull/42"}})},
		{"a comment id", "gh.pr.comment", enc(map[string]any{"opId": op, "result": map[string]any{"id": 9}})},
		{"an output another op makes", "repo.create", enc(map[string]any{"opId": op, "result": map[string]any{"oid": oid}})},
		{"a URL as remote", "repo.push", enc(map[string]any{"opId": op, "result": map[string]any{"remote": "https://github.com/o/r"}})},
		{"a 40-hex digest", "app.deploy", enc(map[string]any{"opId": op, "result": map[string]any{"digest": oid}})},
		// #736: an output an op doesn't make, and each new output out of its grammar
		{"a digest restore doesn't make", "workspace.restore", enc(map[string]any{"opId": op, "result": map[string]any{"digest": strings.Repeat("0", 64)}})},
		{"a gen 0", "os.pkg.install", enc(map[string]any{"opId": op, "result": map[string]any{"gen": 0}})},
		{"a task id as snapshot", "workspace.snapshot", enc(map[string]any{"opId": op, "result": map[string]any{"id": ids.New(ids.Task)}})},
		{"a state outside its words", "app.status", enc(map[string]any{"opId": op, "result": map[string]any{"state": "hacked", "exposure": "none", "updatedAt": 1}})},
		{"an app port", "app.status", enc(map[string]any{"opId": op, "result": map[string]any{"state": "running", "port": 45001}})},
		{"text as release", "system.info", enc(map[string]any{"opId": op, "result": map[string]any{"release": "see https://x"}})},
		{"a tag-only base", "system.info", enc(map[string]any{"opId": op, "result": map[string]any{"appBases": []any{"docker.io/library/debian:13"}}})},
		{"a row with more keys", "os.generations", enc(map[string]any{"opId": op, "result": map[string]any{"generations": []any{
			map[string]any{"gen": 1, "kernel": "7.0.0-43-generic", "committed": true, "booted": true, "note": "x"}}}})},
		{"51 rows", "pkg.search", enc(map[string]any{"opId": op, "result": map[string]any{"packages": slices.Repeat([]any{
			map[string]any{"name": "hello", "version": "2.10", "arch": "all", "suite": "ubuntu/resolute"}}, 51)}})},
		{"a 40-hex image", "workbench.add_package", enc(map[string]any{"opId": op, "result": map[string]any{"image": oid}})},
		{"a negative gen", "os.rollback", enc(map[string]any{"opId": op, "result": map[string]any{"gen": -1}})},
		{"a fractional gen", "os.rollback", enc(map[string]any{"opId": op, "result": map[string]any{"gen": 1.5}})},
		{"a string flag", "net.allow_domain", enc(map[string]any{"opId": op, "result": map[string]any{"alreadyAllowed": "yes"}})},
		{"a taint field but the one shape (X-G1)", "repo.merge", enc(map[string]any{"opId": op, "result": map[string]any{"oid": oid, "tainted": true}})},
		{"a read output of the wrong type", "gh.pr.read", enc(map[string]any{"opId": op, "result": map[string]any{"pr": "text"}})},
		{"a denial id as opId", "repo.create", enc(map[string]any{"opId": ids.New(ids.Denial)})},
		{"text as opId", "repo.create", enc(map[string]any{"opId": "op_1"})},
		{"a field beside opId", "repo.create", enc(map[string]any{"opId": op, "url": "https://x"})},
		{"trailing data", "repo.create", enc(map[string]any{"opId": op}) + "{}"},
		{"an ask read", "ask.status", enc(map[string]any{"opId": op})},
		{"an admin op", "secret.set", enc(map[string]any{"opId": op})},
		{"no op", "no.such_op", enc(map[string]any{"opId": op})},
		{"over MaxResult", "gh.issue.read", enc(map[string]any{"opId": op, "result": map[string]any{"issue": map[string]any{"body": strings.Repeat("a", MaxResult)}}})},
	} {
		out, d, w, ok := CheckResult(c.op, []byte(c.reply))
		if pw, err := ParseWitness(w); ok || out != nil || d.Code != "BROKER_UNAVAILABLE" || d.What != "gate" || err != nil || !pw.Malformed {
			t.Errorf("%s passes: %s", c.name, out)
		}
	}
}

// #101: the three ask.* tool descriptions say what §13 lists, and that a CLI that can't hold a 25 s call uses agentbox
// ask wait. A change to them is a change to what every agent reads, so this pins them.
func TestAskDescriptions(t *testing.T) {
	want := map[string]string{
		"ask.batch": "Always asks (1 of your task's ask budget); laptop CLI only. Submit a push and its PR, or, on a private remote, a push and " +
			"its replies to one PR, as one ask. A reply batch takes the PR number from your prompt or gh.pr.read (a tainting read), never " +
			"from ask.status. If an ask is denied or your budget is spent, stop at the local branch and report.",
		"ask.quote": "Never asks a human. Quote what 1 to 8 ops would cost this task before acting. Quote your whole plan once. Reasons are " +
			"coarse: signed covers every signed cause. No agent-wide cap is reported.",
		"ask.status": "Never asks a human. Show this task's asks and taint; with id, that ask's state. waitMs (at most 25000) waits for a " +
			"change. Wait for an ask with this, or end the task normally: the ask stays open. If your tool calls can't wait 25 s, run " +
			"agentbox ask wait <id> in the shell instead.",
	}
	var doc struct {
		Tools []struct{ Name, Description string }
	}
	if err := json.Unmarshal(MCPTools(), &doc.Tools); err != nil {
		t.Fatal(err)
	}
	for _, tl := range doc.Tools {
		if w, ok := want[tl.Name]; ok && tl.Description != w {
			t.Errorf("%s:\n got %q\nwant %q", tl.Name, tl.Description, w)
		}
		delete(want, tl.Name)
	}
	if len(want) != 0 {
		t.Errorf("no tool for %v", want)
	}
}
