package ops

import (
	"bytes"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

// code-82 (X-G2, #736): each op milestone 7 builds declares the codes it can get back, from where its request goes:
// the gate, then rootd's floor and executor. A read declares no effect code, since it never asks; a read that taints
// its output declares its INTENT's AUDIT_UNAVAILABLE. A denial with each new what passes the in-task check for an op
// that declares its code.
func TestMilestone7Codes(t *testing.T) {
	read := []string{"INVALID_ARGS", "TASK_ENDED", "CAP_REACHED", "NOT_FOUND_OR_NOT_OWNED", "DENIED_POLICY", "POLICY_ERROR", "BUS_REFUSED",
		"BUSY", "FLOOR_NEVER", "EFFECT_FAILED", "BROKER_UNAVAILABLE"}
	effect := slices.Concat(read, []string{"AUDIT_UNAVAILABLE", "STALE", "INDETERMINATE", "NEEDS_SIGNATURE", "ASK_DENIED", "ASK_EXPIRED",
		"ASK_CAP", "ADMISSION_REJECTED"})
	with := func(base []string, more ...string) []string { return slices.Concat(base, more) }
	want := map[string][]string{
		"app.status": read, "os.generations": read, "pkg.search": read, "system.info": read,
		"app.logs":   with(read, "AUDIT_UNAVAILABLE"),
		"app.deploy": with(effect, "HUMAN_ONLY"), // a deputy host in the manifest's egress (#747)
		"app.remove": effect, "app.restart": effect, "app.rollback": effect, "app.start": effect, "app.stop": effect, "file.write": effect,
		"os.pkg.install": effect, "os.pkg.remove": effect, "os.rollback": effect, "os.unit.disable": effect, "os.unit.enable": effect,
		"workbench.add_package": effect,
		"workspace.restore":     with(effect, "NESTED_SUBVOLUME"), "workspace.snapshot": with(effect, "NESTED_SUBVOLUME"),
		"os.update": nil, // no agent may call it (issues-121): it declares none
	}
	for op, w := range want {
		o, ok := Lookup(op)
		if got := slices.Sorted(slices.Values(o.Codes)); !ok || !slices.Equal(got, slices.Sorted(slices.Values(w))) {
			t.Errorf("%s declares %v, want %v", op, o.Codes, w)
		}
		// every op with no executor yet answers FLOOR_NEVER{never_available}, which its in-task check passes
		if len(w) > 0 {
			d := Deny(FloorNever, "never_available", Slots{Op: op, By: "floor"})
			if _, _, ok := CheckDenial(op, []byte(`{}`), Sent{}, d.JSON()); !ok {
				t.Errorf("%s: FLOOR_NEVER{never_available} fails the in-task check", op)
			}
		}
	}
	limit := int64(65536)
	for _, c := range []struct {
		code       Code
		what, op   string
		args, next string
	}{
		{CapReached, "snapshots_task", "workspace.snapshot", `{}`, "human"},
		{CapReached, "live_apps", "app.deploy", `{"app":"web","context":"."}`, "human"},
		{AdmissionRejected, "file_too_large", "file.write", `{"path":"/srv/web/a","content":"x"}`, "fix"},
		{FloorNever, "kernel_floor", "os.rollback", `{"gen":3}`, "stop"},
		{EffectFailed, "image_env", "app.deploy", `{"app":"web","context":"."}`, "fix"},
		{EffectFailed, "image_label", "app.deploy", `{"app":"web","context":"."}`, "fix"},
		{EffectFailed, "image_workdir", "app.deploy", `{"app":"web","context":"."}`, "fix"},
		{EffectFailed, "image_user", "app.deploy", `{"app":"web","context":"."}`, "fix"},
		{EffectFailed, "image_checkpoint", "app.deploy", `{"app":"web","context":"."}`, "fix"},
		{EffectFailed, "image_layers", "app.deploy", `{"app":"web","context":"."}`, "fix"},
		{EffectFailed, "image_config", "app.deploy", `{"app":"web","context":"."}`, "fix"},
		{EffectFailed, "memory", "app.start", `{"app":"web"}`, "fix"},
	} {
		d := Deny(c.code, c.what, Slots{Op: c.op, By: "floor", Limit: &limit})
		got, w, ok := CheckDenial(c.op, []byte(c.args), Sent{}, d.JSON())
		if !ok || got.What != c.what || string(got.Next) != c.next || !slices.Contains(mustOp(c.op).Codes, got.Code) || c.next == "fix" && got.Remedy[0].Kind != RemFix {
			t.Errorf("%s{%s} for %s: %v %s next %s, remedy %v, witness %q", c.code, c.what, c.op, ok, got.What, got.Next, got.Remedy, w)
		}
	}
	// EGRESS_NOT_ALLOWLISTED{app} is the proxy's answer on an app's egress socket (#750), to no op: its strict parse and its
	// header, which a forwarder reads, keep the what, and its remedy is a deploy that lists the host, not net.allow_domain
	d := Deny(EgressNotAllowlisted, "app", Slots{By: "proxy", Subject: Subject{Host: "x.example", Port: 443}})
	if p, err := ParseDenial(d.JSON()); err != nil || p.What != "app" || p.Next != Fix || p.Remedy[0].Kind != RemFix || p.Remedy[0].Op != "" {
		t.Errorf("EGRESS_NOT_ALLOWLISTED{app}: %v %s", err, d.JSON())
	}
	if c, h, ok := ParseDenialHeader(DenialHeader(d)); !ok || c != EgressNotAllowlisted || h.What != "app" {
		t.Errorf("EGRESS_NOT_ALLOWLISTED{app}'s header: %v %+v", ok, h)
	}
}

// #370: both denials of a Claude login say so in their message, and the one for a login that Anthropic refused names
// the command that saves a new one, not the one for the box's API key.
func TestLoginDenials(t *testing.T) {
	for _, c := range []struct {
		code       Code
		msg, admin string
		status     int
	}{
		{KeysRequestRejected, "A Claude login works only in an attach session of the agent it was saved for", "agentbox task show", 403},
		{KeysUpstream, "Anthropic refused this session's Claude login", "agentbox attach login", 502},
	} {
		d := Deny(c.code, "login", Slots{By: "keys"})
		p, err := ParseDenial(d.JSON())
		if err != nil || p.What != "login" || p.Next != Human || len(p.Remedy) != 1 || p.Remedy[0].Admin != c.admin || !strings.HasPrefix(p.Msg, c.msg) || Status(d) != c.status {
			t.Errorf("%v %d %s", err, Status(d), d.JSON())
		}
	}
	// #1131: what a new box meets first. A task's answer shows only the message, so that names the command, and the vendor's own state doesn't
	for what, c := range map[string]struct {
		code       Code
		admin, msg string
	}{
		"auth":            {KeysUpstream, "agentbox secret set", "agentbox secret set --name anthropic-api-key (for OpenAI: openai-api-key)"},
		"not_allowlisted": {KeysUpstream, "agentbox egress allow", "agentbox egress allow --svc keys --entry api.anthropic.com:443 (for OpenAI: api.openai.com:443)"},
		"agent":           {KeysBudget, "agentbox budget set", "has less left than this request may cost. It starts anew at 00:00 UTC. An admin sees the limits with agentbox budget show, and raises one with agentbox budget set."},
		"trace":           {KeysBudget, "agentbox budget set", "this task and all that it started has less left than this request may cost. An admin sees the limits with agentbox budget show, and raises one with agentbox budget set."},
	} {
		d := Deny(c.code, what, Slots{By: "keys"})
		if len(d.Remedy) != 1 || d.Remedy[0].Kind != RemHuman || d.Remedy[0].Admin != c.admin || !strings.HasSuffix(d.Msg, c.msg) || d.Next != Human {
			t.Errorf("%s: %s", what, d.JSON())
		}
	}
	for what, msg := range map[string]string{ // #1137: a task's answer shows only the message, so that names the commands
		"agent": "has less left than this request may cost. It starts anew at 00:00 UTC. An admin sees the limits with agentbox budget show, and raises one with agentbox budget set.",
		"trace": "this task and all that it started has less left than this request may cost. An admin sees the limits with agentbox budget show, and raises one with agentbox budget set.",
	} {
		if d := Deny(KeysBudget, what, Slots{By: "keys"}); d.Remedy[0].Admin != "agentbox budget set" || !strings.HasSuffix(d.Msg, msg) || d.Next != Human {
			t.Errorf("%s: %s", what, d.JSON())
		}
	}
	i := slices.IndexFunc(CodeTable, func(d CodeDef) bool { return d.Name == "KEYS_UPSTREAM" })
	c := slices.Clone(CodeTable)
	c[i].WhatAdmin = map[string]string{"logon": "agentbox attach login"}
	if errs := validateCodes(c, genCodes); len(errs) != 1 {
		t.Errorf("a human command for an unknown what: %v", errs)
	}
}

// issues-119 (C-G1, #736), TestGoldenAppendOnly's half for what came after m6-rc2: milestones 7 and 8 append whats and no
// code. m6-rc2's list begins each line of this one, and once this list is the golden, a rename or a drop of one of its
// new whats is refused, as opsgen and ci.yml refuse it.
func milestone7AppendOnly(t *testing.T) {
	m6, err := os.ReadFile("testdata/codes-m6-rc2.golden")
	if err != nil {
		t.Fatal(err)
	}
	g := golden(CodeTable)
	if err := AppendOnly(m6, g); err != nil {
		t.Fatalf("m6-rc2 to now: %v", err)
	}
	if n := bytes.Count(m6, []byte("\n")); n != len(CodeTable) {
		t.Fatalf("m6-rc2 has %d codes, the table %d: no milestone after it adds one", n, len(CodeTable))
	}
	added := 0
	for _, w := range []string{"snapshots_task:human", "file_too_large:fix", "kernel_floor:stop", "image_env:fix", "image_label:fix",
		"image_workdir:fix", "image_user:fix", "image_checkpoint:fix", "image_layers:fix", "image_config:fix", "app:fix", "login:human",
		"live_apps:human", "memory:fix", "chain:stop", "not_allowlisted:human"} { // the last two are milestone 8's (#949) and 9's (#1131)
		if bytes.Contains(m6, []byte(" "+w)) || !bytes.Contains(g, []byte(" "+w)) {
			t.Errorf("%s: not a new what", w)
			continue
		}
		added++
		name, next, _ := strings.Cut(w, ":")
		for change, b := range map[string][]byte{
			"renamed":      bytes.Replace(g, []byte(" "+w), []byte(" "+name+"x:"+next), 1),
			"dropped":      bytes.Replace(g, []byte(" "+w), nil, 1),
			"a next moved": bytes.Replace(g, []byte(" "+w), []byte(" "+name+":stop"), 1),
		} {
			if next == "stop" && change == "a next moved" {
				continue
			}
			if AppendOnly(g, b) == nil {
				t.Errorf("%s %s passes", w, change)
			}
		}
	}
	if added != 16 {
		t.Errorf("%d new whats, want 16", added)
	}
}

// #736: DENY and DENY_FLOOD take an optional limit, the cap a refusal names (#738), and app, the app form of a
// refusal on an app's own socket (#750); a negative limit and an app number outside 1 to MaxApp are NACKed, as the
// generated DENY schema refuses them.
func TestDenyLimitApp(t *testing.T) {
	var doc map[string]any
	if err := json.Unmarshal(denySchema(Registry, CodeTable), &doc); err != nil {
		t.Fatal(err)
	}
	const id = `"id":"dn_01JF0000000000000000000000"`
	for _, c := range []struct {
		typ, rec string
		ok       bool
	}{
		{"DENY", `{` + id + `,"code":"ADMISSION_REJECTED","what":"file_too_large","by":"floor","limit":65536,"count":1,"first":1,"last":1}`, true},
		{"DENY", `{` + id + `,"code":"EGRESS_NOT_ALLOWLISTED","what":"app","by":"proxy","app":7,"subject":{"host":"a.example","port":443},"count":1,"first":1,"last":1}`, true},
		{"DENY", `{` + id + `,"code":"ADMISSION_REJECTED","what":"file_too_large","by":"floor","limit":-1,"count":1,"first":1,"last":1}`, false},
		{"DENY", `{` + id + `,"code":"EGRESS_NOT_ALLOWLISTED","what":"app","by":"proxy","app":1000,"count":1,"first":1,"last":1}`, false},
		{"DENY", `{` + id + `,"code":"EGRESS_NOT_ALLOWLISTED","what":"app","by":"proxy","app":-1,"count":1,"first":1,"last":1}`, false},
		{"DENY", `{` + id + `,"code":"EGRESS_NOT_ALLOWLISTED","what":"app","by":"proxy","app":0,"count":1,"first":1,"last":1}`, false}, // M starts at 1
		{"DENY", `{` + id + `,"code":"EGRESS_NOT_ALLOWLISTED","what":"app","by":"proxy","app":"7","count":1,"first":1,"last":1}`, false},
		{"DENY_FLOOD", `{"by":"proxy","app":7,"count":3}`, true}, {"DENY_FLOOD", `{"by":"floor","limit":3,"count":3}`, true},
		{"DENY_FLOOD", `{"by":"proxy","app":1000,"count":3}`, false}, {"DENY_FLOOD", `{"by":"floor","limit":-3,"count":3}`, false},
		{"DENY_FLOOD", `{"by":"proxy","app":0,"count":3}`, false},
	} {
		var v any
		json.Unmarshal([]byte(c.rec), &v)
		if err := CheckDenyRecord(c.typ, []byte(c.rec)); (err == nil) != c.ok {
			t.Errorf("sink: %s %s: %v, want ok=%v", c.typ, c.rec, err, c.ok)
		}
		if e := schemaErr(doc[c.typ].(map[string]any), v, ""); (e == "") != c.ok {
			t.Errorf("audit-deny.v1.json: %s %s: %q, want ok=%v", c.typ, c.rec, e, c.ok)
		}
	}
}
