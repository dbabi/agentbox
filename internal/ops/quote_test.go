package ops

import (
	"encoding/json"
	"strings"
	"testing"

	"agentbox/internal/ids"
)

// #356: SubmitCost reads a submit's gate reply in ask.quote's enums. A result is run, or none when it says
// alreadyAllowed; NEEDS_SIGNATURE is ask_cli or ask_phone by its channel, with its reason; MEMORY_QUARANTINED is
// quarantine, shared_scope unless the write was to an agent/ scope; any other denial is deny with its code; a reply
// that is neither, or a denial that fails the in-task check, is the BROKER_UNAVAILABLE the task sees.
func TestSubmitCost(t *testing.T) {
	rpc := func(d Denial) []byte {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": RPCDenial, "message": d.Code, "data": d}})
		return b
	}
	exp, no, left := int64(1_800_000_000_000), false, int64(2)
	sig := func(op, reason string) Denial {
		return Deny(NeedsSignature, "", Slots{Op: op, By: "floor", Reason: reason, Taint: &Taint{Tainted: reason == "tainted"}, Pending: ids.New(ids.Pending),
			ExpiresAt: &exp, Notified: &no, AsksLeft: &left})
	}
	push := `{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}`
	for _, c := range []struct {
		op, args, reply, cost, reason string
	}{
		{"repo.create", `{"name":"app"}`, `{"jsonrpc":"2.0","id":1,"result":{"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS"}}`, "run", ""},
		{"gh.pr.comment", `{"remote":"origin","number":7,"body":"b"}`, `{"jsonrpc":"2.0","id":1,"result":{"opId":"pnd_01M7YTS6V13PDAY7ZA2V14TKFS","result":{"remote":"origin"}}}`, "run", ""},
		{"net.allow_domain", `{"host":"pypi.org","port":443,"reason":"r"}`, `{"jsonrpc":"2.0","id":1,"result":{"opId":"op_01M7YTS6V13PDAY7ZA2V14TKFS","result":{"alreadyAllowed":true}}}`, "none", "already_allowed"},
		{"repo.push", push, string(rpc(sig("repo.push", "signed"))), "ask_cli", "signed"},
		{"repo.push", push, string(rpc(sig("repo.push", "tainted"))), "ask_cli", "tainted"},
		{"file.write", `{"path":"/srv/claude/x","content":"c"}`, string(rpc(sig("file.write", "tainted"))), "ask_phone", "tainted"},
		{"memory.write", `{"scope":"agent/claude","title":"t","body":"b"}`, string(rpc(Deny(MemoryQuarantined, "", Slots{Op: "memory.write", By: "gate"}))), "quarantine", "tainted"},
		{"memory.write", `{"scope":"project/app","title":"t","body":"b"}`, string(rpc(Deny(MemoryQuarantined, "", Slots{Op: "memory.write", By: "gate"}))), "quarantine", "shared_scope"},
		{"repo.push", push, string(rpc(Deny(NotFoundOrNotOwned, "", Slots{Op: "repo.push", By: "floor"}))), "deny", "NOT_FOUND_OR_NOT_OWNED"},
		{"repo.push", push, string(rpc(Deny(DeniedPolicy, "", Slots{Op: "repo.push", By: "cedar", Rule: "cedar.custom"}))), "deny", "DENIED_POLICY"},
		{"bus.lease.release", `{"resource":"repo:app:main","epoch":1}`, string(rpc(Deny(UnknownOp, "", Slots{By: "gate"}))), "deny", "UNKNOWN_OP"},
		{"memory.write", `{"scope":"agent/claude","title":"t","body":"b"}`, string(rpc(Deny(UnknownOp, "", Slots{By: "gate"}))), "deny", "BROKER_UNAVAILABLE"}, // the gate runs it
		// what the task's own check refuses: another op's denial, a message that isn't the code, not a reply at all
		{"repo.create", `{"name":"app"}`, string(rpc(Deny(NotFoundOrNotOwned, "", Slots{Op: "repo.push", By: "floor"}))), "deny", "BROKER_UNAVAILABLE"},
		{"repo.create", `{"name":"app"}`, strings.Replace(string(rpc(Deny(Busy, "", Slots{Op: "repo.create", By: "floor"}))), `"message":"BUSY"`, `"message":"X"`, 1), "deny", "BROKER_UNAVAILABLE"},
		{"repo.create", `{"name":"app"}`, `{"jsonrpc":"2.0","id":1,"error":{"code":-32700,"message":"parse error"}}`, "deny", "BROKER_UNAVAILABLE"},
		{"repo.create", `{"name":"app"}`, `{"jsonrpc":"2.0","id":1}`, "deny", "BROKER_UNAVAILABLE"},
		{"repo.create", `{"name":"app"}`, `not json`, "deny", "BROKER_UNAVAILABLE"},
	} {
		got := SubmitCost(c.op, []byte(c.args), []byte(c.reply))
		if got != (QuoteItem{Cost: c.cost, Reason: c.reason, Exact: true}) {
			t.Errorf("%s %s: %+v, want %s %s", c.op, c.reply, got, c.cost, c.reason)
		}
		// and it is an item the quote reply check takes
		b, _ := json.Marshal(QuoteReply{Items: []QuoteItem{got}, Asks: asks1})
		if _, err := CheckQuoteReply(b, 1); err != nil {
			t.Errorf("%s: %+v fails CheckQuoteReply: %v", c.op, got, err)
		}
	}
}

// #356: ShapeOf names the shape whose members ops are in order and count, and CheckBatch checks one ask.batch request
// alone: its shape, one remote, the PR head the pushed ref, one PR number, and the text caps in decoded UTF-8 bytes,
// 16 KiB a member and 64 KiB a batch. A field a quote's partial args leave out passes its rule.
func TestCheckBatch(t *testing.T) {
	for names, want := range map[string]string{
		"repo.push gh.pr.create": ShapePushPR, "repo.push gh.pr.comment": ShapePushReply, "repo.push gh.pr.comment gh.pr.comment gh.pr.comment": ShapePushReply,
		"repo.push gh.pr.comment gh.pr.comment gh.pr.comment gh.pr.comment": "", "gh.pr.create repo.push": "", "repo.push": "",
		"repo.push gh.pr.create gh.pr.create": "", "repo.push gh.pr.create gh.pr.comment": "", "repo.push gh.issue.comment": "", "repo.push repo.push": "",
		"gh.pr.comment gh.pr.comment": "",
	} {
		if got := ShapeOf(strings.Fields(names)); got != want {
			t.Errorf("ShapeOf(%s) = %q, want %q", names, got, want)
		}
	}
	member := func(name string, kv ...any) any {
		a := map[string]any{}
		for i := 0; i < len(kv); i += 2 {
			a[kv[i].(string)] = kv[i+1]
		}
		return map[string]any{"name": name, "args": a}
	}
	ref := "refs/heads/agent/claude/x"
	push := func(remote string) any {
		return member("repo.push", "remote", remote, "ref", ref, "oid", strings.Repeat("a", 40))
	}
	pr := func(remote, head, body string) any {
		return member("gh.pr.create", "remote", remote, "head", head, "base", "main", "title", "t", "body", body)
	}
	reply := func(remote string, n any, body string) any {
		return member("gh.pr.comment", "remote", remote, "number", n, "body", body)
	}
	kib := func(n int) string { return strings.Repeat("é", n<<9) } // n KiB of 2-byte runes: 512 runes a KiB
	for _, c := range []struct {
		name, shape string
		ops         []any
		want        string
	}{
		{"push+pr", ShapePushPR, []any{push("origin"), pr("origin", ref, "b")}, ""},
		{"push+reply", ShapePushReply, []any{push("origin"), reply("origin", json.Number("7"), "a"), reply("origin", json.Number("7"), "b")}, ""},
		{"another shape's members", ShapePushPR, []any{push("origin"), reply("origin", json.Number("7"), "a")}, "batch_shape"},
		{"no shape", "", []any{push("origin"), pr("origin", ref, "b")}, "batch_shape"},
		{"an unknown shape", "push+deploy", []any{push("origin"), pr("origin", ref, "b")}, "batch_shape"},
		{"two remotes", ShapePushPR, []any{push("origin"), pr("fork", ref, "b")}, "batch_shape"},
		{"a head that isn't the pushed ref", ShapePushPR, []any{push("origin"), pr("origin", ref+"2", "b")}, "batch_shape"},
		{"an empty head", ShapePushPR, []any{push("origin"), pr("origin", "", "b")}, "batch_shape"},
		{"two PR numbers", ShapePushReply, []any{push("origin"), reply("origin", json.Number("7"), "a"), reply("origin", json.Number("8"), "b")}, "batch_shape"},
		{"16 KiB in a member", ShapePushPR, []any{push("origin"), pr("origin", ref, kib(16)[2:]+"x")}, ""}, // and the title's t: 16384 bytes
		{"past 16 KiB in a member", ShapePushPR, []any{push("origin"), pr("origin", ref, kib(16))}, "batch_text_cap"},
		{"64 KiB in a batch", ShapePushReply, []any{push("origin"), reply("origin", json.Number("7"), kib(16)), reply("origin", json.Number("7"), kib(16)),
			reply("origin", json.Number("7"), kib(16))}, ""},
		{"past 64 KiB in a batch", ShapePushReply, []any{push("origin"), reply("origin", json.Number("7"), kib(16)), reply("origin", json.Number("7"), kib(16)),
			reply("origin", json.Number("7"), kib(16)+"x")}, "batch_text_cap"},
		// a quote's partial args: a field left out passes its rule, one given is checked
		{"a quote's push with no ref", ShapePushPR, []any{member("repo.push", "remote", "origin"), pr("origin", ref, "b")}, ""},
		{"a quote's PR with no remote or head", ShapePushPR, []any{push("origin"), member("gh.pr.create")}, ""},
		{"a quote's reply with no number", ShapePushReply, []any{push("origin"), reply("origin", json.Number("7"), "a"), member("gh.pr.comment", "body", "b")}, ""},
		{"a quote's reply on another remote", ShapePushReply, []any{member("repo.push"), reply("origin", json.Number("7"), "a"), reply("fork", json.Number("7"), "b")}, "batch_shape"},
	} {
		if got := CheckBatch(map[string]any{"shape": c.shape, "ops": c.ops}); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	// the request as the gate decodes it: numbers are json.Number, and a 4-byte rune is 4 bytes
	o, _ := Lookup("ask.batch")
	args, e := o.ValidateArgs([]byte(`{"shape":"push+reply","ops":[{"name":"repo.push","args":{"remote":"o","ref":"` + ref + `","oid":"` + strings.Repeat("a", 40) +
		`"}},{"name":"gh.pr.comment","args":{"remote":"o","number":7,"body":"` + strings.Repeat("\U0001F600", 4096) + `"}}]}`))
	if e != nil || CheckBatch(args) != "" {
		t.Fatalf("16 KiB of 4-byte runes: %v %q", e, CheckBatch(args))
	}
}
