package wire

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

const (
	approvePnd = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"
	approveReg = "reg_01M90Q8680Y1Y2C05BDH67YDC0"
)

func b64(n int) string { return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", n))) }

// approveJSON is one approve.sock line: m as JSON, with edit applied first.
func approveJSON(m map[string]any, edit func(map[string]any)) string {
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func getLine(edit func(map[string]any)) string {
	return approveJSON(map[string]any{"op": "pending.get", "id": approvePnd}, edit)
}

func assertion(edit func(a map[string]any)) map[string]any {
	a := map[string]any{"credentialId": b64(16), "authenticatorData": b64(37), "clientDataJSON": b64(120), "signature": b64(70), "userHandle": b64(16)}
	if edit != nil {
		edit(a)
	}
	return a
}

func assertionLine(edit func(a map[string]any)) string {
	return approveJSON(map[string]any{"op": "pending.approve_webauthn", "id": approvePnd, "assertion": assertion(edit)}, nil)
}

func response(edit func(r map[string]any)) map[string]any {
	r := map[string]any{"clientDataJSON": b64(140), "attestationObject": b64(300)}
	if edit != nil {
		edit(r)
	}
	return r
}

func finishLine(edit func(r map[string]any)) string {
	return approveJSON(map[string]any{"op": "passkey.finish", "regId": approveReg, "response": response(edit)}, nil)
}

// #353: an approve.sock line decodes only as one of the three calls, strictly: one object, no key twice at any depth
// and nothing after it, exactly the call's keys, a pending id or a registration id, and each response field strict
// unpadded base64url in its range. The ALERT names the line's op only when it passes the method grammar.
func TestDecodeLine(t *testing.T) {
	long := "a" + strings.Repeat("b", 63)
	for _, c := range []struct {
		name, line, method string
		ok                 bool
	}{
		{"pending.get", getLine(nil), "pending.get", true},
		{"pending.approve_webauthn", assertionLine(nil), "pending.approve_webauthn", true},
		{"  ... with no userHandle", assertionLine(func(a map[string]any) { delete(a, "userHandle") }), "pending.approve_webauthn", true},
		{"  ... a 1023-byte credential id", assertionLine(func(a map[string]any) { a["credentialId"] = b64(1023) }), "pending.approve_webauthn", true},
		{"passkey.finish", finishLine(nil), "passkey.finish", true},
		{"  ... a 32 KiB attestation object", finishLine(func(r map[string]any) { r["attestationObject"] = b64(32 << 10) }), "passkey.finish", true},
		{"spaces around it", " \t" + getLine(nil) + " \r", "pending.get", true},
		// PLAN-G12's calls outside the three, each as rootd-admin.sock takes it
		{"pending.approve", `{"op":"pending.approve","id":"` + approvePnd + `","sig":"x"}`, "pending.approve", false},
		{"pending.list", `{"op":"pending.list"}`, "pending.list", false},
		{"task.new", `{"op":"task.new","agent":"claude","prompt":"x"}`, "task.new", false},
		{"passkey.confirm", `{"op":"passkey.confirm","args":{"regId":"` + approveReg + `"}}`, "passkey.confirm", false},
		{"approver.add", `{"op":"approver.add","args":{"name":"x","sshPub":"ssh-ed25519 AAAA"}}`, "approver.add", false},
		{"an unknown name", `{"op":"no.such.call","id":"` + approvePnd + `"}`, "no.such.call", false},
		{"a malformed line", `{"op":"pending.get","id":`, "", false},
		{"not JSON", "\x00\xff", "", false},
		{"an array", `[{"op":"pending.get"}]`, "", false},
		{"a string", `"pending.get"`, "", false},
		{"no op", `{"id":"` + approvePnd + `"}`, "", false},
		{"op not a string", `{"op":7,"id":"` + approvePnd + `"}`, "", false},
		{"an op in upper case, which the ALERT does not name", `{"op":"Pending.get","id":"` + approvePnd + `"}`, "", false},
		{"an op of 64 characters", `{"op":"` + long + `"}`, long, false},
		{"an op of 65, not named", `{"op":"` + long + `c"}`, "", false},
		{"an op with a control character", `{"op":"pending.get\u001b[2J"}`, "", false},
		{"op twice", `{"op":"pending.get","op":"pending.get","id":"` + approvePnd + `"}`, "", false},
		{"a key twice, nested", strings.Replace(finishLine(nil), `"attestationObject"`, `"clientDataJSON":"eA","attestationObject"`, 1), "", false},
		{"trailing data", getLine(nil) + "x", "", false},
		{"two objects", getLine(nil) + getLine(nil), "", false},
		{"an extra key", getLine(func(m map[string]any) { m["x"] = 1 }), "pending.get", false},
		{"a missing key", `{"op":"pending.approve_webauthn","id":"` + approvePnd + `"}`, "pending.approve_webauthn", false},
		{"id null", getLine(func(m map[string]any) { m["id"] = nil }), "pending.get", false},
		{"a registration id for pending.get", getLine(func(m map[string]any) { m["id"] = approveReg }), "pending.get", false},
		{"a lower-case id", getLine(func(m map[string]any) { m["id"] = strings.ToLower(approvePnd) }), "pending.get", false},
		{"a pending id for passkey.finish", strings.Replace(finishLine(nil), approveReg, approvePnd, 1), "passkey.finish", false},
		{"an assertion missing its signature", assertionLine(func(a map[string]any) { delete(a, "signature") }), "pending.approve_webauthn", false},
		{"an assertion with an extra field", assertionLine(func(a map[string]any) { a["type"] = "public-key" }), "pending.approve_webauthn", false},
		{"an assertion that is a string", approveJSON(map[string]any{"op": "pending.approve_webauthn", "id": approvePnd, "assertion": "x"}, nil),
			"pending.approve_webauthn", false},
		{"a padded field", assertionLine(func(a map[string]any) { a["signature"] = base64.URLEncoding.EncodeToString([]byte("xx")) }),
			"pending.approve_webauthn", false},
		{"standard base64", assertionLine(func(a map[string]any) { a["signature"] = "+/8" }), "pending.approve_webauthn", false},
		{"base64url with stray low bits", assertionLine(func(a map[string]any) { a["signature"] = "eB" }), "pending.approve_webauthn", false},
		{"a field that is a number", assertionLine(func(a map[string]any) { a["signature"] = 7 }), "pending.approve_webauthn", false},
		{"an empty userHandle", assertionLine(func(a map[string]any) { a["userHandle"] = "" }), "pending.approve_webauthn", false},
		{"a 36-byte authenticatorData", assertionLine(func(a map[string]any) { a["authenticatorData"] = b64(36) }), "pending.approve_webauthn", false},
		{"a 1024-byte credential id", assertionLine(func(a map[string]any) { a["credentialId"] = b64(1024) }), "pending.approve_webauthn", false},
		{"a 769-byte signature", assertionLine(func(a map[string]any) { a["signature"] = b64(769) }), "pending.approve_webauthn", false},
		{"a 65-byte userHandle", assertionLine(func(a map[string]any) { a["userHandle"] = b64(65) }), "pending.approve_webauthn", false},
		{"a response with no attestation object", finishLine(func(r map[string]any) { delete(r, "attestationObject") }), "passkey.finish", false},
		{"a response with the credential id beside it", finishLine(func(r map[string]any) { r["rawId"] = b64(16) }), "passkey.finish", false},
		{"an attestation object over 32 KiB", finishLine(func(r map[string]any) { r["attestationObject"] = b64(32<<10 + 1) }), "passkey.finish", false},
		{"a 769-byte client data", finishLine(func(r map[string]any) { r["clientDataJSON"] = b64(769) }), "passkey.finish", false},
		{"nested too deep", finishLine(func(r map[string]any) { r["clientDataJSON"] = map[string]any{"a": "b"} }), "", false},
	} {
		got, method, ok := DecodeLine([]byte(c.line))
		if ok != c.ok || method != c.method {
			t.Errorf("%s: ok %v, method %q; want %v, %q", c.name, ok, method, c.ok, c.method)
		}
		if ok && (got.Op != c.method || got.ID == "" && got.RegID == "") {
			t.Errorf("%s: decoded %+v", c.name, got)
		}
	}
	c, _, _ := DecodeLine([]byte(finishLine(nil)))
	if c.RegID != approveReg || string(c.Parts["clientDataJSON"]) != strings.Repeat("x", 140) || len(c.Parts["attestationObject"]) != 300 {
		t.Errorf("passkey.finish decoded to %+v", c)
	}
}

// #354: a page's body decodes by the line's rules, with the route's op in place of its own: exactly the call's keys,
// none of them op. Line writes the call back as the line rootd takes, the same call, within MaxLine at each field's
// largest size.
func TestDecodeBody(t *testing.T) {
	for _, c := range []struct {
		name, op, body string
		ok             bool
	}{
		{"pending.get", "pending.get", `{"id":"` + approvePnd + `"}`, true},
		{"pending.approve_webauthn", "pending.approve_webauthn", approveJSON(map[string]any{"id": approvePnd, "assertion": assertion(nil)}, nil), true},
		{"passkey.finish", "passkey.finish", approveJSON(map[string]any{"regId": approveReg, "response": response(nil)}, nil), true},
		{"an op of its own", "pending.get", getLine(nil), false},
		{"another call's body", "pending.get", approveJSON(map[string]any{"regId": approveReg, "response": response(nil)}, nil), false},
		{"no such call", "pending.approve", `{"id":"` + approvePnd + `"}`, false},
		{"an extra key", "pending.get", `{"id":"` + approvePnd + `","x":1}`, false},
		{"a key twice", "pending.get", `{"id":"` + approvePnd + `","id":"` + approvePnd + `"}`, false},
		{"a registration id", "pending.get", `{"id":"` + approveReg + `"}`, false},
		{"an assertion field too long", "pending.approve_webauthn",
			approveJSON(map[string]any{"id": approvePnd, "assertion": assertion(func(a map[string]any) { a["signature"] = b64(769) })}, nil), false},
		{"trailing data", "pending.get", `{"id":"` + approvePnd + `"}x`, false},
		{"empty", "pending.get", ``, false},
	} {
		got, ok := DecodeBody(c.op, []byte(c.body))
		if ok != c.ok {
			t.Errorf("%s: ok %v, want %v", c.name, ok, c.ok)
			continue
		}
		if !ok {
			continue
		}
		back, method, lok := DecodeLine(got.Line())
		if !lok || method != c.op || back.Op != got.Op || back.ID != got.ID || back.RegID != got.RegID || len(back.Parts) != len(got.Parts) {
			t.Errorf("%s: the line %s decodes to %+v, %v", c.name, got.Line(), back, lok)
		}
		for k, b := range got.Parts {
			if !bytes.Equal(back.Parts[k], b) {
				t.Errorf("%s: %s changed", c.name, k)
			}
		}
	}
	big := map[string]any{"id": approvePnd, "assertion": assertion(func(a map[string]any) {
		for k, p := range AssertionParts {
			a[k] = b64(p.Max)
		}
	})}
	fin := map[string]any{"regId": approveReg, "response": response(func(r map[string]any) {
		for k, p := range FinishParts {
			r[k] = b64(p.Max)
		}
	})}
	for op, m := range map[string]map[string]any{"pending.approve_webauthn": big, "passkey.finish": fin} {
		c, ok := DecodeBody(op, []byte(approveJSON(m, nil)))
		if l := c.Line(); !ok || len(l) > MaxLine {
			t.Errorf("%s at each field's largest: ok %v, a line of %d bytes", op, ok, len(l))
		}
	}
}
