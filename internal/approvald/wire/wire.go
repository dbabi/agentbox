// Package wire is approve.sock's wire form (ARCHITECTURE.md §2.1, §5.4 approve.sock calls; #353, #354): the three
// calls approvald may make and the grammar of each, one for both ends. rootd decodes every line with DecodeLine and
// trusts nothing approvald sends beyond it. approvald decodes each of the page's bodies with DecodeBody, so a body
// rootd would refuse never leaves it, and sends Line, a line it builds itself.
package wire

import (
	"encoding/base64"
	"encoding/json"
	"regexp"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// MaxLine is a line's most bytes, its LF not counted.
const MaxLine = 64 << 10

// Calls are the three calls, each with the keys its line holds besides op.
var Calls = map[string][]string{
	"pending.get":              {"id"},
	"pending.approve_webauthn": {"id", "assertion"},
	"passkey.finish":           {"regId", "response"},
}

// reMethod is a method an ALERT may name; any other line's op is left out of it, since it may hold anything.
var reMethod = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

// MethodOK says s is an op an ALERT may name.
func MethodOK(s string) bool { return reMethod.MatchString(s) }

// Part is one field of a WebAuthn response: unpadded base64url, with no other spelling of its bits, that decodes to
// Min to Max bytes.
type Part struct{ Min, Max int }

// AssertionParts are pending.approve_webauthn's assertion fields, userHandle the one that may be absent. Each but the
// credential id fits a 1 KiB part of the audit record's sig (§9) as base64url; a credential id is 1 to 1023 bytes.
// FinishParts are passkey.finish's response fields: the registration's client data and its attestation object, which
// rootd stores raw.
var (
	AssertionParts = map[string]Part{"credentialId": {1, 1023}, "authenticatorData": {37, 768}, "clientDataJSON": {1, 768},
		"signature": {1, 768}, "userHandle": {1, 64}}
	FinishParts = map[string]Part{"clientDataJSON": {1, 768}, "attestationObject": {1, 32 << 10}}
)

// Call is one call that decoded: its op, its id or regId, and its response's fields, decoded.
type Call struct {
	Op, ID, RegID string
	Parts         map[string][]byte
}

// DecodeLine decodes one approve.sock line strictly: one JSON object, with no key twice at any depth and nothing
// after it, whose op is one of the three calls and whose other keys are exactly that call's, each in its grammar. A
// call's id is a pending id, its regId a registration id. method is the line's op when it passes MethodOK, for the
// ALERT; ok is false for any line but such a call.
func DecodeLine(line []byte) (c Call, method string, ok bool) {
	m, ok := object(line)
	if !ok {
		return c, "", false
	}
	op, _ := m["op"].(string)
	if reMethod.MatchString(op) {
		method = op
	}
	c, ok = decode(op, m, 1)
	return c, method, ok
}

// DecodeBody decodes one of the page's request bodies for op by DecodeLine's rules: an object of exactly op's keys,
// with no op of its own.
func DecodeBody(op string, body []byte) (Call, bool) {
	m, ok := object(body)
	if !ok {
		return Call{}, false
	}
	return decode(op, m, 0)
}

func object(b []byte) (map[string]any, bool) {
	v, err := ops.DecodeLimited(b, 2, 16)
	m, ok := v.(map[string]any)
	return m, err == nil && ok
}

// decode reads call op from m, which holds its keys and extra others: op itself in a line.
func decode(op string, m map[string]any, extra int) (c Call, ok bool) {
	keys, known := Calls[op]
	if !known || len(m) != len(keys)+extra {
		return Call{}, false
	}
	c.Op = op
	for _, k := range keys {
		s, _ := m[k].(string)
		switch k {
		case "id":
			c.ID, ok = s, ids.Is(ids.Pending, s)
		case "regId":
			c.RegID, ok = s, ids.Is(ids.Reg, s)
		case "assertion":
			c.Parts, ok = b64Parts(m[k], AssertionParts, "userHandle")
		case "response":
			c.Parts, ok = b64Parts(m[k], FinishParts, "")
		}
		if !ok {
			return Call{}, false
		}
	}
	return c, true
}

// b64Parts decodes x, an object whose keys are want's, each a Part in its range; optional may be absent.
func b64Parts(x any, want map[string]Part, optional string) (map[string][]byte, bool) {
	m, ok := x.(map[string]any)
	if !ok {
		return nil, false
	}
	out := map[string][]byte{}
	for k, v := range m {
		p, known := want[k]
		s, str := v.(string)
		if !known || !str {
			return nil, false
		}
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil || len(b) < p.Min || len(b) > p.Max {
			return nil, false
		}
		out[k] = b
	}
	for k := range want {
		if _, has := out[k]; !has && k != optional {
			return nil, false
		}
	}
	return out, true
}

// Line is c as a line for approve.sock, its LF not included: {op, ...} with c's id or regId and its parts in unpadded
// base64url. A Call DecodeBody or DecodeLine gave is at most MaxLine bytes this way.
func (c Call) Line() []byte {
	m := map[string]any{"op": c.Op}
	parts := map[string]string{}
	for k, b := range c.Parts {
		parts[k] = base64.RawURLEncoding.EncodeToString(b)
	}
	switch c.Op {
	case "pending.get":
		m["id"] = c.ID
	case "pending.approve_webauthn":
		m["id"], m["assertion"] = c.ID, parts
	case "passkey.finish":
		m["regId"], m["response"] = c.RegID, parts
	}
	b, _ := json.Marshal(m) // strings and maps of strings: Marshal can't fail
	return b
}
