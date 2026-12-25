package keys

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"agentbox/internal/ops"
)

// MaxDepth and MaxValues cap a request body's JSON before keys builds its tree (#315): the tree costs tens of bytes a
// value whatever the body's size, and the checks recurse once a level. The recorded requests of Claude Code, Codex and
// opencode nest 12, 16 and 12 levels deep, in their tool schemas; a long session adds values, not levels.
const (
	MaxDepth  = 64
	MaxValues = 1 << 18
)

// decodeJSON is one JSON value with numbers as json.Number, no repeated key at any depth and nothing after it, within
// MaxDepth and MaxValues: the vendor must parse the bytes keys checked as keys did.
func decodeJSON(b []byte) (any, error) { return ops.DecodeLimited(b, MaxDepth, MaxValues) }

// decodeRej is the refusal of a body decodeJSON refused, at the body's root.
func decodeRej(err error) *rej {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ops.ErrTooDeep):
		return &rej{what: "field", ptr: "/", wording: fmt.Sprintf("the request body nests JSON deeper than %d levels", MaxDepth)}
	case errors.Is(err, ops.ErrTooMany):
		return &rej{what: "field", ptr: "/", wording: fmt.Sprintf("the request body holds more than %d JSON values", MaxValues)}
	}
	return &rej{what: "field", ptr: "/", wording: "the request body is not one JSON object with unique keys"}
}

func utf8Valid(b []byte) bool { return utf8.Valid(b) }

// setMembers is b, one JSON object, with each top-level member named in set holding set's value: where b has it, or
// else after b's last member. Every other byte goes as sent, as ops.StripMember keeps them: a body encoded again from
// its tree has its keys sorted, and Structured Outputs write an object's fields in its schema's key order (#364). It
// is nil if b is not one JSON object.
func setMembers(b []byte, set map[string]any) []byte {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil
	}
	at := int(dec.InputOffset()) // b[:at] is in out
	out := append(make([]byte, 0, len(b)+64), b[:at]...)
	done, n := map[string]bool{}, 0 // n: the members in out
	for ; dec.More(); n++ {
		t, err := dec.Token()
		k, _ := t.(string)
		key := int(dec.InputOffset())
		if err != nil || dec.Decode(new(skip)) != nil {
			return nil
		}
		end := int(dec.InputOffset())
		if v, ok := set[k]; ok {
			from := key + bytes.IndexFunc(b[key:end], func(r rune) bool { return !strings.ContainsRune(" \t\r\n:", r) })
			out, done[k] = append(append(out, b[at:from]...), encodeJSON(v)...), true
		} else {
			out = append(out, b[at:end]...)
		}
		at = end
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil
	}
	for _, k := range sortedKeys(set) {
		if !done[k] {
			if n++; n > 1 {
				out = append(out, ',')
			}
			out = append(append(append(out, encodeJSON(k)...), ':'), encodeJSON(set[k])...)
		}
	}
	return append(out, b[at:]...)
}

// skip is a JSON value Decode reads past without a copy: setMembers needs only where it ends.
type skip struct{}

func (*skip) UnmarshalJSON([]byte) error { return nil }

// encodeJSON is v with no HTML escaping and no trailing newline.
func encodeJSON(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
}
