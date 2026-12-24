package ops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"

	"agentbox/internal/ids"
)

// DenyRecord is a DENY audit record without its type (§9, gen/audit-deny.v1.json).
type DenyRecord struct {
	ID      string   `json:"id"`
	Code    string   `json:"code"`
	What    string   `json:"what,omitempty"`
	By      string   `json:"by"`
	Task    string   `json:"task,omitempty"`
	Agent   string   `json:"agent,omitempty"`
	Op      string   `json:"op,omitempty"`
	Subject *Subject `json:"subject,omitempty"` // the request's structural fields, classes applied; no args (§9)
	Detail  string   `json:"detail,omitempty"`  // for humans only; never returned by the query call
	Limit   *int64   `json:"limit,omitempty"`   // the cap a CAP_REACHED, ADMISSION_REJECTED or the like refused at (#738)
	App     *int64   `json:"app,omitempty"`     // the app form: app M's own refusal, with no task (#750)
	Count   int64    `json:"count"`
	First   int64    `json:"first"`
	Last    int64    `json:"last"`
}

// Record is d as its DENY record, for audit.Coalescer.Deny, which counts and times it. detail is for humans only.
func (d Denial) Record(task, agent, detail string) DenyRecord {
	return DenyRecord{ID: d.ID, Code: d.Code, What: d.What, By: d.By, Task: task, Agent: agent, Op: d.Op, Subject: d.Subject,
		Detail: detail, Limit: d.Limit}
}

type denyFlood struct {
	Task  string `json:"task,omitempty"`
	App   *int64 `json:"app,omitempty"`
	By    string `json:"by"`
	Limit *int64 `json:"limit,omitempty"`
	Count int64  `json:"count"`
}

// MaxApp is the largest app number M (#746): app uids are 71000+M, under the 72000 band.
const MaxApp = 999

// limitOK and appOK: a DENY's optional limit is no negative, and its optional app an M, 1 to MaxApp, as the DENY
// schema has it: a pointer, so an app 0 the record names is refused, not read as none.
func limitOK(l *int64) bool { return l == nil || *l >= 0 }
func appOK(m *int64) bool   { return m == nil || *m >= 1 && *m <= MaxApp }

const maxKeep = 1024 // §9: a keep string over 1 KiB is NACKed

// CheckDenyRecord is auditd's sink check of a DENY or DENY_FLOOD body (the record minus its type): the closed schema,
// a known code, one of its whats and one of its enforcers, and a known op. Other types pass.
func CheckDenyRecord(typ string, body []byte) error {
	switch typ {
	case "DENY_FLOOD":
		var f denyFlood
		if err := exactDecode(body, &f); err != nil {
			return err
		}
		if !slices.Contains(enforcers, f.By) || f.Count < 1 || f.Task != "" && !ids.Is(ids.Task, f.Task) || !limitOK(f.Limit) || !appOK(f.App) {
			return errors.New("DENY_FLOOD needs a known enforcer, a count and a task id, and a limit and app in range")
		}
		return nil
	case "DENY":
	default:
		return nil
	}
	var r DenyRecord
	if err := exactDecode(body, &r); err != nil {
		return err // an unknown field, such as a free-text reason, lands here
	}
	if r.Subject != nil {
		var raw struct {
			S json.RawMessage `json:"subject"`
		}
		json.Unmarshal(body, &raw)
		if err := exactDecode(raw.S, &Subject{}); err != nil {
			return fmt.Errorf("subject: %v", err)
		}
	}
	def := codeDefs[r.Code]
	switch {
	case def == nil:
		return fmt.Errorf("unknown code %q", r.Code)
	case r.What != "" && !slices.ContainsFunc(def.Whats, func(x What) bool { return x.Name == r.What }):
		return fmt.Errorf("what %q is not in %s's list", r.What, r.Code)
	case !ids.Is(ids.Denial, r.ID) && !ids.Is(ids.Pending, r.ID):
		return errors.New("id is not dn_ or pnd_ ULID")
	case !slices.Contains(def.By, r.By):
		return fmt.Errorf("enforcer %q is not one of %s's", r.By, r.Code)
	case r.Task != "" && !ids.Is(ids.Task, r.Task), r.Agent != "" && !reAgent.MatchString(r.Agent):
		return errors.New("bad task or agent")
	case r.Subject != nil && *r.Subject != r.Subject.clean():
		return errors.New("a subject field fails its grammar")
	case len(r.Detail) > maxKeep:
		return errors.New("detail over 1 KiB")
	case !limitOK(r.Limit) || !appOK(r.App):
		return errors.New("a negative limit, or an app number out of range")
	case r.Count < 1 || r.First < 0 || r.Last < r.First:
		return errors.New("bad count or times")
	}
	if _, ok := opDef(r.Op); r.Op != "" && !ok {
		return fmt.Errorf("unknown op %q", r.Op)
	}
	return nil
}

// memberOK: a member of container op c is an op an agent may call, with no members of its own, and an ask.quote member
// is also quotable (§5.1). An ask.batch member's role, order and count are ops.CheckBatch's, whose batch_shape is charged
// at admission like its other refusals (#357).
func memberOK(c Op, name string) bool {
	mo, ok := opDef(name)
	if !ok || !mo.AgentCallable() || slices.ContainsFunc(mo.Args, func(f Field) bool { return f.Audit == Members }) {
		return false
	}
	return c.Name != "ask.quote" || mo.Quotable
}

// exactDecode decodes one JSON object into v with no unknown field, no key that only case-folds to a field (auditd
// logs the raw bytes, so a reader must find "code", not "Code"), no repeated key at any depth, and nothing after it.
func exactDecode(b []byte, v any) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return err
	}
	if err := noDupKeys(b); err != nil {
		return err
	}
	t := reflect.TypeOf(v).Elem()
	for k := range raw {
		if !slices.ContainsFunc(reflect.VisibleFields(t), func(f reflect.StructField) bool {
			return strings.Split(f.Tag.Get("json"), ",")[0] == k
		}) {
			return fmt.Errorf("unknown field %q", k)
		}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(v) // json.Unmarshal above already refused trailing data
}

// noDupKeys refuses a key repeated in any object at any depth. Go keeps the last duplicate, but auditd stores the raw
// bytes, so a check that read one value would log the other. Call it only on bytes json.Unmarshal accepted (which
// bounds the depth).
func noDupKeys(b []byte) error { return walkJSON(b, 0, 0) }

// ErrTooDeep and ErrTooMany are DecodeLimited's refusals: a value nested deeper, or made of more values, than its caps.
var (
	ErrTooDeep = errors.New("JSON nested too deep")
	ErrTooMany = errors.New("JSON with too many values")
)

// walkJSON is noDupKeys with caps on the nesting depth and on the count of values (0: no cap), checked token by
// token, so a value past either cap is refused before anything holds it.
func walkJSON(b []byte, depth, values int) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	n := 0
	var walk func(d int) error
	walk = func(d int) error {
		if n++; values > 0 && n > values {
			return ErrTooMany
		}
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if t == json.Delim('{') || t == json.Delim('[') {
			if depth > 0 && d >= depth {
				return ErrTooDeep
			}
			d++
		}
		switch t {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				if seen[k.(string)] {
					return fmt.Errorf("duplicate key %q", k)
				}
				seen[k.(string)] = true
				if err := walk(d); err != nil {
					return err
				}
			}
		case json.Delim('['):
			for dec.More() {
				if err := walk(d); err != nil {
					return err
				}
			}
		default:
			return nil
		}
		_, err = dec.Token()
		return err
	}
	return walk(0)
}
