package ops

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/ids"
)

// Sent is what the in-task check knows of the request line its client wrote (§5.6 Integrity, #355): whether the line
// was longer than the gate's cap for its method (gate.RequestCap), whether it was longer than the gate reads of a line
// (gate.MaxAskRequest, #676), and whether the client stopped before it wrote all of it. A check that sees no line, as
// rootd's and the gate's of a denial they relay, passes the zero Sent: a whole line within the cap.
type Sent struct {
	Over, Unread, Unfinished bool
}

// CheckDenial is the in-task check of a gate denial (§5.6 Integrity), run by the in-task agentbox binary before any
// tool or model sees the reply. op and args are the request it sent, and sent its line. ok=false means the reply
// failed: the caller shows the returned BROKER_UNAVAILABLE{gate} instead and writes the returned witness line. The
// witness line of a denial that names no op carries op, the op the task sent, when it is a registry op (#355), but for
// the gate's CAP_REACHED{body_bytes} of a line longer than the gate reads: no gate read that line's op, and none runs
// it, so a forged refusal of it hides nothing, and the line names no op for the witness check to check (#676).
func CheckDenial(op string, args []byte, sent Sent, reply []byte) (d Denial, witness string, ok bool) {
	d, err := ParseDenial(reply)
	if err == nil {
		err = matchRequest(d, op, args, sent)
	}
	if err != nil {
		bad := Deny(BrokerUnavailable, "gate", Slots{Op: op, By: "forwarder"})
		return bad, WitnessMalformed(bad), false
	}
	w := d
	if _, reg := opDef(op); w.Op == "" && reg && !(sent.Unread && d.Code == CapReached.name && d.What == "body_bytes") {
		w.Op = op
	}
	return d, WitnessLine(w), true
}

// oplessOK reports whether d, a denial that names no op, may answer op: only the gate's refusals that come before it
// reads an op an agent may call (gate.go call, conn_linux.go lines): CAP_REACHED{body_bytes} for a line over its cap,
// CAP_REACHED{read_timeout} for one the client didn't finish writing, and UNKNOWN_OP for a method the registry doesn't
// let an agent call or the gate doesn't build (only rootd's ops are built in this release). Any other op-less denial
// would answer a request with no op for the witness check to read (#355).
func oplessOK(d Denial, op string, sent Sent) bool {
	if d.By != "gate" {
		return false
	}
	switch d.Code {
	case CapReached.name:
		return d.What == "body_bytes" && sent.Over || d.What == "read_timeout" && sent.Unfinished
	case UnknownOp.name:
		o, ok := opDef(op)
		return !ok || !o.AgentCallable() || !o.Rootd
	}
	return false
}

// CheckAskReply is the in-task check of a successful ask.quote or ask.status reply to the request args it sent. An
// ask.status view holds a row exactly when the request named an id, and then that id's (#101). It returns the reply
// re-encoded. ok=false means the reply failed: as for CheckDenial, the caller shows the returned
// BROKER_UNAVAILABLE{gate} instead and writes the returned witness line.
func CheckAskReply(op string, args, reply []byte) (out []byte, d Denial, witness string, ok bool) {
	err := errors.New("not an ask read")
	switch op {
	case "ask.quote":
		var req struct {
			Ops []json.RawMessage `json:"ops"`
		}
		json.Unmarshal(args, &req)
		out, err = CheckQuoteReply(reply, len(req.Ops))
	case "ask.status":
		var req struct {
			ID string `json:"id"`
		}
		json.Unmarshal(args, &req)
		var v StatusReply
		if out, err = CheckStatusReply(reply); err == nil {
			json.Unmarshal(out, &v)
			if v.Ask == nil && req.ID != "" || v.Ask != nil && v.Ask.ID != req.ID {
				err = errors.New("a row view for another id")
			}
		}
	}
	if err != nil {
		return nil, malformed(op), WitnessMalformed(malformed(op)), false
	}
	return out, Denial{}, "", true
}

// malformed is what the task sees for a gate reply to op that failed the in-task check.
func malformed(op string) Denial {
	return Deny(BrokerUnavailable, "gate", Slots{Op: op, By: "forwarder"})
}

// reGen is a generation number as JSON writes it: an integer from 0, at most 16 digits.
var reGen = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`)

// MaxResult bounds a result the in-task check reads: a gate reply line, as rootd bounds its services' (#101).
const MaxResult = 1 << 20

// CheckResult is the in-task check of a successful reply to op, an agent's op other than ask.quote and ask.status: the
// gate's {opId, result} (§5.3 Op outputs). opId is empty, an op id, or the pending id of an executed write that a
// resubmission answers with (§5.4 step 5). result holds only the op's agent-visible outputs, each in its grammar: the
// agentbox-generated ones resultFields names and the op's declared flags (net.allow_domain's alreadyAllowed), or a
// tainting read's declared outputs, of their declared type: GitHub's text, which taints the task before it is returned
// (§5.3 Read taint rule). Never a GitHub-assigned number or URL, and no taint field: repo.merge's tainted flag is its
// RESULT record's, since a task sees taint only as {tainted, workspaceBound} (§8, X-G1). It returns the reply
// re-encoded as the gate encodes it; ok=false is as for CheckAskReply.
func CheckResult(op string, reply []byte) (out []byte, d Denial, witness string, ok bool) {
	out, err := checkResult(op, reply)
	if err != nil {
		return nil, malformed(op), WitnessMalformed(malformed(op)), false
	}
	return out, Denial{}, "", true
}

func checkResult(op string, b []byte) ([]byte, error) {
	o, ok := opDef(op)
	if !ok || !o.AgentCallable() || o.Group == "" || op == "ask.quote" || op == "ask.status" || len(b) > MaxResult {
		return nil, errors.New("not a result this check reads")
	}
	var r struct {
		OpID   string                     `json:"opId"`
		Result map[string]json.RawMessage `json:"result"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&r); err != nil || dec.More() {
		return nil, errors.New("not one {opId, result} object")
	}
	if r.OpID != "" && !ids.Is(ids.Op, r.OpID) && !ids.Is(ids.Pending, r.OpID) {
		return nil, errors.New("bad opId")
	}
	res := map[string]any{}
	for k, raw := range r.Result {
		i := slices.IndexFunc(o.Out, func(f Field) bool { return f.Name == k })
		var s string
		var n json.Number
		switch {
		case i >= 0 && o.TaintsOutput:
			v := bytes.TrimLeft(raw, " \t\r\n")
			if t := map[string]byte{"object": '{', "array": '['}[o.Out[i].Type]; t == 0 || len(v) == 0 || v[0] != t {
				return nil, fmt.Errorf("output %s is not of its type", k)
			}
			res[k] = raw
			continue
		case i >= 0 && o.Out[i].Type == "boolean" && k != "tainted":
			var v bool
			if json.Unmarshal(raw, &v) != nil {
				return nil, fmt.Errorf("flag %s is not a boolean", k)
			}
			res[k] = v
			continue
		case !slices.Contains(resultFields(op), k):
			return nil, fmt.Errorf("%s is not an agent-visible output of %s", k, op)
		case k == "gen":
			d := json.NewDecoder(bytes.NewReader(raw))
			d.UseNumber()
			if d.Decode(&n) != nil || !reGen.MatchString(n.String()) {
				return nil, errors.New("gen is not a generation number")
			}
			res[k] = n
			continue
		case json.Unmarshal(raw, &s) != nil:
			return nil, fmt.Errorf("%s is not a string", k)
		}
		if re := map[string]*regexp.Regexp{"oid": reOID, "headOid": reOID, "remote": reRemote, "digest": reDigest}[k]; !re.MatchString(s) ||
			k == "digest" && len(s) != 64 {
			return nil, fmt.Errorf("%s fails its grammar", k)
		}
		res[k] = s
	}
	m := map[string]any{"opId": r.OpID}
	if r.Result != nil {
		m["result"] = res
	}
	return json.Marshal(m)
}

// matchRequest: the denial names the op it was for, or names none only as oplessOK lets it, and its subject only
// fields of that request.
func matchRequest(d Denial, op string, args []byte, sent Sent) error {
	if d.Op != "" && d.Op != op {
		return fmt.Errorf("denial for %s answers %s", d.Op, op)
	}
	if d.Op == "" && !oplessOK(d, op, sent) {
		return fmt.Errorf("an op-less %s by %s answers %s", d.Code, d.By, op)
	}
	if d.Code == "ASK_DENIED" && d.Pending == "" {
		return fmt.Errorf("ASK_DENIED without the denied row's id")
	}
	if d.Code == "NEEDS_SIGNATURE" && !ids.Is(ids.Pending, d.ID) {
		return fmt.Errorf("NEEDS_SIGNATURE without a pending id")
	}
	if d.Subject == nil {
		return nil
	}
	var m map[string]json.RawMessage
	json.Unmarshal(args, &m)
	got, want := *d.Subject, SubjectFrom(op, m)
	if got.Pointer != "" && !pointerIn(got.Pointer, op, m) {
		return fmt.Errorf("pointer %s is not in the request", got.Pointer)
	}
	got.Pointer = ""
	for _, f := range []struct{ g, w string }{{got.Host, want.Host}, {got.Ref, want.Ref}, {got.OID, want.OID}, {got.Remote, want.Remote},
		{got.App, want.App}, {got.Snapshot, want.Snapshot}, {got.Package, want.Package}, {got.Unit, want.Unit}, {got.Model, want.Model}} {
		if f.g != "" && f.g != f.w {
			return fmt.Errorf("subject %q differs from the request", f.g)
		}
	}
	if got.Port != 0 && got.Port != want.Port {
		return fmt.Errorf("subject port differs from the request")
	}
	return nil
}

// pointerIn: the pointer's first segment is a key the request sent or an arg the op declares.
func pointerIn(p, op string, args map[string]json.RawMessage) bool {
	seg := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2)[0]
	if _, ok := args[seg]; ok {
		return true
	}
	o, _ := opDef(op)
	return slices.ContainsFunc(o.Args, func(f Field) bool { return f.Name == seg })
}

// Witness lines (§5.6 Witness): `<id> <op> <code> <by>`, a malformed reply's line, and taskrun's END.
var reWitness = regexp.MustCompile(`^(?:((?:dn|pnd)_[0-7][0-9A-HJKMNP-TV-Z]{25}) (-|[a-z]+(?:\.[a-z_]+)+) ([A-Z][A-Z_]{1,40}) ([a-z]{3,9})( malformed)?|END ([0-9a-f]{64}))$`)

// WitnessLine is the line a forwarder or agentbox mcp writes for a denial the task saw.
func WitnessLine(d Denial) string {
	op := d.Op
	if op == "" {
		op = "-"
	}
	return d.ID + " " + op + " " + d.Code + " " + d.By
}

// WitnessMalformed is the line for a gate reply that failed the in-task check.
func WitnessMalformed(d Denial) string { return WitnessLine(d) + " malformed" }

// WitnessEntry is one parsed witness line.
type WitnessEntry struct {
	ID, Op, Code, By string
	Malformed        bool
	End              string // the sha256 of the posted result, on the END line
}

// ParseWitness is rootd's one anchored pattern over a witness line. A line that doesn't match, or names a code or
// enforcer not in the table, is an error.
func ParseWitness(line string) (WitnessEntry, error) {
	m := reWitness.FindStringSubmatch(line)
	if m == nil {
		return WitnessEntry{}, fmt.Errorf("not a witness line")
	}
	if m[6] != "" {
		return WitnessEntry{End: m[6]}, nil
	}
	if _, ok := LookupCode(m[3]); !ok || !slices.Contains(enforcers, m[4]) {
		return WitnessEntry{}, fmt.Errorf("unknown code or enforcer")
	}
	if m[2] != "-" && !reOpName.MatchString(m[2]) {
		return WitnessEntry{}, fmt.Errorf("bad op")
	}
	return WitnessEntry{ID: m[1], Op: m[2], Code: m[3], By: m[4], Malformed: m[5] != ""}, nil
}

// MaxReported is how many task-reported denials a task's result carries (§5.6 Surfaces) and rootd keeps of them (#355).
const MaxReported = 20

// Reported is one task-reported denial as agentboxd passes it on at task.stop and rootd keeps it (§5.6 Surfaces,
// #355): the id, code, what, op and subject of a logged denial that passed ParseDenial. Task code can write the log, so
// it is the task's own report, never evidence.
type Reported struct {
	ID      string   `json:"id"`
	Code    string   `json:"code"`
	What    string   `json:"what,omitempty"`
	Op      string   `json:"op,omitempty"`
	Subject *Subject `json:"subject,omitempty"`
}

// ReportedOf is d's task-reported fields.
func ReportedOf(d Denial) Reported {
	return Reported{ID: d.ID, Code: d.Code, What: d.What, Op: d.Op, Subject: d.Subject}
}

// CheckReported reads one task-reported entry as rootd checks it: exactly Reported's fields, a dn_ id (an ask's pnd_ for
// NEEDS_SIGNATURE), and a code, what, op and subject that Deny builds as they are from the same slots.
func CheckReported(b []byte) (Reported, bool) {
	var e Reported
	if exactDecode(b, &e) != nil {
		return Reported{}, false
	}
	c, ok := LookupCode(e.Code)
	if !ok || !ids.Is(ids.Denial, e.ID) && !(e.Code == NeedsSignature.name && ids.Is(ids.Pending, e.ID)) {
		return Reported{}, false
	}
	s := Slots{Op: e.Op}
	if e.Subject != nil {
		s.Subject = *e.Subject
	}
	if e.Code == NeedsSignature.name {
		s.Pending = e.ID
	}
	d := Deny(c, e.What, s)
	if d.Code != e.Code || d.What != e.What || d.Op != e.Op || (d.Subject == nil) != (e.Subject == nil) || d.Subject != nil && *d.Subject != *e.Subject {
		return Reported{}, false
	}
	return e, true
}
