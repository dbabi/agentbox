// Package approval is what an approval signs (ARCHITECTURE.md §5.2, §5.4): P, the stored canonical JSON of one pending
// op; BatchP, an ask.batch's; H, the SHA-256 of their RFC 8785 bytes; the match key; and the bytes SSHSIG and WebAuthn
// sign over H. rootd builds and stores P, and the laptop CLI and the phone page check it before a human sees it, so
// one set of rules reads it everywhere.
package approval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"agentbox/internal/ids"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
)

// The SSHSIG namespaces (§5.4): a single op's H verifies only under Namespace, an ask.batch's only under
// BatchNamespace.
const (
	Namespace      = "agentbox-approve-v1"
	BatchNamespace = "agentbox-approve-batch-v1"
)

// MaxP is the most bytes P's canonical form may take (#737): an INTENT that carries its args and bound inputs stays
// under auditd's 1 MiB record.
const MaxP = 512 << 10

// P is one pending op as its H covers it (§5.2). Args and Bound hold what ParseP reads: strings, integers as
// json.Number, booleans, and Hashed; an array or object arg, and a list bound input, hold JSON arrays and objects
// ([]any, map[string]any). Args, Bound and TaintEpochs are objects even when empty.
type P struct {
	Name               string           `json:"name"`
	Args               map[string]any   `json:"args"`
	Bound              map[string]any   `json:"bound"`
	Agent              string           `json:"agent"`
	Task               string           `json:"task"`
	Chain              []string         `json:"chain"`
	Trace              string           `json:"trace"`
	TaintEpochs        map[string]int64 `json:"taintEpochs"`
	FloorVersion       string           `json:"floorVersion"`
	PolicyDigest       string           `json:"policyDigest"`
	UpdatePolicyDigest string           `json:"updatePolicyDigest"`
	Quotes             Quotes           `json:"quotes"`
	Batch              *Batch           `json:"batch,omitempty"` // a batch member's only
	AuditHead          Head             `json:"auditHead"`
	Nonce              string           `json:"nonce"`
	ExpiresAt          int64            `json:"expiresAt"`
}

// BatchP is an ask.batch's own P (§5.2 Batches): its members' H values, in order.
type BatchP struct {
	Name      string   `json:"name"` // ask.batch
	Shape     string   `json:"shape"`
	Remote    string   `json:"remote"`
	Members   []Member `json:"members"`
	Agent     string   `json:"agent"`
	Task      string   `json:"task"`
	Chain     []string `json:"chain"`
	Trace     string   `json:"trace"`
	Quotes    Quotes   `json:"quotes"`
	AuditHead Head     `json:"auditHead"`
	Nonce     string   `json:"nonce"`
	ExpiresAt int64    `json:"expiresAt"`
}

// Hashed is a hash-class value as P holds it: the SHA-256 of its bytes and their length.
type Hashed struct {
	SHA256 string `json:"sha256"`
	Len    int64  `json:"len"`
}

// Quotes are the task's and the trace's quote counters when the op was bound (§5.2).
type Quotes struct {
	TaskItems  int64 `json:"taskItems"`
	TaskDeny   int64 `json:"taskDeny"`
	TraceItems int64 `json:"traceItems"`
	TraceDeny  int64 `json:"traceDeny"`
}

// Batch places a member in its batch: the batch row's id, the member's index from 0, and the member count.
type Batch struct {
	ID  string `json:"id"`
	Idx int64  `json:"idx"`
	N   int64  `json:"n"`
}

// Head is the newest durable audit record when the op was bound, as auditd's audit.head names it: its segment, its
// seq and its line's SHA-256.
type Head struct {
	Segment int64  `json:"segment"`
	Seq     int64  `json:"seq"`
	Hash    string `json:"hash"`
}

// Member is one op of a BatchP: its index, its op and its own P's H.
type Member struct {
	Idx  int64  `json:"idx"`
	Name string `json:"name"`
	H    string `json:"h"`
}

var (
	pKeys = []string{"name", "args", "bound", "agent", "task", "chain", "trace", "taintEpochs", "floorVersion", "policyDigest",
		"updatePolicyDigest", "quotes", "auditHead", "nonce", "expiresAt"}
	batchKeys = []string{"name", "shape", "remote", "members", "agent", "task", "chain", "trace", "quotes", "auditHead", "nonce",
		"expiresAt"}

	reInt   = regexp.MustCompile(`^(0|[1-9][0-9]{0,15})$`) // 2^53-1 has 16 digits
	reHex32 = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reHex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reAgent = regexp.MustCompile(`^[a-z][a-z0-9-]{0,28}$`) // the agent name grammar (internal/rootd/accounts)
	// a chain is the task's human, if a human started it, then its agents (§4.2)
	reFirst   = regexp.MustCompile(`^(human:[a-z_][a-z0-9_.-]{0,31}|agent:[a-z][a-z0-9-]{0,28})$`)
	reMember  = regexp.MustCompile(`^agent:[a-z][a-z0-9-]{0,28}$`)
	reVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._~-]{0,63}$`) // the release version grammar (hack/release)
	reRemote  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)        // a remotes row id (internal/rootd/remotes.go)

	errPlain = errors.New("approval: a string that is not UTF-8, or a value of no kind P holds")
)

// ParseP reads P from any JSON spelling of it: b must canonicalize (jcs.Canonical) to at most MaxP bytes and hold every
// key of P, no other, with each value in its grammar. An arg must be one the registry declares for the op, of its type,
// with a hash-class arg as {sha256, len}; the bound inputs are exactly the op's template's, each of its kind (bound).
// Every number, at any depth, is an integer from 0 to ops.MaxInt in digits only. The error names a JSON pointer, never a
// value.
func ParseP(b []byte) (*P, error) {
	p, _, err := parseP(b)
	return p, err
}

// Canonical is P's RFC 8785 bytes, the ones H covers. It refuses a P that ParseP would refuse.
func (p *P) Canonical() ([]byte, error) {
	for k := range p.TaintEpochs {
		if !utf8.ValidString(k) {
			return nil, errPlain
		}
	}
	if !plain(p.Args) || !plain(p.Bound) {
		return nil, errPlain
	}
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	_, c, err := parseP(b)
	return c, err
}

// ParseBatchP reads an ask.batch's P by ParseP's rules: 2 to 4 members in order, each an op of the batch's shape with
// its H.
func ParseBatchP(b []byte) (*BatchP, error) {
	p, _, err := parseBatchP(b)
	return p, err
}

// Canonical is the BatchP's RFC 8785 bytes. It refuses a BatchP that ParseBatchP would refuse.
func (p *BatchP) Canonical() ([]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	_, c, err := parseBatchP(b)
	return c, err
}

// HashHex is H of canonical bytes: their SHA-256 in lowercase hex.
func HashHex(canonical []byte) string {
	s := sha256.Sum256(canonical)
	return hex.EncodeToString(s[:])
}

// ValidH reports whether h is an H: 64 lowercase hex digits.
func ValidH(h string) bool { return reHex64.MatchString(h) }

// Message is what SSHSIG signs for h (§5.4 step 2): its 64 lowercase hex digits, with no newline.
func Message(h string) ([]byte, error) {
	if !ValidH(h) {
		return nil, errors.New("approval: h is not 64 lowercase hex digits")
	}
	return []byte(h), nil
}

// Challenge is the WebAuthn challenge for h (§5.4 phone flow): its 32 bytes.
func Challenge(h string) ([]byte, error) {
	if !ValidH(h) {
		return nil, errors.New("approval: h is not 64 lowercase hex digits")
	}
	return hex.DecodeString(h)
}

// MatchKey is §5.4 step 5's key: the hex SHA-256 of JCS{op, args: the op's structural args, bound}. Two asks of one
// task with the same key are one question, whatever their free text.
func MatchKey(op string, structural, bound map[string]any) (string, error) {
	if !utf8.ValidString(op) || !plain(structural) || !plain(bound) {
		return "", errPlain
	}
	b, err := json.Marshal(map[string]any{"op": op, "args": structural, "bound": bound})
	if err != nil {
		return "", err
	}
	c, err := jcs.Canonical(b)
	if err != nil {
		return "", err
	}
	return HashHex(c), nil
}

// CheckBound is P's rule for bound, for auditd's INTENT of op (§9 Enforcement at the sink): v, decoded with numbers as
// json.Number (ops.Decode), is the bound inputs ParseP reads for op, by the per-op schema of its template.
func CheckBound(op string, v any) error {
	o, ok := ops.Lookup(op)
	if !ok {
		return errors.New("approval: /name: not a registry op")
	}
	var r reader
	r.bound(o, v, "/bound")
	return r.err
}

// CheckBatch is P's rule for batch, for auditd's INTENT and RESULT: {id, idx, n}, a pending id, n from 2 to 4 and idx
// below n.
func CheckBatch(v any) error {
	var r reader
	r.batch(v, "/batch")
	return r.err
}

// plain reports whether json.Marshal writes v as the JSON P holds: only these kinds, every string UTF-8. Marshal would
// write a bad byte as U+FFFD, and H would cover other text than P holds.
func plain(v any) bool {
	switch x := v.(type) {
	case nil, bool, json.Number, int, int64, Hashed:
		return true
	case string:
		return utf8.ValidString(x)
	case []any:
		return !slices.ContainsFunc(x, func(e any) bool { return !plain(e) })
	case map[string]any:
		for k, e := range x {
			if !utf8.ValidString(k) || !plain(e) {
				return false
			}
		}
		return true
	}
	return false
}

// decode is b's RFC 8785 bytes and its tree with numbers as written. jcs.Canonical checks b first: encoding/json would
// read a lone surrogate as U+FFFD, and keep the last copy of a repeated name.
func decode(b []byte) ([]byte, any, error) {
	c, err := jcs.Canonical(b)
	if err != nil {
		return nil, nil, err
	}
	v, err := ops.Decode(b)
	if err != nil {
		return nil, nil, jcs.ErrInvalid
	}
	return c, v, nil
}

func parseP(b []byte) (*P, []byte, error) {
	c, v, err := decode(b)
	if err != nil {
		return nil, nil, err
	}
	if len(c) > MaxP {
		return nil, nil, fmt.Errorf("approval: /: over %d KiB", MaxP>>10)
	}
	var r reader
	m := r.object(v, "", pKeys, "batch")
	p := &P{Name: r.str(m["name"], "/name", nil)}
	o, ok := ops.Lookup(p.Name)
	switch {
	case !ok:
		r.fail("/name", "not a registry op")
	case p.Name == "ask.batch":
		r.fail("/name", "an ask.batch is a BatchP")
	}
	p.Args = r.args(o, m["args"])
	p.Bound = r.bound(o, m["bound"], "/bound")
	p.Agent, p.Task, p.Chain, p.Trace = r.who(m)
	p.TaintEpochs = r.epochs(m["taintEpochs"])
	p.FloorVersion = r.str(m["floorVersion"], "/floorVersion", reVersion)
	p.PolicyDigest = r.str(m["policyDigest"], "/policyDigest", reHex64)
	p.UpdatePolicyDigest = r.str(m["updatePolicyDigest"], "/updatePolicyDigest", reHex64)
	p.Quotes = r.quotes(m["quotes"])
	if x, ok := m["batch"]; ok {
		bt := r.batch(x, "/batch")
		p.Batch = &bt
	}
	p.AuditHead = r.head(m["auditHead"])
	p.Nonce = r.str(m["nonce"], "/nonce", reHex32)
	p.ExpiresAt = r.int(m["expiresAt"], "/expiresAt", 0, ops.MaxInt)
	if r.err != nil {
		return nil, nil, r.err
	}
	return p, c, nil
}

func parseBatchP(b []byte) (*BatchP, []byte, error) {
	c, v, err := decode(b)
	if err != nil {
		return nil, nil, err
	}
	var r reader
	m := r.object(v, "", batchKeys)
	p := &BatchP{Name: r.str(m["name"], "/name", nil), Shape: r.str(m["shape"], "/shape", nil)}
	if p.Name != "ask.batch" {
		r.fail("/name", "not ask.batch")
	}
	if _, ok := ops.Shapes[p.Shape]; !ok {
		r.fail("/shape", "not a batch shape")
	}
	p.Remote = r.str(m["remote"], "/remote", reRemote)
	p.Members = r.members(m["members"], p.Shape)
	p.Agent, p.Task, p.Chain, p.Trace = r.who(m)
	if p.Task == "" {
		r.fail("/task", "a batch is a task's")
	}
	p.Quotes = r.quotes(m["quotes"])
	p.AuditHead = r.head(m["auditHead"])
	p.Nonce = r.str(m["nonce"], "/nonce", reHex32)
	p.ExpiresAt = r.int(m["expiresAt"], "/expiresAt", 0, ops.MaxInt)
	if r.err != nil {
		return nil, nil, r.err
	}
	return p, c, nil
}

// reader reads a decoded tree. Its first failure sticks, so a parse reads straight through and reports that one.
type reader struct{ err error }

func (r *reader) fail(at, why string) {
	if r.err == nil {
		if at == "" {
			at = "/"
		}
		r.err = fmt.Errorf("approval: %s: %s", at, why)
	}
}

// object is v as an object with every key of need, and no key outside need and opt.
func (r *reader) object(v any, at string, need []string, opt ...string) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		r.fail(at, "not an object")
		return nil
	}
	for _, k := range need {
		if _, ok := m[k]; !ok {
			r.fail(at+"/"+k, "missing")
		}
	}
	for _, k := range sorted(m) {
		if !slices.Contains(need, k) && !slices.Contains(opt, k) {
			r.fail(at+"/"+ops.Escape(k), "not a key here")
		}
	}
	return m
}

// str is v as a string, matching re unless re is nil.
func (r *reader) str(v any, at string, re *regexp.Regexp) string {
	s, ok := v.(string)
	if !ok || re != nil && !re.MatchString(s) {
		r.fail(at, "not valid")
	}
	return s
}

// int is v as an integer from lo to hi, in digits only: no sign, fraction or exponent.
func (r *reader) int(v any, at string, lo, hi int64) int64 {
	n, _ := v.(json.Number)
	i, err := strconv.ParseInt(string(n), 10, 64)
	if !reInt.MatchString(string(n)) || err != nil || i < lo || i > hi {
		r.fail(at, fmt.Sprintf("not an integer from %d to %d", lo, hi))
	}
	return i
}

func (r *reader) hashed(v any, at string) Hashed {
	m := r.object(v, at, []string{"sha256", "len"})
	return Hashed{SHA256: r.str(m["sha256"], at+"/sha256", reHex64), Len: r.int(m["len"], at+"/len", 0, ops.MaxInt)}
}

// args are P's args for op o: each one o declares, of its type, with a hash-class one as {sha256, len}; no drop-class
// arg, which no record keeps, and no members, which only a BatchP lists. A keep string is at most 1 KiB, as at the
// audit sink.
func (r *reader) args(o ops.Op, v any) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		r.fail("/args", "not an object")
		return nil
	}
	for _, k := range sorted(m) {
		at := "/args/" + ops.Escape(k)
		i := slices.IndexFunc(o.Args, func(f ops.Field) bool { return f.Name == k })
		if i < 0 {
			r.fail(at, "not an arg of the op")
			continue
		}
		switch f := o.Args[i]; {
		case f.Audit == ops.Hash:
			m[k] = r.hashed(m[k], at)
		case f.Audit != ops.Keep:
			r.fail(at, "never in P")
		default:
			r.keep(f.Type, m[k], at)
		}
	}
	for _, f := range o.Args {
		if _, ok := m[f.Name]; !ok && !f.Opt {
			r.fail("/args/"+f.Name, "missing")
		}
	}
	return m
}

// keep is a keep-class arg of JSON schema type typ.
func (r *reader) keep(typ string, v any, at string) {
	ok := false
	switch typ {
	case "string":
		_, ok = v.(string)
	case "integer":
		_, ok = v.(json.Number)
	case "boolean":
		_, ok = v.(bool)
	case "array":
		_, ok = v.([]any)
	case "object":
		_, ok = v.(map[string]any)
	}
	if !ok {
		r.fail(at, "not "+typ)
		return
	}
	r.values(v, at)
	if err := ops.CheckKeep(v, at); err != nil {
		r.fail(at, "over 1 KiB")
	}
}

// values checks every number in v, at any depth, and refuses a null: P holds none (#737).
func (r *reader) values(v any, at string) {
	switch x := v.(type) {
	case nil:
		r.fail(at, "a null")
	case json.Number:
		r.int(x, at, 0, ops.MaxInt)
	case []any:
		for i, e := range x {
			r.values(e, at+"/"+strconv.Itoa(i))
		}
	case map[string]any:
		for _, k := range sorted(x) {
			r.values(x[k], at+"/"+ops.Escape(k))
		}
	}
}

// bound is P's bound inputs for op o (§5.2, #737): exactly the bound keys of o's template, each a value a bound input
// may be at all (boundValue) that passes its field's kind, a text field as {sha256, len}; each string at most 1 KiB. An
// op with no template binds nothing.
func (r *reader) bound(o ops.Op, v any, at string) map[string]any {
	m, ok := v.(map[string]any)
	if !ok {
		r.fail(at, "not an object")
		return nil
	}
	for _, k := range sorted(m) {
		kat := at + "/" + ops.Escape(k)
		i := slices.IndexFunc(o.Fields, func(f ops.RenderField) bool { return f.From == ops.FromBound && f.Name == k })
		if i < 0 {
			r.fail(kat, "not a bound input of the op")
			continue
		}
		r.boundValue(m[k], kat)
		switch f := o.Fields[i]; {
		case r.err != nil:
		case f.Kind == ops.KindText:
			m[k] = r.hashed(m[k], kat)
		case !f.Valid(m[k]):
			r.fail(kat, "not of kind "+string(f.Kind))
		}
	}
	for _, f := range o.Fields {
		if _, ok := m[f.Name]; f.From == ops.FromBound && !ok {
			r.fail(at+"/"+f.Name, "missing")
		}
	}
	if err := ops.CheckKeep(v, at); err != nil {
		r.fail(at, "a string over 1 KiB")
	}
	return m
}

// boundValue is what any bound input may be (#737): a string, an integer from 0 to ops.MaxInt, a boolean, {sha256, len},
// an array of at most ops.MaxBoundItems of the first three or of flat objects of them, or a flat object of at most
// ops.MaxBoundKeys strings. No null, and nothing nested deeper; each kind is stricter still.
func (r *reader) boundValue(v any, at string) {
	switch x := v.(type) {
	case []any:
		if len(x) > ops.MaxBoundItems {
			r.fail(at, fmt.Sprintf("over %d items", ops.MaxBoundItems))
			return
		}
		for i, e := range x {
			iat := at + "/" + strconv.Itoa(i)
			if row, ok := e.(map[string]any); ok {
				for _, k := range sorted(row) {
					r.scalar(row[k], iat+"/"+ops.Escape(k))
				}
				continue
			}
			r.scalar(e, iat)
		}
	case map[string]any:
		if _, ok := x["len"]; ok && len(x) == 2 { // {sha256, len}, which its kind checks
			return
		}
		if len(x) > ops.MaxBoundKeys {
			r.fail(at, fmt.Sprintf("over %d keys", ops.MaxBoundKeys))
		}
		for _, k := range sorted(x) {
			if _, ok := x[k].(string); !ok {
				r.fail(at+"/"+ops.Escape(k), "not a string")
			}
		}
	default:
		r.scalar(v, at)
	}
}

// scalar is a string, an integer from 0 to ops.MaxInt or a boolean: no null, array or object.
func (r *reader) scalar(v any, at string) {
	switch x := v.(type) {
	case string, bool:
	case json.Number:
		r.int(x, at, 0, ops.MaxInt)
	default:
		r.fail(at, "not a string, an integer or a boolean")
	}
}

// who is who asked: the agent, the task, the chain and the trace (§4.2). A human-started P has task and trace "" and
// the human alone as its chain; a task's ends with its agent.
func (r *reader) who(m map[string]any) (agent, task string, chain []string, trace string) {
	agent = r.str(m["agent"], "/agent", nil)
	task = r.str(m["task"], "/task", nil)
	trace = r.str(m["trace"], "/trace", nil)
	if agent != "" && !reAgent.MatchString(agent) {
		r.fail("/agent", "not valid")
	}
	if task != "" && !ids.Is(ids.Task, task) {
		r.fail("/task", "not valid")
	}
	if trace != "" && !ids.Is(ids.Trace, trace) {
		r.fail("/trace", "not valid")
	}
	a, ok := m["chain"].([]any)
	if !ok || len(a) < 1 || len(a) > 6 {
		r.fail("/chain", "not 1 to 6 members")
	}
	chain = []string{}
	for i, x := range a {
		re := reMember
		if i == 0 {
			re = reFirst
		}
		chain = append(chain, r.str(x, "/chain/"+strconv.Itoa(i), re))
	}
	switch {
	case (task == "") != (trace == ""):
		r.fail("/trace", "set only with a task")
	case task == "" && (len(chain) != 1 || !strings.HasPrefix(chain[0], "human:")):
		r.fail("/chain", "a human-started op's chain is its human alone")
	case task != "" && (agent == "" || len(chain) > 0 && chain[len(chain)-1] != "agent:"+agent):
		r.fail("/chain", "a task's chain ends with its agent")
	}
	return agent, task, chain, trace
}

// epochs maps each taint subject of the effective set to its epoch (§5.2 taint fence).
func (r *reader) epochs(v any) map[string]int64 {
	m, ok := v.(map[string]any)
	if !ok {
		r.fail("/taintEpochs", "not an object")
		return nil
	}
	out := map[string]int64{}
	for _, k := range sorted(m) {
		at := "/taintEpochs/" + ops.Escape(k)
		if !subject(k) {
			r.fail(at, "not a taint subject")
		}
		out[k] = r.int(m[k], at, 0, ops.MaxInt)
	}
	return out
}

// subject is auditd's subject grammar (internal/audit/taintdb.go validSubject): a kind prefix, then 1 to 1023 bytes
// with no control character.
func subject(s string) bool {
	if len(s) > 1024 || strings.ContainsFunc(s, func(c rune) bool { return c < 0x20 || c == 0x7f }) {
		return false
	}
	for _, k := range []string{"task:", "session:", "workspace:", "ref:", "snap:", "fact:"} {
		if strings.HasPrefix(s, k) && len(s) > len(k) {
			return true
		}
	}
	return false
}

func (r *reader) quotes(v any) Quotes {
	m := r.object(v, "/quotes", []string{"taskItems", "taskDeny", "traceItems", "traceDeny"})
	return Quotes{TaskItems: r.int(m["taskItems"], "/quotes/taskItems", 0, ops.MaxInt), TaskDeny: r.int(m["taskDeny"], "/quotes/taskDeny", 0, ops.MaxInt),
		TraceItems: r.int(m["traceItems"], "/quotes/traceItems", 0, ops.MaxInt), TraceDeny: r.int(m["traceDeny"], "/quotes/traceDeny", 0, ops.MaxInt)}
}

func (r *reader) head(v any) Head {
	m := r.object(v, "/auditHead", []string{"segment", "seq", "hash"})
	return Head{Segment: r.int(m["segment"], "/auditHead/segment", 1, ops.MaxInt), Seq: r.int(m["seq"], "/auditHead/seq", 1, ops.MaxInt),
		Hash: r.str(m["hash"], "/auditHead/hash", reHex64)}
}

func (r *reader) batch(v any, at string) Batch {
	m := r.object(v, at, []string{"id", "idx", "n"})
	b := Batch{ID: r.str(m["id"], at+"/id", nil), N: r.int(m["n"], at+"/n", 2, 4)}
	if !ids.Is(ids.Pending, b.ID) {
		r.fail(at+"/id", "not a pending id")
	}
	b.Idx = r.int(m["idx"], at+"/idx", 0, max(b.N-1, 0))
	return b
}

// members are a BatchP's: 2 to 4, in order from index 0, each an op of the shape with its H.
func (r *reader) members(v any, shape string) []Member {
	a, ok := v.([]any)
	if !ok || len(a) < 2 || len(a) > 4 {
		r.fail("/members", "not 2 to 4 members")
	}
	out := []Member{}
	for i, x := range a {
		at := "/members/" + strconv.Itoa(i)
		m := r.object(x, at, []string{"idx", "name", "h"})
		mb := Member{Idx: r.int(m["idx"], at+"/idx", int64(i), int64(i)), Name: r.str(m["name"], at+"/name", nil),
			H: r.str(m["h"], at+"/h", reHex64)}
		if o, ok := ops.Lookup(mb.Name); !ok || !slices.Contains(o.Batch, shape) {
			r.fail(at+"/name", "not an op of the batch's shape")
		}
		out = append(out, mb)
	}
	return out
}

func sorted(m map[string]any) []string { return slices.Sorted(maps.Keys(m)) }
