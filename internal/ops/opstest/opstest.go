// Package opstest is the agent outcome recorder that rootd's and the gate's tests run (ARCHITECTURE.md §5.6, X-G2):
// every reply to an agent's op that a package's tests produce goes through the in-task checks, ops.CheckDenial,
// ops.CheckAskReply and ops.CheckResult. A reply that holds a code its op doesn't declare (ops.Op.Codes), or an app's
// account or number (AppID, C-G7), fails the run, and what the tests saw, a malformed reply too, is pinned in the
// package's testdata/agent-outcomes.golden, which holds every outcome X-G2 names.
package opstest

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"maps"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// XG2 are the outcomes X-G2 names: the ask budget and caps, the quote caps, the batch refusals and aborts, the strike
// list's denial and the daemon pool's BUSY. Each must be in a golden line (Main).
var XG2 = []string{
	" ASK_CAP{task_budget} floor", " ASK_CAP{task_open} floor", " ASK_CAP{agent_24h} floor", " ASK_CAP{agent_ops_24h} floor",
	"ask.quote CAP_REACHED{quote_items_task} floor", "ask.quote CAP_REACHED{quote_items_trace} floor",
	"ask.batch ADMISSION_REJECTED{batch_shape} floor", "ask.batch ADMISSION_REJECTED{batch_remote_not_private} floor",
	"ask.batch ADMISSION_REJECTED{batch_text_cap} floor", "ask.batch ADMISSION_REJECTED{batch_member_open} floor",
	" ADMISSION_REJECTED{batch_open} floor", "ask.status member gh.pr.create refused BATCH_ABORTED", "gh.pr.create ASK_DENIED floor",
	" BUSY floor",
}

// appIDs are what an agent's reply never holds (§4.1, #32), for every app number M: the account app-<M>, its uid, its
// ingress port, its tailnet port 10000+M and the start of its sub-id block.
var appIDs = func() map[string]bool {
	ids := map[string]bool{}
	for m := 1; m <= 999; m++ {
		a := accounts.App{M: m}
		ids[a.User()] = true
		for _, n := range []int{a.UID(), a.IngressPort(), 10000 + m, a.SubID()} {
			ids[strconv.Itoa(n)] = true
		}
	}
	return ids
}()

// appWord is a word that can be one of appIDs. A ULID or a digest that spells one is a longer word.
var appWord = regexp.MustCompile(`\b(?:app-)?[0-9]+\b`)

// AppID is the first of appIDs that b holds, or "".
func AppID(b []byte) string {
	for _, w := range appWord.FindAll(b, -1) {
		if appIDs[string(w)] {
			return string(w)
		}
	}
	return ""
}

// Recorder collects what a package's tests saw. The zero value is ready, and it is safe for concurrent use.
type Recorder struct {
	mu        sync.Mutex
	seen, bad map[string]bool
}

func (r *Recorder) add(line string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.seen == nil {
		r.seen = map[string]bool{}
	}
	r.seen[line] = true
}

func (r *Recorder) fail(f string, a ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.bad == nil {
		r.bad = map[string]bool{}
	}
	r.bad[fmt.Sprintf(f, a...)] = true
}

// declared fails a code that op doesn't declare, which the reply in shows.
func (r *Recorder) declared(in, op, code, what string) {
	if o, ok := ops.Lookup(op); !ok || !slices.Contains(o.Codes, code) {
		r.fail("%s got %s, a code it doesn't declare (ops.Op.Codes), in %s", op, code+braced(what), in)
	}
}

// appID fails a reply b to op that holds an app's account or number.
func (r *Recorder) appID(op string, b []byte) {
	if id := AppID(b); id != "" {
		r.fail("%s got a reply that holds %s, an app's account or number, which no agent may see: %.500s", op, id, b)
	}
}

func braced(what string) string {
	if what == "" {
		return ""
	}
	return "{" + what + "}"
}

// label is op as a golden line names it: "-" for a method no agent may call, whatever a test named.
func label(op string) string {
	if o, ok := ops.Lookup(op); ok && o.AgentCallable() {
		return op
	}
	return "-"
}

// Rootd records rootd's reply line b to a task.op of op with args, as agentboxd relays it (gate.go exchange): a denial
// passes ops.CheckDenial, an ask.quote or ask.status result ops.CheckAskReply, and any other result, as the gate's
// {opId, result}, ops.CheckResult. A refusal with no denial is a line agentboxd never sends (bad_request): the gate
// would answer the task BROKER_UNAVAILABLE{gate}.
func (r *Recorder) Rootd(op string, args, b []byte) {
	r.appID(op, b)
	var rep struct {
		OK     bool            `json:"ok"`
		OpID   string          `json:"opId"`
		Result json.RawMessage `json:"result"`
		Denial json.RawMessage `json:"denial"`
		Reason string          `json:"reason"`
	}
	switch {
	case json.Unmarshal(b, &rep) != nil:
		r.fail("%s: a reply that is no JSON object: %.200s", op, b)
	case !rep.OK && rep.Denial == nil:
		r.add(label(op) + " refused " + rep.Reason)
	case !rep.OK:
		r.denial(op, args, ops.Sent{}, rep.Denial)
	default:
		r.result(op, args, rep.OpID, rep.Result)
	}
}

// Gate records the gate's reply line b to the JSON-RPC request with method and params, a line as sent says, as the
// in-task binary reads it (mcp.Check): a denial, -32010 with its code as the message, passes ops.CheckDenial, and a
// result as for Rootd. taskrun's own calls (task.*) are outside the registry, and not recorded; a request the gate
// can't read gets a JSON-RPC error, recorded by its code.
func (r *Recorder) Gate(method string, params []byte, sent ops.Sent, b []byte) {
	if strings.HasPrefix(method, "task.") {
		return
	}
	r.appID(method, b)
	if params == nil {
		params = []byte("{}")
	}
	var rep struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	switch {
	case json.Unmarshal(b, &rep) != nil || (rep.Result == nil) == (rep.Error == nil):
		r.fail("%s: a reply that is no JSON-RPC response: %.200s", method, b)
	case rep.Error != nil && rep.Error.Code != ops.RPCDenial:
		r.add(fmt.Sprintf("%s rpc %d", label(method), rep.Error.Code))
	case rep.Error != nil:
		if d := r.denial(method, params, sent, rep.Error.Data); d != nil && d.Code != rep.Error.Message {
			r.fail("%s: a denial %s under the message %q", method, d.Code, rep.Error.Message)
		}
	default:
		var res struct {
			OpID   string          `json:"opId"`
			Result json.RawMessage `json:"result"`
		}
		if method == "ask.quote" || method == "ask.status" {
			r.result(method, params, "", rep.Result)
			return
		}
		if json.Unmarshal(rep.Result, &res) != nil {
			r.add(label(method) + " malformed result")
			return
		}
		r.result(method, params, res.OpID, res.Result)
	}
}

// denial records d, the denial a task got for op with args.
func (r *Recorder) denial(op string, args []byte, sent ops.Sent, b []byte) *ops.Denial {
	d, _, ok := ops.CheckDenial(op, args, sent, b)
	if !ok {
		r.add(label(op) + " malformed denial")
		return nil
	}
	if o, known := ops.Lookup(op); d.Op != "" || known && o.AgentCallable() {
		r.declared("its denial", op, d.Code, d.What)
	}
	r.add(label(op) + " " + d.Code + braced(d.What) + " " + d.By)
	return &d
}

// result records a successful reply to op with args: opID and res as the gate's {opId, result}, or an ask.quote's or
// ask.status's view, res, with the codes its rows and items show.
func (r *Recorder) result(op string, args []byte, opID string, res json.RawMessage) {
	if op == "ask.quote" || op == "ask.status" {
		out, _, _, ok := ops.CheckAskReply(op, args, res)
		if !ok {
			r.add(op + " malformed result")
			return
		}
		r.add(op + " ok")
		if op == "ask.quote" {
			r.quote(args, out)
		} else {
			r.status(out)
		}
		return
	}
	m := map[string]any{"opId": opID}
	if res != nil {
		m["result"] = res
	}
	b, _ := json.Marshal(m)
	out, _, _, ok := ops.CheckResult(op, b)
	if !ok {
		r.add(label(op) + " malformed result")
		return
	}
	var v struct {
		Result map[string]json.RawMessage `json:"result"`
	}
	json.Unmarshal(out, &v)
	line := op + " ok"
	if len(v.Result) > 0 {
		line += " result{" + strings.Join(slices.Sorted(maps.Keys(v.Result)), ",") + "}"
	}
	r.add(line)
}

// quote records each item of an ask.quote reply out by the op it priced (args' ops), and its batch view.
func (r *Recorder) quote(args, out []byte) {
	var req struct {
		Ops []struct {
			Name string `json:"name"`
		} `json:"ops"`
	}
	json.Unmarshal(args, &req)
	var q ops.QuoteReply
	json.Unmarshal(out, &q)
	for i, it := range q.Items {
		name := req.Ops[i].Name
		if it.Cost == "deny" {
			r.declared("an ask.quote item", name, it.Reason, "")
		}
		r.add(strings.TrimSpace(fmt.Sprintf("ask.quote item %s %s %s", label(name), it.Cost, it.Reason)))
	}
	if b := q.Batch; b != nil && b.OK {
		r.add("ask.quote batch " + b.Shape)
	} else if b != nil {
		r.add("ask.quote batch refused " + b.What)
	}
}

// status records an ask.status reply's row and its members, each code counted against the row's op.
func (r *Recorder) status(out []byte) {
	var v ops.StatusReply
	json.Unmarshal(out, &v)
	a := v.Ask
	if a == nil {
		return
	}
	if a.Code != "" {
		r.declared("an ask.status row", a.Op, a.Code, a.What)
	}
	line := strings.TrimSpace(fmt.Sprintf("ask.status row %s %s %s", a.Op, a.State, a.Code+braced(a.What)))
	if x := a.Result; x != nil {
		b, _ := json.Marshal(x)
		var m map[string]any
		json.Unmarshal(b, &m)
		line += " result{" + strings.Join(slices.Sorted(maps.Keys(m)), ",") + "}"
	}
	r.add(line)
	for _, m := range a.Members {
		if m.Code != "" {
			r.declared("an ask.status member", m.Op, m.Code, "")
		}
		r.add(strings.TrimSpace(fmt.Sprintf("ask.status member %s %s %s", m.Op, m.State, m.Code)))
	}
}

// whole reports whether this run is every test of the package once through: no -run, -skip, -list or -fuzz, and no
// -short.
func whole() bool {
	for _, f := range []string{"test.run", "test.skip", "test.list", "test.fuzz"} {
		if g := flag.Lookup(f); g != nil && g.Value.String() != "" {
			return false
		}
	}
	return !testing.Short()
}

// Main runs m, then fails the run on a reply that held a code its op doesn't declare, or an app's account or number. A
// reply that fails its in-task check is an outcome too, the task's BROKER_UNAVAILABLE{gate}: a malformed line. When
// every test of the package ran and passed, Main compares what they saw with the golden at path, which update rewrites,
// and fails a golden that differs or holds no line of an outcome X-G2 names. With exact false, as in a race run whose
// property tests run fewer cases, only an outcome the golden lacks fails. A fuzzing run checks nothing.
func (r *Recorder) Main(m *testing.M, path, head string, update *bool, exact bool) int {
	code := m.Run()
	if f, w := flag.Lookup("test.fuzz"), flag.Lookup("test.fuzzworker"); f != nil && f.Value.String() != "" || w != nil && w.Value.String() == "true" {
		return code // a fuzzer's inputs are random, so what they get is no test's outcome
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, b := range slices.Sorted(maps.Keys(r.bad)) {
		fmt.Fprintln(os.Stderr, "agent outcome:", b)
		code = 1
	}
	if code != 0 || !whole() {
		return code
	}
	lines := slices.Sorted(maps.Keys(r.seen))
	got := []byte(head + strings.Join(lines, "\n") + "\n")
	if *update && exact {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 1
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	old := strings.Split(strings.TrimPrefix(string(want), head), "\n")
	for _, l := range lines {
		if !slices.Contains(old, l) {
			fmt.Fprintf(os.Stderr, "%s lacks an outcome the tests saw: %s\n", path, l)
			code = 1
		}
	}
	if exact && !bytes.Equal(want, got) {
		fmt.Fprintf(os.Stderr, "%s differs from the outcomes the tests saw: rerun the package's tests with -update, then review the diff\n", path)
		code = 1
	}
	for _, x := range XG2 {
		if !bytes.Contains(want, []byte(x)) {
			fmt.Fprintf(os.Stderr, "%s holds no %q, an outcome X-G2 names\n", path, strings.TrimSpace(x))
			code = 1
		}
	}
	return code
}
