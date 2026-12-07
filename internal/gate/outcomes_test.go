package gate

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/ops/opstest"
)

var update = flag.Bool("update", false, "rewrite testdata/agent-outcomes.golden with the outcomes the tests see now")

// outcomes is the agent outcome recorder (#26, X-G2): every reply the gate's call sends in this package's tests, as the
// in-task binary reads it, pinned in testdata/agent-outcomes.golden.
var outcomes opstest.Recorder

func TestMain(m *testing.M) {
	observeCall = func(line, b []byte) {
		var r rpcReq
		json.NewDecoder(bytes.NewReader(line)).Decode(&r)
		outcomes.Gate(r.Method, r.Params, ops.Sent{Over: len(line) > RequestCap(r.Method)}, b)
	}
	os.Exit(outcomes.Main(m, "testdata/agent-outcomes.golden", "# X-G2 (#26): every outcome of an agent's op that the gate's tests produce, each through the in-task check:\n"+
		"# op, code{what} and enforcer for a denial, ok with the result's fields, an ask.quote's items and an ask.status row and its\n"+
		"# members. go test ./internal/gate -update rewrites it; it needs every outcome X-G2 names.\n", update, true))
}

// X-G2 through the gate: each outcome X-G2 names, as rootd sends it, reaches the task with its own code through the
// in-task check: the ask budget and caps, the quote caps, the batch refusals, a batch whose PR an earlier member's
// failure aborted (ask.status), the strike list's ASK_DENIED and the daemon pool's BUSY.
func TestRelaysXG2(t *testing.T) {
	var rootd []byte
	s, tk := newServer(t, func(map[string]any) ([]byte, error) { return rootd, nil })
	oid, pnd, open := strings.Repeat("a", 40), ids.New(ids.Pending), []string{ids.New(ids.Pending), ids.New(ids.Pending), ids.New(ids.Pending)}
	push := `{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + oid + `"}`
	pr := `{"remote":"origin","head":"refs/heads/agent/claude/x","base":"main","title":"t","body":"b"}`
	comment := `{"remote":"origin","number":7,"body":"b"}`
	batch := `{"shape":"push+pr","ops":[{"name":"repo.push","args":` + push + `},{"name":"gh.pr.create","args":` + pr + `}]}`
	quote := `{"ops":[{"name":"repo.create","args":{"name":"lib"}}]}`
	limit, resets := int64(32), int64(1_800_000_900_000)
	deny := func(op string, c ops.Code, what string, sl ops.Slots) []byte {
		sl.Op, sl.By = op, "floor"
		b, _ := json.Marshal(map[string]any{"ok": false, "denial": ops.Deny(c, what, sl)})
		return b
	}
	exp := time.Now().Add(15 * time.Minute).UnixMilli()
	members := []ops.AskMember{{Idx: 0, ID: ids.New(ids.Pending), Op: "repo.push", State: "failed", Code: "REMOTE_REJECTED"},
		{Idx: 1, ID: ids.New(ids.Pending), Op: "gh.pr.create", State: "refused", Code: "BATCH_ABORTED"}}
	status, _ := json.Marshal(map[string]any{"ok": true, "result": ops.StatusReply{Asks: ops.Asks{Max: 3, Used: 1, Left: 2}, Open: []string{},
		Ask: &ops.AskRow{ID: pnd, Op: "ask.batch", State: "failed", Code: "REMOTE_REJECTED", What: "other", Channel: "cli", ExpiresAt: exp, Members: members}}})
	for _, c := range []struct {
		method, params string
		rootd          []byte
		want           string // the code, or the ask.status member's
	}{
		{"gh.pr.comment", comment, deny("gh.pr.comment", ops.AskCap, "task_budget", ops.Slots{}), "ASK_CAP"},
		{"gh.pr.comment", comment, deny("gh.pr.comment", ops.AskCap, "task_open", ops.Slots{Open: open}), "ASK_CAP"},
		{"gh.pr.comment", comment, deny("gh.pr.comment", ops.AskCap, "agent_24h", ops.Slots{ResetsAt: &resets}), "ASK_CAP"},
		{"gh.pr.comment", comment, deny("gh.pr.comment", ops.AskCap, "agent_ops_24h", ops.Slots{ResetsAt: &resets}), "ASK_CAP"},
		{"gh.pr.comment", comment, deny("gh.pr.comment", ops.AdmissionRejected, "batch_open", ops.Slots{}), "ADMISSION_REJECTED"},
		{"gh.pr.comment", comment, deny("gh.pr.comment", ops.Busy, "", ops.Slots{}), "BUSY"},
		{"ask.quote", quote, deny("ask.quote", ops.CapReached, "quote_items_task", ops.Slots{Limit: &limit}), "CAP_REACHED"},
		{"ask.quote", quote, deny("ask.quote", ops.CapReached, "quote_items_trace", ops.Slots{Limit: &limit}), "CAP_REACHED"},
		{"ask.batch", batch, deny("ask.batch", ops.AdmissionRejected, "batch_shape", ops.Slots{}), "ADMISSION_REJECTED"},
		{"ask.batch", batch, deny("ask.batch", ops.AdmissionRejected, "batch_remote_not_private", ops.Slots{}), "ADMISSION_REJECTED"},
		{"ask.batch", batch, deny("ask.batch", ops.AdmissionRejected, "batch_text_cap", ops.Slots{}), "ADMISSION_REJECTED"},
		{"ask.batch", batch, deny("ask.batch", ops.AdmissionRejected, "batch_member_open", ops.Slots{Pending: pnd}), "ADMISSION_REJECTED"},
		{"gh.pr.create", pr, deny("gh.pr.create", ops.AskDenied, "", ops.Slots{Pending: pnd}), "ASK_DENIED"},
		{"ask.status", `{"id":"` + pnd + `"}`, status, "BATCH_ABORTED"},
	} {
		rootd = c.rootd
		r := call(t, s, tk, `{"jsonrpc":"2.0","id":1,"method":"`+c.method+`","params":`+c.params+`}`)
		got := ""
		switch {
		case r.Error != nil:
			got = r.Error.Message
		case c.method == "ask.status":
			b, _ := json.Marshal(r.Result)
			var v ops.StatusReply
			json.Unmarshal(b, &v)
			if v.Ask != nil && len(v.Ask.Members) == 2 {
				got = v.Ask.Members[1].Code
			}
		}
		if got != c.want {
			t.Errorf("%s got %s, want %s: %+v", c.method, got, c.want, r)
		}
	}
}
