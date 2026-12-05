package rootd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"slices"
	"time"

	"agentbox/internal/ops"
)

// The Cedar half of a forwarded op (§5.2, Appendix D): agentboxd runs Cedar on every request and sends its outcome in
// task.op's cedar object, which rootd checks strictly and holds next to the floor's own decision. Against a compromised
// agentboxd only the floor and the signature hold: rootd doesn't run Cedar again (v2, §10).

// cedarCodes are the codes Cedar denies with (policy.Authorize): any other in a cedar object is a lie.
var cedarCodes = []string{ops.PolicyError.String(), ops.NotFoundOrNotOwned.String(), ops.BusRefused.String(), ops.DeniedPolicy.String()}

// askCauses are a Cedar Ask's causes (policy.Decision.Cause): pending.ask_reason when only Cedar asks.
var askCauses = []string{"tainted", "spend", "review"}

var reDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// parseCedar reads task.op's cedar object {outcome, cause, denial, policyDigest} for op name with args: every key
// required and no other, the digest 64 hex. A Run has no cause and an Ask one of askCauses, both with denial null; a
// Deny has no cause and a denial that passes the in-task check for the request (ops.CheckDenial), is by cedar and has a
// code Cedar returns. ok=false is bad_request.
func parseCedar(name string, args, raw json.RawMessage) (c cedarOutcome, digest string, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 4 {
		return c, "", false
	}
	var outcome, cause string
	for k, p := range map[string]*string{"outcome": &outcome, "cause": &cause, "policyDigest": &digest} {
		if v := bytes.TrimSpace(m[k]); len(v) == 0 || v[0] != '"' || json.Unmarshal(v, p) != nil {
			return c, "", false // missing, null or not a string
		}
	}
	den, has := m["denial"]
	null := bytes.Equal(bytes.TrimSpace(den), []byte("null"))
	if !reDigest.MatchString(digest) || !has {
		return c, "", false
	}
	switch verdict(outcome) {
	case verdictRun:
		return cedarOutcome{v: verdictRun}, digest, null && cause == ""
	case verdictAsk:
		return cedarOutcome{v: verdictAsk, cause: cause}, digest, null && slices.Contains(askCauses, cause)
	case verdictDeny:
		if args == nil {
			args = json.RawMessage("{}")
		}
		d, _, valid := ops.CheckDenial(name, args, den)
		return cedarOutcome{v: verdictDeny, d: d}, digest, !null && cause == "" && valid && d.By == "cedar" && slices.Contains(cedarCodes, d.Code)
	}
	return c, "", false
}

// budgetLeft is rootd.sock budget.left{task} (§6.3): what the task may still spend, in whole cents, Cedar's
// budgetLeftCents. rootd takes the agent and trace from the task's live registry row and asks agentbox-keys, which
// keeps the ledger, on svc-keys.sock: the smaller of what the agent's day share and the trace budget have left. Each
// hop waits budgetWait at most, and agentboxd counts any refusal as 0.
func (s *server) budgetLeft(task string) reply {
	var agent, trace string
	if err := s.db.QueryRow(`SELECT agent, trace FROM task_registry WHERE task=? AND ended_at IS NULL`, task).Scan(&agent, &trace); err != nil {
		return fail("task_ended")
	}
	line, err := svcLineFor("keys", map[string]any{"call": "budget.left", "agent": agent, "trace": trace}, budgetWait)
	var rep struct {
		OK    bool   `json:"ok"`
		Cents *int64 `json:"cents"` // whole: MaxInt64 with no cap, which a float64 can't hold
	}
	if err == nil && (json.Unmarshal(line, &rep) != nil || !rep.OK || rep.Cents == nil || *rep.Cents < 0) {
		err = fmt.Errorf("refused: %s", bytes.TrimSpace(line))
	}
	if err != nil {
		log.Printf("budget.left task %s: agentbox-keys: %v", task, err)
		return fail("unavailable")
	}
	return reply{"ok": true, "cents": *rep.Cents}
}

// budgetWait bounds budget.left's call to agentbox-keys: every request waits on it (§5.2). A var: tests shorten it.
var budgetWait = 2 * time.Second
