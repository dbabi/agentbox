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
	"agentbox/internal/rootd/resolve"
)

// The Cedar half of a forwarded op (§5.2, Appendix D): agentboxd runs Cedar on every request and sends its outcome in
// task.op's cedar object, which rootd checks strictly and holds next to the floor's own decision. Against a compromised
// agentboxd only the floor and the signature hold: rootd doesn't run Cedar again (v2, §10).

// cedarCodes are the codes Cedar denies with (policy.Authorize): any other in a cedar object is a lie.
var cedarCodes = []string{ops.PolicyError.String(), ops.NotFoundOrNotOwned.String(), ops.BusRefused.String(), ops.DeniedPolicy.String()}

// askCauses are a Cedar Ask's causes (policy.Decision.Cause): pending.ask_reason when only Cedar asks.
var askCauses = []string{"tainted", "spend", "review"}

var reDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// parseCedar reads task.op's cedar object {outcome, cause, denial, policyDigest, taintEpochs} for op name with args:
// every key required and no other, the digest 64 hex, the epochs an object of integers, {subject: epoch} as agentboxd's
// taint.get for Cedar's context read them ({} when it failed, #639), and the outcome as outcomeOf reads it. ok=false is
// bad_request.
func parseCedar(name string, args, raw json.RawMessage) (c cedarOutcome, digest string, ok bool) {
	var m map[string]json.RawMessage
	var epochs map[string]int64
	if json.Unmarshal(raw, &m) != nil || len(m) != 5 || !textOf(m, "policyDigest", &digest) || !reDigest.MatchString(digest) {
		return c, "", false
	}
	if e := bytes.TrimSpace(m["taintEpochs"]); len(e) == 0 || e[0] != '{' || json.Unmarshal(e, &epochs) != nil {
		return c, "", false
	}
	if c, ok = outcomeOf(name, args, m); !ok {
		return c, "", false
	}
	c.epochs = epochs
	return c, digest, true
}

// parseItems reads an ask.quote's itemsCedar (#356) or an ask.batch's membersCedar (#357): one {outcome, cause,
// denial} for each of its args' ops, in order, each as outcomeOf reads it for that op and its args. The cedar object's
// digest covers them: agentboxd took them from the same policy set. A quoted op that agentboxd runs has its price too, as
// priceOf reads it (#34), and nothing else has one. Any other op has neither, an ask.quote no membersCedar and an ask.batch
// no itemsCedar, and args that fail the schema get the floor's INVALID_ARGS. ok=false is bad_request.
func parseItems(name string, args, items, members json.RawMessage) ([]cedarOutcome, bool) {
	raw := items
	switch {
	case name == "ask.batch" && items == nil:
		raw = members
	case name != "ask.quote" || members != nil:
		return nil, items == nil && members == nil
	}
	if o, _ := ops.Lookup(name); args == nil {
		return nil, true
	} else if _, e := o.ValidateArgs(args); e != nil {
		return nil, true
	}
	var req struct {
		Ops []struct {
			Name string          `json:"name"`
			Args json.RawMessage `json:"args"`
		} `json:"ops"`
	}
	var list []map[string]json.RawMessage
	if json.Unmarshal(args, &req) != nil || json.Unmarshal(raw, &list) != nil || len(list) != len(req.Ops) || len(list) == 0 {
		return nil, false
	}
	out := make([]cedarOutcome, len(list))
	for i, m := range list {
		c, ok := outcomeOf(req.Ops[i].Name, req.Ops[i].Args, m)
		if o, _ := ops.Lookup(req.Ops[i].Name); ok && name == "ask.quote" && !o.Rootd {
			c.price, ok = priceOf(o, m["price"])
			delete(m, "price")
		}
		if !ok || len(m) != 3 {
			return nil, false
		}
		out[i] = c
	}
	return out, true
}

// priceOf reads agentboxd's price {cost, reason} of o, an op that it runs (#34): run, quarantine and why, or deny with a code
// that o can get back.
func priceOf(o ops.Op, raw json.RawMessage) (p ops.QuoteItem, ok bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(raw, &m) != nil || len(m) != 2 || !textOf(m, "cost", &p.Cost) || !textOf(m, "reason", &p.Reason) {
		return p, false
	}
	switch p.Cost {
	case "run":
		return p, p.Reason == ""
	case "quarantine":
		return p, p.Reason == "tainted" || p.Reason == "shared_scope"
	}
	return p, p.Cost == "deny" && slices.Contains(o.Codes, p.Reason)
}

// textOf reads m[k] into p: present and a string, not null.
func textOf(m map[string]json.RawMessage, k string, p *string) bool {
	v := bytes.TrimSpace(m[k])
	return len(v) > 0 && v[0] == '"' && json.Unmarshal(v, p) == nil
}

// outcomeOf reads a Cedar outcome {outcome, cause, denial} for op name with args from m. A Run has no cause and an
// Ask one of askCauses, both with denial null; a Deny has no cause and a denial that passes the in-task check for the
// request (ops.CheckDenial), is by cedar and has a code Cedar returns.
func outcomeOf(name string, args json.RawMessage, m map[string]json.RawMessage) (c cedarOutcome, ok bool) {
	var outcome, cause string
	if !textOf(m, "outcome", &outcome) || !textOf(m, "cause", &cause) {
		return c, false
	}
	den, has := m["denial"]
	null := bytes.Equal(bytes.TrimSpace(den), []byte("null"))
	if !has {
		return c, false
	}
	switch verdict(outcome) {
	case verdictRun:
		return cedarOutcome{v: verdictRun}, null && cause == ""
	case verdictAsk:
		return cedarOutcome{v: verdictAsk, cause: cause}, null && slices.Contains(askCauses, cause)
	case verdictDeny:
		if args == nil {
			args = json.RawMessage("{}")
		}
		d, _, valid := ops.CheckDenial(name, args, ops.Sent{}, den)
		return cedarOutcome{v: verdictDeny, d: d}, !null && cause == "" && valid && d.By == "cedar" && slices.Contains(cedarCodes, d.Code)
	}
	return c, false
}

// budgetLeft is rootd.sock budget.left{task} (§6.3): what the task may still spend, in whole cents, Cedar's
// budgetLeftCents. rootd takes the chain and trace from the task's live registry row and asks agentbox-keys, which
// keeps the ledger, on svc-keys.sock: the smaller of what the trace budget and the day share of the chain's first agent,
// which pays (#1013), have left. Each hop waits budgetWait at most, and agentboxd counts any refusal as 0. agentboxd asks
// before it forwards a task op, so the row comes from the read pool: a commit in flight on db doesn't hold the op's
// receipt back (#26).
func (s *server) budgetLeft(task string) reply {
	var b, trace string
	if err := s.reader().QueryRow(`SELECT chain, trace FROM task_registry WHERE task=? AND ended_at IS NULL`, task).Scan(&b, &trace); err != nil {
		return fail("task_ended")
	}
	var chain []string
	json.Unmarshal([]byte(b), &chain)
	agents := resolve.ChainAgents(chain)
	if len(agents) == 0 {
		log.Printf("budget.left task %s: its chain %.200q names no agent that pays", task, b)
		return fail("unavailable")
	}
	line, err := svcLineFor("keys", map[string]any{"call": "budget.left", "agent": agents[0], "trace": trace}, budgetWait)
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
