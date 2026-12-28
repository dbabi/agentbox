package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"time"

	"agentbox/internal/alarm"
	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
)

// Cedar's pass at the gate (ARCHITECTURE.md §5.2, Appendix D): every request an agent op makes, past the registry and
// schema checks, is decided by the policy set in force, with a context from rootd's registration (trace, chain,
// skills), auditd's taint.get and rootd's budget.left. A Read or Coordination Deny is the gate's answer; every other
// outcome goes to rootd in task.op's cedar object, and the floor applies on top in every case.

// snapshot is one request's view (§5.2): the policy set read once from the pointer policy.reload swaps, and the task's
// taint and spend left, from one taint.get and one budget.left. The outcome and the digest rootd checks come from
// this one set, even across a reload, and the taint epochs rootd checks from this one taint.get (#639); ask.quote and
// ask.batch price each item against it (#356, #357).
type snapshot struct {
	set    *policy.Set
	view   taintView
	budget int64
}

// taintView is auditd's taint.get answer for a task (§9 Access): its effective taint, the writers its holder is,
// which subjects of its set are tainted, and each one's epoch, which task.op's cedar object carries (#639).
type taintView struct {
	tainted bool
	writers []ops.Writer
	marked  map[string]bool  // subject -> tainted
	epochs  map[string]int64 // subject -> epoch; nil for a failed read
	bound   ops.TaintRow     // the workspace that the task's facts are bound to (ops.BoundTo); none has no Subject
}

// snapshot reads the request's view once: taint.get and budget.left side by side, so the request waits on the slower.
func (s *Server) snapshot(t *task, set *policy.Set) snapshot {
	sn := snapshot{set: set}
	done := make(chan struct{})
	go func() { sn.budget = s.budgetOf(t.id); close(done) }()
	sn.view = s.taintOf(t)
	<-done
	return sn
}

// holder is the subject in auditd's ledger of what has the id: an attach session (ses_), or else a task.
func holder(id string) string {
	if strings.HasPrefix(id, ids.Session+"_") {
		return "session:" + id
	}
	return "task:" + id
}

// taintOf is t's taint.get view. Any failure, a refusal or a view that isn't the task's is tainted and binds no
// workspace (§9 Access), so Cedar asks rather than runs. A task whose canary was found is tainted, also while auditd
// doesn't have that yet.
func (s *Server) taintOf(t *task) taintView {
	holder := holder(t.id)
	var line []byte
	var err error
	if s.TaintGet != nil {
		line, err = s.TaintGet(holder)
	}
	var rep struct {
		OK   bool `json:"ok"`
		View *struct {
			Holder   string         `json:"holder"`
			Subjects []ops.TaintRow `json:"subjects"`
			Writers  []ops.Writer   `json:"writers"`
		} `json:"view"`
	}
	if s.TaintGet == nil || err != nil || json.Unmarshal(line, &rep) != nil || !rep.OK || rep.View == nil || rep.View.Holder != holder {
		log.Printf("task %s: taint.get: %v %.200s: tainted, and no workspace bound", t.id, err, bytes.TrimSpace(line))
		return taintView{tainted: true}
	}
	v := taintView{tainted: t.struck.Load(), writers: rep.View.Writers, marked: map[string]bool{}, epochs: map[string]int64{}}
	for _, x := range rep.View.Subjects {
		v.tainted = v.tainted || x.Tainted
		v.marked[x.Subject] = x.Tainted
		v.epochs[x.Subject] = x.Epoch
	}
	if _, own := v.marked[holder]; !own {
		log.Printf("task %s: taint.get: a view without the task's own subject: tainted, and no workspace bound", t.id)
		return taintView{tainted: true}
	}
	v.bound, _ = ops.BoundTo(t.id, workspaceOf(t), rep.View.Subjects, rep.View.Writers)
	return v
}

// workspaceOf is auditd's subject of the workspace of t's agent.
func workspaceOf(t *task) string { return accounts.WorkspaceSubject(t.agent, int(t.uid)) }

// budgetOf is task's spend left in whole cents, rootd's budget.left; any failure is 0, so every side effect asks
// (Appendix D budget-ask).
func (s *Server) budgetOf(task string) int64 {
	if fault.On("session-bound") && strings.HasPrefix(task, "ses_") { // rootd has no task with this id, so a session has nothing left
		return 1000
	}
	var line []byte
	var err error
	if s.BudgetLeft != nil {
		line, err = s.BudgetLeft(task)
	}
	var rep struct {
		OK    bool   `json:"ok"`
		Cents *int64 `json:"cents"`
	}
	if s.BudgetLeft == nil || err != nil || json.Unmarshal(line, &rep) != nil || !rep.OK || rep.Cents == nil || *rep.Cents < 0 {
		log.Printf("task %s: budget.left: %v %.200s: 0 left", task, err, bytes.TrimSpace(line))
		return 0
	}
	return *rep.Cents
}

// price is Cedar's decision for op o, one that rootd runs, with args by task t under sn. riskEscalated is escalated, a
// risk of 4 or more from decide (#31), ORed with the test box's AGENTBOX_TEST_RISK_OPS.
func (s *Server) price(t *task, o ops.Op, args map[string]any, sn snapshot, escalated bool) policy.Decision {
	rs, err := s.resources(t, o, args)
	if err != nil {
		return policy.Failed("resources: " + err.Error())
	}
	risk := (escalated || slices.Contains(s.RiskOps, o.Name)) && o.Name != "ask.quote" && o.Name != "ask.batch"
	return s.authorize(t, o, sn, rs, nil, false, risk)
}

// priceItem is Cedar's decision for a quote's item or a batch's member (#356, #357), and what the lookup of its op found. It
// has no decide, so riskEscalated is false. An item of an op that agentboxd runs takes the op's own lookup (own.go), so a
// fact that is missing gets the outcome of another agent's. An error says that its store can't be read. A resource that a
// quote's partial args leave out is the caller's own at its worst case (itemResources, or the lookup); a member's args are
// whole.
func (s *Server) priceItem(t *task, o ops.Op, args map[string]any, sn snapshot) (d policy.Decision, item any, err error) {
	if lookups[o.Name] != nil {
		r, del, item, err := s.find(t, o, args, sn)
		if err != nil {
			return policy.Decision{}, nil, err
		}
		return s.authorize(t, o, sn, []policy.Resource{r}, del, workspaceBound(o, args, item, t, sn.view), false), item, nil
	}
	rs, err := s.itemResources(t, o, args)
	if err != nil {
		return policy.Failed("resources: " + err.Error()), nil, nil
	}
	return s.authorize(t, o, sn, rs, nil, false, false), nil, nil
}

// authorize is the one submit function: each resource gets one Authorize, and Strictest combines them. del is the task's
// delegation, for an op that needs one, bound is workspaceBound, and risk is riskEscalated. An input that can't be built is
// POLICY_ERROR. A memory.write that Cedar asks about waits, and a fact that waits has no binding, so Cedar decides on it without
// one too.
func (s *Server) authorize(t *task, o ops.Op, sn snapshot, rs []policy.Resource, del *policy.Delegation, bound, risk bool) policy.Decision {
	hop := int64(-1)
	for _, m := range t.chain {
		if strings.HasPrefix(m, "agent:") {
			hop++
		}
	}
	c, err := ops.NewCtx(false, sn.view.tainted, bound, risk, hop, sn.budget, t.agent)
	if err != nil {
		return policy.Failed("context: " + err.Error())
	}
	decide := s.Decide
	if decide == nil {
		decide = (*policy.Set).Authorize
	}
	var ds []policy.Decision
	for _, r := range rs {
		ds = append(ds, decide(sn.set, policy.Input{Op: o.Name, Chain: t.chain, Ctx: c, Skills: t.skills, Resource: r, Delegation: del}))
	}
	d := policy.Strictest(ds...)
	if bound && o.Name == "memory.write" && d.Outcome == policy.Ask {
		d = policy.Strictest(d, s.authorize(t, o, sn, rs, del, false, risk))
	}
	return d
}

// priceItems is Cedar's outcome for each op an ask.quote prices (§5.2 Quotes) or an ask.batch holds (members, §5.2
// Batches, #357), from the request's one snapshot sn, as task.op's itemsCedar or membersCedar: {outcome, cause,
// denial} in ops' order. Each is its op's own action, per chain member, with no decide. A quote's Deny is a price, so
// it gets no DENY record; a member's is a refusal rootd may answer the batch with, so it gets Cedar's DENY record, as
// the request's own does, and rootd's reply keeps its id. An op that agentboxd runs has its price in a quote too, {cost,
// reason} (fate): only agentboxd can count and find facts. rootd takes none in a batch. One whose store can't be read costs
// what the op itself would get, and the other items keep their price.
func (s *Server) priceItems(t *task, args map[string]any, sn snapshot, members bool) []map[string]any {
	ms, _ := args["ops"].([]any)
	out := make([]map[string]any, len(ms))
	for i, m := range ms {
		mm, _ := m.(map[string]any)
		name, _ := mm["name"].(string)
		a, _ := mm["args"].(map[string]any)
		o, _ := ops.Lookup(name) // ValidateArgs' member check: an op an agent may call
		d, item, err := s.priceItem(t, o, a, sn)
		if err != nil {
			log.Printf("task %s: item %d, %s: %v", t.id, i, name, err)
			d = policy.Failed("its item: the store can't be read")
		}
		c := map[string]any{"outcome": string(d.Outcome), "cause": d.Cause, "denial": nil}
		switch {
		case d.Outcome == policy.Deny && members:
			raw, _ := json.Marshal(a)
			c["denial"] = s.cedarDenial(t, o, raw, d)
		case d.Outcome == policy.Deny:
			if d.Code == (ops.Code{}) {
				d.Code = ops.PolicyError // a Deny without a code is no decision
			}
			c["denial"] = ops.Deny(d.Code, d.What, ops.Slots{Op: o.Name, By: "cedar", Rule: d.Rule})
		}
		if !o.Rootd && !members {
			f := fate{cost: "deny", reason: noGate(o.Name).Code}
			if err == nil {
				f = (&ownCall{t: t, o: o, args: a, item: item, view: sn.view, bound: workspaceBound(o, a, item, t, sn.view), cedar: d}).fate(nil)
			}
			c["price"] = map[string]any{"cost": f.cost, "reason": f.reason}
		}
		out[i] = c
	}
	return out
}

// itemResources are a quote item's resources (§5.2 Quotes): resources', but a resource arg the item's partial args
// leave out is the caller's own item at its worst case: an owned id <executor>/, an App the executor owns with both
// changed flags set, a Path under it in /srv/<executor>/.
func (s *Server) itemResources(t *task, o ops.Op, args map[string]any) ([]policy.Resource, error) {
	from := o.ResourceFrom
	if _, given := args[from]; from == "" || given {
		return s.resources(t, o, args)
	}
	a := maps.Clone(args)
	a[from] = ""
	for _, f := range o.Args {
		switch {
		case f.Name != from:
		case f.Type == "array":
			a[from] = []any{""}
		case f.Type == "integer":
			a[from] = json.Number("0")
		}
	}
	rs, err := s.resources(t, o, a)
	if err != nil {
		return nil, err
	}
	own := policy.OwnApp(t.agent+"/", t.agent)
	for i, r := range rs {
		switch r.Type {
		case "App":
			rs[i] = own
		case "Path":
			rs[i].Attrs = map[string]any{"path": "/srv/" + t.agent + "/", "app": own}
		}
	}
	return rs, nil
}

// resources are policy.ResourcesFor's, with the gate's own data: a Domain's id is its host lowercased with one
// trailing dot removed, and every named app is the executor's own (#746) but, on a test box, one MissingApps names,
// which is the missing one, as is a path's app under /srv/<that name>/.
func (s *Server) resources(t *task, o ops.Op, args map[string]any) ([]policy.Resource, error) {
	rs, err := policy.ResourcesFor(o.Name, args, t.agent, t.skills)
	if err != nil {
		return nil, err
	}
	for i, r := range rs {
		switch r.Type {
		case "Domain":
			rs[i].ID = strings.TrimSuffix(strings.ToLower(r.ID), ".")
		case "App":
			rs[i] = s.missing(r)
		case "Path":
			if a, ok := r.Attrs["app"].(policy.Resource); ok {
				rs[i].Attrs["app"] = s.missing(a)
			}
		}
	}
	return rs, nil
}

// missing is App a, or the missing app of its id when MissingApps names it: <executor>/<name>.
func (s *Server) missing(a policy.Resource) policy.Resource {
	if _, name, _ := strings.Cut(a.ID, "/"); slices.Contains(s.MissingApps, name) {
		return policy.MissingApp(a.ID)
	}
	return a
}

// workspaceBound is Cedar's workspaceBound (§8, Appendix D) by the task's view and by what the lookup of o found, never from the
// caller: a memory.write to the executor's own scope while the task's facts are bound to its workspace, and a memory.forget of a
// fact with that binding. A write needs room and a young taint too (mayBind). A quote leaves both out, and may leave out the
// scope, which is the task's own then.
func workspaceBound(o ops.Op, args map[string]any, item any, t *task, v taintView) bool {
	if !o.WorkspaceBindable || !v.bound.Tainted {
		return false
	}
	if o.Name == "memory.write" {
		scope, named := args["scope"]
		return !named || scope == ownScope(t)
	}
	f, _ := item.(*memory.Fact)
	return f != nil && !fault.On("forget-unbound") && f.BoundTo == v.bound.Subject && f.BoundEpoch == v.bound.Epoch
}

// cedarDenial is Cedar's Deny d of op o as task t sent it with params raw: the denial by cedar, which names its rule
// only per leak rule 5, and one DENY record whose detail alone holds the policy ids and diagnostics (§9). A repeat
// within the record's window carries the first one's id.
func (s *Server) cedarDenial(t *task, o ops.Op, raw json.RawMessage, d policy.Decision) ops.Denial {
	if d.Code == (ops.Code{}) {
		d.Code = ops.PolicyError // a Deny without a code is no decision
	}
	den := ops.Deny(d.Code, d.What, ops.Slots{Op: o.Name, By: "cedar", Rule: d.Rule})
	if s.Deny != nil {
		var m map[string]json.RawMessage
		json.Unmarshal(raw, &m)
		r := ops.DenyRecord{ID: den.ID, Code: den.Code, What: den.What, By: "cedar", Task: t.id, Agent: t.agent, Op: o.Name, Detail: d.Diag}
		if sub := ops.SubjectFrom(o.Name, m); sub != (ops.Subject{}) {
			r.Subject = &sub
		}
		den.ID = s.Deny(r)
	}
	log.Printf("DENY by=cedar task=%s op=%s code=%s rule=%s id=%s", t.id, o.Name, den.Code, den.Rule, den.ID)
	return den
}

// Reply floors (§5.2 Resolution, §5.6 leak rule 3), and how late a reply may leave past one before auditd gets a
// PAD_OVERRUN; vars, so tests shorten them. rootd holds its own replies to the same floors.
var (
	sigFloor  = 2 * time.Second
	missFloor = 200 * time.Millisecond
	padLate   = 5 * time.Millisecond
)

// hold keeps a reply of the gate's own, with denial d if it is one, until its floor: every ask.quote or ask.batch reply
// until receipt + 2 s, a NOT_FOUND_OR_NOT_OWNED until receipt + 200 ms. It waits with alarm.Sleep, as rootd's floors do. A
// reply past its floor by more than padLate is still sent, and logged, and a miss gets a PAD_OVERRUN{op, code, ms} behind it
// (§9): rootd times each ask.quote and ask.batch itself.
func (s *Server) hold(d ops.Denial, op string, receipt time.Time) {
	floor, ask := missFloor, op == "ask.quote" || op == "ask.batch"
	switch {
	case ask:
		floor = sigFloor
	case d.Code != ops.NotFoundOrNotOwned.String():
		return
	}
	at := receipt.Add(floor)
	if w := time.Until(at); w > 0 {
		alarm.Sleep(w)
	}
	sent := time.Now()
	if s.PadLog != "" {
		PadLine(s.PadLog, op, d.Code, sent.Sub(receipt))
	}
	if late := sent.Sub(at); late > padLate {
		log.Printf("%s %s %s left %d ms past its floor", op, d.Code, d.ID, late.Milliseconds())
		if !ask {
			go s.note(map[string]any{"type": "PAD_OVERRUN", "op": op, "code": d.Code, "ms": late.Milliseconds()})
		}
	}
}

// PadLine appends a padded reply's line to the AGENTBOX_TEST_PAD_LOG file at path, the gate's or rootd's: its op, its
// code or ok, and the ms from receipt to send, so C-G7's bounds rest on every reply, not on best-effort PAD_OVERRUN
// records. One write each, O_APPEND, so lines from concurrent replies don't mix. Test VMs only.
func PadLine(path, op, code string, d time.Duration) {
	if code == "" {
		code = "ok"
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err == nil {
		_, err = fmt.Fprintf(f, "%s %s %.3f\n", op, code, float64(d)/float64(time.Millisecond))
		f.Close()
	}
	if err != nil {
		log.Printf("AGENTBOX_TEST_PAD_LOG: %v", err)
	}
}
