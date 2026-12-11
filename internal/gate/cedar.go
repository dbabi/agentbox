package gate

import (
	"bytes"
	"encoding/json"
	"log"
	"maps"
	"path"
	"slices"
	"strings"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/policy"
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
	writers []writer
	marked  map[string]bool  // subject -> tainted
	epochs  map[string]int64 // subject -> epoch; nil for a failed read
}

type writer struct{ Holder, Kind, Workspace string }

// snapshot reads the request's view once: taint.get and budget.left side by side, so the request waits on the slower.
func (s *Server) snapshot(t *task, set *policy.Set) snapshot {
	sn := snapshot{set: set}
	done := make(chan struct{})
	go func() { sn.budget = s.budgetOf(t.id); close(done) }()
	sn.view = s.taintOf(t.id)
	<-done
	return sn
}

// taintOf is task's taint.get view. Any failure, a refusal or a view that isn't the task's is tainted and binds no
// workspace (§9 Access), so Cedar asks rather than runs.
func (s *Server) taintOf(task string) taintView {
	holder := "task:" + task
	var line []byte
	var err error
	if s.TaintGet != nil {
		line, err = s.TaintGet(holder)
	}
	var rep struct {
		OK   bool `json:"ok"`
		View *struct {
			Holder   string `json:"holder"`
			Subjects []struct {
				Subject string `json:"subject"`
				Tainted bool   `json:"tainted"`
				Epoch   int64  `json:"epoch"`
			} `json:"subjects"`
			Writers []writer `json:"writers"`
		} `json:"view"`
	}
	if s.TaintGet == nil || err != nil || json.Unmarshal(line, &rep) != nil || !rep.OK || rep.View == nil || rep.View.Holder != holder {
		log.Printf("task %s: taint.get: %v %.200s: tainted, and no workspace bound", task, err, bytes.TrimSpace(line))
		return taintView{tainted: true}
	}
	v := taintView{writers: rep.View.Writers, marked: map[string]bool{}, epochs: map[string]int64{}}
	for _, x := range rep.View.Subjects {
		v.tainted = v.tainted || x.Tainted
		v.marked[x.Subject] = x.Tainted
		v.epochs[x.Subject] = x.Epoch
	}
	if _, own := v.marked[holder]; !own {
		log.Printf("task %s: taint.get: a view without the task's own subject: tainted, and no workspace bound", task)
		return taintView{tainted: true}
	}
	return v
}

// budgetOf is task's spend left in whole cents, rootd's budget.left; any failure is 0, so every side effect asks
// (Appendix D budget-ask).
func (s *Server) budgetOf(task string) int64 {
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

// price is Cedar's decision for op o with args by task t under sn: the one submit function, which ask.quote and
// ask.batch call for each item (#356, #357). Each resource ResourcesFor builds gets one Authorize, and Strictest
// combines them. An input that can't be built is POLICY_ERROR. A quote's item or a batch's member (item) has no
// decide, so riskEscalated is false, and a resource a quote's partial args leave out is the caller's own at its worst
// case (itemResources); a member's args are whole.
func (s *Server) price(t *task, o ops.Op, args map[string]any, sn snapshot, item bool) policy.Decision {
	resources := s.resources
	if item {
		resources = s.itemResources
	}
	rs, err := resources(t, o, args)
	if err != nil {
		return policy.Failed("resources: " + err.Error())
	}
	hop := int64(-1)
	for _, m := range t.chain {
		if strings.HasPrefix(m, "agent:") {
			hop++
		}
	}
	// shortcut: riskEscalated is false until milestone 7's decide; AGENTBOX_TEST_RISK_OPS sets it on a test box
	risk := !item && slices.Contains(s.RiskOps, o.Name) && o.Name != "ask.quote" && o.Name != "ask.batch"
	c, err := ops.NewCtx(false, sn.view.tainted, workspaceBound(o, args, t, sn.view), risk, hop, sn.budget, t.agent)
	if err != nil {
		return policy.Failed("context: " + err.Error())
	}
	decide := s.Decide
	if decide == nil {
		decide = (*policy.Set).Authorize
	}
	var ds []policy.Decision
	for _, r := range rs {
		ds = append(ds, decide(sn.set, policy.Input{Op: o.Name, Chain: t.chain, Ctx: c, Skills: t.skills, Resource: r}))
	}
	return policy.Strictest(ds...)
}

// priceItems is Cedar's outcome for each op an ask.quote prices (§5.2 Quotes) or an ask.batch holds (members, §5.2
// Batches, #357), from the request's one snapshot sn, as task.op's itemsCedar or membersCedar: {outcome, cause,
// denial} in ops' order. Each is its op's own action, per chain member, with no decide. A quote's Deny is a price, so
// it gets no DENY record; a member's is a refusal rootd may answer the batch with, so it gets Cedar's DENY record, as
// the request's own does, and rootd's reply keeps its id.
func (s *Server) priceItems(t *task, args map[string]any, sn snapshot, members bool) []map[string]any {
	ms, _ := args["ops"].([]any)
	out := make([]map[string]any, len(ms))
	for i, m := range ms {
		mm, _ := m.(map[string]any)
		name, _ := mm["name"].(string)
		a, _ := mm["args"].(map[string]any)
		o, _ := ops.Lookup(name) // ValidateArgs' member check: an op an agent may call
		d := s.price(t, o, a, sn, true)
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
		out[i] = c
	}
	return out
}

// itemResources are a quote item's resources (§5.2 Quotes): resources', but a resource arg the item's partial args
// leave out is the caller's own item at its worst case: an owned id <executor>/, an App the executor owns with both
// changed flags set, a Path under it in /srv/<executor>/, the executor's own memory scope.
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
		case o.Resource[0] == "MemoryScope":
			a[from] = "agent/" + t.agent
		}
	}
	rs, err := s.resources(t, o, a)
	if err != nil {
		return nil, err
	}
	own := policy.Resource{Type: "App", ID: t.agent + "/", Attrs: map[string]any{"owner": policy.Ref{Type: "Agent", ID: t.agent},
		"manifestChanged": true, "exposureChanged": true}}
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
// trailing dot removed, and on a test box (TestApps) a clean path under /srv/<executor>/ has App::"<executor>", owned
// by the executor. Every other App is the missing one until milestone 7 keeps apps.
func (s *Server) resources(t *task, o ops.Op, args map[string]any) ([]policy.Resource, error) {
	rs, err := policy.ResourcesFor(o.Name, args, t.agent, t.skills)
	if err != nil {
		return nil, err
	}
	for i, r := range rs {
		switch r.Type {
		case "Domain":
			rs[i].ID = strings.TrimSuffix(strings.ToLower(r.ID), ".")
		case "Path":
			p, _ := r.Attrs["path"].(string)
			if rest, ok := strings.CutPrefix(p, "/srv/"+t.agent+"/"); s.TestApps && ok && rest != "" && path.Clean(p) == p {
				rs[i].Attrs["app"] = policy.Resource{Type: "App", ID: t.agent,
					Attrs: map[string]any{"owner": policy.Ref{Type: "Agent", ID: t.agent}, "manifestChanged": true, "exposureChanged": true}}
			}
		}
	}
	return rs, nil
}

// workspaceBound is Cedar's workspaceBound (§8, Appendix D): a workspace-bindable write to the executor's own scope,
// agent/<executor>, by a task whose holder is the one writer, a task, of a workspace that is tainted. Never for an
// attach session, and never from the caller.
// shortcut: memory.forget's scope comes from its fact, which agentboxd looks up only once milestone 8 keeps facts:
// until then it is never bound.
func workspaceBound(o ops.Op, args map[string]any, t *task, v taintView) bool {
	if !o.WorkspaceBindable || o.Name != "memory.write" || args["scope"] != "agent/"+t.agent || len(v.writers) != 1 {
		return false
	}
	w := v.writers[0]
	return w.Kind == "task" && w.Holder == "task:"+t.id && v.marked[w.Workspace]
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

// Reply floors (§5.2 Resolution, §5.6 leak rule 3), and how late a reply may leave past one before the journal says
// so; vars, so tests shorten them. rootd holds its own replies to the same floors.
var (
	sigFloor  = 2 * time.Second
	missFloor = 200 * time.Millisecond
	padLate   = 5 * time.Millisecond
)

// hold keeps a denial the gate answers itself until its floor: every ask.quote or ask.batch reply until receipt + 2 s,
// a NOT_FOUND_OR_NOT_OWNED until receipt + 200 ms. One past its floor by more than padLate is logged: PAD_OVERRUN
// records come from rootd only (§9).
func hold(d ops.Denial, op string, receipt time.Time) {
	var floor time.Duration
	switch {
	case op == "ask.quote" || op == "ask.batch":
		floor = sigFloor
	case d.Code == ops.NotFoundOrNotOwned.String():
		floor = missFloor
	default:
		return
	}
	at := receipt.Add(floor)
	time.Sleep(time.Until(at))
	if late := time.Since(at); late > padLate {
		log.Printf("%s %s %s left %d ms past its floor", op, d.Code, d.ID, late.Milliseconds())
	}
}
