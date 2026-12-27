package policy

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"

	cedar "github.com/cedar-policy/cedar-go"
	"github.com/cedar-policy/cedar-go/types"

	"agentbox/internal/ops"
)

// Outcome is Cedar's answer for a request (Appendix D): it runs, it asks a human, or it is denied. The floor applies on
// top in every case.
type Outcome string

const (
	Run  Outcome = "run"
	Ask  Outcome = "ask"
	Deny Outcome = "deny"
)

// MaxDiag is the longest Diag.
const MaxDiag = 1024

// Decision is Authorize's answer. An Ask has a Cause, the ask_reason rootd records when the floor alone would run the
// op: tainted, then spend, then review. A Deny has the Code, What and Rule of its denial by cedar (§5.6 leak rule 5).
// Diag is the deciding pass's member, approved value, policy ids and messages, printable and at most MaxDiag bytes. It
// goes to audit only, never to the agent.
type Decision struct {
	Outcome Outcome
	Cause   string
	Code    ops.Code
	What    string
	Rule    string
	Diag    string
}

// Input is one request: the op, rootd's chain for the task (human:<name> and agent:<name> members, at most 6, the
// executor last), the context, the executor's skills from rootd's registry (the list ResourcesFor took; every
// ancestor's are empty), one resource (ResourcesFor), and the actor's delegation capability, which a bus task's claim and
// update need.
type Input struct {
	Op         string
	Chain      []string
	Ctx        ops.Ctx
	Skills     []string
	Resource   Resource
	Delegation *Delegation
}

// Resource is one Cedar entity of a type in the schema: App, Path, Task and the rest, without the namespace. An
// attribute is a string, a bool, an int64, a []string, a Ref, a []Ref, or a nested Resource, which joins the entity
// map (a Path's App).
type Resource struct {
	Type, ID string
	Attrs    map[string]any
}

// Ref names an entity in an attribute without adding it to the entity map: an App's owner, a Task's executor.
type Ref struct{ Type, ID string }

// Delegation is the actor's delegation capability for a bus task (§7): agentboxd's row of a task that another one sent, which
// has the deadline of rootd's delegations row, and only while that is ahead. A claim or update without it misses. A cancel
// needs none: it belongs to the agent that sent the task, also after the deadline, and only takes rights away.
type Delegation struct{ Task, Executor string }

const (
	ns       = "Agentbox::"
	maxChain = 6
	maxDepth = 4 // nested Resources: a Path's App is one level
)

var reMember = regexp.MustCompile(`^(human:[a-z_][a-z0-9_.-]{0,31}|agent:[a-z][a-z0-9-]{0,31})$`)

func uid(typ, id string) types.EntityUID {
	return types.NewEntityUID(types.EntityType(ns+typ), types.String(id))
}

// Authorize is Cedar's decision for in (Appendix D), and it fails closed: any input, entity, request or evaluation
// error is POLICY_ERROR. A Read, Safe or SideEffect op is authorized once for each chain member: an allow with
// approved=false is Run, else an allow with approved=true is Ask, else Deny, and the strictest member wins. Authorize
// sets approved itself, whatever in.Ctx holds: a caller's true would skip every ask policy. A Coordination op (the bus reads among them) is
// authorized for the executor alone, and a bus task's claim or update also needs a Delegation for that task, except a
// claim from the skills board, which records the first one. A Read or Coordination op never asks: its Ask is
// DENIED_POLICY{cedar.custom}. Deny codes, the first that matches: POLICY_ERROR; no permit in the executor's pass, even
// beside a forbid, is NOT_FOUND_OR_NOT_OWNED, so another agent's item and a missing one give one answer; hop-limit is
// BUS_REFUSED{hop}; memory-procedural-never is DENIED_POLICY with that rule; any other forbid is cedar.custom; a block
// only in an ancestor's pass is cedar.chain.
func (s *Set) Authorize(in Input) Decision {
	o, err := checkInput(in)
	if err != nil {
		return policyError("input: %v", err)
	}
	ents, err := s.entities(in)
	if err != nil {
		return policyError("entities: %v", err)
	}
	recs := [2]types.Record{record(in.Ctx, false), record(in.Ctx, true)}
	return s.decide(o, in, ents, func(approved bool) types.Record {
		if approved {
			return recs[1]
		}
		return recs[0]
	})
}

// checkInput is Authorize's input check: a known action, a marked Ctx, a chain whose last member is the executor and
// whose agents number hop+1, and a resource type the op's registry entry allows.
func checkInput(in Input) (ops.Op, error) {
	o, ok := ops.Lookup(in.Op)
	switch {
	case !ok || o.Group == "":
		return o, fmt.Errorf("%q is no Cedar action", in.Op)
	case !in.Ctx.Made():
		return o, fmt.Errorf("a context not made by ops.NewCtx")
	case len(in.Chain) == 0 || len(in.Chain) > maxChain:
		return o, fmt.Errorf("a chain of %d members, not 1 to %d", len(in.Chain), maxChain)
	case in.Chain[len(in.Chain)-1] != "agent:"+in.Ctx.Executor:
		return o, fmt.Errorf("the chain doesn't end with the executor agent:%s", in.Ctx.Executor)
	case !slices.Contains(o.Resource, in.Resource.Type):
		return o, fmt.Errorf("resource type %q for %s, which takes %s", in.Resource.Type, in.Op, strings.Join(o.Resource, ", "))
	}
	agents := int64(0)
	for _, m := range in.Chain {
		if !reMember.MatchString(m) {
			return o, fmt.Errorf("chain member %q is not human:<name> or agent:<name>", m)
		}
		if strings.HasPrefix(m, "agent:") {
			agents++
		}
	}
	if agents-1 != in.Ctx.Hop {
		return o, fmt.Errorf("hop %d for a chain of %d agents", in.Ctx.Hop, agents)
	}
	return o, nil
}

// record is c as the request context, with approved as the pass sets it.
func record(c ops.Ctx, approved bool) types.Record {
	c.Approved = approved
	m := types.RecordMap{}
	for k, v := range c.Fields() {
		switch v := v.(type) {
		case bool:
			m[types.String(k)] = types.Boolean(v)
		case int64:
			m[types.String(k)] = types.Long(v)
		case string:
			m[types.String(k)] = uid("Agent", v)
		}
	}
	return types.NewRecord(m)
}

// entities is the request's own entities: each chain member, the resource and each Resource nested in its
// attributes. Two different entities with one name are an error. Every request's map also holds the action entities
// with their groups, through requestEntities.
func (s *Set) entities(in Input) (types.EntityMap, error) {
	ents := types.EntityMap{}
	for _, m := range in.Chain {
		e := types.Entity{UID: principal(m)}
		if e.UID.Type == ns+"Agent" {
			var skills []string
			if e.UID.ID == types.String(in.Ctx.Executor) {
				skills = in.Skills
			}
			e.Attributes = types.NewRecord(types.RecordMap{"skills": strings2(skills)})
		}
		if err := add(ents, e); err != nil {
			return nil, err
		}
	}
	if _, err := addResource(ents, in.Resource, 0); err != nil {
		return nil, err
	}
	return ents, nil
}

func add(ents types.EntityMap, e types.Entity) error {
	if old, ok := ents[e.UID]; ok && !old.Equal(e) {
		return fmt.Errorf("two different entities %s", e.UID)
	}
	ents[e.UID] = e
	return nil
}

func addResource(ents types.EntityMap, r Resource, depth int) (types.EntityUID, error) {
	if depth > maxDepth {
		return types.EntityUID{}, fmt.Errorf("resources nested over %d deep", maxDepth)
	}
	attrs := types.RecordMap{}
	for k, v := range r.Attrs {
		var cv types.Value
		switch v := v.(type) {
		case string:
			cv = types.String(v)
		case bool:
			cv = types.Boolean(v)
		case int64:
			cv = types.Long(v)
		case []string:
			cv = strings2(v)
		case Ref:
			cv = uid(v.Type, v.ID)
		case []Ref:
			var s []types.Value
			for _, x := range v {
				s = append(s, uid(x.Type, x.ID))
			}
			cv = types.NewSet(s...)
		case Resource:
			u, err := addResource(ents, v, depth+1)
			if err != nil {
				return u, err
			}
			cv = u
		default:
			return types.EntityUID{}, fmt.Errorf("%s::%q attribute %s is a %T", r.Type, r.ID, k, v)
		}
		attrs[types.String(k)] = cv
	}
	e := types.Entity{UID: uid(r.Type, r.ID), Attributes: types.NewRecord(attrs)}
	return e.UID, add(ents, e)
}

func strings2(l []string) types.Set {
	var s []types.Value
	for _, x := range l {
		s = append(s, types.String(x))
	}
	return types.NewSet(s...)
}

// nested is each Resource in r's attributes, at any depth.
func nested(r Resource) []Resource {
	var out []Resource
	for _, v := range r.Attrs {
		if n, ok := v.(Resource); ok {
			out = append(append(out, n), nested(n)...)
		}
	}
	return out
}

// requestEntities is a request's entity map as cedar-go reads it: its own entities, then the set's action entities,
// which every request shares, so none copies them.
type requestEntities struct{ own, actions types.EntityMap }

func (e requestEntities) Get(u types.EntityUID) (types.Entity, bool) {
	if x, ok := e.own[u]; ok {
		return x, true
	}
	x, ok := e.actions[u]
	return x, ok
}

// result is one chain member's outcome: its pass's forbids, a POLICY_ERROR's diag in err, and the diag of an Ask or
// a Deny.
type result struct {
	outcome Outcome
	forbids []string
	err     string
	diag    string
}

// decide is Authorize past its input check, over the request's own entities: every principal and resource must be
// among them, and each must pass Validator.Entities' check, one entity at a time in a fixed order, so Diag names the
// first that fails (Load checked the action entities); then the passes and the deny codes.
func (s *Set) decide(o ops.Op, in Input, own types.EntityMap, context func(approved bool) types.Record) Decision {
	res := uid(in.Resource.Type, in.Resource.ID)
	need := []types.EntityUID{res}
	for _, n := range nested(in.Resource) {
		need = append(need, uid(n.Type, n.ID))
	}
	for _, m := range in.Chain {
		need = append(need, principal(m))
	}
	for _, u := range need {
		if _, ok := own[u]; !ok {
			return policyError("entities: no entity %s", u)
		}
	}
	for _, u := range slices.SortedFunc(maps.Keys(own), func(a, b types.EntityUID) int {
		return cmp.Or(strings.Compare(string(a.Type), string(b.Type)), strings.Compare(string(a.ID), string(b.ID)))
	}) {
		if err := s.v.Entity(own[u]); err != nil {
			return policyError("entities: %s: %v", u, err)
		}
	}
	ents := requestEntities{own, s.actions}
	act := uid("Action", o.Name)
	members := in.Chain
	if o.Group == ops.GCoord {
		members = in.Chain[len(in.Chain)-1:]
	}
	var rs []result
	for _, m := range members {
		r := s.member(ents, m, act, res, context)
		if r.err != "" {
			return policyError("%s", r.err)
		}
		rs = append(rs, r)
	}
	ex, exec := rs[len(rs)-1], members[len(members)-1]
	if delegated(o.Name, in.Resource) && !validDelegation(in.Delegation, in.Resource) {
		return deny(ops.NotFoundOrNotOwned, "", "", exec+": no delegation for this task")
	}
	if ex.outcome == Deny {
		ok, err := s.permitted(ents, principal(exec), act, res, context)
		switch {
		case err != "":
			return policyError("%s permit-only: %s", exec, err)
		case !ok:
			return deny(ops.NotFoundOrNotOwned, "", "", exec+": no permit"+forbidList(ex.forbids))
		case slices.Contains(ex.forbids, "hop-limit"):
			return deny(ops.BusRefused, "hop", "cedar.hop-limit", ex.diag)
		case slices.Contains(ex.forbids, "memory-procedural-never"):
			return deny(ops.DeniedPolicy, "", "cedar.memory-procedural-never", ex.diag)
		}
		return deny(ops.DeniedPolicy, "", "cedar.custom", ex.diag)
	}
	// the nearest member first: the executor's own ask, then the parent's
	slices.Reverse(rs)
	for _, r := range rs {
		if r.outcome == Deny {
			return deny(ops.DeniedPolicy, "", "cedar.chain", r.diag)
		}
	}
	for _, r := range rs {
		if r.outcome != Ask {
			continue
		}
		if o.Group == ops.GRead || o.Group == ops.GCoord {
			return deny(ops.DeniedPolicy, "", "cedar.custom", r.diag+"; a "+string(o.Group)+" op never asks")
		}
		return Decision{Outcome: Ask, Cause: cause(in.Ctx), Diag: clean(r.diag)}
	}
	return Decision{Outcome: Run}
}

func principal(m string) types.EntityUID {
	kind, name, _ := strings.Cut(m, ":")
	if kind == "human" {
		return uid("Human", name)
	}
	return uid("Agent", name)
}

// member is one chain member's pass: approved=false, then approved=true.
func (s *Set) member(ents types.EntityGetter, m string, act, res types.EntityUID, context func(bool) types.Record) result {
	p := principal(m)
	var first []string // the approved=false forbids: why it asks
	for _, approved := range []bool{false, true} {
		req := cedar.Request{Principal: p, Action: act, Resource: res, Context: context(approved)}
		if err := s.v.Request(req); err != nil {
			return result{err: pass(m, approved) + ": request: " + err.Error()}
		}
		dec, dg := cedar.Authorize(s.ps, ents, req)
		if e := errs(dg); e != "" {
			return result{err: pass(m, approved) + ": " + e}
		}
		switch {
		case dec == cedar.Allow && !approved:
			return result{outcome: Run}
		case dec == cedar.Allow:
			return result{outcome: Ask, diag: pass(m, false) + ": " + why(first)}
		case !approved:
			first = reasons(dg)
		default:
			f := reasons(dg)
			return result{outcome: Deny, forbids: f, diag: pass(m, true) + ": " + why(f)}
		}
	}
	return result{err: m + ": no pass"}
}

// pass names a member's pass in Diag.
func pass(m string, approved bool) string { return fmt.Sprintf("%s approved=%v", m, approved) }

// permitted reports whether any permit allows the request for p in either pass: the permit-only set, where no forbid
// hides one.
func (s *Set) permitted(ents types.EntityGetter, p, act, res types.EntityUID, context func(bool) types.Record) (bool, string) {
	for _, approved := range []bool{false, true} {
		dec, dg := cedar.Authorize(s.permits, ents, cedar.Request{Principal: p, Action: act, Resource: res, Context: context(approved)})
		if e := errs(dg); e != "" {
			return false, e
		}
		if dec == cedar.Allow {
			return true, ""
		}
	}
	return false, ""
}

// errs is a pass's evaluation errors, by policy id: cedar-go skips a policy that errors, so any is POLICY_ERROR.
func errs(dg cedar.Diagnostic) string {
	var e []string
	for _, x := range dg.Errors {
		e = append(e, fmt.Sprintf("policy %s: %s", x.PolicyID, x.Message))
	}
	slices.Sort(e)
	return strings.Join(e, "; ")
}

// reasons is the ids of the policies that decided a pass, sorted: cedar-go finds them in map order.
func reasons(dg cedar.Diagnostic) []string {
	var r []string
	for _, x := range dg.Reasons {
		r = append(r, string(x.PolicyID))
	}
	slices.Sort(r)
	return r
}

func why(forbids []string) string {
	if len(forbids) == 0 {
		return "no permit"
	}
	return "forbid " + strings.Join(forbids, ", ")
}

func forbidList(f []string) string {
	if len(f) == 0 {
		return ""
	}
	return " (beside forbid " + strings.Join(f, ", ") + ")"
}

// delegated reports whether op on r needs a delegation capability: a bus task's claim or update, but not a claim from
// the skills board (a task with a skill and no executor).
func delegated(op string, r Resource) bool {
	_, executor := r.Attrs["executor"]
	_, skill := r.Attrs["skill"]
	return op == "bus.task.update" || op == "bus.task.claim" && (executor || !skill)
}

// validDelegation reports whether d is the capability for task r: its id and its executor.
func validDelegation(d *Delegation, r Resource) bool {
	ex, ok := r.Attrs["executor"].(Ref)
	return d != nil && ok && ex.Type == "Agent" && d.Task == r.ID && d.Executor == ex.ID
}

// cause is an Ask's ask_reason: tainted, then spend, then review.
func cause(c ops.Ctx) string {
	switch {
	case c.Tainted:
		return "tainted"
	case c.BudgetLeftCents <= 0:
		return "spend"
	}
	return "review"
}

func deny(code ops.Code, what, rule, diag string) Decision {
	return Decision{Outcome: Deny, Code: code, What: what, Rule: rule, Diag: clean(diag)}
}

func policyError(format string, a ...any) Decision {
	return deny(ops.PolicyError, "", "", fmt.Sprintf(format, a...))
}

// Failed is the Decision for a request whose input can't be built, so Cedar can't decide it: a Deny with POLICY_ERROR
// (fail closed), why in Diag as Authorize's own. agentboxd gives it when ResourcesFor or ops.NewCtx refuses.
func Failed(why string) Decision { return policyError("%s", why) }

// clean makes s a Diag: each byte outside printable ASCII becomes '?', and it is cut to MaxDiag bytes.
func clean(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b[:min(len(b), MaxDiag)])
}

// Strictest combines the Decisions of one request's resources (ResourcesFor): Deny over Ask over Run, a POLICY_ERROR
// over any other Deny, and the first of equals. No Decision, or one with an unknown outcome, is POLICY_ERROR.
func Strictest(ds ...Decision) Decision {
	if len(ds) == 0 {
		return policyError("no resources")
	}
	best, top := Decision{}, -1
	for _, d := range ds {
		r := map[Outcome]int{Run: 0, Ask: 1, Deny: 2}[d.Outcome]
		switch {
		case d.Outcome != Run && d.Outcome != Ask && d.Outcome != Deny:
			return policyError("an outcome %q", d.Outcome)
		case d.Outcome == Deny && d.Code == ops.PolicyError:
			r = 3
		}
		if r > top {
			best, top = d, r
		}
	}
	return best
}
