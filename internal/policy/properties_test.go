package policy

import (
	"math/rand/v2"
	"slices"
	"strings"
	"sync"
	"testing"

	"agentbox/internal/ops"
)

var entityTypes = []string{"Host", "App", "Path", "Repo", "WorkspaceSnap", "MemoryScope", "Task", "Inbox", "Lease", "Agent", "Package", "Unit", "Generation", "Domain"}

func rank(d Decision) int { return map[Outcome]int{Run: 0, Ask: 1, Deny: 2}[d.Outcome] }

// randomCase is seeded case i: any Cedar action, a chain of 1 to 6 members ending with agent a, any context NewCtx
// takes, a golden resource (one in 20 of a type the op doesn't take), and a matching, missing or wrong delegation.
// bad says the input is one Authorize must refuse: a resource type off the op, more agents than hop 4 allows, or a
// Human-only action.
func randomCase(t testing.TB, i int) (in Input, o ops.Op, bad bool) {
	r := rand.New(rand.NewPCG(22, uint64(i)))
	all := cedarOps()
	o = all[r.IntN(len(all))]
	chain := []string{}
	for range r.IntN(6) {
		chain = append(chain, []string{"human:h", "human:k", "agent:p", "agent:g", "agent:o", "agent:a"}[r.IntN(6)])
	}
	chain = append(chain, "agent:a")
	hop := hopOf(chain)
	if hop > 4 {
		hop, bad = 4, true
	}
	tnt := r.IntN(2) == 0
	c := mustCtx(t, r.IntN(2) == 0, tnt, tnt && r.IntN(2) == 0, r.IntN(4) == 0, hop, []int64{0, 1, 1000, -1}[r.IntN(4)], "a")
	typ := o.Resource[r.IntN(len(o.Resource))]
	if r.IntN(20) == 0 {
		for slices.Contains(o.Resource, typ) {
			typ = entityTypes[r.IntN(len(entityTypes))]
		}
		bad = true
	}
	vs := variants(typ)
	res := vs[r.IntN(len(vs))].r
	var d *Delegation
	switch r.IntN(4) {
	case 0, 1:
		d = delegationFor(res)
	case 2:
		d = &Delegation{Task: []string{"task_own", "task_x"}[r.IntN(2)], Executor: []string{"a", "o"}[r.IntN(2)]}
	}
	var skills []string
	if r.IntN(2) == 0 {
		skills = []string{"go"}
	}
	if res.Type == "Agent" && res.ID == "a" { // the executor as resource: ResourcesFor gives it the same skills
		res = Resource{Type: "Agent", ID: "a", Attrs: map[string]any{"skills": skills}}
	}
	return Input{Op: o.Name, Chain: chain, Ctx: c, Skills: skills, Resource: res, Delegation: d}, o, bad || o.Human
}

// TestProperties: over 10,000 seeded cases on 8 goroutines sharing two sets (Appendix D for even cases, the golden's
// custom forbids beside it for odd ones), Authorize is deterministic and well-formed; it answers POLICY_ERROR exactly
// for a bad input; and it owns approved, only grows stricter with a custom forbid or another chain member, never asks
// for a Read or Coordination op, leaves workspaceBound inert but for an own-scope memory write or forget, and never
// runs a tainted side effect but a bound one.
func TestProperties(t *testing.T) {
	t.Parallel()
	sets := [2]*Set{mustLoad(t, ""), mustLoad(t, goldenCustom)}
	const cases, workers = 10000, 8
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < cases; i += workers {
				in, o, bad := randomCase(t, i)
				if msg := properties(t, sets[i%2], sets[0], in, o, bad); msg != "" {
					t.Errorf("case %d (set %d, %s %v %+v %s:%s): %s", i, i%2, in.Op, in.Chain, in.Ctx, in.Resource.Type, in.Resource.ID, msg)
				}
			}
		}()
	}
	wg.Wait()
}

func properties(t testing.TB, s, base *Set, in Input, o ops.Op, bad bool) string {
	d := s.Authorize(in)
	if again := s.Authorize(in); again != d {
		return "a second Authorize differs: " + again.Diag
	}
	if len(d.Diag) > MaxDiag || strings.ContainsFunc(d.Diag, func(r rune) bool { return r < 0x20 || r > 0x7e }) {
		return "a Diag that isn't printable or is over MaxDiag"
	}
	var zero ops.Code
	switch d.Outcome {
	case Run:
		if d != (Decision{Outcome: Run}) {
			return "a Run with more than its outcome"
		}
	case Ask:
		if d.Code != zero || d.What != "" || d.Rule != "" || !slices.Contains([]string{"tainted", "spend", "review"}, d.Cause) ||
			(d.Cause == "tainted") != in.Ctx.Tainted {
			return "a malformed Ask"
		}
		if o.Group == ops.GRead || o.Group == ops.GCoord {
			return "a " + string(o.Group) + " op asks"
		}
	case Deny:
		ok := d.Cause == "" && d.Diag != ""
		switch d.Code {
		case ops.PolicyError, ops.NotFoundOrNotOwned:
			ok = ok && d.What == "" && d.Rule == ""
		case ops.BusRefused:
			ok = ok && d.What == "hop" && d.Rule == "cedar.hop-limit" && o.Name == "bus.task.send"
		case ops.DeniedPolicy:
			ok = ok && d.What == "" && slices.Contains([]string{"cedar.memory-procedural-never", "cedar.custom", "cedar.chain"}, d.Rule)
		default:
			ok = false
		}
		if !ok {
			return "a malformed Deny"
		}
	default:
		return "an unknown outcome"
	}
	if (d.Code == ops.PolicyError) != bad {
		return "POLICY_ERROR on a good input, or none on a bad one: " + d.Diag
	}
	if bad {
		return ""
	}
	flip := in
	flip.Ctx = mustCtx(t, !in.Ctx.Approved, in.Ctx.Tainted, in.Ctx.WorkspaceBound, in.Ctx.RiskEscalated, in.Ctx.Hop, in.Ctx.BudgetLeftCents, "a")
	if s.Authorize(flip) != d {
		return "the caller's approved changed the decision"
	}
	if rank(d) < rank(base.Authorize(in)) {
		return "weaker with the custom forbids"
	}
	if len(in.Chain) < maxChain {
		more := in
		more.Chain = append([]string{"human:z"}, in.Chain...)
		m := s.Authorize(more)
		if rank(m) < rank(d) || o.Group == ops.GCoord && agentVisible(m) != agentVisible(d) {
			return "another chain member made it weaker, or reached a Coordination op"
		}
	}
	own := (o.Name == "memory.write" || o.Name == "memory.forget") && in.Resource.ID == "agent/a"
	if in.Ctx.Tainted {
		other := in
		other.Ctx = mustCtx(t, in.Ctx.Approved, true, !in.Ctx.WorkspaceBound, in.Ctx.RiskEscalated, in.Ctx.Hop, in.Ctx.BudgetLeftCents, "a")
		if !own && agentVisible(s.Authorize(other)) != agentVisible(d) {
			return "workspaceBound changed an op other than an own-scope memory write or forget"
		}
		if o.Group == ops.GSideEffect && d.Outcome == Run && !(own && in.Ctx.WorkspaceBound) {
			return "a tainted side effect runs"
		}
	}
	return ""
}
