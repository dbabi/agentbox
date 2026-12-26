package ops

import (
	"fmt"
	"slices"
	"strings"
)

// The codes each op an agent may call can get back in this release (ARCHITECTURE.md §5.6, X-G2), from where its
// request goes: the gate (gate.go exchange), and for an op rootd runs, the floor and its executor (floor.go). An op of the
// bus or of shared memory declares the codes of its handler before that lands, beside UNKNOWN_OP (gateCodes). Registry
// sets Op.Codes from the lists below, Validate checks them, and the outcome recorders in rootd's and the gate's tests
// fail on a reply whose code its op doesn't declare (#26).

// effectOps are the ops rootd runs through an executor (rootd's executors, and milestone 7's as their issues land):
// each can ask, a human's approval re-checks it, and its INTENT and RESULT settle it. Until its executor lands, an op
// here is FLOOR_NEVER{never_available} at the executor check, a code every op that reaches rootd declares. Reads stay
// out: they never ask, so the effect codes would be declared and never returned. os.update is no agent's, so it
// declares no codes.
var effectOps = []string{"app.deploy", "app.remove", "app.restart", "app.rollback", "app.start", "app.stop", "ask.batch", "file.write",
	"gh.issue.comment", "gh.pr.comment", "gh.pr.create", "net.allow_domain", "os.pkg.install", "os.pkg.remove", "os.rollback", "os.unit.disable",
	"os.unit.enable", "os.update", "repo.create", "repo.merge", "repo.push", "workbench.add_package", "workspace.restore", "workspace.snapshot"}

var (
	// every op: the gate's line cap and schema check, and an ended task
	anyCodes = []Code{CapReached, InvalidArgs, TaskEnded}
	// an op only agentboxd runs: none is built yet, so the gate refuses it after its schema check
	unbuiltCodes = []Code{UnknownOp}
	// and once it runs (gateCodes): Cedar's denials, and a gate or a store that doesn't answer
	builtCodes = []Code{DeniedPolicy, PolicyError, BrokerUnavailable}
	// an op the gate forwards to rootd: the forwarder's, Cedar's denials, a stopping rootd's, the quota fence's or a
	// policy reload's BUSY, never_available, and rootd.db's failure
	rootdCodes = []Code{BrokerUnavailable, NotFoundOrNotOwned, BusRefused, DeniedPolicy, PolicyError, Busy, FloorNever, EffectFailed}
	// an op rootd runs: its taint read, INTENT and RESULT, a re-check that refuses it, and its ask: the caps, the match
	// key's rules and the ends of its row
	effectCodes = []Code{AuditUnavailable, Stale, Indeterminate, NeedsSignature, AskDenied, AskExpired, AskCap, AdmissionRejected}
	// a git write's canary, namespace and OID checks, and GitHub's refusal
	gitCodes = []Code{ExfilCanary, RefOutsideNamespace, OidNotInRemoteRepo, RemoteRejected}
	// a gh.* read past its INTENT: the repo's re-check and GitHub's refusal
	readCodes = []Code{Stale, RemoteRejected}
)

// gateCodes are what each op of the bus and of shared memory that agentboxd runs adds of its own (§7, §8), beside anyCodes
// and builtCodes. A lease's op has none until it is built (#972).
var gateCodes = map[string][]Code{
	"bus.inbox.ack":    {NotFoundOrNotOwned},
	"bus.inbox.read":   {AuditUnavailable},
	"bus.message.send": {NotFoundOrNotOwned, AuditUnavailable, ExfilCanary},
	"bus.task.cancel":  {NotFoundOrNotOwned, BusRefused},
	"bus.task.get":     {NotFoundOrNotOwned, AuditUnavailable},
	"bus.task.update":  {NotFoundOrNotOwned, AuditUnavailable, ExfilCanary},
	"memory.forget":    {NotFoundOrNotOwned, AuditUnavailable},
	"memory.read":      {NotFoundOrNotOwned, AuditUnavailable},
	"memory.write":     {MemoryQuarantined, ExfilCanary},
}

// opCodes are the codes o may get back, in table order.
func opCodes(o Op) []Code {
	if !o.AgentCallable() || o.Group == "" {
		return nil
	}
	c := slices.Clone(anyCodes)
	switch {
	case !o.Rootd:
		if own, ok := gateCodes[o.Name]; ok {
			c = slices.Concat(c, builtCodes, own)
		}
		return order(append(c, unbuiltCodes...))
	case o.Name == "bus.task.send":
		c = append(c, AuditUnavailable, AskCap, ExfilCanary) // its INTENT, the asks it gives and a planted credential (§7)
	case o.Name == "ask.quote":
		c = append(c, AuditUnavailable) // the quote's one taint read; its items' prices are their own ops' codes
	case o.TaintsOutput:
		c = append(c, AuditUnavailable) // its INTENT, which taints the caller before any output (§5.3 Read taint rule)
		if strings.HasPrefix(o.Name, "gh.") {
			c = append(c, readCodes...)
		}
	case slices.Contains(effectOps, o.Name):
		c = append(c, effectCodes...)
	}
	c = append(c, rootdCodes...)
	if o.Name == "ask.batch" || strings.HasPrefix(o.Name, "gh.") && !o.TaintsOutput || strings.HasPrefix(o.Name, "repo.") && o.Name != "repo.create" {
		c = append(c, gitCodes...)
	}
	if o.Name == "ask.batch" || len(o.Batch) > 0 {
		c = append(c, BatchAborted) // a member an earlier one's failure kept from running
	}
	if o.Name == "net.allow_domain" || o.Name == "app.deploy" {
		c = append(c, HumanOnly) // a deputy host, asked for or in a manifest's egress (#359, #747)
	}
	if strings.HasPrefix(o.Name, "workspace.") {
		c = append(c, NestedSubvolume) // a workspace that holds one can't be snapshotted or swapped (§4.1)
	}
	return order(c)
}

// order is c in table order, each code once.
func order(c []Code) []Code {
	var out []Code
	for _, g := range genCodes {
		if slices.Contains(c, g) {
			out = append(out, g)
		}
	}
	return out
}

func withCodes(reg []Op) []Op {
	for i := range reg {
		reg[i].Codes = nil
		for _, c := range opCodes(reg[i]) {
			reg[i].Codes = append(reg[i].Codes, c.name)
		}
	}
	return reg
}

// validateCodeLists is the codes half of an op's startup check: an op an agent may call declares its codes, each a
// code of the table, in table order; no other op declares any.
func validateCodeLists(o Op) []string {
	if !o.AgentCallable() || o.Group == "" {
		if len(o.Codes) > 0 {
			return []string{"only an op an agent may call declares the codes it gets back"}
		}
		return nil
	}
	var bad []string
	if len(o.Codes) == 0 {
		bad = append(bad, "an op an agent may call declares the codes it gets back (X-G2)")
	}
	last := -1
	for _, n := range o.Codes {
		i := slices.IndexFunc(genCodes, func(c Code) bool { return c.name == n })
		if i < 0 || i <= last {
			bad = append(bad, fmt.Sprintf("code %q is not in the table, or is out of its order or named twice", n))
		}
		last = max(last, i)
	}
	return bad
}
