package ops

import (
	"fmt"
	"slices"
	"strings"
)

// The codes each op an agent may call can get back in this release (ARCHITECTURE.md §5.6, X-G2), from where its
// request goes: the gate (gate.go call), and for an op rootd runs, the floor and its executor (floor.go). Registry
// sets Op.Codes from the lists below, Validate checks them, and the outcome recorders in rootd's and the gate's tests
// fail on a reply whose code its op doesn't declare (#26).

// effectOps are the agent ops rootd runs through an executor in this release (rootd's executors; file.write's only on
// a test box): each can ask, a human's approval re-checks it, and its INTENT and RESULT settle it. Every other op that
// reaches rootd is FLOOR_NEVER{never_available} at the executor check, but for the gh.* reads, which run.
var effectOps = []string{"ask.batch", "file.write", "gh.issue.comment", "gh.pr.comment", "gh.pr.create", "net.allow_domain", "repo.create",
	"repo.merge", "repo.push"}

var (
	// every op: the gate's line cap and schema check, and an ended task
	anyCodes = []Code{CapReached, InvalidArgs, TaskEnded}
	// an op only agentboxd runs: none is built in this release, so the gate refuses it after its schema check
	unbuiltCodes = []Code{UnknownOp}
	// an op the gate forwards to rootd: the forwarder's, Cedar's denials, a stopping rootd's, the quota fence's or a
	// policy reload's BUSY, never_available, and rootd.db's failure
	rootdCodes = []Code{BrokerUnavailable, NotFoundOrNotOwned, BusRefused, DeniedPolicy, PolicyError, Busy, FloorNever, EffectFailed}
	// an op rootd runs: its taint read, INTENT and RESULT, a re-check that refuses it, and its ask: the caps, the match
	// key's rules and the ends of its row
	effectCodes = []Code{AuditUnavailable, Stale, Indeterminate, NeedsSignature, AskDenied, AskExpired, AskCap, AdmissionRejected}
	// a git write's canary, namespace and OID checks, and GitHub's refusal
	gitCodes = []Code{ExfilCanary, RefOutsideNamespace, OidNotInRemoteRepo, RemoteRejected}
	// a gh.* read: its INTENT, the repo's re-check and GitHub's refusal
	readCodes = []Code{AuditUnavailable, Stale, RemoteRejected}
)

// opCodes are the codes o may get back, in table order.
func opCodes(o Op) []Code {
	if !o.AgentCallable() || o.Group == "" {
		return nil
	}
	c := slices.Clone(anyCodes)
	switch {
	case !o.Rootd:
		return order(append(c, unbuiltCodes...))
	case o.Name == "ask.quote":
		c = append(c, AuditUnavailable) // the quote's one taint read; its items' prices are their own ops' codes
	case o.TaintsOutput && strings.HasPrefix(o.Name, "gh."):
		c = append(c, readCodes...)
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
	if o.Name == "net.allow_domain" {
		c = append(c, HumanOnly) // a deputy host (#359)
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
