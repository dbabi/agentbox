package rootd

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"slices"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/canary"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/resolve"
)

// taskOp is §5.2's rootd half for a forwarded op: rootd checks the request against the registry itself (it never
// trusts agentboxd's check), then INTENT with the audit classes applied, auditd's ACK, the effect, RESULT. Nothing runs
// without the ACK.
//
// shortcut: no chain check, binding, floor or pending P yet, and the op is not checked against task_registry; rootd
// takes agentboxd's task, agent and chain as given (the §5.2 compromise bound) and runs only ops that have an Effect.
// Check the task's live row here once every gate registration comes from task.start (`agentbox gate register` skips it).
func (s *server) taskOp(r request) reply {
	receipt := time.Now()
	// UNKNOWN_OP is the gate's code (§5.6), so an op the floor never runs here, one the gate should have refused or one
	// with no effect yet, is FLOOR_NEVER{never_available}.
	o, ok := ops.Lookup(r.Name)
	if !ok || !o.AgentCallable() || !o.Rootd {
		return deny(floor(ops.FloorNever, "never_available", ""), "floor.unknown_op")
	}
	// the chain goes into the INTENT next to them (#222)
	badMember := func(m string) bool { return !chainRe.MatchString(m) }
	if !taskRe.MatchString(r.Task) || !agentRe.MatchString(r.Agent) || len(r.Chain) > maxChain || slices.ContainsFunc(r.Chain, badMember) {
		return deny(floor(ops.InvalidArgs, "", o.Name), "floor.provenance")
	}
	args, aerr := o.ValidateArgs(r.Args)
	if aerr != nil {
		return deny(aerr.Denial(o.Name, "floor"), "floor.schema")
	}
	if rep := s.fenceDeny(o.Name); o.Class != ops.Read && rep != nil {
		return rep
	}
	// an LLM vendor host is never on a proxy list: its route is keys (§6.2, C-G3)
	if h, _ := args["host"].(string); o.Name == "net.allow_domain" && slices.Contains(resolve.VendorHosts, strings.TrimSuffix(strings.ToLower(h), ".")) {
		return deny(floor(ops.FloorNever, "vendor_host", o.Name), "floor.vendor_host")
	}
	if pendingOps[o.Name] && s.tasks != nil {
		return s.submit(o, r, args, receipt) // a remote write or merge waits for a human (§5.3)
	}
	eff := s.cfg.Effects[o.Name]
	if eff == nil && o.TaintsOutput && strings.HasPrefix(o.Name, "gh.") && s.tasks != nil {
		var rep reply
		if eff, rep = s.ghRead(o, r, args, receipt); rep != nil {
			return rep
		}
	}
	if eff == nil && o.Name == "repo.create" && s.tasks != nil {
		if name, _ := args["name"].(string); !git.ValidProject(name) {
			return deny(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: o.Name, By: "floor", Subject: ops.Subject{Pointer: "/name"}, Expect: "valid"}), "floor.repo_name")
		}
		eff = s.repoCreate(r.Task, r.Agent)
	}
	if eff == nil {
		return deny(floor(ops.FloorNever, "never_available", o.Name), "floor.not_built")
	}
	logged := ops.Classify(o.Args, args)
	if s.cfg.RawAudit {
		logged = args // AGENTBOX_TEST_AUDIT_RAW: a producer that forgot its classes; the sink must NACK it
	}
	id := ids.New(ids.Op)
	chain := r.Chain
	if chain == nil {
		chain = []string{}
	}
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "gate", "args": logged,
		"agent": r.Agent, "task": r.Task, "chain": chain, "taintEpochs": map[string]int64{}, "ts": time.Now().UnixMilli()}); err != nil {
		log.Printf("%s %s task %s: INTENT not ACKed, nothing ran: %v", id, o.Name, r.Task, err)
		if nack, ok := err.(*auditNACK); ok && nack.code == audit.CodeBadRecord {
			return deny(floor(ops.EffectFailed, "", o.Name), "audit.bad_record") // a rootd bug: a human must look
		}
		return deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_ack")
	}
	out, err := eff(id, args)
	res := map[string]any{"type": "RESULT", "opId": id, "status": "executed"}
	var ed *effectDenial
	if err != nil {
		log.Printf("%s %s task %s: effect failed: %v", id, o.Name, r.Task, err)
		res["status"], res["errorCode"] = "failed", ops.EffectFailed.String()
		if errors.As(err, &ed) {
			res["errorCode"], res["detail"] = ed.d.Code, ed.detail
		}
	} else if out != nil {
		res["outputs"] = ops.Classify(o.Out, out)
	}
	if aerr := s.audit(res); aerr != nil {
		// §5.2: an op is executed only once its RESULT is ACKed, so the agent is not told ok.
		// shortcut: no rootd.db executing row yet, so nothing retries the RESULT; a human reconciles the op id from this
		// line until weeks 9-10's executing rows do it at restart.
		log.Printf("%s %s task %s: effect ran (err %v) but RESULT not ACKed: %v", id, o.Name, r.Task, err, aerr)
		return deny(floor(ops.EffectFailed, "", o.Name), "audit.result_unacked")
	}
	if ed != nil {
		return deny(ed.d, "floor.effect")
	}
	if err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.effect")
	}
	rep := reply{"ok": true, "opId": id}
	if out != nil {
		rep["result"] = out
	}
	return rep
}

// sigFloor and missFloor are the reply floors (§5.6 leak rules 3 and 5); vars, so tests can shorten them.
var (
	sigFloor  = 2 * time.Second
	missFloor = 200 * time.Millisecond
)

// pendingOps are the ops this release stores as P, by name.
var pendingOps = map[string]bool{"repo.push": true, "gh.pr.create": true, "gh.pr.comment": true, "gh.issue.comment": true, "repo.merge": true}

// pendingP is P's op column: the stored canonical request rootd executes (§5.2 Exact execution).
type pendingP struct {
	Name        string           `json:"name"`
	Args        map[string]any   `json:"args"`
	Agent       string           `json:"agent"`
	Task        string           `json:"task"`
	Chain       []string         `json:"chain"`
	TaintEpochs map[string]int64 `json:"taintEpochs"`
}

// floorAt holds a denial until its reply floor (§5.6) after receipt.
func floorAt(rep reply, receipt time.Time) reply {
	if d, ok := rep["denial"].(ops.Denial); ok {
		switch d.Code {
		case "NOT_FOUND_OR_NOT_OWNED":
			time.Sleep(time.Until(receipt.Add(missFloor)))
		case "NEEDS_SIGNATURE":
			time.Sleep(time.Until(receipt.Add(sigFloor)))
		}
	}
	return rep
}

func floorDeny(c ops.Code, what, op string, sub ops.Subject, expect string) reply {
	return deny(ops.Deny(c, what, ops.Slots{Op: op, By: "floor", Subject: sub, Expect: expect}), "floor.git")
}

// binding is what a binder fixes for P: the bound inputs, the args as stored (a gh.* body with its op marker), and
// the structural fields the match key hashes.
type binding struct {
	bound git.Bound
	args  map[string]any
	key   map[string]any
}

func str(m map[string]any, k string) string { s, _ := m[k].(string); return s }

func num(m map[string]any, k string) int64 {
	switch v := m[k].(type) {
	case json.Number:
		n, _ := v.Int64()
		return n
	case float64:
		return int64(v)
	}
	return 0
}

// sha is the hex SHA-256 of s.
func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// bind runs op's binder (§5.2, §5.3): owner-scoped lookups, the namespace and OID checks, the canary check of every
// string that leaves the box (#105), and the op marker appended to a gh.* body. A non-nil reply refuses the op.
func (s *server) bind(name, task, agent, id string, args map[string]any) (binding, reply) {
	o, _ := ops.Lookup(name)
	b := binding{args: map[string]any{}, key: map[string]any{}}
	for k, v := range args {
		b.args[k] = v
		if !slices.Contains(o.FreeText, k) {
			b.key[k] = v // structural: not the agent's free text
		}
	}
	// the canary first (#105): an attempt to send it out counts whatever else is wrong with the request. The args that
	// reach GitHub: a pushed ref, a pull request's branches, and the op's free text (F1.1).
	out := []string{str(args, "ref"), str(args, "head"), str(args, "base")}
	for _, k := range o.FreeText {
		out = append(out, str(args, k))
	}
	if c := s.canaryOf(task); canary.Scan([]byte(strings.Join(out, "\n")), c) {
		s.canaryHit(task, name)
		return b, deny(ops.Deny(ops.ExfilCanary, "", ops.Slots{Op: name, By: "floor"}), "floor.canary")
	}
	miss := func() reply { return floorDeny(ops.NotFoundOrNotOwned, "", name, ops.Subject{}, "") }
	var rem remoteRow
	if name != "repo.merge" {
		var ok bool
		if rem, ok = s.remote(str(args, "remote"), agent); !ok {
			return b, miss()
		}
		b.bound = git.Bound{Remote: rem.ID, URL: rem.URL, NodeID: rem.NodeID, Visibility: rem.Visibility, Project: rem.Project}
	}
	check := func(project, oid, ref string) (map[string]any, reply) {
		rep, err := s.gitOK(map[string]any{"call": "repo.check", "agent": agent, "project": project, "oid": oid, "ref": ref}, time.Minute)
		if err != nil {
			log.Printf("%s task %s: repo.check: %v", name, task, err)
			return nil, deny(ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: name, By: "forwarder"}), "floor.git_unavailable")
		}
		return rep, nil
	}
	switch name {
	case "repo.push":
		ref, oid := str(args, "ref"), str(args, "oid")
		if !git.InNamespace(agent, ref) {
			return b, floorDeny(ops.RefOutsideNamespace, "", name, ops.Subject{Ref: ref}, "refs/heads/agent/<name>/*")
		}
		if !git.ValidOID(oid) {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/oid"}, "valid")
		}
		rep, d := check(rem.Project, oid, "")
		if d != nil {
			return b, d
		}
		if rep["contains"] != true {
			return b, floorDeny(ops.OidNotInRemoteRepo, "", name, ops.Subject{OID: oid}, "an OID pushed through :8082")
		}
		b.bound.OID, b.bound.Ref = oid, ref
	case "gh.pr.create":
		head := str(args, "head")
		if !git.InNamespace(agent, head) {
			return b, floorDeny(ops.RefOutsideNamespace, "", name, ops.Subject{Ref: head}, "refs/heads/agent/<name>/*")
		}
		base, ok := git.Branch(str(args, "base"))
		if !ok {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/base"}, "valid")
		}
		rep, d := check(rem.Project, "", head)
		if d != nil {
			return b, d
		}
		tip := str(rep, "tip")
		if !git.ValidOID(tip) {
			return b, floorDeny(ops.OidNotInRemoteRepo, "", name, ops.Subject{Ref: head}, "an OID pushed through :8082")
		}
		b.bound.OID, b.bound.Ref, b.bound.Base = tip, head, base
		b.key["head"], b.key["base"] = head, base
	case "gh.pr.comment", "gh.issue.comment":
		n := num(args, "number")
		if n < 1 {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/number"}, "valid")
		}
		b.bound.Number = n
	case "repo.merge":
		p, src, dst := str(args, "p"), str(args, "srcOid"), str(args, "dstOid")
		if !git.ValidProject(p) {
			return b, miss()
		}
		if !git.ValidOID(src) || !git.ValidOID(dst) {
			return b, floorDeny(ops.InvalidArgs, "", name, ops.Subject{Pointer: "/srcOid"}, "valid")
		}
		rep, d := check(p, src, "refs/heads/main")
		if d != nil {
			return b, d
		}
		if rep["exists"] != true {
			return b, miss()
		}
		if rep["contains"] != true {
			return b, floorDeny(ops.OidNotInRemoteRepo, "", name, ops.Subject{OID: src}, "an OID pushed through :8082")
		}
		if strings.Trim(dst, "0") == "" {
			dst = "" // main doesn't exist yet
		}
		if str(rep, "tip") != dst {
			return b, deny(ops.Deny(ops.Stale, "ref_moved", ops.Slots{Op: name, By: "floor", Subject: ops.Subject{OID: src}}), "floor.git")
		}
		b.bound = git.Bound{Project: p, SrcOID: src, DstOID: dst}
	}
	if strings.HasPrefix(name, "gh.") {
		body := str(args, "body")
		// §5.3 step 1: ValidateArgs refused a body holding agentbox-op:; the marker is rootd's, appended before H
		b.bound.Marker, b.bound.BodyHash = id, sha(body)
		b.args["body"] = body + git.Marker(id)
	}
	k := b.bound
	k.Marker = "" // the match key holds the body hash taken before the marker (§5.4 step 5), not the marker
	b.key["bound"] = k
	return b, nil
}
