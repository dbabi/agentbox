package rootd

import (
	"log"
	"slices"
	"strconv"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// The pure batch view (ARCHITECTURE.md §5.2 Batches, #356): what ask.batch's own checks say of 2 or more ops as one
// batch, before each member's. ask.quote shows it for the ops it prices, and #357's admission takes the same steps.

// batchView is the batch view of a quote's ops ms, priced as ps, for a task whose budget view is a: the shape whose
// members they are in order and count, with ops.CheckBatch (batch_shape, batch_text_cap); the task's 1 open batch
// (batch_open); a private remote for push+reply (batch_remote_not_private); and no member whose match key holds an
// open, executed or indeterminate ask (batch_member_open). Each member's own refusal is its item's price, not the
// batch's.
func batchView(a ops.Asks, ms []any, ps []priced) *ops.QuoteBatch {
	names := make([]string, len(ms))
	for i, m := range ms {
		mm, _ := m.(map[string]any)
		names[i], _ = mm["name"].(string)
	}
	shape := ops.ShapeOf(names)
	no := func(what string) *ops.QuoteBatch { return &ops.QuoteBatch{What: what} }
	if what := ops.CheckBatch(map[string]any{"shape": shape, "ops": ms}); what != "" {
		return no(what)
	}
	switch {
	case a.OpenBatch >= 1:
		return no("batch_open")
	case slices.ContainsFunc(ps, func(p priced) bool { return notPrivate(shape, p.rem, p.found) }):
		return no("batch_remote_not_private")
	case slices.ContainsFunc(ps, func(p priced) bool { return p.open }):
		return no("batch_member_open")
	}
	return &ops.QuoteBatch{OK: true, Shape: shape, Asks: 1}
}

// notPrivate reports a member of shape whose remote, rem as the resolver found it, is not private where the shape
// needs it (push+reply): ADMISSION_REJECTED{batch_remote_not_private}. A remote not found is the member's own refusal.
func notPrivate(shape string, rem remoteRow, found bool) bool {
	return ops.Shapes[shape].Private && found && rem.Visibility != "private"
}

// memberOpen reports a member whose match key's rule (keyOutcome: open, rep) is an open ask, an executed op or an
// indeterminate one, which ask.batch never admits as a member: ADMISSION_REJECTED{batch_member_open}.
func memberOpen(open *keyRow, rep reply) bool {
	d, _ := rep["denial"].(ops.Denial)
	return open != nil || rep["ok"] == true || d.Code == ops.Indeterminate.String()
}

// ask.batch's admission (ARCHITECTURE.md §5.2 Batches, PROPOSALS-v5.3 §6, #357): rootd checks the whole batch before
// any row, and charges a refusal as a quote, so a task can't learn for free which member fails.

// batch is ask.batch{shape, ops} for task row, its args checked (ValidateArgs: each member an op an agent may call, with
// that op's whole args), with Cedar's outcome for the request and for each member (membersCedar), from agentboxd's one
// policy set. A set other than rootd's is BUSY (#348) and a failed taint read AUDIT_UNAVAILABLE, neither charged. Then
// admission's first refusal (admit) is the reply, charged against the task's and the trace's quote caps as len(ops)
// items and 1 deny, with a QUOTE record of items marked batchAdmissionDeny (charge); a charge refused is the reply
// instead. A batch that passes every step is FLOOR_NEVER{never_available}, charged as a refusal, until #358 adds its
// rows and their executor. Admission writes no pending row or nonce and sends no ask's ntfy alert; its reply leaves
// at receipt + 2 s (hold).
func (s *server) batch(row taskRow, args map[string]any, cedar cedarOutcome, digest string, members []cedarOutcome) reply {
	const name = "ask.batch"
	if set := s.policy.Load(); set == nil || digest != set.Digest() {
		return deny(floor(ops.Busy, "", name), "floor.policy_digest") // the members too: one set decided them (#348)
	}
	tainted, _, err := s.effectiveTaint(row.task)
	if err != nil {
		log.Printf("ask.batch task %s: taint.get: %v", row.task, err)
		return deny(floor(ops.AuditUnavailable, "", name), "audit.no_taint")
	}
	rep := s.admit(row, args, cedar, members, tainted)
	d, _ := rep["denial"].(ops.Denial)
	ms, _ := args["ops"].([]any)
	items := make([]ops.QuoteItem, len(ms))
	for i := range items {
		items[i] = ops.QuoteItem{Cost: "deny", Reason: d.Code}
	}
	if c := s.charge(row, name, ms, items, s.clock().UnixMilli()); c != nil {
		return c
	}
	return rep
}

// baseWait bounds admission's one GitHub read, a push+pr's base branch, within agentboxd's 60 s wait for an ask.batch
// reply. A var: tests shorten it.
var baseWait = 30 * time.Second

// admit is admission's order, first refusal wins (§5.2 Batches, #357), for one taint read tainted: ops.CheckBatch
// (batch_shape, batch_text_cap); Cedar's Deny of ask.batch; the canary in a member's text (after Cedar's Deny and before
// the resolver, #23); the task's 1 open batch (batch_open); the remote, through the resolver as the push names it (its
// miss NOT_FOUND_OR_NOT_OWNED at /ops/0); a private remote for push+reply (batch_remote_not_private); then each member
// in order: its Cedar Deny, its binder, a PR's bound head OID the push's oid (batch_shape), its match key (an open,
// executed or indeterminate row is batch_member_open, a human's denial ASK_DENIED, a failed row its own code) and its
// floor; last, a push+pr's base branch on the remote (remote.ref; missing is NOT_FOUND_OR_NOT_OWNED at /ops/1). A member's
// refusal is the batch's at /ops/<idx> (asMember); a whole-batch refusal has no pointer.
func (s *server) admit(row taskRow, args map[string]any, cedar cedarOutcome, members []cedarOutcome, tainted bool) reply {
	const name = "ask.batch"
	shape, _ := args["shape"].(string)
	if what := ops.CheckBatch(args); what != "" {
		return deny(floor(ops.AdmissionRejected, what, name), "floor."+what)
	}
	if cedar.v == verdictDeny {
		return deny(cedar.d, "cedar") // agentboxd's DENY record, with its policy ids
	}
	ms, _ := args["ops"].([]any)
	type member struct {
		o    ops.Op
		ex   executor
		args map[string]any
		b    binding
	}
	mm := make([]member, len(ms))
	for i, m := range ms {
		x, _ := m.(map[string]any)
		n, _ := x["name"].(string)
		mm[i].o, _ = ops.Lookup(n) // CheckBatch: an op of the shape
		mm[i].ex = s.executor(n)
		mm[i].args, _ = x["args"].(map[string]any)
	}
	for i, m := range mm {
		if _, out := m.ex.(gitOp); !out {
			continue
		}
		if rep := s.canaryScan(row.task, m.o, m.args); rep != nil {
			return asMember(i, rep)
		}
	}
	now := s.clock().UnixMilli()
	a, _, err := asksOf(s.db, row.task, now)
	if err != nil {
		log.Printf("ask.batch task %s: its asks: %v", row.task, err)
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	if a.OpenBatch >= 1 {
		return deny(floor(ops.AdmissionRejected, "batch_open", name), "floor.batch_open")
	}
	c := &bindCtx{row: row}
	if rep := s.resolve(c, mm[0].o.Name, mm[0].args); rep != nil {
		return asMember(0, rep) // one remote (CheckBatch): the push names it
	}
	if notPrivate(shape, c.res.remote, true) {
		return deny(floor(ops.AdmissionRejected, "batch_remote_not_private", name), "floor.batch_remote_not_private")
	}
	for i := range mm {
		m := &mm[i]
		if members[i].v == verdictDeny {
			return asMember(i, reply{"ok": false, "denial": members[i].d})
		}
		if m.ex == nil {
			return asMember(i, deny(floor(ops.FloorNever, "never_available", m.o.Name), "floor.not_built")) // no P in this release
		}
		var rep reply
		if m.b, rep = m.ex.Bind(s, &bindCtx{row: row, res: c.res, id: ids.New(ids.Pending)}, m.args); rep != nil {
			return asMember(i, rep)
		}
		if m.o.Name == "gh.pr.create" && str(m.b.bound, "oid") != str(mm[0].b.bound, "oid") {
			// the head rule's other half (§5.2 Batches): the PR opens at the commit the push sends
			return asMember(i, deny(floor(ops.AdmissionRejected, "batch_shape", name), "floor.batch_head_oid"))
		}
		key, err := matchKey(m.o, m.b)
		var open *keyRow
		if err == nil {
			open, rep, err = keyOutcome(s.db, m.o, row.task, key, now)
		}
		switch {
		case err != nil:
			log.Printf("ask.batch task %s: %s's match key: %v", row.task, m.o.Name, err)
			return asMember(i, deny(floor(ops.EffectFailed, "", m.o.Name), "floor.db"))
		case memberOpen(open, rep):
			return asMember(i, deny(floor(ops.AdmissionRejected, "batch_member_open", name), "floor.batch_member_open"))
		case rep != nil:
			return asMember(i, rep) // ASK_DENIED, or a failed row's code
		}
		// a batch's push asks with its batch, whatever a standing push policy covers (pushView)
		if v, _, d := floorOutcome(m.o, row, tainted, m.b, members[i], ""); v == verdictDeny {
			return asMember(i, deny(d, "floor.outcome"))
		}
	}
	if shape == ops.ShapePushPR {
		rem := c.res.remote
		rep, err := s.gitOK(map[string]any{"call": "remote.ref", "agent": row.agent, "project": rem.Project, "url": rem.URL,
			"ref": "refs/heads/" + str(mm[1].b.bound, "base")}, baseWait)
		switch {
		case err != nil && rep == nil:
			log.Printf("ask.batch task %s: remote.ref: %v", row.task, err)
			return asMember(1, deny(ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: "gh.pr.create", By: "forwarder"}), "floor.git_unavailable"))
		case err != nil:
			return asMember(1, denyBecause(ops.Deny(ops.RemoteRejected, whatOf(rep, "unreachable"), ops.Slots{Op: "gh.pr.create", By: "floor"}),
				"floor.base", "the base check: "+trunc(err.Error(), 900)))
		case str(rep, "oid") == "":
			return asMember(1, deny(floor(ops.NotFoundOrNotOwned, "", "gh.pr.create"), "floor.base_missing"))
		}
	}
	return deny(floor(ops.FloorNever, "never_available", name), "floor.not_built") // its rows and executor come with #358
}

// asMember is rep, the refusal of a batch's member idx, as the batch's (§5.2 Batches, #357): an ask.batch denial with
// the member's code, what, rule and remedy, and the pointer /ops/<idx> as its one subject field, so it names no value
// of the member's; the row it names (ASK_DENIED, a failed row's code), its limit and its reset stay. A Cedar Deny keeps
// agentboxd's id, under which its DENY record is; the floor's detail stays for rootd's own.
func asMember(idx int, rep reply) reply {
	d, _ := rep["denial"].(ops.Denial)
	c, ok := ops.LookupCode(d.Code)
	if !ok {
		return deny(floor(ops.EffectFailed, "", "ask.batch"), "floor.member") // a step that refused with no denial: a rootd bug
	}
	expect := ""
	for _, r := range d.Remedy {
		if r.Kind == ops.RemFix {
			expect = r.Expect
		}
	}
	b := ops.Deny(c, d.What, ops.Slots{Op: "ask.batch", By: d.By, Rule: d.Rule, Subject: ops.Subject{Pointer: "/ops/" + strconv.Itoa(idx)},
		Pending: d.Pending, Limit: d.Limit, ResetsAt: d.ResetsAt, Expect: expect})
	if d.By == "cedar" {
		b.ID = d.ID
	}
	log.Printf("DENY by=%s op=ask.batch code=%s pointer=/ops/%d (%s) id=%s", b.By, b.Code, idx, d.Op, b.ID)
	out := reply{"ok": false, "denial": b}
	if detail, _ := rep["detail"].(string); detail != "" {
		out["detail"] = detail
	}
	return out
}
