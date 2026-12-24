package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strconv"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/budgets"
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
// policy set. A set other than rootd's is BUSY (#348), as is a taint read whose epochs aren't the ones Cedar's context
// read (#639), and a failed taint read AUDIT_UNAVAILABLE, none charged. A batch that passes admission (admit) stores
// its rows (batchAsk), and its NEEDS_SIGNATURE uses its ask and no quote charge (#358). Any other answer, admission's
// first refusal or the rows' own, is charged against the task's and the trace's quote caps as len(ops) items and 1
// deny, with a QUOTE record of items marked batchAdmissionDeny (charge); a charge refused is the reply instead.
// Admission writes no pending row or nonce and sends no ntfy alert; the reply leaves at receipt + 2 s (hold).
func (s *server) batch(row taskRow, args map[string]any, cedar cedarOutcome, digest string, members []cedarOutcome) reply {
	const name = "ask.batch"
	if set := s.policy.Load(); set == nil || digest != set.Digest() {
		return deny(floor(ops.Busy, "", name), "floor.policy_digest") // the members too: one set decided them (#348)
	}
	tainted, epochs, err := s.effectiveTaint(row.task)
	if err != nil {
		log.Printf("ask.batch task %s: taint.get: %v", row.task, err)
		return deny(floor(ops.AuditUnavailable, "", name), "audit.no_taint")
	}
	if !sameEpochs(epochs, cedar.epochs) {
		return deny(floor(ops.Busy, "", name), "floor.taint_moved") // the members too: they read agentboxd's taint (#639)
	}
	adm, rep := s.admit(row, args, cedar, members, tainted)
	if rep == nil {
		rep = s.batchAsk(row, adm, tainted, epochs, digest)
	}
	d, _ := rep["denial"].(ops.Denial)
	if d.Code == ops.NeedsSignature.String() {
		return rep
	}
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
// refusal is the batch's at /ops/<idx> (asMember); a whole-batch refusal has no pointer. A batch that passes is its
// shape, the remote's id and each member bound, with its match key.
func (s *server) admit(row taskRow, args map[string]any, cedar cedarOutcome, members []cedarOutcome, tainted bool) (admission, reply) {
	const name = "ask.batch"
	adm := admission{shape: str(args, "shape")}
	if what := ops.CheckBatch(args); what != "" {
		return adm, deny(floor(ops.AdmissionRejected, what, name), "floor."+what)
	}
	if cedar.v == verdictDeny {
		return adm, deny(cedar.d, "cedar") // agentboxd's DENY record, with its policy ids
	}
	ms, _ := args["ops"].([]any)
	type member struct {
		ex   executor
		args map[string]any
	}
	mm := make([]member, len(ms))
	adm.ms = make([]batchMember, len(ms))
	for i, m := range ms {
		x, _ := m.(map[string]any)
		n, _ := x["name"].(string)
		adm.ms[i].o, _ = ops.Lookup(n) // CheckBatch: an op of the shape
		mm[i].ex = s.executor(n)
		mm[i].args, _ = x["args"].(map[string]any)
	}
	for i, m := range mm {
		if _, out := m.ex.(gitOp); !out {
			continue
		}
		if rep := s.canaryScan(row.task, adm.ms[i].o, m.args); rep != nil {
			return adm, asMember(i, rep)
		}
	}
	now := s.clock().UnixMilli()
	a, _, err := asksOf(s.db, row.task, now)
	if err != nil {
		log.Printf("ask.batch task %s: its asks: %v", row.task, err)
		return adm, deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	if a.OpenBatch >= 1 {
		return adm, deny(floor(ops.AdmissionRejected, "batch_open", name), "floor.batch_open")
	}
	c := &bindCtx{row: row}
	if rep := s.resolve(c, adm.ms[0].o.Name, mm[0].args); rep != nil {
		return adm, asMember(0, rep) // one remote (CheckBatch): the push names it
	}
	if notPrivate(adm.shape, c.res.remote, true) {
		return adm, deny(floor(ops.AdmissionRejected, "batch_remote_not_private", name), "floor.batch_remote_not_private")
	}
	adm.remote = c.res.remote.ID
	for i := range mm {
		m, bm := &mm[i], &adm.ms[i]
		if members[i].v == verdictDeny {
			return adm, asMember(i, reply{"ok": false, "denial": members[i].d})
		}
		if m.ex == nil {
			return adm, asMember(i, deny(floor(ops.FloorNever, "never_available", bm.o.Name), "floor.not_built")) // no P in this release
		}
		var rep reply
		bm.id = s.pendingID() // the member's own row: a gh.* body's op marker names it
		if bm.b, rep = m.ex.Bind(s, &bindCtx{row: row, res: c.res, id: bm.id}, m.args); rep != nil {
			return adm, asMember(i, rep)
		}
		if bm.o.Name == "gh.pr.create" && str(bm.b.bound, "oid") != str(adm.ms[0].b.bound, "oid") {
			// the head rule's other half (§5.2 Batches): the PR opens at the commit the push sends
			return adm, asMember(i, deny(floor(ops.AdmissionRejected, "batch_shape", name), "floor.batch_head_oid"))
		}
		bm.key, err = matchKey(bm.o, bm.b)
		var open *keyRow
		if err == nil {
			open, rep, err = keyOutcome(s.db, bm.o, row.task, bm.key, now)
		}
		switch {
		case err != nil:
			log.Printf("ask.batch task %s: %s's match key: %v", row.task, bm.o.Name, err)
			return adm, asMember(i, deny(floor(ops.EffectFailed, "", bm.o.Name), "floor.db"))
		case memberOpen(open, rep):
			return adm, asMember(i, deny(floor(ops.AdmissionRejected, "batch_member_open", name), "floor.batch_member_open"))
		case rep != nil:
			return adm, asMember(i, rep) // ASK_DENIED, or a failed row's code
		}
		// a batch's push asks with its batch, whatever a standing push policy covers (pushView)
		v, why, d := floorOutcome(bm.o, row, tainted, bm.b, members[i], "")
		if v == verdictDeny {
			return adm, asMember(i, deny(d, "floor.outcome"))
		}
		bm.why = why
	}
	if adm.shape == ops.ShapePushPR {
		rem := c.res.remote
		rep, err := s.gitOK(map[string]any{"call": "remote.ref", "agent": row.agent, "project": rem.Project, "url": rem.URL,
			"ref": "refs/heads/" + str(adm.ms[1].b.bound, "base")}, baseWait)
		switch {
		case err != nil && rep == nil:
			log.Printf("ask.batch task %s: remote.ref: %v", row.task, err)
			return adm, asMember(1, deny(ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: "gh.pr.create", By: "forwarder"}), "floor.git_unavailable"))
		case err != nil:
			return adm, asMember(1, denyBecause(ops.Deny(ops.RemoteRejected, whatOf(rep, "unreachable"), ops.Slots{Op: "gh.pr.create", By: "floor"}),
				"floor.base", "the base check: "+trunc(err.Error(), 900)))
		case str(rep, "oid") == "":
			return adm, asMember(1, deny(floor(ops.NotFoundOrNotOwned, "", "gh.pr.create"), "floor.base_missing"))
		}
	}
	return adm, nil
}

// admission is a batch that passed admit: its shape, the id of the remotes row its push names, and its members in
// order.
type admission struct {
	shape, remote string
	ms            []batchMember
}

// batchMember is one member as admission bound it: its op, its own pending id (the op marker of a gh.* body), its
// binding, its match key and the floor's fine reason for its ask.
type batchMember struct {
	o            ops.Op
	id, key, why string
	b            binding
}

// batchAsk stores the rows of a batch that passed admission (§5.2 Batches Rows) and answers one NEEDS_SIGNATURE with
// the batch id. Each member's P is bound as admission bound it, with the epochs of the one taint read, policy (the set
// that decided Cedar's outcomes) and batch{id, idx, n} in its H; the batch row's P is the BatchP over the members' h
// list. In the rows' BEGIN IMMEDIATE, as for a single (submit): the task still live, its asks past their window
// expired, each member's match key again (an open row is batch_member_open, a human's denial ASK_DENIED) and the caps of
// one ask of len(members) reviewed ops, the task's 1 open batch among them (askCaps). The batch uses 1 of the task's
// budget and sends one ntfy alert. A budgets.toml that doesn't parse is BUSY; with no audit head there is no row.
func (s *server) batchAsk(row taskRow, adm admission, tainted bool, epochs map[string]int64, policy string) reply {
	const name = "ask.batch"
	o, _ := ops.Lookup(name)
	bud, err := budgets.Read(s.budgetsPath())
	if err != nil {
		log.Printf("%s task %s: %v", name, row.task, err)
		return denyBecause(floor(ops.Busy, "", name), "floor.budgets", "budgets.toml does not parse: "+trunc(err.Error(), 900))
	}
	now := s.clock().UnixMilli()
	b := batchRows{id: s.pendingID(), kind: "ask", shape: adm.shape, remote: adm.remote, row: row}
	for _, m := range adm.ms {
		b.ins = append(b.ins, pInputs{op: m.o, args: m.b.args, bound: m.b.bound, agent: row.agent, task: row.task, trace: row.trace,
			chain: row.chain, epochs: epochs, policy: policy})
		b.ids, b.keys, b.whys = append(b.ids, m.id), append(b.keys, m.key), append(b.whys, m.why)
	}
	if err := s.fillBatch(&b, now); err != nil {
		log.Printf("%s task %s: no P: %v", name, row.task, err)
		if errors.Is(err, errNoHead) {
			return deny(floor(ops.AuditUnavailable, "", name), "audit.no_head")
		}
		return deny(floor(ops.EffectFailed, "", name), "floor.p")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	defer tx.Rollback()
	var q approval.Quotes
	if err := tx.QueryRow(`SELECT quote_items, quote_deny FROM task_registry WHERE task=? AND agent=? AND ended_at IS NULL`, row.task, row.agent).
		Scan(&q.TaskItems, &q.TaskDeny); err != nil {
		return deny(floor(ops.TaskEnded, "", name), "floor.task")
	}
	if err := traceQuotes(tx, row.trace, &q); err != nil || expireAsks(tx, row.task, now) != nil {
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	for i, m := range adm.ms {
		open, rep, err := keyOutcome(tx, m.o, row.task, m.key, now)
		switch {
		case err != nil:
			return deny(floor(ops.EffectFailed, "", name), "floor.db")
		case memberOpen(open, rep):
			return asMember(i, deny(floor(ops.AdmissionRejected, "batch_member_open", name), "floor.batch_member_open"))
		case rep != nil:
			return asMember(i, rep)
		}
	}
	if rep := askCaps(tx, o, row, bud, int64(len(adm.ms)), true, now); rep != nil {
		return rep
	}
	if err := insertBatch(tx, b, q, now); err != nil {
		log.Printf("%s task %s: its rows: %v", name, row.task, err)
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	left := asksLeft(tx, row.task, now)
	if err := tx.Commit(); err != nil {
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	log.Printf("pending %s: %s %s of %d members %v by task %s (agent %s), tainted %v, expires %s", b.id, name, adm.shape, len(b.ids), b.ids, row.task,
		row.agent, tainted, time.UnixMilli(b.own.expiresAt).UTC().Format(time.RFC3339))
	// a fixed template from P only, as a single's (§5.4 phone flow step 1)
	notified := s.notify(b.id, "agentbox: ask from "+row.agent, name+" by task "+row.task+" waits for a human: agentbox approve "+b.id)
	return needsSig(name, b.id, tainted, b.own.expiresAt, notified, left, "")
}

// batchRows is one batch as insertBatch stores it: the batch row's id and kind (ask, or free for a re-pend, §5.4),
// its shape and remote and the task's row; each member's inputs, pending id, match key and ask reason, in order, and for
// a re-pend the member rows it replaces (olds); and own, the batch row's own nonce, audit head and expiry.
type batchRows struct {
	id, kind, shape, remote string
	row                     taskRow
	ins                     []pInputs
	ids, keys, whys, olds   []string
	own                     pInputs
}

// fillBatch fills b's inputs that come from the box (fill): one audit head, release, update policy and expiry for the
// batch row and each member, each with its own nonce.
func (s *server) fillBatch(b *batchRows, now int64) error {
	more := make([]*pInputs, len(b.ins))
	for i := range b.ins {
		more[i] = &b.ins[i]
	}
	return s.fill(&b.own, now, more...)
}

// insertBatch inserts b's rows in tx (§5.2 Batches Rows): each member's P with the quote counters q and batch{id, idx,
// n}, and the batch row, whose P is the BatchP over the members' h list with the same counters. The batch row is the
// one ask (insertAsk), and each member is a row of the batch (pending.batch, batch_idx), which no counter counts.
func insertBatch(tx *sql.Tx, b batchRows, q approval.Quotes, now int64) error {
	n := len(b.ins)
	bp := approval.BatchP{Name: "ask.batch", Shape: b.shape, Remote: b.remote, Agent: b.row.agent, Task: b.row.task, Chain: b.row.chain,
		Trace: b.row.trace, Quotes: q, AuditHead: b.own.head, Nonce: b.own.nonce, ExpiresAt: b.own.expiresAt}
	rows := make([]askRow, n)
	for i, in := range b.ins {
		in.quotes, in.batch = q, &approval.Batch{ID: b.id, Idx: int64(i), N: int64(n)}
		st, err := buildP(in)
		if err != nil {
			return err
		}
		bp.Members = append(bp.Members, approval.Member{Idx: int64(i), Name: in.op.Name, H: st.h})
		rows[i] = askRow{id: b.ids[i], task: b.row.task, agent: b.row.agent, trace: b.row.trace, key: b.keys[i], kind: b.kind, why: b.whys[i],
			nonce: in.nonce, st: st, expiresAt: in.expiresAt, now: now, batch: b.id, idx: int64(i)}
	}
	c, err := bp.Canonical()
	if err != nil {
		return err
	}
	// a batch row holds no text: its plaintext is {} while it is open (§5.2 Plaintext lifetime)
	if err := insertAsk(tx, askRow{id: b.id, task: b.row.task, agent: b.row.agent, trace: b.row.trace, kind: b.kind, nonce: bp.Nonce,
		st: storedP{op: string(c), bound: "{}", h: approval.HashHex(c), plaintext: "{}"}, expiresAt: bp.ExpiresAt, now: now}); err != nil {
		return err
	}
	for _, r := range rows {
		if err := insertAsk(tx, r); err != nil {
			return err
		}
	}
	return nil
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

// A batch's run (§5.2 Batches Execution, #358): ordered, not atomic. One signature approved the batch row and every
// member at once (approve); the runner claims the batch row, then runs each member as it runs a single, and nothing in
// a batch runs again after a restart.

// inBatch places a member in the batch runBatch runs: the batch row's id and H, and the member's idx.
type inBatch struct {
	id, h string
	idx   int
}

// isBatch reports whether row id is an ask.batch row.
func (s *server) isBatch(id string) bool {
	var n int
	return s.db.QueryRow(`SELECT count(*) FROM pending WHERE id=? AND json_extract(op, '$.name') = 'ask.batch'`, id).Scan(&n) == nil && n == 1
}

// runBatch runs approved batch id, which execute holds in flight. The batch row's claim comes first (claimBatch); then
// each member in idx order runs as a single does (executeRow): its own claim, re-checks, INTENT, effect and RESULT. The
// next member is claimed only once this one's RESULT is ACKed and its row is executed. Between members the runner holds
// while AGENTBOX_TEST_BATCH_HOLD's file exists, and a test box's rootd may die there (batch.next); a stopping rootd claims
// no next member, and recovery ends the batch. A member that doesn't end executed stops the batch: settleBatch ends it,
// as it ends one whose members all ran.
func (s *server) runBatch(id string) reply {
	h, members, rep := s.claimBatch(id)
	if rep != nil {
		return rep
	}
	for k, m := range members {
		if k > 0 {
			s.batchHold(id)
			s.crash("batch.next") // a member executed and the next unclaimed: recovery aborts the rest
			if s.stopping.Load() {
				log.Printf("pending %s: rootd is stopping, so the batch claims no member after %s", id, members[k-1])
				return reply{"ok": false, "id": id, "state": "executing", "error": "rootd is stopping: recovery ends the batch"}
			}
		}
		func() {
			s.inflight.Store(m, true) // as execute holds a single
			defer s.inflight.Delete(m)
			s.executeRow(m, &inBatch{id: id, h: h, idx: k})
		}()
		var st string
		if s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, m).Scan(&st); st != "executed" {
			log.Printf("pending %s: member %d %s is %s, so the batch stops", id, k, m, st)
			break
		}
	}
	return s.settleBatch(id)
}

// batchHold is AGENTBOX_TEST_BATCH_HOLD: while its file exists, the runner waits between a batch's members (test VMs
// only).
func (s *server) batchHold(id string) {
	HoldWhile(s.cfg.BatchHold, "pending "+id+": the runner holds between the batch's members (AGENTBOX_TEST_BATCH_HOLD)")
}

// claimBatch is the batch row's claim, one BEGIN IMMEDIATE, as claim is a single's: the row's BatchP and member rows
// (rowsFor), BatchP.expiresAt, the 15 min window since approved_at and a live signer, then the move from approved to
// executing, the SQL predicate a second check of the window. A BatchP or member rows rowsFor refuses end the batch
// refused EFFECT_FAILED, a passed window expired STALE:approval_expired, and a signer no longer live refused
// STALE:signer_revoked, each with its approved members; a row no longer approved stays as it is. It returns the batch
// row's H and its members' ids, in idx order.
func (s *server) claimBatch(id string) (string, []string, reply) {
	now := s.clock().UnixMilli()
	fail := func(err error) (string, []string, reply) {
		return "", nil, reply{"ok": false, "id": id, "error": err.Error()}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback()
	var h, state, signer string
	var approvedAt sql.NullInt64
	if err := tx.QueryRow(`SELECT h, state, coalesce(signer, ''), approved_at FROM pending WHERE id=?`, id).Scan(&h, &state, &signer, &approvedAt); err != nil {
		return fail(err)
	}
	if state != "approved" {
		log.Printf("pending %s: the batch is %s, so nothing claims it", id, state)
		return "", nil, reply{"ok": false, "id": id, "state": state, "error": "the batch is " + state + ", so nothing claims it"}
	}
	rows, rerr := rowsFor(tx, id, h)
	live, err := signerLive(tx, signer, "") // an approver's SSH key: approve takes no other signer for a batch
	if err != nil {
		return fail(err)
	}
	end := func(state string, d ops.Denial, why string) (string, []string, reply) {
		reason := ops.PendingReason(d)
		if err := settle(tx, final{state: state, reason: reason}, `(id=:id OR batch=:id) AND state='approved'`, sql.Named("id", id)); err != nil {
			return fail(err)
		}
		if err := tx.Commit(); err != nil {
			return fail(err)
		}
		log.Printf("pending %s: the batch and its members %s %s at its claim: %s", id, state, reason, why)
		return "", nil, reply{"ok": false, "id": id, "state": state, "reason": reason, "error": why}
	}
	slots := ops.Slots{Op: "ask.batch", By: "floor"}
	switch {
	case rerr != nil:
		return end("refused", floor(ops.EffectFailed, "", "ask.batch"), "the stored batch does not hold: "+rerr.Error())
	case rows[0].expiresAt <= now || !approvedAt.Valid || approvedAt.Int64 <= now-approvalTTL.Milliseconds():
		return end("expired", ops.Deny(ops.Stale, "approval_expired", slots), "the ask or its approval is past its window")
	case !live:
		return end("refused", ops.Deny(ops.Stale, "signer_revoked", slots), "its signer "+signer+" is no longer live")
	}
	if err := claimMove(tx, id, now); err != nil {
		return fail(fmt.Errorf("the claim moved no row: %v", err))
	}
	if err := tx.Commit(); err != nil {
		return fail(err)
	}
	members := make([]string, 0, len(rows)-1)
	for _, r := range rows[1:] {
		members = append(members, r.id)
	}
	return h, members, nil
}

// settleBatch ends batch id, from its runner once it stops or ends, and from recovery for a batch no runner runs
// (§5.2 Batches Execution): nothing in it runs again. One BEGIN IMMEDIATE ends each approved member refused
// BATCH_ABORTED, then the batch row, approved or executing: executed if every member is, else as the first member that
// isn't, in its state and with its reason, but refused for an expired or denied member and failed INDETERMINATE for an
// indeterminate one, which op.resolve settles alone. Its result holds the executed members' outputs. While that member
// is still executing (its INTENT has no RESULT yet), the batch row stays executing, for the sweep.
func (s *server) settleBatch(id string) reply {
	fail := func(err error) reply {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": err.Error()}
	}
	tx, err := s.db.Begin()
	if err != nil {
		return fail(err)
	}
	defer tx.Rollback()
	var state string
	if err := tx.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&state); err != nil {
		return fail(err)
	}
	if state != "approved" && state != "executing" {
		return reply{"ok": state == "executed", "id": id, "state": state}
	}
	if err := settle(tx, final{state: "refused", reason: ops.BatchAborted.String()}, `batch=:id AND state='approved'`, sql.Named("id", id)); err != nil {
		return fail(err)
	}
	rows, err := tx.Query(`SELECT state, coalesce(reason, ''), coalesce(result, '') FROM pending WHERE batch=? ORDER BY batch_idx`, id)
	if err != nil {
		return fail(err)
	}
	f, stopped, waiting, out := final{state: "executed"}, false, false, map[string]any{}
	for rows.Next() {
		var st, reason, res string
		if err := rows.Scan(&st, &reason, &res); err != nil {
			rows.Close()
			return fail(err)
		}
		switch {
		case st == "executed":
			var m map[string]any
			if json.Unmarshal([]byte(res), &m) == nil {
				maps.Copy(out, m) // ask.status shows only the batch's resultFields of them (ops.ResultOf)
			}
		case stopped:
		case st == "executing":
			stopped, waiting = true, true
		case st == "expired" || st == "denied": // no move of an executing row
			stopped, f = true, final{state: "refused", reason: reason}
		case st == "indeterminate":
			stopped, f = true, final{state: "failed", reason: ops.Indeterminate.String()}
		default:
			stopped, f = true, final{state: st, reason: reason}
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return fail(err)
	}
	if len(out) > 0 {
		f.result = out
	}
	if !waiting {
		err = settle(tx, f, `id=:id AND state IN ('approved','executing')`, sql.Named("id", id))
	}
	if err == nil {
		err = tx.Commit()
	}
	switch {
	case err != nil:
		return fail(err)
	case waiting:
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "a member is executing: the batch ends once it does"}
	}
	log.Printf("pending %s: the batch is %s %s", id, f.state, f.reason)
	return reply{"ok": f.state == "executed", "id": id, "state": f.state, "reason": f.reason, "result": f.result}
}

// rependMember is the re-pend of a row whose bound taint moved, at its re-check or at auditd's NACK of its INTENT
// (§5.2): a single's, or a batch's later member's, as a free single (repend), and member 0's as its whole batch
// (rependBatch).
func (s *server) rependMember(row pendingRow, p pendingP, moved map[string]int64, in *inBatch) reply {
	if in != nil && in.idx == 0 {
		return s.rependBatch(in.id, row, p, moved)
	}
	return s.repend(row, p, moved)
}

// rependBatch ends batch id, whose member 0 (row, p) found its bound taint moved: nothing in it ran (§5.2 Batches). While
// rootd's own Cedar pass and the floor still let every member ask (repass), one BEGIN IMMEDIATE re-pends the whole batch
// as one batch of kind free, with each member's op, args and bound inputs, its texts and match key, the task's taint
// epochs now and fresh nonces, expiry, quote counters, release and audit head (insertBatch), and the digest of the one
// set that decided every member: the batch row and member 0 end refused STALE:taint_moved and the other members
// refused BATCH_ABORTED, each naming its new row in next. It skips every cap, uses no budget and queues the ask's ntfy
// alert in its transaction (§5.4). A Deny or any error re-pends nothing: member 0 ends refused STALE:taint_moved, and
// runBatch's settleBatch the rest.
func (s *server) rependBatch(id string, row pendingRow, p pendingP, moved map[string]int64) reply {
	d, why := ops.Deny(ops.Stale, "taint_moved", ops.Slots{Op: p.Name, By: "floor"}), "a taint epoch moved since the batch was bound"
	now := s.clock().UnixMilli()
	b, err := s.batchRepass(id, row.ID, p, moved)
	if err == nil {
		err = s.fillBatch(&b, now)
	}
	if err != nil {
		log.Printf("pending %s: batch %s not re-pended: %v", row.ID, id, err)
		return s.refusal(row.ID, d, why+"; not re-pended")
	}
	tx, err := s.db.Begin()
	if err != nil {
		log.Printf("pending %s: batch %s not re-pended: %v", row.ID, id, err)
		return s.refusal(row.ID, d, why+"; not re-pended")
	}
	defer tx.Rollback()
	// the batch still executing, its task live or ended completed: a task that ended otherwise keeps no ask (§4.2 step 6)
	var q approval.Quotes
	err = tx.QueryRow(`SELECT t.quote_items, t.quote_deny FROM pending p JOIN task_registry t ON t.task = p.task WHERE p.id=? AND p.state='executing' AND
		(t.ended_at IS NULL OR t.end_reason='completed')`, id).Scan(&q.TaskItems, &q.TaskDeny)
	if err == nil {
		err = traceQuotes(tx, p.Trace, &q)
	}
	if err == nil {
		err = insertBatch(tx, b, q, now)
	}
	if err == nil {
		err = settle(tx, final{state: "refused", reason: ops.PendingReason(d), next: b.id}, `id=:id`, sql.Named("id", id))
	}
	for i, old := range b.olds {
		f := final{state: "refused", reason: ops.BatchAborted.String(), next: b.ids[i]}
		if i == 0 {
			f.reason = ops.PendingReason(d)
		}
		if err == nil {
			err = settle(tx, f, `id=:id`, sql.Named("id", old))
		}
	}
	if err == nil {
		s.notifyTx(tx, b.id, "", "agentbox: ask from "+p.Agent, "ask.batch by task "+p.Task+" waits for a human: agentbox approve "+b.id)
		err = tx.Commit()
	}
	if err != nil {
		tx.Rollback() // rootd.db has one connection, which the refusal's own statement needs
		if errors.Is(err, sql.ErrNoRows) {
			err = errors.New("its task ended other than completed")
		}
		log.Printf("pending %s: batch %s not re-pended: %v", row.ID, id, err)
		return s.refusal(row.ID, d, why+"; not re-pended")
	}
	s.wakeOutbox()
	log.Printf("pending %s: refused %s: %s; batch %s re-pended as %s (agentbox approve %s)", row.ID, ops.PendingReason(d), why, id, b.id, b.id)
	return reply{"ok": false, "id": row.ID, "state": "refused", "reason": ops.PendingReason(d), "next": b.ids[0], "error": why}
}

// batchRepass is rependBatch's decision for batch id, whose member 0 is row first with P p: each member through repass,
// under one policy set, its inputs those of its re-pend, with the match key and ids of the rows it replaces (olds), and
// the batch's shape and remote from its BatchP. Any member's Deny, or any error, is an error.
func (s *server) batchRepass(id, first string, p pendingP, moved map[string]int64) (batchRows, error) {
	var op, h string
	if err := s.db.QueryRow(`SELECT op, h FROM pending WHERE id=?`, id).Scan(&op, &h); err != nil {
		return batchRows{}, err
	}
	bp, err := loadBatchP(op, h)
	if err != nil {
		return batchRows{}, err
	}
	b := batchRows{id: ids.New(ids.Pending), kind: "free", shape: bp.Shape, remote: bp.Remote,
		row: taskRow{task: p.Task, agent: p.Agent, trace: p.Trace, chain: p.Chain}}
	rows, err := s.db.Query(`SELECT id, match_key FROM pending WHERE batch=? ORDER BY batch_idx`, id)
	if err != nil {
		return b, err
	}
	var keys []string
	for rows.Next() {
		var mid, key string
		if err := rows.Scan(&mid, &key); err != nil {
			rows.Close()
			return b, err
		}
		b.olds, keys = append(b.olds, mid), append(keys, key)
	}
	rows.Close()
	if len(b.olds) != len(bp.Members) || len(b.olds) == 0 || b.olds[0] != first {
		return b, errMembers
	}
	set := s.policy.Load() // one set decides every member, and each binds it
	for i, mid := range b.olds {
		mp := p
		if i > 0 {
			if _, mp, err = s.loadRow(mid); err != nil {
				return b, err
			}
		}
		in, why, err := s.repass(mp, moved, set)
		if err != nil {
			return b, fmt.Errorf("member %d: %v", i, err)
		}
		b.ins, b.ids, b.keys, b.whys = append(b.ins, in), append(b.ids, ids.New(ids.Pending)), append(b.keys, keys[i]), append(b.whys, why)
	}
	return b, nil
}

// loadBatchP is a stored batch row's BatchP: op parses as one, is its own RFC 8785 bytes, and hashes to h.
func loadBatchP(op, h string) (*approval.BatchP, error) {
	bp, err := approval.ParseBatchP([]byte(op))
	if err != nil {
		return nil, err
	}
	if c, err := bp.Canonical(); err != nil || string(c) != op || approval.HashHex(c) != h {
		return nil, errNotP
	}
	return bp, nil
}

// batchOp is ask.batch's executor (§5.2 Batches): admission binds a batch (admit) and runBatch runs its members, each
// through its own executor, so a batch row has no binder, re-check or effect of its own. Its Reconcile settles a batch no
// runner runs, from its members' rows (settleBatch).
type batchOp struct{}

func (batchOp) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, deny(floor(ops.FloorNever, "never_available", "ask.batch"), "floor.not_built") // admission binds a batch
}

func (batchOp) Recheck(*server, string, pendingP, json.RawMessage) reply { return nil }

func (batchOp) Effect(*server, string, pendingP, json.RawMessage) effectOut {
	return effectOut{d: floor(ops.EffectFailed, "", "ask.batch"), err: errors.New("a batch's effects are its members'")}
}

func (batchOp) Reconcile(s *server, row pendingRow, _ pendingP) reply { return s.settleBatch(row.ID) }
