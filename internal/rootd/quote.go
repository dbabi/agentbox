package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"slices"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/budgets"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// ask.quote (ARCHITECTURE.md §5.2 Quotes, §5.4, §9, #356): what 1 to 8 planned ops would cost this task, priced by a
// submit's own path in quote mode. agentboxd sends Cedar's outcome for each item (itemsCedar) from the request's one
// policy set, with the price of an op that it runs itself (#34), and rootd runs the floor's order for each of its own ops
// from the vendor host to the outcome (bindOp, bindCtx.quote), then for an ask the match key's rules and the task's own
// caps. A quote reads rootd.db, the task's taint once and its canary; it calls no service but auditd, writes no pending
// row, nonce or taint record, sends no ask's ntfy alert, and never reads the agent's 24 h caps, the daemon pool, the quota
// fence or a push policy, so no agent-wide value reaches its reply (D-G3). A canary in a quoted body is a submit's: the task
// is tainted, and a human alerted. Each quote is charged against the task's and the trace's quote caps (charge), with a
// QUOTE record auditd ACKs before the reply, which leaves at receipt + 2 s (hold).

// quote is ask.quote{ops} for task row, its args checked (ValidateArgs, with partial members), with Cedar's outcome
// for the request and for each item. A policy set other than rootd's is BUSY, and so is a taint read whose epochs
// aren't the ones Cedar's context read (#639); a failed taint read is AUDIT_UNAVAILABLE. None is charged.
func (s *server) quote(row taskRow, args map[string]any, cedar cedarOutcome, digest string, items []cedarOutcome) reply {
	const name = "ask.quote"
	switch set := s.policy.Load(); {
	case cedar.v == verdictDeny:
		return deny(cedar.d, "cedar")
	case set == nil || digest != set.Digest():
		return deny(floor(ops.Busy, "", name), "floor.policy_digest") // the items too: one set priced them (#348)
	case cedar.v == verdictAsk:
		return deny(floor(ops.FloorNever, "never_available", name), "floor.cedar_read_ask") // a Read never asks
	}
	tainted, epochs, err := s.effectiveTaint(row.task)
	if err != nil {
		log.Printf("ask.quote task %s: taint.get: %v", row.task, err)
		return deny(floor(ops.AuditUnavailable, "", name), "audit.no_taint")
	}
	if !sameEpochs(epochs, cedar.epochs) {
		return deny(floor(ops.Busy, "", name), "floor.taint_moved") // the items too: they read agentboxd's taint (#639)
	}
	// a clean task's workspace at epoch 0 was never tainted, cleared or restored, so every snapshot of it is clean, and
	// its restore asks on the phone too (#30)
	e, held := epochs[accounts.WorkspaceSubject(row.agent, row.uid)]
	fresh := !tainted && held && e == 0
	ms, _ := args["ops"].([]any)
	now := s.clock().UnixMilli()
	ps := make([]priced, len(ms))
	for i, m := range ms {
		mm, _ := m.(map[string]any)
		n, _ := mm["name"].(string)
		a, _ := mm["args"].(map[string]any)
		ps[i] = s.quoteItem(row, n, a, items[i], tainted, fresh, now)
	}
	asks, _, err := shownAsks(s.db, row.task, now)
	if err != nil {
		log.Printf("ask.quote task %s: its asks: %v", row.task, err)
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	res := ops.QuoteReply{Items: make([]ops.QuoteItem, len(ps)), Asks: asks, Taint: *taintView(tainted, nil)}
	if len(ms) >= 2 {
		res.Batch = batchView(asks, ms, ps)
	}
	for i, p := range ps {
		res.Items[i] = p.item
		switch {
		case p.item.Cost == "deny":
		case res.Batch != nil && res.Batch.OK:
			res.Items[i].Shape = res.Batch.Shape
		default:
			res.Items[i].Shape = p.shape()
		}
	}
	if rep := s.charge(row, name, ms, res.Items, now); rep != nil {
		return rep
	}
	return reply{"ok": true, "result": res}
}

// priced is one quoted item, and what the batch view and its shape read of it: its op, whether its match key's rule is
// an open, executed or indeterminate ask (memberOpen), and the remote the resolver found, or that its args left it out.
// fresh is the task's workspace clean at epoch 0, which asked reads for a restore.
type priced struct {
	item    ops.QuoteItem
	o       ops.Op
	open    bool
	rem     remoteRow
	found   bool
	unnamed bool
	fresh   bool
}

// shape is the batch shape p could join (§5.2 Quotes): its op's first, unless it named a remote the resolver didn't
// find, or the shape needs a private remote and its remote is not.
func (p priced) shape() string {
	if !p.found && !p.unnamed {
		return ""
	}
	for _, sh := range p.o.Batch {
		if !notPrivate(sh, p.rem, p.found) {
			return sh
		}
	}
	return ""
}

// quoteItem prices one item, op name with its maybe partial args, from Cedar's outcome for it and the task's one taint
// read (§5.2 Quotes): the floor's order from the vendor host to the outcome in quote mode (bindOp), then for an ask the
// match key's rules (keyOutcome) and the task's own caps (taskCaps), from rootd.db as a submit's transaction reads
// them. A check the quote skips counts as passed if it can only refuse; one that can raise the class prices its worst
// case, with reason unchecked; either clears exact, as a required arg left out does. The match key needs every arg:
// without them the ask is a new key's, its worst case. A denial is a price, with no denial id, DENY record or
// task_denials row. An op that agentboxd runs costs what agentboxd says, unless its text has the task's canary.
func (s *server) quoteItem(row taskRow, name string, args map[string]any, cedar cedarOutcome, tainted, fresh bool, now int64) priced {
	o, _ := ops.Lookup(name) // a quotable op: ValidateArgs' member check
	var missing []string
	for _, f := range o.Args {
		if _, ok := args[f.Name]; !ok && !f.Opt {
			missing = append(missing, f.Name)
		}
	}
	_, named := args["remote"]
	p := priced{o: o, unnamed: !named, fresh: fresh}
	price := func(cost, reason string, exact bool) priced {
		p.item = ops.QuoteItem{Cost: cost, Reason: reason, Exact: exact}
		return p
	}
	denied := func(rep reply, exact bool) priced {
		d, _ := rep["denial"].(ops.Denial)
		return price("deny", d.Code, exact)
	}
	exact := len(missing) == 0
	if !o.Rootd { // agentboxd runs it, and only agentboxd can count and find facts (#34)
		if rep := s.canaryScan(row.task, o, args); rep != nil {
			return denied(rep, exact)
		}
		return price(cedar.price.Cost, cedar.price.Reason, exact)
	}
	bo, rep := s.bindOp(o, row, args, cedar, "", true, time.Time{}, false)
	if bo.c != nil {
		p.rem, exact = bo.c.res.remote, exact && len(bo.c.skips) == 0
		p.found = p.rem.ID != ""
	}
	if rep != nil && rep["ok"] == true { // net.allow_domain's entry already listed: the submit makes no ask (#359)
		return price("none", "already_allowed", exact)
	}
	if rep != nil {
		return denied(rep, exact)
	}
	v, _, d := floorOutcome(o, row, tainted, bo.b, cedar, "") // a quote never reads a push policy (pushView)
	switch v {
	case verdictDeny:
		return price("deny", d.Code, exact)
	case verdictRun:
		return price("run", "", exact)
	}
	if len(missing) == 0 {
		key, err := matchKey(o, bo.b)
		var open *keyRow
		if err == nil {
			open, rep, err = keyOutcome(s.db, o, row.task, key, now)
		}
		if err != nil {
			log.Printf("ask.quote task %s: %s's match key: %v", row.task, o.Name, err)
			return price("deny", ops.EffectFailed.String(), exact)
		}
		p.open = memberOpen(open, rep)
		switch {
		case open != nil:
			return s.asked(p, tainted, false, exact)
		case rep["ok"] == true:
			return price("run", "", exact) // its executed row's stored result
		case rep != nil:
			return denied(rep, exact)
		}
	}
	if rep := taskCaps(s.db, o, row.task, false, now); rep != nil {
		return denied(rep, exact)
	}
	// only Cedar asks, for an item whose resource agentboxd priced at its worst case: the skip raised the class
	fv, _, _ := floorOutcome(o, row, tainted, bo.b, cedarOutcome{v: verdictRun}, "")
	raise := bo.c != nil && slices.Contains(bo.c.skips, "raise") || fv == verdictRun && slices.Contains(missing, o.ResourceFrom)
	return s.asked(p, tainted, raise, exact)
}

// asked is p priced as an ask: ask_cli, or ask_phone for a reversible op (§5.4), its reason tainted, else unchecked,
// else signed (§5.6 leak rule 5: a custom policy, spend and the floor's own rule all ask signed). A restore asks on the
// phone only from a fresh workspace (priced.fresh), and else prices the worst case of the snapshot's taint its quote
// can't read: CLI only (#30). A file.write prices the worst case of the file its quote can't read: a creation, CLI
// only (#28); the test effect's write never creates one.
func (s *server) asked(p priced, tainted, raise, exact bool) priced {
	cost, reason := "ask_cli", "signed"
	phone := p.o.Channel() == "cli_or_phone"
	switch p.o.Name {
	case "workspace.restore":
		phone = phone && p.fresh
	case "file.write":
		phone = phone && s.cfg.TestWrite != nil
	}
	if phone {
		cost = "ask_phone"
	}
	switch {
	case tainted:
		reason = "tainted"
	case raise:
		reason = "unchecked"
	}
	p.item = ops.QuoteItem{Cost: cost, Reason: reason, Exact: exact}
	return p
}

// charge is the one charge of a quote and of a refused batch (§5.2 Quotes and Batches, App. E), in one BEGIN
// IMMEDIATE: past ask.quote_items_task or ask.quote_items_trace it is CAP_REACHED, and charges nothing; otherwise the
// items and the deny items go to the task's row, its trace's trace_quota and quote_events (pruned past 24 h). Then the
// QUOTE record, with the counters after, must be ACKed before the reply: no ACK takes the charge back (unCharge),
// AUDIT_UNAVAILABLE. The record goes after the commit, so rootd.db's one connection never waits on auditd. Then the
// trace's enumeration alert and the agent's 24 h recon alert, for the charge that reaches their thresholds
// (quoteAlert). name is ask.quote or ask.batch, ms its ops and items their prices; a refused batch's are its members,
// one deny item in all, each marked batchAdmissionDeny in the record (#357). A budgets.toml that doesn't parse is BUSY,
// uncharged.
func (s *server) charge(row taskRow, name string, ms []any, items []ops.QuoteItem, now int64) reply {
	b, err := budgets.Read(s.budgetsPath())
	if err != nil {
		log.Printf("%s task %s: %v", name, row.task, err)
		return denyBecause(floor(ops.Busy, "", name), "floor.budgets", "budgets.toml does not parse: "+trunc(err.Error(), 900))
	}
	n, d := int64(len(items)), int64(0)
	logged := make([]any, len(items))
	for i, it := range items {
		if it.Cost == "deny" {
			d++
		}
		mm, _ := ms[i].(map[string]any)
		op, _ := mm["name"].(string)
		a, _ := mm["args"].(map[string]any)
		o, _ := ops.Lookup(op)
		item := map[string]any{"name": op, "args": ops.Classify(o.Args, a), "cost": it.Cost, "reason": it.Reason, "exact": it.Exact}
		if name == "ask.batch" {
			item["batchAdmissionDeny"] = true
		}
		logged[i] = item
	}
	if name == "ask.batch" {
		d = 1 // a refused batch is one deny, whatever its member count (§5.2 Batches)
	}
	failed := func(err error) reply {
		log.Printf("%s task %s: not charged: %v", name, row.task, err)
		return deny(floor(ops.EffectFailed, "", name), "floor.db")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return failed(err)
	}
	defer tx.Rollback()
	var task, trace, agent [2]int64 // items and deny items: the task's, the trace's, the agent's in 24 h, before this one
	if err := tx.QueryRow(`SELECT quote_items, quote_deny FROM task_registry WHERE task=? AND agent=? AND ended_at IS NULL`,
		row.task, row.agent).Scan(&task[0], &task[1]); err != nil {
		return deny(floor(ops.TaskEnded, "", name), "floor.task")
	}
	if err := tx.QueryRow(`SELECT quote_items, quote_deny FROM trace_quota WHERE trace=?`, row.trace).Scan(&trace[0], &trace[1]); err != nil &&
		!errors.Is(err, sql.ErrNoRows) {
		return failed(err)
	}
	for _, c := range []struct {
		what, scope string
		have, of    int64
	}{{"quote_items_task", "task", task[0], b.Get("ask.quote_items_task")}, {"quote_items_trace", "trace", trace[0], b.Get("ask.quote_items_trace")}} {
		if c.have+n > c.of {
			limit := c.of
			return denyBecause(ops.Deny(ops.CapReached, c.what, ops.Slots{Op: name, By: "floor", Limit: &limit}), "floor."+c.what,
				fmt.Sprintf("%s: the %s quoted %d items, the cap is %d, and this quote has %d", c.what, c.scope, c.have, c.of, n))
		}
	}
	_, err = tx.Exec(`UPDATE task_registry SET quote_items=quote_items+?, quote_deny=quote_deny+? WHERE task=?`, n, d, row.task)
	if err == nil {
		_, err = tx.Exec(`INSERT INTO trace_quota(trace, quote_items, quote_deny) VALUES(?,?,?) ON CONFLICT(trace) DO UPDATE SET
			quote_items=quote_items+excluded.quote_items, quote_deny=quote_deny+excluded.quote_deny`, row.trace, n, d)
	}
	if err == nil {
		_, err = tx.Exec(`DELETE FROM quote_events WHERE at_ms <= ?`, now-capWindow.Milliseconds())
	}
	if err == nil { // by its tasks' uid, 70000+N: a new agent of a removed agent's name starts with none (#763)
		err = tx.QueryRow(`SELECT coalesce(sum(q.items), 0), coalesce(sum(q.deny), 0) FROM quote_events q JOIN task_registry t ON t.task = q.task
			WHERE q.agent=? AND t.uid=?`, row.agent, row.uid).Scan(&agent[0], &agent[1])
	}
	var ev int64 // the quote_events row, for unCharge
	if err == nil {
		var res sql.Result
		if res, err = tx.Exec(`INSERT INTO quote_events(agent, trace, task, items, deny, at_ms) VALUES(?,?,?,?,?,?)`, row.agent, row.trace, row.task, n, d, now); err == nil {
			ev, err = res.LastInsertId()
		}
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return failed(err)
	}
	counters := func(c [2]int64) map[string]any { return map[string]any{"items": c[0] + n, "deny": c[1] + d} }
	if err := s.audit(map[string]any{"type": "QUOTE", "task": row.task, "trace": row.trace, "agent": row.agent, "items": logged,
		"taskCounters": counters(task), "traceCounters": counters(trace), "ts": now}); err != nil {
		log.Printf("%s task %s: QUOTE not ACKed, so it is not charged: %v", name, row.task, err)
		s.unCharge(row, n, d, ev)
		var nack *auditNACK
		if errors.As(err, &nack) && nack.code == audit.CodeBadRecord {
			return deny(floor(ops.EffectFailed, "", name), "audit.bad_record") // a rootd bug: a human must look
		}
		return deny(floor(ops.AuditUnavailable, "", name), "audit.no_ack")
	}
	if of := b.Get("ask.enum_deny_trace"); trace[1] < of && trace[1]+d >= of {
		s.quoteAlert(row, "quote_enum", "trace", trace[0]+n, trace[1]+d)
	}
	if i, dn := b.Get("ask.agent_recon_items_24h"), b.Get("ask.agent_recon_deny_24h"); agent[0] < i && agent[0]+n >= i || agent[1] < dn && agent[1]+d >= dn {
		s.quoteAlert(row, "quote_recon", "agent", agent[0]+n, agent[1]+d)
	}
	return nil
}

// unCharge takes back the charge of a quote or a refused batch whose QUOTE record auditd didn't ACK: its n items and d
// deny items from the task and its trace, and its quote_events row ev. One that fails leaves it charged, which only
// over-counts.
func (s *server) unCharge(row taskRow, n, d, ev int64) {
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		_, err = tx.Exec(`UPDATE task_registry SET quote_items=quote_items-?, quote_deny=quote_deny-? WHERE task=?`, n, d, row.task)
	}
	if err == nil {
		_, err = tx.Exec(`UPDATE trace_quota SET quote_items=quote_items-?, quote_deny=quote_deny-? WHERE trace=?`, n, d, row.trace)
	}
	if err == nil {
		_, err = tx.Exec(`DELETE FROM quote_events WHERE rowid=?`, ev)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		log.Printf("task %s: its quote charge stays, though no QUOTE record was ACKed: %v", row.task, err)
	}
}

// quoteAlert raises one quote alert (§9 ALERT, #356) about task row's agent: an ALERT record, and an ntfy alert at
// most once per (agent, reason, scope) an hour (taskAlert), in fixed words with ids and counts. scope is the task, its
// trace or the agent's last 24 h. No reply, row or cap follows from it, so none reaches a task. The hour is the agent's
// name and uid's: the alerts of a removed agent hold back none of a new one of its name (#763).
func (s *server) quoteAlert(row taskRow, reason, scope string, items, deny int64) {
	rec := map[string]any{"type": "ALERT", "reason": reason, "scope": scope, "agent": row.agent, "items": items, "deny": deny}
	var msg string
	switch scope {
	case "task":
		rec["task"] = row.task
		msg = fmt.Sprintf("task %s (agent %s) quoted %d items, %d denied, and ended with no ask: agentbox task show %s", row.task, row.agent, items, deny, row.task)
	case "trace":
		rec["trace"], rec["task"] = row.trace, row.task
		msg = fmt.Sprintf("the tasks of trace %s (agent %s) quoted %d items, %d denied", row.trace, row.agent, items, deny)
		if reason == "quote_recon" {
			msg += fmt.Sprintf(", and its root task %s ended with no ask in the trace", row.task)
		}
	default:
		msg = fmt.Sprintf("agent %s quoted %d items, %d denied, in 24 h", row.agent, items, deny)
	}
	log.Printf("ALERT %s", msg)
	go func() {
		if err := s.audit(rec); err != nil {
			log.Printf("ALERT %s %s not audited: %v", reason, scope, err)
		}
	}()
	title := "agentbox: quote recon"
	if reason == "quote_enum" {
		title = "agentbox: quote enumeration"
	}
	s.taskAlert(fmt.Sprint("agent:", row.agent, "#", row.uid), reason+" "+scope, title, msg)
}

// quoteEnded raises a task's recon alerts once task.stop ended its row (#356): quote_recon{task} when the task made
// no ask and quoted ask.recon_items items or ask.recon_deny deny items; and, for a root task, quote_recon{trace} from
// its trace_quota the same way, unless the trace's counts are the task's own, which its own alert covers.
func (s *server) quoteEnded(task string) {
	row := taskRow{task: task}
	var parent sql.NullString
	var asks, items, deny int64
	if err := s.db.QueryRow(`SELECT agent, uid, trace, parent, asks_created, quote_items, quote_deny FROM task_registry WHERE task=?`, task).
		Scan(&row.agent, &row.uid, &row.trace, &parent, &asks, &items, &deny); err != nil {
		log.Printf("task %s: its quote counters: %v", task, err)
		return
	}
	b, err := budgets.Read(s.budgetsPath())
	if err != nil {
		b = nil // the defaults: an alert never waits on the file
	}
	recon := func(asks, items, deny int64) bool {
		return asks == 0 && (items >= b.Get("ask.recon_items") || deny >= b.Get("ask.recon_deny"))
	}
	if recon(asks, items, deny) {
		s.quoteAlert(row, "quote_recon", "task", items, deny)
	}
	if parent.Valid {
		return
	}
	var ti, td, ta int64
	err = s.db.QueryRow(`SELECT quote_items, quote_deny, asks_created FROM trace_quota WHERE trace=?`, row.trace).Scan(&ti, &td, &ta)
	if err == nil && recon(ta, ti, td) && (ti != items || td != deny) {
		s.quoteAlert(row, "quote_recon", "trace", ti, td)
	}
}
