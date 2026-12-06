package rootd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/git"
	"agentbox/internal/ids"
)

// rowKind is row id's kind, state, reason and whether it holds plaintext.
func (g *gitRig) rowKind(id string) string {
	var kind, st, reason string
	var plain bool
	g.s.db.QueryRow(`SELECT kind, state, coalesce(reason, ''), plaintext IS NOT NULL FROM pending WHERE id=?`, id).Scan(&kind, &st, &reason, &plain)
	return kind + " " + st + " " + reason + " " + map[bool]string{true: "plain", false: "-"}[plain]
}

// body is the body of the chain's record of type typ for op id, or nil.
func (g *gitRig) body(typ, id string) map[string]any {
	var r struct{ Body map[string]any }
	if json.Unmarshal([]byte(g.record(typ, id)), &r) != nil {
		return nil
	}
	return r.Body
}

// #351 TestRunRows: an unsigned Run op with an effect inserts a kind run row in state executing, with a pnd_ id and its
// stored P, before its INTENT; then INTENT (the row's h and bound), the effect of the stored P, RESULT and the final
// state. A NACK ends it refused and hands the op back to the floor; a RESULT auditd didn't ACK leaves it executing for
// recovery, where a run row nothing found ends failed EFFECT_FAILED. Run rows never count as asks or answer a match key.
func TestRunRows(t *testing.T) {
	g := newGitRig(t)
	var ran []string
	g.s.cfg.TestWrite = func(id string, _ map[string]any) (map[string]any, error) { ran = append(ran, id); return nil, nil }
	ack := g.s.audit
	var atIntent string // the row as the INTENT found it
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" {
			atIntent = g.rowKind(r["opId"].(string))
		}
		return ack(r)
	}
	args := map[string]any{"path": "/srv/a/x", "content": "run row body"}
	before := g.counts(g.task)
	rep := g.op("file.write", args)
	id, _ := rep["opId"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, id) || len(ran) != 1 || ran[0] != id {
		t.Fatalf("a clean file.write: %v, ran %v", rep, ran)
	}
	if atIntent != "run executing  plain" || g.rowKind(id) != "run executed  -" {
		t.Errorf("the run row at its INTENT: %q, after: %q", atIntent, g.rowKind(id))
	}
	var h, bound string
	g.s.db.QueryRow(`SELECT h, bound FROM pending WHERE id=?`, id).Scan(&h, &bound)
	in, res := g.body("INTENT", id), g.body("RESULT", id)
	if in["h"] != h || jsonOf(in["bound"]) != bound || in["origin"] != "gate" || in["signer"] != nil || res["status"] != "executed" ||
		strings.Contains(g.chain(), "run row body") {
		t.Errorf("the INTENT %v and RESULT %v of run row %s (h %s, bound %s)", in, res, id, h, bound)
	}
	if p := g.pOf(t, id); p.Name != "file.write" || p.Task != g.task || p.Agent != "claude" {
		t.Errorf("the run row's P: %+v", p)
	}
	// never an ask: no budget, no count, no open ask; the same op again is no match key's, and runs again
	if a, open, _ := asksOf(g.s.db, g.task, g.s.clock().UnixMilli()); len(open) != 0 || a.Used != 0 {
		t.Errorf("the run row counted as an ask: %+v %v", a, open)
	}
	if rep := g.op("file.write", args); rep["ok"] != true || rep["opId"] == id || len(ran) != 2 {
		t.Errorf("the same file.write again: %v, ran %v", rep, ran)
	}
	if after := g.counts(g.task); after[0] != before[0] || after[1] != before[1] || after[2] != before[2] || after[3] != before[3]+2 {
		t.Errorf("counters before %v, after %v: only the two rows should be new", before, after)
	}

	// auditd NACKs the INTENT for an epoch that moved: the row ends refused STALE:taint_moved, and the floor, which
	// reads the task tainted now, asks instead
	nacked := ""
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" && nacked == "" {
			nacked = r["opId"].(string)
			if err := ack(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "test"}); err != nil {
				t.Fatal(err)
			}
		}
		return ack(r)
	}
	d := denialOf(t, "file.write", args, g.op("file.write", map[string]any{"path": "/srv/a/x", "content": "run row body"}))
	if d.Code != "NEEDS_SIGNATURE" || d.ID == nacked || g.rowKind(nacked) != "run refused STALE:taint_moved -" || len(ran) != 2 ||
		g.rowKind(d.ID) != "ask pending  plain" {
		t.Errorf("after the NACK: %s; the run row %s: %q, the ask: %q, ran %v", d.JSON(), nacked, g.rowKind(nacked), g.rowKind(d.ID), ran)
	}

	// a RESULT auditd doesn't ACK: the task gets EFFECT_FAILED, the row stays executing, and recovery settles it by
	// inspection, never by a second run: a repo agentbox-git has is executed, a test write it can't see failed
	g.task, _ = g.startTask(t)
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "RESULT" && strings.HasPrefix(r["opId"].(string), "pnd_") && r["status"] != "failed" {
			return &auditNACK{code: audit.CodeUnavailable}
		}
		return ack(r)
	}
	var lost []string
	for _, c := range []struct {
		name string
		args map[string]any
	}{{"file.write", map[string]any{"path": "/srv/a/y", "content": "c"}}, {"repo.create", map[string]any{"name": "app"}}} {
		if d := denialOf(t, c.name, c.args, g.op(c.name, c.args)); d.Code != "EFFECT_FAILED" {
			t.Fatalf("%s with no RESULT ACK: %s", c.name, d.JSON())
		}
		var id string
		g.s.db.QueryRow(`SELECT id FROM pending WHERE task=? AND kind='run' AND state='executing' AND json_extract(op, '$.name')=?`, g.task, c.name).Scan(&id)
		lost = append(lost, id)
	}
	g.s.audit = ack
	writes, creates := len(ran), 0
	for _, c := range g.calls {
		if c["call"] == "repo.create" {
			creates++
		}
	}
	if rep := g.s.reconcileRow(lost[0]); rep["state"] != "failed" || g.rowKind(lost[0]) != "run failed EFFECT_FAILED -" || len(ran) != writes {
		t.Errorf("recovery of a test write nothing found: %v, %q", rep, g.rowKind(lost[0]))
	}
	if rep := g.s.reconcileRow(lost[1]); rep["state"] != "executed" || g.rowKind(lost[1]) != "run executed  -" {
		t.Errorf("recovery of a repo.create agentbox-git has: %v, %q", rep, g.rowKind(lost[1]))
	}
	n := 0
	for _, c := range g.calls {
		if c["call"] == "repo.create" {
			n++
		}
	}
	if n != creates || g.body("RESULT", lost[0])["errorCode"] != "EFFECT_FAILED" {
		t.Errorf("recovery ran the effect again (%d creates, was %d) or its RESULT is %v", n, creates, g.body("RESULT", lost[0]))
	}

	// no audit head: no row and no effect
	g.task, _ = g.startTask(t)
	g.s.auditQ = func(map[string]any) (map[string]any, error) { return nil, errors.New("auditd down") }
	if d := denialOf(t, "file.write", args, g.op("file.write", args)); d.Code != "AUDIT_UNAVAILABLE" || g.counts(g.task)[3] != 0 || len(ran) != writes {
		t.Errorf("no audit head: %s, %d rows", d.JSON(), g.counts(g.task)[3])
	}
}

// #351 TestPendingDeny (F2.27): pending.deny is audited: its INTENT under an op_ id names the pending row, then the
// move to denied ASK_DENIED, then RESULT. It never writes pending.signer. auditd refusing the INTENT changes nothing,
// and a row that is not open is refused with no record.
func TestPendingDeny(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	deny := func(id string) reply { return g.s.pendingAdmin(request{Op: "pending.deny", ID: id}, "boxadmin:admin") }
	signer := func(id string) string {
		var s string
		g.s.db.QueryRow(`SELECT coalesce(signer, '') FROM pending WHERE id=?`, id).Scan(&s)
		return s
	}
	intentOf := func(id string) map[string]any { // the pending.deny INTENT that names id
		for _, l := range strings.Split(g.chain(), "\n") {
			var r struct {
				Type string
				Body map[string]any
			}
			if json.Unmarshal([]byte(l), &r) == nil && r.Type == "INTENT" && r.Body["name"] == "pending.deny" {
				if a, _ := r.Body["args"].(map[string]any); a["id"] == id {
					return r.Body
				}
			}
		}
		return nil
	}
	d := g.comment(t, g.task, 1)
	if rep := deny(d.ID); rep["ok"] != true || rep["state"] != "denied" || g.rowKind(d.ID) != "ask denied ASK_DENIED -" || signer(d.ID) != "" {
		t.Fatalf("deny of a pending ask: %v, %q, signer %q", rep, g.rowKind(d.ID), signer(d.ID))
	}
	in := intentOf(d.ID)
	op, _ := in["opId"].(string)
	if !ids.Is(ids.Op, op) || in["origin"] != "admin" || g.body("RESULT", op)["status"] != "executed" || !strings.Contains(g.chain(), `"opId":"`+op) {
		t.Fatalf("the deny's records: INTENT %v, RESULT %v", in, g.body("RESULT", op))
	}
	// an approved row the runner holds: denied, its approver's signer kept, and the runner claims nothing
	release := g.hold(t)
	d2 := g.comment(t, g.task, 2)
	if rep := g.approveOnly(t, g.key, d2.ID); rep["ok"] != true {
		t.Fatal(rep)
	}
	if rep := deny(d2.ID); rep["ok"] != true || g.rowKind(d2.ID) != "ask denied ASK_DENIED -" || signer(d2.ID) != "boxadmin:ssh" {
		t.Errorf("deny of an approved ask: %v, %q, signer %q", rep, g.rowKind(d2.ID), signer(d2.ID))
	}
	release()
	g.wait()
	if g.intents(d2.ID) != 0 || g.execs() != 0 {
		t.Errorf("the denied approval ran: %d INTENTs, %d execs", g.intents(d2.ID), g.execs())
	}
	// auditd refuses the INTENT: the ask stays open
	d3 := g.comment(t, g.task, 3)
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" {
			return &auditNACK{code: audit.CodeUnavailable}
		}
		return ack(r)
	}
	if rep := deny(d3.ID); rep["ok"] != false || g.rowKind(d3.ID) != "ask pending  plain" {
		t.Errorf("deny with no INTENT ACK: %v, %q", rep, g.rowKind(d3.ID))
	}
	g.s.audit = ack
	// a row that is not open, and no row: refused, with no INTENT
	chain := g.acts()
	for _, id := range []string{d.ID, ids.New(ids.Pending), "nope"} {
		if rep := deny(id); rep["ok"] != false {
			t.Errorf("deny of %s: %v", id, rep)
		}
	}
	if g.acts() != chain {
		t.Errorf("a refused deny wrote to the chain")
	}
}

// indeterminate makes a gh.pr.comment of task with body indeterminate: agentbox-git's exec outcome unknown and nothing
// found. It returns the row and its re-offer.
func (g *gitRig) indeterminate(t *testing.T, task, body string) (id, reoffer string) {
	t.Helper()
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec":
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 502"}, nil
		case "reconcile":
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}
	defer func() { g.gitFn = g.fakeGit }()
	args := map[string]any{"remote": "origin", "number": 7, "body": body}
	d := denialOf(t, "gh.pr.comment", args, g.opIn(task, "gh.pr.comment", args))
	if ap := g.approve(t, d.ID); ap["state"] != "indeterminate" {
		t.Fatalf("not indeterminate: %v", ap)
	}
	g.s.db.QueryRow(`SELECT coalesce(next, '') FROM pending WHERE id=?`, d.ID).Scan(&reoffer)
	if g.rowKind(reoffer) != "free pending  plain" {
		t.Fatalf("its re-offer %s: %q", reoffer, g.rowKind(reoffer))
	}
	return d.ID, reoffer
}

// #351 TestOpResolve (F2.9): op.resolve{id, outcome} moves an indeterminate row only, with its own INTENT under an op_
// id, the move, then RESULT. executed also denies the open re-offer ASK_DENIED, failed leaves it open; a resubmission
// then gets the denied key's ASK_DENIED, or the re-offer. Any other state, no row, a bad outcome or no INTENT ACK
// changes nothing. The CLI sends op resolve's args as rootd takes them.
func TestOpResolve(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	resolve := func(id, outcome string) reply {
		b, _ := json.Marshal(map[string]any{"id": id, "outcome": outcome})
		return g.s.pendingAdmin(request{Op: "op.resolve", Args: b}, "boxadmin:admin")
	}
	resolveOp := func(rep reply) map[string]any { // op.resolve's INTENT, the newest
		var in map[string]any
		for _, l := range strings.Split(g.chain(), "\n") {
			var r struct {
				Type string
				Body map[string]any
			}
			if json.Unmarshal([]byte(l), &r) == nil && r.Type == "INTENT" && r.Body["name"] == "op.resolve" {
				in = r.Body
			}
		}
		return in
	}
	id, re := g.indeterminate(t, g.task, "one")
	runs := g.execs()
	rep := resolve(id, "executed")
	in := resolveOp(rep)
	op, _ := in["opId"].(string)
	if rep["ok"] != true || rep["state"] != "executed" || g.rowKind(id) != "ask executed  -" || g.rowKind(re) != "free denied ASK_DENIED -" ||
		!ids.Is(ids.Op, op) || jsonOf(in["args"]) != `{"id":"`+id+`","outcome":"executed"}` || in["origin"] != "admin" ||
		g.body("RESULT", op)["status"] != "executed" || g.execs() != runs {
		t.Fatalf("resolve executed: %v; row %q, re-offer %q, INTENT %v, RESULT %v", rep, g.rowKind(id), g.rowKind(re), in, g.body("RESULT", op))
	}
	args := map[string]any{"remote": "origin", "number": 7, "body": "one"}
	if d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)); d.Code != "ASK_DENIED" {
		t.Errorf("the resubmission once resolved executed: %s", d.JSON())
	}
	// failed: the row ends failed EFFECT_FAILED and the re-offer stays open, which a resubmission gets
	id, re = g.indeterminate(t, g.task, "two")
	if rep := resolve(id, "failed"); rep["ok"] != true || g.rowKind(id) != "ask failed EFFECT_FAILED -" || g.rowKind(re) != "free pending  plain" {
		t.Errorf("resolve failed: %v; row %q, re-offer %q", rep, g.rowKind(id), g.rowKind(re))
	}
	args["body"] = "two"
	if d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)); d.Code != "NEEDS_SIGNATURE" || d.ID != re {
		t.Errorf("the resubmission once resolved failed: %s, want the re-offer %s", d.JSON(), re)
	}
	// refusals: a row that is not indeterminate (resolved, or pending), no row, a bad outcome or id, and no INTENT ACK
	chain := g.acts()
	for _, c := range []struct{ id, outcome, reason string }{{id, "executed", "not_indeterminate"}, {re, "failed", "not_indeterminate"},
		{ids.New(ids.Pending), "failed", "not_found"}, {id, "done", "bad_request"}, {"op_x", "failed", "bad_request"}} {
		if rep := resolve(c.id, c.outcome); rep["ok"] != false || rep["reason"] != c.reason {
			t.Errorf("resolve %s %s: %v, want %s", c.id, c.outcome, rep, c.reason)
		}
	}
	if g.acts() != chain {
		t.Errorf("a refused resolve wrote to the chain")
	}
	id, re = g.indeterminate(t, g.task, "three")
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" {
			return &auditNACK{code: audit.CodeUnavailable}
		}
		return ack(r)
	}
	if rep := resolve(id, "executed"); rep["ok"] != false || g.rowKind(id) != "ask indeterminate INDETERMINATE -" || g.rowKind(re) != "free pending  plain" {
		t.Errorf("resolve with no INTENT ACK: %v; row %q, re-offer %q", rep, g.rowKind(id), g.rowKind(re))
	}
	g.s.audit = ack
	// an expired re-offer is no longer open, so resolve executed leaves it as it is, and a resubmission gets the
	// executed row's result
	g.age(t, 16*time.Minute, `id=?`, re)
	if rep := resolve(id, "executed"); rep["ok"] != true || len(rep["denied"].([]string)) != 0 {
		t.Errorf("resolve executed beside an expired re-offer: %v", rep)
	}
	args["body"] = "three"
	if rep := g.op("gh.pr.comment", args); rep["ok"] != true || rep["opId"] != id {
		t.Errorf("the resubmission once resolved executed, its re-offer expired: %v", rep)
	}
}

// nextOf is row id's next, "" for none.
func (g *gitRig) nextOf(id string) string {
	var n string
	g.s.db.QueryRow(`SELECT coalesce(next, '') FROM pending WHERE id=?`, id).Scan(&n)
	return n
}

// heldApproval is an ask of task for op name with args, approved, its runner held before the claim until release.
func (g *gitRig) heldApproval(t *testing.T, task, name string, args map[string]any) (id string, release func()) {
	t.Helper()
	d := denialOf(t, name, args, g.opIn(task, name, args))
	if d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("%s: %s", name, d.JSON())
	}
	rel := g.hold(t)
	ch := make(chan reply, 1)
	g.mu.Lock()
	g.waits[d.ID] = ch
	g.mu.Unlock()
	if rep := g.approveOnly(t, g.key, d.ID); rep["ok"] != true {
		t.Fatalf("approve %s: %v", d.ID, rep)
	}
	return d.ID, func() {
		rel()
		select {
		case <-ch:
		case <-time.After(time.Minute):
			t.Errorf("%s: its run never ended", d.ID)
		}
	}
}

// #351 TestRepend (F3.27): STALE{taint_moved}, from the re-check or auditd's NACK, ends an approved row refused
// STALE:taint_moved and, in the same transaction, makes a kind free re-pend that next names, when the floor and rootd's
// own Cedar pass (worst-case context) let the op ask. The re-pend keeps P's op, args, bound inputs and marker, agent,
// task, chain, trace, match key and texts, with fresh nonce, expiry and audit head, and the epoch of every subject the
// first P bound as it is now, plus the task's view. It skips every cap, uses no budget and sends an ask's ntfy alert;
// approved, it runs. A custom forbid on the tainted op, a human-started P and a task that ended other than completed get
// none, and next stays empty. Nothing runs twice.
func TestRepend(t *testing.T) {
	g := newGitRig(t)
	task := g.taskOf(t, "admin:x", 1) // a budget of one ask: the re-pend needs none
	args := map[string]any{"remote": "origin", "number": 7, "body": "re-pend me"}
	id, release := g.heldApproval(t, task, "gh.pr.comment", args)
	if err := g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "connect:example.com:443"}); err != nil {
		t.Fatal(err)
	}
	before, alerts := g.counts(task), g.alertCount()
	release()
	next := g.nextOf(id)
	if g.rowKind(id) != "ask refused STALE:taint_moved -" || g.rowKind(next) != "free pending  plain" || g.intents(id) != 0 || g.execs() != 0 {
		t.Fatalf("a moved epoch at the re-check: row %q, next %q (%q), %d INTENTs, %d execs", g.rowKind(id), next, g.rowKind(next), g.intents(id), g.execs())
	}
	first, re := g.pOf(t, id), g.pOf(t, next)
	if after := g.counts(task); after[0] != before[0] || after[1] != before[1]+1 || after[3] != before[3]+1 || g.alertCount() != alerts+1 {
		t.Errorf("counters %v, then %v, alerts %d then %d: a re-pend counts in asks_created only, with one alert", before, after, alerts, g.alertCount())
	}
	if re.Name != first.Name || jsonOf(re.Args) != jsonOf(first.Args) || jsonOf(re.Bound) != jsonOf(first.Bound) || re.Bound["marker"] != id ||
		re.Agent != first.Agent || re.Task != task || jsonOf(re.Chain) != jsonOf(first.Chain) || re.Trace != first.Trace || re.Nonce == first.Nonce ||
		re.ExpiresAt < first.ExpiresAt || jsonOf(re.TaintEpochs) != `{"task:`+task+`":1}` || jsonOf(first.TaintEpochs) != `{"task:`+task+`":0}` {
		t.Errorf("the re-pend's P %+v\nthe first P %+v", re, first)
	}
	var k1, k2, t1, t2, why string
	g.s.db.QueryRow(`SELECT match_key, coalesce(plaintext, '') FROM pending WHERE id=?`, id).Scan(&k1, &t1)
	g.s.db.QueryRow(`SELECT match_key, plaintext, coalesce(ask_reason, '') FROM pending WHERE id=?`, next).Scan(&k2, &t2, &why)
	if k1 != k2 || t1 != "" || !strings.Contains(t2, "re-pend me") || why != "tainted" {
		t.Errorf("match keys %s and %s, texts %q and %q, ask reason %q", k1, k2, t1, t2, why)
	}
	if !strings.Contains(g.alerts[len(g.alerts)-1], "gh.pr.comment by task "+task+" waits for a human: agentbox approve "+next) {
		t.Errorf("the re-pend's alert: %q", g.alerts[len(g.alerts)-1])
	}
	// the resubmission is the open re-pend, with no new ask; approved, the re-pend runs once, under the first marker
	if d := denialOf(t, "gh.pr.comment", args, g.opIn(task, "gh.pr.comment", args)); d.ID != next {
		t.Errorf("the resubmission: %s, want %s", d.JSON(), next)
	}
	if ap := g.approve(t, next); ap["state"] != "executed" || g.execs() != 1 || g.calls[len(g.calls)-1]["bound"].(git.Bound).Marker != id {
		t.Errorf("the approved re-pend: %v, %d execs", ap, g.execs())
	}

	// auditd's NACK: a subject P bound left the view, and moved; the re-pend binds the epoch the NACK names
	t2id := g.startTaskID(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, t2id)
	ws := "workspace:claude#1"
	if err := g.s.audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + t2id, "workspace": ws}); err != nil {
		t.Fatal(err)
	}
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	id, release = g.heldApproval(t, t2id, "repo.push", push)
	for _, r := range []map[string]any{{"type": "WRITER_DEL", "holder": "task:" + t2id}, {"type": "TAINT", "subject": ws, "source": "connect:example.com:443"}} {
		if err := g.s.audit(r); err != nil {
			t.Fatal(err)
		}
	}
	release()
	next = g.nextOf(id)
	if g.rowKind(id) != "ask refused STALE:taint_moved -" || g.rowKind(next) != "free pending  plain" || g.execs() != 1 {
		t.Fatalf("a NACKed INTENT: row %q, next %q", g.rowKind(id), g.rowKind(next))
	}
	if e := jsonOf(g.pOf(t, next).TaintEpochs); e != `{"task:`+t2id+`":0,"`+ws+`":1}` {
		t.Errorf("the re-pend after the NACK binds %s", e)
	}

	// a custom forbid on the tainted push: Cedar denies the re-pend, so the row ends refused with next empty
	g.s.policy.Store(mustLoad(t, testForbid))
	t3 := g.taskOf(t, "admin:x", 3)
	id, release = g.heldApproval(t, t3, "repo.push", push)
	rows := g.counts(t3)[3]
	g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + t3, "source": "connect:example.com:443"})
	release()
	if g.rowKind(id) != "ask refused STALE:taint_moved -" || g.nextOf(id) != "" || g.counts(t3)[3] != rows || g.execs() != 1 {
		t.Errorf("a Cedar Deny: row %q, next %q, %d rows (was %d)", g.rowKind(id), g.nextOf(id), g.counts(t3)[3], rows)
	}
	g.s.policy.Store(mustLoad(t, ""))

	// a task that ended other than completed keeps no ask, so no re-pend
	t4 := g.taskOf(t, "admin:x", 3)
	id, release = g.heldApproval(t, t4, "gh.pr.comment", map[string]any{"remote": "origin", "number": 8, "body": "b"})
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error { // the task ends between the re-check and the INTENT, which auditd NACKs
		if r["type"] == "INTENT" && r["opId"] == id {
			g.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='failed' WHERE task=?`, t4)
			return &auditNACK{code: audit.CodeStale, detail: "taint_moved"}
		}
		return ack(r)
	}
	rows = g.counts(t4)[3]
	release()
	g.s.audit = ack
	if g.rowKind(id) != "ask refused STALE:taint_moved -" || g.nextOf(id) != "" || g.counts(t4)[3] != rows {
		t.Errorf("an ended task: row %q, next %q", g.rowKind(id), g.nextOf(id))
	}

	// an op the floor and Cedar would run unsigned re-pends too, as an ask with no fine reason
	rc := g.storeP(t, "repo.create", map[string]any{"name": "lib"}, map[string]any{"agent": "claude", "project": "lib"})
	rel := g.hold(t)
	if rep := g.approveOnly(t, g.key, rc); rep["ok"] != true {
		t.Fatal(rep)
	}
	g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "connect:example.com:443"})
	rel()
	g.wait()
	next = g.nextOf(rc)
	g.s.db.QueryRow(`SELECT coalesce(ask_reason, '') FROM pending WHERE id=?`, next).Scan(&why)
	if g.rowKind(rc) != "ask refused STALE:taint_moved -" || g.rowKind(next) != "free pending  plain" || why != "" {
		t.Errorf("a Run's re-pend: row %q, next %q, reason %q", g.rowKind(rc), g.rowKind(next), why)
	}

	// a human-started P: refused, never re-pended
	hp, _ := g.addP(t, "human")
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" && r["opId"] == hp {
			return &auditNACK{code: audit.CodeStale, detail: "taint_moved"}
		}
		return ack(r)
	}
	if ap := g.approve(t, hp); ap["state"] != "refused" || ap["reason"] != "STALE:taint_moved" || g.nextOf(hp) != "" {
		t.Errorf("a human-started P: %v, next %q", ap, g.nextOf(hp))
	}
	g.s.audit = ack
}
