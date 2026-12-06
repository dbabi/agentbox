package rootd

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"agentbox/internal/audit"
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
