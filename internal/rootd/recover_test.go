package rootd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"os"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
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

	// auditd NACKs the INTENT for an epoch that moved: the row ends refused STALE:taint_moved and the op BUSY, since
	// agentboxd's Cedar outcome read the old taint; sent again, the floor, which reads the task tainted now, asks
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
	if d := denialOf(t, "file.write", args, g.op("file.write", args)); d.Code != "BUSY" || g.rowKind(nacked) != "run refused STALE:taint_moved -" || len(ran) != 2 {
		t.Errorf("after the NACK: %s; the run row %s: %q, ran %v", d.JSON(), nacked, g.rowKind(nacked), ran)
	}
	d := denialOf(t, "file.write", args, g.op("file.write", args))
	if d.Code != "NEEDS_SIGNATURE" || d.ID == nacked || len(ran) != 2 || g.rowKind(d.ID) != "ask pending  plain" {
		t.Errorf("sent again: %s; the ask: %q, ran %v", d.JSON(), g.rowKind(d.ID), ran)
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
	before, alerts := g.counts(task), len(queued(t, g.s.db))
	release()
	next := g.nextOf(id)
	if g.rowKind(id) != "ask refused STALE:taint_moved -" || g.rowKind(next) != "free pending  plain" || g.intents(id) != 0 || g.execs() != 0 {
		t.Fatalf("a moved epoch at the re-check: row %q, next %q (%q), %d INTENTs, %d execs", g.rowKind(id), next, g.rowKind(next), g.intents(id), g.execs())
	}
	first, re := g.pOf(t, id), g.pOf(t, next)
	// its alert is queued in the re-pend's own transaction, which marks the row notified, so a crash after the commit
	// loses neither
	q := queued(t, g.s.db)
	var notified bool
	g.s.db.QueryRow(`SELECT notified FROM pending WHERE id=?`, next).Scan(&notified)
	if after := g.counts(task); after[0] != before[0] || after[1] != before[1]+1 || after[3] != before[3]+1 || len(q) != alerts+1 || !notified {
		t.Errorf("counters %v, then %v, alerts %d then %d, notified %v: a re-pend counts in asks_created only, with one alert", before, after, alerts, len(q), notified)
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
	if !strings.Contains(q[len(q)-1], "gh.pr.comment by task "+task+" waits for a human: agentbox approve "+next) {
		t.Errorf("the re-pend's alert: %q", q[len(q)-1])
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

	// the same NACK under a custom forbid on a tainted push: the moved workspace left the view, so rootd's Cedar pass
	// counts it tainted and denies the re-pend, and next stays empty (#351)
	g.s.policy.Store(mustLoad(t, testForbid))
	t2b, ws2 := g.startTaskID(t), "workspace:claude#2"
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, t2b)
	if err := g.s.audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + t2b, "workspace": ws2}); err != nil {
		t.Fatal(err)
	}
	id, release = g.heldApproval(t, t2b, "repo.push", push)
	for _, r := range []map[string]any{{"type": "WRITER_DEL", "holder": "task:" + t2b}, {"type": "TAINT", "subject": ws2, "source": "connect:example.com:443"}} {
		if err := g.s.audit(r); err != nil {
			t.Fatal(err)
		}
	}
	release()
	if g.rowKind(id) != "ask refused STALE:taint_moved -" || g.nextOf(id) != "" || g.execs() != 1 {
		t.Errorf("a NACK for a subject that left the view, under a forbid on a tainted push: row %q, next %q", g.rowKind(id), g.nextOf(id))
	}

	// a policy set stored while the re-pend is filled: the re-pend binds the set that decided it, so once approved the
	// claim refuses it STALE:policy_changed, and nothing runs (#351)
	g.s.policy.Store(mustLoad(t, ""))
	t5 := g.taskOf(t, "admin:x", 3)
	id, release = g.heldApproval(t, t5, "repo.push", push)
	decided, aq := g.s.policyDigest(), g.s.auditQ
	g.s.auditQ = func(r map[string]any) (map[string]any, error) {
		if r["type"] == "audit.head" {
			g.s.policy.Store(mustLoad(t, testForbid))
		}
		return aq(r)
	}
	g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + t5, "source": "connect:example.com:443"})
	release()
	g.s.auditQ = aq
	next = g.nextOf(id)
	if g.rowKind(next) != "free pending  plain" || g.pOf(t, next).PolicyDigest != decided || decided == g.s.policyDigest() {
		t.Fatalf("a re-pend filled under a new set: next %q, binds %s, decided by %s", g.rowKind(next), g.pOf(t, next).PolicyDigest, decided)
	}
	if ap := g.approve(t, next); ap["state"] != "refused" || ap["reason"] != "STALE:policy_changed" || g.execs() != 1 {
		t.Errorf("the approved re-pend of an older set: %v, %d execs", ap, g.execs())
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

// crashAt makes the rig's rootd die at AGENTBOX_TEST_CRASH point, once: the goroutine that reaches it ends there, as
// the process would, and what it wrote stays. It returns whether the point fired.
func (g *gitRig) crashAt(point string) (fired func() bool) {
	var hit atomic.Bool
	g.s.cfg.SealCrash = func(p string) {
		if p == point && hit.CompareAndSwap(false, true) {
			runtime.Goexit()
		}
	}
	return hit.Load
}

// restart is the rig's rootd after a crash: recovery's first pass, then one sweep and the runs it starts.
func (g *gitRig) restart() {
	g.s.cfg.SealCrash = nil
	g.s.reconcileStart()
	g.s.sweep()
	g.wait()
}

// #351 TestRecovery: before rootd listens, stale pending and approved rows expire, an executing row with a RESULT
// takes its state (an indeterminate one with its one re-offer), one with no INTENT ends refused BUSY and one with an
// INTENT alone waits for the sweep. After READY=1 and every 60 s the sweep sends each approved row inside its window,
// but no batch row or member, to the runner, and each executing row to its executor's Reconcile: found is executed,
// nothing found twice indeterminate, a broker down leaves it executing. The first sweep waits for agentbox-git, up to
// 10 min. At each crash point the restart settles the row as the gate does, with no second effect; every move to
// indeterminate sends one alert naming agentbox op resolve.
func TestRecovery(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	n := 0
	comment := func() (string, map[string]any) { // each in a task of its own, so no cap stops one
		n++
		args := map[string]any{"remote": "origin", "number": 7, "body": fmt.Sprint("recovery ", n)}
		d := denialOf(t, "gh.pr.comment", args, g.opIn(g.taskOf(t, "admin:x", 3), "gh.pr.comment", args))
		if d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("comment %d: %s", n, d.JSON())
		}
		return d.ID, args
	}
	reoffers := func(id string) (n int) {
		g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE kind='free' AND json_extract(op, '$.bound.marker')=?`, id).Scan(&n)
		return n
	}
	resolveAlerts := func(id string) (n int) { // each move queues its alert in its own transaction (#351)
		for _, a := range queued(t, g.s.db) {
			if strings.Contains(a, "agentbox op resolve --id "+id+" ") {
				n++
			}
		}
		return n
	}
	notFound := func(m map[string]any) (map[string]any, error) {
		if m["call"] == "reconcile" {
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}

	// before rootd listens
	stalePending, _ := comment()
	staleApproved, _ := comment()
	moveTo(t, g.s.db, staleApproved, "approved")
	g.age(t, 16*time.Minute, `id IN (?, ?)`, stalePending, staleApproved)
	noIntent, _ := comment()
	moveTo(t, g.s.db, noIntent, "executing")
	withResult, _ := comment()
	moveTo(t, g.s.db, withResult, "executing")
	indet, _ := comment()
	moveTo(t, g.s.db, indet, "executing")
	intentOnly, _ := comment()
	moveTo(t, g.s.db, intentOnly, "executing")
	for _, id := range []string{withResult, indet, intentOnly} {
		if err := g.s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "gh.pr.comment", "origin": "gate", "args": map[string]any{"remote": "origin",
			"number": 7, "body": ops.Hashed("x")}, "ts": time.Now().UnixMilli()}); err != nil {
			t.Fatal(err)
		}
	}
	g.s.audit(map[string]any{"type": "RESULT", "opId": withResult, "status": "failed", "errorCode": "EFFECT_FAILED"})
	g.s.audit(map[string]any{"type": "RESULT", "opId": indet, "status": "indeterminate", "errorCode": "INDETERMINATE"})
	calls := len(g.calls)
	g.s.reconcileStart()
	for id, want := range map[string]string{stalePending: "ask expired ASK_EXPIRED -", staleApproved: "ask expired STALE:approval_expired -",
		noIntent: "ask refused BUSY -", withResult: "ask failed  -", indet: "ask indeterminate  -", intentOnly: "ask executing  plain"} {
		if got := g.rowKind(id); got != want {
			t.Errorf("before listen, %s: %q, want %q", id, got, want)
		}
	}
	if len(g.calls) != calls || reoffers(indet) != 1 || resolveAlerts(indet) != 1 || g.rowKind(g.nextOf(indet)) != "free pending  plain" {
		t.Errorf("before listen: %d agentbox-git calls, %d re-offers and %d alerts of the indeterminate row", len(g.calls)-calls, reoffers(indet), resolveAlerts(indet))
	}

	// the sweep: the INTENT-only row is reconciled, found; then a broker down leaves a row executing, and nothing found
	// twice is indeterminate, with one re-offer and one alert
	g.s.sweep()
	down, _ := comment()
	moveTo(t, g.s.db, down, "executing")
	g.s.audit(map[string]any{"type": "INTENT", "opId": down, "name": "gh.pr.comment", "origin": "gate", "args": map[string]any{"remote": "origin", "number": 7,
		"body": ops.Hashed("x")}, "ts": time.Now().UnixMilli()})
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "reconcile" {
			return nil, errors.New("svc-git.sock: connection refused")
		}
		return g.fakeGit(m)
	}
	g.s.sweep()
	if g.rowKind(intentOnly) != "ask executed  -" || g.rowKind(down) != "ask executing  plain" || g.execs() != 0 {
		t.Errorf("a sweep: found %q, broker down %q, %d execs", g.rowKind(intentOnly), g.rowKind(down), g.execs())
	}
	g.gitFn = notFound
	g.s.sweep()
	if g.rowKind(down) != "ask indeterminate INDETERMINATE -" || reoffers(down) != 1 || resolveAlerts(down) != 1 {
		t.Errorf("nothing found twice: %q, %d re-offers, %d alerts", g.rowKind(down), reoffers(down), resolveAlerts(down))
	}
	g.s.sweep()
	if reoffers(down) != 1 || resolveAlerts(down) != 1 {
		t.Errorf("a second sweep: %d re-offers, %d alerts", reoffers(down), resolveAlerts(down))
	}
	g.gitFn = g.fakeGit

	// a move whose re-offer can't be made yet, an audit head or the re-offer's insert failing once, leaves the row
	// executing with its body; the next sweep moves it with its one re-offer, which keeps the body, and its one alert
	q := g.s.auditQ
	for _, fail := range []string{"audit head", "insert"} {
		id, args := comment()
		moveTo(t, g.s.db, id, "executing")
		g.s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "gh.pr.comment", "origin": "gate", "args": map[string]any{"remote": "origin", "number": 7,
			"body": ops.Hashed("x")}, "ts": time.Now().UnixMilli()})
		g.s.audit(map[string]any{"type": "RESULT", "opId": id, "status": "indeterminate", "errorCode": "INDETERMINATE"})
		if fail == "insert" {
			g.s.db.Exec(`CREATE TRIGGER no_reoffer BEFORE INSERT ON pending WHEN NEW.kind = 'free' BEGIN SELECT RAISE(ABORT, 'disk I/O error'); END`)
		} else {
			g.s.auditQ = func(r map[string]any) (map[string]any, error) {
				if r["type"] == "audit.head" {
					return map[string]any{"ok": false, "code": "UNAVAILABLE"}, nil
				}
				return q(r)
			}
		}
		g.s.sweep()
		if g.rowKind(id) != "ask executing  plain" || reoffers(id) != 0 || resolveAlerts(id) != 0 {
			t.Errorf("a re-offer whose %s fails: %q, %d re-offers, %d alerts", fail, g.rowKind(id), reoffers(id), resolveAlerts(id))
		}
		g.s.auditQ = q
		g.s.db.Exec(`DROP TRIGGER IF EXISTS no_reoffer`)
		g.s.sweep()
		var text string
		g.s.db.QueryRow(`SELECT coalesce(plaintext, '') FROM pending WHERE id=?`, g.nextOf(id)).Scan(&text)
		if g.rowKind(id) != "ask indeterminate  -" || reoffers(id) != 1 || resolveAlerts(id) != 1 || !strings.Contains(text, args["body"].(string)) {
			t.Errorf("the sweep after a failed %s: %q, %d re-offers, %d alerts, its text %q", fail, g.rowKind(id), reoffers(id), resolveAlerts(id), text)
		}
	}

	// approved rows: one inside its window goes to the runner once; a batch member, a batch row and one past its window
	// stay as they are
	inside, _ := comment()
	moveTo(t, g.s.db, inside, "approved")
	member, _ := comment()
	g.s.db.Exec(`UPDATE pending SET batch=?, batch_idx=0 WHERE id=?`, ids.New(ids.Pending), member)
	moveTo(t, g.s.db, member, "approved")
	batchRow(t, g, g.task, 2)
	var batch string
	g.s.db.QueryRow(`SELECT id FROM pending WHERE json_extract(op, '$.name')='ask.batch'`).Scan(&batch)
	moveTo(t, g.s.db, batch, "approved")
	g.s.sweep()
	g.wait()
	g.s.sweep()
	g.wait()
	if g.rowKind(inside) != "ask executed  -" || g.intents(inside) != 1 || g.execs() != 1 || g.rowKind(member) != "ask approved  plain" ||
		!strings.HasPrefix(g.rowKind(batch), "ask approved ") {
		t.Errorf("approved rows: inside %q (%d INTENTs, %d execs), member %q, batch %q", g.rowKind(inside), g.intents(inside), g.execs(), g.rowKind(member),
			g.rowKind(batch))
	}

	// the crash points, each then a restart
	execs := g.execs()
	id, _ := comment()
	fired := g.crashAt("pending.approved")
	done := make(chan reply, 1)
	go func() { // the approval's commit, then the crash before its runner
		defer close(done)
		g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: g.sign(t, g.key, id, approval.Namespace)}, "boxadmin:admin")
	}()
	<-done
	if !fired() || g.rowKind(id) != "ask approved  plain" {
		t.Fatalf("pending.approved: fired %v, %q", fired(), g.rowKind(id))
	}
	g.restart()
	if g.rowKind(id) != "ask executed  -" || g.intents(id) != 1 || g.execs() != execs+1 {
		t.Errorf("after pending.approved: %q, %d INTENTs, %d execs", g.rowKind(id), g.intents(id), g.execs()-execs)
	}
	for _, c := range []struct {
		point, state string
		git          func(map[string]any) (map[string]any, error)
		intents      int
		execs        int
		reoffered    bool
	}{
		{"pending.claimed", "ask refused BUSY -", g.fakeGit, 0, 0, false},
		// nothing ran, so nothing is found: indeterminate, with its re-offer
		{"pending.intent", "ask indeterminate INDETERMINATE -", notFound, 1, 0, true},
		// the effect ran and agentbox-git kept its outcome: executed
		{"pending.effect", "ask executed  -", g.fakeGit, 1, 1, false},
	} {
		execs := g.execs()
		id, _ := comment()
		fired := g.crashAt(c.point)
		g.approveOnly(t, g.key, id)
		g.wait()
		if !fired() {
			t.Fatalf("%s never fired", c.point)
		}
		g.gitFn = c.git
		g.restart()
		g.gitFn = g.fakeGit
		if g.rowKind(id) != c.state || g.intents(id) != c.intents || g.execs() != execs+c.execs || (reoffers(id) == 1) != c.reoffered ||
			resolveAlerts(id) != map[bool]int{true: 1}[c.reoffered] {
			t.Errorf("after %s: %q, %d INTENTs, %d execs, %d re-offers, %d alerts", c.point, g.rowKind(id), g.intents(id), g.execs()-execs, reoffers(id),
				resolveAlerts(id))
		}
	}
	// pending.verdict: the reconcile's verdict and its RESULT, then the crash before the move: the restart moves the row
	// with exactly one re-offer
	id, _ = comment()
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" {
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 502"}, nil
		}
		return notFound(m)
	}
	fired = g.crashAt("pending.verdict")
	g.approveOnly(t, g.key, id)
	g.wait()
	if !fired() || g.rowKind(id) != "ask executing INDETERMINATE plain" || reoffers(id) != 0 || !strings.Contains(g.record("RESULT", id), `"indeterminate"`) {
		t.Fatalf("pending.verdict: fired %v, %q, %d re-offers, RESULT %s", fired(), g.rowKind(id), reoffers(id), g.record("RESULT", id))
	}
	g.restart()
	g.s.sweep()
	if g.rowKind(id) != "ask indeterminate INDETERMINATE -" || reoffers(id) != 1 || resolveAlerts(id) != 1 {
		t.Errorf("after pending.verdict: %q, %d re-offers, %d alerts", g.rowKind(id), reoffers(id), resolveAlerts(id))
	}
	g.gitFn = g.fakeGit

	// the first sweep waits for agentbox-git, then sweeps every sweepEvery
	every, wait, poll := sweepEvery, gitWait, gitPoll
	sweepEvery, gitWait, gitPoll = 20*time.Millisecond, time.Minute, 5*time.Millisecond
	t.Cleanup(func() { sweepEvery, gitWait, gitPoll = every, wait, poll })
	late, _ := comment()
	moveTo(t, g.s.db, late, "approved")
	var up atomic.Bool
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if !up.Load() {
			return nil, errors.New("svc-git.sock: no such file")
		}
		return g.fakeGit(m)
	}
	ctx, cancel := context.WithCancel(context.Background())
	looped := make(chan struct{})
	go func() { g.s.sweepLoop(ctx); close(looped) }()
	time.Sleep(100 * time.Millisecond)
	if g.rowKind(late) != "ask approved  plain" {
		t.Errorf("a sweep before agentbox-git answers: %q", g.rowKind(late))
	}
	up.Store(true)
	for i := 0; i < 500 && g.rowKind(late) != "ask executed  -"; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if g.rowKind(late) != "ask executed  -" {
		t.Errorf("the first sweep once agentbox-git answers: %q", g.rowKind(late))
	}
	cancel()
	<-looped
	g.wait()
}

// #351 TestPendingModel: 2,000 seeded runs, each one task's random walk through the pending state machine against a
// rootd with the real auditd: submits of two writes, approvals (some that crash at one of the five points), denials,
// taint moves, expiry, the task's end, agentbox-git's effect and reconcile outcomes, restarts and op.resolve. After
// every step: at most one open row per match key; each row's effect at most once, and only after its ACKed INTENT;
// texts only in an open row; each next names a free row of the same task and key, which no other row names; asks_used
// counts the kind ask rows alone; a row agrees with its RESULT; and after a restart with agentbox-git answering, no row
// is approved inside its window or executing. The runs go on 8 rigs at once; AGENTBOX_MODEL_RUNS sets their number.
func TestPendingModel(t *testing.T) { modelTest(t, pendingRuns, false) }

// #358 TestBatchModel: TestPendingModel's walk over 1,000 seeded runs, with ask.batch push+pr batches beside the
// singles, a third of its steps a batch's own: one submitted, approved under agentbox-approve-batch-v1 (some that crash at
// one of the six points, batch.next among them) or denied with a strike list or all. After every step, besides the
// model's checks: a member's effect ran only once every earlier member was executed; a final batch row has no open
// member, and is executed if every member is, else the first member that isn't in its state and reason (refused for
// an expired or denied one, failed INDETERMINATE for an indeterminate one); asks_used counts each batch once.
func TestBatchModel(t *testing.T) { modelTest(t, batchRuns, true) }

// pendingRuns and batchRuns are the model tests' walks; the race detector's run takes fewer (race_test.go).
var pendingRuns, batchRuns = 2000, 1000

// modelTest runs runs seeded walks (AGENTBOX_MODEL_RUNS sets their number), with batches or not, on 8 rigs at once.
// Each rig takes 25 runs, and the next 200 go to 8 fresh rigs: a restart's recovery reads every row of its rig's
// rootd.db, so on rigs that took every run, each run took longer than the one before (#618).
func modelTest(t *testing.T, runs int, batches bool) {
	if n, err := strconv.Atoi(os.Getenv("AGENTBOX_MODEL_RUNS")); err == nil {
		runs = n
	}
	const rigs, each = 8, 25
	reached := map[string]int{} // what the walks reached, so a change that stops reaching a state shows in -v
	for lo := 0; lo < runs && !t.Failed(); lo += rigs * each {
		hi := min(lo+rigs*each, runs)
		t.Run(fmt.Sprintf("seeds %d-%d", lo, hi-1), func(t *testing.T) {
			gs := make([]*gitRig, rigs)
			for i := range gs { // made here: newGitRig sets the package's waits, and restores them when the subtest ends
				gs[i] = newGitRig(t)
				gs[i].budgets(t, "ask.agent_24h = 1000000\nask.agent_ops_24h = 1000000\n") // every run's task is claude's
			}
			var wg sync.WaitGroup
			for i, g := range gs {
				wg.Go(func() {
					for seed := uint64(lo + i); seed < uint64(hi) && !t.Failed(); seed += rigs {
						modelRun(t, g, seed, batches)
					}
				})
			}
			wg.Wait()
			for _, g := range gs {
				rs, err := g.s.db.Query(`SELECT kind || ' ' || state || ' ' || coalesce(reason, '') || CASE WHEN next IS NULL THEN '' ELSE ' next' END,
					count(*) FROM pending GROUP BY 1`)
				if err != nil {
					t.Fatal(err)
				}
				for rs.Next() {
					var k string
					var n int
					rs.Scan(&k, &n)
					reached[k] += n
				}
				rs.Close()
			}
		})
	}
	var states []string
	for _, k := range slices.Sorted(maps.Keys(reached)) {
		states = append(states, fmt.Sprintf("%s: %d", k, reached[k]))
	}
	t.Logf("%d runs reached %s", runs, strings.Join(states, "; "))
}

// modelRow is one pending row as the model checks it: batch is a member's batch row, and isBatch marks a batch row.
type modelRow struct {
	id, kind, state, reason, key, next, batch string
	plain, isBatch                            bool
	created, exp, approved, idx               int64
}

// modelRun is TestPendingModel's run seed on rig g, in a task of its own, and TestBatchModel's with batches.
func modelRun(t *testing.T, g *gitRig, seed uint64, batches bool) {
	rng := rand.New(rand.NewPCG(seed, 351))
	var mu sync.Mutex
	execs := map[string]int{}
	execMode, reconMode := "ok", "found"
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		mu.Lock()
		em, rm := execMode, reconMode
		mu.Unlock()
		switch m["call"] {
		case "exec":
			id := str(m, "id")
			if intent, _, err := g.s.opState(id); err != nil || !intent {
				t.Errorf("seed %d: %s ran with no INTENT (%v)", seed, id, err)
			}
			mu.Lock()
			execs[id]++
			mu.Unlock()
			var batch string
			var idx, before int
			if g.s.db.QueryRow(`SELECT coalesce(batch, ''), coalesce(batch_idx, 0) FROM pending WHERE id=?`, id).Scan(&batch, &idx); batch != "" {
				g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE batch=? AND batch_idx < ? AND state != 'executed'`, batch, idx).Scan(&before)
				if before != 0 {
					t.Errorf("seed %d: member %d of batch %s ran before %d earlier members were executed", seed, idx, batch, before)
				}
			}
			switch em {
			case "failed":
				return map[string]any{"ok": false, "what": "other", "detail": "POST: 422"}, nil
			case "unknown":
				return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 502"}, nil
			case "lost":
				return nil, errors.New("connection reset by peer")
			}
		case "reconcile":
			switch rm {
			case "notfound":
				return map[string]any{"ok": true, "found": false}, nil
			case "down":
				return nil, errors.New("svc-git.sock: connection refused")
			}
		}
		return g.fakeGit(m)
	}
	task := ids.New(ids.Task)
	if _, err := g.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,'claude',70001,'["human:boxadmin","agent:claude"]','admin:x',?,?,?,10)`, task, ids.New(ids.Trace), time.Now().Add(time.Hour).UnixMilli(),
		time.Now().UnixMilli()); err != nil {
		t.Errorf("seed %d: %v", seed, err)
		return
	}
	rowsOf := func() []modelRow {
		rs, err := g.s.db.Query(`SELECT id, kind, state, coalesce(reason, ''), match_key, coalesce(next, ''), coalesce(batch, ''),
			json_extract(op, '$.name') = 'ask.batch', plaintext IS NOT NULL, created_at, expires_at, coalesce(approved_at, 0), coalesce(batch_idx, 0)
			FROM pending WHERE task=? ORDER BY created_at, batch_idx, id`, task)
		if err != nil {
			t.Errorf("seed %d: %v", seed, err)
			return nil
		}
		defer rs.Close()
		var out []modelRow
		for rs.Next() {
			var r modelRow
			rs.Scan(&r.id, &r.kind, &r.state, &r.reason, &r.key, &r.next, &r.batch, &r.isBatch, &r.plain, &r.created, &r.exp, &r.approved, &r.idx)
			out = append(out, r)
		}
		return out
	}
	shown := func(r modelRow) string {
		st, _ := effState(r.state, "", r.exp, r.approved, g.s.clock().UnixMilli())
		return st
	}
	pick := func(want func(modelRow) bool) (modelRow, bool) {
		var c []modelRow
		for _, r := range rowsOf() {
			if want(r) {
				c = append(c, r)
			}
		}
		if len(c) == 0 {
			return modelRow{}, false
		}
		return c[rng.IntN(len(c))], true
	}
	var steps []string // for a failure's message
	crashed, restarted := false, false
	check := func() {
		rs := rowsOf()
		open, named, asks, byID := map[string]int{}, map[string]int{}, 0, map[string]modelRow{}
		for _, r := range rs {
			byID[r.id] = r
		}
		for _, r := range rs {
			st := shown(r)
			if r.kind != "run" && openState(st) {
				open[r.key]++
			}
			if r.kind == "ask" && r.batch == "" { // a batch is one ask
				asks++
			}
			mu.Lock()
			ran := execs[r.id]
			mu.Unlock()
			if r.plain != openState(r.state) || ran > 1 {
				t.Errorf("seed %d %v: %s %s holds texts %v, ran %d times", seed, steps, r.id, r.state, r.plain, ran)
			}
			if r.next != "" {
				nx, ok := byID[r.next]
				named[r.next]++
				if !ok || nx.kind != "free" || nx.key != r.key || nx.created < r.created {
					t.Errorf("seed %d %v: %s's next %s is %+v", seed, steps, r.id, r.next, nx)
				}
			}
			_, status, err := g.s.opState(r.id)
			agrees := err == nil
			switch status {
			case "executed":
				agrees = agrees && (r.state == "executed" || crashed && r.state == "executing")
			case "failed":
				agrees = agrees && (r.state == "failed" || r.state == "refused" || crashed && r.state == "executing")
			case "indeterminate":
				agrees = agrees && (r.state == "indeterminate" || r.state == "executed" || r.state == "failed" || crashed && r.state == "executing")
			}
			if !agrees {
				t.Errorf("seed %d %v: %s is %s, its RESULT %q (%v)", seed, steps, r.id, r.state, status, err)
			}
			if restarted && !crashed && reconMode != "down" && (st == "approved" || r.state == "executing") {
				t.Errorf("seed %d %v: %s is %s after a restart", seed, steps, r.id, r.state)
			}
		}
		for k, n := range open {
			if n > 1 {
				t.Errorf("seed %d %v: %d open rows of key %s", seed, steps, n, k)
			}
		}
		for id, n := range named {
			if n != 1 {
				t.Errorf("seed %d %v: %d rows name %s as next", seed, steps, n, id)
			}
		}
		var used int
		g.s.db.QueryRow(`SELECT asks_used FROM task_registry WHERE task=?`, task).Scan(&used)
		if used != asks {
			t.Errorf("seed %d %v: asks_used %d for %d ask rows", seed, steps, used, asks)
		}
		// a final batch row: no open member, nothing run past the first member not executed, and the batch as that member
		for _, b := range rs {
			if !b.isBatch || openState(b.state) {
				continue
			}
			var ms []modelRow
			for _, r := range rs {
				if r.batch == b.id {
					ms = append(ms, r)
				}
			}
			stop := slices.IndexFunc(ms, func(r modelRow) bool { return r.state != "executed" })
			for i, m := range ms {
				mu.Lock()
				ran := execs[m.id]
				mu.Unlock()
				if openState(m.state) || stop >= 0 && i > stop && ran > 0 {
					t.Errorf("seed %d %v: batch %s is %s, its member %d %s and ran %d times", seed, steps, b.id, b.state, i, m.state, ran)
				}
			}
			ok := true
			switch {
			case stop < 0:
				ok = b.state == "executed"
			case b.state == "denied" || b.state == "expired": // at its claim, or by a human, a revocation or the task's end: every member with it
				ok = !slices.ContainsFunc(ms, func(r modelRow) bool { return r.state != b.state })
			case ms[stop].state == "indeterminate":
				ok = b.state == "failed" && b.reason == ops.Indeterminate.String()
			default:
				f := ms[stop]
				ok = b.reason == f.reason && (b.state == f.state || b.state == "refused" && (f.state == "expired" || f.state == "denied"))
			}
			if !ok || len(ms) != 2 {
				t.Errorf("seed %d %v: batch %s is %s %s, its members %+v", seed, steps, b.id, b.state, b.reason, ms)
			}
		}
	}
	for step, n := 0, 3+rng.IntN(10); step < n; step++ {
		restarted = false
		if batches && rng.IntN(3) == 0 { // a batch's own step
			switch a := rng.IntN(100); {
			case a < 40:
				ref, body := fmt.Sprint("refs/heads/agent/claude/b", rng.IntN(2)), fmt.Sprint("model pr ", rng.IntN(2))
				g.batchIn(task, "push+pr", []any{bpush("origin", ref, oidA), bpr("origin", ref, "main", body)})
				steps = append(steps, "batch "+ref+" "+body)
			case a < 80:
				r, ok := pick(func(r modelRow) bool { return r.isBatch && shown(r) == "pending" })
				if !ok {
					continue
				}
				point, fired := "", func() bool { return false }
				if rng.IntN(3) == 0 {
					point = []string{"pending.approved", "pending.claimed", "pending.intent", "pending.effect", "pending.verdict", "batch.next"}[rng.IntN(6)]
					fired = g.crashAt(point)
				}
				done := make(chan struct{})
				go func() { // a crash at pending.approved ends this goroutine
					defer close(done)
					g.approveBatchOnly(t, g.key, r.id)
				}()
				<-done
				g.wait()
				crashed = crashed || fired()
				g.s.cfg.SealCrash = nil
				steps = append(steps, "approve batch "+point)
			default:
				r, ok := pick(func(r modelRow) bool { return r.isBatch && (r.state == "pending" || r.state == "approved") })
				if !ok {
					continue
				}
				var strike []int64
				all := rng.IntN(3) == 0
				for _, k := range rng.Perm(2)[:1+rng.IntN(2)] {
					if !all {
						strike = append(strike, int64(k))
					}
				}
				g.s.pendingAdmin(request{Op: "pending.deny", ID: r.id, Strike: strike, All: all}, "boxadmin:admin")
				steps = append(steps, fmt.Sprint("deny batch ", strike, " ", all))
			}
			check()
			continue
		}
		switch a := rng.IntN(100); {
		case a < 25:
			body := fmt.Sprint("model ", rng.IntN(2))
			g.opIn(task, "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": body})
			steps = append(steps, "submit "+body)
		case a < 50:
			r, ok := pick(func(r modelRow) bool { return shown(r) == "pending" })
			if !ok {
				continue
			}
			point, fired := "", func() bool { return false }
			if rng.IntN(3) == 0 {
				point = []string{"pending.approved", "pending.claimed", "pending.intent", "pending.effect", "pending.verdict"}[rng.IntN(5)]
				fired = g.crashAt(point)
			}
			done := make(chan struct{})
			go func() { // a crash at pending.approved ends this goroutine
				defer close(done)
				g.approveOnly(t, g.key, r.id)
			}()
			<-done
			g.wait()
			crashed = crashed || fired()
			g.s.cfg.SealCrash = nil // a point the run didn't reach is disarmed
			steps = append(steps, "approve "+point)
		case a < 55:
			if r, ok := pick(func(r modelRow) bool { return r.state == "pending" || r.state == "approved" }); ok {
				g.s.pendingAdmin(request{Op: "pending.deny", ID: r.id}, "boxadmin:admin")
				steps = append(steps, "deny")
			}
		case a < 65:
			sub := git.RefSubject("claude", "app", fmt.Sprintf("refs/heads/agent/claude/m%d-%d", seed, step))
			g.s.audit(map[string]any{"type": "SUBJECT_ADD", "task": "task:" + task, "subject": sub})
			g.s.audit(map[string]any{"type": "TAINT", "subject": sub, "source": "connect:example.com:443"})
			steps = append(steps, "taint")
		case a < 70:
			g.age(t, 16*time.Minute, `task=?`, task)
			steps = append(steps, "expire")
		case a < 73:
			reason := []string{"completed", "failed"}[rng.IntN(2)]
			g.s.tasks.end(task, "claude", reason, false)
			steps = append(steps, "end "+reason)
		case a < 83:
			mu.Lock()
			execMode = []string{"ok", "ok", "failed", "unknown", "lost"}[rng.IntN(5)]
			reconMode = []string{"found", "notfound", "notfound", "down"}[rng.IntN(4)]
			steps = append(steps, "git "+execMode+"/"+reconMode)
			mu.Unlock()
		case a < 93:
			mu.Lock()
			if reconMode == "down" && rng.IntN(2) == 0 {
				reconMode = "found"
			}
			mu.Unlock()
			g.restart()
			crashed, restarted = false, true
			steps = append(steps, "restart")
		default:
			if r, ok := pick(func(r modelRow) bool { return r.state == "indeterminate" }); ok {
				outcome := []string{"executed", "failed"}[rng.IntN(2)]
				b, _ := json.Marshal(map[string]any{"id": r.id, "outcome": outcome})
				g.s.pendingAdmin(request{Op: "op.resolve", Args: b}, "boxadmin:admin")
				steps = append(steps, "resolve "+outcome)
			}
		}
		check()
	}
}
