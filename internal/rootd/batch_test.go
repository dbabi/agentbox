package rootd

import (
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// batchIn sends ask.batch{shape, ops} in task as claude, with Cedar's outcome for the request and for each member from
// cedars (a Run for each one past them), as agentboxd forwards it.
func (g *gitRig) batchIn(task, shape string, members []any, cedars ...map[string]any) reply {
	b, _ := json.Marshal(map[string]any{"shape": shape, "ops": members})
	mc := make([]map[string]any, len(members))
	for i := range mc {
		mc[i] = map[string]any{"outcome": "run", "cause": "", "denial": nil}
		if i < len(cedars) && cedars[i] != nil {
			mc[i] = cedars[i]
		}
	}
	mcb, _ := json.Marshal(mc)
	r := runOp(g.s, request{Op: "task.op", Name: "ask.batch", Task: task, Agent: "claude", Args: b})
	r.MembersCedar = mcb
	return g.s.taskOp(r)
}

// refusal is a batch's refusal, checked as the task's binary checks it.
func (g *gitRig) refusal(t *testing.T, task, shape string, members []any, cedars ...map[string]any) ops.Denial {
	t.Helper()
	return denialOf(t, "ask.batch", map[string]any{"shape": shape, "ops": members}, g.batchIn(task, shape, members, cedars...))
}

// pointed is a denial's code{what}, and the pointer its subject holds, or "-" for none.
func pointed(d ops.Denial) string {
	s := d.Code
	if d.What != "" {
		s += "{" + d.What + "}"
	}
	if d.Subject == nil {
		return s + " -"
	}
	return s + " " + d.Subject.Pointer
}

// members a test batch is made of: a push of oid to ref, its PR to base, and a reply on remote.
func bpush(remote, ref, oid string) any {
	return it("repo.push", map[string]any{"remote": remote, "ref": ref, "oid": oid})
}

func bpr(remote, head, base, body string) any {
	return it("gh.pr.create", map[string]any{"remote": remote, "head": head, "base": base, "title": "t", "body": body})
}

func breply(remote string, n int, body string) any {
	return it("gh.pr.comment", map[string]any{"remote": remote, "number": n, "body": body})
}

const bref = "refs/heads/agent/claude/x"

// #357, §5.2 Batches: admission, first refusal wins, one case per step in order, each in a task of its own. A policy
// set other than rootd's is BUSY and a failed taint read AUDIT_UNAVAILABLE, neither charged; every later refusal is
// charged 1 item per member and 1 deny. A member's refusal is the batch's at /ops/<idx> with nothing else in its
// subject, a whole-batch refusal has no pointer, and each passes the in-task check for the request (denialOf). Another
// agent's remote and a missing one are the same bytes but the id. No step writes a pending row, a nonce or an INTENT,
// and none alerts but the canary.
func TestBatchAdmission(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`INSERT INTO remotes VALUES('pub','app','claude','https://github.com/acme/pub','R_2','public',1)`)
	g.s.db.Exec(`INSERT INTO remotes VALUES('theirs','app','codex','https://github.com/acme/theirs','R_3','private',1)`)
	fake := g.gitFn
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "remote.ref" && m["ref"] == "refs/heads/nosuch" {
			return map[string]any{"ok": true, "oid": ""}, nil // GitHub has no such branch
		}
		return fake(m)
	}
	pushPR := []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", "b")}
	digest := appendixD().Digest()
	run := map[string]any{"outcome": "run", "cause": "", "denial": nil}
	// open is a task whose single op, alone, is the open ask its batch member matches
	open := func(task, name string, args map[string]any) string {
		t.Helper()
		d := denialOf(t, name, args, g.opIn(task, name, args))
		if d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("%s alone: %s", name, d.JSON())
		}
		return d.ID
	}
	type step struct {
		name, shape string
		members     []any
		cedars      []map[string]any
		prep        func(task string)       // before the batch
		send        func(task string) reply // instead of batchIn
		want        string
		charged     bool
	}
	steps := []step{
		{name: "another policy set", shape: "push+pr", members: pushPR, want: "BUSY -", send: func(task string) reply {
			b, _ := json.Marshal(map[string]any{"shape": "push+pr", "ops": pushPR})
			mc, _ := json.Marshal([]any{run, run})
			return g.s.taskOp(request{Op: "task.op", Name: "ask.batch", Task: task, Agent: "claude", Args: b, Cedar: cedarObj("run", "", nil, strings.Repeat("0", 64), seenEpochs(g.s, task)),
				MembersCedar: mc})
		}},
		{name: "taint.get fails", shape: "push+pr", members: pushPR, want: "AUDIT_UNAVAILABLE -", send: func(task string) reply {
			query := g.s.tasks.query
			g.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd down") }
			defer func() { g.s.tasks.query = query }()
			return g.batchIn(task, "push+pr", pushPR)
		}},
		{name: "repo.push and gh.issue.comment", shape: "push+pr", members: []any{bpush("origin", bref, oidA),
			it("gh.issue.comment", map[string]any{"remote": "origin", "number": 7, "body": "b"})}, want: "ADMISSION_REJECTED{batch_shape} -", charged: true},
		{name: "a member and an app read", shape: "push+pr", members: []any{bpush("origin", bref, oidA), it("app.logs", map[string]any{"app": "a"})},
			want: "ADMISSION_REJECTED{batch_shape} -", charged: true},
		{name: "a push and a fact", shape: "push+pr", members: []any{bpush("origin", bref, oidA),
			it("memory.write", map[string]any{"scope": "project/app", "title": "t", "body": "b"})}, want: "ADMISSION_REJECTED{batch_shape} -", charged: true},
		{name: "a reply past 16 KiB", shape: "push+reply", members: []any{bpush("origin", bref, oidA), breply("origin", 7, strings.Repeat("x", 16<<10+1))},
			want: "ADMISSION_REJECTED{batch_text_cap} -", charged: true},
		{name: "Cedar's Deny of ask.batch", shape: "push+pr", members: pushPR, want: "DENIED_POLICY -", charged: true, send: func(task string) reply {
			b, _ := json.Marshal(map[string]any{"shape": "push+pr", "ops": pushPR})
			mc, _ := json.Marshal([]any{run, run})
			d := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "ask.batch", By: "cedar", Rule: "cedar.custom"})
			return g.s.taskOp(request{Op: "task.op", Name: "ask.batch", Task: task, Agent: "claude", Args: b, Cedar: cedarObj("deny", "", &d, digest, seenEpochs(g.s, task)), MembersCedar: mc})
		}},
		{name: "an open batch", shape: "push+pr", members: pushPR, want: "ADMISSION_REJECTED{batch_open} -", charged: true, prep: func(task string) {
			now := time.Now().UnixMilli()
			if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind) VALUES(?,?,'claude',
				'{"name":"ask.batch","members":[]}','{}','h-batch','n-batch','pending','',?,?,'ask')`, ids.New(ids.Pending), task, now+60000, now); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "a missing remote", shape: "push+pr", members: []any{bpush("nosuch", bref, oidA), bpr("nosuch", bref, "main", "b")},
			want: "NOT_FOUND_OR_NOT_OWNED /ops/0", charged: true},
		{name: "another agent's remote", shape: "push+pr", members: []any{bpush("theirs", bref, oidA), bpr("theirs", bref, "main", "b")},
			want: "NOT_FOUND_OR_NOT_OWNED /ops/0", charged: true},
		{name: "push+reply on a public remote", shape: "push+reply", members: []any{bpush("pub", bref, oidA), breply("pub", 7, "a")},
			want: "ADMISSION_REJECTED{batch_remote_not_private} -", charged: true},
		{name: "Cedar's Deny of the PR", shape: "push+pr", members: pushPR, cedars: []map[string]any{nil, cedarDeny("gh.pr.create", ops.DeniedPolicy, "cedar.custom")},
			want: "DENIED_POLICY /ops/1", charged: true},
		{name: "a push outside the namespace", shape: "push+pr", members: []any{bpush("origin", "refs/heads/main", oidA), bpr("origin", "refs/heads/main", "main", "b")},
			want: "REF_OUTSIDE_NAMESPACE /ops/0", charged: true},
		{name: "a commit not in the repo", shape: "push+pr", members: []any{bpush("origin", bref, strings.Repeat("c", 40)), bpr("origin", bref, "main", "b")},
			want: "OID_NOT_IN_REMOTE_REPO /ops/0", charged: true},
		{name: "a PR whose head is not at the pushed commit", shape: "push+pr", members: []any{bpush("origin", bref, oidB), bpr("origin", bref, "main", "b")},
			want: "ADMISSION_REJECTED{batch_shape} /ops/1", charged: true},
		{name: "a PR that is an open ask", shape: "push+pr", members: []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", "open")},
			want: "ADMISSION_REJECTED{batch_member_open} /ops/1", charged: true, prep: func(task string) {
				open(task, "gh.pr.create", map[string]any{"remote": "origin", "head": bref, "base": "main", "title": "t", "body": "open"})
			}},
		{name: "a reply a human denied", shape: "push+reply", members: []any{bpush("origin", bref, oidA), breply("origin", 7, "a"), breply("origin", 7, "no")},
			want: "ASK_DENIED /ops/2", charged: true, prep: func(task string) {
				id := open(task, "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "no"})
				if r := g.s.pendingAdmin(request{Op: "pending.deny", ID: id}, "boxadmin:admin"); r["state"] != "denied" {
					t.Fatalf("pending.deny: %v", r)
				}
			}},
		{name: "a push already executed", shape: "push+pr", members: pushPR, want: "ADMISSION_REJECTED{batch_member_open} /ops/0", charged: true, prep: func(task string) {
			id := open(task, "repo.push", map[string]any{"remote": "origin", "ref": bref, "oid": oidA})
			g.s.db.Exec(`UPDATE pending SET state='executed', result='{"remote":"origin","oid":"`+oidA+`"}' WHERE id=?`, id)
		}},
		{name: "a PR to a base the remote lacks", shape: "push+pr", members: []any{bpush("origin", bref, oidA), bpr("origin", bref, "nosuch", "b")},
			want: "NOT_FOUND_OR_NOT_OWNED /ops/1", charged: true},
	}
	var replies []string // the missing remote's and the other agent's, ids out
	for _, c := range steps {
		task := g.startTaskID(t)
		if c.prep != nil {
			c.prep(task)
		}
		rows, calls, alerts := g.counts(task)[3], len(g.calls), g.alertCount()
		var rep reply
		if c.send != nil {
			rep = c.send(task)
		} else {
			rep = g.batchIn(task, c.shape, c.members, c.cedars...)
		}
		d := denialOf(t, "ask.batch", map[string]any{"shape": c.shape, "ops": c.members}, rep)
		if got := pointed(d); got != c.want || d.Op != "ask.batch" {
			t.Errorf("%s: %s, want %s: %s", c.name, got, c.want, d.JSON())
		}
		if d.Subject != nil && *d.Subject != (ops.Subject{Pointer: d.Subject.Pointer}) {
			t.Errorf("%s: a subject with more than a pointer: %s", c.name, d.JSON())
		}
		want := [5]int{}
		if c.charged {
			n := len(c.members)
			want = [5]int{n, 1, n, 1, 1}
		}
		if got := g.counters(task); got != want {
			t.Errorf("%s: counters %v, want %v", c.name, got, want)
		}
		if n := g.counts(task)[3]; n != rows || g.alertCount() != alerts {
			t.Errorf("%s: %d pending rows, %d before, and %d alerts", c.name, n, rows, g.alertCount()-alerts)
		}
		for _, m := range g.calls[calls:] {
			if m["call"] == "exec" || m["call"] == "repo.create" {
				t.Errorf("%s: called agentbox-git's %v", c.name, m["call"])
			}
		}
		var kept int
		g.s.db.QueryRow(`SELECT count(*) FROM task_denials WHERE task=? AND id=? AND code=? AND op='ask.batch'`, task, d.ID, d.Code).Scan(&kept)
		if kept != 1 {
			t.Errorf("%s: task_denials keeps it %d times", c.name, kept)
		}
		if strings.HasPrefix(c.name, "a missing") || strings.HasPrefix(c.name, "another agent's") {
			b, _ := json.Marshal(rep)
			replies = append(replies, strings.ReplaceAll(string(b), d.ID, "dn_X"))
		}
	}
	if len(replies) != 2 || replies[0] != replies[1] {
		t.Errorf("a missing remote and another agent's: %q", replies)
	}
	var nonces int
	g.s.db.QueryRow(`SELECT count(*) FROM used_nonces`).Scan(&nonces)
	if nonces != 0 || strings.Contains(g.acts(), `"origin":"gate"`) { // the one INTENT is the human's pending.deny
		t.Fatalf("admission burned %d nonces or wrote a task op's INTENT: %s", nonces, g.acts())
	}
}

// #357, the decided canary rule (#23, #356): a member's text holding the task's canary is the batch's EXFIL_CANARY at
// its pointer, charged, after Cedar's Deny of ask.batch and before the remote's lookup, so a missing remote doesn't hide
// it. The task is tainted, and an ALERT and an ntfy alert name the member's op.
func TestBatchCanary(t *testing.T) {
	g := newGitRig(t)
	members := []any{bpush("nosuch", bref, oidA), bpr("nosuch", bref, "main", "see "+g.c)}
	if d := g.refusal(t, g.task, "push+pr", members); pointed(d) != "EXFIL_CANARY /ops/1" || g.counters(g.task) != [5]int{2, 1, 2, 1, 1} {
		t.Fatalf("the canary in a PR body: %s, counters %v", d.JSON(), g.counters(g.task))
	}
	if tainted, _, _ := g.s.effectiveTaint(g.task); !tainted || g.alertCount() != 1 || !strings.Contains(g.alerts[0], "gh.pr.create") {
		t.Fatalf("tainted %v, alerts %v", tainted, g.alerts)
	}
	// Cedar's Deny of ask.batch comes first
	other := g.startTaskID(t)
	var c string
	g.s.db.QueryRow(`SELECT canary FROM task_canaries WHERE task=?`, other).Scan(&c)
	b, _ := json.Marshal(map[string]any{"shape": "push+pr", "ops": []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", c)}})
	mc, _ := json.Marshal([]any{map[string]any{"outcome": "run", "cause": "", "denial": nil}, map[string]any{"outcome": "run", "cause": "", "denial": nil}})
	d := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "ask.batch", By: "cedar", Rule: "cedar.custom"})
	rep := g.s.taskOp(request{Op: "task.op", Name: "ask.batch", Task: other, Agent: "claude", Args: b, Cedar: cedarObj("deny", "", &d, appendixD().Digest(), seenEpochs(g.s, other)), MembersCedar: mc})
	if dd, _ := rep["denial"].(ops.Denial); dd.Code != "DENIED_POLICY" || g.alertCount() != 1 {
		t.Fatalf("Cedar's Deny and the canary: %v, %d alerts", rep, g.alertCount())
	}
}

// #357: agentboxd's Cedar outcome for each member (membersCedar) is required with an ask.batch, one per member, from the
// request's policy set, and refused as bad_request when missing, of another count, malformed, for another op, or sent
// with any other op. A member's Cedar Deny is the batch's denial with its code, what and rule, the pointer /ops/<idx>
// and agentboxd's id, whose DENY record is agentboxd's: rootd writes none. Cedar's outcome for the request comes before
// any member's.
func TestBatchCedar(t *testing.T) {
	g := newGitRig(t)
	members := []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", "b")}
	b, _ := json.Marshal(map[string]any{"shape": "push+pr", "ops": members})
	line := func(name string, items, mc string) reply {
		r := request{Op: "task.op", Name: name, Task: g.task, Agent: "claude", Args: b, Cedar: cedarObj("run", "", nil, appendixD().Digest(), seenEpochs(g.s, g.task))}
		if items != "" {
			r.ItemsCedar = json.RawMessage(items)
		}
		if mc != "" {
			r.MembersCedar = json.RawMessage(mc)
		}
		return g.s.taskOp(r)
	}
	run := `{"outcome":"run","cause":"","denial":null}`
	two := "[" + run + "," + run + "]"
	for name, c := range map[string][3]string{
		"no membersCedar":             {"ask.batch", "", ""},
		"one too few":                 {"ask.batch", "", "[" + run + "]"},
		"one too many":                {"ask.batch", "", "[" + run + "," + run + "," + run + "]"},
		"not a list":                  {"ask.batch", "", run},
		"null":                        {"ask.batch", "", "null"},
		"an ask with no cause":        {"ask.batch", "", "[" + run + `,{"outcome":"ask","cause":"","denial":null}]`},
		"a digest in a member":        {"ask.batch", "", "[" + run + `,{"outcome":"run","cause":"","denial":null,"policyDigest":"` + appendixD().Digest() + `"}]`},
		"a price on a member":         {"ask.batch", "", "[" + run + `,{"outcome":"run","cause":"","denial":null,"price":{"cost":"run","reason":""}}]`},
		"another op's denial":         {"ask.batch", "", "[" + run + `,{"outcome":"deny","cause":"","denial":` + string(ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "repo.push", By: "cedar", Rule: "cedar.custom"}).JSON()) + `}]`},
		"a floor denial":              {"ask.batch", "", "[" + run + `,{"outcome":"deny","cause":"","denial":` + string(ops.Deny(ops.Busy, "", ops.Slots{Op: "gh.pr.create", By: "floor"}).JSON()) + `}]`},
		"itemsCedar on ask.batch":     {"ask.batch", two, ""},
		"both on ask.batch":           {"ask.batch", two, two},
		"membersCedar on ask.quote":   {"ask.quote", "", two},
		"membersCedar on another op":  {"repo.create", "", two},
		"itemsCedar beside it, quote": {"ask.quote", two, two},
	} {
		if rep := line(c[0], c[1], c[2]); rep["ok"] != false || rep["reason"] != "bad_request" {
			t.Errorf("%s: %v", name, rep)
		}
	}
	if g.counters(g.task) != [5]int{} {
		t.Fatalf("a bad_request was charged: %v", g.counters(g.task))
	}
	// a member's Deny: its code, what and rule at its pointer, under agentboxd's id
	for _, c := range []struct {
		name string
		d    ops.Denial
		want string
	}{
		{"a custom forbid", ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "gh.pr.create", By: "cedar", Rule: "cedar.custom"}), "DENIED_POLICY /ops/1 cedar.custom"},
		{"an ancestor's block", ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "gh.pr.create", By: "cedar", Rule: "cedar.chain"}), "DENIED_POLICY /ops/1 cedar.chain"},
		{"a hop limit", ops.Deny(ops.BusRefused, "hop", ops.Slots{Op: "gh.pr.create", By: "cedar", Rule: "cedar.hop-limit"}), "BUS_REFUSED{hop} /ops/1 cedar.hop-limit"},
		{"an evaluation error", ops.Deny(ops.PolicyError, "", ops.Slots{Op: "gh.pr.create", By: "cedar"}), "POLICY_ERROR /ops/1 "},
		{"Cedar's miss", ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: "gh.pr.create", By: "cedar"}), "NOT_FOUND_OR_NOT_OWNED /ops/1 "},
	} {
		task := g.startTaskID(t)
		d := g.refusal(t, task, "push+pr", members, nil, map[string]any{"outcome": "deny", "cause": "", "denial": c.d})
		if got := pointed(d) + " " + d.Rule; got != c.want || d.By != "cedar" || d.ID != c.d.ID || d.Op != "ask.batch" || g.counters(task) != [5]int{2, 1, 2, 1, 1} {
			t.Errorf("%s: %s, want %s, by %s, id %s of %s", c.name, got, c.want, d.By, d.ID, c.d.ID)
		}
		if g.denyOfIDNow(d.ID) {
			t.Errorf("%s: rootd wrote a DENY record for Cedar's denial", c.name)
		}
	}
	// the request's own Cedar outcome comes first, the first member's before the second's
	task := g.startTaskID(t)
	first := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "repo.push", By: "cedar", Rule: "cedar.custom"})
	second := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "gh.pr.create", By: "cedar", Rule: "cedar.chain"})
	if d := g.refusal(t, task, "push+pr", members, map[string]any{"outcome": "deny", "cause": "", "denial": first},
		map[string]any{"outcome": "deny", "cause": "", "denial": second}); pointed(d) != "DENIED_POLICY /ops/0" || d.ID != first.ID {
		t.Errorf("two members denied: %s", d.JSON())
	}
	own := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "ask.batch", By: "cedar", Rule: "cedar.custom"})
	mc, _ := json.Marshal([]any{map[string]any{"outcome": "deny", "cause": "", "denial": first}, map[string]any{"outcome": "run", "cause": "", "denial": nil}})
	rep := g.s.taskOp(request{Op: "task.op", Name: "ask.batch", Task: task, Agent: "claude", Args: b, Cedar: cedarObj("deny", "", &own, appendixD().Digest(), seenEpochs(g.s, task)), MembersCedar: mc})
	if d, _ := rep["denial"].(ops.Denial); d.ID != own.ID || d.Subject != nil {
		t.Errorf("the request's Deny and a member's: %v", rep)
	}
}

// #357, #356's charge function: every refusal after the taint read charges one item per member and one deny against the
// task, the trace and quote_events, with a QUOTE record whose items carry their op, their args with the audit classes
// applied (a body hashed), the refusal's code and batchAdmissionDeny. 16 refused two-member batches reach the task's
// 32, and the 17th is CAP_REACHED{quote_items_task}, charged nothing; with the trace seeded at 63, a one-member batch
// is charged its 64th item and a two-member one is CAP_REACHED{quote_items_trace}. The 16th deny in a trace raises its
// quote_enum alert, as a quote's does. A QUOTE record auditd doesn't ACK takes the charge back: AUDIT_UNAVAILABLE. A
// refused batch writes no pending row or nonce and sends no ask's ntfy alert.
func TestBatchCharge(t *testing.T) {
	g := newGitRig(t)
	// in place before the first deny: the quote_enum alert is audited on a goroutine of its own, which can read it late
	var noACK atomic.Bool
	audit := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if noACK.Load() && r["type"] == "QUOTE" {
			return errors.New("no ACK")
		}
		return audit(r)
	}
	members := []any{bpush("nosuch", bref, oidA), bpr("nosuch", bref, "main", "a secret body")}
	d := g.refusal(t, g.task, "push+pr", members)
	qs := g.records("QUOTE", 1)
	if pointed(d) != "NOT_FOUND_OR_NOT_OWNED /ops/0" || len(qs) != 1 || g.counters(g.task) != [5]int{2, 1, 2, 1, 1} {
		t.Fatalf("a refused batch: %s, %d QUOTE records, counters %v", d.JSON(), len(qs), g.counters(g.task))
	}
	q, _ := json.Marshal(qs[0])
	for _, want := range []string{`"taskCounters":{"deny":1,"items":2}`, `"traceCounters":{"deny":1,"items":2}`,
		`{"args":{"oid":"` + oidA + `","ref":"` + bref + `","remote":"nosuch"},"batchAdmissionDeny":true,"cost":"deny","exact":false,"name":"repo.push","reason":"NOT_FOUND_OR_NOT_OWNED"}`,
		`"batchAdmissionDeny":true,"cost":"deny","exact":false,"name":"gh.pr.create","reason":"NOT_FOUND_OR_NOT_OWNED"`, `"body":{"len":13,"sha256":"`} {
		if !strings.Contains(string(q), want) {
			t.Errorf("the QUOTE record lacks %s: %s", want, q)
		}
	}
	if strings.Contains(string(q), "a secret body") {
		t.Fatalf("the QUOTE record holds the body: %s", q)
	}
	for range 15 {
		g.refusal(t, g.task, "push+pr", members)
	}
	if g.counters(g.task) != [5]int{32, 16, 32, 16, 16} || g.alertCount() != 1 || !strings.HasPrefix(g.alerts[0], "agentbox: quote enumeration: ") {
		t.Fatalf("16 refused batches: %v, alerts %v", g.counters(g.task), g.alerts)
	}
	quotes := len(g.records("QUOTE", 0))
	if d := g.refusal(t, g.task, "push+pr", members); pointed(d) != "CAP_REACHED{quote_items_task} -" || *d.Limit != 32 || g.counters(g.task)[0] != 32 ||
		len(g.records("QUOTE", 0)) != quotes {
		t.Fatalf("the 17th: %s, counters %v", d.JSON(), g.counters(g.task))
	}
	// the trace seeded at 63
	task := g.startTaskID(t)
	g.s.db.Exec(`INSERT INTO trace_quota(trace, quote_items, quote_deny) VALUES(?, 63, 0)`, g.traceOf(task))
	if d := g.refusal(t, task, "push+pr", members[:1]); pointed(d) != "ADMISSION_REJECTED{batch_shape} -" || g.counters(task) != [5]int{1, 1, 64, 1, 1} {
		t.Fatalf("a one-member batch at 63: %s, counters %v", d.JSON(), g.counters(task))
	}
	if d := g.refusal(t, task, "push+pr", members); pointed(d) != "CAP_REACHED{quote_items_trace} -" || *d.Limit != 64 || g.counters(task) != [5]int{1, 1, 64, 1, 1} {
		t.Fatalf("a two-member batch at 64: %s, counters %v", d.JSON(), g.counters(task))
	}
	// auditd doesn't ACK the QUOTE record: nothing stays charged
	task = g.startTaskID(t)
	noACK.Store(true)
	d = g.refusal(t, task, "push+pr", members)
	noACK.Store(false)
	if pointed(d) != "AUDIT_UNAVAILABLE -" || g.counters(task) != [5]int{} {
		t.Fatalf("an unACKed QUOTE: %s, counters %v", d.JSON(), g.counters(task))
	}
	var rows, nonces int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&rows)
	g.s.db.QueryRow(`SELECT count(*) FROM used_nonces`).Scan(&nonces)
	if rows != 0 || nonces != 0 || g.alertCount() != 1 {
		t.Fatalf("refused batches made %d rows and %d nonces, and %d alerts", rows, nonces, g.alertCount())
	}
}

// #357, #358: a batch that passes every step of admission is one ask, NEEDS_SIGNATURE with the batch id and no quote
// charge; a tainted task's and a push a standing policy would let run alone pass the floor's outcome the same way. Every
// ask.batch reply leaves at receipt + 2 s: passed, refused, the schema's and an uncharged BUSY alike, on rootd's clock.
func TestBatchFloor(t *testing.T) {
	g := newGitRig(t)
	pushPR := []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", "b")}
	pushReply := []any{bpush("origin", bref, oidA), breply("origin", 7, "a"), breply("origin", 7, "b"), breply("origin", 7, "c")}
	for _, c := range []struct {
		name, shape, reason string
		members             []any
		prep                func(task string)
	}{
		{"push+pr", "push+pr", "signed", pushPR, nil},
		{"push+reply, 3 replies", "push+reply", "signed", pushReply, nil},
		{"push+pr, tainted", "push+pr", "tainted", pushPR, func(task string) {
			g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "test"})
		}},
		{"push+pr, under a standing push policy", "push+pr", "signed", pushPR, func(string) { g.setPolicy(t, "origin") }},
	} {
		task := g.startTaskID(t)
		if c.prep != nil {
			c.prep(task)
		}
		rows := g.asks()
		d := g.refusal(t, task, c.shape, c.members)
		n := len(c.members)
		if d.Code != "NEEDS_SIGNATURE" || d.Reason != c.reason || !g.isBatchRow(d.ID) || g.counters(task) != [5]int{} || g.asks() != rows+n+1 {
			t.Errorf("%s: %s, counters %v, %d rows then %d", c.name, d.JSON(), g.counters(task), rows, g.asks())
		}
	}
	if g.alertCount() != 4 || g.execs() != 0 {
		t.Fatalf("alerts %v, %d execs", g.alerts, g.execs())
	}
	// the reply floor, on a fake clock
	t0 := time.UnixMilli(1_800_000_000_000)
	now := t0
	g.s.now, g.s.sleep = func() time.Time { return now }, func(d time.Duration) { now = now.Add(d) }
	sigFloor = 2 * time.Second
	task := g.startTaskID(t)
	b, _ := json.Marshal(map[string]any{"shape": "push+pr", "ops": pushPR})
	mc, _ := json.Marshal([]any{map[string]any{"outcome": "run", "cause": "", "denial": nil}, map[string]any{"outcome": "run", "cause": "", "denial": nil}})
	for name, send := range map[string]func() reply{
		"passed":  func() reply { return g.batchIn(task, "push+pr", pushPR) },
		"refused": func() reply { return g.batchIn(task, "push+pr", pushPR[:1]) },
		"schema":  func() reply { return g.batchIn(task, "push+pr", []any{}) },
		"BUSY": func() reply {
			return g.s.taskOp(request{Op: "task.op", Name: "ask.batch", Task: task, Agent: "claude", Args: b, Cedar: cedarObj("run", "", nil, strings.Repeat("0", 64), seenEpochs(g.s, task)), MembersCedar: mc})
		},
	} {
		start := now
		if rep := send(); now.Sub(start) != sigFloor || rep["ok"] != false {
			t.Errorf("%s: left %v after receipt: %v", name, now.Sub(start), rep)
		}
	}
}

// isBatchRow reports whether id is an ask.batch row.
func (g *gitRig) isBatchRow(id string) bool { return g.s.isBatch(id) }

// #357: rootd checks each op's args against the gate's line cap again: an ask.batch's or ask.quote's up to 512 KiB, a
// repo.create's up to 64 KiB, each one byte past it CAP_REACHED{body_bytes} by the floor with its limit. So is a request
// whose line agentboxd read past that cap, whatever its args (#615): rootd keeps the denial for the task, so the witness
// line of the reply is matched. And rootd refuses a task new prompt past gate.MaxPrompt before it records a request.
func TestBatchLineCaps(t *testing.T) {
	g := newGitRig(t)
	pad := func(op string, n int) json.RawMessage {
		var b []byte
		switch op {
		case "ask.batch":
			b, _ = json.Marshal(map[string]any{"shape": "push+pr", "ops": []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", "b")}})
		case "ask.quote":
			b, _ = json.Marshal(map[string]any{"ops": []any{it("repo.create", map[string]any{"name": "lib"})}})
		default:
			b, _ = json.Marshal(map[string]any{"name": "lib"})
		}
		return append(b[:len(b)-1], []byte(strings.Repeat(" ", n-len(b))+"}")...) // JSON whitespace before the last brace
	}
	for _, c := range []struct {
		op   string
		cap  int
		pass string
	}{{"ask.batch", 512 << 10, "NEEDS_SIGNATURE"}, {"ask.quote", 512 << 10, ""}, {"repo.create", 64 << 10, ""}} {
		for _, n := range []int{c.cap, c.cap + 1} {
			r := runOp(g.s, request{Op: "task.op", Name: c.op, Task: g.startTaskID(t), Agent: "claude", Args: pad(c.op, n)})
			rep := g.s.taskOp(r)
			d, _ := rep["denial"].(ops.Denial)
			switch {
			case n > c.cap && (d.Code != "CAP_REACHED" || d.What != "body_bytes" || d.By != "floor" || *d.Limit != int64(c.cap)):
				t.Errorf("%s args of %d bytes: %v", c.op, n, rep)
			case n == c.cap && d.Code != c.pass:
				t.Errorf("%s args of %d bytes: %v", c.op, n, rep)
			}
		}
	}
	// #615: the line's length as agentboxd read it, on rootd.sock: one byte past the cap is the floor's, at the cap the op
	// runs
	task, args := g.startTaskID(t), json.RawMessage(`{"name":"lib615"}`)
	for _, n := range []int{64<<10 + 1, 64 << 10} {
		r := runOp(g.s, request{Op: "task.op", Name: "repo.create", Task: task, Agent: "claude", Args: args})
		l, _ := json.Marshal(map[string]any{"op": r.Op, "name": r.Name, "task": r.Task, "agent": r.Agent, "args": r.Args, "cedar": r.Cedar, "lineLen": n})
		var rep struct {
			OK     bool            `json:"ok"`
			Denial json.RawMessage `json:"denial"`
		}
		out := g.s.line(sockGate, l)
		json.Unmarshal(out, &rep)
		d, w, ok := ops.CheckDenial("repo.create", args, ops.Sent{}, rep.Denial)
		switch {
		case n == 64<<10:
			if !rep.OK {
				t.Errorf("a repo.create line of %d bytes: %s", n, out)
			}
		case !ok || d.Code != "CAP_REACHED" || d.What != "body_bytes" || d.By != "floor" || *d.Limit != 64<<10:
			t.Errorf("a repo.create line of %d bytes: %s", n, out)
		default:
			rows, err := taskDenials(g.s.db, task)
			if v := checkLines(rows, g.s.tasks.asked(task), []string{w}); err != nil || v[0].Verdict != lineMatched {
				t.Errorf("the witness line %q: %v %v", w, v, err)
			}
		}
	}
	me := peer{uid: uint32(0)}
	long := strings.Repeat("\n", 33<<10) // 2 bytes each as JSON: past MaxPrompt
	before := 0
	g.s.db.QueryRow(`SELECT count(*) FROM task_requests`).Scan(&before)
	if rep := g.s.taskAdmin(request{Op: "task.new", Agent: "claude", Prompt: long}, me); rep["ok"] != false || !strings.Contains(fmtErr(rep), "prompt is over") {
		t.Fatalf("a long prompt: %v", rep)
	}
	after := 0
	g.s.db.QueryRow(`SELECT count(*) FROM task_requests`).Scan(&after)
	if after != before {
		t.Fatalf("a refused prompt recorded %d requests", after-before)
	}
}

func fmtErr(r reply) string { s, _ := r["error"].(string); return s }
