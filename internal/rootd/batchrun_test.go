package rootd

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/sshsig"
	"agentbox/internal/webauthn"

	"golang.org/x/crypto/ssh"
)

// #358's tests: a batch's rows, its approval, its ordered run and stops, recovery at each crash point, its re-pends
// and its strike-list deny (ARCHITECTURE.md §5.2 Batches).

// batchOf sends ask.batch{shape, members} in task, which must be one NEEDS_SIGNATURE, and returns the batch row's id
// and its members' ids in idx order.
func (g *gitRig) batchOf(t *testing.T, task, shape string, members []any) (string, []string) {
	t.Helper()
	d := g.refusal(t, task, shape, members)
	if d.Code != "NEEDS_SIGNATURE" || !g.s.isBatch(d.ID) {
		t.Fatalf("a %s batch: %s", shape, d.JSON())
	}
	return d.ID, g.membersOf(d.ID)
}

// membersOf is batch id's member ids, in idx order.
func (g *gitRig) membersOf(id string) []string {
	rows, err := g.s.db.Query(`SELECT id FROM pending WHERE batch=? ORDER BY batch_idx`, id)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var m string
		rows.Scan(&m)
		out = append(out, m)
	}
	return out
}

// rowStates is each row's state and reason, as one line.
func (g *gitRig) rowStates(ids ...string) string {
	var out []string
	for _, id := range ids {
		st, reason := g.state(id)
		out = append(out, strings.TrimSpace(st+" "+reason))
	}
	return strings.Join(out, ", ")
}

// approveBatchOnly is k's approval of batch id under agentbox-approve-batch-v1 with no wait for its run.
func (g *gitRig) approveBatchOnly(t *testing.T, k ssh.Signer, id string) reply {
	t.Helper()
	return g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: g.sign(t, k, id, approval.BatchNamespace)}, "boxadmin:admin")
}

// headNamed reports whether h names a durable record: the line at its seq in its segment has its hash.
func (g *gitRig) headNamed(h approval.Head) bool {
	seg, _ := os.ReadFile(filepath.Join(g.dir, audit.SegName(uint64(h.Segment))))
	for _, l := range bytes.Split(seg, []byte("\n")) {
		var r struct {
			Seq int64 `json:"seq"`
		}
		if json.Unmarshal(l, &r) == nil && r.Seq == h.Seq {
			return approval.HashHex(l) == h.Hash
		}
	}
	return false
}

// intentOf is the body of op id's one INTENT, or nil.
func (g *gitRig) intentOf(id string) map[string]any { return g.body("INTENT", id) }

// seq is the chain's seq of op id's record of type typ, or 0.
func (g *gitRig) seq(typ, id string) int64 {
	var r struct{ Seq int64 }
	json.Unmarshal([]byte(g.record(typ, id)), &r)
	return r.Seq
}

var pushPR = []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", "the batch PR")}

// #358 §5.2 Batches Rows: a batch that passes admission is one P per member, bound as if submitted alone (its match key
// is a single's) with batch{id, idx, n} in its H and its own pending id as a gh.* body's marker, and one ask.batch row,
// kind ask with no match key and no text, whose H is the BatchP over the members' h list in order, with the task's and
// the trace's quote counters and an audit head that names a durable record, as every member's does. It uses 1 of the
// task's budget, counts once in asks_created, charges no quote and sends one ntfy alert; the reply is one
// NEEDS_SIGNATURE with the batch id. pending.get shows the batch with each member. The rows' transaction checks the
// caps of one ask of n reviewed ops: a spent budget is ASK_CAP{task_budget} and the agent's ops cap counts n, each a
// refused batch, charged, with no row.
func TestBatchRows(t *testing.T) {
	g := newGitRig(t)
	task := g.startTaskID(t)
	g.s.db.Exec(`UPDATE task_registry SET quote_items=3, quote_deny=1 WHERE task=?`, task)
	members := []any{bpush("origin", bref, oidA), breply("origin", 7, "one"), breply("origin", 7, "two")}
	head, err := g.s.auditHead()
	if err != nil {
		t.Fatal(err)
	}
	id, ms := g.batchOf(t, task, "push+reply", members)
	if c := g.counts(task); c != [4]int{1, 1, 1, 4} || g.counters(task) != [5]int{3, 1, 0, 0, 0} || g.alertCount() != 1 ||
		!strings.Contains(g.alerts[0], "ask.batch by task "+task+" waits for a human: agentbox approve "+id) {
		t.Fatalf("one batch: counts %v, counters %v, alerts %v", c, g.counters(task), g.alerts)
	}
	var op, h, kind, key, plaintext string
	g.s.db.QueryRow(`SELECT op, h, kind, match_key, plaintext FROM pending WHERE id=?`, id).Scan(&op, &h, &kind, &key, &plaintext)
	bp, err := loadBatchP(op, h)
	if err != nil || kind != "ask" || key != "" || plaintext != "{}" || bp.Shape != "push+reply" || bp.Remote != "origin" || bp.Task != task ||
		bp.Agent != "claude" || bp.Trace != g.traceOf(task) || len(bp.Members) != 3 || len(ms) != 3 ||
		bp.Quotes != (approval.Quotes{TaskItems: 3, TaskDeny: 1}) || bp.AuditHead != head || !g.headNamed(bp.AuditHead) {
		t.Fatalf("the batch row: %v, kind %s, key %q, plaintext %q, %+v, members %v", err, kind, key, plaintext, bp, ms)
	}
	other := g.startTaskID(t) // the same reply asked alone: its match key is the member's
	single := denialOf(t, "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "one"},
		g.opIn(other, "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "one"}))
	var singleKey string
	g.s.db.QueryRow(`SELECT match_key FROM pending WHERE id=?`, single.ID).Scan(&singleKey)
	for i, m := range ms {
		p := g.pOf(t, m)
		var mh, mkind, mkey, batch string
		var idx int
		g.s.db.QueryRow(`SELECT h, kind, match_key, batch, batch_idx FROM pending WHERE id=?`, m).Scan(&mh, &mkind, &mkey, &batch, &idx)
		if p.Batch == nil || *p.Batch != (approval.Batch{ID: id, Idx: int64(i), N: 3}) || bp.Members[i] != (approval.Member{Idx: int64(i), Name: p.Name, H: mh}) ||
			mkind != "ask" || batch != id || idx != i || p.Quotes != bp.Quotes || p.AuditHead != bp.AuditHead || p.ExpiresAt != bp.ExpiresAt ||
			p.Nonce == bp.Nonce || p.PolicyDigest != g.s.policyDigest() || mkey == "" {
			t.Errorf("member %d %s: %+v, h %s kind %s batch %s idx %d", i, m, p, mh, mkind, batch, idx)
		}
		if i == 1 && (mkey != singleKey || p.Bound["marker"] != m) {
			t.Errorf("member 1: key %s, the single's %s, marker %v", mkey, singleKey, p.Bound["marker"])
		}
	}
	rep := g.s.pendingGet(id)
	got, _ := rep["members"].([]map[string]any)
	if rep["ok"] != true || rep["p"] != op || rep["h"] != h || len(got) != 3 || got[2]["id"] != ms[2] || got[2]["h"] != bp.Members[2].H {
		t.Fatalf("pending.get: %v", rep)
	}
	if body, _ := got[1]["plaintext"].(map[string]string); body["body"] != "one"+git.Marker(ms[1]) {
		t.Fatalf("pending.get's member 1 text: %v", got[1])
	}
	// the caps, in the rows' transaction: a spent budget, and n reviewed ops in the agent's 24 h
	spent := g.taskOf(t, "admin:x", 0)
	if d := g.refusal(t, spent, "push+pr", pushPR); d.Code != "ASK_CAP" || d.What != "task_budget" || g.counters(spent) != [5]int{2, 1, 2, 1, 1} ||
		g.counts(spent)[3] != 0 {
		t.Fatalf("a spent budget: %s, counters %v", d.JSON(), g.counters(spent))
	}
	g.budgets(t, "ask.agent_ops_24h = 6\n") // 3 reviewed ops in the batch and 1 in the single: 2 left, a push+pr's
	if d := g.refusal(t, g.startTaskID(t), "push+pr", pushPR); d.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("2 ops left for 2: %s", d.JSON())
	}
	if d := g.refusal(t, g.startTaskID(t), "push+pr", pushPR); d.Code != "ASK_CAP" || d.What != "agent_ops_24h" {
		t.Fatalf("0 ops left for 2: %s", d.JSON())
	}
}

// #358 §5.2 Batches Approval: one SSHSIG over the batch's H under agentbox-approve-batch-v1 approves the batch row and
// every member in one BEGIN IMMEDIATE, using n+1 nonces, each member at the h its BatchP lists, with one signer and
// signature. A member alone is batch_member, the batch's H under agentbox-approve-v1 bad_signature, a phone's approval
// and a signer that is no approver's SSH key refused, and member rows other than the BatchP's list, by count or by h,
// approval_stale: each leaves every row pending, uses no nonce and runs nothing.
func TestBatchApprove(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	fresh := func() (string, []string) { return g.batchOf(t, g.startTaskID(t), "push+pr", pushPR) }
	untouched := func(what string, rows ...string) {
		t.Helper()
		var nonces int
		g.s.db.QueryRow(`SELECT count(*) FROM used_nonces`).Scan(&nonces)
		if got := g.rowStates(rows...); got != strings.TrimSuffix(strings.Repeat("pending, ", len(rows)), ", ") || nonces != 0 || g.execs() != 0 {
			t.Errorf("%s: %s, %d nonces, %d execs", what, got, nonces, g.execs())
		}
	}
	id, ms := fresh()
	for _, c := range []struct{ what, id, sig, want string }{
		{"a member alone", ms[0], g.sign(t, g.key, ms[0], approval.Namespace), "batch_member"},
		{"a member alone, under the batch namespace", ms[1], g.sign(t, g.key, ms[1], approval.BatchNamespace), "batch_member"},
		{"the batch's H under agentbox-approve-v1", id, g.sign(t, g.key, id, approval.Namespace), "bad_signature"},
	} {
		if rep := g.s.pendingAdmin(request{Op: "pending.approve", ID: c.id, Sig: c.sig}, "boxadmin:admin"); rep["reason"] != c.want {
			t.Errorf("%s: %v, want %s", c.what, rep, c.want)
		}
	}
	untouched("refused signatures", append([]string{id}, ms...)...)
	h := g.hOf(id)
	for what, rep := range map[string]reply{
		"a phone's":       g.s.approve(id, h, "boxadmin:pk:"+strings.Repeat("a", 64), `{"kind":"webauthn","clientDataJSON":"e30"}`, &pkUse{box: "box", reg: ids.New(ids.Reg)}),
		"an admin's":      g.s.approve(id, h, "boxadmin:admin", sigJSON("x"), nil),
		"a member's, too": g.s.approve(ms[0], g.hOf(ms[0]), "boxadmin:ssh", sigJSON("x"), nil),
	} {
		if want := map[bool]string{true: "batch_member", false: "refused"}[what == "a member's, too"]; rep["reason"] != want {
			t.Errorf("%s approval: %v, want %s", what, rep, want)
		}
	}
	untouched("refused signers", append([]string{id}, ms...)...)
	// member rows the BatchP doesn't list: one gone from the batch, one at another h
	gone, gms := fresh()
	g.s.db.Exec(`UPDATE pending SET batch=NULL, batch_idx=NULL WHERE id=?`, gms[1])
	moved, mms := fresh()
	g.s.db.Exec(`UPDATE pending SET h=? WHERE id=?`, strings.Repeat("e", 64), mms[1])
	for what, b := range map[string]string{"a member gone": gone, "a member at another h": moved} {
		if rep := g.approveBatchOnly(t, g.key, b); rep["reason"] != "approval_stale" || rep["state"] != "pending" {
			t.Errorf("%s: %v", what, rep)
		}
	}
	untouched("stale batches", gone, gms[0], moved, mms[0], mms[1])
	// approved: every row at commit, its n+1 nonces used, one signer and signature; then the run
	release := g.hold(t)
	if rep := g.approveBatchOnly(t, g.key, id); rep["ok"] != true || rep["state"] != "approved" {
		t.Fatalf("the batch's approval: %v", rep)
	}
	var signers, sigs, nonces, approvedAt int
	g.s.db.QueryRow(`SELECT count(DISTINCT signer), count(DISTINCT sig), count(DISTINCT approved_at) FROM pending WHERE (id=? OR batch=?) AND state='approved'`,
		id, id).Scan(&signers, &sigs, &approvedAt)
	g.s.db.QueryRow(`SELECT count(*) FROM used_nonces`).Scan(&nonces)
	if g.rowStates(id, ms[0], ms[1]) != "approved, approved, approved" || signers != 1 || sigs != 1 || approvedAt != 1 || nonces != 3 {
		t.Fatalf("approved: %s, %d signers, %d sigs, %d approved_at, %d nonces", g.rowStates(id, ms[0], ms[1]), signers, sigs, approvedAt, nonces)
	}
	if rep := g.approveBatchOnly(t, g.key, id); rep["reason"] != "approval_stale" {
		t.Fatalf("a second approval: %v", rep)
	}
	release()
	g.wait()
	if got := g.rowStates(id, ms[0], ms[1]); got != "executed, executed, executed" || g.execs() != 2 {
		t.Fatalf("the run: %s, %d execs", got, g.execs())
	}
}

// #358 §5.2 Batches Execution, the happy path: the batch row is claimed first, then each member runs as a single, the
// next claimed only once its predecessor's RESULT is ACKed and it is executed: the push's RESULT comes before the PR's
// INTENT, and each member's INTENT carries batch{id, idx, n}, batchH, its own h and the batch's signature, which
// verifies over batchH. The batch row ends executed with the members' agentbox-generated outputs, and ask.status shows
// it and each member executed, with no PR number. A push+reply runs its push and 3 replies the same way.
func TestBatchRun(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	var order []string // each exec, and the state of the batch row and the members then
	fake := g.gitFn
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" {
			order = append(order, str(m, "name"))
		}
		return fake(m)
	}
	for _, c := range []struct {
		shape   string
		members []any
	}{{"push+pr", pushPR}, {"push+reply", []any{bpush("origin", bref, oidA), breply("origin", 7, "a"), breply("origin", 7, "b"), breply("origin", 7, "c")}}} {
		task := g.startTaskID(t)
		order = nil
		id, ms := g.batchOf(t, task, c.shape, c.members)
		rep := g.approveNS(t, g.key, id, approval.BatchNamespace)
		if rep["ok"] != true || rep["state"] != "executed" || g.rowStates(append([]string{id}, ms...)...) != strings.TrimSuffix(strings.Repeat("executed, ", len(ms)+1), ", ") {
			t.Fatalf("%s: %v, rows %s", c.shape, rep, g.rowStates(append([]string{id}, ms...)...))
		}
		names := []string{"repo.push", "gh.pr.create"}
		if c.shape == "push+reply" {
			names = []string{"repo.push", "gh.pr.comment", "gh.pr.comment", "gh.pr.comment"}
		}
		if !slices.Equal(order, names) {
			t.Errorf("%s: execs %v", c.shape, order)
		}
		bh := g.hOf(id)
		for i, m := range ms {
			in := g.intentOf(m)
			b, _ := in["batch"].(map[string]any)
			if b["id"] != id || b["idx"] != float64(i) || b["n"] != float64(len(ms)) || in["batchH"] != bh || in["h"] != g.hOf(m) {
				t.Errorf("%s: member %d's INTENT %v", c.shape, i, in)
			}
			sig, _ := in["sig"].(map[string]any)
			if _, err := sshsig.Verify(str(sig, "armored"), approval.BatchNamespace, []byte(bh), []ssh.PublicKey{g.key.PublicKey()}); err != nil {
				t.Errorf("%s: member %d's INTENT signature over batchH: %v", c.shape, i, err)
			}
			if i > 0 && !(g.seq("RESULT", ms[i-1]) < g.seq("INTENT", m)) {
				t.Errorf("%s: member %d's INTENT before member %d's RESULT", c.shape, i, i-1)
			}
		}
		v, _ := g.status(t, task, map[string]any{"id": id})
		if v.Ask == nil || v.Ask.State != "executed" || len(v.Ask.Members) != len(ms) || v.Ask.Result == nil || v.Ask.Result.OID != oidA ||
			v.Ask.Result.Remote != "origin" {
			t.Fatalf("%s: ask.status %+v", c.shape, v.Ask)
		}
		for _, m := range v.Ask.Members {
			if m.State != "executed" || m.Code != "" {
				t.Errorf("%s: ask.status member %+v", c.shape, m)
			}
		}
		if b, _ := json.Marshal(v); strings.Contains(string(b), "pull/7") || strings.Contains(string(b), `"number"`) {
			t.Errorf("%s: ask.status shows a GitHub number: %s", c.shape, b)
		}
		if c.shape == "push+pr" && v.Ask.Result.HeadOID != oidA {
			t.Errorf("push+pr: no PR head OID: %+v", v.Ask.Result)
		}
	}
}

// #358 §5.2 Batches Execution, the stops: a member that doesn't end executed stops the batch, each later approved
// member ends refused BATCH_ABORTED and never runs, earlier effects stay, and the batch row takes the first such
// member's state and reason: a PR refused at its re-check (its head moved while the runner held between members,
// AGENTBOX_TEST_BATCH_HOLD) leaves the push executed and the batch refused STALE:ref_moved; a push GitHub refuses
// fails the batch; a push whose effect nothing finds leaves the batch failed INDETERMINATE and the push indeterminate,
// for op.resolve; a member that starts past its ask's 15 min expires at its claim, and a signer revoked between
// members denies the rest, each a refused batch. The task's ask.status shows a refused push's batch failed, the push
// failed and the PR refused BATCH_ABORTED, an outcome X-G2 names.
func TestBatchStops(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	var head atomic.Value
	head.Store(oidA)
	execMode := atomic.Value{}
	execMode.Store("ok")
	fake := g.gitFn
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch {
		case m["call"] == "remote.ref":
			return map[string]any{"ok": true, "oid": head.Load()}, nil
		case m["call"] == "exec" && m["name"] == "repo.push" && execMode.Load() == "refused":
			return map[string]any{"ok": false, "what": "other", "detail": "push: 422"}, nil
		case m["call"] == "exec" && m["name"] == "repo.push" && execMode.Load() == "unknown":
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "push: 502"}, nil
		case m["call"] == "reconcile":
			return map[string]any{"ok": true, "found": false}, nil
		}
		return fake(m)
	}
	g.s.cfg.BatchHold = filepath.Join(g.dir, "batch-hold")
	between := func(t *testing.T, id string, ms []string, during func()) {
		t.Helper()
		os.WriteFile(g.s.cfg.BatchHold, nil, 0o600)
		if rep := g.approveBatchOnly(t, g.key, id); rep["ok"] != true {
			t.Fatalf("the approval: %v", rep)
		}
		for i := 0; i < 500 && g.rowStates(ms[0]) != "executed"; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		during()
		os.Remove(g.s.cfg.BatchHold)
		g.wait()
	}
	run := func() (string, []string) { return g.batchOf(t, g.startTaskID(t), "push+pr", pushPR) }

	id, ms := run()
	execs := g.execs()
	between(t, id, ms, func() { head.Store(oidB) })
	if got := g.rowStates(id, ms[0], ms[1]); got != "refused STALE:ref_moved, executed, refused STALE:ref_moved" || g.execs() != execs+1 {
		t.Errorf("a PR refused at its re-check: %s, %d execs", got, g.execs()-execs)
	}
	head.Store(oidA)

	execMode.Store("refused")
	id, ms = run()
	if rep := g.approveNS(t, g.key, id, approval.BatchNamespace); rep["state"] != "failed" ||
		g.rowStates(id, ms[0], ms[1]) != "failed REMOTE_REJECTED:other, failed REMOTE_REJECTED:other, refused BATCH_ABORTED" {
		t.Errorf("a refused push: %v, %s", rep, g.rowStates(id, ms[0], ms[1]))
	}
	var task string
	g.s.db.QueryRow(`SELECT task FROM pending WHERE id=?`, id).Scan(&task)
	st, _ := g.opIn(task, "ask.status", map[string]any{"id": id})["result"].(ops.StatusReply)
	if a := st.Ask; a == nil || a.State != "failed" || a.Code != "REMOTE_REJECTED" || len(a.Members) != 2 || a.Members[0].Code != "REMOTE_REJECTED" ||
		a.Members[1].State != "refused" || a.Members[1].Code != "BATCH_ABORTED" {
		t.Errorf("a refused push's batch in ask.status: %+v", a)
	}
	execMode.Store("unknown")
	id, ms = run()
	if rep := g.approveNS(t, g.key, id, approval.BatchNamespace); rep["state"] != "failed" ||
		g.rowStates(id, ms[0], ms[1]) != "failed INDETERMINATE, indeterminate INDETERMINATE, refused BATCH_ABORTED" {
		t.Errorf("a push nothing finds: %v, %s", rep, g.rowStates(id, ms[0], ms[1]))
	}
	execMode.Store("ok")

	clk := g.clocked()
	id, ms = run()
	between(t, id, ms, func() { clk.add(16 * 60 * 1000) })
	if got := g.rowStates(id, ms[0], ms[1]); got != "refused STALE:approval_expired, executed, expired STALE:approval_expired" {
		t.Errorf("a member past its window: %s", got)
	}
	g.s.now = nil

	id, ms = run()
	between(t, id, ms, func() {
		g.approver(t, "second") // approver.remove refuses the last approver
		if rep := g.remove("boxadmin"); rep["ok"] != true {
			t.Fatalf("approver remove: %v", rep)
		}
	})
	if got := g.rowStates(id, ms[0], ms[1]); got != "refused STALE:signer_revoked, executed, denied STALE:signer_revoked" {
		t.Errorf("a signer revoked between members: %s", got)
	}
}

// #358 §5.2 Batches Execution, recovery at each crash point: after a restart nothing in a batch runs again. Each member
// with no INTENT ends refused BATCH_ABORTED, a member with an INTENT settles by inspection as a single does, and the
// batch row then follows its members: crashed at pending.approved (its runner never ran) or at pending.claimed of the
// push, every member is BATCH_ABORTED and nothing ran; at pending.intent of the push, nothing is found, so it ends
// indeterminate and the batch failed INDETERMINATE; at pending.effect of the push, or at pending.verdict of its
// reconcile, the push is found executed and the PR is BATCH_ABORTED; between the members (batch.next), the push stays
// executed and the PR is BATCH_ABORTED; at pending.effect of the PR, it is found executed, and so is the batch. No
// restart runs an effect again.
func TestBatchRecovery(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	var found, unknown atomic.Bool
	found.Store(true)
	fake := g.gitFn
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch {
		case m["call"] == "reconcile" && !found.Load():
			return map[string]any{"ok": true, "found": false}, nil
		case m["call"] == "exec" && unknown.Load():
			fake(m) // it ran, and its answer is lost
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "push: 502"}, nil
		}
		return fake(m)
	}
	for _, c := range []struct {
		point   string
		nth     int // the crash at the point's nth hit: 2 is the PR's
		unknown bool
		found   bool
		want    string
		execs   int
	}{
		{"pending.approved", 1, false, true, "refused BATCH_ABORTED, refused BATCH_ABORTED, refused BATCH_ABORTED", 0},
		{"pending.claimed", 1, false, true, "refused BATCH_ABORTED, refused BATCH_ABORTED, refused BATCH_ABORTED", 0},
		{"pending.intent", 1, false, false, "failed INDETERMINATE, indeterminate INDETERMINATE, refused BATCH_ABORTED", 0},
		{"pending.effect", 1, false, true, "refused BATCH_ABORTED, executed, refused BATCH_ABORTED", 1},
		{"pending.verdict", 1, true, true, "refused BATCH_ABORTED, executed, refused BATCH_ABORTED", 1},
		{"batch.next", 1, false, true, "refused BATCH_ABORTED, executed, refused BATCH_ABORTED", 1},
		{"pending.effect", 2, false, true, "executed, executed, executed", 2},
	} {
		id, ms := g.batchOf(t, g.startTaskID(t), "push+pr", pushPR)
		execs := g.execs()
		var hits atomic.Int32
		g.s.cfg.SealCrash = func(p string) {
			if p == c.point && int(hits.Add(1)) == c.nth {
				runtime.Goexit() // as the process dies there: what it wrote stays
			}
		}
		unknown.Store(c.unknown)
		done := make(chan struct{})
		go func() { // pending.approved ends the approval's own goroutine
			defer close(done)
			g.approveBatchOnly(t, g.key, id)
		}()
		<-done
		g.wait()
		if int(hits.Load()) < c.nth {
			t.Fatalf("%s's hit %d never came", c.point, c.nth)
		}
		unknown.Store(false)
		found.Store(c.found)
		g.restart()
		found.Store(true)
		if got := g.rowStates(id, ms[0], ms[1]); got != c.want || g.execs() != execs+c.execs {
			t.Errorf("%s, hit %d: %s, %d execs, want %s, %d", c.point, c.nth, got, g.execs()-execs, c.want, c.execs)
		}
		g.restart() // and again: nothing in it runs
		if g.execs() != execs+c.execs || g.rowStates(id, ms[0], ms[1]) != c.want {
			t.Errorf("%s, hit %d, a second restart: %s, %d execs", c.point, c.nth, g.rowStates(id, ms[0], ms[1]), g.execs()-execs)
		}
	}
}

// #358 §5.2 Batches: STALE{taint_moved} on member 0, at its re-check or at auditd's NACK of its INTENT, re-pends the
// whole batch as one batch of kind free, each member through rootd's own Cedar pass, with no budget used and no cap
// checked: the old batch row and member 0 end refused STALE:taint_moved and the other member BATCH_ABORTED, each
// naming its new row in next, and the new batch's members keep their op, texts and match keys. Nothing ran. A Cedar
// Deny of any member re-pends nothing. On a later member, that member alone re-pends as a free single, the push stays
// executed and the batch is refused STALE:taint_moved.
func TestBatchRepend(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	taint := func(task string) {
		if err := g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "connect:example.com:443"}); err != nil {
			t.Fatal(err)
		}
	}
	nextOf := func(id string) string { return g.nextOf(id) }
	for _, nack := range []bool{false, true} {
		task := g.taskOf(t, "admin:x", 1) // one ask: the re-pend needs none
		id, ms := g.batchOf(t, task, "push+pr", pushPR)
		execs, used := g.execs(), g.counts(task)[0]
		if nack { // the epoch moves after rootd's re-check, before auditd takes the INTENT
			ack := g.s.audit
			var once atomic.Bool
			g.s.audit = func(r map[string]any) error {
				if r["type"] == "INTENT" && r["opId"] == ms[0] && once.CompareAndSwap(false, true) {
					taint(task)
				}
				return ack(r)
			}
			g.approveNS(t, g.key, id, approval.BatchNamespace)
			g.s.audit = ack
		} else {
			release := g.hold(t)
			g.approveBatchOnly(t, g.key, id)
			taint(task)
			release()
			g.wait()
		}
		nb := nextOf(id)
		nms := g.membersOf(nb)
		if got := g.rowStates(id, ms[0], ms[1]); got != "refused STALE:taint_moved, refused STALE:taint_moved, refused BATCH_ABORTED" || g.execs() != execs ||
			len(nms) != 2 || nextOf(ms[0]) != nms[0] || nextOf(ms[1]) != nms[1] || g.rowStates(nb, nms[0], nms[1]) != "pending, pending, pending" {
			t.Fatalf("NACK %v: %s, %d execs, next %s %v", nack, got, g.execs()-execs, nb, nms)
		}
		if c := g.counts(task); c[0] != used || g.rowKind(nb) != "free pending  plain" || g.rowKind(nms[1]) != "free pending  plain" {
			t.Errorf("NACK %v: asks_used %d (was %d), %s, %s", nack, c[0], used, g.rowKind(nb), g.rowKind(nms[1]))
		}
		var oldKey, newKey string
		g.s.db.QueryRow(`SELECT match_key FROM pending WHERE id=?`, ms[1]).Scan(&oldKey)
		g.s.db.QueryRow(`SELECT match_key FROM pending WHERE id=?`, nms[1]).Scan(&newKey)
		if p := g.pOf(t, nms[1]); oldKey != newKey || p.Batch == nil || p.Batch.ID != nb || p.Bound["marker"] != ms[1] {
			t.Errorf("NACK %v: the new PR: key %s (was %s), %+v", nack, newKey, oldKey, p)
		}
		// the re-pended batch runs once approved
		if rep := g.approveNS(t, g.key, nb, approval.BatchNamespace); rep["state"] != "executed" || g.execs() != execs+2 {
			t.Errorf("NACK %v: the re-pended batch: %v, %d execs", nack, rep, g.execs()-execs)
		}
	}
	// a custom forbid on a tainted task's PR: rootd's Cedar pass denies the PR's re-pend, so nothing re-pends
	g.s.policy.Store(mustLoad(t, `@id("no-tainted-pr") forbid(principal, action == Agentbox::Action::"gh.pr.create", resource) when { context.tainted };`+"\n"))
	task := g.startTaskID(t)
	id, ms := g.batchOf(t, task, "push+pr", pushPR)
	release := g.hold(t)
	g.approveBatchOnly(t, g.key, id)
	taint(task)
	release()
	g.wait()
	if got := g.rowStates(id, ms[0], ms[1]); got != "refused STALE:taint_moved, refused STALE:taint_moved, refused BATCH_ABORTED" || nextOf(id) != "" || nextOf(ms[0]) != "" {
		t.Errorf("a Cedar Deny at the re-pend: %s, next %q", got, nextOf(id))
	}
	g.s.policy.Store(mustLoad(t, ""))
	// a policy set stored as member 0 is decided: one set, loaded before, decides every member, and each binds it, so
	// once approved the claim refuses the batch STALE:policy_changed, and nothing runs (#351)
	task = g.startTaskID(t)
	id, _ = g.batchOf(t, task, "push+pr", pushPR)
	decided, tq := g.s.policyDigest(), g.s.tasks.query
	var armed atomic.Bool
	var gets atomic.Int32
	g.s.tasks.query = func(r map[string]any) (*auditReply, error) {
		if armed.Load() && r["type"] == "taint.get" && gets.Add(1) == 2 { // member 0's re-check, then its re-pass
			g.s.policy.Store(mustLoad(t, testForbid))
		}
		return tq(r)
	}
	release = g.hold(t)
	g.approveBatchOnly(t, g.key, id)
	taint(task)
	armed.Store(true)
	release()
	g.wait()
	g.s.tasks.query = tq
	nb, execs := nextOf(id), g.execs()
	nms := g.membersOf(nb)
	if len(nms) != 2 || g.pOf(t, nms[0]).PolicyDigest != decided || g.pOf(t, nms[1]).PolicyDigest != decided || decided == g.s.policyDigest() {
		t.Fatalf("a batch re-pend decided as the set changed: %s %v binds %s and %s, decided by %s", nb, nms, g.pOf(t, nms[0]).PolicyDigest,
			g.pOf(t, nms[1]).PolicyDigest, decided)
	}
	g.approveNS(t, g.key, nb, approval.BatchNamespace)
	if got := g.rowStates(nms[0]); got != "refused STALE:policy_changed" || g.execs() != execs {
		t.Errorf("the approved batch re-pend of an older set: %s, %d execs", got, g.execs()-execs)
	}
	g.s.policy.Store(mustLoad(t, ""))
	// on member 1: it re-pends as a free single, the push stays executed
	task = g.startTaskID(t)
	id, ms = g.batchOf(t, task, "push+pr", pushPR)
	g.s.cfg.BatchHold = filepath.Join(g.dir, "batch-hold")
	os.WriteFile(g.s.cfg.BatchHold, nil, 0o600)
	g.approveBatchOnly(t, g.key, id)
	for i := 0; i < 500 && g.rowStates(ms[0]) != "executed"; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	taint(task)
	os.Remove(g.s.cfg.BatchHold)
	g.wait()
	single := nextOf(ms[1])
	if got := g.rowStates(id, ms[0], ms[1]); got != "refused STALE:taint_moved, executed, refused STALE:taint_moved" || single == "" || nextOf(id) != "" ||
		g.rowKind(single) != "free pending  plain" || g.pOf(t, single).Batch != nil || g.pOf(t, single).Name != "gh.pr.create" {
		t.Errorf("a moved epoch on member 1: %s, single %s %s", got, single, g.rowKind(single))
	}
}

// #358 §5.2 Batches Deny, D-G8's rootd half: pending.deny{id, strike?, all?} on a batch takes exactly one of a non-empty
// strike list of idx values, each once, or all, and a single neither; a member alone is batch_member. With strike [1] the
// batch row and the PR end denied ASK_DENIED and the push batch_denied, audited as an admin op with the strike list. The
// push alone makes one new ask; the same PR is ASK_DENIED naming the struck member; a new body makes one ask, related to
// the denial. With all, every member's no is final.
func TestBatchDeny(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	deny := func(id string, strike []int64, all bool) reply {
		return g.s.pendingAdmin(request{Op: "pending.deny", ID: id, Strike: strike, All: all}, "boxadmin:admin")
	}
	task := g.taskOf(t, "admin:x", 10)
	id, ms := g.batchOf(t, task, "push+pr", pushPR)
	lone, _ := g.batchOf(t, g.taskOf(t, "admin:x", 10), "push+pr", pushPR)
	alone := denialOf(t, "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "alone"},
		g.opIn(g.startTaskID(t), "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "alone"})).ID
	for _, c := range []struct {
		what   string
		id     string
		strike []int64
		all    bool
		want   string
	}{
		{"a batch with neither", id, nil, false, "bad_request"},
		{"a batch with both", id, []int64{1}, true, "bad_request"},
		{"an empty strike list", id, []int64{}, false, "bad_request"},
		{"a strike past its members", id, []int64{2}, false, "bad_request"},
		{"a negative strike", id, []int64{-1}, false, "bad_request"},
		{"a member struck twice", id, []int64{1, 1}, false, "bad_request"},
		{"a member alone", ms[1], nil, false, "batch_member"},
		{"a single with strike", alone, []int64{0}, false, "bad_request"},
		{"a single with all", alone, nil, true, "bad_request"},
	} {
		if rep := deny(c.id, c.strike, c.all); rep["ok"] != false || rep["reason"] != c.want {
			t.Errorf("%s: %v, want %s", c.what, rep, c.want)
		}
	}
	if got := g.rowStates(id, ms[0], ms[1], alone, lone); got != "pending, pending, pending, pending, pending" || strings.Contains(g.acts(), `"name":"pending.deny"`) {
		t.Fatalf("refused denials changed %s, or were audited", got)
	}
	if rep := deny(id, []int64{1}, false); rep["ok"] != true || g.rowStates(id, ms[0], ms[1]) != "denied ASK_DENIED, denied batch_denied, denied ASK_DENIED" {
		t.Fatalf("strike [1]: %v, %s", rep, g.rowStates(id, ms[0], ms[1]))
	}
	var in struct {
		Body struct {
			Name string         `json:"name"`
			Args map[string]any `json:"args"`
		} `json:"body"`
	}
	for _, l := range strings.Split(g.acts(), "\n") {
		if strings.Contains(l, `"name":"pending.deny"`) {
			json.Unmarshal([]byte(l), &in)
		}
	}
	if in.Body.Args["id"] != id || len(in.Body.Args["strike"].([]any)) != 1 {
		t.Fatalf("the deny's INTENT: %+v", in.Body)
	}
	// the push alone asks again; the struck PR is final; a new body is a related new ask
	if d := denialOf(t, "repo.push", bpush("origin", bref, oidA).(map[string]any)["args"].(map[string]any),
		g.opIn(task, "repo.push", bpush("origin", bref, oidA).(map[string]any)["args"].(map[string]any))); d.Code != "NEEDS_SIGNATURE" || d.ID == ms[0] {
		t.Errorf("the push alone: %s", d.JSON())
	}
	pr := bpr("origin", bref, "main", "the batch PR").(map[string]any)["args"].(map[string]any)
	if d := denialOf(t, "gh.pr.create", pr, g.opIn(task, "gh.pr.create", pr)); d.Code != "ASK_DENIED" || d.Pending != ms[1] {
		t.Errorf("the same PR: %s", d.JSON())
	}
	pr2 := with(pr, "body", "a new body")
	if d := denialOf(t, "gh.pr.create", pr2, g.opIn(task, "gh.pr.create", pr2)); d.Code != "NEEDS_SIGNATURE" || !g.s.related(d.ID, task, "gh.pr.create") {
		t.Errorf("a new PR body: %s, related %v", d.JSON(), g.s.related(d.ID, task, "gh.pr.create"))
	}
	// all: both members final
	lms := g.membersOf(lone)
	if rep := deny(lone, nil, true); rep["ok"] != true || g.rowStates(lone, lms[0], lms[1]) != "denied ASK_DENIED, denied ASK_DENIED, denied ASK_DENIED" {
		t.Fatalf("all: %v, %s", rep, g.rowStates(lone, lms[0], lms[1]))
	}
	// an approved batch denies the same way; a running one is no open ask
	other := g.taskOf(t, "admin:x", 10)
	run, rms := g.batchOf(t, other, "push+pr", pushPR)
	g.s.cfg.BatchHold = filepath.Join(g.dir, "batch-hold")
	os.WriteFile(g.s.cfg.BatchHold, nil, 0o600)
	g.approveBatchOnly(t, g.key, run)
	for i := 0; i < 500 && g.rowStates(rms[0]) != "executed"; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if rep := deny(run, nil, true); rep["ok"] != false || !strings.Contains(fmtErr(rep), "no open ask") {
		t.Errorf("a running batch: %v", rep)
	}
	os.Remove(g.s.cfg.BatchHold)
	g.wait()
}

// #358: the ask.batch executor: admission alone binds a batch, a batch has no effect of its own, and its Reconcile is
// the batch's settle, which inspect reaches for an executing batch row the sweep finds.
func TestBatchExecutor(t *testing.T) {
	g := newGitRig(t)
	ex := g.s.executor("ask.batch")
	if _, rep := ex.Bind(g.s, &bindCtx{}, nil); rep == nil {
		t.Fatal("the batch executor binds")
	}
	if out := ex.Effect(g.s, ids.New(ids.Pending), pendingP{}, nil); out.d.Code != ops.EffectFailed.String() {
		t.Fatalf("the batch executor's effect: %+v", out)
	}
	id, ms := g.batchOf(t, g.task, "push+pr", pushPR)
	moveTo(t, g.s.db, id, "executing")
	moveTo(t, g.s.db, ms[0], "approved")
	moveTo(t, g.s.db, ms[1], "approved")
	if rep := g.s.reconcileRow(id); rep["state"] != "refused" || g.rowStates(id, ms[0], ms[1]) != "refused BATCH_ABORTED, refused BATCH_ABORTED, refused BATCH_ABORTED" {
		t.Fatalf("a batch no runner runs: %v, %s", rep, g.rowStates(id, ms[0], ms[1]))
	}
}

// #358 §5.2 Batches Approval, D-G10's phone clause: a batch is reversible=false, so approve.sock's pending.get of the
// batch or a member is not_found and its pending.approve_webauthn refused, and approve itself refuses a batch's
// approval by a live passkey of a live approver, whatever reaches it; nothing moves.
func TestBatchPhone(t *testing.T) {
	x := newPhoneRig(t)
	id, ms := x.batchOf(t, x.task, "push+pr", pushPR)
	k, reg := x.stored(t, "boxadmin", tsBox, "confirmed", webauthn.AlgEdDSA, 0)
	for _, r := range []string{id, ms[0], ms[1]} {
		if got := x.get(r); got != `{"ok":false,"reason":"not_found"}` {
			t.Errorf("pending.get of %s on approve.sock: %s", r, got)
		}
		if got := x.phone(r, k); got != `{"ok":false,"reason":"refused"}` {
			t.Errorf("a phone's approval of %s: %s", r, got)
		}
	}
	if rep := x.s.approve(id, x.hOf(id), "boxadmin:pk:"+sha(string(k.CredID)), `{"kind":"webauthn","clientDataJSON":"e30"}`,
		&pkUse{box: tsBox, reg: reg, signCount: 1}); rep["reason"] != "refused" || x.rowStates(id, ms[0], ms[1]) != "pending, pending, pending" {
		t.Fatalf("a live passkey's approval of the batch: %v, %s", rep, x.rowStates(id, ms[0], ms[1]))
	}
}
