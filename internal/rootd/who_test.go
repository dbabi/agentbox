package rootd

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ids"

	"golang.org/x/crypto/ssh"
)

// who is audit.who with req's id or oid, as an admin sends it on rootd-admin.sock: the answer and its line.
func (g *gitRig) who(t *testing.T, req map[string]any) (WhoReply, []byte) {
	t.Helper()
	req["op"] = "audit.who"
	line := g.adminLine(t, req)
	var w WhoReply
	if err := json.Unmarshal(line, &w); err != nil {
		t.Fatalf("audit.who %v: %s: %v", req, line, err)
	}
	return w, line
}

// whoFix is a pending row for audit.who's tests, written as rootd writes one: kind ask, or run, which starts
// executing; its state reached through the move table; created at at, so rows sort as the test means them to.
type whoFix struct {
	id, op, kind, state, task, human, signer, policy, batch, bound, result, next string
	idx, at                                                                      int64
}

func (g *gitRig) fix(t *testing.T, f whoFix) string {
	t.Helper()
	id, kind, start := cmp.Or(f.id, ids.New(ids.Pending)), cmp.Or(f.kind, "ask"), "pending"
	if kind == "run" {
		start = "executing"
	}
	at := cmp.Or(f.at, time.Now().UnixMilli())
	var batch, idx any
	if f.batch != "" {
		batch, idx = f.batch, f.idx
	}
	if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind, human, signer,
		policy_id, batch, batch_idx) VALUES(?,?,'claude',?,?,?,?,?,'',?,?,?,nullif(?,''),nullif(?,''),nullif(?,''),?,?)`, id, f.task, `{"name":"`+f.op+`"}`,
		cmp.Or(f.bound, "{}"), ids.New(ids.Pending), ids.New(ids.Pending), start, at+askTTL.Milliseconds(), at, kind, f.human, f.signer, f.policy,
		batch, idx); err != nil {
		t.Fatal(err)
	}
	switch st := cmp.Or(f.state, "pending"); {
	case kind == "run" && st != "executing":
		if _, err := g.s.db.Exec(`UPDATE pending SET state=?, plaintext=NULL WHERE id=?`, st, id); err != nil {
			t.Fatal(err)
		}
	case kind != "run":
		moveTo(t, g.s.db, id, st)
	}
	if _, err := g.s.db.Exec(`UPDATE pending SET result=nullif(?,''), next=nullif(?,'') WHERE id=?`, f.result, f.next, id); err != nil {
		t.Fatal(err)
	}
	return id
}

// rowIDs is each row's id, in order.
func (w WhoReply) rowIDs() []string {
	var out []string
	for _, r := range w.Ops {
		out = append(out, r.ID)
	}
	return out
}

// #143: audit.who takes exactly one of id, a pending id, and oid, a full commit id; anything else is bad_request
// before any read. A pending id or commit that no row names is an answer with no rows, which asks auditd nothing.
func TestAuditWhoArgs(t *testing.T) {
	g := newGitRig(t)
	pnd := "pnd_01JF0000000000000000000001"
	for _, req := range []map[string]any{{}, {"id": pnd, "oid": oidA}, {"id": "op_01JF0000000000000000000001"}, {"id": "dn_01JF0000000000000000000001"},
		{"id": strings.ToLower(pnd)}, {"id": "pnd_x"}, {"id": oidA}, {"oid": pnd}, {"oid": oidA[:39]}, {"oid": oidA + "a"}, {"oid": oidA[:7]},
		{"oid": strings.ToUpper(oidA)}, {"oid": strings.Repeat("g", 40)}, {"oid": strings.Repeat("a", 63)}, {"id": pnd, "x": 1}, {"oid": 7}} {
		if _, line := g.who(t, req); string(line) != `{"ok":false,"reason":"bad_request"}`+"\n" {
			t.Errorf("%v: %s", req, line)
		}
	}
	asked := false
	g.s.auditQ = func(map[string]any) (map[string]any, error) { asked = true; return nil, errors.New("auditd is down") }
	for _, req := range []map[string]any{{"id": pnd}, {"oid": oidA}, {"oid": strings.Repeat("c", 64)}} {
		if w, line := g.who(t, req); !w.OK || w.Ops == nil || len(w.Ops) != 0 || w.More || w.Mismatches == nil || w.AuditUnavailable {
			t.Errorf("%v: %s", req, line)
		}
	}
	if asked {
		t.Error("an answer with no rows asked auditd")
	}
}

// #143: by a pending id, audit.who gives that row, each row whose gh.* marker is that id, as a re-offer's is, and a
// batch's members, oldest first, and no other row: a re-offer's id gives it alone, and so does a member's. At most
// 100 rows, the oldest, with more.
func TestAuditWhoByID(t *testing.T) {
	g := newGitRig(t)
	t0 := time.Now().UnixMilli() - 60_000
	pr := ids.New(ids.Pending)
	marked := func(id string) string { return `{"remote":"origin","marker":"` + id + `"}` }
	// the re-offer is written first, but is newer
	re := g.fix(t, whoFix{op: "gh.pr.create", kind: "ask", task: g.task, bound: marked(pr), at: t0 + 2})
	g.fix(t, whoFix{id: pr, op: "gh.pr.create", state: "indeterminate", task: g.task, bound: marked(pr), next: re, at: t0 + 1})
	other := g.fix(t, whoFix{op: "gh.pr.comment", task: g.task, bound: marked(ids.New(ids.Pending)), at: t0})
	b := g.fix(t, whoFix{op: "ask.batch", task: g.task, at: t0 + 3})
	m1 := g.fix(t, whoFix{op: "gh.pr.create", task: g.task, batch: b, idx: 1, at: t0 + 5})
	m0 := g.fix(t, whoFix{op: "repo.push", task: g.task, batch: b, idx: 0, at: t0 + 4})
	for _, c := range []struct {
		id   string
		want []string
	}{{pr, []string{pr, re}}, {re, []string{re}}, {other, []string{other}}, {b, []string{b, m0, m1}}, {m0, []string{m0}}} {
		if w, line := g.who(t, map[string]any{"id": c.id}); !w.OK || !slices.Equal(w.rowIDs(), c.want) || w.More {
			t.Errorf("audit.who %s: %v, want %v: %s", c.id, w.rowIDs(), c.want, line)
		}
	}
	w, _ := g.who(t, map[string]any{"id": pr})
	if r := w.Ops[0]; r.Op != "gh.pr.create" || r.Kind != "ask" || r.State != "indeterminate" || r.Next != re || r.Remote != "origin" || r.CreatedAt != t0+1 {
		t.Errorf("the indeterminate row: %+v", r)
	}
	w, _ = g.who(t, map[string]any{"id": b})
	if r := w.Ops[2]; r.Batch != b || r.BatchIdx == nil || *r.BatchIdx != 1 || w.Ops[0].BatchIdx != nil || w.Ops[0].Batch != "" {
		t.Errorf("the batch: %+v", w.Ops)
	}
	// 101 rows of one marker: the oldest 100, and more
	x := ids.New(ids.Pending)
	var all []string
	for i := range int64(101) {
		all = append(all, g.fix(t, whoFix{op: "gh.pr.comment", task: g.task, bound: marked(x), at: t0 - 1000 + i}))
	}
	if w, _ := g.who(t, map[string]any{"id": x}); !w.More || !slices.Equal(w.rowIDs(), all[:100]) {
		t.Errorf("101 rows: more %v, %d rows, the first %v", w.More, len(w.Ops), w.rowIDs()[:1])
	}
}

// #143: by a full commit id, audit.who gives each row whose bound oid or srcOid, or result oid, is that commit, oldest
// first, with the bound remote, URL, project, ref, commits and number, and the result's commits, number and URL; a
// merge onto it (dstOid) and another commit's rows are not its. A SHA-256 repo's 64-digit id works the same.
func TestAuditWhoByCommit(t *testing.T) {
	g := newGitRig(t)
	t0, oidC, long := time.Now().UnixMilli()-60_000, strings.Repeat("c", 40), strings.Repeat("d", 64)
	at := func(i int64) int64 { return t0 + i }
	push := g.fix(t, whoFix{op: "repo.push", state: "executed", task: g.task, at: at(1), bound: `{"remote":"origin","remoteUrl":"https://github.com/acme/app",` +
		`"ghNodeId":"R_1","visibility":"private","project":"app","ref":"refs/heads/agent/claude/x","oid":"` + oidA + `"}`,
		result: `{"remote":"origin","oid":"` + oidA + `"}`})
	pr := g.fix(t, whoFix{op: "gh.pr.create", state: "executed", task: g.task, at: at(2), bound: `{"remote":"origin","remoteUrl":"https://github.com/acme/app",` +
		`"project":"app","ref":"refs/heads/agent/claude/x","base":"main","oid":"` + oidA + `","marker":"pnd_01JF0000000000000000000009"}`,
		result: `{"remote":"origin","headOid":"` + oidA + `","number":7,"url":"https://github.com/acme/app/pull/7"}`})
	merge := g.fix(t, whoFix{op: "repo.merge", state: "executed", task: g.task, at: at(3), bound: `{"project":"app","srcOid":"` + oidA + `","dstOid":"` + oidB + `"}`,
		result: `{"oid":"` + oidC + `","tainted":false}`})
	made := g.fix(t, whoFix{op: "repo.merge", state: "executed", task: g.task, at: at(4), bound: `{"project":"app","srcOid":"` + oidB + `","dstOid":""}`,
		result: `{"oid":"` + oidA + `","tainted":true}`})
	g.fix(t, whoFix{op: "repo.merge", state: "executed", task: g.task, at: at(5), bound: `{"project":"app","srcOid":"` + oidB + `","dstOid":"` + oidA + `"}`})
	g.fix(t, whoFix{op: "repo.push", task: g.task, at: at(6), bound: `{"remote":"origin","oid":"` + oidB + `"}`})
	sha256 := g.fix(t, whoFix{op: "repo.push", task: g.task, at: at(7), bound: `{"remote":"origin","oid":"` + long + `"}`})
	w, line := g.who(t, map[string]any{"oid": oidA})
	if !w.OK || !slices.Equal(w.rowIDs(), []string{push, pr, merge, made}) || w.More {
		t.Fatalf("audit.who %s: %s", oidA, line)
	}
	want := []WhoRow{
		{ID: push, Op: "repo.push", Remote: "origin", RemoteURL: "https://github.com/acme/app", Project: "app", Ref: "refs/heads/agent/claude/x", OID: oidA,
			Result: &WhoResult{OID: oidA}},
		{ID: pr, Op: "gh.pr.create", Remote: "origin", RemoteURL: "https://github.com/acme/app", Project: "app", Ref: "refs/heads/agent/claude/x", OID: oidA,
			Result: &WhoResult{HeadOID: oidA, Number: 7, URL: "https://github.com/acme/app/pull/7"}},
		{ID: merge, Op: "repo.merge", Project: "app", SrcOID: oidA, DstOID: oidB, Result: &WhoResult{OID: oidC}},
		{ID: made, Op: "repo.merge", Project: "app", SrcOID: oidB, Result: &WhoResult{OID: oidA}},
	}
	for i, r := range w.Ops {
		got := WhoRow{ID: r.ID, Op: r.Op, Remote: r.Remote, RemoteURL: r.RemoteURL, Project: r.Project, Ref: r.Ref, OID: r.OID, SrcOID: r.SrcOID,
			DstOID: r.DstOID, Number: r.Number, Result: r.Result}
		if !reflect.DeepEqual(got, want[i]) {
			t.Errorf("row %d: %+v %+v, want %+v %+v", i, got, got.Result, want[i], want[i].Result)
		}
	}
	if w, _ := g.who(t, map[string]any{"oid": long}); !slices.Equal(w.rowIDs(), []string{sha256}) {
		t.Errorf("a 64-digit commit id: %v", w.rowIDs())
	}
}

// #143: each row names its signer with what identifies it: an approver key's fingerprint for <name>:ssh, a passkey's
// credential hash for <name>:pk:<hash>, and no signature for an admin's approval from before signed approvals; a run
// row with no policy names none. A task's row has the task's chain, origin and trace from its registry row; a
// human-started P has its human and no task. A bound fingerprint, approver.add's, is not the signer's.
func TestAuditWhoSigners(t *testing.T) {
	g := newGitRig(t)
	var trace string
	g.s.db.QueryRow(`SELECT trace FROM task_registry WHERE task=?`, g.task).Scan(&trace)
	fp, hash := ssh.FingerprintSHA256(g.key.PublicKey()), strings.Repeat("e", 64)
	ssh1 := g.fix(t, whoFix{op: "repo.push", state: "pending", task: g.task, signer: "boxadmin:ssh"})
	pk := g.fix(t, whoFix{op: "repo.push", state: "pending", task: g.task, signer: "boxadmin:pk:" + hash})
	old := g.fix(t, whoFix{op: "repo.push", state: "pending", task: g.task, signer: "root:admin"})
	run := g.fix(t, whoFix{op: "repo.create", kind: "run", state: "executing", task: g.task})
	ghost := g.fix(t, whoFix{op: "repo.push", state: "pending", task: g.task, signer: "ghost:ssh"})
	add := g.fix(t, whoFix{op: "approver.add", state: "pending", human: "root", signer: "boxadmin:ssh",
		bound: `{"name":"new","sshPub":"ssh-ed25519 AAAA","fingerprint":"SHA256:new"}`})
	for _, c := range []struct {
		id                                  string
		signer, fingerprint, credIDHash     string
		none                                bool
		task, origin, trace, human, chainOf string
	}{
		{ssh1, "boxadmin:ssh", fp, "", false, g.task, "admin:x", trace, "", "human:boxadmin agent:claude"},
		{pk, "boxadmin:pk:" + hash, "", hash, false, g.task, "admin:x", trace, "", "human:boxadmin agent:claude"},
		{old, "root:admin", "", "", true, g.task, "admin:x", trace, "", "human:boxadmin agent:claude"},
		{run, "", "", "", false, g.task, "admin:x", trace, "", "human:boxadmin agent:claude"},
		{ghost, "ghost:ssh", "", "", false, g.task, "admin:x", trace, "", "human:boxadmin agent:claude"},
		{add, "boxadmin:ssh", fp, "", false, "", "", "", "root", ""},
	} {
		w, line := g.who(t, map[string]any{"id": c.id})
		if len(w.Ops) != 1 {
			t.Fatalf("%s: %s", c.id, line)
		}
		r := w.Ops[0]
		if r.Signer != c.signer || r.Fingerprint != c.fingerprint || r.CredIDHash != c.credIDHash || r.NoSignature != c.none || r.Task != c.task ||
			r.Origin != c.origin || r.Trace != c.trace || r.Human != c.human || strings.Join(r.Chain, " ") != c.chainOf || r.Agent != "claude" || r.Policy != nil {
			t.Errorf("%s: %s", c.id, line)
		}
	}
}

// #143: a run push names the standing push policy its row records, by policy_id: in force with its set time while
// the policy row holds that id, and not once a new policy replaces it or off ends it. The policy's own P names its
// human and signer. Both agree with auditd: the run row's INTENT names the policy's signer, origin gate.
func TestAuditWhoPolicy(t *testing.T) {
	g := newGitRig(t)
	first := g.setPolicy(t, "origin")
	rep := g.op("repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA})
	run, _ := rep["opId"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, run) {
		t.Fatalf("the run push: %v", rep)
	}
	fp := ssh.FingerprintSHA256(g.key.PublicKey())
	pushed := func(name string, inForce bool) {
		t.Helper()
		w, line := g.who(t, map[string]any{"oid": oidA})
		if !w.OK || len(w.Ops) != 1 || len(w.Mismatches) != 0 || w.AuditUnavailable {
			t.Fatalf("%s: %s", name, line)
		}
		r := w.Ops[0]
		if r.ID != run || r.Kind != "run" || r.State != "executed" || r.Signer != "boxadmin:ssh" || r.Fingerprint != fp || r.Audit != "executed" ||
			r.Policy == nil || r.Policy.ID != first || r.Policy.InForce != inForce || (r.Policy.SetAt > 0) != inForce || r.Result == nil || r.Result.OID != oidA {
			t.Errorf("%s: %s", name, line)
		}
	}
	pushed("under its policy", true)
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	w, line := g.who(t, map[string]any{"id": first})
	if p := w.Ops; len(p) != 1 || p[0].Op != "push.policy.set" || p[0].Human != u.Username || p[0].Task != "" || p[0].Signer != "boxadmin:ssh" ||
		p[0].Fingerprint != fp || p[0].Remote != "origin" || p[0].RemoteURL != "https://github.com/acme/app" || p[0].Audit != "executed" ||
		len(w.Mismatches) != 0 {
		t.Errorf("the policy's P: %s", line)
	}
	second := g.setPolicy(t, "origin")
	if g.policyOf("origin") != "boxadmin:ssh "+second {
		t.Fatalf("the second policy: %q", g.policyOf("origin"))
	}
	pushed("once a new policy replaced it", false)
	g.policySet(peer{uid: 0}, `{"remote":"origin","policy":"off"}`)
	pushed("once off ended the new one", false)
}

// #143: each row that ran (executed, failed or indeterminate) is checked against op.get: an INTENT with the row's op,
// origin (gate for a task's op, admin for a human-started P) and signer, and a RESULT with its state. Each
// disagreement is a mismatch; an op resolve keeps an ask's RESULT indeterminate, which agrees, but a run row is never
// indeterminate. Open rows are not checked. With auditd down, nothing is checked and auditUnavailable is set.
func TestAuditWhoAudit(t *testing.T) {
	g := newGitRig(t)
	type chained struct{ name, origin, signer, status string }
	agrees := chained{"repo.push", "gate", "boxadmin:ssh", "executed"}
	for _, c := range []struct {
		name  string
		f     whoFix
		in    *chained // its INTENT, and RESULT if status is set; nil: none
		audit string
		want  []WhoMismatch // ID filled in below
	}{
		{"an executed push", whoFix{op: "repo.push", state: "executed"}, &agrees, "executed", nil},
		{"no INTENT", whoFix{op: "repo.push", state: "executed"}, nil, "", []WhoMismatch{{What: "intent", Rootd: "executed"}}},
		{"no RESULT", whoFix{op: "repo.push", state: "executed"}, &chained{"repo.push", "gate", "boxadmin:ssh", ""}, "",
			[]WhoMismatch{{What: "status", Rootd: "executed"}}},
		{"another status", whoFix{op: "repo.push", state: "failed"}, &agrees, "executed", []WhoMismatch{{What: "status", Rootd: "failed", Audit: "executed"}}},
		{"another op", whoFix{op: "repo.push", state: "executed"}, &chained{"gh.pr.create", "gate", "boxadmin:ssh", "executed"}, "executed",
			[]WhoMismatch{{What: "name", Rootd: "repo.push", Audit: "gh.pr.create"}}},
		{"another signer", whoFix{op: "repo.push", state: "executed"}, &chained{"repo.push", "gate", "second:ssh", "executed"}, "executed",
			[]WhoMismatch{{What: "signer", Rootd: "boxadmin:ssh", Audit: "second:ssh"}}},
		{"a human-started P from the gate", whoFix{op: "push.policy.set", state: "executed", human: "root"},
			&chained{"push.policy.set", "gate", "boxadmin:ssh", "executed"}, "executed", []WhoMismatch{{What: "origin", Rootd: "admin", Audit: "gate"}}},
		{"a human-started P", whoFix{op: "push.policy.set", state: "executed", human: "root"}, &chained{"push.policy.set", "admin", "boxadmin:ssh", "executed"},
			"executed", nil},
		{"all four at once", whoFix{op: "repo.push", state: "failed"}, &chained{"repo.merge", "admin", "", "executed"}, "executed",
			[]WhoMismatch{{What: "name", Rootd: "repo.push", Audit: "repo.merge"}, {What: "status", Rootd: "failed", Audit: "executed"},
				{What: "origin", Rootd: "gate", Audit: "admin"}, {What: "signer", Rootd: "boxadmin:ssh"}}},
		{"indeterminate", whoFix{op: "repo.push", state: "indeterminate"}, &chained{"repo.push", "gate", "boxadmin:ssh", "indeterminate"}, "indeterminate", nil},
		{"resolved executed", whoFix{op: "repo.push", state: "executed"}, &chained{"repo.push", "gate", "boxadmin:ssh", "indeterminate"}, "indeterminate", nil},
		{"resolved failed", whoFix{op: "repo.push", state: "failed"}, &chained{"repo.push", "gate", "boxadmin:ssh", "indeterminate"}, "indeterminate", nil},
		{"a run row, indeterminate in the chain", whoFix{op: "repo.push", kind: "run", state: "failed", signer: "boxadmin:ssh"},
			&chained{"repo.push", "gate", "boxadmin:ssh", "indeterminate"}, "indeterminate", []WhoMismatch{{What: "status", Rootd: "failed", Audit: "indeterminate"}}},
		{"a run row with no signer", whoFix{op: "repo.create", kind: "run", state: "executed"}, &chained{"repo.create", "gate", "", "executed"}, "executed", nil},
		{"still executing", whoFix{op: "repo.push", state: "executing"}, nil, "", nil},
		{"pending", whoFix{op: "repo.push"}, nil, "", nil},
		{"refused", whoFix{op: "repo.push", state: "refused"}, nil, "", nil},
	} {
		if c.f.human == "" {
			c.f.task = g.task
		}
		id := g.fix(t, c.f)
		if c.in != nil {
			in := map[string]any{"type": "INTENT", "opId": id, "name": c.in.name, "origin": c.in.origin, "signer": c.in.signer}
			for _, k := range []string{"origin", "signer"} {
				if in[k] == "" {
					delete(in, k)
				}
			}
			if err := g.s.audit(in); err != nil {
				t.Fatalf("%s: INTENT: %v", c.name, err)
			}
			if c.in.status != "" {
				if err := g.s.audit(map[string]any{"type": "RESULT", "opId": id, "status": c.in.status}); err != nil {
					t.Fatalf("%s: RESULT: %v", c.name, err)
				}
			}
		}
		want := []WhoMismatch{}
		for _, m := range c.want {
			m.ID = id
			want = append(want, m)
		}
		w, line := g.who(t, map[string]any{"id": id})
		if !w.OK || len(w.Ops) != 1 || w.Ops[0].Audit != c.audit || !reflect.DeepEqual(w.Mismatches, want) || w.AuditUnavailable {
			t.Errorf("%s: %s", c.name, line)
		}
	}
	// auditd down, or refusing: the rows, none checked
	id := g.fix(t, whoFix{op: "repo.push", state: "executed", task: g.task})
	for _, q := range []func(map[string]any) (map[string]any, error){
		func(map[string]any) (map[string]any, error) { return nil, errors.New("dial unix: connection refused") },
		func(map[string]any) (map[string]any, error) {
			return map[string]any{"ok": false, "code": "AUDIT_UNAVAILABLE"}, nil
		},
	} {
		g.s.auditQ = q
		if w, line := g.who(t, map[string]any{"id": id}); !w.OK || len(w.Ops) != 1 || w.Ops[0].Audit != "" || len(w.Mismatches) != 0 || !w.AuditUnavailable {
			t.Errorf("auditd down: %s", line)
		}
	}
}

// #143: audit.who on rows the real flow made: an approved push and its pull request, by the commit and by the PR
// body's pending id, name the agent, the task with its chain, origin and trace, the approver and its fingerprint, and
// what GitHub made, and agree with the chain; the PR's title and body, the args and the plaintext are in no answer.
func TestAuditWhoFlow(t *testing.T) {
	g := newGitRig(t)
	const title, body = "a title only the PR has", "a body only the PR has"
	pa := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	ra := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": title, "body": body}
	clk := g.clocked()
	push := denialOf(t, "repo.push", pa, g.op("repo.push", pa)).ID
	clk.add(1) // audit.who is oldest first by the ms, and by the ids' random bits within one (#733)
	pr := denialOf(t, "gh.pr.create", ra, g.op("gh.pr.create", ra)).ID
	for _, id := range []string{push, pr} {
		if ap := g.approve(t, id); ap["state"] != "executed" {
			t.Fatalf("%s: %v", id, ap)
		}
	}
	var chain, origin, trace string
	g.s.db.QueryRow(`SELECT chain, origin, trace FROM task_registry WHERE task=?`, g.task).Scan(&chain, &origin, &trace)
	fp := ssh.FingerprintSHA256(g.key.PublicKey())
	for _, req := range []map[string]any{{"oid": oidA}, {"id": pr}} {
		w, line := g.who(t, req)
		if !w.OK || len(w.Mismatches) != 0 || w.AuditUnavailable || len(w.Ops) == 0 {
			t.Fatalf("%v: %s", req, line)
		}
		for _, r := range w.Ops {
			c, _ := json.Marshal(r.Chain)
			if r.Agent != "claude" || r.Task != g.task || string(c) != chain || r.Origin != origin || r.Trace != trace || r.Signer != "boxadmin:ssh" ||
				r.Fingerprint != fp || r.State != "executed" || r.Audit != "executed" || r.ApprovedAt == 0 || r.Remote != "origin" || r.OID != oidA {
				t.Errorf("%v: %+v", req, r)
			}
		}
		for _, s := range []string{title, body, `"args"`, "plaintext", "agentbox-op:"} {
			if strings.Contains(string(line), s) {
				t.Errorf("%v: the answer holds %q: %s", req, s, line)
			}
		}
		if got := fmt.Sprint(w.rowIDs()); req["id"] == pr && got != "["+pr+"]" || req["oid"] == oidA && got != "["+push+" "+pr+"]" {
			t.Errorf("%v: %s", req, got)
		}
	}
	w, _ := g.who(t, map[string]any{"id": pr})
	if r := w.Ops[0].Result; r == nil || r.Number != 7 || r.URL != "https://github.com/acme/app/pull/7" || r.HeadOID != oidA {
		t.Errorf("the PR's result: %+v", r)
	}
}
