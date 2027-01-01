package rootd

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
)

var update = flag.Bool("update", false, "rewrite the goldens in testdata (p-golden.json, git-requests.golden, phone-eligible.golden) with what rootd makes now")

// traceOf is task's trace in rootd's registry.
func (g *gitRig) traceOf(task string) string {
	var tr string
	g.s.db.QueryRow(`SELECT trace FROM task_registry WHERE task=?`, task).Scan(&tr)
	return tr
}

// storeP stores a pending row of op name for g's task with a P from the one builder, as submit does, and returns its
// id.
func (g *gitRig) storeP(t *testing.T, name string, args, bound map[string]any) string {
	t.Helper()
	o, _ := ops.Lookup(name)
	in := pInputs{op: o, args: args, bound: bound, agent: "claude", task: g.task, trace: g.traceOf(g.task), chain: []string{"human:boxadmin", "agent:claude"}}
	now := time.Now().UnixMilli()
	if err := g.s.fill(&in, now); err != nil {
		t.Fatal(err)
	}
	st, err := buildP(in)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	id := ids.New(ids.Pending)
	if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind, ask_reason, plaintext)
		VALUES(?,?,?,?,?,?,?,'pending','k',?,?,'ask','spend',?)`, id, g.task, "claude", st.op, st.bound, st.h, in.nonce, in.expiresAt, now, st.plaintext); err != nil {
		t.Fatal(err)
	}
	return id
}

// holds checks §5.2's invariant on row id (#347): sha256(op) == h, op is JCS(ParseP(op)), and a row past the open
// states keeps no plaintext. It returns the row's state, op and plaintext.
func (g *gitRig) holds(t *testing.T, id string) (state, op string, plaintext sql.NullString) {
	t.Helper()
	var h string
	if err := g.s.db.QueryRow(`SELECT state, op, h, plaintext FROM pending WHERE id=?`, id).Scan(&state, &op, &h, &plaintext); err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	p, err := approval.ParseP([]byte(op))
	var c []byte
	if err == nil {
		c, err = p.Canonical()
	}
	switch {
	case err != nil:
		t.Errorf("%s (%s): op is no P: %v", id, state, err)
	case approval.HashHex([]byte(op)) != h:
		t.Errorf("%s (%s): sha256(op) %s, h %s", id, state, approval.HashHex([]byte(op)), h)
	case string(c) != op:
		t.Errorf("%s (%s): JCS(ParseP(op)) %s\nop %s", id, state, c, op)
	case !openState(state) && plaintext.Valid:
		t.Errorf("%s (%s): a final row keeps plaintext %s", id, state, plaintext.String)
	case openState(state):
		// what a human reads before signing: the renderer places every key and checks every text (#346)
		lp, err := loadP(op, h, plaintext, true)
		if err == nil {
			o, _ := ops.Lookup(lp.Name)
			_, err = render.Single(o, &lp.P, lp.plain, false)
		}
		if err != nil {
			t.Errorf("%s (%s): no human can read its P: %v", id, state, err)
		}
	}
	return state, op, plaintext
}

// pOf is row id's P.
func (g *gitRig) pOf(t *testing.T, id string) *approval.P {
	t.Helper()
	var op string
	g.s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, id).Scan(&op)
	p, err := approval.ParseP([]byte(op))
	if err != nil {
		t.Fatalf("%s: %v", id, err)
	}
	return p
}

// fixedIn is a P's inputs with every box value fixed, for goldens and the fuzz target.
func fixedIn(name string, args, bound map[string]any, human bool) pInputs {
	o, _ := ops.Lookup(name)
	in := pInputs{op: o, args: args, bound: bound, agent: "claude", task: "task_01JF0000000000000000000000", trace: "trace_01JF0000000000000000000000",
		chain: []string{"human:boxadmin", "agent:claude"}, epochs: map[string]int64{"task:task_01JF0000000000000000000000": 0, "workspace:claude#1": 3},
		version: "0.6.0", policy: strings.Repeat("4", 64), updatePolicy: approval.HashHex(nil),
		quotes: approval.Quotes{TaskItems: 3, TaskDeny: 1, TraceItems: 8, TraceDeny: 2},
		head:   approval.Head{Segment: 2, Seq: 41, Hash: strings.Repeat("5", 64)}, nonce: "00112233445566778899aabbccddeeff", expiresAt: 1796000900000}
	if human {
		in.agent, in.task, in.trace, in.chain, in.epochs, in.quotes = "", "", "", []string{"human:boxadmin"}, map[string]int64{}, approval.Quotes{}
	}
	return in
}

const markerID = "pnd_01JF0000000000000000000001"

var (
	ghBound   = map[string]any{"remote": "origin", "remoteUrl": "https://github.com/acme/app", "visibility": "private", "ghNodeId": "R_kgDOAbc", "project": "app"}
	sshKey    = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBbB"
	sshFinger = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
)

func with(m map[string]any, kv ...any) map[string]any {
	out := maps.Clone(m)
	for i := 0; i < len(kv); i += 2 {
		out[kv[i].(string)] = kv[i+1]
	}
	return out
}

// writeBound is the test file.write effect's bound inputs for args (#737): its executor's own binding, with the path's
// app the resolver found as number 1, the first app a test box makes (#746).
func writeBound(args map[string]any) map[string]any {
	app, _, _ := strings.Cut(strings.TrimPrefix(str(args, "path"), "/srv/"), "/")
	b, _ := testWrite{}.Bind(nil, &bindCtx{res: resolved{app: accounts.App{M: 1, Name: app}}}, args)
	return b.bound
}

// pCase is one P's inputs: the op, whether a human started it, its args and its bound inputs.
type pCase struct {
	name  string
	human bool
	args  map[string]any
	bound map[string]any
}

// goldenCases are one P of each op with an executor, and a human-started one, from fixed inputs.
func goldenCases() []pCase {
	body := "A body with <, > & a\ttab.\n" + git.Marker(markerID)
	return []pCase{
		{"repo.push", false, map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA},
			with(ghBound, "ref", "refs/heads/agent/claude/x", "oid", oidA)},
		{"gh.pr.create", false, map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "A title", "body": body},
			with(ghBound, "ref", "refs/heads/agent/claude/x", "base", "main", "oid", oidA, "marker", markerID, "bodySha256", sha("A body with <, > & a\ttab.\n"))},
		{"gh.pr.comment", false, map[string]any{"remote": "origin", "number": json.Number("7"), "body": body},
			with(ghBound, "number", int64(7), "marker", markerID, "bodySha256", sha("A body with <, > & a\ttab.\n"))},
		{"gh.issue.comment", false, map[string]any{"remote": "origin", "number": json.Number("7"), "body": body},
			with(ghBound, "number", int64(7), "marker", markerID, "bodySha256", sha("A body with <, > & a\ttab.\n"))},
		{"repo.merge", false, map[string]any{"p": "app", "srcOid": oidB, "dstOid": strings.Repeat("0", 40)},
			map[string]any{"project": "app", "srcOid": oidB, "dstOid": "", "taintsMain": ""}},
		{"repo.create", false, map[string]any{"name": "lib"}, map[string]any{"agent": "claude", "project": "lib"}},
		{"file.write", false, map[string]any{"path": "/srv/a/x", "content": "c"}, writeBound(map[string]any{"path": "/srv/a/x", "content": "c"})},
		{"approver.add", true, map[string]any{"name": "alice", "sshPub": sshKey}, map[string]any{"name": "alice", "sshPub": sshKey, "fingerprint": sshFinger}},
	}
}

// #347 TestPGolden: each op's P from fixed inputs, byte for byte, with its H, its bound inputs and its texts. Every
// one parses, its bound keys are its template's, the one loader gives back its args, and the renderer shows it.
func TestPGolden(t *testing.T) {
	type golden struct {
		Name, P, H, Bound string
		Plaintext         map[string]string
	}
	var got []golden
	for _, c := range goldenCases() {
		st, err := buildP(fixedIn(c.name, c.args, c.bound, c.human))
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		var plain map[string]string
		json.Unmarshal([]byte(st.plaintext), &plain)
		got = append(got, golden{c.name, st.op, st.h, st.bound, plain})
		lp, err := loadP(st.op, st.h, sql.NullString{String: st.plaintext, Valid: true}, true)
		if err != nil {
			t.Fatalf("%s: the loader refuses its own P: %v", c.name, err)
		}
		o, _ := ops.Lookup(c.name)
		var keys []string
		for _, f := range o.Fields {
			if f.From == ops.FromBound {
				keys = append(keys, f.Name)
			}
		}
		slices.Sort(keys)
		if k := slices.Sorted(maps.Keys(lp.Bound)); !slices.Equal(k, keys) {
			t.Errorf("%s: bound keys %v, the template's %v", c.name, k, keys)
		}
		a, _ := json.Marshal(c.args)
		b, _ := json.Marshal(lp.args)
		if !bytes.Equal(a, b) {
			t.Errorf("%s: the effect's args %s, built from %s", c.name, b, a)
		}
		if _, err := render.Single(o, &lp.P, lp.plain, false); err != nil {
			t.Errorf("%s: the renderer refuses its P: %v", c.name, err)
		}
	}
	path := filepath.Join("testdata", "p-golden.json")
	var buf bytes.Buffer
	e := json.NewEncoder(&buf)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	e.Encode(got)
	b := buf.Bytes()
	if *update {
		if err := os.WriteFile(path, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, want) {
		t.Errorf("P's bytes differ from %s (go test ./internal/rootd -run '^TestPGolden$' -update rewrites it):\n%s", path, b)
	}
}

// #347: the builder refuses what would make a P no human can read, or no P at all, and makes nothing.
func TestBuildPRefusals(t *testing.T) {
	cases := goldenCases()
	pr, comment, merge := cases[1], cases[2], cases[4]
	for _, c := range []struct {
		why string
		in  pInputs
	}{
		{"a bound key left out", fixedIn(pr.name, pr.args, func() map[string]any { b := maps.Clone(pr.bound); delete(b, "visibility"); return b }(), false)},
		{"a bound key the template lacks", fixedIn(pr.name, pr.args, with(pr.bound, "number", int64(7)), false)},
		{"a bound value that fails its kind", fixedIn(pr.name, pr.args, with(pr.bound, "oid", ""), false)},
		{"an arg that fails its kind", fixedIn(comment.name, with(comment.args, "remote", "Not A Remote"), comment.bound, false)},
		{"a hash-class arg that is no text", fixedIn(comment.name, with(comment.args, "body", json.Number("1")), comment.bound, false)},
		{"a hash-class arg that is not UTF-8", fixedIn(comment.name, with(comment.args, "body", "a\xffb"), comment.bound, false)},
		{"an op with no template", fixedIn("procedural.set", map[string]any{"body": "a"}, map[string]any{}, false)},
		// #737: a bound list past its cap, and a text left raw where the template binds a hash
		{"an op's list past its cap", fixedIn("app.deploy", map[string]any{"app": "web", "context": "."}, deployBound("egressAdded", hosts(17)), false)},
		{"a bound key of another kind", fixedIn("app.deploy", map[string]any{"app": "web", "context": "."}, deployBound("new", "yes"), false)},
		{"a dstOid the template doesn't take", fixedIn(merge.name, merge.args, with(merge.bound, "dstOid", "main"), false)},
		{"no floor version", func() pInputs { in := fixedIn(pr.name, pr.args, pr.bound, false); in.version = ""; return in }()},
		{"no policy digest", func() pInputs { in := fixedIn(pr.name, pr.args, pr.bound, false); in.policy = ""; return in }()},
		{"no audit head", func() pInputs { in := fixedIn(pr.name, pr.args, pr.bound, false); in.head = approval.Head{}; return in }()},
		{"a task's chain that doesn't end with its agent", func() pInputs {
			in := fixedIn(pr.name, pr.args, pr.bound, false)
			in.chain = []string{"human:boxadmin"}
			return in
		}()},
	} {
		if st, err := buildP(c.in); err == nil {
			t.Errorf("%s: built %s", c.why, st.op)
		}
	}
}

// #347 TestPInputs: a waiting gh.pr.create's P holds every input from its source: the checked args with the hashes of
// its texts (the body with its op marker), the template's bound keys, the task registry's agent, task, chain and trace,
// the taint epochs the floor read, the release version, the policy and update policy digests, the quote counters in the
// row's transaction, auditd's head, the row's nonce and its expiry. With no audit head, or auditd down, no row is made
// and no ask is used.
func TestPInputs(t *testing.T) {
	g := newGitRig(t)
	pol := []byte("delta: none\n")
	if err := os.WriteFile(g.s.cfg.UpdatePolicy, pol, 0o600); err != nil {
		t.Fatal(err)
	}
	trace := g.traceOf(g.task)
	g.s.db.Exec(`UPDATE task_registry SET quote_items=3, quote_deny=1 WHERE task=?`, g.task)
	g.s.db.Exec(`INSERT INTO trace_quota(trace, quote_items, quote_deny) VALUES(?, 8, 2)`, trace)
	title, body := "A title", "A body"
	args := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": title, "body": body}
	_, epochs, err := g.s.effectiveTaint(g.task)
	if err != nil {
		t.Fatal(err)
	}
	head, err := g.s.auditHead() // nothing writes to auditd before the ask's P; its DENY record comes after the reply (#349)
	if err != nil {
		t.Fatal(err)
	}
	d := denialOf(t, "gh.pr.create", args, g.op("gh.pr.create", args))
	p := g.pOf(t, d.ID)
	var nonce, plaintext string
	var exp, created int64
	g.s.db.QueryRow(`SELECT nonce, plaintext, expires_at, created_at FROM pending WHERE id=?`, d.ID).Scan(&nonce, &plaintext, &exp, &created)
	marked := body + git.Marker(d.ID)
	wantArgs := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": hashOf(title), "body": hashOf(marked)}
	wantBound := with(ghBound, "remoteUrl", "https://github.com/acme/app", "ghNodeId", "R_1", "ref", "refs/heads/agent/claude/x", "base", "main",
		"oid", oidA, "marker", d.ID, "bodySha256", sha(body))
	jsonOf := func(v any) string {
		b, _ := json.Marshal(v)
		var x any
		json.Unmarshal(b, &x)
		b, _ = json.Marshal(x)
		return string(b)
	}
	sum := sha256.Sum256(pol)
	for _, c := range []struct {
		what      string
		got, want any
	}{
		{"name", p.Name, "gh.pr.create"},
		{"args", jsonOf(p.Args), jsonOf(wantArgs)},
		{"bound", jsonOf(p.Bound), jsonOf(wantBound)},
		{"agent, task, trace", p.Agent + " " + p.Task + " " + p.Trace, "claude " + g.task + " " + trace},
		{"chain", strings.Join(p.Chain, ","), "human:boxadmin,agent:claude"},
		{"taintEpochs", jsonOf(p.TaintEpochs), jsonOf(epochs)},
		{"floorVersion", p.FloorVersion, g.s.cfg.Version},
		{"policyDigest", p.PolicyDigest, g.s.policy.Load().Digest()},
		{"updatePolicyDigest", p.UpdatePolicyDigest, hex.EncodeToString(sum[:])},
		{"quotes", p.Quotes, approval.Quotes{TaskItems: 3, TaskDeny: 1, TraceItems: 8, TraceDeny: 2}},
		{"auditHead", p.AuditHead, head},
		{"nonce", p.Nonce, nonce},
		{"expiresAt", p.ExpiresAt, exp},
		{"expiresAt - created_at", exp - created, askTTL.Milliseconds()},
		{"plaintext", func() (m map[string]string) { json.Unmarshal([]byte(plaintext), &m); return m }(), map[string]string{"title": title, "body": marked}},
	} {
		if jsonOf(c.got) != jsonOf(c.want) {
			t.Errorf("%s: %v, want %v", c.what, c.got, c.want)
		}
	}
	if len(p.Nonce) != 32 || p.Batch != nil {
		t.Errorf("nonce %q, batch %v", p.Nonce, p.Batch)
	}
	if !g.durable(p.AuditHead) {
		t.Errorf("auditHead %+v names no record in its segment", p.AuditHead)
	}
	// with no update policy, its digest is of no bytes
	os.Remove(g.s.cfg.UpdatePolicy)
	args2 := with(args, "body", "Another body")
	if p2 := g.pOf(t, denialOf(t, "gh.pr.create", args2, g.op("gh.pr.create", args2)).ID); p2.UpdatePolicyDigest != approval.HashHex(nil) {
		t.Errorf("no update policy: %s", p2.UpdatePolicyDigest)
	}

	// auditd down: no row, no ask used. First audit.head alone, then all of auditd.
	asks := func() (used, created, rows int) {
		g.s.db.QueryRow(`SELECT asks_used, asks_created FROM task_registry WHERE task=?`, g.task).Scan(&used, &created)
		g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&rows)
		return
	}
	q := g.s.auditQ
	g.s.auditQ = func(r map[string]any) (map[string]any, error) {
		if r["type"] == "audit.head" {
			return map[string]any{"ok": false, "code": "AUDIT_UNAVAILABLE"}, nil
		}
		return q(r)
	}
	u0, c0, n0 := asks()
	args3 := with(args, "body", "A third body")
	if d := denialOf(t, "gh.pr.create", args3, g.op("gh.pr.create", args3)); d.Code != "AUDIT_UNAVAILABLE" {
		t.Errorf("no audit head: %s", d.JSON())
	}
	if u, c, n := asks(); u != u0 || c != c0 || n != n0 {
		t.Errorf("no audit head: asks used %d, created %d, rows %d; before %d %d %d", u, c, n, u0, c0, n0)
	}
	g.s.auditQ = q
	g.a.Close()
	if d := denialOf(t, "gh.pr.create", args3, g.op("gh.pr.create", args3)); d.Code != "AUDIT_UNAVAILABLE" {
		t.Errorf("auditd down: %s", d.JSON())
	}
	if u, c, n := asks(); u != u0 || c != c0 || n != n0 {
		t.Errorf("auditd down: asks used %d, created %d, rows %d; before %d %d %d", u, c, n, u0, c0, n0)
	}
}

// durable is whether head names a record on the disk: the line at its seq in its segment has its hash.
func (g *gitRig) durable(head approval.Head) bool {
	seg, _ := os.ReadFile(filepath.Join(g.dir, audit.SegName(uint64(head.Segment))))
	for _, l := range bytes.Split(seg, []byte("\n")) {
		var r struct {
			Seq int64 `json:"seq"`
		}
		if json.Unmarshal(l, &r) == nil && r.Seq == head.Seq {
			return approval.HashHex(l) == head.Hash
		}
	}
	return false
}

// #133: every P carries auditd's head from its row's making: an agent's ask, a human-started P, a re-pend and a
// re-offer each bind the head audit.head answered for that row, a durable record, and the row keeps it while the
// chain moves on.
func TestPAuditHead(t *testing.T) {
	g := newGitRig(t)
	var answered []approval.Head // each head audit.head gave, in order
	q := g.s.auditQ
	g.s.auditQ = func(r map[string]any) (map[string]any, error) {
		rep, err := q(r)
		if r["type"] == "audit.head" && rep["ok"] == true {
			var h struct{ Head approval.Head }
			b, _ := json.Marshal(rep)
			json.Unmarshal(b, &h)
			answered = append(answered, h.Head)
		}
		return rep, err
	}
	type row struct {
		what, id string
		head     approval.Head
	}
	var rows []row
	bound := func(what, id string) {
		t.Helper()
		p := g.pOf(t, id)
		if len(answered) == 0 || p.AuditHead != answered[len(answered)-1] || !g.durable(p.AuditHead) {
			t.Fatalf("%s: P's auditHead %+v, audit.head gave %+v", what, p.AuditHead, answered)
		}
		if len(rows) > 0 && p.AuditHead.Seq <= rows[len(rows)-1].head.Seq {
			t.Errorf("%s: head %+v, not after the last row's %+v", what, p.AuditHead, rows[len(rows)-1].head)
		}
		rows = append(rows, row{what, id, p.AuditHead})
		if err := g.s.audit(map[string]any{"type": "WRITER_DEL", "holder": "task:none"}); err != nil { // the chain moves on
			t.Fatal(err)
		}
	}
	args := map[string]any{"remote": "origin", "number": 7, "body": "hello"}
	ask := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
	bound("an agent's ask", ask)
	o, _ := ops.Lookup("approver.add")
	rep := g.s.humanP(o, "boxadmin", "", map[string]any{"name": "alice", "sshPub": sshKey},
		map[string]any{"name": "alice", "sshPub": sshKey, "fingerprint": sshFinger}, map[string]int64{})
	bound("a human-started P", rep["pending"].(string))
	task := g.taskOf(t, "admin:x", 1)
	id, release := g.heldApproval(t, task, "gh.pr.comment", with(args, "body", "re-pend me"))
	if err := g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "connect:example.com:443"}); err != nil {
		t.Fatal(err)
	}
	release()
	bound("a re-pend", g.nextOf(id))
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec": // GitHub's answer doesn't settle the POST
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 504 Gateway Timeout"}, nil
		case "reconcile":
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}
	if ap := g.approve(t, ask); ap["state"] != "indeterminate" {
		t.Fatalf("approve: %v", ap)
	}
	bound("a re-offer", g.nextOf(ask))
	now, err := g.s.auditHead()
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rows {
		if h := g.pOf(t, r.id).AuditHead; h != r.head || h == now {
			t.Errorf("%s: P's auditHead %+v now, %+v at its making, auditd's head %+v", r.what, h, r.head, now)
		}
	}
}

// #347 TestMatchKey: the match key is approval.MatchKey(name, args minus the free text, bound minus the marker and a
// merge's taintsMain), pinned
// per git op. It holds no task, no marker and no free text: a new title alone is the same question, a new body a new
// one (its hash, taken before the marker, is in bound).
func TestMatchKey(t *testing.T) {
	g := newGitRig(t)
	pr := func(title, body string) map[string]any {
		return map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": title, "body": body}
	}
	for _, c := range []struct {
		name string
		args map[string]any
		want string
	}{
		{"repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}, "d54c90db0eb0b67b39299a77fff843f9178ba447841bc62c114b3aa4fcab8399"},
		{"gh.pr.create", pr("t", "b"), "e9701e20fa0f674133c9ddd790cd705565a0d3bfcd0f7cba374f81642f8d49e0"},
		{"gh.pr.create", pr("another title", "b"), "e9701e20fa0f674133c9ddd790cd705565a0d3bfcd0f7cba374f81642f8d49e0"},
		{"gh.pr.create", pr("t", "another body"), "33d90fce7805d6fbf69cd144061fa2cb7d09927cdc440245a6d16e6b0109e366"},
		{"gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "hello"}, "892d8ff47b7d64c82a91002e32d4090608b368e88720167c286bfd225283beab"},
		{"gh.issue.comment", map[string]any{"remote": "origin", "number": 7, "body": "hello"}, "f91467c4fb6d01b564d0a9721cda500b1c49feff71e60d2d3b6182aba8f68d89"},
		{"repo.merge", map[string]any{"p": "app", "srcOid": oidB, "dstOid": oidA}, "0642c752e5bbaac8ea0f76f207b8b76a27171d78f83cda1204637a0f7aad3a36"},
	} {
		g.task, g.c = g.startTask(t) // one ask per task: the key is task-free, the budget is not
		d := denialOf(t, c.name, c.args, g.op(c.name, c.args))
		var key string
		if err := g.s.db.QueryRow(`SELECT match_key FROM pending WHERE id=?`, d.ID).Scan(&key); err != nil {
			t.Fatalf("%s: %s: %v", c.name, d.Code, err)
		}
		o, _ := ops.Lookup(c.name)
		p := g.pOf(t, d.ID)
		structural, bound := map[string]any{}, maps.Clone(p.Bound)
		for k, v := range p.Args {
			if !slices.Contains(o.FreeText, k) {
				structural[k] = v
			}
		}
		delete(bound, "marker")
		if v, ok := bound["taintsMain"]; ok { // #949: whether the merge taints main is no part of the question
			delete(bound, "taintsMain")
			for _, v := range []any{v, true, false} {
				b := binding{args: p.Args, bound: with(bound, "taintsMain", v)}
				if k, err := matchKey(o, b); err != nil || k != key {
					t.Errorf("%s with taintsMain %v: match key %s, want %s (%v)", c.name, v, k, key, err)
				}
			}
		}
		if k, err := approval.MatchKey(c.name, structural, bound); err != nil || k != key {
			t.Errorf("%s: match key %s, approval.MatchKey of its P %s (%v)", c.name, key, k, err)
		}
		if key != c.want {
			t.Errorf("%s %v: match key %s, want %s", c.name, c.args, key, c.want)
		}
	}
}

// #347 TestHEveryState: through every move a row makes, sha256(op) == h, op is JCS(ParseP(op)) and never changes, and
// outside pending, approved and executing the row keeps no plaintext: denied by a human or by the task's end, expired
// waiting or approved, refused at the re-check or by recovery, failed, executed, and indeterminate with its re-offer.
func TestHEveryState(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	const text = "words that must not stay"
	first := map[string]string{}
	ask := func(n int) string {
		t.Helper()
		args := map[string]any{"remote": "origin", "number": n, "body": text}
		id := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
		st, op, pt := g.holds(t, id)
		if st != "pending" || !strings.Contains(pt.String, text) || strings.Contains(op, text) {
			t.Fatalf("%s: %s, op %s, plaintext %v", id, st, op, pt)
		}
		first[id] = op
		return id
	}
	moved := func(id, state, reason string) {
		t.Helper()
		st, op, _ := g.holds(t, id)
		var r sql.NullString
		g.s.db.QueryRow(`SELECT reason FROM pending WHERE id=?`, id).Scan(&r)
		if st != state || r.String != reason || op != first[id] {
			t.Errorf("%s: %s %q, want %s %q; op %s, first %s", id, st, r.String, state, reason, op, first[id])
		}
	}
	approve := func(id string) reply {
		return g.approve(t, id)
	}
	approved := func(id string, at time.Time) {
		g.s.db.Exec(`UPDATE pending SET state='approved', signer='boxadmin:admin', approved_at=? WHERE id=?`, at.UnixMilli(), id)
		moved(id, "approved", "")
	}

	d := ask(1) // executed
	approve(d)
	moved(d, "executed", "")
	d = ask(2) // denied by a human
	g.s.pendingAdmin(request{Op: "pending.deny", ID: d}, "boxadmin:admin")
	moved(d, "denied", "ASK_DENIED")
	d = ask(3) // expired waiting
	g.s.db.Exec(`UPDATE pending SET created_at=created_at-60000, expires_at=created_at-59999 WHERE id=?`, d)
	g.s.expireAll()
	moved(d, "expired", "ASK_EXPIRED")
	d = ask(4) // expired approved: execute's own expiry
	approved(d, time.Now().Add(-16*time.Minute))
	g.s.execute(d)
	moved(d, "expired", "STALE:approval_expired")
	d = ask(5) // refused at the re-check
	g.node = "R_other"
	approve(d)
	g.node = "R_1"
	moved(d, "refused", "STALE:remote_changed")
	d = ask(6) // failed: GitHub refused the write
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" {
			return map[string]any{"ok": false, "what": "not_found", "detail": "gone"}, nil
		}
		return g.fakeGit(m)
	}
	approve(d)
	moved(d, "failed", "REMOTE_REJECTED:not_found")
	d = ask(7) // indeterminate: the outcome is unknown and the comment is not on the remote; its re-offer holds too
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec":
			return map[string]any{"ok": false, "unknown": true}, nil
		case "reconcile":
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}
	approve(d)
	g.gitFn = g.fakeGit
	moved(d, "indeterminate", "INDETERMINATE")
	var re string
	g.s.db.QueryRow(`SELECT id FROM pending WHERE task=? AND kind='free'`, g.task).Scan(&re)
	var rt map[string]string
	st, op, pt := g.holds(t, re)
	if json.Unmarshal([]byte(pt.String), &rt); st != "pending" || rt["body"] != text+git.Marker(d) || g.pOf(t, re).Bound["marker"] != d ||
		strings.Contains(op, text) {
		t.Errorf("re-offer %s of %s: %s, plaintext %v, op %s", re, d, st, pt, op)
	}
	d = ask(8) // refused by recovery: claimed, then rootd stopped before its INTENT
	approved(d, time.Now())
	moveTo(t, g.s.db, d, "executing")
	moved(d, "executing", "")
	g.s.reconcileStart()
	moved(d, "refused", "BUSY")
	// the task ends canceled: its open ask and its approved one
	d3, d4 := ask(9), ask(10)
	approved(d4, time.Now())
	if n, err := g.s.tasks.end(g.task, "claude", "canceled", false); n != 1 || err != nil {
		t.Fatalf("end: %d %v", n, err)
	}
	moved(d3, "denied", "TASK_ENDED")
	moved(d4, "denied", "TASK_ENDED")
	var left int
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE plaintext LIKE ?`, "%"+text+"%").Scan(&left)
	if left != 0 {
		t.Errorf("%d rows keep the text", left)
	}
}

// #347 (F1.22): a row's final state and its plaintext's end are one statement. With that statement failing, a deny and
// a finish leave the row open with its text; once it can run, the row is final with no text and its op as it was. The
// table's CHECK refuses any final row that still holds one.
func TestFinalStateClearsPlaintext(t *testing.T) {
	g := newGitRig(t)
	const text = "words that must not stay"
	ask := func(n int) string {
		args := map[string]any{"remote": "origin", "number": n, "body": text}
		return denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
	}
	d1, d2 := ask(1), ask(2)
	moveTo(t, g.s.db, d2, "executing")
	if _, err := g.s.db.Exec(`CREATE TRIGGER kept BEFORE UPDATE OF state ON pending WHEN NEW.state NOT IN ('pending','approved','executing')
		BEGIN SELECT RAISE(ABORT, 'kept'); END`); err != nil {
		t.Fatal(err)
	}
	r := g.s.pendingAdmin(request{Op: "pending.deny", ID: d1}, "boxadmin:admin")
	g.s.finish(d2, "refused", "BUSY", nil)
	for id, want := range map[string]string{d1: "pending", d2: "executing"} {
		if st, _, pt := g.holds(t, id); st != want || !strings.Contains(pt.String, text) {
			t.Errorf("%s with the move failing: %s, want %s with its text", id, st, want)
		}
	}
	if r["ok"] != false {
		t.Errorf("a deny whose move failed: %v", r)
	}
	g.s.db.Exec(`DROP TRIGGER kept`)
	was := map[string]string{}
	for _, id := range []string{d1, d2} {
		_, was[id], _ = g.holds(t, id)
	}
	if r := g.s.pendingAdmin(request{Op: "pending.deny", ID: d1}, "boxadmin:admin"); r["state"] != "denied" {
		t.Fatalf("deny: %v", r)
	}
	g.s.finish(d2, "refused", "BUSY", nil)
	for id, want := range map[string]string{d1: "denied", d2: "refused"} {
		if st, op, pt := g.holds(t, id); st != want || pt.Valid || op != was[id] {
			t.Errorf("%s: %s %v, want %s with no text and op unchanged", id, st, pt, want)
		}
	}
	if _, err := g.s.db.Exec(`UPDATE pending SET plaintext='{}' WHERE id=?`, d1); err == nil {
		t.Error("a final row took plaintext")
	}
}

// #347 TestEffectPlaintext: the effect gets P's args with the checked texts, and the INTENT P's args as stored. An
// edited, missing or extra text refuses the row EFFECT_FAILED with no INTENT and no effect.
func TestEffectPlaintext(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	const text = "the comment's own words"
	ask := func(n int) string {
		args := map[string]any{"remote": "origin", "number": n, "body": text}
		return denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
	}
	d := ask(1)
	if ap := g.approve(t, d); ap["state"] != "executed" {
		t.Fatalf("approve: %v", ap)
	}
	var exec map[string]any
	for _, c := range g.calls {
		if c["call"] == "exec" && c["id"] == d {
			exec = c
		}
	}
	if a, _ := exec["args"].(map[string]any); a["body"] != text+git.Marker(d) {
		t.Errorf("the effect's args: %v", exec["args"])
	}
	in := g.record("INTENT", d)
	if !strings.Contains(in, `"body":{"sha256":"`+sha(text+git.Marker(d))+`","len":`+fmtInt(len(text+git.Marker(d)))+`}`) || strings.Contains(in, text) {
		t.Errorf("INTENT: %s", in)
	}
	for i, why := range []string{"an edited text", "no text", "no plaintext", "an extra text", "a text of an arg P doesn't hash"} {
		id := ask(i + 2)
		body := text + git.Marker(id)
		var v any // NULL: no plaintext
		switch i {
		case 0:
			v = jsonText(map[string]string{"body": "the comment's own wordz" + git.Marker(id)})
		case 1:
			v = "{}"
		case 3:
			v = jsonText(map[string]string{"body": body, "title": "t"})
		case 4:
			v = jsonText(map[string]string{"body": body, "remote": "origin"})
		}
		if _, err := g.s.db.Exec(`UPDATE pending SET plaintext=? WHERE id=?`, v, id); err != nil {
			t.Fatal(err)
		}
		before := g.execs()
		rep := g.approve(t, id)
		if rep["state"] != "refused" || rep["reason"] != "EFFECT_FAILED" || g.execs() != before || g.record("INTENT", id) != "" {
			t.Errorf("%s: %v, %d execs, INTENT %q", why, rep, g.execs()-before, g.record("INTENT", id))
		}
		g.holds(t, id)
	}
}

func fmtInt(n int) string { b, _ := json.Marshal(n); return string(b) }

// adminLine is one request line on rootd-admin.sock from this process's user, and the reply line as rootd writes it.
func (g *gitRig) adminLine(t *testing.T, req map[string]any) []byte {
	t.Helper()
	b, _ := json.Marshal(req)
	return g.s.lineFrom(sockAdmin, peer{uid: uint32(os.Getuid())}, b)
}

// #347 TestPendingGet: pending.get{id} is {ok, id, state, h, p, plaintext, registryDigest, related, reason, next}, with p
// P's own bytes as a string that hashes to h and the row's texts while it is open; '<', '>' and '&' stay one byte each
// on the wire. Once the row is final its plaintext is {}. A malformed id, a missing row and a row that holds no P are
// one not_found, and pending.list carries no text. A batch row adds each member's row.
func TestPendingGet(t *testing.T) {
	g := newGitRig(t)
	const text = "a <b> & c"
	args := map[string]any{"remote": "origin", "number": 7, "body": text}
	d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
	line := g.adminLine(t, map[string]any{"op": "pending.get", "id": d})
	if !bytes.Contains(line, []byte(text)) || bytes.Contains(line, []byte(`\u003c`)) || bytes.Contains(line, []byte(`\u0026`)) {
		t.Errorf("the reply line escapes HTML: %s", line)
	}
	var rep map[string]any
	if err := json.Unmarshal(line, &rep); err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(maps.Keys(rep))
	if want := []string{"h", "id", "label", "next", "ok", "p", "plaintext", "reason", "registryDigest", "related", "state", "tainted"}; !slices.Equal(keys, want) {
		t.Errorf("reply keys %v, want %v", keys, want)
	}
	p, _ := rep["p"].(string)
	var op string
	g.s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, d).Scan(&op)
	pt, _ := rep["plaintext"].(map[string]any)
	if rep["ok"] != true || rep["id"] != d || rep["state"] != "pending" || p != op || approval.HashHex([]byte(p)) != rep["h"] ||
		pt["body"] != text+git.Marker(d) || len(pt) != 1 || rep["registryDigest"] != ops.Digest() || rep["related"] != false ||
		rep["reason"] != "" || rep["next"] != "" {
		t.Errorf("pending.get: %s", line)
	}
	if _, err := approval.ParseP([]byte(p)); err != nil {
		t.Errorf("p is no P: %v", err)
	}
	if l := g.adminLine(t, map[string]any{"op": "pending.list"}); bytes.Contains(l, []byte(text)) || bytes.Contains(l, []byte("plaintext")) {
		t.Errorf("pending.list carries the text: %s", l)
	}
	g.s.pendingAdmin(request{Op: "pending.deny", ID: d}, "boxadmin:admin")
	final := g.s.pendingGet(d)
	if fp, _ := final["plaintext"].(map[string]string); final["state"] != "denied" || final["reason"] != "ASK_DENIED" || len(fp) != 0 || fp == nil || final["p"] != op {
		t.Errorf("a final row: %v", final)
	}
	// not_found: a malformed id, a missing row, and rows that hold no P this release reads
	g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES('pnd_01JF0000000000000000000009', ?, 'claude', '{"name":"gh.pr.comment","args":{}}', '{}', ?, 'n9', 'pending', 'k', 2, 1)`, g.task, sha("x"))
	edited := g.storeP(t, "repo.create", map[string]any{"name": "lib"}, map[string]any{"agent": "claude", "project": "lib"})
	g.s.db.Exec(`UPDATE pending SET h=? WHERE id=?`, sha("other"), edited)
	for _, id := range []string{"", "x", "pnd_lowercase", strings.ToLower(ids.New(ids.Pending)), ids.New(ids.Pending), "pnd_01JF0000000000000000000009", edited} {
		if r := g.s.pendingGet(id); r["ok"] != false || r["reason"] != "not_found" || len(r) != 2 {
			t.Errorf("pending.get %q: %v", id, r)
		}
	}

	// a batch row: its BatchP, then its members' rows, each the P whose H the BatchP lists
	batch := ids.New(ids.Pending)
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	prArgs := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b" + git.Marker(batch)}
	var members []approval.Member
	var mids []string
	for i, m := range []struct {
		name        string
		args, bound map[string]any
	}{{"repo.push", push, with(ghBound, "remoteUrl", "https://github.com/acme/app", "ghNodeId", "R_1", "ref", "refs/heads/agent/claude/x", "oid", oidA)},
		{"gh.pr.create", prArgs, with(ghBound, "remoteUrl", "https://github.com/acme/app", "ghNodeId", "R_1", "ref", "refs/heads/agent/claude/x",
			"base", "main", "oid", oidA, "marker", batch, "bodySha256", sha("b"))}} {
		o, _ := ops.Lookup(m.name)
		in := pInputs{op: o, args: m.args, bound: m.bound, agent: "claude", task: g.task, trace: g.traceOf(g.task), chain: []string{"human:boxadmin", "agent:claude"},
			batch: &approval.Batch{ID: batch, Idx: int64(i), N: 2}}
		if err := g.s.fill(&in, time.Now().UnixMilli()); err != nil {
			t.Fatal(err)
		}
		st, err := buildP(in)
		if err != nil {
			t.Fatal(err)
		}
		id := ids.New(ids.Pending)
		g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, batch, batch_idx, expires_at, created_at, plaintext)
			VALUES(?,?,'claude',?,?,?,?,'pending','k',?,?,?,?,?)`, id, g.task, st.op, st.bound, st.h, in.nonce, batch, i, in.expiresAt, 1, st.plaintext)
		members, mids = append(members, approval.Member{Idx: int64(i), Name: m.name, H: st.h}), append(mids, id)
	}
	bp := approval.BatchP{Name: "ask.batch", Shape: "push+pr", Remote: "origin", Members: members, Agent: "claude", Task: g.task,
		Chain: []string{"human:boxadmin", "agent:claude"}, Trace: g.traceOf(g.task), AuditHead: approval.Head{Segment: 1, Seq: 1, Hash: sha("h")},
		Nonce: strings.Repeat("ab", 16), ExpiresAt: time.Now().Add(time.Hour).UnixMilli()}
	c, err := bp.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, plaintext)
		VALUES(?,?,'claude',?,'{}',?,'nb','pending','kb',?,1,'{}')`, batch, g.task, string(c), approval.HashHex(c), bp.ExpiresAt)
	r := g.s.pendingGet(batch)
	ms, _ := r["members"].([]map[string]any)
	if r["ok"] != true || r["p"] != string(c) || len(ms) != 2 || ms[1]["id"] != mids[1] || ms[1]["h"] != members[1].H || ms[0]["idx"] != 0 ||
		ms[1]["plaintext"].(map[string]string)["body"] != "b"+git.Marker(batch) || ms[1]["related"] != false {
		t.Errorf("a batch row: %v", r)
	}
	if _, ok := ms[0]["p"].(string); !ok {
		t.Errorf("a member's p: %v", ms[0]["p"])
	}
	g.s.db.Exec(`UPDATE pending SET batch_idx=5 WHERE id=?`, mids[1])
	if r := g.s.pendingGet(batch); r["reason"] != "not_found" {
		t.Errorf("a batch with a member missing: %v", r)
	}
}

// #347 TestHumanP: a human-started P has no task, trace or quotes, the human alone in its chain, the taint epochs its
// caller read, and no ask budget, cap, match key or alert. Approved, execute skips the task re-check and its INTENT is
// the admin's. With no audit head there is no row.
func TestHumanP(t *testing.T) {
	g := newGitRig(t)
	ran := 0
	real := executors["approver.add"]
	executors["approver.add"] = fakeExecutor{ran: &ran}
	t.Cleanup(func() { executors["approver.add"] = real })
	o, _ := ops.Lookup("approver.add")
	args := map[string]any{"name": "alice", "sshPub": sshKey}
	bound := map[string]any{"name": "alice", "sshPub": sshKey, "fingerprint": sshFinger}
	var used0 int
	g.s.db.QueryRow(`SELECT asks_used FROM task_registry WHERE task=?`, g.task).Scan(&used0)
	alerts := len(g.alerts)
	rep := g.s.humanP(o, "boxadmin", "", args, bound, map[string]int64{})
	id, _ := rep["pending"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, id) || len(rep) != 3 {
		t.Fatalf("humanP: %v", rep)
	}
	var task, agent, kind, key, human string
	var h string
	g.s.db.QueryRow(`SELECT task, agent, kind, match_key, human, h FROM pending WHERE id=?`, id).Scan(&task, &agent, &kind, &key, &human, &h)
	p := g.pOf(t, id)
	if task != "" || agent != "" || kind != "ask" || key != "" || human != "boxadmin" || h != rep["h"] {
		t.Errorf("row: task %q agent %q kind %q key %q human %q h %q", task, agent, kind, key, human, h)
	}
	if p.Task != "" || p.Trace != "" || p.Agent != "" || strings.Join(p.Chain, ",") != "human:boxadmin" || p.Quotes != (approval.Quotes{}) ||
		len(p.TaintEpochs) != 0 || p.FloorVersion != "0.6.0" {
		t.Errorf("P: %+v", p)
	}
	g.holds(t, id)
	var used int
	g.s.db.QueryRow(`SELECT asks_used FROM task_registry WHERE task=?`, g.task).Scan(&used)
	if used != used0 || len(g.alerts) != alerts {
		t.Errorf("asks used %d (before %d), alerts %v", used, used0, g.alerts[alerts:])
	}
	// the agent it affects, and the epochs of what it binds
	rep2 := g.s.humanP(o, "boxadmin", "claude", with(args, "name", "bob"), with(bound, "name", "bob"), map[string]int64{"workspace:claude#1": 2})
	if p2 := g.pOf(t, rep2["pending"].(string)); p2.Agent != "claude" || p2.TaintEpochs["workspace:claude#1"] != 2 || len(p2.TaintEpochs) != 1 {
		t.Errorf("an agent's human-started P: %+v", p2)
	}
	// approved: no task to re-check, and the INTENT is origin admin with the human's chain, its h and bound
	ap := g.approve(t, id)
	in := g.record("INTENT", id)
	if ap["state"] != "executed" || ran != 1 || !strings.Contains(in, `"origin":"admin"`) || !strings.Contains(in, `"chain":["human:boxadmin"]`) ||
		!strings.Contains(in, `"h":"`+h+`"`) || !strings.Contains(in, `"fingerprint":"`+sshFinger+`"`) {
		t.Errorf("approve: %v, ran %d, INTENT %s", ap, ran, in)
	}
	// no audit head: no row
	q := g.s.auditQ
	g.s.auditQ = func(r map[string]any) (map[string]any, error) {
		if r["type"] == "audit.head" {
			return nil, errors.New("down")
		}
		return q(r)
	}
	var n0, n int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&n0)
	if rep := g.s.humanP(o, "boxadmin", "", with(args, "name", "carol"), with(bound, "name", "carol"), nil); rep["ok"] != false {
		t.Errorf("no audit head: %v", rep)
	}
	if g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&n); n != n0 {
		t.Errorf("no audit head: %d rows, before %d", n, n0)
	}
}

// fakeExecutor runs an admin op's effect in a test: it counts.
type fakeExecutor struct{ ran *int }

func (fakeExecutor) Bind(*server, *bindCtx, map[string]any) (binding, reply)  { return binding{}, nil }
func (fakeExecutor) Recheck(*server, string, pendingP, json.RawMessage) reply { return nil }
func (f fakeExecutor) Effect(*server, string, pendingP, json.RawMessage) effectOut {
	*f.ran++
	return effectOut{}
}
func (fakeExecutor) Reconcile(s *server, row pendingRow, p pendingP) reply {
	return s.result(row.ID, p, "indeterminate", floor(ops.Indeterminate, "", p.Name), nil, "")
}

// #347 TestLegacyRows: at the first start a row an earlier release stored, with no valid P, is never approved. Pending
// or approved, it expires; executing, recovery settles it by its op id: no INTENT is refused, a RESULT gives its state,
// an INTENT alone is looked for and never run again. Every such row, final ones too, keeps its args only as the audit
// classes leave them (F1.22), and pending.get finds none. An older rootd.db gains plaintext and human, with the CHECK.
func TestLegacyRows(t *testing.T) {
	g := newGitRig(t)
	legacy := func(state, text string, hashed bool) string {
		id := ids.New(ids.Pending)
		body := any(text + git.Marker(id))
		if hashed {
			body = ops.Hashed(body)
		}
		op, _ := json.Marshal(map[string]any{"name": "gh.pr.comment", "args": map[string]any{"remote": "origin", "number": 7, "body": body},
			"agent": "claude", "task": g.task, "chain": []string{"human:boxadmin", "agent:claude"}, "taintEpochs": map[string]int64{}})
		bound, _ := json.Marshal(git.Bound{Remote: "origin", URL: "https://github.com/acme/app", NodeID: "R_1", Visibility: "private", Project: "app",
			Number: 7, Marker: id, BodyHash: sha(text)})
		earlier(t, g.s.db, `INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, approved_at)
			VALUES(?,?,'claude',?,?,?,?,?,'k',?,?,?)`, id, g.task, string(op), string(bound), sha("old"+id), "n"+id, state,
			time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli(), time.Now().UnixMilli())
		return id
	}
	intent := func(id string) {
		if err := g.s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "gh.pr.comment", "origin": "gate", "agent": "claude", "task": g.task,
			"args": map[string]any{"remote": "origin", "number": 7, "body": ops.Hashed("x")}, "chain": []string{"human:boxadmin", "agent:claude"},
			"taintEpochs": map[string]int64{}}); err != nil {
			t.Fatal(err)
		}
	}
	pend, appr := legacy("pending", "old text one", false), legacy("approved", "old text two", false)
	noIntent, withResult, intentOnly := legacy("executing", "old text three", false), legacy("executing", "old text four", false), legacy("executing", "old text five", false)
	done, clean := legacy("executed", "old text six", false), legacy("denied", "old text seven", true)
	intent(withResult)
	g.s.audit(map[string]any{"type": "RESULT", "opId": withResult, "status": "executed"})
	intent(intentOnly)
	var cleanOp string
	g.s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, clean).Scan(&cleanOp)

	g.s.reconcileStart()
	if got := g.s.pendingIDs(`state='executing'`); !slices.Equal(got, []string{intentOnly}) {
		t.Errorf("left for the sweep: %v, want %s", got, intentOnly)
	}
	g.s.sweep()
	for id, want := range map[string]string{pend: "expired", appr: "expired", noIntent: "refused", withResult: "executed", intentOnly: "executed",
		done: "executed", clean: "denied"} {
		var st, op string
		var pt sql.NullString
		g.s.db.QueryRow(`SELECT state, op, plaintext FROM pending WHERE id=?`, id).Scan(&st, &op, &pt)
		if st != want || strings.Contains(op, "old text") || pt.Valid || !strings.Contains(op, `"sha256":"`) {
			t.Errorf("%s: %s, want %s; op %s, plaintext %v", id, st, want, op, pt)
		}
		if r := g.s.pendingGet(id); r["reason"] != "not_found" {
			t.Errorf("pending.get %s: %v", id, r)
		}
	}
	var op string
	if g.s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, clean).Scan(&op); op != cleanOp {
		t.Errorf("a scrubbed row changed again: %s, was %s", op, cleanOp)
	}
	if ap := g.approve(t, pend); ap["ok"] == true || g.execs() != 0 {
		t.Errorf("an old row was approved: %v, %d execs", ap, g.execs())
	}
	// an old pending row recovery has not seen yet still never runs: execute's loader refuses it
	late := legacy("approved", "old text eight", false)
	if rep := g.s.execute(late); rep["state"] != "refused" || rep["reason"] != "EFFECT_FAILED" || g.execs() != 0 || g.record("INTENT", late) != "" {
		t.Errorf("execute of an old row: %v, %d execs", rep, g.execs())
	}

	// an older rootd.db's pending table gains plaintext and human, with plaintext's CHECK
	path := filepath.Join(t.TempDir(), "rootd.db")
	db, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE pending(id TEXT PRIMARY KEY, task TEXT NOT NULL, agent TEXT NOT NULL, op TEXT NOT NULL CHECK(json_valid(op)),
		bound TEXT NOT NULL CHECK(json_valid(bound)), h TEXT UNIQUE NOT NULL, nonce TEXT UNIQUE NOT NULL,
		state TEXT NOT NULL CHECK(state IN ('pending','approved','executing','executed','refused','failed','indeterminate','denied','expired')),
		signer TEXT, reason TEXT, result TEXT CHECK(result IS NULL OR json_valid(result)), match_key TEXT NOT NULL,
		batch TEXT, batch_idx INTEGER, expires_at INTEGER NOT NULL, approved_at INTEGER, created_at INTEGER NOT NULL,
		CHECK(expires_at > created_at), CHECK((batch IS NULL) = (batch_idx IS NULL))) STRICT;
		INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES('pnd_OLD','task_T','claude','{}','{}','h','n','executed','k',2,1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = OpenDB(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var pt, human sql.NullString
	if err := db.QueryRow(`SELECT plaintext, human FROM pending WHERE id='pnd_OLD'`).Scan(&pt, &human); err != nil || pt.Valid || human.Valid {
		t.Fatalf("the old row: %v %v %v", err, pt, human)
	}
	if _, err := db.Exec(`UPDATE pending SET plaintext='{}' WHERE id='pnd_OLD'`); err == nil {
		t.Error("an old final row took plaintext")
	}
	if _, err := db.Exec(`INSERT INTO trace_quota(trace) VALUES('trace_X')`); err != nil {
		t.Errorf("no trace_quota: %v", err)
	}
	if _, err := db.Exec(`INSERT INTO trace_quota(trace, quote_items) VALUES('trace_Y', 'many')`); err == nil {
		t.Error("trace_quota is not STRICT")
	}
}

// hosts is n host:port entries, sorted.
func hosts(n int) []any {
	var h []any
	for i := range n {
		h = append(h, fmt.Sprintf("h%02d.example:443", i))
	}
	return h
}

// deployBound is a new app's app.deploy bound inputs as its binder will bind them (#747), plus kv: the Containerfile and
// the diff as their texts, which the builder hashes.
func deployBound(kv ...any) map[string]any {
	return with(map[string]any{"app": "web", "appId": int64(0), "new": true, "casDigest": sha("ctx"), "baseDigest": sha("base"),
		"manifestHash": sha("manifest"), "containerfileDigest": sha("cf"), "port": int64(8000), "exposure": "tailnet",
		"egressAdded": []any{"api.example.com:443"}, "egressRemoved": []any{}, "secretsFound": int64(1), "serviceReused": "",
		"containerfile": "FROM docker.io/library/debian@sha256:" + sha("base") + "\nCMD [\"/app\"]", "diff": "add Containerfile"}, kv...)
}

// m7Cases are milestone 7's templated ops (#737), with no executor yet, as their binders will bind them: FuzzBuildP
// builds them beside the golden cases.
func m7Cases() []pCase {
	entry := map[string]any{"op": "Inst", "package": "hello", "arch": "arm64", "old": "", "version": "2.10-3", "suite": "ubuntu/resolute",
		"key": strings.Repeat("0F", 20)}
	closure := map[string]any{"closureHash": sha("closure"), "entries": []any{entry}, "debs": []any{map[string]any{"file": "hello_2.10-3_arm64.deb",
		"size": int64(54012), "algo": "sha256", "hash": sha("deb")}}, "baseGen": int64(3), "baseDpkg": sha("dpkg"), "endStateDigest": sha("end"),
		"lists": map[string]any{"ubuntu/resolute": sha("InRelease")}, "snapshot": "20261216T030000Z"}
	return []pCase{
		{"app.deploy", false, map[string]any{"app": "web", "context": "apps/web"}, deployBound()},
		{"os.pkg.install", false, map[string]any{"packages": []any{"hello=2.10-3"}}, closure},
		{"os.update", true, map[string]any{}, with(closure, "inDelta", false)},
		{"os.rollback", false, map[string]any{"gen": json.Number("2")}, map[string]any{"gen": int64(2), "kernel": "7.0.0-43-generic",
			"entry": "agentbox-gen-2-7.0.0-43-generic", "baseGen": int64(3)}},
		{"update.policy.set", true, map[string]any{"policy": "delta"}, map[string]any{"policy": "delta", "reboot": "04:00", "rules": "0.6.0"}},
		{"workspace.snapshot", false, map[string]any{}, map[string]any{"agent": "claude", "snapshot": "snap_01JF0000000000000000000000"}},
	}
}

// m8Cases are milestone 8's templated ops (#949), with no executor yet, as their binders will bind them: a clear of a
// workspace and one of a branch, a release, a purge, and a merge that taints main. The last two are an export of the box (#117) and an
// import of a person's own branch (#974).
func m8Cases() []pCase {
	clear := map[string]any{"epoch": int64(7), "base": "snap_01JF0000000000000000000001", "treeDigest": sha("tree"), "controlPaths": int64(1),
		"controlDigest": sha("control"), "added": int64(40), "changed": int64(3), "deleted": int64(0), "notShown": int64(1), "gitMoves": int64(2),
		"commits": int64(4), "report": sha("report"), "highRisk": int64(51), "mismatch": int64(1), "diff": "change .claude/settings.json\nchange src/app.js"}
	return []pCase{
		{"taint.clear", true, map[string]any{"subject": "workspace:claude#2", "contentId": "snap_01JF0000000000000000000000"}, clear},
		{"taint.clear", true, map[string]any{"subject": "ref:claude/app:refs/heads/fix", "contentId": oidA},
			with(clear, "base", "", "treeDigest", "", "controlDigest", "", "report", "", "highRisk", int64(0), "mismatch", int64(0))},
		{"memory.review", true, map[string]any{"factId": "fact_01JF0000000000000000000000", "decision": "release", "bodyHash": sha("Run make.")},
			map[string]any{"scope": "agent/claude", "author": "claude", "tainted": true, "wsBound": false, "title": "Build", "body": "Run make."}},
		{"memory.purge", true, map[string]any{"factId": "fact_01JF0000000000000000000000"},
			map[string]any{"bodyHash": sha("Run make."), "scope": "project/app", "state": "forgotten"}},
		{"repo.merge", false, map[string]any{"p": "app", "srcOid": oidB, "dstOid": oidA},
			map[string]any{"project": "app", "srcOid": oidB, "dstOid": oidA, "taintsMain": true}},
		{"box.export", true, map[string]any{"recoveryPub": sha("recovery.pub")},
			map[string]any{"recoveryPub": sha("recovery.pub"), "manifest": sha("manifest"), "agents": int64(2), "bytes": int64(5 << 30)}},
		{"repo.import", true, map[string]any{"agent": "claude", "repo": "app", "oid": oidB},
			map[string]any{"project": "app", "branch": "refs/heads/main", "oid": oidB, "dstOid": oidA, "commits": int64(3), "files": int64(12)}},
	}
}

// TestBuildPMilestone8 (#949): the builder makes each of milestone 8's approvals from a full set of bound keys, and a
// human can read it. With one key less, one more or a value outside its kind it makes none.
func TestBuildPMilestone8(t *testing.T) {
	wrong := map[string][]any{"epoch": {int64(-1), "7"}, "base": {"main", "snap_1"}, "treeDigest": {"abc"}, "controlPaths": {int64(-1)}, "controlDigest": {"abc"},
		"added": {int64(-1)}, "changed": {int64(-1)}, "deleted": {int64(-1)}, "notShown": {int64(-1)}, "gitMoves": {int64(-1)}, "commits": {int64(-1)},
		"report": {"abc"}, "highRisk": {int64(-1), "", "51"}, "mismatch": {int64(-1), "", true}, "diff": {int64(1)}, "scope": {"agent/Claude", "project/", ""},
		"author": {"Claude", ""}, "tainted": {"true", ""}, "wsBound": {int64(0), ""}, "title": {int64(1)}, "body": {true}, "bodyHash": {"abc", ""},
		"state": {"purged", ""}, "project": {"a b", ""}, "srcOid": {"abc", ""}, "dstOid": {"abc"}, "taintsMain": {"true", int64(1)},
		"recoveryPub": {"abc", ""}, "manifest": {"abc", ""}, "agents": {int64(-1), "2"}, "bytes": {int64(-1), "5"},
		"branch": {"main", "refs/tags/v1", ""}, "oid": {"abc", ""}, "files": {int64(-1), "2"}}
	for _, c := range m8Cases() {
		build := func(bound map[string]any) (storedP, error) { return buildP(fixedIn(c.name, c.args, bound, c.human)) }
		st, err := build(c.bound)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		lp, err := loadP(st.op, st.h, sql.NullString{String: st.plaintext, Valid: true}, true)
		if err == nil {
			o, _ := ops.Lookup(c.name)
			_, err = render.Single(o, &lp.P, lp.plain, false)
		}
		if err != nil {
			t.Errorf("%s: no human can read it: %v", c.name, err)
		}
		if st, err := build(with(c.bound, "extra", "x")); err == nil {
			t.Errorf("%s with a key more: built %s", c.name, st.op)
		}
		for k := range c.bound {
			less := maps.Clone(c.bound)
			delete(less, k)
			if st, err := build(less); err == nil {
				t.Errorf("%s without %s: built %s", c.name, k, st.op)
			}
			if len(wrong[k]) == 0 {
				t.Errorf("%s: no wrong value for %s", c.name, k)
			}
			for _, v := range wrong[k] {
				if st, err := build(with(c.bound, k, v)); err == nil {
					t.Errorf("%s with %s %v: built %s", c.name, k, v, st.op)
				}
			}
		}
	}
}

// buildCases are what FuzzBuildP starts from: each golden case, milestone 7's and milestone 8's.
func buildCases() []pCase { return slices.Concat(goldenCases(), m7Cases(), m8Cases()) }

// buildSeeds are FuzzBuildP's seeds: each of buildCases, as JSON.
func buildSeeds() [][3]any {
	var out [][3]any
	for i, c := range buildCases() {
		a, _ := json.Marshal(c.args)
		b, _ := json.Marshal(c.bound)
		out = append(out, [3]any{uint8(i), a, b})
	}
	return out
}

// TestBuildSeeds (#949): a seed that the builder refuses proves nothing, so each one makes a P, as FuzzBuildP reads it.
func TestBuildSeeds(t *testing.T) {
	for i, s := range buildSeeds() {
		args, err := ops.Decode(s[1].([]byte))
		bound, err2 := ops.Decode(s[2].([]byte))
		if err != nil || err2 != nil {
			t.Fatal(err, err2)
		}
		c := buildCases()[i]
		if _, err := buildP(fixedIn(c.name, args.(map[string]any), bound.(map[string]any), c.human)); err != nil {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// FuzzBuildP (#347): whatever args and bound inputs reach the one builder for any op with an executor, it refuses them
// or makes a P that holds: sha256(op) == h, op is JCS(ParseP(op)), pending.bound is JCS of P's bound inputs, which are
// the template's keys, every template value passes its kind, the one loader gives back the args and the bound inputs it
// was given, with each text, and the renderer shows it to a human.
func FuzzBuildP(f *testing.F) {
	cases := buildCases()
	for i, s := range buildSeeds() {
		f.Add(s[0].(uint8), s[1].([]byte), s[2].([]byte), cases[i].human)
	}
	f.Add(uint8(7), []byte(`{"name":"alice","sshPub":"`+sshKey+`"}`), []byte(`{"name":"alice","sshPub":"`+sshKey+`","fingerprint":"`+sshFinger+`"}`), true)
	f.Add(uint8(2), []byte(`{"remote":"origin","number":7,"body":"\ud800"}`), []byte(`{}`), false)
	f.Fuzz(func(t *testing.T, sel uint8, args, bound []byte, human bool) {
		c := cases[int(sel)%len(cases)]
		a, err := ops.Decode(args)
		am, ok := a.(map[string]any)
		b, err2 := ops.Decode(bound)
		bm, ok2 := b.(map[string]any)
		if err != nil || err2 != nil || !ok || !ok2 {
			return
		}
		st, err := buildP(fixedIn(c.name, am, bm, human))
		if err != nil {
			return
		}
		p, err := approval.ParseP([]byte(st.op))
		if err != nil {
			t.Fatalf("op is no P: %v\n%s", err, st.op)
		}
		if cp, err := p.Canonical(); err != nil || string(cp) != st.op || approval.HashHex(cp) != st.h {
			t.Fatalf("op is not its own JCS, or h is not its SHA-256: %v\n%s", err, st.op)
		}
		jb, _ := json.Marshal(p.Bound)
		if cb, err := jcs.Canonical(jb); err != nil || string(cb) != st.bound {
			t.Fatalf("pending.bound %s is not JCS of P's bound %s", st.bound, cb)
		}
		o, _ := ops.Lookup(c.name)
		var keys []string
		for _, f := range o.Fields {
			src := p.Args
			if f.From == ops.FromBound {
				src = p.Bound
				keys = append(keys, f.Name)
			}
			if v, ok := src[f.Name]; ok && !f.Valid(v) {
				t.Fatalf("%s %s fails its kind: %v", f.From, f.Name, v)
			}
		}
		slices.Sort(keys)
		if k := slices.Sorted(maps.Keys(p.Bound)); !slices.Equal(k, keys) {
			t.Fatalf("bound keys %v, the template's %v", k, keys)
		}
		lp, err := loadP(st.op, st.h, sql.NullString{String: st.plaintext, Valid: true}, true)
		if err != nil {
			t.Fatalf("the loader refuses the builder's P: %v", err)
		}
		norm := func(v any) string {
			b, _ := json.Marshal(v)
			x, _ := ops.Decode(b)
			b, _ = json.Marshal(x)
			return string(b)
		}
		if norm(lp.args) != norm(am) || norm(lp.bound) != norm(bm) {
			t.Fatalf("the loader's args %s and bound %s, built from %s and %s", norm(lp.args), norm(lp.bound), norm(am), norm(bm))
		}
		if _, err := render.Single(o, &lp.P, lp.plain, false); err != nil {
			t.Fatalf("the builder made a P no human can read: %v\n%s", err, st.op)
		}
	})
}
