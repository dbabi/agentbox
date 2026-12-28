package rootd

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/bus"
	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/webauthn"
)

// factRig is rootd with agentboxd's own gate and facts at the other end of svc-gate.sock, and one auditd for both.
type factRig struct {
	*gitRig
	gate  *gate.Server
	store *memory.Store
	mem   *bus.DB  // memory.db once more, for what a test looks up and breaks
	sent  []string // under mu: each call of rootd's that changes a fact, but for one that hand keeps
	asked []string // under mu: each call of rootd's about facts
	// hand is a test's hand on the socket, under mu: send is the call that rootd makes. nil: none.
	hand func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error)
}

func newFactRig(t *testing.T) *factRig { t.Helper(); return factsOf(t, newGitRig(t)) }

// factsOf gives g's rootd an agentboxd, and codex as its agent number 2.
func factsOf(t *testing.T, g *gitRig) *factRig {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "facts") // the path of a socket has at most 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if _, err := accounts.Add(g.s.db, "codex", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	send := func(rec map[string]any) audit.Reply {
		b, _ := json.Marshal(rec)
		return g.a.Handle("agentboxd", uint32(os.Getuid()), 1, b)
	}
	x := &factRig{gitRig: g, gate: &gate.Server{Dir: dir, Budgets: filepath.Join(dir, "budgets.toml"),
		Audit: func(rec map[string]any) error {
			if rep := send(rec); !rep.OK {
				return &audit.NACK{Code: rep.Code}
			}
			return nil
		},
		TaintGet: func(holder string) ([]byte, error) {
			return json.Marshal(send(map[string]any{"type": "taint.get", "holder": holder}))
		},
		BudgetLeft: func(string) ([]byte, error) { return []byte(`{"ok":true,"cents":1234}`), nil },
		AgentIDs: func(name string) (uint32, uint32, error) {
			a, err := accounts.Lookup(g.s.db, name)
			return uint32(a.UID()), uint32(os.Getgid()), err
		}}}
	x.gate.Policy.Store(mustLoad(t, ""))
	state, err := bus.Open(filepath.Join(dir, "state.db"))
	if err == nil {
		t.Cleanup(func() { state.Close() })
		err = x.gate.UseState(state)
	}
	if err == nil {
		x.store, err = memory.Open(filepath.Join(dir, "memory.db"))
		t.Cleanup(func() { x.store.Close() })
	}
	if err == nil {
		x.gate.UseMemory(x.store)
		x.mem, err = bus.Open(filepath.Join(dir, "memory.db"))
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { x.mem.Close() })
	g.s.tasks.cfg.Svc = x.svc
	return x
}

// svc is svc-gate.sock: agentboxd's own answer, through JSON both ways.
func (x *factRig) svc(svc string, req map[string]any) (map[string]any, error) {
	if svc != "gate" {
		return nil, ErrNoSvc
	}
	send := func() (map[string]any, error) {
		if call := str(req, "call"); !slices.Contains([]string{"memory.get", "memory.list", "memory.bound", "memory.digest", "memory.counts"}, call) {
			x.mu.Lock()
			x.sent = append(x.sent, call+" "+str(req, "factId"))
			x.mu.Unlock()
		}
		line, _ := json.Marshal(req)
		b, err := json.Marshal(x.gate.Control(line))
		var rep map[string]any
		return rep, errors.Join(err, json.Unmarshal(b, &rep))
	}
	x.mu.Lock()
	if call := str(req, "call"); strings.HasPrefix(call, "memory.") {
		x.asked = append(x.asked, call)
	}
	hand := x.hand
	x.mu.Unlock()
	if hand != nil {
		return hand(req, send)
	}
	return send()
}

func (x *factRig) setHand(hand func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error)) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.hand = hand
}

// calls is what rootd has had agentboxd change, and forgets it.
func (x *factRig) calls() string {
	x.mu.Lock()
	defer x.mu.Unlock()
	s := strings.Join(x.sent, ", ")
	x.sent = nil
	return s
}

// put stores a fact as a tainted task of codex wrote it into project/site, where it waits. set changes it.
func (x *factRig) put(t testing.TB, set ...func(*memory.Fact)) memory.Fact {
	t.Helper()
	now := time.Now().UnixMilli()
	f := memory.Fact{ID: ids.New(ids.Fact), Scope: "project/site", State: memory.Quarantined, Tainted: true, Author: "codex#2", First: "codex", Title: "Port", Body: "kestrel",
		Created: now, Changed: now, Meta: memory.Meta{Task: ids.New(ids.Task), Trace: ids.New(ids.Trace), Chain: []string{"human:boxadmin", "agent:codex"}, OpID: ids.New(ids.Op)}}
	for _, s := range set {
		s(&f)
	}
	if full, err := x.store.Put(f, memory.Limits{Rows: 1 << 20, Bytes: 1 << 30, File: 1 << 30, Bound: 1 << 20}); full != nil || err != nil {
		t.Fatal(full, err)
	}
	return f
}

func cleanFact(f *memory.Fact)     { f.Tainted = false }
func releasedFact(f *memory.Fact)  { f.State, f.ApprovedBy = memory.Active, "boxadmin:ssh" }
func forgottenFact(f *memory.Fact) { f.State = memory.Forgotten }
func expiredFact(f *memory.Fact)   { f.Expires = f.Created - 1 }
func factIn(scope string) func(*memory.Fact) {
	return func(f *memory.Fact) { f.Scope = scope }
}

// boundFact is an active note of claude's own that belongs to one taint epoch of its workspace (#961).
func boundFact(f *memory.Fact) {
	f.Scope, f.Author, f.First, f.Meta.Chain = "agent/claude#1", "claude#1", "claude", []string{"agent:claude"}
	f.State, f.BoundTo, f.BoundEpoch = memory.Active, "workspace:claude#1", 7
}

// row is the fact in the table: its scope, state, taint, approver and binding, or "gone".
func (x *factRig) row(id string) string {
	var scope, state, by, ws string
	var taint int
	if err := x.mem.Read().QueryRow(`SELECT scope, state, taint, coalesce(approved_by, '-'), coalesce(ws_subject || ' ' || ws_epoch, '-') FROM facts WHERE id = ?`, id).
		Scan(&scope, &state, &taint, &by, &ws); errors.Is(err, sql.ErrNoRows) {
		return "gone"
	} else if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%s %s %d %s %s", scope, state, taint, by, ws)
}

// human is rootd's answer to a person on rootd-admin.sock.
func (x *factRig) human(r request) reply { return x.s.admin(r, peer{uid: uint32(os.Getuid())}) }

func release(f memory.Fact) request {
	return request{Op: "memory.review", FactID: f.ID, Decision: "release", BodyHash: f.BodyHash()}
}
func reject(f memory.Fact) request {
	return request{Op: "memory.review", FactID: f.ID, Decision: "reject", BodyHash: f.BodyHash()}
}
func purge(f memory.Fact) request { return request{Op: "memory.purge", FactID: f.ID} }

// pend is the approval that r makes.
func (x *factRig) pend(t *testing.T, r request) string {
	t.Helper()
	rep := x.human(r)
	id := str(rep, "pending")
	if rep["ok"] != true || !ids.Is(ids.Pending, id) || rep["h"] != x.hOf(id) || len(rep) != 3 {
		t.Fatalf("%s %s: %v", r.Op, r.Decision, rep)
	}
	return id
}

// factSaid is a refusal as "word: sentence", or "ok".
func factSaid(rep reply) string {
	if rep["ok"] == true {
		return "ok"
	}
	return fmt.Sprintf("%v: %v", rep["reason"], rep["error"])
}

// end is how row id ended: its state, its reason, and the sentence that pending.get gives.
func (x *factRig) end(id string) string {
	state, reason := x.state(id)
	return strings.TrimSpace(fmt.Sprintf("%s %s: %v", state, reason, x.s.pendingGet(id)["error"]))
}

// rows is how many approvals about facts there are.
func (x *factRig) rows() (n int) {
	x.s.db.QueryRow(`SELECT count(*) FROM pending WHERE json_extract(op, '$.name') LIKE 'memory.%'`).Scan(&n)
	return n
}

// records are those of the chain about op or about the fact itself, in their order, and opOf the op of the last INTENT that names
// the fact.
func (x *factRig) records(op, fact string) (types string) {
	for _, r := range x.bodies() {
		if op != "" && r["opId"] == op || r["subject"] == "fact:"+fact {
			types += " " + str(r, "type") + map[any]string{"executed": "", "failed": ":failed", "indeterminate": ":indeterminate"}[r["status"]]
		}
	}
	return strings.TrimSpace(types)
}

func (x *factRig) opOf(fact string) (op string) {
	for _, r := range x.bodies() {
		if a, _ := r["args"].(map[string]any); r["type"] == "INTENT" && a["factId"] == fact {
			op = str(r, "opId")
		}
	}
	return op
}

// bodies is each record of the chain, with its type.
func (x *factRig) bodies() (out []map[string]any) {
	for _, l := range strings.Split(x.chain(), "\n") {
		var r struct {
			Type string
			Body map[string]any
		}
		if json.Unmarshal([]byte(l), &r) == nil && r.Body != nil {
			r.Body["type"] = r.Type
			out = append(out, r.Body)
		}
	}
	return out
}

// inLine waits until n decisions have the lock of all facts or wait for it.
func (x *factRig) inLine(t *testing.T, n int) {
	t.Helper()
	for end := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		x.s.facts.mu.Lock()
		got := 0
		if l := x.s.facts.m[allFacts]; l != nil {
			got = l.n
		}
		x.s.facts.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d decisions have the lock or want it, not %d", got, n)
		}
	}
}

// found lists the files below the dirs, and the parts of more, that hold text: raw, or in base64 at one of its three offsets.
func found(t testing.TB, text string, more map[string][]byte, dirs ...string) (in []string) {
	t.Helper()
	forms := []string{text}
	for k := range 3 {
		b := append(make([]byte, k), text...)
		for _, e := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
			forms = append(forms, e.EncodeToString(b)[(8*k+5)/6:len(b)*8/6])
		}
	}
	look := func(name string, b []byte) {
		if slices.ContainsFunc(forms, func(f string) bool { return bytes.Contains(b, []byte(f)) }) {
			in = append(in, name)
		}
	}
	for _, dir := range dirs {
		if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(p)
			look(d.Name(), b)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	for name, b := range more {
		look(name, b)
	}
	slices.Sort(in)
	return in
}

// #958: rootd gives a person each fact that waits once and in the order of its write, over as many answers as that takes, and one
// fact with its text. The writer has a number only when no active agent has that name and number.
func TestFactList(t *testing.T) {
	x := newFactRig(t)
	long := strings.Repeat("\x01", ops.MaxTitle) // six bytes for each byte
	var want []string
	for range 60 {
		want = append(want, x.put(t, func(f *memory.Fact) { f.Title = long }).ID)
	}
	old := x.put(t, func(f *memory.Fact) { f.Author, f.Expires = "codex#7", f.Created+1e9 })
	want = append(want, old.ID)
	bound := x.put(t, boundFact, func(f *memory.Fact) { f.State = memory.Quarantined })
	x.put(t, forgottenFact)
	var got []string
	var writers []string
	pages, r := 0, request{Op: "memory.list"}
	for more := true; more; pages++ {
		rep := x.human(r)
		facts, _ := rep["facts"].([]any)
		if rep["ok"] != true || len(facts) == 0 || rep["ended"] != 1.0 {
			t.Fatalf("page %d: %v", pages, rep)
		}
		for _, v := range facts {
			f := v.(map[string]any)
			got, writers = append(got, str(f, "id")), append(writers, str(f, "author"))
		}
		r.After, more = got[len(got)-1], rep["more"] == true
	}
	if !slices.Equal(got, want) || pages < 2 || writers[0] != "codex" || writers[len(writers)-1] != "codex#7" {
		t.Errorf("%d facts in %d answers, want %d in more than one; their writers are %s to %s", len(got), pages, len(want), writers[0], writers[len(writers)-1])
	}
	if rep := x.human(request{Op: "memory.list", Agent: "claude", All: true}); rep["ended"] != nil || len(rep["facts"].([]any)) != 1 || str(rep["facts"].([]any)[0].(map[string]any), "id") != bound.ID {
		t.Errorf("all of claude's: %v", rep)
	}
	f, _ := x.human(request{Op: "memory.get", FactID: old.ID})["fact"].(map[string]any)
	if f["body"] != "kestrel" || f["author"] != "codex#7" || f["bodyHash"] != old.BodyHash() || f["trace"] != old.Meta.Trace {
		t.Errorf("one fact: %v", f)
	}
	if f, _ := x.human(request{Op: "memory.get", FactID: want[0]})["fact"].(map[string]any); f["author"] != "codex" {
		t.Errorf("the writer is active, and the page says %v", f["author"])
	}
	if _, err := accounts.Retire(x.s.db, "codex", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if f, _ := x.human(request{Op: "memory.get", FactID: want[0]})["fact"].(map[string]any); f["author"] != "codex#2" {
		t.Errorf("the writer is removed, and the page says %v", f["author"])
	}
	for _, c := range []struct {
		r    request
		want string
	}{
		{request{Op: "memory.list", After: "fact_1"}, "bad_request: <nil>"},
		{request{Op: "memory.list", Agent: "Codex"}, "bad_request: <nil>"},
		{request{Op: "memory.list", After: ids.New(ids.Fact)}, "no_fact: no such fact"},
		{request{Op: "memory.get", FactID: "fact_1"}, "bad_request: <nil>"},
		{request{Op: "memory.get", FactID: ids.New(ids.Fact)}, "no_fact: no such fact"},
	} {
		if got := factSaid(x.human(c.r)); got != c.want {
			t.Errorf("%+v: %s, want %s", c.r, got, c.want)
		}
	}
}

// #958: the signed release of a tainted fact leaves INTENT, TAINT and RESULT in the chain, in this order, and the signed purge INTENT
// and RESULT, each with the signer and the signature. A reject has the same two with an id of its own and no signer, and takes a
// fact that agents read too, whose binding stays. Of all these only rootd may write an INTENT.
func TestFactRecords(t *testing.T) {
	x := newFactRig(t)
	for _, c := range []struct {
		what     string
		f        memory.Fact
		do       func(memory.Fact) request
		records  string
		row      string
		sent     string
		bound    map[string]any
		showsAll bool
	}{
		{"a release", x.put(t), release, "INTENT TAINT RESULT", "project/site active 1 boxadmin:ssh -", "memory.release",
			map[string]any{"scope": "project/site", "author": "codex", "tainted": true, "wsBound": false}, true},
		{"a release of a clean fact", x.put(t, cleanFact, factIn("agent/claude")), release, "INTENT RESULT", "agent/claude#1 active 0 boxadmin:ssh -", "memory.release",
			map[string]any{"scope": "agent/claude", "author": "codex", "tainted": false, "wsBound": false}, true},
		{"a purge", x.put(t, releasedFact), purge, "INTENT RESULT", "gone", "memory.purge",
			map[string]any{"scope": "project/site", "state": "active"}, false},
	} {
		id := x.pend(t, c.do(c.f))
		_, op, plain := x.holds(t, id) // it renders the page that the approver signs, too
		p := x.pOf(t, id)
		for k, v := range c.bound {
			if p.Bound[k] != v {
				t.Errorf("%s: the approval binds %s as %v, not %v", c.what, k, p.Bound[k], v)
			}
		}
		if strings.Contains(op, c.f.Body) || strings.Contains(plain.String, c.f.Body) != c.showsAll || strings.Contains(plain.String, c.f.Title) != c.showsAll || p.Task != "" ||
			p.ExpiresAt > time.Now().Add(15*time.Minute).UnixMilli() || len(x.alerts) != 0 {
			t.Errorf("%s: the approval is %s with the texts %s, and the alerts are %v", c.what, op, plain.String, x.alerts)
		}
		if rep := x.approve(t, id); rep["state"] != "executed" || x.end(id) != "executed : <nil>" {
			t.Errorf("%s: %v, and the row is %s", c.what, rep, x.end(id))
		}
		in := x.body("INTENT", id)
		if got := x.records(id, c.f.ID); got != c.records || in["signer"] != "boxadmin:ssh" || in["sig"] == nil || in["origin"] != "admin" || in["h"] != x.hOf(id) {
			t.Errorf("%s: the records are %s, and the INTENT is %v", c.what, got, in)
		}
		if got, sent := x.row(c.f.ID), x.calls(); got != c.row || sent != c.sent+" "+c.f.ID {
			t.Errorf("%s: the fact is %s, and agentboxd got %s", c.what, got, sent)
		}
	}
	for _, c := range []struct {
		f   memory.Fact
		row string
	}{{x.put(t), "project/site forgotten 1 - -"}, {x.put(t, boundFact), "agent/claude#1 forgotten 1 - workspace:claude#1 7"}} {
		rep, n := x.human(reject(c.f)), x.rows()
		op := x.opOf(c.f.ID)
		in := x.body("INTENT", op)
		if jsonOf(rep) != `{"id":"`+c.f.ID+`","ok":true,"state":"forgotten"}` || !ids.Is(ids.Op, op) || x.records(op, c.f.ID) != "INTENT RESULT" || in["origin"] != "admin" || in["signer"] != nil ||
			in["sig"] != nil || x.row(c.f.ID) != c.row || x.calls() != "memory.reject "+c.f.ID || n != 3 {
			t.Errorf("a reject: %v, the records %s with %v, the fact %s, %d approvals", rep, x.records(op, c.f.ID), in, x.row(c.f.ID), n)
		}
	}
	// the longest texts that a fact can have fit the approval, its page and each answer, also when each byte takes six in JSON
	long := x.put(t, func(f *memory.Fact) {
		f.Title, f.Body = strings.Repeat("\x01", ops.MaxTitle), strings.Repeat("\x01", ops.MaxBody)
	})
	id := x.pend(t, release(long))
	x.holds(t, id)
	if rep := x.approve(t, id); rep["state"] != "executed" || x.row(long.ID) != "project/site active 1 boxadmin:ssh -" {
		t.Errorf("a release of the longest texts: %v, and the fact is %s", rep, x.row(long.ID))
	}
	for _, name := range []string{"memory.review", "memory.purge"} {
		args := map[string]any{"factId": ids.New(ids.Fact)}
		if name == "memory.review" {
			args["decision"], args["bodyHash"] = "release", sha("x")
		}
		for producer, want := range map[string]bool{"agentboxd": false, "rootd": true} {
			b, _ := json.Marshal(map[string]any{"type": "INTENT", "opId": ids.New(ids.Op), "name": name, "origin": "admin", "args": args, "ts": time.Now().UnixMilli()})
			if rep := x.a.Handle(producer, 0, 1, b); rep.OK != want {
				t.Errorf("an INTENT of %s by %s: %+v", name, producer, rep)
			}
		}
	}
}

// #958: a decision that the fact doesn't allow changes nothing, and a word with its sentence says why: at once, or, when the fact
// changes between the approval and its signature, in the row and in pending.get. The removal of an agent ends the approval of a note
// for it, and no other. With no ACK of a tainted fact's TAINT nothing is released.
func TestFactRefusals(t *testing.T) {
	x := newFactRig(t)
	other := func(r request, set func(*request)) request { set(&r); return r }
	theirs := x.put(t, func(f *memory.Fact) { f.Scope = "agent/codex#2" })
	if _, err := accounts.Retire(x.s.db, "codex", time.Now(), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.Add(x.s.db, "codex", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	const state = "not_quarantined: the state of the fact doesn't allow this: "
	f := x.put(t)
	for _, c := range []struct {
		what string
		r    request
		want string
	}{
		{"another hash", other(release(f), func(r *request) { r.BodyHash = sha("other") }), "no_fact: no such fact"},
		{"another hash to reject", other(reject(f), func(r *request) { r.BodyHash = sha("other") }), "no_fact: no such fact"},
		{"no fact", other(release(f), func(r *request) { r.FactID = ids.New(ids.Fact) }), "no_fact: no such fact"},
		{"no fact to purge", other(purge(f), func(r *request) { r.FactID = ids.New(ids.Fact) }), "no_fact: no such fact"},
		{"a release of an active one", release(x.put(t, releasedFact)), state + "active"},
		{"a release of a forgotten one", release(x.put(t, forgottenFact)), state + "forgotten"},
		{"a release of an expired one", release(x.put(t, expiredFact)), state + "expired"},
		{"a reject of a forgotten one", reject(x.put(t, forgottenFact)), state + "forgotten"},
		{"a reject of an expired one", reject(x.put(t, expiredFact)), state + "expired"},
		{"an agent that isn't there", release(x.put(t, factIn("agent/gemini"))), "no_agent: no such active agent"},
		{"the note of an agent that is gone", release(theirs), "no_agent: no such active agent"},
		{"no decision", other(release(f), func(r *request) { r.Decision = "keep" }), "bad_request: <nil>"},
		{"no hash", other(release(f), func(r *request) { r.BodyHash = "" }), "bad_request: <nil>"},
		{"a bad id", other(purge(f), func(r *request) { r.FactID = "fact_1" }), "bad_request: <nil>"},
	} {
		if got := factSaid(x.human(c.r)); got != c.want || x.calls() != "" || x.rows() != 0 || x.opOf(c.r.FactID) != "" {
			t.Errorf("%s: %s, want %s; %d approvals, op %q", c.what, got, c.want, x.rows(), x.opOf(c.r.FactID))
		}
	}
	// auditd's part: an approval names a record of its chain, and a reject waits for the ACK of its INTENT
	q, ack := x.s.auditQ, x.s.audit
	x.s.auditQ = func(map[string]any) (map[string]any, error) { return nil, errors.New("connection refused") }
	for _, r := range []request{release(f), purge(f)} {
		if rep := x.human(r); rep["reason"] != "audit_unavailable" || x.rows() != 0 {
			t.Errorf("%s with no auditd: %v", r.Op, rep)
		}
	}
	x.s.auditQ = q
	x.s.audit = func(r map[string]any) error { return errors.New("connection refused") }
	if got := factSaid(x.human(reject(f))); got != "audit_unavailable: auditd doesn't answer; try again" || x.calls() != "" {
		t.Errorf("a reject with no ACK of its INTENT: %s", got)
	}
	x.s.audit = func(r map[string]any) error {
		if r["type"] == "RESULT" {
			return errors.New("connection refused")
		}
		return ack(r)
	}
	twin := x.put(t)
	if rep := x.human(reject(twin)); rep["ok"] != false || rep["reason"] != "audit_unavailable" || rep["state"] != "forgotten" || x.row(twin.ID) != "project/site forgotten 1 - -" {
		t.Errorf("a reject with no ACK of its RESULT: %v", rep)
	}
	x.s.audit = ack
	x.calls()
	if _, err := x.s.db.Exec(`CREATE TRIGGER no_room BEFORE INSERT ON pending BEGIN SELECT RAISE(ABORT, 'the disk is full'); END`); err != nil {
		t.Fatal(err)
	}
	if got := factSaid(x.human(release(f))); !strings.HasPrefix(got, "EFFECT_FAILED: memory.review: nothing waits for a signature: ") || !strings.Contains(got, "the disk is full") {
		t.Errorf("an approval that can't be stored: %s", got)
	}
	if _, err := x.s.db.Exec(`DROP TRIGGER no_room`); err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		what   string
		f      memory.Fact
		do     func(memory.Fact) request
		change func(f memory.Fact) // between the approval and its signature
		want   string
		sent   string
	}{
		{"rejected meanwhile", x.put(t), release, func(f memory.Fact) { x.human(reject(f)) }, "refused " + state + "forgotten", "memory.reject"},
		{"expired meanwhile", x.put(t), release, func(f memory.Fact) { x.sql(t, `UPDATE facts SET expires_at = created_at - 1 WHERE id = ?`, f.ID) }, "refused " + state + "expired", ""},
		{"gone meanwhile", x.put(t), release, func(f memory.Fact) { x.sql(t, `DELETE FROM facts WHERE id = ?`, f.ID) }, "refused no_fact: no such fact", ""},
		{"not the title that the approver saw", x.put(t), release, func(f memory.Fact) { x.sql(t, `UPDATE facts SET title = 'other' WHERE id = ?`, f.ID) }, "refused no_fact: no such fact", ""},
		{"another scope than the approver saw", x.put(t), release, func(f memory.Fact) { x.sql(t, `UPDATE facts SET scope = 'project/all' WHERE id = ?`, f.ID) }, "refused no_fact: no such fact", ""},
		{"another writer than the approver saw", x.put(t), release, func(f memory.Fact) { x.sql(t, `UPDATE facts SET author = 'claude#1' WHERE id = ?`, f.ID) }, "refused no_fact: no such fact", ""},
		{"a binding that the approver didn't see", x.put(t, factIn("agent/claude")), release, func(f memory.Fact) {
			x.sql(t, `UPDATE facts SET ws_subject = 'workspace:codex#2', ws_epoch = 1 WHERE id = ?`, f.ID)
		}, "refused no_fact: no such fact", ""},
		{"a taint that the approver didn't see", x.put(t, cleanFact), release, func(f memory.Fact) {
			x.sql(t, `DELETE FROM facts WHERE id = ?`, f.ID)
			x.put(t, func(n *memory.Fact) { *n = f; n.Tainted = true })
		}, "refused no_fact: no such fact", ""},
		{"another text to purge", x.put(t), purge, func(f memory.Fact) { x.sql(t, `UPDATE facts SET body = 'other' WHERE id = ?`, f.ID) }, "refused no_fact: no such fact", ""},
		{"a writer that policy stops", x.put(t, factIn("procedural")), release, func(memory.Fact) {},
			"failed DENIED_POLICY: policy doesn't let the fact's writer write there; agentboxd's journal names the rule", "memory.release"},
		{"no agent any more", x.put(t, factIn("agent/claude")), release, func(memory.Fact) { accounts.Retire(x.s.db, "claude", time.Now(), nil) }, "refused no_agent: no such active agent", ""},
	} {
		id := x.pend(t, c.do(c.f))
		c.change(c.f)
		rep, before := x.approve(t, id), strings.Count(c.want, "refused")
		sent := x.calls()
		if got := x.end(id); got != c.want || rep["ok"] != false || c.sent != "" && sent != c.sent+" "+c.f.ID || c.sent == "" && sent != "" {
			t.Errorf("%s: %s, want %s; agentboxd got %q", c.what, got, c.want, sent)
		}
		if got := x.records(id, ""); got != map[int]string{0: "INTENT RESULT:failed", 1: ""}[before] {
			t.Errorf("%s: the records are %q", c.what, got)
		}
		if got := x.row(c.f.ID); strings.Contains(got, "ssh") {
			t.Errorf("%s: the fact is %s", c.what, got)
		}
	}

	note, site := x.pend(t, release(x.put(t, factIn("agent/codex"), func(f *memory.Fact) { f.Author = "claude#1" }))), x.pend(t, release(x.put(t)))
	if _, err := accounts.Retire(x.s.db, "codex", time.Now(), retireRows("codex")); err != nil {
		t.Fatal(err)
	}
	if got, other := x.end(note), x.end(site); got != "denied TASK_ENDED: <nil>" || !strings.HasPrefix(other, "pending") {
		t.Errorf("codex is removed: the approval of a note for it is %s, and that of a project's fact %s", got, other)
	}

	x.s.audit = func(r map[string]any) error {
		if r["type"] == "TAINT" {
			return errors.New("connection refused")
		}
		return ack(r)
	}
	id := x.pend(t, release(f))
	x.approve(t, id)
	x.s.audit = ack
	if got := x.end(id); got != "failed AUDIT_UNAVAILABLE: nothing was released: auditd didn't ACK that the fact is tainted: connection refused" ||
		x.records(id, f.ID) != "INTENT RESULT:failed" || x.calls() != "" || x.row(f.ID) != "project/site quarantined 1 - -" {
		t.Errorf("a release with no ACK of its TAINT: %s, the records %s, the fact %s", got, x.records(id, f.ID), x.row(f.ID))
	}
}

// sql changes memory.db as an accident or a later release would.
func (x *factRig) sql(t testing.TB, q string, args ...any) {
	t.Helper()
	if err := x.mem.Write(context.Background(), func(tx *sql.Tx) error { _, err := tx.Exec(q, args...); return err }); err != nil {
		t.Fatal(err)
	}
}

// #958: agentboxd gets a release and a purge only for the signature of an approver over this very approval, made on the laptop. That
// also holds when root has asked. Then it gets exactly one.
func TestFactSignature(t *testing.T) {
	p := newPhoneRig(t)
	x := factsOf(t, p.gitRig)
	key, _ := p.confirmed(t, "boxadmin", x.key, webauthn.AlgES256)
	third, gone := x.approver(t, "third"), x.approver(t, "second")
	if rep := x.remove("second"); rep["ok"] != true {
		t.Fatal(rep)
	}
	for _, c := range []struct {
		do   func(memory.Fact) request
		want string
	}{{release, "project/site active 1 third:ssh -"}, {purge, "gone"}} {
		f, do := x.put(t), c.do
		id := str(x.s.admin(do(f), peer{uid: 0}), "pending")
		other := x.pend(t, do(x.put(t)))
		before := x.row(f.ID)
		sig := func(sig string) reply {
			return x.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: sig}, "root:admin")
		}
		for what, rep := range map[string]reply{"no signature": sig(""), "another key": x.approveOnly(t, newKey(t), id), "a revoked approver": x.approveOnly(t, gone, id),
			"the signature of another approval": sig(x.sign(t, x.key, other, "agentbox-approve-v1"))} {
			if rep["ok"] == true {
				t.Errorf("%s, with %s: %v", id, what, rep)
			}
		}
		if got, page := p.phone(id, key), p.get(id); got == `{"ok":true}` || page != `{"ok":false,"reason":"not_found"}` {
			t.Errorf("%s: a passkey gets %s, and its page is %s", id, got, page)
		}
		x.wait()
		if sent := x.calls(); sent != "" || x.row(f.ID) != before || !strings.HasPrefix(x.end(id), "pending") {
			t.Errorf("%s: with no good signature agentboxd got %q, and the row is %s", id, sent, x.end(id))
		}
		if rep, sent := x.approveWith(t, third, id), x.calls(); rep["state"] != "executed" || strings.Count(sent, "memory.") != 1 || !strings.HasSuffix(sent, f.ID) || x.row(f.ID) != c.want {
			t.Errorf("%s: signed, it ends %v, agentboxd got %q, and the fact is %s", id, rep, sent, x.row(f.ID))
		}
	}
	for op, args := range map[string]map[string]any{"memory.review": {"factId": ids.New(ids.Fact), "decision": "release", "bodyHash": sha("x")}, "memory.purge": {"factId": ids.New(ids.Fact)}} {
		if rep := x.op(op, args); rep["ok"] == true || x.calls() != "" || x.rows() != 4 {
			t.Errorf("a task that sends %s gets %v", op, rep)
		}
	}

	// if a passkey's approval ever got as far as a release's effect, that would still refuse it
	f, free := x.put(t), x.hold(t)
	id := x.pend(t, release(f))
	x.approveOnly(t, x.key, id)
	if _, err := x.s.db.Exec(`UPDATE pending SET signer = ? WHERE id = ?`, "boxadmin:pk:"+sha(string(key.CredID)), id); err != nil {
		t.Fatal(err)
	}
	free()
	x.wait()
	if got := x.end(id); got != "failed EFFECT_FAILED: nothing changed: only a signature on the laptop releases a fact" || x.calls() != "" || x.row(f.ID) != "project/site quarantined 1 - -" {
		t.Errorf("a row with a passkey for its signer: %s, and the fact is %s", got, x.row(f.ID))
	}
}

// #958: a review and a purge of one fact never pass each other, whichever comes first, so no database has the text at the end. A
// purge that finds a release under way deletes nothing, and a release that finds a purge under way lets nothing out.
func TestFactRaces(t *testing.T) {
	x := newFactRig(t)
	clean := func(what string, f memory.Fact) {
		t.Helper()
		if in := found(t, f.Body, nil, x.dir, x.gate.Dir); in != nil {
			t.Errorf("%s: %v hold the text", what, in)
		}
	}
	text := func(f *memory.Fact) { f.Body = "body " + ids.New(ids.Op) }
	// held stops the first call that is want at agentboxd's end, once it has its answer, until free
	held := func(want string) (at chan struct{}, free func()) {
		at, wait := make(chan struct{}), make(chan struct{})
		first := true
		x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
			x.mu.Lock()
			hold := first && req["call"] == want
			first = first && !hold
			x.mu.Unlock()
			rep, err := send()
			if hold {
				close(at)
				<-wait
			}
			return rep, err
		})
		return at, func() { close(wait) }
	}
	ended := make(chan reply, 2)
	started := func(id string) { ended <- x.approve(t, id) }

	f := x.put(t, text) // a review has read the fact, and hasn't stored its approval
	id := x.pend(t, purge(f))
	at, free := held("memory.get")
	asked := make(chan reply, 1)
	go func() { asked <- x.human(release(f)) }()
	<-at
	go started(id)
	x.inLine(t, 2)
	free()
	rep := <-asked
	if end := <-ended; end["state"] != "executed" || rep["ok"] != true || x.end(str(rep, "pending")) != "denied ASK_DENIED: <nil>" {
		t.Errorf("a purge behind a review: %v; the review was %v and is %s", end, rep, x.end(str(rep, "pending")))
	}
	clean("a purge behind a review", f)

	f = x.put(t, text) // a purge has begun, and then somebody reviews the fact
	id = x.pend(t, purge(f))
	n := x.rows()
	at, free = held("memory.purge")
	go started(id)
	<-at
	go func() { asked <- x.human(release(f)) }()
	x.inLine(t, 2)
	free()
	if end, rep := <-ended, <-asked; end["state"] != "executed" || factSaid(rep) != "no_fact: no such fact" || x.rows() != n {
		t.Errorf("a review behind a purge: %v; the purge is %v", rep, end)
	}
	clean("a review behind a purge", f)

	// both are signed, and the one that got the lock last has claimed its row already
	for _, c := range []struct{ first, second func(memory.Fact) request }{{purge, release}, {release, purge}} {
		f := x.put(t, text)
		one, two := x.pend(t, c.first(f)), x.pend(t, c.second(f))
		at, free := held("memory.get") // its Recheck
		go started(one)
		<-at
		go started(two)
		x.inLine(t, 2)
		free()
		<-ended
		<-ended
		a, b := x.end(one), x.end(two)
		if !strings.Contains(a, " BUSY: ") || b != "executed : <nil>" {
			t.Errorf("%s first: %s, then %s", c.first(f).Op, a, b)
		}
		if row := x.row(f.ID); c.first(f).Op == "memory.purge" && row != "project/site active 1 boxadmin:ssh -" || c.first(f).Op == "memory.review" && row != "gone" {
			t.Errorf("%s first: the fact is %s", c.first(f).Op, row)
		}
	}

	// the daily sweep takes the fact just before rootd looks at it for the last time, or just before agentboxd gets the purge
	old := time.Now().Add(-40 * 24 * time.Hour).UnixMilli()
	for _, call := range []string{"memory.get", "memory.purge"} {
		x.setHand(nil)
		f := x.put(t, text, func(f *memory.Fact) { f.Created, f.Changed = old, old })
		id := x.pend(t, purge(f))
		x.sql(t, `INSERT OR REPLACE INTO swept(id, since, at) VALUES(1, ?, ?)`, time.Now().Add(-72*time.Hour).UnixMilli(), time.Now().Add(-time.Hour).UnixMilli())
		swept := ""
		x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
			if req["call"] == call {
				swept = fmt.Sprint(x.store.Sweep(time.Now(), nil), " ", x.row(f.ID))
			}
			return send()
		})
		if rep := x.approve(t, id); rep["state"] != "executed" || swept != "<nil> gone" {
			t.Errorf("a purge behind the sweep at %s: %v; the sweep: %s", call, rep, swept)
		}
		clean("a purge behind the sweep at "+call, f)
	}
}

// #958: rootd that stops in the middle of a decision, or gets no answer to it, finds out from agentboxd how it ended, and never does
// it twice. A purge of a fact whose release may be under way deletes nothing.
func TestFactUnknown(t *testing.T) {
	x := newFactRig(t)
	for _, c := range []struct {
		do    func(memory.Fact) request
		point string
		want  string
		row   string
	}{
		{release, "pending.intent", "failed EFFECT_FAILED: nothing was released: the release never took place", "project/site quarantined 1 - -"},
		{release, "pending.effect", "executed : <nil>", "project/site active 1 boxadmin:ssh -"},
		{purge, "pending.intent", "failed EFFECT_FAILED: nothing was deleted: the purge never took place", "project/site quarantined 1 - -"},
		{purge, "pending.effect", "executed : <nil>", "gone"},
	} {
		f := x.put(t)
		id := x.pend(t, c.do(f))
		fired := x.crashAt(c.point)
		x.approveOnly(t, x.key, id)
		x.wait()
		sent := x.calls()
		if !fired() || !strings.HasPrefix(x.end(id), "executing") || (sent != "") != (c.point == "pending.effect") {
			t.Fatalf("%s stops at %s: %v, %s, agentboxd got %q", c.do(f).Op, c.point, fired(), x.end(id), sent)
		}
		if c.do(f).Op == "memory.review" {
			again := x.pend(t, purge(f))
			x.approve(t, again)
			if got := x.end(again); got != "failed BUSY: nothing was deleted: the review "+id+" of this fact isn't over; try again in a minute" || x.row(f.ID) != c.row {
				t.Errorf("a purge before the sweep: %s, and the fact is %s", got, x.row(f.ID))
			}
			if got := factSaid(x.human(release(f))); !strings.HasPrefix(got, "BUSY: another decision about this fact") {
				t.Errorf("a second release before the sweep: %s", got)
			}
		}
		x.restart()
		if got := x.end(id); got != c.want || x.row(f.ID) != c.row || x.calls() != "" {
			t.Errorf("%s stopped at %s: %s, want %s; the fact is %s", c.do(f).Op, c.point, got, c.want, x.row(f.ID))
		}
	}

	// agentboxd hangs up: before it did the call, or after
	for _, did := range []bool{false, true} {
		for _, do := range []func(memory.Fact) request{release, purge, reject} {
			f, away := x.put(t), false
			x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
				if req["call"] == "memory.get" && !away {
					return send()
				}
				if away = true; did && req["call"] != "memory.get" {
					send()
				}
				return nil, errors.New("no reply: EOF")
			})
			if do(f).Decision == "reject" {
				got, op := factSaid(x.human(reject(f))), x.opOf(f.ID)
				if got != "gate_unavailable: agentboxd doesn't answer; try again: nobody knows yet whether the fact is forgotten" || x.records(op, f.ID) != "INTENT RESULT:indeterminate" {
					t.Errorf("a reject with no answer: %s, and the records are %s", got, x.records(op, f.ID))
				}
				x.setHand(nil)
				continue
			}
			id := x.pend(t, do(f))
			x.approve(t, id)
			x.s.sweep()
			if got := x.end(id); !strings.HasPrefix(got, "executing") || x.records(id, "") != "INTENT" {
				t.Errorf("%s with no answer: %s", do(f).Op, got)
			}
			x.setHand(nil)
			x.calls()
			x.s.sweep()
			if got := x.end(id); strings.HasPrefix(got, "executed") != did || strings.HasPrefix(got, "failed EFFECT_FAILED: nothing was ") == did || x.calls() != "" {
				t.Errorf("%s with no answer (done: %v), after the sweep: %s", do(f).Op, did, got)
			}
		}
	}
}

// #958: a purge that agentboxd can't finish has deleted the fact, and says so. The same command then ends it at once, with records
// of its own and no signature, or the next sweep of agentboxd does, also just before that. rootd finds the same when it lost the answer.
func TestFactPurgeIncomplete(t *testing.T) {
	x := newFactRig(t)
	t.Cleanup(func(n int64) func() { return func() { memory.VacuumMax = n } }(memory.VacuumMax))
	for _, lost := range []bool{false, true} {
		memory.VacuumMax = 0
		f := x.put(t)
		id := x.pend(t, purge(f))
		if lost {
			x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
				rep, err := send()
				if req["call"] == "memory.purge" {
					return nil, errors.New("no reply: EOF")
				}
				return rep, err
			})
		}
		x.approve(t, id)
		x.setHand(nil)
		again := "purge_incomplete: old bytes may remain, run it again: agentbox memory purge --id " + f.ID
		want := "failed " + again
		if !lost {
			want = "failed purge_incomplete: old bytes may remain, run it again: memory.db has over 128 MiB in use"
		}
		res := x.body("RESULT", id)
		if got := x.end(id); got != want || x.row(f.ID) != "gone" || res["status"] != "failed" || res["errorCode"] != "EFFECT_FAILED" {
			t.Errorf("a purge that can't finish: %s, the fact %s, RESULT %v", got, x.row(f.ID), res)
		}
		for _, r := range []request{{Op: "memory.get", FactID: f.ID}, release(f), reject(f)} {
			if got := factSaid(x.human(r)); got != again {
				t.Errorf("%s %s then: %s", r.Op, r.Decision, got)
			}
		}
		n := x.rows()
		if got, op := factSaid(x.human(purge(f))), x.opOf(f.ID); got != "purge_incomplete: old bytes may remain, run it again: memory.db has over 128 MiB in use" || x.records(op, "") != "INTENT RESULT:failed" {
			t.Errorf("a second purge that can't finish: %s, the records %s", got, x.records(op, ""))
		}
		memory.VacuumMax = 128 << 20
		rep, op := x.human(purge(f)), x.opOf(f.ID)
		if jsonOf(rep) != `{"id":"`+f.ID+`","ok":true,"state":"purged"}` || x.records(op, "") != "INTENT RESULT" || x.body("INTENT", op)["signer"] != nil || !ids.Is(ids.Op, op) || x.rows() != n {
			t.Errorf("a second purge: %v, the records %s", rep, x.records(op, ""))
		}
		if got := factSaid(x.human(purge(f))); got != "no_fact: no such fact" {
			t.Errorf("a third purge: %s", got)
		}
	}

	memory.VacuumMax = 0
	f := x.put(t)
	x.approve(t, x.pend(t, purge(f)))
	memory.VacuumMax = 128 << 20
	var ended []string
	x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
		if req["call"] == "memory.purge" {
			ended, _ = x.store.EndPurges(context.Background())
		}
		return send()
	})
	if rep := x.human(purge(f)); jsonOf(rep) != `{"id":"`+f.ID+`","ok":true,"state":"purged"}` || !slices.Equal(ended, []string{f.ID}) || x.records(x.opOf(f.ID), "") != "INTENT RESULT" {
		t.Errorf("a second purge, just after agentboxd ended %v by itself: %v, the records %s", ended, rep, x.records(x.opOf(f.ID), ""))
	}
}

// #958: rootd.db comes first. While another process reads it, a purge ends BUSY and deletes nothing, and its reviews are over.
func TestFactPurgeBusy(t *testing.T) {
	x := newFactRig(t)
	if _, err := x.s.db.Exec(`PRAGMA busy_timeout = 20`); err != nil { // the pool has one connection
		t.Fatal(err)
	}
	f := x.put(t)
	review, id := x.pend(t, release(f)), x.pend(t, purge(f))
	other, err := OpenReader(filepath.Join(x.dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	tx, err := other.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := tx.QueryRow(`SELECT count(*) FROM pending`).Scan(new(int)); err != nil {
		t.Fatal(err)
	}
	x.approve(t, id)
	if got := x.end(id); got != "failed BUSY: nothing was deleted: another process uses rootd.db; try again" || x.row(f.ID) != "project/site quarantined 1 - -" || x.calls() != "" {
		t.Errorf("a purge while rootd.db is read: %s, the fact %s", got, x.row(f.ID))
	}
	tx.Rollback()
	id = x.pend(t, purge(f))
	if rep := x.approve(t, id); rep["state"] != "executed" || !strings.HasPrefix(x.end(review), "denied") {
		t.Errorf("a purge after it: %v, the review %s", rep, x.end(review))
	}
}

// #958: rootd takes no fact and no list that doesn't hold, from agentboxd or from whatever answers in its place. The word is
// gate_unavailable, no approval is stored and nothing changes. The same answer with nothing changed is taken.
func TestFactBadAnswers(t *testing.T) {
	x := newFactRig(t)
	f := x.put(t, cleanFact, func(f *memory.Fact) { f.Expires = f.Created + 1e9 })
	const forged = "\x1b[2Jreleased"
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	both := []struct {
		what   string
		change func(map[string]any)
	}{
		{"another id's form", set("id", "fact_1")}, {"a title of 201 bytes", set("title", strings.Repeat("x", 201))}, {"no title", set("title", "")},
		{"a state that isn't one", set("state", "released")}, {"no state", func(m map[string]any) { delete(m, "state") }}, {"a scope that isn't one", set("scope", "site")},
		{"a scope with a number", set("scope", "agent/claude#1")}, {"no taint", func(m map[string]any) { delete(m, "tainted") }}, {"a taint that isn't one", set("tainted", "no")},
		{"a writer with no number", set("author", "codex")}, {"a writer that isn't one", set("author", forged+"#2")}, {"a task that isn't one", set("task", forged)},
		{"a date that isn't one", set("createdAt", "today")}, {"an end that isn't one", set("expiresAt", -1.0)}, {"a size that isn't one", set("bytes", -1.0)}, {"one more member", set("label", "x")},
	}
	one := append(slices.Clone(both), []struct {
		what   string
		change func(map[string]any)
	}{
		{"another id", set("id", ids.New(ids.Fact))}, {"a wrong hash", set("bodyHash", sha("other"))}, {"another body", set("body", "other")}, {"a hash that isn't one", set("bodyHash", "x")},
		{"a body over 16 KiB", func(m map[string]any) {
			b := strings.Repeat("x", ops.MaxBody+1)
			m["body"], m["bodyHash"], m["bytes"] = b, sha(b), float64(len(b))
		}},
		{"a wrong size", set("bytes", 8.0)}, {"no chain", set("chain", []any{})}, {"a chain that isn't one", set("chain", []any{"agent:codex", forged})},
		{"a chain of seven", set("chain", slices.Repeat([]any{"agent:codex"}, 7))}, {"a trace that isn't one", set("trace", forged)}, {"no word of a binding", func(m map[string]any) { delete(m, "bound") }},
		{"a passkey's release", set("approvedBy", "boxadmin:pk:x")},
	}...)
	answer := func(call string, change func(rep map[string]any) error) {
		x.setHand(func(req map[string]any, send func() (map[string]any, error)) (map[string]any, error) {
			rep, err := send()
			if req["call"] == call {
				err = errors.Join(err, change(rep))
			}
			return rep, err
		})
	}
	reads := []request{{Op: "memory.get", FactID: f.ID}, release(f), reject(f), purge(f)}
	refused := func(what string, rs ...request) {
		t.Helper()
		for _, r := range rs {
			rep := x.human(r)
			if rep["reason"] != "gate_unavailable" || strings.Contains(jsonOf(rep), "released") || x.rows() != 0 || x.calls() != "" {
				t.Errorf("%s %s, %s: %v, %d approvals", r.Op, r.Decision, what, rep, x.rows())
			}
		}
	}
	for _, c := range one {
		answer("memory.get", func(rep map[string]any) error { c.change(rep["fact"].(map[string]any)); return nil })
		refused(c.what, reads...)
	}
	answer("memory.get", func(rep map[string]any) error { delete(rep, "fact"); return nil })
	refused("no fact at all", reads...)
	answer("memory.get", func(map[string]any) error { return errors.New("reply over 1 MiB") })
	refused("an answer over 1 MiB", reads...)
	answer("memory.get", func(rep map[string]any) error { clear(rep); return nil })
	refused("an empty answer", reads...)
	list := request{Op: "memory.list"}
	for _, c := range both {
		answer("memory.list", func(rep map[string]any) error { c.change(rep["facts"].([]any)[0].(map[string]any)); return nil })
		refused(c.what, list)
	}
	for what, change := range map[string]func(map[string]any){"no facts": func(m map[string]any) { delete(m, "facts") }, "no more": func(m map[string]any) { delete(m, "more") },
		"more, and none here": func(m map[string]any) { m["facts"], m["more"] = []any{}, true }, "a count that isn't one": set("ended", "21")} {
		answer("memory.list", func(rep map[string]any) error { change(rep); return nil })
		refused(what, list)
	}
	x.s.tasks.cfg.Svc = nil
	refused("no socket", append(reads, list)...)
	x.s.tasks.cfg.Svc = x.svc

	// what agentboxd says of a decision: with a word it doesn't have, or a text of its own, nobody knows what it did
	for what, bad := range map[string]map[string]any{"no state": {"ok": true}, "another state": {"ok": true, "state": "active"}, "no word": {"ok": false, "error": forged},
		"a word it hasn't": {"ok": false, "reason": forged, "error": "x"}, "a state it hasn't": {"ok": false, "reason": "not_quarantined", "error": "the state of the fact doesn't allow this: " + forged},
		"a sentence of its own": {"ok": false, "reason": "not_quarantined", "error": forged}, "a reason it hasn't": {"ok": false, "reason": "purge_incomplete", "error": "x", "detail": forged}} {
		answer("memory.reject", func(rep map[string]any) error { clear(rep); maps.Copy(rep, bad); return nil })
		twin := x.put(t)
		if rep := x.human(reject(twin)); rep["reason"] != "gate_unavailable" || strings.Contains(jsonOf(rep), "released") || x.records(x.opOf(twin.ID), "") != "INTENT RESULT:indeterminate" {
			t.Errorf("a reject whose answer has %s: %v", what, rep)
		}
	}
	for word, want := range map[string]string{"POLICY_ERROR": "policy can't decide about the fact's writer; agentboxd's journal says why", "EFFECT_FAILED": "nothing changed; agentboxd's journal says why"} {
		answer("memory.reject", func(rep map[string]any) error {
			clear(rep)
			maps.Copy(rep, map[string]any{"ok": false, "reason": word, "error": forged})
			return nil
		})
		twin := x.put(t)
		if got := factSaid(x.human(reject(twin))); got != word+": "+want || x.records(x.opOf(twin.ID), "") != "INTENT RESULT:failed" {
			t.Errorf("a reject that agentboxd refuses with %s: %s", word, got)
		}
	}
	x.calls()

	answer("memory.get", func(map[string]any) error { return nil })
	for _, r := range append(reads, list) {
		if rep := x.human(r); rep["ok"] != true {
			t.Errorf("%s %s with the good answer: %v", r.Op, r.Decision, rep)
		}
	}
}

// #958: while the quota fence is up no decision about a fact is made and none that waits is approved, and one that is approved
// already ends BUSY. The facts stay as they are, and everybody can read them. Then the same calls pass.
func TestFactFence(t *testing.T) {
	x := newFactRig(t)
	f, g := x.put(t), x.put(t)
	waits := []string{x.pend(t, release(f)), x.pend(t, purge(g))}
	late := []string{x.pend(t, release(f)), x.pend(t, purge(g))}
	free := x.hold(t)
	for _, id := range late {
		if rep := x.approveOnly(t, x.key, id); rep["ok"] != true {
			t.Fatal(rep)
		}
	}
	x.s.fenced.Store(true)
	free()
	x.wait()
	for _, id := range late {
		if got := x.end(id); got != "refused BUSY: "+ops.ReviewRefusals["quota_fence"] && got != "refused BUSY: "+factBusy.Error() {
			t.Errorf("approved before the fence: %s", got)
		}
	}
	n := x.rows()
	for _, r := range []request{release(f), reject(f), purge(f), {Op: "pending.approve", ID: waits[0], Sig: x.sign(t, x.key, waits[0], "agentbox-approve-v1")},
		{Op: "pending.approve", ID: waits[1], Sig: x.sign(t, x.key, waits[1], "agentbox-approve-v1")}} {
		rep := x.human(r)
		if d, _ := rep["denial"].(ops.Denial); rep["reason"] != "quota_fence" || d.Code != "BUSY" || x.rows() != n {
			t.Errorf("%s %s behind the fence: %v", r.Op, r.Decision, rep)
		}
	}
	if x.calls() != "" || x.row(f.ID)+x.row(g.ID) != strings.Repeat("project/site quarantined 1 - -", 2) {
		t.Errorf("behind the fence the facts are %s and %s", x.row(f.ID), x.row(g.ID))
	}
	if rep := x.human(request{Op: "memory.get", FactID: f.ID}); rep["ok"] != true {
		t.Errorf("nobody can read a fact: %v", rep)
	}
	x.s.fenced.Store(false)
	for _, id := range waits {
		if rep := x.approve(t, id); rep["state"] != "executed" {
			t.Errorf("once the fence is down: %v", rep)
		}
	}
	if rep := x.human(reject(x.put(t))); rep["ok"] != true {
		t.Errorf("a reject once the fence is down: %v", rep)
	}
}

// #958, ROW13-13: a purge leaves neither the title nor the body of its fact on the box, raw or in base64: not in a database or its
// log, an open review of the fact, audit/, the shipped copy of that, or a journal. Before, both databases have both.
func TestFactPurgeLeavesNothing(t *testing.T) {
	x := newFactRig(t)
	var journal logBuf
	log.SetOutput(&journal)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	mark := func() string { h := sha256.Sum256([]byte(ids.New(ids.Op))); return hex.EncodeToString(h[:12]) }
	title, body := mark(), mark()
	f := x.put(t, func(f *memory.Fact) { f.Title, f.Body = "about "+title+" it", "text "+body+" end" })
	old := x.put(t, func(f *memory.Fact) { f.Title, f.Body = "about "+title+" it", f.Body+" "+body }) // reviewed, rejected, purged
	review, signed, twice := x.pend(t, release(f)), x.pend(t, release(f)), x.pend(t, release(old))
	// rootd stopped between the signature and the claim of its row
	if _, err := x.s.db.Exec(`UPDATE pending SET state = 'approved', signer = 'boxadmin:ssh', approved_at = ? WHERE id = ?`, x.s.clock().UnixMilli(), signed); err != nil {
		t.Fatal(err)
	}
	x.human(reject(old))
	x.approve(t, twice)
	id := x.pend(t, purge(f))
	look := func() (map[string]string, bytes.Buffer) {
		var tar bytes.Buffer
		if err := audit.Export(&tar, x.dir); err != nil {
			t.Fatal(err)
		}
		more := map[string][]byte{"the tar": tar.Bytes(), "the journal": []byte(journal.String())}
		return map[string]string{"title": fmt.Sprint(found(t, title, more, x.dir, x.gate.Dir)), "body": fmt.Sprint(found(t, body, more, x.dir, x.gate.Dir))}, tar
	}
	in, _ := look()
	for what, files := range in {
		if !strings.Contains(files, "memory.db") || !strings.Contains(files, "rootd.db") || strings.Contains(files, "the ") || strings.Contains(files, audit.SegName(1)) {
			t.Errorf("before the purge %s hold the %s", files, what)
		}
	}
	for _, id := range []string{id, x.pend(t, purge(old))} {
		if rep := x.approve(t, id); rep["state"] != "executed" {
			t.Fatalf("the purge: %v", rep)
		}
	}
	in, tar := look()
	for what, files := range in {
		if files != "[]" {
			t.Errorf("after the purge %s hold the %s", files, what)
		}
	}
	if !strings.Contains(x.chain(), f.BodyHash()) || !bytes.Contains(tar.Bytes(), []byte(f.BodyHash())) || !strings.Contains(journal.String(), f.ID) {
		t.Error("the search saw no record of the fact, or no line of it")
	}
	if got := factSaid(x.human(request{Op: "memory.get", FactID: f.ID})); got != "no_fact: no such fact" || !strings.HasPrefix(x.end(review), "denied") || !strings.HasPrefix(x.end(signed), "denied") {
		t.Errorf("the fact: %s, its reviews: %s, %s", got, x.end(review), x.end(signed))
	}
}

// #958: why a purge writes memory.db anew, and not rootd.db. secure_delete overwrites a row where it lies. When SQLite moves a row
// within its page, a rest of the row can stay behind, and nothing overwrites that. In rootd.db a text comes late in its row. With
// 1,250 bytes or more before it, a page of 4 KiB has no room for a rest that reaches it. The smallest release has about 1,320.
func TestFactRowLeavesNoRest(t *testing.T) {
	x := newFactRig(t)
	id := x.pend(t, release(x.put(t, factIn("project/a"), func(f *memory.Fact) { f.Author, f.First, f.Title, f.Body = "a#1", "a", "t", "" })))
	var before, page int
	err := x.s.db.QueryRow(`SELECT octet_length(id) + octet_length(op) + octet_length(bound) + octet_length(h) + octet_length(nonce) FROM pending WHERE id = ?`, id).Scan(&before)
	if err == nil {
		err = x.s.db.QueryRow(`PRAGMA page_size`).Scan(&page)
	}
	if err != nil || before < 1250 || page != 4096 {
		t.Errorf("%d bytes before the text, in pages of %d (%v): a purge may have to write rootd.db anew too", before, page, err)
	}
}
