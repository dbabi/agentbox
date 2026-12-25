package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/render"
	"agentbox/internal/webauthn"
	"agentbox/internal/webauthn/webauthntest"
)

// #26 C-G5, leak rule 5: an ask looks the same whatever caused it. For each of three ops of a clean task, every cause
// that can make it ask gives NEEDS_SIGNATURE bytes that differ only in the pending id and the expiry, each 2 s after the
// gate's receipt, with the cause's fine reason in pending.ask_reason alone. Cedar's outcome is Authorize's, over
// Appendix D or a custom ask policy, from the context agentboxd builds: gh.pr.comment from the floor's own rule
// (Appendix D has no Run permit for it either), a custom policy, budget-ask (no spend left) and risk-ask (decide's risk
// of 4, or no answer from it); repo.push from a missing push policy, and under a covering one from a custom policy,
// budget-ask and risk-ask; file.write (the test effect) to the caller's own app from a custom policy, budget-ask and
// risk-ask, and from a missing Run permit, which only the strict test hook's missing app makes now
// (AGENTBOX_TEST_MISSING_APPS, #746). Each request comes as agentboxd sends it after decide (#31, #32): with the gate's
// own receipt, as long before rootd's as decide took, and with decide's label, which reaches pending.label alone.
func TestAskCause(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { t.Error("a write ran"); return nil, nil }
	policyID := g.setPolicy(t, "origin") // repo.push's covering policy, kept apart until its causes run
	if _, err := g.s.db.Exec(`UPDATE push_policies SET remote='parked' WHERE remote='origin'`); err != nil {
		t.Fatal(err)
	}
	sig := sigFloor
	sigFloor = 2 * time.Second // the rig waits for no floor; this test times this one
	t.Cleanup(func() { sigFloor = sig })
	clk := g.clocked()
	g.s.sleep = func(d time.Duration) { clk.add(d.Milliseconds()) }
	custom := func(op string) *policy.Set {
		return mustLoad(t, `@id("ask-cause") forbid(principal, action == Agentbox::Action::"`+op+`", resource) when { !context.approved };`)
	}
	const routine, unusual, suspicious = `{"choice":"routine","p":0.9375}`, `{"choice":"unusual","p":0.5625}`, `{"choice":"suspicious","p":0.8125}`
	type cause struct {
		name   string
		set    *policy.Set
		budget int64 // budgetLeftCents
		risk   bool  // riskEscalated
		miss   bool  // the path's app is the strict test hook's missing one (AGENTBOX_TEST_MISSING_APPS)
		policy bool  // a standing push policy covers the remote
		why    string
		label  string // decide's label, "" with none
		took   int64  // how long decide took, in ms
	}
	d := appendixD()
	write := map[string]any{"path": "/srv/claude/x", "content": "c"}
	for _, c := range []struct {
		op     string
		args   map[string]any
		causes []cause
	}{
		{"gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "a comment"}, []cause{
			{"the floor's own rule", d, 100, false, false, false, "always", "", 0}, {"a custom policy", custom("gh.pr.comment"), 100, false, false, false, "always", routine, 320},
			{"budget-ask", d, 0, false, false, false, "always", unusual, 430}, {"decide's risk of 4", d, 100, true, false, false, "always", suspicious, 410},
			{"decide with no answer", d, 100, true, false, false, "always", "", 1500}}},
		{"repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}, []cause{
			{"a missing push policy", d, 100, false, false, false, "no_push_policy", "", 0}, {"a custom policy", custom("repo.push"), 100, false, false, true, "review", routine, 320},
			{"budget-ask", d, 0, false, false, true, "spend", unusual, 430}, {"decide's risk of 4", d, 100, true, false, true, "review", suspicious, 410},
			{"decide with no answer", d, 100, true, false, true, "review", "", 1500}}},
		{"file.write", write, []cause{
			{"a missing Run permit", d, 100, false, true, false, "review", routine, 390}, {"a custom policy", custom("file.write"), 100, false, false, false, "review", "", 0},
			{"budget-ask", d, 0, false, false, false, "spend", unusual, 430}, {"decide's risk of 4", d, 100, true, false, false, "review", suspicious, 410},
			{"decide with no answer", d, 100, true, false, false, "review", "", 1500}}},
	} {
		var first, firstName string
		for _, k := range c.causes {
			remote := "parked"
			if k.policy {
				remote = "origin"
			}
			g.s.db.Exec(`UPDATE push_policies SET remote=? WHERE policy_id=?`, remote, policyID)
			g.s.policy.Store(k.set)
			task, _ := g.startTask(t)
			cedar := askCedar(t, k.set, c.op, c.args, k.budget, k.risk, k.miss, seenEpochs(g.s, task))
			b, _ := json.Marshal(c.args)
			receipt := clk.at() // the gate's
			clk.add(k.took)
			req := request{Op: "task.op", Name: c.op, Task: task, Agent: "claude", Args: b, Cedar: cedar, ReceivedAt: receipt}
			if k.label != "" {
				req.Label = json.RawMessage(k.label)
			}
			rep := g.s.taskOp(req)
			dn := denialOf(t, c.op, c.args, rep)
			var why, label string
			g.s.db.QueryRow(`SELECT coalesce(ask_reason, ''), coalesce(label, '') FROM pending WHERE id=?`, dn.ID).Scan(&why, &label)
			if dn.Code != "NEEDS_SIGNATURE" || clk.at()-receipt != 2000 || why != k.why || label != k.label {
				t.Errorf("%s from %s: %s after %d ms, ask_reason %q, label %q, want NEEDS_SIGNATURE at 2000 ms, %q and %q", c.op, k.name, dn.JSON(),
					clk.at()-receipt, why, label, k.why, k.label)
				continue
			}
			masked := maskAsk(dn)
			if first == "" {
				first, firstName = masked, k.name
			} else if masked != first {
				t.Errorf("%s: the ask from %s differs from the one from %s:\n%s\n%s", c.op, k.name, firstName, masked, first)
			}
			if strings.Contains(masked, k.why) && k.why != "always" || slices.ContainsFunc(ops.LabelChoices, func(w string) bool { return strings.Contains(masked, w) }) {
				t.Errorf("%s from %s: the reply names its cause %s or a label: %s", c.op, k.name, k.why, masked)
			}
		}
	}
}

// askCedar is agentboxd's cedar object for op with args by the rig's clean task under set: Authorize over each resource
// policy.ResourcesFor builds, with the context the gate builds for a clean task with budget cents left and risk, and,
// with miss, a path's app made the missing one, as the gate's strict test hook does (AGENTBOX_TEST_MISSING_APPS); the
// strictest of them, with the task's taint epochs.
func askCedar(t *testing.T, set *policy.Set, op string, args map[string]any, budget int64, risk, miss bool, epochs map[string]int64) json.RawMessage {
	t.Helper()
	c, err := ops.NewCtx(false, false, false, risk, 0, budget, "claude")
	if err != nil {
		t.Fatal(err)
	}
	rs, err := policy.ResourcesFor(op, args, "claude", nil)
	if err != nil {
		t.Fatal(err)
	}
	var ds []policy.Decision
	for _, r := range rs {
		if a, ok := r.Attrs["app"].(policy.Resource); miss && ok {
			r.Attrs["app"] = policy.MissingApp(a.ID)
		}
		ds = append(ds, set.Authorize(policy.Input{Op: op, Chain: []string{"human:boxadmin", "agent:claude"}, Ctx: c, Resource: r}))
	}
	dec := policy.Strictest(ds...)
	if dec.Outcome == policy.Deny {
		t.Fatalf("%s: Cedar denies it: %s %s", op, dec.Code, dec.Diag)
	}
	return cedarObj(string(dec.Outcome), dec.Cause, nil, set.Digest(), epochs)
}

var reExpiry = regexp.MustCompile(`"expiresAt":[0-9]+|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z`)

// maskAsk is a NEEDS_SIGNATURE's bytes with its pending id and expiry masked.
func maskAsk(d ops.Denial) string {
	return reExpiry.ReplaceAllString(strings.ReplaceAll(string(d.JSON()), d.ID, "pnd_ID"), "EXPIRY")
}

// isoRun is what a human reads of one run's three asks: each ask's ntfy text and Click, and after the task's stop, its
// pending.get line on rootd-admin.sock, the file.write's on approve.sock (the phone's), and what render.Single and
// render.Batch make of them, by name.
type isoRun struct {
	ntfy      []string
	get, docs map[string]string
	phone     string
	denials   int
}

// isolationPayload is every hostile rune class C-G5's isolation clause names, in one string.
const isolationPayload = "\x1b[31m\u009b2J\u202e\u2066\u2067\u2068\u2069\u0336\u3164<img src=x onerror=alert(1)>"

// isolation is one run on a phone rig of its own with fixed ids and clock: a task of fixed id, trace and canary, with
// an audit.head that names one fixed record, asks a gh.pr.comment, a file.write (phone-eligible) and a push+pr batch,
// each pending id and nonce the run's fixed sequence. dirty first sends requests carrying isolationPayload that are
// denied, writes witness lines carrying it, and reports denials carrying it at the stop; quoted first quotes two items.
// The task then stops completed, so its asks stay open.
func isolation(t *testing.T, dirty, quoted bool) isoRun {
	x := newPhoneRig(t)
	// the phone path is ready, with one passkey that may approve, of one credential in every run
	reg, ch := x.register(t, "boxadmin")
	if rep := x.finish(reg, webauthntest.KeyFromSeed(webauthn.AlgEdDSA, make([]byte, 32)).Register(tsBox, ch)); rep != `{"ok":true,"state":"probation"}` {
		t.Fatalf("finish: %s", rep)
	}
	if id, _ := x.confirmP(t, reg); x.approveWith(t, x.key, id)["state"] != "executed" {
		t.Fatal("the passkey's confirmation did not run")
	}
	const task, trace = "task_01JF00000000000000000000T5", "trace_01JF00000000000000000000T5"
	if _, err := x.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,?,?,?,?,?,?,?,3)`, task, "claude", 70001, `["human:boxadmin","agent:claude"]`, "admin:x", trace, 4_102_444_800_000, 1_800_000_000_000); err != nil {
		t.Fatal(err)
	}
	x.s.db.Exec(`INSERT INTO task_canaries VALUES(?,?)`, task, "AKIAISOLATIONCANARY1")
	x.s.tasks.cfg.WitnessRoot, x.s.tasks.audit = t.TempDir(), x.s.audit // the stop's witness check and its records
	if err := x.s.tasks.openWitness(task, uint32(os.Getgid())); err != nil {
		t.Fatal(err)
	}
	query := x.s.auditQ
	x.s.auditQ = func(r map[string]any) (map[string]any, error) {
		if r["type"] == "audit.head" {
			return map[string]any{"ok": true, "head": map[string]any{"segment": 1, "seq": 1, "hash": sha("the head")}}, nil
		}
		return query(r)
	}
	op := func(name string, args map[string]any, cedar json.RawMessage) reply {
		b, _ := json.Marshal(args)
		r := runOp(x.s, request{Op: "task.op", Name: name, Task: task, Agent: "claude", Args: b})
		if cedar != nil {
			r.Cedar = cedar
		}
		return x.s.taskOp(r)
	}
	var run isoRun
	var denials []string
	if dirty {
		den := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "file.write", By: "cedar", Rule: "cedar.custom"})
		for _, c := range []struct {
			name  string
			args  map[string]any
			cedar json.RawMessage
		}{
			{"repo.push", map[string]any{"remote": "nosuch" + isolationPayload, "ref": "refs/heads/agent/claude/" + isolationPayload, "oid": oidA}, nil},
			{"gh.pr.comment", map[string]any{"remote": "origin", "number": 0, "body": isolationPayload}, nil},
			{"net.allow_domain", map[string]any{"host": "api.openai.com", "port": 443, "reason": isolationPayload}, nil},
			{"repo.create", map[string]any{"name": isolationPayload}, nil},
			{"ask.status", map[string]any{"id": "pnd_01JF0000000000000000000NNE"}, nil},
			{"file.write", map[string]any{"path": "/srv/claude/" + isolationPayload, "content": isolationPayload},
				cedarObj("deny", "", &den, appendixD().Digest(), seenEpochs(x.s, task))},
		} {
			d := denialOf(t, c.name, c.args, op(c.name, c.args, c.cedar))
			if d.Code == "NEEDS_SIGNATURE" {
				t.Fatalf("%s with the payload asks: %s", c.name, d.JSON())
			}
			denials = append(denials, ops.WitnessLine(d))
			run.denials++
		}
		f, err := os.OpenFile(filepath.Join(x.s.tasks.cfg.WitnessRoot, task, "witness"), os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range append(denials, isolationPayload, "dn_01JF0000000000000000000001 repo.push ASK_DENIED floor "+isolationPayload) {
			f.WriteString(l + "\n")
		}
		f.Close()
	}
	if quoted {
		b, _ := json.Marshal(map[string]any{"ops": []any{it("repo.create", map[string]any{"name": "lib"}), it("repo.push", map[string]any{"remote": "nosuch"})}})
		if rep := x.s.taskOp(runOp(x.s, request{Op: "task.op", Name: "ask.quote", Task: task, Agent: "claude", Args: b})); rep["ok"] != true {
			t.Fatalf("the quote: %v", rep)
		}
	}
	// the asks: the same ids, nonces and clock in every run
	n := 0
	x.s.fixed = func(kind string) string {
		n++
		if kind == "nonce" {
			return fmt.Sprintf("%032x", n)
		}
		return fmt.Sprintf("%s_01JF%022d", kind, n)
	}
	x.clk.set(1_800_000_000_000)
	alerts := len(x.alerts)
	asked := map[string]string{}
	missing := askCedar(t, appendixD(), "file.write", map[string]any{"path": "/srv/claude/x", "content": "the file"}, 100, false, true, seenEpochs(x.s, task))
	for _, a := range []struct {
		key, name string
		args      map[string]any
		cedar     json.RawMessage
	}{
		{"single", "gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "the comment"}, nil},
		{"phone", "file.write", map[string]any{"path": "/srv/claude/x", "content": "the file"}, missing},
		{"batch", "ask.batch", map[string]any{"shape": "push+pr", "ops": pushPR}, nil},
	} {
		d := denialOf(t, a.name, a.args, op(a.name, a.args, a.cedar))
		if d.Code != "NEEDS_SIGNATURE" {
			t.Fatalf("%s: %s", a.name, d.JSON())
		}
		asked[a.key] = d.ID
	}
	x.s.fixed = nil
	x.mu.Lock()
	for i := alerts; i < len(x.alerts); i++ {
		run.ntfy = append(run.ntfy, x.alerts[i]+" click "+x.clicks[i])
	}
	x.mu.Unlock()
	// the stop: its result, the reported denials and the witness check, then the end, completed
	reported, _ := json.Marshal([]map[string]any{{"id": "dn_01JF0000000000000000000002", "code": "BUSY", "op": "repo.push"},
		{"id": "dn_01JF0000000000000000000003", "code": "BUSY", "op": "repo.push", "what": isolationPayload},
		{"id": "dn_01JF0000000000000000000004", "code": isolationPayload, "op": isolationPayload}})
	if !dirty {
		reported = []byte("[]")
	}
	b, _ := json.Marshal(map[string]any{"sha256": sha("the result"), "len": 10})
	if first, _, err := x.s.tasks.keepStop(request{Task: task, Result: b, Reported: reported}); !first || err != nil {
		t.Fatalf("the result is not kept: %v", err)
	}
	if !x.s.tasks.closeWitness(task) {
		t.Fatal("the witness check is not recorded")
	}
	if _, err := x.s.tasks.end(task, "claude", "completed", false); err != nil {
		t.Fatal(err)
	}
	var v TaskShow
	b, _ = json.Marshal(x.s.tasks.show(task))
	if json.Unmarshal(b, &v); dirty && (v.Witness == nil || len(v.Witness.Lines) != run.denials || v.Witness.Bad != 2 || len(v.Reported) != 1) {
		t.Fatalf("the stop kept no witness lines or reported denials: %s", b)
	}
	// what a human reads
	run.get, run.docs = map[string]string{}, map[string]string{}
	for key, id := range asked {
		line := x.adminLine(t, map[string]any{"op": "pending.get", "id": id})
		run.get[key] = string(line)
		var rep struct {
			State     string            `json:"state"`
			P         string            `json:"p"`
			Plaintext map[string]string `json:"plaintext"`
			Related   bool              `json:"related"`
			Members   []struct {
				P         string            `json:"p"`
				Plaintext map[string]string `json:"plaintext"`
				Related   bool              `json:"related"`
			} `json:"members"`
		}
		if err := json.Unmarshal(line, &rep); err != nil || rep.State != "pending" {
			t.Fatalf("%s: pending.get %s", key, line)
		}
		var doc render.Doc
		var err error
		if key == "batch" {
			bp, perr := approval.ParseBatchP([]byte(rep.P))
			var ms []render.BatchMember
			for _, m := range rep.Members {
				p, merr := approval.ParseP([]byte(m.P))
				perr = errors.Join(perr, merr)
				ms = append(ms, render.BatchMember{P: p, Plaintext: m.Plaintext, Related: m.Related})
			}
			if perr != nil {
				t.Fatal(perr)
			}
			doc, err = render.Batch(bp, ms)
		} else {
			p, perr := approval.ParseP([]byte(rep.P))
			if perr != nil {
				t.Fatal(perr)
			}
			o, _ := ops.Lookup(p.Name)
			doc, err = render.Single(o, p, rep.Plaintext, rep.Related)
		}
		if err != nil {
			t.Fatalf("%s: render: %v", key, err)
		}
		d, _ := json.Marshal(doc)
		run.docs[key] = string(d)
	}
	run.phone = x.get(asked["phone"])
	return run
}

// #26 C-G5 TestApprovalIsolation: nothing a task writes reaches what a human signs. With fixed ids and clock, a run
// whose task first gets six denials of requests carrying ESC/CSI, U+009B, U+202E, U+2066-U+2069, U+0336, U+3164 and
// <img src=x onerror=alert(1)>, writes them and lines carrying them to its witness, and reports denials carrying them
// at its stop gives P, H, both pending.get replies (rootd-admin.sock's, and approve.sock's for the phone's row), the
// render.Single and render.Batch docs and the ntfy texts byte-identical to a clean run's. A run that quotes first
// changes only P's quotes, the H and the member H values that hash them, and the docs' tripwire line.
func TestApprovalIsolation(t *testing.T) {
	clean, dirty, quoted := isolation(t, false, false), isolation(t, true, false), isolation(t, false, true)
	if dirty.denials != 6 || len(clean.ntfy) != 3 || len(clean.get) != 3 {
		t.Fatalf("the runs: %d denials, %d ntfy texts, %d asks", dirty.denials, len(clean.ntfy), len(clean.get))
	}
	if !slices.Equal(clean.ntfy, dirty.ntfy) || !maps.Equal(clean.get, dirty.get) || clean.phone != dirty.phone || !maps.Equal(clean.docs, dirty.docs) {
		t.Errorf("the denials, witness lines and reported denials changed what a human reads:\nclean %+v\ndirty %+v", clean, dirty)
	}
	if strings.Contains(fmt.Sprint(dirty), "onerror") || strings.Contains(fmt.Sprint(dirty), "\u202e") {
		t.Errorf("the payload reached what a human reads: %+v", dirty)
	}
	// quotes: only P's quotes, the H values and the tripwire line move
	reQuotes := regexp.MustCompile(`\\?"quotes\\?":\{[^}]*\}|\\?"h\\?":\\?"[0-9a-f]{64}\\?"|quotes by this trace: [0-9]+ items, [0-9]+ deny`)
	mask := func(m map[string]string) map[string]string {
		out := map[string]string{}
		for k, v := range m {
			out[k] = reQuotes.ReplaceAllString(v, "MASKED")
		}
		return out
	}
	if !slices.Equal(clean.ntfy, quoted.ntfy) || !maps.Equal(mask(clean.get), mask(quoted.get)) ||
		reQuotes.ReplaceAllString(clean.phone, "MASKED") != reQuotes.ReplaceAllString(quoted.phone, "MASKED") || !maps.Equal(mask(clean.docs), mask(quoted.docs)) {
		t.Errorf("a quote changed more than P's quotes, H and the tripwire line:\nclean  %+v\nquoted %+v", mask(clean.get), mask(quoted.get))
	}
	for k := range clean.docs {
		if clean.docs[k] == quoted.docs[k] || !strings.Contains(quoted.docs[k], "quotes by this trace: 2 items, 1 deny") || clean.get[k] == quoted.get[k] {
			t.Errorf("%s: the quote shows in no tripwire line or P: %s", k, quoted.docs[k])
		}
	}
}
