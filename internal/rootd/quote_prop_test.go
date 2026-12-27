package rootd

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/appspec"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// quoteCases is D-G4's count of seeded cases; the race detector's run takes fewer (race_test.go).
var quoteCases = 10000

// propSnap is the snapshot of claude's workspace the cases' restores name (#30).
const propSnap = "snap_01JF0000000000000000000001"

// propRig is a gitRig made fast for D-G4's cases: auditd's records, its taint view and its audit head are stubs that
// never fsync, a task's taint is taint[task], and records counts the records rootd sent, by type, under gitRig's mu
// (an alert's ALERT goes from its own goroutine). agentbox-git answers repo.check with ans.
type propRig struct {
	*gitRig
	taint   map[string]bool
	records map[string]int
	ans     map[string]any
	wsDir   string // claude's workspace, which a restore's submit walks (#30)
	wsTaint bool   // its taint in the case: the case task's, which holds it as a writer
}

func newPropRig(t *testing.T) *propRig {
	g := &propRig{gitRig: newGitRig(t), taint: map[string]bool{}, records: map[string]int{}}
	g.s.denyHour, g.s.denyTask = nil, nil // DENY records are not what D-G4 compares
	g.s.audit = func(r map[string]any) error {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.records[fmt.Sprint(r["type"])]++
		return nil
	}
	g.s.auditQ = func(r map[string]any) (map[string]any, error) {
		if r["type"] == "audit.head" {
			return map[string]any{"ok": true, "head": map[string]any{"segment": 1, "seq": 1, "hash": strings.Repeat("a", 64)}}, nil
		}
		return map[string]any{"ok": true}, nil
	}
	// a task's view holds its own subject and the workspace, each at epoch 1 once tainted, else 0. propSnap's maker, an
	// ended task, also holds propSnap, at the worst case of the snapshot taint a quote of a restore can't read (#30):
	// tainted with a tainted workspace, whose restore is then CLI only, and clean with a clean one at epoch 0, which no
	// taint, clear or restore ever moved
	maker := ids.New(ids.Task)
	epoch := func(tainted bool) int64 {
		if tainted {
			return 1
		}
		return 0
	}
	g.s.tasks.query = func(r map[string]any) (*auditReply, error) {
		h := fmt.Sprint(r["holder"])
		tainted := g.taint[strings.TrimPrefix(h, "task:")]
		g.mu.Lock()
		ws := g.wsTaint
		g.mu.Unlock()
		subs := []ops.TaintRow{{Subject: h, Tainted: tainted, Epoch: epoch(tainted)}, {Subject: undoWS, Tainted: ws, Epoch: epoch(ws)}}
		if h == "task:"+maker {
			subs = append(subs, ops.TaintRow{Subject: "snap:" + propSnap, Tainted: ws, Epoch: epoch(ws)})
		}
		return &auditReply{OK: true, View: &auditView{Subjects: subs}}, nil
	}
	// workspace snapshots, and propSnap, which the cases' restores name, of a kind no prune deletes
	d := g.withSnapshots(t)
	g.wsDir = d.ws
	g.s.tasks.audit = g.s.audit
	if err := os.MkdirAll(filepath.Join(d.snaps, propSnap), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES(?,?,'claude',?,'pre-restore',1)`,
		propSnap, undoWS, maker); err != nil {
		t.Fatal(err)
	}
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { return nil, nil } // file.write runs, as on a test box
	testApp(t, g.s.db, "claude", "other")                                                        // so each path the cases write resolves (#746)
	withRuntime(t, g.s, g.dir)                                                                   // its app.start, stop and restart run, as on a box
	g.s.podman = imagePodman("/app/run")
	deployed(t, g.gitRig, "other")
	if _, err := g.s.db.Exec(`UPDATE apps SET prev_image_digest=?1, manifest_hash=?1, prev_manifest_hash=?1 WHERE name='other'`, strings.Repeat("d", 64)); err != nil {
		t.Fatal(err) // the image a rollback's fresh args name (#752)
	}
	_, base, _ := g.withDeploy(t, g.wsDir) // a deploy's store, base and context (#747), and the workspace root a context too
	for name, b := range map[string]string{appspec.ManifestFile: deployManifest, appspec.ContainerfileFile: "FROM " + base + "\n" + deployFiles} {
		if err := os.WriteFile(filepath.Join(g.wsDir, name), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "repo.check" {
			return g.ans, nil
		}
		return g.fakeGit(m)
	}
	for _, r := range []string{`'pub','app','claude','https://github.com/acme/pub','R_2','public',1`, `'theirs','app','codex','https://github.com/acme/theirs','R_3','private',1`} {
		if _, err := g.s.db.Exec(`INSERT INTO remotes VALUES(` + r + `)`); err != nil {
			t.Fatal(err)
		}
	}
	// the agent's and the box's caps never reach a quote (D-G3): the cases keep under them
	g.budgets(t, "ask.agent_24h = 1000000\nask.agent_ops_24h = 1000000\n")
	u := withPlanner(t, g.s, g.dir)             // os.pkg.*'s binder plans with stand-in units (#739)
	withBench(t, g.s, u, "claude").open(t, g.s) // and workbench.add_package's on claude's image (#758)
	g.s.tasks.cfg.Accounts = d
	if err := g.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	withOSBox(t, g.s, g.dir) // os.unit.* and os.rollback bind, as each check their quotes skip passes (#743)
	return g
}

// rpcOf is rootd's reply to a submit as the gate relays it to the task: a result, or the denial as JSON-RPC -32010.
func rpcOf(rep reply) []byte {
	if rep["ok"] == true {
		res := map[string]any{"opId": rep["opId"]}
		if r, ok := rep["result"]; ok {
			res["result"] = r
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": res})
		return b
	}
	d, _ := rep["denial"].(ops.Denial)
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": ops.RPCDenial, "message": d.Code, "data": d}})
	return b
}

// propArgs is one case's args for op o: each field either left out (a quote's partial args), or one of its values,
// valid or not, but always in its kind's grammar (#736): ValidateArgs refuses the whole quote, as it does a submit,
// for one that isn't, before any price; and the args a submit of it sends, each field left out filled with a fresh
// valid value, so every check of it passes and its match key is new: the worst case of an input the quote skipped.
func propArgs(rng *rand.Rand, o ops.Op, n int) (quoted, filled map[string]any) {
	ref, fresh := "refs/heads/agent/claude/", freshArgs(o, n)
	values := map[string][]any{
		"remote": {"origin", "origin", "pub", "theirs", "nosuch"}, "ref": {ref + "x", ref + "x", "refs/heads/main", "refs/heads/agent/codex/x", ref + "a..b"},
		"head": {ref + "x", ref + "x", "refs/heads/main", "refs/heads/agent/codex/x"}, "base": {"main", "main", "refs/heads/dev", "a..b"},
		"oid": {oidA, oidB, strings.Repeat("c", 40), "bad"}, "srcOid": {oidA, oidB, "bad"}, "dstOid": {oidA, oidB, strings.Repeat("0", 40), "bad"},
		"number": {7, 7, 8, 0, 9007199254740991}, "body": {"b", "b", "", "another body"}, "title": {"t", ""}, "p": {"app", "app", "nosuch", "../x"},
		"name": {"lib", "lib2", "../x", ""}, "path": {"/srv/claude/x", "/srv/other/x", "/srv/claude/a/b"}, "content": {"c", ""},
		"host": {"pypi.org", "api.anthropic.com", "API.Anthropic.com."}, "port": {443, 0}, "reason": {"r"}, "app": {"web", "other"},
		"imageDigest": {strings.Repeat("d", 64)}, "context": {"ctx", "."}, "packages": {[]any{"curl"}, []any{"curl", "jq"}},
		"gen": {3, 1}, "unit": {fresh["unit"]}, "id": {propSnap}, "scope": {"agent/claude", "project/x"}, "factId": {fresh["factId"]}, "ttlDays": {1},
	}
	quoted, filled = map[string]any{}, map[string]any{}
	for _, f := range o.Args {
		if rng.IntN(5) == 0 { // left out
			if !f.Opt {
				filled[f.Name] = fresh[f.Name]
			}
			continue
		}
		vs := slices.DeleteFunc(slices.Clone(values[f.Name]), func(v any) bool { return f.Kind != "" && !f.Kind.Valid(v) })
		v := vs[rng.IntN(len(vs))]
		quoted[f.Name], filled[f.Name] = v, v
	}
	return quoted, filled
}

// freshArgs is o's required args for case n, each a fresh valid value: its every check passes, and its match key is
// new.
func freshArgs(o ops.Op, n int) map[string]any {
	ref := "refs/heads/agent/claude/"
	fresh := map[string]any{"remote": "origin", "ref": fmt.Sprintf("%sf%d", ref, n), "head": fmt.Sprintf("%sf%d", ref, n), "base": "main", "oid": oidA,
		"srcOid": oidA, "dstOid": oidB, "number": 10 + n, "body": fmt.Sprintf("fresh %d", n), "title": fmt.Sprintf("fresh %d", n), "p": "app",
		"name": fmt.Sprintf("f%d", n), "path": fmt.Sprintf("/srv/claude/f%d", n), "content": fmt.Sprintf("fresh %d", n), "host": "pypi.org", "port": 443,
		"reason": "r", "app": "web", "imageDigest": strings.Repeat("d", 64), "context": "ctx", "packages": []any{"curl"}, "package": "curl", "gen": 3,
		"unit": "x.service", "id": propSnap, "scope": "agent/claude",
		"factId": "fact_01JF0000000000000000000000"}
	if o.Name != "app.deploy" {
		fresh["app"] = "other" // an app the agent has: web is a deploy's new app
	}
	if o.Name == "os.unit.disable" {
		fresh["unit"] = "y.service" // the enabled one (withOSBox)
	}
	a := map[string]any{}
	for _, f := range o.Args {
		if !f.Opt {
			a[f.Name] = fresh[f.Name]
		}
	}
	return a
}

// propCedar is one case's Cedar outcome: Run, an Ask with a cause, or a Deny of op with a code Cedar returns for it.
func propCedar(rng *rand.Rand, op string) map[string]any {
	o, _ := ops.Lookup(op)
	switch r := rng.IntN(20); {
	case r < 12:
		return map[string]any{"outcome": "run", "cause": "", "denial": nil}
	case r < 16:
		return map[string]any{"outcome": "ask", "cause": []string{"review", "spend", "tainted"}[r%3], "denial": nil}
	case r < 18:
		return cedarDeny(op, ops.DeniedPolicy, "cedar.custom")
	case r < 19 && slices.Contains(o.Codes, ops.NotFoundOrNotOwned.String()): // each agent may write to each scope, or ask to
		return cedarDeny(op, ops.NotFoundOrNotOwned, "")
	}
	return cedarDeny(op, ops.PolicyError, "")
}

// #356 D-G4: a seeded property test of quoteCases cases over every quotable op. Each case makes a state (a new task
// with an ask budget, some of it used by open asks, its taint, a row in some state for the op's match key, and
// agentbox-git's answers), quotes one op, then submits it from that state. An exact quote's {cost, reason} equals
// SubmitCost of the submit's reply; an inexact one's equals the submit with each skipped input at its worst case:
// every arg it left out given a fresh valid value, and agentbox-git's checks passing, with the reason unchecked
// standing for signed. A quote calls no agentbox-git and writes no pending row, task_denials row or INTENT, so no
// binder forgot its quote-mode skips. A memory op's price and its submit's reply are agentboxd's: here a stand-in's
// (gateItem, #34), for each outcome that Cedar could have, and then, where the gate can serve a task, those of the real one
// (gateQuotes, #961). A canary hit, a quote's one side effect, is checked on its own (TestQuoteCanary).
func TestQuoteMatchesSubmit(t *testing.T) {
	var gated []gateCase
	var quotable, bound []ops.Op // bound: the ops rootd binds, whose paths reach past FLOOR_NEVER, 3 cases in 4
	for _, o := range ops.Registry {
		if o.Quotable {
			quotable = append(quotable, o)
		}
		// the os ops bind too (#739, #743, #758), and app.rollback and app.remove (#752), at the share every quotable op
		// gets: the seeded cases of the ops before them stay
		late := o.Class == ops.OS || o.Name == "app.rollback" || o.Name == "app.remove"
		if o.Quotable && (executors[o.Name] != nil || o.Name == "file.write") && !late {
			bound = append(bound, o)
		}
	}
	const seed = 356
	rng := rand.New(rand.NewPCG(seed, 356))
	stats := map[string]int{}
	var g *propRig
	for n := range quoteCases {
		if n%500 == 0 {
			g = newPropRig(t) // a bounded rootd.db: the agent-wide reads scan every row
		}
		o := quotable[rng.IntN(len(quotable))]
		if rng.IntN(4) > 0 {
			o = bound[rng.IntN(len(bound))]
		}
		quoted, filled := propArgs(rng, o, n)
		cedar := propCedar(rng, o.Name)
		// the state: a new task and trace, its budget, its open asks, its taint, agentbox-git's answers
		budget := rng.IntN(4)
		used := rng.IntN(budget + 1)
		task := ids.New(ids.Task)
		if _, err := g.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget, asks_used)
			VALUES(?,?,?,?,?,?,?,?,?,?)`, task, "claude", 70001, `["human:boxadmin","agent:claude"]`, "admin:x", ids.New(ids.Trace),
			time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli(), budget, used); err != nil {
			t.Fatal(err)
		}
		g.taint[task] = rng.IntN(10) < 3
		g.mu.Lock()
		g.wsTaint = g.taint[task]
		g.mu.Unlock()
		now := time.Now().UnixMilli()
		// row is a pending row of the task's with match key key that moved to state through the move table
		row := func(key, state, reason, result string, expires int64, kind string) {
			t.Helper()
			id := ids.New(ids.Pending)
			if _, err := g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
				VALUES(?,?,'claude',?,'{}',?,?,'pending',?,?,?,?)`, id, task, `{"name":"`+o.Name+`"}`, ids.New(ids.Pending), ids.New(ids.Pending),
				key, expires, now-1000, kind); err != nil {
				t.Fatal(err)
			}
			path := map[string][]string{"denied": {"denied"}, "executed": {"approved", "executing", "executed"},
				"indeterminate": {"approved", "executing", "indeterminate"}, "failed": {"approved", "executing", "failed"}}[state]
			for _, st := range path {
				if _, err := g.s.db.Exec(`UPDATE pending SET state=?, approved_at=?, reason=?, result=? WHERE id=?`, st, now-500, reason,
					map[bool]any{true: result, false: nil}[result != ""], id); err != nil {
					t.Fatal(err)
				}
			}
		}
		for range rng.IntN(min(used, 3) + 1) {
			row(ids.New(ids.Pending), "pending", "", "", now+60000, "ask")
		}
		g.ans = map[string]any{"ok": true, "exists": rng.IntN(4) > 0, "contains": rng.IntN(4) > 0, "tip": []string{oidA, oidB, ""}[rng.IntN(3)]}
		// a row for the op's match key, whole args only: bound as the submit binds it, with agentbox-git passing
		if len(quoted) == len(filled) && o.Rootd {
			g.ans["exists"], g.ans["contains"], g.ans["tip"] = true, true, str(quoted, "dstOid")
			dig := g.s.policy.Load().Digest()
			bo, rep := g.s.bindOp(o, taskRow{task: task, agent: "claude", uid: 70001}, quoted, cedarOutcome{v: verdictRun}, dig, false, time.Time{}, false)
			if bo.c != nil {
				bo.c.ticket.Close() // a CAS binder's admission: its object and the agent's slot go, as a submit's would with no row
			}
			if rep == nil && bo.ex != nil {
				if key, err := matchKey(o, bo.b); err == nil {
					switch k := rng.IntN(20); {
					case k < 2:
						row(key, "pending", "", "", now+60000, "free")
					case k < 4:
						row(key, "denied", "ASK_DENIED", "", now+60000, "ask")
					case k < 6:
						row(key, "executed", "", `{"remote":"origin","oid":"`+oidA+`"}`, now+60000, "ask")
					case k < 7 || k == 17: // two in 20: app.start, app.stop and app.restart took part of the git ops' cases
						row(key, "indeterminate", "INDETERMINATE", "", now+60000, "ask")
					case k < 8 || k >= 18: // three in 20: the workspace ops (#30) took part of the git ops' cases
						reason := "REMOTE_REJECTED:pr_exists" // a failed row holds a code its own op gets back (ops.Op.Codes)
						if !slices.Contains(o.Codes, "REMOTE_REJECTED") {
							reason = "EFFECT_FAILED"
						}
						row(key, "failed", reason, "", now+60000, "ask")
					case k < 9:
						row(key, "failed", "REMOTE_REJECTED:rate_limited", "", now+60000, "ask")
					case k < 10:
						row(key, "pending", "", "", now-1, "ask") // expired
					}
				}
			}
			g.ans = map[string]any{"ok": true, "exists": rng.IntN(4) > 0, "contains": rng.IntN(4) > 0, "tip": []string{oidA, oidB, ""}[rng.IntN(3)]}
		}
		// the quote: a read of rootd.db alone
		count := func() [3]int {
			var c [3]int
			g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&c[0])
			g.s.db.QueryRow(`SELECT count(*) FROM task_denials`).Scan(&c[1])
			g.mu.Lock()
			defer g.mu.Unlock()
			c[2] = g.records["INTENT"]
			return c
		}
		before, calls := count(), len(g.calls)
		rep := g.quoteIn(task, []any{it(o.Name, quoted)}, cedar)
		res, _ := rep["result"].(ops.QuoteReply)
		if rep["ok"] != true || len(res.Items) != 1 || count() != before || len(g.calls) != calls {
			t.Fatalf("seed %d case %d: quote %s %v: %v; rows, denials, INTENTs %v then %v, %d agentbox-git calls", seed, n, o.Name, quoted, rep, before,
				count(), len(g.calls)-calls)
		}
		q := res.Items[0]
		if o.Exact && len(quoted) == len(filled) && !q.Exact {
			t.Fatalf("seed %d case %d: %s, always exact, given whole, priced inexact: %+v", seed, n, o.Name, q)
		}
		// the submit from the same state, with the skipped inputs at their worst case
		if !q.Exact && (o.Name == "workspace.restore" || o.Name == "app.deploy") {
			// the live tree a restore's or deploy's quote doesn't walk, at its worst case: one no row's match key binds
			// (#30, #747), the context's case file new each case
			if err := os.WriteFile(filepath.Join(g.wsDir, "ctx", "case"), []byte(fmt.Sprint(n)), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if !q.Exact {
			tip := oidOf(n)
			if o.Name == "repo.merge" {
				tip = str(filled, "dstOid")
				if strings.Trim(tip, "0") == "" {
					tip = ""
				}
			}
			g.ans = map[string]any{"ok": true, "exists": true, "contains": true, "tip": tip}
		}
		args, _ := json.Marshal(filled)
		if o.CASBinder {
			// the quote skips admission, which can only refuse: the submit it matches is one admission passes, so the
			// earlier cases' asks, an os.pkg one's or a deploy's, hold no CAS slot of claude's or the box's
			g.s.db.Exec(`DELETE FROM cas_reservations`)
		}
		var sub []byte
		if o.Rootd {
			cb, _ := json.Marshal(cedar)
			var c map[string]any
			json.Unmarshal(cb, &c)
			c["policyDigest"], c["taintEpochs"] = g.s.policy.Load().Digest(), seenEpochs(g.s, task)
			cb, _ = json.Marshal(c)
			r := g.s.taskOp(request{Op: "task.op", Name: o.Name, Task: task, Agent: "claude", Args: args, Cedar: cb})
			if d, _ := r["denial"].(ops.Denial); o.Name == "app.deploy" && d.Code == "NEEDS_SIGNATURE" {
				// a human denies it: its ask holds the agent's one CAS-binding slot, which the next deploy's quote prices as
				// free, a check it skips that can only refuse (§5.2 Quotes)
				g.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, d.ID)
			}
			sub = rpcOf(r)
		} else {
			sub = rpcOf(gateReply(o.Name, gateItem(o.Name, filled, cedar)))
			gated = append(gated, gateCase{n, o.Name, quoted, filled})
		}
		s := ops.SubmitCost(o.Name, args, sub)
		if q.Cost != s.Cost || q.Reason != s.Reason && !(!q.Exact && q.Reason == "unchecked" && s.Reason == "signed") {
			t.Fatalf("seed %d case %d: %s quoted %v as %+v, submitted %v as %+v: %s", seed, n, o.Name, quoted, q, filled, s, sub)
		}
		stats[o.Name]++
		stats[fmt.Sprintf("%s %v", q.Cost, q.Exact)]++
		stats[q.Cost+" "+q.Reason]++
	}
	t.Logf("seed %d: %v", seed, stats)
	for _, o := range quotable {
		if stats[o.Name] < quoteCases/len(quotable)/16 { // a quarter of the share an op gets from the 1 case in 4 drawn over all
			t.Errorf("%s: %d cases", o.Name, stats[o.Name])
		}
	}
	for _, k := range []string{"run true", "run false", "ask_cli true", "ask_cli false", "ask_phone true", "ask_phone false", "deny true", "deny false",
		"ask_cli signed", "ask_cli tainted", "ask_phone unchecked", "deny ASK_DENIED", "deny ASK_CAP", "deny INDETERMINATE", "deny REMOTE_REJECTED",
		"deny NOT_FOUND_OR_NOT_OWNED", "deny REF_OUTSIDE_NAMESPACE", "deny INVALID_ARGS", "deny DENIED_POLICY", "deny POLICY_ERROR", "deny FLOOR_NEVER",
		"quarantine tainted", "quarantine shared_scope"} {
		if stats[k] < quoteCases/1000 {
			t.Errorf("%d cases priced %s", stats[k], k)
		}
	}
	if gateQuotes != nil {
		gateQuotes(t, gated)
	}
}

// gateCase is one case of an op that agentboxd runs itself: its args in the quote and in the submit.
type gateCase struct {
	n              int
	op             string
	quoted, filled map[string]any
}

// gateQuotes has agentboxd's own gate quote and run each case, on the socket of a task (quote_prop_linux_test.go). nil where the
// gate can't serve one: it has to read the uid of its peer.
var gateQuotes func(t *testing.T, cases []gateCase)

// oidOf is a fresh valid OID for case n: a head tip no stored row binds.
func oidOf(n int) string { return fmt.Sprintf("%040x", n+1<<40) }

// payloads are D-G2's control and bidi runes: ESC/CSI, U+009B, U+202E, U+2066-U+2069 and U+E0001.
var payloads = []string{"\x1b[31m", "\u009b2J", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\U000E0001"}

// d2Items is one quote for each string field of every quotable op: 8 items of the op's whole args, item i with
// payloads[i] at the end of the field, or none of them (bare).
func d2Items(o ops.Op, field string, bare bool) []any {
	var items []any
	for _, p := range payloads {
		a := freshArgs(o, 0)
		if !bare {
			a[field] = fmt.Sprint(a[field]) + p
		}
		items = append(items, it(o.Name, a))
	}
	return items
}

// #356 D-G2's open clause (internal/ops/ask_test.go's TestQuoteArgsInert leaves it here), rootd's half: for every
// quotable op, the control and bidi runes in each string arg leave the quote reply byte-identical. One quote prices the
// op 8 times, each with another rune at the end of the field: the 8 items are one item's bytes, and the whole reply
// is the bytes of a quote of 8 copies of the first; in a free-text field, the bytes of a quote with no rune at all.
func TestQuoteControlChars(t *testing.T) {
	g := newPropRig(t)
	n := 0
	for _, o := range ops.Registry {
		if !o.Quotable {
			continue
		}
		for _, f := range o.Args {
			if f.Type != "string" {
				continue
			}
			n++
			if f.Kind != "" && f.Kind != ops.KindTitle { // a title takes any character (#949)
				// #736: a rune in a field with a kind fails ValidateArgs before any price, as a submit's does: the floor's
				// INVALID_ARGS at the field, which holds no byte of it
				for _, p := range payloads {
					a := freshArgs(o, 0)
					a[f.Name] = fmt.Sprint(a[f.Name]) + p
					rep := g.quoteIn(g.startTaskID(t), []any{it(o.Name, a)})
					d, _ := rep["denial"].(ops.Denial)
					if _, err := ops.ParseDenial(d.JSON()); rep["ok"] == true || err != nil || d.Code != "INVALID_ARGS" || d.Subject == nil ||
						d.Subject.Pointer != "/ops/0/args/"+f.Name {
						t.Errorf("%s %s with %q: %v", o.Name, f.Name, p, rep)
					}
				}
				continue
			}
			quote := func(items []any) []byte {
				t.Helper()
				task := g.startTaskID(t) // a quote's counters are not in its reply, and this keeps each under its caps
				rep := g.quoteIn(task, items)
				b, _ := json.Marshal(rep["result"])
				if rep["ok"] != true {
					t.Fatalf("%s %s: %v", o.Name, f.Name, rep)
				}
				return b
			}
			marked := d2Items(o, f.Name, false)
			got := quote(marked)
			var r ops.QuoteReply
			json.Unmarshal(got, &r)
			for i, x := range r.Items {
				if x != r.Items[0] {
					t.Errorf("%s %s: item %d %+v, item 0 %+v", o.Name, f.Name, i, x, r.Items[0])
				}
			}
			first := make([]any, len(marked))
			for i := range first {
				first[i] = marked[0]
			}
			want := quote(first)
			if slices.Contains(o.FreeText, f.Name) {
				want = quote(d2Items(o, f.Name, true))
			}
			if string(got) != string(want) {
				t.Errorf("%s %s:\n got %s\nwant %s", o.Name, f.Name, got, want)
			}
		}
	}
	if n < 30 {
		t.Fatalf("only %d string fields", n)
	}
}
