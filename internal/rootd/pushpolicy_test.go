package rootd

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
)

// policySet is push.policy.set with args from peer p on rootd-admin.sock.
func (g *gitRig) policySet(p peer, args string) reply {
	return g.s.admin(request{Op: "push.policy.set", Args: json.RawMessage(args)}, p)
}

// setPolicy sets a standing push policy on remote the way a human does: push.policy.set allow from the admin, approved
// by approver #1, executed. It returns the policy's id, the P's.
func (g *gitRig) setPolicy(t *testing.T, remote string) string {
	t.Helper()
	rep := g.policySet(peer{uid: uint32(os.Getuid())}, `{"remote":"`+remote+`","policy":"allow"}`)
	id, _ := rep["pending"].(string)
	if rep["ok"] != true || !ids.Is(ids.Pending, id) {
		t.Fatalf("push.policy.set allow %s: %v", remote, rep)
	}
	if ap := g.approve(t, id); ap["state"] != "executed" {
		t.Fatalf("push.policy.set allow %s, approved: %v", remote, ap)
	}
	return id
}

// policyOf is remote's policy row: its signer and policy id, or "" with none.
func (g *gitRig) policyOf(remote string) string {
	var signer, id string
	g.s.db.QueryRow(`SELECT signer, policy_id FROM push_policies WHERE remote=?`, remote).Scan(&signer, &id)
	return strings.TrimSpace(signer + " " + id)
}

// states is remote.list's push_policy of each row, by id.
func (g *gitRig) states(t *testing.T) map[string]string {
	t.Helper()
	b, _ := json.Marshal(g.s.remoteList(""))
	var rep struct {
		OK      bool
		Remotes []struct {
			ID     string `json:"id"`
			Policy string `json:"push_policy"`
		}
	}
	if json.Unmarshal(b, &rep) != nil || !rep.OK {
		t.Fatalf("remote.list: %s", b)
	}
	m := map[string]string{}
	for _, r := range rep.Remotes {
		m[r.ID] = r.Policy
	}
	return m
}

// roomy lets the rig's agent ask far more than 20 times a day: each case of a table asks once.
func (g *gitRig) roomy(t *testing.T) {
	p := filepath.Join(g.dir, "budgets.toml")
	if err := os.WriteFile(p, []byte("ask.agent_24h = 1000\nask.agent_ops_24h = 1000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.s.cfg.Budgets = p
}

// calls is how many agentbox-git calls named call, with each of the key and value pairs in kv, the rig saw.
func (g *gitRig) callsOf(call string, kv ...any) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, c := range g.calls {
		ok := c["call"] == call
		for i := 0; i+1 < len(kv); i += 2 {
			ok = ok && c[kv[i].(string)] == kv[i+1]
		}
		if ok {
			n++
		}
	}
	return n
}

// #303: push.policy.set allow is a human-started P bound to the remotes row, made only while the row's agent is
// active, the row says private and GitHub answers its node id and private; from root too it is a P. Approved, its
// executor writes the policy row with the P's signer and id.
func TestPushPolicySet(t *testing.T) {
	g := newGitRig(t)
	admin := peer{uid: uint32(os.Getuid())}
	g.s.db.Exec(`INSERT INTO remotes VALUES('pub','app','claude','https://github.com/acme/pub','R_9','public',1),
		('gone','app','ghost','https://github.com/acme/gone','R_8','private',1)`)
	for _, c := range []struct{ args, want string }{
		{`{"remote":"origin","policy":"on"}`, "bad_request"}, {`{"remote":"origin"}`, "bad_request"},
		{`{"remote":"Origin","policy":"allow"}`, "bad_request"}, {`{"remote":"origin","policy":"allow","x":1}`, "bad_request"},
		{`{"remote":"nosuch","policy":"allow"}`, "not_found"}, {`{"remote":"pub","policy":"allow"}`, "not_private"},
		{`{"remote":"gone","policy":"allow"}`, "agent_inactive"},
	} {
		if rep := g.policySet(admin, c.args); rep["ok"] != false || rep["reason"] != c.want {
			t.Errorf("%s: %v, want %s", c.args, rep, c.want)
		}
	}
	// GitHub must answer the row's node id and private, and answer at all
	for _, c := range []struct{ node, vis string }{{"R_2", "private"}, {"R_1", "public"}, {"R_1", "internal"}} {
		g.node, g.vis = c.node, c.vis
		if rep := g.policySet(admin, `{"remote":"origin","policy":"allow"}`); rep["reason"] != "remote_changed" {
			t.Errorf("GitHub answers %s %s: %v", c.node, c.vis, rep)
		}
	}
	g.node, g.vis = "R_1", "private"
	// the refusal says who refused (#546): GitHub did not answer only for unreachable
	for what, who := range map[string]string{"unreachable": "GitHub did not answer for", "not_found": "GitHub refused the lookup of"} {
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			if m["call"] == "remote.lookup" {
				return map[string]any{"ok": false, "what": what, "detail": "GET /repos/acme/app: x"}, nil
			}
			return g.fakeGit(m)
		}
		want := "push.policy.set: " + who + " https://github.com/acme/app: agentbox-git: " + what + " GET /repos/acme/app: x"
		if rep := g.policySet(admin, `{"remote":"origin","policy":"allow"}`); rep["reason"] != "remote_rejected" || rep["error"] != want {
			t.Errorf("GitHub refuses with %s: %v\nwant %s", what, rep, want)
		}
	}
	g.gitFn = g.fakeGit
	if n := g.asks(); n != 0 || g.policyOf("origin") != "" {
		t.Fatalf("the refusals made %d rows, policy %q", n, g.policyOf("origin"))
	}
	// from root and from the admin: a P with no task, the remote's agent, the peer's user, bound to the remotes row
	bound := `{"ghNodeId":"R_1","owner":"claude","policy":"allow","remoteId":"origin","remoteUrl":"https://github.com/acme/app","visibility":"private"}`
	var last string
	for _, p := range []peer{{uid: 0}, admin} {
		rep := g.policySet(p, `{"remote":"origin","policy":"allow"}`)
		id, _ := rep["pending"].(string)
		if rep["ok"] != true || !ids.Is(ids.Pending, id) || len(rep) != 3 || rep["h"] == "" {
			t.Fatalf("uid %d: %v", p.uid, rep)
		}
		u, _ := user.LookupId(strconv.Itoa(int(p.uid)))
		var task, agent, kind, human, b string
		g.s.db.QueryRow(`SELECT task, agent, kind, human, bound FROM pending WHERE id=?`, id).Scan(&task, &agent, &kind, &human, &b)
		P := g.pOf(t, id)
		if task != "" || agent != "claude" || kind != "ask" || human != u.Username || b != bound || fmt.Sprint(P.Chain) != "[human:"+u.Username+"]" ||
			jsonOf(P.Args) != `{"policy":"allow","remote":"origin"}` {
			t.Errorf("uid %d: row %q %q %q %q %s, P chain %v args %s", p.uid, task, agent, kind, human, b, P.Chain, jsonOf(P.Args))
		}
		last = id
	}
	if g.policyOf("origin") != "" {
		t.Fatal("a P alone set the policy")
	}
	if ap := g.approve(t, last); ap["state"] != "executed" {
		t.Fatalf("approved: %v", ap)
	}
	if got := g.policyOf("origin"); got != "boxadmin:ssh "+last {
		t.Fatalf("the policy row: %q", got)
	}
	in := g.record("INTENT", last)
	if !strings.Contains(in, `"name":"push.policy.set"`) || !strings.Contains(in, `"origin":"admin"`) || !strings.Contains(in, `"signer":"boxadmin:ssh"`) ||
		!strings.Contains(in, `"sig":{`) {
		t.Errorf("its INTENT: %s", in)
	}
	if g.states(t)["origin"] != "allow" {
		t.Errorf("remote.list: %v", g.states(t))
	}
}

// #303: the executor re-checks the remotes row and GitHub (STALE{remote_changed}, REMOTE_REJECTED), and writes the
// policy row only while the remotes row still matches, also when it changed between the re-check and the write. Its
// reconcile reads the row.
func TestPushPolicyRecheck(t *testing.T) {
	g := newGitRig(t)
	admin := peer{uid: uint32(os.Getuid())}
	ask := func() string {
		t.Helper()
		id, _ := g.policySet(admin, `{"remote":"origin","policy":"allow"}`)["pending"].(string)
		if id == "" {
			t.Fatal("no P")
		}
		return id
	}
	reason := func(id string) string {
		var st, r string
		g.s.db.QueryRow(`SELECT state, coalesce(reason, '') FROM pending WHERE id=?`, id).Scan(&st, &r)
		return st + " " + r
	}
	// the remotes row moved to another repo since the P
	id := ask()
	g.s.db.Exec(`UPDATE remotes SET remote_url='https://github.com/acme/moved' WHERE id='origin'`)
	if g.approve(t, id); reason(id) != "refused STALE:remote_changed" || g.policyOf("origin") != "" {
		t.Errorf("a moved remote: %s, policy %q", reason(id), g.policyOf("origin"))
	}
	g.s.db.Exec(`UPDATE remotes SET remote_url='https://github.com/acme/app' WHERE id='origin'`)
	// GitHub now names another repo, or a public one, or doesn't answer
	for _, c := range []struct{ node, vis, fail, want string }{{"R_2", "private", "", "refused STALE:remote_changed"},
		{"R_1", "public", "", "refused STALE:remote_changed"}, {"R_1", "private", "rate_limited", "refused REMOTE_REJECTED:rate_limited"}} {
		id := ask()
		g.node, g.vis = c.node, c.vis
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			if m["call"] == "remote.lookup" && c.fail != "" {
				return map[string]any{"ok": false, "what": c.fail}, nil
			}
			return g.fakeGit(m)
		}
		if g.approve(t, id); reason(id) != c.want || g.policyOf("origin") != "" {
			t.Errorf("GitHub %s %s %s: %s, policy %q", c.node, c.vis, c.fail, reason(id), g.policyOf("origin"))
		}
		g.node, g.vis, g.gitFn = "R_1", "private", g.fakeGit
	}
	// the remotes row changes after the re-check, before the write: no row, failed STALE{remote_changed}
	id = ask()
	// the re-check's GitHub answer is R_1, which the row no longer has by the write
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		rep, err := g.fakeGit(m)
		if m["call"] == "remote.lookup" {
			g.s.db.Exec(`UPDATE remotes SET gh_node_id='R_3' WHERE id='origin'`)
		}
		return rep, err
	}
	if g.approve(t, id); reason(id) != "failed STALE:remote_changed" || g.policyOf("origin") != "" {
		t.Errorf("the row changed before the write: %s, policy %q", reason(id), g.policyOf("origin"))
	}
	g.gitFn = g.fakeGit
	g.s.db.Exec(`UPDATE remotes SET gh_node_id='R_1' WHERE id='origin'`)
	// reconcile reads the row: rootd dies after the write (pending.effect) or after the INTENT (pending.intent), and the
	// restart's sweep finds the row, or none
	for _, c := range []struct{ point, want string }{{"pending.effect", "executed"}, {"pending.intent", "failed EFFECT_FAILED"}} {
		g.s.db.Exec(`DELETE FROM push_policies`)
		id := ask()
		fired := g.crashAt(c.point)
		g.approveOnly(t, g.key, id)
		g.wait()
		if !fired() || strings.TrimSpace(reason(id)) != "executing" {
			t.Fatalf("%s: fired %v, %s", c.point, fired(), reason(id))
		}
		g.restart()
		if got := strings.TrimSpace(reason(id)); got != c.want || (g.policyOf("origin") == "boxadmin:ssh "+id) != (c.want == "executed") {
			t.Errorf("%s, restarted: %s, policy %q", c.point, got, g.policyOf("origin"))
		}
	}
}

// #303: off is unsigned and audited: its INTENT, the delete and RESULT; with no ACK nothing changes, and a remote with
// no policy stays off.
func TestPushPolicyOff(t *testing.T) {
	g := newGitRig(t)
	admin := peer{uid: uint32(os.Getuid())}
	pid := g.setPolicy(t, "origin")
	audit := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" && r["name"] == "push.policy.set" {
			return &auditNACK{code: "AUDIT_UNAVAILABLE"}
		}
		return audit(r)
	}
	if rep := g.policySet(admin, `{"remote":"origin","policy":"off"}`); rep["ok"] != false || g.policyOf("origin") != "boxadmin:ssh "+pid {
		t.Fatalf("off with no ACK: %v, policy %q", rep, g.policyOf("origin"))
	}
	g.s.audit = audit
	before := strings.Count(g.chain(), `"name":"push.policy.set"`)
	for i, want := range []bool{true, false} {
		rep := g.policySet(admin, `{"remote":"origin","policy":"off"}`)
		if rep["ok"] != true || rep["changed"] != want || g.policyOf("origin") != "" {
			t.Errorf("off #%d: %v, policy %q", i+1, rep, g.policyOf("origin"))
		}
	}
	if n := strings.Count(g.chain(), `"name":"push.policy.set"`); n != before+2 || !strings.Contains(g.chain(), `"args":{"policy":"off","remote":"origin"}`) {
		t.Errorf("off's INTENTs: %d more, chain %s", n-before, g.chain())
	}
	if n := g.asks(); n != 1 { // the allow's P alone
		t.Errorf("off made %d rows", n-1)
	}
	if g.states(t)["origin"] != "off" {
		t.Errorf("remote.list: %v", g.states(t))
	}
}

// #303: remote.list shows allow while the policy covers a push, lapsed while its row stays and covers none, and off
// with none. A removed signer and a visibility change lapse it; remote.set to another URL or node id, and agent.remove,
// delete it.
func TestPushPolicyStates(t *testing.T) {
	g := newGitRig(t)
	g.approver(t, "second")
	g.s.db.Exec(`INSERT INTO remotes VALUES('lib','lib','claude','https://github.com/acme/lib','R_1L','private',1)`)
	g.node = "R_1L"
	g.setPolicy(t, "lib")
	g.node = "R_1"
	g.setPolicy(t, "origin")
	if s := g.states(t); s["origin"] != "allow" || s["lib"] != "allow" {
		t.Fatalf("set: %v", s)
	}
	rm := func(name string) reply {
		b, _ := json.Marshal(map[string]any{"name": name})
		return g.s.admin(request{Op: "approver.remove", Args: b}, peer{uid: uint32(os.Getuid())})
	}
	if rep := rm("boxadmin"); rep["ok"] != true {
		t.Fatal(rep)
	}
	if s := g.states(t); s["origin"] != "lapsed" || s["lib"] != "lapsed" || g.policyOf("origin") == "" {
		t.Fatalf("signer removed: %v", s)
	}
	g.key = g.approver(t, "third")
	g.setPolicy(t, "origin") // a new signature takes it back
	same := remoteRow{ID: "origin", Project: "app", Owner: "claude", URL: "https://github.com/acme/app", NodeID: "R_1", Visibility: "private"}
	for _, c := range []struct {
		r    remoteRow
		want string
	}{{with2(same, "private", "", ""), "allow"}, {with2(same, "public", "", ""), "lapsed"}, {with2(same, "private", "", ""), "allow"},
		{with2(same, "private", "https://github.com/acme/new", ""), "off"}} {
		if c.want == "off" {
			g.setPolicy(t, "origin")
		}
		if err := g.s.setRemote(c.r); err != nil {
			t.Fatal(err)
		}
		if s := g.states(t)["origin"]; s != c.want {
			t.Errorf("remote.set %s %s: %s, want %s", c.r.URL, c.r.Visibility, s, c.want)
		}
	}
	if err := g.s.setRemote(same); err != nil {
		t.Fatal(err)
	}
	g.setPolicy(t, "origin")
	if err := g.s.setRemote(with2(same, "private", "", "R_2")); err != nil ||
		g.policyOf("origin") != "" {
		t.Errorf("a new node id: %v, policy %q", err, g.policyOf("origin"))
	}
	// agent.remove's retire transaction takes the agent's remotes and their policies
	if err := g.s.setRemote(same); err != nil {
		t.Fatal(err)
	}
	g.setPolicy(t, "origin")
	tx, _ := g.s.db.Begin()
	if err := retireRows("claude")(tx); err != nil {
		t.Fatal(err)
	}
	tx.Commit()
	var n int
	g.s.db.QueryRow(`SELECT count(*) FROM push_policies`).Scan(&n)
	if n != 0 {
		t.Errorf("agent.remove left %d policies", n)
	}
}

// with2 is r with visibility vis, and url or node when not "".
func with2(r remoteRow, vis, url, node string) remoteRow {
	r.Visibility = vis
	if url != "" {
		r.URL = url
	}
	if node != "" {
		r.NodeID = node
	}
	return r
}

// #303: every combination of covers, taint, reachesTainted and Cedar, through the floor. A clean task's push runs only
// when a standing policy covers it, its OID reaches no tainted commit and Cedar runs it; then it reads GitHub once, and
// its run row and INTENT name the policy, with no sig. Otherwise it asks with the fine reason (tainted, no_push_policy,
// tainted_commits or Cedar's) kept for humans, and the agent sees only tainted or signed; Cedar's Deny denies first.
// reachesTainted is asked only for a clean push a policy covers, and an error there counts as true.
func TestPushFloorTable(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	dig := g.s.policy.Load().Digest()
	denied := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "repo.push", By: "cedar", Rule: "cedar.custom"})
	pid := g.setPolicy(t, "origin")
	i := 0
	for _, covered := range []bool{false, true} {
		for _, tainted := range []bool{false, true} {
			for _, reach := range []string{"no", "yes", "error"} {
				for _, cedar := range []string{"run", "ask", "deny"} {
					i++
					name := fmt.Sprintf("covers %v tainted %v reach %s cedar %s", covered, tainted, reach, cedar)
					if covered {
						g.s.db.Exec(`INSERT OR IGNORE INTO push_policies VALUES('origin','https://github.com/acme/app','R_1','boxadmin:ssh',?,1)`, pid)
					} else {
						g.s.db.Exec(`DELETE FROM push_policies`)
					}
					g.task, g.c = g.startTask(t)
					if tainted {
						g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "test"})
					}
					g.reaches = reach == "yes"
					g.gitFn = func(m map[string]any) (map[string]any, error) {
						if m["reach"] == true && reach == "error" {
							return nil, fmt.Errorf("agentbox-git is down")
						}
						return g.fakeGit(m)
					}
					want, why := "run", ""
					switch {
					case cedar == "deny":
						want = "deny"
					case tainted:
						want, why = "ask", "tainted"
					case !covered:
						want, why = "ask", "no_push_policy"
					case reach != "no":
						want, why = "ask", "tainted_commits"
					case cedar == "ask":
						want, why = "ask", "spend"
					}
					args := map[string]any{"remote": "origin", "ref": fmt.Sprintf("refs/heads/agent/claude/t%d", i), "oid": oidA}
					var d *ops.Denial
					if cedar == "deny" {
						d = &denied
					}
					reaches, lookups, execs := g.callsOf("repo.check", "reach", true), g.callsOf("remote.lookup"), g.execs()
					rep := g.cedarOp("repo.push", args, cedar, map[string]string{"ask": "spend"}[cedar], d, dig)
					got := "run"
					if rep["ok"] != true {
						dn := denialOf(t, "repo.push", args, rep)
						switch dn.Code {
						case "NEEDS_SIGNATURE":
							got = "ask"
							var r string
							g.s.db.QueryRow(`SELECT coalesce(ask_reason, '') FROM pending WHERE id=?`, dn.ID).Scan(&r)
							if r != why || dn.Reason != map[bool]string{false: "signed", true: "tainted"}[tainted] {
								t.Errorf("%s: ask_reason %q, the agent's reason %q, want %q", name, r, dn.Reason, why)
							}
						case "DENIED_POLICY":
							got = "deny"
						default:
							got = dn.Code
						}
					}
					if got != want {
						t.Errorf("%s: %s, want %s: %v", name, got, want, rep)
						continue
					}
					wantReach := map[bool]int{true: 1}[covered && !tainted && cedar != "deny"]
					if n := g.callsOf("repo.check", "reach", true) - reaches; n != wantReach {
						t.Errorf("%s: %d reach checks, want %d", name, n, wantReach)
					}
					if n, e := g.callsOf("remote.lookup")-lookups, g.execs()-execs; want == "run" && (n != 1 || e != 1) || want != "run" && (n != 0 || e != 0) {
						t.Errorf("%s: %d GitHub reads and %d execs", name, n, e)
					}
					if want != "run" {
						continue
					}
					id, _ := rep["opId"].(string)
					var kind, state, signer, policy string
					g.s.db.QueryRow(`SELECT kind, state, coalesce(signer, ''), coalesce(policy_id, '') FROM pending WHERE id=?`, id).Scan(&kind, &state, &signer, &policy)
					in := g.record("INTENT", id)
					if kind != "run" || state != "executed" || signer != "boxadmin:ssh" || policy != pid || !strings.Contains(in, `"signer":"boxadmin:ssh"`) ||
						!strings.Contains(in, `"policyId":"`+pid+`"`) || strings.Contains(in, `"sig"`) {
						t.Errorf("%s: row %s %s %q %q, INTENT %s", name, kind, state, signer, policy, in)
					}
				}
			}
		}
	}
}

// #303: only on a Run does rootd read GitHub: an error is REMOTE_REJECTED, another node id STALE{remote_changed}, and a
// visibility other than private asks with GitHub's bound, which the human sees. The policy is read again in the run
// row's transaction: an off, a removed signer, a remote moved to another repo or an agent removed while GitHub answers
// leaves the push no run row and no effect.
func TestPushRun(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	g.approver(t, "second")
	g.setPolicy(t, "origin")
	i := 0
	push := func() (map[string]any, reply) {
		i++
		args := map[string]any{"remote": "origin", "ref": fmt.Sprintf("refs/heads/agent/claude/r%d", i), "oid": oidA}
		return args, g.op("repo.push", args)
	}
	// during runs f while GitHub answers the next push's read, once
	during := func(f func()) {
		var once sync.Once
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			if m["call"] == "remote.lookup" {
				once.Do(f)
			}
			return g.fakeGit(m)
		}
	}
	for _, c := range []struct {
		name string
		set  func()
		code string
	}{
		{"GitHub does not answer", func() {
			g.gitFn = func(m map[string]any) (map[string]any, error) {
				if m["call"] == "remote.lookup" {
					return map[string]any{"ok": false, "what": "rate_limited"}, nil
				}
				return g.fakeGit(m)
			}
		}, "REMOTE_REJECTED{rate_limited}"},
		{"GitHub has another node id", func() { g.node = "R_2" }, "STALE{remote_changed}"},
		{"GitHub has a visibility it shouldn't", func() { g.vis = "secret" }, "REMOTE_REJECTED{other}"},
	} {
		c.set()
		execs := g.execs()
		args, rep := push()
		d := denialOf(t, "repo.push", args, rep)
		if got := d.Code + "{" + d.What + "}"; got != c.code || g.execs() != execs {
			t.Errorf("%s: %s, want %s, %d execs", c.name, got, c.code, g.execs()-execs)
		}
		g.node, g.vis, g.gitFn = "R_1", "private", g.fakeGit
	}
	// a public or internal answer asks, bound to GitHub's visibility: the human reads where it goes
	for _, vis := range []string{"public", "internal"} {
		g.vis = vis
		execs := g.execs()
		args, rep := push()
		d := denialOf(t, "repo.push", args, rep)
		var why string
		g.s.db.QueryRow(`SELECT coalesce(ask_reason, '') FROM pending WHERE id=?`, d.ID).Scan(&why)
		P := g.pOf(t, d.ID)
		if d.Code != "NEEDS_SIGNATURE" || d.Reason != "signed" || why != "remote_not_private" || P.Bound["visibility"] != vis || g.execs() != execs {
			t.Errorf("GitHub answers %s: %s, ask_reason %q, bound %v", vis, d.JSON(), why, P.Bound)
		}
		o, _ := ops.Lookup("repo.push")
		doc, err := render.Single(o, P, nil, false)
		if err != nil || !slices.Contains(doc.Fields, "DELIVERS TO A "+strings.ToUpper(vis)+" REMOTE") {
			t.Errorf("GitHub answers %s: the page %v %v", vis, doc.Fields, err)
		}
		g.vis = "private"
	}
	// each removal while GitHub answers: the push asks, or ends with its agent's task, and nothing runs
	var signer string // the policy's
	for _, c := range []struct {
		name string
		race func()
		want string
	}{
		{"off", func() { g.policySet(peer{uid: uint32(os.Getuid())}, `{"remote":"origin","policy":"off"}`) }, "NEEDS_SIGNATURE"},
		{"the signer removed", func() {
			b, _ := json.Marshal(map[string]any{"name": signer})
			if rep := g.s.admin(request{Op: "approver.remove", Args: b}, peer{uid: uint32(os.Getuid())}); rep["ok"] != true {
				t.Errorf("approver.remove: %v", rep)
			}
		}, "NEEDS_SIGNATURE"},
		{"the remote moved to another repo", func() {
			g.s.setRemote(remoteRow{ID: "origin", Project: "app", Owner: "claude", URL: "https://github.com/acme/moved", NodeID: "R_1", Visibility: "private"})
		}, "NEEDS_SIGNATURE"},
		{"the agent removed", func() {
			t2, _ := g.s.db.Begin()
			retireRows("claude")(t2)
			t2.Exec(`UPDATE task_registry SET ended_at=?, end_reason='canceled' WHERE agent='claude'`, time.Now().UnixMilli()) // its OS half's stop
			t2.Commit()
		}, "TASK_ENDED"},
	} {
		// each from a covering policy, a live task and the remote as set up
		g.s.setRemote(remoteRow{ID: "origin", Project: "app", Owner: "claude", URL: "https://github.com/acme/app", NodeID: "R_1", Visibility: "private"})
		g.task, g.c = g.startTask(t)
		signer = fmt.Sprintf("k%d", i)
		g.key = g.approver(t, signer)
		g.setPolicy(t, "origin")
		during(c.race)
		execs, rows := g.execs(), g.runRows()
		args, rep := push()
		d := denialOf(t, "repo.push", args, rep)
		var why string
		g.s.db.QueryRow(`SELECT coalesce(ask_reason, '') FROM pending WHERE id=?`, d.ID).Scan(&why)
		if d.Code != c.want || c.want == "NEEDS_SIGNATURE" && why != "no_push_policy" || g.execs() != execs || g.runRows() != rows {
			t.Errorf("%s while GitHub answers: %s, ask_reason %q, %d execs, %d run rows", c.name, d.JSON(), why, g.execs()-execs, g.runRows()-rows)
		}
		g.gitFn = g.fakeGit
	}
}

// runRows is how many run rows rootd.db holds.
func (g *gitRig) runRows() int {
	var n int
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE kind='run'`).Scan(&n)
	return n
}

// #303: a policy approved while a run push runs is not the one the push names: its run row and INTENT keep the policy
// its row's transaction read.
func TestPushPolicyDuringRun(t *testing.T) {
	g := newGitRig(t)
	first := g.setPolicy(t, "origin")
	in, out := make(chan bool), make(chan bool)
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" && m["name"] == "repo.push" {
			in <- true
			<-out
		}
		return g.fakeGit(m)
	}
	done := make(chan reply)
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	go func() { done <- g.op("repo.push", args) }()
	<-in
	second := g.setPolicy(t, "origin")
	close(out)
	rep := <-done
	id, _ := rep["opId"].(string)
	var signer, policy string
	g.s.db.QueryRow(`SELECT signer, policy_id FROM pending WHERE id=?`, id).Scan(&signer, &policy)
	if rep["ok"] != true || policy != first || !strings.Contains(g.record("INTENT", id), `"policyId":"`+first+`"`) || g.policyOf("origin") != "boxadmin:ssh "+second {
		t.Fatalf("the push %v names %s, INTENT %s; the policy now %q (first %s, second %s)", rep, policy, g.record("INTENT", id), g.policyOf("origin"), first, second)
	}
}

// #303, #350: a run push of the ref an approved gh.pr.create opens, held between its Recheck and its effect, waits on
// the (remote, ref) lock: the push lands after the pull request is open, so GitHub's head is the signed OID.
func TestPushWaitsForPRHead(t *testing.T) {
	g := newGitRig(t)
	g.setPolicy(t, "origin")
	pr := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
	d := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr))
	held, release := make(chan bool), make(chan bool)
	var order []string
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] != "exec" {
			return g.fakeGit(m)
		}
		switch m["name"] {
		case "gh.pr.create":
			held <- true
			<-release
			g.mu.Lock()
			head := g.headOID // GitHub's head.sha when the pull request opens
			order = append(order, "pr")
			g.mu.Unlock()
			return map[string]any{"ok": true, "outputs": map[string]any{"remote": "origin", "headOid": head, "number": 7, "url": "u"}}, nil
		case "repo.push":
			b, _ := m["bound"].(map[string]any)
			g.mu.Lock()
			if b == nil {
				var gb map[string]any
				bb, _ := json.Marshal(m["bound"])
				json.Unmarshal(bb, &gb)
				b = gb
			}
			g.headOID = str(b, "oid") // the push moves the ref on GitHub
			order = append(order, "push")
			g.mu.Unlock()
		}
		return g.fakeGit(m)
	}
	ap := make(chan reply)
	go func() { ap <- g.approve(t, d.ID) }()
	<-held
	pushed := make(chan reply)
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidB}
	go func() { pushed <- g.op("repo.push", args) }()
	time.Sleep(200 * time.Millisecond)
	g.mu.Lock()
	early := slices.Clone(order)
	g.mu.Unlock()
	close(release)
	r, p := <-ap, <-pushed
	res, _ := r["result"].(map[string]any)
	if len(early) != 0 || fmt.Sprint(order) != "[pr push]" || r["state"] != "executed" || res["headOid"] != oidA || p["ok"] != true {
		t.Fatalf("before the release %v, then %v; the pull request %v, the push %v", early, order, r, p)
	}
	for _, a := range g.alerts {
		if strings.Contains(a, "pull request head") {
			t.Errorf("an alert: %s", a)
		}
	}
}

// slowGit has each agentbox-git call of g's rootd take time on a clock of the rig's own, which rootd reads as its
// clock: took says how long, given the call and how long rootd waits for it. A call that takes all of its wait is the
// slowest answer rootd still reads. It returns the clock.
func (g *gitRig) slowGit(took func(m map[string]any, wait time.Duration) time.Duration) (now func() time.Time) {
	var mu sync.Mutex
	at := time.Now()
	now = func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return at
	}
	g.s.now = now
	g.s.git = func(m map[string]any, wait time.Duration) (map[string]any, error) {
		g.mu.Lock()
		g.calls = append(g.calls, m)
		g.mu.Unlock()
		mu.Lock()
		at = at.Add(took(m, wait))
		mu.Unlock()
		return g.gitFn(m)
	}
	return now
}

// #605: a push that a standing policy lets run replies before agentboxd stops waiting for it, a minute early, however
// long agentbox-git takes, on a clock that only agentbox-git's calls move. Reads that take all their time leave too
// little for the exec, so the push is BUSY and nothing runs. An exec that takes all its time and whose outcome is
// unknown leaves its look only the time that is left: one look, not the two of a verdict, so the row stays executing
// and the sweep finds the push. A push behind a held (remote, ref) lock gives up on it in time, BUSY, with nothing run.
func TestPushReplyDue(t *testing.T) {
	due := ops.OpWait("repo.push") - replyMargin // after the push's receipt
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidB}
	// unknown is agentbox-git with an exec whose outcome it couldn't read back, and looks that find the push when *found
	unknown := func(g *gitRig, found *bool) {
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			switch m["call"] {
			case "exec":
				return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "push: timed out"}, nil
			case "reconcile":
				return map[string]any{"ok": true, "found": *found, "outputs": map[string]any{"remote": "origin", "oid": oidB}}, nil
			}
			return g.fakeGit(m)
		}
	}
	run := func(g *gitRig) (id, state, reason string) {
		g.s.db.QueryRow(`SELECT id, state, coalesce(reason, '') FROM pending WHERE kind='run'`).Scan(&id, &state, &reason)
		return id, state, reason
	}
	t.Run("slow reads", func(t *testing.T) {
		g := newGitRig(t)
		g.setPolicy(t, "origin")
		unknown(g, new(bool))
		now := g.slowGit(func(_ map[string]any, wait time.Duration) time.Duration { return wait })
		start := now()
		d := denialOf(t, "repo.push", args, g.op("repo.push", args))
		id, state, reason := run(g)
		if took := now().Sub(start); took > due || d.Code != "BUSY" || g.execs() != 0 || state != "failed" || reason != "BUSY" ||
			!strings.Contains(g.record("RESULT", id), `"errorCode":"BUSY"`) {
			t.Errorf("the reply %s after %v (due %v), %d execs; the run row %s %s, RESULT %s", d.JSON(), took, due, g.execs(), state, reason,
				g.record("RESULT", id))
		}
	})
	t.Run("slow exec and looks", func(t *testing.T) {
		g := newGitRig(t)
		g.setPolicy(t, "origin")
		found := false
		unknown(g, &found)
		now := g.slowGit(func(m map[string]any, wait time.Duration) time.Duration {
			if m["call"] == "exec" || m["call"] == "reconcile" {
				return wait
			}
			return 0
		})
		start := now()
		d := denialOf(t, "repo.push", args, g.op("repo.push", args))
		id, state, _ := run(g)
		if took := now().Sub(start); took > due || d.Code != "EFFECT_FAILED" || state != "executing" || g.record("RESULT", id) != "" ||
			g.callsOf("reconcile") != 1 {
			t.Errorf("the reply %s after %v (due %v); the run row %s, RESULT %q, %d looks", d.JSON(), took, due, state, g.record("RESULT", id),
				g.callsOf("reconcile"))
		}
		found = true
		g.s.sweep()
		if _, state, _ = run(g); state != "executed" || !strings.Contains(g.record("RESULT", id), `"status":"executed"`) {
			t.Errorf("after the sweep: the run row %s, RESULT %s", state, g.record("RESULT", id))
		}
	})
	t.Run("held lock", func(t *testing.T) {
		g := newGitRig(t)
		g.setPolicy(t, "origin")
		pr := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
		d := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr))
		held, release := make(chan bool), make(chan bool)
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			if m["call"] == "exec" && m["name"] == "gh.pr.create" {
				held <- true
				<-release
			}
			return g.fakeGit(m)
		}
		ap := make(chan reply, 1)
		go func() { ap <- g.approve(t, d.ID) }()
		<-held
		// the push's GitHub read leaves it 300 ms before its exec must start to end in time
		g.slowGit(func(m map[string]any, _ time.Duration) time.Duration {
			if m["call"] == "remote.lookup" {
				return due - gitExecWait - 300*time.Millisecond
			}
			return 0
		})
		pushed := make(chan reply, 1)
		go func() { pushed <- g.op("repo.push", args) }()
		var rep reply
		select {
		case rep = <-pushed:
		case <-time.After(5 * time.Second):
			close(release)
			<-ap
			t.Fatalf("the push waited on the lock past its due time, then: %v", <-pushed)
		}
		close(release)
		r := <-ap
		pd := denialOf(t, "repo.push", args, rep)
		id, state, reason := run(g)
		if pd.Code != "BUSY" || state != "failed" || reason != "BUSY" || g.callsOf("exec", "name", "repo.push") != 0 || r["state"] != "executed" ||
			!strings.Contains(g.record("RESULT", id), `"errorCode":"BUSY"`) {
			t.Errorf("the push %s, its run row %s %s, %d push execs, RESULT %s; the pull request %v", pd.JSON(), state, reason,
				g.callsOf("exec", "name", "repo.push"), g.record("RESULT", id), r)
		}
	})
}

// #303: a quote reads no push policy, so it never gives Run: pushView in quote mode is "", with no call to
// agentbox-git, and floorOutcome then asks.
func TestPushQuoteReadsNoPolicy(t *testing.T) {
	g := newGitRig(t)
	g.setPolicy(t, "origin")
	o, _ := ops.Lookup("repo.push")
	b := binding{bound: map[string]any{"remote": "origin", "remoteUrl": "https://github.com/acme/app", "visibility": "private", "ghNodeId": "R_1",
		"project": "app", "ref": "refs/heads/agent/claude/x", "oid": oidA}}
	c := &bindCtx{row: taskRow{task: g.task, agent: "claude"}, quote: true}
	calls := len(g.calls)
	if push := g.s.pushView(c, o, b, false); push != "" || len(g.calls) != calls {
		t.Fatalf("a quote's push %q, %d agentbox-git calls", push, len(g.calls)-calls)
	}
	if v, why, _ := floorOutcome(o, c.row, false, b, cedarOutcome{v: verdictRun}, ""); v != verdictAsk || why != "no_push_policy" {
		t.Fatalf("a quote's outcome: %s %s", v, why)
	}
	c.quote = false
	if push := g.s.pushView(c, o, b, false); push != pushCovered {
		t.Fatalf("a submit's push: %q", push)
	}
}

// #303: the re-pend's decision reads the standing push policy as the floor's does (repass): covered, the floor would
// run the push, so the re-pend asks with the cause of rootd's own Cedar pass (spend, at budgetLeftCents 0); uncovered,
// and with tainted commits, it asks with the floor's.
func TestPushRepass(t *testing.T) {
	g := newGitRig(t)
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	d := denialOf(t, "repo.push", args, g.op("repo.push", args))
	_, p, err := g.s.loadRow(d.ID)
	if err != nil {
		t.Fatal(err)
	}
	why := func() string {
		_, w, err := g.s.repass(p, nil, g.s.policy.Load())
		if err != nil {
			t.Fatal(err)
		}
		return w
	}
	if w := why(); w != "no_push_policy" {
		t.Errorf("no policy: %q", w)
	}
	g.setPolicy(t, "origin")
	if w := why(); w != "spend" {
		t.Errorf("a covering policy: %q", w)
	}
	g.reaches = true
	if w := why(); w != "tainted_commits" {
		t.Errorf("tainted commits: %q", w)
	}
}

// #303: the page a human reads before signing push.policy.set allow, from the P rootd makes: the bound remote, its
// owner, URL, node id and visibility, ACTIONS before the policy and again in the footer, and the remote id to type.
func TestPushPolicyRender(t *testing.T) {
	g := newGitRig(t)
	id, _ := g.policySet(peer{uid: uint32(os.Getuid())}, `{"remote":"origin","policy":"allow"}`)["pending"].(string)
	_, p, err := g.s.loadRow(id)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := ops.Lookup("push.policy.set")
	d, err := render.Single(o, &p.P, p.plain, false)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := user.Current()
	// the fixed ACTIONS line, just before the line it is about
	before := func(lines []string, l string) bool {
		i := slices.Index(lines, l)
		return i > 0 && strings.HasPrefix(lines[i-1], "ACTIONS: ") && strings.Contains(lines[i-1], "agent/**")
	}
	for _, want := range []string{"remote: origin", "bound remoteId: origin", "bound owner: claude", "bound remoteUrl: https://github.com/acme/app",
		"bound ghNodeId: R_1", "bound visibility: private", "policy: allow", "bound policy: allow"} {
		if !slices.Contains(d.Fields, want) {
			t.Errorf("the page lacks %q:\n%s", want, strings.Join(d.Fields, "\n"))
		}
	}
	if !before(d.Fields, "policy: allow") || !before(d.Footer, "bound policy: allow") || !slices.Contains(d.Header, "requested by human:"+u.Username) ||
		!slices.Contains(d.Header, "agent claude") || len(d.Prompts) != 1 || d.Prompts[0].Want != "origin" {
		t.Errorf("the fields %q, footer %q, header %v, prompts %v", d.Fields, d.Footer, d.Header, d.Prompts)
	}
}

// #303 (§5.2 Compromise bound): of the ops with an effect an agent may call, a clean task runs unsigned repo.create,
// workspace.snapshot (#30), file.write to its own app (#28) and repo.push under a standing policy that covers the
// remote, and the first three alone without one.
func TestUnsignedSet(t *testing.T) {
	g := newGitRig(t)
	g.roomy(t)
	d := g.withSnapshots(t)
	other := testApp(t, g.s.db, "claude", "other") // a deploy of web is then a new app's, which asks (#747)
	g.withDeploy(t, d.ws)
	u := withPlanner(t, g.s, g.dir)             // on withDeploy's content store, which the os.pkg binders share (#739)
	withBench(t, g.s, u, "claude").open(t, g.s) // and workbench.add_package's (#758)
	g.s.tasks.cfg.Accounts = d
	if err := g.s.refreshLists(); err != nil {
		t.Fatal(err)
	}
	g.s.cfg.SrvDir = filepath.Join(g.dir, "srv") // other's store, which file.write writes (#28)
	os.MkdirAll(filepath.Join(g.s.cfg.SrvDir, other.User()), 0o700)
	if os.Geteuid() != 0 {
		old := writeOwner
		writeOwner = func(accounts.App) (int, int) { return os.Getuid(), os.Getgid() }
		t.Cleanup(func() { writeOwner = old })
	}
	g.repos["app"] = []string{oidA, oidB}
	g.headOID = oidA
	maker, _ := g.liveWriter(t)
	acct, _ := g.s.tasks.cfg.Accounts.Lookup("claude")
	snap := ids.New(ids.Snap)
	if err := g.s.tasks.snapshot(acct, "task:"+maker, maker, "task-start", snap, time.Minute); err != nil {
		t.Fatal(err)
	}
	withRuntime(t, g.s, g.dir) // the app ops run as on a box, on an app with an image
	g.s.podman = imagePodman("/app/run")
	deployed(t, g, "other")
	older := strings.Repeat("d", 64) // the image a rollback goes back to (#752)
	if _, err := g.s.db.Exec(`UPDATE apps SET prev_image_digest=?1, manifest_hash=?1, prev_manifest_hash=?1 WHERE name='other'`, older); err != nil {
		t.Fatal(err)
	}
	withOSBox(t, g.s, g.dir) // the OS ops bind (#743)
	args := map[string]map[string]any{"repo.create": {"name": "lib"}, "workspace.snapshot": {}, "workspace.restore": {"id": snap},
		"app.start": {"app": "other"}, "app.stop": {"app": "other"}, "app.restart": {"app": "other"},
		"app.rollback": {"app": "other", "imageDigest": older}, "app.remove": {"app": "other"},
		"repo.push":     {"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA},
		"gh.pr.create":  {"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"},
		"gh.pr.comment": {"remote": "origin", "number": 7, "body": "b"}, "gh.issue.comment": {"remote": "origin", "number": 7, "body": "b"},
		"repo.merge": {"p": "app", "srcOid": oidB, "dstOid": oidA}, "net.allow_domain": {"host": "new.example", "port": 443, "reason": "r"},
		"app.deploy": {"app": "web", "context": "ctx"}, "file.write": {"path": "/srv/other/x", "content": "c"},
		"ask.batch":      {"shape": "push+pr", "ops": []any{bpush("origin", bref, oidA), bpr("origin", bref, "main", "b")}},
		"os.pkg.install": {"packages": []any{"jq"}}, "os.pkg.remove": {"packages": []any{"curl"}}, "workbench.add_package": {"packages": []any{"jq"}},
		"os.unit.enable": {"unit": "x.service"}, "os.unit.disable": {"unit": "y.service"}, "os.rollback": {"gen": 1}}
	unsigned := func() string {
		var ran []string
		for _, o := range ops.Registry {
			if !o.AgentCallable() || g.s.executor(o.Name) == nil {
				continue
			}
			g.task, g.c = g.liveWriter(t)               // a clean task for each: its asks stay under every cap
			g.s.db.Exec(`DELETE FROM cas_reservations`) // and no earlier case's ask holds claude's CAS slot (#738)
			a, ok := args[o.Name]
			if !ok {
				t.Fatalf("%s has an effect and no args here", o.Name)
			}
			if rep := g.op(o.Name, a); rep["ok"] == true {
				ran = append(ran, o.Name)
			} else if d := denialOf(t, o.Name, a, rep); d.Code != "NEEDS_SIGNATURE" {
				t.Errorf("%s: %s", o.Name, d.JSON())
			} else if o.Name == "app.deploy" {
				// a human denies it: its ask held the agent's one CAS-binding slot (§5.2), which the next pass needs
				g.s.db.Exec(`UPDATE pending SET state='denied', reason='ASK_DENIED', plaintext=NULL WHERE id=?`, d.ID)
			}
		}
		return fmt.Sprint(ran)
	}
	if got := unsigned(); got != "[app.restart app.start app.stop file.write repo.create workspace.snapshot]" {
		t.Errorf("no push policy: %s", got)
	}
	g.setPolicy(t, "origin")
	if got := unsigned(); got != "[app.restart app.start app.stop file.write repo.create repo.push workspace.snapshot]" {
		t.Errorf("a covering policy: %s", got)
	}
}

// gitRequests is each request rootd sent agentbox-git for one signed op of each git op, from its submit through its
// effect, as its line on svc-git.sock holds it, with ids numbered in order of appearance.
func gitRequests(t *testing.T) []byte {
	g := newGitRig(t)
	g.repos["app"] = []string{oidA, oidB}
	n := map[string]string{}
	re := map[string]*regexp.Regexp{"pnd": regexp.MustCompile(`pnd_[0-9A-Z]{26}`), "task": regexp.MustCompile(`task_[0-9A-Z]{26}`)}
	var out bytes.Buffer
	for _, c := range []struct {
		name string
		args map[string]any
	}{
		{"repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}},
		{"gh.pr.create", map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "A title", "body": "A body."}},
		{"gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "A comment."}},
		{"gh.issue.comment", map[string]any{"remote": "origin", "number": 8, "body": "An issue comment."}},
		{"repo.merge", map[string]any{"p": "app", "srcOid": oidB, "dstOid": oidA}},
	} {
		g.task, g.c = g.startTask(t)
		g.mu.Lock()
		g.calls = nil
		g.mu.Unlock()
		d := denialOf(t, c.name, c.args, g.op(c.name, c.args))
		if ap := g.approve(t, d.ID); ap["state"] != "executed" {
			t.Fatalf("%s: %v", c.name, ap)
		}
		g.mu.Lock()
		calls := slices.Clone(g.calls)
		g.mu.Unlock()
		for _, m := range calls {
			l := strings.TrimSuffix(string(svcLine(m)), "\n")
			for _, k := range []string{"pnd", "task"} {
				l = re[k].ReplaceAllStringFunc(l, func(id string) string {
					if n[id] == "" {
						n[id] = fmt.Sprintf("%s_%d", k, len(n)+1)
					}
					return n[id]
				})
			}
			fmt.Fprintf(&out, "%s %s\n", c.name, l)
		}
	}
	return out.Bytes()
}

// #303: the requests rootd sends agentbox-git for the five git ops, from a submit through the effect of its signed
// approval, are pinned (go test ./internal/rootd -run '^TestGitRequestsGolden$' -update rewrites them). Signed
// approvals and the push policy change none: each exec, the request agentbox-git's effect acts on, is milestone 5's
// byte for byte, and so is every request of the other four ops. repo.merge has two reads more than milestone 5, the
// resolver's look for its project (#23) and the re-check of main before its INTENT (#350), and its binder's read asks
// whether the merge taints main too (#959).
func TestGitRequestsGolden(t *testing.T) {
	got := gitRequests(t)
	path := filepath.Join("testdata", "git-requests.golden")
	if *update {
		if err := os.WriteFile(path, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("rootd's requests to agentbox-git differ from %s:\n%s", path, got)
	}
}
