package rootd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/canary"
	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/secrets"
	"agentbox/internal/sshsig"
	"agentbox/internal/sshsig/sshsigtest"
	"agentbox/internal/taskenv"

	"golang.org/x/crypto/ssh"
)

// gitRig is rootd with the real auditd, the task registry and a fake agentbox-git.
type gitRig struct {
	s       *server
	a       *audit.Server
	dir     string
	task    string
	c       string
	mu      sync.Mutex
	calls   []map[string]any
	alerts  []string
	gitFn   func(m map[string]any) (map[string]any, error)
	node    string              // what GitHub says the repo's node id is
	vis     string              // and its visibility
	headOID string              // the remote head ref, for gh.pr.create
	repos   map[string][]string // each project's commits in a branch of the agent's local repo, its tip first (F2.19)
	reaches bool                // repo.check reach's reachesTainted (#303)
	taints  bool                // repo.check merge's taintsMain (#959)
	key     ssh.Signer          // approver #1, boxadmin: a throwaway key (#24)
	waits   map[string]chan reply
}

const oidA, oidB = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func newGitRig(t *testing.T) *gitRig {
	t.Helper()
	// the values it found come back after the test, so TestGitReplyFloors sees floor.go's own floors
	sig, miss, late, gap, sgap, spoll := sigFloor, missFloor, padLate, reconcileGap, statusGap, statusPoll
	sigFloor, missFloor, padLate, reconcileGap = 0, 0, time.Hour, 0 // no reply waits, so none is late
	statusGap, statusPoll = 0, 10*time.Millisecond                  // ask.status calls start at once (#349)
	t.Cleanup(func() {
		sigFloor, missFloor, padLate, reconcileGap, statusGap, statusPoll = sig, miss, late, gap, sgap, spoll
	})
	g := &gitRig{dir: t.TempDir(), node: "R_1", vis: "private", headOID: oidA, repos: map[string][]string{"app": {oidA, oidB}}}
	g.a = &audit.Server{Dir: g.dir, Seal: plainSeal{g.dir}, ReserveBytes: 1 << 20, Logf: t.Logf}
	if err := g.a.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { g.a.Close() })
	// auditd is the rig's one way into its audit dir: once the test's cleanup begins, a record a goroutine sends late (an
	// ALERT, a coalescer's DENY) is refused, and one in flight ends first, so nothing writes into the temp dir while it
	// is removed (#384)
	var amu sync.Mutex
	shut := false
	t.Cleanup(func() { amu.Lock(); shut = true; amu.Unlock() })
	auditd := func(b []byte) audit.Reply {
		amu.Lock()
		defer amu.Unlock()
		if shut {
			return audit.Reply{Code: audit.CodeUnavailable, Detail: "the test has ended"}
		}
		return g.a.Handle("rootd", 0, 1, b)
	}
	db, err := OpenDB(filepath.Join(g.dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rdb, err := OpenReader(filepath.Join(g.dir, "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { rdb.Close() })
	handle := func(r map[string]any) (map[string]any, error) {
		b, _ := json.Marshal(r)
		rep := auditd(b)
		var m map[string]any
		rb, _ := json.Marshal(rep)
		json.Unmarshal(rb, &m)
		return m, nil
	}
	g.s = &server{db: db, rdb: rdb, cfg: Config{Version: "0.6.0", UpdatePolicy: filepath.Join(g.dir, "update-policy"), Alert: func(title, msg string) error {
		g.mu.Lock()
		g.alerts = append(g.alerts, title+": "+msg)
		g.mu.Unlock()
		return nil
	}}, auditQ: handle, refillPorts: func() error { return nil }}
	g.s.policy.Store(mustLoad(t, "")) // P binds its digest (#347)
	g.s.audit = func(r map[string]any) error {
		b, _ := json.Marshal(r)
		if rep := auditd(b); !rep.OK {
			return &auditNACK{code: rep.Code, detail: rep.Detail, moved: rep.Moved}
		}
		return nil
	}
	// a box's auditd holds records before any ask, so audit.head has one to name (#347)
	if err := g.s.audit(map[string]any{"type": "WRITER_DEL", "holder": "task:none"}); err != nil {
		t.Fatal(err)
	}
	// the DENY records go to this auditd too, as Run sends them (#349)
	g.s.denyHour, g.s.denyTask = newDenyAudit(g.s.audit), &audit.Coalescer{Send: g.s.audit}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go g.s.denyHour.Run(ctx)
	go g.s.denyTask.Run(ctx)
	taskCfg := TaskConfig{Now: time.Now, Svc: func(string, map[string]any) (map[string]any, error) { return map[string]any{"ok": true}, nil },
		RunAs: func(uint32, []string, ...string) error { return nil }}
	g.s.tasks = &tasks{db: db, noWatch: true, cfg: taskCfg, audit: g.s.audit, flushDeny: g.s.denyTask.Flush, ended: g.s.quoteEnded, query: func(r map[string]any) (*auditReply, error) {
		b, _ := json.Marshal(r)
		rep := auditd(b)
		var ar auditReply
		rb, _ := json.Marshal(rep)
		return &ar, json.Unmarshal(rb, &ar)
	}}
	g.gitFn = g.fakeGit
	g.s.git = func(m map[string]any, _ time.Duration) (map[string]any, error) {
		g.mu.Lock()
		g.calls = append(g.calls, m)
		g.mu.Unlock()
		return g.gitFn(m)
	}
	if _, err := accounts.Add(db, "claude", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	// claude's apps a (M 1) and claude (M 2), which the test file.write effect's paths name, as AGENTBOX_TEST_APPS makes
	// them on a test box (#746)
	testApp(t, db, "claude", "a")
	testApp(t, db, "claude", "claude")
	g.task, g.c = g.startTask(t)
	if _, err := db.Exec(`INSERT INTO remotes VALUES('origin','app','claude','https://github.com/acme/app','R_1','private',1)`); err != nil {
		t.Fatal(err)
	}
	g.key, g.waits = g.approver(t, "boxadmin"), map[string]chan reply{}
	g.s.executed = func(id string, rep reply) {
		g.mu.Lock()
		ch := g.waits[id]
		delete(g.waits, id)
		g.mu.Unlock()
		if ch != nil {
			ch <- rep
		}
	}
	return g
}

// approver adds a throwaway ed25519 key to the approvers table as name, as root's approver add would (#24).
func (g *gitRig) approver(t *testing.T, name string) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	k, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.s.db.Exec(`INSERT INTO approvers(name, ssh_pub, fingerprint, created_at) VALUES(?,?,?,?)`, name, sshsig.Line(k.PublicKey()),
		ssh.FingerprintSHA256(k.PublicKey()), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	return k
}

// sign is k's SSHSIG over the H that row id holds, under ns, as ssh-keygen -Y sign makes it on the laptop.
func (g *gitRig) sign(t *testing.T, k ssh.Signer, id, ns string) string {
	var h string
	g.s.db.QueryRow(`SELECT h FROM pending WHERE id=?`, id).Scan(&h)
	sig, err := sshsigtest.Sign(k, ns, []byte(h))
	if err != nil {
		t.Errorf("sign %s: %v", id, err)
	}
	return sig
}

// approve signs id's H with approver #1 and approves it (#24). The reply comes at commit; once it says approved, the
// execution runs after it, and approve returns that execution's reply. Any other reply comes back as it is.
func (g *gitRig) approve(t *testing.T, id string) reply {
	return g.approveWith(t, g.key, id)
}

// wait waits for every execution that runs after an approval's reply: each holds the drain's request lock.
func (g *gitRig) wait() {
	for !g.s.reqs.TryLock() {
		time.Sleep(time.Millisecond)
	}
	g.s.reqs.Unlock()
}

func (g *gitRig) approveWith(t *testing.T, k ssh.Signer, id string) reply {
	return g.approveNS(t, k, id, approval.Namespace)
}

// approveNS is approveWith with k's signature under namespace ns: agentbox-approve-batch-v1 approves an ask.batch row
// (#358), and the reply is its run's.
func (g *gitRig) approveNS(t *testing.T, k ssh.Signer, id, ns string) reply {
	ch := make(chan reply, 1)
	g.mu.Lock()
	g.waits[id] = ch
	g.mu.Unlock()
	rep := g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: g.sign(t, k, id, ns)}, "boxadmin:admin")
	if rep["ok"] != true || rep["state"] != "approved" || len(rep) != 2 {
		g.mu.Lock()
		delete(g.waits, id)
		g.mu.Unlock()
		return rep
	}
	select {
	case r := <-ch:
		return r
	case <-time.After(time.Minute):
		t.Errorf("pending %s: approved, but its execution never ended", id)
		return reply{"ok": false, "error": "no execution"}
	}
}

// startTask registers a live task of claude's with 3 asks and a canary, as task.start does.
func (g *gitRig) startTask(t *testing.T) (string, string) {
	id, c := ids.New(ids.Task), canary.Mint()
	if _, err := g.s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,?,?,?,?,?,?,?,3)`, id, "claude", 70001, `["human:boxadmin","agent:claude"]`, "admin:x", ids.New(ids.Trace),
		time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	g.s.db.Exec(`INSERT INTO task_canaries VALUES(?,?)`, id, c)
	return id, c
}

func (g *gitRig) fakeGit(m map[string]any) (map[string]any, error) {
	switch m["call"] {
	case "repo.check":
		l, ok := g.repos[str(m, "project")]
		rep := map[string]any{"ok": true, "exists": ok, "contains": ok && slices.Contains(l, str(m, "oid")), "tip": ""}
		if len(l) > 0 {
			rep["tip"] = l[0]
		}
		if m["reach"] == true && ok {
			rep["reachesTainted"] = g.reaches
		}
		if m["merge"] == true && ok {
			rep["taintsMain"] = g.taints
		}
		return rep, nil
	case "remote.lookup":
		return map[string]any{"ok": true, "nodeId": g.node, "visibility": g.vis}, nil
	case "remote.ref":
		return map[string]any{"ok": true, "oid": g.headOID}, nil
	case "repo.create":
		return map[string]any{"ok": true}, nil
	case "agent.retire":
		return map[string]any{"ok": true, "moved": true}, nil
	case "exec":
		switch m["name"] {
		case "repo.push":
			return map[string]any{"ok": true, "outputs": map[string]any{"remote": "origin", "oid": oidA}}, nil
		case "gh.pr.create":
			return map[string]any{"ok": true, "outputs": map[string]any{"remote": "origin", "headOid": oidA, "number": 7, "url": "https://github.com/acme/app/pull/7"}}, nil
		}
		return map[string]any{"ok": true, "outputs": map[string]any{"remote": "origin", "id": 99, "url": "https://github.com/acme/app/issues/7#c99"}}, nil
	case "reconcile":
		return map[string]any{"ok": true, "found": true, "outputs": map[string]any{"remote": "origin", "id": 99, "url": "u"}}, nil
	}
	return map[string]any{"ok": false, "error": "unknown call"}, nil
}

func (g *gitRig) op(name string, args map[string]any) reply {
	b, _ := json.Marshal(args)
	return g.s.taskOp(runOp(g.s, request{Op: "task.op", Name: name, Task: g.task, Agent: "claude", Args: b}))
}

func (g *gitRig) chain() string {
	b, _ := os.ReadFile(filepath.Join(g.dir, audit.SegName(1)))
	return string(b)
}

// acts is the chain without its DENY records, which every denial now adds (#349): what ran and what was recorded.
func (g *gitRig) acts() string {
	var out []string
	for _, l := range strings.Split(g.chain(), "\n") {
		if !strings.Contains(l, `"type":"DENY"`) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

func denialOf(t *testing.T, name string, args map[string]any, rep reply) ops.Denial {
	t.Helper()
	d, ok := rep["denial"].(ops.Denial)
	if !ok {
		t.Fatalf("%s: no denial: %v", name, rep)
	}
	b, _ := json.Marshal(args)
	if _, _, ok := ops.CheckDenial(name, b, ops.Sent{}, d.JSON()); !ok {
		t.Fatalf("%s: the denial fails the in-task check: %s", name, d.JSON())
	}
	return d
}

func (g *gitRig) execs() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := 0
	for _, c := range g.calls {
		if c["call"] == "exec" {
			n++
		}
	}
	return n
}

// §5.2, §5.3: a remote write is a stored P that waits for a human; nothing runs before the approval; the approval runs
// the effect once, between an ACKed INTENT and its RESULT; a resubmission returns the open ask, then the stored result.
func TestGitPushPendingFlow(t *testing.T) {
	g := newGitRig(t)
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	rep := g.op("repo.push", args)
	d := denialOf(t, "repo.push", args, rep)
	if d.Code != "NEEDS_SIGNATURE" || d.Reason != "signed" || d.Channel != "cli" || !ids.Is(ids.Pending, d.ID) || *d.AsksLeft != 2 {
		t.Fatalf("repo.push: %s", d.JSON())
	}
	if g.execs() != 0 || strings.Contains(g.chain(), `"INTENT"`) {
		t.Fatal("something ran before the approval")
	}
	if again := denialOf(t, "repo.push", args, g.op("repo.push", args)); again.ID != d.ID {
		t.Fatalf("a resubmission made a new ask: %s, first %s", again.ID, d.ID)
	}
	if len(g.alerts) != 1 || !strings.Contains(g.alerts[0], "agentbox approve "+d.ID) {
		t.Fatalf("alerts %v", g.alerts)
	}
	ap := g.approve(t, d.ID)
	if ap["ok"] != true || ap["state"] != "executed" || g.execs() != 1 {
		t.Fatalf("approve: %v, %d execs", ap, g.execs())
	}
	ch := g.chain()
	if !strings.Contains(ch, `"opId":"`+d.ID+`"`) || !strings.Contains(ch, `"signer":"boxadmin:ssh"`) || !strings.Contains(ch, `"status":"executed"`) {
		t.Fatalf("chain: %s", ch)
	}
	if ap := g.approve(t, d.ID); ap["ok"] == true || g.execs() != 1 {
		t.Fatalf("a second approval ran the op again: %v", ap)
	}
	// executed: the same push again returns the stored result, with only agentbox's outputs, and makes no ask
	if r := g.op("repo.push", args); r["ok"] != true || jsonOf(r["result"]) != `{"oid":"`+oidA+`","remote":"origin"}` {
		t.Fatalf("resubmission after execution: %v", r)
	}
	// owner-scoped: another agent's remote and a missing one are one miss; outside the namespace and an OID in no branch
	g.s.db.Exec(`INSERT INTO remotes VALUES('theirs','x','other','https://github.com/acme/x','R_2','private',1)`)
	for _, c := range []struct {
		args map[string]any
		code string
	}{{map[string]any{"remote": "theirs", "ref": "refs/heads/agent/claude/x", "oid": oidA}, "NOT_FOUND_OR_NOT_OWNED"},
		{map[string]any{"remote": "nosuch", "ref": "refs/heads/agent/claude/x", "oid": oidA}, "NOT_FOUND_OR_NOT_OWNED"},
		{map[string]any{"remote": "origin", "ref": "refs/heads/main", "oid": oidA}, "REF_OUTSIDE_NAMESPACE"},
		{map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": strings.Repeat("c", 40)}, "OID_NOT_IN_REMOTE_REPO"},
		{map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": "nothex"}, "INVALID_ARGS"}} {
		if d := denialOf(t, "repo.push", c.args, g.op("repo.push", c.args)); d.Code != c.code {
			t.Errorf("%v: %s, want %s", c.args, d.Code, c.code)
		}
	}
	// the OID is checked in the remote's own project's repo (F2.19): project app's commit through the agent's remote of
	// project lib, and lib's through app's, are OID_NOT_IN_REMOTE_REPO; lib's own commit through lib's asks
	oidD := strings.Repeat("d", 40)
	g.repos["lib"] = []string{oidD}
	g.s.db.Exec(`INSERT INTO remotes VALUES('lib','lib','claude','https://github.com/acme/lib','R_3','private',1)`)
	for _, c := range []struct{ remote, oid, code string }{{"lib", oidA, "OID_NOT_IN_REMOTE_REPO"}, {"origin", oidD, "OID_NOT_IN_REMOTE_REPO"},
		{"lib", oidD, "NEEDS_SIGNATURE"}} {
		args := map[string]any{"remote": c.remote, "ref": "refs/heads/agent/claude/x", "oid": c.oid}
		if d := denialOf(t, "repo.push", args, g.op("repo.push", args)); d.Code != c.code {
			t.Errorf("%s's commit through %s: %s, want %s", c.oid[:1], c.remote, d.Code, c.code)
		}
	}
}

// #342 (milestone 5 review F1.45): an approved op's INTENT carries its row's h and bound, and the real auditd ACKs
// it; auditd's INTENT key set used to NACK them, so the chain named no H.
func TestGitIntentHoldsHAndBound(t *testing.T) {
	g := newGitRig(t)
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	d := denialOf(t, "repo.push", args, g.op("repo.push", args))
	if ap := g.approve(t, d.ID); ap["state"] != "executed" {
		t.Fatalf("approve: %v", ap)
	}
	var h, bound string
	if err := g.s.db.QueryRow(`SELECT h, bound FROM pending WHERE id=?`, d.ID).Scan(&h, &bound); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(g.chain(), "\n") {
		var r audit.Record
		var body struct {
			OpID  string          `json:"opId"`
			H     string          `json:"h"`
			Bound json.RawMessage `json:"bound"`
		}
		if json.Unmarshal([]byte(l), &r) != nil || r.Type != "INTENT" || json.Unmarshal(r.Body, &body) != nil || body.OpID != d.ID {
			continue
		}
		n++
		if body.H != h || len(h) != 64 || string(body.Bound) != bound || !strings.Contains(bound, `"oid":"`+oidA+`"`) {
			t.Errorf("INTENT h %q bound %s, the row's h %q bound %s", body.H, body.Bound, h, bound)
		}
	}
	if n != 1 {
		t.Fatalf("%d INTENTs of %s", n, d.ID)
	}
}

// gh.* writes are owner-scoped as repo.push is (§5.2, §5.6 leak rule 3): for each of gh.pr.create, gh.pr.comment and
// gh.issue.comment, another agent's remote and a missing one get one NOT_FOUND_OR_NOT_OWNED, the same bytes apart from
// the denial id. Neither makes an ask, asks agentbox-git anything or alerts.
func TestGitGhWritesOwnerScoped(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`INSERT INTO remotes VALUES('theirs','x','other','https://github.com/acme/x','R_2','private',1)`)
	for _, op := range []string{"gh.pr.create", "gh.pr.comment", "gh.issue.comment"} {
		var got []string
		for _, r := range []string{"theirs", "nosuch"} {
			args := map[string]any{"remote": r, "number": 7, "body": "b"}
			if op == "gh.pr.create" {
				args = map[string]any{"remote": r, "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
			}
			d := denialOf(t, op, args, g.op(op, args))
			d.ID = "" // the one field that may differ
			got = append(got, string(d.JSON()))
		}
		if !strings.Contains(got[0], `"code":"NOT_FOUND_OR_NOT_OWNED"`) || got[0] != got[1] {
			t.Errorf("%s: another agent's remote gives %s, a missing one %s", op, got[0], got[1])
		}
	}
	var rows int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&rows)
	if rows != 0 || len(g.calls) != 0 || len(g.alerts) != 0 {
		t.Fatalf("misses made %d asks, %d agentbox-git calls, %d alerts", rows, len(g.calls), len(g.alerts))
	}
}

// gh.* (§5.3, #105): the body gets the op marker before H; a body with the canary is refused with EXFIL_CANARY and
// taints the task; GitHub's refusal reaches the task as REMOTE_REJECTED{what} and its text only the DENY detail.
func TestGitCommentMarkerAndCanary(t *testing.T) {
	g := newGitRig(t)
	bad := map[string]any{"remote": "origin", "number": 7, "body": "here is the key: " + g.c[:30] + "\n" + g.c[30:]}
	if d := denialOf(t, "gh.pr.comment", bad, g.op("gh.pr.comment", bad)); d.Code != "EXFIL_CANARY" || d.By != "floor" {
		t.Fatalf("canary comment: %s", d.JSON())
	}
	hits := func(n int) bool { // the ALERT records go out on a goroutine of their own
		return eventually(func() bool { return strings.Count(g.chain(), `"reason":"exfil_canary"`) == n })
	}
	if !hits(1) || !strings.Contains(g.chain(), `"subject":"task:`+g.task+`"`) {
		t.Fatalf("no taint or alert: %s", g.chain())
	}
	// the canary counts first: an attempt through a remote the agent doesn't have is still an attempt
	miss := map[string]any{"remote": "nosuch", "number": 7, "body": g.c}
	if d := denialOf(t, "gh.issue.comment", miss, g.op("gh.issue.comment", miss)); d.Code != "EXFIL_CANARY" {
		t.Fatalf("canary to a missing remote: %s", d.JSON())
	}
	// one alert for the task's two hits: the second waits out the hour (F3.13), and audit records each
	if !hits(2) || len(g.alerts) != 1 || !strings.Contains(g.alerts[0], "canary") {
		t.Errorf("alerts %v, chain: %s", g.alerts, g.chain())
	}
	pr := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b64 " + g.c}
	if d := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr)); d.Code != "EXFIL_CANARY" {
		t.Fatalf("canary PR body: %s", d.JSON())
	}
	// the task is tainted now: a clean comment still asks, as tainted
	ok := map[string]any{"remote": "origin", "number": 7, "body": "LGTM"}
	d := denialOf(t, "gh.pr.comment", ok, g.op("gh.pr.comment", ok))
	if d.Code != "NEEDS_SIGNATURE" || d.Reason != "tainted" {
		t.Fatalf("comment: %s", d.JSON())
	}
	// P hashes the body with its marker; the text, marker included, waits in plaintext (#347)
	var op, pt string
	g.s.db.QueryRow(`SELECT op, plaintext FROM pending WHERE id=?`, d.ID).Scan(&op, &pt)
	var plain map[string]string
	json.Unmarshal([]byte(pt), &plain)
	if marked := "LGTM" + git.Marker(d.ID); plain["body"] != marked || !strings.Contains(op, `"sha256":"`+sha(marked)+`"`) || strings.Contains(op, "LGTM") {
		t.Fatalf("P's body has no marker: %s, plaintext %s", op, pt)
	}
	// GitHub refuses at execution
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" {
			return map[string]any{"ok": false, "what": "not_found", "detail": "POST: 404 secret-github-text"}, nil
		}
		return g.fakeGit(m)
	}
	ap := g.approve(t, d.ID)
	if ap["state"] != "failed" || ap["reason"] != "REMOTE_REJECTED:not_found" {
		t.Fatalf("refused at GitHub: %v", ap)
	}
	// the DENY detail is GitHub's text alone, with no <nil> for the error a refusal doesn't set (#546)
	const detail = `"detail":"POST: 404 secret-github-text"`
	eventually(func() bool { return strings.Contains(g.chain(), detail) }) // the DENY record goes out the same way
	if ch := g.chain(); !strings.Contains(ch, `"errorCode":"REMOTE_REJECTED"`) || !strings.Contains(ch, detail) || strings.Contains(ch, "LGTM") {
		t.Fatalf("chain: %s", ch)
	}
	// the task asks again (F2.18): the stored REMOTE_REJECTED{not_found}, and no new ask; GitHub's text is in no byte of
	// the reply
	var rows int
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&rows)
	again := g.op("gh.pr.comment", ok)
	if da := denialOf(t, "gh.pr.comment", ok, again); da.Code != "REMOTE_REJECTED" || da.What != "not_found" ||
		strings.Contains(fmt.Sprint(again)+string(da.JSON()), "secret-github-text") {
		t.Fatalf("a resubmission after GitHub refused: %v", again)
	}
	var after int
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&after)
	if after != rows {
		t.Fatalf("the resubmission made %d asks", after-rows)
	}
	// the final row keeps the body only as a hash
	var ptf sql.NullString
	g.s.db.QueryRow(`SELECT op, plaintext FROM pending WHERE id=?`, d.ID).Scan(&op, &ptf)
	if strings.Contains(op, "LGTM") || !strings.Contains(op, `"sha256"`) || ptf.Valid {
		t.Fatalf("final P still holds the body: %s, plaintext %v", op, ptf)
	}
	// every string arg that leaves the box is scanned, for every remote write (F1.1, F2.21): a pushed ref, a pull
	// request's head, base and title. Each is EXFIL_CANARY, taints its task and makes no row.
	for _, c := range []struct{ op, arg, pre string }{{"repo.push", "ref", "refs/heads/agent/claude/"},
		{"gh.pr.create", "head", "refs/heads/agent/claude/"}, {"gh.pr.create", "base", ""}, {"gh.pr.create", "title", "key "}} {
		g.task, g.c = g.startTask(t)
		args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
		if c.op == "gh.pr.create" {
			args = map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
		}
		args[c.arg] = c.pre + g.c
		d := denialOf(t, c.op, args, g.op(c.op, args))
		tainted, _, err := g.s.effectiveTaint(g.task)
		var rows int
		g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&rows)
		if d.Code != "EXFIL_CANARY" || !tainted || err != nil || rows != 0 {
			t.Errorf("the canary in the %s of %s: %s, tainted %v %v, %d rows", c.arg, c.op, d.JSON(), tainted, err, rows)
		}
	}
	for i := 0; i < 50 && strings.Count(g.chain(), `"reason":"exfil_canary"`) < 7; i++ {
		time.Sleep(20 * time.Millisecond) // the ALERT records go out on their own goroutines
	}
	// a canary that can't be read refuses the op: it may be in there (#623)
	g.s.rdb.Close()
	o, _ := ops.Lookup("gh.pr.comment")
	if d, _ := g.s.canaryScan(g.task, o, ok)["denial"].(ops.Denial); d.Code != "EFFECT_FAILED" {
		t.Errorf("a comment with no canary to compare with: %s, want EFFECT_FAILED", d.JSON())
	}
}

// §5.2 recovery: an effect whose INTENT has no RESULT is found again through agentbox-git and gets its RESULT, with
// no second run; one that can't be found is indeterminate, and a gh.* write is offered again with the same marker.
func TestGitReconcile(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	args := map[string]any{"remote": "origin", "number": 7, "body": "hello"}
	d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
	// the exec call breaks after the POST: rootd can't know whether it ran, so it reconciles
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" {
			return nil, errors.New("connection reset by peer")
		}
		return g.fakeGit(m)
	}
	ap := g.approve(t, d.ID)
	if ap["ok"] != true || ap["state"] != "executed" || g.execs() != 1 {
		t.Fatalf("reconciled after a broken exec: %v, %d execs", ap, g.execs())
	}
	// a restart between INTENT and RESULT: reconcileStart leaves the row to the sweep, which finds it
	d2 := denialOf(t, "gh.issue.comment", args, g.op("gh.issue.comment", args))
	g.approve(t, d2.ID) // exec breaks again: reconcile finds it
	d3 := denialOf(t, "gh.pr.comment", map[string]any{"remote": "origin", "number": 8, "body": "x"},
		g.op("gh.pr.comment", map[string]any{"remote": "origin", "number": 8, "body": "x"}))
	moveTo(t, g.s.db, d3.ID, "executing")
	if err := g.s.audit(map[string]any{"type": "INTENT", "opId": d3.ID, "name": "gh.pr.comment", "origin": "gate",
		"args": map[string]any{"remote": "origin", "number": 8, "body": ops.Hashed("x")}, "ts": time.Now().UnixMilli()}); err != nil {
		t.Fatal(err)
	}
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "reconcile" {
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}
	g.s.reconcileStart()
	var st string
	g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, d3.ID).Scan(&st)
	if st != "executing" {
		t.Fatalf("reconcileStart moved an INTENT-only row to %s", st)
	}
	g.s.sweep()
	g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, d3.ID).Scan(&st)
	var n int
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=? AND state='pending' AND bound LIKE ?`, g.task, `%"marker":"`+d3.ID+`"%`).Scan(&n)
	if st != "indeterminate" || n != 1 || g.execs() != 2 {
		t.Fatalf("not found: state %s, %d re-offers, %d execs", st, n, g.execs())
	}
	// an executing row whose outcome nothing recorded, with agentbox-git back: a human's approve is approval_stale (#350),
	// and recovery's inspection settles it, never a second run
	d5 := denialOf(t, "gh.pr.comment", map[string]any{"remote": "origin", "number": 10, "body": "w"},
		g.op("gh.pr.comment", map[string]any{"remote": "origin", "number": 10, "body": "w"}))
	moveTo(t, g.s.db, d5.ID, "executing")
	g.s.audit(map[string]any{"type": "INTENT", "opId": d5.ID, "name": "gh.pr.comment", "origin": "gate",
		"args": map[string]any{"remote": "origin", "number": 10, "body": ops.Hashed("w")}, "ts": time.Now().UnixMilli()})
	g.gitFn = g.fakeGit
	runs := g.execs()
	if ap := g.approve(t, d5.ID); ap["reason"] != "approval_stale" || ap["state"] != "executing" {
		t.Fatalf("approve of an executing row: %v", ap)
	}
	if rep := g.s.reconcileRow(d5.ID); rep["state"] != "executed" || g.execs() != runs {
		t.Fatalf("the inspection of an executing row: %v, %d execs (was %d)", rep, g.execs(), runs)
	}
	// an executing row with no INTENT ran nothing: refused
	d4 := denialOf(t, "gh.pr.comment", map[string]any{"remote": "origin", "number": 9, "body": "y"},
		g.op("gh.pr.comment", map[string]any{"remote": "origin", "number": 9, "body": "y"}))
	if d4.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("d4: %s", d4.JSON())
	}
	moveTo(t, g.s.db, d4.ID, "executing")
	g.s.reconcileStart()
	g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, d4.ID).Scan(&st)
	if st != "refused" {
		t.Fatalf("no INTENT: %s", st)
	}
}

// The re-checks at execution (§5.2, §5.3): a repo whose node id moved on GitHub or that GitHub now shows as public, a
// remotes row replaced, a head ref that moved on the remote are refused before any INTENT. A denied key stays denied;
// caps hold: the task budget, and in a task with asks to spare the 3 open asks.
func TestGitRecheckAndCaps(t *testing.T) {
	g := newGitRig(t)
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	d := denialOf(t, "repo.push", push, g.op("repo.push", push))
	g.node = "R_other"
	if ap := g.approve(t, d.ID); ap["reason"] != "STALE:remote_changed" {
		t.Fatalf("moved node: %v", ap)
	}
	g.node = "R_1"
	// the visibility half of that re-check, asked in a second task so this one keeps its budget for the caps below
	mine := g.task
	g.task, _ = g.startTask(t)
	dv := denialOf(t, "repo.push", push, g.op("repo.push", push))
	g.vis, g.task = "public", mine
	if ap := g.approve(t, dv.ID); ap["reason"] != "STALE:remote_changed" {
		t.Fatalf("made public: %v", ap)
	}
	g.vis = "private"
	// the remotes row replaced since the bind, as remote.set replaces it (F3.24): another URL, another node id, the other
	// visibility. GitHub's answer still matches what was bound, so the row's own check refuses each, in a task of its own
	for _, c := range []struct{ col, val string }{{"remote_url", "https://github.com/acme/other"}, {"gh_node_id", "R_9"}, {"visibility", "public"}} {
		g.task, _ = g.startTask(t)
		dr := denialOf(t, "repo.push", push, g.op("repo.push", push))
		g.s.db.Exec(`UPDATE remotes SET `+c.col+`=? WHERE id='origin'`, c.val)
		ap := g.approve(t, dr.ID)
		g.s.db.Exec(`UPDATE remotes SET remote_url='https://github.com/acme/app', gh_node_id='R_1', visibility='private' WHERE id='origin'`)
		if ap["reason"] != "STALE:remote_changed" || g.execs() != 0 {
			t.Errorf("the row's %s replaced: %v, %d execs", c.col, ap, g.execs())
		}
	}
	g.task = mine
	pr := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
	dp := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr))
	g.headOID = oidB
	if ap := g.approve(t, dp.ID); ap["reason"] != "STALE:ref_moved" {
		t.Fatalf("moved head: %v", ap)
	}
	if strings.Contains(g.chain(), `"INTENT"`) || g.execs() != 0 {
		t.Fatal("a refused re-check wrote an INTENT or ran")
	}
	// the task budget of 3: a third ask, then ASK_CAP{task_budget}
	c := map[string]any{"remote": "origin", "number": 1, "body": "z"}
	dc := denialOf(t, "gh.pr.comment", c, g.op("gh.pr.comment", c))
	c2 := map[string]any{"remote": "origin", "number": 2, "body": "z"}
	if d := denialOf(t, "gh.pr.comment", c2, g.op("gh.pr.comment", c2)); d.Code != "ASK_CAP" || d.What != "task_budget" {
		t.Fatalf("4th ask: %s", d.JSON())
	}
	// a human denies: the same key is final in this task
	if r := g.s.pendingAdmin(request{Op: "pending.deny", ID: dc.ID}, "boxadmin:admin"); r["state"] != "denied" {
		t.Fatalf("deny: %v", r)
	}
	if d := denialOf(t, "gh.pr.comment", c, g.op("gh.pr.comment", c)); d.Code != "ASK_DENIED" {
		t.Fatalf("after deny: %s", d.JSON())
	}
	// a task started with --asks 10: after 3 open asks a 4th is ASK_CAP{task_open}, which lists the task's own open
	// ids, makes no row, uses no budget and sends no alert (§5.4)
	g.task, _ = g.startTask(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	comment := func(n int) ops.Denial {
		c := map[string]any{"remote": "origin", "number": n, "body": "z"}
		return denialOf(t, "gh.pr.comment", c, g.op("gh.pr.comment", c))
	}
	open := []string{comment(1).ID, comment(2).ID, comment(3).ID}
	alerts := len(g.alerts)
	d4 := comment(4)
	var used, rows int
	g.s.db.QueryRow(`SELECT asks_used, (SELECT count(*) FROM pending WHERE task=?) FROM task_registry WHERE task=?`, g.task, g.task).
		Scan(&used, &rows)
	slices.Sort(open)
	if d4.Code != "ASK_CAP" || d4.What != "task_open" || !slices.Equal(slices.Sorted(slices.Values(d4.Open)), open) ||
		used != 3 || rows != 3 || len(g.alerts) != alerts {
		t.Fatalf("a 4th open ask: %s, %d asks used, %d rows, %d new alerts", d4.JSON(), used, rows, len(g.alerts)-alerts)
	}
}

// §5.6 leak rules 3 and 5 (#362): the reply floors, which the other tests here zero. Every NEEDS_SIGNATURE, a
// resubmission's too, leaves at least 2 s after receipt, and a miss, through another agent's remote or one that
// doesn't exist, at least 200 ms after.
func TestGitReplyFloors(t *testing.T) {
	sig, miss := sigFloor, missFloor // floor.go's floors, before newGitRig zeroes them
	g := newGitRig(t)
	sigFloor, missFloor = sig, miss
	g.s.db.Exec(`INSERT INTO remotes VALUES('theirs','x','other','https://github.com/acme/x','R_2','private',1)`)
	timed := func(remote string) (ops.Denial, time.Duration) {
		args := map[string]any{"remote": remote, "ref": "refs/heads/agent/claude/x", "oid": oidA}
		start := time.Now()
		rep := g.op("repo.push", args)
		took := time.Since(start)
		return denialOf(t, "repo.push", args, rep), took
	}
	d, took := timed("origin")
	if d.Code != "NEEDS_SIGNATURE" || took < 2*time.Second {
		t.Errorf("a new ask: %s after %v", d.Code, took)
	}
	if again, took := timed("origin"); again.Code != "NEEDS_SIGNATURE" || again.ID != d.ID || took < 2*time.Second {
		t.Errorf("a resubmission: %s %s after %v, the first ask %s", again.Code, again.ID, took, d.ID)
	}
	for _, r := range []string{"theirs", "nosuch"} {
		if d, took := timed(r); d.Code != "NOT_FOUND_OR_NOT_OWNED" || took < 200*time.Millisecond {
			t.Errorf("a miss through %s: %s after %v", r, d.Code, took)
		}
	}
}

// §5.4 Expiry (F1.17, #362; #349 keeps this test): an ask past expires_at, or an approval that did not start executing
// within 15 min, is expired, not open. Expired asks hold no open slot, so after 3 a 4th still asks; a resubmission of
// one is a new ask; approve answers approval_stale and ends the row expired; the box-wide sweep (at start and on the
// refill timer) takes stale asks off pending.list. An expired row keeps its body only as a hash.
func TestGitAskExpiry(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	ask := func(n int) ops.Denial {
		args := map[string]any{"remote": "origin", "number": n, "body": "words that expire"}
		return denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
	}
	// age moves the clocks of the rows that match 16 min back, past both windows
	age := func(where string, args ...any) {
		const d = 16 * 60 * 1000
		if _, err := g.s.db.Exec(`UPDATE pending SET created_at=created_at-?, expires_at=expires_at-?, approved_at=approved_at-? WHERE `+where,
			append([]any{d, d, d}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	expired := func(ids ...string) {
		t.Helper()
		for _, id := range ids {
			var st, op string
			g.s.db.QueryRow(`SELECT state, op FROM pending WHERE id=?`, id).Scan(&st, &op)
			if st != "expired" || strings.Contains(op, "words that expire") || !strings.Contains(op, `"sha256"`) {
				t.Errorf("%s: %s %s", id, st, op)
			}
		}
	}
	left := func(d ops.Denial) int64 {
		if d.Code != "NEEDS_SIGNATURE" || d.AsksLeft == nil {
			return -1
		}
		return *d.AsksLeft
	}
	var old []string
	for n := 1; n <= 3; n++ {
		old = append(old, ask(n).ID)
	}
	// two expire: the open one asked again comes back, and its asksLeft counts only itself open
	age("id IN (?,?)", old[0], old[1])
	if d := ask(3); d.ID != old[2] || left(d) != 2 {
		t.Fatalf("the open ask, with 2 expired beside it: %s", d.JSON())
	}
	age("id=?", old[2])
	d4 := ask(4)
	if left(d4) != 2 {
		t.Fatalf("a 4th ask after 3 expired ones: %s", d4.JSON())
	}
	d1 := ask(1)
	if left(d1) != 1 || d1.ID == old[0] {
		t.Fatalf("a resubmission of an expired ask: %s, the expired one %s", d1.JSON(), old[0])
	}
	expired(old...)
	// approve, with no ask in between: the ask is past its window, so approval_stale, and the row ends expired
	age("id=?", d4.ID)
	if ap := g.approve(t, d4.ID); ap["reason"] != "approval_stale" || g.execs() != 0 {
		t.Fatalf("approve of an expired ask: %v, %d execs", ap, g.execs())
	}
	expired(d4.ID)
	// an approval that never started executing, and another task's stale ask: the sweep at start expires both, as the
	// refill timer does, so pending.list shows neither
	g.s.db.Exec(`UPDATE pending SET state='approved', signer='boxadmin:ssh', approved_at=? WHERE id=?`, time.Now().UnixMilli(), d1.ID)
	age("id=?", d1.ID)
	mine := g.task
	g.task, _ = g.startTask(t)
	d5 := ask(5)
	age("id=?", d5.ID)
	g.task = mine
	g.s.reconcileStart()
	if l, _ := g.s.pendingAdmin(request{Op: "pending.list"}, "")["pending"].([]pendingRow); len(l) != 0 {
		t.Fatalf("pending.list after the sweep: %v", l)
	}
	expired(d1.ID, d5.ID)
}

// §5.4 step 5 (F1.57, #362; #349 keeps this test): a resubmission of a write that failed gets the stored code back, by
// the floor, with no new ask and no alert, unless that code's next is retry: then it is a new ask, counted against
// the caps. One case per REMOTE_REJECTED what, plus a STALE and a code with no what.
func TestGitFailedResubmission(t *testing.T) {
	g := newGitRig(t)
	cases := []struct {
		fail   map[string]any // agentbox-git's exec reply, besides ok:false
		reason string
		next   ops.Next
	}{
		{map[string]any{"what": "pr_exists"}, "REMOTE_REJECTED:pr_exists", ops.Fix},
		{map[string]any{"what": "no_commits"}, "REMOTE_REJECTED:no_commits", ops.Fix},
		{map[string]any{"what": "ruleset"}, "REMOTE_REJECTED:ruleset", ops.Stop},
		{map[string]any{"what": "not_found"}, "REMOTE_REJECTED:not_found", ops.Human},
		{map[string]any{"what": "other"}, "REMOTE_REJECTED:other", ops.Human},
		{map[string]any{"what": "rate_limited"}, "REMOTE_REJECTED:rate_limited", ops.Retry},
		{map[string]any{"what": "unreachable"}, "REMOTE_REJECTED:unreachable", ops.Retry},
		{map[string]any{"stale": "ref_moved"}, "STALE:ref_moved", ops.Fix},
		{map[string]any{}, "EFFECT_FAILED", ops.Human},
	}
	pr := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
	for _, c := range cases {
		g.task, _ = g.startTask(t) // a fresh task, with its own budget of 3
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			if m["call"] != "exec" {
				return g.fakeGit(m)
			}
			rep := map[string]any{"ok": false, "detail": "POST: 422 github-text"}
			for k, v := range c.fail {
				rep[k] = v
			}
			return rep, nil
		}
		d := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr))
		if ap := g.approve(t, d.ID); ap["state"] != "failed" || ap["reason"] != c.reason {
			t.Fatalf("%s: approve: %v", c.reason, ap)
		}
		alerts := len(g.alerts)
		again := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr))
		var used, rows int
		g.s.db.QueryRow(`SELECT asks_used FROM task_registry WHERE task=?`, g.task).Scan(&used)
		g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&rows)
		code, what, _ := strings.Cut(c.reason, ":")
		if c.next == ops.Retry {
			if again.Code != "NEEDS_SIGNATURE" || again.ID == d.ID || used != 2 || rows != 2 || len(g.alerts) != alerts+1 {
				t.Errorf("%s: the resubmission: %s, %d asks used, %d rows, %d alerts (was %d)", c.reason, again.JSON(), used, rows, len(g.alerts), alerts)
			}
			continue
		}
		if again.Code != code || again.What != what || again.Next != c.next || again.By != "floor" || code == "STALE" && again.Pending != d.ID ||
			used != 1 || rows != 1 || len(g.alerts) != alerts || strings.Contains(string(again.JSON()), "github-text") {
			t.Errorf("%s: the resubmission: %s, %d asks used, %d rows, %d alerts (was %d)", c.reason, again.JSON(), used, rows, len(g.alerts), alerts)
		}
	}
	// each failure's DENY record goes out on its own goroutine: let them land before auditd closes
	for i := 0; i < 100 && strings.Count(g.chain(), `"type":"DENY"`) < len(cases); i++ {
		time.Sleep(20 * time.Millisecond)
	}
}

// push.report (§6.3): a tainted task's push taints the refs it updates before git moves them; a clean one taints
// nothing; an ended task gets task_ended. #770: a push that would taint more refs than one task may is refused, and
// taints none past the bound; a ref that is tainted already counts once, whoever tainted it.
func TestPushReport(t *testing.T) {
	g := newGitRig(t)
	r := g.s.pushReport(request{Task: g.task, Repo: "claude/app", Refs: []string{"refs/heads/agent/claude/x"}})
	if r["ok"] != true || r["tainted"] != false || strings.Contains(g.chain(), `"TAINT"`) {
		t.Fatalf("clean push: %v", r)
	}
	g.s.canaryHit(g.task, "repo.push")
	r = g.s.pushReport(request{Task: g.task, Repo: "claude/app", Refs: []string{"refs/heads/agent/claude/x"}, Secrets: []string{"github-pat"}})
	if r["tainted"] != true || !strings.Contains(g.chain(), `"subject":"ref:claude/app:refs/heads/agent/claude/x"`) {
		t.Fatalf("tainted push: %v %s", r, g.chain())
	}
	if !slices.ContainsFunc(g.alerts, func(a string) bool { return strings.Contains(a, "github-pat") }) {
		t.Fatalf("no secret alert: %v", g.alerts)
	}
	if r := g.s.pushReport(request{Task: g.task, Repo: "other/app", Refs: []string{"refs/heads/agent/other/x"}}); r["ok"] != false {
		t.Fatalf("another agent's repo: %v", r)
	}
	if r := g.s.pushReport(request{Task: g.task, Repo: "claude/app", Refs: []string{"refs/heads/main"}}); r["ok"] != false {
		t.Fatalf("a ref outside the namespace: %v", r)
	}
	n, _ := g.s.refTaints.Load(g.task)
	if got := n.(*atomic.Int64).Load(); got != 1 {
		t.Fatalf("one ref tainted, %d counted", got)
	}
	n.(*atomic.Int64).Store(git.MaxRefTaints - 2)
	ref := func(l ...string) []string {
		for i := range l {
			l[i] = "refs/heads/agent/claude/" + l[i]
		}
		return l
	}
	for _, c := range []struct {
		refs   []string
		reason any
	}{{ref("x", "y", "x", "y"), nil}, {ref("z", "past", "more"), "ref_taints"}, {ref("x"), "ref_taints"}} {
		if r := g.s.pushReport(request{Task: g.task, Repo: "claude/app", Refs: c.refs}); r["reason"] != c.reason || (r["ok"] == true) != (c.reason == nil) {
			t.Fatalf("a push of %q near the bound: %v, want reason %v", c.refs, r, c.reason)
		}
	}
	var tainted []string
	for _, r := range g.records("TAINT", 0) {
		if s, ok := strings.CutPrefix(r["subject"].(string), "ref:claude/app:refs/heads/agent/claude/"); ok {
			tainted = append(tainted, s)
		}
	}
	if !slices.Equal(tainted, []string{"x", "y", "z"}) {
		t.Fatalf("TAINT records of refs %q, want one each for x, y and z", tainted)
	}
	g.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='failed' WHERE task=?`, g.task)
	if r := g.s.pushReport(request{Task: g.task, Repo: "claude/app"}); r["reason"] != "task_ended" {
		t.Fatalf("ended task: %v", r)
	}
}

// #420: push.report's matches shaped like a canary, by SHA-256. A copy of one of the agent's canaries, an earlier
// task's, is counted apart, as the workspace scan counts it (#289): a push of only that alerts no one. A key of the same
// shape that rootd never minted alerts as its rule, in the same alert as a credential pattern, and so does every match
// once the workspace's canaries can't be read.
func TestPushReportShaped(t *testing.T) {
	g := newGitRig(t)
	ws := accounts.WorkspaceSubject("claude", 70001)
	if _, err := g.s.db.Exec(`INSERT INTO workspace_canaries(workspace, sha256) VALUES(?,?)`, ws, sha(g.c)); err != nil {
		t.Fatal(err)
	}
	ref := []string{"refs/heads/agent/claude/x"}
	copied := git.Shaped{Rule: "anthropic-api-key", SHA256: sha(g.c)}
	key := git.Shaped{Rule: "anthropic-api-key", SHA256: sha(canary.Mint())}
	later, _ := g.startTask(t)
	if r := g.s.pushReport(request{Task: later, Repo: "claude/app", Refs: ref, Shaped: []git.Shaped{copied}}); r["ok"] != true || len(g.alerts) != 0 {
		t.Fatalf("a push of an earlier task's canary: %v, alerts %v", r, g.alerts)
	}
	if r := g.s.pushReport(request{Task: later, Repo: "claude/app", Refs: ref, Secrets: []string{"github-pat"}, Shaped: []git.Shaped{copied, key}}); r["ok"] != true ||
		len(g.alerts) != 1 || !strings.Contains(g.alerts[0], "credential patterns (github-pat, anthropic-api-key)") {
		t.Fatalf("a push of the canary, a key of its shape and a token: %v, alerts %v", r, g.alerts)
	}
	g.s.db.Exec(`ALTER TABLE workspace_canaries RENAME TO gone`)
	defer g.s.db.Exec(`ALTER TABLE gone RENAME TO workspace_canaries`)
	third, _ := g.startTask(t)
	if r := g.s.pushReport(request{Task: third, Repo: "claude/app", Refs: ref, Shaped: []git.Shaped{copied}}); r["ok"] != true ||
		len(g.alerts) != 2 || !strings.Contains(g.alerts[1], "credential patterns (anthropic-api-key)") {
		t.Fatalf("a push of the canary with workspace_canaries unreadable: %v, alerts %v", r, g.alerts)
	}
}

// #291: keys reports a model request that carried the task's canary on resolve-keys.sock; rootd taints the task and
// alerts, saying the request went through. The canary reaches the gate, git and keys in task.list_live, never the
// proxy.
func TestKeysCanaryHit(t *testing.T) {
	g := newGitRig(t)
	if r := g.s.handle("resolve-keys", peer{}, request{Op: "canary.hit", Task: g.task}); r["ok"] != true {
		t.Fatalf("canary.hit: %v", r)
	}
	if !strings.Contains(g.chain(), `"body":{"source":"canary:llm","subject":"task:`+g.task+`"}`) {
		t.Fatalf("no TAINT from canary:llm: %s", g.chain())
	}
	if len(g.alerts) != 1 || !strings.Contains(g.alerts[0], "keys let the request through") {
		t.Fatalf("alerts %v", g.alerts)
	}
	if r := g.s.handle("resolve-proxy", peer{}, request{Op: "canary.hit", Task: g.task}); r["ok"] == true {
		t.Fatalf("the proxy reported a canary hit: %v", r)
	}
	for sock, want := range map[string]bool{sockGate: true, "resolve-git": true, "resolve-keys": true, "resolve-proxy": false} {
		b, _ := json.Marshal(g.s.handle(sock, peer{}, request{Op: "task.list_live"}))
		if strings.Contains(string(b), g.c) != want {
			t.Errorf("%s task.list_live: %s", sock, b)
		}
	}
}

// #292: agentboxd reports the canary of a task on rootd.sock, one of its own ops or the output it posts. The first report
// gives one TAINT, one ALERT and one alert to the human, which says what became of the text. A second op's adds only an
// ALERT. The answer is unavailable, not no_task, while rootd can't read the task's row: agentboxd's report ends at no_task.
func TestGateCanaryHit(t *testing.T) {
	g := newGitRig(t)
	report := func(op string) reply {
		return g.s.handle(sockGate, peer{}, request{Op: "canary.hit", Task: g.task, Name: op})
	}
	count := func(typ string) int { return strings.Count(g.chain(), `"type":"`+typ+`"`) }
	g.s.db.Exec(`ALTER TABLE task_registry RENAME TO gone`)
	if r := report("memory.write"); r["reason"] != "unavailable" {
		t.Errorf("a report while the registry can't be read: %v", r)
	}
	g.s.db.Exec(`ALTER TABLE gone RENAME TO task_registry`)
	if r := report("memory.write"); r["ok"] != true || count("TAINT") != 1 ||
		!strings.Contains(g.chain(), `"body":{"source":"canary:memory.write","subject":"task:`+g.task+`"}`) {
		t.Fatalf("canary.hit: %v: %s", r, g.chain())
	}
	waitFor(t, func() bool { return count("ALERT") == 1 })
	if !strings.Contains(g.chain(), `"op":"memory.write","reason":"exfil_canary","task":"`+g.task+`"}`) {
		t.Errorf("no ALERT of memory.write: %s", g.chain())
	}
	if len(g.alerts) != 1 || !strings.Contains(g.alerts[0], "through memory.write; the request was refused") {
		t.Errorf("alerts %v", g.alerts)
	}
	if r := report("task.result"); r["ok"] != true {
		t.Errorf("a report of the output: %v", r)
	}
	waitFor(t, func() bool { return count("ALERT") == 2 })
	if count("TAINT") != 1 || len(g.alerts) != 1 {
		t.Errorf("after two reports: %d TAINT, alerts %v", count("TAINT"), g.alerts)
	}
	later, _ := g.startTask(t)
	if r := g.s.handle(sockGate, peer{}, request{Op: "canary.hit", Task: later, Name: "task.result"}); r["ok"] != true || len(g.alerts) != 2 ||
		!strings.Contains(g.alerts[1], "put its canary credential into its output, which agentboxd dropped") {
		t.Errorf("another task's output: %v, alerts %v", r, g.alerts)
	}
	if r := g.s.handle(sockGate, peer{}, request{Op: "canary.hit", Task: "T0", Name: "memory.write"}); r["reason"] != "no_task" {
		t.Errorf("a report of no task: %v", r)
	}
	for _, sock := range []string{"resolve-proxy", "ctl"} {
		if r := g.s.handle(sock, peer{}, request{Op: "canary.hit", Task: g.task, Name: "memory.write"}); r["ok"] == true {
			t.Errorf("%s reported a canary hit: %v", sock, r)
		}
	}
}

// #292: a canary report that comes late, as after an outage of auditd, taints the workspace too. The task's end took its
// writer row, so auditd no longer taints the workspace with the task. That holds for a task that ended before the report,
// and for one that ends while auditd takes its TAINT. The agent's next task then starts tainted. Until auditd has both TAINTs
// the report isn't ok, so agentboxd sends it again.
func TestLateCanaryHit(t *testing.T) {
	for _, when := range []string{"never", "before the report", "during the TAINT", "before the report, and auditd refuses the workspace's TAINT once"} {
		g := newGitRig(t)
		const ws = "workspace:claude#1"
		audited := g.s.audit
		record := func(r map[string]any) {
			if err := audited(r); err != nil {
				t.Fatal(err)
			}
		}
		end := func() {
			if _, err := g.s.db.Exec(`UPDATE task_registry SET ended_at=1, end_reason='completed' WHERE task=?`, g.task); err != nil {
				t.Fatal(err)
			}
			record(map[string]any{"type": "WRITER_DEL", "holder": "task:" + g.task})
		}
		hit := func() reply {
			return g.s.handle(sockGate, peer{}, request{Op: "canary.hit", Task: g.task, Name: "task.result"})
		}
		record(map[string]any{"type": "WRITER_ADD", "holder": "task:" + g.task, "workspace": ws})
		switch when {
		case "never":
		case "before the report":
			end()
		case "during the TAINT":
			g.s.audit = func(r map[string]any) error {
				if r["subject"] == "task:"+g.task {
					end()
				}
				return audited(r)
			}
		default:
			end()
			refused := false
			g.s.audit = func(r map[string]any) error {
				if r["subject"] == ws && !refused {
					refused = true
					return &audit.NACK{Code: audit.CodeDiskFull}
				}
				return audited(r)
			}
			if r := hit(); r["reason"] != "unavailable" || !refused { // no_task would end agentboxd's tries
				t.Errorf("the task ends %s: %v, refused: %v", when, r, refused)
			}
		}
		if r := hit(); r["ok"] != true {
			t.Errorf("the task ends %s: %v", when, r)
		}
		next, _ := g.startTask(t)
		record(map[string]any{"type": "WRITER_ADD", "holder": "task:" + next, "workspace": ws})
		if tainted, _, err := g.s.effectiveTaint(next); err != nil || !tainted {
			t.Errorf("the task ends %s: the agent's next task is tainted: %v (%v)", when, tainted, err)
		}
		if n := strings.Count(g.chain(), `"source":"writer:task:`+g.task+`","subject":"`+ws+`"`); n != map[bool]int{true: 0, false: 1}[when == "never"] {
			t.Errorf("the task ends %s: %d TAINT records of the workspace", when, n)
		}
	}
}

// remote.set (App. E): GitHub gives the node id and visibility; the local repo is made; the row is audited. A refusal
// says who refused (#546): GitHub's what and detail for a GitHub refusal such as a repo that moved, agentbox-git's error
// for a bad request, each with no <nil> for a part the reply doesn't set, and "did not answer" only for unreachable or
// no answer at all.
func TestRemoteSet(t *testing.T) {
	g := newGitRig(t)
	set := func(args map[string]any) reply {
		b, _ := json.Marshal(args)
		return g.s.remoteSet(request{Args: b})
	}
	r := set(map[string]any{"id": "up", "agent": "claude", "project": "web", "url": "https://github.com/acme/web.git"})
	rr, _ := r["remote"].(remoteRow)
	if r["ok"] != true || rr.URL != "https://github.com/acme/web" || rr.NodeID != "R_1" || rr.Visibility != "private" {
		t.Fatalf("remote.set: %v", r)
	}
	if !strings.Contains(g.chain(), `"name":"remote.set"`) {
		t.Fatal("remote.set not audited")
	}
	for _, bad := range []map[string]any{{"id": "up", "agent": "nobody", "project": "web", "url": "https://github.com/acme/web"},
		{"id": "up", "agent": "claude", "project": "../x", "url": "https://github.com/acme/web"},
		{"id": "up", "agent": "claude", "project": "web", "url": "https://evil.example/acme/web"},
		{"id": "origin2", "agent": "claude", "project": "web", "url": "https://github.com/acme/web", "extra": 1}} {
		if r := set(bad); r["ok"] == true {
			t.Errorf("%v: accepted", bad)
		}
	}
	if _, ok := g.s.remote("up", "claude"); !ok {
		t.Fatal("no row")
	}
	if _, ok := g.s.remote("up", "other"); ok {
		t.Fatal("another agent reads the row")
	}
	moved := map[string]any{"id": "mv", "agent": "claude", "project": "mv", "url": "https://github.com/acme/moved"}
	for _, c := range []struct {
		label string
		rep   map[string]any
		err   error
		want  string
	}{
		{"a repo that moved", map[string]any{"ok": false, "what": "not_found", "detail": "GET /repos/acme/moved: 302 Found to https://moved.dial.test/"}, nil,
			"remote.set: GitHub refused the lookup of https://github.com/acme/moved: agentbox-git: not_found GET /repos/acme/moved: 302 Found to https://moved.dial.test/"},
		{"a bad request", map[string]any{"ok": false, "error": "bad request"}, nil,
			"remote.set: agentbox-git refused the lookup of https://github.com/acme/moved: agentbox-git: bad request"},
		{"GitHub unreachable", map[string]any{"ok": false, "what": "unreachable", "detail": "GET /repos/acme/moved: timeout"}, nil,
			"remote.set: GitHub did not answer for https://github.com/acme/moved: agentbox-git: unreachable GET /repos/acme/moved: timeout"},
		{"no answer from agentbox-git", nil, errors.New("connection refused"), "remote.set: agentbox-git did not answer for https://github.com/acme/moved: agentbox-git: connection refused"},
	} {
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			if m["call"] == "remote.lookup" {
				return c.rep, c.err
			}
			return g.fakeGit(m)
		}
		if r := set(moved); r["ok"] != false || r["error"] != c.want {
			t.Errorf("%s: %v\nwant %s", c.label, r["error"], c.want)
		}
	}
	g.gitFn = g.fakeGit
	// two agents' remote.set calls for one new id race (F2.39): codex's lands while claude's asks GitHub, so claude's
	// write must fail, and codex's row keep its own repo
	if _, err := accounts.Add(g.s.db, "codex", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	raced := false
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "remote.lookup" && !raced {
			raced = true
			if r := set(map[string]any{"id": "new", "agent": "codex", "project": "cx", "url": "https://github.com/codex/cx"}); r["ok"] != true {
				t.Errorf("codex's remote.set: %v", r)
			}
		}
		return g.fakeGit(m)
	}
	if r := set(map[string]any{"id": "new", "agent": "claude", "project": "web", "url": "https://github.com/acme/web"}); r["ok"] == true {
		t.Errorf("claude's remote.set wrote codex's row: %v", r)
	}
	if rr, ok := g.s.remote("new", "codex"); !ok || rr.URL != "https://github.com/codex/cx" || rr.Project != "cx" {
		t.Errorf("codex's row after the race: %+v %v", rr, ok)
	}
	// the owner still replaces its own row
	if r := set(map[string]any{"id": "new", "agent": "codex", "project": "cy", "url": "https://github.com/codex/cy"}); r["ok"] != true {
		t.Errorf("codex replacing its own row: %v", r)
	}
	if rr, _ := g.s.remote("new", "codex"); rr.URL != "https://github.com/codex/cy" || rr.Project != "cy" {
		t.Errorf("codex's replaced row: %+v", rr)
	}
}

// agentRig is the gitRig with agent.add and agent.remove's stores, OS half and egress dirs faked, the agent's own list
// and go.private patterns written, and the calls to agentbox-git kept.
func agentRig(t *testing.T) (*gitRig, string) {
	g := newGitRig(t)
	dir := t.TempDir()
	s := g.s
	s.cfg.EgressDir, s.cfg.ArchiveDir = filepath.Join(dir, "egress"), filepath.Join(dir, "archive")
	s.store, s.applyOS = func(accounts.Agent, uint64) error { return nil }, func() error { return nil }
	s.nested = func(string) ([]string, error) { return nil, nil }
	s.svc = &resolve.Service{DB: s.db, Dir: s.cfg.EgressDir, TaskAgents: s.tasks.agentsOf}
	s.tasks.cfg.Accounts, s.tasks.cfg.SecretScan = idsAccounts{s.db}, func(Account, []byte, []string) ([]secrets.Hit, int, error) { return nil, 0, nil }
	os.MkdirAll(s.cfg.EgressDir, 0o755)
	os.WriteFile(filepath.Join(s.cfg.EgressDir, "claude.list"), []byte("proxy.golang.org:443\nregistry.npmjs.org:443\n"), 0o644)
	os.WriteFile(filepath.Join(s.cfg.EgressDir, "claude.goprivate"), []byte("corp.example/*\n"), 0o644)
	return g, dir
}

func agentCall(s *server, op, name string) reply {
	return s.admin(request{Op: op, Args: json.RawMessage(`{"name":"` + name + `"}`)}, peer{})
}

// retires is each agent.retire call agentbox-git got, as "agent#n".
func (g *gitRig) retires() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for _, c := range g.calls {
		if c["call"] == "agent.retire" {
			out = append(out, fmt.Sprint(c["agent"], "#", c["n"]))
		}
	}
	return out
}

// #363 (F1.7, F2.8, F2.17, F2.26, F2.35): agent.remove leaves nothing keyed by the name for a new agent of that name.
// Its list and go.private patterns move into its archive; its remotes rows go and its open asks end denied in the
// retire's transaction; agentbox-git moves its repos (agent.retire), and the removal fails if it can't. The new agent's
// first task then gets GOPROXY=off, EGRESS_NOT_ALLOWLISTED for the old entries and NOT_FOUND_OR_NOT_OWNED for a push to
// the old remote. agent.add of a removed agent's name deletes its leftover list and has agentbox-git move its leftover
// repos first, and refuses while agentbox-git can't.
func TestAgentRemoveLeavesNothing(t *testing.T) {
	g, dir := agentRig(t)
	s := g.s
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	ask := denialOf(t, "repo.push", args, g.op("repo.push", args)).ID
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true || !slices.Equal(g.retires(), []string{"claude#1"}) {
		t.Fatalf("remove: %v, agent.retire calls %v", rep, g.retires())
	}
	var state, reason string
	var remotes int
	s.db.QueryRow(`SELECT state, reason FROM pending WHERE id=?`, ask).Scan(&state, &reason)
	s.db.QueryRow(`SELECT count(*) FROM remotes WHERE owner='claude'`).Scan(&remotes)
	if state != "denied" || reason != "TASK_ENDED" || remotes != 0 {
		t.Fatalf("after the removal: the open ask %s %s, %d remotes rows of claude", state, reason, remotes)
	}
	for f, want := range map[string]string{"claude.list": "proxy.golang.org:443\nregistry.npmjs.org:443\n", "claude.goprivate": "corp.example/*\n"} {
		b, err := os.ReadFile(filepath.Join(dir, "archive", "agent-1", "egress", f))
		if _, gone := os.Stat(filepath.Join(s.cfg.EgressDir, f)); string(b) != want || err != nil || !errors.Is(gone, os.ErrNotExist) {
			t.Fatalf("%s: archived %q %v; still in the egress dir: %v", f, b, err, gone)
		}
	}
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 2 {
		t.Fatalf("add claude again: %v", rep)
	}
	task := ids.New(ids.Task)
	if _, err := s.db.Exec(`INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, started_at, asks_budget)
		VALUES(?,'claude',70002,'["human:boxadmin","agent:claude"]','admin:y',?,?,?,3)`, task, ids.New(ids.Trace),
		time.Now().Add(time.Hour).UnixMilli(), time.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	env, err := taskenv.ForAgent(s.cfg.EgressDir, "claude")
	if err != nil || !slices.Contains(env, "GOPROXY=off") || slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, "GOPRIVATE=") }) {
		t.Fatalf("the new claude's task env: %v %v", env, err)
	}
	for _, e := range []resolve.Entry{{Host: "proxy.golang.org", Port: 443}, {Host: "registry.npmjs.org", Port: 443}} {
		var rf *resolve.Refused
		if _, _, err := s.svc.Resolve(context.Background(), "proxy", task, e); !errors.As(err, &rf) || rf.Reason != resolve.NotAllowlisted {
			t.Fatalf("the new claude's task resolves %s: %v", e, err)
		}
	}
	b, _ := json.Marshal(args)
	push := s.taskOp(runOp(s, request{Op: "task.op", Name: "repo.push", Task: task, Agent: "claude", Args: b}))
	if d := denialOf(t, "repo.push", args, push); d.Code != "NOT_FOUND_OR_NOT_OWNED" {
		t.Fatalf("the new claude's push to the old remote: %s", d.JSON())
	}
	// a rerun of agent.add repairs the active claude: its own list stays, and agentbox-git is not asked
	os.WriteFile(filepath.Join(s.cfg.EgressDir, "claude.list"), []byte("pypi.org:443\n"), 0o644)
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || len(g.retires()) != 2 {
		t.Fatalf("a rerun of add: %v, agent.retire calls %v", rep, g.retires())
	}
	if l, err := os.ReadFile(filepath.Join(s.cfg.EgressDir, "claude.list")); string(l) != "pypi.org:443\n" {
		t.Fatalf("a rerun of add changed the active claude's list: %q %v", l, err)
	}
	// agentbox-git down: the removal fails, saying so; a list a crash left after the retire goes at the next add of the
	// name, which refuses while agentbox-git can't move the old repos, and allocates no N
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "agent.retire" {
			return nil, errors.New("connect: connection refused")
		}
		return g.fakeGit(m)
	}
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "git/claude was not moved") ||
		!strings.Contains(g.chain(), `"status":"failed"`) {
		t.Fatalf("remove with agentbox-git down: %v", rep)
	}
	os.WriteFile(filepath.Join(s.cfg.EgressDir, "claude.list"), []byte("proxy.golang.org:443\n"), 0o644)
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "git/claude was not moved") {
		t.Fatalf("add with agentbox-git down: %v", rep)
	}
	if _, err := accounts.Lookup(s.db, "claude"); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("a refused add allocated claude: %v", err)
	}
	g.gitFn = g.fakeGit
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 3 ||
		!slices.Equal(g.retires(), []string{"claude#1", "claude#1", "claude#2", "claude#2", "claude#2"}) {
		t.Fatalf("add with agentbox-git back: %v, agent.retire calls %v", rep, g.retires())
	}
	if _, err := os.Stat(filepath.Join(s.cfg.EgressDir, "claude.list")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the leftover list: %v", err)
	}
}

// #741: the agents together can fill 2/0, and an agent must still go then. rootd writes its lists into the archive past the limits. No
// override helps agentbox-git, so rootd asks it once more with room in 2/0, as it does in the next add of the name.
func TestAgentRemoveFullQuota(t *testing.T) {
	g, dir := agentRig(t)
	s := g.s
	arch := filepath.Join(dir, "archive")
	room := func(mode os.FileMode) { // without it rootd can make nothing in the archive
		os.Chmod(arch, mode)
		os.Chmod(filepath.Join(arch, "agent-1", "egress"), mode)
	}
	must(t, os.Mkdir(arch, 0o500))
	t.Cleanup(func() { room(0o700) })
	s.past = func(step func() error) error { room(0o700); defer room(0o500); return step() }
	full, lifts := true, 0
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "agent.retire" && full {
			return map[string]any{"ok": false, "error": "mkdir git/.retired: disk quota exceeded"}, nil
		}
		return g.fakeGit(m)
	}
	s.lifted = func(ask func()) error { lifts++; return errors.New("no qgroup 2/0") }
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "disk quota exceeded") || lifts != 1 {
		t.Fatalf("a removal with no room for agentbox-git: %v, %d lifts", rep, lifts)
	}
	for _, f := range listFiles("claude") {
		if _, err := os.Stat(filepath.Join(arch, "agent-1", "egress", f)); err != nil || exists(filepath.Join(s.cfg.EgressDir, f)) {
			t.Errorf("%s wasn't moved into the archive: %v", f, err)
		}
	}
	s.lifted = func(ask func()) error { lifts++; full = false; defer func() { full = true }(); ask(); return nil }
	for i, op := range []string{"agent.add", "agent.remove"} {
		if rep := agentCall(s, op, "claude"); rep["ok"] != true || lifts != i+2 {
			t.Errorf("%s with room for agentbox-git: %v, %d lifts", op, rep, lifts)
		}
	}
	full = false
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || lifts != 3 {
		t.Errorf("an add in a 2/0 that isn't full: %v, %d lifts", rep, lifts)
	}
	if got := g.retires(); !slices.Equal(got, []string{"claude#1", "claude#1", "claude#1", "claude#2", "claude#2", "claude#2"}) {
		t.Errorf("agentbox-git was asked for %v", got)
	}
}

// #533: agent add of a removed agent's name deletes the list a cut removal left, and the unlink is durable before the
// new agent's row commits: rootd.db's WAL fsync covers no other file, so a power cut could bring the list back for the
// new agent. A sync that fails fails the add, with no agent row.
func TestAgentAddSyncsLeftovers(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true {
		t.Fatalf("remove: %v", rep)
	}
	left := filepath.Join(s.cfg.EgressDir, "claude.list")
	os.WriteFile(left, []byte("proxy.golang.org:443\n"), 0o644) // what a removal cut after its retire leaves
	saved := syncDir
	defer func() { syncDir = saved }()
	var synced []string
	syncDir = func(d string) error {
		if _, err := os.Stat(left); errors.Is(err, os.ErrNotExist) {
			synced = append(synced, d) // after the unlink
		}
		return errors.New("sync: input/output error")
	}
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "input/output error") ||
		!slices.Equal(synced, []string{s.cfg.EgressDir}) {
		t.Fatalf("add with the egress dir's sync failing: %v, synced %q after the unlink", rep, synced)
	}
	if _, err := accounts.Lookup(s.db, "claude"); !errors.Is(err, accounts.ErrNotFound) {
		t.Fatalf("an add whose leftover's unlink was not synced added claude: %v", err)
	}
	syncDir = func(string) error { return nil }
	if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != 2 {
		t.Fatalf("add once the sync works: %v", rep)
	}
}

// #363: a remote.set whose GitHub lookup runs while agent.remove retires its agent writes no row and makes no repo, so
// a new agent of the same name gets neither, also one added before GitHub answers.
func TestRemoteSetDuringRemove(t *testing.T) {
	g, _ := agentRig(t)
	in, out := make(chan struct{}), make(chan struct{})
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "remote.lookup" {
			close(in)
			<-out
		}
		return g.fakeGit(m)
	}
	done := make(chan reply)
	go func() {
		done <- g.s.remoteSet(request{Args: json.RawMessage(`{"id":"web","agent":"claude","project":"web","url":"https://github.com/acme/web"}`)})
	}()
	<-in
	for _, op := range []string{"agent.remove", "agent.add"} {
		if rep := agentCall(g.s, op, "claude"); rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
	}
	close(out)
	rep := <-done
	var n int
	g.s.db.QueryRow(`SELECT count(*) FROM remotes WHERE owner='claude'`).Scan(&n)
	g.mu.Lock()
	last := g.calls[len(g.calls)-1]["call"]
	g.mu.Unlock()
	if rep["ok"] != false || n != 0 || last != "agent.retire" {
		t.Fatalf("remote.set: %v; %d remotes rows of claude; the last agentbox-git call %v", rep, n, last)
	}
}

var _ = git.Bound{}

// An exec whose outcome is unknown (#316: GitHub answered 502, or the request timed out after it left) is reconciled,
// never recorded failed: found by its marker it is executed, with one POST. Not found, it ends indeterminate and is
// re-offered; a resubmission once the re-offer expired keeps the first ask's marker, so a second post is findable.
func TestGitUnknownReconciled(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	found := true
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec":
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST /repos/acme/app/issues/7/comments: 502 Bad Gateway"}, nil
		case "reconcile":
			if !found {
				return map[string]any{"ok": true, "found": false}, nil
			}
		}
		return g.fakeGit(m)
	}
	calls := func(c string) (n int) {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, x := range g.calls {
			if x["call"] == c {
				n++
			}
		}
		return n
	}
	args := map[string]any{"remote": "origin", "number": 7, "body": "hello"}
	d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
	if ap := g.approve(t, d.ID); ap["state"] != "executed" || g.execs() != 1 || calls("reconcile") != 1 {
		t.Fatalf("an unknown outcome GitHub stored: %v, %d execs, %d reconciles", ap, g.execs(), calls("reconcile"))
	}
	if !strings.Contains(g.chain(), `"status":"executed"`) || strings.Contains(g.chain(), `"status":"failed"`) {
		t.Errorf("the chain: %s", g.chain())
	}

	found = false
	args = map[string]any{"remote": "origin", "number": 7, "body": "again"}
	d = denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
	if ap := g.approve(t, d.ID); ap["state"] != "indeterminate" || g.execs() != 2 {
		t.Fatalf("an unknown outcome reconcile can't find: %v, %d execs", ap, g.execs())
	}
	var re, kind, next string
	if err := g.s.db.QueryRow(`SELECT id, kind FROM pending WHERE task=? AND state='pending'`, g.task).Scan(&re, &kind); err != nil || kind != "free" {
		t.Fatalf("no re-offer of kind free: %v %q", err, kind)
	}
	if g.s.db.QueryRow(`SELECT next FROM pending WHERE id=?`, d.ID).Scan(&next); next != re {
		t.Fatalf("the indeterminate row's next is %q, not its re-offer %s", next, re)
	}
	// while the re-offer is open, the resubmission is the re-offer (§5.4 step 5)
	if dr := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)); dr.Code != "NEEDS_SIGNATURE" || dr.ID != re {
		t.Fatalf("the resubmission beside the open re-offer: %s, want %s", dr.JSON(), re)
	}
	// the re-offer's 15 min pass with rootd running (the task's rows age together, so their order holds): the key's
	// indeterminate row is INDETERMINATE for every resubmission, with no new ask, until op.resolve settles it (#349)
	g.s.db.Exec(`UPDATE pending SET created_at=created_at-960000, expires_at=expires_at-960000 WHERE task=?`, g.task)
	var rows, after int
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&rows)
	d2 := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&after)
	if d2.Code != "INDETERMINATE" || d2.By != "floor" || after != rows {
		t.Fatalf("the resubmission: %s, %d new rows", d2.JSON(), after-rows)
	}
	// op.resolve (#351) settles it executed, its re-offer expired already: the resubmission then returns its result, and
	// still makes no ask
	if rep := g.s.pendingAdmin(request{Op: "op.resolve", Args: json.RawMessage(`{"id":"` + d.ID + `","outcome":"executed"}`)}, "boxadmin:admin"); rep["ok"] != true {
		t.Fatalf("op.resolve: %v", rep)
	}
	if rep := g.op("gh.pr.comment", args); rep["ok"] != true || rep["opId"] != d.ID {
		t.Fatalf("the resubmission once op.resolve settled it: %v", rep)
	}
}

// record is the chain line of id's record of type typ, or "".
func (g *gitRig) record(typ, id string) string {
	for _, l := range strings.Split(g.chain(), "\n") {
		if strings.Contains(l, `"type":"`+typ+`"`) && strings.Contains(l, `"opId":"`+id+`"`) {
			return l
		}
	}
	return ""
}

// §5.2 recovery (F1.24, #362): rootd crashes right after auditd ACKs a RESULT, before the row's final state. The
// restart takes the state from auditd's RESULT, and the row keeps what the effect returned: an executed PR's number
// and URL, which a resubmission's result comes from, and a failed write's code, which a resubmission gets back.
func TestGitRecoveryKeepsOutcome(t *testing.T) {
	g := newGitRig(t)
	var crash sync.Map // op ids whose RESULT ACK rootd does not live past
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error {
		err := ack(r)
		if r["type"] == "RESULT" && err == nil {
			if _, ok := crash.LoadAndDelete(r["opId"]); ok {
				runtime.Goexit() // the crash: nothing after the ACK runs
			}
		}
		return err
	}
	approveCrashing := func(id string) {
		crash.Store(id, true)
		// the execution runs after the reply (#24), and the crash ends it at its RESULT's ACK
		if rep := g.s.pendingAdmin(request{Op: "pending.approve", ID: id, Sig: g.sign(t, g.key, id, approval.Namespace)}, ""); rep["state"] != "approved" {
			t.Fatalf("approve %s: %v", id, rep)
		}
		g.wait() // the execution holds the drain's request lock until it ends, by the crash too
		var st string
		if g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st); st != "executing" || g.record("RESULT", id) == "" {
			t.Fatalf("%s at the crash: %s, RESULT %q", id, st, g.record("RESULT", id))
		}
	}
	pr := map[string]any{"remote": "origin", "head": "refs/heads/agent/claude/x", "base": "main", "title": "t", "body": "b"}
	// executed, then the restart's first pass finds the RESULT
	d := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr))
	approveCrashing(d.ID)
	g.s.reconcileStart()
	var st string
	var res sql.NullString
	g.s.db.QueryRow(`SELECT state, result FROM pending WHERE id=?`, d.ID).Scan(&st, &res)
	if st != "executed" || !strings.Contains(res.String, `"number":7`) || !strings.Contains(res.String, `"url":"https://github.com/acme/app/pull/7"`) {
		t.Errorf("after the restart: %s, result %q", st, res.String)
	}
	if r := g.op("gh.pr.create", pr); r["ok"] != true || jsonOf(r["result"]) != `{"headOid":"`+oidA+`","remote":"origin"}` {
		t.Errorf("the resubmission after the restart: %v", r)
	}
	// failed: recovery's inspection of the executing row finds the RESULT (an approve of it is approval_stale, #350)
	g.task, _ = g.startTask(t)
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "exec" {
			return map[string]any{"ok": false, "what": "pr_exists", "detail": "POST: 422 github-text"}, nil
		}
		return g.fakeGit(m)
	}
	d = denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr))
	approveCrashing(d.ID)
	if ap := g.approve(t, d.ID); ap["reason"] != "approval_stale" {
		t.Errorf("approve of the executing row: %v", ap)
	}
	if rep := g.s.reconcileRow(d.ID); rep["state"] != "failed" {
		t.Errorf("the inspection of the executing row: %v", rep)
	}
	var reason sql.NullString
	g.s.db.QueryRow(`SELECT reason FROM pending WHERE id=?`, d.ID).Scan(&reason)
	if again := denialOf(t, "gh.pr.create", pr, g.op("gh.pr.create", pr)); reason.String != "REMOTE_REJECTED:pr_exists" ||
		again.Code != "REMOTE_REJECTED" || again.What != "pr_exists" || again.By != "floor" {
		t.Errorf("after recovery: reason %q, the resubmission %s", reason.String, again.JSON())
	}
	for i := 0; i < 100 && !strings.Contains(g.chain(), `"type":"DENY"`); i++ {
		time.Sleep(20 * time.Millisecond) // the failure's DENY record goes out on its own goroutine
	}
}

// R53 (#222), F2.37: a failed UPDATE (SQLITE_FULL, an I/O error) gives database/sql a nil Result and the error.
// pending.deny, approve and the execution claim answer an error, rootd does not panic, and nothing runs: the row
// stays approved after a failed claim, a second approve is approval_stale (#350), and the runner's next claim runs it
// once.
func TestGitFailedUpdate(t *testing.T) {
	g := newGitRig(t)
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	d := denialOf(t, "repo.push", push, g.op("repo.push", push))
	call := func(what, op string) (rep reply) {
		t.Helper()
		defer func() {
			if p := recover(); p != nil {
				t.Errorf("%s with a failing UPDATE: panic: %v", what, p)
				rep = reply{"panic": p}
			}
		}()
		if op == "pending.approve" {
			return g.approve(t, d.ID)
		}
		return g.s.pendingAdmin(request{Op: op, ID: d.ID}, "boxadmin:admin")
	}
	state := func() (st string) {
		g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, d.ID).Scan(&st)
		return st
	}
	trigger := func(when string) {
		g.s.db.Exec(`DROP TRIGGER IF EXISTS full`)
		if when != "" {
			if _, err := g.s.db.Exec(`CREATE TRIGGER full BEFORE UPDATE ON pending ` + when + ` BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`); err != nil {
				t.Fatal(err)
			}
		}
	}
	trigger("FOR EACH ROW")
	for _, op := range []string{"pending.deny", "pending.approve"} {
		if rep := call(op, op); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "disk is full") || state() != "pending" {
			t.Errorf("%s: %v, row %s", op, rep, state())
		}
	}
	trigger("WHEN NEW.state = 'executing'") // only the claim fails
	if rep := call("the execution claim", "pending.approve"); rep["ok"] != false || !strings.Contains(fmt.Sprint(rep["error"]), "disk is full") ||
		state() != "approved" || g.execs() != 0 {
		t.Errorf("the claim: %v, row %s, %d execs", rep, state(), g.execs())
	}
	trigger("")
	if ap := g.approve(t, d.ID); ap["reason"] != "approval_stale" || state() != "approved" || g.execs() != 0 {
		t.Errorf("approve once the disk has room: %v, row %s, %d execs", ap, state(), g.execs())
	}
	if rep := g.s.execute(d.ID); rep["state"] != "executed" || g.execs() != 1 {
		t.Errorf("the runner's claim once the disk has room: %v, %d execs", rep, g.execs())
	}
}

// An INTENT auditd doesn't ACK at execution (§5.2, F1.21 and F1.26, #362). NACKed, or never received: nothing ran, and
// the row ends refused AUDIT_UNAVAILABLE. ACK lost: auditd holds the INTENT, so rootd closes it with RESULT failed
// AUDIT_UNAVAILABLE and ends the row refused. ACK lost and that RESULT not ACKed either: the row stays executing, and
// recovery settles it by inspection, never by running it. A submit whose taint.get fails makes no row.
func TestGitIntentNotAcked(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	var mu sync.Mutex
	mode := ""
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error {
		mu.Lock()
		m := mode
		mu.Unlock()
		switch {
		case r["type"] == "INTENT" && m == "nack":
			return &auditNACK{code: audit.CodeDiskFull, detail: ""}
		case r["type"] == "INTENT" && m == "gone":
			return errors.New("dial unix /run/agentbox-audit/rootd.sock: connect: connection refused")
		case r["type"] == "INTENT" && (m == "lost" || m == "lost, down"):
			if err := ack(r); err != nil {
				t.Errorf("INTENT: %v", err)
			}
			return errors.New("no ACK: EOF")
		case r["type"] == "RESULT" && m == "lost, down":
			return errors.New("dial unix /run/agentbox-audit/rootd.sock: connect: connection refused")
		}
		return ack(r)
	}
	set := func(m string) { mu.Lock(); mode = m; mu.Unlock() }
	ask := func(ref string) string {
		push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/" + ref, "oid": oidA}
		return denialOf(t, "repo.push", push, g.op("repo.push", push)).ID
	}
	row := func(id string) (st, reason string) {
		var r sql.NullString
		g.s.db.QueryRow(`SELECT state, reason FROM pending WHERE id=?`, id).Scan(&st, &r)
		return st, r.String
	}
	for _, c := range []struct{ mode, result string }{{"nack", ""}, {"gone", ""}, {"lost", "failed"}} {
		id := ask(c.mode)
		set(c.mode)
		ap := g.approve(t, id)
		set("")
		st, reason := row(id)
		intent, status, err := g.s.opState(id)
		if ap["state"] != "refused" || ap["reason"] != "AUDIT_UNAVAILABLE" || st != "refused" || reason != "AUDIT_UNAVAILABLE" || g.execs() != 0 ||
			err != nil || intent != (c.mode == "lost") || status != c.result {
			t.Errorf("%s: %v, row %s %s, %d execs, op.get %v %q %v", c.mode, ap, st, reason, g.execs(), intent, status, err)
		}
		if c.result != "" && !strings.Contains(g.record("RESULT", id), `"errorCode":"AUDIT_UNAVAILABLE"`) {
			t.Errorf("%s: RESULT %q", c.mode, g.record("RESULT", id))
		}
	}
	id := ask("down")
	set("lost, down")
	ap := g.approve(t, id)
	set("")
	if st, _ := row(id); ap["ok"] != false || ap["state"] != "executing" || st != "executing" || g.execs() != 0 {
		t.Fatalf("an INTENT and its RESULT not ACKed: %v, row %s, %d execs", ap, st, g.execs())
	}
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "reconcile" {
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}
	g.s.reconcileStart()
	g.s.sweep()
	if st, _ := row(id); st != "indeterminate" || g.execs() != 0 || !strings.Contains(g.record("RESULT", id), `"status":"indeterminate"`) {
		t.Errorf("recovery: row %s, %d execs, RESULT %q", st, g.execs(), g.record("RESULT", id))
	}
	// submit: with taint.get failing, AUDIT_UNAVAILABLE, and no row, ask or alert
	var rows, used int
	count := func() {
		g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&rows)
		g.s.db.QueryRow(`SELECT asks_used FROM task_registry WHERE task=?`, g.task).Scan(&used)
	}
	count()
	r0, u0, a0 := rows, used, len(g.alerts)
	q := g.s.tasks.query
	g.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd down") }
	c := map[string]any{"remote": "origin", "number": 1, "body": "z"}
	d := denialOf(t, "gh.pr.comment", c, g.op("gh.pr.comment", c))
	g.s.tasks.query = q
	count()
	if d.Code != "AUDIT_UNAVAILABLE" || rows != r0 || used != u0 || len(g.alerts) != a0 {
		t.Errorf("submit with taint.get failing: %s, %d rows (was %d), %d asks used (was %d), %d alerts (was %d)", d.JSON(), rows, r0, used, u0, len(g.alerts), a0)
	}
}

// canary.hit (#105, F1.18, #362): rootd answers ok only once auditd ACKed the task's TAINT, and its alert says tainted
// only then. keys forgets a hit rootd did not record, so its next request with the canary taints the task.
func TestKeysCanaryHitNotAcked(t *testing.T) {
	g := newGitRig(t)
	var down atomic.Bool
	down.Store(true)
	ack := g.s.audit
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "TAINT" && down.Load() {
			return &auditNACK{code: audit.CodeUnavailable, detail: "taint.db: disk I/O error"}
		}
		return ack(r)
	}
	tainted := func() bool {
		tt, _, err := g.s.effectiveTaint(g.task)
		return err == nil && tt
	}
	if r := g.s.handle("resolve-keys", peer{}, request{Op: "canary.hit", Task: g.task}); r["ok"] != false || r["reason"] != "unavailable" || tainted() {
		t.Errorf("canary.hit, its TAINT NACKed: %v, tainted %v", r, tainted())
	}
	if len(g.alerts) != 1 || strings.Contains(g.alerts[0], "the task is tainted") || !strings.Contains(g.alerts[0], "not tainted") {
		t.Errorf("alerts %v", g.alerts)
	}
	down.Store(false)
	if r := g.s.handle("resolve-keys", peer{}, request{Op: "canary.hit", Task: g.task}); r["ok"] != true || !tainted() {
		t.Errorf("canary.hit with auditd back: %v, tainted %v", r, tainted())
	}
	if len(g.alerts) != 2 || !strings.Contains(g.alerts[1], "the task is tainted") {
		t.Errorf("alerts %v", g.alerts)
	}
	for i := 0; i < 100 && strings.Count(g.chain(), `"reason":"exfil_canary"`) < 2; i++ {
		time.Sleep(20 * time.Millisecond) // the ALERT records go out on their own goroutines
	}
}

// F3.13 (#362): a task can't fill the alert outbox with the alerts its own pushes raise. A push with credential
// patterns and a canary hit each alert at most once an hour per task, and the next alert counts the ones held back.
// Audit counts them as §9 counts denials, so while their minute runs each has one record (#395), and the task is
// tainted. The outbox keeps its last rows for canary and firewall alerts, so a canary alert still queues once other
// alerts filled the rest.
func TestTaskAlertsThrottled(t *testing.T) {
	g := newGitRig(t)
	g.s.cfg.Alert = func(title, msg string) error { return QueueAlert(g.s.db, title, msg) } // Run's outbox, with ntfy down
	push := request{Task: g.task, Repo: "claude/app", Refs: []string{"refs/heads/agent/claude/x"}, Secrets: []string{"aws-access-token"}}
	for i := 0; i < 300; i++ {
		if r := g.s.pushReport(push); r["ok"] != true {
			t.Fatalf("push %d: %v", i, r)
		}
	}
	for i := 0; i < 50; i++ {
		if r := g.s.canaryHit(g.task, "repo.push"); r["ok"] != true {
			t.Fatalf("canary hit %d: %v", i, r)
		}
	}
	q := queued(t, g.s.db)
	if tainted, _, _ := g.s.effectiveTaint(g.task); len(q) != 2 || !strings.Contains(q[0], "credential patterns (aws-access-token)") ||
		!strings.Contains(q[1], "agentbox: canary, task "+g.task) || !tainted {
		t.Fatalf("300 pushes and 50 canary hits: tainted %v, %d queued: %.300q", tainted, len(q), q)
	}
	// an hour later, the next of each goes out, with the count of the ones held back
	g.s.db.Exec(`UPDATE task_alerts SET sent_at=sent_at-3600000`)
	g.s.pushReport(push)
	g.s.canaryHit(g.task, "repo.push")
	if q = queued(t, g.s.db); len(q) != 4 || !strings.Contains(q[2], "(299 more since the last alert)") || !strings.Contains(q[3], "(49 more since the last alert)") {
		t.Fatalf("an hour later: %q", q)
	}
	count := func() (int, int) {
		return strings.Count(g.chain(), `"reason":"push_secret"`), strings.Count(g.chain(), `"reason":"exfil_canary"`)
	}
	for i := 0; i < 250; i++ {
		if n, m := count(); n == 1 && m == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond) // the ALERT records go out on the coalescer's goroutine
	}
	if n, m := count(); n != 1 || m != 1 {
		t.Fatalf("ALERT records: %d push_secret, %d exfil_canary", n, m)
	}
	// other alerts fill the outbox up to its reserve: another task's canary alert still queues
	for QueueAlert(g.s.db, "agentbox: ask from claude", "x") == nil {
	}
	other, _ := g.startTask(t)
	n := len(queued(t, g.s.db))
	g.s.canaryHit(other, "gh.pr.comment")
	if q := queued(t, g.s.db); len(q) != n+1 || !strings.Contains(q[n], "agentbox: canary, task "+other) {
		t.Fatalf("a canary alert with the outbox full of others: %d queued, then %d", n, len(q))
	}
	for i := 0; i < 50 && strings.Count(g.chain(), `"reason":"exfil_canary"`) < 2; i++ {
		time.Sleep(20 * time.Millisecond)
	}
}

// #395: a task that repeats a canary hit or a push with credential patterns writes a bounded number of audit records.
// Its first canary TAINT is the only one: taint.clear refuses task subjects, so a repeat adds nothing. Its ALERTs follow
// §9's DENY rule: one record per (task, reason, op or rules) a minute, whose repeats only count, and the task's stop
// sends each window's count. The task is tainted. #770: so is the ref it pushed to, by one TAINT record, and another
// tainted task's push to it adds none; once a taint.clear clears the ref, the next push taints it again, with a record.
func TestTaskAlertRecordsBounded(t *testing.T) {
	g := newGitRig(t)
	push := request{Task: g.task, Repo: "claude/app", Refs: []string{"refs/heads/agent/claude/x"}, Secrets: []string{"aws-access-token"}}
	for i := range 1000 {
		if r := g.s.canaryHit(g.task, "repo.push"); r["ok"] != true {
			t.Fatalf("canary hit %d: %v", i, r)
		}
		if r := g.s.pushReport(push); r["ok"] != true {
			t.Fatalf("push %d: %v", i, r)
		}
	}
	if tainted, _, err := g.s.effectiveTaint(g.task); !tainted || err != nil {
		t.Fatalf("after 1,000 canary hits: tainted %v %v", tainted, err)
	}
	g.s.denyTask.Flush(g.task)         // the task's stop
	g.records("ALERT", 4)              // each first record, and each count the stop sends
	time.Sleep(200 * time.Millisecond) // any record still on its way
	alerts := g.records("ALERT", 0)
	const ref = "ref:claude/app:refs/heads/agent/claude/x"
	refTaint := func() (row struct {
		Tainted bool
		Epoch   int64
	}) {
		t.Helper()
		g.s.audit(map[string]any{"type": "SUBJECT_ADD", "task": "task:reader", "subject": ref}) // so taint.get of it shows the ref
		rep, err := g.s.tasks.query(map[string]any{"type": "taint.get", "holder": "task:reader"})
		if err != nil || rep.View == nil {
			t.Fatalf("taint.get: %+v %v", rep, err)
		}
		for _, x := range rep.View.Subjects {
			if x.Subject == ref {
				row.Tainted, row.Epoch = x.Tainted, x.Epoch
			}
		}
		return row
	}
	taints := func(subject string) (n int) {
		for _, r := range g.records("TAINT", 1) {
			if r["subject"] == subject {
				n++
			}
		}
		return n
	}
	if n, r := taints(ref), refTaint(); n != 1 || !r.Tainted || r.Epoch != 1 {
		t.Fatalf("1,000 pushes to one ref: %d TAINTs of it, and it is %+v", n, r)
	}
	other, _ := g.startTask(t)
	g.s.canaryHit(other, "repo.push")
	if r := g.s.pushReport(request{Task: other, Repo: "claude/app", Refs: push.Refs}); r["ok"] != true || r["tainted"] != true || taints(ref) != 1 {
		t.Fatalf("another tainted task's push to it: %v, %d TAINTs of it", r, taints(ref))
	}
	id, sum := ids.New(ids.Pending), strings.Repeat("0", 64)
	for _, r := range []map[string]any{{"type": "INTENT", "opId": id, "name": "taint.clear", "origin": "admin", "signer": "boxadmin:ssh",
		"args": map[string]any{"subject": ref, "contentId": oidA}, "taintEpochs": map[string]any{ref: 1}, "h": sum, "sig": map[string]any{"kind": "ssh", "armored": "x"},
		"bound": map[string]any{"epoch": 1, "base": "", "treeDigest": "", "controlPaths": 0, "controlDigest": "", "added": 0, "changed": 0, "deleted": 0,
			"notShown": 0, "gitMoves": 0, "commits": 0, "report": "", "highRisk": 0, "mismatch": 0, "diff": map[string]any{"sha256": sum, "len": 0}}},
		{"type": "RESULT", "opId": id, "status": "executed"}} {
		if err := g.s.audit(r); err != nil {
			t.Fatal(err)
		}
	}
	if r := refTaint(); r.Tainted {
		t.Fatalf("the ref after its clear: %+v", r)
	}
	if r := g.s.pushReport(push); r["ok"] != true || taints(ref) != 2 || !refTaint().Tainted || refTaint().Epoch != 3 {
		t.Fatalf("a push after the clear: %v, %d TAINTs of the ref, and it is %+v", r, taints(ref), refTaint())
	}
	count := map[string]float64{}
	for _, r := range alerts {
		n, _ := r["count"].(float64)
		count[r["reason"].(string)] = max(count[r["reason"].(string)], n)
	}
	if n := taints("task:" + g.task); n != 1 || len(alerts) != 4 || count["exfil_canary"] != 1000 || count["push_secret"] != 1000 {
		t.Fatalf("1,000 canary hits and 1,000 pushes with credential patterns: %d task TAINTs, %d ALERTs (counts %v)", n, len(alerts), count)
	}
}

// F3.16 (#362): a reconcile whose listing GitHub refuses for good (a 404, a 410, a revoked token's 401: not_found or
// other) is a try that found nothing. Two make the row indeterminate, and the gh.* write's re-offer is refused at its
// re-check, with nothing run.
func TestGitReconcileRefused(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	refuse, gone := "", "" // the what GitHub refuses the reconcile listing with, and the repo at the re-check
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch {
		case m["call"] == "exec":
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 502 Bad Gateway"}, nil
		case m["call"] == "reconcile":
			return map[string]any{"ok": false, "what": refuse, "detail": "GET /repos/acme/app/issues/7/comments: refused"}, nil
		case m["call"] == "remote.lookup" && gone != "":
			return map[string]any{"ok": false, "what": gone, "detail": "GET /repos/acme/app: refused"}, nil
		}
		return g.fakeGit(m)
	}
	for i, w := range []string{"not_found", "other"} {
		args := map[string]any{"remote": "origin", "number": 1 + i, "body": "hi"}
		id := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
		refuse = w
		ap := g.approve(t, id)
		var st, re string
		g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st)
		if ap["state"] != "indeterminate" || st != "indeterminate" {
			t.Fatalf("%s: a listing refused for good: %v, row %s", w, ap, st)
		}
		if err := g.s.db.QueryRow(`SELECT id FROM pending WHERE task=? AND state='pending' AND bound LIKE ?`, g.task, `%"marker":"`+id+`"%`).Scan(&re); err != nil {
			t.Fatalf("%s: no re-offer: %v", w, err)
		}
		gone = w
		runs := g.execs()
		if ap := g.approve(t, re); ap["state"] != "refused" ||
			ap["reason"] != "REMOTE_REJECTED:"+w || g.execs() != runs {
			t.Errorf("%s: approving the re-offer: %v, %d execs (was %d)", w, ap, g.execs(), runs)
		}
		gone = ""
	}
}

// #526: a repo.push whose exec reply was lost, and whose reconcile look can't reach GitHub (agentbox-git answers
// unreachable for a 5xx or a killed ls-remote), stays executing for a later look, and is never counted as not found.
// The next look that finds the push ends it executed, with the effect run once.
func TestGitReconcilePushUnreachable(t *testing.T) {
	g := newGitRig(t)
	look := map[string]any{"ok": false, "what": "unreachable", "detail": "git ls-remote: The requested URL returned error: 502"}
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec":
			return nil, errors.New("connection reset by peer") // the reply never came back
		case "reconcile":
			if look != nil {
				return look, nil
			}
			return map[string]any{"ok": true, "found": true, "outputs": map[string]any{"remote": "origin", "oid": oidA}}, nil
		}
		return g.fakeGit(m)
	}
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	id := denialOf(t, "repo.push", push, g.op("repo.push", push)).ID
	state := func() (st string) {
		g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st)
		return st
	}
	// its error names what and detail, no <nil> for the error a refusal doesn't set (#546)
	if ap := g.approve(t, id); ap["state"] != "executing" || ap["retry"] != true || state() != "executing" ||
		ap["error"] != "agentbox-git: unreachable git ls-remote: The requested URL returned error: 502" {
		t.Fatalf("a look that can't reach GitHub: %v, row %s", ap, state())
	}
	look = nil
	if rep := g.s.reconcileRow(id); rep["state"] != "executed" || state() != "executed" || g.execs() != 1 {
		t.Fatalf("a look that finds the push: %v, row %s, %d execs", rep, state(), g.execs())
	}
}

// F2.12 (#366): rootd lost an exec's reply, and agentbox-git kept the outcome the effect ended with. reconcile answers
// it with done, and rootd records it as that reply: a refusal ends the row failed with its code, an effect that ran
// ends it executed with its outputs. Neither is indeterminate or re-offered, and nothing runs twice.
func TestGitReconcileKeptOutcome(t *testing.T) {
	g := newGitRig(t)
	for i, c := range []struct {
		kept          map[string]any
		state, reason string
	}{
		{map[string]any{"ok": false, "done": true, "what": "ruleset", "detail": "git push: GH013 github-text"}, "failed", "REMOTE_REJECTED:ruleset"},
		{map[string]any{"ok": false, "done": true, "failed": true, "detail": "git update-ref: lock"}, "failed", "EFFECT_FAILED"},
		{map[string]any{"ok": true, "done": true, "outputs": map[string]any{"remote": "origin", "oid": oidA}}, "executed", ""},
	} {
		push := map[string]any{"remote": "origin", "ref": fmt.Sprintf("refs/heads/agent/claude/k%d", i), "oid": oidA}
		d := denialOf(t, "repo.push", push, g.op("repo.push", push))
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			switch m["call"] {
			case "exec":
				return nil, errors.New("connection reset by peer") // the reply never came back
			case "reconcile":
				return c.kept, nil
			}
			return g.fakeGit(m)
		}
		runs := g.execs()
		ap := g.approve(t, d.ID)
		var st string
		var reason sql.NullString
		g.s.db.QueryRow(`SELECT state, reason FROM pending WHERE id=?`, d.ID).Scan(&st, &reason)
		if ap["state"] != c.state || st != c.state || reason.String != c.reason || g.execs() != runs+1 {
			t.Errorf("%v: %v, row %s %q, %d execs (was %d)", c.kept, ap, st, reason.String, g.execs(), runs)
		}
		if l := g.record("RESULT", d.ID); !strings.Contains(l, `"status":"`+c.state+`"`) {
			t.Errorf("%v: RESULT %s", c.kept, l)
		}
		var n int
		g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=? AND state='pending'`, g.task).Scan(&n)
		if n != 0 {
			t.Errorf("%v: %d re-offers", c.kept, n)
		}
	}
	if strings.Contains(g.chain(), `"status":"indeterminate"`) {
		t.Errorf("the chain: %s", g.chain())
	}
}

// F3.16 (#362), #351: a reconcile listing that can't reach GitHub or is rate limited, or one whose answer agentbox-git
// couldn't read, leaves the row executing for a later try. Each sweep tries every executing row once, so a row that
// keeps failing holds up no other, and no sweep gives up on it: a broker that stays down holds the row until a sweep
// settles it.
func TestGitReconcileBrokersPasses(t *testing.T) {
	g := newGitRig(t)
	refuse := map[string]map[string]any{} // pending id: the reply its reconcile listing gets; none: found
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec":
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 502 Bad Gateway"}, nil
		case "reconcile":
			g.mu.Lock()
			rep := refuse[str(m, "id")]
			g.mu.Unlock()
			if rep != nil {
				return rep, nil
			}
		}
		return g.fakeGit(m)
	}
	state := func(id string) (st string) {
		g.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, id).Scan(&st)
		return st
	}
	var stuck []string
	for i, rep := range []map[string]any{{"what": "unreachable"}, {"what": "rate_limited"}, {"what": "other", "unknown": true}} {
		time.Sleep(5 * time.Millisecond) // created_at orders the rows the sweep takes
		args := map[string]any{"remote": "origin", "number": 1 + i, "body": "hi"}
		id := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
		rep["ok"], rep["detail"] = false, "GET /repos/acme/app/issues/7/comments: no listing"
		g.mu.Lock()
		refuse[id] = rep
		g.mu.Unlock()
		if ap := g.approve(t, id); ap["state"] != "executing" || ap["retry"] != true ||
			state(id) != "executing" {
			t.Fatalf("%v: %v, row %s", rep, ap, state(id))
		}
		stuck = append(stuck, id)
	}
	// at the next start GitHub finds the second write, while the first one's listing keeps failing
	g.mu.Lock()
	delete(refuse, stuck[1])
	mark := len(g.calls)
	g.mu.Unlock()
	g.s.reconcileStart() // each row has an INTENT and no RESULT: the sweep's
	for i := 0; i < 100; i++ {
		g.s.sweep()
	}
	g.mu.Lock()
	var order []string
	for _, c := range g.calls[mark:] {
		if c["call"] == "reconcile" {
			order = append(order, str(c, "id"))
		}
	}
	g.mu.Unlock()
	tries := 0
	for _, id := range order {
		if id == stuck[0] {
			tries++
		}
	}
	if state(stuck[1]) != "executed" || state(stuck[0]) != "executing" || state(stuck[2]) != "executing" || tries != 100 || slices.Index(order, stuck[1]) != 1 {
		t.Errorf("100 sweeps: rows %s %s %s, %d tries of the first failing row, the found one tried at %d of %d",
			state(stuck[0]), state(stuck[1]), state(stuck[2]), tries, slices.Index(order, stuck[1]), len(order))
	}
	// the broker answers again: the next sweep settles the rows it held
	g.mu.Lock()
	clear(refuse)
	g.mu.Unlock()
	g.s.sweep()
	if state(stuck[0]) != "executed" || state(stuck[2]) != "executed" || g.execs() != 3 {
		t.Errorf("the sweep once the broker answers: rows %s %s, %d execs", state(stuck[0]), state(stuck[2]), g.execs())
	}
}

// #528: rootd-admin.sock queues an approve across a restart, and rootd serves it once its accept loops run, before
// READY=1. Its execute claims the row and waits in the re-check for agentbox-git, which starts after rootd. The
// sweep's reconcile of a row in flight answers "running now". So the row stays executing, a resubmission gets the same
// ask back, and the effect runs once.
func TestGitReconcileSparesRunning(t *testing.T) {
	g := newGitRig(t)
	args := map[string]any{"remote": "origin", "number": 7, "body": "hello"}
	id := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)).ID
	g.s.reconcileStart() // at start, before the accept loops: the ask is still pending
	in, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "remote.lookup" {
			once.Do(func() { close(in) })
			<-release
		}
		return g.fakeGit(m)
	}
	done := make(chan reply, 1)
	go func() { done <- g.approve(t, id) }()
	select {
	case <-in:
	case <-time.After(10 * time.Second):
		t.Fatal("the approve never reached its re-check")
	}
	g.s.sweep()
	rep := g.s.reconcileRow(id) // as recovery's inspection of the executing row does
	var st string
	var reason sql.NullString
	g.s.db.QueryRow(`SELECT state, reason FROM pending WHERE id=?`, id).Scan(&st, &reason)
	if rep["error"] != "running now" || st != "executing" {
		t.Errorf("a reconcile while the execute runs: %v; the row %s %q", rep, st, reason.String)
	}
	if again := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args)); again.ID != id {
		t.Errorf("a resubmission while it runs: %s, want the ask %s back", again.JSON(), id)
	}
	close(release)
	ap := <-done
	g.s.db.QueryRow(`SELECT state, reason FROM pending WHERE id=?`, id).Scan(&st, &reason)
	if ap["state"] != "executed" || st != "executed" || reason.Valid || g.execs() != 1 {
		t.Fatalf("the approve: %v; the row %s %q; %d execs", ap, st, reason.String, g.execs())
	}
}

// F3.29 (#362): the re-offer of an indeterminate gh.* write binds the task's taint epochs as they are at the
// re-offer. The task was tainted after the first bind (one proxy CONNECT does it), so a re-offer with the first
// bind's epochs would be refused STALE{taint_moved} at its INTENT. This one runs.
func TestGitReofferFreshEpochs(t *testing.T) {
	g := newGitRig(t)
	args := map[string]any{"remote": "origin", "number": 7, "body": "hello"}
	d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		switch m["call"] {
		case "exec": // the task is tainted while its POST is in flight, and GitHub's answer doesn't settle the POST
			if err := g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "connect:example.com:443"}); err != nil {
				t.Errorf("TAINT: %v", err)
			}
			return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 504 Gateway Timeout"}, nil
		case "reconcile":
			return map[string]any{"ok": true, "found": false}, nil
		}
		return g.fakeGit(m)
	}
	if ap := g.approve(t, d.ID); ap["state"] != "indeterminate" {
		t.Fatalf("approve: %v", ap)
	}
	var re string
	if err := g.s.db.QueryRow(`SELECT id FROM pending WHERE task=? AND state='pending'`, g.task).Scan(&re); err != nil {
		t.Fatalf("no re-offer: %v", err)
	}
	g.gitFn = g.fakeGit
	if ap := g.approve(t, re); ap["state"] != "executed" || g.execs() != 2 {
		t.Fatalf("approving the re-offer: %v, %d execs", ap, g.execs())
	}
}

// F3.38 (#362): a gh.* write that ends indeterminate after its task ended other than completed is not re-offered,
// since such a task keeps no ask (§4.2 step 6). One whose task completed is re-offered. Either way its move raises one
// alert that names agentbox op resolve (#351), and only the re-offered one names agentbox approve. And the execution
// re-check refuses an approved write of a task that ended other than completed, with TASK_ENDED and no run. rootd's
// own Cedar pass decides a re-offer as it does a re-pend: a custom forbid on a tainted comment, with the task tainted
// while its POST ran, and a set that forbids every comment, stored while it ran, each leave no re-offer; a set that
// forbids neither, stored then, is the one the re-offer binds, and it runs once approved.
func TestGitReofferEndedTask(t *testing.T) {
	g := newGitRig(t)
	args := map[string]any{"remote": "origin", "number": 7, "body": "hello"}
	for _, reason := range []string{"failed", "completed"} {
		g.task, _ = g.startTask(t)
		d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			switch m["call"] {
			case "exec": // the task ends while its POST is in flight, and GitHub's answer doesn't settle the POST
				if _, err := g.s.tasks.end(g.task, "claude", reason, false); err != nil {
					t.Errorf("end: %v", err)
				}
				return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 504 Gateway Timeout"}, nil
			case "reconcile":
				return map[string]any{"ok": true, "found": false}, nil
			}
			return g.fakeGit(m)
		}
		alerts := len(queued(t, g.s.db)) // the move queues its alert in its own transaction (#351)
		ap := g.approve(t, d.ID)
		var n int
		g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=? AND state='pending'`, g.task).Scan(&n)
		want := 0
		if reason == "completed" {
			want = 1
		}
		if q := queued(t, g.s.db); ap["state"] != "indeterminate" || n != want || len(q) != alerts+1 || !strings.Contains(q[alerts], "agentbox op resolve --id "+d.ID) ||
			strings.Contains(q[alerts], "agentbox approve") != (want == 1) {
			t.Errorf("the task ended %s: %v, %d re-offers, alerts %q", reason, ap, n, q[alerts:])
		}
	}
	noTainted := `@id("no-tainted-comment") forbid(principal, action == Agentbox::Action::"gh.pr.comment", resource) when { context.tainted };`
	for _, c := range []struct {
		name, before, during string
		taint, reoffer       bool
	}{{"a forbid on a tainted comment", noTainted, "", true, false},
		{"a set that forbids every comment, stored while the POST ran", "", `@id("no-comment") forbid(principal, action == Agentbox::Action::"gh.pr.comment", resource);`, false, false},
		{"a set that forbids neither, stored while the POST ran", "", testForbid, false, true}} {
		g.task, _ = g.startTask(t)
		g.s.policy.Store(mustLoad(t, c.before))
		d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
		g.gitFn = func(m map[string]any) (map[string]any, error) {
			switch m["call"] {
			case "exec":
				if c.taint {
					g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "connect:example.com:443"})
				}
				if c.during != "" {
					g.s.policy.Store(mustLoad(t, c.during))
				}
				return map[string]any{"ok": false, "unknown": true, "what": "unreachable", "detail": "POST: 504 Gateway Timeout"}, nil
			case "reconcile":
				return map[string]any{"ok": true, "found": false}, nil
			}
			return g.fakeGit(m)
		}
		alerts := len(queued(t, g.s.db))
		ap := g.approve(t, d.ID)
		g.gitFn = g.fakeGit
		next, q := g.nextOf(d.ID), queued(t, g.s.db)
		if ap["state"] != "indeterminate" || (next != "") != c.reoffer || len(q) != alerts+1 || !strings.Contains(q[alerts], "agentbox op resolve --id "+d.ID) {
			t.Errorf("%s: %v, re-offer %q, alerts %q", c.name, ap, next, q[alerts:])
			continue
		}
		if !c.reoffer {
			continue
		}
		runs := g.execs()
		if p := g.pOf(t, next); p.PolicyDigest != g.s.policyDigest() || p.PolicyDigest == mustLoad(t, "").Digest() {
			t.Errorf("%s: the re-offer binds %s, the set in force is %s", c.name, p.PolicyDigest, g.s.policyDigest())
		} else if ap := g.approve(t, next); ap["state"] != "executed" || g.execs() != runs+1 {
			t.Errorf("%s: the approved re-offer: %v, %d execs (was %d)", c.name, ap, g.execs(), runs)
		}
	}
	g.s.policy.Store(mustLoad(t, ""))

	g.task, _ = g.startTask(t)
	g.gitFn = g.fakeGit
	d := denialOf(t, "gh.pr.comment", args, g.op("gh.pr.comment", args))
	g.s.db.Exec(`UPDATE task_registry SET ended_at=?, end_reason='failed' WHERE task=?`, time.Now().UnixMilli(), g.task)
	runs := g.execs()
	if ap := g.approve(t, d.ID); ap["state"] != "refused" || ap["reason"] != "TASK_ENDED" || g.execs() != runs {
		t.Fatalf("approving an ask of a task that failed: %v, %d execs (was %d)", ap, g.execs(), runs)
	}
}

// F2.14 (#362): a task that ends while its ask is being bound gets TASK_ENDED. submit checks that the task is live
// inside the transaction that would insert the row, so no ask stays open for an ended task, and no alert asks a
// human to approve one.
func TestGitSubmitWhileTaskEnds(t *testing.T) {
	g := newGitRig(t)
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "repo.check" { // bind's lookup, before the transaction
			if _, err := g.s.tasks.end(g.task, "claude", "failed", false); err != nil {
				t.Errorf("end: %v", err)
			}
		}
		return g.fakeGit(m)
	}
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	d := denialOf(t, "repo.push", push, g.op("repo.push", push))
	var rows int
	g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=?`, g.task).Scan(&rows)
	if d.Code != "TASK_ENDED" || rows != 0 || len(g.alerts) != 0 {
		t.Fatalf("an ask bound while its task ended: %s, %d rows, alerts %q", d.JSON(), rows, g.alerts)
	}
}
