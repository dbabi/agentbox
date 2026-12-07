package rootd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/secrets"
)

// egressRig is the gitRig with the egress lists in a dir of its own, rootd's own accounts, a second agent ea, and a
// scanner whose hits and error each test sets, by agent.
type egressRig struct {
	*gitRig
	smu     sync.Mutex
	hits    map[string][]secrets.Hit
	scanErr error
}

func newEgressRig(t *testing.T) *egressRig {
	t.Helper()
	x := &egressRig{gitRig: newGitRig(t), hits: map[string][]secrets.Hit{}}
	dir := filepath.Join(x.dir, "egress")
	x.s.cfg.EgressDir = dir
	x.s.svc = &resolve.Service{DB: x.s.db, Dir: dir}
	x.s.tasks.cfg.Accounts = idsAccounts{x.s.db}
	x.s.tasks.cfg.SecretScan = func(a Account, _ []byte, _ []string) ([]secrets.Hit, int, error) {
		x.smu.Lock()
		defer x.smu.Unlock()
		return slices.Clone(x.hits[a.Name]), 0, x.scanErr
	}
	if _, err := accounts.Add(x.s.db, "ea", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	return x
}

// scan sets what the scanner finds in agent's workspace, and err for every scan.
func (x *egressRig) scan(agent string, err error, hits ...secrets.Hit) {
	x.smu.Lock()
	defer x.smu.Unlock()
	x.hits[agent], x.scanErr = hits, err
}

// write puts lines in name.list, as root's hand edit.
func (x *egressRig) write(t *testing.T, name string, lines ...string) {
	t.Helper()
	os.MkdirAll(x.s.cfg.EgressDir, 0o755)
	if err := os.WriteFile(filepath.Join(x.s.cfg.EgressDir, name+".list"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// listed is name.list's entries, as LoadLists reads them.
func (x *egressRig) listed(t *testing.T, name string) []string {
	t.Helper()
	l, err := resolve.LoadLists(x.s.cfg.EgressDir)
	if err != nil {
		t.Fatal(err)
	}
	es := l.Agent[name]
	if name == "common" {
		es = l.Common
	}
	var out []string
	for _, e := range es {
		out = append(out, e.String())
	}
	return out
}

// allow is the task's net.allow_domain of host and port, with reason.
func (x *egressRig) allow(host string, port any, reason string) reply {
	return x.op("net.allow_domain", map[string]any{"host": host, "port": port, "reason": reason})
}

// admin is a request on rootd-admin.sock, from root.
func (x *egressRig) admin(r request) reply { return x.s.admin(r, peer{}) }

func (x *egressRig) rows() int {
	var n int
	x.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&n)
	return n
}

// what is a reply's code{what}, or ok.
func what(rep reply) string {
	if d, ok := rep["denial"].(ops.Denial); ok {
		if d.What != "" {
			return d.Code + "{" + d.What + "}"
		}
		return d.Code
	}
	return "ok"
}

var (
	ghHit  = secrets.Hit{Path: "notes/creds.txt", Rule: "github-pat", Line: 2}
	ghHit2 = secrets.Hit{Path: "notes/more.txt", Rule: "github-pat", Line: 1}
)

// #359: net.allow_domain's binder, in order: a vendor host (any case, one trailing dot) before the parse, the parse
// before the lists, an entry on common.list or the caller's own list alreadyAllowed with no row, before the deputy host,
// which is HUMAN_ONLY on any port, and that before the workspace's last scan. No binder denial names a subject, and
// none, nor alreadyAllowed, makes a row or an INTENT. Otherwise P has the host in lowercase and binds the entry, the
// task's agent and its workspace's last hits for the host.
func TestEgressBind(t *testing.T) {
	x := newEgressRig(t)
	x.write(t, "common", "pypi.org:443")
	x.write(t, "claude", "registry.npmjs.org:443", "proxy.golang.org:443")
	x.write(t, "ea", "crates.io:443")
	before, chain := x.rows(), x.acts()
	for _, c := range []struct {
		host string
		port any
		want string
	}{
		{"API.Anthropic.com.", 0, "FLOOR_NEVER{vendor_host}"}, // the vendor host before the parse
		{"api.openai.com", 443, "FLOOR_NEVER{vendor_host}"},
		{"x.example.", 443, "INVALID_ARGS"}, // one trailing dot is trimmed for the vendor check only
		{"x_y.example", 443, "INVALID_ARGS"},
		{"x.example", 0, "INVALID_ARGS"},
		{"x.example", 65536, "INVALID_ARGS"},
		{"10.0.0.1", 443, "INVALID_ARGS"},
		{"Proxy.Golang.org.", 443, "INVALID_ARGS"}, // the parse before the deputy host
		{"PyPI.org", 443, "ok"},                    // common.list, in another case
		{"Registry.NPMjs.org", 443, "ok"},          // the caller's own list
		{"proxy.golang.org", 443, "ok"},            // a deputy host a human put on the caller's list
		{"Sum.Golang.org", 8443, "HUMAN_ONLY{deputy_host}"},
		{"proxy.golang.org", 80, "HUMAN_ONLY{deputy_host}"}, // on any port
		{"crates.io", 443, "NEEDS_SIGNATURE"},               // another agent's list is not the caller's
	} {
		rep := x.allow(c.host, c.port, "r")
		if got := what(rep); got != c.want {
			t.Errorf("%s:%v: %s, want %s", c.host, c.port, got, c.want)
			continue
		}
		switch c.want {
		case "ok":
			if len(rep) != 2 || jsonOf(rep["result"]) != `{"alreadyAllowed":true}` {
				t.Errorf("%s:%v already listed: %v", c.host, c.port, rep)
			}
		case "NEEDS_SIGNATURE":
		default:
			if d := denialOf(t, "net.allow_domain", map[string]any{"host": c.host, "port": c.port, "reason": "r"}, rep); d.Subject != nil {
				t.Errorf("%s:%v: a binder denial names a subject: %s", c.host, c.port, d.JSON())
			}
		}
	}
	if x.rows() != before+1 || x.acts() != chain {
		t.Fatalf("the refusals and alreadyAllowed made %d rows or wrote %s", x.rows()-before-1, strings.TrimPrefix(x.acts(), chain))
	}
	// the deputy host, and an entry already listed, before the workspace's last scan, whose row does not read
	x.s.db.Exec(`INSERT INTO secret_scan(workspace, agent, scanned_at, hits, acked, checked) VALUES('workspace:claude#1','claude',1,'{}','[]',0)`)
	for host, want := range map[string]string{"sum.golang.org": "HUMAN_ONLY{deputy_host}", "pypi.org": "ok", "new.example": "EFFECT_FAILED"} {
		if got := what(x.allow(host, 443, "r")); got != want {
			t.Errorf("%s with the scan row unread: %s, want %s", host, got, want)
		}
	}
	x.s.db.Exec(`DELETE FROM secret_scan`)
	// P: the args with the host in lowercase, the bound entry, agent and the last scan's hits for that host
	acct, _ := x.s.tasks.cfg.Accounts.Lookup("claude")
	x.scan("claude", nil, ghHit, secrets.Hit{Path: "k.pem", Rule: "private-key", Line: 1}, secrets.Hit{Path: "n.txt", Rule: "npm-access-token", Line: 1})
	if _, _, rep := x.s.tasks.rescan(acct, 3, true); rep != nil {
		t.Fatal(rep)
	}
	x.task = x.startTaskID(t)
	for host, n := range map[string]float64{"GitHub.com": 2, "New.Example": 1} { // the private key works against any host
		d := denialOf(t, "net.allow_domain", nil, x.allow(host, 443, "why"))
		p := x.pOf(t, d.ID)
		low := strings.ToLower(host)
		if d.Code != "NEEDS_SIGNATURE" || jsonOf(p.Args) != `{"host":"`+low+`","port":443,"reason":"why"}` ||
			jsonOf(p.Bound) != `{"agent":"claude","host":"`+low+`","port":443,"secrets":`+jsonOf(n)+`}` || p.Agent != "claude" {
			t.Errorf("%s: %s, P args %s bound %s", host, d.Code, jsonOf(p.Args), jsonOf(p.Bound))
		}
	}
}

// #359, #356: a quote prices net.allow_domain with its submit's own binder: an entry already listed is none, reason
// already_allowed, exact, as its submit's alreadyAllowed is; a deputy host and a host:port that doesn't parse are their
// codes; a new host asks signed, on the laptop. The binder reads the lists and rootd.db alone, so every item is exact,
// and the quote makes no row.
func TestEgressQuote(t *testing.T) {
	x := newEgressRig(t)
	x.write(t, "common", "pypi.org:443")
	r := x.quoted(t, x.task, []any{it("net.allow_domain", map[string]any{"host": "PyPI.org", "port": 443, "reason": "r"}),
		it("net.allow_domain", map[string]any{"host": "sum.golang.org", "port": 443, "reason": "r"}),
		it("net.allow_domain", map[string]any{"host": "x.example.", "port": 443, "reason": "r"}),
		it("net.allow_domain", map[string]any{"host": "new.example", "port": 443, "reason": "r"})})
	want := []ops.QuoteItem{{Cost: "none", Reason: "already_allowed", Exact: true}, {Cost: "deny", Reason: "HUMAN_ONLY", Exact: true},
		{Cost: "deny", Reason: "INVALID_ARGS", Exact: true}, {Cost: "ask_cli", Reason: "signed", Exact: true}}
	if !slices.Equal(r.Items, want) || x.rows() != 0 {
		t.Fatalf("quoted %+v, want %+v; %d rows", r.Items, want, x.rows())
	}
	// partial args: a left-out port or host passes, the list check is at its worst case, a given host is still checked
	r = x.quoted(t, x.task, []any{it("net.allow_domain", map[string]any{"host": "pypi.org", "reason": "r"}),
		it("net.allow_domain", map[string]any{"port": 443, "reason": "r"}), it("net.allow_domain", map[string]any{"host": "proxy.golang.org"}),
		it("net.allow_domain", map[string]any{"host": "x.example."})})
	want = []ops.QuoteItem{{Cost: "ask_cli", Reason: "signed"}, {Cost: "ask_cli", Reason: "signed"}, {Cost: "deny", Reason: "HUMAN_ONLY"},
		{Cost: "deny", Reason: "INVALID_ARGS"}}
	if !slices.Equal(r.Items, want) || x.rows() != 0 {
		t.Fatalf("partial args quoted %+v, want %+v; %d rows", r.Items, want, x.rows())
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"opId": "", "result": x.allow("pypi.org", 443, "r")["result"]}})
	if got := ops.SubmitCost("net.allow_domain", []byte(`{"host":"pypi.org","port":443,"reason":"r"}`), b); got != (ops.QuoteItem{Cost: "none", Reason: "already_allowed", Exact: true}) {
		t.Fatalf("the submit's cost %+v, the quote's %+v", got, r.Items[0])
	}
}

// #359: the match key leaves out reason and the credential count: a resubmission with either changed is the open ask;
// once a human denies it, a reworded reason is ASK_DENIED with the denied row's id; another port is a new ask. It is
// never a batch member.
func TestEgressMatchKey(t *testing.T) {
	x := newEgressRig(t)
	acct, _ := x.s.tasks.cfg.Accounts.Lookup("claude")
	x.scan("claude", nil, ghHit)
	if _, _, rep := x.s.tasks.rescan(acct, 1, true); rep != nil {
		t.Fatal(rep)
	}
	d := denialOf(t, "net.allow_domain", nil, x.allow("github.com", 443, "the docs"))
	x.scan("claude", nil, ghHit, ghHit2)
	x.s.tasks.rescan(acct, 2, true) // the last scan finds two now
	if again := x.allow("GitHub.com", 443, "another reason"); what(again) != "NEEDS_SIGNATURE" || again["denial"].(ops.Denial).ID != d.ID {
		t.Fatalf("a resubmission with another reason and count: %v", again)
	}
	if rep := x.s.pendingAdmin(request{Op: "pending.deny", ID: d.ID}, "boxadmin:admin"); rep["ok"] != true {
		t.Fatalf("pending deny: %v", rep)
	}
	if rep := x.allow("github.com", 443, "please"); what(rep) != "ASK_DENIED" || rep["denial"].(ops.Denial).Pending != d.ID {
		t.Fatalf("after a human denied it, reworded: %v", rep)
	}
	if rep := x.allow("github.com", 8443, "please"); what(rep) != "NEEDS_SIGNATURE" || rep["denial"].(ops.Denial).ID == d.ID {
		t.Fatalf("another port: %v", rep)
	}
	if o, _ := ops.Lookup("net.allow_domain"); len(o.Batch) != 0 || o.Channel() != "cli" {
		t.Fatalf("net.allow_domain batches %v or goes to %s", o.Batch, o.Channel())
	}
}

// #359: an ask signed by an approver lands on the agent's own list only, with an INTENT origin gate; a resubmission is
// alreadyAllowed with no row while the entry is listed, and once a human removes it, a new ask. The grant drops the
// agent's acks of credentials for the host, so its next task is refused until they are acked again.
func TestEgressAllowedUntilRemoval(t *testing.T) {
	x := newEgressRig(t)
	acct, _ := x.s.tasks.cfg.Accounts.Lookup("claude")
	x.scan("claude", nil, ghHit)
	if _, _, rep := x.s.tasks.rescan(acct, 1, true); rep != nil {
		t.Fatal(rep)
	}
	d := denialOf(t, "net.allow_domain", nil, x.allow("github.com", 443, "r"))
	if rep := x.approve(t, d.ID); rep["state"] != "executed" {
		t.Fatalf("approve: %v", rep)
	}
	in := x.record("INTENT", d.ID)
	if got := x.listed(t, "claude"); !slices.Equal(got, []string{"github.com:443"}) || len(x.listed(t, "common")) != 0 || len(x.listed(t, "ea")) != 0 ||
		!strings.Contains(in, `"origin":"gate"`) || !strings.Contains(in, `"signer":"boxadmin:ssh"`) {
		t.Fatalf("claude.list %v, common %v, ea %v; INTENT %s", got, x.listed(t, "common"), x.listed(t, "ea"), in)
	}
	if rep := x.s.tasks.secretGate(acct, 0); rep["reason"] != SecretsInWorkspace {
		t.Fatalf("the next task, on the ack from before the grant: %v", rep)
	}
	rows := x.rows()
	if rep := x.allow("github.com", 443, "again"); what(rep) != "ok" || x.rows() != rows {
		t.Fatalf("a resubmission while listed: %v, %d new rows", rep, x.rows()-rows)
	}
	if rep := x.admin(request{Op: "egress.remove", Agent: "claude", Host: "github.com", Port: 443}); rep["changed"] != true || len(x.listed(t, "claude")) != 0 {
		t.Fatalf("egress remove --agent claude: %v, listed %v", rep, x.listed(t, "claude"))
	}
	x.task = x.startTaskID(t)
	if rep := x.allow("github.com", 443, "again"); what(rep) != "NEEDS_SIGNATURE" || rep["denial"].(ops.Denial).ID == d.ID {
		t.Fatalf("after the removal: %v", rep)
	}
}

// #359: execute's re-check rescans what the list reaches: a count that moved since P is refused STALE{secrets_changed}
// before any INTENT, and a scan that fails, or the list's agent gone, EFFECT_FAILED; the list stays as it was. A new
// ask then binds the new count and runs. A grant for common.list scans every active agent's workspace.
func TestEgressRecheck(t *testing.T) {
	x := newEgressRig(t)
	acct, _ := x.s.tasks.cfg.Accounts.Lookup("claude")
	x.scan("claude", nil, ghHit)
	if _, _, rep := x.s.tasks.rescan(acct, 1, true); rep != nil {
		t.Fatal(rep)
	}
	d := denialOf(t, "net.allow_domain", nil, x.allow("github.com", 443, "r"))
	x.scan("claude", nil, ghHit, ghHit2) // a second token, planted before the signature
	if rep := x.approve(t, d.ID); rep["state"] != "refused" || rep["reason"] != "STALE:secrets_changed" || x.record("INTENT", d.ID) != "" ||
		len(x.listed(t, "claude")) != 0 {
		t.Fatalf("a count that moved: %v, listed %v", rep, x.listed(t, "claude"))
	}
	x.task = x.startTaskID(t)
	d = denialOf(t, "net.allow_domain", nil, x.allow("github.com", 443, "r"))
	if p := x.pOf(t, d.ID); p.Bound["secrets"] != json.Number("2") {
		t.Fatalf("the new ask binds %v", p.Bound["secrets"])
	}
	if rep := x.approve(t, d.ID); rep["state"] != "executed" || !slices.Equal(x.listed(t, "claude"), []string{"github.com:443"}) {
		t.Fatalf("the new ask, approved: %v", rep)
	}
	d = denialOf(t, "net.allow_domain", nil, x.allow("pypi.org", 443, "r"))
	x.scan("claude", errors.New("the walk failed"))
	if rep := x.approve(t, d.ID); rep["state"] != "refused" || rep["reason"] != "EFFECT_FAILED" || slices.Contains(x.listed(t, "claude"), "pypi.org:443") {
		t.Fatalf("a scan that failed: %v", rep)
	}
	x.scan("claude", nil)
	// a human's P for ea's list, then ea gone before the approval
	rep := x.admin(request{Op: "egress.allow", Agent: "ea", Host: "pypi.org", Port: 443})
	id, _ := rep["pending"].(string)
	if _, err := accounts.Retire(x.s.db, "ea", time.Now(), nil); err != nil || id == "" {
		t.Fatalf("egress allow --agent ea: %v; retire: %v", rep, err)
	}
	if rep := x.approve(t, id); rep["state"] != "refused" || rep["reason"] != "EFFECT_FAILED" || len(x.listed(t, "ea")) != 0 {
		t.Fatalf("an agent gone since P: %v", rep)
	}
	// common.list: every active agent's workspace, at P and at the re-check
	if _, err := accounts.Add(x.s.db, "eb", 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	x.scan("eb", nil, ghHit)
	if rep := x.admin(request{Op: "egress.allow", Host: "api.github.com", Port: 443}); rep["reason"] != SecretsInWorkspace ||
		!strings.Contains(rep["error"].(string), "a github-pat in eb's workspace (notes/creds.txt:2)") {
		t.Fatalf("a common grant with eb's token: %v", rep)
	}
	rep = x.admin(request{Op: "egress.allow", Host: "api.github.com", Port: 443, AckSecrets: 1})
	id, _ = rep["pending"].(string)
	if id == "" {
		t.Fatalf("a common grant acked: %v", rep)
	}
	if p := x.pOf(t, id); p.Bound["agent"] != "common" || p.Bound["secrets"] != json.Number("1") || p.Agent != "" {
		t.Fatalf("a common grant acked: %v, P bound %v", rep, p.Bound)
	}
	if rep := x.approve(t, id); rep["state"] != "executed" || !slices.Equal(x.listed(t, "common"), []string{"api.github.com:443"}) ||
		!strings.Contains(x.record("INTENT", id), `"origin":"admin"`) {
		t.Fatalf("a common grant, approved: %v", rep)
	}
}

// #359: an effect whose acks can't all be dropped writes no list: the row ends failed EFFECT_FAILED after its INTENT.
func TestEgressEffectKeepsList(t *testing.T) {
	x := newEgressRig(t)
	d := denialOf(t, "net.allow_domain", nil, x.allow("pypi.org", 443, "r"))
	// claude's lookups at the re-check (its list's agent, the scan) and at the effect (its list's agent) work; the
	// fourth, dropAcks', fails
	x.s.tasks.cfg.Accounts = &lookups{Accounts: x.s.tasks.cfg.Accounts, fail: 4}
	if rep := x.approve(t, d.ID); rep["state"] != "failed" || rep["reason"] != "EFFECT_FAILED" || x.record("INTENT", d.ID) == "" ||
		len(x.listed(t, "claude")) != 0 {
		t.Fatalf("an effect whose acks can't be dropped: %v, listed %v", rep, x.listed(t, "claude"))
	}
}

// #359: Reconcile of a grant whose INTENT has no RESULT reads the list: the entry there is executed; not there, the
// effect never wrote it, and the row ends failed BUSY, so the task may ask again.
func TestEgressReconcile(t *testing.T) {
	x := newEgressRig(t)
	ex := egressOp{}
	for _, host := range []string{"a.example", "b.example"} {
		d := denialOf(t, "net.allow_domain", nil, x.allow(host, 443, "r"))
		moveTo(t, x.s.db, d.ID, "executing")
		row, p, err := x.s.loadRow(d.ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := x.s.audit(map[string]any{"type": "INTENT", "opId": d.ID, "name": p.Name, "origin": "gate", "signer": "boxadmin:ssh",
			"args": p.P.Args, "h": row.H, "bound": row.Bound, "agent": "claude", "task": x.task, "chain": p.Chain, "taintEpochs": p.TaintEpochs}); err != nil {
			t.Fatal(err)
		}
		want, reason := "failed", "BUSY"
		if host == "a.example" {
			x.write(t, "claude", "a.example:443")
			want, reason = "executed", ""
		}
		if rep := ex.Reconcile(x.s, row, p); rep["state"] != want {
			t.Fatalf("%s: %v", host, rep)
		}
		var st, rs string
		x.s.db.QueryRow(`SELECT state, coalesce(reason, '') FROM pending WHERE id=?`, d.ID).Scan(&st, &rs)
		if st != want || rs != reason || !strings.Contains(x.record("RESULT", d.ID), `"status":"`+want+`"`) {
			t.Fatalf("%s: row %s %s, RESULT %s", host, st, rs, x.record("RESULT", d.ID))
		}
	}
	if rep := x.allow("b.example", 443, "r"); what(rep) != "NEEDS_SIGNATURE" {
		t.Fatalf("after a BUSY reconcile: %v", rep)
	}
}

// #359: egress.allow on rootd-admin.sock, each refusal in its order with nothing changed, no P and no record: a
// host:port that doesn't parse, a vendor host, an agent that isn't active or isn't a name, a deputy host with no agent
// or not on 443, a workspace credential not acked or acked with another count, a scan that fails. An entry already
// listed is changed false. Otherwise a human-started net.allow_domain P with reason "" that nothing runs until an
// approver signs it. --svc proxy is refused, naming the new forms; --svc keys and git stay unsigned edits.
func TestEgressAllowAdmin(t *testing.T) {
	x := newEgressRig(t)
	x.write(t, "common", "pypi.org:443")
	x.write(t, "ea", "crates.io:443")
	x.scan("ea", nil, ghHit)
	rows, chain := x.rows(), x.acts()
	for _, c := range []struct {
		r    request
		want string
	}{
		{request{Host: "x_y.example", Port: 443}, "bad_request"},
		{request{Host: "x.example", Port: 0}, "bad_request"},
		{request{Host: "x.example.", Port: 443}, "bad_request"},
		{request{Host: "API.anthropic.com", Port: 443, Agent: "ea"}, "refused"},
		{request{Host: "x.example", Port: 443, Agent: "nobody"}, "not_found"},
		{request{Host: "x.example", Port: 443, Agent: "Ea"}, "bad_request"},
		{request{Host: "x.example", Port: 443, Agent: "common"}, "bad_request"},
		{request{Host: "proxy.golang.org", Port: 443}, "refused"},
		{request{Host: "sum.golang.org", Port: 80, Agent: "ea"}, "refused"},
		{request{Host: "github.com", Port: 443, Agent: "ea"}, SecretsInWorkspace},
		{request{Host: "github.com", Port: 443, Agent: "ea", AckSecrets: 2}, SecretsAckMismatch},
		{request{Host: "github.com", Port: 443, AckSecrets: -1}, SecretsAckMismatch},
		{request{Host: "x.example", Port: 443, Entry: "x.example:443"}, "bad_request"},
		{request{Svc: "keys", Entry: "x.example:443", Agent: "ea"}, "bad_request"},
		{request{Svc: "proxy", Entry: "x.example:443"}, "refused"},
	} {
		c.r.Op = "egress.allow"
		if rep := x.admin(c.r); rep["ok"] != false || rep["reason"] != c.want {
			t.Errorf("%+v: %v, want %s", c.r, rep, c.want)
		} else if c.want == SecretsInWorkspace && !strings.Contains(rep["error"].(string), "a github-pat in ea's workspace (notes/creds.txt:2)") {
			t.Errorf("the refusal names no token: %v", rep)
		} else if c.r.Svc == "proxy" && !strings.Contains(rep["error"].(string), "agentbox egress allow [--agent A] HOST:PORT") {
			t.Errorf("--svc proxy names no new form: %v", rep)
		}
	}
	x.scan("ea", errors.New("the walk failed"), ghHit)
	if rep := x.admin(request{Op: "egress.allow", Host: "x.example", Port: 443}); rep["reason"] != SecretScanFailed ||
		!slices.Equal(rep["secretScanFailed"].([]string), []string{"claude", "ea"}) {
		t.Errorf("a failed scan of every active agent's workspace: %v", rep)
	}
	if rep := x.admin(request{Op: "egress.allow", Host: "x.example", Port: 443, Agent: "ea"}); rep["reason"] != SecretScanFailed ||
		!slices.Equal(rep["secretScanFailed"].([]string), []string{"ea"}) {
		t.Errorf("a failed scan of ea's workspace: %v", rep)
	}
	x.scan("ea", nil, ghHit)
	for _, r := range []request{{Host: "PyPI.org", Port: 443}, {Host: "pypi.org", Port: 443, Agent: "ea"}, {Host: "crates.io", Port: 443, Agent: "ea"}} {
		r.Op = "egress.allow"
		if rep := x.admin(r); rep["ok"] != true || rep["changed"] != false || len(rep) != 2 {
			t.Errorf("%+v, listed already: %v", r, rep)
		}
	}
	if x.rows() != rows || x.acts() != chain {
		t.Fatalf("refusals made %d rows or wrote %s", x.rows()-rows, strings.TrimPrefix(x.acts(), chain))
	}
	// the deputy host, for one agent at 443; then a token's grant, acked
	for _, c := range []struct {
		r            request
		agent, bound string
	}{
		{request{Host: "Proxy.Golang.org", Port: 443, Agent: "ea"}, "ea", `{"agent":"ea","host":"proxy.golang.org","port":443,"secrets":0}`},
		{request{Host: "github.com", Port: 443, Agent: "ea", AckSecrets: 1}, "ea", `{"agent":"ea","host":"github.com","port":443,"secrets":1}`},
		{request{Host: "crates.io", Port: 443}, "", `{"agent":"common","host":"crates.io","port":443,"secrets":0}`}, // on ea's list alone
	} {
		c.r.Op = "egress.allow"
		rep := x.admin(c.r)
		id, _ := rep["pending"].(string)
		if rep["ok"] != true || id == "" {
			t.Fatalf("%+v: %v", c.r, rep)
		}
		p := x.pOf(t, id)
		var human string
		x.s.db.QueryRow(`SELECT human FROM pending WHERE id=?`, id).Scan(&human)
		if p.Name != "net.allow_domain" || jsonOf(p.Bound) != c.bound || p.Args["reason"] != "" || p.Agent != c.agent || p.Task != "" ||
			strings.Join(p.Chain, ",") != "human:root" || human != "root" || rep["h"] == nil {
			t.Errorf("%+v: P %s %s agent %q chain %v, human %q", c.r, jsonOf(p.Args), jsonOf(p.Bound), p.Agent, p.Chain, human)
		}
		if c.r.AckSecrets != 0 && (rep["secrets"] == nil || !strings.Contains(rep["warning"].(string), "Once the grant runs")) {
			t.Errorf("an acked grant's reply: %v", rep)
		}
	}
	if x.acts() != chain || !slices.Equal(x.listed(t, "ea"), []string{"crates.io:443"}) {
		t.Fatalf("a P changed a list or wrote %s", strings.TrimPrefix(x.acts(), chain))
	}
	// --svc keys: unsigned, audited, at once
	rep := x.admin(request{Op: "egress.allow", Svc: "keys", Entry: "API.anthropic.com:443"})
	l, _ := resolve.LoadLists(x.s.cfg.EgressDir)
	if rep["changed"] != true || !l.Allowed("keys", "", resolve.Entry{Host: "api.anthropic.com", Port: 443}) ||
		!strings.Contains(x.acts(), `"body":{"args":{"entry":"api.anthropic.com:443","svc":"keys"},"name":"egress.allow","opId":"op_`) {
		t.Fatalf("--svc keys: %v\n%s", rep, x.acts())
	}
}

// #359: egress.remove takes an entry off common.list or an agent's own list at once, audited; with auditd down nothing
// changes. --svc proxy is refused there too.
func TestEgressRemoveAdmin(t *testing.T) {
	x := newEgressRig(t)
	x.write(t, "common", "pypi.org:443", "crates.io:443")
	x.write(t, "ea", "pypi.org:443", "sum.golang.org:443")
	if rep := x.admin(request{Op: "egress.remove", Svc: "proxy", Entry: "pypi.org:443"}); rep["reason"] != "refused" {
		t.Fatalf("--svc proxy: %v", rep)
	}
	if rep := x.admin(request{Op: "egress.remove", Host: "pypi.org", Port: 443, AckSecrets: 1}); rep["reason"] != "bad_request" {
		t.Fatalf("a removal with --ack-secrets: %v", rep)
	}
	audit := x.s.audit
	x.s.audit = func(map[string]any) error { return errors.New("auditd down") }
	if rep := x.admin(request{Op: "egress.remove", Host: "pypi.org", Port: 443}); rep["ok"] != false || len(x.listed(t, "common")) != 2 {
		t.Fatalf("auditd down: %v", rep)
	}
	x.s.audit = audit
	if rep := x.admin(request{Op: "egress.remove", Host: "PyPI.org", Port: 443}); rep["changed"] != true ||
		!slices.Equal(x.listed(t, "common"), []string{"crates.io:443"}) || !slices.Equal(x.listed(t, "ea"), []string{"pypi.org:443", "sum.golang.org:443"}) {
		t.Fatalf("remove from common.list: %v", rep)
	}
	if rep := x.admin(request{Op: "egress.remove", Agent: "ea", Host: "sum.golang.org", Port: 443}); rep["changed"] != true ||
		!slices.Equal(x.listed(t, "ea"), []string{"pypi.org:443"}) {
		t.Fatalf("remove from ea.list: %v", rep)
	}
	if rep := x.admin(request{Op: "egress.remove", Agent: "ea", Host: "sum.golang.org", Port: 443}); rep["changed"] != false {
		t.Fatalf("a second removal: %v", rep)
	}
	if !strings.Contains(x.acts(), `"body":{"args":{"agent":"ea","host":"sum.golang.org","port":443},"name":"egress.remove","opId":"op_`) {
		t.Fatalf("no INTENT for the removal:\n%s", x.acts())
	}
}
