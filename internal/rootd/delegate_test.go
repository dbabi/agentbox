package rootd

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/broker"
	"agentbox/internal/ids"
	"agentbox/internal/keys"
	"agentbox/internal/ops"
	"agentbox/internal/proxy"
	"agentbox/internal/render"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
)

// busRig is gitRig's rootd with a second agent, codex, and stubs for what a start runs. The test stands in for agentboxd:
// its calls are lines on rootd.sock, and a child is a real send that a real task.start took up.
type busRig struct {
	*gitRig
	dir  string
	gate func(line []byte) []byte   // rootd's reply to a line of agentboxd's
	auth func(map[string]any) error // the real auditd

	bmu      sync.Mutex
	onAudit  func(rec map[string]any) error // a stand-in for auditd, which may pass a record on to auth; nil: auth
	onTaint  func()                         // runs after each taint.get of rootd's
	launched map[string]string              // each task's systemd-run
	svc      map[string]map[string]any      // each service's last register, by "<svc> <task>"
}

// busAccounts are rootd's active agents, with the test's group and dirs of its own.
type busAccounts struct {
	idsAccounts
	dir string
}

func (b busAccounts) Lookup(agent string) (Account, error) {
	a, err := b.idsAccounts.Lookup(agent)
	a.GID, a.Workspace, a.Snaps = uint32(os.Getgid()), filepath.Join(b.dir, "ws", agent), filepath.Join(b.dir, "snaps", agent)
	return a, err
}

// gateSock is rootd.sock with this process as uid agentbox, the only one it takes: its peer check, its framing and its
// limits (delegate_linux_test.go). nil where rootd can't read a peer's uid: there rootd gets the line itself.
var gateSock func(t *testing.T, s *server) func(line []byte) []byte

func newBusRig(t *testing.T) *busRig {
	t.Helper()
	g, dir := agentRig(t)
	s := g.s
	b := &busRig{gitRig: g, dir: dir, auth: s.audit, launched: map[string]string{}, svc: map[string]map[string]any{}}
	b.gate = func(line []byte) []byte { return s.line(sockGate, line) }
	if gateSock != nil {
		b.gate = gateSock(t, s)
	}
	s.audit = func(rec map[string]any) error {
		b.bmu.Lock()
		f := b.onAudit
		b.bmu.Unlock()
		if f != nil {
			return f(rec)
		}
		return b.auth(rec)
	}
	query := s.tasks.query
	s.tasks.query = func(m map[string]any) (*auditReply, error) {
		b.bmu.Lock()
		f := b.onTaint
		b.bmu.Unlock()
		rep, err := query(m)
		if f != nil && m["type"] == "taint.get" {
			f()
		}
		return rep, err
	}
	s.cfg.Budgets = filepath.Join(dir, "budgets.toml") // no file: the defaults
	s.tasks.audit = s.audit
	c := &s.tasks.cfg
	c.Accounts = busAccounts{idsAccounts{s.db}, dir}
	c.Cgroup, c.Exports, c.EgressDir, c.WitnessRoot = filepath.Join(dir, "cg"), filepath.Join(dir, "exports"), s.cfg.EgressDir, dir
	c.Seccomp, c.Image = "/s.json", "img"
	c.MakeDir = func(string, string, uint32) error { return nil }
	c.RunAs = func(uint32, []string, ...string) error { return nil }
	c.Launch = func(argv []string) error {
		b.bmu.Lock()
		defer b.bmu.Unlock()
		for _, a := range argv {
			if id, ok := strings.CutPrefix(a, "--unit=agentbox-task-"); ok {
				b.launched[strings.TrimSuffix(id, ".service")] = strings.Join(argv, " ")
			}
		}
		return nil
	}
	c.Svc = func(svc string, req map[string]any) (map[string]any, error) {
		b.bmu.Lock()
		defer b.bmu.Unlock()
		if req["call"] == "register" {
			b.svc[svc+" "+req["task"].(string)] = req
		}
		return map[string]any{"ok": true}, nil
	}
	os.MkdirAll(filepath.Join(dir, "ws", "claude"), 0o700)
	b.agent(t, "codex")
	return b
}

// agent adds an agent to the box.
func (b *busRig) agent(t *testing.T, name string) {
	t.Helper()
	if _, err := accounts.Add(b.s.db, name, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(b.dir, "ws", name), 0o700); err != nil {
		t.Fatal(err)
	}
}

// audits puts f between rootd and auditd, or nothing.
func (b *busRig) audits(f func(rec map[string]any) error) {
	b.bmu.Lock()
	defer b.bmu.Unlock()
	b.onAudit = f
}

// tainted runs f after each of rootd's reads of a taint.
func (b *busRig) tainted(f func()) {
	b.bmu.Lock()
	defer b.bmu.Unlock()
	b.onTaint = f
}

// clock stops task time, at now.
func (b *busRig) clock(now time.Time) { b.s.tasks.cfg.Now = func() time.Time { return now } }

// line is one request on rootd.sock, which only agentboxd opens, and rootd's reply.
func (b *busRig) line(t *testing.T, r request) map[string]any {
	l, err := json.Marshal(r)
	var rep map[string]any
	if err == nil {
		err = json.Unmarshal(b.gate(l), &rep)
	}
	if err != nil {
		t.Errorf("%s: %v", l, err)
	}
	return rep
}

// request is op name of task, sent by its agent and allowed by Cedar, as agentboxd forwards it.
func (b *busRig) request(task, name string, args map[string]any) request {
	var agent string
	b.s.reader().QueryRow(`SELECT agent FROM task_registry WHERE task=?`, task).Scan(&agent)
	a, _ := json.Marshal(args)
	return runOp(b.s, request{Op: "task.op", Name: name, Task: task, Agent: agent, Args: a})
}

func (b *busRig) as(t *testing.T, task, name string, args map[string]any) map[string]any {
	return b.line(t, b.request(task, name, args))
}

// human is `agentbox task new` for agent on rootd-admin.sock, which agentboxd starts: its task. asks is --asks, and
// deadline --deadline or "".
func (b *busRig) human(t *testing.T, agent string, asks int, deadline string) string {
	t.Helper()
	rep := b.s.admin(request{Op: "task.new", Agent: agent, Asks: &asks, Deadline: deadline}, peer{uid: uint32(os.Getuid())})
	id := ids.New(ids.Task)
	if rep["ok"] != true {
		t.Fatalf("task new: %v", rep)
	}
	if why := b.start(t, id, agent, "admin:"+rep["request"].(string)); why != "" {
		t.Fatalf("task.start of %s's task: %s", agent, why)
	}
	return id
}

// start is agentboxd's task.start: "", or the reason rootd refused it for.
func (b *busRig) start(t *testing.T, id, agent, origin string) string {
	t.Helper()
	rep := b.line(t, request{Op: "task.start", Task: id, Agent: agent, Origin: origin})
	if rep["ok"] == true {
		return ""
	}
	return fmt.Sprint(rep["reason"])
}

// stop is agentboxd's task.stop.
func (b *busRig) stop(t *testing.T, id, reason string) {
	t.Helper()
	if rep := b.line(t, request{Op: "task.stop", Task: id, Reason: reason}); rep["ok"] != true || rep["stopped"] != true {
		t.Fatalf("task.stop %s: %v", id, rep)
	}
}

// secretText is the message of every send, which no record may hold.
const secretText = "look at the login page and tell me what is wrong"

// to is a send's args: the agent, the message, and more, key by value.
func to(agent string, more ...any) map[string]any {
	m := map[string]any{"to": agent, "message": map[string]any{"parts": []any{map[string]any{"text": secretText}}}}
	for i := 0; i < len(more); i += 2 {
		m[more[i].(string)] = more[i+1]
	}
	return m
}

// send is a bus.task.send of task that rootd runs: the child's id and its deadline. The answer has the number of its agent too.
func (b *busRig) send(t *testing.T, task string, args map[string]any) (string, int64) {
	t.Helper()
	rep := b.as(t, task, "bus.task.send", args)
	out, _ := rep["result"].(map[string]any)
	id, _ := out["taskId"].(string)
	dl, _ := out["deadline"].(float64)
	if op, _ := rep["opId"].(string); rep["ok"] != true || len(rep) != 4 || len(out) != 2 || !ids.Is(ids.Op, op) || !ids.Is(ids.Task, id) || dl == 0 {
		t.Fatalf("send to %v: %v", args["to"], rep)
	}
	if a, err := accounts.Lookup(b.s.db, args["to"].(string)); err != nil || rep["n"] != float64(a.N) {
		t.Fatalf("send to %v: its number is %v, want %d (%v)", args["to"], rep["n"], a.N, err)
	}
	return id, int64(dl)
}

// child is send, with the start of its child.
func (b *busRig) child(t *testing.T, task string, args map[string]any) string {
	t.Helper()
	id, _ := b.send(t, task, args)
	if why := b.start(t, id, args["to"].(string), "parent:"+task); why != "" {
		t.Fatalf("task.start of a child at %v: %s", args["to"], why)
	}
	return id
}

// members is the chain of a task: a person, if one started it, and its agents.
func (b *busRig) members(task string) (m []string) {
	var chain string
	b.s.db.QueryRow(`SELECT chain FROM task_registry WHERE task=?`, task).Scan(&chain)
	json.Unmarshal([]byte(chain), &m)
	return m
}

// left is what sends leave in rootd.db and in the audit chain: the delegations, the asks given away and the INTENTs.
func (b *busRig) left() (out struct{ delegations, granted, intents int }) {
	b.s.db.QueryRow(`SELECT (SELECT count(*) FROM delegations), (SELECT sum(asks_granted) FROM task_registry)`).Scan(&out.delegations, &out.granted)
	for _, r := range b.records("INTENT", 0) {
		if r["name"] == "bus.task.send" {
			out.intents++
		}
	}
	return out
}

// denialIn is the denial of name in a reply from rootd.sock, which the in-task binary takes.
func denialIn(t *testing.T, name string, args map[string]any, rep map[string]any) ops.Denial {
	t.Helper()
	d, _ := json.Marshal(rep["denial"])
	a, _ := json.Marshal(args)
	v, _, ok := ops.CheckDenial(name, a, ops.Sent{}, d)
	if rep["ok"] != false || !ok {
		t.Fatalf("%s: no denial that a task takes: %v", name, rep)
	}
	return v
}

// refused is r, a bus.task.send that rootd refuses: code{what}, then the detail of its DENY record. It leaves no row, no
// grant and no INTENT.
func (b *busRig) refused(t *testing.T, r request) string {
	t.Helper()
	before, denied := b.left(), len(b.denies(0))
	var args map[string]any
	json.Unmarshal(r.Args, &args)
	d := denialIn(t, r.Name, args, b.line(t, r))
	rec := b.denyOfID(d.ID)
	if rec == nil || rec["op"] != "bus.task.send" || rec["code"] != d.Code || d.By != "floor" {
		t.Fatalf("%s: its DENY record is %v", d.JSON(), rec)
	}
	if n := len(b.denies(0)) - denied; n != 1 {
		t.Errorf("%s: %d DENY records, want 1", d.Code, n)
	}
	if after := b.left(); after != before {
		t.Errorf("%s left %+v, before it %+v", d.Code, after, before)
	}
	why := d.Code
	if d.What != "" {
		why += "{" + d.What + "}"
	}
	detail, _ := rec["detail"].(string)
	return strings.TrimSpace(why + " " + detail)
}

// D-G11 (PROPOSALS-v5.3.md §6.5), in this order: `agentbox task new --asks 2` and a child sent with asks: 1 leave the
// parent 1, and it used none. The child's second ask is over its budget. The parent's ask.status does not show the child's
// asks, by a byte. The child's quotes count for the trace, and the parent's next ask shows them to the human.
func TestSendAsks(t *testing.T) {
	b := newBusRig(t)
	if _, err := b.s.db.Exec(`INSERT INTO remotes VALUES('mirror','app','codex','https://github.com/acme/app','R_1','private',1)`); err != nil {
		t.Fatal(err)
	}
	comment := func(task, remote string, n int) ops.Denial {
		args := map[string]any{"remote": remote, "number": n, "body": fmt.Sprint("comment ", n)}
		return denialIn(t, "gh.pr.comment", args, b.as(t, task, "gh.pr.comment", args))
	}
	status := func(task string) (asks ops.Asks, text string) {
		l, _ := json.Marshal(b.request(task, "ask.status", map[string]any{}))
		out := b.gate(l)
		var rep struct{ Result ops.StatusReply }
		if err := json.Unmarshal(out, &rep); err != nil {
			t.Fatal(err)
		}
		return rep.Result.Asks, string(out)
	}
	p := b.human(t, "claude", 2, "")
	if a, _ := status(p); a.Left != 2 || a.Granted != 0 || a.Used != 0 {
		t.Fatalf("the parent before its send: %+v", a)
	}
	kid := b.child(t, p, to("codex", "asks", 1))
	parent, before := status(p)
	if parent.Left != 1 || parent.Granted != 1 || parent.Used != 0 {
		t.Fatalf("D-G11.1: the parent after its send: %+v", parent)
	}
	if a, _ := status(kid); a.Max != 1 || a.Left != 1 {
		t.Fatalf("the child: %+v", a)
	}
	first := comment(kid, "mirror", 1)
	if first.Code != "NEEDS_SIGNATURE" {
		t.Fatalf("D-G11.2: the child's first ask: %s", first.JSON())
	}
	if d := comment(kid, "mirror", 2); d.Code != "ASK_CAP" || d.What != "task_budget" {
		t.Fatalf("D-G11.2: the child's second ask: %s", d.JSON())
	}
	var state string
	b.s.db.QueryRow(`SELECT state FROM pending WHERE id=?`, first.ID).Scan(&state)
	if n := b.counts(kid); n[0] != 1 || n[3] != 1 || state != "pending" {
		t.Fatalf("D-G11.2, .3: the child used %d asks and has %d rows, the first of them %q", n[0], n[3], state)
	}
	if _, after := status(p); after != before {
		t.Fatalf("D-G11.3: the parent's ask.status\n%s\nbefore the child's asks\n%s", after, before)
	}
	was := b.counters(p)
	if rep := b.as(t, kid, "ask.quote", map[string]any{"ops": eight(5)}); rep["ok"] != true {
		t.Fatalf("the child's quote: %v", rep)
	}
	if now := b.counters(p); was != [5]int{} || now != [5]int{2: 5} {
		t.Fatalf("D-G11.4: the parent's quote counters and its trace's: %v, then %v", was, now)
	}
	ask := comment(p, "origin", 3)
	var row struct {
		P         string            `json:"p"`
		Plaintext map[string]string `json:"plaintext"`
	}
	if err := json.Unmarshal(b.adminLine(t, map[string]any{"op": "pending.get", "id": ask.ID}), &row); err != nil {
		t.Fatal(err)
	}
	pp, err := approval.ParseP([]byte(row.P))
	if err != nil {
		t.Fatal(err)
	}
	o, _ := ops.Lookup(pp.Name)
	doc, err := render.Single(o, pp, row.Plaintext, false)
	if text, _ := json.Marshal(doc); err != nil || !strings.Contains(string(text), "quotes by this trace: 5 items, 0 deny") {
		t.Fatalf("D-G11.4: what the human reads of the parent's ask: %s %v", text, err)
	}
	if n := b.counts(p); n[2] != 2 {
		t.Errorf("the trace's asks_created is %d, want the child's 1 and the parent's 1", n[2])
	}
}

// §7 Limits, #953: each rule of a send, by its code, its word and what the DENY record says, beside the same send with one
// fact changed, which works.
func TestSendRules(t *testing.T) {
	b := newBusRig(t)
	now := time.Now()
	b.clock(now)
	refused := func(what, task string, args map[string]any, want string) {
		t.Helper()
		if got := b.refused(t, b.request(task, "bus.task.send", args)); got != want {
			t.Errorf("%s: %s\nwant %s", what, got, want)
		}
	}
	human := func(asks int) string { t.Helper(); return b.human(t, "claude", asks, "") }
	at := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }

	// hop: a task with 4 agents in its chain sends, and one with 5 doesn't
	line := []string{human(0)}
	for range 4 {
		line = append(line, b.child(t, line[len(line)-1], to("claude")))
	}
	refused("5 agents in the chain", line[4], to("claude"), "BUS_REFUSED{hop} hop: the child would be at hop 5, the limit is 4")
	if n := len(b.members(line[4])); n != 6 {
		t.Errorf("the deepest chain has %d members, want 6", n)
	}

	// the target
	b.agent(t, "gone")
	p := human(0)
	b.send(t, p, to("gone"))
	if rep := agentCall(b.s, "agent.remove", "gone"); rep["ok"] != true {
		t.Fatal(rep)
	}
	refused("a removed agent", p, to("gone"), "NOT_FOUND_OR_NOT_OWNED agent gone is not an active agent")
	refused("a name that never was", human(0), to("nobody"), "NOT_FOUND_OR_NOT_OWNED agent nobody is not an active agent")
	missFloor = 50 * time.Millisecond
	miss, sent := b.request(human(0), "bus.task.send", to("nobody")), time.Now()
	if b.line(t, miss); time.Since(sent) < missFloor {
		t.Errorf("a miss after %v, and every miss takes %v", time.Since(sent), missFloor)
	}
	missFloor = 0

	// cycle: claude to codex and back; codex to codex works
	kid := b.child(t, p, to("codex"))
	refused("a cycle", kid, to("claude"), "BUS_REFUSED{cycle} cycle: agent claude is in the task's chain, "+strings.Join(b.members(kid), ", "))
	b.send(t, kid, to("codex"))

	// 5 children, whatever became of them: one has ended, and one expired before any task started it
	p = human(0)
	b.stop(t, b.child(t, p, to("codex")), "completed")
	b.send(t, p, to("codex", "deadline", at(minDeadline)))
	b.clock(now.Add(minDeadline))
	for range maxChildren - 2 {
		b.send(t, p, to("codex"))
	}
	refused("a 6th child", p, to("codex"), "BUS_REFUSED{children} children: the task has had 5 children, the limit is 5")
	b.clock(now)

	// 8 live tasks of one trace at one agent: the root, four children and three of the first one's, the last not started. A
	// person's other tasks there don't count
	p = human(0)
	first, other := b.child(t, p, to("claude")), ""
	for range 3 {
		other = b.child(t, p, to("claude"))
	}
	last := b.child(t, first, to("claude"))
	b.child(t, first, to("claude"))
	b.send(t, first, to("claude", "deadline", at(time.Minute)))
	refused("a 9th live task", first, to("claude"), "BUS_REFUSED{children} children: agent claude has 8 live tasks of trace "+b.traceOf(p)+", the limit is 8")
	b.child(t, p, to("codex")) // at another agent the trace has room, also once 8 of its tasks run
	b.send(t, other, to("codex"))
	b.clock(now.Add(time.Minute)) // the one that no task started has expired
	b.send(t, first, to("claude"))
	b.stop(t, last, "completed")
	b.send(t, first, to("claude"))
	b.clock(now)

	// the least time a child gets, by the deadline asked for and by the parent's
	p = human(0)
	const least = "BUS_REFUSED{deadline} deadline: the child would have %d ms, the least is 10000"
	refused("1 ms less than 10 s asked for", p, to("codex", "deadline", at(minDeadline)-1), fmt.Sprintf(least, 9999))
	b.send(t, p, to("codex", "deadline", at(minDeadline)))
	b.s.db.Exec(`UPDATE task_registry SET deadline=? WHERE task=?`, at(11*time.Second), p)
	b.send(t, p, to("codex"))
	p2 := human(0) // its own DENY record: a repeat of p's would be counted with the first
	b.s.db.Exec(`UPDATE task_registry SET deadline=? WHERE task=?`, at(9*time.Second), p2)
	refused("9 s of the parent's left", p2, to("codex", "deadline", at(time.Hour)), fmt.Sprintf(least, 9000))

	// the asks: the task has 3 and used one
	p = human(3)
	b.s.db.Exec(`UPDATE task_registry SET asks_used=1 WHERE task=?`, p)
	refused("3 asks of 2", p, to("codex", "asks", 3), "ASK_CAP{task_budget} task_budget: the task gives 3 asks and has 2 left")
	b.send(t, p, to("codex", "asks", 2))
	daemon := ids.New(ids.Task)
	if why := b.start(t, daemon, "claude", "daemon"); why != "" {
		t.Fatal(why)
	}
	refused("an ask that no human allowed", daemon, to("codex", "asks", 1), "ASK_CAP{task_budget} task_budget: the task gives 1 asks and no human started it")
	b.send(t, daemon, to("codex"))
	b.send(t, human(1), to("codex", "asks", 1))
}

// #1031: a task that is canceled before it has started frees its place among the live tasks of its trace at its agent, and
// can't start later: neither with a new task.start, nor with one that rootd has checked already when the stop comes.
func TestStopBeforeStart(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 0, "")
	first := b.child(t, p, to("claude"))
	for range 3 {
		b.child(t, p, to("claude"))
	}
	b.child(t, first, to("claude"))
	b.child(t, first, to("claude"))
	waits, _ := b.send(t, first, to("claude"))
	if rep := b.as(t, first, "bus.task.send", to("claude")); rep["ok"] == true {
		t.Fatalf("a 9th live task: %v", rep)
	}
	cancel := func(id string) {
		t.Helper()
		if rep := b.line(t, request{Op: "task.stop", Task: id, Reason: "canceled"}); rep["ok"] != false || rep["reason"] != "no_task" {
			t.Fatalf("task.stop of a task that hasn't started: %v", rep)
		}
	}
	cancel(waits)
	next, _ := b.send(t, first, to("claude"))
	if why := b.start(t, waits, "claude", "parent:"+first); why != "no_delegation" {
		t.Fatalf("the late start of the canceled one: %q", why)
	}
	acct, err := b.s.tasks.cfg.Accounts.Lookup("claude")
	if err != nil {
		t.Fatal(err)
	}
	si, why := b.s.tasks.provenance(next, "claude", "parent:"+first, nil)
	if why != "" {
		t.Fatal(why)
	}
	cancel(next)
	if why := b.s.tasks.register(next, acct, si); why != "no_delegation" {
		t.Fatalf("the start that rootd had checked before the stop: %q", why)
	}
}

// A send runs only past the quota fence. Cedar's word comes first, for the list of the agents too: its Deny, and BUSY for
// one that another policy set gave.
func TestSendOrder(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 0, "")
	req := b.request(p, "bus.task.send", to("codex"))
	b.s.fenced.Store(true)
	if d := denialIn(t, req.Name, to("codex"), b.line(t, req)); d.Code != "BUSY" {
		t.Errorf("fenced: %s", d.JSON())
	}
	b.s.fenced.Store(false)
	deny := ops.Deny(ops.BusRefused, "hop", ops.Slots{Op: req.Name, By: "cedar", Rule: "cedar.hop-limit"})
	list := b.request(p, "bus.agents.list", map[string]any{})
	noList := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: list.Name, By: "cedar", Rule: "cedar.custom"})
	digest, epochs := b.s.policy.Load().Digest(), seenEpochs(b.s, p)
	for _, c := range []struct {
		r     request
		cedar json.RawMessage
		want  string
	}{
		{req, cedarObj("deny", "", &deny, digest, epochs), "BUS_REFUSED{hop} cedar"},
		{req, cedarObj("run", "", nil, strings.Repeat("0", 64), epochs), "BUSY{} floor"},
		{req, cedarObj("ask", "review", nil, digest, epochs), "FLOOR_NEVER{never_available} floor"},
		{list, cedarObj("deny", "", &noList, digest, epochs), "DENIED_POLICY{} cedar"},
		{list, cedarObj("run", "", nil, strings.Repeat("0", 64), epochs), "BUSY{} floor"},
	} {
		c.r.Cedar = c.cedar
		var args map[string]any
		json.Unmarshal(c.r.Args, &args)
		d := denialIn(t, c.r.Name, args, b.line(t, c.r))
		if got := fmt.Sprintf("%s{%s} %s", d.Code, d.What, d.By); got != c.want {
			t.Errorf("%s, cedar %s: %s, want %s", c.r.Name, c.cedar, got, c.want)
		}
	}
	if l := b.left(); l.delegations != 0 || l.intents != 0 {
		t.Errorf("the refused sends left %+v", l)
	}
}

// row is a delegation as rootd.db has it.
func (b *busRig) row(id string) string {
	var parent, executor, allowed string
	var until, version, asks int64
	b.s.db.QueryRow(`SELECT parent, executor, allowed_transitions, expires_at, version, asks FROM delegations WHERE task=?`, id).
		Scan(&parent, &executor, &allowed, &until, &version, &asks)
	return fmt.Sprint(parent, " ", executor, " ", allowed, " ", until, " ", version, " ", asks)
}

// §5.2 Compromise bound: a broken agentboxd starts a sent task only as rootd wrote it. Each start that rootd refuses is
// followed by the right one of the same delegation, which works and has its parent's chain, plus its agent, and trace.
func TestSendBrokenGate(t *testing.T) {
	b := newBusRig(t)
	now := time.Now()
	b.clock(now)
	root := b.human(t, "claude", 1, "")
	other := b.human(t, "claude", 1, "")
	right := func(id string) {
		t.Helper()
		if why := b.start(t, id, "codex", "parent:"+root); why != "" {
			t.Fatalf("the right start: %s", why)
		}
		up, chain := b.members(root), b.members(id)
		if len(up) != 2 || !slices.Equal(chain, append(up, "agent:codex")) || b.traceOf(id) != b.traceOf(root) {
			t.Fatalf("the child's chain %q and trace %s, the parent's %q and %s", chain, b.traceOf(id), up, b.traceOf(root))
		}
	}
	id, _ := b.send(t, root, to("codex", "asks", 1))
	asks := 5
	own := b.s.admin(request{Op: "task.new", Agent: "codex", Asks: &asks}, peer{uid: uint32(os.Getuid())}) // a person's, for a task of its own
	for _, c := range []struct{ what, agent, origin, want string }{
		{"another agent", "claude", "parent:" + root, "no_delegation"},
		{"another parent", "codex", "parent:" + other, "no_delegation"},
		{"no parent", "codex", "daemon", "bad_origin"},
		{"a person's request", "codex", fmt.Sprint("admin:", own["request"]), "bad_origin"},
	} {
		if why := b.start(t, id, c.agent, c.origin); why != c.want {
			t.Errorf("%s: %s, want %s", c.what, why, c.want)
		}
	}
	for _, form := range []string{strings.ToLower(id), id[len("task_"):], id + "0", "T42", ""} {
		if why := b.start(t, form, "codex", "parent:"+root); why != "bad_task_id" {
			t.Errorf("the id %q: %s", form, why)
		}
	}
	right(id)
	if why := b.start(t, id, "codex", "parent:"+root); why == "" {
		t.Error("a second start of one delegation")
	}
	b.stop(t, id, "completed")
	if why := b.start(t, id, "codex", "parent:"+root); why == "" {
		t.Error("a start of a child that ended")
	}
	// after its expiry, beside one with more time
	short, dl := b.send(t, root, to("codex", "deadline", now.Add(20*time.Second).UnixMilli()))
	long, _ := b.send(t, root, to("codex"))
	b.clock(time.UnixMilli(dl))
	if why := b.start(t, short, "codex", "parent:"+root); why != "no_delegation" {
		t.Errorf("a start at its delegation's expiry: %s", why)
	}
	right(long)

	// a tainted parent: nothing launches before auditd ACKs the child's own taint
	b.clock(now)
	root = b.human(t, "claude", 0, "")
	taint := func(task string) {
		t.Helper()
		if err := b.auth(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "test"}); err != nil {
			t.Fatal(err)
		}
	}
	isTainted := func(task string) bool {
		on, _, err := b.s.tasks.effectiveTaint("task:" + task)
		return on || err != nil
	}
	launched := func(task string) bool {
		b.bmu.Lock()
		defer b.bmu.Unlock()
		return b.launched[task] != ""
	}
	clean := b.child(t, root, to("codex"))
	was := b.row(clean)
	if isTainted(clean) {
		t.Fatal("a clean parent's child is tainted")
	}
	taint(root)
	if !isTainted(clean) {
		t.Error("a parent tainted after the child's start doesn't taint it")
	}
	refusedID, _ := b.send(t, root, to("codex"))
	b.audits(func(rec map[string]any) error {
		if rec["type"] == "TAINT" && rec["subject"] == "task:"+refusedID {
			return errors.New("auditd down")
		}
		return b.auth(rec)
	})
	if why := b.start(t, refusedID, "codex", "parent:"+root); why == "" || launched(refusedID) {
		t.Errorf("auditd ACKed no taint of the child: %q, launched %v", why, launched(refusedID))
	}
	kid, _ := b.send(t, root, to("codex"))
	early, acked := false, false
	b.audits(func(rec map[string]any) error {
		err := b.auth(rec)
		if rec["type"] == "TAINT" && rec["subject"] == "task:"+kid {
			early, acked = launched(kid), err == nil
		}
		return err
	})
	if right(kid); early || !acked || !launched(kid) || !isTainted(kid) {
		t.Errorf("a tainted parent's child: launched before the ACK %v, ACKed %v, launched %v, tainted %v", early, acked, launched(kid), isTainted(kid))
	}
	b.audits(nil)

	// the delegation is as the send wrote it until the parent's end, which expires it
	if now := b.row(clean); now != was {
		t.Errorf("the delegation changed: %s, it was %s", now, was)
	}
	late, _ := b.send(t, root, to("codex"))
	b.stop(t, root, "completed")
	if why := b.start(t, late, "codex", "parent:"+root); why != "parent_ended" {
		t.Errorf("a start after the parent's end: %s", why)
	}
	f, g := strings.Fields(was), strings.Fields(b.row(clean))
	if f[3] == g[3] || g[3] != fmt.Sprint(now.UnixMilli()) {
		t.Errorf("the parent ended and the delegation expires at %s, was %s", g[3], f[3])
	}
	if f[3], g[3] = "", ""; !slices.Equal(f, g) {
		t.Errorf("the parent's end changed more than the expiry: %v, was %v", g, f)
	}
}

// The states of a delegation are those that bus.task.update takes, no more and no fewer.
func TestChildStates(t *testing.T) {
	o, _ := ops.Lookup("bus.task.update")
	var allowed []string
	if err := json.Unmarshal([]byte(childStates), &allowed); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"SUBMITTED", "WORKING", "COMPLETED", "FAILED", "CANCELED", "INPUT_REQUIRED", "REJECTED", "AUTH_REQUIRED", "UNSPECIFIED"} {
		s = "TASK_STATE_" + s
		_, err := o.ValidateArgs([]byte(`{"taskId":"` + ids.New(ids.Task) + `","state":"` + s + `"}`))
		if slices.Contains(allowed, s) != (err == nil) {
			t.Errorf("%s: in a delegation %v, bus.task.update says %v", s, slices.Contains(allowed, s), err)
		}
	}
	b := newBusRig(t)
	id, dl := b.send(t, b.task, to("codex"))
	if want := fmt.Sprint(b.task, " codex ", childStates, " ", dl, " 1 0"); b.row(id) != want {
		t.Errorf("the delegation is %s, want %s", b.row(id), want)
	}
}

// race sends n copies of args as task's at once: a stand-in for auditd holds each INTENT until all n are there, so every
// send passed the first check before one of them wrote its row. It is how many sends got each answer.
func (b *busRig) race(t *testing.T, task string, args map[string]any, n int, meanwhile func()) map[string]int {
	t.Helper()
	var done sync.WaitGroup
	var there atomic.Int32
	all := make(chan struct{})
	b.audits(func(rec map[string]any) error {
		err := b.auth(rec)
		if rec["type"] == "INTENT" && rec["name"] == "bus.task.send" {
			if int(there.Add(1)) == n {
				close(all)
			}
			select {
			case <-all:
			case <-time.After(10 * time.Second):
				t.Errorf("only %d of %d sends have an INTENT", there.Load(), n)
			}
			if meanwhile != nil {
				meanwhile()
			}
		}
		return err
	})
	defer b.audits(nil)
	out := make([]string, n)
	for i := range n {
		done.Go(func() {
			rep := b.as(t, task, "bus.task.send", args)
			if d, no := rep["denial"].(map[string]any); no {
				out[i] = fmt.Sprintf("%v{%v}", d["code"], d["what"])
			} else if rep["ok"] == true {
				out[i] = "ok"
			}
		})
	}
	done.Wait()
	got := map[string]int{}
	for _, o := range out {
		got[o]++
	}
	return got
}

// results is the RESULT of each bus.task.send in the chain, by its status and code, once there are n.
func (b *busRig) results(n int) map[string]int {
	got := map[string]int{}
	for i := 0; i < 250; i++ {
		clear(got)
		sends := map[any]bool{}
		for _, r := range b.records("INTENT", 0) {
			sends[r["opId"]] = r["name"] == "bus.task.send"
		}
		total := 0
		for _, r := range b.records("RESULT", 0) {
			if sends[r["opId"]] {
				got[strings.TrimSpace(fmt.Sprint(r["status"], " ", cmp.Or[any](r["errorCode"], "")))]++
				total++
			}
		}
		if total >= n {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return got
}

// Sends at the same time get no more than sends one after another: the rules hold in the transaction that writes the row.
// Each send had its INTENT ACKed before any wrote a row, so a failed RESULT is there for each one that came too late.
func TestSendRaces(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 0, "")
	got := b.race(t, p, to("codex"), 10, nil)
	if got["ok"] != 5 || got["BUS_REFUSED{children}"] != 5 {
		t.Errorf("10 sends at once: %v", got)
	}
	if r := b.results(10); r["executed"] != 5 || r["failed BUS_REFUSED"] != 5 {
		t.Errorf("their RESULTs: %v", r)
	}
	if l := b.left(); l.delegations != 5 || l.intents != 10 {
		t.Errorf("they left %+v", l)
	}

	b = newBusRig(t)
	p = b.human(t, "claude", 2, "")
	got = b.race(t, p, to("codex", "asks", 1), 4, nil)
	if got["ok"] != 2 || got["ASK_CAP{task_budget}"] != 2 {
		t.Errorf("4 sends of one ask with 2 left: %v", got)
	}
	if r := b.results(4); r["executed"] != 2 || r["failed ASK_CAP"] != 2 {
		t.Errorf("their RESULTs: %v", r)
	}
	if l := b.left(); l.delegations != 2 || l.granted != 2 {
		t.Errorf("they left %+v", l)
	}

	b = newBusRig(t)
	p = b.human(t, "claude", 1, "")
	got = b.race(t, p, to("codex", "asks", 1), 1, func() { b.s.tasks.stop(p, "completed") })
	if got["BUS_REFUSED{parent_ended}"] != 1 {
		t.Errorf("the parent ended meanwhile: %v", got)
	}
	if r := b.results(1); r["failed BUS_REFUSED"] != 1 {
		t.Errorf("its RESULT: %v", r)
	}
	if l := b.left(); l.delegations != 0 || l.granted != 0 {
		t.Errorf("it left %+v", l)
	}
	// one that ended before its call is refused as any op is
	args := to("codex")
	r := b.request(p, "bus.task.send", args)
	if d := denialIn(t, r.Name, args, b.line(t, r)); d.Code != "TASK_ENDED" {
		t.Errorf("a send of an ended task: %s", d.JSON())
	}
}

// A crash leaves the delegation, the grant and the RESULT together or none of them. The test copies rootd.db and its WAL
// after the INTENT's ACK and after the commit, and starts each copy as rootd does.
func TestSendCrash(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 1, "")
	b.s.tasks.drainAudit()
	snap := func(name string) string {
		dir := filepath.Join(b.dir, name)
		os.MkdirAll(dir, 0o700)
		for _, f := range []string{"rootd.db", "rootd.db-wal"} {
			data, err := os.ReadFile(filepath.Join(b.gitRig.dir, f))
			if err != nil {
				t.Error(err)
			}
			os.WriteFile(filepath.Join(dir, f), data, 0o600)
		}
		return filepath.Join(dir, "rootd.db")
	}
	var intent, commit string
	var opID any
	b.audits(func(rec map[string]any) error {
		b.bmu.Lock() // the RESULT comes from another goroutine
		defer b.bmu.Unlock()
		switch {
		case rec["type"] == "INTENT" && rec["name"] == "bus.task.send":
			err := b.auth(rec)
			intent, opID = snap("intent"), rec["opId"]
			return err
		case rec["type"] == "RESULT" && rec["opId"] == opID && commit == "":
			commit = snap("commit") // the first thing after the commit
		}
		return b.auth(rec)
	})
	id, _ := b.send(t, p, to("codex", "asks", 1))
	b.results(1)
	b.audits(nil)
	for _, c := range []struct {
		what, path string
		want       int
	}{{"after the INTENT's ACK", intent, 0}, {"after the commit", commit, 1}} {
		db, err := OpenDB(c.path)
		if err != nil {
			t.Fatalf("%s: %v", c.what, err)
		}
		var row, granted, queued int
		if err := db.QueryRow(`SELECT (SELECT count(*) FROM delegations WHERE task=? AND parent=? AND asks=1), (SELECT asks_granted FROM task_registry WHERE task=?),
			(SELECT count(*) FROM audit_outbox WHERE rec LIKE '%RESULT%')`, id, p, p).Scan(&row, &granted, &queued); err != nil {
			t.Fatal(err)
		}
		var mu sync.Mutex
		var sent []map[string]any
		tk := &tasks{db: db, noWatch: true, cfg: TaskConfig{Now: time.Now}, query: auditAnswers, audit: func(rec map[string]any) error {
			mu.Lock()
			defer mu.Unlock()
			sent = append(sent, rec)
			return nil
		}}
		tk.resume()
		for range 2 { // the second one finds nothing to send
			tk.drainAudit()
		}
		mu.Lock()
		if row != c.want || granted != c.want || queued != c.want || len(sent) != c.want {
			t.Errorf("%s: %d delegations, %d asks granted, %d RESULTs in rootd.db and %d sent at the start, want %d of each", c.what, row, granted, queued, len(sent), c.want)
		}
		if len(sent) == 1 && (sent[0]["opId"] != opID || sent[0]["status"] != "executed") {
			t.Errorf("%s: %v", c.what, sent[0])
		}
		mu.Unlock()
		db.Close()
	}
}

// §9 Durability, with the real auditd: a send's INTENT, whose message is a hash and a length, comes before its RESULT. With
// auditd down, its outbox full or a taint that moved, nothing is written, and the same send works once the cause is gone.
func TestSendAudit(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 1, "")
	args := to("codex", "asks", 1)
	fails := func(what, want string, before, after func()) {
		t.Helper()
		was := b.left()
		r := b.request(p, "bus.task.send", args)
		before()
		d := denialIn(t, r.Name, args, b.line(t, r))
		after()
		now := b.left()
		if d.Code != want || now.delegations != was.delegations || now.granted != was.granted {
			t.Errorf("%s: %s left %+v, before it %+v", what, d.JSON(), now, was)
		}
	}
	down := func(map[string]any) error { return errors.New("connect: connection refused") }
	b.s.tasks.outMu.Lock() // no drain of a call before still runs
	query := b.s.tasks.query
	fails("auditd down", "AUDIT_UNAVAILABLE", func() {
		b.audits(down)
		b.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("connect: connection refused") }
	}, func() { b.audits(nil); b.s.tasks.query = query })
	fails("auditd down since the taint read", "AUDIT_UNAVAILABLE", func() { b.audits(down) }, func() { b.audits(nil) })
	fails("a taint that moved after Cedar's read", "BUSY", func() {
		if err := b.auth(map[string]any{"type": "TAINT", "subject": "task:" + p, "source": "test"}); err != nil {
			t.Error(err)
		}
	}, func() {})
	if l := b.left(); l.intents != 0 {
		t.Errorf("%d INTENTs, and nothing ran", l.intents)
	}
	b.s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?) INSERT INTO audit_outbox(rec, queued_at) SELECT '{}', 0 FROM n`, auditMax)
	fails("the outbox full", "AUDIT_UNAVAILABLE", func() {}, func() {
		if r := b.results(1); r["failed AUDIT_UNAVAILABLE"] != 1 {
			t.Errorf("the RESULT of the send that found the outbox full: %v", r)
		}
		b.s.db.Exec(`DELETE FROM audit_outbox`)
	})
	b.s.tasks.outMu.Unlock()
	id, _ := b.send(t, p, args)
	if r := b.results(2); r["executed"] != 1 {
		t.Errorf("the RESULTs: %v", r)
	}
	var intent map[string]any
	for _, r := range b.records("INTENT", 1) {
		if r["name"] == "bus.task.send" {
			intent = r // the last: the send that ran
		}
	}
	m, _ := json.Marshal(intent["args"])
	msg, _ := json.Marshal(args["message"])
	wantArgs, _ := json.Marshal(map[string]any{"to": "codex", "asks": 1, "message": map[string]any{"sha256": sha(string(msg)), "len": len(msg)}})
	if string(m) != string(wantArgs) {
		t.Errorf("the INTENT's args %s, want %s", m, wantArgs)
	}
	c := b.chain()
	op := fmt.Sprint(`"opId":"`, intent["opId"], `"`)
	i, j := strings.Index(c, op), strings.LastIndex(c, op)
	if i == j || !strings.Contains(c[strings.LastIndex(c[:j], "\n"):], `"type":"RESULT"`) || !strings.Contains(c[strings.LastIndex(c[:i], "\n")+1:i], `"type":"INTENT"`) {
		t.Errorf("no INTENT before the RESULT of %s", op)
	}
	if strings.Contains(c, "login page") {
		t.Error("the message is in the audit chain")
	}
	if !strings.Contains(c, `"taskId":"`+id+`"`) {
		t.Error("no RESULT names the child")
	}
}

// A taint that moves between rootd's own read and its INTENT: auditd refuses the INTENT, so the send is BUSY and writes
// nothing, and sent again it works.
func TestSendTaintMoved(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 0, "")
	args := to("codex")
	r := b.request(p, "bus.task.send", args)
	b.tainted(func() {
		b.tainted(nil)
		if err := b.auth(map[string]any{"type": "TAINT", "subject": "task:" + p, "source": "test"}); err != nil {
			t.Error(err)
		}
	})
	if d := denialIn(t, r.Name, args, b.line(t, r)); d.Code != "BUSY" {
		t.Errorf("a taint that moved after rootd's read: %s", d.JSON())
	}
	if l := b.left(); l.delegations != 0 || l.intents != 0 {
		t.Errorf("it left %+v", l)
	}
	b.send(t, p, args)
}

// #33: a child starts with the taint that its sender had at the send, because the message is all that it gets from it. A sender
// tainted before the start taints what the child asks for, but not the workspace that it writes. One whose workspace a person
// clears before the start still starts a tainted child.
func TestSendTaintAtSend(t *testing.T) {
	b := newBusRig(t)
	of := func(task string) map[string]bool {
		t.Helper()
		rep, err := b.s.tasks.query(map[string]any{"type": "taint.get", "holder": "task:" + task})
		if err != nil || rep.View == nil {
			t.Fatalf("taint.get: %+v %v", rep, err)
		}
		on := map[string]bool{}
		for _, s := range rep.View.Subjects {
			on[s.Subject] = s.Tainted
		}
		return on
	}
	audit := func(recs ...map[string]any) {
		t.Helper()
		for _, r := range recs {
			if err := b.auth(r); err != nil {
				t.Fatalf("%s: %v", r["type"], err)
			}
		}
	}
	start := func(id, parent string) {
		t.Helper()
		if why := b.start(t, id, "codex", "parent:"+parent); why != "" {
			t.Fatalf("the child's start: %s", why)
		}
	}
	const mine, theirs = "workspace:claude#1", "workspace:codex#2"

	p := b.human(t, "claude", 0, "")
	id, _ := b.send(t, p, to("codex"))
	audit(map[string]any{"type": "TAINT", "subject": "task:" + p, "source": "test"})
	start(id, p)
	if got, want := of(id), (map[string]bool{"task:" + id: false, theirs: false, "task:" + p: true, mine: true}); !maps.Equal(got, want) {
		t.Errorf("a sender tainted after its send: the child's view is %v, want %v", got, want)
	}
	if next := b.human(t, "codex", 0, ""); of(next)[theirs] {
		t.Error("the next task of the child's agent starts tainted")
	}

	b = newBusRig(t)
	audit(map[string]any{"type": "TAINT", "subject": mine, "source": "test"})
	p = b.human(t, "claude", 0, "")
	id, _ = b.send(t, p, to("codex"))
	clear, sum := ids.New(ids.Pending), strings.Repeat("0", 64)
	audit(map[string]any{"type": "INTENT", "opId": clear, "name": "taint.clear", "origin": "admin", "signer": "boxadmin:ssh",
		"args": map[string]any{"subject": mine, "contentId": ids.New(ids.Snap)}, "taintEpochs": map[string]any{mine: 1}, "h": sum, "sig": map[string]any{"kind": "ssh", "armored": "x"},
		"bound": map[string]any{"epoch": 1, "base": "", "treeDigest": "", "controlPaths": 0, "controlDigest": "", "added": 0, "changed": 0, "deleted": 0,
			"notShown": 0, "gitMoves": 0, "commits": 0, "report": "", "highRisk": 0, "mismatch": 0, "diff": map[string]any{"sha256": sum, "len": 0}}},
		map[string]any{"type": "RESULT", "opId": clear, "status": "executed"})
	if of(p)[mine] {
		t.Fatal("the clear left the sender's workspace tainted")
	}
	start(id, p)
	if got, want := of(id), (map[string]bool{"task:" + id: true, theirs: true, "task:" + p: false, mine: false}); !maps.Equal(got, want) {
		t.Errorf("a sender cleared after its send: the child's view is %v, want %v", got, want)
	}
}

// The child's deadline is one number: in the answer, the delegation, the registry and the unit's RuntimeMaxSec. It is the
// earliest of the one asked for, the parent's and two hours from now.
func TestSendDeadline(t *testing.T) {
	b := newBusRig(t)
	now := time.Now().Truncate(time.Millisecond) // as a deadline is
	b.clock(now)
	at := func(d time.Duration) int64 { return now.Add(d).UnixMilli() }
	p := b.human(t, "claude", 0, "90m")
	long := b.human(t, "claude", 0, "")
	b.s.db.Exec(`UPDATE task_registry SET deadline=? WHERE task=?`, at(5*time.Hour), long)
	for _, c := range []struct {
		what, parent string
		args         map[string]any
		want         time.Duration
	}{
		{"20 minutes asked for", p, to("codex", "deadline", at(20*time.Minute)), 20 * time.Minute},
		{"none asked for", p, to("codex"), 90 * time.Minute},
		{"3 hours asked for", p, to("codex", "deadline", at(3*time.Hour)), 90 * time.Minute},
		{"a parent with 5 hours", long, to("codex"), 2 * time.Hour},
	} {
		id, dl := b.send(t, c.parent, c.args)
		if why := b.start(t, id, "codex", "parent:"+c.parent); why != "" {
			t.Fatalf("%s: %s", c.what, why)
		}
		var until, reg int64
		b.s.db.QueryRow(`SELECT (SELECT expires_at FROM delegations WHERE task=?1), (SELECT deadline FROM task_registry WHERE task=?1)`, id).Scan(&until, &reg)
		b.bmu.Lock()
		argv := b.launched[id]
		b.bmu.Unlock()
		if w := at(c.want); dl != w || until != w || reg != w || !strings.Contains(argv, fmt.Sprintf(" RuntimeMaxSec=%d ", int(c.want.Seconds()))) ||
			!strings.Contains(argv, fmt.Sprintf(" AGENTBOX_DEADLINE=%d ", w)) {
			t.Errorf("%s: the answer %d, the delegation %d, the registry %d, want %d; launched %s", c.what, dl, until, reg, w, argv)
		}
	}
	// a parent whose own deadline is the earlier one by the time of the start
	id, _ := b.send(t, p, to("codex"))
	b.s.db.Exec(`UPDATE task_registry SET deadline=? WHERE task=?`, at(30*time.Minute), p)
	why := b.start(t, id, "codex", "parent:"+p)
	var reg int64
	b.s.db.QueryRow(`SELECT deadline FROM task_registry WHERE task=?`, id).Scan(&reg)
	if why != "" || reg != at(30*time.Minute) {
		t.Errorf("%s: the child's deadline is %d, want its parent's, %d", why, reg, at(30*time.Minute))
	}
}

// §6.2 Hosts of a chain: claude, with a short list, sends to codex, with a longer one. A host that only codex has is closed
// to the child: by the proxy, which got the chain at its register, and by rootd's resolver alone (the Go cache: gocache's
// TestCacheChain). A person's task at codex reaches it, and so does the child once the host is on both lists. A host that
// only claude has is today's refusal.
func TestSendHosts(t *testing.T) {
	b := newBusRig(t)
	list := func(agent string, hosts ...string) {
		if err := os.WriteFile(filepath.Join(b.s.cfg.EgressDir, agent+".list"), []byte(strings.Join(hosts, "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	list("claude", "claude.example:443")
	list("codex", "codex.example:443")
	var rec ops.DenyRecord // of rootd's last refusal
	b.s.svc = &resolve.Service{DB: b.s.db, Dir: b.s.cfg.EgressDir, Resolver: stubResolver{}, Route: func(netip.Addr) string { return "" },
		Own: func() ([]netip.Prefix, error) { return nil, nil }, Nft: stubNft{}, Flows: func(netip.Addr, uint16, uint32) (int, error) { return 0, nil },
		Now: time.Now, Clock: func() (string, int64) { return "boot", 0 }, Timeout: 10 * time.Minute, TaskAgents: b.s.tasks.agentsOf,
		Deny: func(svc, entry, reason, detail string) { rec, _ = denyOf(svc, entry, reason, detail) }}
	p := b.human(t, "claude", 0, "")
	kid, own := b.child(t, p, to("codex")), b.human(t, "codex", 0, "")
	asked := 0
	px := &proxy.Server{Egress: b.s.cfg.EgressDir, Record: func(map[string]any) error { return nil }, Deny: func(d ops.DenyRecord) string { return d.ID },
		Dial: dialFunc(func(ctx context.Context, h proxy.Holder, e resolve.Entry) (net.Conn, error) {
			asked++
			if _, _, err := b.s.svc.Resolve(ctx, "proxy", h.Task, e); err != nil {
				return nil, err
			}
			c, up := net.Pipe()
			up.Close()
			return c, nil
		})}
	// connect is a CONNECT on task's proxy.sock, whose chain is what rootd registered: 200, or the denial's code{what} next
	connect := func(task, host string) string {
		t.Helper()
		b.bmu.Lock()
		reg := b.svc["proxy "+task]
		b.bmu.Unlock()
		c, srv := net.Pipe()
		defer c.Close()
		c.SetDeadline(time.Now().Add(10 * time.Second))
		go px.Serve(task, reg["agent"].(string), reg["chain"].([]string), srv)
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", host, host)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode == 200 {
			return "200"
		}
		body, _ := io.ReadAll(resp.Body)
		var v struct{ Agentbox json.RawMessage }
		json.Unmarshal(body, &v)
		d, err := ops.ParseDenial(v.Agentbox)
		if err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return fmt.Sprintf("%s{%s} %s", d.Code, d.What, d.Next)
	}
	resolves := func(task, host string) string {
		_, _, err := b.s.svc.Resolve(context.Background(), "proxy", task, resolve.Entry{Host: host, Port: 443})
		var r *resolve.Refused
		if errors.As(err, &r) {
			return fmt.Sprintf("%s %s{%s}", r.Reason, rec.Code, rec.What)
		}
		return fmt.Sprint(err)
	}
	const chain, today = "EGRESS_NOT_ALLOWLISTED{chain}", "EGRESS_NOT_ALLOWLISTED{}"
	for _, c := range []struct{ what, task, host, proxy, rootd string }{
		{"the child, a host of codex's alone", kid, "codex.example", chain + " stop", "not_in_chain " + chain},
		{"the child, a host of claude's alone", kid, "claude.example", today + " ask", "not_allowlisted " + today},
		{"the child, a host of nobody's", kid, "nobody.example", today + " ask", "not_allowlisted " + today},
		{"a person's task at codex", own, "codex.example", "200", "<nil>"},
		{"the parent, a host of codex's alone", p, "codex.example", today + " ask", "not_allowlisted " + today},
	} {
		was := asked
		if got := connect(c.task, c.host+":443"); got != c.proxy || (asked == was) == (c.proxy == "200") {
			t.Errorf("%s: the proxy says %s, want %s, and asked rootd %d times", c.what, got, c.proxy, asked-was)
		}
		if got := resolves(c.task, c.host); got != c.rootd {
			t.Errorf("%s: rootd says %s, want %s", c.what, got, c.rootd)
		}
	}
	list("claude", "claude.example:443", "codex.example:443")
	if got := connect(kid, "codex.example:443"); got != "200" {
		t.Errorf("the host is on both lists: %s", got)
	}
	// A service that restarts has the chains from task.list_live alone. Without the child's, keys would book its model
	// requests for codex, not for claude, who sent it the work (#1013).
	var live struct{ Tasks []map[string]any }
	json.Unmarshal(b.s.line("resolve-keys", []byte(`{"op":"task.list_live"}`)), &live)
	got := map[any]string{}
	for _, r := range live.Tasks {
		got[r["task"]] = jsonOf(r["chain"])
	}
	human := "human:" + userName(t)
	for id, want := range map[string][]string{p: {human, "agent:claude"}, kid: {human, "agent:claude", "agent:codex"}, own: {human, "agent:codex"}} {
		if got[id] != jsonOf(want) {
			t.Errorf("task.list_live has the chain %s, want %s", got[id], jsonOf(want))
		}
	}
}

type dialFunc func(context.Context, proxy.Holder, resolve.Entry) (net.Conn, error)

func (f dialFunc) Dial(ctx context.Context, h proxy.Holder, e resolve.Entry) (net.Conn, error) {
	return f(ctx, h, e)
}

// §4.1 Undo points: the tasks that a task sends to its own agent take no start snapshot of a person's from it, and are
// pruned to the newest five of their own.
func TestSendUndoPoints(t *testing.T) {
	b := newBusRig(t)
	b.s.tasks.cfg.Btrfs = &fakeBtrfs{}
	b.s.tasks.nested = func(string) ([]string, error) { return nil, nil }
	os.MkdirAll(filepath.Join(b.dir, "snaps", "claude"), 0o700)
	of := func(task string) (n int) {
		b.s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots WHERE task=? AND kind='task-start'`, task).Scan(&n)
		return n
	}
	b.stop(t, b.task, "completed") // the rig's own: an undo waits for the agent's last task
	first := b.human(t, "claude", 0, "")
	var kids []string
	for range maxChildren {
		kid := b.child(t, first, to("claude"))
		b.stop(t, kid, "completed")
		kids = append(kids, kid)
	}
	for i, kid := range kids {
		if of(kid) != 1 {
			t.Errorf("child %d of 5 has no start snapshot", i+1)
		}
	}
	b.stop(t, first, "completed")
	undo := b.s.admin(request{Op: "task.undo", Task: first}, peer{uid: uint32(os.Getuid())})
	if undo["ok"] != true {
		t.Errorf("task undo of the task that sent them: %v", undo)
	}
	b.s.db.Exec(`UPDATE pending SET state='denied'`) // the undo's P: an open one holds the agent's workspace
	second := b.human(t, "claude", 0, "")
	sixth := b.child(t, second, to("claude"))
	for task, want := range map[string]int{first: 1, second: 1, sixth: 1, kids[0]: 0, kids[1]: 1, kids[4]: 1} {
		if n := of(task); n != want {
			t.Errorf("after a 6th task with a parent, task %s has %d start snapshots, want %d", task, n, want)
		}
	}
	// the snapshots that tasks take themselves have one count, whoever started the task
	acct, _ := b.s.tasks.cfg.Accounts.Lookup("claude")
	for i := range KeepAgent + 1 {
		b.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) SELECT ?, workspace, agent, task, 'agent', ? FROM workspace_snapshots
			WHERE task=? AND kind='task-start'`, ids.New(ids.Snap), i, []string{second, sixth}[i%2])
	}
	b.s.tasks.prune(acct, "agent")
	var n int
	if b.s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots WHERE kind='agent'`).Scan(&n); n != KeepAgent {
		t.Errorf("%d agent snapshots of the workspace stay, want %d", n, KeepAgent)
	}
}

// §5.3 bus.agents.list: the active agents by name, sorted, and nothing else, with no audit record. §4.1 Removal: what tasks
// sent to a removed agent and no task started goes with it, so a new agent of the name starts none of it. Another agent's
// stays.
func TestAgentsListAndRemoval(t *testing.T) {
	b := newBusRig(t)
	for _, a := range []string{"zed", "abe"} {
		b.agent(t, a)
	}
	list := func() string {
		b.s.tasks.drainAudit() // the calls before it send their RESULTs in the background
		was := b.chain()
		l, _ := json.Marshal(b.request(b.task, "bus.agents.list", map[string]any{}))
		out := strings.TrimSpace(string(b.gate(l)))
		if b.chain() != was {
			t.Error("bus.agents.list wrote an audit record")
		}
		return out
	}
	const all = `{"ok":true,"result":{"agents":[{"name":"abe"},{"name":"claude"},{"name":"codex"},{"name":"zed"}]}}`
	if got := list(); got != all {
		t.Errorf("%s, want %s", got, all)
	}
	p := b.human(t, "claude", 0, "")
	ended := b.child(t, p, to("codex"))
	b.stop(t, ended, "completed")
	waits, _ := b.send(t, p, to("codex"))
	others, _ := b.send(t, p, to("zed"))
	if rep := agentCall(b.s, "agent.remove", "codex"); rep["ok"] != true {
		t.Fatalf("agent.remove: %v", rep)
	}
	if got, want := list(), strings.Replace(all, `{"name":"codex"},`, "", 1); got != want {
		t.Errorf("%s, want %s", got, want)
	}
	if rep := agentCall(b.s, "agent.add", "codex"); rep["ok"] != true {
		t.Fatalf("agent.add: %v", rep)
	}
	if got := list(); got != all {
		t.Errorf("%s, want %s", got, all)
	}
	for id, want := range map[string]bool{ended: true, waits: false, others: true} {
		if got := !strings.HasPrefix(b.row(id), " "); got != want {
			t.Errorf("the delegation %s is there %v, want %v", b.row(id), got, want)
		}
	}
	if why := b.start(t, waits, "codex", "parent:"+p); why != "no_delegation" {
		t.Errorf("the new codex starts what the old one was sent: %q", why)
	}
	if why := b.start(t, others, "zed", "parent:"+p); why != "" {
		t.Errorf("zed's: %s", why)
	}
	b.child(t, p, to("codex")) // the answer has the new one's number
}

// #33: agentbox task show names each task that a task sent, the oldest first, with rootd's own state of it: one that no
// start took up counts as a child too (mayStart), so it is there. A child's child isn't, and a task that sent nothing has no
// list.
func TestShowChildren(t *testing.T) {
	b := newBusRig(t)
	b.agent(t, "abe")
	show := func(id string) (l []string) {
		t.Helper()
		var v TaskShow
		if err := json.Unmarshal(encode(b.s.handle(sockAdmin, peer{}, request{Op: "task.show", ID: id})), &v); err != nil || !v.OK {
			t.Fatalf("task show %s: %+v, %v", id, v, err)
		}
		for _, c := range v.Children {
			l = append(l, c.Task+" "+c.Agent+" "+c.State)
		}
		return l
	}
	p := b.human(t, "claude", 0, "")
	failed := b.child(t, p, to("codex"))
	b.stop(t, failed, "failed")
	runs := b.child(t, p, to("abe"))
	waits, _ := b.send(t, p, to("claude"))
	below := b.child(t, runs, to("codex"))
	want := []string{failed + " codex failed", runs + " abe running", waits + " claude not_started"}
	if got := show(p); !slices.Equal(got, want) {
		t.Errorf("the parent's children %q, want %q", got, want)
	}
	if got := show(runs); !slices.Equal(got, []string{below + " codex running"}) {
		t.Errorf("the child's children %q", got)
	}
	if got := show(below); got != nil {
		t.Errorf("%s sent nothing, and has %q", below, got)
	}
	b.stop(t, p, "completed") // it ends every task below
	if got := show(p); !slices.Equal(got, []string{want[0], runs + " abe parent_stopped", want[2]}) {
		t.Errorf("after the parent's end: %q", got)
	}
}

// §6.3, §5.4: a tree of tasks has one budget. rootd registers the child at agentbox-keys with its parent's trace, so keys
// refuses the child once the parent spent keys.trace_cents, and serves a task of another trace at the same agent.
func TestSendOneBudget(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 0, "")
	kid, own := b.child(t, p, to("codex")), b.human(t, "codex", 0, "")
	ledger, err := keys.OpenLedger(filepath.Join(b.dir, "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer ledger.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"usage":{"input_tokens":1,"output_tokens":1}}`)
	}))
	defer up.Close()
	ks := &keys.Server{Ledger: ledger, Transport: http.DefaultTransport, Upstream: map[string]string{"anthropic": up.URL}, Key: func(string) string { return "key" },
		Audit: func(map[string]any) error { return nil }, Limits: func(string) (keys.Limits, error) { return keys.Limits{Trace: keys.Cents(100)}, nil }}
	ask := func(task string) string {
		t.Helper()
		b.bmu.Lock()
		reg := b.svc["keys "+task]
		b.bmu.Unlock()
		trace, _ := reg["trace"].(string)
		w := httptest.NewRecorder()
		r := httptest.NewRequest("POST", "/anthropic/v1/messages", strings.NewReader(`{"model":"claude-opus-5-5","max_tokens":10,"messages":[{"role":"user","content":"hi"}]}`))
		ks.Handler(&broker.Task{ID: task, Agent: reg["agent"].(string), Trace: trace}).ServeHTTP(w, r)
		if w.Code == 200 {
			return "200"
		}
		_, d, ok := ops.ParseDenialHeader(w.Header().Get(ops.DenialHeaderName))
		if !ok {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
		return d.Code + "{" + d.What + "}"
	}
	if got := ask(kid); got != "200" {
		t.Fatalf("the child before its parent spent: %s", got)
	}
	if err := ledger.Reserve("r1", "claude", b.traceOf(p), p, "m", keys.Cents(100), keys.Limits{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := ask(kid); got != "KEYS_BUDGET{trace}" {
		t.Errorf("the child after its parent spent the trace's budget: %s", got)
	}
	if got := ask(own); got != "200" {
		t.Errorf("a task of another trace at the same agent: %s", got)
	}
}

// ChainAgents' callers fail closed: a task whose chain is not §4.2's form reaches nothing, sends nothing and gets no child
// that it sent before, and one that is not live has no agents.
func TestAgentsOf(t *testing.T) {
	b := newBusRig(t)
	p := b.human(t, "claude", 0, "")
	kid := b.child(t, p, to("codex"))
	of := b.s.tasks.agentsOf
	if !slices.Equal(of(p), []string{"claude"}) || !slices.Equal(of(kid), []string{"claude", "codex"}) || of(ids.New(ids.Task)) != nil {
		t.Errorf("agents: %q, %q, %q", of(p), of(kid), of(ids.New(ids.Task)))
	}
	sent, _ := b.send(t, kid, to("codex"))
	for _, chain := range []string{`[]`, `["codex"]`, `["agent:claude","human:x","agent:codex"]`, `["human:x"]`, `{}`} {
		b.s.db.Exec(`UPDATE task_registry SET chain=? WHERE task=?`, chain, kid)
		if a := of(kid); len(a) != 0 {
			t.Errorf("chain %s: %q", chain, a)
		}
		if why := b.start(t, sent, "codex", "parent:"+kid); why != "registry" {
			t.Errorf("chain %s: a child of it starts: %q", chain, why)
		}
	}
	b.s.db.Exec(`UPDATE task_registry SET chain='["agent:claude","human:x","agent:codex"]' WHERE task=?`, kid)
	args := to("codex")
	r := b.request(kid, "bus.task.send", args)
	if d := denialIn(t, r.Name, args, b.line(t, r)); d.Code != "EFFECT_FAILED" {
		t.Errorf("a send with an odd chain: %s", d.JSON())
	}
	b.stop(t, p, "completed")
	if a := of(p); a != nil {
		t.Errorf("an ended task: %q", a)
	}
}
