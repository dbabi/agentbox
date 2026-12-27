package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"modernc.org/sqlite"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// #23: provenance is rootd's own. A rootd.sock line that names a chain is bad_request, for task.op and task.start
// alike; a task.op is TASK_ENDED, whatever its op, unless the task has a live registry row with the agent agentboxd
// named; and an op of a live task takes its chain from that row.
func TestTaskOpProvenance(t *testing.T) {
	g := newGitRig(t)
	ran := 0
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { ran++; return nil, nil }
	write := `{"path":"/srv/a/x","content":"c"}`
	line := func(l string) reply {
		var rep reply
		json.Unmarshal(g.s.line(sockGate, []byte(l)), &rep)
		return rep
	}
	for _, l := range []string{
		`{"op":"task.op","name":"file.write","task":"` + g.task + `","agent":"claude","chain":["human:boxadmin","agent:claude"],"args":` + write + `}`,
		`{"op":"task.op","name":"file.write","task":"` + g.task + `","agent":"claude","chain":[],"args":` + write + `}`,
		`{"op":"task.start","task":"` + ids.New(ids.Task) + `","agent":"claude","origin":"daemon","chain":["agent:claude"]}`,
	} {
		if rep := line(l); rep["ok"] != false || rep["reason"] != "bad_request" || len(rep) != 2 {
			t.Errorf("%s: %v", l, rep)
		}
	}
	// the same lines with no chain get past the decode: the op runs, and the start meets its own checks
	if rep := line(`{"op":"task.op","name":"file.write","task":"` + g.task + `","agent":"claude","args":` + write + `,"cedar":` + string(runOp(g.s, request{Task: g.task}).Cedar) + `}`); rep["ok"] != true || ran != 1 {
		t.Fatalf("file.write with no chain: %v, ran %d", rep, ran)
	}
	if rep := line(`{"op":"task.start","task":"T1","agent":"claude","origin":"daemon"}`); rep["reason"] != "bad_task_id" {
		t.Fatalf("task.start with no chain: %v", rep)
	}
	// the INTENT's chain is the registry row's
	if !strings.Contains(g.chain(), `"task":"`+g.task+`","chain":["human:boxadmin","agent:claude"]`) &&
		!strings.Contains(g.chain(), `"chain":["human:boxadmin","agent:claude"]`) {
		t.Fatalf("the INTENT's chain: %s", g.chain())
	}

	ended := g.task
	g.s.db.Exec(`UPDATE task_registry SET ended_at=?, end_reason='completed' WHERE task=?`, time.Now().UnixMilli(), ended)
	other, _ := g.startTask(t) // claude's, live
	before, calls := g.acts(), len(g.calls)
	var rows int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&rows) // the write's run row (#351)
	for _, c := range []struct{ task, agent, name, args string }{
		{ended, "claude", "file.write", write},
		{ended, "claude", "repo.create", `{"name":"app2"}`},
		{ended, "claude", "gh.pr.read", `{"remote":"origin","number":7}`},
		{ended, "claude", "repo.push", `{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + oidA + `"}`},
		{ended, "claude", "disk.usage", `{}`},
		{other, "codex", "file.write", write}, // a live task of another agent's
		{ids.New(ids.Task), "claude", "file.write", write},
		{"../T1", "claude", "repo.push", `{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + oidA + `"}`},
	} {
		var args map[string]any
		json.Unmarshal([]byte(c.args), &args)
		rep := g.s.taskOp(runOp(g.s, request{Op: "task.op", Name: c.name, Task: c.task, Agent: c.agent, Args: json.RawMessage(c.args)}))
		if d := denialOf(t, c.name, args, rep); d.Code != "TASK_ENDED" || d.By != "floor" {
			t.Errorf("%s of %s as %s: %s", c.name, c.task, c.agent, d.JSON())
		}
	}
	var asks int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&asks)
	if ran != 1 || g.acts() != before || len(g.calls) != calls || asks != rows {
		t.Fatalf("an op of no live row ran %d effects, wrote to the chain, called agentbox-git %d times or made %d rows", ran-1, len(g.calls)-calls, asks-rows)
	}
}

// #23: floorOutcome for every op an agent may call, clean and tainted, against each Cedar outcome. Read, Safe and
// Coordination ops run; every other op asks when tainted, and when clean as its signature rule says: if tainted runs,
// the push policy asks until one covers the push, and always asks, as app.deploy does unless its binder found no signed
// field changed. Cedar's Ask asks with its own cause where the floor would run; its Deny denies.
func TestFloorOutcome(t *testing.T) {
	want := map[string]string{} // clean, then tainted
	for v, names := range map[string][]string{
		"run run": {"app.logs", "app.restart", "app.start", "app.status", "app.stop", "ask.quote", "ask.status", "bus.agents.list", "bus.inbox.ack",
			"bus.inbox.read", "bus.lease.acquire", "bus.lease.heartbeat", "bus.lease.release", "bus.message.send", "bus.task.cancel", "bus.task.claim",
			"bus.task.get", "bus.task.send", "bus.task.update", "disk.usage", "gh.issue.read", "gh.pr.read", "memory.read", "os.generations",
			"pkg.search", "repo.create", "system.info", "workspace.snapshot"},
		"run ask:tainted": {"file.write", "memory.forget", "memory.write"},
		"ask:always ask:tainted": {"app.deploy", "app.remove", "app.rollback", "ask.batch", "gh.issue.comment", "gh.pr.comment", "gh.pr.create",
			"net.allow_domain", "os.pkg.install", "os.pkg.remove", "os.rollback", "os.unit.disable", "os.unit.enable", "repo.merge",
			"workbench.add_package", "workspace.restore"},
		"ask:no_push_policy ask:tainted": {"repo.push"},
	} {
		for _, n := range names {
			want[n] = v
		}
	}
	denied := ops.Deny(ops.DeniedPolicy, "", ops.Slots{Op: "repo.push", By: "cedar", Rule: "cedar.custom"})
	got := func(o ops.Op, tainted bool, c cedarOutcome, push string) string {
		v, why, d := floorOutcome(o, taskRow{}, tainted, binding{}, c, push)
		switch {
		case v == verdictRun && why == "" && d.Code == "":
			return "run"
		case v == verdictAsk && why != "" && d.Code == "":
			return "ask:" + why
		case v == verdictDeny && why == "" && d.ID == denied.ID:
			return "deny"
		}
		return fmt.Sprintf("%s %q %s", v, why, d.Code)
	}
	n := 0
	for _, o := range ops.Registry {
		if !o.AgentCallable() {
			continue
		}
		n++
		w, ok := want[o.Name]
		if !ok {
			t.Errorf("%s: no floor outcome in the table", o.Name)
			continue
		}
		clean, tainted, _ := strings.Cut(w, " ")
		for i, c := range []cedarOutcome{{v: verdictRun}, {v: verdictAsk, cause: "spend"}, {v: verdictDeny, d: denied}} {
			wc, wt := clean, tainted
			switch i {
			case 1:
				wc, wt = strings.Replace(wc, "run", "ask:spend", 1), strings.Replace(wt, "run", "ask:spend", 1)
			case 2:
				wc, wt = "deny", "deny"
			}
			if g := got(o, false, c, ""); g != wc {
				t.Errorf("%s clean, Cedar %s: %s, want %s", o.Name, c.v, g, wc)
			}
			if g := got(o, true, c, ""); g != wt {
				t.Errorf("%s tainted, Cedar %s: %s, want %s", o.Name, c.v, g, wt)
			}
		}
	}
	// a standing push policy that covers the push lets a clean task's repo.push run; a tainted one still asks, and an
	// uncovered push asks with pushView's fine reason (#303)
	push, _ := ops.Lookup("repo.push")
	if g, gt := got(push, false, cedarOutcome{v: verdictRun}, pushCovered), got(push, true, cedarOutcome{v: verdictRun}, pushCovered); g != "run" || gt != "ask:tainted" {
		t.Errorf("repo.push under a push policy: clean %s, tainted %s", g, gt)
	}
	for _, why := range []string{"no_push_policy", "remote_not_private", "tainted_commits"} {
		if g := got(push, false, cedarOutcome{v: verdictRun}, why); g != "ask:"+why {
			t.Errorf("repo.push, push %s: %s", why, g)
		}
	}
	// a deploy its binder found changing no signed field runs for a clean task, and asks tainted or when Cedar asks (#747)
	deploy, _ := ops.Lookup("app.deploy")
	same := binding{unchanged: true}
	if v, _, _ := floorOutcome(deploy, taskRow{}, false, same, cedarOutcome{v: verdictRun}, ""); v != verdictRun {
		t.Errorf("an unchanged deploy, clean: %s", v)
	}
	if v, why, _ := floorOutcome(deploy, taskRow{}, true, same, cedarOutcome{v: verdictRun}, ""); v != verdictAsk || why != "tainted" {
		t.Errorf("an unchanged deploy, tainted: %s %s", v, why)
	}
	if v, why, _ := floorOutcome(deploy, taskRow{}, false, same, cedarOutcome{v: verdictAsk, cause: "review"}, ""); v != verdictAsk || why != "review" {
		t.Errorf("an unchanged deploy, Cedar asks: %s %s", v, why)
	}
	if n != len(want) {
		t.Errorf("the table names %d ops, the registry has %d agent ops", len(want), n)
	}
}

// ownReads are the reads rootd answers itself, with no executor (floor.go's taskOp): the quote, the task's asks,
// the active agents (#953), the generations and the lists snapshot (#739), and the release and its bases (#173).
var ownReads = []string{"app.status", "ask.quote", "ask.status", "bus.agents.list", "os.generations", "pkg.search", "system.info"}

// #26 C-G5: testdata/c-g5-floor.golden pins the floor's outcome for every op an agent may call, clean and tainted, with
// Cedar's Run: run, or the NEEDS_SIGNATURE an ask answers with, its code, reason and channel, after the finer reason
// only humans see; repo.push for each standing push policy case. An op that rootd can't run in this release says what a task
// gets instead, FLOOR_NEVER{never_available}, and an op that only agentboxd runs says that. A tainted repo.push is
// {tainted, cli}, a tainted file.write {tainted, cli_or_phone} and a clean gh.pr.create {signed, cli}.
func TestFloorGolden(t *testing.T) {
	exp := int64(1_800_000_900_000)
	outcome := func(o ops.Op, tainted bool, push string) string {
		v, why, d := floorOutcome(o, taskRow{}, tainted, binding{}, cedarOutcome{v: verdictRun}, push)
		switch v {
		case verdictRun:
			return "run"
		case verdictAsk:
			n, _ := needsSig(o.Name, ids.New(ids.Pending), ops.Taint{Tainted: tainted}, exp, true, 2, "")["denial"].(ops.Denial)
			return fmt.Sprintf("ask (%s): %s {reason %s, channel %s}", why, n.Code, n.Reason, n.Channel)
		}
		return "deny " + d.Code
	}
	var lines []string
	for _, o := range slices.SortedFunc(slices.Values(ops.Registry), func(a, b ops.Op) int { return strings.Compare(a.Name, b.Name) }) {
		if !o.AgentCallable() || o.Group == "" {
			continue
		}
		note := ""
		switch {
		case !o.Rootd:
			note = "; agentboxd runs it, so it never gets here"
		case executors[o.Name] == nil && !o.TaintsOutput && !slices.Contains(ownReads, o.Name): // a read that taints has its effect in bindOp
			note = "; no executor in this release: FLOOR_NEVER{never_available}"
		}
		if o.Sig == ops.SigPolicy {
			for _, c := range []struct{ push, what string }{{pushCovered, "a push policy covers it"}, {"", "no push policy"},
				{"remote_not_private", "the remote is not private"}, {"tainted_commits", "it brings in a tainted push's commits"}} {
				lines = append(lines, fmt.Sprintf("%s clean, %s: %s%s", o.Name, c.what, outcome(o, false, c.push), note))
			}
		} else {
			lines = append(lines, fmt.Sprintf("%s clean: %s%s", o.Name, outcome(o, false, ""), note))
		}
		lines = append(lines, fmt.Sprintf("%s tainted: %s%s", o.Name, outcome(o, true, ""), note))
	}
	for _, want := range []string{"repo.push tainted: ask (tainted): NEEDS_SIGNATURE {reason tainted, channel cli}",
		"file.write tainted: ask (tainted): NEEDS_SIGNATURE {reason tainted, channel cli_or_phone}",
		"gh.pr.create clean: ask (always): NEEDS_SIGNATURE {reason signed, channel cli}"} {
		if !slices.ContainsFunc(lines, func(l string) bool { return strings.HasPrefix(l, want) }) {
			t.Errorf("no line %q", want)
		}
	}
	golden(t, "testdata/c-g5-floor.golden", "# C-G5 (#26): the floor's outcome for every op an agent may call, clean and tainted, with Cedar's Run: run, or\n"+
		"# the ask's fine reason (humans only) and the NEEDS_SIGNATURE it answers with. go test ./internal/rootd -run '^TestFloorGolden$' -update\n"+
		"# rewrites it.\n"+strings.Join(lines, "\n")+"\n")
}

// #23: the floor's order (§5.2). Each request fails two checks and gets the earlier one's code: the quota fence before
// a missing executor (a read passes the fence) and before net.allow_domain's vendor host, the canary before the
// resolver, the resolver before the binder, the binder (net.allow_domain's deputy host, #359) before the taint read, the
// taint read before the outcome. ask.quote and ask.batch leave for their handlers after the args, before the fence: a
// quote, which never reads the fence, prices its items (#356), and a batch's admission writes no row, so a one-member
// batch is ADMISSION_REJECTED{batch_shape} (#357), with no P. ask.status leaves there for rootd's own handler (#349).
func TestFloorOrder(t *testing.T) {
	g := newGitRig(t)
	push := func(remote, ref string) map[string]any {
		return map[string]any{"remote": remote, "ref": ref, "oid": oidA}
	}
	code := func(name string, args map[string]any) string {
		t.Helper()
		d := denialOf(t, name, args, g.op(name, args))
		if d.What != "" {
			return d.Code + "{" + d.What + "}"
		}
		return d.Code
	}
	g.s.fenced.Store(true)
	if c := code("app.start", map[string]any{"app": "a"}); c != "BUSY" {
		t.Errorf("fenced, no executor: %s", c)
	}
	if c := code("disk.usage", map[string]any{}); c != "FLOOR_NEVER{never_available}" {
		t.Errorf("fenced, a read with no effect: %s", c)
	}
	vendor := map[string]any{"host": "api.anthropic.com", "port": 443, "reason": "r"}
	if c := code("net.allow_domain", vendor); c != "BUSY" {
		t.Errorf("fenced, a vendor host: %s", c)
	}
	g.s.fenced.Store(false)
	if c := code("gh.pr.comment", map[string]any{"remote": "nosuch", "number": 7, "body": "x " + g.c}); c != "EXFIL_CANARY" {
		t.Errorf("the canary to a missing remote: %s", c)
	}
	if c := code("repo.push", push("nosuch", "refs/heads/main")); c != "NOT_FOUND_OR_NOT_OWNED" {
		t.Errorf("a missing remote, a ref outside the namespace: %s", c)
	}
	query := g.s.tasks.query
	g.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd down") }
	if c := code("repo.push", push("origin", "refs/heads/main")); c != "REF_OUTSIDE_NAMESPACE" {
		t.Errorf("a ref outside the namespace, auditd down: %s", c)
	}
	if c := code("repo.push", push("origin", "refs/heads/agent/claude/x")); c != "AUDIT_UNAVAILABLE" {
		t.Errorf("auditd down: %s", c)
	}
	if c := code("net.allow_domain", vendor); c != "FLOOR_NEVER{vendor_host}" {
		t.Errorf("a vendor host, auditd down: %s", c)
	}
	if c := code("net.allow_domain", map[string]any{"host": "proxy.golang.org", "port": 443, "reason": "r"}); c != "HUMAN_ONLY{deputy_host}" {
		t.Errorf("a deputy host, auditd down: %s", c)
	}
	g.s.tasks.query = query
	g.s.fenced.Store(true)
	for _, op := range []string{"ask.quote", "ask.batch"} {
		args := map[string]any{"ops": []any{map[string]any{"name": "repo.push", "args": push("origin", "refs/heads/agent/claude/x")}}}
		if op == "ask.batch" {
			args["shape"] = "push+pr"
		}
		if rep := g.op(op, args); op == "ask.quote" && rep["ok"] != true {
			t.Errorf("ask.quote, fenced: %v", rep)
		} else if op == "ask.batch" && code(op, args) != "ADMISSION_REJECTED{batch_shape}" {
			t.Errorf("ask.batch, fenced: %v", rep)
		}
		if c := code(op, map[string]any{}); c != "INVALID_ARGS" {
			t.Errorf("%s with no ops: %s", op, c)
		}
	}
	// ask.status is rootd's own read of the task's asks (#349): it leaves after the args too, and answers when fenced
	if rep := g.op("ask.status", map[string]any{}); rep["ok"] != true {
		t.Errorf("ask.status, fenced: %v", rep)
	}
	if c := code("ask.status", map[string]any{"waitMs": "1"}); c != "INVALID_ARGS" {
		t.Errorf("ask.status with a string waitMs: %s", c)
	}
	g.s.fenced.Store(false)
	var asks int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&asks)
	if asks != 0 || strings.Contains(g.chain(), `"type":"INTENT"`) {
		t.Fatalf("a refused op made %d asks or an INTENT: %s", asks, g.chain())
	}
}

// #23: if taint.get fails, a read still runs, as a tainted task's (gh.pr.read taints the task in its INTENT anyway),
// and every other op is AUDIT_UNAVAILABLE with no P and no INTENT.
func TestFloorAuditUnavailable(t *testing.T) {
	g := newGitRig(t)
	g.gitFn = func(m map[string]any) (map[string]any, error) {
		if m["call"] == "gh.read" {
			return map[string]any{"ok": true, "outputs": map[string]any{"pr": map[string]any{"title": "t"}}}, nil
		}
		return g.fakeGit(m)
	}
	g.s.tasks.query = func(map[string]any) (*auditReply, error) { return nil, errors.New("auditd down") }
	if rep := g.op("gh.pr.read", map[string]any{"remote": "origin", "number": 7}); rep["ok"] != true || !strings.Contains(g.chain(), `"name":"gh.pr.read"`) {
		t.Fatalf("a read with no taint view: %v", rep)
	}
	before := g.acts()
	for name, args := range map[string]map[string]any{"repo.create": {"name": "lib"}, "repo.push": {"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA},
		"gh.pr.comment": {"remote": "origin", "number": 7, "body": "b"}} {
		if d := denialOf(t, name, args, g.op(name, args)); d.Code != "AUDIT_UNAVAILABLE" || d.By != "floor" {
			t.Errorf("%s with no taint view: %s", name, d.JSON())
		}
	}
	var asks int
	g.s.db.QueryRow(`SELECT count(*) FROM pending`).Scan(&asks)
	if asks != 0 || g.acts() != before || g.execs() != 0 {
		t.Fatalf("%d asks, %d execs, chain %s", asks, g.execs(), strings.TrimPrefix(g.acts(), before))
	}
}

// #23: an unsigned op's INTENT binds the task's effective taintEpochs. An INTENT auditd NACKs because an epoch moved
// is BUSY{floor.taint_moved}, and no effect runs: agentboxd's Cedar outcome read the old taint, so rootd neither reuses
// it nor makes a P from it. Sent again, the op meets Cedar and the floor on the new taint: a tainted task's file.write
// asks. A push a standing policy runs, under a forbid on a tainted push, makes no P when its INTENT is NACKed.
func TestFloorRunEpochs(t *testing.T) {
	g := newGitRig(t)
	ran := 0
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { ran++; return nil, nil }
	ack := g.s.audit
	intent := func(name string) map[string]any {
		for _, l := range strings.Split(g.chain(), "\n") {
			if strings.Contains(l, `"type":"INTENT"`) && strings.Contains(l, `"name":"`+name+`"`) {
				var m struct{ Body map[string]any }
				json.Unmarshal([]byte(l), &m)
				return m.Body
			}
		}
		return nil
	}
	if rep := g.op("repo.create", map[string]any{"name": "lib"}); rep["ok"] != true {
		t.Fatalf("repo.create: %v", rep)
	}
	if e := intent("repo.create"); e == nil || fmt.Sprint(e["taintEpochs"]) != "map[task:"+g.task+":0]" {
		t.Fatalf("repo.create's INTENT: %v", e)
	}
	// the task is tainted between the taint read and the INTENT, which auditd NACKs: BUSY, with no ask and no effect;
	// sent again, it asks
	nacked := 0
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" && r["name"] == "file.write" && nacked == 0 {
			nacked++
			if err := ack(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "test"}); err != nil {
				t.Fatal(err)
			}
		}
		return ack(r)
	}
	asks := func(task string) (n int) {
		g.s.db.QueryRow(`SELECT count(*) FROM pending WHERE task=? AND kind='ask'`, task).Scan(&n)
		return n
	}
	args := map[string]any{"path": "/srv/a/x", "content": "c"}
	d := denialOf(t, "file.write", args, g.op("file.write", args))
	if d.Code != "BUSY" || ran != 0 || nacked != 1 || intent("file.write") != nil || asks(g.task) != 0 {
		t.Fatalf("file.write after a NACK: %s, ran %d, %d asks", d.JSON(), ran, asks(g.task))
	}
	if d := denialOf(t, "file.write", args, g.op("file.write", args)); d.Code != "NEEDS_SIGNATURE" || d.Reason != "tainted" || ran != 0 {
		t.Fatalf("file.write sent again: %s, ran %d", d.JSON(), ran)
	}
	// a push a standing policy runs, under a forbid on a tainted push: the task is tainted before its run row's INTENT,
	// which auditd NACKs. BUSY, with no P: the push sent again meets agentboxd's Cedar on the new taint, which forbids it
	g.task, _ = g.startTask(t)
	g.setPolicy(t, "origin")
	g.s.policy.Store(mustLoad(t, testForbid))
	g.s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" && r["name"] == "repo.push" && nacked == 1 {
			nacked++
			if err := ack(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "connect:example.com:443"}); err != nil {
				t.Fatal(err)
			}
		}
		return ack(r)
	}
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	if d := denialOf(t, "repo.push", push, g.op("repo.push", push)); d.Code != "BUSY" || nacked != 2 || asks(g.task) != 0 || g.execs() != 0 {
		t.Fatalf("a policy push NACKed under a forbid on a tainted push: %s, %d asks, %d execs", d.JSON(), asks(g.task), g.execs())
	}
	g.s.policy.Store(mustLoad(t, ""))
}

// #23: a NEEDS_SIGNATURE reason is only tainted or signed; each ask keeps its fine reason in pending.ask_reason, and as
// kind ask, and no reply holds it.
func TestFloorAskReason(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	ask := func(name string, args map[string]any) (ops.Denial, string) {
		t.Helper()
		rep := g.op(name, args)
		d := denialOf(t, name, args, rep)
		var why, kind string
		g.s.db.QueryRow(`SELECT coalesce(ask_reason,''), kind FROM pending WHERE id=?`, d.ID).Scan(&why, &kind)
		if kind != "ask" || why != d.Reason && strings.Contains(fmt.Sprint(rep), why) {
			t.Errorf("%s: kind %q, and the reply %v holds the fine reason %q", name, kind, rep, why)
		}
		return d, why
	}
	push := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA}
	if d, why := ask("repo.push", push); d.Reason != "signed" || why != "no_push_policy" {
		t.Errorf("a clean push: %s, ask_reason %q", d.Reason, why)
	}
	if d, why := ask("gh.pr.comment", map[string]any{"remote": "origin", "number": 7, "body": "b"}); d.Reason != "signed" || why != "always" {
		t.Errorf("a clean comment: %s, ask_reason %q", d.Reason, why)
	}
	g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "test"})
	if d, why := ask("gh.pr.comment", map[string]any{"remote": "origin", "number": 8, "body": "b"}); d.Reason != "tainted" || why != "tainted" {
		t.Errorf("a tainted comment: %s, ask_reason %q", d.Reason, why)
	}
}

// #23: the one resolver. For each kind, another owner's item and a missing one are one NOT_FOUND_OR_NOT_OWNED, the
// same bytes apart from the denial id: remotes, projects and snapshots by the task's agent, pending rows by the task.
// A quote looks up no project: that needs agentbox-git, and can only refuse. Each op it resolves is owned in the
// registry.
func TestResolverOneMiss(t *testing.T) {
	for name := range owned {
		if o, _ := ops.Lookup(name); o.Resolution != ops.Owned {
			t.Errorf("the resolver looks up %s's item, which the registry resolves %q", name, o.Resolution)
		}
	}
	g := newGitRig(t)
	g.s.db.Exec(`INSERT INTO remotes VALUES('theirs','x','other','https://github.com/acme/x','R_2','private',1)`)
	// #30: a snapshot is the caller's by its workspace subject: a removed agent's of the same name (#9) and one a failed
	// snapshot left with no task are misses too
	g.s.db.Exec(`INSERT INTO workspace_snapshots(id, workspace, agent, task, kind, created_at) VALUES('snap_MINE','workspace:claude#1','claude',?,'agent',1),
		('snap_THEIRS','workspace:other#2','other',?,'agent',1), ('snap_OLD','workspace:claude#9','claude',?,'agent',1),
		('snap_FAILED','workspace:claude#1','claude',NULL,'agent',1)`, g.task, g.task, g.task)
	other, _ := g.startTask(t)
	g.s.db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at)
		VALUES('pnd_MINE',?,'claude','{}','{}','h1','n1','pending','k',2,1), ('pnd_THEIRS',?,'claude','{}','{}','h2','n2','pending','k',2,1)`, g.task, other)
	c := &bindCtx{row: taskRow{task: g.task, agent: "claude", uid: 70001}}
	for _, k := range []struct{ op, arg, mine, theirs string }{
		{"repo.push", "remote", "origin", "theirs"}, {"repo.merge", "p", "app", "other"},
		{"workspace.restore", "id", "snap_MINE", "snap_THEIRS"}, {"workspace.restore", "id", "snap_MINE", "snap_OLD"},
		{"workspace.restore", "id", "snap_MINE", "snap_FAILED"}, {"ask.status", "id", "pnd_MINE", "pnd_THEIRS"},
	} {
		if rep := g.s.resolve(c, k.op, map[string]any{k.arg: k.mine}); rep != nil {
			t.Errorf("%s %s: %v", k.op, k.mine, rep)
		}
		var got []string
		for _, id := range []string{k.theirs, "nosuch"} {
			d, _ := g.s.resolve(c, k.op, map[string]any{k.arg: id})["denial"].(ops.Denial)
			d.ID = ""
			got = append(got, string(d.JSON()))
		}
		if !strings.Contains(got[0], `"code":"NOT_FOUND_OR_NOT_OWNED"`) || got[0] != got[1] {
			t.Errorf("%s: another owner's %s gives %s, a missing one %s", k.op, k.arg, got[0], got[1])
		}
	}
	calls := len(g.calls)
	q := &bindCtx{row: c.row, quote: true}
	if rep := g.s.resolve(q, "repo.merge", map[string]any{"p": "other"}); rep != nil || len(g.calls) != calls || fmt.Sprint(q.skips) != "[refuse]" {
		t.Fatalf("a quote's project lookup: %v, %d agentbox-git calls, skips %v", rep, len(g.calls)-calls, q.skips)
	}
}

// #23: in quote mode a git binder asks agentbox-git nothing (it reads git/) and reports the skipped check as refuse;
// the binding still holds the remotes row's inputs.
func TestBindQuote(t *testing.T) {
	g := newGitRig(t)
	c := &bindCtx{row: taskRow{task: g.task, agent: "claude"}, id: ids.New(ids.Pending), quote: true}
	args := map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": strings.Repeat("c", 40)}
	if rep := g.s.resolve(c, "repo.push", args); rep != nil {
		t.Fatal(rep)
	}
	b, rep := executors["repo.push"].Bind(g.s, c, args)
	if rep != nil || len(g.calls) != 0 || fmt.Sprint(c.skips) != "[refuse]" || b.bound["remoteUrl"] != "https://github.com/acme/app" || b.bound["oid"] != args["oid"] {
		t.Fatalf("quote bind: %v, %d agentbox-git calls, skips %v, bound %v", rep, len(g.calls), c.skips, b.bound)
	}
}

// #23: every op rootd binds and runs has a registry template, so a P for any of them is one a human can read and sign;
// file.write's test executor too. An ask.batch's BatchP renders as its members' pages (render.Batch, #358).
func TestExecutorTemplates(t *testing.T) {
	for _, name := range append(slices.Sorted(maps.Keys(executors)), "file.write") {
		if o, ok := ops.Lookup(name); !ok || len(o.Fields) == 0 && name != "ask.batch" {
			t.Errorf("%s has an executor and no registry template", name)
		}
	}
}

// #23: the one reply-floor helper, on a fake clock: NOT_FOUND_OR_NOT_OWNED leaves at receipt + 200 ms, NEEDS_SIGNATURE
// and every ask.quote and ask.batch reply at receipt + 2 s, anything else at once. A reply more than 5 ms past its
// floor adds one best-effort PAD_OVERRUN{op, code, ms}; one within 5 ms adds none. #26: AGENTBOX_TEST_PAD_LOG gets one
// line for each padded reply, late ones too, with its op, code and receipt-to-send ms, and none for another reply.
func TestReplyFloors(t *testing.T) {
	t0 := time.UnixMilli(1_800_000_000_000)
	now := t0
	recs := make(chan map[string]any, 10) // PAD_OVERRUN goes on its own goroutine
	pad := filepath.Join(t.TempDir(), "pad.log")
	s := &server{now: func() time.Time { return now }, sleep: func(d time.Duration) { now = now.Add(d) }, audit: func(r map[string]any) error {
		recs <- r
		return nil
	}, cfg: Config{PadLog: pad}}
	pnd := ids.New(ids.Pending)
	exp, f := int64(1), false
	sig := reply{"ok": false, "denial": ops.Deny(ops.NeedsSignature, "", ops.Slots{Op: "repo.push", By: "floor", Reason: "signed", Pending: pnd, ExpiresAt: &exp, Notified: &f})}
	miss := reply{"ok": false, "denial": ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: "repo.push", By: "floor"})}
	never := reply{"ok": false, "denial": floor(ops.FloorNever, "never_available", "ask.quote")}
	other := reply{"ok": false, "denial": floor(ops.RefOutsideNamespace, "", "repo.push")}
	for _, c := range []struct {
		rep   reply
		op    string
		took  time.Duration // between receipt and the reply
		left  time.Duration // when it left
		overs int
	}{
		{miss, "repo.push", 50 * time.Millisecond, missFloor, 0},
		{sig, "repo.push", time.Second, sigFloor, 0},
		{never, "ask.quote", 0, sigFloor, 0},
		{never, "ask.batch", 0, sigFloor, 0},
		{reply{"ok": true, "opId": "op_1"}, "repo.create", 10 * time.Millisecond, 10 * time.Millisecond, 0},
		{other, "repo.push", 0, 0, 0},
		{miss, "repo.push", missFloor + 5*time.Millisecond, missFloor + 5*time.Millisecond, 0}, // 5 ms late is on time
		{miss, "repo.push", missFloor + 7*time.Millisecond, missFloor + 7*time.Millisecond, 1},
		{sig, "repo.push", sigFloor + time.Second, sigFloor + time.Second, 1},
	} {
		now = t0.Add(c.took)
		s.hold(c.rep, c.op, t0, t0)
		var got []map[string]any
		if c.overs == 1 {
			select {
			case r := <-recs:
				got = append(got, r)
			case <-time.After(10 * time.Second):
			}
		}
		if now.Sub(t0) != c.left || len(got) != c.overs {
			t.Errorf("%s %v after %v: left at %v with %d PAD_OVERRUN, want %v and %d", c.op, c.rep["denial"], c.took, now.Sub(t0), len(got), c.left, c.overs)
			continue
		}
		if c.overs == 1 {
			d := c.rep["denial"].(ops.Denial)
			if want := fmt.Sprintf("map[code:%s ms:%d op:%s type:PAD_OVERRUN]", d.Code, (c.left - floorOf(d)).Milliseconds(), c.op); fmt.Sprint(got[0]) != want {
				t.Errorf("PAD_OVERRUN %v, want %s", got[0], want)
			}
		}
	}
	time.Sleep(100 * time.Millisecond)
	if len(recs) != 0 {
		t.Errorf("a reply on time made a PAD_OVERRUN: %v", <-recs)
	}
	want := "repo.push NOT_FOUND_OR_NOT_OWNED 200.000\nrepo.push NEEDS_SIGNATURE 2000.000\nask.quote FLOOR_NEVER 2000.000\n" +
		"ask.batch FLOOR_NEVER 2000.000\nrepo.push NOT_FOUND_OR_NOT_OWNED 205.000\nrepo.push NOT_FOUND_OR_NOT_OWNED 207.000\n" +
		"repo.push NEEDS_SIGNATURE 3000.000\n"
	if b, err := os.ReadFile(pad); string(b) != want {
		t.Errorf("the pad log %q (%v), want %q", b, err, want)
	}
}

func floorOf(d ops.Denial) time.Duration {
	if d.Code == "NEEDS_SIGNATURE" {
		return sigFloor
	}
	return missFloor
}

// #23: task_denials keeps each denial rootd returns to a live task (task, id, code, what, op, by), before the reply,
// but not TASK_ENDED or NEEDS_SIGNATURE. The stop that ends the task deletes its rows, a denial that gets the writer
// after the stop adds none, and rootd's start deletes the rows of tasks that ended.
func TestTaskDenials(t *testing.T) {
	g := newGitRig(t)
	rows := func(task string) []string {
		r, _ := g.s.db.Query(`SELECT id, code, what, op, by FROM task_denials WHERE task=? ORDER BY rowid`, task) // insert order
		defer r.Close()
		var out []string
		for r.Next() {
			var id, code, what, op, by string
			r.Scan(&id, &code, &what, &op, &by)
			out = append(out, strings.Join([]string{id, code, what, op, by}, " "))
		}
		return out
	}
	outside := map[string]any{"remote": "origin", "ref": "refs/heads/main", "oid": oidA}
	d1 := denialOf(t, "repo.push", outside, g.op("repo.push", outside))
	never := map[string]any{"host": "api.openai.com", "port": 443, "reason": "r"}
	d2 := denialOf(t, "net.allow_domain", never, g.op("net.allow_domain", never))
	denialOf(t, "repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA},
		g.op("repo.push", map[string]any{"remote": "origin", "ref": "refs/heads/agent/claude/x", "oid": oidA})) // NEEDS_SIGNATURE
	g.s.taskOp(runOp(g.s, request{Op: "task.op", Name: "repo.push", Task: g.task, Agent: "codex", Args: json.RawMessage(`{}`)})) // TASK_ENDED
	want := []string{d1.ID + " REF_OUTSIDE_NAMESPACE  repo.push floor", d2.ID + " FLOOR_NEVER vendor_host net.allow_domain floor"}
	if got := rows(g.task); !slices.Equal(got, want) {
		t.Fatalf("task_denials %q, want %q", got, want)
	}
	other, _ := g.startTask(t)
	g.s.taskOp(runOp(g.s, request{Op: "task.op", Name: "repo.push", Task: other, Agent: "claude", Args: json.RawMessage(`{"remote":"origin","ref":"refs/heads/main","oid":"` + oidA + `"}`)}))
	if _, err := g.s.tasks.end(g.task, "claude", "completed", false); err != nil {
		t.Fatal(err)
	}
	if got := rows(g.task); len(got) != 0 || len(rows(other)) != 1 {
		t.Fatalf("after the stop: %q, the other task's %q", got, rows(other))
	}
	g.s.recordDenial(g.task, reply{"ok": false, "denial": d1})
	if got := rows(g.task); len(got) != 0 {
		t.Fatalf("a denial after the stop: %q", got)
	}
	// a row of a task that ended, which no stop deleted, goes at rootd's start
	g.s.db.Exec(`INSERT INTO task_denials VALUES(?, 'dn_LEFT', 'BUSY', '', 'repo.push', 'floor', 1)`, g.task)
	g.s.tasks.audit = g.s.audit // the outbox drain resume starts
	g.s.tasks.resume()
	if got := rows(g.task); len(got) != 0 || len(rows(other)) != 1 {
		t.Fatalf("after the start: %q, the live task's %q", got, rows(other))
	}
}

// #623: the gate's slow disk. Each commit takes that much longer, a task op's own and a denial's, and a read doesn't.
func TestSlowCommits(t *testing.T) {
	g := newGitRig(t)
	const d = 300 * time.Millisecond
	must(t, slowCommits(g.s.db, d))
	took := func(f func()) time.Duration { at := time.Now(); f(); return time.Since(at) }
	if n := took(func() {
		_, err := g.s.db.Exec(`CREATE TABLE slow(x)`)
		must(t, err)
	}); n < d {
		t.Errorf("a commit took %v, want %v or more", n, d)
	}
	if n := took(func() { g.op("app.status", map[string]any{"app": "nosuch"}) }); n < d {
		t.Errorf("a miss took %v, want %v or more: its row's commit comes first", n, d)
	}
	if n := took(func() { g.s.db.QueryRow(`SELECT count(*) FROM task_denials`).Scan(new(int)) }); n >= d {
		t.Errorf("a read took %v, want less than a commit's %v", n, d)
	}
}

// #623: the task_denials rows of the denials that wait for the one writer are committed together, since with a commit for
// each a slow disk falls behind the misses of 50 tasks. Each reply still leaves after its own row's commit, a denial that
// comes during one waits for the next, and a row that fails drops no other's.
func TestDenialsCommitTogether(t *testing.T) {
	g := newGitRig(t)
	commits, during := 0, func() {} // on the one writer's connection, so one at a time
	conn, err := g.s.db.Conn(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	conn.Raw(func(c any) error {
		c.(sqlite.HookRegisterer).RegisterCommitHook(func() int32 {
			commits++
			f := during
			during = func() {}
			f()
			return 0
		})
		return nil
	})
	conn.Close()
	waiting := func(n int) {
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
			g.s.denials.mu.Lock()
			b := g.s.denials.next
			ok := b != nil && len(b.rows) == n
			g.s.denials.mu.Unlock()
			if ok {
				return
			}
		}
		t.Errorf("no batch of %d denials waits for the writer", n)
	}
	replied := make(chan string, 51)
	miss := func(task, op string) {
		replied <- g.opIn(task, op, map[string]any{"app": "nosuch"})["denial"].(ops.Denial).ID
	}
	// 50 tasks' misses wait while another op holds the writer, one of them to op. last is the 51st task's: it goes once they wait
	misses := func(op string, last func(task string)) (kept int) {
		tasks := make([]string, 51)
		for i := range tasks {
			tasks[i] = g.startTaskID(t)
		}
		held, err := g.s.db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		go miss(tasks[0], op)
		for _, task := range tasks[1:50] {
			go miss(task, "app.status")
		}
		waiting(50)
		commits = 0
		last(tasks[50])
		if n := len(replied); n > 0 {
			t.Errorf("%d replies left before their rows' commit", n)
		}
		held.Rollback()
		for range tasks {
			var n int
			g.s.db.QueryRow(`SELECT count(*) FROM task_denials WHERE id=?`, <-replied).Scan(&n)
			kept += n
		}
		return kept
	}
	kept := misses("app.status", func(task string) { during = func() { go miss(task, "app.status"); waiting(1) } })
	if kept != 51 || commits != 2 {
		t.Errorf("50 misses at once, then one during their commit: %d rows in %d commits, want 51 in 2", kept, commits)
	}
	if _, err := g.s.db.Exec(`CREATE TRIGGER bad BEFORE INSERT ON task_denials WHEN NEW.op='app.stop' BEGIN SELECT RAISE(ABORT, 'a bad row'); END`); err != nil {
		t.Fatal(err)
	}
	// the 51st joins after the bad row, whose failure must not end the batch there
	if kept := misses("app.stop", func(task string) { go miss(task, "app.status"); waiting(51) }); kept != 50 {
		t.Errorf("a bad row among 51: %d rows kept, want the other 50", kept)
	}
}

// #23: a rootd.db from before #23 gets pending's kind, ask_reason and next with ALTER TABLE at open, and task_denials;
// an old row is kind ask and keeps its values. #303: and pending.policy_id, NULL in an old row, and push_policies, one
// STRICT row per remote. #355: and task_denials.n, 1 in an old row, task_registry's result_sha256, result_len and
// reported, NULL in an old row, and task_witness. #33: and delegations.tainted, 1 in an old row.
func TestPendingMigration(t *testing.T) {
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
		VALUES('pnd_OLD','task_T','claude','{}','{}','h','n','executed','k',2,1);
		CREATE TABLE task_denials(task TEXT NOT NULL, id TEXT NOT NULL, code TEXT NOT NULL, what TEXT NOT NULL, op TEXT NOT NULL,
		by TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY(task, id)) STRICT;
		INSERT INTO task_denials VALUES('task_T', 'dn_0', 'BUSY', '', 'repo.push', 'floor', 1);
		CREATE TABLE task_registry(task TEXT PRIMARY KEY, parent TEXT, agent TEXT NOT NULL, uid INTEGER NOT NULL, chain TEXT NOT NULL CHECK(json_valid(chain)),
		origin TEXT NOT NULL, trace TEXT NOT NULL, deadline INTEGER NOT NULL, started_at INTEGER, ended_at INTEGER, end_reason TEXT,
		asks_budget INTEGER NOT NULL, asks_used INTEGER NOT NULL DEFAULT 0, asks_granted INTEGER NOT NULL DEFAULT 0, asks_created INTEGER NOT NULL DEFAULT 0,
		quote_items INTEGER NOT NULL DEFAULT 0, quote_deny INTEGER NOT NULL DEFAULT 0, probed INTEGER NOT NULL DEFAULT 0) STRICT;
		INSERT INTO task_registry(task, agent, uid, chain, origin, trace, deadline, asks_budget) VALUES('task_T','claude',70001,'[]','daemon','trace_T',9,1);
		CREATE TABLE delegations(task TEXT PRIMARY KEY, parent TEXT NOT NULL, executor TEXT NOT NULL, allowed_transitions TEXT NOT NULL,
		expires_at INTEGER NOT NULL, version INTEGER NOT NULL, asks INTEGER NOT NULL DEFAULT 0) STRICT;
		INSERT INTO delegations(task, parent, executor, allowed_transitions, expires_at, version) VALUES('task_C','task_T','claude','[]',9,1)`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if db, err = OpenDB(path); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var kind, state string
	var why, next sql.NullString
	if err := db.QueryRow(`SELECT kind, ask_reason, next, state FROM pending WHERE id='pnd_OLD'`).Scan(&kind, &why, &next, &state); err != nil ||
		kind != "ask" || why.Valid || next.Valid || state != "executed" {
		t.Fatalf("the old row: %v %q %v %v %q", err, kind, why, next, state)
	}
	if _, err := db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind)
		VALUES('pnd_BAD','task_T','claude','{}','{}','h2','n2','pending','k',2,1,'other')`); err == nil {
		t.Fatal("a kind outside ask, free and run went in")
	}
	if _, err := db.Exec(`INSERT INTO task_denials(task, id, code, what, op, by, created_at) VALUES('task_T', 'dn_1', 'BUSY', '', 'repo.push', 'floor', 1)`); err != nil {
		t.Fatal(err)
	}
	var n0, n1 int
	var sha, rep sql.NullString
	var rlen sql.NullInt64
	if err := db.QueryRow(`SELECT (SELECT n FROM task_denials WHERE id='dn_0'), (SELECT n FROM task_denials WHERE id='dn_1')`).Scan(&n0, &n1); err != nil || n0 != 1 || n1 != 1 {
		t.Fatalf("task_denials.n: %v, %d %d", err, n0, n1)
	}
	if err := db.QueryRow(`SELECT tainted FROM delegations`).Scan(&n0); err != nil || n0 != 1 {
		t.Fatalf("the old delegation's tainted: %v, %d", err, n0)
	}
	if err := db.QueryRow(`SELECT result_sha256, result_len, reported FROM task_registry WHERE task='task_T'`).Scan(&sha, &rlen, &rep); err != nil ||
		sha.Valid || rlen.Valid || rep.Valid {
		t.Fatalf("the old task's result columns: %v %v %v %v", err, sha, rlen, rep)
	}
	var commits, alerted int
	var boot sql.NullString
	if err := db.QueryRow(`SELECT commits, boot, alerted FROM task_registry WHERE task='task_T'`).Scan(&commits, &boot, &alerted); err != nil || commits != 0 || boot.Valid || alerted != 0 {
		t.Fatalf("the old task's end alert columns (#136): %v %d %v %d", err, commits, boot, alerted)
	}
	if _, err := db.Exec(`INSERT INTO task_witness(task, lines, kinds, mismatches, bad, dropped, end_sha256, incomplete, alerted, denials, checked_at)
		VALUES('task_T', '[]', '[]', 0, 0, 0, '', 0, 0, '[]', 'late')`); err == nil {
		t.Fatal("a text checked_at went into task_witness: it is not STRICT")
	}
	var policy sql.NullString
	if err := db.QueryRow(`SELECT policy_id FROM pending WHERE id='pnd_OLD'`).Scan(&policy); err != nil || policy.Valid {
		t.Fatalf("the old row's policy_id: %v %v", err, policy)
	}
	ins := `INSERT INTO push_policies VALUES('origin','https://github.com/acme/app','R_1','boxadmin:ssh',?,?)`
	if _, err := db.Exec(ins, "pnd_A", "late"); err == nil {
		t.Fatal("a text set_at went into push_policies: it is not STRICT")
	}
	if _, err := db.Exec(ins, "pnd_A", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ins, "pnd_B", 2); err == nil {
		t.Fatal("a second policy for one remote")
	}
	db.Close()
	db2, err := OpenDB(path) // a second open finds every column there
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	if err := db2.QueryRow(`SELECT kind FROM pending WHERE id='pnd_OLD'`).Scan(&kind); err != nil || kind != "ask" {
		t.Fatalf("the old row after a second open: %v %q", err, kind)
	}
}

// #23: execute takes the row's executor: Recheck, then Effect. A Cedar Ask on repo.create (#348) makes a P whose effect
// is agentbox-git's repo.create, never its exec; a test file.write P's effect runs in rootd. A repo.create row whose
// INTENT has no RESULT is settled by looking for the repo, never by creating it again.
func TestExecutorRows(t *testing.T) {
	g := newGitRig(t)
	ran := 0
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { ran++; return nil, nil }
	row := func(name string, args, bound map[string]any) string { return g.storeP(t, name, args, bound) }
	calls := func(call string) (n int) {
		for _, c := range g.calls {
			if c["call"] == call {
				n++
			}
		}
		return n
	}
	id := row("repo.create", map[string]any{"name": "lib"}, map[string]any{"agent": "claude", "project": "lib"})
	if ap := g.approve(t, id); ap["state"] != "executed" || calls("repo.create") != 1 || calls("exec") != 0 {
		t.Fatalf("an approved repo.create: %v; %d repo.create, %d exec", ap, calls("repo.create"), calls("exec"))
	}
	id = row("file.write", map[string]any{"path": "/srv/a/x", "content": "c"}, writeBound(map[string]any{"path": "/srv/a/x", "content": "c"}))
	if ap := g.approve(t, id); ap["state"] != "executed" || ran != 1 || calls("exec") != 0 {
		t.Fatalf("an approved file.write: %v, ran %d", ap, ran)
	}
	// INTENT, then a crash before RESULT: reconcile finds the repo agentbox-git has
	id = row("repo.create", map[string]any{"name": "app"}, map[string]any{"agent": "claude", "project": "app"})
	moveTo(t, g.s.db, id, "executing")
	if err := g.s.audit(map[string]any{"type": "INTENT", "opId": id, "name": "repo.create", "origin": "gate", "args": map[string]any{"name": "app"},
		"agent": "claude", "task": g.task, "chain": []string{}, "taintEpochs": map[string]int64{}}); err != nil {
		t.Fatal(err)
	}
	before := calls("repo.create")
	if rep := g.s.reconcileRow(id); rep["state"] != "executed" || calls("repo.create") != before {
		t.Fatalf("reconcile of a repo.create: %v, %d creates", rep, calls("repo.create")-before)
	}
}
