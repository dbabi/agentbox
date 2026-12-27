package rootd

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/decide"
	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/llm"
	"agentbox/internal/ops"
)

// decideOp is g's task sending op name with args as agentboxd does on decide's path (#31): Cedar's Run, and the
// request's resolveOnly, label and receivedAt.
func (g *gitRig) decideOp(name string, args map[string]any, resolveOnly bool, label string, receivedAt int64) reply {
	b, _ := json.Marshal(args)
	r := runOp(g.s, request{Op: "task.op", Name: name, Task: g.task, Agent: "claude", Args: b, ResolveOnly: resolveOnly, ReceivedAt: receivedAt})
	if label != "" {
		r.Label = json.RawMessage(label)
	}
	return g.s.taskOp(r)
}

var comment = map[string]any{"remote": "origin", "number": 7, "body": "LGTM"}

// #31 TestResolveOnly: resolveOnly runs the floor's checks to the resolver and no further. A hit is the one fixed
// reply, with no row, binder, INTENT or effect; a miss is NOT_FOUND_OR_NOT_OWNED, kept in task_denials and held to
// the 200 ms floor. Only a side-effect op but ask.batch takes it, never with a label.
func TestResolveOnly(t *testing.T) {
	g := newGitRig(t)
	ran := 0
	g.s.cfg.TestWrite = func(string, map[string]any) (map[string]any, error) { ran++; return nil, nil }
	acts, rows := g.acts(), g.asks()
	for _, c := range []struct {
		name string
		args map[string]any
	}{{"file.write", map[string]any{"path": "/srv/claude/x", "content": "c"}}, {"gh.pr.comment", comment}, {"net.allow_domain", map[string]any{"host": "example.com", "port": 443, "reason": "docs"}}} {
		rep := g.decideOp(c.name, c.args, true, "", 0)
		if b, _ := json.Marshal(rep); string(b) != `{"ok":true,"resolveOnly":true}` {
			t.Errorf("%s: a hit's reply %s", c.name, b)
		}
	}
	if ran != 0 || g.asks() != rows || g.acts() != acts || g.execs() != 0 {
		t.Fatalf("a hit ran %d effects, made %d rows, called agentbox-git %d times or wrote to the chain", ran, g.asks()-rows, g.execs())
	}
	missFloor = 60 * time.Millisecond
	t0 := time.Now()
	rep := g.decideOp("file.write", map[string]any{"path": "/srv/other/x", "content": "c"}, true, "", time.Now().UnixMilli())
	d := denialOf(t, "file.write", map[string]any{"path": "/srv/other/x", "content": "c"}, rep)
	var by string
	g.s.db.QueryRow(`SELECT by FROM task_denials WHERE task=? AND id=?`, g.task, d.ID).Scan(&by)
	if d.Code != "NOT_FOUND_OR_NOT_OWNED" || by != "floor" || time.Since(t0) < missFloor || ran != 0 {
		t.Errorf("a miss: %s by %q after %v", d.JSON(), by, time.Since(t0))
	}
	missFloor = 0
	for _, c := range []struct {
		name  string
		args  map[string]any
		label string
	}{{"app.status", map[string]any{"app": "claude"}, ""}, {"repo.create", map[string]any{"name": "lib"}, ""},
		{"ask.batch", map[string]any{"shape": "push+pr", "ops": []any{}}, ""}, {"gh.pr.comment", comment, `{"choice":"routine","p":0.5}`}} {
		if rep := g.decideOp(c.name, c.args, true, c.label, 0); rep["reason"] != "bad_request" {
			t.Errorf("resolveOnly on %s with label %q: %v", c.name, c.label, rep)
		}
	}
}

// #31 TestLabelTaken: rootd takes a label only as {choice, p}, one of the three words and p from 0 to 1, on a
// side-effect op but ask.batch; anything else is bad_request with nothing done. A clean task's ask keeps it in
// pending.label, which pending.get returns; a tainted task's keeps none, and pending.get says tainted.
func TestLabelTaken(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	rows := g.asks()
	for _, l := range []string{`{"choice":"safe","p":0.5}`, `{"choice":"routine","p":1.5}`, `{"choice":"routine","p":-0.1}`, `{"choice":"routine","p":"0.5"}`,
		`{"choice":"routine"}`, `{"choice":"routine","p":null}`, `{"choice":"routine","p":0.5,"why":"x"}`, `null`, `"routine"`} {
		if rep := g.decideOp("gh.pr.comment", comment, false, l, 0); rep["reason"] != "bad_request" {
			t.Errorf("label %s: %v", l, rep)
		}
	}
	if rep := g.decideOp("app.status", map[string]any{"app": "claude"}, false, `{"choice":"routine","p":0.5}`, 0); rep["reason"] != "bad_request" {
		t.Errorf("a label on a read: %v", rep)
	}
	if g.asks() != rows {
		t.Fatalf("a refused label made %d rows", g.asks()-rows)
	}
	get := func(id string) map[string]any {
		var m map[string]any
		b, _ := json.Marshal(g.s.pendingGet(id))
		json.Unmarshal(b, &m)
		return m
	}
	rep := g.decideOp("gh.pr.comment", comment, false, `{"choice":"suspicious","p":0.875}`, 0)
	d := denialOf(t, "gh.pr.comment", comment, rep)
	var col sql.NullString
	g.s.db.QueryRow(`SELECT label FROM pending WHERE id=?`, d.ID).Scan(&col)
	if m := get(d.ID); d.Code != "NEEDS_SIGNATURE" || col.String != `{"choice":"suspicious","p":0.875}` || fmt.Sprint(m["label"]) != "map[choice:suspicious p:0.875]" ||
		m["tainted"] != false {
		t.Errorf("a clean ask's label: %s, column %v, pending.get %v %v", d.JSON(), col, m["label"], m["tainted"])
	}
	g.s.audit(map[string]any{"type": "TAINT", "subject": "task:" + g.task, "source": "test"})
	rep = g.decideOp("gh.pr.comment", map[string]any{"remote": "origin", "number": 8, "body": "b"}, false, `{"choice":"routine","p":0.9}`, 0)
	d = denialOf(t, "gh.pr.comment", map[string]any{"remote": "origin", "number": 8, "body": "b"}, rep)
	g.s.db.QueryRow(`SELECT label FROM pending WHERE id=?`, d.ID).Scan(&col)
	if m := get(d.ID); d.Reason != "tainted" || col.Valid || m["label"] != nil || m["tainted"] != true {
		t.Errorf("a tainted ask's label: %s, column %v, pending.get %v %v", d.JSON(), col, m["label"], m["tainted"])
	}
}

// #31 TestSigBase: the 2 s floor counts from receivedAt when it lies within the floor before rootd's receipt, else from
// rootd's receipt; the 200 ms floor always keeps rootd's receipt.
func TestSigBase(t *testing.T) {
	rec := time.UnixMilli(1_800_000_000_000)
	for _, c := range []struct {
		at   int64
		want time.Time
	}{{rec.Add(-1500 * time.Millisecond).UnixMilli(), rec.Add(-1500 * time.Millisecond)}, {rec.UnixMilli(), rec},
		{rec.Add(-sigFloor).UnixMilli(), rec.Add(-sigFloor)}, {rec.Add(-sigFloor - time.Millisecond).UnixMilli(), rec},
		{rec.Add(time.Millisecond).UnixMilli(), rec}, {0, rec}, {-1, rec}} {
		if got := sigBase(c.at, rec); !got.Equal(c.want) {
			t.Errorf("receivedAt %d: %v, want %v", c.at, got, c.want)
		}
	}
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	sigFloor, missFloor = 400*time.Millisecond, 150*time.Millisecond
	defer func() { sigFloor, missFloor = 0, 0 }()
	clk := g.clocked() // only a floor's wait moves it, so a busy machine adds nothing
	g.s.sleep = func(d time.Duration) { clk.add(d.Milliseconds()) }
	timed := func(args map[string]any, ago time.Duration) (ops.Denial, time.Duration) {
		t0 := clk.now()
		rep := g.decideOp("gh.pr.comment", args, false, "", t0.Add(-ago).UnixMilli())
		return denialOf(t, "gh.pr.comment", args, rep), clk.now().Sub(t0)
	}
	if d, took := timed(map[string]any{"remote": "origin", "number": 9, "body": "b"}, 350*time.Millisecond); d.Code != "NEEDS_SIGNATURE" || took != sigFloor-350*time.Millisecond {
		t.Errorf("an ask received 350 ms before rootd: %s after %v, want its floor from the gate's receipt", d.Code, took)
	}
	if d, took := timed(map[string]any{"remote": "origin", "number": 10, "body": "b"}, 5*time.Second); d.Code != "NEEDS_SIGNATURE" || took != sigFloor {
		t.Errorf("an ask received 5 s before rootd: %s after %v, want its floor from rootd's receipt", d.Code, took)
	}
	if d, took := timed(map[string]any{"remote": "nosuch", "number": 11, "body": "b"}, 100*time.Millisecond); d.Code != "NOT_FOUND_OR_NOT_OWNED" || took != missFloor {
		t.Errorf("a miss received 100 ms before rootd: %s after %v, want its floor from rootd's receipt", d.Code, took)
	}
}

// #31 TestLabelPath: a label reaches pending.label, pending.get and the phone's pending.get alone. The NEEDS_SIGNATURE
// reply, ask.status, a quote, a denial, the audit chain, the stored P and ntfy hold none of it.
func TestLabelPath(t *testing.T) {
	g := newGitRig(t)
	g.s.db.Exec(`UPDATE task_registry SET asks_budget=10 WHERE task=?`, g.task)
	const l = `{"choice":"suspicious","p":0.123456789}` // a p no other byte holds
	var replies []string
	keep := func(rep reply) { b, _ := json.Marshal(rep); replies = append(replies, string(b)) }
	rep := g.decideOp("gh.pr.comment", comment, false, l, 0)
	keep(rep)
	d := denialOf(t, "gh.pr.comment", comment, rep)
	keep(g.op("ask.status", map[string]any{"id": d.ID}))
	keep(g.op("ask.quote", map[string]any{"ops": []any{map[string]any{"name": "gh.pr.comment", "args": comment}}}))
	keep(g.decideOp("gh.pr.comment", map[string]any{"remote": "nosuch", "number": 7, "body": "b"}, false, l, 0))
	var op string
	g.s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, d.ID).Scan(&op)
	g.mu.Lock()
	alerts := strings.Join(g.alerts, "\n")
	g.mu.Unlock()
	for name, b := range map[string]string{"replies": strings.Join(replies, "\n"), "audit": g.chain(), "P": op, "ntfy": alerts} {
		if strings.Contains(b, "0.123456789") || strings.Contains(b, "suspicious") {
			t.Errorf("%s holds the label: %s", name, b)
		}
	}
	if b, _ := json.Marshal(g.s.pendingGet(d.ID)); !strings.Contains(string(b), `"label":`+l) {
		t.Errorf("pending.get: %s", b)
	}
}

// #31 TestLabelClause is §15's label clause as a golden test: for every op with a template, an injected label never
// changes P, H, the class or the channel, and never reaches ntfy. Each op's P from internal/render's fixtures is a
// clean task's ask, made twice at one clock, nonce and audit head, with no label and then with one: the stored P and H,
// the NEEDS_SIGNATURE reply, whose channel is its op's own or cli, and the ntfy alert are the same bytes but for the
// pending id, no alert holds a label's word, and only pending.label differs. The class is the registry's, which no
// input of a row reads. A human's op is no task's to ask: a task.op of one with a label makes no row.
func TestLabelClause(t *testing.T) {
	var fixtures []struct {
		Name, P   string
		Plaintext map[string]string
	}
	b, err := os.ReadFile(filepath.Join("..", "render", "testdata", "single.json"))
	if err != nil || json.Unmarshal(b, &fixtures) != nil {
		t.Fatalf("render's fixtures: %v", err)
	}
	g := newGitRig(t)
	g.s.denyHour, g.s.denyTask = nil, nil // a DENY record is sent late, and would move the audit head between two asks
	now := time.UnixMilli(1_800_000_000_000)
	g.s.now = func() time.Time { return now }
	g.s.fixed = func(kind string) string {
		if kind == "nonce" {
			return strings.Repeat("ab", 16)
		}
		return ids.New(kind)
	}
	label := &ops.Label{Choice: "suspicious", P: 0.97}
	seen := map[string]bool{}
	for _, f := range fixtures {
		p, err := approval.ParseP([]byte(f.P))
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		o, _ := ops.Lookup(p.Name)
		raw := func(m map[string]any) map[string]any {
			out := maps.Clone(m)
			for k, v := range m {
				if _, ok := v.(approval.Hashed); ok {
					out[k] = f.Plaintext[k]
				}
			}
			return out
		}
		if !o.AgentCallable() {
			// a human's op: its P is a human-started one, which no task.op makes, so no label can reach it
			rows := g.asks()
			b, _ := json.Marshal(raw(p.Args))
			rep := g.s.taskOp(runOp(g.s, request{Op: "task.op", Name: o.Name, Task: g.task, Agent: "claude", Args: b, Label: json.RawMessage(`{"choice":"routine","p":1}`)}))
			if d, _ := rep["denial"].(ops.Denial); g.asks() != rows || rep["reason"] != "bad_request" && d.Code != "FLOOR_NEVER" {
				t.Errorf("%s from a task, with a label: %v", f.Name, rep)
			}
			seen[o.Name] = true
			continue
		}
		task, _ := g.startTask(t)
		row, rep := g.s.liveTask(task, "claude", o.Name)
		if rep != nil {
			t.Fatal(rep)
		}
		ask := func(l *ops.Label) (stored [3]string, sig, alert string, col sql.NullString) {
			g.mu.Lock()
			g.alerts = nil
			g.mu.Unlock()
			id := ids.New(ids.Pending)
			rep := g.s.submit(o, row, id, binding{args: raw(p.Args), bound: raw(p.Bound)}, ops.Taint{}, map[string]int64{"task:" + task: 0}, "always",
				g.s.policyDigest(), l)
			d, ok := rep["denial"].(ops.Denial)
			if !ok || d.Code != "NEEDS_SIGNATURE" || d.ID != id {
				t.Fatalf("%s: %v", f.Name, rep)
			}
			if g.s.db.QueryRow(`SELECT op, h, plaintext, label FROM pending WHERE id=?`, id).Scan(&stored[0], &stored[1], &stored[2], &col) != nil {
				t.Fatalf("%s: no row", f.Name)
			}
			g.s.db.Exec(`DELETE FROM pending WHERE id=?`, id) // so the next ask is a new row of the same P
			g.s.db.Exec(`UPDATE task_registry SET asks_used=0 WHERE task=?`, task)
			g.mu.Lock()
			defer g.mu.Unlock()
			return stored, strings.ReplaceAll(string(d.JSON()), id, "ID"), strings.ReplaceAll(strings.Join(g.alerts, "\n"), id, "ID"), col
		}
		p0, sig0, alert0, col0 := ask(nil)
		p1, sig1, alert1, col1 := ask(label)
		switch {
		case p0 != p1:
			t.Errorf("%s: P or H moved with a label:\n%v\n%v", f.Name, p0, p1)
		case sig0 != sig1:
			t.Errorf("%s: the reply moved with a label: %s, %s", f.Name, sig0, sig1)
		case alert0 != alert1 || alert0 == "" || strings.ContainsAny(alert1, "%") || strings.Contains(alert1, label.Choice) || strings.Contains(alert1, "0.97"):
			t.Errorf("%s: ntfy %q, with a label %q", f.Name, alert0, alert1)
		case col0.Valid || col1.String != `{"choice":"suspicious","p":0.97}`:
			t.Errorf("%s: pending.label %v, then %v", f.Name, col0, col1)
		}
		seen[o.Name] = true
	}
	for _, o := range ops.Registry {
		if len(o.Fields) > 0 && !seen[o.Name] {
			t.Errorf("%s has a template, and render's fixtures no P of it", o.Name)
		}
	}
}

// #31 TestDecideWatch: with the pinned model in place, decide's socket missing at two ticks in a row raises one ALERT
// decide_off and one ntfy alert, then none for the rest of the hour, also across a gap; one an hour while it stays
// missing. With no model, none: model_missing is that alert. agentbox status's decide section says on or off, since
// when, and the last alert.
func TestDecideWatch(t *testing.T) {
	dir, err := os.MkdirTemp("", "dw") // a short path for the socket
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	now := time.Unix(1_900_000_000, 0)
	var mu sync.Mutex
	var recs []map[string]any
	var alerts []string
	s := &server{now: func() time.Time { return now }, cfg: Config{Model: filepath.Join(dir, "m.gguf"), DecideSock: filepath.Join(dir, "llama.sock"),
		Alert: func(title, msg string) error {
			mu.Lock()
			defer mu.Unlock()
			alerts = append(alerts, title+": "+msg)
			return nil
		}},
		audit: func(r map[string]any) error { mu.Lock(); defer mu.Unlock(); recs = append(recs, r); return nil }}
	count := func(want int) (a, n int) {
		untilEnough(func() bool { // the alert goes out on its own goroutine
			mu.Lock()
			defer mu.Unlock()
			a, n = len(recs), len(alerts)
			return min(a, n) >= want
		})
		return a, n
	}
	tick := func(after time.Duration, want int) {
		t.Helper()
		now = now.Add(after)
		s.checkDecide()
		if a, n := count(want); a != want || n != want {
			t.Fatalf("after %v more: %d records, %d alerts, want %d", after, a, n, want)
		}
	}
	tick(0, 0)
	tick(2*time.Hour, 0) // no model: model_missing says it
	m, _ := os.Create(s.cfg.Model)
	m.Truncate(llm.ModelBytes)
	m.Close()
	tick(time.Minute, 0) // a tick's grace
	tick(time.Minute, 1)
	if b, _ := json.Marshal(recs[0]); string(b) != `{"reason":"decide_off","type":"ALERT"}` || !strings.HasPrefix(alerts[0], "agentbox: decide is off: ") {
		t.Errorf("record %s, alert %q", b, alerts[0])
	}
	if st := s.decideStatus(); st["state"] != "off" || st["offSince"] == nil || st["alerted"] == nil || st["socket"] != s.cfg.DecideSock {
		t.Errorf("status while off: %v", st)
	}
	tick(30*time.Minute, 1)
	ln, err := net.Listen("unix", s.cfg.DecideSock)
	if err != nil {
		t.Fatal(err)
	}
	tick(time.Minute, 1)
	if st := s.decideStatus(); st["state"] != "on" || st["offSince"] != nil {
		t.Errorf("status once on: %v", st)
	}
	ln.Close()
	tick(time.Minute, 1)
	tick(time.Minute, 1) // missing again, but within the hour of the last alert
	tick(time.Hour, 2)
}

// #983 TestDecideSlow: once agentboxd has found this box too slow for decide, rootd raises one ALERT decide_slow and one
// ntfy alert with the time measured, and none after that, not even a day on. A box that is fast enough raises none, nor
// does an agentboxd that doesn't know yet, doesn't answer or doesn't have the call. agentbox status's decide section says
// which it is.
func TestDecideSlow(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "ds") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	old := svcDir
	svcDir = dir
	defer func() { svcDir = old }()
	var mu sync.Mutex
	var speed decide.Speed
	var recs []map[string]any
	var alerts []string
	now := time.Unix(1_900_000_000, 0)
	s := &server{now: func() time.Time { return now }, cfg: Config{DecideSock: filepath.Join(dir, "llama.sock"),
		Alert: func(title, msg string) error {
			mu.Lock()
			defer mu.Unlock()
			alerts = append(alerts, title+": "+msg)
			return nil
		}},
		audit: func(r map[string]any) error { mu.Lock(); defer mu.Unlock(); recs = append(recs, r); return nil }}
	up, err := net.Listen("unix", s.cfg.DecideSock)
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	want := 0
	check := func(name, state, says string, why any) {
		t.Helper()
		s.checkDecideSpeed()
		var a, n int
		untilEnough(func() bool { // the alert goes out on its own goroutine
			mu.Lock()
			defer mu.Unlock()
			a, n = len(recs), len(alerts)
			return min(a, n) >= want
		})
		if a != want || n != want {
			t.Fatalf("%s: %d records, %d alerts, want %d", name, a, n, want)
		}
		if st := s.decideStatus(); st["state"] != state || st["why"] != why || st["speed"] != says {
			t.Errorf("%s: status %v, want %s, %v, %q", name, st, state, why, says)
		}
	}
	check("no agentboxd", "on", "unknown: agentboxd gave no answer: "+ErrNoSvc.Error(), nil)
	gl, err := net.Listen("unix", filepath.Join(dir, "svc-gate.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer gl.Close()
	g := &gate.Server{}
	go func() {
		for {
			c, err := gl.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			mu.Lock()
			g := g
			mu.Unlock()
			b, _ := json.Marshal(g.Control(line))
			c.Write(append(b, '\n'))
			c.Close()
		}
	}()
	check("an agentboxd from before #983", "on", `unknown: agentboxd gave no answer: agentboxd's answer "{\"error\":\"unknown call\",\"ok\":false}\n"`, nil)
	mu.Lock()
	g = &gate.Server{Speed: func() decide.Speed { mu.Lock(); defer mu.Unlock(); return speed }}
	mu.Unlock()
	set := func(v decide.Speed) { mu.Lock(); speed = v; mu.Unlock() }
	const ms = time.Millisecond
	check("not measured", "on", "not measured yet", nil)
	set(decide.Speed{Took: 812 * ms})
	check("slow so far", "on", "not known yet: a typical question took 812ms at best so far, and decide needs 450ms or less", nil)
	set(decide.Speed{Known: true, Took: 240 * ms})
	check("fast", "on", "a typical question takes 240ms, and decide needs 450ms or less", nil)
	set(decide.Speed{Known: true, Slow: true, Took: 812 * ms})
	want = 1
	const says = "a typical question takes 812ms, and decide needs 450ms or less"
	check("slow", "off", says, "this box is too slow")
	if b, _ := json.Marshal(recs[0]); string(b) != `{"reason":"decide_slow","type":"ALERT"}` ||
		!strings.HasPrefix(alerts[0], "agentbox: decide is off, this box is too slow: ") || !strings.Contains(alerts[0], "takes 812ms on this box, and decide needs 450ms or less") {
		t.Errorf("record %s, alert %q", b, alerts[0])
	}
	now = now.Add(25 * time.Hour)
	check("still slow a day on", "off", says, "this box is too slow")
	up.Close()
	check("slow, and no socket", "off", says, "its socket is missing")
}
