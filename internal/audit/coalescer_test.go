package audit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// clock is a Coalescer's injected clock.
type clock struct{ t time.Time }

func (c *clock) now() time.Time         { return c.t }
func (c *clock) add(d time.Duration)    { c.t = c.t.Add(d) }
func (c *clock) ms(d time.Duration) any { return c.t.Add(d).UnixMilli() }

// queued drains c's queue, the records Run would send, in order. Each must pass auditd's sink check.
func queued(t *testing.T, c *Coalescer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for {
		select {
		case r := <-c.q:
			body := map[string]any{}
			for k, v := range r {
				if k != "type" {
					body[k] = v
				}
			}
			b, _ := json.Marshal(body)
			if err := ops.CheckDenyRecord(r["type"].(string), b); err != nil {
				t.Fatalf("%s %s: auditd refuses it: %v", r["type"], b, err)
			}
			out = append(out, r)
		default:
			return out
		}
	}
}

// one checks that recs is one record of typ with exactly the fields want.
func one(t *testing.T, recs []map[string]any, typ string, want map[string]any) {
	t.Helper()
	want["type"] = typ
	if len(recs) != 1 || fmt.Sprint(recs[0]) != fmt.Sprint(want) {
		t.Fatalf("records %v, want one %v", recs, want)
	}
}

// §9's DENY rule (#284): one record per refusal per 60 s. A repeat in the window gets the first one's id and sends
// nothing; when the window ends, one more record under that id gives the count and the span. last is first plus the
// span on the monotonic clock, so a backward clock step can't put it before first (#222). A detail is cut to 1 KiB of
// valid UTF-8, as the sink takes it.
func TestCoalescer(t *testing.T) {
	clk := &clock{t: time.UnixMilli(1_800_000_000_000)}
	c := &Coalescer{Send: func(map[string]any) error { return nil }, Now: clk.now}
	task := ids.New(ids.Task)
	deny := func(host, detail string) (ops.DenyRecord, string) {
		r := ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EGRESS_NOT_ALLOWLISTED", By: "proxy", Task: task, Agent: "ga",
			Subject: &ops.Subject{Host: host, Port: 443}, Detail: detail}
		return r, c.Deny(r)
	}
	sub := func(host string) ops.Subject { return ops.Subject{Host: host, Port: 443} }
	r0, id := deny("unlisted.example.com", "first")
	if id != r0.ID {
		t.Fatalf("a first refusal got %s, not its own id %s", id, r0.ID)
	}
	one(t, queued(t, c), "DENY", map[string]any{"id": id, "code": "EGRESS_NOT_ALLOWLISTED", "by": "proxy", "task": task,
		"agent": "ga", "subject": sub("unlisted.example.com"), "detail": "first", "count": int64(1), "first": clk.ms(0), "last": clk.ms(0)})
	t0 := clk.t
	clk.add(30 * time.Second)
	if _, got := deny("unlisted.example.com", "second"); got != id {
		t.Fatalf("a repeat in the window got %s, not the window's id %s", got, id)
	}
	if q := queued(t, c); len(q) != 0 {
		t.Fatalf("a repeat sent %v", q)
	}
	r2, got := deny("other.example.com", "")
	if q := queued(t, c); got != r2.ID || len(q) != 1 || q[0]["id"] != r2.ID {
		t.Fatalf("another subject: id %s (own %s), records %v", got, r2.ID, q)
	}
	clk.add(30 * time.Second) // t0 + 60 s: the first window ends; the other one (from t0 + 30 s) stays open
	c.tick()
	one(t, queued(t, c), "DENY", map[string]any{"id": id, "code": "EGRESS_NOT_ALLOWLISTED", "by": "proxy", "task": task,
		"agent": "ga", "subject": sub("unlisted.example.com"), "detail": "first", "count": int64(2), "first": t0.UnixMilli(),
		"last": t0.Add(30 * time.Second).UnixMilli()})
	if r, got := deny("unlisted.example.com", "third"); got != r.ID || len(queued(t, c)) != 1 {
		t.Fatalf("a refusal after its window: id %s, want its own %s, as a new record", got, r.ID)
	}
	// past 60 s a window is over even before the tick ends it: the next refusal is a record of its own
	clk.add(35 * time.Second)
	if r, got := deny("other.example.com", ""); got != r.ID || len(queued(t, c)) != 1 {
		t.Fatalf("a refusal 65 s after its window began: id %s, want its own %s, as a new record", got, r.ID)
	}

	// a backward clock step between a refusal and its repeat: last is first, never before it. Flush ends the task's
	// windows; only this one has a repeat to count.
	_, id = deny("step.example.com", "\xff"+strings.Repeat("é", 600))
	queued(t, c)
	clk.add(-time.Hour)
	deny("step.example.com", "")
	c.Flush(task)
	q := queued(t, c)
	if len(q) != 1 || q[0]["id"] != id || q[0]["count"] != int64(2) || q[0]["last"] != q[0]["first"] {
		t.Fatalf("Flush after a backward clock step sent %v, want the window's count with last = first", q)
	}
	if d := q[0]["detail"].(string); len(d) != 1023 || !utf8.ValidString(d) || !strings.HasPrefix(d, "?é") {
		t.Fatalf("the detail is %d bytes (valid UTF-8 %v), want the first 1023 of the first refusal's", len(d), utf8.ValidString(d))
	}
}

// The cap (#284): a group, one task's refusals by one enforcer, sends at most 500 records. Past that a refusal sends
// nothing but is counted, and gets the id of the group's last record, so every id a task is given has a record (#428);
// an ask keeps its own, which the task waits on. Flush at the task's end sends the count as one DENY_FLOOD{task, by,
// count} after the windows' counts. Repeats of an open window are counted in it, cap or not. Another task and another
// enforcer have their own group. A group with no task (rootd's, one per broker) ends with each Period.
func TestCoalescerCap(t *testing.T) {
	clk := &clock{t: time.UnixMilli(1_800_000_000_000)}
	c := &Coalescer{Send: func(map[string]any) error { return nil }, Now: clk.now}
	task, other := ids.New(ids.Task), ids.New(ids.Task)
	rec := func(task, by string, i int) ops.DenyRecord {
		return ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EGRESS_NAME_REJECTED", What: "non_public", By: by, Task: task,
			Subject: &ops.Subject{Host: fmt.Sprintf("h%d.example.com", i), Port: 443}}
	}
	last := ""
	for i := range 510 {
		r := rec(task, "proxy", i)
		if i < 500 {
			last = r.ID
		}
		if got := c.Deny(r); got != last {
			t.Fatalf("refusal %d got %s, want %s: its own id, or the 500th's past the cap", i, got, last)
		}
	}
	if n := len(queued(t, c)); n != 500 {
		t.Fatalf("510 refusals for one task sent %d records, want 500", n)
	}
	ask := rec(task, "proxy", 600)
	ask.ID = ids.New(ids.Pending)
	if got := c.Deny(ask); got != ask.ID {
		t.Fatalf("an ask past the cap got %s, not its own id", got)
	}
	first := rec(task, "proxy", 0)
	if c.Deny(first) == first.ID { // h0's window is open: a repeat, not a refusal past the cap
		t.Fatal("a repeat of an open window got its own id")
	}
	c.Deny(rec(other, "proxy", 0))
	c.Deny(rec(task, "keys", 0))
	if n := len(queued(t, c)); n != 2 {
		t.Fatalf("another task and another enforcer sent %d records, want 2: each has its own cap", n)
	}
	c.Flush(task)
	q := queued(t, c)
	if len(q) != 2 || q[0]["type"] != "DENY" || q[0]["count"] != int64(2) {
		t.Fatalf("Flush sent %v, want h0's count, then one DENY_FLOOD", q)
	}
	one(t, q[1:], "DENY_FLOOD", map[string]any{"task": task, "by": "proxy", "count": 11})
	c.Flush(task)
	if q := queued(t, c); len(q) != 0 {
		t.Fatalf("a second Flush sent %v", q)
	}
	if r := rec(task, "proxy", 0); c.Deny(r) != r.ID || len(queued(t, c)) != 1 {
		t.Fatal("after Flush, the task's next refusal is not a record of its own")
	}
	c.Flush(other) // the other task skipped nothing: no DENY_FLOOD
	if q := queued(t, c); len(q) != 0 {
		t.Fatalf("Flush of a task under its cap sent %v", q)
	}

	p := &Coalescer{Send: func(map[string]any) error { return nil }, Now: clk.now, Period: time.Hour}
	for i := range 501 {
		last = p.Deny(rec("", "keys", i))
	}
	if n := len(queued(t, p)); n != 500 {
		t.Fatalf("501 refusals in one group sent %d records, want 500", n)
	}
	clk.add(59 * time.Minute)
	p.tick() // the windows end, with no repeat; the period goes on
	if q := queued(t, p); len(q) != 0 {
		t.Fatalf("before the period's end: %v", q)
	}
	if p.Deny(rec("", "keys", 600)) != last || len(queued(t, p)) != 0 {
		t.Fatal("past the cap in the same period, a refusal sent a record, or got an id with none")
	}
	clk.add(time.Minute)
	p.tick()
	one(t, queued(t, p), "DENY_FLOOD", map[string]any{"by": "keys", "count": 2})
	if r := rec("", "keys", 700); p.Deny(r) != r.ID || len(queued(t, p)) != 1 {
		t.Fatal("in the next period, a refusal sent no record")
	}
}

// One task's refusals drop no other task's record (#428): with none sent yet, the queue takes all that 16 tasks past
// their cap send, which is 500 records, 500 counts and a DENY_FLOOD each.
func TestCoalescerQueue(t *testing.T) {
	c := &Coalescer{}
	for range 16 {
		task := ids.New(ids.Task)
		for i := range 2 * (denyCap + 1) {
			c.Deny(ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EGRESS_NOT_ALLOWLISTED", By: "proxy", Task: task,
				Subject: &ops.Subject{Host: fmt.Sprintf("h%d.example.com", i%(denyCap+1)), Port: 443}})
		}
		c.Flush(task)
	}
	if n, want := len(c.q), 16*(2*denyCap+1); n != want {
		t.Fatalf("the queue took %d records, want all %d", n, want)
	}
}

// An attach session's socket (#90) refuses under the session's id: its refusals have their own windows and cap, and
// Flush at the session's end sends their count and DENY_FLOOD, but no record names the session as its task, which the
// sink takes only as a task id.
func TestCoalescerSession(t *testing.T) {
	c := &Coalescer{}
	ses := ids.New(ids.Session)
	r := ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EGRESS_NOT_ALLOWLISTED", What: "session", By: "proxy", Task: ses,
		Agent: "ga", Subject: &ops.Subject{Host: "registry.example.com", Port: 443}}
	c.Deny(r)
	c.Deny(r)
	c.groups[denyGroup{task: ses, by: "proxy"}].sent = denyCap
	r.Subject = &ops.Subject{Host: "other.example.com", Port: 443}
	c.Deny(r)
	c.Flush(ses)
	q := queued(t, c)
	if len(q) != 3 || q[1]["count"] != int64(2) || q[2]["type"] != "DENY_FLOOD" || q[2]["count"] != 1 {
		t.Fatalf("records %v, want the refusal, its count and a DENY_FLOOD of 1", q)
	}
	for _, rec := range q {
		if _, ok := rec["task"]; ok {
			t.Errorf("%v names the session as its task", rec)
		}
	}
}

// An app's refusals (#750) go out in the app form: its M and no task. Its windows and its cap are its own, apart from
// another app's of the same subject, and FlushApp at its revoke sends their counts and its DENY_FLOOD, and no other
// app's.
func TestCoalescerApp(t *testing.T) {
	c := &Coalescer{}
	deny := func(m int64, i int) (ops.DenyRecord, string) {
		r := ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EGRESS_NOT_ALLOWLISTED", What: "app", By: "proxy", App: &m,
			Subject: &ops.Subject{Host: fmt.Sprintf("h%d.example.com", i), Port: 443}}
		return r, c.Deny(r)
	}
	r7, id7 := deny(7, 0)
	r8, id8 := deny(8, 0)
	if id7 != r7.ID || id8 != r8.ID {
		t.Fatalf("two apps' refusals of one host got %s and %s: each is its own", id7, id8)
	}
	if _, id := deny(7, 0); id != id7 {
		t.Fatalf("a repeat got %s, not the window's id %s", id, id7)
	}
	q := queued(t, c)
	if len(q) != 2 || q[0]["app"] != int64(7) || q[1]["app"] != int64(8) || q[0]["task"] != nil {
		t.Fatalf("records %v, want app 7's and app 8's, with no task", q)
	}
	c.groups[denyGroup{app: 7, by: "proxy"}].sent = denyCap
	deny(7, 1)
	if _, id := deny(8, 1); id == id8 || len(queued(t, c)) != 1 {
		t.Fatal("app 7 past its cap: app 8's next refusal sent no record of its own")
	}
	c.FlushApp(7)
	q = queued(t, c)
	if len(q) != 2 || q[0]["id"] != id7 || q[0]["count"] != int64(2) || q[0]["app"] != int64(7) {
		t.Fatalf("FlushApp sent %v, want h0's count, then one DENY_FLOOD", q)
	}
	one(t, q[1:], "DENY_FLOOD", map[string]any{"app": int64(7), "by": "proxy", "count": 1})
	if len(c.wins) != 2 || len(c.groups) != 1 {
		t.Fatalf("after app 7's revoke: %d windows and %d groups, want app 8's 2 and 1", len(c.wins), len(c.groups))
	}
}

// rootd's NEEDS_SIGNATURE records (#349): an ask is a refusal of its own, keyed by its pending id. Two asks of one key
// otherwise each send their own record under their own id; a resubmission of one in its window is a repeat of it.
func TestCoalescerAsks(t *testing.T) {
	c := &Coalescer{}
	task := ids.New(ids.Task)
	ask := func(id string) string {
		return c.Deny(ops.DenyRecord{ID: id, Code: "NEEDS_SIGNATURE", By: "floor", Task: task, Agent: "ga", Op: "gh.pr.comment",
			Subject: &ops.Subject{Remote: "origin"}})
	}
	p1, p2 := ids.New(ids.Pending), ids.New(ids.Pending)
	if got := ask(p1); got != p1 {
		t.Fatalf("the first ask's record is under %s, not %s", got, p1)
	}
	if got := ask(p2); got != p2 {
		t.Fatalf("a second ask of the same key took the first one's record: %s", got)
	}
	if got := ask(p1); got != p1 {
		t.Fatalf("a resubmission of the first: %s", got)
	}
	c.Flush(task)
	q := queued(t, c)
	if len(q) != 3 || q[0]["id"] != p1 || q[1]["id"] != p2 || q[2]["id"] != p1 || q[2]["count"] != int64(2) {
		t.Fatalf("records %v, want one per ask and the first's count of 2", q)
	}
}

// auditd ACKs what the proxy's coalescer sends on proxy.sock: a refusal, its window's count and a DENY_FLOOD.
func TestCoalescerAuditd(t *testing.T) {
	b := newBox(t)
	c := &Coalescer{}
	task := ids.New(ids.Task)
	r := ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EGRESS_DIAL_FAILED", What: "refused", By: "proxy", Task: task, Agent: "ga",
		Subject: &ops.Subject{Host: "registry.example.com", Port: 443}, Detail: "dial refused: dial tcp 192.0.2.1:443: connect: connection refused"}
	c.Deny(r)
	c.Deny(r)
	c.groups[denyGroup{task: task, by: "proxy"}].sent = denyCap
	r.Subject = &ops.Subject{Host: "other.example.com", Port: 443}
	c.Deny(r)
	c.Flush(task)
	q := queued(t, c)
	if len(q) != 3 || q[1]["count"] != int64(2) || q[2]["type"] != "DENY_FLOOD" {
		t.Fatalf("records %v, want the refusal, its count and a DENY_FLOOD", q)
	}
	for _, rec := range q {
		l, _ := json.Marshal(rec)
		b.ok("proxy", string(l))
	}
}

// The ALERTs a task's own repeats raise (#395) follow the same rule: one record per (task, reason, what) a minute,
// with a count, first and last; a repeat in the window only counts, and the window's end sends the count. A (task,
// reason) sends at most 500, apart from the task's DENYs and its other reasons, and Flush sends the count past that as
// one ALERT alert_flood. auditd takes each from rootd.
func TestCoalescerAlert(t *testing.T) {
	b := newBox(t)
	clk := &clock{t: time.UnixMilli(1_800_000_000_000)}
	c := &Coalescer{Send: func(map[string]any) error { return nil }, Now: clk.now}
	task := ids.New(ids.Task)
	var sent []map[string]any
	drain := func() []map[string]any { q := queued(t, c); sent = append(sent, q...); return q }
	hit := func(op string) {
		c.Alert(op, map[string]any{"type": "ALERT", "reason": "exfil_canary", "task": task, "op": op})
	}
	hit("repo.push")
	one(t, drain(), "ALERT", map[string]any{"reason": "exfil_canary", "task": task, "op": "repo.push", "count": int64(1),
		"first": clk.ms(0), "last": clk.ms(0)})
	t0 := clk.t
	clk.add(30 * time.Second)
	hit("repo.push")
	hit("llm") // another op: a record of its own
	if q := drain(); len(q) != 1 || q[0]["op"] != "llm" {
		t.Fatalf("a repeat and another op sent %v, want the other op's record alone", q)
	}
	clk.add(30 * time.Second)
	c.tick()
	one(t, drain(), "ALERT", map[string]any{"reason": "exfil_canary", "task": task, "op": "repo.push", "count": int64(2),
		"first": t0.UnixMilli(), "last": t0.Add(30 * time.Second).UnixMilli()})
	for range 600 { // a hit a minute: each opens a window, until the 500th record
		clk.add(time.Minute)
		hit("repo.push")
	}
	if n := len(queued(t, c)); n != 498 {
		t.Fatalf("600 more hits, a minute apart, sent %d records, want the 498 left of the 500", n)
	}
	c.Alert("", map[string]any{"type": "ALERT", "reason": "push_secret", "task": task, "rules": []string{"github-pat"}})
	d := ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EXFIL_CANARY", By: "floor", Task: task, Op: "repo.push"}
	if c.Deny(d) != d.ID || len(drain()) != 2 {
		t.Fatal("past the canary's cap, another reason or a DENY sent no record of its own")
	}
	c.Flush(task)
	one(t, drain(), "ALERT", map[string]any{"reason": "alert_flood", "alert": "exfil_canary", "task": task, "count": 102})
	for _, rec := range sent {
		l, _ := json.Marshal(rec)
		b.ok("rootd", string(l))
	}
}

// Run sends each queued record with Send, in order; a failed send is only logged. It ends with its context.
func TestCoalescerRun(t *testing.T) {
	got := make(chan map[string]any, 2)
	c := &Coalescer{Send: func(r map[string]any) error { got <- r; return errors.New("auditd down") }}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.Run(ctx); close(done) }()
	a := ops.DenyRecord{ID: ids.New(ids.Denial), Code: "AUDIT_UNAVAILABLE", By: "proxy"}
	b := ops.DenyRecord{ID: ids.New(ids.Denial), Code: "EGRESS_WRONG_ROUTE", What: "plain_http", By: "proxy"}
	c.Deny(a)
	c.Deny(b)
	for _, want := range []string{a.ID, b.ID} {
		select {
		case r := <-got:
			if r["id"] != want {
				t.Fatalf("sent %v, want %s next", r, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("Run sent nothing")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run outlived its context")
	}
}

// #738: a refusal's limit is its record's, as the sink and gen/audit-deny.v1.json take it: an admission refusal's cap,
// and a BUSY's too, which its reply never shows. A record with no limit has none.
func TestCoalescerLimit(t *testing.T) {
	clk := &clock{t: time.UnixMilli(1_800_000_000_000)}
	c := &Coalescer{Send: func(map[string]any) error { return nil }, Now: clk.now}
	task, lim := ids.New(ids.Task), int64(65536)
	id := c.Deny(ops.DenyRecord{ID: ids.New(ids.Denial), Code: "ADMISSION_REJECTED", What: "file_too_large", By: "floor", Task: task, Op: "file.write", Limit: &lim})
	one(t, queued(t, c), "DENY", map[string]any{"id": id, "code": "ADMISSION_REJECTED", "what": "file_too_large", "by": "floor", "task": task,
		"op": "file.write", "limit": int64(65536), "count": int64(1), "first": clk.ms(0), "last": clk.ms(0)})
	id = c.Deny(ops.DenyRecord{ID: ids.New(ids.Denial), Code: "BUSY", By: "floor", Task: task, Op: "file.write"})
	one(t, queued(t, c), "DENY", map[string]any{"id": id, "code": "BUSY", "by": "floor", "task": task, "op": "file.write",
		"count": int64(1), "first": clk.ms(0), "last": clk.ms(0)})
}
