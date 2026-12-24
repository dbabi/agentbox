package audit

import (
	"context"
	"log"
	"maps"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// §9's DENY producer rule.
const (
	denyWindow = time.Minute // one record per refusal per window; a repeat in it gets the first one's id
	denyCap    = 500         // records per group; past it, only DENY_FLOOD's count
	denyQueue  = 16 << 10    // records waiting for Run: 16 groups' 500, each with its count and a DENY_FLOOD; more are dropped
)

// Coalescer is a producer's DENY sender (ARCHITECTURE.md §9, #284). It sends one record per refusal per minute: a
// repeat in that window gets the first one's id and sends nothing, and when the window ends one more record under
// that id gives the count. A group, the records of one task (or attach session, or app) by one enforcer, sends at most
// 500; past that it only counts, and sends the count as one DENY_FLOOD{task, by, count}, or {app, by, count}, at Flush
// or FlushApp (the task's end, the app's revoke) or at the end of each Period. Records go out best-effort from Run's one
// goroutine, so a refusal never waits on auditd. Alert sends the ALERTs that a task's own repeats raise by the same
// rule (#395).
//
// shortcut: a refusal that races Flush, such as a CONNECT still dialing at its task's revoke, starts a group that
// only a restart clears; drop a flushed task's late groups if revokes ever leave many.
type Coalescer struct {
	Send   func(rec map[string]any) error // one record on the producer's auditd socket; an error is only logged
	Period time.Duration                  // how often every group's count ends; 0: only at Flush
	Now    func() time.Time               // nil: time.Now
	Tick   time.Duration                  // how often Run ends the windows a minute old and checks Period; 0: 10 s

	mu     sync.Mutex
	q      chan map[string]any
	wins   map[denyKey]*denyWin
	groups map[denyGroup]*denyCount
	period time.Time // the current period's start
}

// denyKey is a refusal but its id, detail and times: §9's (task, code, what, subject), or an app's (app, code, what,
// subject) with app its M (#750), and the enforcer, agent and op.
// An ask's NEEDS_SIGNATURE is a refusal of its own: its key holds its pending id, so two asks never share one record,
// and each is under its own id (#349).
type denyKey struct {
	code, what, by, task, agent, op, pending string
	app                                      int64
	sub                                      ops.Subject
	alert                                    bool // an Alert window: code is the ALERT's reason
}

// denyGroup is a task's or an app's records by one enforcer, or with alert, a task's ALERTs of one reason, in by.
type denyGroup struct {
	task, by string
	app      int64
	alert    bool
}

type denyCount struct {
	sent, skipped int
	last          string // the id of the group's last record, which each refusal past the cap gets
}

type denyWin struct {
	r           ops.DenyRecord // a DENY's fields; an ALERT's window keeps only its count here
	alert       map[string]any // an Alert window's record; nil: a DENY
	first, last time.Time
}

// Deny records one refusal and returns the id its reply carries: r.ID, or the id of the open window r repeats. r has
// every field but count and times; a detail is cut to the sink's 1 KiB.
func (c *Coalescer) Deny(r ops.DenyRecord) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	k := denyKey{code: r.Code, what: r.What, by: r.By, task: r.Task, agent: r.Agent, op: r.Op}
	if ids.Is(ids.Pending, r.ID) {
		k.pending = r.ID
	}
	if r.Subject != nil {
		k.sub = *r.Subject
	}
	if r.App != nil {
		k.app = *r.App
	}
	return c.add(k, denyGroup{task: r.Task, by: r.By, app: k.app}, &denyWin{r: r})
}

// Alert sends rec, an ALERT{reason, task, ...} that a task's own repeated action raises, by the DENY rule (#395): one
// record per (task, reason, what) per minute, whose repeats only count, and at most 500 per (task, reason). Each record
// has a count, first and last, as a DENY has, and Flush sends the count past the cap as one ALERT{reason: alert_flood,
// alert: the reason, task, count}.
func (c *Coalescer) Alert(what string, rec map[string]any) {
	task, _ := rec["task"].(string)
	reason, _ := rec["reason"].(string)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	c.add(denyKey{code: reason, what: what, task: task, alert: true}, denyGroup{task: task, by: reason, alert: true}, &denyWin{alert: rec})
}

// add is one refusal (or alert) of window k in group g: a repeat of k's open window counts in it and gets its id;
// otherwise w opens k's window and its record goes out, unless g already sent denyCap: then it gets the id of g's last
// record.
func (c *Coalescer) add(k denyKey, g denyGroup, w *denyWin) string {
	now := c.now()
	if o := c.wins[k]; o != nil {
		if now.Sub(o.first) < denyWindow {
			o.r.Count++
			o.last = now
			return o.r.ID
		}
		c.end(k, o) // past its window, though Run's tick has not ended it yet
	}
	n := c.groups[g]
	if n == nil {
		n = &denyCount{}
		c.groups[g] = n
	}
	ask := k.pending != "" // its id is what the task waits on, so no other refusal's id stands in for it, nor it for theirs
	if n.sent >= denyCap {
		n.skipped++
		if ask || n.last == "" {
			return w.r.ID
		}
		return n.last // an id with a record: this refusal has none (#428)
	}
	n.sent++
	if !ask {
		n.last = w.r.ID
	}
	w.r.Count, w.r.Detail, w.first, w.last = 1, cut(w.r.Detail, 1024), now, now
	c.wins[k] = w
	c.queue(w.record())
	return w.r.ID
}

// Flush ends task's windows, sending each one's count, then its groups: one DENY_FLOOD per enforcer that skipped
// records.
func (c *Coalescer) Flush(task string) { c.flush(task, 0) }

// FlushApp is Flush at app m's revoke.
func (c *Coalescer) FlushApp(m int) { c.flush("", int64(m)) }

func (c *Coalescer) flush(task string, app int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	for k, w := range c.wins {
		if k.task == task && k.app == app {
			c.end(k, w)
		}
	}
	for g := range c.groups {
		if g.task == task && g.app == app {
			c.flood(g)
		}
	}
}

// Run sends the queued records one at a time, and ends windows (and periods) every Tick, until ctx ends.
func (c *Coalescer) Run(ctx context.Context) {
	c.mu.Lock()
	c.init()
	q := c.q
	c.mu.Unlock()
	every := c.Tick
	if every <= 0 {
		every = denyWindow / 6
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case rec := <-q:
			if err := c.Send(rec); err != nil {
				log.Printf("%s not audited: %v", rec["type"], err) // the producer's journal line stays
			}
		case <-t.C:
			c.tick()
		case <-ctx.Done():
			return
		}
	}
}

// tick ends the windows a minute old and, at a Period's end, every group's count.
func (c *Coalescer) tick() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.init()
	now := c.now()
	for k, w := range c.wins {
		if now.Sub(w.first) >= denyWindow {
			c.end(k, w)
		}
	}
	if c.Period > 0 && now.Sub(c.period) >= c.Period {
		for g := range c.groups {
			c.flood(g)
		}
		c.period = now
	}
}

func (c *Coalescer) init() {
	if c.q == nil {
		c.q, c.period = make(chan map[string]any, denyQueue), c.now()
		c.wins, c.groups = map[denyKey]*denyWin{}, map[denyGroup]*denyCount{}
	}
}

func (c *Coalescer) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// end closes a window: one with repeats sends their count under its id.
func (c *Coalescer) end(k denyKey, w *denyWin) {
	if w.r.Count > 1 {
		c.queue(w.record())
	}
	delete(c.wins, k)
}

// flood closes a group: one that skipped records sends their number.
func (c *Coalescer) flood(g denyGroup) {
	if n := c.groups[g]; n.skipped > 0 {
		rec := map[string]any{"type": "DENY_FLOOD", "by": g.by, "count": n.skipped}
		if g.alert {
			rec = map[string]any{"type": "ALERT", "reason": "alert_flood", "alert": g.by, "count": n.skipped}
		}
		if ids.Is(ids.Task, g.task) {
			rec["task"] = g.task
		}
		if g.app != 0 {
			rec["app"] = g.app
		}
		c.queue(rec)
	}
	delete(c.groups, g)
}

func (c *Coalescer) queue(rec map[string]any) {
	select {
	case c.q <- rec:
	default:
		log.Printf("%s not audited: queue full", rec["type"])
	}
}

// record is the window's DENY record, or its ALERT with the window's count, first and last. last is first plus the
// window's span on the monotonic clock, never less: a wall-clock step can't put it before first, which auditd refuses
// (#222).
func (w *denyWin) record() map[string]any {
	first := w.first.UnixMilli()
	last := first + max(0, w.last.Sub(w.first).Milliseconds())
	if w.alert != nil {
		rec := maps.Clone(w.alert)
		rec["count"], rec["first"], rec["last"] = w.r.Count, first, last
		return rec
	}
	r := w.r
	r.First, r.Last = first, last
	return DenyRecord(r)
}

// DenyRecord is r as the DENY record its producer sends: the fields r has, and its task only if that is a task's id, as
// the sink takes no other, so an attach session's refusal (#90) names none.
func DenyRecord(r ops.DenyRecord) map[string]any {
	rec := map[string]any{"type": "DENY", "id": r.ID, "code": r.Code, "by": r.By, "count": r.Count, "first": r.First, "last": r.Last}
	for k, v := range map[string]string{"what": r.What, "agent": r.Agent, "op": r.Op, "detail": r.Detail} {
		if v != "" {
			rec[k] = v
		}
	}
	if ids.Is(ids.Task, r.Task) {
		rec["task"] = r.Task
	}
	if r.App != nil {
		rec["app"] = *r.App
	}
	if r.Subject != nil {
		rec["subject"] = *r.Subject
	}
	if r.Limit != nil { // the cap a refusal met (#738), a BUSY's too, which its reply never shows
		rec["limit"] = *r.Limit
	}
	return rec
}

// cut keeps at most n bytes of valid UTF-8: a cut rune or an invalid byte would come back from JSON as U+FFFD, 3
// bytes, and push the detail over the sink's 1 KiB.
func cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}
