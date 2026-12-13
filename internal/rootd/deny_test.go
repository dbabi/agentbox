package rootd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/resolve"
)

// denyRig is rootd's DENY sender as rootd.go builds it, on a fake clock, with Run sending into got.
type denyRig struct {
	c     *audit.Coalescer
	got   chan map[string]any
	at    atomic.Int64 // the fake clock, Unix ns
	marks int64
}

func newDenyRig(t *testing.T, at time.Time) *denyRig {
	d := &denyRig{got: make(chan map[string]any, 4096)}
	d.at.Store(at.UnixNano())
	d.c = newDenyAudit(func(rec map[string]any) error { d.got <- rec; return nil })
	d.c.Now = func() time.Time { return time.Unix(0, d.at.Load()) }
	d.c.Tick = 10 * time.Millisecond // Run reads the fake clock for a window's or period's end every 10 ms, not every 10 s
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go d.c.Run(ctx)
	return d
}

// add is one resolver refusal at at, handed on as rootd.go's Deny does; it returns the id of its record.
func (d *denyRig) add(svc, entry, reason, detail string, at time.Time) string {
	d.at.Store(at.UnixNano())
	r, ok := denyOf(svc, entry, reason, detail)
	if !ok {
		return ""
	}
	return d.c.Deny(r)
}

// sent returns the records Run sent since the last call, in order: it queues a marker record behind them and waits
// for it.
func (d *denyRig) sent(t *testing.T) []map[string]any {
	t.Helper()
	d.marks++
	id := ids.New(ids.Denial)
	d.c.Deny(ops.DenyRecord{ID: id, Code: "BUSY", By: "marker", Subject: &ops.Subject{Port: d.marks}})
	var out []map[string]any
	for {
		select {
		case rec := <-d.got:
			if rec["id"] == id {
				return out
			}
			out = append(out, rec)
		case <-time.After(10 * time.Second):
			t.Fatalf("Run sent no marker; before it: %v", out)
		}
	}
}

// sinkCheck fails unless auditd's sink check takes every record.
func sinkCheck(t *testing.T, recs []map[string]any) {
	t.Helper()
	for _, r := range recs {
		body := map[string]any{}
		for k, v := range r {
			if k != "type" {
				body[k] = v
			}
		}
		b, _ := json.Marshal(body)
		if err := ops.CheckDenyRecord(r["type"].(string), b); err != nil {
			t.Errorf("%s %s: %v", r["type"], b, err)
		}
	}
}

func TestDenyThrottle(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	d := newDenyRig(t, t0)
	var all []map[string]any
	id := d.add("keys", "evil.example:443", "not_allowlisted", "", t0)
	for i := 1; i < 100; i++ { // a broker looping on one unlisted name
		if got := d.add("keys", "evil.example:443", "not_allowlisted", "", t0.Add(time.Duration(i)*100*time.Millisecond)); got != id {
			t.Fatalf("repeat %d got id %s, not the window's %s", i, got, id)
		}
	}
	got := d.sent(t)
	all = append(all, got...)
	if len(got) != 1 || got[0]["id"] != id || got[0]["count"] != int64(1) {
		t.Fatalf("want one record for the window, got %v", got)
	}
	// the window's end: its count under the same id, then a new window with a new record and id
	d.add("keys", "evil.example:443", "not_allowlisted", "", t0.Add(61*time.Second))
	got = d.sent(t)
	all = append(all, got...)
	if len(got) != 2 || got[0]["id"] != id || got[0]["count"] != int64(100) || got[1]["id"] == id {
		t.Fatalf("want the window's count under the same id, then a new record: %v", got)
	}
	// distinct names: the per-broker cap, then one DENY_FLOOD with the skipped count at the period's end
	for i := 0; i < 520; i++ {
		d.add("git", fmt.Sprintf("h%d.example:443", i), "not_allowlisted", "", t0.Add(61*time.Second))
	}
	got = d.sent(t)
	all = append(all, got...)
	if len(got) != 500 {
		t.Fatalf("want 500 records for git, got %d", len(got))
	}
	d.at.Store(t0.Add(denyPeriod).UnixNano()) // Run's next tick ends the period
	select {
	case last := <-d.got:
		all = append(all, last)
		if last["type"] != "DENY_FLOOD" || last["by"] != "git" || last["count"] != 20 {
			t.Fatalf("want a DENY_FLOOD of 20, got %v", last)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no DENY_FLOOD at the period's end")
	}
	if got := d.sent(t); len(got) != 0 {
		t.Fatalf("the period's end sent more: %v", got)
	}
	d.add("git", "new.example:443", "not_allowlisted", "", t0.Add(denyPeriod))
	got = d.sent(t)
	all = append(all, got...)
	if len(got) != 1 || got[0]["subject"] != (ops.Subject{Host: "new.example", Port: 443}) {
		t.Fatalf("the cap did not reset with the period: %v", got)
	}
	sinkCheck(t, all)
}

// A failed ntfy_dst refresh is not a broker refusal: a DENY by "ntfy" names no enforcer, and auditd NACKs it.
func TestDenyNtfyRefreshNotRecorded(t *testing.T) {
	if r, ok := denyOf("ntfy", "ntfy.sh:443", "unavailable", "x"); ok {
		t.Fatalf("a record for the ntfy refresh: %+v", r)
	}
}

// A refusal never waits on auditd: with its sends stuck, 2000 refusals from three brokers (1500 records under their
// caps) return at once, and the coalescer drops the records its queue can't hold.
func TestDenyQueueBounded(t *testing.T) {
	w := log.Writer()
	log.SetOutput(io.Discard) // a line per dropped record
	t.Cleanup(func() { log.SetOutput(w) })
	stuck := make(chan struct{})
	c := newDenyAudit(func(map[string]any) error { <-stuck; return nil })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); close(stuck) })
	go c.Run(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := range 2000 {
			if r, ok := denyOf([]string{"keys", "git", "proxy"}[i%3], fmt.Sprintf("h%d.example:443", i), resolve.NotAllowlisted, ""); ok {
				c.Deny(r)
			}
		}
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("refusals waited on a stuck auditd")
	}
}

// TestDenyRecordSchema: every record rootd sends passes auditd's sink check (C-G1), whatever the resolver refused.
func TestDenyRecordSchema(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	d := newDenyRig(t, t0)
	var got []map[string]any
	for i, x := range [][4]string{{"proxy", "a.example:443", "not_allowlisted", ""}, {"keys", "b.example:443", "non_public", "192.88.99.15: route_not_unicast"},
		{"git", "c.example:443", "no_such_name", "nx"}, {"proxy", "192.168.1.10:80", "unavailable", "x"}, {"proxy", "bad name:x", "weird", ""}} {
		d.add(x[0], x[1], x[2], x[3], t0)
		if got = append(got, d.sent(t)...); len(got) != i+1 {
			t.Fatalf("no record for %v", x)
		}
	}
	for i := 0; i < 500; i++ {
		d.add("git", fmt.Sprintf("h%d.example:443", i), "not_allowlisted", "", t0)
	}
	got = append(got, d.sent(t)...)
	sinkCheck(t, got)
	if got[3]["subject"] != (ops.Subject{Port: 80}) {
		t.Errorf("an IP literal reached the subject: %v", got[3]["subject"])
	}
}

// #222 R229: a window's last refusal can read an earlier wall clock than its first: after a backward clock step, or when
// two resolves read the clock in one order and queue in the other. last is first plus the span on the monotonic clock,
// never below first, so auditd's sink check takes the repeat record.
func TestDenyLastNotBeforeFirst(t *testing.T) {
	first := time.UnixMilli(1_800_000_000_000)
	d := newDenyRig(t, first)
	d.add("proxy", "evil.example:443", "not_allowlisted", "x", first)
	d.add("proxy", "evil.example:443", "not_allowlisted", "x", first.Add(-time.Hour))
	d.add("proxy", "evil.example:443", "not_allowlisted", "x", first.Add(time.Minute)) // ends the window
	got := d.sent(t)
	sinkCheck(t, got)
	if len(got) != 3 || got[1]["count"] != int64(2) || got[1]["last"] != got[1]["first"] {
		t.Fatalf("a last refusal 1 h before the first on the wall clock: %v", got)
	}
	start := first.Add(2 * time.Minute)
	d.add("proxy", "other.example:443", "not_allowlisted", "x", start)
	d.add("proxy", "other.example:443", "not_allowlisted", "x", start.Add(1500*time.Millisecond))
	d.add("proxy", "other.example:443", "not_allowlisted", "x", start.Add(time.Minute))
	got = d.sent(t)
	if len(got) != 3 || got[1]["last"].(int64)-got[1]["first"].(int64) != 1500 {
		t.Fatalf("a 1.5 s window: %v", got)
	}
}
