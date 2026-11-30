package rootd

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"agentbox/internal/ops"
)

func TestDenyThrottle(t *testing.T) {
	var got []map[string]any
	d := newDenyAudit(func(r map[string]any) { got = append(got, r) })
	t0 := time.Unix(1_800_000_000, 0)
	for i := 0; i < 100; i++ { // a broker looping on one unlisted name
		d.add(refusal{"keys", "evil.example:443", "not_allowlisted", "", t0.Add(time.Duration(i) * 100 * time.Millisecond)})
	}
	if len(got) != 1 || got[0]["count"] != 1 {
		t.Fatalf("want one record for the window, got %v", got)
	}
	d.flush(t0.Add(time.Minute))
	if len(got) != 2 || got[1]["id"] != got[0]["id"] || got[1]["count"] != 100 {
		t.Fatalf("want the window's count under the same id, got %v", got)
	}
	d.add(refusal{"keys", "evil.example:443", "not_allowlisted", "", t0.Add(61 * time.Second)})
	if len(got) != 3 || got[2]["id"] == got[0]["id"] {
		t.Fatalf("a new window gets a new record and id: %v", got)
	}
	// distinct names: the per-broker cap, then one DENY_FLOOD with the skipped count
	for i := 0; i < denyCap+20; i++ {
		d.add(refusal{"git", fmt.Sprintf("h%d.example:443", i), "not_allowlisted", "", t0})
	}
	if n := len(got) - 3; n != denyCap {
		t.Fatalf("want %d records for git, got %d", denyCap, n)
	}
	d.flush(t0.Add(denyPeriod))
	last := got[len(got)-1]
	if last["type"] != "DENY_FLOOD" || last["by"] != "git" || last["count"] != 20 {
		t.Fatalf("want a DENY_FLOOD of 20, got %v", last)
	}
	d.add(refusal{"git", "new.example:443", "not_allowlisted", "", t0.Add(denyPeriod)})
	if got[len(got)-1]["subject"] != (ops.Subject{Host: "new.example", Port: 443}) {
		t.Fatal("the cap did not reset with the period")
	}
}

// A failed ntfy_dst refresh is not a broker refusal: a DENY by "ntfy" names no enforcer, and auditd NACKs it.
func TestDenyNtfyRefreshNotRecorded(t *testing.T) {
	d := newDenyAudit(func(map[string]any) {})
	if !d.deny("ntfy", "ntfy.sh:443", "unavailable", "x") || len(d.q) != 0 {
		t.Fatalf("queued %d records for the ntfy refresh", len(d.q))
	}
}

func TestDenyQueueBounded(t *testing.T) {
	d := newDenyAudit(func(map[string]any) {})
	n := 0
	for i := 0; i < denyQueue+10; i++ {
		if d.deny("keys", "x.example:443", "not_allowlisted", "") {
			n++
		}
	}
	if n != denyQueue {
		t.Fatalf("queued %d, want %d (the rest dropped, never blocking)", n, denyQueue)
	}
}

// TestDenyRecordSchema: every record rootd sends passes auditd's sink check (C-G1), whatever the resolver refused.
func TestDenyRecordSchema(t *testing.T) {
	var got []map[string]any
	d := newDenyAudit(func(r map[string]any) { got = append(got, r) })
	t0 := time.Unix(1_800_000_000, 0)
	for i, x := range []refusal{{"proxy", "a.example:443", "not_allowlisted", "", t0}, {"keys", "b.example:443", "non_public", "192.88.99.15: route_not_unicast", t0},
		{"git", "c.example:443", "no_such_name", "nx", t0}, {"proxy", "192.168.1.10:80", "unavailable", "x", t0}, {"proxy", "bad name:x", "weird", "", t0}} {
		d.add(x)
		if len(got) != i+1 {
			t.Fatalf("no record for %v", x)
		}
	}
	for i := 0; i < denyCap; i++ {
		d.add(refusal{"git", fmt.Sprintf("h%d.example:443", i), "not_allowlisted", "", t0})
	}
	d.flush(t0.Add(denyPeriod))
	for _, r := range got {
		typ := r["type"].(string)
		delete(r, "type")
		b, _ := json.Marshal(r)
		if err := ops.CheckDenyRecord(typ, b); err != nil {
			t.Errorf("%s %s: %v", typ, b, err)
		}
	}
	if got[3]["subject"] != (ops.Subject{Port: 80}) {
		t.Errorf("an IP literal reached the subject: %v", got[3]["subject"])
	}
}

// #222 R229: a window's last refusal can read an earlier wall clock than its first: after a backward clock step, or when
// two resolves read the clock in one order and queue in the other. last is first plus the span on the monotonic clock,
// never below first, so auditd's sink check takes the repeat record.
func TestDenyLastNotBeforeFirst(t *testing.T) {
	first := time.UnixMilli(1_800_000_000_000)
	k := denyKey{"proxy", "not_allowlisted", "evil.example:443"}
	rec := denyRecord(k, &denyWin{id: newDenyID(), n: 3, first: first, last: first.Add(-time.Hour), detail: "x"})
	delete(rec, "type")
	b, _ := json.Marshal(rec)
	if err := ops.CheckDenyRecord("DENY", b); err != nil || rec["last"] != rec["first"] {
		t.Fatalf("a last refusal 1 h before the first on the wall clock: %s: %v", b, err)
	}
	now := time.Now() // a monotonic reading: the span comes from it
	rec = denyRecord(k, &denyWin{id: newDenyID(), n: 2, first: now, last: now.Add(1500 * time.Millisecond), detail: "x"})
	if rec["last"].(int64)-rec["first"].(int64) != 1500 {
		t.Fatalf("a 1.5 s window: first %v, last %v", rec["first"], rec["last"])
	}
}
