package keys

import (
	"errors"
	"fmt"
	"math"
	"path/filepath"
	"testing"
	"time"
)

// The ledger (§6.3): a reservation counts until it settles, an agent's day share and a trace each cap their own
// spend, the day resets at 00:00 UTC, and a reservation a crash left open counts in full after a restart.
func TestLedger(t *testing.T) {
	p := filepath.Join(t.TempDir(), "spend.db")
	l, err := OpenLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC)
	lim := Limits{Agent: 100, Capped: true, Trace: 150}
	over := func(err error) string {
		var o *Over
		if errors.As(err, &o) {
			return o.What
		}
		return ""
	}
	if err := l.Reserve("a1", "ga", "trace_1", "task_1", "m", 60, lim, now); err != nil {
		t.Fatal(err)
	}
	if err := l.Reserve("a2", "ga", "trace_1", "task_1", "m", 60, lim, now); over(err) != "agent" {
		t.Fatalf("over the share: %v", err)
	}
	// past both, the trace refuses, which says nothing about ga's share to an agent that works for ga (§10)
	if err := l.Reserve("a2", "ga", "trace_1", "task_1", "m", 91, lim, now); over(err) != "trace" {
		t.Fatalf("over the share and the trace: %v", err)
	}
	if err := l.Settle("a1", 10); err != nil {
		t.Fatal(err)
	}
	if err := l.Settle("a1", 10); err == nil {
		t.Fatal("settled twice")
	}
	if err := l.Reserve("a2", "ga", "trace_1", "task_1", "m", 60, lim, now); err != nil {
		t.Fatalf("after settling low: %v", err)
	}
	// another agent's spend leaves this one's share alone; the shared trace still caps both
	if err := l.Reserve("b1", "gb", "trace_1", "task_2", "m", 81, lim, now); over(err) != "trace" {
		t.Fatalf("trace: %v", err)
	}
	if err := l.Reserve("b1", "gb", "trace_2", "task_2", "m", 80, lim, now); err != nil {
		t.Fatalf("gb on its own trace: %v", err)
	}
	if err := l.Reserve("c1", "gc", "trace_3", "task_3", "m", 1, Limits{Agent: 100, Capped: true, Box: 150}, now); over(err) != "box" {
		t.Fatalf("box backstop: %v", err)
	}
	if err := l.Reserve("a3", "ga", "trace_9", "task_1", "m", 60, lim, now.Add(12*time.Hour)); err != nil {
		t.Fatalf("the next UTC day: %v", err)
	}
	if NextDay(now) != time.Date(2026, 11, 27, 0, 0, 0, 0, time.UTC) {
		t.Error(NextDay(now))
	}
	l.Close()
	l, err = OpenLedger(p) // a2 never settled: a crash after it went upstream
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if day, tr, _ := l.Spent("ga", "trace_1", now); day != 70 || tr != 70 {
		t.Errorf("after the restart: day %d trace %d, want 70 (a2 at its reservation)", day, tr)
	}
	if err := l.Settle("a2", 0); err == nil {
		t.Error("a restart left a2 open")
	}
}

// #364: a budget past what int64 nanodollars hold saturates instead of wrapping. A $10 billion share came out
// negative, so every request got KEYS_BUDGET{agent}, and a 2^62 cent cap came out 0, which is no cap.
func TestCentsSaturate(t *testing.T) {
	if c := Cents(922337203685); c != 922337203685*nanosPerCent { // budgets.toml's largest cents value
		t.Errorf("Cents(922337203685) = %d", c)
	}
	for _, c := range []int64{922337203686, 1_000_000_000_000, 1 << 62, math.MaxInt64} {
		if n := Cents(c); n != math.MaxInt64 {
			t.Errorf("Cents(%d) = %d", c, n)
		}
	}
	if n := Cents(-1_000_000_000_000); n != math.MinInt64 {
		t.Errorf("Cents(-1e12) = %d", n)
	}
	l, err := OpenLedger(filepath.Join(t.TempDir(), "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	big := Cents(1_000_000_000_000)
	if err := l.Reserve("r1", "ga", "trace_1", "task_1", "m", Cents(1), Limits{Agent: big, Capped: true, Trace: big, Box: big}, time.Now()); err != nil {
		t.Errorf("a 1 cent request under $10 billion caps: %v", err)
	}
	if err := l.Reserve("r2", "ga", "trace_1", "task_1", "m", Cents(1), Limits{Trace: Cents(1 << 62)}, time.Now()); err != nil {
		t.Errorf("a 2^62 cent trace budget: %v", err)
	}
}

// #348: Left is the smaller of what the agent's day share and the trace have left, in whole cents rounded down, never
// below 0, MaxInt64 with no cap; another agent's spend and another trace's leave it alone; the next UTC day restores
// the share; and a mid-day split counts as Reserve counts it.
func TestLeft(t *testing.T) {
	l, err := OpenLedger(filepath.Join(t.TempDir(), "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	left := func(agent, trace string, lim Limits, at time.Time) int64 {
		t.Helper()
		n, err := l.Left(agent, trace, lim, at)
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	both := Limits{Agent: Cents(100), Capped: true, Trace: Cents(30)}
	if n := left("ga", "trace_1", Limits{}, now); n != math.MaxInt64 {
		t.Errorf("no cap: %d", n)
	}
	if n := left("ga", "trace_1", both, now); n != 30 {
		t.Errorf("a fresh trace of 30 under a share of 100: %d", n)
	}
	l.Reserve("a1", "ga", "trace_1", "task_1", "m", Cents(10)+1, both, now) // 10 cents and a nanodollar
	l.Reserve("b1", "gb", "trace_2", "task_2", "m", Cents(50), both, now)
	if n := left("ga", "trace_1", both, now); n != 19 {
		t.Errorf("after 10.000000001 cents on the trace: %d, want 19", n)
	}
	if n := left("ga", "trace_9", both, now); n != 30 {
		t.Errorf("another trace of ga's: %d, want 30", n)
	}
	if n := left("ga", "trace_9", Limits{Agent: Cents(12), Capped: true}, now); n != 1 {
		t.Errorf("a share of 12 after 10.000000001 spent: %d, want 1", n)
	}
	if n := left("ga", "trace_9", Limits{Capped: true}, now); n != 0 {
		t.Errorf("a share of nothing: %d", n)
	}
	if n := left("ga", "trace_1", Limits{Trace: Cents(5)}, now); n != 0 {
		t.Errorf("a trace spent past its budget: %d, want 0", n)
	}
	if n := left("ga", "trace_9", Limits{Agent: Cents(12), Capped: true}, now.Add(12*time.Hour)); n != 12 {
		t.Errorf("the next UTC day: %d, want 12", n)
	}
	// split at 13:00 after ga spent 10 cents and gb 50 of a 100 cap: ga keeps its spend and the rest scales
	split := Limits{Agent: Cents(60), Capped: true, Box: Cents(100), Split: map[string]int64{"ga": Cents(60), "gb": Cents(60)},
		SplitAt: now.Add(time.Hour).UnixMilli()}
	if err := l.Reserve("a2", "ga", "trace_3", "task_1", "m", 1, split, now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	// Left is the share Reserve holds ga to, less ga's spend: all of its cents fit, and one more doesn't
	n := left("ga", "trace_3", split, now.Add(2*time.Hour))
	if err := l.Reserve("a3", "ga", "trace_4", "task_1", "m", Cents(n), split, now.Add(2*time.Hour)); err != nil {
		t.Errorf("a reservation of all %d cents Left reports: %v", n, err)
	}
	var o *Over
	if err := l.Reserve("a4", "ga", "trace_4", "task_1", "m", Cents(1), split, now.Add(2*time.Hour)); !errors.As(err, &o) || o.What != "agent" {
		t.Errorf("a cent more than Left reported: %v", err)
	}
}

// #364: a split rootd makes during the day (agent.add, agent.remove, budget.set) keeps each agent's spend before it.
// Each agent's share is then that spend plus its unspent share, and the unspent shares are scaled down together when
// they come to more than the cap has left. So no agent is stopped by the box backstop below its own share, and a split
// that promises no more than is left changes nothing.
func TestMidDaySplit(t *testing.T) {
	l, err := OpenLedger(filepath.Join(t.TempDir(), "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const h = time.Hour
	d0 := time.Date(2026, 11, 30, 0, 0, 0, 0, time.UTC)
	morning := map[string]int64{"ga": 50, "gb": 50}
	added := map[string]int64{"ga": 33, "gb": 33, "gc": 33} // gc added: 100 / 3 each
	removed := map[string]int64{"gb": 100}                  // ga removed
	for i, s := range []struct {
		agent        string
		nanos        int64
		split        map[string]int64
		splitAt, now time.Duration
		want         string
	}{
		{"ga", 50, morning, 8 * h, 9 * h, "ok"},
		{"gb", 10, morning, 8 * h, 9 * h, "ok"},
		// gc is added at 12:00: 60 of the cap's 100 are spent and the unspent shares (gb 23, gc 33) come to 56, so
		// each gets 40/56 of its own; before, gb could reach 33 and gc then hit the backstop at 23
		{"ga", 1, added, 12 * h, 13 * h, "agent"},
		{"gb", 16, added, 12 * h, 13 * h, "ok"}, // 10 + 23*40/56
		{"gb", 7, added, 12 * h, 13 * h, "agent"},
		{"gc", 23, added, 12 * h, 13 * h, "ok"}, // 33*40/56
		{"gc", 10, added, 12 * h, 13 * h, "agent"},
		{"gc", 33, added, 12 * h, 25 * h, "ok"}, // the next UTC day: the split's own shares
		// day 3: ga spends its 50 and is removed at 12:00; gb's share is the cap, half of which ga spent
		{"ga", 50, morning, 56 * h, 57 * h, "ok"},
		{"gb", 50, removed, 60 * h, 61 * h, "ok"},
		{"gb", 1, removed, 60 * h, 61 * h, "agent"},
		// day 4: a split at 12:00 that promises no more than the cap has left (here the same shares) changes nothing
		{"ga", 20, morning, 80 * h, 81 * h, "ok"},
		{"ga", 30, morning, 84 * h, 85 * h, "ok"},
		{"ga", 1, morning, 84 * h, 85 * h, "agent"},
		{"gb", 50, morning, 84 * h, 85 * h, "ok"},
	} {
		lim := Limits{Agent: s.split[s.agent], Capped: true, Box: 100, Split: s.split, SplitAt: d0.Add(s.splitAt).UnixMilli()}
		got := "ok"
		var o *Over
		if err := l.Reserve(fmt.Sprint("r", i), s.agent, "trace_"+s.agent, "task_1", "m", s.nanos, lim, d0.Add(s.now)); errors.As(err, &o) {
			got = o.What
		} else if err != nil {
			t.Fatal(err)
		}
		if got != s.want {
			t.Errorf("step %d, %s reserves %d at %v: %s, want %s", i, s.agent, s.nanos, s.now, got, s.want)
		}
	}
	// near the int64 limit the scaling doesn't overflow: on day 5 ga spends 2^62 of a MaxInt64 cap, then a split
	// gives gb all of it
	day5 := func(d time.Duration) time.Time { return d0.Add(96*h + d) }
	lim := Limits{Agent: math.MaxInt64, Capped: true, Box: math.MaxInt64, Split: map[string]int64{"ga": math.MaxInt64}, SplitAt: day5(h).UnixMilli()}
	if err := l.Reserve("b1", "ga", "trace_b", "task_1", "m", 1<<62, lim, day5(2*h)); err != nil {
		t.Fatal(err)
	}
	lim.Split, lim.SplitAt = map[string]int64{"gb": math.MaxInt64}, day5(3*h).UnixMilli()
	if err := l.Reserve("b2", "gb", "trace_c", "task_1", "m", math.MaxInt64-1<<62, lim, day5(4*h)); err != nil {
		t.Errorf("gb's share is what ga left: %v", err)
	}
	var o *Over
	if err := l.Reserve("b3", "gb", "trace_c", "task_1", "m", 1, lim, day5(4*h)); !errors.As(err, &o) || o.What != "agent" {
		t.Errorf("gb past what ga left: %v", err)
	}
}

// #480: agent.retire books removed agent n's spend to <name>#<n>. A new agent of the name, added the same UTC day,
// starts with nothing spent and gets its part of what the cap has left, as an agent of another name would, while the
// box's day and the old trace still count the old spend.
func TestRetire(t *testing.T) {
	l, err := OpenLedger(filepath.Join(t.TempDir(), "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	const h = time.Hour
	d0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	alone := Limits{Agent: Cents(100), Capped: true, Box: Cents(100), Split: map[string]int64{"ga": Cents(100)}, SplitAt: d0.UnixMilli()}
	if err := l.Reserve("r1", "ga", "trace_1", "task_1", "m", Cents(60), alone, d0.Add(9*h)); err != nil {
		t.Fatal(err)
	}
	for range 2 { // a second call finds nothing to move
		if err := l.Retire("ga", 1); err != nil {
			t.Fatal(err)
		}
	}
	// ga is added again at 12:00 beside gb, 50 each of the cap: the removed ga's 60 leave 40, half of it each
	two := Limits{Agent: Cents(50), Capped: true, Box: Cents(100), Split: map[string]int64{"ga": Cents(50), "gb": Cents(50)},
		SplitAt: d0.Add(12 * h).UnixMilli()}
	now := d0.Add(13 * h)
	if day, tr, err := l.Spent("ga", "trace_1", now); err != nil || day != 0 || tr != Cents(60) {
		t.Fatalf("the new ga's day spend %d, the old trace's %d: %v", day, tr, err)
	}
	if n, err := l.Left("ga", "trace_2", two, now); err != nil || n != 20 {
		t.Fatalf("the new ga has %d cents left (%v), want 20", n, err)
	}
	var o *Over
	for _, a := range []string{"ga", "gb"} {
		if err := l.Reserve(a+"1", a, "trace_"+a, "task_2", "m", Cents(20), two, now); err != nil {
			t.Errorf("%s reserves its 20 cents: %v", a, err)
		}
		if err := l.Reserve(a+"2", a, "trace_"+a, "task_2", "m", 1, two, now); !errors.As(err, &o) || o.What != "agent" {
			t.Errorf("%s past its 20 cents: %v", a, err)
		}
	}
}

// Usage from each vendor's reply shape, streamed or whole.
func TestUsage(t *testing.T) {
	s := &sseUsage{vendor: "anthropic"}
	for _, c := range stream {
		for i := 0; i < len(c); i += 7 {
			s.feed([]byte(c[i:min(i+7, len(c))]))
		}
	}
	if s.u != (usage{in: 100, cacheRead: 50, out: 20, known: true}) || !s.final {
		t.Errorf("anthropic stream: %+v final %v", s.u, s.final)
	}
	// message_start alone is not the final count (#315)
	s0 := &sseUsage{vendor: "anthropic"}
	s0.feed([]byte(stream[0] + stream[1]))
	if !s0.u.known || s0.final {
		t.Errorf("message_start: %+v final %v", s0.u, s0.final)
	}
	c := &sseUsage{vendor: "openai"}
	c.feed([]byte("data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{\"content\":\"x\"}}],\"usage\":null}\n\n"))
	if c.u.known || c.final {
		t.Errorf("a chat chunk with no usage: %+v final %v", c.u, c.final)
	}
	c.feed([]byte("data: {\"object\":\"chat.completion.chunk\",\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":2}}\n\ndata: [DONE]\n\n"))
	if c.u != (usage{in: 9, out: 2, known: true}) || !c.final {
		t.Errorf("chat usage chunk: %+v final %v", c.u, c.final)
	}
	o := &sseUsage{vendor: "openai"}
	o.feed([]byte("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":30,\"input_tokens_details\":{\"cached_tokens\":10},\"output_tokens\":5}}}\n\n"))
	if o.u != (usage{in: 20, cacheRead: 10, out: 5, known: true}) || !o.final {
		t.Errorf("responses stream: %+v final %v", o.u, o.final)
	}
	if u, ok := fromJSON("openai", []byte(`{"usage":{"prompt_tokens":9,"completion_tokens":2,"prompt_tokens_details":{"cached_tokens":4}}}`)); !ok || u != (usage{in: 5, cacheRead: 4, out: 2, known: true}) {
		t.Errorf("chat: %+v", u)
	}
	if u, _ := fromJSON("anthropic", []byte(`{"usage":{"input_tokens":1,"cache_creation_input_tokens":8,"cache_creation":{"ephemeral_5m_input_tokens":3,"ephemeral_1h_input_tokens":5},"output_tokens":2}}`)); u.cacheWrite != 8 || u.cacheWriteLong != 5 {
		t.Errorf("cache writes: %+v", u)
	}
	p := models["anthropic"]["claude-opus-5-5"]
	if c := p.cost(usage{in: 1_000_000}); c != 4000*1_000_000 {
		t.Errorf("$4 per million input tokens: %d nanodollars", c)
	}
	// 1000 input tokens as 1 h cache writes (2x), 1000 output tokens and 2 web searches
	if r := p.reserve(1000, 3000, 2, 0); r != 1000*8000+1000*20000+2*10_000_000 {
		t.Errorf("reserve %d", r)
	}
}
