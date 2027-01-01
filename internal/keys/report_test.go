package keys

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// request puts one request into l, which cost spent nanodollars, or still runs with reserved held for it where spent is below 0.
func request(t *testing.T, l *Ledger, agent, trace, task string, reserved, spent int64, at time.Time) {
	t.Helper()
	var n int
	if err := l.db.QueryRow(`SELECT count(*) FROM spend`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprint("r", n)
	if err := l.Reserve(id, agent, trace, task, "m", reserved, Limits{}, at); err != nil {
		t.Fatal(err)
	}
	if spent >= 0 {
		if err := l.Settle(id, spent); err != nil {
			t.Fatal(err)
		}
	}
}

func newLedger(t *testing.T) *Ledger {
	t.Helper()
	l, err := OpenLedger(filepath.Join(t.TempDir(), "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

// #1132: a report has each agent's cost on the last UTC days, newest first: what ended, and apart from that what is held for the requests that
// didn't. An agent that was removed has its own line. A day outside the range isn't in it, nor one that lies ahead.
func TestReportDays(t *testing.T) {
	l := newLedger(t)
	mst := time.FixedZone("MST", -7*3600)
	now := time.Date(2026, 12, 31, 18, 30, 0, 0, mst) // 01:30 UTC on January 1
	today := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	d := today.Unix() / 86400
	request(t, l, "gb", "trace_1", "task_1", 100, 30, today)                                    // the day's first moment
	request(t, l, "ga", "trace_1", "task_1", 100, 7, now)                                       // two that ended
	request(t, l, "ga", "trace_2", "task_2", 100, 5, now)                                       //
	request(t, l, "ga", "trace_2", "task_2", 40, -1, now)                                       // and two that run
	request(t, l, "ga", "trace_2", "task_2", 2, -1, now)                                        //
	request(t, l, "free", "trace_3", "task_3", 10, 0, now)                                      // it cost nothing
	request(t, l, "ga", "trace_1", "task_1", 100, 11, today.Add(-time.Nanosecond))              // yesterday's last moment
	request(t, l, "old", "trace_4", "task_4", 100, 13, today.AddDate(0, 0, -30))                // the last day of 31
	request(t, l, "ga", "trace_5", "task_5", 1000, 1000, today.AddDate(0, 0, -30).Add(-1))      // and the one before it
	request(t, l, "ga", "trace_5", "task_5", 2000, 2000, today.AddDate(0, 0, 1).Add(time.Hour)) // a clock that was ahead
	if err := l.Retire("old", 3); err != nil {
		t.Fatal(err)
	}
	day := []DaySpend{{d, "free", Cost{}}, {d, "ga", Cost{12, 42}}, {d, "gb", Cost{30, 0}}}
	yesterday := append(slices.Clone(day), DaySpend{d - 1, "ga", Cost{11, 0}})
	month := append(slices.Clone(yesterday), DaySpend{d - 30, "old#3", Cost{13, 0}})
	for _, c := range []struct {
		n    int
		want []DaySpend
	}{{1, day}, {2, yesterday}, {30, yesterday}, {31, month}} {
		r, err := l.Report(c.n, Limits{}, now)
		if err != nil || r.Today != d || !slices.Equal(r.Days, c.want) || r.May != nil {
			t.Errorf("%d days: %+v, %v; want %+v", c.n, r, err, c.want)
		}
	}
	if r, err := l.Report(1, Limits{}, today.AddDate(0, 0, 5)); err != nil {
		t.Error(err)
	} else if b, _ := json.Marshal(r); string(b) != fmt.Sprintf(`{"today":%d,"days":[]}`, d+5) { // rootd sends it on, and [] is no null
		t.Errorf("a day without a request: %s", b)
	}
}

// #1132: with a cap for the day a report says what each active agent may spend today, and Reserve holds it to exactly that: also on the day of a
// new split, and for an agent that spent nothing. Without a cap it says nothing of that.
func TestReportMay(t *testing.T) {
	d0 := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
	now := d0.Add(13 * time.Hour)
	split := map[string]int64{"ga": Cents(60), "gb": Cents(40), "new": Cents(20)}
	for _, c := range []struct {
		name string
		at   time.Time // of the split
		want map[string]int64
	}{
		{"split on an earlier day", d0.Add(-time.Hour), map[string]int64{"ga": Cents(60), "gb": Cents(40), "new": Cents(20)}},
		// gb spent 30 of the box's 100 before the split and ga 25, so 45 are left for what they have left: 35, 10 and 20
		{"split at noon", d0.Add(12 * time.Hour), map[string]int64{"ga": Cents(25) + Cents(45)*35/65, "gb": Cents(30) + Cents(45)*10/65, "new": Cents(45) * 20 / 65}},
	} {
		l := newLedger(t)
		request(t, l, "ga", "trace_1", "task_1", Cents(25), Cents(25), d0.Add(time.Hour))
		request(t, l, "gb", "trace_1", "task_1", Cents(30), Cents(30), d0.Add(time.Hour))
		lim := Limits{Agent: 1, Capped: true, Box: Cents(100), Split: split, SplitAt: c.at.UnixMilli()}
		r, err := l.Report(1, lim, now)
		if err != nil || !maps.Equal(r.May, c.want) {
			t.Errorf("%s: %v, %v; want %v", c.name, r.May, err, c.want)
		}
		spent := map[string]int64{"ga": Cents(25), "gb": Cents(30)}
		for a, may := range r.May {
			lim := Limits{Agent: split[a], Capped: true, Split: split, Box: Cents(100), SplitAt: lim.SplitAt}
			var o *Over
			if err := l.Reserve(a+"+", a, "trace_2", "task_2", "m", may-spent[a]+1, lim, now); !errors.As(err, &o) || o.What != "agent" {
				t.Errorf("%s: %s reserves a nanodollar past what the report says: %v", c.name, a, err)
			}
			if err := l.Reserve(a, a, "trace_2", "task_2", "m", may-spent[a], lim, now); err != nil {
				t.Errorf("%s: %s can't spend what the report says: %v", c.name, a, err)
			}
			if _, err := l.db.Exec(`DELETE FROM spend WHERE id = ?`, a); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// #1132: a trace's report has the cost of each task that sent a request, over all its days and agents, and nothing of another trace's.
func TestTasksCost(t *testing.T) {
	l := newLedger(t)
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	request(t, l, "ga", "trace_1", "task_1", 100, 3, now)
	request(t, l, "ga", "trace_1", "task_1", 100, 4, now.Add(time.Hour)) // past midnight
	request(t, l, "ga", "trace_1", "task_1", 60, -1, now.Add(time.Hour))
	request(t, l, "ga", "trace_1", "task_2", 100, 0, now)
	request(t, l, "gb", "trace_2", "task_3", 100, 9, now)
	if err := l.Retire("ga", 1); err != nil { // a removed agent's tasks keep their cost
		t.Fatal(err)
	}
	if got, err := l.Tasks("trace_1"); err != nil || !maps.Equal(got, map[string]Cost{"task_1": {7, 60}, "task_2": {}}) {
		t.Errorf("trace_1: %v, %v", got, err)
	}
	if got, err := l.Tasks("trace_9"); err != nil || got == nil || len(got) != 0 {
		t.Errorf("a trace that sent nothing: %v, %v", got, err)
	}
}

// #1132: Spend reports 1 to 31 days at the server's own clock, with the limits of the box as they are now, and without limits it reports nothing.
func TestSpend(t *testing.T) {
	l := newLedger(t)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	lim, lerr := Limits{Capped: true, Split: map[string]int64{"ga": 5}}, error(nil)
	s := &Server{Ledger: l, Now: func() time.Time { return now }, Limits: func(a string) (Limits, error) {
		if a != "" {
			t.Errorf("the limits of %q", a)
		}
		return lim, lerr
	}}
	request(t, l, "ga", "trace_1", "task_1", 100, 3, now)
	for _, n := range []int{1, MaxDays} {
		got, err := s.Spend(n)
		if b, _ := json.Marshal(got); err != nil || string(b) != fmt.Sprintf(`{"today":%d,"days":[{"day":%[1]d,"agent":"ga","spent":3,"held":0}],"may":{"ga":5}}`, now.Unix()/86400) {
			t.Errorf("%d days: %s, %v", n, b, err)
		}
	}
	for _, n := range []int{-1, 0, MaxDays + 1} {
		if got, err := s.Spend(n); err == nil || got != nil || !strings.Contains(err.Error(), "from 1 to 31") {
			t.Errorf("%d days: %v, %v", n, got, err)
		}
	}
	lerr = errors.New("day-shares.json: no such file")
	if got, err := s.Spend(1); err != lerr || got != nil {
		t.Errorf("no limits: %v, %v", got, err)
	}
	if got, err := s.TraceSpend("trace_1"); err != nil || fmt.Sprint(got) != "map[task_1:{3 0}]" {
		t.Errorf("TraceSpend: %v, %v", got, err)
	}
}

// #1132: a report can read many rows. A request that reserves or settles meanwhile doesn't wait for it, and the report doesn't wait for the request.
// What one task cost doesn't wait for a report either.
func TestReportBesideRequests(t *testing.T) {
	l := newLedger(t)
	now := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	request(t, l, "ga", "trace_1", "task_1", 100, 3, now)
	request(t, l, "ga", "trace_1", "task_1", 100, -1, now)
	soon := func(what string, f func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- f() }()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: %v", what, err)
			}
		case <-time.After(8 * time.Second): // below the database's own 10 s wait for a lock
			t.Errorf("%s waited", what)
		}
	}
	tx, err := l.db.Begin() // a reservation under way
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(`UPDATE spend SET spent = 50 WHERE spent IS NULL`); err != nil {
		t.Fatal(err)
	}
	soon("a report beside a reservation", func() error {
		r, err := l.Report(1, Limits{}, now)
		if err == nil && (len(r.Days) != 1 || r.Days[0].Cost != Cost{3, 100}) {
			err = fmt.Errorf("it has %+v, not what was committed", r.Days)
		}
		return err
	})
	soon("a trace's report beside a reservation", func() error { _, err := l.Tasks("trace_1"); return err })
	if err := tx.Rollback(); err != nil {
		t.Fatal(err)
	}

	rows, err := l.rd.Query(`SELECT id FROM spend`) // a report under way
	if err != nil || !rows.Next() {
		t.Fatal(err)
	}
	soon("a reservation beside a report", func() error { return l.Reserve("x", "ga", "trace_1", "task_1", "m", 1, Limits{}, now) })
	soon("a settlement beside a report", func() error { return l.Settle("x", 1) })
	soon("what a task cost beside a report", func() error { _, err := l.Tasks("trace_1"); return err })
	rows.Close()
	if _, err := l.rd.Exec(`DELETE FROM spend`); err == nil {
		t.Error("the connection for the reports can write")
	}
}
