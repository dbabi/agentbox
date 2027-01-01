package keys

import (
	"fmt"
	"time"
)

// Cost is what requests cost, in nanodollars: the ones that ended, and what is held for those that still run.
type Cost struct {
	Spent int64 `json:"spent"`
	Held  int64 `json:"held"`
}

// DaySpend is an agent's cost on a UTC day, counted from 1970-01-01. The agent of a removed one is <agent>#<n> (Retire).
type DaySpend struct {
	Day   int64  `json:"day"`
	Agent string `json:"agent"`
	Cost
}

// Report is what agentbox budget show prints of the ledger (#1132).
type Report struct {
	Today int64            `json:"today"`         // the UTC day, counted from 1970-01-01
	Days  []DaySpend       `json:"days"`          // newest day first
	May   map[string]int64 `json:"may,omitempty"` // what each agent may spend today (share); none without a cap for the day
}

// MaxDays is the most days a Report goes back, today included.
const MaxDays = 31

const costOf = `COALESCE(SUM(spent), 0), COALESCE(SUM(CASE WHEN spent IS NULL THEN reserved END), 0)`

// Spend answers rootd's spend.days{n} on svc-keys.sock: each agent's cost on the last n UTC days.
func (s *Server) Spend(n int) (any, error) {
	if n < 1 || n > MaxDays {
		return nil, fmt.Errorf("the days go from 1 to %d", MaxDays)
	}
	lim, err := s.Limits("")
	if err != nil {
		return nil, err
	}
	return s.Ledger.Report(n, lim, s.now())
}

// TraceSpend answers rootd's spend.trace{trace} on svc-keys.sock: the cost of each of its tasks that sent a request, by id.
func (s *Server) TraceSpend(trace string) (any, error) { return s.Ledger.Tasks(trace) }

// Report is each agent's cost on the last n UTC days, and with a cap for the day what each active agent may spend today.
func (l *Ledger) Report(n int, lim Limits, now time.Time) (Report, error) {
	day := dayOf(now)
	r := Report{Today: day, Days: []DaySpend{}}
	tx, err := l.rd.Begin()
	if err != nil {
		return r, err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT day, agent, `+costOf+` FROM spend WHERE day > ? AND day <= ? GROUP BY day, agent ORDER BY day DESC, agent`, day-int64(n), day)
	if err != nil {
		return r, err
	}
	defer rows.Close()
	for rows.Next() {
		var d DaySpend
		if err := rows.Scan(&d.Day, &d.Agent, &d.Spent, &d.Held); err != nil {
			return r, err
		}
		r.Days = append(r.Days, d)
	}
	if err := rows.Err(); err != nil || !lim.Capped {
		return r, err
	}
	r.May = map[string]int64{}
	for a, s := range lim.Split {
		lim.Agent = s
		if r.May[a], err = share(tx, a, lim, day); err != nil {
			return r, err
		}
	}
	return r, nil
}

// Tasks is the cost of each task or session of trace that sent a request, by its id.
func (l *Ledger) Tasks(trace string) (map[string]Cost, error) {
	rows, err := l.rd.Query(`SELECT task, `+costOf+` FROM spend WHERE trace = ? GROUP BY task`, trace)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	t := map[string]Cost{}
	for rows.Next() {
		var id string
		var c Cost
		if err := rows.Scan(&id, &c.Spent, &c.Held); err != nil {
			return nil, err
		}
		t[id] = c
	}
	return t, rows.Err()
}
