package keys

import (
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Ledger is keys' spend ledger (§6.3 Budget reservation): one row per billed request, reserved before it goes
// upstream and settled from the reply's usage. A row a crash left unsettled counts at its reservation, so a restart
// never frees budget that a request may have spent.
type Ledger struct {
	db *sql.DB
	rd *sql.DB // read only, for the reports (report.go): they can read many rows, and no request waits for that
}

const ledgerSchema = `
CREATE TABLE IF NOT EXISTS spend(id TEXT PRIMARY KEY, day INTEGER NOT NULL, agent TEXT NOT NULL, trace TEXT NOT NULL,
  task TEXT NOT NULL, model TEXT NOT NULL, reserved INTEGER NOT NULL CHECK(reserved >= 0), spent INTEGER CHECK(spent >= 0),
  at INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS spend_day_agent ON spend(day, agent);
CREATE INDEX IF NOT EXISTS spend_trace ON spend(trace);
`

// OpenLedger opens path (WAL, synchronous=FULL) and settles what a previous run left open at its reservation.
func OpenLedger(path string) (*Ledger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=busy_timeout(10000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(ledgerSchema); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := db.Exec(`UPDATE spend SET spent = reserved WHERE spent IS NULL`); err != nil {
		db.Close()
		return nil, err
	}
	rd, err := sql.Open("sqlite", "file:"+path+"?mode=ro&_pragma=busy_timeout(10000)")
	if err != nil {
		db.Close()
		return nil, err
	}
	rd.SetMaxOpenConns(4) // what one task cost doesn't wait for a report over a month
	return &Ledger{db: db, rd: rd}, nil
}

func (l *Ledger) Close() error { return errors.Join(l.rd.Close(), l.db.Close()) }

// Limits are a request's caps in nanodollars; 0 is none. Box is the backstop: day shares sum to at most the box cap,
// so only a bug or a hand-edited shares file reaches it. Split is every active agent's day share, and SplitAt the
// Unix ms when rootd made that split: on that UTC day each agent keeps its spend before it (see share).
type Limits struct {
	Agent, Trace, Box int64
	Capped            bool // the box has a day cap, so the agent's share applies (0 is a share of nothing)
	Split             map[string]int64
	SplitAt           int64
}

// Over is a reservation that a limit refuses: which one.
type Over struct{ What string } // agent, trace or box

func (o *Over) Error() string { return "budget: over the " + o.What + " limit" }

const nanosPerCent = 10_000_000

func dayOf(t time.Time) int64 { return t.UTC().UnixMilli() / 86_400_000 }

// NextDay is when the agent's day share resets: the next 00:00 UTC.
func NextDay(t time.Time) time.Time { return time.UnixMilli((dayOf(t) + 1) * 86_400_000).UTC() }

// Reserve books nanos for id against the day of agent, the one that pays, the trace and the box day, all in one
// transaction, or refuses with *Over and books nothing. Only the trace and the payer's share decide its refusal (§6.3),
// unless the box backstop trips. The trace comes first, so the refusal of a request past both says nothing about that share
// to another agent that does the payer's work (§10).
func (l *Ledger) Reserve(id, agent, trace, task, model string, nanos int64, lim Limits, now time.Time) error {
	tx, err := l.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	day := dayOf(now)
	sum := func(q string, args ...any) (int64, error) {
		var n int64
		err := tx.QueryRow(`SELECT COALESCE(SUM(COALESCE(spent, reserved)), 0) FROM spend WHERE `+q, args...).Scan(&n)
		return n, err
	}
	if lim.Trace > 0 {
		t, err := sum(`trace = ?`, trace)
		if err != nil {
			return err
		}
		if t+nanos > lim.Trace {
			return &Over{"trace"}
		}
	}
	a, err := sum(`day = ? AND agent = ?`, day, agent)
	if err != nil {
		return err
	}
	if lim.Capped {
		s, err := share(tx, agent, lim, day)
		if err != nil {
			return err
		}
		if a+nanos > s {
			return &Over{"agent"}
		}
	}
	if lim.Box > 0 {
		b, err := sum(`day = ?`, day)
		if err != nil {
			return err
		}
		if b+nanos > lim.Box {
			return &Over{"box"}
		}
	}
	if _, err := tx.Exec(`INSERT INTO spend(id, day, agent, trace, task, model, reserved, spent, at) VALUES(?,?,?,?,?,?,?,NULL,?)`,
		id, day, agent, trace, task, model, nanos, now.UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

// share is the agent's day share (§6.3). On the UTC day rootd split the cap (agent.add, agent.remove, budget.set),
// each agent keeps what it spent before the split, and the cap's rest goes to the agents' unspent shares, all scaled
// down by one factor when they come to more than that rest. So the shares never sum past the cap, the backstop stops
// no agent below its own share, and nothing spent after the split moves another agent's share (#364).
func share(tx *sql.Tx, agent string, lim Limits, day int64) (int64, error) {
	if lim.Split == nil || dayOf(time.UnixMilli(lim.SplitAt)) != day {
		return lim.Agent, nil
	}
	rows, err := tx.Query(`SELECT agent, SUM(COALESCE(spent, reserved)) FROM spend WHERE day = ? AND at <= ? GROUP BY agent`, day, lim.SplitAt)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	before, rest := map[string]int64{}, lim.Box
	for rows.Next() {
		var a string
		var n int64
		if err := rows.Scan(&a, &n); err != nil {
			return 0, err
		}
		before[a], rest = n, rest-n
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	left := func(a string, s int64) int64 { return max(max(s, 0)-before[a], 0) }
	unspent := new(big.Int) // big: up to MaxInt64 per share, and their product with rest below
	for a, s := range lim.Split {
		unspent.Add(unspent, big.NewInt(left(a, s)))
	}
	mine := left(agent, lim.Agent)
	if rest = max(rest, 0); unspent.Cmp(big.NewInt(rest)) > 0 {
		mine = new(big.Int).Quo(new(big.Int).Mul(big.NewInt(mine), big.NewInt(rest)), unspent).Int64()
	}
	return before[agent] + mine, nil
}

// Settle records what id spent. A request whose reply carried no usage settles at its reservation.
func (l *Ledger) Settle(id string, nanos int64) error {
	r, err := l.db.Exec(`UPDATE spend SET spent = ? WHERE id = ? AND spent IS NULL`, max(nanos, 0), id)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n != 1 {
		return fmt.Errorf("settle %s: no open reservation", id)
	}
	return nil
}

// Retire is rootd's agent.retire{agent, n} on svc-keys.sock (#480): removed agent n's rows are booked to <agent>#<n>, as
// agentbox-git retires its repos, so a new agent of the name starts its day with nothing spent. They still count for
// the box's day and for their traces.
func (l *Ledger) Retire(agent string, n int) error {
	_, err := l.db.Exec(`UPDATE spend SET agent = ? WHERE agent = ?`, fmt.Sprint(agent, "#", n), agent)
	return err
}

// Left is what the agent and trace may still spend, in whole cents (§6.3): the smaller of what is left of the agent's
// day share and of the trace budget, math.MaxInt64 when neither is capped, and never below 0. It is Cedar's
// budgetLeftCents (rootd's budget.left, Appendix D). The box backstop is no limit an agent's request is held to.
func (l *Ledger) Left(agent, trace string, lim Limits, now time.Time) (int64, error) {
	tx, err := l.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	day, left := dayOf(now), int64(math.MaxInt64)
	spent := func(q string, args ...any) (int64, error) {
		var n int64
		err := tx.QueryRow(`SELECT COALESCE(SUM(COALESCE(spent, reserved)), 0) FROM spend WHERE `+q, args...).Scan(&n)
		return n, err
	}
	if lim.Capped {
		s, err := share(tx, agent, lim, day)
		if err != nil {
			return 0, err
		}
		a, err := spent(`day = ? AND agent = ?`, day, agent)
		if err != nil {
			return 0, err
		}
		left = min(left, max(s-a, 0)/nanosPerCent)
	}
	if lim.Trace > 0 {
		t, err := spent(`trace = ?`, trace)
		if err != nil {
			return 0, err
		}
		left = min(left, max(lim.Trace-t, 0)/nanosPerCent)
	}
	return left, nil
}

// Spent is the agent's spend today and the trace's spend so far, settled or reserved, in nanodollars.
func (l *Ledger) Spent(agent, trace string, now time.Time) (day, tr int64, err error) {
	err = l.db.QueryRow(`SELECT COALESCE(SUM(COALESCE(spent, reserved)), 0) FROM spend WHERE day = ? AND agent = ?`, dayOf(now), agent).Scan(&day)
	if err == nil {
		err = l.db.QueryRow(`SELECT COALESCE(SUM(COALESCE(spent, reserved)), 0) FROM spend WHERE trace = ?`, trace).Scan(&tr)
	}
	return day, tr, err
}
