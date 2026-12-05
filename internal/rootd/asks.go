package rootd

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ops"
)

// The ask budget and its caps (ARCHITECTURE.md §4.2, §5.4, App. E, #349). An ask uses 1 of its task's budget when its
// row is created; rootd checks every cap in the BEGIN IMMEDIATE that inserts the row, so a refused ask writes no row,
// moves no counter and sends no ntfy alert.

// capWindow is the per-agent caps' and the daemon pool's rolling window (§5.4 Ask budget and caps, steps 3 and 4).
const capWindow = 24 * time.Hour

// openSQL is the one open ask (§5.4 Expiry): a row of kind ask or free, a batch counted once by its own row, that is
// pending before expires_at, approved within approvalTTL, or executing. The 3-open cap, NEEDS_SIGNATURE's asksLeft,
// ask.status and pending.list count with it, so no read path counts a stale row as open; openArgs binds its times.
const openSQL = `kind IN ('ask','free') AND batch IS NULL AND (state='executing' OR state='pending' AND expires_at > ? OR state='approved' AND approved_at > ?)`

func openArgs(now int64) []any { return []any{now, now - approvalTTL.Milliseconds()} }

// effState is a row's state as every read path shows it (§5.4 Expiry): a pending row at or past expires_at, or an
// approved one not executing approvalTTL after its approval, is expired, with ASK_EXPIRED or STALE:approval_expired,
// before the expiry timer moves it.
func effState(state, reason string, expiresAt, approvedAt, now int64) (string, string) {
	switch {
	case state == "pending" && expiresAt <= now:
		return "expired", ops.AskExpired.String()
	case state == "approved" && approvedAt <= now-approvalTTL.Milliseconds():
		return "expired", ops.Stale.String() + ":approval_expired"
	}
	return state, reason
}

// taintView is rootd's one taint view, {tainted, workspaceBound} (§5.4 Budget view, X-G1): NEEDS_SIGNATURE, ask.status
// and ask.quote show it. A taint read that failed is tainted. workspaceBound is §8's, for a memory op, which agentboxd
// sets; no op rootd answers binds a workspace, so rootd's view is never bound.
// shortcut: B-G11's view of a task whose taint is its workspace's ({true, true}) comes with memory (milestone 7).
func taintView(tainted bool, err error) *ops.Taint { return &ops.Taint{Tainted: tainted || err != nil} }

// rowQuerier is a *sql.DB or a *sql.Tx: rootd.db has one connection, so a read inside a transaction must use the
// transaction.
type rowQuerier interface {
	QueryRow(query string, args ...any) *sql.Row
	Query(query string, args ...any) (*sql.Rows, error)
}

// asksOf is task's budget view (§5.4 Budget view): its budget, what it used and granted, its open asks by the one
// count, the batches among them, and what is left. open lists the open ids, oldest first.
func asksOf(q rowQuerier, task string, now int64) (a ops.Asks, open []string, err error) {
	if err = q.QueryRow(`SELECT asks_budget, asks_used, asks_granted FROM task_registry WHERE task=?`, task).Scan(&a.Max, &a.Used, &a.Granted); err != nil {
		return a, nil, err
	}
	rows, err := q.Query(`SELECT id, json_extract(op, '$.name') = 'ask.batch' FROM pending WHERE task=? AND `+openSQL+` ORDER BY created_at, id`,
		append([]any{task}, openArgs(now)...)...)
	if err != nil {
		return a, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var batch int64
		if err := rows.Scan(&id, &batch); err != nil {
			return a, nil, err
		}
		open, a.OpenBatch = append(open, id), a.OpenBatch+batch
	}
	a.Open = int64(len(open))
	a.Left = max(0, min(a.Max-a.Used-a.Granted, maxOpen-a.Open))
	return a, open, rows.Err()
}

// askCaps are §5.4's caps on a new ask of n ops (a single is 1, a batch its member count), in order, in the caller's
// BEGIN IMMEDIATE: the task's budget, its 3 open asks, its 1 open batch, its agent's asks and reviewed ops in 24 h,
// and the box's pool of daemon-task asks. Each refusal's detail names its cap and counts, for the DENY record; the
// task sees the pool only as BUSY (§5.6 leak rule 6). nil: the ask may be made.
func askCaps(q rowQuerier, o ops.Op, row taskRow, b budgets.Budgets, n int64, batch bool, now int64) reply {
	a, open, err := asksOf(q, row.task, now)
	if err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	switch {
	case a.Used+a.Granted >= a.Max:
		return denyBecause(ops.Deny(ops.AskCap, "task_budget", ops.Slots{Op: o.Name, By: "floor"}), "floor.ask_budget",
			fmt.Sprintf("task_budget: %d used and %d granted of the task's %d", a.Used, a.Granted, a.Max))
	case a.Open >= maxOpen:
		return denyBecause(ops.Deny(ops.AskCap, "task_open", ops.Slots{Op: o.Name, By: "floor", Open: open}), "floor.ask_open",
			fmt.Sprintf("task_open: %d open asks of %d", a.Open, maxOpen))
	case batch && a.OpenBatch >= 1:
		return denyBecause(ops.Deny(ops.AdmissionRejected, "batch_open", ops.Slots{Op: o.Name, By: "floor"}), "floor.batch_open",
			fmt.Sprintf("batch_open: %d open batch", a.OpenBatch))
	}
	// the agent's asks in 24 h, every task's (a batch is one ask of its member count's ops); a human-started P has no task
	rows, err := q.Query(`SELECT created_at, CASE WHEN json_extract(op, '$.name') = 'ask.batch' THEN json_array_length(op, '$.members') ELSE 1 END
		FROM pending WHERE agent=? AND task != '' AND kind='ask' AND batch IS NULL AND created_at > ? ORDER BY created_at`, row.agent, now-capWindow.Milliseconds())
	if err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	var at, w []int64
	var asks, reviewed int64
	for rows.Next() {
		var t, k int64
		if err := rows.Scan(&t, &k); err != nil {
			rows.Close()
			return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
		}
		at, w, asks, reviewed = append(at, t), append(w, k), asks+1, reviewed+k
	}
	rows.Close()
	ones := make([]int64, len(at))
	for i := range ones {
		ones[i] = 1
	}
	for _, c := range []struct {
		what     string
		have, of int64
		w        []int64
		need     int64
	}{{"agent_24h", asks, b.Get("ask.agent_24h"), ones, 1}, {"agent_ops_24h", reviewed, b.Get("ask.agent_ops_24h"), w, n}} {
		if c.have+c.need > c.of {
			return denyBecause(ops.Deny(ops.AskCap, c.what, ops.Slots{Op: o.Name, By: "floor", ResetsAt: resets(at, c.w, c.have+c.need-c.of)}),
				"floor."+c.what, fmt.Sprintf("%s: agent %s has %d in 24 h, the cap is %d", c.what, row.agent, c.have, c.of))
		}
	}
	if row.origin == "daemon" {
		var pool int64
		if err := q.QueryRow(`SELECT count(*) FROM pending p JOIN task_registry t ON t.task = p.task WHERE t.origin='daemon' AND p.kind='ask' AND
			p.batch IS NULL AND p.created_at > ?`, now-capWindow.Milliseconds()).Scan(&pool); err != nil {
			return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
		}
		if of := b.Get("ask.daemon_per_day"); pool >= of {
			return denyBecause(floor(ops.Busy, "", o.Name), "floor.daemon_pool",
				fmt.Sprintf("daemon_pool: %d asks of daemon-origin tasks in 24 h, ask.daemon_per_day is %d", pool, of))
		}
	}
	return nil
}

// resets is when a cap's window, rows created at at (oldest first) of weights w, has dropped over: when the row that
// takes the window's weight past over leaves it. nil if no row does: the cap is below one ask's need.
func resets(at, w []int64, over int64) *int64 {
	for i := range at {
		if over -= w[i]; over <= 0 {
			r := at[i] + capWindow.Milliseconds()
			return &r
		}
	}
	return nil
}

// askRow is one ask row of a task's, as insertAsk writes it.
type askRow struct {
	id, task, agent, trace, key, kind, why, nonce string
	st                                            storedP
	expiresAt, now                                int64
}

// insertAsk is the one insert of a task's ask row (§5.4, App. E): kind ask uses 1 of the task's budget and counts in
// asks_created; kind free (a re-offer, #351's re-pends) counts in asks_created only, past every cap; both count in
// their trace's trace_quota.asks_created. The caller checked the caps for kind ask in the same transaction.
func insertAsk(tx *sql.Tx, r askRow) error {
	var why any
	if r.why != "" {
		why = r.why
	}
	if _, err := tx.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind, ask_reason, plaintext)
		VALUES(?,?,?,?,?,?,?,'pending',?,?,?,?,?,?)`, r.id, r.task, r.agent, r.st.op, r.st.bound, r.st.h, r.nonce, r.key, r.expiresAt, r.now, r.kind, why,
		r.st.plaintext); err != nil {
		return err
	}
	used := 0
	if r.kind == "ask" {
		used = 1
	}
	res, err := tx.Exec(`UPDATE task_registry SET asks_used=asks_used+?, asks_created=asks_created+1 WHERE task=?`, used, r.task)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return fmt.Errorf("task %s has no registry row (%v)", r.task, err)
	}
	_, err = tx.Exec(`INSERT INTO trace_quota(trace, asks_created) VALUES(?,1) ON CONFLICT(trace) DO UPDATE SET asks_created=asks_created+1`, r.trace)
	return err
}

// keyRow is a row the match key found: its effective state, reason and result, its expiry, the batch it is a member
// of, and whether its ntfy alert went out.
type keyRow struct {
	id, state, reason, result, batch string
	expiresAt                        int64
	notified                         bool
}

// keyOutcome is §5.4 step 5 over every ask row of task with match key key, in q, the caller's BEGIN IMMEDIATE, by the
// first rule any of them matches, newest first: an open row is the ask (a batch member's is its batch's); a key a
// human denied stays ASK_DENIED; an executed row returns its stored result; an indeterminate one is INDETERMINATE until
// op.resolve settles it; a failed one gives its stored code back unless that code's next is retry. open is the open
// row; rep the reply of any other rule; neither: a new ask.
func keyOutcome(q rowQuerier, o ops.Op, task, key string, now int64) (open *keyRow, rep reply, err error) {
	rows, err := q.Query(`SELECT id, state, coalesce(reason, ''), coalesce(result, ''), expires_at, coalesce(approved_at, 0), coalesce(batch, ''),
		notified FROM pending WHERE task=? AND match_key=? AND kind IN ('ask','free') ORDER BY created_at DESC, id DESC`, task, key)
	if err != nil {
		return nil, nil, err
	}
	var all []keyRow
	for rows.Next() {
		var r keyRow
		var approved int64
		if err := rows.Scan(&r.id, &r.state, &r.reason, &r.result, &r.expiresAt, &approved, &r.batch, &r.notified); err != nil {
			rows.Close()
			return nil, nil, err
		}
		r.state, r.reason = effState(r.state, r.reason, r.expiresAt, approved, now)
		all = append(all, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, nil, err
	}
	first := func(f func(keyRow) bool) *keyRow {
		if i := slices.IndexFunc(all, f); i >= 0 {
			return &all[i]
		}
		return nil
	}
	slots := func(pending string) ops.Slots { return ops.Slots{Op: o.Name, By: "floor", Pending: pending} }
	if r := first(func(r keyRow) bool { return openState(r.state) }); r != nil {
		if r.batch != "" {
			// a batch member's ask is its batch's: the batch row's id, expiry and alert (#357)
			b := keyRow{id: r.batch}
			if err := q.QueryRow(`SELECT expires_at, notified FROM pending WHERE id=?`, r.batch).Scan(&b.expiresAt, &b.notified); err != nil {
				return nil, nil, err
			}
			r = &b
		}
		return r, nil, nil
	}
	if r := first(func(r keyRow) bool { return r.state == "denied" && r.reason == ops.AskDenied.String() }); r != nil {
		return nil, deny(ops.Deny(ops.AskDenied, "", slots(r.id)), "floor.ask_denied"), nil
	}
	if r := first(func(r keyRow) bool { return r.state == "executed" }); r != nil {
		var res map[string]any
		json.Unmarshal([]byte(r.result), &res)
		return nil, reply{"ok": true, "opId": r.id, "result": agentboxOutputs(res)}, nil
	}
	if r := first(func(r keyRow) bool { return r.state == "indeterminate" }); r != nil {
		return nil, denyBecause(floor(ops.Indeterminate, "", o.Name), "floor.indeterminate", "the match key's row "+r.id+" is indeterminate until op.resolve"), nil
	}
	for _, r := range all {
		if r.state != "failed" {
			continue
		}
		code, what, _ := strings.Cut(r.reason, ":")
		if c, ok := ops.LookupCode(code); ok {
			if d := ops.Deny(c, what, slots(r.id)); d.Next != ops.Retry {
				return nil, deny(d, "floor.failed"), nil
			}
		}
	}
	return nil, nil, nil
}

// related is §5.4 step 5's renderer flag for row id of task: another row of the task was denied ASK_DENIED with the
// same op and the same ops.Op.Target values (P's args, canonical, so equal values are equal bytes). A row with no
// task, a human-started P, has none.
func (s *server) related(id, task, op string) bool {
	o, ok := ops.Lookup(op)
	if !ok || task == "" || len(o.Target) == 0 {
		return false
	}
	type pArgs struct {
		Args map[string]json.RawMessage `json:"args"`
	}
	var mine pArgs
	var raw string
	if s.db.QueryRow(`SELECT op FROM pending WHERE id=?`, id).Scan(&raw) != nil || json.Unmarshal([]byte(raw), &mine) != nil {
		return false
	}
	rows, err := s.db.Query(`SELECT op FROM pending WHERE task=? AND id != ? AND state='denied' AND reason=? AND json_extract(op, '$.name') = ?`,
		task, id, ops.AskDenied.String(), op)
	if err != nil {
		return false
	}
	defer rows.Close()
	for rows.Next() {
		var other pArgs
		if rows.Scan(&raw) != nil || json.Unmarshal([]byte(raw), &other) != nil {
			continue
		}
		if !slices.ContainsFunc(o.Target, func(k string) bool { return !bytes.Equal(mine.Args[k], other.Args[k]) }) {
			return true
		}
	}
	return false
}
