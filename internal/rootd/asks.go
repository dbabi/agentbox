package rootd

import (
	"bytes"
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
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

// taintView is the effective taint of row's task (effectiveTaint), as rootd shows it to the task in NEEDS_SIGNATURE, ask.status and
// ask.quote: {tainted, workspaceBound}, rootd's one taint view (§5.4 Budget view, X-G1). workspaceBound is whether the facts that
// the task writes are bound to its workspace, by the rule that agentboxd goes by (ops.BoundTo, §8). It leaves out the number of
// facts and the age of the taint, and nothing rootd decides reads it. A read that failed is tainted, and not bound.
func (s *server) taintView(row taskRow) (ops.Taint, map[string]int64, error) {
	if s.tasks == nil {
		return ops.Taint{Tainted: true}, nil, errors.New("no task registry")
	}
	v, err := s.tasks.taintGet("task:" + row.task)
	if err != nil {
		return ops.Taint{Tainted: true}, nil, err
	}
	tainted, epochs := v.effective()
	_, bound := ops.BoundTo(row.task, accounts.WorkspaceSubject(row.agent, row.uid), v.Subjects, v.Writers)
	return ops.Taint{Tainted: tainted, WorkspaceBound: bound}, epochs, nil
}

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

// shownAsks is task's budget view as ask.status and ask.quote show it: asksOf's, with at most 3 open asks; only free
// rows, which no cap stops, could take it past 3.
func shownAsks(q rowQuerier, task string, now int64) (ops.Asks, []string, error) {
	a, open, err := asksOf(q, task, now)
	if len(open) > maxOpen {
		open, a.Open = open[:maxOpen], maxOpen
		a.OpenBatch = min(a.OpenBatch, a.Open)
	}
	return a, open, err
}

// askCaps are §5.4's caps on a new ask of n ops (a single is 1, a batch its member count), in order, in the caller's
// BEGIN IMMEDIATE: the task's own (taskCaps), then its agent's asks and reviewed ops in 24 h, and the box's pool of
// daemon-task asks. Each refusal's detail names its cap and counts, for the DENY record; the task sees the pool only as
// BUSY (§5.6 leak rule 6). nil: the ask may be made.
func askCaps(q rowQuerier, o ops.Op, row taskRow, b budgets.Budgets, n int64, batch bool, now int64) reply {
	if rep := taskCaps(q, o, row.task, batch, now); rep != nil {
		return rep
	}
	at, w, reviewed, err := agentAsks(q, row.agent, row.uid, now)
	if err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	ones := make([]int64, len(at))
	for i := range ones {
		ones[i] = 1
	}
	for _, c := range []struct {
		what     string
		have, of int64
		w        []int64
		need     int64
	}{{"agent_24h", int64(len(at)), b.Get("ask.agent_24h"), ones, 1}, {"agent_ops_24h", reviewed, b.Get("ask.agent_ops_24h"), w, n}} {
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

// agentAsks is what an agent's two caps count: its asks of the last 24 h, every task's, oldest first. at is when each was made, w how
// many ops it holds (a batch is one ask of its member count's ops), and reviewed all of w. A human-started P has no task, so it isn't one.
// By its tasks' uid too, 70000+N: a new agent of a removed agent's name starts with none (#763).
func agentAsks(q rowQuerier, agent string, uid int, now int64) (at, w []int64, reviewed int64, err error) {
	rows, err := q.Query(`SELECT p.created_at, CASE WHEN json_extract(p.op, '$.name') = 'ask.batch' THEN json_array_length(p.op, '$.members') ELSE 1 END
		FROM pending p JOIN task_registry t ON t.task = p.task WHERE p.agent=? AND t.uid=? AND p.kind='ask' AND p.batch IS NULL AND
		p.created_at > ? ORDER BY p.created_at`, agent, uid, now-capWindow.Milliseconds())
	if err != nil {
		return nil, nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var t, k int64
		if err := rows.Scan(&t, &k); err != nil {
			return nil, nil, 0, err
		}
		at, w, reviewed = append(at, t), append(w, k), reviewed+k
	}
	return at, w, reviewed, rows.Err()
}

// nearCap is how much an agent has left of a cap when agentbox status warns of it.
const nearCap = 5

// capStatus is agentbox status's section asks (#975): a line for each active agent that asked in the last 24 h and has at most nearCap
// left of one of its two caps, so that a person learns of a cap before it stops a task. rows and err are activeRows'.
func (s *server) capStatus(rows []agentRow, err error) map[string]string {
	b, berr := budgets.Read(s.budgetsPath())
	if err == nil && berr != nil {
		err = fmt.Errorf("budgets.toml does not parse, so every ask is refused: %w", berr)
	}
	if err != nil {
		return map[string]string{"error": err.Error()}
	}
	st := map[string]string{}
	for _, r := range rows {
		at, _, reviewed, err := agentAsks(s.reader(), r.Name, r.UID(), s.clock().UnixMilli())
		if err != nil {
			st[r.Name] = "unknown: " + err.Error()
			continue
		}
		if len(at) == 0 { // else a cap of nearCap or less gives a line to an agent that never asks
			continue
		}
		var says []string
		if of := b.Get("ask.agent_24h"); of-int64(len(at)) <= nearCap {
			says = append(says, fmt.Sprintf("%d of %d asks in 24 h", len(at), of))
		}
		if of := b.Get("ask.agent_ops_24h"); of-reviewed <= nearCap {
			says = append(says, fmt.Sprintf("%d of %d asked operations in 24 h", reviewed, of))
		}
		if len(says) > 0 {
			st[r.Name] = strings.Join(says, "; ")
		}
	}
	return st
}

// taskCaps are askCaps' first three, the task's own (§5.4 steps 1 and 2): its budget, its 3 open asks (listing them)
// and its 1 open batch. A quote prices an ask with these alone (§5.2 Quotes): the agent's and the box's caps never
// show in its reply (D-G3).
func taskCaps(q rowQuerier, o ops.Op, task string, batch bool, now int64) reply {
	a, open, err := asksOf(q, task, now)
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

// askRow is one ask row of a task's, as insertAsk writes it; batch and idx place a batch member (#358); label is
// decide's, a clean task's single ask's (#31).
type askRow struct {
	id, task, agent, trace, key, kind, why, nonce, batch string
	st                                                   storedP
	expiresAt, now, idx                                  int64
	label                                                *ops.Label
}

// insertAsk is the one insert of a task's ask row (§5.4, App. E): kind ask uses 1 of the task's budget and counts in
// asks_created; kind free (a re-offer, #351's re-pends) counts in asks_created only, past every cap; both count in
// their trace's trace_quota.asks_created. The caller checked the caps for kind ask in the same transaction. A batch
// member counts in neither: its batch row is the ask.
func insertAsk(tx *sql.Tx, r askRow) error {
	var why, batch, idx, label any
	if r.why != "" {
		why = r.why
	}
	if r.batch != "" {
		batch, idx = r.batch, r.idx
	}
	if r.label != nil {
		label = jsonText(r.label)
	}
	if _, err := tx.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind, ask_reason, plaintext,
		batch, batch_idx, label) VALUES(?,?,?,?,?,?,?,'pending',?,?,?,?,?,?,?,?,?)`, r.id, r.task, r.agent, r.st.op, r.st.bound, r.st.h, r.nonce, r.key, r.expiresAt,
		r.now, r.kind, why, r.st.plaintext, batch, idx, label); err != nil {
		return err
	}
	if r.batch != "" {
		return nil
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
// human denied stays ASK_DENIED; an executed row returns its stored result, but an executed net.allow_domain only while
// its entry is listed, which its binder already answers alreadyAllowed (#359), so here it answers nothing; an
// indeterminate one is INDETERMINATE until op.resolve settles it; a failed one gives its stored code back unless that
// code's next is retry. open is the open row; rep the reply of any other rule; neither: a new ask.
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
	if r := first(func(r keyRow) bool { return r.state == "executed" && o.Name != "net.allow_domain" }); r != nil {
		var res map[string]any
		json.Unmarshal([]byte(r.result), &res)
		return nil, reply{"ok": true, "opId": r.id, "result": ops.ResultOf(o.Name, res)}, nil // the row view's result (ask.status)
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

// ask.status (§5.3, §5.4 Budget view, #349): rootd answers for the caller's task only, from rootd.db, and writes no
// audit record. Its waits read rootd.db every statusPoll; one task's calls start statusGap apart (1 a second, §5.3).
// Vars, so tests shorten them.
var statusPoll, statusGap = 250 * time.Millisecond, time.Second

// maxWaitMs is ask.status's longest wait (§5.3).
const maxWaitMs = 25000

// statusSlot is one task's ask.status calls: when the next may start, and the open wait a new wait releases.
// shortcut: a task's slot stays in memory until rootd restarts, a few bytes for each task that called ask.status.
type statusSlot struct {
	mu      sync.Mutex
	next    time.Time
	release chan struct{}
}

// askStatus is ask.status{id?, waitMs?} for task row, in its turn (statusTurn): the task's budget view, rootd's taint
// view and its open asks, and with id that row's view, which must be the task's own (one miss, NOT_FOUND_OR_NOT_OWNED
// at receipt + 200 ms). waitMs (0 to 25000) returns early once the row leaves the open states, or with no id once the
// open list changes; a second wait of the task releases the first.
func (s *server) askStatus(row taskRow, args map[string]any) reply {
	id := str(args, "id")
	w := num(args, "waitMs")
	if _, ok := args["waitMs"]; ok && (w < 0 || w > maxWaitMs) {
		return floorDeny(ops.InvalidArgs, "", "ask.status", ops.Subject{Pointer: "/waitMs"}, "valid")
	}
	slot := s.statusSlot(row.task)
	if id != "" {
		if rep := s.resolve(&bindCtx{row: row}, "ask.status", args); rep != nil {
			return rep
		}
	}
	var release chan struct{}
	if w > 0 {
		release = make(chan struct{})
		slot.mu.Lock()
		if slot.release != nil {
			close(slot.release)
		}
		slot.release = release
		slot.mu.Unlock()
		defer func() {
			slot.mu.Lock()
			if slot.release == release {
				slot.release = nil
			}
			slot.mu.Unlock()
		}()
	}
	first, err := s.statusOf(row.task, id)
	view, end := first, time.Now().Add(time.Duration(w)*time.Millisecond)
	waiting := func(v ops.StatusReply) bool {
		if v.Ask != nil {
			return openState(v.Ask.State)
		}
		return slices.Equal(v.Open, first.Open)
	}
wait:
	for err == nil && w > 0 && waiting(view) && !s.stopping.Load() {
		left := time.Until(end)
		if left <= 0 {
			break
		}
		select {
		case <-release:
			break wait
		case <-time.After(min(statusPoll, left)):
		}
		view, err = s.statusOf(row.task, id)
	}
	if err != nil {
		log.Printf("ask.status task %s: %v", row.task, err)
		return deny(floor(ops.EffectFailed, "", "ask.status"), "floor.db")
	}
	view.Taint, _, _ = s.taintView(row) // auditd down: tainted, as every taint view (§11)
	return reply{"ok": true, "result": view}
}

// statusSlot is task's ask.status calls.
func (s *server) statusSlot(task string) *statusSlot {
	v, _ := s.statusSlots.LoadOrStore(task, &statusSlot{})
	return v.(*statusSlot)
}

// statusTurn waits for live task's next ask.status turn: its calls start statusGap apart, whatever they answer. It
// returns the turn's start, at or after the call's receipt at: taskOp's floor counts from there, so a miss still leaves
// 200 ms after its turn, with no PAD_OVERRUN for the wait, and the lookup that found the task live counts inside it.
func (s *server) statusTurn(task string, at time.Time) time.Time {
	slot := s.statusSlot(task)
	slot.mu.Lock()
	start := slot.next
	if at.After(start) {
		start = at
	}
	slot.next = start.Add(statusGap)
	slot.mu.Unlock()
	if w := start.Sub(s.clock()); w > 0 {
		s.wait(w)
	}
	return start
}

// statusOf is task's ask.status view from rootd.db, but for its taint: the budget view and open ids by the one
// count, and with id the row {id, op, state, code, what, next, channel, expiresAt, result, members}, its state as
// every read path shows it (effState), its code bare, and its result only the op's own agentbox-generated outputs.
func (s *server) statusOf(task, id string) (ops.StatusReply, error) {
	now := s.clock().UnixMilli()
	a, open, err := shownAsks(s.db, task, now)
	if err != nil {
		return ops.StatusReply{}, err
	}
	r := ops.StatusReply{Asks: a, Open: append([]string{}, open...)}
	if id == "" {
		return r, nil
	}
	var op, state, reason, result, next, bound string
	var exp, approved int64
	if err := s.db.QueryRow(`SELECT coalesce(json_extract(op, '$.name'), ''), state, coalesce(reason, ''), coalesce(result, ''), coalesce(next, ''),
		expires_at, coalesce(approved_at, 0), coalesce(bound, '{}') FROM pending WHERE id=? AND task=?`, id, task).Scan(&op, &state, &reason, &result, &next,
		&exp, &approved, &bound); err != nil {
		return r, err
	}
	o, _ := ops.Lookup(op)
	state, reason = effState(state, reason, exp, approved, now)
	var b map[string]any
	json.Unmarshal([]byte(bound), &b)
	row := &ops.AskRow{ID: id, Op: op, State: state, Channel: cmp.Or(askChannel(op, b), o.Channel()), ExpiresAt: exp}
	row.Code, row.What = ops.RowCode(reason)
	if ids.Is(ids.Pending, next) {
		row.Next = next
	}
	var out map[string]any
	if json.Unmarshal([]byte(result), &out) == nil {
		if res := ops.ResultOf(op, out); res != (ops.AskResult{}) {
			row.Result = &res
		}
	}
	if op == "ask.batch" {
		rows, err := s.db.Query(`SELECT id, batch_idx, coalesce(json_extract(op, '$.name'), ''), state, coalesce(reason, ''), expires_at, coalesce(approved_at, 0)
			FROM pending WHERE batch=? ORDER BY batch_idx`, id)
		if err != nil {
			return r, err
		}
		defer rows.Close()
		for rows.Next() {
			var m ops.AskMember
			var reason string
			var exp, approved int64
			if err := rows.Scan(&m.ID, &m.Idx, &m.Op, &m.State, &reason, &exp, &approved); err != nil {
				return r, err
			}
			m.State, reason = effState(m.State, reason, exp, approved, now)
			m.Code, _ = ops.RowCode(reason)
			row.Members = append(row.Members, m)
		}
		if err := rows.Err(); err != nil {
			return r, err
		}
	}
	r.Ask = row
	return r, nil
}
