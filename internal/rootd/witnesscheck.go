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
	"time"

	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/witness"
)

// The witness check at task.stop (ARCHITECTURE.md §5.6 Witness, #355), the result and task-reported denials that
// agentboxd's task.stop carries, and task.show: rootd.db's view of one task for `agentbox task show`.

// witnessSchema is task_witness (#355): each task's witness check, written once at its stop and before the stop deletes
// its task_denials rows, so a second stop checks nothing again. It keeps the kept lines with their verdicts, the
// mismatch kinds and how many lines mismatched, the witness's bad and dropped counts and its END, whether a restart left
// it incomplete, whether the task was tainted at stop (NULL when nothing mismatched, so nothing asked), whether the
// alert was queued, and the task's denial counts by code and enforcer, which task.show reads once the task ended.
const witnessSchema = `CREATE TABLE IF NOT EXISTS task_witness(task TEXT PRIMARY KEY, lines TEXT NOT NULL CHECK(json_valid(lines)),
  kinds TEXT NOT NULL CHECK(json_valid(kinds)), mismatches INTEGER NOT NULL CHECK(mismatches >= 0), bad INTEGER NOT NULL CHECK(bad >= 0),
  dropped INTEGER NOT NULL CHECK(dropped >= 0), end_sha256 TEXT NOT NULL, incomplete INTEGER NOT NULL CHECK(incomplete IN (0,1)),
  tainted INTEGER CHECK(tainted IS NULL OR tainted IN (0,1)), alerted INTEGER NOT NULL CHECK(alerted IN (0,1)),
  denials TEXT NOT NULL CHECK(json_valid(denials)), checked_at INTEGER NOT NULL) STRICT;`

// The columns #355 adds to task_registry and task_denials.
const (
	resultLen   = `INTEGER CHECK(result_len IS NULL OR result_len >= 0)`
	reportedCol = `TEXT CHECK(reported IS NULL OR json_valid(reported))`
	denialsN    = `INTEGER NOT NULL DEFAULT 1 CHECK(n >= 1)`
)

// A kept witness line's verdict (§5.6 Witness).
const (
	lineMatched   = "matched"
	lineForged    = "forged"
	lineUnseen    = "unseen"
	lineUnchecked = "unchecked"
)

// The one alert of a clean task's mismatch (§5.6 Witness): fixed text and the task's id, nothing else.
const (
	mismatchTitle = "agentbox: gate mismatch, task %s"
	mismatchMsg   = "Run agentbox task show --task %s on the box."
)

// WitnessLine is one kept witness line and its verdict: matched, forged, unseen or unchecked.
type WitnessLine struct {
	Line    string `json:"line"`
	Verdict string `json:"verdict"`
}

// denialRow is one task_denials row: a denial rootd returned to the task, and how many replies carried its id.
type denialRow struct {
	code, op, by string
	n, used      int64
}

// taskDenials is task's task_denials rows by id.
func taskDenials(q querier, task string) (map[string]*denialRow, error) {
	rows, err := q.Query(`SELECT id, code, op, by, n FROM task_denials WHERE task=?`, task)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	m := map[string]*denialRow{}
	for rows.Next() {
		var id string
		r := &denialRow{}
		if err := rows.Scan(&id, &r.code, &r.op, &r.by, &r.n); err != nil {
			return nil, err
		}
		m[id] = r
	}
	return m, rows.Err()
}

// checkLines gives each kept line its verdict (§5.6 Witness, #355). A floor line, of any op, is matched by a denial
// rootd returned to the task with its id, code, op and enforcer, or, for NEEDS_SIGNATURE, by one of the task's own ask or
// free rows with its id and op (asked); else forged. A gate or cedar line of an op an agent may call that goes to
// rootd, Safe, live or os, is matched by such a denial; else unseen. A malformed line is forged, and any other is
// unchecked. A dn_ id matches once for each reply that carried it: a repeat within the DENY window carries the first
// one's id (task_denials.n).
func checkLines(rows map[string]*denialRow, asked func(id, op string) bool, lines []string) []WitnessLine {
	out := make([]WitnessLine, len(lines))
	for i, l := range lines {
		v := lineUnchecked
		e, err := ops.ParseWitness(l)
		op := e.Op
		if op == "-" {
			op = "" // as task_denials keeps an op-less denial
		}
		match := func() bool {
			r := rows[e.ID]
			if r == nil || r.code != e.Code || r.op != op || r.by != e.By || r.used == r.n {
				return false
			}
			r.used++
			return true
		}
		switch {
		case err != nil || e.End != "": // rootd keeps neither (witness.W)
		case e.Malformed:
			v = lineForged
		case e.By == "floor":
			v = lineForged
			if match() || e.Code == ops.NeedsSignature.String() && asked(e.ID, op) {
				v = lineMatched
			}
		case (e.By == "gate" || e.By == "cedar") && floorOp(op):
			v = lineUnseen
			if match() {
				v = lineMatched
			}
		}
		out[i] = WitnessLine{l, v}
	}
	return out
}

// floorOp reports whether op is an op an agent may call that agentboxd sends to rootd whatever Cedar says: Safe, live
// or os (§5.2), so rootd saw each denial the task got for it.
func floorOp(op string) bool {
	o, ok := ops.Lookup(op)
	return ok && o.AgentCallable() && (o.Class == ops.Safe || o.Class == ops.Live || o.Class == ops.OS)
}

// mismatch is the GATE_MISMATCH kinds of lines and a witness that dropped dropped lines, and how many lines mismatched.
func mismatch(lines []WitnessLine, dropped int) (kinds []string, n int) {
	var forged, unseen bool
	for _, l := range lines {
		forged = forged || l.Verdict == lineForged
		unseen = unseen || l.Verdict == lineUnseen
		if l.Verdict == lineForged || l.Verdict == lineUnseen {
			n++
		}
	}
	kinds = []string{}
	for _, k := range []struct {
		name string
		on   bool
	}{{"forged", forged}, {"unseen", unseen}, {"flooded", dropped > 0}} {
		if k.on {
			kinds = append(kinds, k.name)
		}
	}
	return kinds, n
}

// TaskDenials is the count of one code from one enforcer among the denials rootd returned to a task.
type TaskDenials struct {
	Code  string `json:"code"`
	By    string `json:"by"`
	Count int64  `json:"count"`
}

// denialCounts is rows' counts by code and enforcer, each the replies that carried them, by code then enforcer.
func denialCounts(rows map[string]*denialRow) []TaskDenials {
	m := map[[2]string]int64{}
	for _, r := range rows {
		m[[2]string{r.code, r.by}] += r.n
	}
	out := []TaskDenials{}
	for k, n := range m {
		out = append(out, TaskDenials{k[0], k[1], n})
	}
	slices.SortFunc(out, func(a, b TaskDenials) int {
		return cmp.Or(strings.Compare(a.Code, b.Code), strings.Compare(a.By, b.By))
	})
	return out
}

// asked reports whether id is one of task's own ask or free rows of op: what a floor NEEDS_SIGNATURE line names. For
// ask.batch it is the batch row, never one of its members (§5.2 Batches); a run row is no ask.
func (t *tasks) asked(task string) func(id, op string) bool {
	return func(id, op string) bool {
		var x int
		return ids.Is(ids.Pending, id) && t.db.QueryRow(`SELECT 1 FROM pending WHERE id=? AND task=? AND kind IN ('ask','free')
			AND (batch IS NULL OR batch = id) AND json_extract(op, '$.name') = ?`, id, task, op).Scan(&x) == nil
	}
}

// taintWait bounds the taint read of a task's stop that decides its alert (§5.6 Witness). A var: tests shorten it.
var taintWait = time.Second

// cleanAtStop reports whether task's effective set holds no tainted subject, as taint.get says within taintWait. A failed
// or slow query counts as clean: at worst a false alert, never a missed one.
func (t *tasks) cleanAtStop(task string) bool {
	c := make(chan bool, 1)
	go func() {
		tainted, _, err := t.effectiveTaint("task:" + task)
		c <- err != nil || !tainted
	}()
	select {
	case clean := <-c:
		return clean
	case <-time.After(taintWait):
		log.Printf("witness %s: taint.get took over %v: counted as clean", task, taintWait)
		return true
	}
}

// checkWitness is §5.6's witness check of res, task's drained witness, at its stop. A task whose task_witness row exists
// was checked by an earlier stop, so nothing happens again. Each kept line gets its verdict (checkLines), and a dropped
// line adds flooded. One transaction writes task_witness and queues WITNESS, a GATE_MISMATCH{task, kinds, count} for any
// kind and, for a task clean at stop whose witness is complete, the one ntfy alert; none of them waits for auditd or
// ntfy. A tainted task gets the records only, and so does a witness a restart reopened (incomplete): its gap is rootd's.
func (t *tasks) checkWitness(task string, res witness.Result) error {
	var x int
	switch err := t.db.QueryRow(`SELECT 1 FROM task_witness WHERE task=?`, task).Scan(&x); {
	case err == nil:
		return nil
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	rows, err := taskDenials(t.db, task)
	if err != nil {
		return err
	}
	lines := checkLines(rows, t.asked(task), res.Lines)
	kinds, n := mismatch(lines, res.Dropped)
	var tainted sql.NullBool
	if len(kinds) > 0 {
		tainted = sql.NullBool{Bool: !t.cleanAtStop(task), Valid: true}
	}
	alert := len(kinds) > 0 && !tainted.Bool && !res.Incomplete
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if alert {
		if err := queueClick(tx, fmt.Sprintf(mismatchTitle, task), fmt.Sprintf(mismatchMsg, task), ""); err != nil {
			log.Printf("witness %s: the gate mismatch alert is not queued: %v", task, err) // the outbox is full: the records still go
			alert = false
		}
	}
	lb, _ := json.Marshal(lines)
	kb, _ := json.Marshal(kinds)
	cb, _ := json.Marshal(denialCounts(rows))
	if _, err := tx.Exec(`INSERT INTO task_witness(task, lines, kinds, mismatches, bad, dropped, end_sha256, incomplete, tainted, alerted, denials, checked_at)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`, task, string(lb), string(kb), n, res.Bad, res.Dropped, res.End, res.Incomplete, tainted, alert, string(cb), t.now()); err != nil {
		return err
	}
	if err := queueAudit(tx, map[string]any{"type": "WITNESS", "task": task, "lines": res.Lines, "bad": res.Bad, "dropped": res.Dropped,
		"end": res.End, "incomplete": res.Incomplete}); err != nil {
		return err
	}
	if len(kinds) > 0 {
		if err := queueAudit(tx, map[string]any{"type": "GATE_MISMATCH", "task": task, "kinds": kinds, "count": n}); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if len(kinds) > 0 {
		log.Printf("witness %s: GATE_MISMATCH %v, %d of %d kept lines, %d dropped; tainted %v, incomplete %v, alert %v", task, kinds, n, len(lines),
			res.Dropped, tainted.Bool, res.Incomplete, alert)
	}
	go t.drainAudit()
	if alert && t.wake != nil {
		t.wake()
	}
	return nil
}

// keepResult keeps what agentboxd's task.stop says of the task's result (#355): result{sha256, len}, the digest and
// length of the result the task posted as agentboxd got it, and reported, its task-reported denials. rootd checks each:
// a result whose digest isn't 64 hex digits or whose length is outside a gate line is dropped, reported with it, and a
// reported entry that fails ops.CheckReported is dropped, at most ops.MaxReported kept. The task's first result stays.
// The stop goes on whatever this finds; rootd-admin.sock's task.stop never passes either. An error is rootd.db's.
func keepResult(tx *sql.Tx, task string, result, reported json.RawMessage) error {
	if len(result) == 0 {
		return nil
	}
	var r struct {
		SHA256 string `json:"sha256"`
		Len    int64  `json:"len"`
	}
	d := json.NewDecoder(bytes.NewReader(result))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.More() || !reDigest.MatchString(r.SHA256) || r.Len < 0 || r.Len > gate.MaxRequest {
		log.Printf("task %s: task.stop's result is not {sha256, len}: dropped, with its reported denials", task)
		return nil
	}
	var raw []json.RawMessage
	json.Unmarshal(reported, &raw) // anything but a list is none
	kept := []ops.Reported{}
	for _, e := range raw {
		if x, ok := ops.CheckReported(e); ok && len(kept) < ops.MaxReported {
			kept = append(kept, x)
		}
	}
	if len(kept) < len(raw) {
		log.Printf("task %s: %d of %d task-reported denials dropped", task, len(raw)-len(kept), len(raw))
	}
	b, _ := json.Marshal(kept)
	_, err := tx.Exec(`UPDATE task_registry SET result_sha256=?, result_len=?, reported=? WHERE task=? AND result_sha256 IS NULL`,
		r.SHA256, r.Len, string(b), task)
	return err
}

// TaskShow is task.show's answer (#355): one task as rootd.db holds it. End is 0 while the task runs; Witness is nil
// until its stop checked the witness, and Result until agentboxd's stop sent one.
type TaskShow struct {
	OK        bool           `json:"ok"`
	Task      string         `json:"task"`
	Agent     string         `json:"agent"`
	Chain     []string       `json:"chain"`
	Origin    string         `json:"origin"`
	Trace     string         `json:"trace"`
	Start     int64          `json:"start"`
	End       int64          `json:"end,omitempty"`
	EndReason string         `json:"endReason,omitempty"`
	Asks      []TaskAsk      `json:"asks"`
	Counters  TaskCounters   `json:"counters"`
	Denials   []TaskDenials  `json:"denials"`
	Witness   *TaskWitness   `json:"witness,omitempty"`
	Result    *TaskResult    `json:"result,omitempty"`
	Reported  []ops.Reported `json:"reported"`
	Children  []TaskChild    `json:"children,omitempty"`
}

// TaskChild is a task that the task sent (§7): its agent, and its state: running, the reason of its end, or not_started for
// a delegation that no task has taken up. agentboxd's task.result has the same fields, with its own row's state.
type TaskChild struct {
	Task  string `json:"task"`
	Agent string `json:"agent"`
	State string `json:"state"`
}

// TaskAsk is one of the task's ask or free rows: its state and code as pending.get shows them (effState), its fine
// reason, the row that took its place, and its result, GitHub's text included.
type TaskAsk struct {
	ID        string          `json:"id"`
	Op        string          `json:"op"`
	State     string          `json:"state"`
	Reason    string          `json:"reason,omitempty"`
	AskReason string          `json:"askReason,omitempty"`
	Next      string          `json:"next,omitempty"`
	CreatedAt int64           `json:"createdAt"`
	Result    json.RawMessage `json:"result,omitempty"`
}

// TaskCounters are the task's ask budget and quote counters, and its trace's (§4.2, §5.2).
type TaskCounters struct {
	AsksBudget  int64 `json:"asksBudget"`
	AsksUsed    int64 `json:"asksUsed"`
	AsksGranted int64 `json:"asksGranted"`
	AsksCreated int64 `json:"asksCreated"`
	QuoteItems  int64 `json:"quoteItems"`
	QuoteDeny   int64 `json:"quoteDeny"`
	Trace       struct {
		QuoteItems  int64 `json:"quoteItems"`
		QuoteDeny   int64 `json:"quoteDeny"`
		AsksCreated int64 `json:"asksCreated"`
	} `json:"trace"`
}

// TaskWitness is the task's witness check: each kept line and its verdict, the mismatch kinds, how many lines
// mismatched, the witness's counts and END, and whether it was incomplete, tainted (nil if nothing mismatched) and
// alerted.
type TaskWitness struct {
	Lines      []WitnessLine `json:"lines"`
	Kinds      []string      `json:"kinds"`
	Mismatches int64         `json:"mismatches"`
	Bad        int64         `json:"bad"`
	Dropped    int64         `json:"dropped"`
	End        string        `json:"end"`
	Incomplete bool          `json:"incomplete"`
	Tainted    *bool         `json:"tainted,omitempty"`
	Alerted    bool          `json:"alerted"`
}

// TaskResult is the result agentboxd's stop sent: its digest and length, and altered when the digest is not the
// witness END that taskrun wrote before it posted.
type TaskResult struct {
	SHA256  string `json:"sha256"`
	Len     int64  `json:"len"`
	Altered bool   `json:"altered"`
}

// show is rootd-admin.sock task.show{id} (#355): task id from rootd.db alone, nothing from agentboxd: its registry row;
// its ask and free rows; its counters and its trace's; its denial counts by code and enforcer, from task_denials while it
// runs and from task_witness once its stop checked the witness; the witness lines with their verdicts and the mismatch
// kinds; the result agentboxd's stop sent, altered when its digest is not the witness END; its task-reported denials; and
// each task it sent, oldest first.
func (t *tasks) show(id string) reply {
	if !ids.Is(ids.Task, id) {
		return fail("bad_request")
	}
	v := TaskShow{OK: true, Task: id, Asks: []TaskAsk{}, Reported: []ops.Reported{}}
	var chain, reported sql.NullString
	var end, rlen sql.NullInt64
	var start sql.NullInt64
	var reason, rsha sql.NullString
	c := &v.Counters
	err := t.db.QueryRow(`SELECT r.agent, r.chain, r.origin, r.trace, r.started_at, r.ended_at, r.end_reason, r.asks_budget, r.asks_used,
		r.asks_granted, r.asks_created, r.quote_items, r.quote_deny, coalesce(q.quote_items, 0), coalesce(q.quote_deny, 0), coalesce(q.asks_created, 0),
		r.result_sha256, r.result_len, r.reported FROM task_registry r LEFT JOIN trace_quota q ON q.trace = r.trace WHERE r.task=?`, id).
		Scan(&v.Agent, &chain, &v.Origin, &v.Trace, &start, &end, &reason, &c.AsksBudget, &c.AsksUsed, &c.AsksGranted, &c.AsksCreated, &c.QuoteItems,
			&c.QuoteDeny, &c.Trace.QuoteItems, &c.Trace.QuoteDeny, &c.Trace.AsksCreated, &rsha, &rlen, &reported)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return fail("no_task")
	case err != nil:
		return reply{"ok": false, "error": err.Error()}
	}
	json.Unmarshal([]byte(chain.String), &v.Chain)
	json.Unmarshal([]byte(cmp.Or(reported.String, "[]")), &v.Reported)
	v.Start, v.End, v.EndReason = start.Int64, end.Int64, reason.String
	rows, err := t.db.Query(`SELECT id, coalesce(json_extract(op, '$.name'), ''), state, coalesce(reason, ''), coalesce(ask_reason, ''), coalesce(next, ''),
		created_at, expires_at, coalesce(approved_at, 0), coalesce(result, '') FROM pending WHERE task=? AND kind IN ('ask','free') ORDER BY created_at, id`, id)
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	now := t.now()
	for rows.Next() {
		var a TaskAsk
		var exp, appr int64
		var result string
		if err := rows.Scan(&a.ID, &a.Op, &a.State, &a.Reason, &a.AskReason, &a.Next, &a.CreatedAt, &exp, &appr, &result); err != nil {
			rows.Close()
			return reply{"ok": false, "error": err.Error()}
		}
		a.State, a.Reason = effState(a.State, a.Reason, exp, appr, now)
		if result != "" {
			a.Result = json.RawMessage(result)
		}
		v.Asks = append(v.Asks, a)
	}
	rows.Close() // before the next query: rootd.db has one connection
	var w TaskWitness
	var lines, kinds, denials string
	var tainted sql.NullBool
	err = t.db.QueryRow(`SELECT lines, kinds, mismatches, bad, dropped, end_sha256, incomplete, tainted, alerted, denials FROM task_witness WHERE task=?`, id).
		Scan(&lines, &kinds, &w.Mismatches, &w.Bad, &w.Dropped, &w.End, &w.Incomplete, &tainted, &w.Alerted, &denials)
	switch {
	case err == nil:
		json.Unmarshal([]byte(lines), &w.Lines)
		json.Unmarshal([]byte(kinds), &w.Kinds)
		json.Unmarshal([]byte(denials), &v.Denials)
		if tainted.Valid {
			w.Tainted = &tainted.Bool
		}
		v.Witness = &w
	case errors.Is(err, sql.ErrNoRows):
		live, err := taskDenials(t.db, id)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		v.Denials = denialCounts(live)
	default:
		return reply{"ok": false, "error": err.Error()}
	}
	if rsha.Valid {
		v.Result = &TaskResult{SHA256: rsha.String, Len: rlen.Int64, Altered: v.Witness != nil && rsha.String != v.Witness.End}
	}
	if v.Children, err = children(t.db, id); err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	return asReply(v)
}

// children are the delegations of task id, which are what counts as its children (mayStart).
func children(db *sql.DB, id string) ([]TaskChild, error) {
	rows, err := db.Query(`SELECT d.task, d.executor, CASE WHEN r.task IS NULL THEN 'not_started' WHEN r.ended_at IS NULL THEN 'running' ELSE coalesce(r.end_reason, 'ended') END
		FROM delegations d LEFT JOIN task_registry r ON r.task=d.task WHERE d.parent=? ORDER BY d.rowid`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var l []TaskChild
	for rows.Next() {
		var c TaskChild
		if err := rows.Scan(&c.Task, &c.Agent, &c.State); err != nil {
			return nil, err
		}
		l = append(l, c)
	}
	return l, rows.Err()
}

// asReply is v, a struct with an ok field, as a reply line's object: each field's JSON as v encodes it, with no HTML
// escaping (encode).
func asReply(v any) reply {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	var m map[string]json.RawMessage
	json.Unmarshal(b.Bytes(), &m)
	r := reply{}
	for k, x := range m {
		r[k] = x
	}
	return r
}
