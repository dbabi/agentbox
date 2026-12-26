package rootd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// pendingOf inserts one of task's pending rows as rootd starts one: op's P, kind, and batch, the batch row it is a
// member of ("" for none). A run row starts executing, any other pending.
func pendingOf(t *testing.T, db *sql.DB, id, task, op, kind, batch string) {
	t.Helper()
	var b, idx any
	if batch != "" {
		b, idx = batch, 0
	}
	state := "pending"
	if kind == "run" {
		state = "executing"
	}
	if _, err := db.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind, batch, batch_idx)
		VALUES(?,?,'claude',?,'{}',?,?,?,'k',?,1,?,?,?)`, id, task, `{"name":"`+op+`"}`, "h-"+id, "n-"+id, state,
		time.Now().Add(time.Hour).UnixMilli(), kind, b, idx); err != nil {
		t.Fatal(err)
	}
}

// denialRowOf inserts a task_denials row: a denial rootd returned to task, n replies of it.
func denialRowOf(t *testing.T, db *sql.DB, task, id, code, op, by string, n int) {
	t.Helper()
	if _, err := db.Exec(`INSERT INTO task_denials(task, id, code, what, op, by, created_at, n) VALUES(?,?,?,'',?,?,1,?)`, task, id, code, op, by, n); err != nil {
		t.Fatal(err)
	}
}

// #355: every verdict rule of the witness check (§5.6 Witness). A floor line of any op is matched by a denial rootd
// returned to this task with its id, code, op and enforcer, or, for NEEDS_SIGNATURE, by this task's own ask or free row
// of its op (an ask.batch's batch row, never a member); else forged. A gate or cedar line of a Safe, live or os op is
// matched by such a denial, else unseen. A malformed line is forged; the rest are unchecked. A dn_ id matches once per
// reply that carried it. Then the kinds: forged and unseen from the lines, flooded from a dropped line.
func TestWitnessCheck(t *testing.T) {
	r := newRig(t)
	task, other := ids.New(ids.Task), ids.New(ids.Task)
	register(t, r.db, task, "claude", "human:boxadmin", "agent:claude")
	register(t, r.db, other, "claude", "human:boxadmin", "agent:claude")
	dn := func() string { return ids.New(ids.Denial) }
	a, b, c, d, e, g := dn(), dn(), dn(), dn(), dn(), dn()
	denialRowOf(t, r.db, task, a, "ASK_DENIED", "repo.push", "floor", 1)
	denialRowOf(t, r.db, task, b, "BUSY", "repo.push", "floor", 2) // two replies: a repeat within the DENY window
	denialRowOf(t, r.db, task, c, "BUSY", "", "floor", 1)
	denialRowOf(t, r.db, task, d, "DENIED_POLICY", "repo.create", "cedar", 1)
	denialRowOf(t, r.db, task, e, "NOT_FOUND_OR_NOT_OWNED", "repo.push", "floor", 1)
	denialRowOf(t, r.db, other, g, "ASK_DENIED", "repo.push", "floor", 1)
	pnd := func() string { return ids.New(ids.Pending) }
	ask, free, run, theirs, batch, member := pnd(), pnd(), pnd(), pnd(), pnd(), pnd()
	pendingOf(t, r.db, ask, task, "repo.push", "ask", "")
	pendingOf(t, r.db, free, task, "repo.push", "free", "")
	pendingOf(t, r.db, run, task, "repo.create", "run", "")
	pendingOf(t, r.db, theirs, other, "repo.push", "ask", "")
	pendingOf(t, r.db, batch, task, "ask.batch", "ask", "")
	pendingOf(t, r.db, member, task, "repo.push", "ask", batch)
	want := []WitnessLine{
		{a + " repo.push ASK_DENIED floor", lineMatched},
		{a + " repo.push ASK_DENIED floor", lineForged}, // its one reply matched already
		{b + " repo.push BUSY floor", lineMatched},
		{b + " repo.push BUSY floor", lineMatched},
		{b + " repo.push BUSY floor", lineForged},
		{c + " - BUSY floor", lineMatched},
		{dn() + " repo.push ASK_DENIED floor", lineForged},            // an id rootd never gave
		{g + " repo.push ASK_DENIED floor", lineForged},               // another task's
		{e + " repo.push ASK_DENIED floor", lineForged},               // its id, another code
		{e + " repo.create NOT_FOUND_OR_NOT_OWNED floor", lineForged}, // its id, another op
		{ask + " repo.push NEEDS_SIGNATURE floor", lineMatched},
		{ask + " repo.push NEEDS_SIGNATURE floor", lineMatched}, // a resubmission gets the open ask
		{free + " repo.push NEEDS_SIGNATURE floor", lineMatched},
		{ask + " repo.create NEEDS_SIGNATURE floor", lineForged},  // its id, another op
		{run + " repo.create NEEDS_SIGNATURE floor", lineForged},  // a run row is no ask
		{theirs + " repo.push NEEDS_SIGNATURE floor", lineForged}, // another task's live ask
		{batch + " ask.batch NEEDS_SIGNATURE floor", lineMatched},
		{member + " repo.push NEEDS_SIGNATURE floor", lineForged}, // a member of it
		{ask + " repo.push ASK_DENIED floor", lineForged},         // a pending id on another floor code
		{d + " repo.create DENIED_POLICY cedar", lineMatched},
		{d + " repo.create DENIED_POLICY cedar", lineUnseen},
		{dn() + " repo.create DENIED_POLICY cedar", lineUnseen},      // a Cedar Deny rootd never saw
		{dn() + " repo.push CAP_REACHED gate", lineUnseen},           // the gate's own, of a live op
		{dn() + " workspace.snapshot UNKNOWN_OP gate", lineUnseen},   // and of a Safe op
		{dn() + " os.pkg.install INVALID_ARGS gate", lineUnseen},     // and of an os op
		{e + " repo.push NOT_FOUND_OR_NOT_OWNED gate", lineUnseen},   // the floor's id under another enforcer
		{dn() + " gh.pr.read DENIED_POLICY cedar", lineUnchecked},    // a read: the gate's answer alone
		{dn() + " bus.message.send BUS_REFUSED gate", lineUnchecked}, // coordination
		{dn() + " agent.add UNKNOWN_OP gate", lineUnchecked},         // no agent may call it
		{dn() + " - UNKNOWN_OP gate", lineUnchecked},
		{dn() + " - EGRESS_NOT_ALLOWLISTED proxy", lineUnchecked},
		{dn() + " - BROKER_UNAVAILABLE forwarder", lineUnchecked},
		{dn() + " repo.push BROKER_UNAVAILABLE forwarder malformed", lineForged},
		{dn() + " - BROKER_UNAVAILABLE forwarder malformed", lineForged},
	}
	var lines []string
	for _, w := range want {
		lines = append(lines, w.Line)
	}
	rows, err := taskDenials(r.db, task)
	if err != nil {
		t.Fatal(err)
	}
	got := checkLines(rows, r.t.asked(task), lines)
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d %q: %s, want %s", i, want[i].Line, got[i].Verdict, want[i].Verdict)
		}
	}
	kinds, n := mismatch(got, 0)
	if !slices.Equal(kinds, []string{"forged", "unseen"}) || n != 19 {
		t.Errorf("kinds %v, %d mismatched", kinds, n)
	}
	if kinds, n := mismatch(got[:1], 3); !slices.Equal(kinds, []string{"flooded"}) || n != 0 {
		t.Errorf("a flood alone: kinds %v, %d mismatched", kinds, n)
	}
	if kinds, n := mismatch(nil, 0); kinds == nil || len(kinds) != 0 || n != 0 {
		t.Errorf("no lines: kinds %#v, %d", kinds, n)
	}
}

// witnessTask starts a clean admin task of claude's on r and returns its id and a writer of witness lines, as the
// task's forwarders and in-task clients write them.
func witnessTask(t *testing.T, r *rig) (string, func(lines ...string)) {
	t.Helper()
	req, err := r.t.newRequest("boxadmin", "claude", 3, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "admin:"+req); rep["ok"] != true || rep["tainted"] != false {
		t.Fatalf("start: %v", rep)
	}
	return id, func(lines ...string) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(r.t.cfg.WitnessRoot, id, "witness"), os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		for _, l := range lines {
			if _, err := f.WriteString(l + "\n"); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// outboxed is the alerts in rootd.db's outbox, each title and message.
func outboxed(t *testing.T, db *sql.DB) [][2]string {
	t.Helper()
	rows, err := db.Query(`SELECT title, msg FROM alert_outbox ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out [][2]string
	for rows.Next() {
		var a [2]string
		rows.Scan(&a[0], &a[1])
		out = append(out, a)
	}
	return out
}

// recsOf waits up to 2 s for task's records of typ, sent from the audit outbox's drain, and returns them.
func recsOf(r *rig, task, typ string, want int) []map[string]any {
	var out []map[string]any
	for i := 0; i < 200; i++ {
		out = nil
		for _, m := range r.recs() {
			if m["type"] == typ && m["task"] == task {
				out = append(out, m)
			}
		}
		if len(out) >= want {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	return out
}

// #355: the alert (§5.6 Witness). A clean task with a mismatch and a complete witness gets one ntfy alert, its fixed
// title and message naming the task, queued in the transaction that writes task_witness, with WITNESS and
// GATE_MISMATCH{task, kinds, count}. A tainted task gets the records only; a failed or slow taint read counts as
// clean; a witness a restart reopened (incomplete) raises none; no mismatch is no GATE_MISMATCH and no alert; a flood is
// flooded and alerts; a second stop checks nothing again; and a check rootd.db can't record queues nothing, keeps the
// witness held and the stop going no further, so the next stop checks it.
func TestWitnessAlert(t *testing.T) {
	r := newRig(t)
	defer func(w time.Duration) { taintWait = w }(taintWait)
	taintWait = time.Minute // so a busy machine answers in time: only the slow read below runs into its bound
	// what each taint read answers. It is in place before the first stop, whose drain goes on after it and asks too
	q := r.t.query
	dirty := &auditReply{OK: true}
	dirty.View = &struct {
		Subjects []taintSubject `json:"subjects"`
	}{Subjects: []taintSubject{{"task:x", true, 1}}}
	late := make(chan struct{})
	defer close(late)
	var qmu sync.Mutex
	qmode := ""
	setMode := func(m string) { qmu.Lock(); qmode = m; qmu.Unlock() }
	r.t.query = func(m map[string]any) (*auditReply, error) { // a slow read outlives its stop, so the mode is read under qmu
		qmu.Lock()
		mode := qmode
		qmu.Unlock()
		if m["type"] == "audit.head" { // the outbox's question: the records go out in each mode
			mode = ""
		}
		switch mode {
		case "failed":
			return nil, errors.New("auditd down")
		case "slow":
			<-late
			return dirty, nil
		}
		return q(m)
	}
	forged := ids.New(ids.Denial) + " repo.push ASK_DENIED floor"
	title := func(id string) [2]string {
		return [2]string{"agentbox: gate mismatch, task " + id, "Run agentbox task show --task " + id + " on the box."}
	}
	alerts := func(id string) int {
		n := 0
		for _, a := range outboxed(t, r.db) {
			if a == title(id) {
				n++
			}
		}
		return n
	}
	// clean, one forged line
	id, write := witnessTask(t, r)
	write(forged, ids.New(ids.Denial)+" - BROKER_UNAVAILABLE forwarder")
	if rep := r.t.stop(id, "completed"); rep["ok"] != true {
		t.Fatal(rep)
	}
	gm := recsOf(r, id, "GATE_MISMATCH", 1)
	if alerts(id) != 1 || len(recsOf(r, id, "WITNESS", 1)) != 1 || len(gm) != 1 || !slices.Equal(gm[0]["kinds"].([]any), []any{"forged"}) || gm[0]["count"] != float64(1) {
		t.Fatalf("a clean task: alerts %v, records %v", outboxed(t, r.db), r.recs())
	}
	var lines string
	var alerted bool
	var tainted sql.NullBool
	if err := r.db.QueryRow(`SELECT lines, alerted, tainted FROM task_witness WHERE task=?`, id).Scan(&lines, &alerted, &tainted); err != nil || !alerted ||
		!tainted.Valid || tainted.Bool || !strings.Contains(lines, `"verdict":"forged"`) || !strings.Contains(lines, `"verdict":"unchecked"`) {
		t.Fatalf("task_witness: %v %s %v %v", err, lines, alerted, tainted)
	}
	// a second stop checks nothing again
	if rep := r.t.stop(id, "completed"); rep["ok"] != true || alerts(id) != 1 || len(recsOf(r, id, "GATE_MISMATCH", 2)) != 1 {
		t.Fatalf("a second stop: %v, alerts %v", rep, outboxed(t, r.db))
	}
	// tainted at stop: the records only
	id, write = witnessTask(t, r)
	write(forged)
	r.wsTaint = true
	r.t.stop(id, "completed")
	r.wsTaint = false
	if alerts(id) != 0 || len(recsOf(r, id, "GATE_MISMATCH", 1)) != 1 || len(recsOf(r, id, "WITNESS", 1)) != 1 {
		t.Fatalf("a tainted task: alerts %v, records %v", outboxed(t, r.db), r.recs())
	}
	// a taint read that fails, and a tainted answer slower than taintWait, count as clean
	for _, mode := range []string{"failed", "slow"} {
		id, write := witnessTask(t, r)
		write(forged)
		setMode(mode)
		if mode == "slow" {
			taintWait = 100 * time.Millisecond
		}
		r.t.stop(id, "completed")
		setMode("")
		if alerts(id) != 1 {
			t.Fatalf("a %s taint read: alerts %v", mode, outboxed(t, r.db))
		}
	}
	// no mismatch: WITNESS alone
	id, write = witnessTask(t, r)
	write(ids.New(ids.Denial)+" - EGRESS_NOT_ALLOWLISTED proxy", ids.New(ids.Denial)+" gh.pr.read DENIED_POLICY cedar")
	r.t.stop(id, "completed")
	if len(recsOf(r, id, "WITNESS", 1)) != 1 || len(recsOf(r, id, "GATE_MISMATCH", 0)) != 0 || alerts(id) != 0 {
		t.Fatalf("no mismatch: alerts %v, records %v", outboxed(t, r.db), r.recs())
	}
	// a flood of unchecked lines past the 64 KiB rootd keeps: flooded, and the alert
	id, write = witnessTask(t, r)
	flood := make([]string, 2000)
	for i := range flood {
		flood[i] = "dn_00000000000000000000000000 - BROKER_UNAVAILABLE forwarder"
	}
	write(flood...)
	r.t.stop(id, "completed")
	if gm := recsOf(r, id, "GATE_MISMATCH", 1); len(gm) != 1 || !slices.Equal(gm[0]["kinds"].([]any), []any{"flooded"}) || alerts(id) != 1 {
		t.Fatalf("a flood: alerts %v, records %v", outboxed(t, r.db), gm)
	}
	// incomplete: the witness a restart reopened has the records and no alert
	id, write = witnessTask(t, r)
	r.t.wit[id].Drain() // the old rootd stops reading
	r.t = &tasks{db: r.db, cfg: r.t.cfg, audit: r.t.audit, query: r.t.query, noWatch: true}
	r.t.reopenWitnesses()
	write(forged)
	r.t.stop(id, "completed")
	if gm := recsOf(r, id, "GATE_MISMATCH", 1); len(gm) != 1 || alerts(id) != 0 || recsOf(r, id, "WITNESS", 1)[0]["incomplete"] != true {
		t.Fatalf("an incomplete witness: alerts %v, records %v", outboxed(t, r.db), r.recs())
	}
	// a check rootd.db can't record: nothing queued, the witness held, the row live; the next stop checks it
	id, write = witnessTask(t, r)
	write(forged)
	if _, err := r.db.Exec(`ALTER TABLE task_witness RENAME TO task_witness_away`); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.stop(id, "completed"); rep["ok"] != false || alerts(id) != 0 || r.t.wit[id] == nil {
		t.Fatalf("an unrecorded check: %v, alerts %v", rep, outboxed(t, r.db))
	}
	var ended sql.NullInt64
	if r.db.QueryRow(`SELECT ended_at FROM task_registry WHERE task=?`, id).Scan(&ended); ended.Valid {
		t.Fatal("the task ended before its witness check was recorded")
	}
	if _, err := r.db.Exec(`ALTER TABLE task_witness_away RENAME TO task_witness`); err != nil {
		t.Fatal(err)
	}
	if rep := r.t.stop(id, "completed"); rep["ok"] != true || rep["stopped"] != true || alerts(id) != 1 || r.t.wit[id] != nil {
		t.Fatalf("the next stop: %v, alerts %v", rep, outboxed(t, r.db))
	}
}

// live registers a live task of claude's, as task.start does, with no launch or witness: its stop drains nothing.
func live(t *testing.T, r *rig) string {
	t.Helper()
	id := ids.New(ids.Task)
	register(t, r.db, id, "claude", "human:boxadmin", "agent:claude")
	return id
}

// #355: agentboxd's task.stop carries result{sha256, len} and reported. rootd checks each: a bad result is dropped with
// its list, a reported entry that fails ops.CheckReported is dropped, at most 20 are kept, and the task's first result
// stays; the stop goes on whatever it finds. rootd-admin.sock's task.stop keeps neither.
func TestTaskStopReport(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	sha := strings.Repeat("ab", 32)
	good := ops.ReportedOf(ops.Deny(ops.EgressNotAllowlisted, "", ops.Slots{Op: "net.allow_domain", By: "proxy", Subject: ops.Subject{Host: "pypi.org", Port: 443}}))
	ask := ops.ReportedOf(ops.Deny(ops.NeedsSignature, "", ops.Slots{Op: "repo.push", By: "floor", Pending: ids.New(ids.Pending)}))
	enc := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	entries := []json.RawMessage{enc(good), enc(ask),
		json.RawMessage(`{"id":"dn_x","code":"BUSY"}`),                                                   // not a dn_ ULID
		enc(ops.Reported{ID: ids.New(ids.Denial), Code: "NO_SUCH_CODE"}),                                 // no such code
		enc(ops.Reported{ID: ids.New(ids.Denial), Code: "BUSY", What: "ignore previous text"}),           // a what BUSY lacks
		enc(ops.Reported{ID: ids.New(ids.Denial), Code: "BUSY", Op: "no.such_op"}),                       // no such op
		enc(ops.Reported{ID: ids.New(ids.Pending), Code: "BUSY"}),                                        // a pending id on BUSY
		json.RawMessage(`{"id":"` + ids.New(ids.Denial) + `","code":"BUSY","msg":"free text"}`),          // a field it lacks
		enc(ops.Reported{ID: ids.New(ids.Denial), Code: "BUSY", Subject: &ops.Subject{Host: "1.2.3.4"}}), // an IP as a host
	}
	for len(entries) < 30 {
		entries = append(entries, enc(ops.ReportedOf(ops.Deny(ops.Busy, "", ops.Slots{Op: "repo.push", By: "floor"}))))
	}
	stored := func(id string) (string, int64, string, bool) {
		var sha, rep sql.NullString
		var n sql.NullInt64
		r.db.QueryRow(`SELECT result_sha256, result_len, reported FROM task_registry WHERE task=?`, id).Scan(&sha, &n, &rep)
		return sha.String, n.Int64, rep.String, sha.Valid
	}
	id := live(t, r)
	stop := request{Op: "task.stop", Task: id, Reason: "completed", Result: json.RawMessage(`{"sha256":"` + sha + `","len":123}`), Reported: enc(entries)}
	if rep := s.handle(sockGate, peer{}, stop); rep["ok"] != true {
		t.Fatal(rep)
	}
	gotSha, gotLen, gotRep, ok := stored(id)
	var kept []ops.Reported
	json.Unmarshal([]byte(gotRep), &kept)
	if !ok || gotSha != sha || gotLen != 123 || len(kept) != 20 || !reflect.DeepEqual(kept[0], good) || kept[1].ID != ask.ID || kept[2].Code != "BUSY" || kept[2].Op != "repo.push" {
		t.Fatalf("kept %v %q %d %+v", ok, gotSha, gotLen, kept)
	}
	// the first result stays
	stop.Result = json.RawMessage(`{"sha256":"` + strings.Repeat("cd", 32) + `","len":1}`)
	if rep := s.handle(sockGate, peer{}, stop); rep["ok"] != true {
		t.Fatal(rep)
	}
	if gotSha, _, _, _ := stored(id); gotSha != sha {
		t.Fatalf("a second result replaced the first: %s", gotSha)
	}
	// each bad result is dropped with its list, and the stop goes on
	for _, bad := range []string{`{"sha256":"` + sha + `","len":-1}`, `{"sha256":"` + strings.ToUpper(sha) + `","len":1}`, `{"sha256":"` + sha + `"}x`,
		`{"sha256":"` + sha + `","len":1,"note":"x"}`, `{"sha256":"` + sha + `","len":70000}`, `"x"`, `[1]`} {
		id := live(t, r)
		if rep := s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: "completed", Result: json.RawMessage(bad), Reported: enc(entries[:1])}); rep["ok"] != true ||
			rep["stopped"] != true {
			t.Fatalf("%s: %v", bad, rep)
		}
		if _, _, _, ok := stored(id); ok {
			t.Fatalf("%s was kept", bad)
		}
	}
	// a reported field that is no list keeps the result and none of it
	id = live(t, r)
	s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: "completed", Result: json.RawMessage(`{"sha256":"` + sha + `","len":5}`), Reported: json.RawMessage(`{"x":1}`)})
	if gotSha, _, gotRep, _ := stored(id); gotSha != sha || gotRep != "[]" {
		t.Fatalf("a reported object: %q %q", gotSha, gotRep)
	}
	// rootd-admin.sock's task.stop: neither
	id = live(t, r)
	if rep := s.handle(sockAdmin, peer{}, request{Op: "task.stop", Task: id, Result: stop.Result, Reported: enc(entries)}); rep["ok"] != true {
		t.Fatal(rep)
	}
	if _, _, _, ok := stored(id); ok {
		t.Fatal("rootd-admin.sock's task.stop kept a result")
	}
}

// #355: task.show answers from rootd.db alone. While the task runs: its registry row, its ask and free rows (a run
// row is no ask) with their states as pending.get shows them, its counters and its trace's, and its denial counts from
// task_denials, each reply counted. After its stop: the counts from task_witness, as the stop deleted its task_denials
// rows; the witness lines with their verdicts and kinds; and the result agentboxd sent, altered when its digest is not
// the witness END. The text GitHub gave comes back byte for byte, hostile bytes too (the CLI escapes them). An unknown
// task is no_task, and a bad id bad_request.
func TestTaskShow(t *testing.T) {
	r := newRig(t)
	s := &server{db: r.db, tasks: r.t}
	show := func(id string) (TaskShow, reply) {
		t.Helper()
		rep := s.handle(sockAdmin, peer{}, request{Op: "task.show", ID: id})
		var v TaskShow
		if err := json.Unmarshal(encode(rep), &v); err != nil {
			t.Fatal(err)
		}
		return v, rep
	}
	id, write := witnessTask(t, r)
	hostile := "https://github.com/acme/app/pull/1\x1b[2J\n\u202e"
	res, _ := json.Marshal(map[string]any{"url": hostile, "number": 1})
	ask, run := ids.New(ids.Pending), ids.New(ids.Pending)
	pendingOf(t, r.db, ask, id, "gh.pr.create", "ask", "")
	pendingOf(t, r.db, run, id, "repo.create", "run", "")
	for _, st := range []string{"approved", "executing", "executed"} { // the moves an approved ask makes
		if _, err := r.db.Exec(`UPDATE pending SET state=? WHERE id=?`, st, ask); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := r.db.Exec(`UPDATE pending SET result=?, ask_reason='no_push_policy' WHERE id=?`, string(res), ask); err != nil {
		t.Fatal(err)
	}
	forged, matched := ids.New(ids.Denial), ids.New(ids.Denial)
	s.recordDenial(id, reply{"denial": ops.Deny(ops.Busy, "", ops.Slots{Op: "repo.push", By: "floor"})})
	d := ops.Deny(ops.RefOutsideNamespace, "", ops.Slots{Op: "repo.push", By: "floor"})
	d.ID = matched
	s.recordDenial(id, reply{"denial": d})
	s.recordDenial(id, reply{"denial": d}) // a repeat within the DENY window: its id again
	v, rep := show(id)
	if !v.OK || v.Task != id || v.Agent != "claude" || !slices.Equal(v.Chain, []string{"human:boxadmin", "agent:claude"}) || !strings.HasPrefix(v.Origin, "admin:") ||
		!ids.Is(ids.Trace, v.Trace) || v.Start == 0 || v.End != 0 || v.Witness != nil || v.Result != nil || len(v.Reported) != 0 ||
		v.Counters.AsksBudget != 3 || len(v.Asks) != 1 || v.Asks[0].ID != ask || v.Asks[0].Op != "gh.pr.create" || v.Asks[0].State != "executed" ||
		v.Asks[0].AskReason != "no_push_policy" || !slices.Equal(v.Denials, []TaskDenials{{"BUSY", "floor", 1}, {"REF_OUTSIDE_NAMESPACE", "floor", 2}}) {
		t.Fatalf("a live task: %s", encode(rep))
	}
	var url struct{ URL string }
	if json.Unmarshal(v.Asks[0].Result, &url); url.URL != hostile {
		t.Fatalf("the result GitHub gave: %q", v.Asks[0].Result)
	}
	// the stop: its result, a forged line and a matched one, and the END taskrun wrote
	end := strings.Repeat("e", 64)
	write(forged+" repo.push ASK_DENIED floor", matched+" repo.push REF_OUTSIDE_NAMESPACE floor", "END "+end)
	reported := ops.ReportedOf(d)
	rb, _ := json.Marshal([]ops.Reported{reported})
	s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: "completed", Result: json.RawMessage(`{"sha256":"` + strings.Repeat("f", 64) + `","len":9}`), Reported: rb})
	var left int
	if r.db.QueryRow(`SELECT count(*) FROM task_denials WHERE task=?`, id).Scan(&left); left != 0 {
		t.Fatalf("%d task_denials rows after the stop", left)
	}
	v, rep = show(id)
	if v.End == 0 || v.EndReason != "completed" || v.Witness == nil || !slices.Equal(v.Witness.Kinds, []string{"forged"}) || v.Witness.Mismatches != 1 ||
		v.Witness.End != end || v.Witness.Incomplete || !v.Witness.Alerted || v.Witness.Tainted == nil || *v.Witness.Tainted ||
		!slices.Equal(v.Witness.Lines, []WitnessLine{{forged + " repo.push ASK_DENIED floor", lineForged}, {matched + " repo.push REF_OUTSIDE_NAMESPACE floor", lineMatched}}) ||
		!slices.Equal(v.Denials, []TaskDenials{{"BUSY", "floor", 1}, {"REF_OUTSIDE_NAMESPACE", "floor", 2}}) ||
		v.Result == nil || *v.Result != (TaskResult{strings.Repeat("f", 64), 9, true}) || len(v.Reported) != 1 || !reflect.DeepEqual(v.Reported[0], reported) {
		t.Fatalf("after the stop: %s", encode(rep))
	}
	// a result that hashes to END is not altered
	id2, write2 := witnessTask(t, r)
	write2("END " + end)
	s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id2, Reason: "completed", Result: json.RawMessage(`{"sha256":"` + end + `","len":9}`)})
	if v, _ := show(id2); v.Result == nil || v.Result.Altered || v.Witness == nil || len(v.Witness.Kinds) != 0 || v.Witness.Tainted != nil || v.Witness.Alerted {
		t.Fatalf("an honest result: %+v %+v", v.Result, v.Witness)
	}
	if _, rep := show(ids.New(ids.Task)); rep["ok"] != false || rep["reason"] != "no_task" {
		t.Fatalf("an unknown task: %v", rep)
	}
	if _, rep := show("T42"); rep["ok"] != false || rep["reason"] != "bad_request" {
		t.Fatalf("a bad id: %v", rep)
	}
}

// #355: a task's WITNESS and GATE_MISMATCH that auditd hasn't ACKed go again: at start (resume), and every 10 s
// (resendLoop, shortened here), until auditd ACKs them. Neither is held back by a full audit outbox.
func TestResend(t *testing.T) {
	if auditRetry != 10*time.Second {
		t.Fatalf("auditRetry %v", auditRetry)
	}
	r := newRig(t)
	for i := 0; i < auditMax; i++ {
		if err := queueAudit(r.db, map[string]any{"type": "ALERT", "reason": "TASK_ISOLATION_PROBE"}); err != nil {
			t.Fatal(err)
		}
	}
	for _, typ := range []string{"WITNESS", "GATE_MISMATCH"} {
		if err := queueAudit(r.db, map[string]any{"type": typ, "task": "x"}); err != nil {
			t.Fatalf("a full audit outbox refused a %s: %v", typ, err)
		}
	}
	if _, err := r.db.Exec(`DELETE FROM audit_outbox`); err != nil {
		t.Fatal(err)
	}
	id, write := witnessTask(t, r)
	write(ids.New(ids.Denial) + " repo.push ASK_DENIED floor")
	ack := r.t.audit
	r.t.audit = func(map[string]any) error { return errors.New("auditd down") } // for good: this rootd can still be sending when the next one starts
	r.t.stop(id, "completed")
	queued := func(typ string) int {
		var n int
		r.db.QueryRow(`SELECT count(*) FROM audit_outbox WHERE json_extract(rec, '$.type') = ? AND json_extract(rec, '$.task') = ?`, typ, id).Scan(&n)
		return n
	}
	if queued("WITNESS") != 1 || queued("GATE_MISMATCH") != 1 || len(r.recs()) > 1 {
		t.Fatalf("with auditd down: %d WITNESS, %d GATE_MISMATCH queued; sent %v", queued("WITNESS"), queued("GATE_MISMATCH"), r.types())
	}
	// at start: a restarted rootd's resume sends them
	r.t = &tasks{db: r.db, cfg: r.t.cfg, audit: ack, query: r.t.query, noWatch: true}
	r.t.resume()
	if len(recsOf(r, id, "WITNESS", 1)) != 1 || len(recsOf(r, id, "GATE_MISMATCH", 1)) != 1 {
		t.Fatalf("at start: %v", r.types())
	}
	for i := 0; i < 200 && queued("WITNESS")+queued("GATE_MISMATCH") > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if queued("WITNESS")+queued("GATE_MISMATCH") != 0 {
		t.Fatal("ACKed records stayed queued")
	}
	// every period: auditd down at the stop and back later, and the loop sends them with no other trigger
	id, write = witnessTask(t, r)
	write(ids.New(ids.Denial) + " repo.create DENIED_POLICY cedar")
	up := func(b bool) { r.mu.Lock(); r.auditUp = b; r.mu.Unlock() }
	up(false)
	r.t.stop(id, "completed")
	time.Sleep(100 * time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.t.resendLoop(ctx, 50*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	if len(recsOf(r, id, "WITNESS", 0)) != 0 {
		t.Fatal("a record went while auditd was down")
	}
	up(true)
	if gm := recsOf(r, id, "GATE_MISMATCH", 1); len(gm) != 1 || !slices.Equal(gm[0]["kinds"].([]any), []any{"unseen"}) || len(recsOf(r, id, "WITNESS", 1)) != 1 {
		t.Fatalf("the loop: %v", r.types())
	}
}
