package audit

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// rows is every row of taint.db's taint table with all its columns, a line each.
func (b *box) rows() (s string) {
	b.t.Helper()
	if err := b.s.db.QueryRow(`SELECT group_concat(r, char(10)) FROM (SELECT concat_ws(' ', subject, tainted, epoch, quote(source),
		quote(since), quote(cleared_by), quote(cleared_at), quote(content_id)) AS r FROM taint ORDER BY subject)`).Scan(&s); err != nil {
		b.t.Fatal(err)
	}
	return s
}

// exec changes taint.db itself, as no producer can.
func (b *box) exec(q string) {
	b.t.Helper()
	if _, err := b.s.db.Exec(q); err != nil {
		b.t.Fatal(err)
	}
}

var others = []string{"agentboxd", "proxy", "keys", "git"} // the producers beside rootd

// #951: any producer raises a taint, on a subject of any kind. It falls only at rootd's RESULT, executed, of a signed taint.clear
// whose INTENT is in the chain and whose epoch has not moved since. One transaction then sets the row's five columns and clears
// the reviewed snapshot's row, or none of them.
func TestHowTaintFalls(t *testing.T) {
	b := newBox(t)
	for _, p := range append([]string{rootdProducer}, others...) {
		for _, k := range subjectKinds {
			b.ok(p, `{"type":"TAINT","subject":"`+k+p+`","source":"s"}`)
			if r := b.taint(k + p); !r.Tainted || r.Epoch != 1 {
				t.Errorf("%s's TAINT of %s: %+v", p, k+p, r)
			}
		}
	}
	const ws, snap = "workspace:claude#3", "snap_01M835M8X3M3NJE9SMNZESK3EY"
	b.ok("proxy", `{"type":"TAINT","subject":"`+ws+`","source":"proxy:h.example:443"}`)
	b.ok(rootdProducer, `{"type":"TAINT","subject":"snap:`+snap+`","source":"`+ws+`"}`)
	before := b.rows()
	same := func(when string) {
		t.Helper()
		if got := b.rows(); got != before {
			t.Fatalf("%s: the rows are\n%s\nwant\n%s", when, got, before)
		}
	}
	for _, p := range others {
		b.nack(p, clearRec(clearID(1), ws, snap, 1), CodeViolation)
		b.nack(p, result(clearID(1), "executed"), CodeViolation)
	}
	b.nack(rootdProducer, result(clearID(1), "executed"), CodeUnknownOp)
	same("a clear from the other sockets, and a RESULT with no INTENT")
	b.ok(rootdProducer, clearRec(clearID(1), ws, snap, 1))
	for _, p := range others {
		b.nack(p, result(clearID(1), "executed"), CodeViolation)
	}
	same("the INTENT, and a RESULT from the other sockets")
	b.ok(rootdProducer, clearRec(clearID(2), ws, snap, 1))
	for i, status := range []string{"failed", "indeterminate"} {
		if rep := b.ok(rootdProducer, result(clearID(i+1), status)); rep.Applied != nil {
			t.Errorf("a RESULT %s: %+v", status, rep)
		}
		same("a RESULT " + status)
	}
	b.ok(rootdProducer, clearRec(clearID(3), ws, snap, 1))
	b.ok(rootdProducer, restoreRec("pnd_01JF0000000000000000000R20", ws, "snap_01M835M8X3M3NJE9SMNZESK3EZ")) // it moves the epoch
	before = b.rows()
	if rep := b.ok(rootdProducer, result(clearID(3), "executed")); rep.Applied == nil || *rep.Applied {
		t.Errorf("a RESULT after the epoch moved: %+v", rep)
	}
	same("a RESULT after the epoch moved")

	b.ok(rootdProducer, clearRec(clearID(4), ws, snap, 2))
	b.exec(`CREATE TRIGGER no_snap BEFORE UPDATE ON taint WHEN NEW.subject LIKE 'snap:%' BEGIN SELECT RAISE(ABORT, 'no'); END`)
	b.nack(rootdProducer, result(clearID(4), "executed"), CodeUnavailable)
	same("the snapshot's row can't be written")
	b.exec(`DROP TRIGGER no_snap`)
	from := b.wall
	if rep := b.ok(rootdProducer, result(clearID(4), "executed")); rep.Applied == nil || !*rep.Applied {
		t.Fatalf("the clear: %+v", rep)
	}
	for s, epoch := range map[string]int64{ws: 3, "snap:" + snap: 2} {
		var tainted, e, at int64
		var by, content string
		if err := b.s.db.QueryRow("SELECT tainted, epoch, cleared_by, cleared_at, content_id FROM taint WHERE subject=?", s).
			Scan(&tainted, &e, &by, &at, &content); err != nil || tainted != 0 || e != epoch || by != "boxadmin:ssh" || at <= from || at > b.wall || content != snap {
			t.Errorf("%s after its clear: tainted %d at epoch %d, by %q at %d (after %d) with %q (%v)", s, tainted, e, by, at, from, content, err)
		}
	}
	b.verify()
}

// #951: a taint during a clear wins. Between a clear's INTENT and its RESULT, a TAINT of the subject gets a record and moves the
// epoch, once, so the RESULT doesn't apply: a review never clears what arrived after it. The same records without the TAINT
// clear the subject.
func TestTaintDuringClear(t *testing.T) {
	const snap = "snap_01M835M8X3M3NJE9SMNZESK3EY"
	n := 0
	// clearing sends a clear of s with during between its records, and reports whether it applied.
	clearing := func(b *box, s string, during func()) bool {
		b.t.Helper()
		n++
		b.ok(rootdProducer, clearRec(clearID(n), s, snap, b.taint(s).Epoch))
		during()
		rep := b.ok(rootdProducer, result(clearID(n), "executed"))
		if rep.Applied == nil {
			b.t.Fatalf("the RESULT of a clear: %+v", rep)
		}
		// op.get says the same, for a rootd that never got this reply (#959)
		if op := b.ok(rootdProducer, `{"type":"op.get","opId":"`+clearID(n)+`"}`).Op; op == nil || op.Status != map[bool]string{true: "executed", false: "failed"}[*rep.Applied] {
			b.t.Errorf("applied: %v, and op.get says %+v", *rep.Applied, op)
		}
		return *rep.Applied
	}
	const ws, ref = "workspace:claude#3", "ref:claude/app:refs/heads/agent/claude/x"
	for kind, s := range map[string]string{"workspace": ws, "branch": ref} {
		t.Run(kind, func(t *testing.T) {
			b := newBox(t)
			taint := func(source string) uint64 {
				return b.ok("proxy", `{"type":"TAINT","subject":"`+s+`","source":"`+source+`"}`).Seq
			}
			taint("first")
			if !clearing(b, s, func() {}) || b.taint(s).Tainted || b.taint(s).Epoch != 2 {
				t.Fatalf("a clear with no taint during it: %+v", b.taint(s))
			}
			taint("again")
			since, records := b.taint(s).Since, len(b.reasons("TAINT"))
			if clearing(b, s, func() {
				b.gap = 0 // in the minute of "again" (#892): it still gets a record
				if seq, r := taint("again"), b.taint(s); seq == 0 || !r.Tainted || r.Epoch != 4 {
					t.Fatalf("a taint during a clear: seq %d, %+v, want a record and epoch 4", seq, r)
				}
				b.gap = repeatMs
				if seq, r := taint("more"), b.taint(s); (seq == 0) != (s == ref) || r.Epoch != 4 {
					t.Fatalf("a second taint: seq %d, %+v, want epoch 4, and no record for a branch", seq, r)
				}
			}) {
				t.Fatal("the clear applied over a taint that arrived during it")
			}
			want := 2 // a workspace's TAINT has a record, whether it changes anything or not
			if s == ref {
				want = 1
			}
			if r := b.taint(s); !r.Tainted || r.Epoch != 4 || r.Since != since || len(b.reasons("TAINT"))-records != want {
				t.Fatalf("after the RESULT: %+v (since %d), and %d TAINT records, want %d", r, since, len(b.reasons("TAINT"))-records, want)
			}
			// with no clear of it on its way at its epoch, a repeat changes nothing again: neither after a RESULT, nor during a
			// clear of another subject that names this one's epoch too
			n++
			b.ok(rootdProducer, clearRec(clearID(n), s, snap, 4))
			b.ok(rootdProducer, result(clearID(n), "failed"))
			b.ok("proxy", `{"type":"TAINT","subject":"workspace:codex#4","source":"s"}`)
			b.ok(rootdProducer, strings.Replace(clearRec(clearID(n+1), "workspace:codex#4", snap, 1), `"taintEpochs":{`, `"taintEpochs":{"`+s+`":4,`, 1))
			n++
			if taint("more"); b.taint(s).Epoch != 4 {
				t.Fatalf("a taint after the clear's end: %+v", b.taint(s))
			}
			if !clearing(b, s, func() {}) || b.taint(s).Tainted {
				t.Fatalf("the next clear: %+v", b.taint(s))
			}
			b.verify()
		})
	}
	// a workspace's taint also comes through its writer, and wins too
	for name, during := range map[string]struct{ p, rec string }{
		"its writer's TAINT":        {"proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`},
		"its writer's tainted read": {"git", `{"type":"READ_INTENT","reader":"task:T1","source":"` + ref + `"}`},
		"a tainted writer":          {rootdProducer, `{"type":"WRITER_ADD","holder":"task:T2","workspace":"` + ws + `"}`},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"`+ws+`"}`)
			for _, s := range []string{"task:T1", "task:T2", ref} {
				b.ok("proxy", `{"type":"TAINT","subject":"`+s+`","source":"of `+s+`"}`)
			}
			if clearing(b, ws, func() { b.ok(during.p, during.rec) }) {
				t.Error("the clear applied")
			}
			// it says what tainted it first, since it was never clean in between
			if v := b.ok(rootdProducer, `{"type":"taint.subject","subject":"`+ws+`"}`).Subject; !v.Tainted || v.Epoch != 2 || v.Source != "of task:T1" {
				t.Errorf("the workspace after it: %+v", v)
			}
			b.verify()
		})
	}
}

// #951: taint.subject answers rootd and agentboxd about a workspace, a branch, a snapshot or a fact with its row's columns, though
// no task holds it, while another record holds auditd's lock, and in disk-full mode. The source of a workspace that its writer
// tainted is the writer's own. A row that can't be read is no answer.
func TestTaintSubject(t *testing.T) {
	b := newBox(t)
	ask := func(s string) string { return `{"type":"taint.subject","subject":"` + s + `"}` }
	// columns is s's row in taint.db as the answer has it; answer asks p's question about s.
	columns := func(s string) string {
		var tainted bool
		var epoch int64
		var source, by, content sql.NullString
		var since, at sql.NullInt64
		if err := b.s.db.QueryRow("SELECT tainted, epoch, source, since, cleared_by, cleared_at, content_id FROM taint WHERE subject=?", s).
			Scan(&tainted, &epoch, &source, &since, &by, &at, &content); err != nil {
			t.Fatal(err)
		}
		m := map[string]any{"subject": s, "tainted": tainted, "epoch": epoch}
		if tainted {
			m["source"], m["since"] = source.String, since.Int64
		}
		if by.Valid {
			m["clearedBy"], m["clearedAt"], m["contentId"] = by.String, at.Int64, content.String
		}
		j, _ := json.Marshal(m)
		return string(j)
	}
	answer := func(p, s string) string {
		t.Helper()
		j, _ := json.Marshal(b.ok(p, ask(s)).Subject)
		var m map[string]any
		json.Unmarshal(j, &m)
		j, _ = json.Marshal(m)
		return string(j)
	}
	const snap = "snap_01M835M8X3M3NJE9SMNZESK3EY"
	for _, s := range []string{"workspace:claude#3", "ref:claude/app:refs/heads/agent/claude/x", "snap:" + snap, "fact:fact_01M835M8X3M3NJE9SMNZESK3EY"} {
		check := func(when string, keys int) {
			t.Helper()
			want := columns(s)
			if n := strings.Count(want, `":`); n != keys {
				t.Fatalf("%s: taint.db has %s, want %d keys", when, want, keys)
			}
			if got := answer("agentboxd", s); got != want {
				t.Errorf("%s: %s, want %s", when, got, want)
			}
			rdb := b.s.rdb
			b.s.rdb = nil // the locked path says the same
			if got := answer(rootdProducer, s); got != want {
				t.Errorf("%s, out of the locked path: %s, want %s", when, got, want)
			}
			b.s.rdb = rdb
			b.s.mu.Lock() // as a record that waits for the disk: it has the lock, and the one connection that writes
			tx, err := b.s.db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			done := func() { tx.Rollback(); b.s.mu.Unlock() }
			got := make(chan string, 1)
			go func() { got <- answer(rootdProducer, s) }()
			select {
			case g := <-got:
				done()
				if g != want {
					t.Errorf("%s, beside a record: %s, want %s", when, g, want)
				}
			case <-time.After(5 * time.Second):
				done()
				t.Fatalf("%s: taint.subject waited for a record", when)
			}
		}
		if got := answer("agentboxd", s); got != fmt.Sprintf(`{"epoch":0,"subject":%q,"tainted":false}`, s) {
			t.Errorf("a subject with no row: %s", got)
		}
		b.ok("git", `{"type":"TAINT","subject":"`+s+`","source":"push:x"}`)
		check("tainted", 5)
		tx, err := b.s.db.Begin()
		if err == nil { // no record clears a fact, or a snapshot alone
			_, err = clear(tx, s, 1, "boxadmin:ssh", snap, 7)
		}
		if err == nil {
			err = tx.Commit()
		}
		if err != nil {
			t.Fatal(err)
		}
		check("cleared", 6)
		b.ok("git", `{"type":"TAINT","subject":"`+s+`","source":"push:y"}`)
		check("tainted again", 8)
	}

	// a workspace's taint through a writer that is gone since: the source is the writer's, and stays writer:<holder> if it has none
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"workspace:codex#4"}`)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"proxy:registry.npmjs.org:443"}`)
	b.ok(rootdProducer, `{"type":"WRITER_DEL","holder":"task:T1"}`)
	b.ok("proxy", `{"type":"TAINT","subject":"workspace:gone#5","source":"writer:task:T9"}`)
	for s, want := range map[string]string{"workspace:codex#4": "proxy:registry.npmjs.org:443", "workspace:gone#5": "writer:task:T9"} {
		if v := b.ok(rootdProducer, ask(s)).Subject; v == nil || !v.Tainted || v.Source != want || v.Since == 0 {
			t.Errorf("%s: %+v, want the source %s", s, v, want)
		}
	}

	long := strings.Repeat("a", 1100)
	for _, c := range []struct{ p, line, code string }{
		{"proxy", ask("workspace:claude#3"), CodeNotAllowed},
		{"keys", ask("workspace:claude#3"), CodeNotAllowed},
		{"git", ask("workspace:claude#3"), CodeNotAllowed},
		{rootdProducer, ask("task:T1"), CodeBadRecord},
		{"agentboxd", ask("session:S1"), CodeBadRecord},
		{rootdProducer, ask("workspace:"), CodeBadRecord},
		{rootdProducer, ask("claude"), CodeBadRecord},
		{rootdProducer, ask(""), CodeBadRecord},
		{rootdProducer, ask(`workspace:a\nb`), CodeBadRecord},
		{rootdProducer, ask("workspace:" + long), CodeBadRecord},
		{rootdProducer, `{"type":"taint.subject"}`, CodeBadRecord},
		{rootdProducer, `{"type":"taint.subject","subject":7}`, CodeBadRecord},
		{rootdProducer, `{"type":"taint.subject","Subject":"workspace:claude#3"}`, CodeBadRecord},
		{rootdProducer, `{"type":"taint.subject","subject":"workspace:claude#3","x":1}`, CodeBadRecord},
		{rootdProducer, `{"type":"taint.subject","subject":"workspace:claude#3","holder":"task:T1"}`, CodeBadRecord},
		{rootdProducer, `{"type":"taint.subject","subject":"workspace:claude#3","subject":"workspace:codex#4"}`, CodeBadRecord},
	} {
		if r := b.nack(c.p, c.line, c.code); r.Subject != nil {
			t.Errorf("%s %.80s: refused, with %+v", c.p, c.line, r.Subject)
		}
	}

	b.avail = 1000
	b.nack("proxy", `{"type":"TAINT","subject":"task:T3","source":"s"}`, CodeDiskFull)
	if got, want := answer(rootdProducer, "workspace:claude#3"), columns("workspace:claude#3"); got != want {
		t.Errorf("in disk-full mode: %s, want %s", got, want)
	}

	b.exec(`ALTER TABLE taint RENAME COLUMN source TO src`)
	rdb := b.s.rdb
	for _, db := range []*sql.DB{rdb, nil} { // the read pool, then the locked path
		b.s.rdb = db
		if r := b.nack(rootdProducer, ask("workspace:claude#3"), CodeUnavailable); r.Subject != nil {
			t.Errorf("a row that can't be read: %+v", r.Subject)
		}
	}
	b.s.rdb = rdb
}

// #951: each tainted subject in taint.get's answer says since when, and a clean one has no since.
func TestTaintGetSince(t *testing.T) {
	b := newBox(t)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","holder":"task:T1","workspace":"workspace:claude#3"}`)
	b.ok(rootdProducer, `{"type":"SUBJECT_ADD","task":"task:T1","subject":"workspace:codex#4"}`)
	b.ok("proxy", `{"type":"TAINT","subject":"workspace:codex#4","source":"s"}`)
	b.clear(clearID(1), "workspace:codex#4") // its row keeps the old since
	from := b.wall
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	j, _ := json.Marshal(b.ok("agentboxd", `{"type":"taint.get","holder":"task:T1"}`).View.Subjects)
	at := b.taint("task:T1").Since
	want := fmt.Sprintf(`[{"subject":"task:T1","tainted":true,"epoch":1,"since":%d},{"subject":"workspace:codex#4","tainted":false,"epoch":2},`+
		`{"subject":"workspace:claude#3","tainted":true,"epoch":1,"since":%d}]`, at, at)
	if string(j) != want || at <= from || at > b.wall {
		t.Fatalf("taint.get: %s\nwant %s, since after %d", j, want, from)
	}
}
