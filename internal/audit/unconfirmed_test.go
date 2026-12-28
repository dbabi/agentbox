package audit

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"testing"

	"modernc.org/sqlite"
)

// noCommit fails the next commit on taint.db as a full or broken disk does: SQLite rolls it back.
func (b *box) noCommit() {
	b.t.Helper()
	conn, err := b.s.db.Conn(b.t.Context())
	if err != nil {
		b.t.Fatal(err)
	}
	defer conn.Close()
	fails := int32(1)
	conn.Raw(func(c any) error {
		c.(sqlite.HookRegisterer).RegisterCommitHook(func() int32 {
			defer func() { fails = 0 }()
			return fails
		})
		return nil
	})
}

// records is every record of the box's log, in order, less those that a rotation or a start of auditd writes.
func (b *box) records() (recs []Record) {
	b.t.Helper()
	if _, err := WalkDir(b.dir, func(_ uint64, r Record, _ string) {
		if r.Type != TypeOpen && r.Type != TypeClose {
			recs = append(recs, r)
		}
	}); err != nil {
		b.t.Fatalf("verify: %v", err)
	}
	return recs
}

// #1048: the log has an INTENT, and then the sync, the insert into taint.db or the commit fails. Nobody has its ACK, so it gets no RESULT.
// The next record says so by its number, also if auditd starts again before that one, in the same boot or in a new one. Whoever asks
// again under the same id gets an INTENT of its own, and later starts have nothing to say about either.
func TestUnconfirmedIntent(t *testing.T) {
	const intent = `{"type":"INTENT","opId":"op-1","name":"app.start"}`
	const result = `{"type":"RESULT","opId":"op-1","status":"executed"}`
	taint := func(b *box, n int) {
		b.t.Helper()
		b.ok("proxy", fmt.Sprintf(`{"type":"TAINT","subject":"task:T%d","source":"s"}`, n))
	}
	for what, fail := range map[string]func(b *box){
		"sync":   func(b *box) { syncFault(b.t.(*testing.T), `"type":"INTENT"`, syscall.EIO, false) },
		"insert": func(b *box) { b.exec(`CREATE TRIGGER no BEFORE INSERT ON ops BEGIN SELECT RAISE(ABORT, 'no'); END`) },
		"commit": func(b *box) { b.noCommit() },
	} {
		for between, next := range map[string]func(b *box){
			"nothing":    func(*box) {},
			"a restart":  func(b *box) { b.start() },
			"a new boot": func(b *box) { b.bootID = "boot-2"; b.start() },
		} {
			t.Run(what+", then "+between, func(t *testing.T) {
				b := newBox(t)
				b.ok(rootdProducer, strings.Replace(intent, "op-1", "op-0", 1)) // confirmed, and its RESULT is still to come
				fail(b)
				b.nack(rootdProducer, intent, CodeUnavailable)
				b.exec(`DROP TRIGGER IF EXISTS no`)
				if what != "sync" { // the record is on the disk, so a P can bind it
					b.head(t, b.newest())
				}
				next(b)
				taint(b, 1)
				recs := b.records()
				i := slices.IndexFunc(recs, func(r Record) bool { return r.Type == "INTENT" && strings.Contains(string(r.Body), "op-1") })
				if i < 0 || i+1 >= len(recs) || recs[i+1].Type != TypeUnconfirmed || string(recs[i+1].Body) != fmt.Sprintf(`{"seq":%d}`, recs[i].Seq) {
					t.Fatalf("the record after the INTENT doesn't name it: %+v", recs)
				}
				if b.s.unacked {
					t.Error("auditd reads the chain again before each record from now on")
				}
				b.nack(rootdProducer, result, CodeUnknownOp)
				b.ok(rootdProducer, intent)
				b.start()
				taint(b, 2)
				b.ok(rootdProducer, result)
				b.start()
				taint(b, 3)
				var said []uint64
				for _, r := range b.verify() {
					said = append(said, r.Unconfirmed...)
				}
				if !slices.Equal(said, []uint64{recs[i].Seq}) {
					t.Errorf("unconfirmed: %v, want INTENT %d alone", said, recs[i].Seq)
				}
			})
		}
	}
}

// #1048: an INTENT whose bytes never got to the disk is torn, not unconfirmed: the log doesn't have it. And the record about an INTENT can
// fail too, as a whole or in the middle. Then the one after says it.
func TestUnconfirmedTwice(t *testing.T) {
	const intent = `{"type":"INTENT","opId":"op-1","name":"app.start"}`
	for _, x := range []struct {
		name string
		lost bool // the INTENT's bytes
		fail func(t *testing.T)
		want int
		torn int
	}{
		{"the INTENT is lost", true, func(*testing.T) {}, 0, 1},
		{"the sync of the record about it fails", false, func(t *testing.T) { syncFault(t, `"type":"unconfirmed"`, syscall.EIO, false) }, 1, 0},
		{"the record about it is lost", false, func(t *testing.T) { syncFault(t, `"type":"unconfirmed"`, syscall.EIO, true) }, 1, 1},
	} {
		t.Run(x.name, func(t *testing.T) {
			b := newBox(t)
			b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
			syncFault(t, `"type":"INTENT"`, syscall.EIO, x.lost)
			b.nack(rootdProducer, intent, CodeUnavailable)
			x.fail(t)
			for i := range 3 {
				b.send("proxy", fmt.Sprintf(`{"type":"TAINT","subject":"task:F%d","source":"s"}`, i))
			}
			n, torn := 0, 0
			for _, r := range b.verify() {
				n, torn = n+len(r.Unconfirmed), torn+len(r.Torn)
			}
			if n != x.want || torn != x.torn {
				t.Errorf("%d unconfirmed and %d torn, want %d and %d: %+v", n, torn, x.want, x.torn, b.verify())
			}
			b.recovers()
		})
	}
}

// #1048: the insert fails because the disk is full. auditd raises its alert before it lets go of taint.db, and the record about the INTENT
// comes first.
func TestUnconfirmedDiskFull(t *testing.T) {
	b := newBox(t)
	b.ok("proxy", `{"type":"TAINT","subject":"task:T1","source":"s"}`)
	b.exec(`CREATE TRIGGER no BEFORE INSERT ON ops BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END`)
	b.nack(rootdProducer, `{"type":"INTENT","opId":"op-1","name":"app.start"}`, CodeUnavailable)
	var got []string
	for _, r := range b.records() {
		got = append(got, r.Type)
	}
	if want := []string{"TAINT", "INTENT", TypeUnconfirmed, TypeAlert}; !slices.Equal(got, want) {
		t.Errorf("the log has %q, want %q", got, want)
	}
}

// #1048: an auditd from before this one can have left an INTENT without a row. Once its segment has a close, no start writes after that.
func TestUnconfirmedClosed(t *testing.T) {
	b := newBox(t)
	b.ok(rootdProducer, `{"type":"INTENT","opId":"op-1","name":"app.start"}`)
	b.rotate("close-written")
	b.exec(`DELETE FROM ops`)
	b.start()
	b.ok("proxy", `{"type":"TAINT","subject":"task:T2","source":"s"}`)
	rep := b.verify()
	for _, r := range rep {
		if len(r.Unconfirmed) != 0 {
			t.Errorf("the records about it: %+v", rep)
		}
	}
	if len(rep) != 2 || !rep[0].Closed {
		t.Errorf("the segments: %+v", rep)
	}
}

// #1048: audit verify takes an unconfirmed record only where auditd writes one: for the last INTENT before it, once.
func TestUnconfirmedNamesIntent(t *testing.T) {
	type rec struct {
		typ string
		of  uint64
	}
	for _, x := range []struct {
		name string
		recs []rec
		ok   bool
	}{
		{"the last INTENT", []rec{{TypeOpen, 0}, {"INTENT", 0}, {"INTENT", 0}, {TypeUnconfirmed, 3}}, true},
		{"the last INTENT, with a clock step between", []rec{{TypeOpen, 0}, {"INTENT", 0}, {TypeClockStep, 0}, {TypeUnconfirmed, 2}}, true},
		{"one before the last", []rec{{TypeOpen, 0}, {"INTENT", 0}, {"INTENT", 0}, {TypeUnconfirmed, 2}}, false},
		{"another record", []rec{{TypeOpen, 0}, {"INTENT", 0}, {"TAINT", 0}, {TypeUnconfirmed, 3}}, false},
		{"none", []rec{{TypeOpen, 0}, {TypeUnconfirmed, 1}}, false},
		{"the same twice", []rec{{TypeOpen, 0}, {"INTENT", 0}, {TypeUnconfirmed, 2}, {TypeUnconfirmed, 2}}, false},
	} {
		prev, data := ZeroHash, []byte{}
		for i, r := range x.recs {
			line := Record{Seq: uint64(i) + 1, Prev: prev, TsWall: 1, BootID: "b", Type: r.typ, Producer: "auditd"}
			if r.of > 0 {
				line.Body, _ = json.Marshal(unconfirmedBody{r.of})
			}
			b, _ := json.Marshal(line)
			prev, data = lineHash(b), append(append(data, b...), '\n')
		}
		_, err := ScanSegment(data, ZeroHash, 0, true)
		if (err == nil) != x.ok || err != nil && !strings.Contains(err.Error(), "does not name the last INTENT") {
			t.Errorf("%s: %v", x.name, err)
		}
	}
}
