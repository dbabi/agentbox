package rootd

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/ntfy"
)

func queued(t *testing.T, db *sql.DB) []string {
	t.Helper()
	rows, err := db.Query(`SELECT title || ': ' || msg FROM alert_outbox ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var q []string
	for rows.Next() {
		var s string
		rows.Scan(&s)
		q = append(q, s)
	}
	return q
}

// #220: an alert ntfy doesn't take stays in rootd.db, across a rootd restart, until a later drain sends it. One that
// keeps failing doesn't hold back the others, and the outbox is bounded. Its last alertReserve rows take only canary
// and firewall alerts, so other alerts piling up while ntfy is down can't keep those out (F3.13).
func TestAlertOutbox(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rootd.db")
	db, err := OpenDB(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"a", "b", "c"} {
		if err := QueueAlert(db, "agentbox: t", m); err != nil {
			t.Fatal(err)
		}
	}
	down := errors.New("dial unix /run/ntfy/ntfy.sock: connect: no such file or directory")
	o := &outbox{db: db, send: func(string, string, string) error { return down }}
	if err := o.drain(); !errors.Is(err, down) || len(queued(t, db)) != 3 {
		t.Fatalf("ntfy down: drain %v, queued %q", err, queued(t, db))
	}
	db.Close()
	if db, err = OpenDB(p); err != nil { // rootd restarted
		t.Fatal(err)
	}
	defer db.Close()
	var sent []string
	o = &outbox{db: db, send: func(title, msg, _ string) error {
		if msg == "b" {
			return errors.New("ntfy publish: 400 Bad Request")
		}
		sent = append(sent, title+": "+msg)
		return nil
	}}
	if err := o.drain(); err == nil || !slices.Equal(sent, []string{"agentbox: t: a", "agentbox: t: c"}) || !slices.Equal(queued(t, db), []string{"agentbox: t: b"}) {
		t.Fatalf("ntfy back, b refused: drain %v, sent %q, queued %q", err, sent, queued(t, db))
	}
	for i := 1; i < alertMax-alertReserve; i++ {
		if err := QueueAlert(db, "agentbox: t", "x"); err != nil {
			t.Fatalf("alert %d of %d: %v", i+1, alertMax-alertReserve, err)
		}
	}
	if err := QueueAlert(db, "agentbox: t", "x"); err == nil || len(queued(t, db)) != alertMax-alertReserve {
		t.Fatalf("an outbox full but for its reserve took another alert: %v, %d queued", err, len(queued(t, db)))
	}
	for i := alertMax - alertReserve; i < alertMax; i++ {
		title := "agentbox: firewall" // fwcheck's
		if i%2 == 0 {
			title = "agentbox: canary, task tsk_x" // canaryHit's
		}
		if err := QueueAlert(db, title, "x"); err != nil {
			t.Fatalf("%s, alert %d of %d: %v", title, i+1, alertMax, err)
		}
	}
	if err := QueueAlert(db, "agentbox: firewall", "x"); err == nil || len(queued(t, db)) != alertMax {
		t.Fatalf("a full outbox took one more: %v, %d queued", err, len(queued(t, db)))
	}
}

// #936: in a full outbox, a new alert takes the place of the one that went out longest ago, which ntfy couldn't store. A
// canary or firewall alert never gives its place, and one that never went out doesn't either.
func TestAlertOutboxRoom(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// fill has the outbox hold n alerts, with messages 1 to n. Every fourth is a canary or firewall alert, the others are
	// plain's. All went out, the last one longest ago, but for plain's up to fresh.
	fill := func(n, fresh int, plain string) {
		t.Helper()
		if _, err := db.Exec(`DELETE FROM alert_outbox; WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < ?)
			INSERT INTO alert_outbox(title, msg, queued_at, unstored)
			SELECT CASE WHEN i % 8 = 0 THEN 'agentbox: firewall' WHEN i % 4 = 0 THEN 'agentbox: canary, task tsk_x' ELSE ? END, i, i, iif(i > ? OR i % 4 = 0, 1000-i, 0) FROM n`,
			n, plain, fresh); err != nil {
			t.Fatal(err)
		}
	}
	const plain, firewall, canary = "agentbox: t", "agentbox: firewall", "agentbox: canary, task tsk_y"
	for _, c := range []struct {
		name         string
		n, fresh     int
		plain, title string
		gone         string // the message whose place the new alert takes
		full         bool
	}{
		{"room for a plain one", alertMax - alertReserve - 1, 0, plain, plain, "", false},
		{"a plain one", alertMax - alertReserve, 0, plain, plain, "191", false},
		{"a plain one, with the reserve in use", alertMax, 0, plain, plain, "255", false},
		{"a plain one, and few of them went out", alertMax, 250, plain, plain, "255", false},
		{"a firewall alert, with room in the reserve", alertMax - 1, 0, plain, firewall, "", false},
		{"a firewall alert", alertMax, 0, plain, firewall, "255", false},
		{"no plain one went out", alertMax, alertMax, plain, plain, "", true},
		{"canary and firewall alerts alone", alertMax, 0, canary, firewall, "", true},
	} {
		fill(c.n, c.fresh, c.plain)
		want := queued(t, db)
		if c.gone != "" {
			want = slices.DeleteFunc(want, func(s string) bool { return strings.HasSuffix(s, ": "+c.gone) })
		}
		if !c.full {
			want = append(want, c.title+": new")
		}
		if err := QueueAlert(db, c.title, "new"); errors.Is(err, errAlertsFull) != c.full || err != nil && !c.full {
			t.Errorf("%s: %v", c.name, err)
		}
		if got := queued(t, db); !slices.Equal(got, want) {
			t.Errorf("%s: %d queued, want %d; the last %q, want %q", c.name, len(got), len(want), got[len(got)-3:], want[len(want)-3:])
		}
	}
	for _, title := range []string{plain, firewall, canary, firewall + " 2", "x " + firewall, "agentbox: canary", "x " + canary} {
		var is bool
		if err := db.QueryRow(`SELECT `+reservedRow+` FROM (SELECT ? AS title)`, title).Scan(&is); err != nil || is != reserved(title) {
			t.Errorf("%s: the query says %v, reserved %v (%v)", title, is, reserved(title), err)
		}
	}
	// one gives its place while it goes out once more: the new alert, which gets the same id, goes out too
	for _, answer := range []error{nil, ntfy.ErrNotStored} {
		_, err := db.Exec(`DELETE FROM alert_outbox; INSERT INTO alert_outbox(title, msg, queued_at, unstored) VALUES('agentbox: t', 'old', 1, 1)`)
		must(t, err)
		var sent []string
		o := &outbox{db: db, send: func(_, msg, _ string) error {
			if sent = append(sent, msg); msg == "old" {
				_, err := db.Exec(`DELETE FROM alert_outbox`)
				must(t, err, QueueAlert(db, plain, "new"))
			}
			return answer
		}}
		if err := errors.Join(o.drain(), o.drain()); err != nil || !slices.Equal(sent, []string{"old", "new"}) {
			t.Errorf("ntfy answers %v: drain %v, sent %q", answer, err, sent)
		}
	}
}

// #936: where rootd.db takes no write, an alert that went out stays queued. It goes out once all the same, and its row goes
// once it can. The next alert, which gets the same id, goes out too.
func TestAlertOutboxKept(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sent []string
	o := &outbox{db: db, send: func(_, msg, _ string) error { sent = append(sent, msg); return nil }}
	_, err = db.Exec(`CREATE TRIGGER ro BEFORE DELETE ON alert_outbox BEGIN SELECT RAISE(ABORT, 'attempt to write a readonly database'); END`)
	if err := errors.Join(err, QueueAlert(db, "agentbox: t", "a")); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := o.drain(); err == nil || len(queued(t, db)) != 1 {
			t.Fatalf("no write: drain %v, queued %q", err, queued(t, db))
		}
	}
	if _, err := db.Exec(`DROP TRIGGER ro`); err != nil {
		t.Fatal(err)
	}
	if err := o.drain(); err != nil || !slices.Equal(sent, []string{"a"}) || len(queued(t, db)) != 0 {
		t.Fatalf("drain %v, sent %q, queued %q", err, sent, queued(t, db))
	}
	if err := errors.Join(QueueAlert(db, "agentbox: t", "b"), o.drain()); err != nil || !slices.Equal(sent, []string{"a", "b"}) || len(queued(t, db)) != 0 {
		t.Errorf("the next alert: %v, sent %q, queued %q", err, sent, queued(t, db))
	}
	// nor can ntfy store it: rootd writes down when it went out once it can, so the next rootd doesn't send it at once
	o.send = func(_, msg, _ string) error { sent = append(sent, msg); return ntfy.ErrNotStored }
	_, err = db.Exec(`CREATE TRIGGER ro BEFORE UPDATE ON alert_outbox BEGIN SELECT RAISE(ABORT, 'attempt to write a readonly database'); END`)
	if err := errors.Join(err, QueueAlert(db, "agentbox: t", "c")); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := o.drain(); err == nil || len(queued(t, db)) != 1 {
			t.Fatalf("no write, and ntfy can't store it: drain %v, queued %q", err, queued(t, db))
		}
	}
	if _, err := db.Exec(`DROP TRIGGER ro`); err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(o.drain(), (&outbox{db: db, send: o.send}).drain()); err != nil || !slices.Equal(sent, []string{"a", "b", "c"}) || len(queued(t, db)) != 1 {
		t.Errorf("not stored: drain %v, sent %q, queued %q", err, sent, queued(t, db))
	}
}

// #936: an alert that ntfy can't store stays queued, for a phone that wasn't connected. A connected phone gets each once, and
// then one of them an hour, the one that went out longest ago, also from a new rootd. Once ntfy stores one, all that went out
// before it go out again, at the next drain if not at this one, and their rows go.
func TestAlertOutboxUnstored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p := filepath.Join(t.TempDir(), "rootd.db")
		db, err := OpenDB(p)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { db.Close() }()
		var sent []string
		full := true
		busy := errors.New("ntfy publish: 429 Too Many Requests")
		once := map[string]error{} // ntfy's answer to an alert's next try alone
		o := &outbox{db: db, send: func(_, msg, _ string) error {
			sent = append(sent, msg)
			if err := once[msg]; err != nil {
				delete(once, msg)
				return err
			}
			if full {
				return ntfy.ErrNotStored
			}
			return nil
		}}
		step := func(what string, wait time.Duration, left int, want ...string) {
			t.Helper()
			time.Sleep(wait)
			sent = nil
			for range 3 {
				if err := o.drain(); err != nil && err != busy {
					t.Fatalf("%s: drain: %v", what, err)
				}
			}
			if !slices.Equal(sent, want) || len(queued(t, db)) != left {
				t.Errorf("%s: sent %q, want %q; queued %q, want %d", what, sent, want, queued(t, db), left)
			}
		}
		queue := func(msg string) {
			t.Helper()
			if err := QueueAlert(db, "agentbox: t", msg); err != nil {
				t.Fatal(err)
			}
		}
		queue("a")
		queue("b")
		step("two alerts", 0, 2, "a", "b")
		step("within the hour", time.Hour-time.Second, 2)
		step("after an hour", time.Second, 2, "a")
		step("two hours", time.Hour, 2, "b")
		queue("c")
		step("a new alert", time.Minute, 3, "c")
		db.Close()
		if db, err = OpenDB(p); err != nil {
			t.Fatal(err)
		}
		o = &outbox{db: db, send: o.send}
		step("a new rootd", 59*time.Minute, 3)
		step("an hour after the last try", time.Minute, 3, "a")
		full = false
		step("ntfy can store again, and nothing tells rootd", time.Minute, 3)
		step("the next hour", 59*time.Minute, 0, "b", "c", "a")
		full = true
		queue("d")
		step("full again", 0, 1, "d")
		if err := QueueUnstored(db, "agentbox: t", "e"); err != nil { // the command's, which it has sent
			t.Fatal(err)
		}
		step("the command's alert", time.Minute, 2)
		full = false
		queue("f")
		once["d"] = busy
		step("ntfy stores a new alert, and takes no other for now", 0, 0, "f", "d", "e", "d")
		queue("g")
		queue("h")
		once["g"] = ntfy.ErrNotStored
		step("ntfy stores the second of two", 0, 0, "g", "h", "g")
		time.Sleep(time.Second)
		if err := QueueUnstored(db, "agentbox: t", "i"); err != nil {
			t.Fatal(err)
		}
		step("the command's alert, after ntfy stored one", time.Minute, 1)
		queue("j")
		once["j"], once["i"] = ntfy.ErrNotStored, ntfy.ErrNotStored
		step("ntfy can't store the next one", 0, 2, "j")
		queue("k")
		step("it stores one, and then not the next", 0, 2, "k", "i")
	})
}

// #220: run sends a queued alert at once, and one ntfy refused at the next retry.
func TestAlertOutboxRun(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, c := range []struct {
		name  string
		fails int
		retry time.Duration
	}{{"sent at once (no retry before an hour)", 0, time.Hour}, {"ntfy refuses twice, sent at the second retry", 2, 50 * time.Millisecond}} {
		t.Run(c.name, func(t *testing.T) {
			var mu sync.Mutex
			tries, sent := 0, make(chan string, 1)
			o := &outbox{db: db, kick: make(chan struct{}, 1), send: func(_, msg, _ string) error {
				mu.Lock()
				defer mu.Unlock()
				if tries++; tries <= c.fails {
					return errors.New("ntfy down")
				}
				sent <- msg
				return nil
			}}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { defer close(done); o.run(ctx, c.retry) }()
			// the cases share rootd.db: this run must end before the next case queues, or it can send that alert (#323)
			defer func() { cancel(); <-done }()
			if err := o.queue("agentbox: t", c.name); err != nil {
				t.Fatal(err)
			}
			select {
			case m := <-sent:
				if m != c.name {
					t.Fatalf("sent %q", m)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("not sent")
			}
			for i := 0; i < 100 && len(queued(t, db)) > 0; i++ {
				time.Sleep(10 * time.Millisecond) // the delete follows the send
			}
			if q := queued(t, db); len(q) > 0 {
				t.Fatalf("still queued after the send: %q", q)
			}
		})
	}
}

// #344: an alert keeps its Click URL in rootd.db until ntfy takes it, across a rootd restart; one queued without a
// click goes out with none.
func TestAlertOutboxClick(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rootd.db")
	db, err := OpenDB(p)
	if err != nil {
		t.Fatal(err)
	}
	o := &outbox{db: db, kick: make(chan struct{}, 1), send: func(string, string, string) error { return errors.New("ntfy down") }}
	const click = "https://box.tail1234.ts.net/#pnd_01JD00000000000000000000ZZ"
	if err := o.queueClick("agentbox: ask", "a", click); err != nil {
		t.Fatal(err)
	}
	if err := o.queue("agentbox: t", "b"); err != nil {
		t.Fatal(err)
	}
	o.drain()
	db.Close()
	if db, err = OpenDB(p); err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var sent []string
	o = &outbox{db: db, send: func(_, msg, click string) error { sent = append(sent, msg+" "+click); return nil }}
	if err := o.drain(); err != nil || !slices.Equal(sent, []string{"a " + click, "b "}) {
		t.Fatalf("drain %v, sent %q", err, sent)
	}
}

// #344, #936: a rootd.db that an earlier release made has an outbox with no click and no unstored column. Opening it adds
// them, once however many open it, and keeps the alerts queued in it, which go out with no click.
func TestAlertOutboxAddsClick(t *testing.T) {
	p := filepath.Join(t.TempDir(), "rootd.db")
	old, err := sql.Open("sqlite", "file:"+p+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := old.Exec(`CREATE TABLE alert_outbox(id INTEGER PRIMARY KEY, title TEXT NOT NULL, msg TEXT NOT NULL, queued_at INTEGER NOT NULL) STRICT;
		INSERT INTO alert_outbox(title, msg, queued_at) VALUES ('agentbox: t', 'queued before the upgrade', 1)`); err != nil {
		t.Fatal(err)
	}
	old.Close()
	var dbs []*sql.DB
	var wg sync.WaitGroup
	var mu sync.Mutex
	errs := 0
	for range 4 {
		wg.Go(func() {
			db, err := OpenDB(p)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				t.Error(err)
				errs++
				return
			}
			dbs = append(dbs, db)
		})
	}
	wg.Wait()
	for _, db := range dbs {
		defer db.Close()
	}
	if errs > 0 {
		t.FailNow()
	}
	db := dbs[0]
	var sent []string
	o := &outbox{db: db, send: func(_, msg, click string) error { sent = append(sent, msg+"|"+click); return nil }}
	if err := o.queueClick("agentbox: t", "after", "https://box.tail1234.ts.net/#pnd_01JD00000000000000000000ZZ"); err != nil {
		t.Fatal(err)
	}
	if err := o.drain(); err != nil || !slices.Equal(sent, []string{"queued before the upgrade|", "after|https://box.tail1234.ts.net/#pnd_01JD00000000000000000000ZZ"}) {
		t.Fatalf("drain %v, sent %q", err, sent)
	}
}

// auditAnswers is the answer of an auditd that runs, to the question that comes before the audit outbox's records.
func auditAnswers(map[string]any) (*auditReply, error) { return &auditReply{OK: true}, nil }

// #742: in a new boot auditd takes no request until rootd serves its seal. It then writes what waited on its socket, also a
// record whose send has timed out. So a drain asks before it sends: the ALERT that an arm queued right before its reboot is
// in the chain once. An answer that is a NACK does not hold the records back, and an empty outbox asks nothing.
func TestDrainAuditAsksFirst(t *testing.T) {
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var got []any
	late := os.ErrDeadlineExceeded
	ts := &tasks{db: db,
		query: func(r map[string]any) (*auditReply, error) { got = append(got, r["type"]); return &auditReply{}, late },
		audit: func(r map[string]any) error { got = append(got, r["reason"]); return late }}
	must(t, queueAudit(db, map[string]any{"type": "ALERT", "reason": "grubenv_reset"}))
	ts.drainAudit() // at rootd's start
	late = nil
	ts.drainAudit()
	ts.drainAudit()
	if want := []any{"audit.head", "audit.head", "grubenv_reset"}; !slices.Equal(got, want) {
		t.Errorf("auditd got %q, want %q", got, want)
	}
}
