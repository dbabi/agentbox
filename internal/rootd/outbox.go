package rootd

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"slices"
	"strings"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/ntfy"
	"agentbox/internal/rootd/attach"
)

// alertSchema is the alert outbox (ARCHITECTURE.md §11, #220): every rootd alert, and each one fwcheck or agentbox os
// could not send, waits here until ntfy takes it. Rows persist, so neither an ntfy restart nor a rootd one loses an alert.
// click is the alert's Click URL for the phone, or empty (#344): ntfy.Publish sends it only for the box's own page. unstored
// is when the alert last went out, in unix ms, if ntfy couldn't store it for a phone that wasn't connected (#936), or 0.
const alertSchema = `CREATE TABLE IF NOT EXISTS alert_outbox(id INTEGER PRIMARY KEY, title TEXT NOT NULL, msg TEXT NOT NULL,
  queued_at INTEGER NOT NULL, click TEXT NOT NULL DEFAULT '', unstored INTEGER NOT NULL DEFAULT 0) STRICT;`

// alertMax bounds the outbox: rootd.db is control state outside 2/0, so alerts piling up while ntfy is down must not
// eat the disk reserve. Its last alertReserve rows take only canary and firewall alerts (reserved), so a pile of other
// alerts can't keep those out (F3.13).
const alertMax, alertReserve = 256, 64

// alertRetry is how often rootd sends the queued alerts again, and alertStore how long after the last one that ntfy couldn't
// store: each time a connected phone gets one of them once more (#936).
const alertRetry, alertStore = 10 * time.Second, time.Hour

// reserved reports whether an alert may take the outbox's reserve: rootd's canary hits and fwcheck's firewall alert.
func reserved(title string) bool {
	return strings.HasPrefix(title, "agentbox: canary, task ") || title == "agentbox: firewall"
}

// reservedRow is reserved for a row of alert_outbox, and endRow says that a row is an end alert (endAlert).
const (
	reservedRow = `(title LIKE 'agentbox: canary, task %' OR title = 'agentbox: firewall')`
	endRow      = `msg LIKE '%. Commits pushed: %'`
)

// QueueAlert puts one alert in rootd.db's outbox. rootd sends it and deletes it once ntfy took it.
func QueueAlert(db *sql.DB, title, msg string) error { return queueClick(db, title, msg, "") }

// QueueUnstored is QueueAlert for an alert that has just gone out, and that ntfy couldn't store (#936).
func QueueUnstored(db *sql.DB, title, msg string) error {
	return queueRow(db, title, msg, "", time.Now().UnixMilli())
}

// errAlertsFull is an alert that the outbox has no room for.
var errAlertsFull = errors.New("the alert outbox is full")

// queuePhone is QueueAlert in tx, which queues the audit record of the same alert. A full outbox loses the phone's alone.
func queuePhone(tx *sql.Tx, title, msg string) error {
	err := queueClick(tx, title, msg, "")
	if errors.Is(err, errAlertsFull) {
		log.Printf("alert not queued: %v", err)
		return nil
	}
	return err
}

// queueClick is QueueAlert with a Click URL for the alert, in db or the caller's transaction.
func queueClick(db querier, title, msg, click string) error {
	return queueRow(db, title, msg, click, 0)
}

// queueRow adds a row to the outbox. In a full one it takes the place of the alert that went out longest ago (#936), but never
// of a canary or firewall alert.
func queueRow(db querier, title, msg, click string, unstored int64) error {
	limit := alertMax - alertReserve
	if reserved(title) {
		limit = alertMax
	}
	r, err := db.Exec(`DELETE FROM alert_outbox WHERE id = (SELECT id FROM alert_outbox WHERE unstored > 0 AND NOT `+reservedRow+` ORDER BY unstored, id LIMIT 1)
		AND (SELECT count(*) FROM alert_outbox) >= ?`, limit)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n > 0 {
		limit = alertMax
	}
	r, err = db.Exec(`INSERT INTO alert_outbox(title, msg, queued_at, click, unstored) SELECT ?, ?, ?, ?, ? WHERE (SELECT count(*) FROM alert_outbox) < ?`,
		title, msg, time.Now().UnixMilli(), click, unstored, limit)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n == 0 {
		err = fmt.Errorf("%w: it holds %d alerts", errAlertsFull, limit)
	}
	return err
}

// alertWhile sends rec, an ALERT, once for as long as on holds for key (alertOnce): once it no longer does, the row that
// says so goes, and the next time alerts again.
func (t *tasks) alertWhile(on bool, key, title, msg string, rec map[string]any) error {
	if _, err := t.db.Exec(`DELETE FROM task_alerts WHERE reason=? AND NOT (? AND task=?)`, rec["reason"], on, key); err != nil {
		log.Printf("ALERT %v: %v", rec["reason"], err)
	}
	if !on {
		return nil
	}
	return t.alertOnce(key, title, msg, rec)
}

// alertOnce sends rec, an ALERT, to auditd's outbox and an ntfy alert to its own, unless key's was sent before: its
// task_alerts row, written with them in one transaction, says so whatever restarts meanwhile. An error leaves none of
// them, so the next call tries again.
func (t *tasks) alertOnce(key, title, msg string, rec map[string]any) error {
	first, err := t.queueOnce(key, title, msg, rec)
	if err != nil {
		log.Printf("ALERT %v not queued: %v", rec["reason"], err)
	}
	if err != nil || !first {
		return err
	}
	if t.wake != nil {
		t.wake()
	}
	t.drainAudit()
	return nil
}

func (t *tasks) queueOnce(key, title, msg string, rec map[string]any) (first bool, err error) {
	return queueOnce(t.db, key, title, msg, rec, t.now(), t.alert != nil)
}

// QueueOnce is alertOnce for a command outside rootd (#936): it queues both, and rootd sends them.
func QueueOnce(db *sql.DB, key, title, msg string, rec map[string]any) (first bool, err error) {
	return queueOnce(db, key, title, msg, rec, time.Now().UnixMilli(), true)
}

func queueOnce(db *sql.DB, key, title, msg string, rec map[string]any, now int64, phone bool) (first bool, err error) {
	tx, err := db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`INSERT OR IGNORE INTO task_alerts VALUES(?,?,?,0)`, key, rec["reason"], now)
	if err != nil {
		return false, err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return false, err
	}
	log.Printf("ALERT %v: %s", rec["reason"], msg)
	if err := queueAudit(tx, rec); err != nil {
		return false, err
	}
	if phone {
		if err := queuePhone(tx, title, msg); err != nil {
			return false, err
		}
	}
	return true, tx.Commit()
}

// auditOutboxSchema is task.stop's audit outbox (§4.2, §9, #222), apps.stop's (#752), and that of a bus.task.send's RESULT
// (#953), of the WRITER_DEL of an attach session that rootd's start or attach.rescan ended (#210), and of the ALERTs of
// osbuild-apply@ units (#742): these records never wait for auditd, so each waits here, in order, until auditd ACKs it,
// across auditd and rootd restarts.
const auditOutboxSchema = `CREATE TABLE IF NOT EXISTS audit_outbox(id INTEGER PRIMARY KEY, rec TEXT NOT NULL CHECK(json_valid(rec)),
  queued_at INTEGER NOT NULL) STRICT;`

// auditMax bounds the audit outbox, as alertMax does the alert outbox: agentboxd can repeat task.stop{probe} while
// auditd is down. WRITER_DEL is never refused: it comes once per task, from the transaction that ends its row, and for
// an attach session once per rootd start or admin rescan. Nor are WITNESS and GATE_MISMATCH: each comes once per task,
// from the transaction that writes its task_witness row (#355), and no task starts while auditd is down.
const auditMax = 1024

// unbounded are the audit outbox's records that auditMax never refuses.
var unbounded = map[any]bool{"WRITER_DEL": true, "WITNESS": true, "GATE_MISMATCH": true}

// queueAudit puts rec in the audit outbox; x is a transaction when rec goes with the change it makes.
func queueAudit(x attach.Execer, rec map[string]any) error {
	b, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	r, err := x.Exec(`INSERT INTO audit_outbox(rec, queued_at) SELECT ?, ? WHERE ? OR (SELECT count(*) FROM audit_outbox) < ?`,
		string(b), time.Now().UnixMilli(), unbounded[rec["type"]], auditMax)
	if err != nil {
		return err
	}
	if n, err := r.RowsAffected(); err != nil || n == 0 {
		return fmt.Errorf("the audit outbox already holds %d records: %v", auditMax, err)
	}
	return nil
}

// QueueAudit puts rec in rootd.db's audit outbox for a command outside rootd, an osbuild-apply@ unit (#742). rootd sends it
// within auditRetry.
func QueueAudit(db *sql.DB, rec map[string]any) error { return queueAudit(db, rec) }

// auditLater sends one of task.stop's or apps.stop's records, or a failed send's RESULT: queued, then sent with no wait.
// One the outbox can't take is sent once.
func (t *tasks) auditLater(rec map[string]any) {
	if err := queueAudit(t.db, rec); err != nil {
		log.Printf("audit outbox: %v: the %v record is sent once, not kept", err, rec["type"])
		go t.audit(rec)
		return
	}
	go t.drainAudit()
}

// auditRetry is how often rootd sends the audit outbox's records again (#355): a task's WITNESS and GATE_MISMATCH
// reach auditd at most 10 s after it is back.
const auditRetry = 10 * time.Second

// resendLoop sends the audit outbox's records every period until ctx ends; resume sends them at start.
func (t *tasks) resendLoop(ctx context.Context, every time.Duration) {
	tk := time.NewTicker(every)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			t.drainAudit()
		}
	}
}

// drainAudit sends the queued records, oldest first, and deletes each one auditd ACKs. auditd down ends the drain. A
// record auditd refuses for now (disk-full mode, a failed commit) stays, and the ones after it still go: WRITER_DEL
// passes disk-full mode. But the RESULT of an op whose INTENT stays waits behind it: auditd knows no op without one. One
// auditd refuses for good is dropped, and logged.
func (t *tasks) drainAudit() {
	t.outMu.Lock()
	defer t.outMu.Unlock()
	type queued struct {
		id  int64
		rec map[string]any
	}
	rows, err := t.db.Query(`SELECT id, rec FROM audit_outbox ORDER BY id`)
	if err != nil {
		log.Printf("audit outbox: %v", err)
		return
	}
	var q []queued
	for rows.Next() {
		var x queued
		var b string
		if rows.Scan(&x.id, &b) == nil && json.Unmarshal([]byte(b), &x.rec) == nil {
			q = append(q, x)
		}
	}
	rows.Close() // before the sends: rootd.db has one connection (OpenDB), and each delete needs it
	if len(q) == 0 {
		return
	}
	// a question first: auditd writes a record that waited on its socket even when the send has timed out, as in a new
	// boot, whose first request waits until rootd serves the seal; sent again, it would be in the chain twice (#742)
	if _, err := t.query(map[string]any{"type": "audit.head"}); err != nil {
		log.Printf("audit outbox: auditd is down, the records stay queued: %v", err)
		return
	}
	waits := map[any]bool{} // the ops whose INTENT stays
	for _, x := range q {
		op := x.rec["opId"]
		if op != nil && waits[op] {
			continue
		}
		err := t.audit(x.rec)
		var nack *auditNACK
		switch {
		case err != nil && !errors.As(err, &nack):
			log.Printf("audit outbox: auditd is down, the records stay queued: %v", err)
			return
		case nack != nil && (nack.code == audit.CodeDiskFull || nack.code == audit.CodeUnavailable):
			waits[op] = true
			continue
		case nack != nil:
			log.Printf("audit outbox: auditd refused the %v record: %v; dropped", x.rec["type"], err)
		}
		if _, err := t.db.Exec(`DELETE FROM audit_outbox WHERE id=?`, x.id); err != nil {
			log.Printf("audit outbox: %v", err)
		}
	}
}

// taskAlertSchema rate-limits the alerts a task's own pushes raise, and an app's failures, under its user name
// (taskAlert), across rootd restarts. An alert that goes once has a row too (alertOnce), such as a task image that failed.
const taskAlertSchema = `CREATE TABLE IF NOT EXISTS task_alerts(task TEXT NOT NULL, reason TEXT NOT NULL, sent_at INTEGER NOT NULL,
  held INTEGER NOT NULL, PRIMARY KEY(task, reason)) STRICT;`

// taskAlertEvery is how often one task's alert for one reason goes out.
const taskAlertEvery = time.Hour

// taskAlert queues an alert that task's own action raised (a push with credential patterns, a canary hit), or an app's
// failure (appFailure; task is then app-<M>), at most once per taskAlertEvery for each reason, so a task that repeats it
// can't fill the outbox (F3.13). It counts the ones it holds back, and the next one that goes out says how many. The
// journal and audit keep each one.
func (s *server) taskAlert(task, reason, title, msg string) {
	if s.cfg.Alert == nil {
		return
	}
	s.alertMu.Lock() // two at once send one
	defer s.alertMu.Unlock()
	now := time.Now().UnixMilli()
	var sent, held int64
	err := s.db.QueryRow(`SELECT sent_at, held FROM task_alerts WHERE task=? AND reason=?`, task, reason).Scan(&sent, &held)
	if err == nil && now-sent < taskAlertEvery.Milliseconds() {
		if _, err := s.db.Exec(`UPDATE task_alerts SET held=held+1 WHERE task=? AND reason=?`, task, reason); err != nil {
			log.Printf("task %s: %s alert not counted: %v", task, reason, err)
		}
		return
	}
	if held > 0 {
		msg += fmt.Sprintf(" (%d more since the last alert)", held)
	}
	if err := s.cfg.Alert(title, msg); err != nil {
		log.Printf("alert not queued: %v", err)
		return
	}
	if _, err := s.db.Exec(`INSERT INTO task_alerts VALUES(?,?,?,0) ON CONFLICT(task, reason) DO UPDATE SET sent_at=excluded.sent_at, held=0`,
		task, reason, now); err != nil {
		log.Printf("task %s: %s alert sent, its time not stored: %v", task, reason, err)
	}
}

// commitsCol and alertedCol are task_registry's columns for the end alert, in a new rootd.db and in an earlier release's.
const (
	commitsCol = `INTEGER NOT NULL DEFAULT 0 CHECK(commits >= 0)`
	alertedCol = `INTEGER NOT NULL DEFAULT 0 CHECK(alerted IN (0,1))`
)

// endHow is how task id ends with reason, in its end alert's words (#136), and how many such alerts may go out in an hour,
// alerts.task_ends_hour; 0 is no alert. A child's end has none: its parent acts on it, and a tree can hold hundreds of
// tasks. Nor has any end while no phone is set up: nobody would read it, and ntfy tells ntfy.sh of each alert, which would
// learn when the box's tasks end. It runs before the transaction that ends the row, which holds rootd.db's one connection.
func (t *tasks) endHow(id, reason string) (how string, limit int64) {
	if _, err := ntfy.ReadPhone(ntfy.PhonePath); t.alert == nil || errors.Is(err, fs.ErrNotExist) {
		return "", 0
	}
	b, err := t.readBudgets()
	if err != nil {
		b = nil // the default: an alert never waits on the file
	}
	if limit = b.Get("alerts.task_ends_hour"); limit == 0 {
		return "", 0
	}
	var lost bool // it started in an earlier boot
	err = t.db.QueryRow(`SELECT coalesce(boot != ?, 0) FROM task_registry WHERE task=? AND parent IS NULL AND ended_at IS NULL`, t.boot, id).Scan(&lost)
	if err != nil {
		if !errors.Is(err, sql.ErrNoRows) { // no row: a child, or a task that has ended
			log.Printf("task %s: no end alert: %v", id, err)
		}
		return "", 0
	}
	// a shutdown stops the user managers, and the tasks in them, while rootd still runs
	if lost || reason == "failed" && t.cfg.GoingDown != nil && t.cfg.GoingDown() {
		return "was lost when the box restarted", limit
	}
	return endReasons[reason], limit
}

// endAlert queues the alert that task id ended (#136), in tx, the transaction that ends its row: one end is one alert,
// whenever rootd stops. Its words are fixed, and what fills them is rootd's own: the id, the agent's name, how (endHow),
// the new commits agentbox-git counted in the task's pushes, and its asks still open. The ends of one hour send at most
// limit, and the outbox holds at most limit of them, so none pile up while ntfy is down. One that went out, and that ntfy
// couldn't store (#936), keeps no new one out: it gives its place. The one that reaches limit says so, and the next one after
// it counts the ends that sent none, also in the same millisecond: a rootd restart ends every task at once. A failure is only
// logged: no alert keeps a task from ending.
func (t *tasks) endAlert(tx *sql.Tx, id, agent, how string, limit, now int64) {
	var commits, sent, silent int64
	a, _, err := asksOf(tx, id, now)
	if err == nil {
		err = tx.QueryRow(`SELECT commits,
			max((SELECT count(*) FROM task_registry WHERE parent IS NULL AND alerted=1 AND ended_at > ? AND ended_at <= ?),
				(SELECT count(*) FROM alert_outbox WHERE unstored = 0 AND `+endRow+`)),
			(SELECT count(*) FROM task_registry WHERE parent IS NULL AND alerted=0 AND task != ? AND ended_at >=
				(SELECT max(ended_at) FROM task_registry WHERE parent IS NULL AND alerted=1))
			FROM task_registry WHERE task=?`, now-time.Hour.Milliseconds(), now, id, id).Scan(&commits, &sent, &silent)
	}
	if err != nil {
		log.Printf("task %s: no end alert: %v", id, err)
		return
	}
	if sent >= limit {
		return
	}
	msg := fmt.Sprintf("%s (agent %s) %s. Commits pushed: %d. Asks open: %d.", id, agent, how, commits, a.Open)
	if silent > 0 {
		msg += fmt.Sprintf(" Other tasks that ended without an alert since the last one: %d.", silent)
	}
	if sent+1 == limit {
		msg += fmt.Sprintf(" No more of these alerts for now: at most %d go out in an hour, and agentbox task list shows every task.", limit)
	}
	_, err = tx.Exec(`DELETE FROM alert_outbox WHERE unstored > 0 AND `+endRow+` AND id NOT IN
		(SELECT id FROM alert_outbox WHERE `+endRow+` ORDER BY unstored > 0, unstored DESC LIMIT ?)`, limit-1)
	if err == nil {
		err = queueClick(tx, "agentbox: task "+how, msg, "")
	}
	if err != nil {
		log.Printf("task %s: end alert not queued: %v", id, err)
		return
	}
	if _, err := tx.Exec(`UPDATE task_registry SET alerted=1 WHERE task=?`, id); err != nil {
		log.Printf("task %s: end alert queued, but task_registry.alerted says not: %v", id, err)
	}
}

// outbox sends the queued alerts with send (Config.Publish, ntfy.Alert).
type outbox struct {
	db   *sql.DB
	send func(title, msg, click string) error
	kick chan struct{} // cap 1: a queued alert asks run for a drain now
	// sent holds the rows, by id and queued_at, that went out and don't say so yet, because rootd.db takes no write, as on a
	// read-only disk (#936): the row's new unstored, or alertStored
	sent map[[2]int64]int64
	// stored is when ntfy last stored an alert, or 0 if it couldn't store one since
	stored int64
}

// alertStored stands in outbox.sent for an alert that ntfy has stored: its row can go.
const alertStored = -1

// queue is Config.Alert once Run started the outbox: the alert goes in rootd.db, and run sends it right away.
func (o *outbox) queue(title, msg string) error { return o.queueClick(title, msg, "") }

// queueClick is Config.AlertClick: queue with a Click URL.
func (o *outbox) queueClick(title, msg, click string) error {
	if err := queueClick(o.db, title, msg, click); err != nil {
		return err
	}
	o.wake()
	return nil
}

// wake has run send what is queued now: an alert this outbox queued, or one a caller's transaction did (#355).
func (o *outbox) wake() {
	select {
	case o.kick <- struct{}{}:
	default: // a drain is already due
	}
}

// drain sends each queued alert, oldest first, and deletes it once ntfy took it. One that fails stays for the next
// drain and doesn't hold back the others. One that went out isn't sent again while its row can't be deleted. One that ntfy
// couldn't store stays for a phone that wasn't connected. All of these go out again once ntfy has stored an alert. Until then,
// each time that none went out for alertStore, the one that went out longest ago does. It returns the first error.
func (o *outbox) drain() error {
	type alert struct {
		row               [2]int64 // its id, which a new row can get once this one is gone, and queued_at
		unstored          int64
		title, msg, click string
	}
	rows, err := o.db.Query(`SELECT id, queued_at, unstored, title, msg, click FROM alert_outbox ORDER BY id`)
	if err != nil {
		return err
	}
	var q []alert
	for rows.Next() {
		var a alert
		if err := rows.Scan(&a.row[0], &a.row[1], &a.unstored, &a.title, &a.msg, &a.click); err != nil {
			rows.Close()
			return err
		}
		q = append(q, a)
	}
	rows.Close() // before the sends: rootd.db has one connection (OpenDB), and each delete needs it
	first := rows.Err()
	if o.sent == nil {
		o.sent = map[[2]int64]int64{}
	}
	var last int64 // when an alert last went out that ntfy couldn't store
	for i, a := range q {
		if at, ok := o.sent[a.row]; ok {
			q[i].unstored = at
		}
		last = max(last, q[i].unstored)
	}
	// the new ones first, then the one that went out longest ago
	slices.SortStableFunc(q, func(a, b alert) int { return cmp.Compare(a.unstored, b.unstored) })
	for _, a := range q {
		var err error
		if now := time.Now().UnixMilli(); a.unstored == 0 || a.unstored > 0 && (a.unstored <= o.stored || now-last >= alertStore.Milliseconds()) {
			switch err = o.send(a.title, a.msg, a.click); {
			case err == nil:
				log.Printf("alert sent: %s", a.msg)
				o.sent[a.row], o.stored = alertStored, now
			case errors.Is(err, ntfy.ErrNotStored):
				log.Printf("alert sent, and it stays queued: %v: %s", err, a.msg)
				o.sent[a.row], last, o.stored = now, now, 0
			}
		}
		if at, ok := o.sent[a.row]; ok {
			if at == alertStored {
				_, err = o.db.Exec(`DELETE FROM alert_outbox WHERE id=? AND queued_at=?`, a.row[0], a.row[1])
			} else {
				_, err = o.db.Exec(`UPDATE alert_outbox SET unstored=? WHERE id=? AND queued_at=?`, at, a.row[0], a.row[1])
			}
			if err == nil {
				delete(o.sent, a.row)
			}
		}
		if first == nil {
			first = err
		}
	}
	return first
}

// run drains at start, after each queue and every retry until ctx ends. A run of failures logs once.
func (o *outbox) run(ctx context.Context, retry time.Duration) {
	t := time.NewTicker(retry)
	defer t.Stop()
	failing := false
	for {
		err := o.drain()
		if err != nil && !failing {
			log.Printf("alert not sent: %v; it stays queued in rootd.db and is sent again every %s", err, retry)
		}
		failing = err != nil
		select {
		case <-ctx.Done():
			return
		case <-o.kick:
		case <-t.C:
		}
	}
}
