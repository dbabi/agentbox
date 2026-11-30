package rootd

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"strings"
	"time"
)

// alertSchema is the alert outbox (ARCHITECTURE.md §11, #220): every rootd alert, and each one fwcheck or agentbox os
// could not send, waits here until ntfy takes it. Rows persist, so neither an ntfy restart nor a rootd one loses an alert.
const alertSchema = `CREATE TABLE IF NOT EXISTS alert_outbox(id INTEGER PRIMARY KEY, title TEXT NOT NULL, msg TEXT NOT NULL,
  queued_at INTEGER NOT NULL) STRICT;`

// alertMax bounds the outbox: rootd.db is control state outside 2/0, so alerts piling up while ntfy is down must not
// eat the disk reserve. Its last alertReserve rows take only canary and firewall alerts (reserved), so a pile of other
// alerts can't keep those out (F3.13).
const alertMax, alertReserve = 256, 64

// alertRetry is how often rootd sends the queued alerts again.
const alertRetry = 10 * time.Second

// reserved reports whether an alert may take the outbox's reserve: rootd's canary hits and fwcheck's firewall alert.
func reserved(title string) bool {
	return strings.HasPrefix(title, "agentbox: canary, task ") || title == "agentbox: firewall"
}

// QueueAlert puts one alert in rootd.db's outbox. rootd sends it and deletes it once ntfy took it.
func QueueAlert(db *sql.DB, title, msg string) error {
	limit := alertMax - alertReserve
	if reserved(title) {
		limit = alertMax
	}
	r, err := db.Exec(`INSERT INTO alert_outbox(title, msg, queued_at) SELECT ?, ?, ? WHERE (SELECT count(*) FROM alert_outbox) < ?`,
		title, msg, time.Now().UnixMilli(), limit)
	if err != nil {
		return err
	}
	n, err := r.RowsAffected()
	if err == nil && n == 0 {
		err = fmt.Errorf("the alert outbox already holds %d alerts", limit)
	}
	return err
}

// taskAlertSchema rate-limits the alerts a task's own pushes raise (taskAlert), across rootd restarts.
const taskAlertSchema = `CREATE TABLE IF NOT EXISTS task_alerts(task TEXT NOT NULL, reason TEXT NOT NULL, sent_at INTEGER NOT NULL,
  held INTEGER NOT NULL, PRIMARY KEY(task, reason)) STRICT;`

// taskAlertEvery is how often one task's alert for one reason goes out.
const taskAlertEvery = time.Hour

// taskAlert queues an alert that task's own action raised (a push with credential patterns, a canary hit) at most once
// per taskAlertEvery for each reason, so a task that repeats it can't fill the outbox (F3.13). It counts the ones it
// holds back, and the next one that goes out says how many. The journal and audit keep each one.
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

// outbox sends the queued alerts with send (ntfy.Publish).
type outbox struct {
	db   *sql.DB
	send func(title, msg string) error
	kick chan struct{} // cap 1: a queued alert asks run for a drain now
}

// queue is Config.Alert once Run started the outbox: the alert goes in rootd.db, and run sends it right away.
func (o *outbox) queue(title, msg string) error {
	if err := QueueAlert(o.db, title, msg); err != nil {
		return err
	}
	select {
	case o.kick <- struct{}{}:
	default: // a drain is already due
	}
	return nil
}

// drain sends each queued alert, oldest first, and deletes it once ntfy took it. One that fails stays for the next
// drain and doesn't hold back the others. It returns the first error.
func (o *outbox) drain() error {
	type alert struct {
		id         int64
		title, msg string
	}
	rows, err := o.db.Query(`SELECT id, title, msg FROM alert_outbox ORDER BY id`)
	if err != nil {
		return err
	}
	var q []alert
	for rows.Next() {
		var a alert
		if err := rows.Scan(&a.id, &a.title, &a.msg); err != nil {
			rows.Close()
			return err
		}
		q = append(q, a)
	}
	rows.Close() // before the sends: rootd.db has one connection (OpenDB), and each delete needs it
	first := rows.Err()
	for _, a := range q {
		err := o.send(a.title, a.msg)
		if err == nil {
			log.Printf("alert sent: %s", a.msg)
			_, err = o.db.Exec(`DELETE FROM alert_outbox WHERE id=?`, a.id)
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
