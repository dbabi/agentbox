package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"slices"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
	"agentbox/internal/onfailure"
	"agentbox/internal/ops"
)

// onfailureSchema is the triage of failed units (§7, #755): the triage agent an admin named, by name and N (one row, or
// none: off), each unit's last struct and when its ntfy alert last went out, and the queue. A queue row is one failure
// rootd will start a triage task for: agentboxd claims it under a task id rootd mints (onfailure.wait), then task.start
// starts it. An app's row (apprun.go) keeps its M and its owner's N, so only that owner's claim takes it. A row goes once the
// caps no longer count it: 24 h after it came when no task started, else 24 h after its start once its task ended.
const onfailureSchema = `
CREATE TABLE IF NOT EXISTS onfailure(id INTEGER PRIMARY KEY CHECK(id = 1), agent TEXT NOT NULL, n INTEGER NOT NULL CHECK(n BETWEEN 1 AND 999),
  cli TEXT NOT NULL CHECK(cli IN ('claude','codex')), set_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS onfailure_units(unit TEXT PRIMARY KEY, last TEXT NOT NULL, alerted_at INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS onfailure_queue(id INTEGER PRIMARY KEY, unit TEXT NOT NULL, struct TEXT NOT NULL CHECK(json_valid(struct)),
  m INTEGER CHECK(m BETWEEN 1 AND 999), owner_n INTEGER CHECK(owner_n BETWEEN 1 AND 999), queued_at INTEGER NOT NULL,
  task TEXT UNIQUE, agent TEXT, agent_n INTEGER, cli TEXT, claimed_at INTEGER, started_at INTEGER,
  CHECK((m IS NULL) = (owner_n IS NULL)), CHECK((task IS NULL) = (claimed_at IS NULL)), CHECK(started_at IS NULL OR task IS NOT NULL)) STRICT;
`

const (
	triageAlertEvery = time.Hour        // one ntfy alert per unit an hour (#755)
	triageWindow     = 24 * time.Hour   // onfailure.tasks_per_day's window, and a queue row's life
	claimTTL         = 2 * time.Minute  // agentboxd starts a claimed row at once; a claim older than this is stale
	maxTriageWait    = 50000            // onfailure.wait's longest waitMs, below agentboxd's 60 s wait for a reply
	triageAlertTitle = "agentbox: unit" // the unit's ntfy alert
)

// triagePoll is how often onfailure.wait looks at the queue; a var, so tests shorten it.
var triagePoll = 250 * time.Millisecond

// triageCLIs are the CLIs a triage task may run, each one agentboxd takes: it refuses any other.
var triageCLIs = []string{"claude", "codex"}

// releaseUnits are the units unit.failed may name: the release's own, from its systemd dir beside its gen/ (UnitsDir
// in tests).
func (s *server) releaseUnits() ([]string, error) {
	d := s.cfg.UnitsDir
	if d == "" {
		d = filepath.Join(filepath.Dir(s.cfg.GenDir), "systemd")
	}
	return onfailure.ReleaseUnits(d)
}

// unitFailed is unit.failed{struct} on rootd-admin.sock (#755): the health check's report of a release unit's failure
// or restart, from uid 0 only. A struct that fails its check, or names a unit the release doesn't list, is refused
// with reason refused, which the health check never sends again. The unit's last struct again is the one rootd has:
// ok, and nothing new. Otherwise ALERT unit_failed first, ACKed, then in one transaction the struct as the unit's
// last, its ntfy alert at most once an hour, and its triage row when a triage agent is named and the caps leave room
// (enqueue). Only then the ok that lets the health check move units.json on.
func (s *server) unitFailed(r request, p peer) reply {
	refused := func(why string) reply { return reply{"ok": false, "reason": "refused", "error": "unit.failed: " + why} }
	if p.uid != 0 {
		return refused("only uid 0 reports a unit's failure")
	}
	st, err := onfailure.ParseStruct(r.Struct)
	if err != nil {
		return refused(err.Error())
	}
	units, err := s.releaseUnits()
	if err != nil {
		return reply{"ok": false, "error": "unit.failed: the release's units: " + err.Error()}
	}
	if !slices.Contains(units, st.Unit) {
		return refused(st.Unit + " is no unit of the release") // a name in the unit grammar, which Check took
	}
	j, _ := st.JCS()
	sum := sha(string(j))
	var last string
	switch err := s.db.QueryRow(`SELECT last FROM onfailure_units WHERE unit=?`, st.Unit).Scan(&last); {
	case err == nil && last == sum:
		return reply{"ok": true, "repeat": true} // the health check missed the ACK of this one
	case err != nil && !errors.Is(err, sql.ErrNoRows):
		return reply{"ok": false, "error": "rootd.db: " + err.Error()}
	}
	if err := s.audit(map[string]any{"type": "ALERT", "reason": "unit_failed", "unit": st.Unit, "result": st.Result, "exit_code": st.ExitCode,
		"signal": st.Signal}); err != nil {
		return reply{"ok": false, "error": "audit: the ALERT was not ACKed, so nothing is recorded: " + err.Error()}
	}
	b, berr := budgets.Read(s.budgetsPath())
	now := s.clock().UnixMilli()
	var queued, alert bool
	err = s.inTx(func(tx *sql.Tx) error {
		var at int64
		switch err := tx.QueryRow(`SELECT alerted_at FROM onfailure_units WHERE unit=?`, st.Unit).Scan(&at); {
		case errors.Is(err, sql.ErrNoRows):
			alert = true
		case err != nil:
			return err
		default:
			alert = now-at >= triageAlertEvery.Milliseconds()
		}
		if alert {
			at = now
		}
		if _, err := tx.Exec(`INSERT INTO onfailure_units(unit, last, alerted_at) VALUES(?,?,?)
			ON CONFLICT(unit) DO UPDATE SET last=excluded.last, alerted_at=excluded.alerted_at`, st.Unit, sum, at); err != nil {
			return err
		}
		var qerr error
		queued, qerr = enqueue(tx, st.Unit, string(j), 0, 0, now, b, berr)
		return qerr
	})
	if err != nil {
		return reply{"ok": false, "error": "rootd.db: the failure is not recorded: " + err.Error()}
	}
	log.Printf("unit.failed %s: result %s, exit code %d, signal %d, restarts %d: triage queued %v", st.Unit, st.Result, st.ExitCode, st.Signal,
		st.Timestamps.Restarts, queued)
	if alert && s.cfg.Alert != nil {
		msg := fmt.Sprintf("%s failed or restarted (result %s, exit code %d, signal %d). ", st.Unit, st.Result, st.ExitCode, st.Signal)
		if queued {
			msg += "Its triage task is queued."
		} else {
			msg += "No triage task is queued for it: no triage agent is set (agentbox onfailure set), or a triage cap is reached."
		}
		if err := s.cfg.Alert(triageAlertTitle, msg+" More of this unit's failures in the next hour send no alert."); err != nil {
			log.Printf("unit.failed %s: alert not queued: %v", st.Unit, err)
		}
	}
	return reply{"ok": true, "queued": queued}
}

// queueApp queues app m's failure (appFailure calls it for a failed pod): the struct named app:<name>, from rootd's own
// apps row, keyed by M and its owner's N, only when the triage agent is that owner, so a box-wide triage agent never
// learns another agent's app (C-G7). It reports whether a row was queued. Its ALERT and alert are appFailure's
// app_failed.
func (s *server) queueApp(m int64, st onfailure.Struct) (bool, error) {
	var name, state string
	var ownerN int64
	if err := s.db.QueryRow(`SELECT name, owner_n, state FROM apps WHERE m=?`, m).Scan(&name, &ownerN, &state); err != nil {
		return false, err
	}
	if state == "retired" {
		return false, nil
	}
	st.Unit = onfailure.AppPrefix + name
	j, err := st.JCS()
	if err != nil {
		return false, err
	}
	b, berr := budgets.Read(s.budgetsPath())
	var queued bool
	err = s.inTx(func(tx *sql.Tx) error {
		var qerr error
		queued, qerr = enqueue(tx, st.Unit, string(j), m, ownerN, s.clock().UnixMilli(), b, berr)
		return qerr
	})
	return queued, err
}

// enqueue is a failure's queue row, in tx: when a triage agent is named, for an app (m > 0) only when that agent is
// its owner N, and only while the caps leave room (triageRoom); past them, only the alert goes out. A budgets.toml
// that doesn't read (berr) queues nothing. The rows the caps no longer count go first (expireTriage).
func enqueue(tx *sql.Tx, unit, structJCS string, m, ownerN, now int64, b budgets.Budgets, berr error) (bool, error) {
	if err := expireTriage(tx, now); err != nil {
		return false, err
	}
	var n int64
	switch err := tx.QueryRow(`SELECT n FROM onfailure`).Scan(&n); {
	case errors.Is(err, sql.ErrNoRows):
		return false, nil
	case err != nil:
		return false, err
	}
	if m > 0 && ownerN != n {
		return false, nil
	}
	if berr != nil {
		log.Printf("triage of %s not queued: %v", unit, berr)
		return false, nil
	}
	if ok, err := triageRoom(tx, unit, 0, now, b.Get("onfailure.tasks_per_day"), true); err != nil || !ok {
		return false, err
	}
	mv, nv := sql.NullInt64{Int64: m, Valid: m > 0}, sql.NullInt64{Int64: ownerN, Valid: m > 0}
	_, err := tx.Exec(`INSERT INTO onfailure_queue(unit, struct, m, owner_n, queued_at) VALUES(?,?,?,?,?)`, unit, structJCS, mv, nv, now)
	return err == nil, err
}

// expireTriage drops the rows the caps no longer count, in tx, at each queue and claim: a row no task started 24 h after
// it came, so a failure over a day old is never claimed, but not while its claim is fresh, so that claim's task.start
// still finds it and is capped; a started one 24 h after its start once its task ended, however long it waited.
func expireTriage(tx *sql.Tx, now int64) error {
	_, err := tx.Exec(`DELETE FROM onfailure_queue WHERE coalesce(started_at, queued_at) < ?1 AND
		(started_at IS NULL AND (task IS NULL OR claimed_at <= ?2) OR
		 started_at IS NOT NULL AND NOT EXISTS(SELECT 1 FROM task_registry r WHERE r.task = onfailure_queue.task AND r.ended_at IS NULL))`,
		now-triageWindow.Milliseconds(), now-claimTTL.Milliseconds())
	return err
}

// triageRoom reports whether the caps leave room for one more triage task of unit (§7, #755): no other row of the unit
// queued, claimed in the last claimTTL or started with its task still live, and fewer than cap triage tasks started in
// the window, counting the rows queued and freshly claimed too when open (a queue or a claim, not a start). Row except
// is the one asking.
func triageRoom(q rowQuerier, unit string, except, now, cap int64, open bool) (bool, error) {
	fresh, day := now-claimTTL.Milliseconds(), now-triageWindow.Milliseconds()
	var busy, used int64
	err := q.QueryRow(`SELECT
		(SELECT count(*) FROM onfailure_queue o LEFT JOIN task_registry r ON r.task = o.task WHERE o.unit = ?1 AND o.id != ?2 AND
			(o.task IS NULL OR (o.started_at IS NULL AND o.claimed_at > ?3) OR (o.started_at IS NOT NULL AND r.ended_at IS NULL))),
		(SELECT count(*) FROM onfailure_queue WHERE id != ?2 AND (started_at > ?4 OR ?5 AND started_at IS NULL AND (task IS NULL OR claimed_at > ?3)))`,
		unit, except, fresh, day, open).Scan(&busy, &used)
	return err == nil && busy == 0 && used < cap, err
}

// triageAgent is the named triage agent, in q, while it is an active agent of the same N; ok false when none is named
// or the one named is gone.
func triageAgent(q rowQuerier) (agent, cli string, n int64, ok bool, err error) {
	err = q.QueryRow(`SELECT o.agent, o.cli, o.n FROM onfailure o JOIN ids i ON i.kind = 'agent' AND i.name = o.agent AND i.n = o.n AND i.state = 'active'`).
		Scan(&agent, &cli, &n)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", 0, false, nil
	}
	return agent, cli, n, err == nil, err
}

// ownsApp reports whether app m is live and its owner is agent N.
func ownsApp(q rowQuerier, m int64, agent string, n int64) (bool, error) {
	var owner, state string
	var ownerN int64
	err := q.QueryRow(`SELECT owner, owner_n, state FROM apps WHERE m=?`, m).Scan(&owner, &ownerN, &state)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil && owner == agent && ownerN == n && state != "retired", err
}

// onfailureWait is onfailure.wait{waitMs} on rootd.sock (#755): the oldest queued failure, claimed for agentboxd under
// a task id rootd mints, as {unit, struct, agent, cli, task}, or {none: true} once waitMs (0 to 50000) passed with
// none, or rootd is stopping. agentboxd then starts that task id, origin daemon (tasks.start).
func (s *server) onfailureWait(r request) reply {
	var w int64
	if r.WaitMs != nil {
		w = *r.WaitMs
	}
	if w < 0 || w > maxTriageWait {
		return fail("bad_request")
	}
	end := time.Now().Add(time.Duration(w) * time.Millisecond)
	for {
		rep, err := s.claimTriage()
		if err != nil {
			log.Printf("onfailure.wait: %v", err)
			return reply{"ok": false, "error": "rootd.db: " + err.Error()}
		}
		left := time.Until(end)
		if rep != nil || left <= 0 || s.stopping.Load() {
			if rep == nil {
				rep = reply{"ok": true, "none": true}
			}
			return rep
		}
		time.Sleep(min(triagePoll, left))
	}
}

// claimTriage claims the oldest queued row whose claim holds, in one transaction (#755): a triage agent is named and
// active with its N, an app's row is that agent's own live app (its owner N, checked again here: the agent may have
// been removed and added again since the failure), and the caps still leave room. A row that fails any of those goes,
// with no task: only its alert went out. It returns nil when no row is claimed.
func (s *server) claimTriage() (reply, error) {
	var queued bool
	if err := s.reader().QueryRow(`SELECT EXISTS(SELECT 1 FROM onfailure_queue WHERE task IS NULL)`).Scan(&queued); err != nil || !queued {
		return nil, err
	}
	b, berr := budgets.Read(s.budgetsPath())
	if berr != nil {
		return nil, nil // no claim while the caps can't be read: the rows wait, and task new refuses meanwhile too (#349)
	}
	if s.rebooting.Load() || s.tasks.kernelGate() != nil {
		return nil, nil // nor before a nightly update's reboot (#744) or on a kernel that runs no agent (#116): task.start refuses then, and the rows wait for the next boot
	}
	now := s.clock().UnixMilli()
	var rep reply
	err := s.inTx(func(tx *sql.Tx) error {
		if err := expireTriage(tx, now); err != nil {
			return err
		}
		agent, cli, n, ok, err := triageAgent(tx)
		if err != nil {
			return err
		}
		if !ok {
			return dropTriage(tx, "1") // no triage agent: no row will start
		}
		type row struct {
			id, m         int64
			unit, struct_ string
		}
		var rows []row
		rs, err := tx.Query(`SELECT id, unit, struct, coalesce(m, 0) FROM onfailure_queue WHERE task IS NULL ORDER BY id`)
		if err != nil {
			return err
		}
		for rs.Next() {
			var x row
			if err := rs.Scan(&x.id, &x.unit, &x.struct_, &x.m); err != nil {
				rs.Close()
				return err
			}
			rows = append(rows, x)
		}
		if err := rs.Close(); err != nil {
			return err
		}
		for _, x := range rows {
			hold := true
			if x.m > 0 {
				if hold, err = ownsApp(tx, x.m, agent, n); err != nil {
					return err
				}
			}
			if hold {
				if hold, err = triageRoom(tx, x.unit, x.id, now, b.Get("onfailure.tasks_per_day"), true); err != nil {
					return err
				}
			}
			if !hold {
				log.Printf("onfailure.wait: the triage of %s (row %d) is dropped: its claim no longer holds", x.unit, x.id)
				if _, err := tx.Exec(`DELETE FROM onfailure_queue WHERE id=?`, x.id); err != nil {
					return err
				}
				continue
			}
			task := ids.New(ids.Task)
			if _, err := tx.Exec(`UPDATE onfailure_queue SET task=?, agent=?, agent_n=?, cli=?, claimed_at=? WHERE id=? AND task IS NULL`,
				task, agent, n, cli, now, x.id); err != nil {
				return err
			}
			rep = reply{"ok": true, "unit": x.unit, "struct": json.RawMessage(x.struct_), "agent": agent, "cli": cli, "task": task}
			return nil
		}
		return nil
	})
	return rep, err
}

// triageClaim is the claimed queue row a task.start of task id starts (#755).
type triageClaim struct {
	id, m, agentN, claimedAt int64
	unit, agent              string
	started                  bool
}

// claimOf is task id's claim, or nil when no queue row has the id: a daemon task with no claim, as before.
func (t *tasks) claimOf(id string) (*triageClaim, error) {
	var c triageClaim
	err := t.db.QueryRow(`SELECT id, unit, coalesce(m, 0), agent, agent_n, claimed_at, started_at IS NOT NULL FROM onfailure_queue WHERE task=?`, id).
		Scan(&c.id, &c.unit, &c.m, &c.agent, &c.agentN, &c.claimedAt, &c.started)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return &c, err
}

// startClaim is a triage task's start, in register's transaction (#755): its claim checked again, now, then its row
// started. The claim holds while it is fresh and unstarted, the triage agent is still the one it was claimed for with
// the same N, an app's row is that agent's own live app, and the caps leave room. Otherwise the task never starts:
// no_claim, or onfailure_cap past a cap.
func startClaim(tx *sql.Tx, c *triageClaim, now, cap int64) string {
	var claimed int64
	var started bool
	if tx.QueryRow(`SELECT claimed_at, started_at IS NOT NULL FROM onfailure_queue WHERE id=?`, c.id).Scan(&claimed, &started) != nil ||
		started || claimed <= now-claimTTL.Milliseconds() {
		return "no_claim"
	}
	agent, _, n, ok, err := triageAgent(tx)
	if err != nil || !ok || agent != c.agent || n != c.agentN {
		return "no_claim"
	}
	if c.m > 0 {
		if own, err := ownsApp(tx, c.m, agent, n); err != nil || !own {
			return "no_claim"
		}
	}
	if room, err := triageRoom(tx, c.unit, c.id, now, cap, false); err != nil {
		return "registry"
	} else if !room {
		return "onfailure_cap"
	}
	if _, err := tx.Exec(`UPDATE onfailure_queue SET started_at=? WHERE id=?`, now, c.id); err != nil {
		return "registry"
	}
	return ""
}

// dropTriage drops the queue rows no task started yet where cond holds, in tx: a queued row goes, and a claimed one
// turns stale and keeps its task id, so its late task.start is refused no_claim, never started as a plain daemon task.
func dropTriage(tx *sql.Tx, cond string, args ...any) error {
	if _, err := tx.Exec(`DELETE FROM onfailure_queue WHERE task IS NULL AND (`+cond+`)`, args...); err != nil {
		return err
	}
	_, err := tx.Exec(`UPDATE onfailure_queue SET claimed_at = 0 WHERE task IS NOT NULL AND started_at IS NULL AND (`+cond+`)`, args...)
	return err
}

// triageRetire is agent.remove's part, in the retire's transaction (#755): the removed agent triages nothing, so a
// setting that names it goes, with every row no task started yet. The rows of its apps go in any case (dropApps).
func triageRetire(tx *sql.Tx, name string) error {
	r, err := tx.Exec(`DELETE FROM onfailure WHERE agent=?`, name)
	if err != nil {
		return err
	}
	if n, _ := r.RowsAffected(); n > 0 {
		return dropTriage(tx, "1")
	}
	return nil
}

// onfailureSet is onfailure.set{agent?, cli?} (§7, #755): an admin op, unsigned, audited as its INTENT, the change and
// its RESULT; with no ACK nothing changes. agent names the active agent that triages each failure, with cli claude
// unless named; no agent turns triage off. Each change drops the queued app rows, which only their owner may take,
// and off drops every row no task started yet.
func (s *server) onfailureSet(r request) reply {
	o, _ := ops.Lookup("onfailure.set")
	args, aerr := o.ValidateArgs(r.Args)
	if aerr != nil {
		return reply{"ok": false, "error": "args " + aerr.Error()}
	}
	agent, cli := str(args, "agent"), str(args, "cli")
	switch {
	case agent == "" && cli != "":
		return reply{"ok": false, "error": "onfailure.set: cli needs agent"}
	case agent != "" && cli == "":
		cli = "claude"
	}
	if agent != "" && !slices.Contains(triageCLIs, cli) {
		return reply{"ok": false, "error": "onfailure.set: cli is claude or codex"}
	}
	s.agentMu.Lock() // no agent.add or agent.remove between the lookup and the write
	defer s.agentMu.Unlock()
	var n int64
	if agent != "" {
		if err := s.db.QueryRow(`SELECT n FROM ids WHERE kind='agent' AND name=? AND state='active'`, agent).Scan(&n); err != nil {
			return reply{"ok": false, "reason": "not_found", "error": "onfailure.set: " + agent + " is not an active agent"}
		}
	}
	op := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": o.Name, "origin": "admin", "args": ops.Classify(o.Args, args),
		"ts": s.clock().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	err := s.inTx(func(tx *sql.Tx) error {
		if agent == "" {
			if _, err := tx.Exec(`DELETE FROM onfailure`); err != nil {
				return err
			}
			return dropTriage(tx, "1")
		}
		if _, err := tx.Exec(`INSERT OR REPLACE INTO onfailure(id, agent, n, cli, set_at) VALUES(1,?,?,?,?)`, agent, n, cli, s.clock().UnixMilli()); err != nil {
			return err
		}
		return dropTriage(tx, "m IS NOT NULL")
	})
	rec := map[string]any{"type": "RESULT", "opId": op, "status": "executed"}
	if err != nil {
		rec = map[string]any{"type": "RESULT", "opId": op, "status": "failed", "detail": trunc(err.Error(), 1024)}
	}
	rerr := s.audit(rec)
	if err != nil {
		return reply{"ok": false, "error": "onfailure.set: nothing changed: " + err.Error()}
	}
	rep := s.onfailureStatus()
	rep["ok"], rep["opId"] = true, op
	if rerr != nil {
		rep["ok"], rep["error"] = false, "the triage agent changed, but its audit RESULT was not ACKed: "+rerr.Error()
	}
	log.Printf("onfailure.set: %v (%s)", rep, op)
	return reply(rep)
}

// onfailureStatus is the status reply's onfailure section (#755): the triage agent and its CLI, or agent none.
func (s *server) onfailureStatus() map[string]any {
	agent, cli, _, ok, err := triageAgent(s.db)
	switch {
	case err != nil:
		return map[string]any{"error": err.Error()}
	case !ok:
		return map[string]any{"agent": "none"}
	}
	return map[string]any{"agent": agent, "cli": cli}
}

// inTx runs f in one rootd.db transaction, committed only when f returns nil.
func (s *server) inTx(f func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := f(tx); err != nil {
		return err
	}
	return tx.Commit()
}
