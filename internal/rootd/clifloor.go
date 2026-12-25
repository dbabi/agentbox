package rootd

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/taskrun"
)

// The agent CLIs' floors (#122, §4.2, §13). taskrun runs a task's CLI only at taskrun.CLIFloors' version or later, and
// says which one it found, through agentboxd: in task.probed, just before the CLI starts, or as cliBelowFloor in the
// result of a task that it ended there. rootd checks what it is told against the floors itself.

// cliSchema is the agent CLIs' versions in the task image: for each CLI, the one its newest task found, empty when
// taskrun could not read it, and the release whose cli_below_floor alert went out last.
const cliSchema = `CREATE TABLE IF NOT EXISTS cli_seen(cli TEXT PRIMARY KEY, version TEXT NOT NULL, at_ms INTEGER NOT NULL,
  alerted TEXT NOT NULL DEFAULT '') STRICT;`

func (t *tasks) seeCLI(tx *sql.Tx, c taskrun.CLISeen) error {
	_, err := tx.Exec(`INSERT INTO cli_seen(cli, version, at_ms) VALUES(?,?,?)
		ON CONFLICT(cli) DO UPDATE SET version=excluded.version, at_ms=excluded.at_ms`, c.CLI, c.Version, t.now())
	return err
}

// probed is agentboxd's task.probed (§4.2): the task's isolation probe passed, and c, its CLI, may run. The registry row
// keeps it, so task.list_live gives it to a restarted agentboxd, and neither a probe failure (#221) nor a CLI below its
// floor counts after it. A repeat changes nothing: taskrun sends one after a lost reply, and the running CLI could.
func (t *tasks) probed(id string, c taskrun.CLISeen) reply {
	if !c.Valid() {
		return fail("bad_request")
	}
	if c.Below() {
		t.cliBelowFloor(id, c)
		return fail(taskrun.CLIBelowFloor)
	}
	tx, err := t.db.Begin()
	if err != nil {
		return fail("registry")
	}
	defer tx.Rollback()
	var before bool
	switch err := tx.QueryRow(`SELECT probed FROM task_registry WHERE task=? AND ended_at IS NULL`, id).Scan(&before); {
	case errors.Is(err, sql.ErrNoRows):
		return fail("no_task")
	case err != nil:
		return fail("registry")
	case before:
		return reply{"ok": true}
	}
	if _, err := tx.Exec(`UPDATE task_registry SET probed=1 WHERE task=?`, id); err != nil {
		return fail("registry")
	}
	if c.Version != "" { // else a shell: no agent CLI
		if err := t.seeCLI(tx, c); err != nil {
			return fail("registry")
		}
	}
	if err := tx.Commit(); err != nil {
		return fail("registry")
	}
	return reply{"ok": true}
}

// cliBelowFloor is queueBelowFloor for a task.probed. As with a probe failure, only a registered task counts, and not
// after its first task.probed, when the CLI could have sent it (probeFailed). A task.stop brings the report through keepStop.
func (t *tasks) cliBelowFloor(id string, c taskrun.CLISeen) {
	if !ids.Is(ids.Task, id) {
		log.Printf("a CLI below its floor, for an id that is no task: no alert")
		return
	}
	var probed, first bool
	tx, err := t.db.Begin()
	if err == nil {
		defer tx.Rollback()
		if err = tx.QueryRow(`SELECT probed FROM task_registry WHERE task=?`, id).Scan(&probed); err != nil {
			err = fmt.Errorf("the task's registry row: %w", err)
		} else if probed {
			err = errors.New("its CLI runs already")
		}
	}
	if err == nil {
		first, err = t.queueBelowFloor(tx, id, c)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		log.Printf("task %s: %s %q is below its floor, not recorded: %v", id, c.CLI, c.Version, err) // the next task tries again
		return
	}
	if !first {
		return
	}
	if t.wake != nil {
		t.wake()
	}
	go t.drainAudit() // never waited for (§4.2)
}

// queueBelowFloor records, in tx, that task id ended before its CLI ran, as the CLI is below its floor or has no version
// taskrun can read. Every task of that CLI ends the same way until the box runs an image with a newer one, so the first
// of a release alone alerts: an ALERT to auditd and one to ntfy.
func (t *tasks) queueBelowFloor(tx *sql.Tx, id string, c taskrun.CLISeen) (first bool, err error) {
	if !c.Valid() || !c.Below() {
		log.Printf("task %s: a CLI below its floor, which is one that this release runs, or none it knows: no alert", id)
		return false, nil
	}
	if err := t.seeCLI(tx, c); err != nil {
		return false, err
	}
	is, floor := "is version "+c.Version, taskrun.CLIFloors[c.CLI]
	if c.Version == "" {
		is = "has no version that agentbox can read"
	}
	msg := fmt.Sprintf("%s in the task image %s, and release %s runs %s or later: its tasks and attach sessions end before it starts, "+
		"until the box has a task image with a newer one. agentbox status shows both.", c.CLI, is, t.release, floor)
	log.Printf("task %s: %s: %s", id, taskrun.CLIBelowFloor, msg)
	res, err := tx.Exec(`UPDATE cli_seen SET alerted=? WHERE cli=? AND alerted!=?`, t.release, c.CLI, t.release)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	if n == 1 {
		if err := queueAudit(tx, map[string]any{"type": "ALERT", "reason": taskrun.CLIBelowFloor, "task": id, "cli": c.CLI,
			"version": c.Version, "floor": floor, "release": t.release}); err != nil {
			return false, err
		}
		if t.alert != nil {
			if err := queuePhone(tx, "agentbox: agent CLI", msg); err != nil {
				return false, err
			}
		}
	}
	return n == 1, nil
}

// cliStatus is agentbox status's clis section: each agent CLI's floor, and what the newest task that names it found.
func (s *server) cliStatus() map[string]any {
	st := map[string]any{}
	for cli, floor := range taskrun.CLIFloors {
		m := map[string]any{"floor": floor, "state": "not seen"}
		st[cli] = m
		c, at := taskrun.CLISeen{CLI: cli}, int64(0)
		switch err := s.db.QueryRow(`SELECT version, at_ms FROM cli_seen WHERE cli=?`, cli).Scan(&c.Version, &at); {
		case errors.Is(err, sql.ErrNoRows):
			continue
		case err != nil:
			m["state"], m["error"] = "unknown", err.Error()
			continue
		}
		m["state"], m["seenAt"] = "ok", time.UnixMilli(at).UTC().Format(time.RFC3339)
		switch {
		case c.Version == "":
			m["state"] = "unreadable"
			continue
		case c.Below():
			m["state"] = "below floor"
		}
		m["version"] = c.Version
	}
	return st
}
