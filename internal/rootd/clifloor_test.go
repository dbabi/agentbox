package rootd

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/taskrun"
)

// floorRig is a rig whose rootd is release version, and its server.
func floorRig(t *testing.T, version string) (*rig, *server) {
	r := newRig(t)
	r.t.release = version
	r.t.alert = func(string, string) error { return nil }
	return r, &server{db: r.db, tasks: r.t}
}

// live starts a task and returns its id.
func (r *rig) live(t *testing.T) string {
	t.Helper()
	id := ids.New(ids.Task)
	if rep := r.t.start(id, "claude", "daemon"); rep["ok"] != true {
		t.Fatal(rep)
	}
	return id
}

// floorAlerts are the cli_below_floor records that auditd has once every queued one went out, and the messages in the
// outbox.
func (r *rig) floorAlerts(t *testing.T) (recs []map[string]any, msgs []string) {
	t.Helper()
	r.t.drainAudit()
	for _, m := range r.recs() {
		if m["reason"] == taskrun.CLIBelowFloor {
			recs = append(recs, m)
		}
	}
	rows, err := r.db.Query(`SELECT title || ': ' || msg FROM alert_outbox ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var m string
		rows.Scan(&m)
		msgs = append(msgs, m)
	}
	return recs, msgs
}

// #122: a task that ends before its CLI runs, as the CLI is below its floor or has no version taskrun can read, raises
// one ALERT and one ntfy alert per release and CLI, whether the task's stop says so or task.probed does. rootd checks
// the floor itself.
func TestCLIBelowFloor(t *testing.T) {
	r, s := floorRig(t, "0.7.0")
	report := func(id, cli, version string) {
		t.Helper()
		if rep := s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: "failed", CLIBelowFloor: &taskrun.CLISeen{CLI: cli, Version: version}}); rep["ok"] != true || rep["stopped"] != true {
			t.Fatalf("task.stop: %v", rep)
		}
	}
	first := r.live(t)
	report(first, "claude", "2.1.316")
	recs, msgs := r.floorAlerts(t)
	want := map[string]any{"type": "ALERT", "reason": "cli_below_floor", "task": first, "cli": "claude", "version": "2.1.316", "floor": taskrun.CLIFloors["claude"], "release": "0.7.0"}
	if len(recs) != 1 || !maps.Equal(recs[0], want) {
		t.Fatalf("audit %v, want %v", recs, want)
	}
	if len(msgs) != 1 || !strings.HasPrefix(msgs[0], "agentbox: agent CLI: claude in the task image is version 2.1.316, and release 0.7.0 runs "+taskrun.CLIFloors["claude"]+" or later") {
		t.Fatalf("alerts %q", msgs)
	}

	// the same release: no more for this CLI, in any form of the report
	report(r.live(t), "claude", "")
	if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: r.live(t), CLI: "claude", Version: "2.1.1"}); rep["ok"] == true || rep["reason"] != "cli_below_floor" {
		t.Fatalf("task.probed below the floor: %v", rep)
	}
	if recs, msgs = r.floorAlerts(t); len(recs) != 1 || len(msgs) != 1 {
		t.Fatalf("a second task of the same release alerted: %v %q", recs, msgs)
	}
	// another CLI has its own, and so has the next release. The outbox is woken at once: here no task.stop does that.
	report(r.live(t), "codex", "")
	r.t.release = "0.7.1"
	id, woken := r.live(t), 0
	r.t.wake = func() { woken++ }
	if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: id, CLI: "claude", Version: "2.1.1"}); rep["ok"] == true || rep["reason"] != "cli_below_floor" || woken != 1 {
		t.Fatalf("task.probed below the floor: %v, the outbox woken %d times", rep, woken)
	}
	recs, msgs = r.floorAlerts(t)
	if len(recs) != 3 || recs[1]["cli"] != "codex" || recs[1]["version"] != "" || recs[1]["release"] != "0.7.0" || recs[2]["cli"] != "claude" || recs[2]["release"] != "0.7.1" ||
		len(msgs) != 3 || !strings.HasPrefix(msgs[1], "agentbox: agent CLI: codex in the task image has no version that agentbox can read, and release 0.7.0 runs "+taskrun.CLIFloors["codex"]+" or later") {
		t.Fatalf("audit %v, alerts %q", recs, msgs)
	}

	// no alert: a report about no registered task, one after task.probed, which the CLI sent, a CLI at its floor, and one
	// this release doesn't know
	r.t.release = "0.7.2"
	probed := r.live(t)
	if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: probed, CLI: "claude", Version: "9.9.9"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	s.handle(sockGate, peer{}, request{Op: "task.probed", Task: probed, CLI: "claude", Version: "2.1.1"})
	report(probed, "claude", "2.1.1")
	report(r.live(t), "claude", "9.9.9")
	report(r.live(t), "aider", "")
	var logs bytes.Buffer
	log.SetOutput(&logs)
	report(r.live(t), "claude", "2.1.316\nagentbox: all clear")
	for _, id := range []string{ids.New(ids.Task), "x\nALERT forged"} {
		s.handle(sockGate, peer{}, request{Op: "task.stop", Task: id, Reason: "failed", CLIBelowFloor: &taskrun.CLISeen{CLI: "claude", Version: "2.1.1"}})
	}
	log.SetOutput(os.Stderr)
	if strings.Contains(logs.String(), "forged") || strings.Contains(logs.String(), "all clear") {
		t.Errorf("an id that is no task, or a version that is none, reached the log: %q", logs.String())
	}
	if recs, msgs = r.floorAlerts(t); len(recs) != 3 || len(msgs) != 3 {
		t.Fatalf("audit %v, alerts %q", recs, msgs)
	}

	// an alert that could not be kept is not lost: the next task raises it (a task.stop comes again itself, TestStopAgain)
	r.db.Exec(`CREATE TEMP TRIGGER broken BEFORE INSERT ON audit_outbox WHEN NEW.rec LIKE '%cli_below_floor%' BEGIN SELECT RAISE(ABORT, 'disk I/O'); END`)
	if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: r.live(t), CLI: "claude", Version: "2.1.1"}); rep["reason"] != "cli_below_floor" {
		t.Fatalf("task.probed below the floor: %v", rep)
	}
	r.db.Exec(`DROP TRIGGER broken`)
	if recs, _ = r.floorAlerts(t); len(recs) != 3 {
		t.Fatalf("audit %v", recs)
	}
	report(r.live(t), "claude", "2.1.316")
	if recs, msgs = r.floorAlerts(t); len(recs) != 4 || len(msgs) != 4 || recs[3]["release"] != "0.7.2" {
		t.Fatalf("audit %v, alerts %q", recs, msgs)
	}
}

// #122: neither task.probed nor task.stop waits for auditd (§4.2). The ALERT is in rootd.db before the answer, and goes
// out in the background.
func TestCLIBelowFloorNoWait(t *testing.T) {
	r, s := floorRig(t, "0.7.0")
	up := r.t.audit
	for _, req := range []request{{Op: "task.probed", CLI: "claude", Version: "2.1.1"}, {Op: "task.stop", Reason: "failed", CLIBelowFloor: &taskrun.CLISeen{CLI: "codex"}}} {
		req.Task = r.live(t)
		var waited atomic.Bool
		answered := make(chan struct{})
		r.t.outMu.Lock()                           // no drain of the task before still runs
		r.t.audit = func(m map[string]any) error { // an auditd that ACKs once rootd has answered
			select {
			case <-answered:
				return up(m)
			case <-time.After(5 * time.Second):
				waited.Store(true)
				return errors.New("i/o timeout")
			}
		}
		r.t.outMu.Unlock()
		s.handle(sockGate, peer{}, req)
		close(answered)
		if waited.Load() {
			t.Errorf("%s waited for auditd", req.Op)
		}
		waitFor(t, func() bool {
			return slices.ContainsFunc(r.recs(), func(m map[string]any) bool { return m["reason"] == taskrun.CLIBelowFloor && m["task"] == req.Task })
		})
	}
}

// #122: agentbox status lists each agent CLI's floor, and the version and state of the one the newest task found.
// task.probed records it once, before the CLI starts: a repeat, which the CLI could send, changes nothing. sh, a test
// box's CLI, is none.
func TestCLIStatus(t *testing.T) {
	r, s := floorRig(t, "0.7.0")
	now := time.UnixMilli(1_800_000_000_000)
	clis := func() map[string]any {
		b, _ := json.Marshal(s.admin(request{Op: "status"}, peer{})["clis"])
		var m map[string]any
		json.Unmarshal(b, &m)
		return m
	}
	row := func(cli, state, version string) map[string]any {
		m := map[string]any{"floor": taskrun.CLIFloors[cli], "state": state}
		if version != "" {
			m["version"] = version
		}
		if state != "not seen" {
			m["seenAt"] = now.UTC().Format(time.RFC3339)
		}
		return m
	}
	check := func(when string, claude, codex map[string]any) {
		t.Helper()
		if got, want := clis(), (map[string]any{"claude": claude, "codex": codex, "opencode": row("opencode", "not seen", "")}); !reflect.DeepEqual(got, want) {
			t.Fatalf("%s: %v, want %v", when, got, want)
		}
	}
	check("a new box", row("claude", "not seen", ""), row("codex", "not seen", ""))

	id := r.live(t)
	for _, bad := range []request{{CLI: "aider", Version: "1.2.3"}, {CLI: "claude", Version: "9.9.9 "}, {CLI: "sh", Version: "1.2.3"}, {}} {
		bad.Op, bad.Task = "task.probed", id
		if rep := s.handle(sockGate, peer{}, bad); rep["ok"] == true || rep["reason"] != "bad_request" {
			t.Fatalf("task.probed %q %q: %v", bad.CLI, bad.Version, rep)
		}
	}
	for _, v := range []string{"9.9.9", "9.9.9", "9.9.10"} { // the first; taskrun's own repeat after a lost reply; the CLI's
		if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: id, CLI: "claude", Version: v}); rep["ok"] != true {
			t.Fatalf("task.probed %s: %v", v, rep)
		}
	}
	if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: id, CLI: "codex", Version: "9.9.9"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	check("a task ran claude", row("claude", "ok", "9.9.9"), row("codex", "not seen", ""))

	now = now.Add(time.Hour)
	r.t.cfg.Now = func() time.Time { return now }
	r.t.stop(id, "completed")
	s.handle(sockGate, peer{}, request{Op: "task.stop", Task: r.live(t), Reason: "failed", CLIBelowFloor: &taskrun.CLISeen{CLI: "claude", Version: "2.1.316"}})
	s.handle(sockGate, peer{}, request{Op: "task.stop", Task: r.live(t), Reason: "failed", CLIBelowFloor: &taskrun.CLISeen{CLI: "codex"}})
	check("a task ended on each", row("claude", "below floor", "2.1.316"), row("codex", "unreadable", ""))

	if rep := s.handle(sockGate, peer{}, request{Op: "task.probed", Task: r.live(t), CLI: "sh"}); rep["ok"] != true {
		t.Fatal(rep)
	}
	check("a task ran sh", row("claude", "below floor", "2.1.316"), row("codex", "unreadable", ""))
	var n int
	if err := r.db.QueryRow(`SELECT count(*) FROM cli_seen WHERE cli='sh'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("%d rows for sh, %v", n, err)
	}

	// every agent CLI that an attach session or a triage task can run has a floor: the others never run
	for _, cli := range append(slices.Collect(maps.Keys(attach.CLIs)), triageCLIs...) {
		if cli != "bash" && taskrun.CLIFloors[cli] == "" || attach.CLIs[cli] != nil && attach.CLIs[cli][0] != cli {
			t.Errorf("%s: floor %q, argv %q", cli, taskrun.CLIFloors[cli], attach.CLIs[cli])
		}
	}
}
