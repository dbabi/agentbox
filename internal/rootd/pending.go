package rootd

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/git"
	"agentbox/internal/rootd/accounts"
)

// The pending ops (§5.2, §5.3): an op the floor asks a human about (floor.go) waits as P. rootd binds the op's
// immutable inputs, stores P and answers NEEDS_SIGNATURE; an approver's signature over H approves it on
// rootd-admin.sock; rootd re-checks, writes INTENT, has the op's executor run the effect once (agentbox-git for the git
// ops), and writes RESULT. After a restart the executor finds an effect whose INTENT has no RESULT (the op marker for
// gh.*, the remote ref for repo.push) and never runs it again.
//
// An approval is an SSH signature over H by an approver key (approvers.go, #24).
// A clean task's push that a standing push policy covers runs with no ask (pushpolicy.go, #303). A quote prices a plan
// (quote.go, #356), and one signature approves a batch, whose members run in order (batch.go, #357, #358).
// Every ask cap is enforced (asks.go), and a task gives asks of its own budget to a task it starts (delegate.go, #953).

// Ask windows (§5.4): an ask expires 15 min after creation, and an approval must start executing within 15 min.
const (
	askTTL      = 15 * time.Minute
	approvalTTL = 15 * time.Minute
	maxOpen     = 3
)

// auditCall is one query on auditd's rootd socket; it returns the reply as sent.
func auditCall(sock string, rec map[string]any) (map[string]any, error) {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(rec)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := readReply(c)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// pushReport is the hook's push.report on resolve-git.sock (§6.3 Ref and commit taint): a push from a task whose
// effective taint is set taints every ref it updates, ACKed by auditd before the hook lets git update them. auditd writes
// no record for a ref that is tainted already. Each other ref is a record, so one task's pushes taint at most
// git.MaxRefTaints of them, then are refused (#770). Credential patterns the hook found (gitleaks rules) raise an alert;
// the push still lands, since the hook refuses only the canary, the one sure sign. A match shaped like a canary whose
// SHA-256 is one of the canaries the agent's tasks were given is no credential, as for the workspace scan (#289, #420):
// only the others alert. The push's new commits count for the task's end alert (#136).
// shortcut: a push that is still refused after this report counts too (a full day cap that another push reached first, a
// ref that git can't update); count at the end of receive-pack if the number must be exact.
func (s *server) pushReport(r request) reply {
	repoAgent, project, _ := strings.Cut(r.Repo, "/")
	agent, live, _, err := s.taskAgent(r.Task)
	if err != nil || !live || agent != repoAgent || !git.ValidProject(project) {
		return fail("task_ended")
	}
	tainted, _, err := s.effectiveTaint(r.Task)
	if err != nil {
		log.Printf("push.report task %s: taint.get: %v", r.Task, err)
		return fail("unavailable")
	}
	if tainted {
		v, _ := s.refTaints.LoadOrStore(r.Task, new(atomic.Int64))
		n := v.(*atomic.Int64)
		for _, ref := range r.Refs {
			if !git.InNamespace(agent, ref) {
				return fail("bad_request")
			}
			if n.Load() >= git.MaxRefTaints {
				return fail("ref_taints")
			}
			rep, err := s.query(map[string]any{"type": "TAINT", "subject": git.RefSubject(agent, project, ref), "source": "push:task:" + r.Task})
			if err == nil && rep["ok"] != true {
				err = fmt.Errorf("NACK %v", rep["code"])
			}
			if err != nil {
				log.Printf("push.report task %s: TAINT %s: %v", r.Task, ref, err)
				return fail("unavailable")
			}
			if rep["seq"] != nil { // auditd wrote a record: the ref was clean
				n.Add(1)
			}
		}
	}
	if found := slices.Concat(r.Secrets, s.notCanaries(r.Task, agent, r.Shaped)); len(found) > 0 {
		var rules []string
		for _, x := range found {
			if len(rules) < 10 && reRule.MatchString(x) && !slices.Contains(rules, x) {
				rules = append(rules, x)
			}
		}
		msg := fmt.Sprintf("task %s (agent %s) pushed a file with credential patterns (%s) to its repo %s; agentbox audit shows it", r.Task, agent,
			strings.Join(rules, ", "), project)
		log.Printf("ALERT %s", msg)
		if s.denyTask != nil { // one record per task and set of rules a minute, with its count (#395)
			s.denyTask.Alert(strings.Join(slices.Sorted(slices.Values(rules)), " "), map[string]any{"type": "ALERT", "reason": "push_secret",
				"task": r.Task, "rules": rules})
		}
		s.taskAlert(r.Task, "push_secret", "agentbox: credential in a push", msg)
	}
	if r.Commits > 0 {
		if _, err := s.db.Exec(`UPDATE task_registry SET commits=commits+? WHERE task=?`, r.Commits, r.Task); err != nil {
			log.Printf("push.report task %s: its %d commits are not counted: %v", r.Task, r.Commits, err) // the push goes on
		}
	}
	return reply{"ok": true, "tainted": tainted}
}

var reRule = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// notCanaries is the rule of each of shaped whose SHA-256 is that of no canary agent's tasks were given: no row of
// workspace_canaries for task's workspace (#289, #420). A store that can't answer counts none apart, so each alerts.
func (s *server) notCanaries(task, agent string, shaped []git.Shaped) []string {
	if len(shaped) == 0 {
		return nil
	}
	var uid int
	err := s.db.QueryRow(`SELECT uid FROM task_registry WHERE task=?`, task).Scan(&uid)
	var out []string
	for _, m := range shaped {
		known := false
		if err == nil {
			err = s.db.QueryRow(`SELECT EXISTS(SELECT 1 FROM workspace_canaries WHERE workspace=? AND sha256=?)`, accounts.WorkspaceSubject(agent, uid),
				m.SHA256).Scan(&known)
		}
		if !known {
			out = append(out, m.Rule)
		}
	}
	if err != nil {
		log.Printf("push.report task %s: workspace canaries: %v", task, err)
	}
	return out
}

// canaryTaint taints task and its workspace for its canary in op. auditd taints the workspace with the task only while the
// task is its writer, and the task's end takes that away (WRITER_DEL). So once the task has ended, as when auditd was down
// until then, the workspace gets a TAINT of its own, with the source that auditd gives it (#292). The end is read after
// the task's own ACK, so no end falls between the two.
func (s *server) canaryTaint(task, op string) error {
	if err := s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "canary:" + op}); err != nil {
		return err
	}
	var agent string
	var uid int
	err := s.db.QueryRow(`SELECT agent, uid FROM task_registry WHERE task=? AND ended_at IS NOT NULL`, task).Scan(&agent, &uid)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil {
		err = s.audit(map[string]any{"type": "TAINT", "subject": accounts.WorkspaceSubject(agent, uid), "source": "writer:task:" + task})
	}
	return err
}

// canaryHit records a task that tried to send its canary out (#105): the task is tainted (ACKed), an ALERT goes to
// auditd and ntfy. The hook calls it on resolve-git.sock, keys on resolve-keys.sock (op llm, #291) and agentboxd on
// rootd.sock, for a bus or memory op and for the output that a task posts (op task.result, #292); rootd's own gh.*
// binder calls it directly. ok only once the TAINT is ACKed: agentboxd sends a hit it was refused again, and keys
// forgets it, so its next request that carries the canary reports it again. A task's hits after its first ACKed TAINT
// send none, and its ALERTs follow §9's DENY rule, one per op a minute with its count, so a task that repeats a hit
// can't grow the audit log (#395).
func (s *server) canaryHit(task, op string) reply {
	agent, live, _, err := s.taskAgent(task)
	if err != nil {
		log.Printf("canary hit task %s: its row: %v", task, err)
		return fail("unavailable") // not no_task, which ends agentboxd's report
	}
	if agent == "" {
		return fail("no_task")
	}
	if !reRule.MatchString(strings.ReplaceAll(op, ".", "-")) {
		op = "unknown"
	}
	var terr error
	if _, done := s.canaryTainted.Load(task); !done {
		if fault.On("canary-clean") {
			return reply{"ok": true}
		}
		if terr = s.canaryTaint(task, op); terr == nil {
			s.canaryTainted.Store(task, true)
		} else {
			log.Printf("canary hit task %s: TAINT: %v", task, terr)
		}
	}
	what := "tried to send its canary credential out through " + op + "; the request was refused"
	switch op {
	case "llm": // keys only alerts: the model request went on, to the vendor or to the local LLM (#287)
		what = "sent its canary credential in a model request, to an LLM vendor or the local LLM; keys let the request through"
	case "task.result":
		what = "put its canary credential into its output, which agentboxd dropped"
	}
	msg := fmt.Sprintf("task %s (agent %s) %s, and the task is tainted", task, agent, what)
	if terr != nil {
		msg = fmt.Sprintf("task %s (agent %s) %s, but auditd did not record its taint: the task is not tainted yet", task, agent, what)
	}
	log.Printf("ALERT %s", msg)
	c := s.denyTask
	if !live { // a hit that raced the task's stop: its count ends with the hour, as a denial of no live task's does
		c = s.denyHour
	}
	if c != nil {
		c.Alert(op, map[string]any{"type": "ALERT", "reason": "exfil_canary", "task": task, "op": op})
	}
	reason := "exfil_canary" // a hit whose taint auditd didn't record has its own alert, so the next one that taints alerts too
	if terr != nil {
		reason += " untainted"
	}
	if !fault.On("canary-quiet") {
		s.taskAlert(task, reason, "agentbox: canary, task "+task, msg)
	}
	if terr != nil {
		return fail("unavailable")
	}
	return reply{"ok": true}
}
