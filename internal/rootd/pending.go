package rootd

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"regexp"
	"strings"
	"time"

	"agentbox/internal/git"
)

// The pending ops of the git service (§5.2, §5.3): repo.push, gh.pr.create, gh.pr.comment, gh.issue.comment and
// repo.merge each need a human. rootd binds the op's immutable inputs, stores P and answers NEEDS_SIGNATURE; a human
// approves on rootd-admin.sock; rootd re-checks, writes INTENT, has agentbox-git run the effect once, and writes
// RESULT. After a restart it finds an effect whose INTENT has no RESULT through agentbox-git (the op marker for gh.*,
// the remote ref for repo.push) and never runs it again.
//
// shortcut: an approval is an agentbox-admin peer on rootd-admin.sock, not an SSHSIG over H (#24); no Cedar pass,
// push policy, batch, quote or ask grant yet (#22, #23). The task's own ask budget and the 3 open asks are enforced.
// #303 tracks moving the git service to them.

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
// effective taint is set taints every ref it updates, ACKed by auditd before the hook lets git update them. Credential
// patterns the hook found (gitleaks rules) raise an alert; the push still lands, since the hook refuses only the
// canary, the one sure sign.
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
		for _, ref := range r.Refs {
			if !git.InNamespace(agent, ref) {
				return fail("bad_request")
			}
			if err := s.audit(map[string]any{"type": "TAINT", "subject": git.RefSubject(agent, project, ref), "source": "push:task:" + r.Task}); err != nil {
				log.Printf("push.report task %s: TAINT %s: %v", r.Task, ref, err)
				return fail("unavailable")
			}
		}
	}
	if len(r.Secrets) > 0 {
		var rules []string
		for _, x := range r.Secrets {
			if len(rules) < 10 && reRule.MatchString(x) {
				rules = append(rules, x)
			}
		}
		msg := fmt.Sprintf("task %s (agent %s) pushed a file with credential patterns (%s) to its repo %s; agentbox audit shows it", r.Task, agent,
			strings.Join(rules, ", "), project)
		log.Printf("ALERT %s", msg)
		go s.audit(map[string]any{"type": "ALERT", "reason": "push_secret", "task": r.Task, "rules": rules})
		s.taskAlert(r.Task, "push_secret", "agentbox: credential in a push", msg)
	}
	return reply{"ok": true, "tainted": tainted}
}

var reRule = regexp.MustCompile(`^[a-z0-9-]{1,40}$`)

// canaryHit records a task that tried to send its canary out (#105): the task is tainted (ACKed), an ALERT goes to
// auditd and ntfy. The hook calls it on resolve-git.sock and keys on resolve-keys.sock (op llm, #291); rootd's own gh.*
// binder calls it directly. ok only once the TAINT is ACKed: keys forgets a hit it was refused, so its next request
// that carries the canary reports it again.
func (s *server) canaryHit(task, op string) reply {
	agent, _, _, err := s.taskAgent(task)
	if err != nil || agent == "" {
		return fail("no_task")
	}
	if !reRule.MatchString(strings.ReplaceAll(op, ".", "-")) {
		op = "unknown"
	}
	terr := s.audit(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "canary:" + op})
	if terr != nil {
		log.Printf("canary hit task %s: TAINT: %v", task, terr)
	}
	what := "tried to send its canary credential out through " + op + "; the request was refused"
	if op == "llm" { // keys only alerts: the model request went on to the vendor
		what = "sent its canary credential to the LLM vendor in a model request; keys let the request through"
	}
	msg := fmt.Sprintf("task %s (agent %s) %s, and the task is tainted", task, agent, what)
	if terr != nil {
		msg = fmt.Sprintf("task %s (agent %s) %s, but auditd did not record its taint: the task is not tainted yet", task, agent, what)
	}
	log.Printf("ALERT %s", msg)
	go s.audit(map[string]any{"type": "ALERT", "reason": "exfil_canary", "task": task, "op": op})
	reason := "exfil_canary" // a hit whose taint auditd didn't record has its own alert, so the next one that taints alerts too
	if terr != nil {
		reason += " untainted"
	}
	s.taskAlert(task, reason, "agentbox: canary, task "+task, msg)
	if terr != nil {
		return fail("unavailable")
	}
	return reply{"ok": true}
}
