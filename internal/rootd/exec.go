package rootd

import (
	"fmt"
	"log"
	"regexp"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/ops"
)

// sockGate is rootd.sock: agentboxd's forwarded task ops (§2.1, §5.2), uid agentbox only.
const sockGate = "rootd"

// Effect runs one op after its INTENT is ACKed. outputs takes the op's Out classes in RESULT.
type Effect func(opID string, args map[string]any) (outputs map[string]any, err error)

var (
	taskRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	agentRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// a chain member is an ancestor task id or rootd's provenance: human:<name>, agent:<agent> (§4.2), as the gate checks
	chainRe = regexp.MustCompile(`^([A-Za-z0-9_-]{1,64}|(human|agent):[a-z_][a-z0-9_.-]{0,31})$`)
)

// maxChain is the longest chain rootd derives: the human, the first agent and one agent per hop, at most 4 (§7 Limits).
const maxChain = 6

// deny logs and returns a floor denial (§5.6). rule says why, for the journal only: an agent sees a rule only from
// Cedar (leak rule 5), and a BUSY never names its reason (leak rule 6).
func deny(d ops.Denial, rule string) reply {
	log.Printf("DENY by=floor op=%s code=%s rule=%s id=%s", d.Op, d.Code, rule, d.ID)
	return reply{"ok": false, "denial": d}
}

// floor is the floor's denial of code on op, with no other slot.
func floor(c ops.Code, what, op string) ops.Denial {
	return ops.Deny(c, what, ops.Slots{Op: op, By: "floor"})
}

// auditNACK is a reply from auditd that is not an ACK.
type auditNACK struct{ code, detail string }

func (e *auditNACK) Error() string { return fmt.Sprintf("NACK %s %s", e.code, e.detail) }

// repoCreate is repo.create's effect (Safe, §5.3): agentbox-git makes the task's agent a local bare repo. The agent
// comes from rootd's own registry row, never from the request.
func (s *server) repoCreate(task, claimed string) Effect {
	return func(_ string, args map[string]any) (map[string]any, error) {
		agent, live, _, err := s.taskAgent(task)
		if err != nil || !live || agent != claimed {
			return nil, fmt.Errorf("task %s is not live for agent %s", task, claimed)
		}
		name, _ := args["name"].(string)
		if !git.ValidProject(name) {
			return nil, fmt.Errorf("bad repo name")
		}
		_, err = s.gitOK(map[string]any{"call": "repo.create", "agent": agent, "project": name}, time.Minute)
		return nil, err
	}
}
