package rootd

import (
	"fmt"
	"log"
	"regexp"

	"agentbox/internal/ops"
)

// sockGate is rootd.sock: agentboxd's forwarded task ops (§2.1, §5.2), uid agentbox only.
const sockGate = "rootd"

// Effect runs one op after its INTENT is ACKed. outputs takes the op's Out classes in RESULT.
type Effect func(opID string, args map[string]any) (outputs map[string]any, err error)

var agentRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// deny logs and returns a floor denial (§5.6). rule says why, for the journal only: an agent sees a rule only from
// Cedar (leak rule 5), and a BUSY never names its reason (leak rule 6).
func deny(d ops.Denial, rule string) reply { return denyOp(d.Op, d, rule) }

// denyOp is deny of op, which the journal line names also when d's op slot is empty: the slot holds only Cedar actions,
// and an admin op such as task.new or agent.remove is none (#512).
func denyOp(op string, d ops.Denial, rule string) reply {
	log.Printf("DENY by=floor op=%s code=%s rule=%s id=%s", op, d.Code, rule, d.ID)
	return reply{"ok": false, "denial": d}
}

// denyBecause is deny with the true reason in detail, for the denial's DENY record only (§9): taskOp takes it out of the
// reply before agentboxd sees it.
func denyBecause(d ops.Denial, rule, detail string) reply {
	rep := deny(d, rule)
	rep["detail"] = detail
	return rep
}

// floor is the floor's denial of code on op, with no other slot.
func floor(c ops.Code, what, op string) ops.Denial {
	return ops.Deny(c, what, ops.Slots{Op: op, By: "floor"})
}

// auditNACK is a reply from auditd that is not an ACK. A STALE one names the current epoch of each subject that moved.
type auditNACK struct {
	code, detail string
	moved        map[string]int64
}

func (e *auditNACK) Error() string { return fmt.Sprintf("NACK %s %s", e.code, e.detail) }
