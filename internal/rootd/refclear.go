package rootd

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"syscall"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/ops"
)

// The clear of a branch (#959; ARCHITECTURE.md §7 Ref clears). Its review (refreview.go) made one pending taint.clear that names the
// branch's commit. Once an approver's SSH key signed that row, agentbox-git holds the branch, so no push or merge of its repo runs
// until the row is final. auditd clears the taint at the RESULT, and then agentbox-git counts the commits as reviewed. The agent's tasks
// go on meanwhile. Only their pushes to that repo wait and, while git.AgentSpools of these do, the agent's other pushes too.

// holdTime is how long rootd waits for each answer of agentbox-git to a clear: a push that runs when rootd asks for the hold ends first.
// The hold is good for a RESULT as long after its answer, and agentbox-git ends it after twice that. A var: tests shorten it.
var holdTime = time.Minute

// refClear is what the P of a branch's clear binds: the branch, its commit, and the epoch of the taint that the human saw.
type refClear struct {
	branch
	oid   string
	epoch int64
}

// refClearOf reads p as what the review of a branch makes.
func refClearOf(p pendingP) (refClear, bool) {
	subject, oid, epoch, ok := reviewedOf(p)
	b, is := branchOf(subject)
	return refClear{b, oid, epoch}, ok && is && b.agent == p.Agent && git.ValidOID(oid)
}

// refHold is a branch that agentbox-git holds: as long as this connection is open, but at most 2 minutes.
type refHold struct {
	*gitReader
	at   time.Time // of the answer
	kept bool      // it outlives the row's execution
}

// ask is gitReader's, with holdTime for the answer.
func (h *refHold) ask(req map[string]any) (map[string]any, error) {
	h.c.SetDeadline(time.Now().Add(holdTime))
	return h.gitReader.ask(req, maxReply)
}

// open is whether the branch is held for sure: agentbox-git hangs up at the end of a hold, and says nothing before that.
func (h *refHold) open() bool {
	raw, err := h.c.(syscall.Conn).SyscallConn()
	if err != nil {
		return false
	}
	var got error
	err = raw.Control(func(fd uintptr) {
		_, _, got = syscall.Recvfrom(int(fd), make([]byte, 1), syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
	})
	return err == nil && got == syscall.EAGAIN && time.Since(h.at) < holdTime
}

func (h *refHold) end() {
	if !h.kept {
		h.close()
	}
}

// keep leaves the branch held after a RESULT that auditd gave no answer to, since auditd may still take it.
func (h *refHold) keep() {
	h.kept = true
	time.AfterFunc(2*holdTime, h.close)
}

// holdRef has agentbox-git hold the branch of row id, which is r, before the re-checks. Without that the row ends here.
func (s *server) holdRef(id string, r refClear) (*refHold, reply) {
	g, err := openGit(context.Background())
	if err == nil {
		h := &refHold{gitReader: g}
		if _, err = h.ask(map[string]any{"call": "ref.hold", "agent": r.agent, "project": r.project, "ref": r.ref, "oid": r.oid}); err == nil {
			h.at = time.Now()
			log.Printf("pending %s: agentbox-git holds %s at %s", id, r.subject, r.oid)
			return h, nil
		}
		h.end()
	}
	d, why := ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: clearOp, By: "forwarder"}), "agentbox-git: "+escaped(masked(err.Error()))
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		d, why = floor(ops.Busy, "", clearOp), fmt.Sprintf("a push or a merge of the repo still ran after %v", holdTime)
	case err.Error() == "ref_moved":
		d, why = ops.Deny(ops.Stale, "ref_moved", ops.Slots{Op: clearOp, By: "floor"}), "the branch moved after the review, or is gone"
	}
	return nil, s.refusal(id, d, why+": run agentbox taint review "+r.subject+" again")
}

// effect has nothing to do: what clears the branch is the RESULT. That goes to auditd only while no push can move the branch.
func (r refClear) effect(id string, h *refHold) effectOut {
	if h.open() {
		return effectOut{}
	}
	err := fmt.Errorf("agentbox-git doesn't hold the branch any more, %v after its answer", time.Since(h.at).Round(time.Second))
	log.Printf("pending %s: %v", id, err)
	return effectOut{d: floor(ops.EffectFailed, "", clearOp), detail: err.Error(), err: err}
}

// refSettled ends row id, the clear r that auditd has applied, once agentbox-git counts the commits as reviewed. h is the hold, or nil after
// a crash or a lost answer. Without agentbox-git's word the row stays executing, and the sweep asks again: a row that said executed would
// leave pushes and merges of the reviewed commits tainted for good.
func (s *server) refSettled(id string, r refClear, h *refHold) reply {
	var rep map[string]any
	var err error
	if h != nil {
		rep, err = h.ask(map[string]any{"cleared": true})
	} else {
		rep, err = s.gitOK(map[string]any{"call": "ref.cleared", "agent": r.agent, "project": r.project, "oid": r.oid}, 2*holdTime) // the time its git has
	}
	if err != nil {
		why := escaped(masked(err.Error()))
		log.Printf("pending %s: %s is clean, but agentbox-git doesn't count its commits as reviewed yet: %s", id, r.subject, why)
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "agentbox-git: " + why}
	}
	s.finish(id, "executed", "", nil)
	log.Printf("pending %s: executed: %s is clean at %s, and %v of its commits count as reviewed now", id, r.subject, r.oid, rep["commits"])
	return reply{"ok": true, "id": id, "state": "executed"}
}
