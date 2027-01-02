package rootd

import (
	"cmp"
	"errors"
	"log"
	"strconv"
	"sync"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/cas"
)

// The content store's rootd half (ARCHITECTURE.md §5.2 Binding admission and CAS cleanup, #738): a binder's
// admission, the floor's denial of a refusal, the cas_full alert, and the store's collect and sweep.

// admitCAS is a binder's binding admission (§5.2), before it reads or writes anything for the binding: its ticket, which
// bindOp hands to the row the floor inserts and floorOp closes on every exit, or the refusal as the floor's denial,
// whose DENY record taskOp writes with its what, limit and reason. A quote admits nothing (§5.2 Quotes): admission can
// only refuse, so it counts as passed, and the quote is not exact. A box with no store refuses every CAS binding.
func (s *server) admitCAS(c *bindCtx, op string, kind cas.Kind, n int64) (*cas.Ticket, reply) {
	if c.skipped("refuse") {
		return nil, nil
	}
	if s.cas == nil {
		return nil, deny(floor(ops.EffectFailed, "", op), "floor.cas_none")
	}
	if c.ticket != nil {
		return nil, deny(floor(ops.EffectFailed, "", op), "floor.cas_twice") // a binder bug: one binding, one ticket
	}
	// the slot is the agent's by name and N: a name comes back after agent.remove, N never does, so a new agent of an
	// old name never waits on a removed one's indeterminate row (#363). A human's binding has no agent, and takes none
	slot := ""
	if c.row.agent != "" {
		a, err := accounts.Lookup(s.db, c.row.agent)
		if err != nil {
			log.Printf("%s: admission: agent %s: %v", op, c.row.agent, err)
			return nil, deny(floor(ops.EffectFailed, "", op), "floor.cas_agent")
		}
		slot = a.Name + "#" + strconv.Itoa(a.N)
	}
	s.expireAt(s.clock().UnixMilli()) // an ask past its window holds no slot, though the 30 s tick hasn't moved it yet
	t, err := s.cas.Admit(c.id, slot, kind, n)
	if err != nil {
		return nil, casRefusal(op, err)
	}
	c.ticket = t
	return t, nil
}

// casRefusal is an admission's refusal as the floor's denial (§5.2, §5.6): ADMISSION_REJECTED{what} with its limit,
// or BUSY, which names no reason to the agent. The reason, and a BUSY's limit, go in the DENY record only (denyAudit
// takes them out of the reply). A human's binder, with no task op, writes its record itself (humanRefused).
func casRefusal(op string, err error) reply {
	var r *cas.Refusal
	if !errors.As(err, &r) {
		log.Printf("%s: admission: %v", op, err)
		return deny(floor(ops.EffectFailed, "", op), "floor.cas")
	}
	if r.What != "" {
		lim := r.Limit
		return denyBecause(ops.Deny(ops.AdmissionRejected, r.What, ops.Slots{Op: op, By: "floor", Limit: &lim}), "floor.cas_admission", r.Why)
	}
	rep := denyBecause(floor(ops.Busy, "", op), "floor.cas_admission", r.Why)
	if r.Limit > 0 {
		rep["limit"] = r.Limit
	}
	return rep
}

// humanRefused writes the DENY record of a refusal by a human's binder, which no task op writes for one, with agent the
// agent the op affects or "". It returns the denial and its whole reason, for the admin's answer.
func (s *server) humanRefused(agent string, rep reply) (ops.Denial, string) {
	d, _ := rep["denial"].(ops.Denial)
	if n, ok := rep["limit"].(int64); ok {
		d.Limit = &n
	}
	s.denyRecord(d, "", agent, str(rep, "detail"))
	return d, cmp.Or(str(rep, "detail"), "rootd's journal says why")
}

// casFullEvery is how often a full store alerts: one ALERT cas_full and one ntfy alert an hour at most.
const casFullEvery = time.Hour

// casAlert is when the last cas_full alert went out, in memory: a rootd restart may send one more.
type casAlert struct {
	mu   sync.Mutex
	last time.Time
}

// casFull is the store's Full: a binding refused at the store's limit (§11 "CAS quota full"). It sends ALERT cas_full
// to auditd and one ntfy alert, at most once an hour, off the caller's goroutine: the store calls it with no
// transaction open, and the alert outbox writes rootd.db.
func (s *server) casFull() {
	s.casAlert.mu.Lock()
	defer s.casAlert.mu.Unlock()
	now := s.clock()
	if !s.casAlert.last.IsZero() && now.Sub(s.casAlert.last) < casFullEvery {
		return
	}
	s.casAlert.last = now
	log.Printf("ALERT cas_full: the content store is at its limit; new bindings are refused BUSY")
	go func() {
		if s.audit != nil {
			if err := s.audit(map[string]any{"type": "ALERT", "reason": "cas_full"}); err != nil {
				log.Printf("ALERT cas_full not audited: %v", err)
			}
		}
		if s.cfg.Alert != nil {
			if err := s.cfg.Alert("agentbox: content store full",
				"New bindings of app deploys, file writes and OS plans are refused BUSY until the store frees space. Raise cas.max_bytes with agentbox budget set, or wait for pending asks to end."); err != nil {
				log.Printf("alert not queued: %v", err)
			}
		}
	}()
}

// collectCAS is the store's Collect after each expiry tick (§5.2 CAS cleanup), one at a time.
func (s *server) collectCAS() {
	if s.cas == nil || s.trial() || !s.casMu.TryLock() {
		return
	}
	defer s.casMu.Unlock()
	if n, err := s.cas.Collect(); err != nil {
		log.Printf("cas collect: %s", trunc(escaped(err.Error()), 1024))
	} else if n > 0 {
		log.Printf("cas collect: deleted %d objects no holder keeps", n)
	}
}

// sweepCAS is the store's Sweep: before rootd listens and on the hourly sweep timer.
func (s *server) sweepCAS() {
	if s.cas == nil || s.trial() {
		return
	}
	s.casMu.Lock()
	defer s.casMu.Unlock()
	if err := s.cas.Sweep(); err != nil {
		log.Printf("cas sweep: %s", trunc(escaped(err.Error()), 1024))
	}
}
