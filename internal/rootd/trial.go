package rootd

import (
	"context"
	"log"
	"slices"
	"strings"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
)

// An update of agentbox in place (#1167; ARCHITECTURE.md §3.2) starts the new release on trial, in a generation of its own,
// and the databases that it finds are the older release's. If the trial fails, the older release runs again with its data from before, and
// whatever was done in between is gone without a word. So until the commit rootd takes nothing new, and its own work
// that the older release could not take back waits.

// inTrial are the operations that rootd answers in a trial, by socket: what health and the commit ask, what another service
// asks at its start, and what only reads. audit-seal and the brokers' resolve sockets answer all of theirs: those services
// and the apps need them.
var inTrial = map[string][]string{
	sockGate: {"task.list_live", "task.stop"},
	sockAdmin: {"os.healthy", "os.settled", "quota.check", "phone.status", "maint.run", "task.stop",
		"status", "os.status", "agent.list", "task.list", "task.show", "task.result", "task.output", "pending.list", "pending.get",
		"snapshot.list", "budget.show", opShow, "remote.list", "audit.who", "memory.list", "memory.get", "memory.bound", "apps.list",
		"apps.base.list", "approver.list", "passkey.list", "policy.check", "attach.status", "egress.list"},
}

// trialRelease is the release that an update has on trial in this boot, "" for none: pending.json names it, and the committed
// file names another generation. pending.json is read first, as a commit removes it last.
func (b *osBox) trialRelease() (string, error) {
	p, err := b.pending()
	if err != nil || p == nil || p.Release == "" {
		return "", err
	}
	gen, k, err := booted()
	if err != nil || gens.Entry(gen, k) != p.Entry {
		return "", err
	}
	c, err := committedEntry()
	if c == p.Entry {
		return "", err
	}
	return p.Release, err
}

// trial says whether this release is on trial. A trial begins before rootd starts, so once there is none, nothing is read any
// more. What can't be read counts as one: there is a trial then, and it may be an update's.
func (s *server) trial() bool {
	if s.kept.Load() {
		return false
	}
	rel, err := s.box().trialRelease()
	if err != nil {
		log.Printf("an update's trial: %v: rootd takes nothing new until that can be read", err)
		return true
	}
	if rel == "" {
		s.kept.Store(true)
	}
	return rel != ""
}

// untilKept waits until no update is on trial. It says false if ctx ended first.
func (s *server) untilKept(ctx context.Context) bool {
	for s.trial() {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(keptPoll):
		}
	}
	return true
}

var keptPoll = 5 * time.Second // a var: tests shorten it

// closed is the refusal of request r on sock in a trial, nil if rootd answers it.
func (s *server) closed(sock string, r request) reply {
	if sock == sockSeal || strings.HasPrefix(sock, "resolve-") || slices.Contains(inTrial[sock], r.Op) || !s.trial() {
		return nil
	}
	return notYet(sock, r, "trial", "agentbox "+s.cfg.Version+" is on trial after the update, and takes nothing new until it is kept: try again in two minutes")
}

// notYet refuses a gate, admin or approve request that rootd can take later: nothing ran. A task op gets BUSY, a typed denial
// that agentboxd relays and that never names its reason (§5.6), and approve.sock a fixed word.
func notYet(sock string, r request, reason, msg string) reply {
	if sock == sockApprove {
		return fail("refused")
	}
	if sock == sockGate && r.Op == "task.op" {
		rep := deny(floor(ops.Busy, "", r.Name), "floor."+reason)
		rep["reason"] = reason
		return rep
	}
	return reply{"ok": false, "reason": reason, "error": msg}
}
