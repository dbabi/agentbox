package rootd

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/ops"
)

// ghReadsKey caps each agent's gh.*.read ops per UTC hour (§6.3): every agent shares the box's one GitHub token.
const ghReadsKey = "git.gh_reads_hour"

// ghReadCall is rootd's wait for a read: more than agentbox-git's 45 s for it, less than agentboxd's 60 s forward.
const ghReadCall = 50 * time.Second

// effectDenial is an effect's refusal that the task sees as its own code, not EFFECT_FAILED. detail is for the RESULT
// and the journal only.
type effectDenial struct {
	d      ops.Denial
	detail string
}

func (e *effectDenial) Error() string { return e.d.Code + " " + e.d.What + ": " + e.detail }

// ghReads counts each agent's reads in the current UTC hour, by name and uid: a new agent of a removed agent's name
// starts the hour with none (#480).
// shortcut: in memory, so a rootd restart starts the hour's count again; keep it in rootd.db if that matters.
type ghReads struct {
	mu   sync.Mutex
	hour int64
	n    map[string]int64
}

// ghRead is gh.issue.read and gh.pr.read (§5.3 read, output tainted; §6.3 Reads). Before the INTENT: the task is live
// and the agent comes from rootd's own registry row; the remote is one that agent owns (a missing one and another
// agent's are one NOT_FOUND_OR_NOT_OWNED at receipt + 200 ms); the number; the agent's hourly cap. The INTENT taints
// the caller (auditd raises it in the INTENT's own transaction), and only then does the effect ask agentbox-git.
func (s *server) ghRead(o ops.Op, r request, args map[string]any, receipt time.Time) (Effect, reply) {
	agent, live, _, err := s.taskAgent(r.Task)
	uid, uerr := s.taskUID(r.Task)
	if err != nil || uerr != nil || !live || agent != r.Agent {
		return nil, deny(floor(ops.TaskEnded, "", o.Name), "floor.task")
	}
	rem, ok := s.remote(str(args, "remote"), agent)
	if !ok {
		return nil, floorAt(floorDeny(ops.NotFoundOrNotOwned, "", o.Name, ops.Subject{}, ""), receipt)
	}
	n := num(args, "number")
	if n < 1 || n > 1<<31 {
		return nil, floorDeny(ops.InvalidArgs, "", o.Name, ops.Subject{Pointer: "/number"}, "valid")
	}
	b, err := budgets.Read(s.budgetsPath())
	if err != nil {
		return nil, deny(floor(ops.EffectFailed, "", o.Name), "floor.budgets")
	}
	if limit, next, over := s.reads.take(fmt.Sprint(agent, "#", uid), b.Get(ghReadsKey), time.Now()); over {
		return nil, deny(ops.Deny(ops.CapReached, "gh_reads_hour", ops.Slots{Op: o.Name, By: "floor", Limit: &limit, ResetsAt: &next}), "floor.gh_reads")
	}
	return func(string, map[string]any) (map[string]any, error) {
		rep, err := s.git(map[string]any{"call": "gh.read", "name": o.Name, "agent": agent, "url": rem.URL, "nodeId": rem.NodeID, "number": n}, ghReadCall)
		if err != nil {
			return nil, &effectDenial{ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{Op: o.Name, By: "forwarder"}), trunc(err.Error(), 1024)}
		}
		if rep["ok"] == true {
			out, _ := rep["outputs"].(map[string]any)
			if out == nil {
				return nil, errors.New("agentbox-git: a gh.read reply with no outputs")
			}
			return out, nil
		}
		// GitHub's text goes to the RESULT detail and the journal, never to the task (§6.3)
		detail := trunc(str(rep, "detail")+str(rep, "error"), 1024)
		switch {
		case rep["stale"] != nil:
			return nil, &effectDenial{ops.Deny(ops.Stale, str(rep, "stale"), ops.Slots{Op: o.Name, By: "floor"}), detail}
		case rep["what"] != nil:
			return nil, &effectDenial{ops.Deny(ops.RemoteRejected, str(rep, "what"), ops.Slots{Op: o.Name, By: "floor"}), detail}
		}
		return nil, errors.New("agentbox-git: " + detail)
	}, nil
}

// take counts one read of agent's (<name>#<uid>) against limit in the current UTC hour; over reports the cap, and
// when it resets.
func (g *ghReads) take(agent string, limit int64, now time.Time) (int64, int64, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	h := now.UTC().Truncate(time.Hour)
	if g.n == nil || g.hour != h.UnixMilli() {
		g.hour, g.n = h.UnixMilli(), map[string]int64{}
	}
	if g.n[agent] >= limit {
		return limit, h.Add(time.Hour).UnixMilli(), true
	}
	g.n[agent]++
	return limit, 0, false
}
