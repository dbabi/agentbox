package gate

import (
	"context"
	"errors"
	"log"
	"strings"
	"time"

	"agentbox/internal/decide"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// decide at the gate (ARCHITECTURE.md §5.5, Appendix D; #31): after Cedar's first pass, a side-effect op of a clean
// task goes to rootd with resolveOnly, then to decide, and a risk of 4 or more prices it again with riskEscalated; the
// stricter outcome stands, and the label goes to rootd beside it, outside P and H. Of the ops that agentboxd runs itself
// decide sees only memory.write, with no resolveOnly and no label (own.go, #292).

// decideWait is how long after the gate's receipt decide may take, its turn's wait included: the op then reaches
// rootd with room left before its reply's 2 s floor, which counts from the gate's receipt (receivedAt).
var decideWait = 1500 * time.Millisecond

// resolvedReply is rootd's one reply to a resolveOnly request whose item resolves.
const resolvedReply = `{"ok":true,"resolveOnly":true}`

// decides reports whether the gate asks decide about op o (§5.5, #31): a side-effect op but ask.batch, of a task whose
// effective taint, as Cedar's context read it, is clear, whose first Cedar pass d is not Deny. A tainted task's text
// never reaches the shared instance (§10), and it asks anyway (§5.3). Quotes and batch members are priced with no
// decide (priceItems), and rootd's re-pends and recovery never call it.
func (s *Server) decides(o ops.Op, sn snapshot, d policy.Decision) bool {
	return s.Risk != nil && o.Group == ops.GSideEffect && o.Name != "ask.batch" && !sn.view.tainted && d.Outcome != policy.Deny
}

// risk is decide's verdict on op o with args of task t, by receipt + decideWait, logged with its time. With decide off
// (no socket, or a box that is too slow, #983) nothing escalates and no label goes; any other failure is risk 5 with no
// label.
func (s *Server) risk(t *task, o ops.Op, args map[string]any, receipt time.Time) decide.Verdict {
	t0 := time.Now()
	v, err := s.Risk(decide.WithAgent(context.Background(), t.agent), o.Name, args, receipt.Add(decideWait))
	ms := time.Since(t0).Milliseconds()
	switch {
	case errors.Is(err, decide.ErrOff):
		log.Printf("decide task=%s agent=%s op=%s %s, so no risk and no label", t.id, t.agent, o.Name, strings.TrimPrefix(err.Error(), "decide is "))
		return decide.Verdict{}
	case err != nil:
		log.Printf("decide task=%s agent=%s op=%s risk=5 label=none ms=%d failed: %v", t.id, t.agent, o.Name, ms, err)
		return decide.Verdict{Risk: 5}
	}
	log.Printf("decide task=%s agent=%s op=%s risk=%d label=%s p=%.2f ms=%d", t.id, t.agent, o.Name, v.Risk, v.Label, v.P, ms)
	return v
}
