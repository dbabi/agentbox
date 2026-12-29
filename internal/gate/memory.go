package gate

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/bus"
	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
)

// Shared memory (ARCHITECTURE.md §8, #34): what memory.write, memory.read and memory.forget do of their own on the path of
// own.go. The facts are in memory.db (internal/memory). A new fact that isn't active waits in quarantine until a human
// releases it, and no read finds it there. That asks nobody and alerts nobody.

func init() {
	own["memory.write"], lookups["memory.write"] = writeFact, findRoom
	own["memory.read"], lookups["memory.read"] = readFacts, findScope
	own["memory.forget"], lookups["memory.forget"] = forgetFact, findFact
}

// fileMax is where memory.db is full for a write; tests lower it.
var fileMax int64 = bus.TextMax

// UseMemory has s keep facts in m, which is memory.db. A file that can't be opened stops only the ops on memory, each of
// which tries again.
func (s *Server) UseMemory(m *memory.Store) {
	s.memory, s.FactOf = m, m.OfOp
	s.parts = append(s.parts, storePart{
		retire: func(agent string, n int) error {
			return s.whenSettled(func() error { return m.Retire(agent, executor(agent, uint32(accounts.UIDBase+n))) })
		},
		sweep: func(now time.Time) error {
			if fault.On("sweep-none") {
				return nil
			}
			epochs, err := s.endBindings(false, "", now) // without auditd's answer for a workspace no fact that is bound to it goes
			return errors.Join(err, s.whenSettled(func() error { return m.Sweep(now, epochs) }), s.endPurges())
		},
	})
}

// whenSettled runs remove once nothing else changes facts. A fact says whether the last op on it wrote, so none goes before that op's row
// in state.db says the same.
func (s *Server) whenSettled(remove func() error) error {
	ctx, cancel := context.WithTimeout(context.Background(), factWait)
	defer cancel()
	unlock, err := s.lockFacts(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.settleFacts(); err != nil {
		return err
	}
	return remove()
}

// ownScope is the scope of t's agent, as a task names it.
func ownScope(t *task) string { return "agent/" + t.agent }

// storedScope is scope as memory.db has it. t's own has the agent's number, so an agent finds no fact of a removed one that
// had its name. Another agent's has none: that would need to know whether the agent exists, and the answer would show it.
func storedScope(t *task, scope string) string {
	if scope == ownScope(t) {
		return "agent/" + executor(t.agent, t.uid)
	}
	return scope
}

// unnumbered is an agent or its scope as a task sees it.
func unnumbered(s string) string {
	s, _, _ = strings.Cut(s, "#")
	return s
}

// firstAgent is the first agent in t's chain: t's own, unless another agent's task sent it.
func firstAgent(t *task) string {
	for _, m := range t.chain {
		if name, ok := strings.CutPrefix(m, "agent:"); ok {
			return name
		}
	}
	return t.agent
}

// factReader is what t may read beside the scope, by its taint view v.
func factReader(t *task, v taintView) memory.Reader {
	return memory.Reader{Agent: executor(t.agent, t.uid), Now: time.Now, Workspace: v.bound.Subject, Tainted: v.bound.Tainted, Epoch: v.bound.Epoch}
}

// mayBind reports whether one more fact may be bound to w, by the number that is now (§8): used counts those of this epoch, and
// auditd's time since when w is tainted counts, not the time of the first fact. A budgets.toml that can't be read says no, and then
// writeFact refuses the write.
func (s *Server) mayBind(used memory.Used, w ops.TaintRow) bool {
	if fault.On("write-unbound") {
		return false
	}
	if fault.On("cap-none") {
		used.Bound = 0
	}
	if fault.On("cap-stale") {
		w.Since = time.Now().UnixMilli()
	}
	b, err := budgets.Read(cmp.Or(s.Budgets, budgets.Path))
	return err == nil && used.Bound < b.Get("memory.bound_max_per_epoch") && w.Since > 0 && time.Now().UnixMilli()-w.Since <= b.Get("memory.bound_stale_ms")
}

// endBinding puts the facts that are bound to an epoch of the workspace of t's agent into quarantine once the epoch has ended,
// by view v. A read leaves them out anyway, so an error is only logged, and the next operation tries again.
func (s *Server) endBinding(t *task, v taintView) {
	epoch, ok := v.epochs[workspaceOf(t)]
	if !ok {
		return
	}
	if err := s.memory.End(workspaceOf(t), epoch, time.Now()); err != nil {
		log.Printf("task %s: the facts of older epochs of its workspace stay active until the next operation: %v", t.id, err)
	}
}

// endBindings does the same for each workspace that a fact is bound to. For a person (active) that is an active fact, or with an id
// that fact alone. It asks auditd for the epoch of each workspace, which it returns. The first answer that fails ends it, and so the
// wait for an auditd that is down. For a person it also ends once it has taken factWait: rootd waits a minute for the list.
func (s *Server) endBindings(active bool, id string, now time.Time) (epochs map[string]int64, err error) {
	workspaces, err := s.memory.Workspaces(active, id)
	if err != nil {
		return nil, err
	}
	epochs = map[string]int64{}
	start := time.Now()
	for _, w := range workspaces {
		if active && time.Since(start) > factWait {
			return epochs, fmt.Errorf("the facts bound to %s and to those after it stay as they are: those before took over %v", w, factWait)
		}
		row, err := s.taintRow(w)
		if err != nil {
			return epochs, fmt.Errorf("the facts bound to %s and to those after it stay as they are: %w", w, err)
		}
		if err := s.memory.End(w, row.Epoch, now); err != nil {
			return epochs, err
		}
		epochs[w] = row.Epoch
	}
	return epochs, nil
}

// taintRow asks auditd for the taint of subject, which no task asks for.
func (s *Server) taintRow(subject string) (ops.TaintRow, error) {
	line, err := []byte(nil), errors.New("no way to ask")
	if s.TaintSubject != nil {
		line, err = s.TaintSubject(subject)
	}
	var rep struct {
		OK      bool          `json:"ok"`
		Subject *ops.TaintRow `json:"subject"`
	}
	if err != nil || json.Unmarshal(line, &rep) != nil || !rep.OK || rep.Subject == nil || rep.Subject.Subject != subject {
		return ops.TaintRow{}, fmt.Errorf("taint.subject: %v %.200s", err, bytes.TrimSpace(line))
	}
	return *rep.Subject, nil
}

// scopeOp is the op on memory whose resource is the scope that its args name.
func scopeOp(op, scope string, t *task) (policy.Resource, error) {
	rs, err := policy.ResourcesFor(op, map[string]any{"scope": scope}, t.agent, t.skills)
	if err != nil {
		return policy.Resource{}, err
	}
	return rs[0], nil
}

// findRoom is memory.write's lookup: its scope, and what the limits count so far. A quote may leave the scope out, which is
// the task's own then.
func findRoom(s *Server, t *task, args map[string]any, v taintView) (policy.Resource, *policy.Delegation, any, error) {
	scope, ok := args["scope"].(string)
	if !ok {
		scope = ownScope(t)
	}
	used, err := s.memory.Used(executor(t.agent, t.uid), firstAgent(t), t.id, v.bound.Subject, v.bound.Epoch)
	r, rerr := scopeOp("memory.write", scope, t)
	return r, nil, used, errors.Join(err, rerr)
}

// findScope is memory.read's lookup, its scope alone: Cedar refuses another agent's before anything is read.
func findScope(_ *Server, t *task, args map[string]any, _ taintView) (policy.Resource, *policy.Delegation, any, error) {
	scope, _ := args["scope"].(string)
	r, err := scopeOp("memory.read", scope, t)
	return r, nil, nil, err
}

// noFact is what Cedar gets for a fact that is missing: a scope of no owner.
var noFact = policy.Resource{Type: "MemoryScope", Attrs: map[string]any{"kind": "agent"}}

// findFact is memory.forget's lookup: the fact, if the task could read it now, also where only raise would give it (find has
// policy's part of that). One that it couldn't read is missing, as one that isn't there. A quote may leave the id out, for a
// fact in the task's own scope.
func findFact(s *Server, t *task, args map[string]any, v taintView) (policy.Resource, *policy.Delegation, any, error) {
	scope, id := ownScope(t), args["factId"]
	switch {
	case id == nil:
		r, err := scopeOp("memory.write", scope, t)
		return r, nil, nil, err
	case v.epochs == nil: // each forget is refused then (fate), and what policy says of a fact's scope would show that it is there
		return noFact, nil, nil, nil
	}
	f, err := s.memory.Find(id.(string), storedScope(t, scope), factReader(t, v))
	if f == nil {
		return noFact, nil, nil, err
	}
	r, err := scopeOp("memory.write", unnumbered(f.Scope), t)
	return r, nil, f, err
}

// find is what the lookup of o finds for t. A fact in a scope that policy lets t read nothing of is missing too, or a forget
// and its quote would show that it is there. Policy says so by sn, as it would for a memory.read in this request's place.
func (s *Server) find(t *task, o ops.Op, args map[string]any, sn snapshot) (policy.Resource, *policy.Delegation, any, error) {
	r, del, item, err := lookups[o.Name](s, t, args, sn.view)
	if _, ok := item.(*memory.Fact); ok { // r is its scope
		read, _ := ops.Lookup("memory.read")
		if s.authorize(t, read, sn, []policy.Resource{r}, nil, false, slices.Contains(s.RiskOps, read.Name)).Outcome != policy.Run {
			return noFact, nil, nil, err
		}
	}
	return r, del, item, err
}

// fate is how a write or a forget ends, in the words of a quote: run, quarantine and why, or deny and its code.
type fate struct {
	cost, reason string
	denial       ops.Denial // what the task gets for a deny
}

// fate says how c ends, by what the lookup found, the task's taint and Cedar's decision. The handler and ask.quote both ask
// it, so a quote is what the op then costs. l is nil in a quote, which must not show the limits that count for the agent
// (D-G3).
func (c *ownCall) fate(l *memory.Limits) fate {
	deny := func(code ops.Code, what string, s ops.Slots) fate {
		s.Op = c.o.Name
		return fate{"deny", code.String(), ops.Deny(code, what, s)}
	}
	full := func(f *memory.Cap) fate { return deny(ops.CapReached, f.What, ops.Slots{By: "gate", Limit: &f.Limit}) }
	if c.cedar.Outcome == policy.Deny { // in a quote, or writeFact's second decision: runOwn answers the first before the handler
		return deny(c.cedar.Code, c.cedar.What, ops.Slots{By: "cedar", Rule: c.cedar.Rule})
	}
	if c.o.Name == "memory.forget" {
		_, named := c.args["factId"]
		switch {
		case c.view.epochs == nil: // for each id, or the answer would show which are there
			return deny(ops.AuditUnavailable, "", ops.Slots{By: "gate"})
		case named && c.item == nil && fault.On("forget-tells") && c.s.has(c.args["factId"]):
			return deny(ops.DeniedPolicy, "", ops.Slots{By: "cedar", Rule: "cedar.custom"})
		case named && c.item == nil:
			return deny(ops.NotFoundOrNotOwned, "", ops.Slots{By: "gate"})
		case c.cedar.Outcome != policy.Run && !fault.On("forget-any"): // an ask that nobody could answer
			return deny(ops.DeniedPolicy, "", ops.Slots{By: "cedar", Rule: "cedar.custom"})
		}
		return fate{cost: "run"}
	}
	title, _ := c.args["title"].(string)
	body, _ := c.args["body"].(string)
	used, _ := c.item.(memory.Used)
	if len(body) > ops.MaxBody {
		return full(&memory.Cap{What: "body_bytes", Limit: ops.MaxBody})
	}
	if f := used.Cap(len(title)+len(body), l); f != nil {
		return full(f)
	}
	scope, named := c.args["scope"].(string)
	switch {
	case named && !strings.HasPrefix(scope, "agent/") && fault.On("write-shared"):
		return fate{cost: "run"}
	case named && !strings.HasPrefix(scope, "agent/"):
		return fate{cost: "quarantine", reason: "shared_scope"}
	case named && scope != ownScope(c.t) || c.view.tainted && !c.bound || c.cedar.Outcome != policy.Run:
		return fate{cost: "quarantine", reason: "tainted"} // each in the words of ops.SubmitCost
	}
	return fate{cost: "run"}
}

// has is for a fault run: the fact is there, whoever may read it.
func (s *Server) has(id any) bool {
	_, err := s.memory.Get(id.(string))
	return err == nil
}

// writeFact is memory.write. The fact is active only if its fate is run and auditd took the INTENT at the epochs of the
// view. It counts as clean only if the view is and auditd took the INTENT: with no answer, a taint may have come between.
// An active fact of a tainted task is bound to its workspace (§8). The INTENT of such a one names that workspace alone, and
// auditd checks it once more. Without an ACK, or if another task has taken the last place for one since the lookup, the fact is
// a tainted one without a binding. Cedar hasn't decided on that yet, so it does now, and at best the fact waits.
func writeFact(c *ownCall) (any, *ops.Denial) {
	b, err := budgets.Read(cmp.Or(c.s.Budgets, budgets.Path))
	if err != nil {
		return nil, c.noStore("isn't stored", err)
	}
	limits := memory.Limits{Rows: b.Get("memory.agent_max_rows"), Bytes: b.Get("memory.agent_max_bytes"), File: fileMax, Bound: b.Get("memory.bound_max_per_epoch")}
	f := c.fate(&limits)
	if f.cost == "deny" { // before an INTENT
		return nil, &f.denial
	}
	days := int64(ops.DefaultTTLDays)
	if n, ok := c.args["ttlDays"].(json.Number); ok {
		days, _ = n.Int64()
	}
	now := time.Now()
	created, expires := now.UnixMilli(), now.Add(time.Duration(days)*24*time.Hour).UnixMilli()
	if !ops.KindTime.Valid(created) || !ops.KindTime.Valid(expires) { // else each read that finds the fact would fail its check
		return nil, c.noStore("isn't stored", fmt.Errorf("the clock says %v", now))
	}
	c.nameBinding(f)
	out, den := effect(c, c.args, func(opID string, acked bool) (map[string]any, *ops.Denial, error) {
		fact := memory.Fact{ID: ids.New(ids.Fact), Scope: storedScope(c.t, c.args["scope"].(string)),
			Author: executor(c.t.agent, c.t.uid), First: firstAgent(c.t), Expires: expires, Title: c.args["title"].(string), Body: c.args["body"].(string),
			Created: created, Changed: created, Meta: memory.Meta{Task: c.t.id, Trace: c.t.trace, Chain: c.t.chain, OpID: opID}}
		put := func() (*memory.Cap, error) { // the fact as c and f now have it
			fact.State, fact.Tainted, fact.BoundTo, fact.BoundEpoch = memory.Quarantined, c.view.tainted, "", 0
			if fault.On("write-clean") && f.cost != "run" {
				fact.Tainted = false
			}
			if f.cost == "run" {
				if !strings.HasPrefix(fact.Scope, "agent/") { // write-shared
					fact.ApprovedBy = "nobody"
				}
				if fact.State = memory.Active; c.bound {
					fact.BoundTo, fact.BoundEpoch = c.view.bound.Subject, c.view.bound.Epoch
				}
			}
			return c.s.memory.Put(fact, limits)
		}
		var full *memory.Cap
		err := memory.ErrNoPlace // without an ACK the fact has none either
		if acked {
			full, err = put()
		}
		if errors.Is(err, memory.ErrNoPlace) {
			c.view.tainted, c.bound, c.cedar = true, false, c.unbound()
			if f = c.fate(&limits); f.cost == "deny" {
				return nil, &f.denial, nil
			}
			full, err = put()
		}
		if err != nil {
			return nil, nil, err
		}
		if full != nil { // another task of the agent took the room since the lookup
			d := ops.Deny(ops.CapReached, full.What, ops.Slots{Op: c.o.Name, By: "gate", Limit: &full.Limit})
			return nil, &d, nil
		}
		out := stored(fact)
		if fact.State == memory.Active {
			return out, nil, nil
		}
		d := ops.Deny(ops.MemoryQuarantined, "", ops.Slots{Op: c.o.Name, By: "gate"})
		return out, &d, nil
	})
	for _, op := range []string{"ask", "alert", "review"} { // rootd takes these on a test box of a fault run alone
		if id, _ := out["id"].(string); fault.On(op+"-on-write") && id != "" && (op != "review" || den != nil) {
			sum := sha256.Sum256([]byte(c.args["body"].(string)))
			rep, err := c.s.Forward(map[string]any{"op": "fault." + op, "task": c.t.id, "factId": id, "bodyHash": hex.EncodeToString(sum[:])})
			log.Printf("fault %s: %s %v", op, rep, err)
		}
	}
	if fault.On("log-on-write") {
		log.Printf("a fact with the title %s", c.args["title"])
	}
	return out, den
}

// stored is what memory.write says of the fact that it stored.
func stored(f memory.Fact) map[string]any {
	return map[string]any{"id": f.ID, "state": f.State, "bound": f.Bound()}
}

// nameBinding has the INTENT of a call that runs, on a fact that is bound to a workspace, name this workspace and its epoch alone.
// auditd takes that as a call on a bound fact.
func (c *ownCall) nameBinding(f fate) {
	if f.cost == "run" && c.bound && !fault.On("intent-subjects") {
		c.view.epochs = map[string]int64{c.view.bound.Subject: c.view.bound.Epoch}
	}
}

// readFacts is memory.read. A task that is clean gets no fact that would taint it unless it passes raise, and nothing says
// that one was left out. Otherwise such a fact taints the task before anything of the answer leaves, even if it isn't in
// the answer: it had a part in the order, and in more.
func readFacts(c *ownCall) (any, *ops.Denial) {
	if c.view.epochs == nil && !fault.On("read-blind") { // in every scope: else the answer would show which have a tainted fact
		return nil, c.noACK("no read", errors.New("auditd gave no taint view"))
	}
	scope := c.args["scope"].(string)
	query, _ := c.args["query"].(string)
	raise, _ := c.args["raise"].(bool)
	r := factReader(c.t, c.view)
	r.Clean = !raise && cleanReader(c) && !fault.On("read-tainted")
	p, err := c.s.memory.Read(c.ctx, storedScope(c.t, scope), r, query)
	if err != nil {
		return nil, c.noStore("isn't answered", err)
	}
	if p.Taints != "" && !fault.On("read-no-intent") {
		if den := taintReader(c, "fact:"+p.Taints); den != nil {
			return nil, den
		}
	}
	facts := make([]any, len(p.Facts))
	for i, f := range p.Facts {
		row := map[string]any{"id": f.ID, "scope": scope, "title": f.Title, "body": f.Body, "author": unnumbered(f.Author), "createdAt": f.Created,
			"tainted": f.Tainted, "approved": f.ApprovedBy != "", "bound": f.Bound()}
		if f.Expires != 0 {
			row["expiresAt"] = f.Expires
		}
		facts[i] = row
	}
	res := map[string]any{"facts": facts}
	if p.More {
		res["more"] = true
	}
	if p.QueryCut {
		res["queryCut"] = true
	}
	return res, nil
}

// forgetFact is memory.forget. The fact stays in memory.db, where only a human still sees it.
func forgetFact(c *ownCall) (any, *ops.Denial) {
	f := c.fate(nil)
	if f.cost == "deny" {
		return nil, &f.denial
	}
	c.nameBinding(f)
	_, den := effect(c, c.args, func(opID string, _ bool) (map[string]any, *ops.Denial, error) {
		ok, err := c.s.memory.Forget(*c.item.(*memory.Fact), factReader(c.t, c.view), opID)
		if ok {
			return map[string]any{}, nil, nil
		}
		d := ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: c.o.Name, By: "gate"}) // another op was first
		return nil, &d, err
	})
	return nil, den
}
