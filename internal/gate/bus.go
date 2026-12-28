package gate

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"slices"
	"strings"
	"sync"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/bus"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
)

// The bus between agents (ARCHITECTURE.md §7, #33): bus.task.send gives work to another agent, which does it in a task of
// its own, bus.task.get reads that task, and bus.task.update is how it answers. rootd decides whether a task may send, and
// writes the delegation that the child starts with. The child's row in state.db is agentboxd's copy of it: what Cedar, the
// limits and the provenance of a reply say of a bus task comes from there, and never from what an agent wrote.

func init() {
	own["bus.task.send"], lookups["bus.task.send"] = busSend, findAgent
	own["bus.task.get"], lookups["bus.task.get"] = busGet, findTask
	own["bus.task.update"], lookups["bus.task.update"] = busUpdate, findSelf
	own["bus.task.cancel"], lookups["bus.task.cancel"] = busCancel, findTask
}

const dayMs = 24 * 60 * 60 * 1000

// utcDay is the start of t's UTC day, in Unix ms.
func utcDay(t time.Time) int64 { return t.UnixMilli() / dayMs * dayMs }

// findAgent is the agent that a send names. Only rootd knows which ones there are: a name that isn't one gets its miss.
func findAgent(_ *Server, t *task, args map[string]any, _ taintView) (policy.Resource, *policy.Delegation, any, error) {
	rs, err := policy.ResourcesFor("bus.task.send", args, t.agent, t.skills)
	if err != nil {
		return policy.Resource{}, nil, nil, err
	}
	return rs[0], nil, rs[0], nil
}

// findTask is the task that a read or a cancel names.
func findTask(s *Server, t *task, args map[string]any, _ taintView) (policy.Resource, *policy.Delegation, any, error) {
	id, _ := args["taskId"].(string)
	r, row, err := s.busTask(t, id)
	if row == nil {
		return r, nil, nil, err
	}
	return r, nil, row, err
}

// findSelf is the task that an update names, which is missing unless it is the caller, and the delegation in its row while
// its deadline is ahead. A person's task has none, so policy gives it the miss too: its answer is the output that it posts.
func findSelf(s *Server, t *task, args map[string]any, v taintView) (policy.Resource, *policy.Delegation, any, error) {
	if args["taskId"] != t.id {
		id, _ := args["taskId"].(string)
		return policy.Resource{Type: "Task", ID: id}, nil, nil, nil
	}
	r, _, item, err := findTask(s, t, args, v)
	if row, ok := item.(*bus.Task); ok && row.Parent != "" && row.Deadline > time.Now().UnixMilli() {
		return r, &policy.Delegation{Task: row.ID, Executor: bus.Name(row.Executor)}, item, err
	}
	return r, nil, item, err
}

// busTask is the row of id with the resource that Cedar gets: executor and originator. For a caller that may not see the
// row it is the missing task, and row is nil. The row has no text of an agent (bus.Head), so whoever wants one reads it
// after taintReader.
//
// A task whose chain holds another agent sees only rows of its own trace: else that agent could read and stop, through it,
// everything that this agent does for others. A row that rootd hasn't registered has no chain, trace or deadline to show,
// so it is missing too.
func (s *Server) busTask(t *task, id string) (r policy.Resource, row *bus.Task, err error) {
	missing := policy.Resource{Type: "Task", ID: id}
	b, err := bus.Head(s.state.Read(), id)
	if errors.Is(err, sql.ErrNoRows) {
		return missing, nil, nil
	}
	if err != nil {
		return missing, nil, err
	}
	if t.sent() && b.Trace != t.trace || len(b.Chain) == 0 || b.Trace == "" || b.Deadline == 0 {
		return missing, nil, nil
	}
	// Cedar gets an agent's name. One of the caller's name with another number is an agent that was removed, or came later:
	// Cedar gets its whole name, which no agent has
	agent := func(numbered string) policy.Ref {
		name, n, _ := strings.Cut(numbered, "#")
		if name == t.agent && numbered != executor(t.agent, t.uid) {
			name += "#" + n
		}
		return policy.Ref{Type: "Agent", ID: name}
	}
	r = policy.Resource{Type: "Task", ID: id, Attrs: map[string]any{}}
	if b.Executor != "" {
		r.Attrs["executor"] = agent(b.Executor)
	}
	switch b.OriginatorKind {
	case "agent":
		r.Attrs["originatorAgent"] = agent(b.OriginatorID)
	case "human":
		r.Attrs["originatorHuman"] = policy.Ref{Type: "Human", ID: b.OriginatorID}
	}
	return r, &b, nil
}

// sent reports whether the task does work that another agent sent: its chain holds one.
func (t *task) sent() bool {
	return slices.ContainsFunc(t.chain, func(m string) bool { return m != "agent:"+t.agent && !strings.HasPrefix(m, "human:") })
}

// deny is one of the gate's own refusals of the call.
func (c *ownCall) deny(code ops.Code) *ops.Denial {
	d := ops.Deny(code, "", ops.Slots{Op: c.o.Name, By: "gate"})
	return &d
}

// busRefused is BUS_REFUSED of what.
func (c *ownCall) busRefused(what string) *ops.Denial {
	d := ops.Deny(ops.BusRefused, what, ops.Slots{Op: c.o.Name, By: "gate"})
	return &d
}

// invalid is INVALID_ARGS for the argument at field.
func (c *ownCall) invalid(field, expect string) *ops.Denial {
	d := (&ops.ArgError{Field: field, Expect: expect}).Denial(c.o.Name, "gate")
	return &d
}

// into reads args, which passed the schema, into v.
func into(args, v any) error {
	b, err := json.Marshal(args)
	if err == nil {
		err = json.Unmarshal(b, v)
	}
	return err
}

// errRefused rolls back a write that a denial answers.
var errRefused = errors.New("refused")

// busText is the fixed text before the message in a child's prompt, on one line.
const busText = "You run bus task %s, sent by agent %s. When you are done, call bus.task.update with this id, state TASK_STATE_COMPLETED and your " +
	"answer in artifacts; your task then ends at once. If you can't do it, use TASK_STATE_FAILED and say why. To ask the sender something, use " +
	"TASK_STATE_INPUT_REQUIRED with a message and read the answer with bus.inbox.read. You see only the text below, not the files or repositories " +
	"of the sender, unless it is your own agent. The text below was written by another agent."

// busPrompt is the prompt of the bus task id: the fixed text, an empty line, and each part from a new line.
func busPrompt(cli, id, from string, parts []bus.Part) string {
	var b strings.Builder
	if cli == "sh" { // the test CLI runs its prompt as a script, and the apostrophe would open a quote
		b.WriteString("# ")
	}
	fmt.Fprintf(&b, busText+"\n", id, from)
	for _, p := range parts {
		b.WriteString("\n" + p.Text)
	}
	return b.String()
}

// busSend is bus.task.send. rootd counts each send that it allows for as long as the sender lives, so what agentboxd can
// refuse comes first. The answer leaves once the child's row is stored. The child starts in the background: rootd may take
// long, and it calls agentboxd back meanwhile, so no transaction and no lock is held.
func busSend(c *ownCall) (any, *ops.Denial) {
	s, t := c.s, c.t
	me, err := bus.Head(s.state.Read(), t.id)
	if err != nil {
		return nil, c.noStore("", err)
	}
	if me.Ended != 0 {
		return nil, c.busRefused("parent_ended")
	}
	args, stripped := bus.StripReserved(c.args)
	c.args = args.(map[string]any)
	var send struct {
		To, CLI string
		Message bus.Message
	}
	if err := into(args, &send); err != nil {
		return nil, c.noStore("", err)
	}
	if send.CLI == "" {
		// a devcontainer's setup runs with sh on every box, and must not hand that on: the message would run as a script
		if send.CLI = me.CLI; !slices.Contains(s.CLIs, me.CLI) {
			return nil, c.invalid("/cli", "present")
		}
	}
	prompt := func(id string) string { return busPrompt(send.CLI, id, t.agent, send.Message.Parts) }
	long := prompt(ids.New(ids.Task)) // rootd's id is as long
	if PromptLen(long) > MaxPrompt {
		return nil, c.invalid("/message", "valid")
	}
	if d := s.busLimits(s.state.Read(), t, t.chain, int64(len(long)), utcDay(time.Now())); d != nil {
		return nil, d
	}
	if t.struck.Load() && !c.view.marked[holder(t.id)] { // rootd gives the child the taint that auditd has of t
		return nil, c.noACK("no send", errors.New("auditd doesn't have the taint of its canary yet"))
	}
	raw, d := forward(c)
	if d != nil {
		return nil, d
	}
	var child struct {
		TaskID   string
		Deadline int64
	}
	if err := json.Unmarshal(raw, &child); err != nil || !ids.Is(ids.Task, child.TaskID) || child.Deadline <= 0 || c.n == 0 {
		return nil, c.noStore(c.opID, fmt.Errorf("rootd's answer is no task of agent #%d: %.200s", c.n, raw))
	}
	// the number of the agent is rootd's: the account that has the name can still be a removed agent's
	row := bus.Task{ID: child.TaskID, Trace: me.Trace, Chain: append(slices.Clone(me.Chain), "agent:"+send.To), Parent: t.id, Hop: me.Hop + 1,
		Executor: executor(send.To, uint32(accounts.UIDBase+c.n)), OriginatorKind: "agent", OriginatorID: executor(t.agent, t.uid), CLI: send.CLI,
		Prompt: prompt(child.TaskID), State: bus.Submitted, Deadline: child.Deadline, Origin: "parent:" + t.id}
	err = s.write(func(tx *sql.Tx) error {
		now, err := bus.Head(tx, t.id) // the end of a task ends the rows below it, so none may come after it
		if err != nil {
			return err
		}
		if _, gone := s.retired.Load(row.Executor); gone { // and so does the removal of the agent that would run it
			return fmt.Errorf("agent %s is removed", row.Executor)
		}
		if now.Ended != 0 {
			d = c.busRefused("parent_ended")
		} else {
			d = s.countWrite(tx, t, t.chain, int64(len(row.Prompt)))
		}
		if d != nil {
			return errRefused
		}
		return bus.Insert(tx, row)
	})
	if d != nil {
		return nil, d
	}
	if err != nil {
		return nil, c.noStore(c.opID, fmt.Errorf("task %s can't be stored, so it doesn't start: %w", row.ID, err))
	}
	if stripped > 0 {
		busStrip(c, stripped)
	}
	go func() {
		r, err := s.launch(row)
		if err == nil && r["ok"] != true {
			why := r["reason"]
			if d, ok := r["denial"].(map[string]any); ok { // instead of a reason: the child's workspace is busy
				why = d["code"]
			}
			err = fmt.Errorf("rootd refused it: %q", fmt.Sprint(why)) // not its error too, which can name files of the child
		}
		if err != nil {
			log.Printf("task %s, sent by task %s, doesn't start: %v", row.ID, t.id, err)
		}
	}()
	return map[string]any{"taskId": row.ID, "deadline": row.Deadline}, nil
}

// busLimits is CAP_REACHED if t's pair in work with chain has no room for one more write of n bytes on day, and
// BROKER_UNAVAILABLE{gate} if that can't be told. Neither names the op, which runOwn adds. The pair's bytes come last, and only
// for a write that has some: they take a read of all its rows, which a task could else have repeated after its last write of
// the day.
func (s *Server) busLimits(q bus.Row, t *task, chain []string, n, day int64) *ops.Denial {
	p := bus.PairOf(executor(t.agent, t.uid), chain)
	b, err := budgets.Read(cmp.Or(s.Budgets, budgets.Path))
	bytes, writesDay := b.Get("bus.artifact_bytes"), b.Get("bus.messages_day")
	var used, writes, stored int64
	if err == nil {
		used, err = bus.InUse(q) // not the pool's: a write would wait for the reads that have it
	}
	if err == nil && used >= stateMax {
		return full("artifacts", stateMax, 0)
	}
	if err == nil {
		writes, err = p.Writes(q, day)
	}
	if err == nil && writes >= writesDay {
		return full("bus_messages", writesDay, day+dayMs)
	}
	if err == nil && n > 0 {
		stored, err = p.Bytes(q)
	}
	if err != nil {
		log.Printf("task %s: the limits of the bus: %v", t.id, err)
		d := noGate("")
		return &d
	}
	if stored+n > bytes {
		return full("artifacts", bytes, 0)
	}
	return nil
}

// stateMax is bus.TextMax, which a test can't fill.
var stateMax int64 = bus.TextMax

// full is CAP_REACHED of what, which holds limit until resetsAt (0: until something is deleted).
func full(what string, limit, resetsAt int64) *ops.Denial {
	s := ops.Slots{By: "gate", Limit: &limit}
	if resetsAt != 0 {
		s.ResetsAt = &resetsAt
	}
	d := ops.Deny(ops.CapReached, what, s)
	return &d
}

// countWrite adds one write of n bytes to the pair's limits, in the write's own transaction, or returns its CAP_REACHED.
func (s *Server) countWrite(tx *sql.Tx, t *task, chain []string, n int64) *ops.Denial {
	day := utcDay(time.Now())
	if d := s.busLimits(tx, t, chain, n, day); d != nil {
		return d
	}
	if err := bus.PairOf(executor(t.agent, t.uid), chain).Wrote(tx, day); err != nil {
		log.Printf("task %s: the limits of the bus: %v", t.id, err)
		d := noGate("")
		return &d
	}
	return nil
}

// said is all that the task has said once it says more as well. It is refused if the task has ended, was revoked or is past
// its deadline by now, if one task may not hold that much, or if count, which gets the bytes that come on top, refuses it.
func (c *ownCall) said(q bus.Row, more bus.Said, count func(n int64) *ops.Denial) (bus.Said, *ops.Denial, error) {
	row, err := bus.Get(q, c.t.id)
	if err != nil {
		return bus.Said{}, nil, err
	}
	if c.ctx.Err() != nil || row.Ended != 0 || row.Deadline <= time.Now().UnixMilli() {
		return bus.Said{}, c.deny(ops.TaskEnded), nil
	}
	before := row.Said.Len()
	row.Said.Add(more)
	after := row.Said.Len()
	if after > ops.MaxBusTask {
		return bus.Said{}, full("artifacts", ops.MaxBusTask, 0), nil
	}
	return row.Said, count(int64(after - before)), nil
}

// busUpdate is bus.task.update: the task says something, and its row moves to the state that it asks for. One transaction
// has all of it, so the row is never final without the answer. A completed or failed task is then stopped, but only once
// the reply is out: rootd's stop closes the socket.
func busUpdate(c *ownCall) (any, *ops.Denial) {
	s, t, me := c.s, c.t, executor(c.t.agent, c.t.uid)
	if c.item == nil {
		return nil, c.deny(ops.NotFoundOrNotOwned)
	}
	args, stripped := bus.StripReserved(c.args)
	var more bus.Said
	if err := into(args, &more); err != nil {
		return nil, c.noStore("", err)
	}
	asked, _ := c.args["state"].(string)
	state := bus.StateOf(asked)
	final := state == bus.Completed || state == bus.Failed
	// a write that a limit refuses leaves no INTENT, however often the task repeats it
	_, d, err := c.said(s.state.Read(), more, func(n int64) *ops.Denial { return s.busLimits(s.state.Read(), t, t.chain, n, utcDay(time.Now())) })
	if err != nil {
		return nil, c.noStore("", err)
	}
	if d != nil {
		return nil, d
	}
	var stop func()
	moved := map[string]any{"state": asked}
	out, d := effect(c, args.(map[string]any), func(opID string, _ bool) (map[string]any, *ops.Denial, error) {
		var d *ops.Denial
		err := s.write(func(tx *sql.Tx) (err error) {
			var said bus.Said
			if said, d, err = c.said(tx, more, func(n int64) *ops.Denial { return s.countWrite(tx, t, t.chain, n) }); err != nil {
				return err
			}
			if d != nil {
				return errRefused
			}
			for _, from := range []string{bus.Submitted, bus.InputRequired} {
				if _, err := bus.Move(tx, t.id, me, from, bus.Working); err != nil {
					return err
				}
			}
			ok, err := bus.Say(tx, t.id, me, said, c.view.tainted)
			switch {
			case err != nil || !ok || state == bus.Working:
			case final:
				var n int
				n, err = s.end(tx, t.id, state, "")
				ok = n > 0
			default:
				ok, err = bus.Move(tx, t.id, me, bus.Working, state)
			}
			if err != nil {
				return err
			}
			if !ok { // rootd has said how it ended, and the row doesn't have that yet
				d = c.deny(ops.TaskEnded)
				return errRefused
			}
			return bus.OpDone(tx, opID, outputs(c.o, moved))
		})
		if d != nil || err != nil {
			return nil, d, ignore(err, errRefused)
		}
		if final {
			log.Printf("task %s ended itself: %s", t.id, state)
			stop = sync.OnceFunc(func() { s.stopTask(t.id, state) })
			time.AfterFunc(s.replyWait, stop) // for an auditd that is slow, or a client that doesn't read its reply
		}
		return moved, nil, nil
	})
	if d != nil {
		return nil, d
	}
	if stripped > 0 {
		busStrip(c, stripped)
	}
	if final {
		c.after = func(bool) { go stop() }
	}
	return out, nil
}

// busCancel is bus.task.cancel. The task's row ends, and each open one below it, and only then does rootd stop the task and
// what runs below it: a child that hasn't started has only its row, and what a task says after its cancel no longer counts. A
// cancel only takes rights away, so it waits for nobody. rootd gets the stop until it has it (stopTask). The INTENT is
// written with the rows and goes out until auditd has it (sendResults), with no taint epochs: they would be old by then. A
// caller that has ended cancels nothing (over). A refusal needs no write, however often a task asks for it.
func busCancel(c *ownCall) (any, *ops.Denial) {
	s, t := c.s, c.t
	row, _ := c.item.(*bus.Task)
	if row == nil {
		return nil, c.deny(ops.NotFoundOrNotOwned)
	}
	if row.Ended != 0 || s.isNamed(row.ID) {
		return nil, c.busRefused("not_cancelable")
	}
	op := bus.OwnOp{ID: ids.New(ids.Op), Name: c.o.Name, Task: t.id, Done: true}
	op.Intent, _ = json.Marshal(c.intent(op.ID, c.args, map[string]int64{}))
	var ended int
	err := c.over(s.state.Read())
	if err == nil {
		err = s.write(func(tx *sql.Tx) error {
			err := c.over(tx) // it may have ended since
			if err != nil {
				return err
			}
			if ended, err = s.end(tx, row.ID, bus.Canceled, ""); err != nil {
				return err
			}
			if ended == 0 {
				return errRefused
			}
			if s.isNamed(t.id) { // a revoke came since over: its end is first
				return bus.ErrEnded
			}
			return bus.PutOp(tx, op)
		})
	}
	switch {
	case errors.Is(err, bus.ErrEnded):
		return nil, c.deny(ops.TaskEnded)
	case errors.Is(err, errRefused):
		return nil, c.busRefused("not_cancelable")
	case err != nil:
		return nil, c.noStore(op.ID, err)
	}
	c.opID = op.ID
	log.Printf("task %s canceled by task %s (agent %s), and %d below it: %s", row.ID, t.id, t.agent, ended-1, op.ID)
	go s.stopTask(row.ID, bus.Canceled)
	go func() { // this row alone (sendResults)
		if err := s.sendRow(op.ID); err != nil {
			log.Printf("the records of op %s wait: %v", op.ID, err)
		}
	}()
	return map[string]any{"state": "TASK_STATE_CANCELED"}, nil
}

// over is bus.ErrEnded if the call's task has ended, though it may run until rootd has stopped it: its row is final, or a
// revoke has named its end, or its agent is being removed, which ends its context first (retire).
func (c *ownCall) over(q bus.Row) error {
	me, err := bus.Head(q, c.t.id)
	if err == nil && (me.Ended != 0 || c.s.isNamed(c.t.id) || c.ctx.Err() != nil) {
		return bus.ErrEnded
	}
	return err
}

// ignore is err, but nil for one that is not an error to its caller.
func ignore(err, not error) error {
	if errors.Is(err, not) {
		return nil
	}
	return err
}

// shown is what the last read of a bus task showed its reader: the row as of updated, and whether that hid a text.
type shown struct {
	updated int64
	hid     bool
}

// news reports whether a read of row has something to show that the task's last read of it didn't have: the row is final, or
// it has changed since. A question is news to a first read, and to the first one that raises after one that hid a text.
func (t *task) news(row *bus.Task, raise bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	last, read := t.seen[row.ID]
	return row.Ended != 0 || read && last.updated != row.Updated || (!read || last.hid && raise) && row.State == bus.InputRequired
}

// saw keeps what a read showed the task.
func (t *task) saw(id string, s shown) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.seen == nil {
		t.seen = map[string]shown{}
	}
	t.seen[id] = s
}

// wait blocks until changed says so, after a write to state.db, or until ms have passed since the request came. A task has
// one open wait: a new one ends the one before, which answers with what there is.
func (c *ownCall) wait(ms int64, changed func() (bool, error)) error {
	ctx, cancel := context.WithDeadline(c.ctx, c.receipt.Add(time.Duration(ms)*time.Millisecond))
	defer cancel()
	c.t.mu.Lock()
	if c.t.unwait != nil {
		c.t.unwait()
	}
	c.t.unwait = cancel
	c.t.mu.Unlock()
	for {
		next := c.s.state.Changed()
		if ok, err := changed(); ok || err != nil {
			return err
		}
		select {
		case <-next:
		case <-ctx.Done():
			return nil
		}
	}
}

// busGet is bus.task.get. After a wait the path runs once more, so that Cedar and the taint of the reader are those of now:
// a child of the same agent may have tainted their workspace since. The text comes from one SELECT with the taint of its row.
func busGet(c *ownCall) (any, *ops.Denial) {
	s, t := c.s, c.t
	row, _ := c.item.(*bus.Task)
	if row == nil {
		return nil, c.deny(ops.NotFoundOrNotOwned)
	}
	if c.view.epochs == nil { // for a clean task too: else the answer would tell which ones are tainted
		return nil, c.noACK("no read of task "+row.ID, errors.New("auditd doesn't say if the reader is tainted"))
	}
	var get struct {
		Raise  bool
		WaitMs int64
	}
	if err := into(c.args, &get); err != nil {
		return nil, c.noStore("", err)
	}
	if get.WaitMs > 0 && c.again && !t.news(row, get.Raise) {
		if err := c.wait(get.WaitMs, func() (bool, error) {
			now, err := bus.Head(s.state.Read(), row.ID)
			return now.Updated != row.Updated, ignore(err, sql.ErrNoRows)
		}); err != nil {
			return nil, c.noStore("", err)
		}
		if c.ctx.Err() != nil {
			return nil, c.deny(ops.TaskEnded)
		}
		c.stale = true
		return nil, nil
	}
	r, err := bus.Get(s.state.Read(), row.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, c.deny(ops.NotFoundOrNotOwned)
	}
	if err != nil {
		return nil, c.noStore("", err)
	}
	tainted := r.ResultTaint && r.HasText()
	hide := tainted && !get.Raise && cleanReader(c)
	if tainted && !hide {
		if d := taintReader(c, "bus:"+bus.Name(r.Executor)+":"+r.ID); d != nil {
			return nil, d
		}
	}
	c.after = func(sent bool) {
		if sent {
			t.saw(r.ID, shown{r.Updated, hide})
		}
	}
	return map[string]any{"task": r.A2A(!hide, get.Raise)}, nil
}
