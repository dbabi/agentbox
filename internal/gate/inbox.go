package gate

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os/user"
	"slices"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
)

// Messages between agents (ARCHITECTURE.md §7, #960). An agent has one inbox for all its tasks, so each message names the
// task that it is about: bus.message.send needs an open one that one of the two agents sent and the other one runs.
// bus.inbox.read shows a message until bus.inbox.ack takes it out. A task that another agent sent sees only the messages of
// its own trace: else one send would open the inbox to the sender.

func init() {
	own["bus.message.send"], lookups["bus.message.send"] = busMessage, findLink
	own["bus.inbox.read"], lookups["bus.inbox.read"] = busInbox, findInbox
	own["bus.inbox.ack"], lookups["bus.inbox.ack"] = busAck, findInbox
}

// findLink is the inbox of the agent that a message is for, and the task that links it to the caller's: the one that the
// message names, or the newest. The caller is a peer of the inbox only with such a task, so every reason that there is none
// gives the same miss.
func findLink(s *Server, t *task, args map[string]any, _ taintView) (policy.Resource, *policy.Delegation, any, error) {
	rs, err := policy.ResourcesFor("bus.message.send", args, t.agent, t.skills)
	if err != nil {
		return policy.Resource{}, nil, nil, err
	}
	r, to := rs[0], args["to"].(string)
	uid, _, err := s.AgentIDs(to)
	var none user.UnknownUserError
	if errors.As(err, &none) {
		return r, nil, nil, nil
	}
	if err != nil {
		return r, nil, nil, fmt.Errorf("agent %s: %w", to, err)
	}
	task, _ := args["taskId"].(string)
	open, err := bus.Links(s.state.Read(), executor(t.agent, t.uid), executor(to, uid), task)
	for _, id := range open {
		if s.isNamed(id) {
			continue
		}
		_, row, err := s.busTask(t, id)
		if err != nil {
			return r, nil, nil, err
		}
		if row != nil && row.Ended == 0 { // it may have ended since Links, and an end that its row has isn't named any more
			r.Attrs["peers"] = []policy.Ref{{Type: "Agent", ID: t.agent}}
			return r, nil, row, nil
		}
	}
	return r, nil, nil, err
}

// findInbox is the inbox of the caller's agent.
func findInbox(_ *Server, t *task, args map[string]any, _ taintView) (policy.Resource, *policy.Delegation, any, error) {
	rs, err := policy.ResourcesFor("bus.inbox.read", args, t.agent, t.skills)
	if err != nil {
		return policy.Resource{}, nil, nil, err
	}
	return rs[0], nil, nil, nil
}

// busMessage is bus.message.send. The message goes to the agent on the other side of the task that links the two. It keeps
// the taint of its writer as this request sees it, and counts for the pair of that task's work: its row says nothing else of
// the work that it was written in. The link is looked at again where the message is stored, so none comes after the end of its
// task, and agent.retire, which first ends the tasks of an agent, leaves none behind. An older link doesn't take the place of
// one that has ended since the lookup: its task isn't what the message was about.
func busMessage(c *ownCall) (any, *ops.Denial) {
	s, t, me := c.s, c.t, executor(c.t.agent, c.t.uid)
	link, _ := c.item.(*bus.Task)
	if link == nil {
		return nil, c.deny(ops.NotFoundOrNotOwned)
	}
	args, stripped := bus.StripReserved(c.args)
	c.args["taskId"] = link.ID // so that each later lookup finds this link or none
	var send struct{ Parts []bus.Part }
	if err := into(args, &send); err != nil {
		return nil, c.noStore("", err)
	}
	to, role := link.Executor, bus.RoleUser
	if me == link.Executor && (me != link.OriginatorID || t.id == link.ID) { // an agent can send a task to itself
		to, role = link.OriginatorID, bus.RoleAgent
	}
	now, id := time.Now(), ids.New(ids.Message)
	a2a, err := json.Marshal(bus.Message{MessageID: id, Role: role, Parts: send.Parts})
	if err == nil && !ops.KindTime.Valid(now.UnixMilli()) { // else each read that finds the message would fail its check
		err = fmt.Errorf("the clock says %v", now)
	}
	var d *ops.Denial
	if err = errors.Join(err, c.over(s.state.Read())); err == nil {
		d = s.busLimits(s.state.Read(), t, link.Chain, int64(len(a2a)), utcDay(now))
	}
	if d != nil { // no INTENT then, however often the task repeats it. But an end that came meanwhile counts first, as below
		_, _, open, lerr := findLink(s, t, c.args, c.view)
		if err = errors.Join(lerr, c.over(s.state.Read())); err == nil {
			c.gone = open == nil
			return nil, d
		}
	}
	if errors.Is(err, bus.ErrEnded) {
		return nil, c.deny(ops.TaskEnded)
	}
	if err != nil {
		return nil, c.noStore("", err)
	}
	mail := bus.Mail{ID: id, Task: link.ID, Sender: me, Recipient: to, A2A: a2a, Tainted: c.view.tainted, Created: now.UnixMilli()}
	sent := map[string]any{"messageId": id}
	out, d := effect(c, args.(map[string]any), func(opID string, _ bool) (map[string]any, *ops.Denial, error) {
		var d *ops.Denial
		err := s.write(func(tx *sql.Tx) error {
			if d = s.countWrite(tx, t, link.Chain, int64(len(a2a))); d == nil {
				if err := errors.Join(bus.Post(tx, mail), bus.OpDone(tx, opID, outputs(c.o, sent))); err != nil {
					return err
				}
			}
			open, err := bus.Links(tx, me, to, link.ID)
			// the ends are looked at last, as a revoke may come while this writes, but count before a limit, which goes by the link
			if err = errors.Join(err, c.over(tx)); err != nil {
				return err
			}
			if len(open) == 0 || s.isNamed(link.ID) {
				d, c.gone = c.deny(ops.NotFoundOrNotOwned), true
			}
			if d != nil {
				return errRefused
			}
			return nil
		})
		if errors.Is(err, bus.ErrEnded) {
			return nil, c.deny(ops.TaskEnded), nil
		}
		if err != nil {
			return nil, d, ignore(err, errRefused)
		}
		return sent, nil, nil
	})
	if d != nil {
		return nil, d
	}
	if stripped > 0 {
		busStrip(c, stripped)
	}
	return out, nil
}

// mailTrace is the one trace whose messages the task may see. NULL is every message of its agent, for a task that no other
// agent sent.
func (t *task) mailTrace() sql.NullString { return sql.NullString{String: t.trace, Valid: t.sent()} }

// busInbox is bus.inbox.read. With waitMs it waits until the reply would have a message that the task's last one didn't have.
// After a wait the path runs once more, as for bus.task.get. A clean reader without raise: true isn't told that a tainted
// message was left out, and one doesn't end its wait. Each message and its taint come from one SELECT.
func busInbox(c *ownCall) (any, *ops.Denial) {
	s, t := c.s, c.t
	if c.view.epochs == nil { // for an empty inbox too: else the answer would tell that a tainted message is there
		return nil, c.noACK("no read of the inbox", errors.New("auditd doesn't say if the reader is tainted"))
	}
	var read struct {
		Raise  bool
		WaitMs int64
	}
	if err := into(c.args, &read); err != nil {
		return nil, c.noStore("", err)
	}
	tainted := read.Raise || !cleanReader(c)
	t.mu.Lock()
	had := t.mail
	t.mu.Unlock()
	var mail []bus.Mail
	news := func() (ok bool, err error) {
		mail, err = bus.Inbox(s.state.Read(), executor(t.agent, t.uid), t.mailTrace(), tainted)
		return slices.ContainsFunc(mail, func(m bus.Mail) bool { return !had[m.ID] }), err
	}
	ok, err := news()
	if err == nil && !ok && read.WaitMs > 0 && c.again {
		if err = c.wait(read.WaitMs, news); err == nil {
			if c.ctx.Err() != nil {
				return nil, c.deny(ops.TaskEnded)
			}
			c.stale = true
			return nil, nil
		}
	}
	if err != nil {
		return nil, c.noStore("", err)
	}
	messages, has := []json.RawMessage{}, map[string]bool{}
	for _, m := range mail {
		if m.Tainted { // the first one taints the task, and the others ask nothing more
			if d := taintReader(c, "bus:"+bus.Name(m.Sender)+":"+m.ID); d != nil {
				return nil, d
			}
		}
		messages, has[m.ID] = append(messages, m.Reply()), true
	}
	c.after = func(sent bool) {
		if sent {
			t.mu.Lock()
			defer t.mu.Unlock()
			t.mail = has
		}
	}
	return map[string]any{"messages": messages}, nil
}

// busAck is bus.inbox.ack: no read of any task shows the message from then on. A task may repeat a call whose answer it lost,
// so a second one is ok. It writes nothing, and neither does a miss. A clean task may acknowledge a tainted message too: its
// read hides the id, so who has it knows of the message. A task that has ended takes nothing out.
func busAck(c *ownCall) (any, *ops.Denial) {
	me, id := executor(c.t.agent, c.t.uid), c.args["messageId"].(string)
	acked, err := bus.Acked(c.s.state.Read(), id, me, c.t.mailTrace())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, c.deny(ops.NotFoundOrNotOwned)
	}
	if err == nil && !acked {
		err = c.s.write(func(tx *sql.Tx) error { return errors.Join(bus.Ack(tx, id, me), c.over(tx)) })
	}
	if errors.Is(err, bus.ErrEnded) {
		return nil, c.deny(ops.TaskEnded)
	}
	if err != nil {
		return nil, c.noStore("", err)
	}
	return map[string]any{}, nil
}
