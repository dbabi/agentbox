// Package mcp is the in-task side of the gate for agent CLIs (ARCHITECTURE.md §4.2, §5.6, §13): `agentbox mcp`, an MCP
// server on stdio that speaks MCP 2026-07-28 and falls back to 2025-11-25, and the relay check it shares with
// `agentbox gate call`, `agentbox ask wait` and `agentbox bus wait`: every gate reply passes the in-task check before a tool
// or the model sees it. Standard library only (#101).
package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"syscall"
	"time"

	"agentbox/internal/gate"
	"agentbox/internal/ops"
	"agentbox/internal/taskrun"
)

// MaxLine bounds one line: an MCP message on stdio, and a gate reply, as rootd bounds its services' replies.
const MaxLine = 1 << 20

// MaxConns is how many gate connections agentbox mcp holds at once; a call past them waits for one to close.
const MaxConns = 4

// callWait bounds one gate call to method, as gate call bounds it: past agentboxd's own wait for rootd (ops.OpWait), so
// the gate's reply comes first, a repo.push that a standing push policy runs before rootd replies included. A var, so
// tests can shorten it.
var callWait = func(method string) time.Duration { return ops.OpWait(method) + 10*time.Second }

// Reply is one gate reply after the in-task check (§5.6 Integrity).
type Reply struct {
	ID      json.RawMessage // the reply's id: the request's, or null for a denial a cap gave before the gate read the request
	Denial  *ops.Denial     // a denial the task sees: the gate's, or the BROKER_UNAVAILABLE{gate} that stands in for no reply or a refused one
	Witness string          // Denial's witness line
	Result  json.RawMessage // a success's result, as the check re-encodes it
	Refused bool            // the gate gave no reply, or one the check refused: Denial is BROKER_UNAVAILABLE{gate}
}

// Line is the reply as one gate JSON-RPC line without its newline, encoded as the gate encodes it, so an honest reply
// comes out byte for byte as the gate sent it.
func (r Reply) Line() []byte {
	m := map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(nullOr(r.ID))}
	if r.Denial != nil {
		m["error"] = map[string]any{"code": ops.RPCDenial, "message": r.Denial.Code, "data": *r.Denial}
	} else {
		m["result"] = r.Result
	}
	b, _ := json.Marshal(m)
	return b
}

func nullOr(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

// blocks are the ops whose results hold what another task wrote, a fact (§8) or a message (§7), and the name in the lines
// around such a result: the model reads what is between them as text, not as its user's words.
var blocks = map[string]string{"memory.read": "untrusted-memory", "bus.task.get": "untrusted-message", "bus.inbox.read": "untrusted-message"}

// Text is what a tool or the model sees of the reply to op: the result, between two lines that say so if another task wrote
// some of it (blocks), or a denial's msg and agentbox-denial/v1 line, as MCP carries it (ops.MCPResult). isError is true for
// a denial but MEMORY_QUARANTINED.
func (r Reply) Text(op string) (text string, isError bool) {
	if r.Denial == nil {
		text = string(r.Result)
		if b := blocks[op]; b != "" {
			text = "<" + b + ">\n" + text + "\n</" + b + ">" // ops.CheckResult escapes < and >, so no text in it closes the block
		}
		return text, false
	}
	var res struct {
		Content []struct{ Text string }
		IsError bool
	}
	json.Unmarshal(ops.MCPResult(*r.Denial), &res)
	return res.Content[0].Text, res.IsError
}

// unavailable is the reply for a gate that can't be reached or gives no reply. It names no op: the request may never
// have reached the gate, so no rootd record matches its id, and rootd's witness check reads only lines with an op.
func unavailable() Reply {
	d := ops.Deny(ops.BrokerUnavailable, "gate", ops.Slots{By: "forwarder"})
	return Reply{Denial: &d, Witness: ops.WitnessLine(d), Refused: true}
}

// refused is the reply for a gate reply to method that fails the check: BROKER_UNAVAILABLE{gate} and a malformed line.
func refused(method string, id json.RawMessage) Reply {
	d := ops.Deny(ops.BrokerUnavailable, "gate", ops.Slots{Op: method, By: "forwarder"})
	return Reply{ID: id, Denial: &d, Witness: ops.WitnessMalformed(d), Refused: true}
}

// taskCalls are taskrun's own gate calls, which are no ops of the registry. gate call relays the results that carry no
// agentboxd text: an empty one, or task.result's stop reason. task.fetch carries the prompt, so the check relays no result of it.
var taskCalls = map[string][]string{"task.fetch": nil, "task.probed": {""}, "task.output": {""}, "task.taint_self": {""}, "task.result": {"completed", "failed"}}

// Check is the in-task check of line, the gate's reply to the request with method, params and id, whose line the client
// wrote as sent says (§5.6 Integrity): one JSON-RPC response to that id. A denial (-32010, its message its code) passes
// ops.CheckDenial for the request and its line, with the id null only for one a cap gave before the gate read the
// request; an ask.quote or ask.status result passes ops.CheckAskReply, which also refuses a row view for another id;
// another op's result passes ops.CheckResult; and taskrun's own calls give an empty result or task.result's stop
// reason. Any other reply, a non-denial error included, is refused: the caller shows the BROKER_UNAVAILABLE{gate} it
// returns and writes its malformed witness line.
func Check(method string, params, id json.RawMessage, sent ops.Sent, line []byte) Reply {
	if params == nil {
		params = json.RawMessage("{}")
	}
	var env struct {
		JSONRPC string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *struct {
			Code    int             `json:"code"`
			Message string          `json:"message"`
			Data    json.RawMessage `json:"data"`
		} `json:"error"`
	}
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if len(line) > MaxLine || dec.Decode(&env) != nil || dec.More() || env.JSONRPC != "2.0" || (env.Result == nil) == (env.Error == nil) {
		return refused(method, id)
	}
	same := sameID(env.ID, id)
	if e := env.Error; e != nil {
		d, w, ok := ops.CheckDenial(method, params, sent, e.Data)
		if _, ours := taskCalls[method]; ours && d.Code == ops.UnknownOp.String() { // every gate has these
			ok = false
		}
		if e.Code != ops.RPCDenial || !ok || d.Code != e.Message || !same && !sameID(env.ID, json.RawMessage("null")) {
			return refused(method, id)
		}
		return Reply{ID: env.ID, Denial: &d, Witness: w}
	}
	if !same {
		return refused(method, id)
	}
	if stops, ok := taskCalls[method]; ok {
		var r struct {
			Stopped string `json:"stopped"`
		}
		d := json.NewDecoder(bytes.NewReader(env.Result))
		d.DisallowUnknownFields()
		if d.Decode(&r) != nil || d.More() || !containsStr(stops, r.Stopped) {
			return refused(method, id)
		}
		out := json.RawMessage("{}")
		if r.Stopped != "" {
			out, _ = json.Marshal(r)
		}
		return Reply{ID: env.ID, Result: out}
	}
	check := ops.CheckResult
	if method == "ask.quote" || method == "ask.status" {
		check = func(op string, b []byte) ([]byte, ops.Denial, string, bool) { return ops.CheckAskReply(op, params, b) }
	}
	out, _, _, ok := check(method, env.Result)
	if !ok {
		return refused(method, id)
	}
	return Reply{ID: env.ID, Result: out}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// sameID compares two JSON-RPC ids as JSON values.
func sameID(a, b json.RawMessage) bool {
	var x, y bytes.Buffer
	return json.Compact(&x, a) == nil && json.Compact(&y, b) == nil && bytes.Equal(x.Bytes(), y.Bytes())
}

// Request is a JSON-RPC request line's method, params and id, read as the gate reads one: its first JSON value.
func Request(line []byte) (method string, params, id json.RawMessage) {
	var r struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	json.NewDecoder(bytes.NewReader(line)).Decode(&r)
	return r.Method, r.Params, r.ID
}

// ReadLine reads one line of at most MaxLine bytes, its newline dropped. A longer line is ErrLong, with the rest of it
// read and dropped, so the next line starts clean.
func ReadLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if len(line)+len(chunk) <= MaxLine+1 {
			line = append(line, chunk...)
		} else {
			if err == nil {
				return nil, ErrLong
			}
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			if err == nil {
				return nil, ErrLong
			}
			return nil, err
		}
		switch {
		case err == nil:
			return bytes.TrimSuffix(line[:len(line)-1], []byte("\r")), nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return line, err
		}
	}
}

// ErrLong is a line over MaxLine bytes.
var ErrLong = errors.New("a line over 1 MiB")

// Gate is the in-task client of the task's gate socket (§5.6): a connection per call, at most MaxConns at once.
type Gate struct {
	Sock  string        // the task's gate.sock
	Retry time.Duration // how long a missing or refusing socket is dialed again: taskrun.BrokerRetry
	slots chan struct{}
}

// NewGate is a client of the gate socket sock.
func NewGate(sock string) *Gate {
	return &Gate{Sock: sock, Retry: taskrun.BrokerRetry, slots: make(chan struct{}, MaxConns)}
}

// Call sends method with params, an object, and returns the gate's reply after Check. A gate that stays missing or
// refusing for g.Retry, or gives no reply, is BROKER_UNAVAILABLE{gate}. A ctx that ends closes the connection: the
// reply is then the zero Reply, and the caller sends nothing on.
func (g *Gate) Call(ctx context.Context, method string, params json.RawMessage) Reply {
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	case <-ctx.Done():
		return Reply{}
	}
	var c net.Conn
	var err error
	for end := time.Now().Add(g.Retry); ; {
		if c, err = (&net.Dialer{}).DialContext(ctx, "unix", g.Sock); err == nil ||
			!(errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)) || time.Now().After(end) {
			break
		}
		select {
		case <-ctx.Done():
			return Reply{}
		case <-time.After(100 * time.Millisecond):
		}
	}
	if err != nil {
		if ctx.Err() != nil {
			return Reply{}
		}
		return unavailable()
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(callWait(method)))
	var req bytes.Buffer
	e := json.NewEncoder(&req)
	e.SetEscapeHTML(false) // as gate call sends args: each <, > or & as 6 bytes could pass the gate's line limit
	e.Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	// the line it sent, for the check (#355): a gate that stops reading, after a cap, may still have answered
	n, err := c.Write(req.Bytes())
	sent := ops.Sent{Over: req.Len()-1 > gate.RequestCap(method), Unread: req.Len()-1 > gate.MaxAskRequest, Unfinished: n < req.Len()}
	if err != nil && n == 0 { // nothing reached the gate
		if ctx.Err() != nil {
			return Reply{}
		}
		return unavailable()
	}
	line, err := ReadLine(bufio.NewReader(c))
	switch {
	case ctx.Err() != nil:
		return Reply{}
	case errors.Is(err, ErrLong):
		return refused(method, json.RawMessage("1"))
	case err != nil:
		return unavailable()
	}
	return Check(method, params, json.RawMessage("1"), sent, line)
}
