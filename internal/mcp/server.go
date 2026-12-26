package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"sync"

	"agentbox/internal/ops"
	"agentbox/internal/taskrun"
)

// The MCP revisions agentbox mcp speaks: Modern carries its version, the client's capabilities and identity in each
// request's _meta (stateless, with server/discover); Legacy opens with initialize (modelcontextprotocol.io/specification).
const (
	Modern = "2026-07-28"
	Legacy = "2025-11-25"
)

// Versions is the supported list server/discover and -32022 name.
var Versions = []string{Modern, Legacy}

// The modern protocol's keys and codes (2026-07-28 schema.ts).
const (
	metaVersion           = "io.modelcontextprotocol/protocolVersion"
	metaServer            = "io.modelcontextprotocol/serverInfo"
	unsupportedVersion    = -32022
	toolsTTL              = 3_600_000 // ms: the tools are this binary's registry, the same for the task's life
	errParse, errInvalid  = -32700, -32600
	errMethod, errParams  = -32601, -32602
	msgParse, msgInvalid  = "Parse error", "Invalid Request"
	msgMethod, msgParams  = "Method not found", "Invalid params"
	msgUnsupportedVersion = "Unsupported protocol version"
)

// Server is agentbox mcp (§4.2, §13): the registry's tools on stdio, one JSON-RPC message per line of at most MaxLine
// bytes. tools/call forwards only ops an agent may call, through Gate, and returns what the in-task check let through
// as one text block: isError for a denial but MEMORY_QUARANTINED, never structuredContent. A result that holds what
// another task wrote stands between two lines that say so (blocks). Rec logs and witnesses each denial the task sees. It
// never sends a request, a progress or a logging message.
type Server struct {
	Gate    *Gate
	Rec     *taskrun.Recorder
	Version string // serverInfo's version: the release's

	mu     sync.Mutex
	out    io.Writer
	calls  map[string]context.CancelFunc // the tools/call requests in flight, by id, for notifications/cancelled
	wg     sync.WaitGroup
	legacy bool // an initialize came: requests without the modern _meta get 2025-11-25's shapes
}

// Serve reads in until EOF and answers each request on out; tools/call runs concurrently with the rest. At EOF, the
// client's shutdown signal, the calls still in flight end with no reply.
func (s *Server) Serve(in io.Reader, out io.Writer) error {
	s.out, s.calls = out, map[string]context.CancelFunc{}
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel(); s.wg.Wait() }()
	br := bufio.NewReaderSize(in, 64<<10)
	for {
		line, err := ReadLine(br)
		if errors.Is(err, ErrLong) {
			s.fail(nil, errParse, msgParse, nil)
			continue
		}
		if len(bytes.TrimSpace(line)) > 0 {
			s.handle(ctx, line)
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type message struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  *string         `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func (s *Server) handle(ctx context.Context, line []byte) {
	var m message
	if err := json.Unmarshal(line, &m); err != nil {
		if json.Valid(line) {
			s.fail(nil, errInvalid, msgInvalid, nil) // a batch, a number, a string: no message we read
		} else {
			s.fail(nil, errParse, msgParse, nil)
		}
		return
	}
	if m.Method == nil {
		return // a response: this server sends no requests, so none waits for it
	}
	if m.ID == nil { // a notification: never answered
		if m.JSONRPC == "2.0" && *m.Method == "notifications/cancelled" {
			var p struct {
				RequestID json.RawMessage `json:"requestId"`
			}
			json.Unmarshal(m.Params, &p)
			s.mu.Lock()
			if c := s.calls[idKey(p.RequestID)]; c != nil {
				c()
			}
			s.mu.Unlock()
		}
		return // notifications/initialized and any other notification need nothing
	}
	var id any
	if json.Unmarshal(m.ID, &id) != nil || m.JSONRPC != "2.0" {
		s.fail(nil, errInvalid, msgInvalid, nil)
		return
	}
	if _, ok := id.(float64); !ok {
		if _, ok := id.(string); !ok { // MCP ids are strings or numbers, never null
			s.fail(nil, errInvalid, msgInvalid, nil)
			return
		}
	}
	method := *m.Method
	var p struct {
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	json.Unmarshal(m.Params, &p)
	raw, modern := p.Meta[metaVersion]
	var v string
	switch {
	case method == "initialize": // legacy, whatever its _meta: the reply names the one legacy revision spoken
		s.legacy = true
		s.result(m.ID, map[string]any{"protocolVersion": Legacy, "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": s.info()}, false)
		return
	case modern && (json.Unmarshal(raw, &v) != nil || v != Modern):
		s.fail(m.ID, unsupportedVersion, msgUnsupportedVersion, map[string]any{"supported": Versions, "requested": v})
		return
	case !modern && !s.legacy && method != "ping":
		// neither era: no version in _meta and no initialize before it
		s.fail(m.ID, unsupportedVersion, msgUnsupportedVersion, map[string]any{"supported": Versions, "requested": ""})
		return
	}
	switch method {
	case "server/discover":
		if !modern {
			break
		}
		s.result(m.ID, map[string]any{"supportedVersions": Versions, "capabilities": map[string]any{"tools": map[string]any{}},
			"ttlMs": toolsTTL, "cacheScope": "private"}, true)
		return
	case "ping":
		s.result(m.ID, map[string]any{}, modern)
		return
	case "tools/list":
		r := map[string]any{"tools": ops.MCPTools()}
		if modern {
			r["ttlMs"], r["cacheScope"] = toolsTTL, "private"
		}
		s.result(m.ID, r, modern)
		return
	case "tools/call":
		s.call(ctx, m.ID, m.Params, modern)
		return
	}
	s.fail(m.ID, errMethod, msgMethod, nil)
}

// call is tools/call. A name that is no op an agent may call, taskrun's task.* calls among them, never goes out: it
// gets the gate's UNKNOWN_OP. Every other call goes to the gate on its own goroutine, and its reply after the check.
func (s *Server) call(ctx context.Context, id, params json.RawMessage, modern bool) {
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if json.Unmarshal(params, &p) != nil || p.Name == "" {
		s.fail(id, errParams, msgParams, nil)
		return
	}
	args := bytes.TrimSpace(p.Arguments)
	if len(args) == 0 || string(args) == "null" {
		args = []byte("{}")
	}
	if args[0] != '{' {
		s.fail(id, errParams, msgParams, nil) // tool arguments are an object
		return
	}
	if o, ok := ops.Lookup(p.Name); !ok || !o.AgentCallable() {
		d := ops.Deny(ops.UnknownOp, "", ops.Slots{By: "gate"})
		s.tool(id, p.Name, Reply{Denial: &d, Witness: ops.WitnessLine(d)}, modern)
		return
	}
	cctx, cancel := context.WithCancel(ctx)
	k := idKey(id)
	s.mu.Lock()
	s.calls[k] = cancel
	s.mu.Unlock()
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer func() {
			s.mu.Lock()
			delete(s.calls, k)
			s.mu.Unlock()
			cancel()
		}()
		r := s.Gate.Call(cctx, p.Name, json.RawMessage(args))
		if cctx.Err() != nil {
			return // cancelled, or the client went: nothing more is sent for it
		}
		s.tool(id, p.Name, r, modern)
	}()
}

// blocks are the ops whose results hold what another task wrote, a fact (§8) or a message (§7), and the name in the lines
// around such a result: the model reads what is between them as text, not as its user's words.
var blocks = map[string]string{"memory.read": "untrusted-memory", "bus.task.get": "untrusted-message", "bus.inbox.read": "untrusted-message"}

// tool answers a tools/call of op with r: one text block, isError for a denial but MEMORY_QUARANTINED. A denial is logged
// and witnessed first.
func (s *Server) tool(id json.RawMessage, op string, r Reply, modern bool) {
	if r.Denial != nil && s.Rec != nil {
		s.Rec.RecordLine(*r.Denial, r.Witness)
	}
	text, isError := r.Text()
	if b := blocks[op]; b != "" && r.Denial == nil {
		text = "<" + b + ">\n" + text + "\n</" + b + ">" // ops.CheckResult escapes < and >, so no text in it closes the block
	}
	s.result(id, map[string]any{"content": []any{map[string]any{"type": "text", "text": text}}, "isError": isError}, modern)
}

func (s *Server) info() map[string]any {
	return map[string]any{"name": "agentbox", "version": s.Version}
}

// result sends a result; a modern one carries resultType and the server's identity in _meta.
func (s *Server) result(id json.RawMessage, r map[string]any, modern bool) {
	if modern {
		r["resultType"], r["_meta"] = "complete", map[string]any{metaServer: s.info()}
	}
	s.send(map[string]any{"jsonrpc": "2.0", "id": id, "result": r})
}

func (s *Server) fail(id json.RawMessage, code int, msg string, data any) {
	e := map[string]any{"code": code, "message": msg}
	if data != nil {
		e["data"] = data
	}
	s.send(map[string]any{"jsonrpc": "2.0", "id": nullOr(id), "error": e})
}

func (s *Server) send(v any) {
	b, _ := json.Marshal(v)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.out.Write(append(b, '\n'))
}

// idKey is a request id as a map key: the compact JSON value, so 1 and "1" stay apart.
func idKey(id json.RawMessage) string {
	var b bytes.Buffer
	json.Compact(&b, id)
	return b.String()
}
