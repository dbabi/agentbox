package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/taskrun"
)

// lineGate serves sock: each connection's lines get reply(line), one line each; it records every request line.
func lineGate(t *testing.T, reply func(req string) string) (sock string, got func() []string) {
	dir, err := os.MkdirTemp("/tmp", "gc") // sun_path is 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock = filepath.Join(dir, "gate.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var reqs []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				sc.Buffer(make([]byte, 4096), 1<<20) // a line over the gate's cap
				for sc.Scan() {
					mu.Lock()
					reqs = append(reqs, sc.Text())
					mu.Unlock()
					if r := reply(sc.Text()); r != "" {
						io.WriteString(c, r+"\n")
					}
				}
			}()
		}
	}()
	return sock, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), reqs...) }
}

// recordTo points the in-task log and witness at a temp FIFO with rootd's read end open, for the test's life.
func recordTo(t *testing.T) func() []string {
	dir, _ := os.MkdirTemp("/tmp", "rec")
	t.Cleanup(func() { os.RemoveAll(dir) })
	old := inTask
	inTask = &taskrun.Recorder{Log: filepath.Join(dir, "denials.jsonl"), Witness: filepath.Join(dir, "w")}
	t.Cleanup(func() { inTask = old })
	syscall.Mkfifo(inTask.Witness, 0o600)
	fd, err := syscall.Open(inTask.Witness, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	rd := os.NewFile(uintptr(fd), "w")
	t.Cleanup(func() { rd.Close() })
	return func() []string {
		rd.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		b := make([]byte, 64<<10)
		n, _ := rd.Read(b)
		if n == 0 {
			return nil
		}
		return strings.Split(strings.TrimSuffix(string(b[:n]), "\n"), "\n")
	}
}

func encode(v map[string]any) string { b, _ := json.Marshal(v); return string(b) }

func denialLine(id string, d ops.Denial) string {
	return encode(map[string]any{"jsonrpc": "2.0", "id": json.RawMessage(id), "error": map[string]any{"code": ops.RPCDenial, "message": d.Code, "data": d}})
}

// #101: gate call relays through the in-task check agentbox mcp runs. An honest reply prints byte for byte as the gate
// sent it, exit 0; a denial among them is logged and witnessed. A reply that fails prints only BROKER_UNAVAILABLE{gate},
// exits 1, and writes its log entry and malformed witness line.
func TestGateCallRelay(t *testing.T) {
	const canary = "CANARY-gate-call"
	p := ids.New(ids.Pending)
	push := `{"jsonrpc":"2.0","id":1,"method":"repo.push","params":{"remote":"origin","ref":"refs/heads/agent/a/x","oid":"` + strings.Repeat("a", 40) + `"}}`
	status := `{"jsonrpc":"2.0","id":"s","method":"ask.status","params":{"id":"` + p + `"}}`
	view := func(id string) string {
		return encode(map[string]any{"jsonrpc": "2.0", "id": "s", "result": ops.StatusReply{Asks: ops.Asks{Max: 3, Left: 3}, Open: []string{},
			Ask: &ops.AskRow{ID: id, Op: "repo.push", State: "pending", Channel: "cli", ExpiresAt: 1_800_000_000_000}}})
	}
	sig := ops.Deny(ops.NeedsSignature, "", ops.Slots{Op: "repo.push", By: "floor", Pending: p, Reason: "signed"})
	limit := int64(gate.MaxAskRequest)
	capped := ops.Deny(ops.CapReached, "body_bytes", ops.Slots{By: "gate", Limit: &limit}) // #355: names no op
	long := `{"jsonrpc":"2.0","id":1,"method":"repo.create","params":{"name":"` + strings.Repeat("a", gate.MaxRequest) + `"}}`
	unread := `{"jsonrpc":"2.0","id":1,"method":"file.write","params":{"path":"/srv/app/a","content":"` + strings.Repeat("a", gate.MaxAskRequest) + `"}}`
	for _, c := range []struct {
		name, req, reply string
		ok               bool
		witness          string // the witness line's tail, "" for none
	}{
		{"a denial", push, denialLine("1", sig), true, " repo.push NEEDS_SIGNATURE floor"},
		{"an ask.status view", status, view(p), true, ""},
		{"a result", `{"jsonrpc":"2.0","id":2,"method":"repo.create","params":{"name":"app"}}`,
			encode(map[string]any{"jsonrpc": "2.0", "id": 2, "result": map[string]any{"opId": ids.New(ids.Op)}}), true, ""},
		{"an unknown op, at the gate", `{"jsonrpc":"2.0","id":1,"method":"file.delete","params":{}}`,
			denialLine("1", ops.Deny(ops.UnknownOp, "", ops.Slots{By: "gate"})), true, " - UNKNOWN_OP gate"},
		{"task.taint_self", `{"jsonrpc":"2.0","id":1,"method":"task.taint_self","params":{"source":"cache:go"}}`,
			encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{}}), true, ""},
		{"free text in a denial", push, strings.Replace(denialLine("1", sig), `"msg":"`, `"msg":"`+canary, 1), false, " repo.push BROKER_UNAVAILABLE forwarder malformed"},
		{"a view for another id", status, view(ids.New(ids.Pending)), false, " ask.status BROKER_UNAVAILABLE forwarder malformed"},
		{"a PR URL", `{"jsonrpc":"2.0","id":1,"method":"gh.pr.create","params":{}}`,
			encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"opId": ids.New(ids.Op), "result": map[string]any{"url": canary}}}), false,
			" gh.pr.create BROKER_UNAVAILABLE forwarder malformed"},
		{"a non-denial error", push, `{"jsonrpc":"2.0","id":1,"error":{"code":-32001,"message":"` + canary + `"}}`, false, " repo.push BROKER_UNAVAILABLE forwarder malformed"},
		{"a broker stand-in's line", "x", `{"ok":true,"pid":42,"note":"` + canary + `"}`, false, " - BROKER_UNAVAILABLE forwarder malformed"},
		{"a cap with no op, for a line over the cap", long, denialLine("null", capped), true, " repo.create CAP_REACHED gate"},
		{"a cap with no op, for a line past what the gate reads", unread, denialLine("null", capped), true, " - CAP_REACHED gate"}, // #676
		{"a cap with no op, for a short line", push, denialLine("null", capped), false, " repo.push BROKER_UNAVAILABLE forwarder malformed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			lines := recordTo(t)
			sock, _ := lineGate(t, func(string) string { return c.reply })
			out, err := stdout(t, func() error { return run([]string{"gate", "call", "--socket", sock, c.req}) })
			got := strings.TrimSuffix(string(out), "\n")
			switch {
			case c.ok && (err != nil || got != c.reply):
				t.Errorf("%v, printed %s, want %s", err, got, c.reply)
			case !c.ok && (err == nil || strings.Contains(got, canary) || !strings.Contains(got, `"message":"BROKER_UNAVAILABLE"`)):
				t.Errorf("%v, printed %s", err, got)
			}
			w := lines()
			if c.witness == "" && len(w) != 0 || c.witness != "" && (len(w) != 1 || !strings.HasSuffix(w[0], c.witness)) {
				t.Errorf("witness %q, want ...%s", w, c.witness)
			}
			if ds := taskrun.Recent(inTask.Log, 5); (len(ds) == 1) != (c.witness != "") {
				t.Errorf("log %+v", ds)
			}
		})
	}
}

// #101: ask wait per state. It loops ask.status{id, waitMs <= 25000}, follows next at most 8 hops, prints the last
// reply it checked, and exits 0 executed, 77 any other final state, 75 when --max passes, 1 on a denial no retry
// changes, 2 on usage.
func TestAskWait(t *testing.T) {
	first := ids.New(ids.Pending)
	chain := []string{first}
	for range 9 {
		chain = append(chain, ids.New(ids.Pending))
	}
	row := func(id, state, next string) string {
		return encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": ops.StatusReply{Asks: ops.Asks{Max: 3, Left: 3}, Open: []string{},
			Ask: &ops.AskRow{ID: id, Op: "repo.push", State: state, Next: next, Channel: "cli", ExpiresAt: 1_800_000_000_000}}})
	}
	busy := ops.Deny(ops.CapReached, "connections", ops.Slots{By: "gate", Limit: new(int64)})
	for _, c := range []struct {
		name  string
		max   string
		reply func(n int, id string) string // the nth call's reply, for the id it asked about
		code  int
		ids   int // the distinct ids it asked about
	}{
		{"executed", "10s", func(n int, id string) string {
			if n < 2 {
				return row(id, "pending", "")
			}
			return row(id, "executed", "")
		}, waitExecuted, 1},
		{"denied", "10s", func(_ int, id string) string { return row(id, "denied", "") }, waitEnded, 1},
		{"expired", "10s", func(_ int, id string) string { return row(id, "expired", "") }, waitEnded, 1},
		{"re-pended, then executed", "10s", func(_ int, id string) string {
			if id == first {
				return row(id, "refused", chain[1])
			}
			return row(id, "executed", "")
		}, waitExecuted, 2},
		{"re-pended 9 times: 8 hops", "10s", func(_ int, id string) string {
			for i, x := range chain[:9] {
				if x == id {
					return row(id, "refused", chain[i+1])
				}
			}
			return row(id, "executed", "")
		}, waitEnded, 9},
		{"still open at --max", "1s", func(_ int, id string) string { time.Sleep(20 * time.Millisecond); return row(id, "approved", "") }, waitOpen, 1},
		{"another task's id", "10s", func(int, string) string {
			return denialLine("1", ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: "ask.status", By: "floor"}))
		}, waitDenied, 1},
		{"a retry denial, then executed", "10s", func(n int, id string) string {
			if n == 0 {
				return denialLine("null", busy)
			}
			return row(id, "executed", "")
		}, waitExecuted, 1},
		{"a reply that fails the check, then --max", "1500ms", func(int, string) string { return row(ids.New(ids.Pending), "executed", "") }, waitOpen, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			recordTo(t)
			var mu sync.Mutex
			n, asked := 0, map[string]bool{}
			sock, _ := lineGate(t, func(req string) string {
				var r struct {
					Method string
					Params struct {
						ID     string
						WaitMs *int64
					}
				}
				json.Unmarshal([]byte(req), &r)
				if r.Method != "ask.status" || r.Params.WaitMs == nil || *r.Params.WaitMs > 25000 || *r.Params.WaitMs < 0 {
					t.Errorf("request %s", req)
				}
				mu.Lock()
				i := n
				n++
				asked[r.Params.ID] = true
				mu.Unlock()
				return c.reply(i, r.Params.ID)
			})
			old := gateSock
			gateSock = sock
			defer func() { gateSock = old }()
			out, err := stdout(t, func() error { return cmdAsk([]string{"wait", first, "--max", c.max}) })
			code := 0
			var ec exitCode
			if errors.As(err, &ec) {
				code = int(ec)
			} else if err != nil {
				t.Fatal(err)
			}
			mu.Lock()
			defer mu.Unlock()
			if code != c.code || len(asked) != c.ids || len(out) == 0 {
				t.Errorf("exit %d after %d ids, printed %q; want exit %d after %d", code, len(asked), out, c.code, c.ids)
			}
		})
	}
	for _, args := range [][]string{{"wait"}, {"wait", "T42"}, {"wait", first, "x"}, {"wait", first, "--max", "0s"}, {"status", first}, {}} {
		if err := cmdAsk(args); !errors.Is(err, errUsage) {
			t.Errorf("ask %q: %v, want a usage error (exit 2)", args, err)
		}
	}
}
