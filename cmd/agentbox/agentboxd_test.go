package main

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ops"
)

// #221: gate call fails on a denial the in-task check refuses: the legacy shape, one for another op, or a message that
// is not its code; a valid denial, a result and a non-denial error pass.
func TestGateCallChecksDenial(t *testing.T) {
	req := []byte(`{"jsonrpc":"2.0","id":1,"method":"file.write","params":{"path":"p","content":"c"}}`)
	rpc := func(msg string, d []byte) []byte {
		return []byte(`{"jsonrpc":"2.0","id":1,"error":{"code":-32010,"message":"` + msg + `","data":` + string(d) + `}}`)
	}
	d := ops.Deny(ops.AuditUnavailable, "", ops.Slots{Op: "file.write", By: "floor"}).JSON()
	for _, ok := range [][]byte{rpc("AUDIT_UNAVAILABLE", d), []byte(`{"jsonrpc":"2.0","id":1,"result":{"opId":"op_1"}}`),
		[]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}`)} {
		if err := checkDenial(req, ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	legacy := []byte(`{"v":1,"id":"dn_01M7YTS6V13PDAY7ZA2V14TKFS","code":"INVALID_ARGS","by":"gate","rule":"gate.schema","op":"file.write",` +
		`"next":"fix","subject":{"field":"/content"},"msg":"x","remedy":[{"fix":{"field":"/content","expect":"a required string"}}]}`)
	other := ops.Deny(ops.AuditUnavailable, "", ops.Slots{Op: "app.start", By: "floor"}).JSON()
	for _, bad := range [][]byte{rpc("INVALID_ARGS", legacy), rpc("AUDIT_UNAVAILABLE", other), rpc("BUSY", d)} {
		if err := checkDenial(req, bad); err == nil || !strings.Contains(err.Error(), "in-task check") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

// #213: audit send and gate call refuse an argument with a newline inside it, before they dial. The peer answers each
// line, so the replies would shift: the CLI would take an earlier line's ACK for the last argument and never read the
// NACK after it, and `agentbox audit send ... && effect` would run the effect after a NACK.
func TestArgsOneLineEach(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "lines") // sun_path is 104 bytes on macOS: t.TempDir is too long
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "peer.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var mu sync.Mutex
	lines := 0
	go func() { // as auditd: one reply per line, in order; it ACKs only a record that says good
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				sc := bufio.NewScanner(c)
				for sc.Scan() {
					mu.Lock()
					lines++
					mu.Unlock()
					rep := `{"ok":false,"code":"INVALID"}`
					if strings.Contains(sc.Text(), "good") {
						rep = `{"ok":true,"seq":1}`
					}
					c.Write([]byte(rep + "\n"))
				}
			}()
		}
	}()
	good, bad := `{"type":"good"}`, `{"type":"bad"}`
	for _, tc := range []struct {
		args  []string
		want  string // in the error; "" for none
		lines int    // that the peer got
	}{
		{[]string{"audit", "send", "--socket", sock, good, good + "\n"}, "", 2},
		{[]string{"audit", "send", "--socket", sock, bad}, "NACK", 1},
		{[]string{"audit", "send", "--socket", sock, good, good + "\n" + bad}, "audit send: argument 2 has a newline inside it", 0},
		{[]string{"gate", "call", "--socket", sock, good, good + "\n" + good}, "gate call: argument 2 has a newline inside it", 0},
	} {
		mu.Lock()
		lines = 0
		mu.Unlock()
		_, err := stdout(t, func() error { return run(tc.args) })
		mu.Lock()
		n := lines
		mu.Unlock()
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) || n != tc.lines {
			t.Errorf("%q: %v, the peer got %d lines; want %q and %d lines", tc.args[4:], err, n, tc.want, tc.lines)
		}
	}
}

// #23: only rootd's task.start registers a task with agentboxd, so gate register and gate revoke are gone: each is an
// unknown subcommand, refused before it dials svc-gate.sock.
func TestGateRegisterGone(t *testing.T) {
	for _, args := range [][]string{{"register", "--task", "T1", "--agent", "a"}, {"revoke", "--task", "T1"}} {
		if err := cmdGate(args); err == nil || err.Error() != `gate: unknown subcommand "`+args[0]+`"` {
			t.Errorf("gate %s: %v", args[0], err)
		}
	}
}

// #303: agentboxd waits 20 min for rootd's reply to a forwarded repo.push, which a standing push policy lets run before
// rootd replies, and 60 s for anything else; gate call waits for each request's op as long, and 10 s more.
func TestForwardWait(t *testing.T) {
	for _, c := range []struct {
		req  map[string]any
		want time.Duration
	}{
		{map[string]any{"op": "task.op", "name": "repo.push"}, 20 * time.Minute},
		{map[string]any{"op": "task.op", "name": "gh.pr.create"}, time.Minute},
		{map[string]any{"op": "task.op", "name": "repo.create"}, time.Minute},
		{map[string]any{"op": "task.start", "name": "repo.push"}, time.Minute},
		{map[string]any{"op": "budget.left"}, time.Minute},
	} {
		if got := forwardWait(c.req); got != c.want {
			t.Errorf("%v: %v, want %v", c.req, got, c.want)
		}
	}
	if opWait("repo.push") != 20*time.Minute || opWait("gh.pr.create") != time.Minute || opWait("") != time.Minute {
		t.Error("opWait")
	}
}
