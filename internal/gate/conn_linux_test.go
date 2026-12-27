package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/broker"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/proxy"
	"golang.org/x/sys/unix"
)

// served sends one line on c and reports whether a reply line came back within d.
func served(t *testing.T, c net.Conn, d time.Duration) bool {
	t.Helper()
	if _, err := c.Write([]byte("not json\n")); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(d))
	_, err := bufio.NewReader(c).ReadBytes('\n')
	return err == nil
}

func dial(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// capReply sends one line on c and returns the denial of its reply, if the reply is a gate denial.
func capReply(t *testing.T, c net.Conn) (ops.Denial, bool) {
	t.Helper()
	c.Write([]byte("not json\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(c).ReadBytes('\n')
	var rep struct {
		Error struct {
			Code int
			Data ops.Denial
		}
	}
	if err != nil || json.Unmarshal(line, &rep) != nil || rep.Error.Code != ops.RPCDenial {
		return ops.Denial{}, false
	}
	return rep.Error.Data, true
}

// #221, #115: a task that holds MaxConns connections open gets CAP_REACHED{connections} at once for one more, and its
// connection closes; another task's socket still answers, so one task can't fill agentboxd's fd table; once one of the
// held connections closes, a new one is served.
func TestConnCap(t *testing.T) {
	s, t1 := newServer(t, nil)
	t2 := addTask(t, s, "T2")
	var held []net.Conn
	for range MaxConns {
		c := dial(t, t1.path)
		if !served(t, c, 5*time.Second) {
			t.Fatalf("connection %d of %d not served", len(held)+1, MaxConns)
		}
		held = append(held, c)
	}
	extra := dial(t, t1.path)
	d, ok := capReply(t, extra)
	if !ok || d.Code != "CAP_REACHED" || d.What != "connections" || d.By != "gate" || d.Next != ops.Retry || d.Limit == nil || *d.Limit != MaxConns {
		t.Fatalf("a connection over the cap of %d: %+v", MaxConns, d)
	}
	if _, err := extra.Read(make([]byte, 1)); err == nil {
		t.Fatal("the refused connection stayed open")
	}
	if !served(t, dial(t, t2.path), 5*time.Second) {
		t.Fatal("another task's socket stopped answering")
	}
	held[0].Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if d, ok := capReply(t, dial(t, t1.path)); !ok || d.Code != "CAP_REACHED" {
			break // the gate's own reply to "not json": served
		}
		if time.Now().After(end) {
			t.Fatal("no connection was served once a slot freed")
		}
	}
}

// #457: each of the gate's own admission refusals on a task's socket, a line over its cap and one connection too many,
// goes through Deny (agentboxd's audit.Coalescer) as a DENY that names the task and its agent; a repeat in its minute
// gets the first one's id in its reply and sends no record, and the task's revoke sends each window's count.
func TestAdmissionDeny(t *testing.T) {
	recs := make(chan map[string]any, 16)
	c := &audit.Coalescer{Send: func(r map[string]any) error { recs <- r; return nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	record := func(task, what string) {
		t.Helper()
		select {
		case r := <-recs:
			if r["type"] != "DENY" || r["code"] != "CAP_REACHED" || r["what"] != what || r["by"] != "gate" || r["task"] != task ||
				r["agent"] != "claude" || r["count"] != int64(1) {
				t.Fatalf("record %v, want CAP_REACHED{%s} by gate for %s", r, what, task)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no record of %s", what)
		}
	}
	// a line over the cap, twice, on a socket with slots to spare
	s, _ := newServer(t, nil, func(s *Server) { s.Deny, s.Revoked = c.Deny, c.Flush })
	const line, conns = "task_01JAAAAAAAAAAAAAAAAAAAAAAA", "task_01JBBBBBBBBBBBBBBBBBBBBBBB"
	tk := addTask(t, s, line)
	long := func() ops.Denial {
		cn := dial(t, tk.path)
		go cn.Write(append(bytes.Repeat([]byte("x"), MaxAskRequest+1), '\n'))
		cn.SetReadDeadline(time.Now().Add(5 * time.Second))
		l, _ := bufio.NewReader(cn).ReadBytes('\n')
		var rep struct{ Error struct{ Data ops.Denial } }
		json.Unmarshal(l, &rep)
		cn.Close()
		return rep.Error.Data
	}
	first := long()
	if first.Code != "CAP_REACHED" || first.What != "body_bytes" {
		t.Fatalf("a line over the cap: %+v", first)
	}
	record(line, "body_bytes")
	if d := long(); d.ID != first.ID {
		t.Fatalf("a repeat in the minute: %+v, want the first one's id %s", d, first.ID)
	}
	// one connection too many, twice, on a socket of one slot
	s1, _ := newServer(t, nil, func(s *Server) { s.Deny, s.Revoked, s.Conns = c.Deny, c.Flush, 1 })
	tk1 := addTask(t, s1, conns)
	if !served(t, dial(t, tk1.path), 5*time.Second) {
		t.Fatal("the task's one connection is not served")
	}
	var ids []string
	for range 2 {
		d, ok := capReply(t, dial(t, tk1.path))
		if !ok || d.What != "connections" {
			t.Fatalf("one connection too many: %+v", d)
		}
		ids = append(ids, d.ID)
	}
	record(conns, "connections")
	if ids[1] != ids[0] {
		t.Fatalf("the refusals got ids %v: want the first one's twice", ids)
	}
	s.revoke(line)
	s1.revoke(conns)
	got := map[string]map[string]any{}
	for range 2 {
		select {
		case r := <-recs:
			got[r["what"].(string)] = r
		case <-time.After(5 * time.Second):
			t.Fatalf("the revokes sent %d window counts, want 2", len(got))
		}
	}
	if got["body_bytes"]["id"] != first.ID || got["body_bytes"]["count"] != int64(2) || got["connections"]["id"] != ids[0] ||
		got["connections"]["count"] != int64(2) {
		t.Fatalf("at the revokes: %v, want each window's count of 2 under its id", got)
	}
}

// failing fails its first n Accepts with err.
type failing struct {
	net.Listener
	n   int
	err unix.Errno
}

func (f *failing) Accept() (net.Conn, error) {
	if f.n > 0 {
		f.n--
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept4", f.err)}
	}
	return f.Listener.Accept()
}

func listen(t *testing.T) (net.Listener, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "gate") // sun_path is short: t.TempDir is too long
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "s.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l, p
}

// #221: EMFILE, ENFILE, ENOBUFS and ENOMEM don't end a task socket's accept loop or ServeControl; any other error
// ends them, as before.
func TestAcceptRetry(t *testing.T) {
	for _, e := range []unix.Errno{unix.EMFILE, unix.ENFILE, unix.ENOBUFS, unix.ENOMEM} {
		l, p := listen(t)
		s := &Server{}
		tk := &task{id: "T9", uid: uint32(os.Getuid()), ln: &failing{l, 3, e}, conns: map[net.Conn]bool{}}
		go s.accept(tk)
		if !served(t, dial(t, p), 5*time.Second) {
			t.Fatalf("%v: the task's accept loop ended", e)
		}
	}
	l, _ := listen(t)
	if _, err := broker.AcceptRetry(&failing{l, 1, unix.EINVAL}, "test"); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("EINVAL: %v", err)
	}

	l, p := listen(t)
	s := &Server{}
	errc := make(chan error, 1)
	go func() { errc <- s.ServeControl(&failing{l, 3, unix.EMFILE}) }()
	c := dial(t, p)
	c.Write([]byte(`{"call":"list"}` + "\n"))
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	// uid 0 gets the list, anyone else the close after SO_PEERCRED; either way the connection was accepted
	if _, err := bufio.NewReader(c).ReadBytes('\n'); errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatal("ServeControl stopped accepting after EMFILE")
	}
	l.Close()
	if err := <-errc; !errors.Is(err, net.ErrClosed) {
		t.Fatalf("ServeControl returned %v, want the listener closed", err)
	}
}

// #958, #961: rootd hangs up when it gives up on a decision and when it dies, and a decision that had no turn by then doesn't take
// place. It does for a rootd that only has no more to send.
func TestFactHungUp(t *testing.T) {
	r := newMemRig(t)
	l, p := listen(t)
	for _, c := range []struct {
		name string
		then func(*net.UnixConn) error
		want string
	}{
		{"waits", func(*net.UnixConn) error { return nil }, memory.Active},
		{"half-closes", (*net.UnixConn).CloseWrite, memory.Active},
		{"hangs up", (*net.UnixConn).Close, memory.Quarantined},
	} {
		f, rootd := r.put(t), dial(t, p).(*net.UnixConn)
		line, err := json.Marshal(with(decision(f), "call", "memory.release"))
		if err == nil {
			_, err = rootd.Write(append(line, '\n'))
		}
		conn, aerr := l.Accept()
		if err = errors.Join(err, aerr, c.then(rootd)); err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() { defer close(done); defer conn.Close(); r.s.fromRootd(conn.(*net.UnixConn)) }()
		if c.want == memory.Active {
			if rep, err := bufio.NewReader(rootd).ReadString('\n'); rep != `{"ok":true,"state":"active"}`+"\n" {
				t.Errorf("rootd asks for a release and %s: the answer %q, %v", c.name, rep, err)
			}
			rootd.Close()
		}
		<-done
		if got := r.row(t, f.ID)["state"]; got != c.want {
			t.Errorf("rootd asks for a release and %s: the fact is %v, want %s", c.name, got, c.want)
		}
	}
}

// #221: a read that fails, at the idle deadline or because revoke closed the connection, ends that connection only.
// ReadMsgUnix returns n = -1 with such an error, which lines once sliced with, so agentboxd panicked.
func TestReadErrorEndsConnection(t *testing.T) {
	l, p := listen(t)
	dial(t, p) // open and silent until the test ends, past the server's deadline
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan bool)
	go func() {
		(&Server{}).lines(nil, c.(*net.UnixConn), 50*time.Millisecond, MaxRequest, func([]byte) ([]byte, func(bool)) { return nil, nil })
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("lines did not end at its idle deadline")
	}

	s, tk := newServer(t, nil)
	held := dial(t, tk.path)
	if !served(t, held, 5*time.Second) {
		t.Fatal("not served")
	}
	time.Sleep(100 * time.Millisecond) // the server is back in its read
	s.revoke("T1")
	held.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := held.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection outlived revoke")
	}
}

// A Conn handler (the proxy) gets each task connection past the peer check, with its task, agent and chain: bytes flow both
// ways, Conns caps how many it serves at once and Busy answers one more (#115), ancillary data closes the connection,
// and so does revoke.
func TestConnHandler(t *testing.T) {
	who := make(chan string, 8)
	s, _ := newServer(t, nil, func(s *Server) {
		s.Conn = func(task, agent string, chain []string, c net.Conn) {
			who <- task + " " + agent + " " + strings.Join(chain, " ")
			io.Copy(c, c) // echo until the connection ends
		}
		s.Conns = 2
		s.Busy = func(task string, c net.Conn, limit int64) { fmt.Fprintf(c, "busy %s %d\n", task, limit) }
	})
	tk := addTask(t, s, "T2")
	echo := func(c net.Conn, d time.Duration) bool {
		c.Write([]byte("ping"))
		c.SetReadDeadline(time.Now().Add(d))
		b := make([]byte, 4)
		_, err := io.ReadFull(c, b)
		return err == nil && string(b) == "ping"
	}
	c1, c2 := dial(t, tk.path), dial(t, tk.path)
	if !echo(c1, 5*time.Second) || !echo(c2, 5*time.Second) || <-who != "T2 claude agent:claude" {
		t.Fatal("the handler did not serve the task's connections")
	}
	c3 := dial(t, tk.path) // over Conns: Busy's answer, then the close
	c3.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(c3); err != nil || string(b) != "busy T2 2\n" {
		t.Fatalf("a connection over Conns: %q %v", b, err)
	}
	c1.Close()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if c3 = dial(t, tk.path); echo(c3, time.Second) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("no connection was served once a slot freed")
		}
	}
	f, err := os.Open("/dev/null")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, _, err := c2.(*net.UnixConn).WriteMsgUnix([]byte("x"), unix.UnixRights(int(f.Fd())), nil); err != nil {
		t.Fatal(err)
	}
	c2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c2.Read(make([]byte, 8)); err == nil {
		t.Fatalf("a connection that passed a descriptor stayed open (read %d bytes)", n)
	}
	s.revoke("T2")
	c3.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := c3.Read(make([]byte, 1)); err == nil {
		t.Fatal("the connection outlived revoke")
	}
}

// allocs is how many bytes the whole process allocates while f runs.
func allocs(f func()) uint64 {
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	f()
	runtime.ReadMemStats(&m1)
	return m1.TotalAlloc - m0.TotalAlloc
}

// flooded is how many goroutines and how many bytes of live heap the process added since g0 and h0, a liveHeap. Both
// heap reads collect twice, so the regexp scratch space that a burst of denials leaves in a sync.Pool, about 36 KiB for
// each denial made at once, counts at neither end (#785, as #693 found in FuzzConnAdmission).
func flooded(g0 int, h0 uint64) (int, int64) {
	g := runtime.NumGoroutine() - g0
	return g, int64(liveHeap()) - int64(h0)
}

// #115: the gate socket's caps hold with bounded memory. A line of 16 MiB, 32 times MaxAskRequest (#357), gets
// CAP_REACHED{body_bytes} for under 8 times MaxAskRequest of allocation, not the line. A task holds its MaxConns connections,
// each with a line that stops partway, and opens 100 more, each with a line partway too: each of those gets
// CAP_REACHED{connections} at once or, past the 64 goroutines that answer refused connections, a close. The flood adds
// no more goroutines than the served connections and that pool, and under 1 MiB of heap.
func TestConnCapMemory(t *testing.T) {
	_, tk := newServer(t, nil)
	fill := bytes.Repeat([]byte("x"), 64<<10)
	c := dial(t, tk.path)
	var d ops.Denial
	var ok bool
	n := allocs(func() {
		for range 256 { // until the gate hangs up
			if _, err := c.Write(fill); err != nil {
				break
			}
		}
		d, ok = capReply(t, c)
	})
	if !ok || d.Code != "CAP_REACHED" || d.What != "body_bytes" || d.Limit == nil || *d.Limit != MaxAskRequest || n > 8*MaxAskRequest {
		t.Errorf("a 16 MiB line: %+v, %d KiB allocated", d, n>>10)
	}
	t.Logf("a 16 MiB line: %s{%s}, %d KiB allocated", d.Code, d.What, n>>10)
	h0 := liveHeap()
	g0 := runtime.NumGoroutine()
	var held []net.Conn
	for range MaxConns {
		h := dial(t, tk.path)
		if !served(t, h, 5*time.Second) {
			t.Fatalf("connection %d of %d not served", len(held)+1, MaxConns)
		}
		h.Write([]byte(`{"jsonrpc":"2.0"`))
		held = append(held, h)
	}
	flood := make([]net.Conn, 100)
	for i := range flood { // lines partway too, which would each hold a slot and its buffers if they got one
		flood[i] = dial(t, tk.path)
		flood[i].Write([]byte(`{"jsonrpc":"2.0"`))
	}
	answered := 0
	for _, c := range flood { // before the heap: a denial still being made holds scratch space of its own (flooded)
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(c).ReadBytes('\n')
		if err != nil {
			continue // past the pool: closed unanswered
		}
		var rep struct{ Error struct{ Data ops.Denial } }
		if json.Unmarshal(line, &rep) != nil || rep.Error.Data.Code != "CAP_REACHED" || rep.Error.Data.What != "connections" {
			t.Errorf("a connection past the cap: %q", line)
		}
		answered++
	}
	g, heap := flooded(g0, h0) // the gate still waits a second for each answered one to hang up
	if g > MaxConns+64+8 || heap > 1<<20 {
		t.Errorf("%d held connections and 100 more: %d more goroutines, %d KiB more heap", MaxConns, g, heap>>10)
	}
	if answered == 0 {
		t.Error("no connection past the cap got CAP_REACHED{connections}")
	}
	t.Logf("%d held connections and 100 more: %d more goroutines, %d KiB more heap; %d answered", len(held), g, heap>>10, answered)
}

// #115, #285: the proxy socket's connection cap holds with bounded memory. A task holds its proxy.MaxConns connections,
// each with a CONNECT head that stops partway, and opens 100 more: each of those gets 429 CAP_REACHED{connections}
// (limit 64, from the proxy's Busy) at once or, past the 64 goroutines that answer refused connections, a close. The
// 164 connections add no more goroutines than the served ones and that pool, and under 2 MiB of heap.
func TestProxyConnCapMemory(t *testing.T) {
	px := &proxy.Server{Deny: func(r ops.DenyRecord) string { return r.ID }}
	_, tk := newServer(t, nil, func(s *Server) { s.Name, s.Conns, s.Conn, s.Busy = "proxy", proxy.MaxConns, px.Serve, px.Busy })
	head := "CONNECT reg.example.com:443 HTTP/1.1\r\nX: a\r\n" // the proxy waits 10 s for the rest of it
	h0 := liveHeap()
	g0 := runtime.NumGoroutine()
	for range proxy.MaxConns {
		io.WriteString(dial(t, tk.path), head)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		tk.mu.Lock()
		n := len(tk.conns)
		tk.mu.Unlock()
		if n == proxy.MaxConns {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("%d of %d connections served", n, proxy.MaxConns)
		}
	}
	flood := make([]net.Conn, 100)
	for i := range flood {
		flood[i] = dial(t, tk.path)
		io.WriteString(flood[i], head)
	}
	answered := 0
	for _, c := range flood { // before the heap, as in TestConnCapMemory
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		if err != nil {
			continue // past the pool: closed unanswered
		}
		_, h, ok := ops.ParseDenialHeader(resp.Header.Get(ops.DenialHeaderName))
		if resp.StatusCode != 429 || !ok || h.Code != "CAP_REACHED" || h.What != "connections" || h.Limit == nil || *h.Limit != proxy.MaxConns {
			t.Errorf("a connection past the cap: %s %s", resp.Status, resp.Header.Get(ops.DenialHeaderName))
		}
		answered++
	}
	g, heap := flooded(g0, h0)
	if g > 2*proxy.MaxConns+8 || heap > 2<<20 {
		t.Errorf("%d held connections and 100 more: %d more goroutines, %d KiB more heap", proxy.MaxConns, g, heap>>10)
	}
	if answered == 0 {
		t.Error("no connection past the cap got CAP_REACHED{connections}")
	}
	t.Logf("%d held connections and 100 more: %d more goroutines, %d KiB more heap; %d answered", proxy.MaxConns, g, heap>>10, answered)
}

// #115: a line over MaxRequest, and a line that stops partway past the idle deadline, each get a typed CAP_REACHED
// before the connection closes; an idle connection with nothing sent just closes.
func TestLineCaps(t *testing.T) {
	for _, c := range []struct {
		name, what string
		send       []byte
	}{{"a line over MaxRequest", "body_bytes", bytes.Repeat([]byte("x"), MaxRequest+2)}, {"a stalled line", "read_timeout", []byte(`{"jsonrpc":"2.0"`)}} {
		l, p := listen(t)
		cl := dial(t, p)
		sc, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		go (&Server{}).lines(nil, sc.(*net.UnixConn), 200*time.Millisecond, MaxRequest, func([]byte) ([]byte, func(bool)) { return []byte("{}"), nil })
		go cl.Write(c.send)
		cl.SetReadDeadline(time.Now().Add(5 * time.Second))
		line, err := bufio.NewReader(cl).ReadBytes('\n')
		var rep struct {
			Error struct {
				Code    int
				Message string
				Data    ops.Denial
			}
		}
		if err != nil || json.Unmarshal(line, &rep) != nil || rep.Error.Code != ops.RPCDenial || rep.Error.Data.Code != "CAP_REACHED" || rep.Error.Data.What != c.what {
			t.Errorf("%s: %q %v", c.name, line, err)
		}
	}
}

// #357: each line protocol's own cap. A task's gate socket reads an ask.batch line of MaxAskRequest bytes and answers
// it; a byte more is CAP_REACHED{body_bytes} with limit MaxAskRequest and the connection closes. A broker stand-in on
// a task socket (Handle) keeps MaxRequest, as svc-gate.sock does (ServeControl).
func TestAskLineCap(t *testing.T) {
	var forwarded int
	_, tk := newServer(t, func(map[string]any) ([]byte, error) {
		forwarded++
		return json.Marshal(map[string]any{"ok": false, "denial": ops.Deny(ops.FloorNever, "never_available", ops.Slots{Op: "ask.batch", By: "floor"})})
	})
	push := `{"name":"repo.push","args":{"remote":"origin","ref":"refs/heads/agent/claude/x","oid":"` + strings.Repeat("a", 40) + `"}}`
	line := func(n int) []byte {
		l := `{"jsonrpc":"2.0","id":1,"method":"ask.batch","params":{"shape":"push+pr","ops":[` + push + `]}}`
		return []byte(l[:len(l)-1] + strings.Repeat(" ", n-len(l)) + "}\n")
	}
	reply := func(c net.Conn, b []byte) (ops.Denial, error) {
		go c.Write(b)
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		l, err := bufio.NewReader(c).ReadBytes('\n')
		var rep struct{ Error struct{ Data ops.Denial } }
		json.Unmarshal(l, &rep)
		return rep.Error.Data, err
	}
	if d, err := reply(dial(t, tk.path), line(MaxAskRequest)); err != nil || d.Code != "FLOOR_NEVER" || forwarded != 1 {
		t.Errorf("an ask.batch line of MaxAskRequest bytes: %+v %v, forwarded %d", d, err, forwarded)
	}
	c := dial(t, tk.path)
	if d, err := reply(c, line(MaxAskRequest+1)); err != nil || d.Code != "CAP_REACHED" || d.What != "body_bytes" || *d.Limit != MaxAskRequest || forwarded != 1 {
		t.Errorf("a byte more: %+v %v", d, err)
	}
	if b, err := io.ReadAll(c); len(b) != 0 || err != nil {
		t.Errorf("after the long line: %q %v", b, err)
	}
	_, bt := newServer(t, nil, func(s *Server) { s.Handle = func(string, []byte) []byte { return []byte("{}") } })
	if d, err := reply(dial(t, bt.path), line(MaxRequest+1)); err != nil || d.Code != "CAP_REACHED" || *d.Limit != MaxRequest {
		t.Errorf("a broker stand-in, a byte past MaxRequest: %+v %v", d, err)
	}
}
