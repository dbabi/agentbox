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
	"strconv"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/proxy"
	"agentbox/internal/rootd/resolve"
	"golang.org/x/sys/unix"
)

// proxyHead is the proxy's cap on a CONNECT head: past it, 431 CAP_REACHED{header_bytes} (§6.2).
const proxyHead = 16 << 10

// gateReply is the line FuzzConnAdmission's gate handler answers.
const gateReply = `{"jsonrpc":"2.0","id":1,"result":{}}`

// soon is a proxy.sock connection whose read deadlines fall at most d away, so the proxy's 10 s head limit is d.
type soon struct {
	*fdFree
	d time.Duration
}

func (c soon) SetReadDeadline(t time.Time) error {
	if e := time.Now().Add(c.d); !t.IsZero() && t.After(e) {
		t = e
	}
	return c.fdFree.SetReadDeadline(t)
}

// echoUp is the proxy's dialer in FuzzConnAdmission: every CONNECT it lets through goes to a TCP echo at this address.
type echoUp string

func (a echoUp) Dial(ctx context.Context, _ proxy.Holder, _ resolve.Entry) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", string(a))
}

// FuzzConnAdmission (#115) drives two task sockets with a cap of 2 connections each through a schedule the fuzzer
// picks: gate.sock, whose lines time out after 300 ms of silence here (Idle), and proxy.sock, with the proxy as its
// CONNECT handler, whose 10 s head limit is 300 ms here (soon). The schedule opens connections, floods up to 16 at
// once, writes a line's or a CONNECT head's bytes in pieces (lines and heads up to 1 MiB), pauses at most 20 ms,
// half-closes (which cuts a line or a head off), reads and hangs up, for up to 1.5 s (Go's fuzzer takes an input that
// runs for 10 s as a hang). Each answer is one the socket can give for what its client sent and when (admConn.check):
// the gate's reply to a whole line or the proxy's to a whole head within the caps, CAP_REACHED with a what that the
// client's own sends allow, or, for a line or head cut off or a gate connection silent from the start, a close with
// no byte. No more connections are served at once than the cap, every slot and every goroutine that answers a refused
// connection is free soon after the client hangs up, and the live heap grows by at most 1 MiB and 32 KiB a
// connection, though a client can send 1 MiB on each of 32 connections. Each input gets fresh task sockets, so no slot
// of an earlier input counts.
func FuzzConnAdmission(f *testing.F) {
	const conns, limit = 2, 300 * time.Millisecond
	quietLog(f)
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { up.Close() })
	go func() {
		for {
			c, err := up.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(c, c); c.Close() }()
		}
	}()
	eg := f.TempDir()
	if err := os.WriteFile(filepath.Join(eg, "common.list"), []byte("reg.example.com:443\n"), 0o644); err != nil {
		f.Fatal(err)
	}
	px := &proxy.Server{Egress: eg, Dial: echoUp(up.Addr().String()), Record: func(map[string]any) error { return nil },
		Deny: func(r ops.DenyRecord) string { return r.ID }}
	gs, _ := newServer(f, nil, func(s *Server) {
		s.Conns, s.Idle = conns, limit
		s.Handle = func(_ string, l []byte) []byte {
			time.Sleep(time.Duration(l[0]-'0') * 10 * time.Millisecond)
			return []byte(gateReply)
		}
	})
	ps, _ := newServer(f, nil, func(s *Server) {
		s.Name, s.Conns = "proxy", conns
		s.Conn = func(task, agent string, chain []string, c net.Conn) {
			px.Serve(task, agent, chain, soon{c.(*fdFree), limit})
		}
		s.Busy = func(task string, c net.Conn, n int64) { px.Busy(task, soon{c.(*fdFree), limit}, n) }
	})
	pad := bytes.Repeat([]byte("a"), 1<<20)
	gsizes := []int{0, MaxRequest - 1, MaxRequest, MaxRequest + 1, 4 * MaxRequest, 1 << 20}
	psizes := []int{0, proxyHead - 1, proxyHead, proxyHead + 1, 4 * proxyHead, 1 << 20}
	wsizes := []int{1, 2, 7, 100, 1000, 4095, 4097, 64 << 10, 1 << 20, 2 << 20}
	// open dials one connection for a request of about the k%6-th size (0: the shortest): on proxy.sock a CONNECT head
	// to the listed target or, for odd k/6, another one; on gate.sock a line the handler answers after k/6%3*10 ms
	open := func(t *testing.T, onProxy bool, k int, gt, pt *task) *admConn {
		path := gt.path
		if onProxy {
			path = pt.path
		}
		dial := time.Now()
		uc, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}
		c := &admConn{c: uc.(*net.UnixConn), proxy: onProxy, dial: dial}
		c.last = c.dial
		if onProxy {
			c.ok = k/len(psizes)%2 == 0
			target := "reg.example.com:443"
			if !c.ok {
				target = "other.example.com:443"
			}
			pre := []byte("CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n")
			c.segs = [][]byte{pre}
			if n := psizes[k%len(psizes)]; n > 0 {
				c.segs = append(c.segs, []byte("X-Pad: "), pad[:max(n-len(pre)-len("X-Pad: \r\n\r\n"), 0)], []byte("\r\n"))
			}
			c.segs = append(c.segs, []byte("\r\n"))
		} else {
			c.segs = [][]byte{{byte('0' + k/len(gsizes)%3)}, pad[:max(gsizes[k%len(gsizes)], 1)-1], []byte("\n")}
		}
		for _, s := range c.segs {
			c.n += len(s)
		}
		c.size = c.n
		if !onProxy {
			c.size-- // a line's length is without its "\n"
		}
		return c
	}
	served := func(tk *task) int {
		tk.mu.Lock()
		defer tk.mu.Unlock()
		return len(tk.conns)
	}
	tasks := 0
	// an op is three bytes: what, then a connection or a count, then a size or a socket
	const rest = 9 // the wsizes index that sends the whole request
	for _, sched := range [][]byte{
		{0, 0, 0, 1, 0, rest, 4, 0, 0},                                     // a line: the gate's reply
		{0, 0, 1, 1, 0, rest, 4, 0, 0},                                     // a CONNECT to the listed target: 200
		{0, 6, 1, 1, 0, rest, 4, 0, 0},                                     // a CONNECT to another target: 403
		{0, 2, 0, 1, 0, rest, 4, 0, 0},                                     // a line of MaxRequest bytes: the reply
		{0, 3, 0, 1, 0, rest, 4, 0, 0},                                     // a line a byte longer: body_bytes
		{0, 2, 1, 1, 0, rest, 4, 0, 0},                                     // a head of 16 KiB: 200
		{0, 3, 1, 1, 0, rest, 4, 0, 0},                                     // a head a byte longer: 431
		{0, 5, 1, 1, 0, rest, 4, 0, 0},                                     // a head of 1 MiB: 431
		{0, 0, 1, 1, 0, 2, 4, 0, 0},                                        // a head that stops: 408
		{0, 0, 0, 1, 0, 0, 4, 0, 0},                                        // a line that stops: read_timeout
		{0, 0, 0, 4, 0, 0},                                                 // a gate connection silent from the start
		{0, 1, 1, 1, 0, 6, 6, 0, 0, 4, 0, 0},                               // a head cut off: no answer
		{0, 1, 0, 1, 0, 6, 6, 0, 0, 4, 0, 0},                               // a line cut off: no answer
		{0, 0, 1, 0, 0, 1, 1, 0, 2, 1, 1, 2, 0, 0, 1, 1, 2, rest, 4, 2, 0}, // two slow heads, then a third: 429
		{0, 0, 0, 0, 0, 0, 1, 0, 0, 1, 1, 0, 0, 0, 0, 1, 2, rest, 4, 2, 0}, // two slow lines, then a third: connections
		{0, 12, 0, 1, 0, rest, 3, 0, 0, 0, 0, 0, 1, 1, rest, 4, 1, 0},      // a slow reply, a hang-up, then another line
		{5, 15, 0, 5, 15, 1, 2, 20, 0, 4, 3, 0, 4, 20, 0},                  // 16 at once on each socket
		{0, 5, 0, 1, 0, 7, 3, 0, 0, 0, 5, 1, 1, 1, 7, 3, 1, 0},             // hang-ups mid-line and mid-head
		{0, 0, 0, 1, 0, 0, 6, 0, 0, 4, 0, 0, 0, 0, 0, 1, 1, 0, 6, 1, 0, 4, 1, 0, 2, 20, 0, 2, 20, 0, 2, 20, 0, 2, 20, 0, 2, 20, 0,
			2, 20, 0, 2, 20, 0, 2, 20, 0, 2, 20, 0, 0, 0, 0, 1, 2, rest, 4, 2, 0}, // two lines cut off, 180 ms, then a whole one: no slot stays taken
	} {
		f.Add(sched)
	}
	f.Fuzz(func(t *testing.T, sched []byte) {
		tasks++
		id := "F" + strconv.Itoa(tasks)
		gt, pt := fuzzTask(t, gs, id), fuzzTask(t, ps, id)
		stalled := noteStalls()
		defer stalled()
		h0 := liveHeap()
		var cs []*admConn
		defer func() {
			for _, c := range cs {
				c.c.Close()
			}
		}()
		for i, t0 := 0, time.Now(); i+2 < len(sched) && i < 3*64 && time.Since(t0) < 1500*time.Millisecond; i += 3 {
			what, x, y := sched[i]%7, int(sched[i+1]), int(sched[i+2])
			ci := -1
			if len(cs) > 0 {
				ci = x % len(cs)
			}
			var err error
			switch {
			case what == 0 && len(cs) < 32:
				cs = append(cs, open(t, y%2 == 1, x, gt, pt))
			case what == 1 && ci >= 0:
				err = cs[ci].write(wsizes[y%len(wsizes)])
			case what == 2:
				time.Sleep(time.Duration(x%21) * time.Millisecond)
			case what == 3 && ci >= 0:
				cs[ci].close()
			case what == 4 && ci >= 0:
				err = cs[ci].read()
			case what == 5:
				for k := x%16 + 1; k > 0 && len(cs) < 32 && err == nil; k-- {
					cs, ci = append(cs, open(t, y%2 == 1, 0, gt, pt)), len(cs)
					err = cs[ci].write(wsizes[y/2%len(wsizes)])
				}
			case what == 6 && ci >= 0:
				cs[ci].shutWrite()
			}
			if err != nil {
				t.Fatalf("op %d, connection %d: %v", i/3, ci, err)
			}
			if g, p := served(gt), served(pt); g > conns || p > conns {
				t.Fatalf("op %d: %d gate and %d proxy connections served at once, over the cap of %d", i/3, g, p, conns)
			}
		}
		// 32 KiB a connection is the server's own: a refusal's denial id and drain buffer, a tunnel's copy buffers (#693)
		if grew := int64(liveHeap()) - int64(h0); grew > 1<<20+int64(len(cs))<<15 {
			t.Errorf("%d connections: the live heap grew %d KiB", len(cs), grew>>10)
		}
		// every connection still open gets its answer within 3 s (the caps are 300 ms), then hangs up
		for i, c := range cs {
			if err := c.read(); err != nil {
				t.Fatalf("connection %d: %v", i, err)
			}
			c.close()
		}
		for i, c := range cs {
			if why := c.check(cs[:i], conns, limit, stalled()); why != "" {
				t.Errorf("connection %d (proxy %v, size %d, %d of %d sent, cut %v): served %v, status %d, %s{%s}: %s", i, c.proxy,
					c.size, c.sent, c.n, c.cut, c.served, c.st, c.d.Code, c.d.What, why)
			}
		}
		var g, p int
		for range 300 {
			if g, p = served(gt), served(pt); g == 0 && p == 0 && len(refusing) == 0 {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("3 s after the client hung up: %d gate and %d proxy connections served, %d refused ones answered", g, p, len(refusing))
	})
}

// liveHeap is the heap in use after two collections: the first moves each sync.Pool's cache to its victim cache, and
// the second frees it. So the scratch space a burst of refusals left in pools doesn't count (#693).
func liveHeap() uint64 {
	var m runtime.MemStats
	runtime.GC()
	runtime.GC()
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// fuzzTask registers task id on s, in a dir made the §2.1 way; the input's end revokes it and removes the dir.
func fuzzTask(t *testing.T, s *Server, id string) *task {
	td := filepath.Join(s.Dir, "t", id)
	if err := os.MkdirAll(td, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(td, os.ModeSetgid|0o750); err != nil {
		t.Fatal(err)
	}
	if rep := s.Control([]byte(`{"call":"register","task":"` + id + `","agent":"claude","chain":["agent:claude"]}`)); rep["ok"] != true {
		t.Fatalf("register %s: %v", id, rep)
	}
	t.Cleanup(func() { s.revoke(id); os.RemoveAll(td) })
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tasks[id]
}

// admConn is one client connection of FuzzConnAdmission: its request (a line on gate.sock, a CONNECT head on
// proxy.sock), what it sent and when, and the answer it read.
type admConn struct {
	c               *net.UnixConn
	proxy, ok       bool     // proxy.sock; the CONNECT's target is on the list
	segs            [][]byte // the request: n bytes, a head of size bytes or a line of size bytes and its "\n"
	n, size, sent   int
	dial, last, end time.Time     // dialed, the last write's start, the server's close read or the client's hang-up
	hup             time.Time     // the client's first hang-up or half-close
	whole           time.Time     // the request's last byte sent
	idle, gap       time.Duration // the longest the client sent nothing: before its first byte, and while its request was partway
	shut, cut, gone bool          // the client half-closed: before its request was whole (cut); a write found the server gone
	closed, got     bool          // the client hung up; it read an answer, or the server's close with none
	left            bool          // the client hung up before it saw the server's close
	served          bool          // the answer is the handler's: the gate's reply, or the proxy's 200 or 403
	st              int           // the proxy's status
	d               ops.Denial    // a CAP_REACHED answer's denial
}

// write sends the request's next n bytes. A server that hangs up ends the sending; one that takes no byte for 3 s and
// doesn't hang up is an error.
func (c *admConn) write(n int) error {
	if c.closed || c.shut || c.gone || c.got || c.sent == c.n {
		return nil
	}
	start, sent := time.Now(), c.sent
	c.c.SetWriteDeadline(start.Add(3 * time.Second))
	off := c.sent
	for _, s := range c.segs {
		if off >= len(s) {
			off -= len(s)
			continue
		}
		if n == 0 {
			break
		}
		k, err := c.c.Write(s[off:min(len(s), off+n)])
		c.sent, n, off = c.sent+k, n-k, 0
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return fmt.Errorf("the server took no byte for 3 s: %v", err)
		}
		if err != nil {
			c.gone = true
			break
		}
	}
	// The process can stand still just before a write or just after it (#935). So the silence before this one lasted up to
	// its end, and the next one counts from its start.
	end := time.Now()
	c.silent(sent, end)
	c.last = start
	if c.whole.IsZero() && c.sent == c.n {
		c.whole = end
	}
	return nil
}

// silent counts the client's silence up to now, with sent bytes of its request out: from the dial while it sent
// nothing, or while its request was partway.
func (c *admConn) silent(sent int, now time.Time) {
	switch {
	case sent == 0:
		c.idle = max(c.idle, now.Sub(c.dial))
	case sent < c.n:
		c.gap = max(c.gap, now.Sub(c.last))
	}
}

func (c *admConn) shutWrite() {
	if c.closed || c.shut {
		return
	}
	c.c.CloseWrite()
	c.shut, c.cut = true, c.sent < c.n
	if c.hup.IsZero() {
		c.hup = time.Now()
	}
}

func (c *admConn) close() {
	if !c.closed {
		c.c.Close()
		c.closed = true
		if c.end.IsZero() {
			c.end, c.left = time.Now(), true
		}
		if c.hup.IsZero() {
			c.hup = time.Now()
		}
	}
}

// free is the latest time the server can have let go of c's slot, by what c's client saw: more after from, or a zero
// from while it may still hold it. That is end, with two exceptions. The server learns that a client hung up first only
// at its next read or write, and a busy machine can start on the connection late: that gets limit more. After the
// proxy's CAP_REACHED at a head cap, capped half-closes after the reply, then reads on until the client hangs up or
// half-closes, for at most 1 s (#168), which soon cuts to limit (#685).
func (c *admConn) free(limit time.Duration) (from time.Time, more time.Duration) {
	switch {
	case c.left:
		return c.end, limit
	case c.end.IsZero() || !c.proxy || c.d.What != "header_bytes" && c.d.What != "header_timeout":
		return c.end, 0
	case c.hup.IsZero() || c.hup.After(c.end.Add(limit)): // the drain's deadline is set just after the half-close, which the client read at end
		return c.end, limit
	case c.hup.After(c.end):
		return c.hup, 0
	}
	return c.end, 0
}

// stalls are the times this whole process stood still, as on a busy machine or in a frozen container: the server and the
// client could do nothing, and each time cap ran on.
type stalls [][2]time.Time

// noteStalls notes each 5 ms sleep of its own that ends over 10 ms late, until the first call of what it returns.
func noteStalls() func() stalls {
	var at stalls
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for on := true; on; {
			due := time.Now().Add(5 * time.Millisecond)
			select {
			case <-quit:
				on = false
			case <-time.After(5 * time.Millisecond):
			}
			if now := time.Now(); now.Sub(due) > 10*time.Millisecond {
				at = append(at, [2]time.Time{due, now})
			}
		}
	}()
	return sync.OnceValue(func() stalls { close(quit); <-done; return at })
}

// awake is the time from one moment to another without the stalls in it.
func (s stalls) awake(from, to time.Time) time.Duration {
	d := to.Sub(from)
	for _, st := range s {
		a, b := st[0], st[1]
		if a.Before(from) {
			a = from
		}
		if b.After(to) {
			b = to
		}
		d -= max(b.Sub(a), 0)
	}
	return d
}

// read reads the answer within 3 s: the gate's line, the proxy's reply and then its close (a tunnel's once the echo has
// the half-close this sends), or the server's close with no byte. On Linux the close reads as ECONNRESET if the server
// left input unread (unix_release_sock): a line sent just as the gate's idle close came (#552), or bytes sent after the
// proxy's 1 s drain.
func (c *admConn) read() error {
	if c.closed || c.got {
		return nil
	}
	c.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c.c)
	_, err := br.Peek(1)
	c.silent(c.sent, time.Now())
	c.got = true
	if errors.Is(err, io.EOF) || errors.Is(err, unix.ECONNRESET) {
		c.end = time.Now()
		return nil
	}
	if err != nil {
		return fmt.Errorf("no answer within 3 s: %v", err)
	}
	if !c.proxy {
		l, err := br.ReadBytes('\n')
		var rep struct {
			Error *struct {
				Code int
				Data ops.Denial
			}
		}
		switch {
		case err != nil:
			return fmt.Errorf("a line cut short %q: %v", l, err)
		case string(l) == gateReply+"\n":
			c.served = true
		case json.Unmarshal(l, &rep) != nil || rep.Error == nil || rep.Error.Code != ops.RPCDenial:
			return fmt.Errorf("neither the handler's reply nor a denial: %q", l)
		default:
			c.d = rep.Error.Data
		}
		return nil
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		return fmt.Errorf("no reply within 3 s: %v", err)
	}
	c.st = resp.StatusCode
	if c.st == 200 { // a tunnel: its body is the echo, which ends once it has the half-close
		c.served = true
		c.shutWrite()
		if _, err := io.Copy(io.Discard, br); err != nil {
			return fmt.Errorf("the tunnel did not end within 3 s of the half-close: %v", err)
		}
		c.end = time.Now()
		return nil
	}
	var b struct{ Agentbox ops.Denial }
	switch body, _ := io.ReadAll(resp.Body); {
	case json.Unmarshal(body, &b) != nil || b.Agentbox.Code == "":
		return fmt.Errorf("a reply %d with no denial: %q", c.st, body)
	case b.Agentbox.Code == "CAP_REACHED":
		c.d = b.Agentbox
	default:
		c.served = true
	}
	if _, err := io.Copy(io.Discard, br); err != nil && !errors.Is(err, unix.ECONNRESET) {
		return fmt.Errorf("the proxy did not hang up within 3 s of its reply %d: %v", c.st, err)
	}
	c.end = time.Now()
	return nil
}

// check is "" if c's answer is one its socket can give for what c sent and when, else why not. prev are the
// connections dialed before c; conns is each socket's cap and limit each time cap. A time cap allows 150 ms of
// scheduling slack, and the server the time of the stalls in st as well (#935).
func (c *admConn) check(prev []*admConn, conns int, limit time.Duration, st stalls) string {
	const slack = 150 * time.Millisecond
	by := "gate"
	if c.proxy {
		by = "proxy"
	}
	d := c.d
	switch {
	case !c.got:
		return ""
	case c.served && c.proxy:
		want := 403
		if c.ok {
			want = 200
		}
		if c.sent < c.n || c.size > proxyHead || c.st != want {
			return fmt.Sprintf("the proxy's answer to a head not whole or past the cap, or not %d", want)
		}
	case c.served:
		if c.sent < c.n || c.size > MaxRequest {
			return "the gate's reply to a line not whole or past the cap"
		}
	case d.Code == "": // the server's close, with no byte
		if c.proxy && !(c.cut && c.sent < proxyHead) || !c.proxy && !c.cut && c.idle < limit-slack {
			return "no answer, though nothing was cut off (and a gate connection was not silent for its idle limit)"
		}
	case d.Code != "CAP_REACHED" || d.By != by || d.Limit == nil || c.proxy && c.st != ops.Status(d):
		return "neither the handler's answer nor CAP_REACHED from this socket, with its limit and status"
	case d.What == "body_bytes" && !c.proxy:
		if c.size <= MaxRequest || c.sent <= MaxRequest || *d.Limit != MaxRequest {
			return "the line is within the cap, or not past it yet"
		}
	case d.What == "read_timeout" && !c.proxy:
		if c.gap < limit-slack || *d.Limit != limit.Milliseconds() {
			return fmt.Sprintf("the line was partway at most %v at a time", c.gap)
		}
	case d.What == "header_bytes" && c.proxy:
		if c.size <= proxyHead || c.sent < proxyHead || *d.Limit != proxyHead {
			return "the head is within the cap, or not past it yet"
		}
	case d.What == "header_timeout" && c.proxy:
		if !c.whole.IsZero() && c.whole.Sub(c.dial) < limit-slack {
			return fmt.Sprintf("the head was whole %v after the dial", c.whole.Sub(c.dial))
		}
	case d.What == "connections":
		// an earlier connection on the socket may hold a slot unless it was refused too, or the server let go of it
		// before this one's dial
		held := 0
		for _, p := range prev {
			from, more := p.free(limit)
			if p.proxy == c.proxy && p.d.What != "connections" && (from.IsZero() || st.awake(from, c.dial) < more+slack) {
				held++
			}
		}
		if held < conns || *d.Limit != int64(conns) {
			return fmt.Sprintf("%d earlier connections can hold a slot", held)
		}
	default:
		return "a what this socket has no cap for"
	}
	return ""
}

// TestAdmConnReset (#552): on Linux a Unix socket that closes with its peer's bytes unread resets that peer, whose next
// read gets ECONNRESET where macOS gives EOF. The gate's idle close can race a write that way: connection 0 of input
// dcd8009ac072a98c sent its line just as its 300 ms ran out. admConn takes the reset as the server's close, which check
// then judges: here, a close with no byte after the idle limit.
func TestAdmConnReset(t *testing.T) {
	const limit = 300 * time.Millisecond
	l, p := listen(t)
	uc, err := net.Dial("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer uc.Close()
	sc, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	c := &admConn{c: uc.(*net.UnixConn), segs: [][]byte{[]byte("2\n")}, n: 2, size: 1, dial: time.Now().Add(-limit)}
	c.last = c.dial
	if err := c.write(2); err != nil {
		t.Fatal(err)
	}
	sc.Close() // the line unread
	if err := c.read(); err != nil {
		t.Fatalf("the server's close with the line unread: %v", err)
	}
	if why := c.check(nil, 2, limit, nil); why != "" || !c.got || c.served || c.d.Code != "" {
		t.Errorf("got %v, served %v, %s: %s", c.got, c.served, c.d.Code, why)
	}
}

// TestAdmConnDrain (#685): the proxy's CAP_REACHED at a head cap half-closes after its reply, then reads what the
// client still sends for at most 1 s (soon's limit here), and the connection keeps its slot until the client hangs up
// or half-closes or that time runs out. Connection 21 of input 7f21a250075c37f0 was refused 263 ms after its client
// read connection 4's 431 and close: connection 4's drain and connection 15's tunnel held both slots.
func TestAdmConnDrain(t *testing.T) {
	const limit = 300 * time.Millisecond
	two := int64(2)
	capped := func(what string) ops.Denial {
		return ops.Deny(ops.CapReached, what, ops.Slots{By: "proxy", Limit: &two})
	}
	t0 := time.Now()
	drained := &admConn{proxy: true, got: true, st: 431, d: capped("header_bytes"), dial: t0.Add(4 * time.Millisecond),
		end: t0.Add(39 * time.Millisecond)}
	tunnel := &admConn{proxy: true, got: true, served: true, st: 200, dial: t0.Add(21 * time.Millisecond)}
	c := &admConn{proxy: true, got: true, st: 429, d: capped("connections"), dial: t0.Add(302 * time.Millisecond)}
	if why := c.check([]*admConn{drained, tunnel}, 2, limit, nil); why != "" {
		t.Errorf("a refusal while a 431's drain holds a slot: %s", why)
	}
	drained.hup = t0.Add(50 * time.Millisecond) // the client hung up, so the drain ended then
	if why := c.check([]*admConn{drained, tunnel}, 2, limit, nil); why == "" {
		t.Error("a refusal 252 ms after the client hung up on its 431 passes")
	}
}

// TestAdmConnLeft (#935): a client that hangs up before the server's close can't see when its slot is free. On a busy
// machine the server started on such a connection 150 ms later, and the refusals in between were right.
func TestAdmConnLeft(t *testing.T) {
	const limit = 300 * time.Millisecond
	two := int64(2)
	t0 := time.Now()
	left := &admConn{proxy: true, closed: true, left: true, end: t0}
	tunnel := &admConn{proxy: true, got: true, served: true, st: 200}
	c := &admConn{proxy: true, got: true, st: 429, d: ops.Deny(ops.CapReached, "connections", ops.Slots{By: "proxy", Limit: &two})}
	for after, ok := range map[time.Duration]bool{200 * time.Millisecond: true, 500 * time.Millisecond: false} {
		c.dial = t0.Add(after)
		if why := c.check([]*admConn{left, tunnel}, 2, limit, nil); (why == "") != ok {
			t.Errorf("a refusal %v after an earlier client hung up: %q, want it to pass: %v", after, why, ok)
		}
	}
}

// TestAdmConnStall (#935): a time cap can run out while the whole process stands still, and the server acts on it only
// once it goes on. Inputs 60307f3befe7c538 and ba49ebd604dd9216 were refused right after such a stall, before the server
// let go of a slot that was due during it.
func TestAdmConnStall(t *testing.T) {
	const limit = 300 * time.Millisecond
	two := int64(2)
	t0 := time.Now()
	ms := func(n int) time.Time { return t0.Add(time.Duration(n) * time.Millisecond) }
	left := &admConn{proxy: true, closed: true, left: true, end: t0}
	tunnel := &admConn{proxy: true, got: true, served: true, st: 200}
	c := &admConn{proxy: true, got: true, st: 429, dial: ms(700), d: ops.Deny(ops.CapReached, "connections", ops.Slots{By: "proxy", Limit: &two})}
	for _, tc := range []struct {
		what string
		st   stalls
		ok   bool
	}{
		{"no stall", nil, false},
		{"a stall over the time the slot was due", stalls{{ms(290), ms(690)}}, true},
		{"two short ones", stalls{{ms(10), ms(160)}, {ms(400), ms(550)}}, true},
		{"one before the hang-up, one after the refusal", stalls{{ms(-400), ms(0)}, {ms(700), ms(1100)}}, false},
		{"one that began before the hang-up", stalls{{ms(-400), ms(200)}}, false},
	} {
		if why := c.check([]*admConn{left, tunnel}, 2, limit, tc.st); (why == "") != tc.ok {
			t.Errorf("%s: a refusal 700 ms after an earlier client hung up: %q, want it to pass: %v", tc.what, why, tc.ok)
		}
	}
}
