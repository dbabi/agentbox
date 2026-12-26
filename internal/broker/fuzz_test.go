package broker

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/ops"
)

// fuzzBody is the most body bytes FuzzAdmission's handler reads.
const fuzzBody = 16 << 10

// FuzzAdmission (#115) drives a task socket with small caps through a schedule the fuzzer picks: opens, floods of up to
// 16 connections, writes of a request's head and body in pieces, pauses of at most 20 ms, reads and closes, for up to
// 1.5 s (Go's fuzzer takes an input that runs for 10 s as a hang). Each reply is the handler's 200 for a whole request
// within the caps, or CAP_REACHED with a what that the client's own sends allow (fuzzConn.check). A connection that is
// read gets its reply. No more requests run at once than the connection cap. Every slot and every goroutine that
// answers a refused connection is free soon after the client hangs up. And the live heap grows by at most 1 MiB,
// though a client can send heads of 1 MiB.
func FuzzAdmission(f *testing.F) {
	lim := Limits{HeadBytes: 4 << 10, HeadTimeout: 300 * time.Millisecond, ReadTimeout: time.Second, Conns: 2}
	const id = "task_01JAAAAAAAAAAAAAAAAAAAAAAA"
	lw := log.Writer()
	log.SetOutput(io.Discard) // the broker logs each refusal
	f.Cleanup(func() { log.SetOutput(lw) })
	var active atomic.Int64
	var over atomic.Bool
	s, dir := newServer(f, lim, func(*Task) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if active.Add(1) > int64(lim.Conns) {
				over.Store(true)
			}
			defer active.Add(-1)
			_, err := ReadBody(w, r, fuzzBody)
			if refused(w, err) {
				return
			}
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			ms, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/p"))
			time.Sleep(time.Duration(ms) * time.Millisecond)
			w.Write([]byte("ok"))
		})
	})
	var took atomic.Int64 // the connections the broker has accepted
	s.Peer = func(net.Conn) (uint32, error) { took.Add(1); return uint32(os.Getuid()), nil }
	sock := addTask(f, s, dir, id)
	pad, fill := bytes.Repeat([]byte("a"), 1<<20), bytes.Repeat([]byte("b"), 4*fuzzBody)
	heads := []int{0, lim.HeadBytes - 1, lim.HeadBytes, lim.HeadBytes + 1, 4 * lim.HeadBytes, 1 << 20}
	bodies := []int{0, 10, fuzzBody, fuzzBody + 1, 4 * fuzzBody}
	sizes := []int{1, 2, 7, 100, 1000, 4095, 4097, 64 << 10, 1 << 20, 2 << 20}
	// open dials one connection for a request whose head is about head bytes (0: no padding), with a body of cl
	// bytes, for which the handler waits ms after reading it
	open := func(t *testing.T, head, cl, ms int) *fuzzConn {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		pre := fmt.Sprintf("POST /p%d HTTP/1.1\r\nHost: k\r\nContent-Length: %d\r\n", ms, cl)
		segs := [][]byte{[]byte(pre)}
		if head > 0 {
			segs = append(segs, []byte("X-Pad: "), pad[:max(head-len(pre)-len("X-Pad: \r\n\r\n"), 0)], []byte("\r\n"))
		}
		segs = append(segs, []byte("\r\n"))
		fc := &fuzzConn{c: c, dial: time.Now(), cl: cl}
		for _, s := range segs {
			fc.head += len(s)
		}
		fc.segs = append(segs, fill[:cl])
		return fc
	}
	// an op is three bytes: what, then a connection or a class, then a size or a class
	const rest = 9 // the sizes index that sends the whole request
	for _, sched := range [][]byte{
		{0, 0, 0, 1, 0, rest, 4, 0, 0},                                     // a whole request: 200
		{0, 3, 0, 1, 0, rest, 4, 0, 0},                                     // a head one byte past the cap: 431
		{0, 5, 0, 1, 0, rest, 4, 0, 0},                                     // a head of 1 MiB: 431
		{0, 0, 0, 1, 0, 2, 4, 0, 0},                                        // a head that stops: 408 header_timeout
		{0, 0, 3, 1, 0, rest, 4, 0, 0},                                     // a body one byte past the cap: 413
		{0, 0, 4, 1, 0, 6, 4, 0, 0},                                        // a body that stops: 408 read_timeout
		{0, 1, 1, 1, 0, 4, 2, 5, 0, 1, 0, rest, 4, 0, 0},                   // a head a byte under the cap, in two writes: 200
		{0, 0, 0, 0, 0, 0, 1, 0, 2, 1, 1, 2, 0, 0, 0, 1, 2, rest, 4, 2, 0}, // two slow heads, then a third: 429
		{0, 0, 10, 0, 0, 10, 0, 0, 10, 1, 0, rest, 1, 1, rest, 1, 2, rest}, // three at once, each held 20 ms
		{0, 0, 0, 0, 0, 0, 1, 0, 2, 1, 1, 2, 5, 15, 0},                     // two slow heads, then 16 more
		{0, 0, 0, 1, 0, 2, 3, 0, 0, 0, 0, 4, 1, 1, 6, 3, 1, 0},             // hang-ups mid-head and mid-body
	} {
		f.Add(sched)
	}
	// run drives one schedule. It reports a stall if a timing cap closed a request that the client had sent in time, but
	// not before the cap's time was over: a broker that the machine lets wait that long can't read what is there.
	run := func(t *testing.T, sched []byte, last bool) (stalled bool) {
		quiet(t, s, id)
		took0 := took.Load() // quiet's connection and every earlier one
		over.Store(false)
		var m0, m1 runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m0)
		var cs []*fuzzConn
		defer func() {
			for _, c := range cs {
				c.c.Close()
			}
		}()
		for i, t0 := 0, time.Now(); i+2 < len(sched) && i < 3*64 && time.Since(t0) < 1500*time.Millisecond; i += 3 {
			what, x, y := sched[i]%6, int(sched[i+1]), int(sched[i+2])
			ci := -1
			if len(cs) > 0 {
				ci = x % len(cs)
			}
			var err error
			switch {
			case what == 0 && len(cs) < 32:
				cs = append(cs, open(t, heads[x%len(heads)], bodies[y%len(bodies)], y/len(bodies)%3*10))
			case what == 1 && ci >= 0:
				err = cs[ci].write(sizes[y%len(sizes)])
			case what == 2:
				time.Sleep(time.Duration(x%21) * time.Millisecond)
			case what == 3 && ci >= 0:
				cs[ci].close()
			case what == 4 && ci >= 0:
				err = cs[ci].read()
			case what == 5:
				for k := x%16 + 1; k > 0 && len(cs) < 32 && err == nil; k-- {
					cs, ci = append(cs, open(t, 0, 0, 0)), len(cs)
					err = cs[ci].write(1 << 20)
				}
			}
			if err != nil {
				t.Fatalf("op %d, connection %d: %v", i/3, ci, err)
			}
		}
		// read the heap once the broker has accepted the input's connections: what it allocates for one while the GC
		// runs, or caches in a sync.Pool, counts as live (#673)
		for t1 := time.Now(); took.Load()-took0 < int64(len(cs)) && time.Since(t1) < time.Second; {
			time.Sleep(time.Millisecond)
		}
		runtime.GC()
		runtime.ReadMemStats(&m1)
		if grew := int64(m1.HeapAlloc) - int64(m0.HeapAlloc); grew > 1<<20 {
			t.Errorf("%d connections: the live heap grew %d KiB", len(cs), grew>>10)
		}
		// each whole request still open gets its reply, and so does one the broker hung up on; the rest hang up
		for i, c := range cs {
			if c.sent == c.head+c.cl || c.cut {
				if err := c.read(); err != nil {
					t.Fatalf("connection %d: %v", i, err)
				}
			}
			c.close()
		}
		for i, c := range cs {
			if why := c.check(cs[:i], lim); why != "" {
				if !last && c.late(lim) {
					stalled = true
					continue
				}
				t.Errorf("connection %d (head %d, body %d, %d sent): %d %q %q: %s", i, c.head, c.cl, c.sent, c.st, c.what, c.text, why)
			}
		}
		if over.Load() {
			t.Errorf("more than %d requests reached the handler at once", lim.Conns)
		}
		quiet(t, s, id)
		return stalled
	}
	f.Fuzz(func(t *testing.T, sched []byte) {
		for try := 1; run(t, sched, try == 3); try++ { // a broker that loses what it was sent does so each time
		}
	})
}

// fuzzConn is one client connection of FuzzAdmission: its request (head bytes of segs, then cl bytes of body), what
// it sent and when, and the reply it read.
type fuzzConn struct {
	c                         net.Conn
	segs                      [][]byte
	head, cl, sent            int
	dial, headAt, bodyAt, eof time.Time // dialed, the head's and the body's last byte sent, the broker's close read
	closed, cut               bool      // the client hung up; the broker did, mid-request
	st                        int       // the reply's status, 0 if none was read
	what, text                string    // its CAP_REACHED what and its body
}

// write sends the request's next n bytes. A broker that hangs up ends the request; one that takes no byte for 3 s
// and doesn't hang up is an error.
func (c *fuzzConn) write(n int) error {
	if c.closed || c.cut {
		return nil
	}
	c.c.SetWriteDeadline(time.Now().Add(3 * time.Second))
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
			return fmt.Errorf("the broker took no byte for 3 s: %v", err)
		}
		if err != nil {
			c.cut = true
			break
		}
	}
	now := time.Now()
	if c.headAt.IsZero() && c.sent >= c.head {
		c.headAt = now
	}
	if c.bodyAt.IsZero() && c.sent == c.head+c.cl {
		c.bodyAt = now
	}
	return nil
}

func (c *fuzzConn) close() {
	c.c.Close()
	c.closed = true
}

// read reads the reply and then the broker's close, each within 3 s: the broker answers a stalled request within
// 1.3 s of its dial. On Linux the close reads as ECONNRESET, after the whole reply, if the broker left input unread
// (unix_release_sock), such as the part of a request past the 1 MiB that answer discards (#544).
func (c *fuzzConn) read() error {
	if c.closed || c.st != 0 {
		return nil
	}
	c.c.SetReadDeadline(time.Now().Add(3 * time.Second))
	br := bufio.NewReader(c.c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return fmt.Errorf("no reply within 3 s: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	c.st, c.text = resp.StatusCode, string(b)
	if strings.Contains(resp.Header.Get(ops.DenialHeaderName), "code=CAP_REACHED") {
		if _, w, ok := strings.Cut(c.text, `"what":"`); ok {
			c.what, _, _ = strings.Cut(w, `"`)
		}
	}
	if _, err := io.Copy(io.Discard, br); err != nil && !errors.Is(err, unix.ECONNRESET) {
		return fmt.Errorf("the broker did not hang up within 3 s of its reply: %v", err)
	}
	c.eof = time.Now()
	return nil
}

// check is "" if c's reply is one the broker can give for what c sent and when, else why not. prev are the
// connections dialed before c. A timing cap allows 150 ms of scheduling slack.
func (c *fuzzConn) check(prev []*fuzzConn, lim Limits) string {
	const slack = 150 * time.Millisecond
	status := map[string]int{"header_bytes": 431, "header_timeout": 408, "body_bytes": 413, "read_timeout": 408, "connections": 429}
	switch {
	case c.st == 0:
		return ""
	case c.st == 200:
		if c.sent < c.head+c.cl || c.head > lim.HeadBytes || c.cl > fuzzBody || c.text != "ok" {
			return "the handler's 200 for a request not whole or past a cap"
		}
	case c.what == "" || c.st != status[c.what]:
		return "neither the handler's 200 nor CAP_REACHED with its status"
	case c.what == "header_bytes":
		if c.head <= lim.HeadBytes || c.sent <= lim.HeadBytes {
			return "the head is within the cap, or not past it yet"
		}
	case c.what == "header_timeout":
		if !c.headAt.IsZero() && c.headAt.Sub(c.dial) < lim.HeadTimeout-slack {
			return fmt.Sprintf("the head was sent %v after the dial", c.headAt.Sub(c.dial))
		}
	case c.what == "body_bytes":
		if c.cl <= fuzzBody || c.sent-c.head <= fuzzBody {
			return "the body is within the cap, or not past it yet"
		}
	case c.what == "read_timeout":
		if c.headAt.IsZero() || !c.bodyAt.IsZero() && c.bodyAt.Sub(c.headAt) < lim.ReadTimeout-slack {
			return "no head yet, or the body was sent in time"
		}
	case c.what == "connections":
		// an earlier connection may hold a slot unless it was refused too, or the broker hung up after its 200
		// (net/http frees the slot before that close; after a refusal it may hang up first)
		held := 0
		for _, p := range prev {
			if p.what != "connections" && !(p.st == 200 && !p.eof.IsZero() && p.eof.Before(c.dial)) {
				held++
			}
		}
		if held < lim.Conns {
			return fmt.Sprintf("%d earlier connections can hold a slot", held)
		}
	}
	return ""
}

// late reports whether the reply is a timing cap's and came no sooner than that cap allows.
func (c *fuzzConn) late(lim Limits) bool {
	return c.what == "header_timeout" && c.eof.Sub(c.dial) >= lim.HeadTimeout ||
		c.what == "read_timeout" && !c.headAt.IsZero() && c.eof.Sub(c.headAt) >= lim.ReadTimeout
}

// quiet waits up to 3 s until the broker has taken from the task's socket every connection dialed so far, and then up
// to 3 s until it holds no connection and answers no refused one. A connection the client hung up on while it was still
// in the socket's backlog holds no slot yet, but takes one once the broker accepts it (#673). The broker accepts in
// order, so once it answers one more connection, it has taken every earlier one.
func quiet(t *testing.T, s *Server, id string) {
	t.Helper()
	s.mu.Lock()
	ln := s.tasks[id].ln
	s.mu.Unlock()
	c, err := net.Dial("unix", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte("POST /p0 HTTP/1.1\r\nHost: k\r\nContent-Length: 0\r\n\r\n"))
	_, err = io.Copy(io.Discard, c) // a reply and the close, or a close or reset with none: the broker took it
	c.Close()
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the broker took no new connection within 3 s: %v", err)
	}
	var n int
	for range 300 {
		ln.mu.Lock()
		n = len(ln.conns)
		ln.mu.Unlock()
		if n == 0 && len(refusing) == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("3 s after the client hung up: %d connections held, %d refused ones answered", n, len(refusing))
}

// TestQuietBacklog (#673): quiet returns only once the broker has taken every connection from the socket's backlog.
// A connection that the client hung up on there takes a slot when the broker accepts it, so it could refuse the next
// input's first connection.
func TestQuietBacklog(t *testing.T) {
	s, dir := newServer(t, Limits{Conns: 2}, func(*Task) http.Handler { return http.NotFoundHandler() })
	free := make(chan struct{})
	var first atomic.Bool
	s.Peer = func(net.Conn) (uint32, error) {
		if first.CompareAndSwap(false, true) {
			<-free // the broker accepts no further connection until free
		}
		return uint32(os.Getuid()), nil
	}
	const id = "task_01JAAAAAAAAAAAAAAAAAAAAAAA"
	sock := addTask(t, s, dir, id)
	for range 3 {
		c, err := net.Dial("unix", sock)
		if err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	time.AfterFunc(200*time.Millisecond, func() { close(free) })
	quiet(t, s, id)
	select {
	case <-free:
	default:
		t.Fatal("quiet returned before the broker took the client's connections from the backlog")
	}
}
