package broker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/audit"
	"agentbox/internal/broker/brokertest"
	"agentbox/internal/canary"
	"agentbox/internal/ops"
)

// newServer is a broker on a temp dir whose task dirs are made as rootd makes them: this uid, this gid, 2750.
func newServer(t testing.TB, lim Limits, h func(t *Task) http.Handler) (*Server, string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "b") // short: a socket path holds 104 bytes on macOS, and $TMPDIR is long there
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	gid := uint32(os.Getgid())
	s := &Server{Name: "keys", Dir: dir, By: "keys", Limits: lim, Handler: h,
		AgentIDs: func(string) (uint32, uint32, error) { return uint32(os.Getuid()), gid, nil },
		Format: func(h http.Header, d ops.Denial, status int) []byte {
			h.Set("Content-Type", "application/json")
			return []byte(fmt.Sprintf(`{"code":%q,"what":%q}`, d.Code, d.What))
		},
		Peer: func(net.Conn) (uint32, error) { return uint32(os.Getuid()), nil }}
	return s, dir
}

func addTask(t testing.TB, s *Server, dir, id string) string {
	t.Helper()
	d := filepath.Join(dir, "t", id)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(d, -1, os.Getgid()); err != nil { // macOS gives a new dir its parent's group
		t.Fatal(err)
	}
	if err := os.Chmod(d, os.ModeSetgid|0o750); err != nil {
		t.Fatal(err)
	}
	rep := s.Control([]byte(`{"call":"register","task":"` + id + `","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA","chain":["human:root","agent:ga"]}`))
	if rep["ok"] != true {
		t.Fatalf("register: %v", rep)
	}
	t.Cleanup(func() { s.Control([]byte(`{"call":"revoke","task":"` + id + `"}`)) })
	return rep["socket"].(string)
}

func dial(t *testing.T, sock string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// refused answers a body cap as the brokers do, CAP_REACHED with its what, and reports whether err was one.
func refused(w http.ResponseWriter, err error) bool {
	var c *Capped
	if !errors.As(err, &c) {
		return false
	}
	d, st := Cap("keys", c.What, c.Limit)
	w.Header().Set(ops.DenialHeaderName, ops.DenialHeader(d))
	w.WriteHeader(st)
	fmt.Fprintf(w, `{"code":%q,"what":%q}`, d.Code, d.What)
	return true
}

// reply reads one response off c and returns its status and the CAP_REACHED what, if any.
// settle polls until the task's listener has at most n open connections, so a following dial sees the cap it tests
// rather than the race against the prior connection's release. The go scheduler on a slow CI runner delays it.
func settle(t *testing.T, s *Server, task string, n int) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		s.mu.Lock()
		tk, ok := s.tasks[task]
		s.mu.Unlock()
		if ok {
			tk.ln.mu.Lock()
			k := len(tk.ln.conns)
			tk.ln.mu.Unlock()
			if k <= n {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("task %s: still %d connections after 10 s", task, n)
}

func reply(t *testing.T, c net.Conn) (int, string) {
	t.Helper()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no reply: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	c.Close() // a refused connection counts against the cap until the client hangs up, as here
	if h := resp.Header.Get("Agentbox-Denial"); h != "" && !strings.Contains(h, "code=CAP_REACHED") {
		t.Fatalf("denial %s", h)
	}
	var what string
	if i := bytes.Index(b, []byte(`"what":"`)); i >= 0 {
		what = string(b[i+8 : i+8+bytes.IndexByte(b[i+8:], '"')])
	}
	return resp.StatusCode, what
}

// The admission caps (#115): a head over the byte cap, a head that doesn't finish in time, a body over the cap as sent
// or as decoded (a zip bomb, with memory bounded), a body that doesn't finish in time and one connection too many each
// get CAP_REACHED with its what before the handler sees anything; a request within them reaches the handler with
// its task, and revoke closes the socket and every connection.
func TestAdmission(t *testing.T) {
	const max = 1 << 20
	var gotMu sync.Mutex
	var got []string
	held, end := make(chan bool, 2), make(chan bool) // a /hold or /take is in the handler, and a /hold may end
	free := sync.OnceFunc(func() { close(end) })
	defer free()
	handler := func(tk *Task) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/hold":
				held <- true
				<-end
			case "/take": // the server forgets the connection
				if _, _, err := http.NewResponseController(w).Hijack(); err != nil {
					t.Error(err)
				}
				held <- true
				return
			}
			b, err := ReadBody(w, r, max)
			if refused(w, err) {
				return
			}
			gotMu.Lock()
			got = append(got, tk.ID+" "+tk.Trace+" "+fmt.Sprint(len(b), err))
			gotMu.Unlock()
			w.Write([]byte("ok"))
		})
	}
	s, dir := newServer(t, Limits{HeadBytes: 4 << 10, HeadTimeout: time.Minute, ReadTimeout: time.Minute, Conns: 2}, handler)
	sock := addTask(t, s, dir, "task_01JAAAAAAAAAAAAAAAAAAAAAAA")
	post := func(c net.Conn, path string, hdr string, body []byte) {
		fmt.Fprintf(c, "POST %s HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n%s\r\n", path, len(body), hdr)
		c.Write(body)
	}
	// next dials once the listener holds no connection: a slot frees on its connection's own goroutine, which can
	// close it after the test read the reply (#325)
	next := func() net.Conn {
		settle(t, s, "task_01JAAAAAAAAAAAAAAAAAAAAAAA", 0)
		return dial(t, sock)
	}
	c := dial(t, sock)
	post(c, "/ok", "", []byte("hello"))
	if st, _ := reply(t, c); st != 200 || len(got) != 1 || got[0] != "task_01JAAAAAAAAAAAAAAAAAAAAAAA trace_01JAAAAAAAAAAAAAAAAAAAAAAA 5 <nil>" {
		t.Fatalf("a good request: %d %v", st, got)
	}
	c = next()
	post(c, "/x", "X-Pad: "+strings.Repeat("a", 8<<10)+"\r\n", nil)
	if st, w := reply(t, c); st != 431 || w != "header_bytes" {
		t.Errorf("head bytes: %d %s", st, w)
	}
	c = next()
	post(c, "/x", "", bytes.Repeat([]byte("a"), max+1))
	if st, w := reply(t, c); st != 413 || w != "body_bytes" {
		t.Errorf("body bytes: %d %s", st, w)
	}
	var bomb bytes.Buffer
	z := gzip.NewWriter(&bomb)
	for range 64 {
		z.Write(make([]byte, 1<<20)) // 64 MiB of zeros in about 64 KiB
	}
	z.Close()
	var ms0, ms1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&ms0)
	c = next()
	post(c, "/x", "Content-Encoding: gzip\r\n", bomb.Bytes())
	st, w := reply(t, c)
	runtime.ReadMemStats(&ms1)
	if st != 413 || w != "decoded_bytes" {
		t.Errorf("zip bomb: %d %s", st, w)
	}
	if grew := ms1.TotalAlloc - ms0.TotalAlloc; grew > 32<<20 {
		t.Errorf("the zip bomb cost %d MiB of allocation", grew>>20)
	}
	// each short time limit has a server of its own: a busy machine can be over it with any request
	for _, slow := range []struct {
		lim        Limits
		sent, what string
	}{
		{Limits{HeadTimeout: 300 * time.Millisecond}, "POST /x HTTP/1.1\r\nHost: x\r\n", "header_timeout"},
		{Limits{ReadTimeout: time.Second}, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nshort", "read_timeout"},
	} {
		s, dir := newServer(t, slow.lim, handler)
		c := dial(t, addTask(t, s, dir, "task_01JAAAAAAAAAAAAAAAAAAAAAAA"))
		io.WriteString(c, slow.sent)
		if st, w := reply(t, c); st != 408 || w != slow.what {
			t.Errorf("%q and no more: %d %s, want %s", slow.sent, st, w, slow.what)
		}
	}
	settle(t, s, "task_01JAAAAAAAAAAAAAAAAAAAAAAA", 0)
	// two connections held by a slow handler, then a third
	h1, h2 := dial(t, sock), dial(t, sock)
	post(h1, "/hold", "", nil)
	post(h2, "/hold", "", nil)
	inHandler := func() {
		t.Helper()
		select {
		case <-held:
		case <-time.After(30 * time.Second):
			t.Fatal("the handler has not got a held request")
		}
	}
	inHandler()
	inHandler()
	c = dial(t, sock)
	post(c, "/x", "", nil)
	if st, w := reply(t, c); st != 429 || w != "connections" {
		t.Errorf("connections: %d %s", st, w)
	}
	free()
	reply(t, h1)
	reply(t, h2)
	c = next()
	post(c, "/ok", "", nil)
	if st, _ := reply(t, c); st != 200 {
		t.Errorf("once the held connections ended: %d", st)
	}
	// revoke: the socket goes, and so does each connection held open, also one that the server no longer knows
	settle(t, s, "task_01JAAAAAAAAAAAAAAAAAAAAAAA", 0)
	h1, h2 = dial(t, sock), dial(t, sock)
	post(h2, "/take", "", nil)
	inHandler()
	if rep := s.Control([]byte(`{"call":"revoke","task":"task_01JAAAAAAAAAAAAAAAAAAAAAAA"}`)); rep["ok"] != true {
		t.Fatal(rep)
	}
	if _, err := os.Lstat(sock); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the socket outlived revoke: %v", err)
	}
	for i, h := range []net.Conn{h1, h2} {
		h.SetReadDeadline(time.Now().Add(10 * time.Second))
		if _, err := h.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
			t.Errorf("connection %d outlived revoke: %v", i+1, err)
		}
	}
}

// #457: each admission refusal of a task socket, a head over its cap and one connection too many, goes through Deny
// (the service's audit.Coalescer) as a DENY that names the task and its agent; a repeat in its minute gets the first
// one's id in its reply and sends no record, and the task's revoke sends each window's count.
func TestAdmissionDeny(t *testing.T) {
	recs := make(chan map[string]any, 16)
	c := &audit.Coalescer{Send: func(r map[string]any) error { recs <- r; return nil }}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go c.Run(ctx)
	holding := make(chan struct{})
	s, dir := newServer(t, Limits{HeadBytes: 4 << 10, Conns: 1}, func(*Task) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { close(holding); <-r.Context().Done() })
	})
	s.Deny, s.Revoked = c.Deny, c.Flush
	const task = "task_01JAAAAAAAAAAAAAAAAAAAAAAA"
	sock := addTask(t, s, dir, task)
	id := func(cn net.Conn) (int, string, string) {
		cn.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(cn), nil)
		if err != nil {
			t.Fatalf("no reply: %v", err)
		}
		resp.Body.Close()
		cn.Close()
		_, d, ok := ops.ParseDenialHeader(resp.Header.Get(ops.DenialHeaderName))
		if !ok {
			t.Fatalf("%d with no denial header", resp.StatusCode)
		}
		return resp.StatusCode, d.What, d.ID
	}
	record := func(what string, count int64) {
		t.Helper()
		select {
		case r := <-recs:
			if r["type"] != "DENY" || r["code"] != "CAP_REACHED" || r["what"] != what || r["by"] != "keys" || r["task"] != task ||
				r["agent"] != "ga" || r["count"] != count {
				t.Fatalf("record %v, want CAP_REACHED{%s} by keys for the task, count %d", r, what, count)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("no record of %s", what)
		}
	}
	head := func() (int, string, string) {
		settle(t, s, task, 0)
		cn := dial(t, sock)
		fmt.Fprintf(cn, "GET /x HTTP/1.1\r\nHost: x\r\nX-Pad: %s\r\n\r\n", strings.Repeat("a", 8<<10))
		return id(cn)
	}
	st, what, first := head()
	if st != 431 || what != "header_bytes" {
		t.Fatalf("a head over the cap: %d %s", st, what)
	}
	record("header_bytes", 1)
	if st, _, again := head(); st != 431 || again != first {
		t.Fatalf("a repeat in the minute: %d, id %s, want the first one's %s", st, again, first)
	}
	settle(t, s, task, 0)
	held := dial(t, sock)
	io.WriteString(held, "GET /hold HTTP/1.1\r\nHost: x\r\n\r\n")
	select { // the held connection is the task's one, until its client closes it
	case <-holding:
	case <-time.After(time.Minute):
		t.Fatal("no handler for the held connection")
	}
	var ids []string
	for range 2 {
		cn := dial(t, sock)
		st, what, d := id(cn)
		if st != 429 || what != "connections" {
			t.Fatalf("one connection too many: %d %s", st, what)
		}
		ids = append(ids, d)
	}
	record("connections", 1)
	if ids[1] != ids[0] || ids[0] == first {
		t.Fatalf("connection refusals got ids %v (the head's %s): want one id, the first's", ids, first)
	}
	held.Close()
	if rep := s.Control([]byte(`{"call":"revoke","task":"` + task + `"}`)); rep["ok"] != true {
		t.Fatal(rep)
	}
	got := map[string]map[string]any{}
	for range 2 {
		select {
		case r := <-recs:
			got[r["what"].(string)] = r
		case <-time.After(5 * time.Second):
			t.Fatalf("the revoke sent %d window counts, want 2", len(got))
		}
	}
	if got["header_bytes"]["id"] != first || got["header_bytes"]["count"] != int64(2) || got["connections"]["id"] != ids[0] ||
		got["connections"]["count"] != int64(2) {
		t.Fatalf("at the revoke: %v, want each window's count of 2 under its id", got)
	}
}

// A request still in flight when its task is revoked gets TASK_ENDED, with a DENY record under its id (#428).
func TestEndedTaskDeny(t *testing.T) {
	const id = "task_01JAAAAAAAAAAAAAAAAAAAAAAA"
	s, _ := newServer(t, Limits{}, func(*Task) http.Handler { return http.NotFoundHandler() })
	var rec ops.DenyRecord
	s.Deny = func(r ops.DenyRecord) string { rec = r; return r.ID }
	w := httptest.NewRecorder()
	s.httpServer(&task{Task: Task{ID: id, Agent: "ga"}}).Handler.ServeHTTP(w, httptest.NewRequest("GET", "/ok", nil))
	_, d, ok := ops.ParseDenialHeader(w.Header().Get(ops.DenialHeaderName))
	if w.Code != http.StatusConflict || !ok || d.ID != rec.ID || rec.Code != "TASK_ENDED" || rec.By != "keys" || rec.Task != id || rec.Agent != "ga" {
		t.Fatalf("%d %v, record %+v", w.Code, w.Header(), rec)
	}
}

// Each admission cap holds with bounded memory (#115): what the broker allocates for a body 64 times the cap and a head
// 4096 times its byte cap stays near the caps, not near what the client sends. Two slow heads hold the task's
// connections while 100 more slow heads arrive: each of those gets CAP_REACHED{connections} or, past the 64
// goroutines that answer refused connections, a close. The flood adds no more goroutines than that pool, and about
// 10 KiB of heap for each of them.
func TestAdmissionMemory(t *testing.T) {
	const max, id = 1 << 20, "task_01JIIIIIIIIIIIIIIIIIIIIIII"
	s, dir := newServer(t, Limits{HeadBytes: 4 << 10, HeadTimeout: time.Minute, ReadTimeout: time.Minute, Conns: 2},
		func(*Task) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if _, err := ReadBody(w, r, max); !refused(w, err) {
					w.Write([]byte("ok"))
				}
			})
		})
	var accepted atomic.Int64
	s.Peer = func(net.Conn) (uint32, error) { accepted.Add(1); return uint32(os.Getuid()), nil }
	sock := addTask(t, s, dir, id)
	fill := bytes.Repeat([]byte("a"), 64<<10)
	for _, c := range []struct {
		name, head string
		n, st      int
		what       string
		bound      uint64
	}{
		{"a 64 MiB body", fmt.Sprintf("POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", 64*max), 64 * max, 413, "body_bytes", 8 * max},
		{"a 16 MiB head", "POST /x HTTP/1.1\r\nHost: x\r\nX-Pad: ", 16 * max, 431, "header_bytes", 256 << 10},
	} {
		settle(t, s, id, 0)
		conn := dial(t, sock)
		var st int
		var what string
		n := allocs(func() {
			io.WriteString(conn, c.head)
			for left := c.n; left > 0; left -= len(fill) { // until the broker hangs up
				if _, err := conn.Write(fill[:min(left, len(fill))]); err != nil {
					break
				}
			}
			st, what = reply(t, conn)
		})
		if st != c.st || what != c.what || n > c.bound {
			t.Errorf("%s: %d %s, %d KiB allocated", c.name, st, what, n>>10)
		}
	}
	settle(t, s, id, 0)
	accepted.Store(0)
	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	g0 := runtime.NumGoroutine()
	slow, flood := []net.Conn{dial(t, sock), dial(t, sock)}, make([]net.Conn, 100)
	for _, c := range slow {
		io.WriteString(c, "POST /x HTTP/1.1\r\nHost: x\r\n")
	}
	for i := range flood { // slow heads too, which would each hold a slot and its buffers if they got one
		flood[i] = dial(t, sock)
		io.WriteString(flood[i], "POST /x HTTP/1.1\r\nHost: x\r\n")
	}
	// what the broker allocates while it still accepts them would count as held
	for end := time.Now().Add(10 * time.Second); accepted.Load() < int64(len(slow)+len(flood)); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the broker accepted %d of %d connections in 10 s", accepted.Load(), len(slow)+len(flood))
		}
	}
	g := runtime.NumGoroutine() - g0
	runtime.GC()
	runtime.ReadMemStats(&m1)
	if heap := int64(m1.HeapAlloc) - int64(m0.HeapAlloc); g > 64+8 || heap > 1<<20 {
		t.Errorf("2 slow heads and 100 more connections: %d more goroutines, %d KiB more heap", g, heap>>10)
	}
	answered := 0
	for _, c := range flood {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			continue // past the pool: closed unanswered
		}
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 429 || !bytes.Contains(b, []byte(`"what":"connections"`)) {
			t.Errorf("a connection past the cap: %d %s", resp.StatusCode, b)
		}
		answered++
		c.Close()
	}
	if answered == 0 {
		t.Error("no connection past the cap got CAP_REACHED{connections}")
	}
	for _, c := range slow { // still held: the rest of each gets its answer
		io.WriteString(c, "Content-Length: 2\r\n\r\nhi")
		if st, w := reply(t, c); st != 200 {
			t.Errorf("a slow head: %d %s", st, w)
		}
	}
}

// A body that stops arriving is cut after BodyGrace with CAP_REACHED{read_timeout}, long before the server's 60 s
// ReadTimeout (#315); one that keeps coming at the pace passes.
func TestBodyPace(t *testing.T) {
	s, dir := newServer(t, Limits{}, func(*Task) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			b, err := ReadBody(w, r, 4<<20)
			if refused(w, err) {
				return
			}
			fmt.Fprintf(w, "read %d", len(b))
		})
	})
	sock := addTask(t, s, dir, "task_01JAAAAAAAAAAAAAAAAAAAAAAA")
	c := dial(t, sock)
	t0 := time.Now()
	io.WriteString(c, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\nshort")
	if st, w := reply(t, c); st != 408 || w != "read_timeout" || time.Since(t0) < BodyGrace || time.Since(t0) > BodyGrace+3*time.Second {
		t.Errorf("a stalled body: %d %s after %v", st, w, time.Since(t0))
	}
	// 3 s of 64 KiB every 100 ms (640 KiB/s): above the pace throughout, past the grace
	c = dial(t, sock)
	const n = 30 * 64 << 10
	fmt.Fprintf(c, "POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", n)
	go func() {
		for range 30 {
			c.Write(make([]byte, 64<<10))
			time.Sleep(100 * time.Millisecond)
		}
	}()
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(b) != fmt.Sprintf("read %d", n) {
		t.Errorf("a body at the pace: %d %s", resp.StatusCode, b)
	}
}

// A peer that is not the task's agent uid is closed before any byte; register refuses a dir rootd didn't make and a
// task with no trace to bill.
func TestPeerAndRegister(t *testing.T) {
	s, dir := newServer(t, Limits{}, func(*Task) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	})
	s.Peer = func(net.Conn) (uint32, error) { return 12345, nil }
	sock := addTask(t, s, dir, "task_01JBBBBBBBBBBBBBBBBBBBBBBB")
	c := dial(t, sock)
	io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := c.Read(make([]byte, 64)); err == nil {
		t.Errorf("another uid got %d bytes", n)
	}
	os.MkdirAll(filepath.Join(dir, "t", "task_01JCCCCCCCCCCCCCCCCCCCCCCC"), 0o755)
	for _, line := range []string{
		`{"call":"register","task":"task_01JCCCCCCCCCCCCCCCCCCCCCCC","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA"}`, // mode 0755, no setgid
		`{"call":"register","task":"task_01JBBBBBBBBBBBBBBBBBBBBBBB","agent":"ga","trace":""}`,
		`{"call":"register","task":"../x","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA"}`,
		`{"call":"register","task":"t","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA","extra":1}`,
		`{"call":"register","task":"task_01JDDDDDDDDDDDDDDDDDDDDDDD","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA","canary":"sk-ant-api03-short"}`,
	} {
		if rep := s.Control([]byte(line)); rep["ok"] != false {
			t.Errorf("%s: %v", line, rep)
		}
	}
	if rep := s.Control([]byte(`{"call":"list"}`)); fmt.Sprint(rep["tasks"]) != "[task_01JBBBBBBBBBBBBBBBBBBBBBBB]" {
		t.Errorf("list: %v", rep)
	}
}

// #348: budget.left{agent, trace} reaches BudgetLeft with a valid agent and trace only and answers its whole cents, all
// 63 bits of them; its error is a refusal, and with no BudgetLeft it is an unknown call.
func TestBudgetLeft(t *testing.T) {
	s, _ := newServer(t, Limits{}, func(*Task) http.Handler { return http.NotFoundHandler() })
	const tr = "trace_01JAAAAAAAAAAAAAAAAAAAAAAA"
	if rep := s.Control([]byte(`{"call":"budget.left","agent":"ga","trace":"` + tr + `"}`)); rep["ok"] != false || rep["error"] != "unknown call" {
		t.Fatalf("no BudgetLeft: %v", rep)
	}
	var asked []string
	left, err := int64(math.MaxInt64), error(nil)
	s.BudgetLeft = func(agent, trace string) (int64, error) { asked = append(asked, agent+" "+trace); return left, err }
	for _, bad := range []string{`{"call":"budget.left","agent":"../x","trace":"` + tr + `"}`, `{"call":"budget.left","agent":"ga","trace":"trace_1"}`,
		`{"call":"budget.left","agent":"ga"}`, `{"call":"budget.left","agent":"ga","trace":"` + tr + `","cents":1}`} {
		if rep := s.Control([]byte(bad)); rep["ok"] != false {
			t.Errorf("%s: %v", bad, rep)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("a refused call reached BudgetLeft: %q", asked)
	}
	b, _ := json.Marshal(s.Control([]byte(`{"call":"budget.left","agent":"ga","trace":"` + tr + `"}`)))
	if string(b) != `{"cents":9223372036854775807,"ok":true}` || fmt.Sprint(asked) != "[ga "+tr+"]" {
		t.Fatalf("budget.left: %s, asked %q", b, asked)
	}
	err = errors.New("ledger: database is locked")
	if rep := s.Control([]byte(`{"call":"budget.left","agent":"ga","trace":"` + tr + `"}`)); rep["ok"] != false || rep["cents"] != nil {
		t.Fatalf("a ledger error: %v", rep)
	}
}

// #480: agent.retire{agent, n} reaches Retire with a valid agent and an n of 1 or more only; its error is a refusal,
// and with no Retire it is an unknown call.
func TestAgentRetire(t *testing.T) {
	s, _ := newServer(t, Limits{}, func(*Task) http.Handler { return http.NotFoundHandler() })
	const call = `{"call":"agent.retire","agent":"ga","n":2}`
	if rep := s.Control([]byte(call)); rep["ok"] != false || rep["error"] != "unknown call" {
		t.Fatalf("no Retire: %v", rep)
	}
	var asked []string
	var err error
	s.Retire = func(agent string, n int) error { asked = append(asked, fmt.Sprint(agent, "#", n)); return err }
	for _, bad := range []string{`{"call":"agent.retire","agent":"../x","n":1}`, `{"call":"agent.retire","agent":"ga","n":0}`,
		`{"call":"agent.retire","agent":"ga"}`, `{"call":"agent.retire","agent":"ga","n":1,"cents":1}`} {
		if rep := s.Control([]byte(bad)); rep["ok"] != false {
			t.Errorf("%s: %v", bad, rep)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("a refused call reached Retire: %q", asked)
	}
	if rep := s.Control([]byte(call)); rep["ok"] != true || fmt.Sprint(asked) != "[ga#2]" {
		t.Fatalf("agent.retire: %v, asked %q", rep, asked)
	}
	err = errors.New("ledger: database is locked")
	if rep := s.Control([]byte(call)); rep["ok"] != false || rep["error"] != err.Error() {
		t.Fatalf("a ledger error: %v", rep)
	}
}

// #1132: spend.days{n} reaches Spend as it is, and spend.trace{trace} reaches TraceSpend with a valid trace only. What they give is the reply's
// spend, an error is a refusal, and without them each is an unknown call.
func TestSpendCalls(t *testing.T) {
	s, _ := newServer(t, Limits{}, func(*Task) http.Handler { return http.NotFoundHandler() })
	const tr = "trace_01JAAAAAAAAAAAAAAAAAAAAAAA"
	days, trace := `{"call":"spend.days","n":7}`, `{"call":"spend.trace","trace":"`+tr+`"}`
	for _, call := range []string{days, trace} {
		if rep := s.Control([]byte(call)); rep["ok"] != false || rep["error"] != "unknown call" {
			t.Fatalf("%s with nobody to answer it: %v", call, rep)
		}
	}
	var asked []string
	var err error
	s.Spend = func(n int) (any, error) { asked = append(asked, fmt.Sprint("days ", n)); return []int{n}, err }
	s.TraceSpend = func(trace string) (any, error) { asked = append(asked, trace); return map[string]int{}, err }
	for _, bad := range []string{`{"call":"spend.trace"}`, `{"call":"spend.trace","trace":"trace_1"}`, `{"call":"spend.trace","trace":"` + tr + `","cents":1}`,
		`{"call":"spend.days","n":7,"cents":1}`, `{"call":"spend.days","n":"7"}`} {
		if rep := s.Control([]byte(bad)); rep["ok"] != false {
			t.Errorf("%s: %v", bad, rep)
		}
	}
	if len(asked) != 0 {
		t.Fatalf("a refused call reached the ledger: %q", asked)
	}
	for _, c := range [][2]string{{days, `{"ok":true,"spend":[7]}`}, {trace, `{"ok":true,"spend":{}}`}} {
		if b, _ := json.Marshal(s.Control([]byte(c[0]))); string(b) != c[1] {
			t.Errorf("%s: %s, want %s", c[0], b, c[1])
		}
	}
	if fmt.Sprint(asked) != "[days 7 "+tr+"]" {
		t.Errorf("asked %q", asked)
	}
	err = errors.New("ledger: database is locked")
	for _, call := range []string{days, trace} {
		if rep := s.Control([]byte(call)); rep["ok"] != false || rep["error"] != err.Error() || rep["spend"] != nil {
			t.Errorf("%s, a ledger error: %v", call, rep)
		}
	}
}

// The task's canary (#105) comes with rootd's register and with task.list_live after a restart, and the handler's task
// carries it.
func TestRegisterCanary(t *testing.T) {
	s, dir := newServer(t, Limits{}, func(*Task) http.Handler { return http.NotFoundHandler() })
	c := canary.Mint()
	for _, id := range []string{"task_01JEEEEEEEEEEEEEEEEEEEEEEE", "task_01JFFFFFFFFFFFFFFFFFFFFFFF"} {
		d := filepath.Join(dir, "t", id)
		os.MkdirAll(d, 0o755)
		os.Chown(d, -1, os.Getgid())
		os.Chmod(d, os.ModeSetgid|0o750)
	}
	if rep := s.Control([]byte(`{"call":"register","task":"task_01JEEEEEEEEEEEEEEEEEEEEEEE","agent":"ga","trace":"trace_01JAAAAAAAAAAAAAAAAAAAAAAA","canary":"` + c + `"}`)); rep["ok"] != true {
		t.Fatalf("register: %v", rep)
	}
	l, _ := json.Marshal(map[string]any{"ok": true, "tasks": []map[string]any{{"task": "task_01JFFFFFFFFFFFFFFFFFFFFFFF", "agent": "ga",
		"trace": "trace_01JAAAAAAAAAAAAAAAAAAAAAAA", "canary": c}}})
	if err := s.Rebind(l); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"task_01JEEEEEEEEEEEEEEEEEEEEEEE", "task_01JFFFFFFFFFFFFFFFFFFFFFFF"} {
		if tk, ok := s.Lookup(id); !ok || tk.Canary != c {
			t.Errorf("%s: %+v %v", id, tk, ok)
		}
		s.Control([]byte(`{"call":"revoke","task":"` + id + `"}`))
	}
}

// #370: an attach session's login comes as its SHA-256, with rootd's register and with task.list_live after a restart, and
// the handler's task carries it. A task never has one, a login in clear is refused with no trace of it in the reply, and
// the session's registration with another login, or with none, is another registration.
func TestRegisterLogin(t *testing.T) {
	s, dir := newServer(t, Limits{}, func(*Task) http.Handler { return http.NotFoundHandler() })
	const tr, token = "trace_01JAAAAAAAAAAAAAAAAAAAAAAA", "sk-ant-oat01-made-up-for-a-test"
	hash, other := strings.Repeat("0a", 32), strings.Repeat("0b", 32)
	ids := []string{"ses_01JEEEEEEEEEEEEEEEEEEEEEEE", "ses_01JFFFFFFFFFFFFFFFFFFFFFFF", "task_01JGGGGGGGGGGGGGGGGGGGGGGG"}
	for _, id := range ids {
		d := filepath.Join(dir, "t", id)
		os.MkdirAll(d, 0o755)
		os.Chown(d, -1, os.Getgid())
		os.Chmod(d, os.ModeSetgid|0o750)
	}
	reg := func(id, login string) map[string]any {
		return s.Control([]byte(`{"call":"register","task":"` + id + `","agent":"ga","trace":"` + tr + `","login":"` + login + `"}`))
	}
	for _, c := range []struct{ id, login string }{{ids[2], hash}, {ids[0], token}, {ids[0], strings.ToUpper(hash)}, {ids[0], hash[:62]}} {
		if rep := reg(c.id, c.login); rep["ok"] != false || strings.Contains(fmt.Sprint(rep), c.login) {
			t.Errorf("%s with login %q: %v", c.id, c.login, rep)
		}
	}
	if rep := reg(ids[0], hash); rep["ok"] != true {
		t.Fatalf("register: %v", rep)
	}
	l, _ := json.Marshal(map[string]any{"ok": true, "tasks": []map[string]any{{"task": ids[1], "agent": "ga", "trace": tr, "login": hash},
		{"task": ids[2], "agent": "ga", "trace": tr, "login": hash}}})
	if err := s.Rebind(l); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup(ids[2]); ok {
		t.Error("a task took a login from task.list_live")
	}
	for _, id := range ids[:2] {
		t.Cleanup(func() { s.Control([]byte(`{"call":"revoke","task":"` + id + `"}`)) })
		if rep := reg(id, hash); rep["ok"] != true {
			t.Errorf("%s: the same registration again: %v", id, rep)
		}
		for _, l := range []string{other, ""} {
			if rep := reg(id, l); rep["ok"] != false {
				t.Errorf("%s: registered again with login %q: %v", id, l, rep)
			}
		}
		if tk, ok := s.Lookup(id); !ok || tk.Login != hash {
			t.Errorf("%s: %+v %v", id, tk, ok)
		}
	}
}

// rootd's register starts a socket-activated keys, whose start-up Rebind can take the task first (#364): the same
// registration then answers ok, with the one socket and listener the Rebind bound; a different one is refused and
// leaves the first in place.
func TestRebindThenRegister(t *testing.T) {
	s, dir := newServer(t, Limits{}, func(*Task) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) })
	})
	const id, trace = "task_01JGGGGGGGGGGGGGGGGGGGGGGG", "trace_01JAAAAAAAAAAAAAAAAAAAAAAA"
	d := filepath.Join(dir, "t", id)
	os.MkdirAll(d, 0o755)
	os.Chown(d, -1, os.Getgid())
	os.Chmod(d, os.ModeSetgid|0o750)
	c := canary.Mint()
	l, _ := json.Marshal(map[string]any{"ok": true, "tasks": []map[string]any{{"task": id, "agent": "ga", "trace": trace, "canary": c,
		"chain": []string{"human:root", "agent:ga"}}}})
	if err := s.Rebind(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Control([]byte(`{"call":"revoke","task":"` + id + `"}`)) })
	s.mu.Lock()
	ln := s.tasks[id].ln
	s.mu.Unlock()
	reg := func(agent, trace, c, chain string) map[string]any {
		return s.Control([]byte(`{"call":"register","task":"` + id + `","agent":"` + agent + `","trace":"` + trace + `","canary":"` + c + `","chain":` + chain + `}`))
	}
	if rep := reg("ga", trace, c, `["human:root","agent:ga"]`); rep["ok"] != true || rep["socket"] != filepath.Join(d, "keys.sock") {
		t.Fatalf("rootd's register after the Rebind: %v", rep)
	}
	for _, r := range []map[string]any{
		reg("gb", trace, c, `["human:root","agent:gb"]`),
		reg("ga", "trace_01JBBBBBBBBBBBBBBBBBBBBBBB", c, `["human:root","agent:ga"]`),
		reg("ga", trace, canary.Mint(), `["human:root","agent:ga"]`),
		reg("ga", trace, "", `["human:root","agent:ga"]`),
		reg("ga", trace, c, `["human:root"]`),
	} {
		if r["ok"] != false {
			t.Errorf("a different registration of the task: %v", r)
		}
	}
	s.mu.Lock()
	n, same := len(s.tasks), s.tasks[id] != nil && s.tasks[id].ln == ln
	s.mu.Unlock()
	if tk, ok := s.Lookup(id); n != 1 || !same || !ok || tk.Agent != "ga" || tk.Trace != trace || tk.Canary != c {
		t.Errorf("%d tasks, the Rebind's listener kept: %v, the task %+v", n, same, tk)
	}
	conn := dial(t, filepath.Join(d, "keys.sock"))
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if st, _ := reply(t, conn); st != 200 {
		t.Errorf("the socket after both registers: %d", st)
	}
}

// A request that brings a descriptor (SCM_RIGHTS) is refused (§2.1): its connection closes with no reply, the handler
// sees nothing, and the descriptor is closed, so the broker holds nothing of the task's. A request without one is served.
func TestDescriptorRefused(t *testing.T) {
	var served atomic.Int64
	s, dir := newServer(t, Limits{}, func(*Task) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { served.Add(1); w.Write([]byte("ok")) })
	})
	sock := addTask(t, s, dir, "task_01JHHHHHHHHHHHHHHHHHHHHHHH")
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	c := dial(t, sock).(*net.UnixConn)
	_, _, err = c.WriteMsgUnix([]byte("GET / HTTP/1.1\r\nHost: x\r\n\r\n"), unix.UnixRights(int(pw.Fd())), nil)
	pw.Close() // the copy that went with the request is the pipe's only write end now
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := c.Read(make([]byte, 64)); n != 0 || err == nil {
		t.Errorf("a request with a descriptor got %d bytes back: %v", n, err)
	}
	pr.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := pr.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("the broker kept the descriptor open: %v", err)
	}
	conn := dial(t, sock)
	io.WriteString(conn, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	if st, _ := reply(t, conn); st != 200 || served.Load() != 1 {
		t.Errorf("a request without one: %d, %d served", st, served.Load())
	}
}

// #506: a gzip body of deflate blocks that decode to nothing costs the decoder each block's header and tables, and
// no decode cap sees it: 4 MiB of them get CAP_REACHED{decoded_bytes}, with the decode's garbage bounded. So do they
// after zeros, which cost a sender about a byte per KiB decoded: the zeros buy one block for each InflateBlockBytes, not
// room for as many bytes of empty blocks. Up to 31 MiB of zeros, then empty blocks to the cap, allocate at most 1 MiB
// more than the zeros alone in a body of the same size. A decode bounded by bytes spent about 3 s and 7.7 GiB on them.
// TestGunzipBlockBound bounds the CPU time of a decode that ends so. ReadBody still reads what encoders write:
// incompressible data, which they store, a sync flush every 16 KiB, and a few bytes, where the gzip framing outweighs
// the data.
func TestReadBodyInflateBound(t *testing.T) {
	const limit = 32 << 20
	// read is ReadBody's answer to body, and what it allocates
	read := func(body []byte) (b []byte, n uint64, err error) {
		n = allocs(func() {
			r, _ := http.NewRequest("POST", "/", bytes.NewReader(body))
			r.Header.Set("Content-Encoding", "gzip")
			b, err = ReadBody(nopWriter{}, r, limit)
		})
		return b, n, err
	}
	capped := func(err error) bool {
		c := (*Capped)(nil)
		return errors.As(err, &c) && *c == (Capped{"decoded_bytes", limit})
	}
	if _, n, err := read(brokertest.EmptyBlocks(4 << 20)); !capped(err) || n > 64<<20 {
		t.Errorf("4 MiB of empty blocks: %v, %d MiB allocated", err, n>>20)
	}
	for _, z := range []int{1 << 20, 8 << 20, 16 << 20, 31 << 20} {
		zeros := make([]byte, z)
		body := brokertest.EmptyBlocksAfter(zeros, limit-1024)
		alone := brokertest.EmptyBlocksAfter(zeros, 0)
		alone = append(alone, make([]byte, len(body)-len(alone))...) // ReadBody decodes the first member only
		b0, n0, err0 := read(alone)
		_, n, err := read(body)
		if err0 != nil || len(b0) != z || !capped(err) || n > n0+1<<20 {
			t.Errorf("%d MiB of zeros, then empty blocks: %v, %d MiB allocated; the zeros alone %d bytes, %v, %d MiB",
				z>>20, err, n>>20, len(b0), err0, n0>>20)
		}
	}
	rnd := make([]byte, 8<<20)
	for i := range rnd {
		rnd[i] = byte(i * 2654435761 >> 13) // no run gzip compresses
	}
	for _, c := range []struct {
		name string
		data []byte
		body []byte
	}{
		{"8 MiB stored", rnd, gz(t, rnd, gzip.DefaultCompression, 0, gzip.Header{})},
		{"a sync flush every 16 KiB", rnd[:1<<20], gz(t, rnd[:1<<20], gzip.DefaultCompression, 16<<10, gzip.Header{})},
		{"two bytes", []byte("hi"), gz(t, []byte("hi"), gzip.DefaultCompression, 0, gzip.Header{})},
	} {
		if b, _, err := read(c.body); err != nil || !bytes.Equal(b, c.data) {
			t.Errorf("%s: %d bytes from %d, %v", c.name, len(b), len(c.body), err)
		}
	}
}

// FuzzReadBody (#115): whatever the body and its encoding claim, ReadBody gives what bodyModel gives: the body, its
// first gzip member decoded, ErrEncoding, CAP_REACHED{body_bytes} past max bytes as sent or CAP_REACHED{decoded_bytes}
// past max decoded. A gzip body's read allocates at most 64 KiB more than the model's, whose decode stops at max+1
// bytes: never for what a zip bomb decodes to.
func FuzzReadBody(f *testing.F) {
	const max = 4096
	// the model has no bound on deflate blocks (#506): a body of max bytes holds fewer than InflateBlocks, at 10 bits or
	// more each
	const _ = uint(InflateBlocks - max*8/10)
	gz := func(b []byte) []byte {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		w.Write(b)
		w.Close()
		return z.Bytes()
	}
	f.Add(gz(bytes.Repeat([]byte("x"), 5000)), "gzip")
	f.Add(gz(make([]byte, 3<<20)), "gzip") // a zip bomb: 3 MiB of zeros in 3 KiB
	f.Add(append(gz([]byte("one")), gz([]byte("two"))...), "Gzip")
	f.Add([]byte("plain"), "")
	f.Add(bytes.Repeat([]byte("a"), max+1), "identity")
	f.Add([]byte("x"), "br")
	f.Fuzz(func(t *testing.T, body []byte, enc string) {
		r, _ := http.NewRequest("POST", "/", bytes.NewReader(body))
		if enc != "" {
			r.Header.Set("Content-Encoding", enc)
		}
		var want, b []byte
		var werr, err error
		// only a decode can allocate for more than max bytes; ReadMemStats stops the world, so it measures no other run
		measure := func(f func()) uint64 {
			if len(body) > max || strings.ToLower(strings.TrimSpace(enc)) != "gzip" {
				f()
				return 0
			}
			return allocs(f)
		}
		model := measure(func() { want, werr = bodyModel(body, enc, max) })
		n := measure(func() { b, err = ReadBody(nopWriter{}, r, max) })
		var c, wc *Capped
		if !bytes.Equal(b, want) || !(err == werr || errors.As(err, &c) && errors.As(werr, &wc) && *c == *wc) {
			t.Fatalf("%d bytes, %q: %d bytes, %#v; want %d bytes, %#v", len(body), enc, len(b), err, len(want), werr)
		}
		if n > model+64<<10 {
			t.Fatalf("%d bytes, %q: %d KiB allocated, the model %d KiB", len(body), enc, n>>10, model>>10)
		}
	})
}

// bodyModel is ReadBody's answer for body under max, from its spec: the caps, the two encodings, and one gzip member,
// whose decode stops at max+1 bytes.
func bodyModel(body []byte, enc string, max int) ([]byte, error) {
	if len(body) > max {
		return nil, &Capped{"body_bytes", int64(max)}
	}
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "", "identity":
		return body, nil
	case "gzip":
	default:
		return nil, ErrEncoding
	}
	zr, err := gzip.NewReader(bytes.NewReader(body))
	if err != nil {
		return nil, ErrEncoding
	}
	zr.Multistream(false)
	out, err := io.ReadAll(io.LimitReader(zr, int64(max)+1))
	switch {
	case err != nil:
		return nil, ErrEncoding
	case len(out) > max:
		return nil, &Capped{"decoded_bytes", int64(max)}
	}
	return out, nil
}

// allocs is how many bytes the process allocated while f ran.
func allocs(f func()) uint64 {
	var m0, m1 runtime.MemStats
	runtime.ReadMemStats(&m0)
	f()
	runtime.ReadMemStats(&m1)
	return m1.TotalAlloc - m0.TotalAlloc
}

type nopWriter struct{}

func (nopWriter) Header() http.Header         { return http.Header{} }
func (nopWriter) Write(b []byte) (int, error) { return len(b), nil }
func (nopWriter) WriteHeader(int)             {}

// failingListener fails its first n accepts with err, as accept4 does when the box is short of descriptors or memory.
type failingListener struct {
	net.Listener
	n   int
	err unix.Errno
}

func (f *failingListener) Accept() (net.Conn, error) {
	if f.n > 0 {
		f.n--
		return nil, &net.OpError{Op: "accept", Net: "unix", Err: os.NewSyscallError("accept4", f.err)}
	}
	return f.Listener.Accept()
}

// #530: a task socket's accept that fails for want of a descriptor or kernel memory backs off and retries, as the
// gate's does (§2.1). net/http's Serve retries only errors that are Temporary, which ENOBUFS and ENOMEM are not: it
// returned and closed the task's socket, and every later connect from the task was refused.
func TestAcceptRetry(t *testing.T) {
	s, dir := newServer(t, Limits{}, nil)
	for i, e := range []unix.Errno{unix.ENOBUFS, unix.ENOMEM, unix.EMFILE, unix.ENFILE} {
		p := filepath.Join(dir, fmt.Sprintf("a%d.sock", i))
		ul, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "served") }),
			ReadHeaderTimeout: DefaultHeadTimeout}
		go srv.Serve(s.Listen(&failingListener{ul, 1, e}, "task_01JAAAAAAAAAAAAAAAAAAAAAAA", "claude", uint32(os.Getuid())))
		c := dial(t, p)
		io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		if st, _ := reply(t, c); st != 200 {
			t.Errorf("%v: a request after it got %d", e, st)
		}
		srv.Close()
	}
	l, err := net.Listen("unix", filepath.Join(dir, "e.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if _, err := AcceptRetry(&failingListener{l, 1, unix.EINVAL}, "test"); !errors.Is(err, unix.EINVAL) {
		t.Fatalf("EINVAL: %v, want it returned", err)
	}
}

// #1076: a client has hung up as soon as it closes, whatever is still to read from it. One that only has no more to send waits for its
// answer. One that can't be asked counts as gone.
func TestHungUp(t *testing.T) {
	_, dir := newServer(t, Limits{}, nil)
	p := filepath.Join(dir, "h.sock")
	l, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, tc := range []struct {
		client string
		then   func(client, c *net.UnixConn) error
		want   bool
	}{
		{"waits", func(_, _ *net.UnixConn) error { return nil }, false},
		{"half-closes", func(client, _ *net.UnixConn) error { return client.CloseWrite() }, runtime.GOOS != "linux"},
		{"hangs up", func(client, _ *net.UnixConn) error { return client.Close() }, true},
		{"has a connection that we closed", func(_, c *net.UnixConn) error { return c.Close() }, true},
	} {
		client := dial(t, p).(*net.UnixConn)
		c, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		_, err = io.WriteString(client, "a call\n")
		if err := errors.Join(err, tc.then(client, c.(*net.UnixConn))); err != nil {
			t.Fatal(err)
		}
		if got := HungUp(c); got != tc.want {
			t.Errorf("a client that %s: %v", tc.client, got)
		}
		c.Close()
	}
	if c, _ := net.Pipe(); !HungUp(c) {
		t.Error("a connection with no descriptor")
	}
}

// A stream of frames is whole only with the one that ends it. Nothing after that is read.
func TestFrames(t *testing.T) {
	two := string(Frame([]byte("one "))) + string(Frame([]byte("two")))
	for _, c := range []struct {
		label, in, want, left string
		err                   error
	}{
		{"two", two + string(Frame(nil)) + "{}\n", "one two", "{}\n", nil},
		{"none", string(Frame(nil)), "", "", nil},
		{"no end", two, "one two", "", io.EOF},
		{"cut in a length", two + "\x00\x00", "one two", "", io.ErrUnexpectedEOF},
		{"cut in a frame", two[:14], "one tw", "", io.EOF},
		{"nothing", "", "", "", io.EOF},
	} {
		in, out := strings.NewReader(c.in), &strings.Builder{}
		n, err := CopyFrames(out, in)
		left, _ := io.ReadAll(in)
		if err != c.err || out.String() != c.want || int(n) != len(c.want) || string(left) != c.left {
			t.Errorf("%s: %q, %d bytes, then %q, %v, want %q, then %q, %v", c.label, out, n, left, err, c.want, c.left, c.err)
		}
	}
}
