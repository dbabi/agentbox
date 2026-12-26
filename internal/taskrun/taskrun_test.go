package taskrun

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/ops"
)

// short dirs: a Unix socket path must fit in 104 bytes on macOS
func shortDir(t *testing.T) string {
	d, err := os.MkdirTemp("/tmp", "tr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// broker serves h on sock until the returned stop is called; stop unlinks the socket, like a broker going away.
func broker(t *testing.T, sock string, h http.Handler) (stop func()) {
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	s := &http.Server{Handler: h}
	go s.Serve(ln)
	return func() { s.Close(); os.Remove(sock) }
}

func setup(t *testing.T, name string, retry time.Duration) (*Forwarder, string, *Recorder) {
	dir := shortDir(t)
	rec := &Recorder{Log: filepath.Join(dir, "home", ".agentbox", "denials.jsonl"), Witness: filepath.Join(dir, "w")}
	syscall.Mkfifo(rec.Witness, 0o600)
	for _, ch := range Channels {
		if ch.Name == name {
			ch.Socket = filepath.Join(dir, name+".sock")
			return &Forwarder{Ch: ch, Rec: rec, Retry: retry}, ch.Socket, rec
		}
	}
	t.Fatal("no channel", name)
	return nil, "", nil
}

func TestReverseProxyRetryAndUnavailable(t *testing.T) {
	f, sock, rec := setup(t, "llm", 2*time.Second)
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "pong "+r.URL.Path) })
	stop := broker(t, sock, ok)
	srv := httptest.NewServer(f.Handler())
	defer srv.Close()
	get := func() (*http.Response, string) {
		resp, err := http.Post(srv.URL+"/v1/messages", "application/json", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	if r, b := get(); r.StatusCode != 200 || b != "pong /v1/messages" {
		t.Fatalf("%d %q", r.StatusCode, b)
	}
	// the broker restarts: down for 500 ms, inside the retry window, so the request still succeeds
	stop()
	restarted := make(chan func(), 1)
	go func() { time.Sleep(500 * time.Millisecond); restarted <- broker(t, sock, ok) }()
	if r, b := get(); r.StatusCode != 200 || b != "pong /v1/messages" {
		t.Fatalf("after restart: %d %q", r.StatusCode, b)
	}
	(<-restarted)()
	t0 := time.Now()
	r, b := get()
	if el := time.Since(t0); r.StatusCode != 503 || el < 2*time.Second || el > 4*time.Second {
		t.Fatalf("broker gone: %d after %v", r.StatusCode, el)
	}
	var env struct {
		Error    struct{ Type, Message string }
		Agentbox ops.Denial
	}
	if json.Unmarshal([]byte(b), &env) != nil || !strings.HasPrefix(env.Error.Message, "agentbox BROKER_UNAVAILABLE:") ||
		env.Agentbox.What != "llm" || r.Header.Get("x-should-retry") != "true" || !strings.HasPrefix(r.Header.Get(ops.DenialHeaderName), "v1 code=BROKER_UNAVAILABLE next=retry id=dn_") {
		t.Fatalf("503: %v %s", r.Header, b)
	}
	if ds := Recent(rec.Log, 10); len(ds) != 1 || ds[0].Code != "BROKER_UNAVAILABLE" || ds[0].ID != env.Agentbox.ID {
		t.Fatalf("log: %+v", ds)
	}
}

// #168: a broker can answer before it reads the body, as keys does for an endpoint it refuses. The client gets that
// answer, not 503 BROKER_UNAVAILABLE: the forwarder doesn't send Connection: close, which made a Go broker hang up at
// once and fail the forwarder's body write. Each request still gets its own connection. The body is bigger than a
// socket buffer, and no bigger than the 256 KiB a Go server reads past an unread body.
func TestReverseProxyEarlyAnswer(t *testing.T) {
	f, sock, rec := setup(t, "llm", 2*time.Second)
	deny := ops.Deny(ops.KeysRequestRejected, "endpoint", ops.Slots{By: "keys"})
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	s := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Close {
				t.Error("the forwarder sent Connection: close")
			}
			w.Header().Set(ops.DenialHeaderName, ops.DenialHeader(deny))
			w.WriteHeader(http.StatusForbidden)
			w.Write(ops.KeysBody(deny))
		}),
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				conns.Add(1)
			}
		},
	}
	go s.Serve(ln)
	defer s.Close()
	srv := httptest.NewServer(f.Handler())
	defer srv.Close()
	body := bytes.Repeat([]byte("x"), 240<<10)
	for range 2 {
		resp, err := http.Post(srv.URL+"/v1/files", "application/json", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !bytes.Equal(b, ops.KeysBody(deny)) {
			t.Fatalf("%d %q", resp.StatusCode, b)
		}
	}
	if ds := Recent(rec.Log, 10); len(ds) != 2 || ds[0].Code != "KEYS_REQUEST_REJECTED" || ds[0].ID != deny.ID {
		t.Fatalf("log: %+v", ds)
	}
	if n := conns.Load(); n != 2 {
		t.Fatalf("%d broker connections for 2 requests", n)
	}
}

func TestConnect(t *testing.T) {
	f, sock, rec := setup(t, "egress", 300*time.Millisecond)
	// a fake proxy: example.com is refused with a denial; ok.example is tunneled to an echo
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	deny := ops.Deny(ops.EgressNotAllowlisted, "", ops.Slots{By: "proxy", Subject: ops.Subject{Host: "example.com", Port: 443}})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Host != "ok.example:80" {
					body := ops.ConnectBody(deny)
					fmt.Fprintf(c, "HTTP/1.1 403 %s\r\n%s: %s\r\nContent-Length: %d\r\n\r\n%s", ops.ConnectReason(deny), ops.DenialHeaderName, ops.DenialHeader(deny), len(body), body)
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				io.Copy(c, br) // echo
			}(c)
		}
	}()
	srv := httptest.NewServer(f.Handler())
	defer srv.Close()
	connect := func(target string) (net.Conn, *bufio.Reader, string) {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target)
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		return c, br, line
	}
	c, _, line := connect("example.com:443")
	c.Close()
	if line != "HTTP/1.1 403 agentbox EGRESS_NOT_ALLOWLISTED (run: agentbox why)\r\n" {
		t.Fatalf("status line %q", line)
	}
	ds := Recent(rec.Log, 10)
	if len(ds) != 1 || ds[0].ID != deny.ID || ds[0].Subject == nil || ds[0].Subject.Host != "example.com" || ds[0].Remedy[0].Op != "net.allow_domain" {
		t.Fatalf("log: %+v", ds)
	}
	var out bytes.Buffer
	t.Setenv("HOME", filepath.Dir(filepath.Dir(rec.Log)))
	Why(&out, nil)
	if !strings.Contains(out.String(), "EGRESS_NOT_ALLOWLISTED next=ask by=proxy id="+deny.ID+" host=example.com:443") ||
		!strings.Contains(out.String(), "net.allow_domain{host: example.com, port: 443} (cli)") {
		t.Fatalf("why:\n%s", out.String())
	}
	// a tunnel: bytes after the head pass both ways
	c, br, line := connect("ok.example:80")
	if !strings.HasPrefix(line, "HTTP/1.1 200") {
		t.Fatalf("tunnel: %q", line)
	}
	br.ReadString('\n') // the blank line
	io.WriteString(c, "ping\n")
	if got, _ := br.ReadString('\n'); got != "ping\n" {
		t.Fatalf("echo %q", got)
	}
	c.Close()
	// no broker: the forwarder's own 503 in the CONNECT format, after the retry window
	ln.Close()
	os.Remove(sock)
	c, _, line = connect("example.com:443")
	c.Close()
	if line != "HTTP/1.1 503 agentbox BROKER_UNAVAILABLE (run: agentbox why)\r\n" {
		t.Fatalf("no broker: %q", line)
	}
}

// #286: plain HTTP on egress reaches the proxy in absolute form, whatever form the client used, so the proxy refuses it
// as plain_http and never takes it for its own origin-form /_cache/ path. llm and git keep origin form.
func TestPlainHTTPAbsoluteForm(t *testing.T) {
	for _, c := range []struct{ ch, target, want string }{
		{"egress", "http://example.com/_cache/go/x/@v/v1.0.0.mod", "http://example.com/_cache/go/x/@v/v1.0.0.mod"},
		{"egress", "/_cache/go/x/@v/v1.0.0.mod", "http://HOST/_cache/go/x/@v/v1.0.0.mod"},
		{"llm", "/v1/messages?beta=true", "/v1/messages?beta=true"},
	} {
		f, sock, _ := setup(t, c.ch, time.Second)
		got := make(chan string, 1)
		stop := broker(t, sock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.RequestURI }))
		srv := httptest.NewServer(f.Handler())
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		host := srv.Listener.Addr().String()
		fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", c.target, host)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("%s %s: %v %v", c.ch, c.target, resp, err)
		}
		if g := <-got; g != strings.ReplaceAll(c.want, "HOST", host) {
			t.Errorf("%s %s: the broker got %q", c.ch, c.target, g)
		}
		conn.Close()
		srv.Close()
		stop()
	}
}

func TestLogRingAndWitness(t *testing.T) {
	_, _, rec := setup(t, "git", 0)
	fd, err := syscall.Open(rec.Witness, syscall.O_RDWR|syscall.O_NONBLOCK, 0) // rootd's read end
	if err != nil {
		t.Fatal(err)
	}
	rd := os.NewFile(uintptr(fd), "w")
	defer rd.Close()
	var last ops.Denial
	for i := 0; i < LogMax+6; i++ {
		last = ops.Deny(ops.BrokerUnavailable, "git", ops.Slots{By: "forwarder"})
		rec.Record(last)
	}
	rec.End(strings.Repeat("0", 64))
	b, _ := os.ReadFile(rec.Log)
	if n := bytes.Count(b, []byte("\n")); n != LogMax {
		t.Fatalf("log has %d lines", n)
	}
	if ds := Recent(rec.Log, 10); len(ds) != 10 || ds[0].ID != last.ID {
		t.Fatalf("Recent: %d", len(ds))
	}
	rd.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 64<<10)
	n, _ := rd.Read(buf)
	lines := strings.Split(strings.TrimSuffix(string(buf[:n]), "\n"), "\n")
	if len(lines) != LogMax+7 || lines[len(lines)-1] != "END "+strings.Repeat("0", 64) {
		t.Fatalf("witness: %d lines, last %q", len(lines), lines[len(lines)-1])
	}
	for _, l := range lines {
		if _, err := ops.ParseWitness(l); err != nil {
			t.Fatalf("%q: %v", l, err)
		}
	}
}

// #101: RecordLine logs the denial and writes the witness line the in-task check gave with it: a malformed reply's.
func TestRecordLine(t *testing.T) {
	_, _, rec := setup(t, "git", 0)
	fd, err := syscall.Open(rec.Witness, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	rd := os.NewFile(uintptr(fd), "w")
	defer rd.Close()
	d, w, ok := ops.CheckDenial("repo.push", []byte(`{}`), ops.Sent{}, []byte(`{"v":1}`))
	if ok {
		t.Fatal("a bad denial passes")
	}
	rec.RecordLine(d, w)
	rd.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 4096)
	n, _ := rd.Read(buf)
	if got := strings.TrimSuffix(string(buf[:n]), "\n"); got != w || !strings.HasSuffix(got, " repo.push BROKER_UNAVAILABLE forwarder malformed") {
		t.Fatalf("witness %q, want %q", got, w)
	}
	if ds := Recent(rec.Log, 10); len(ds) != 1 || ds[0].ID != d.ID {
		t.Fatalf("log %+v", ds)
	}
}

func TestWhy(t *testing.T) {
	t.Setenv("HOME", shortDir(t))
	for args, want := range map[string]string{"--errno EOPNOTSUPP": "seccomp profile refuses btrfs ioctls", "": "No denials logged",
		"EGRESS_NOT_ALLOWLISTED": "what deputy_host: next human\n  what session: next stop. An interactive session reaches only its model, ", "--errno eai_again": "no DNS"} {
		var out bytes.Buffer
		if err := Why(&out, strings.Fields(args)); err != nil || !strings.Contains(out.String(), want) {
			t.Errorf("why %s: %v %q", args, err, out.String())
		}
	}
	for _, bad := range []string{"NOPE", "--errno EFOO", "a b c"} {
		if Why(io.Discard, strings.Fields(bad)) == nil {
			t.Errorf("why %s passes", bad)
		}
	}
	// #808: a session has no egress list, so its denial says what it reaches; a task's says the code's own sentence
	for what, want := range map[string]string{
		"session": "{session} next=stop by=proxy id=ID host=example.com:443\n  An interactive session reaches only its model, and no egress list applies to it.\n  remedy: none\n",
		"": " next=ask by=proxy id=ID host=example.com:443\n  This host:port is not on your egress list.\n" +
			"  remedy: op net.allow_domain{host: example.com, port: 443} (cli)\n",
		"deputy_host": "{deputy_host} next=human by=proxy id=ID host=example.com:443\n  This host:port is not on your egress list.\n" +
			"  remedy: human (a human runs: agentbox egress allow)\n",
	} {
		t.Setenv("HOME", shortDir(t))
		d := ops.Deny(ops.EgressNotAllowlisted, what, ops.Slots{By: "proxy", Subject: ops.Subject{Host: "example.com", Port: 443}})
		(&Recorder{Log: LogPath()}).Record(d)
		var out bytes.Buffer
		if err := Why(&out, nil); err != nil || out.String() != "EGRESS_NOT_ALLOWLISTED"+strings.Replace(want, "ID", d.ID, 1) {
			t.Errorf("why after a denial with what %q: %v\n%s", what, err, out.String())
		}
	}
}

// #115: the proxy socket at the task's connection cap answers 429 CAP_REACHED{connections} at once. The forwarder asks
// again within Retry, so a CONNECT past a short burst still gets its tunnel and logs nothing; one that stays full gets
// the proxy's 429 after Retry, logged once.
func TestConnectFull(t *testing.T) {
	f, sock, rec := setup(t, "egress", time.Minute)
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var full, refused atomic.Int32
	var closeAll atomic.Bool
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if closeAll.Load() {
					return
				}
				if full.Add(-1) >= 0 {
					refused.Add(1)
					c.Write(ops.ConnectReply(ops.Deny(ops.CapReached, "connections", ops.Slots{By: "proxy"})))
					return
				}
				full.Store(0)
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n")
				io.Copy(c, br) // echo
			}(c)
		}
	}()
	srv := httptest.NewServer(f.Handler())
	defer srv.Close()
	connect := func() (net.Conn, *bufio.Reader, string) {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(c, "CONNECT ok.example:443 HTTP/1.1\r\nHost: ok.example:443\r\n\r\n")
		br := bufio.NewReader(c)
		line, _ := br.ReadString('\n')
		return c, br, line
	}
	full.Store(2)
	c, br, line := connect()
	if !strings.HasPrefix(line, "HTTP/1.1 200") || refused.Load() != 2 {
		t.Fatalf("past 2 refusals: %q, %d refused", line, refused.Load())
	}
	br.ReadString('\n')
	io.WriteString(c, "ping\n")
	if got, _ := br.ReadString('\n'); got != "ping\n" {
		t.Fatalf("echo %q", got)
	}
	c.Close()
	if ds := Recent(rec.Log, 10); len(ds) != 0 {
		t.Fatalf("a refusal asked again was logged: %+v", ds)
	}
	ask := func(retry time.Duration) (line string, took time.Duration) {
		f.Retry = retry
		synctest.Test(t, func(t *testing.T) { // the clock goes on only while the forwarder waits for its next try
			c, s := net.Pipe()
			start := time.Now()
			go f.tunnel(hijacked{conn: s}, httptest.NewRequest(http.MethodConnect, "ok.example:443", nil))
			b, _ := io.ReadAll(c)
			line, _, _ = strings.Cut(string(b), "\r\n")
			took = time.Since(start)
		})
		return line, took
	}
	full.Store(1 << 30)
	// tries at 0, 0.1, 0.3, 0.7 and 1.5 s, and then each second, until one comes later than f.Retry
	for i, x := range []struct {
		retry, took time.Duration
		tries       int32
	}{{BrokerRetry, 5500 * time.Millisecond, 9}, {4500 * time.Millisecond, 5500 * time.Millisecond, 9}, {4499 * time.Millisecond, 4500 * time.Millisecond, 8}} {
		n := refused.Load()
		line, took := ask(x.retry)
		if n = refused.Load() - n; line != "HTTP/1.1 429 agentbox CAP_REACHED (run: agentbox why)" || n != x.tries || took != x.took {
			t.Fatalf("a socket that stays full, asked for %v: %q after %d tries in %v", x.retry, line, n, took)
		}
		if ds := Recent(rec.Log, 10); len(ds) != i+1 || ds[0].Code != "CAP_REACHED" {
			t.Fatalf("log: %+v", ds)
		}
	}
	// a proxy that closes with no reply, as it does past 64 refusals at once: asked again, then the forwarder's own 503
	closeAll.Store(true)
	if line, took := ask(BrokerRetry); line != "HTTP/1.1 503 agentbox BROKER_UNAVAILABLE (run: agentbox why)" || took != 5500*time.Millisecond {
		t.Fatalf("no reply: %q after %v", line, took)
	}
}

// hijacked is the server's end of a client's connection, for a handler that takes it over.
type hijacked struct {
	http.ResponseWriter
	conn net.Conn
}

func (h hijacked) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

// R193: a client that hangs up or times out before the broker answers leaves no BROKER_UNAVAILABLE in the log and no
// witness line: the broker was up, and no reply reached the client. A client that drops mid-body is the same case, since
// the forwarder's request to the broker carries the client's own context.
func TestClientGone(t *testing.T) {
	f, sock, rec := setup(t, "llm", 2*time.Second)
	fd, err := syscall.Open(rec.Witness, syscall.O_RDWR|syscall.O_NONBLOCK, 0) // rootd's read end
	if err != nil {
		t.Fatal(err)
	}
	wit := os.NewFile(uintptr(fd), "w")
	defer wit.Close()
	defer broker(t, sock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Second) // up, but slower than the client waits
		io.WriteString(w, "pong")
	}))()
	h, done := f.Handler(), make(chan struct{}, 2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r); done <- struct{}{} }))
	defer srv.Close()
	if _, err := (&http.Client{Timeout: 500 * time.Millisecond}).Post(srv.URL+"/v1/messages", "application/json", strings.NewReader("{}")); err == nil {
		t.Fatal("a reply before the client's timeout")
	}
	c, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "POST /v1/messages HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 1000\r\n\r\n{\"model\":")
	time.Sleep(100 * time.Millisecond) // the forwarder is sending the body on
	c.Close()
	for range 2 {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the forwarder still serves a client that left")
		}
	}
	if ds := Recent(rec.Log, 10); len(ds) != 0 {
		t.Fatalf("logged for clients that left: %+v", ds)
	}
	wit.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if b, _ := io.ReadAll(wit); len(b) != 0 {
		t.Fatalf("witness lines for clients that left: %q", b)
	}
}

// #401: a request the reverse proxy can't relay, a CONNECT on :8081 or :8082 and an Upgrade to a protocol name that
// isn't printable ASCII, gets the forwarder's own plain refusal before the reverse proxy runs: no 503
// BROKER_UNAVAILABLE, which says retry and blames a box service that is up, no denial in the log or the witness, and
// no broker request. A printable Upgrade still reaches the broker.
func TestUnrelayable(t *testing.T) {
	const connect = "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"
	for _, c := range []struct {
		ch, req string
		status  int
		hits    int32
	}{
		{"llm", connect, 405, 0},
		{"git", connect, 405, 0},
		{"llm", "GET /v1/models HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: \x80ws\r\n\r\n", 400, 0},
		{"git", "GET /a/info/refs HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, upgrade\r\nUpgrade: ws\xff\r\n\r\n", 400, 0},
		{"egress", "GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\nConnection: Upgrade\r\nUpgrade: \xe9\r\n\r\n", 400, 0},
		{"llm", "GET /v1/models HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", 200, 1},
	} {
		f, sock, rec := setup(t, c.ch, 300*time.Millisecond)
		fd, err := syscall.Open(rec.Witness, syscall.O_RDWR|syscall.O_NONBLOCK, 0) // rootd's read end
		if err != nil {
			t.Fatal(err)
		}
		wit := os.NewFile(uintptr(fd), "w")
		var hits atomic.Int32
		stop := broker(t, sock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
		srv := httptest.NewServer(f.Handler())
		conn, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, c.req)
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatalf("%s %.30q: %v", c.ch, c.req, err)
		}
		resp.Body.Close()
		conn.Close()
		srv.Close()
		stop()
		wit.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		line, _ := io.ReadAll(wit)
		wit.Close()
		if ds := Recent(rec.Log, 10); resp.StatusCode != c.status || resp.Header.Get(ops.DenialHeaderName) != "" || hits.Load() != c.hits ||
			len(ds) != 0 || len(line) != 0 {
			t.Errorf("%s %.30q: %d %q, %d broker requests, log %+v, witness %q", c.ch, c.req, resp.StatusCode,
				resp.Header.Get(ops.DenialHeaderName), hits.Load(), ds, line)
		}
	}
}

// R194: the forwarder logs a broker's denial as the broker built it. It reads code, what, limit and id from the header
// and renders msg and remedy from its own registry, so agentbox why shows the broker's remedy and cap: a deputy host's
// remedy is a human's, a missing name's a fix, and a cap names its limit. The forwarder names its own request as the
// subject (TestConnect).
func TestBrokerDenialLogged(t *testing.T) {
	head, conns := int64(16384), int64(64)
	for _, c := range []struct {
		ch, target string
		d          ops.Denial
	}{
		{"egress", "proxy.golang.org:443", ops.Deny(ops.EgressNotAllowlisted, "deputy_host", ops.Slots{By: "proxy", Subject: ops.Subject{Host: "proxy.golang.org", Port: 443}})},
		{"egress", "nx.example:443", ops.Deny(ops.EgressResolveFailed, "no_such_name", ops.Slots{By: "proxy", Subject: ops.Subject{Host: "nx.example", Port: 443}})},
		{"egress", "big.example:443", ops.Deny(ops.CapReached, "header_bytes", ops.Slots{By: "proxy", Limit: &head})},
		{"egress", "full.example:443", ops.Deny(ops.CapReached, "connections", ops.Slots{By: "proxy", Limit: &conns})}, // asked again, then logged once
		{"llm", "", ops.Deny(ops.KeysUpstream, "auth", ops.Slots{By: "keys"})},
	} {
		f, sock, rec := setup(t, c.ch, 300*time.Millisecond)
		stop := broker(t, sock, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.ch == "llm" {
				ops.KeysHeaders(w.Header(), c.d, time.Now())
				w.WriteHeader(ops.Status(c.d))
				w.Write(ops.KeysBody(c.d))
				return
			}
			conn, _, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			conn.Write(ops.ConnectReply(c.d))
			conn.Close()
		}))
		srv := httptest.NewServer(f.Handler())
		if c.ch == "llm" {
			resp, err := http.Post(srv.URL+"/v1/messages", "application/json", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		} else {
			conn, err := net.Dial("tcp", srv.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", c.target, c.target)
			io.Copy(io.Discard, conn)
			conn.Close()
		}
		srv.Close()
		stop()
		ds := Recent(rec.Log, 10)
		if len(ds) != 1 {
			t.Fatalf("%s %s: logged %+v", c.ch, c.d.Code, ds)
		}
		got, want := ds[0], c.d
		got.Subject, want.Subject = nil, nil
		if !bytes.Equal(got.JSON(), want.JSON()) {
			t.Errorf("%s: logged %s\n  the broker sent %s", c.ch, got.JSON(), want.JSON())
		}
	}
}
