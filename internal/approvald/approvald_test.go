package approvald

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/approvald/wire"
	"agentbox/internal/sockets"
)

const (
	pnd = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"
	reg = "reg_01M90Q8680Y1Y2C05BDH67YDC0"
)

// rootdStub is approve.sock for the tests: it keeps every line it reads and answers each with reply, after hold
// closes when hold is set. It closes the connection after one reply, as approvald reads only one.
type rootdStub struct {
	path  string
	reply []byte
	hold  chan struct{}
	mu    sync.Mutex
	lines []string
	ln    net.Listener
}

func newStub(t testing.TB, reply string) *rootdStub {
	t.Helper()
	// a short path: a Unix socket's name has at most 104 bytes on macOS
	dir, err := os.MkdirTemp("", "ad")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	st := &rootdStub{path: filepath.Join(dir, "a.sock"), reply: []byte(reply)}
	if st.ln, err = net.Listen("unix", st.path); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.ln.Close() })
	go func() {
		for {
			c, err := st.ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				l, err := bufio.NewReader(c).ReadString('\n')
				if err != nil {
					return
				}
				st.mu.Lock()
				st.lines = append(st.lines, strings.TrimSuffix(l, "\n"))
				hold := st.hold
				st.mu.Unlock()
				if hold != nil {
					<-hold
				}
				c.Write(st.reply)
			}()
		}
	}()
	return st
}

func (st *rootdStub) got() []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	return slices.Clone(st.lines)
}

func b64n(n int) string { return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, n)) }

var (
	getBody     = `{"id":"` + pnd + `"}`
	approveBody = `{"id":"` + pnd + `","assertion":{"credentialId":"` + b64n(16) + `","authenticatorData":"` + b64n(37) + `","clientDataJSON":"` + b64n(120) +
		`","signature":"` + b64n(70) + `"}}`
	finishBody = `{"regId":"` + reg + `","response":{"clientDataJSON":"` + b64n(140) + `","attestationObject":"` + b64n(300) + `"}}`
)

// req is one API request as the page sends it, with edit applied.
func req(path, body string, edit func(*http.Request)) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if edit != nil {
		edit(r)
	}
	return r
}

func serve(s *Server, r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

// #354: GET / is the page; the three POST routes each relay their one call; everything else is 404, a cross-site
// request 403 and a body outside the grammar 400, none of which reaches approve.sock. Every response carries the
// headers.
func TestRoutes(t *testing.T) {
	const reply = `{"ok":false,"reason":"not_found"}` + "\n"
	st := newStub(t, reply)
	s := New(st.path)
	line := func(op, body string) string {
		c, ok := wire.DecodeBody(op, []byte(body))
		if !ok {
			t.Fatalf("%s: %s", op, body)
		}
		return string(c.Line())
	}
	for _, c := range []struct {
		name string
		r    *http.Request
		code int
		line string // the one line approve.sock gets, or none
	}{
		{"GET /", httptest.NewRequest(http.MethodGet, "/", nil), 200, ""},
		{"/api/get", req("/api/get", getBody, nil), 200, line("pending.get", getBody)},
		{"/api/approve", req("/api/approve", approveBody, nil), 200, line("pending.approve_webauthn", approveBody)},
		{"/api/finish", req("/api/finish", finishBody, nil), 200, line("passkey.finish", finishBody)},
		{"GET /?x", httptest.NewRequest(http.MethodGet, "/?x", nil), 404, ""},
		{"HEAD /", httptest.NewRequest(http.MethodHead, "/", nil), 404, ""},
		{"POST /", req("/", getBody, nil), 404, ""},
		{"GET /index.html", httptest.NewRequest(http.MethodGet, "/index.html", nil), 404, ""},
		{"GET /api/get", httptest.NewRequest(http.MethodGet, "/api/get", nil), 404, ""},
		{"PUT /api/get", req("/api/get", getBody, func(r *http.Request) { r.Method = http.MethodPut }), 404, ""},
		{"another path", req("/api/list", getBody, nil), 404, ""},
		{"a query", req("/api/get?x=1", getBody, nil), 404, ""},
		{"an escaped path", req("/api/%67et", getBody, nil), 404, ""},
		{"a trailing slash", req("/api/get/", getBody, nil), 404, ""},
		{"no Content-Type", req("/api/get", getBody, func(r *http.Request) { r.Header.Del("Content-Type") }), 404, ""},
		{"text/plain", req("/api/get", getBody, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }), 404, ""},
		{"a charset", req("/api/get", getBody, func(r *http.Request) { r.Header.Set("Content-Type", "application/json; charset=utf-8") }), 404, ""},
		{"two Content-Types", req("/api/get", getBody, func(r *http.Request) { r.Header.Add("Content-Type", "application/json") }), 404, ""},
		{"a body of 64 KiB and 1 byte", req("/api/get", getBody+strings.Repeat(" ", maxBody+1-len(getBody)), nil), 404, ""},
		{"no Content-Length", req("/api/get", getBody, func(r *http.Request) { r.ContentLength = -1 }), 404, ""},
		{"chunked", req("/api/get", getBody, func(r *http.Request) { r.TransferEncoding = []string{"chunked"} }), 404, ""},
		{"no Sec-Fetch-Site", req("/api/get", getBody, func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") }), 403, ""},
		{"same-site", req("/api/get", getBody, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") }), 403, ""},
		{"cross-site", req("/api/approve", approveBody, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") }), 403, ""},
		{"none", req("/api/finish", finishBody, func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "none") }), 403, ""},
		{"two Sec-Fetch-Sites", req("/api/get", getBody, func(r *http.Request) { r.Header.Add("Sec-Fetch-Site", "same-origin") }), 403, ""},
		{"another route's body", req("/api/get", finishBody, nil), 400, ""},
		{"an op of its own", req("/api/get", `{"op":"pending.get","id":"`+pnd+`"}`, nil), 400, ""},
		{"an extra key", req("/api/get", `{"id":"`+pnd+`","sig":"x"}`, nil), 400, ""},
		{"a key twice", req("/api/get", `{"id":"`+pnd+`","id":"`+pnd+`"}`, nil), 400, ""},
		{"a registration id", req("/api/get", `{"id":"`+reg+`"}`, nil), 400, ""},
		{"a 769-byte signature", req("/api/approve", strings.Replace(approveBody, b64n(70), b64n(769), 1), nil), 400, ""},
		{"a 64 KiB body of spaces", req("/api/get", getBody+strings.Repeat(" ", maxBody-len(getBody)), nil), 200, line("pending.get", getBody)},
		{"not JSON", req("/api/finish", "\x00\xff", nil), 400, ""},
		{"empty", req("/api/get", "", nil), 400, ""},
	} {
		before := len(st.got())
		w := serve(s, c.r)
		if w.Code != c.code {
			t.Errorf("%s: %d, want %d", c.name, w.Code, c.code)
		}
		for k, v := range Headers {
			if got := w.Header().Values(k); !slices.Equal(got, []string{v}) {
				t.Errorf("%s: %s %q, want %q", c.name, k, got, v)
			}
		}
		if got := st.got()[before:]; c.line == "" && len(got) != 0 || c.line != "" && !slices.Equal(got, []string{c.line}) {
			t.Errorf("%s: approve.sock got %q, want %q", c.name, got, c.line)
		}
		switch {
		case c.code == 200 && c.line == "":
			if w.Header().Get("Content-Type") != "text/html; charset=utf-8" || !bytes.Equal(w.Body.Bytes(), Page) {
				t.Errorf("%s: %s, %d bytes, not the page", c.name, w.Header().Get("Content-Type"), w.Body.Len())
			}
		case c.code == 200:
			if w.Header().Get("Content-Type") != "application/json" || w.Body.String() != reply {
				t.Errorf("%s: %s %q, not rootd's reply", c.name, w.Header().Get("Content-Type"), w.Body.String())
			}
		case w.Body.Len() != 0:
			t.Errorf("%s: a body %q", c.name, w.Body.String())
		}
	}
}

// #646: a GET that carries Service-Worker: script, at any path, gets the worker that unregisters itself, with
// Service-Worker-Allowed: / and the headers, and calls no rootd; any other value, or another method, is no worker
// fetch. Under node, the worker skips waiting at its install and unregisters its registration at its activation.
func TestUnregisterWorker(t *testing.T) {
	st := newStub(t, `{"ok":true}`+"\n")
	s := New(st.path)
	worker := func(method, path string, values ...string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		for _, v := range values {
			r.Header.Add("Service-Worker", v)
		}
		return serve(s, r)
	}
	for _, path := range []string{"/x/sw.js", "/", "/sw.js?v=2", "/api/get"} {
		w := worker(http.MethodGet, path, "script")
		if w.Code != 200 || w.Header().Get("Content-Type") != "text/javascript" || w.Header().Get("Service-Worker-Allowed") != "/" ||
			!bytes.Equal(w.Body.Bytes(), Unregister) || w.Header().Get("Content-Security-Policy") != CSP {
			t.Errorf("%s: %d %q, %d bytes", path, w.Code, w.Header(), w.Body.Len())
		}
	}
	for _, c := range []struct {
		method string
		values []string
	}{{http.MethodGet, []string{"Script"}}, {http.MethodGet, []string{"script", "script"}}, {http.MethodGet, []string{"script, script"}},
		{http.MethodPost, []string{"script"}}, {http.MethodHead, []string{"script"}}} {
		if w := worker(c.method, "/x/sw.js", c.values...); w.Code != 404 || w.Header().Get("Service-Worker-Allowed") != "" {
			t.Errorf("%s with Service-Worker %q: %d", c.method, c.values, w.Code)
		}
	}
	if len(st.got()) != 0 {
		t.Errorf("approve.sock got %q", st.got())
	}
	node, err := exec.LookPath("node")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI needs node (Ubuntu's nodejs)")
		}
		t.Skip("node not installed")
	}
	harness := `const h = {}; let skipped = false, gone = false;
globalThis.self = {addEventListener: (k, f) => { h[k] = f; }, skipWaiting: () => { skipped = true; return Promise.resolve(); },
  registration: {unregister: () => { gone = true; return Promise.resolve(true); }}};
require(process.argv[1]);
let waited;
h.install({});
h.activate({waitUntil: (p) => { waited = p; }});
waited.then(() => { if (!skipped || !gone || h.fetch !== undefined) process.exit(1); console.log('unregistered'); });`
	f := filepath.Join(t.TempDir(), "unregister.js")
	if err := os.WriteFile(f, Unregister, 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, "-e", harness, f).CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "unregistered" {
		t.Errorf("the worker under node: %v %s", err, out)
	}
}

// #354: rootd's reply goes back unparsed, as one line of at most 4 MiB, LF and all; no line, a longer one, a reply
// after 10 s or no approve.sock is 502.
func TestRelay(t *testing.T) {
	big := strings.Repeat("x", maxReply-1) + "\n"
	for _, c := range []struct {
		name, reply, want string
		code              int
	}{
		{"any bytes, as they came", "not JSON\n", "not JSON\n", 200},
		{"only the first line", `{"ok":true}` + "\nmore\n", `{"ok":true}` + "\n", 200},
		{"a line of 4 MiB", big, big, 200},
		{"a line of 4 MiB and 1 byte", "x" + big, "", 502},
		{"no LF", `{"ok":true}`, "", 502},
		{"nothing", "", "", 502},
	} {
		st := newStub(t, c.reply)
		w := serve(New(st.path), req("/api/get", getBody, nil))
		if w.Code != c.code || w.Body.String() != c.want {
			t.Errorf("%s: %d, %d bytes; want %d, %d bytes", c.name, w.Code, w.Body.Len(), c.code, len(c.want))
		}
	}
	if w := serve(New(filepath.Join(t.TempDir(), "none.sock")), req("/api/get", getBody, nil)); w.Code != 502 {
		t.Errorf("no approve.sock: %d", w.Code)
	}
	old := callTimeout
	callTimeout = 200 * time.Millisecond
	defer func() { callTimeout = old }()
	st := newStub(t, `{"ok":true}`+"\n")
	st.hold = make(chan struct{})
	defer close(st.hold)
	t0 := time.Now()
	if w := serve(New(st.path), req("/api/get", getBody, nil)); w.Code != 502 || time.Since(t0) > 5*time.Second { // half of callTimeout's own value
		t.Errorf("a reply after the call's time: %d after %v", w.Code, time.Since(t0))
	}
}

// #354: at most 8 API requests are on approve.sock at once; a 9th is 503 and makes no call, and once one ends the
// next goes through.
func TestInFlight(t *testing.T) {
	st := newStub(t, `{"ok":true}`+"\n")
	st.hold = make(chan struct{})
	s := New(st.path)
	var wg sync.WaitGroup
	codes := make(chan int, inFlight)
	for range inFlight {
		wg.Go(func() { codes <- serve(s, req("/api/get", getBody, nil)).Code })
	}
	for i := 0; len(st.got()) < inFlight; i++ {
		if i > 500 {
			t.Fatalf("%d calls in flight", len(st.got()))
		}
		time.Sleep(10 * time.Millisecond)
	}
	if w := serve(s, req("/api/approve", approveBody, nil)); w.Code != 503 || len(st.got()) != inFlight {
		t.Errorf("a 9th request: %d, with %d calls", w.Code, len(st.got()))
	}
	close(st.hold)
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Errorf("a held request: %d", c)
		}
	}
	if w := serve(s, req("/api/get", getBody, nil)); w.Code != 200 {
		t.Errorf("after them: %d", w.Code)
	}
}

// #354: raw requests through approvald's own HTTP server. Two Content-Length headers that differ, Transfer-Encoding
// with Content-Length and bare-LF lines are each refused or read as one request: approve.sock gets at most one line
// for the connection, whatever the bytes after the first request hold, since approvald reads one request per
// connection.
func TestFraming(t *testing.T) {
	st := newStub(t, `{"ok":false,"reason":"not_found"}`+"\n")
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := HTTP(New(st.path))
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	smuggled := "POST /api/get HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nSec-Fetch-Site: same-origin\r\nContent-Length: " +
		fmt.Sprint(len(getBody)) + "\r\n\r\n" + getBody
	head := func(eol string, h ...string) string {
		return strings.Join(append([]string{"POST /api/get HTTP/1.1", "Host: x", "Content-Type: application/json", "Sec-Fetch-Site: same-origin"}, h...),
			eol) + eol + eol
	}
	cl := fmt.Sprint(len(getBody))
	chunked := fmt.Sprintf("%x\r\n%s\r\n0\r\n\r\n", len(getBody), getBody)
	for _, c := range []struct {
		name, raw string
		maxLines  int
	}{
		{"two Content-Lengths that differ", head("\r\n", "Content-Length: "+cl, "Content-Length: 300") + getBody + smuggled, 0},
		{"two Content-Lengths that agree", head("\r\n", "Content-Length: "+cl, "Content-Length: "+cl) + getBody + smuggled, 1},
		{"Transfer-Encoding with Content-Length", head("\r\n", "Content-Length: "+cl, "Transfer-Encoding: chunked") + chunked + smuggled, 0},
		{"Content-Length with Transfer-Encoding", head("\r\n", "Transfer-Encoding: chunked", "Content-Length: 4") + chunked + smuggled, 0},
		{"Transfer-Encoding twice", head("\r\n", "Transfer-Encoding: chunked", "Transfer-Encoding: identity") + chunked + smuggled, 0},
		{"bare LF", head("\n", "Content-Length: "+cl) + getBody + smuggled, 1},
		{"bare LF in the body's place", head("\n", "Content-Length: "+fmt.Sprint(len(getBody)+len(smuggled))) + getBody + smuggled, 0},
		{"a second request after a good one", head("\r\n", "Content-Length: "+cl) + getBody + smuggled, 1},
	} {
		before := len(st.got())
		conn, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := io.WriteString(conn, c.raw); err != nil {
			t.Fatal(err)
		}
		out, _ := io.ReadAll(conn) // approvald closes the connection after its one response
		conn.Close()
		time.Sleep(50 * time.Millisecond) // a stray second request would have reached the stub by now
		lines := st.got()[before:]
		if n := strings.Count(string(out), "HTTP/1.1 "); n != 1 || len(lines) > c.maxLines {
			t.Errorf("%s: %d responses, approve.sock got %d lines (at most %d):\n%s", c.name, n, len(lines), c.maxLines, out)
		}
	}
}

// #354: approvald logs no id and no body, even for a call that fails.
func TestNoIDInLogs(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	s := New(filepath.Join(t.TempDir(), "none.sock"))
	for _, r := range []*http.Request{req("/api/get", getBody, nil), req("/api/approve", approveBody, nil), req("/api/finish", finishBody, nil),
		req("/api/get", `{"id":"`+pnd+`","x":1}`, nil)} {
		serve(s, r)
	}
	if buf.Len() == 0 || strings.Contains(buf.String(), pnd) || strings.Contains(buf.String(), reg) || strings.Contains(buf.String(), b64n(16)) {
		t.Errorf("the log holds an id or a body, or nothing:\n%s", buf.String())
	}
}

// inline is the one inline element tag's text in Page.
func inline(t *testing.T, tag string) string {
	t.Helper()
	m := regexp.MustCompile(`(?s)<`+tag+`>(.*?)</`+tag+`>`).FindAllStringSubmatch(string(Page), -1)
	if len(m) != 1 || strings.Count(string(Page), "<"+tag) != 1 {
		t.Fatalf("%d <%s> elements in the page", len(m), tag)
	}
	return m[0][1]
}

// #354: the CSP allows exactly the page's one inline script and one inline style, by hash; a golden pins it and the
// other headers. The page loads nothing else and has no attribute that runs or styles.
func TestCSP(t *testing.T) {
	sum := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
	}
	script, style := inline(t, "script"), inline(t, "style")
	if !strings.Contains(CSP, "script-src "+sum(script)+";") || !strings.Contains(CSP, "style-src "+sum(style)+";") {
		t.Errorf("the CSP %q doesn't hash the page's script and style", CSP)
	}
	var g strings.Builder
	for _, k := range slices.Sorted(maps.Keys(Headers)) {
		fmt.Fprintf(&g, "%s: %s\n", k, Headers[k])
	}
	golden(t, "testdata/headers.golden", []byte(g.String()))
	html := strings.ToLower(strings.Replace(strings.Replace(string(Page), script, "", 1), style, "", 1))
	for _, bad := range []string{"<link", "<img", "<iframe", "<a ", "<form", "<object", "<embed", "<base", "<meta http-equiv", "<svg", "<math"} {
		if strings.Contains(html, bad) {
			t.Errorf("the page holds %q", bad)
		}
	}
	if m := regexp.MustCompile(`<[^>]*\s(on[a-z]+|style|src|href|srcset|action|formaction)\s*=`).FindString(html); m != "" {
		t.Errorf("the page has a tag %q", m)
	}
}

// #354: the served script writes text only: none of the sinks or stores that would let agent text become markup or
// code, and no service worker of its own.
func TestPageSource(t *testing.T) {
	script := inline(t, "script")
	for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval", "setAttribute", "postMessage",
		"localStorage", "sessionStorage", "indexedDB", "caches.", "cookie", "serviceWorker.register", ".register(", "Function(", "createElement",
		"srcdoc", ".src", ".href", "import(", "Worker(", "</script", "<!--", "</style"} {
		if strings.Contains(script, bad) {
			t.Errorf("the page's script holds %q", bad)
		}
	}
	if strings.Contains(inline(t, "style"), "</style") || strings.Contains(inline(t, "style"), "url(") {
		t.Error("the page's style loads or ends early")
	}
}

// #354: approvald takes only its one listener, approvald, on TCP 127.0.0.1:43100.
func TestListener(t *testing.T) {
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	unix, err := net.Listen("unix", filepath.Join(t.TempDir(), "l.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close()
	good := fakeListener{tcp, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 43100}}
	for name, ls := range map[string]map[string]net.Listener{
		"none": {}, "another name": {"ntfy-front": good}, "two": {"approvald": good, "x": tcp}, "another port": {"approvald": tcp},
		"every address": {"approvald": fakeListener{tcp, &net.TCPAddr{IP: net.IPv4zero, Port: 43100}}}, "IPv6 loopback": {"approvald": fakeListener{tcp, &net.TCPAddr{IP: net.IPv6loopback, Port: 43100}}},
		"a Unix socket": {"approvald": unix},
	} {
		if _, err := Listener(ls); err == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if l, err := Listener(map[string]net.Listener{"approvald": good}); err != nil || l != good {
		t.Errorf("127.0.0.1:43100: %v", err)
	}
}

type fakeListener struct {
	net.Listener
	addr net.Addr
}

func (f fakeListener) Addr() net.Addr { return f.addr }

// #354: agentbox-approvald.service is pinned line by line: any other key, or another value, fails. It runs as
// agentbox-approve with no network but its inherited listener, nothing writable, no state, runtime or credential and no
// environment, under the service btrfs filter and its memory and task caps, and only its socket starts it.
func TestUnit(t *testing.T) {
	b, err := os.ReadFile("../../systemd/agentbox-approvald.service")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][]string{
		"[Unit]Description":           {"agentbox phone review page"},
		"[Unit]Requires":              {"agentbox-reconcile.service agentbox-firewall.service agentbox-approvald.socket"},
		"[Unit]After":                 {"agentbox-reconcile.service agentbox-firewall.service agentbox-approvald.socket"},
		"[Unit]StartLimitIntervalSec": {"0"},
		"[Service]User":               {"agentbox-approve"}, "[Service]Group": {"agentbox-approve"},
		"[Service]ExecStart":               {"/var/lib/agentbox/current/bin/agentbox approvald"},
		"[Service]PrivateNetwork":          {"yes"},
		"[Service]RestrictAddressFamilies": {"AF_UNIX"},
		"[Service]ProtectSystem":           {"strict"}, "[Service]ProtectHome": {"yes"}, "[Service]PrivateTmp": {"disconnected"},
		"[Service]PrivateDevices": {"yes"}, "[Service]NoNewPrivileges": {"yes"}, "[Service]CapabilityBoundingSet": {""},
		"[Service]MemoryDenyWriteExecute": {"yes"}, "[Service]LockPersonality": {"yes"}, "[Service]RestrictNamespaces": {"yes"},
		"[Service]RestrictRealtime": {"yes"}, "[Service]ProtectKernelTunables": {"yes"}, "[Service]ProtectKernelModules": {"yes"},
		"[Service]ProtectControlGroups": {"yes"}, "[Service]SystemCallFilter": {"@system-service", "~@aio", "seccomp"},
		"[Service]SystemCallArchitectures": {"native"}, "[Service]MemoryMax": {"256M"}, "[Service]TasksMax": {"64"},
	}
	got, sec := map[string][]string{}, ""
	for _, l := range strings.Split(string(b), "\n") {
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "["):
			sec = l
		default:
			k, v, ok := strings.Cut(l, "=")
			if !ok {
				t.Errorf("not a key line: %q", l)
			}
			got[sec+k] = append(got[sec+k], v)
		}
	}
	for k, v := range got {
		if !slices.Equal(v, want[k]) {
			t.Errorf("%s=%q, want %q", k, v, want[k])
		}
	}
	for k := range want {
		if got[k] == nil {
			t.Errorf("no %s", k)
		}
	}
	i := slices.IndexFunc(sockets.Inventory(), func(e sockets.Entry) bool { return e.Service == "agentbox-approvald.service" })
	if i < 0 || sockets.Inventory()[i].Path != Addr || sockets.Inventory()[i].FDName != "approvald" || sockets.Inventory()[i].Unit() != "agentbox-approvald.socket" {
		t.Fatal("no inventory socket starts approvald on 127.0.0.1:43100 as approvald")
	}
}
