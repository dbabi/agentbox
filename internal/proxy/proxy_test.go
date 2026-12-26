package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/dial"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/resolve"
)

const tid = "task_01JD000000000000000000000Z"

// did is the denial id a rig's Deny returns when a test sets it as denyID, so a reply's bytes are the same every run.
const did = "dn_01JD000000000000000000000Z"

var update = flag.Bool("update", false, "rewrite testdata/*.golden with the refusals the tests get now")

// pair is a connected loopback pair: c is the task's end, s the proxy's.
func pair(t *testing.T) (c, s net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	c, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if s, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close() })
	return c, s
}

// fakeDial and rig take their lock on every field a Serve goroutine reads: socket I/O orders nothing for the race
// detector.
type fakeDial struct {
	mu    sync.Mutex
	calls []string
	fn    func(e resolve.Entry) (net.Conn, error)
}

func (f *fakeDial) Dial(_ context.Context, h Holder, e resolve.Entry) (net.Conn, error) {
	who := h.Task
	if h.App != 0 {
		who = h.String()
	}
	f.mu.Lock()
	f.calls = append(f.calls, who+" "+e.String())
	fn := f.fn
	f.mu.Unlock()
	return fn(e)
}

func (f *fakeDial) set(fn func(resolve.Entry) (net.Conn, error)) {
	f.mu.Lock()
	f.fn = fn
	f.mu.Unlock()
}
func (f *fakeDial) log() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.calls) }
func (f *fakeDial) n() int        { return len(f.log()) }

type rig struct {
	s      *Server
	dial   *fakeDial
	mu     sync.Mutex
	taint  []map[string]any
	deny   []ops.DenyRecord // what the proxy gave Deny
	denyID string           // if set, the id Deny returns, as audit.Coalescer does for a repeat
	down   bool             // auditd NACKs

	auditd func(rec map[string]any) error // if set, a real auditd, which gets each record too
}

func newRig(t *testing.T, lists map[string]string) *rig {
	dir := t.TempDir()
	for n, b := range lists {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(b), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r := &rig{dial: &fakeDial{fn: func(resolve.Entry) (net.Conn, error) { return nil, errors.New("no upstream in this test") }}}
	r.s = &Server{Egress: dir, Dial: r.dial, Record: func(rec map[string]any) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.down {
			return errors.New("auditd down")
		}
		r.taint = append(r.taint, rec)
		if r.auditd != nil {
			return r.auditd(rec)
		}
		return nil
	}, Deny: func(d ops.DenyRecord) string {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.deny = append(r.deny, d)
		if r.denyID != "" {
			return r.denyID
		}
		return d.ID
	}}
	return r
}

func (r *rig) taints() []map[string]any {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.taint)
}
func (r *rig) auditDown(v bool) { r.mu.Lock(); r.down = v; r.mu.Unlock() }
func (r *rig) denies() []ops.DenyRecord {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.deny)
}

// do sends one request head on a task connection for agent and reads the reply head; c stays open for a tunnel.
func (r *rig) do(t *testing.T, agent, head string) (*http.Response, *bufio.Reader, net.Conn) {
	t.Helper()
	return r.doAs(t, tid, agent, head)
}

// doAs is do on the socket rootd registered for id, a task a person started or an attach session, which has no chain.
func (r *rig) doAs(t *testing.T, id, agent, head string) (*http.Response, *bufio.Reader, net.Conn) {
	t.Helper()
	chain := human(agent)
	if ids.Is(ids.Session, id) {
		chain = nil
	}
	return send(t, func(c net.Conn) { r.s.Serve(id, agent, chain, c) }, head)
}

// human is the chain of a task of the last of agents: a person started the first one's, and each sent work to the next.
func human(agents ...string) []string {
	chain := []string{"human:boxadmin"}
	for _, a := range agents {
		chain = append(chain, "agent:"+a)
	}
	return chain
}

// send is do on a connection that serve gets.
func send(t *testing.T, serve func(net.Conn), head string) (*http.Response, *bufio.Reader, net.Conn) {
	t.Helper()
	c, s := pair(t)
	go serve(s)
	if _, err := io.WriteString(c, head); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, &http.Request{Method: strings.Fields(head)[0]})
	if err != nil {
		t.Fatalf("%q: no reply: %v", head, err)
	}
	return resp, br, c
}

func connect(target string) string {
	return "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n\r\n"
}

// denied checks a §5.6 CONNECT refusal end to end and returns its denial: status, reason phrase, a header that gives
// back the body's code, next, id, what and limit, a body that passes the strict parser, Connection: close, then EOF.
func denied(t *testing.T, resp *http.Response, status int, code string) ops.Denial {
	t.Helper()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != status || resp.Status != fmt.Sprintf("%d agentbox %s (run: agentbox why)", status, code) {
		t.Fatalf("status %q, want %d %s; body %s", resp.Status, status, code, body)
	}
	c, h, ok := ops.ParseDenialHeader(resp.Header.Get(ops.DenialHeaderName))
	var b struct {
		Error    string          `json:"error"`
		Agentbox json.RawMessage `json:"agentbox"`
	}
	if !ok || c.String() != code || json.Unmarshal(body, &b) != nil {
		t.Fatalf("header %q, body %s", resp.Header.Get(ops.DenialHeaderName), body)
	}
	d, err := ops.ParseDenial(b.Agentbox)
	if err != nil || ops.DenialHeader(h) != ops.DenialHeader(d) || d.By != "proxy" || b.Error != d.Msg || !resp.Close {
		t.Fatalf("denial %s: %v (close %v)", b.Agentbox, err, resp.Close)
	}
	return d
}

// refusal is do for a request the proxy refuses: every byte the proxy sent until it closed the connection, which
// denied then checks as a reply.
func (r *rig) refusal(t *testing.T, agent, head string, status int, code string) (ops.Denial, []byte) {
	t.Helper()
	c, s := pair(t)
	go r.s.Serve(tid, agent, human(agent), s)
	if _, err := io.WriteString(c, head); err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(10 * time.Second))
	b, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("%q: the reply did not end at EOF: %v", head, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), &http.Request{Method: strings.Fields(head)[0]})
	if err != nil {
		t.Fatalf("%q: no reply in %q: %v", head, b, err)
	}
	return denied(t, resp, status, code), b
}

// golden is #299's gate: the refusals a test got are testdata/<test>.golden byte for byte, so the status line, each
// header and their order, Content-Type and the body cannot change unseen. In the file each CRLF is a \r\n that ends
// its line.
func golden(t *testing.T, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", t.Name()+".golden")
	text := bytes.ReplaceAll(got, []byte("\r\n"), []byte(`\r\n`+"\n"))
	if *update {
		if err := os.WriteFile(p, text, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(want, text) {
		return
	}
	w, g := strings.Split(string(want), "\n"), strings.Split(string(text), "\n")
	i := 0
	for i < len(w) && i < len(g) && w[i] == g[i] {
		i++
	}
	t.Errorf("the refusal bytes differ from %s at line %d (go test ./internal/proxy -run '^%s$' -update rewrites it):\nwant %q\ngot  %q",
		p, i+1, t.Name(), strings.Join(w[i:min(i+1, len(w))], ""), strings.Join(g[i:min(i+1, len(g))], ""))
}

// §6.2 step 1 and C-G3: every refusal before rootd is one typed denial in the CONNECT format, made before any rootd call
// and any taint; it names only the requested host:port, and an IP literal not at all.
func TestRefusedBeforeRootd(t *testing.T) {
	var many strings.Builder
	for i := range 50 {
		fmt.Fprintf(&many, "listed%d.example.com:443\n", i)
	}
	r := newRig(t, map[string]string{"common.list": many.String(), "ga.list": "registry.example.com:443\nproxy.golang.org:443\n",
		"gb.list": "api.anthropic.com:443\n"}) // a vendor host written into a list by hand is still refused
	r.denyID = did
	var wire bytes.Buffer
	for _, c := range []struct {
		agent, target string
		status        int
		code, what    string
		next          ops.Next
		host          string
		remedy        string
	}{
		{"ga", "unlisted.example.com:443", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "unlisted.example.com", "net.allow_domain"},
		{"ga", "Listed1.Example.com:80", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "listed1.example.com", "net.allow_domain"},
		{"gb", "registry.example.com:443", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "registry.example.com", "net.allow_domain"},
		{"gb", "proxy.golang.org:443", 403, "EGRESS_NOT_ALLOWLISTED", "deputy_host", ops.Human, "proxy.golang.org", ""},
		{"gb", "sum.golang.org:443", 403, "EGRESS_NOT_ALLOWLISTED", "deputy_host", ops.Human, "sum.golang.org", ""},
		{"gb", "api.anthropic.com:443", 400, "EGRESS_WRONG_ROUTE", "llm_vendor", ops.Fix, "api.anthropic.com", ""},
		{"ga", "API.OpenAI.com:443", 400, "EGRESS_WRONG_ROUTE", "llm_vendor", ops.Fix, "api.openai.com", ""},
		{"ga", "api.anthropic.com.:443", 400, "EGRESS_WRONG_ROUTE", "llm_vendor", ops.Fix, "", ""}, // no A-label: not echoed
		// raw IPs, v4 and v6, the metadata address among them: no list holds an address, and none is echoed
		{"ga", "169.254.169.254:80", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "", ""},
		{"ga", "93.184.215.14:443", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "", ""},
		{"ga", "[::1]:443", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "", ""},
		{"ga", "[fd00:ec2::254]:80", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "", ""},
		{"ga", "registry.example.com:0443", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "registry.example.com", ""},
		{"ga", "registry.example.com", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "", ""},
		{"ga", "*.example.com:443", 403, "EGRESS_NOT_ALLOWLISTED", "", ops.Ask, "", ""},
	} {
		d, b := r.refusal(t, c.agent, connect(c.target), c.status, c.code)
		fmt.Fprintf(&wire, "== %s CONNECT %s\n%s\n", c.agent, c.target, b)
		host := ""
		if d.Subject != nil {
			host = d.Subject.Host
		}
		if d.What != c.what || d.Next != c.next || host != c.host {
			t.Errorf("%s %s: what %q next %q host %q", c.agent, c.target, d.What, d.Next, host)
		}
		if c.remedy != "" && (d.Remedy[0].Op != c.remedy || d.Remedy[0].Args == nil || d.Remedy[0].Args.Host != c.host) {
			t.Errorf("%s %s: remedy %+v", c.agent, c.target, d.Remedy)
		}
		if b, _ := json.Marshal(d); bytes.Contains(b, []byte("listed2.example.com")) || bytes.Contains(b, []byte("169.254")) ||
			bytes.Contains(b, []byte("fd00")) {
			t.Errorf("%s: the denial names another entry or an address: %s", c.target, b)
		}
	}
	if r.dial.n() != 0 || len(r.taints()) != 0 {
		t.Fatalf("a refusal before rootd reached rootd (%d) or tainted (%v)", r.dial.n(), r.taints())
	}
	golden(t, wire.Bytes())
}

// §6.2 step 2-3: rootd's refusals and failed dials map to their codes and statuses, and none taints.
func TestRootdAndDialRefusals(t *testing.T) {
	r := newRig(t, map[string]string{"common.list": "registry.example.com:443\n"})
	r.denyID = did
	var wire bytes.Buffer
	for _, c := range []struct {
		err        error
		status     int
		code, what string
	}{
		{&resolve.Refused{Reason: resolve.NonPublic, Detail: "10.0.0.1: private4"}, 403, "EGRESS_NAME_REJECTED", "non_public"},
		{&resolve.Refused{Reason: resolve.NoSuchName}, 502, "EGRESS_RESOLVE_FAILED", "no_such_name"},
		{&resolve.Refused{Reason: resolve.Unavailable}, 502, "EGRESS_RESOLVE_FAILED", "unavailable"},
		{&resolve.Refused{Reason: "something new"}, 502, "EGRESS_RESOLVE_FAILED", "unavailable"},
		{&resolve.Refused{Reason: resolve.NotAllowlisted}, 403, "EGRESS_NOT_ALLOWLISTED", ""}, // removed while we checked
		{&dial.Error{What: dial.Timeout, Err: opErr(os.ErrDeadlineExceeded)}, 504, "EGRESS_DIAL_FAILED", "timeout"},
		{&dial.Error{What: dial.Refused, Err: opErr(syscall.ECONNREFUSED)}, 502, "EGRESS_DIAL_FAILED", "refused"},
		{&dial.Error{What: dial.Blocked, Err: opErr(syscall.EHOSTUNREACH)}, 502, "EGRESS_DIAL_FAILED", "blocked"},
		{errors.New("not a dial error"), 502, "EGRESS_DIAL_FAILED", "blocked"},
	} {
		r.dial.set(func(resolve.Entry) (net.Conn, error) { return nil, c.err })
		d, b := r.refusal(t, "ga", connect("registry.example.com:443"), c.status, c.code)
		fmt.Fprintf(&wire, "== %d %s{%s}\n%s\n", c.status, c.code, c.what, b)
		if d.What != c.what {
			t.Errorf("%v: what %q, want %q", c.err, d.What, c.what)
		}
		if b, _ := json.Marshal(d); bytes.Contains(b, []byte("10.0.0.1")) || bytes.Contains(b, []byte("private4")) {
			t.Errorf("rootd's detail reached the task: %s", b)
		}
	}
	if len(r.taints()) != 0 {
		t.Fatalf("a refused CONNECT tainted: %v", r.taints())
	}
	if l := r.dial.log(); len(l) == 0 || l[0] != tid+" registry.example.com:443" {
		t.Fatalf("dial calls %v: each names the task and the canonical entry", l)
	}
	golden(t, wire.Bytes())
}

// #284: every refusal the proxy makes itself goes to Deny, the DENY sender (audit.Coalescer): its code and what, the
// task and agent, the subject the reply names, and in detail what failed (the dial, rootd when it could not be asked,
// auditd, the allowlists). The reply carries the id Deny returns, so a repeat names the first refusal's record.
func TestDenyRecords(t *testing.T) {
	r := newRig(t, map[string]string{"ga.list": "registry.example.com:443\n"})
	up, _ := upstream(t)
	sub := &ops.Subject{Host: "registry.example.com", Port: 443}
	refused := &dial.Error{What: dial.Refused, Err: opErr(syscall.ECONNREFUSED)}
	gone := &resolve.Refused{Reason: resolve.Unavailable, Detail: "dial unix /run/agentbox-rootd/resolve-proxy.sock: connect: no such file or directory"}
	for _, c := range []struct {
		head   string
		dial   func(resolve.Entry) (net.Conn, error)
		status int
		want   ops.DenyRecord
	}{
		{connect("169.254.169.254:80"), nil, 403, ops.DenyRecord{Code: "EGRESS_NOT_ALLOWLISTED"}},
		{connect("unlisted.example.com:443"), nil, 403,
			ops.DenyRecord{Code: "EGRESS_NOT_ALLOWLISTED", Subject: &ops.Subject{Host: "unlisted.example.com", Port: 443}}},
		{connect("proxy.golang.org:443"), nil, 403,
			ops.DenyRecord{Code: "EGRESS_NOT_ALLOWLISTED", What: "deputy_host", Subject: &ops.Subject{Host: "proxy.golang.org", Port: 443}}},
		{connect("api.anthropic.com:443"), nil, 400,
			ops.DenyRecord{Code: "EGRESS_WRONG_ROUTE", What: "llm_vendor", Subject: &ops.Subject{Host: "api.anthropic.com", Port: 443}}},
		{"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", nil, 400, ops.DenyRecord{Code: "EGRESS_WRONG_ROUTE", What: "plain_http"}},
		{connect("registry.example.com:443"), func(resolve.Entry) (net.Conn, error) { return nil, refused }, 502,
			ops.DenyRecord{Code: "EGRESS_DIAL_FAILED", What: "refused", Subject: sub, Detail: refused.Err.Error()}},
		{connect("registry.example.com:443"), func(resolve.Entry) (net.Conn, error) { return nil, errors.New("no route") }, 502,
			ops.DenyRecord{Code: "EGRESS_DIAL_FAILED", What: "blocked", Subject: sub, Detail: "no route"}},
		{connect("registry.example.com:443"), func(resolve.Entry) (net.Conn, error) { return nil, &resolve.Refused{Reason: resolve.NonPublic} }, 403,
			ops.DenyRecord{Code: "EGRESS_NAME_REJECTED", What: "non_public", Subject: sub}},
		{connect("registry.example.com:443"), func(resolve.Entry) (net.Conn, error) { return nil, gone }, 502,
			ops.DenyRecord{Code: "EGRESS_RESOLVE_FAILED", What: "unavailable", Subject: sub, Detail: gone.Detail}},
		{connect("registry.example.com:443"), up, 503, ops.DenyRecord{Code: "AUDIT_UNAVAILABLE", Subject: sub, Detail: "auditd down"}},
	} {
		if c.dial != nil {
			r.dial.set(c.dial)
		}
		r.auditDown(c.want.Code == "AUDIT_UNAVAILABLE")
		n := len(r.denies())
		resp, _, _ := r.do(t, "ga", c.head)
		d := denied(t, resp, c.status, c.want.Code)
		c.want.ID, c.want.By, c.want.Task, c.want.Agent = d.ID, "proxy", tid, "ga"
		if got := r.denies()[n:]; len(got) != 1 || !reflect.DeepEqual(got[0], c.want) {
			t.Errorf("%q: Deny got %+v, want one %+v", c.head, got, c.want)
		}
	}
	r.auditDown(false)
	// an attach session's socket (#90): its id goes to Deny, which keys the session's windows and cap by it
	const sid = "ses_01JD000000000000000000000Z"
	n := len(r.denies())
	resp, _, _ := r.doAs(t, sid, "ga", connect("registry.example.com:443"))
	d := denied(t, resp, 403, "EGRESS_NOT_ALLOWLISTED")
	want := ops.DenyRecord{ID: d.ID, Code: "EGRESS_NOT_ALLOWLISTED", What: "session", By: "proxy", Task: sid, Agent: "ga", Subject: sub}
	if got := r.denies()[n:]; len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("an attach session's refusal: Deny got %+v, want one %+v", got, want)
	}
	bad := newRig(t, map[string]string{"common.list": "registry.example.com:443 extra\n"}) // allowlists that don't load
	resp, _, _ = bad.do(t, "ga", connect("registry.example.com:443"))
	denied(t, resp, 502, "EGRESS_RESOLVE_FAILED")
	if got := bad.denies(); len(got) != 1 || got[0].What != "unavailable" || !strings.HasPrefix(got[0].Detail, "allowlists: ") {
		t.Errorf("allowlists that don't load: Deny got %+v", got)
	}

	// the reply carries Deny's id: a repeat's is the window's
	id := ids.New(ids.Denial)
	r.mu.Lock()
	r.denyID = id
	r.mu.Unlock()
	resp, _, _ = r.do(t, "ga", connect("10.0.0.1:443"))
	if d := denied(t, resp, 403, "EGRESS_NOT_ALLOWLISTED"); d.ID != id {
		t.Errorf("the reply's id is %s, not the one Deny returned (%s)", d.ID, id)
	}
	r.mu.Lock()
	r.denyID = ""
	r.mu.Unlock()

	// the admission caps: a head that stops (408), and a connection past the socket's (429, from the gate's Busy)
	defer func(d time.Duration) { headTimeout = d }(headTimeout)
	headTimeout = 200 * time.Millisecond
	n = len(r.denies())
	cl, s := pair(t)
	go r.s.Serve(tid, "ga", human("ga"), s)
	io.WriteString(cl, "CONNECT registry.example.com:443 HTTP/1.1\r\nX: a\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(cl), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	d = denied(t, resp, 408, "CAP_REACHED")
	cl, s = pair(t)
	go r.s.Busy(tid, s, MaxConns)
	resp, err = http.ReadResponse(bufio.NewReader(cl), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	d2 := denied(t, resp, 429, "CAP_REACHED")
	caps := []ops.DenyRecord{{ID: d.ID, Code: "CAP_REACHED", What: "header_timeout", By: "proxy", Task: tid, Agent: "ga"},
		{ID: d2.ID, Code: "CAP_REACHED", What: "connections", By: "proxy", Task: tid}} // Busy has no agent
	if got := r.denies()[n:]; !reflect.DeepEqual(got, caps) {
		t.Errorf("the caps' records %+v, want %+v", got, caps)
	}
}

// upstream is a TCP server that records every byte it gets and answers "hello" at once, then echoes, and "bye" only
// once it reads EOF.
func upstream(t *testing.T) (dial func(resolve.Entry) (net.Conn, error), got func() string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var mu sync.Mutex
	var b bytes.Buffer
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte("hello\n"))
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					mu.Lock()
					b.Write(buf[:n])
					mu.Unlock()
					c.Write(buf[:n])
					if err != nil {
						c.Write([]byte("bye\n"))
						return
					}
				}
			}()
		}
	}()
	return func(resolve.Entry) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) },
		func() string { mu.Lock(); defer mu.Unlock(); return b.String() }
}

// §6.2 step 4: the taint is ACKed before any byte flows; with auditd down the CONNECT gets 503 AUDIT_UNAVAILABLE and the
// upstream gets nothing. Then the tunnel carries bytes both ways, starting with any the client sent early.
func TestTaintBeforeTunnel(t *testing.T) {
	r := newRig(t, map[string]string{"ga.list": "registry.example.com:443\n"})
	dial, got := upstream(t)
	r.dial.set(dial)
	r.auditDown(true)
	r.denyID = did
	_, b := r.refusal(t, "ga", connect("Registry.Example.COM:443")+"early bytes", 503, "AUDIT_UNAVAILABLE")
	golden(t, append([]byte("== ga CONNECT Registry.Example.COM:443, auditd down\n"), b...))
	time.Sleep(100 * time.Millisecond)
	if g := got(); g != "" {
		t.Fatalf("with auditd down the upstream got %q", g)
	}

	r.auditDown(false)
	resp, br, c := r.do(t, "ga", connect("registry.example.com:443")+"early ")
	if resp.StatusCode != 200 || resp.Header.Get(ops.DenialHeaderName) != "" {
		t.Fatalf("CONNECT: %s", resp.Status)
	}
	if tt := r.taints(); len(tt) != 1 || tt[0]["type"] != "TAINT" || tt[0]["subject"] != "task:"+tid ||
		tt[0]["source"] != "proxy:registry.example.com:443" || len(tt[0]) != 3 {
		t.Fatalf("taint records %v", tt)
	}
	if l, err := br.ReadString('\n'); err != nil || l != "hello\n" {
		t.Fatalf("upstream's first bytes: %q %v", l, err)
	}
	io.WriteString(c, "bytes\n")
	if l, err := br.ReadString('\n'); err != nil || l != "early bytes\n" {
		t.Fatalf("echo: %q %v", l, err)
	}
	// a half-close reaches the upstream, and the answer it sends only then still comes back
	c.(*net.TCPConn).CloseWrite()
	if rest, err := io.ReadAll(br); err != nil || string(rest) != "bye\n" {
		t.Fatalf("after the half-close: %q %v", rest, err)
	}
	if g := got(); g != "early bytes\n" {
		t.Fatalf("upstream got %q", g)
	}
}

// revoke closes the task's end of a tunnel (gate.Server does it); the upstream connection closes with it.
func TestTunnelEndsWithTask(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	closed := make(chan struct{})
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		io.Copy(io.Discard, c) // returns once the proxy closes its end
		close(closed)
	}()
	r := newRig(t, map[string]string{"common.list": "registry.example.com:443\n"})
	r.dial.set(func(resolve.Entry) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) })
	c, s := pair(t)
	done := make(chan struct{})
	go func() { r.s.Serve(tid, "ga", human("ga"), s); close(done) }()
	io.WriteString(c, connect("registry.example.com:443"))
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: "CONNECT"})
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %v %v", resp, err)
	}
	s.Close() // what revoke does to the task's connection
	for _, ch := range []chan struct{}{closed, done} {
		select {
		case <-ch:
		case <-time.After(5 * time.Second):
			t.Fatal("the tunnel outlived the task's connection")
		}
	}
}

// #525: a tunnel whose task end half-closed reads only its upstream, so closing the task's end alone never ends it.
// Recheck, once the agent's list drops the entry, and a revoke close both ends: the tunnel's Serve returns and leaves
// the table, though its upstream stays open and silent.
func TestHalfClosedTunnelEnds(t *testing.T) {
	for _, end := range []string{"recheck", "revoke"} {
		t.Run(end, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			eof, hold := make(chan struct{}), make(chan struct{})
			defer close(hold)
			go func() {
				u, err := ln.Accept()
				if err != nil {
					return
				}
				defer u.Close()
				io.WriteString(u, "hello\n")
				io.Copy(io.Discard, u) // to the task's half-close; then it stays open and says nothing
				close(eof)
				<-hold
			}()
			r := newRig(t, map[string]string{"ga.list": "registry.example.com:443\n", "gb.list": "registry.example.com:443\n"})
			r.dial.set(func(resolve.Entry) (net.Conn, error) { return net.Dial("tcp", ln.Addr().String()) })
			c, s := pair(t)
			done := make(chan struct{})
			go func() { r.s.Serve(tid, "ga", human("ga"), s); close(done) }()
			io.WriteString(c, connect("registry.example.com:443"))
			br := bufio.NewReader(c)
			if resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"}); err != nil || resp.StatusCode != 200 {
				t.Fatalf("CONNECT: %v %v", resp, err)
			}
			if l, err := br.ReadString('\n'); l != "hello\n" {
				t.Fatalf("upstream's first bytes: %q %v", l, err)
			}
			c.(*net.TCPConn).CloseWrite() // the task has sent all it will, as taskrun's forwarder does when its client has
			select {
			case <-eof:
			case <-time.After(5 * time.Second):
				t.Fatal("the half-close never reached the upstream")
			}
			if end == "recheck" { // gb's list still names it, so rootd cuts none of its flows
				os.WriteFile(filepath.Join(r.s.Egress, "ga.list"), []byte("other.example.com:443\n"), 0o644)
				r.s.Recheck()
			} else {
				s.Close() // the gate's revoke closes the task's end, then runs agentbox-proxy's Revoked hook
				r.s.Revoke(tid)
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatalf("after the %s the tunnel's Serve still runs: its upstream connection stays open", end)
			}
			r.s.mu.Lock()
			n := len(r.s.tunnels)
			r.s.mu.Unlock()
			if n != 0 {
				t.Fatalf("after the %s %d tunnels are in the table", end, n)
			}
		})
	}
}

// logged is what f logs.
func logged(f func()) string {
	var b strings.Builder
	w := log.Writer()
	log.SetOutput(&b)
	f()
	log.SetOutput(w) // from here on no other goroutine writes to b
	return b.String()
}

// A tunnel lasts only while its agent's lists allow its entry (#365). rootd's refill cuts an entry's flows only once no
// list names it, so Recheck closes the tunnel of an agent whose list dropped an entry that another agent's list still
// names, and keeps the other agent's; a list that doesn't load allows nothing, as at CONNECT.
func TestRecheckClosesLostEntries(t *testing.T) {
	r := newRig(t, map[string]string{"ga.list": "registry.example.com:443\n", "gb.list": "registry.example.com:443\n"})
	dial, _ := upstream(t)
	r.dial.set(dial)
	type tun struct {
		br *bufio.Reader
		c  net.Conn
	}
	open := func(id string, agents ...string) tun {
		t.Helper()
		resp, br, c := send(t, func(c net.Conn) { r.s.Serve(id, agents[len(agents)-1], human(agents...), c) }, connect("registry.example.com:443"))
		if resp.StatusCode != 200 {
			t.Fatalf("%s: CONNECT: %s", agents, resp.Status)
		}
		if l, err := br.ReadString('\n'); err != nil || l != "hello\n" {
			t.Fatalf("%s: upstream's first bytes: %q %v", agents, l, err)
		}
		return tun{br, c}
	}
	up := func(u tun) bool {
		u.c.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(u.c, "ping\n")
		l, err := u.br.ReadString('\n')
		return err == nil && l == "ping\n"
	}
	a, b, kid := open(tid, "ga"), open("task_01JD000000000000000000001Z", "gb"), open("task_01JD000000000000000000002Z", "ga", "gb")
	r.s.Recheck()
	if !up(a) || !up(b) || !up(kid) {
		t.Fatal("a recheck with the lists unchanged closed a tunnel")
	}
	write := func(name, body string) {
		if err := os.WriteFile(filepath.Join(r.s.Egress, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("ga.list", "other.example.com:443\n")
	// hack/proxy-gate.sh waits for this line in the proxy's journal
	if l := logged(r.s.Recheck); !strings.Contains(l, " task "+tid+" CONNECT registry.example.com:443: agent ga's lists no longer allow it: the tunnel closes\n") {
		t.Errorf("the recheck logs %q", l)
	}
	if up(a) {
		t.Error("ga's tunnel outlived the entry ga's list dropped")
	}
	if up(kid) {
		t.Error("the tunnel of gb's task under ga outlived the entry ga's list dropped (#953)")
	}
	if !up(b) {
		t.Error("gb's tunnel closed with ga's entry, which gb's list still names")
	}
	write("common.list", "registry.example.com:443 extra\n")
	r.s.Recheck()
	if up(b) {
		t.Error("a tunnel outlived lists that don't load")
	}
	for i := 0; ; i++ { // each closed tunnel left the proxy's table
		r.s.mu.Lock()
		n := len(r.s.tunnels)
		r.s.mu.Unlock()
		if n == 0 {
			break
		}
		if i == 200 {
			t.Fatalf("%d closed tunnels still in the table", n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// #953: a task reaches a host only while the list of each agent of its chain, or common.list, has it. One that only an
// agent above lacks is EGRESS_NOT_ALLOWLISTED{chain}, next stop with nothing to ask for, before rootd is asked, and also
// for a deputy host and when rootd finds it. Any other host is refused as for a task that a person started. A task whose
// chain is missing or of another form reaches nothing.
func TestChain(t *testing.T) {
	r := newRig(t, map[string]string{"common.list": "all.example.com:443\n", "ga.list": "a.example.com:443\nboth.example.com:443\n",
		"gb.list": "b.example.com:443\nboth.example.com:443\nproxy.golang.org:443\n"})
	up, _ := upstream(t)
	r.dial.set(up)
	const today, deputy, chain = "ask ", "human deputy_host", "stop chain"
	for _, c := range []struct {
		chain []string
		want  map[string]string // by host: the refusal's next and what, or "" for a tunnel
	}{
		{human("ga", "gb"), map[string]string{"all": "", "both": "", "b": chain, "proxy.golang.org": chain, "a": today, "nobody": today, "sum.golang.org": deputy}},
		{human("gb", "ga"), map[string]string{"both": "", "a": chain, "b": today, "proxy.golang.org": deputy}},
		{human("ga", "gb", "gb"), map[string]string{"both": "", "b": chain}},
		{human("gb", "ga", "gb"), map[string]string{"both": "", "b": chain}},
		{[]string{"agent:ga", "agent:gb"}, map[string]string{"both": "", "b": chain}}, // no human started it
		{human("gb"), map[string]string{"all": "", "both": "", "b": "", "proxy.golang.org": "", "a": today}},
		{human("gb", "gb"), map[string]string{"b": ""}},
		{nil, map[string]string{"all": today, "both": today}},
		{[]string{"gb"}, map[string]string{"both": today}},
		{[]string{"agent:gb", "human:boxadmin"}, map[string]string{"both": today}},
		{human(), map[string]string{"both": today}},
	} {
		for host, want := range c.want {
			if !strings.Contains(host, ".") {
				host += ".example.com"
			}
			n := r.dial.n()
			resp, _, _ := send(t, func(conn net.Conn) { r.s.Serve(tid, "gb", c.chain, conn) }, connect(host+":443"))
			if want == "" {
				if resp.StatusCode != 200 || r.dial.n() != n+1 {
					t.Errorf("%s, %s: %s, want a tunnel", c.chain, host, resp.Status)
				}
				continue
			}
			d := denied(t, resp, 403, "EGRESS_NOT_ALLOWLISTED")
			if got := string(d.Next) + " " + d.What; got != want || r.dial.n() != n || want == chain && (len(d.Remedy) != 1 || d.Remedy[0].Kind != ops.RemNone) {
				t.Errorf("%s, %s: %s, want %s, and rootd asked %d times", c.chain, host, d.JSON(), want, r.dial.n()-n)
			}
		}
	}
	// rootd reads the same lists after the proxy did, and has the last word
	r.dial.set(func(resolve.Entry) (net.Conn, error) { return nil, &resolve.Refused{Reason: resolve.NotInChain} })
	resp, _, _ := send(t, func(conn net.Conn) { r.s.Serve(tid, "gb", human("ga", "gb"), conn) }, connect("both.example.com:443"))
	if d := denied(t, resp, 403, "EGRESS_NOT_ALLOWLISTED"); d.What != "chain" || d.Next != ops.Stop {
		t.Errorf("rootd's not_in_chain: %s", d.JSON())
	}
}

// Requests that are not CONNECT: plain HTTP is refused; an origin-form /_cache/ request is the cache's, or with no cache a
// bare miss, which go needs to fall back; an absolute-form one is plain HTTP.
func TestNotConnect(t *testing.T) {
	r := newRig(t, nil)
	for _, c := range []struct {
		head   string
		status int
		code   string
	}{
		{"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400, "EGRESS_WRONG_ROUTE"},
		{"POST /v1/upload HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello", 400, "EGRESS_WRONG_ROUTE"},
		{"GET http://example.com/_cache/go/x/@v/v1.0.0.mod HTTP/1.1\r\nHost: example.com\r\n\r\n", 400, "EGRESS_WRONG_ROUTE"},
		{"GET /_cache/go/golang.org/x/mod/@v/v0.20.0.mod HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", 404, ""},
		{"HEAD /_cache/go/golang.org/x/mod/@v/v0.20.0.zip HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", 405, ""},
	} {
		resp, _, _ := r.do(t, "ga", c.head)
		if c.code == "" {
			b, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != c.status || resp.Header.Get(ops.DenialHeaderName) != "" || len(b) != 0 {
				t.Errorf("%q: %s %v %q, want a bare %d", c.head, resp.Status, resp.Header, b, c.status)
			}
			continue
		}
		if d := denied(t, resp, c.status, c.code); d.What != "plain_http" || d.Remedy[0].Expect != "use CONNECT" {
			t.Errorf("%q: %+v", c.head, d)
		}
	}
	if r.dial.n() != 0 || len(r.taints()) != 0 {
		t.Fatal("a request that is not a CONNECT reached rootd or tainted")
	}
	// with the cache: every origin-form /_cache/ request goes to it, with the task and the agents of its chain; nothing else does
	fc := &fakeCache{}
	r.s.Cache = fc
	for _, head := range []string{"GET /_cache/go/golang.org/x/mod/@v/v0.20.0.mod HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
		"POST /_cache/go/x HTTP/1.1\r\nHost: proxy\r\nContent-Length: 2\r\n\r\nab"} {
		if resp, _, _ := r.do(t, "ga", head); resp.StatusCode != 299 {
			t.Errorf("%q: %s, want the cache's 299", head, resp.Status)
		}
	}
	resp, _, _ := r.do(t, "ga", "GET http://example.com/_cache/go/x/@v/v1.0.0.mod HTTP/1.1\r\nHost: example.com\r\n\r\n")
	denied(t, resp, 400, "EGRESS_WRONG_ROUTE")
	send(t, func(c net.Conn) { r.s.Serve(tid, "gb", human("ga", "gb"), c) }, "GET /_cache/go/y HTTP/1.1\r\nHost: proxy\r\n\r\n")
	if got := fc.log(); strings.Join(got, ",") != tid+" ga GET /_cache/go/golang.org/x/mod/@v/v0.20.0.mod,"+tid+" ga POST /_cache/go/x,"+tid+" ga gb GET /_cache/go/y" {
		t.Errorf("the cache got %q", got)
	}
}

// fakeCache answers 299 to every request it gets and logs "task agents method uri".
type fakeCache struct {
	mu    sync.Mutex
	calls []string
}

func (f *fakeCache) Serve(w io.Writer, task string, chain []string, req *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, task+" "+strings.Join(chain, " ")+" "+req.Method+" "+req.RequestURI)
	f.mu.Unlock()
	io.WriteString(w, "HTTP/1.1 299 Cached\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

func (f *fakeCache) log() []string { f.mu.Lock(); defer f.mu.Unlock(); return slices.Clone(f.calls) }

// #90: an attach session's socket only refuses, before any rootd call and whatever the agent's lists hold. A vendor
// host gets llm_vendor; any other CONNECT, to a listed host or a listed deputy host too, EGRESS_NOT_ALLOWLISTED{session}
// with next stop and no remedy. /_cache/ gets the bare 404 or 405, and the cache never sees it. Nothing dials or
// taints, and the same agent's task socket still tunnels and reaches the cache.
func TestSession(t *testing.T) {
	const sid = "ses_01JD000000000000000000000Z"
	r := newRig(t, map[string]string{"common.list": "registry.example.com:443\n", "ga.list": "proxy.golang.org:443\nchatgpt.com:443\n"})
	dial, _ := upstream(t)
	r.dial.set(dial)
	fc := &fakeCache{}
	r.s.Cache = fc
	for _, c := range []struct {
		target     string
		status     int
		code, what string
		next       ops.Next
	}{
		{"registry.example.com:443", 403, "EGRESS_NOT_ALLOWLISTED", "session", ops.Stop},
		{"proxy.golang.org:443", 403, "EGRESS_NOT_ALLOWLISTED", "session", ops.Stop},
		{"chatgpt.com:443", 403, "EGRESS_NOT_ALLOWLISTED", "session", ops.Stop},
		{"example.com:443", 403, "EGRESS_NOT_ALLOWLISTED", "session", ops.Stop},
		{"169.254.169.254:80", 403, "EGRESS_NOT_ALLOWLISTED", "session", ops.Stop},
		{"api.anthropic.com:443", 400, "EGRESS_WRONG_ROUTE", "llm_vendor", ops.Fix},
	} {
		resp, _, _ := r.doAs(t, sid, "ga", connect(c.target))
		d := denied(t, resp, c.status, c.code)
		if d.What != c.what || d.Next != c.next || c.what == "session" && (len(d.Remedy) != 1 || d.Remedy[0].Kind != ops.RemNone) {
			t.Errorf("%s: what %q next %q remedy %+v", c.target, d.What, d.Next, d.Remedy)
		}
	}
	for _, c := range []struct {
		head   string
		status int
	}{
		{"GET /_cache/go/golang.org/x/mod/@v/v0.20.0.mod HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n", 404},
		{"POST /_cache/go/x HTTP/1.1\r\nHost: proxy\r\nContent-Length: 2\r\n\r\nab", 405},
	} {
		resp, _, _ := r.doAs(t, sid, "ga", c.head)
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != c.status || resp.Header.Get(ops.DenialHeaderName) != "" || len(b) != 0 {
			t.Errorf("%q: %s %v %q, want a bare %d", c.head, resp.Status, resp.Header, b, c.status)
		}
	}
	if r.dial.n() != 0 || len(r.taints()) != 0 || len(fc.log()) != 0 {
		t.Fatalf("the session's socket dialed %v, tainted %v or reached the cache %v", r.dial.log(), r.taints(), fc.log())
	}
	if resp, _, _ := r.do(t, "ga", connect("registry.example.com:443")); resp.StatusCode != 200 || len(r.taints()) != 1 {
		t.Errorf("the agent's task: CONNECT %s, taints %v", resp.Status, r.taints())
	}
	if resp, _, _ := r.do(t, "ga", "GET /_cache/go/golang.org/x/mod/@v/v0.20.0.mod HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"); resp.StatusCode != 299 {
		t.Errorf("the agent's task: /_cache/ %s, want the cache's 299", resp.Status)
	}
}

// Allowlists that don't load (a bad line) fail closed, before rootd. A head over 16 KiB gets 431
// CAP_REACHED{header_bytes}, one that doesn't finish in time 408 CAP_REACHED{header_timeout} (#115), also when it
// stops partway through its request line (#509); a head cut short is no request and gets no answer.
func TestFailClosed(t *testing.T) {
	r := newRig(t, map[string]string{"common.list": "registry.example.com:443 extra\n"})
	resp, _, _ := r.do(t, "ga", connect("registry.example.com:443"))
	if d := denied(t, resp, 502, "EGRESS_RESOLVE_FAILED"); d.What != "unavailable" || r.dial.n() != 0 {
		t.Fatalf("%+v, %d dials", d, r.dial.n())
	}
	defer func(d time.Duration) { headTimeout = d }(headTimeout)
	for _, c := range []struct {
		head, what string
		status     int
		closeWrite bool
	}{
		{"CONNECT registry.example.com:443 HTTP/1.1\r\nX: " + strings.Repeat("a", 4*maxHead) + "\r\n\r\n", "header_bytes", 431, false},
		{"CONNECT registry.example.com:443 HTTP/1.1\r\nX: a\r\n", "header_timeout", 408, false},
		{"CONNECT regi", "header_timeout", 408, false}, // bufio drops the deadline that ends a partial line
		{"CONNECT registry.example.com:443 HTTP/1.1\r\n", "", 0, true},
		{"CONNECT regi", "", 0, true},
	} {
		if headTimeout = time.Minute; c.what == "header_timeout" { // short only here: the other heads must get through on a slow machine
			headTimeout = 300 * time.Millisecond
		}
		cl, s := pair(t)
		done := make(chan struct{})
		go func() { r.s.Serve(tid, "ga", human("ga"), s); close(done) }()
		go func() {
			io.WriteString(cl, c.head)
			if c.closeWrite {
				cl.(*net.TCPConn).CloseWrite()
			}
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("Serve waited past the head limit")
		}
		cl.SetReadDeadline(time.Now().Add(time.Minute))
		b, _ := io.ReadAll(cl)
		if c.what == "" {
			if len(b) != 0 {
				t.Fatalf("an answer to a head cut short: %q", b)
			}
			continue
		}
		resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(b)), &http.Request{Method: http.MethodConnect})
		if err != nil {
			t.Fatalf("%s: %v (%q)", c.what, err, b)
		}
		if d := denied(t, resp, c.status, "CAP_REACHED"); d.What != c.what || d.Limit == nil || r.dial.n() != 0 {
			t.Fatalf("%s: %+v, %d dials", c.what, d, r.dial.n())
		}
	}
}

// upair is pair on a Unix socket, as proxy.sock is: what the proxy wrote stays readable after it hangs up on a client
// still sending, where TCP's reset can drop it.
func upair(t *testing.T) (c, s net.Conn) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "px") // sun_path is short: t.TempDir is too long on macOS
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(dir, "p.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err = net.Dial("unix", ln.Addr().String()); err != nil {
		t.Fatal(err)
	}
	if s, err = ln.Accept(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close(); s.Close(); os.RemoveAll(dir) })
	return c, s
}

// #115: the head caps hold with bounded memory. A head of 16 MiB, 1024 times maxHead, gets 431
// CAP_REACHED{header_bytes} for under 16 times maxHead of allocation, not the head. MaxConns heads that each stop a byte
// short of maxHead, held at once as on a full proxy socket, hold at most 2 maxHead of heap each, and each gets 408
// CAP_REACHED{header_timeout} at the head limit.
func TestHeadCapMemory(t *testing.T) {
	r := newRig(t, map[string]string{"common.list": "registry.example.com:443\n"})
	pre := "CONNECT registry.example.com:443 HTTP/1.1\r\nX: "
	fill := bytes.Repeat([]byte("a"), 64<<10)
	var m0, m1 runtime.MemStats
	for _, chunks := range []int{1, 256} { // a 64 KiB head first: what the first refusal sets up once is not counted
		c, s := upair(t)
		go r.s.Serve(tid, "ga", human("ga"), s)
		runtime.ReadMemStats(&m0)
		io.WriteString(c, pre)
		for range chunks { // until the proxy hangs up
			if _, err := c.Write(fill); err != nil {
				break
			}
		}
		c.SetReadDeadline(time.Now().Add(10 * time.Second))
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
		runtime.ReadMemStats(&m1)
		if err != nil {
			t.Fatal(err)
		}
		d, n := denied(t, resp, 431, "CAP_REACHED"), m1.TotalAlloc-m0.TotalAlloc
		if d.What != "header_bytes" || chunks > 1 && n > 16*maxHead {
			t.Errorf("a %d KiB head: %s, %d KiB allocated", chunks*64, d.What, n>>10)
		}
		t.Logf("a %d KiB head: 431 %s, %d KiB allocated", chunks*64, d.What, n>>10)
	}

	// in the bubble the clock stands still until each Serve waits for more, so no head times out before the heap is read
	synctest.Test(t, func(t *testing.T) {
		slow := pre + strings.Repeat("a", maxHead-1-len(pre)) // a byte short of the cap, with no end
		runtime.GC()
		runtime.ReadMemStats(&m0)
		cs, start := make([]net.Conn, MaxConns), time.Now()
		for i := range cs {
			c, s := net.Pipe()
			defer c.Close()
			go r.s.Serve(tid, "ga", human("ga"), s)
			if _, err := io.WriteString(c, slow); err != nil {
				t.Fatal(err)
			}
			cs[i] = c
		}
		synctest.Wait()
		runtime.GC()
		runtime.ReadMemStats(&m1)
		heap := int64(m1.HeapAlloc) - int64(m0.HeapAlloc)
		if heap > MaxConns*2*maxHead {
			t.Errorf("%d heads held, each a byte short of %d bytes: %d KiB of heap", MaxConns, maxHead, heap>>10)
		}
		t.Logf("%d heads held, each a byte short of %d bytes: %d KiB of heap", MaxConns, maxHead, heap>>10)
		for _, c := range cs {
			resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			if d := denied(t, resp, 408, "CAP_REACHED"); d.What != "header_timeout" || time.Since(start) != headTimeout {
				t.Fatalf("a head held a byte short of the cap: %s after %v", d.What, time.Since(start))
			}
		}
	})
}

// fakeRootd serves resolve-proxy.sock: each request line gets reply. reqs returns the requests so far.
func fakeRootd(t *testing.T, reply string) (sock string, reqs func() []map[string]any) {
	dir, err := os.MkdirTemp("/tmp", "px") // sun_path is short: t.TempDir is too long on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "r.sock")
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	var got []map[string]any
	var mu sync.Mutex
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l, _ := bufio.NewReader(c).ReadBytes('\n')
			var m map[string]any
			json.Unmarshal(l, &m)
			mu.Lock()
			got = append(got, m)
			mu.Unlock()
			io.WriteString(c, reply+"\n")
			c.Close()
		}
	}()
	return p, func() []map[string]any { mu.Lock(); defer mu.Unlock(); return slices.Clone(got) }
}

// Pinned is internal/dial's pinned dialing for the task: one resolve request that names the task and the entry, then a
// connection to rootd's answer; a refusal keeps rootd's reason, and a dial that reaches no answer keeps its what.
func TestPinned(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()
	const cport = 1 // nothing listens on it, and the kernel gives it to no other test, unlike a closed listener's port (#896)
	e := resolve.Entry{Host: "registry.example.com", Port: port}

	sock, reqs := fakeRootd(t, `{"ok":true,"addrs":["127.0.0.1"],"expires_at":1}`)
	c, err := Pinned(sock).Dial(context.Background(), Holder{Task: tid, Agent: "ga"}, e)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	if c.RemoteAddr().String() != ln.Addr().String() {
		t.Fatalf("dialed %s, not rootd's answer %s", c.RemoteAddr(), ln.Addr())
	}
	c.Close()
	want := map[string]any{"op": "resolve", "host": "registry.example.com", "port": float64(port), "task": tid}
	if r := reqs(); len(r) != 1 || fmt.Sprint(r[0]) != fmt.Sprint(want) {
		t.Fatalf("resolve requests %v", r)
	}
	sock, _ = fakeRootd(t, `{"ok":false,"reason":"non_public"}`)
	var rf *resolve.Refused
	if _, err := Pinned(sock).Dial(context.Background(), Holder{Task: tid, Agent: "ga"}, e); !errors.As(err, &rf) || rf.Reason != resolve.NonPublic {
		t.Errorf("rootd refused: %v", err)
	}
	sock, _ = fakeRootd(t, `{"ok":true,"addrs":["127.0.0.1"]}`)
	_, err = Pinned(sock).Dial(context.Background(), Holder{Task: tid, Agent: "ga"}, resolve.Entry{Host: "registry.example.com", Port: cport})
	if err == nil || errors.As(err, &rf) || dialWhat(err) != dial.Refused {
		t.Errorf("a closed port: %v (what %s)", err, dialWhat(err))
	}
}

// opErr is a failed connect as net.Dialer returns it.
func opErr(e error) error {
	if e == os.ErrDeadlineExceeded {
		return &net.OpError{Op: "dial", Net: "tcp", Err: e}
	}
	return &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", e)}
}
