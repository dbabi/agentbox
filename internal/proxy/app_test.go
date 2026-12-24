package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/resolve"
)

// app is do on app m's egress socket; its owner is ga#1.
func (r *rig) app(t *testing.T, m int, head string) (*http.Response, *bufio.Reader, net.Conn) {
	t.Helper()
	return send(t, func(c net.Conn) { r.s.ServeApp(m, "ga#1", c) }, head)
}

// appRig is a rig whose app 7, of agent ga, lists up.example.com:443 and, as no signed manifest can, a vendor and a
// deputy host; app 8 and ga have entries of their own, and common.list one.
func appRig(t *testing.T) *rig {
	return newRig(t, map[string]string{"common.list": "common.example.com:443\n", "ga.list": "owner.example.com:443\nproxy.golang.org:443\n",
		"app-7.list": "up.example.com:443\napi.anthropic.com:443\nproxy.golang.org:443\n", "app-8.list": "other.example.com:443\n"})
}

// #750: an app's socket reaches the app's own list and nothing else. common.list, its owner's list, another app's, a
// vendor and a deputy host even on its own list, another port, and every target that is no entry (an address, a
// wildcard) all get 403 EGRESS_NOT_ALLOWLISTED{app}, next fix, before any rootd call and any record. Each is one DENY
// in the app form, which names the app and no task or agent.
func TestAppRefusals(t *testing.T) {
	r := appRig(t)
	seven := int64(7)
	for _, c := range []struct{ target, host string }{
		{"unlisted.example.com:443", "unlisted.example.com"},
		{"common.example.com:443", "common.example.com"},
		{"owner.example.com:443", "owner.example.com"},
		{"other.example.com:443", "other.example.com"},
		{"up.example.com:80", "up.example.com"},
		{"api.anthropic.com:443", "api.anthropic.com"},
		{"API.OpenAI.com:443", "api.openai.com"},
		{"proxy.golang.org:443", "proxy.golang.org"},
		{"sum.golang.org:443", "sum.golang.org"},
		{"93.184.215.14:443", ""},
		{"169.254.169.254:80", ""},
		{"[2606:4700::1111]:443", ""},
		{"[::1]:443", ""},
		{"*.example.com:443", ""},
		{"up.example.com:0443", "up.example.com"},
		{"up.example.com", ""},
	} {
		n := len(r.denies())
		resp, _, _ := r.app(t, 7, connect(c.target))
		d := denied(t, resp, 403, "EGRESS_NOT_ALLOWLISTED")
		host := ""
		if d.Subject != nil {
			host = d.Subject.Host
		}
		if d.What != "app" || d.Next != ops.Fix || host != c.host || len(d.Remedy) != 1 || d.Remedy[0].Kind != ops.RemFix {
			t.Errorf("%s: what %q next %q host %q remedy %+v", c.target, d.What, d.Next, host, d.Remedy)
		}
		want := ops.DenyRecord{ID: d.ID, Code: "EGRESS_NOT_ALLOWLISTED", What: "app", By: "proxy", App: &seven, Subject: d.Subject}
		if got := r.denies()[n:]; len(got) != 1 || !reflect.DeepEqual(got[0], want) {
			t.Errorf("%s: Deny got %+v, want one %+v", c.target, got, want)
		}
	}
	// plain HTTP never leaves the box: an app gets a task's answer
	resp, _, _ := r.app(t, 7, "GET http://up.example.com/ HTTP/1.1\r\nHost: up.example.com\r\n\r\n")
	if d := denied(t, resp, 400, "EGRESS_WRONG_ROUTE"); d.What != "plain_http" {
		t.Errorf("plain HTTP: %+v", d)
	}
	// one connection past the socket's cap
	c, s := pair(t)
	go r.s.BusyApp(7, s, MaxConns)
	resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
	if err != nil {
		t.Fatal(err)
	}
	if d := denied(t, resp, 429, "CAP_REACHED"); d.What != "connections" {
		t.Errorf("past the cap: %+v", d)
	}
	for _, d := range r.denies() {
		if d.App == nil || *d.App != 7 || d.Task != "" || d.Agent != "" {
			t.Errorf("a refusal not in the app form: %+v", d)
		}
	}
	if r.dial.n() != 0 || len(r.taints()) != 0 {
		t.Fatalf("the refusals reached rootd (%v) or auditd (%v)", r.dial.log(), r.taints())
	}
	// an app with no list, and lists that don't load, reach nothing
	resp, _, _ = r.app(t, 9, connect("up.example.com:443"))
	denied(t, resp, 403, "EGRESS_NOT_ALLOWLISTED")
	bad := newRig(t, map[string]string{"app-7.list": "up.example.com:443\n", "gb.list": "x.example.com:443 extra\n"})
	resp, _, _ = bad.app(t, 7, connect("up.example.com:443"))
	if d := denied(t, resp, 502, "EGRESS_RESOLVE_FAILED"); d.What != "unavailable" || bad.dial.n() != 0 {
		t.Errorf("lists that don't load: %+v, %d dials", d, bad.dial.n())
	}
}

// A-G9, app clause: /_cache/ on an app's socket gets the bare 404, or 405 for another method, whatever the app's or its
// owner's list holds: the cache never sees the request, and nothing is resolved, recorded or refused.
func TestAppCache(t *testing.T) {
	r := appRig(t)
	fc := &fakeCache{}
	r.s.Cache = fc
	for head, status := range map[string]int{
		"GET /_cache/go/golang.org/x/mod/@v/v0.20.0.mod HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n":  404,
		"GET /_cache/../_cache/x HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n":                         404,
		"HEAD /_cache/go/golang.org/x/mod/@v/v0.20.0.zip HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n": 405,
		"POST /_cache/go/x HTTP/1.1\r\nHost: proxy\r\nContent-Length: 2\r\n\r\nab":                 405,
	} {
		resp, _, _ := r.app(t, 7, head)
		if b, _ := io.ReadAll(resp.Body); resp.StatusCode != status || resp.Header.Get(ops.DenialHeaderName) != "" || len(b) != 0 {
			t.Errorf("%q: %s %v %q, want a bare %d", head, resp.Status, resp.Header, b, status)
		}
	}
	if len(fc.log()) != 0 || r.dial.n() != 0 || len(r.taints()) != 0 || len(r.denies()) != 0 {
		t.Fatalf("the cache got %v, rootd %v, auditd %v, Deny %v", fc.log(), r.dial.log(), r.taints(), r.denies())
	}
	if resp, _, _ := r.do(t, "ga", "GET /_cache/go/golang.org/x/mod/@v/v0.20.0.mod HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n"); resp.StatusCode != 299 {
		t.Errorf("the owner's task: /_cache/ %s, want the cache's 299", resp.Status)
	}
}

// A listed CONNECT on an app's socket is dialed for the app, then recorded as CONNECT, exactly the record auditd takes,
// with no taint, before any byte flows: with auditd down it is 503 AUDIT_UNAVAILABLE, in the app form, and the upstream
// gets nothing. rootd's own refusals and a failed dial answer as a task's do.
func TestAppTunnel(t *testing.T) {
	r := appRig(t)
	up, got := upstream(t)
	r.dial.set(up)
	r.auditDown(true)
	resp, _, _ := r.app(t, 7, connect("Up.Example.COM:443")+"early bytes")
	denied(t, resp, 503, "AUDIT_UNAVAILABLE")
	time.Sleep(100 * time.Millisecond)
	if g := got(); g != "" || len(r.denies()) != 1 || r.denies()[0].App == nil {
		t.Fatalf("with auditd down the upstream got %q, Deny %+v", g, r.denies())
	}
	r.auditDown(false)
	resp, br, c := r.app(t, 7, connect("up.example.com:443")+"early ")
	if resp.StatusCode != 200 {
		t.Fatalf("CONNECT: %s", resp.Status)
	}
	want := map[string]any{"type": "CONNECT", "app": 7, "owner": "ga#1", "host": "up.example.com", "port": uint16(443), "class": "untrusted"}
	if rec := r.taints(); len(rec) != 1 || !reflect.DeepEqual(rec[0], want) {
		t.Fatalf("records %v, want one %v", rec, want)
	}
	if l := r.dial.log(); len(l) != 2 || l[1] != "app-7 up.example.com:443" {
		t.Fatalf("dial calls %v: each names the app and the canonical entry", l)
	}
	if l, err := br.ReadString('\n'); err != nil || l != "hello\n" {
		t.Fatalf("upstream's first bytes: %q %v", l, err)
	}
	io.WriteString(c, "bytes\n")
	if l, err := br.ReadString('\n'); err != nil || l != "early bytes\n" {
		t.Fatalf("echo: %q %v", l, err)
	}
	for err, code := range map[error]string{
		&resolve.Refused{Reason: resolve.NonPublic}:      "403 EGRESS_NAME_REJECTED",
		&resolve.Refused{Reason: resolve.NotAllowlisted}: "403 EGRESS_NOT_ALLOWLISTED",
		errors.New("no route"):                           "502 EGRESS_DIAL_FAILED",
	} {
		r.dial.set(func(resolve.Entry) (net.Conn, error) { return nil, err })
		resp, _, _ := r.app(t, 7, connect("up.example.com:443"))
		if want := strings.Replace(code, " ", " agentbox ", 1) + " (run: agentbox why)"; resp.Status != want {
			t.Errorf("%v: %s, want %s", err, resp.Status, want)
		}
	}
	if len(r.taints()) != 1 {
		t.Fatalf("a refused CONNECT was recorded: %v", r.taints())
	}
}

// An app's tunnels end with its list and with its revoke: Recheck closes them once app-<M>.list drops the entry or is
// gone, and RevokeApp at once. Neither touches another app's tunnel, or a task's, to the same entry.
func TestAppTunnelsEnd(t *testing.T) {
	const e = "up.example.com:443"
	r := newRig(t, map[string]string{"ga.list": e + "\n", "app-7.list": e + "\n", "app-8.list": e + "\n"})
	up, _ := upstream(t)
	r.dial.set(up)
	type tun struct {
		br *bufio.Reader
		c  net.Conn
	}
	open := func(resp *http.Response, br *bufio.Reader, c net.Conn) tun {
		t.Helper()
		if l, err := br.ReadString('\n'); resp.StatusCode != 200 || err != nil || l != "hello\n" {
			t.Fatalf("CONNECT: %s, %q %v", resp.Status, l, err)
		}
		return tun{br, c}
	}
	alive := func(u tun) bool {
		u.c.SetReadDeadline(time.Now().Add(2 * time.Second))
		io.WriteString(u.c, "ping\n")
		l, err := u.br.ReadString('\n')
		return err == nil && l == "ping\n"
	}
	task, seven, eight := open(r.do(t, "ga", connect(e))), open(r.app(t, 7, connect(e))), open(r.app(t, 8, connect(e)))
	r.s.Recheck()
	if !alive(task) || !alive(seven) || !alive(eight) {
		t.Fatal("a recheck with the lists unchanged closed a tunnel")
	}
	if err := os.Remove(filepath.Join(r.s.Egress, "app-7.list")); err != nil {
		t.Fatal(err)
	}
	if l := logged(r.s.Recheck); !strings.Contains(l, " app-7 CONNECT "+e+": app-7's lists no longer allow it: the tunnel closes\n") {
		t.Errorf("the recheck logs %q", l)
	}
	if alive(seven) || !alive(eight) || !alive(task) {
		t.Fatal("app 7's list went: its tunnel must close, and app 8's and the task's stay")
	}
	r.s.Revoke("") // a task's revoke names no app's tunnels, whatever its id
	r.s.RevokeApp(7)
	if !alive(eight) || !alive(task) {
		t.Fatal("another holder's revoke closed app 8's tunnel or the task's")
	}
	r.s.RevokeApp(8)
	if alive(eight) || !alive(task) {
		t.Fatal("app 8's revoke must close its tunnel, and the task's stays")
	}
}

// Pinned names an app in its resolve request, and no task.
func TestAppPinned(t *testing.T) {
	sock, reqs := fakeRootd(t, `{"ok":false,"reason":"not_allowlisted"}`)
	var rf *resolve.Refused
	_, err := Pinned(sock).Dial(context.Background(), Holder{App: 7, Owner: "ga#1"}, resolve.Entry{Host: "up.example.com", Port: 443})
	if !errors.As(err, &rf) || rf.Reason != resolve.NotAllowlisted {
		t.Fatalf("rootd refused: %v", err)
	}
	want := map[string]any{"op": "resolve", "host": "up.example.com", "port": float64(443), "task": "", "app": float64(7)}
	if r := reqs(); len(r) != 1 || fmt.Sprint(r[0]) != fmt.Sprint(want) {
		t.Fatalf("resolve requests %v, want one %v", r, want)
	}
}
