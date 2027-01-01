package keys

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/dial"
	"agentbox/internal/rootd/resolve"
)

// A pinned dial that ran out its budget, as one nft dropped does (§6.1), is 504 KEYS_UPSTREAM{timeout}; any other
// failed dial is 502 {unreachable}. Both say x-should-retry: true (#290). A vendor that the box's lists don't name is 502
// {not_allowlisted}, with the command that allows it, and no retry (#1131).
func TestUpstreamDialFailed(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, expired := new(net.Dialer).DialContext(ctx, "tcp", "127.0.0.1:9") // the error a dial past its deadline gives
	for _, c := range []struct {
		err    error
		status int
		code   string
		retry  string
		msg    string
	}{
		{&dial.Error{What: dial.Timeout, Err: expired}, 504, "KEYS_UPSTREAM{timeout}", "true", "could not be reached"},
		{&dial.Error{What: dial.Blocked, Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}}, 502, "KEYS_UPSTREAM{unreachable}",
			"true", "could not be reached"},
		{&resolve.Refused{Reason: resolve.NonPublic}, 502, "KEYS_UPSTREAM{unreachable}", "true", "could not be reached"},
		{&resolve.Refused{Reason: resolve.NotAllowlisted}, 502, "KEYS_UPSTREAM{not_allowlisted}", "false",
			"agentbox egress allow --svc keys --entry api.anthropic.com:443"},
	} {
		f := newFixture(t, nil)
		f.s.Transport = failTransport{c.err}
		resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
		code, _, msg := denial(t, resp, b)
		if resp.StatusCode != c.status || code != c.code || resp.Header.Get("x-should-retry") != c.retry || !strings.Contains(msg, c.msg) {
			t.Errorf("%v: %d %s, x-should-retry %q, %q", c.err, resp.StatusCode, code, resp.Header.Get("x-should-retry"), msg)
		}
	}
}

// keys' log line for a failed upstream request names the step that failed (#668): rootd's answer on resolve-keys.sock,
// the connect to its address, the TLS handshake, or the request on a connection that was up. Each is 502
// KEYS_UPSTREAM{unreachable}, with no reply head to go on.
func TestUpstreamStepLogged(t *testing.T) {
	logs := &lockedBuf{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	dir, err := os.MkdirTemp("", "keys") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "resolve.sock")
	rootd, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer rootd.Close()
	go func() { // rootd: refused.test is unavailable, unroutable.test 224.0.0.1, any other name 127.0.0.1
		for {
			c, err := rootd.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			rep := `{"ok":true,"addrs":["127.0.0.1"]}`
			switch {
			case strings.Contains(line, `"host":"refused.test"`):
				rep = `{"ok":false,"reason":"unavailable"}`
			case strings.Contains(line, `"host":"unroutable.test"`):
				// a multicast address, which no TCP connect reaches: the kernel fails each one at once, on any port. A port
				// a closed listener freed could go to the listeners below, or another process's, before the dial (#803)
				rep = `{"ok":true,"addrs":["224.0.0.1"]}`
			}
			io.WriteString(c, rep+"\n")
			c.Close()
		}
	}()
	hangup, _ := net.Listen("tcp", "127.0.0.1:0") // a vendor that hangs up before the handshake
	defer hangup.Close()
	go func() {
		for {
			c, err := hangup.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	vendor := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, _, _ := w.(http.Hijacker).Hijack() // the handshake is done; it hangs up on the request
		c.Close()
	}))
	defer vendor.Close()
	roots := x509.NewCertPool()
	roots.AddCert(vendor.Certificate())
	for _, c := range []struct{ step, upstream string }{
		{"resolve", "https://refused.test"},
		{"connect", "https://unroutable.test"},
		{"tls", "https://example.com:" + port(hangup)},
		{"request", "https://example.com:" + port(vendor.Listener)},
	} {
		f := newFixture(t, nil)
		tr := dial.Dialer{Sock: sock}.Transport()
		tr.TLSClientConfig = &tls.Config{RootCAs: roots} // the test server's certificate names example.com
		f.s.Transport, f.s.Upstream["anthropic"] = tr, c.upstream
		resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
		if code, _, _ := denial(t, resp, b); resp.StatusCode != 502 || code != "KEYS_UPSTREAM{unreachable}" {
			t.Errorf("%s: %d %s", c.step, resp.StatusCode, b)
		}
		if l := "task " + f.t.ID + ": anthropic /v1/messages: " + c.step + " step: "; strings.Count(logs.String(), l) != 1 {
			t.Errorf("%s: keys logged no %q line: %s", c.step, l, logs)
		}
	}
}

func port(l net.Listener) string { return strconv.Itoa(l.Addr().(*net.TCPAddr).Port) }
