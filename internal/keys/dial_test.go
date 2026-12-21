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
)

// A pinned dial that ran out its budget, as one nft dropped does (§6.1), is 504 KEYS_UPSTREAM{timeout}; any other
// failed dial is 502 {unreachable}. Both say x-should-retry: true (#290).
func TestUpstreamDialFailed(t *testing.T) {
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, expired := new(net.Dialer).DialContext(ctx, "tcp", "127.0.0.1:9") // the error a dial past its deadline gives
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{&dial.Error{What: dial.Timeout, Err: expired}, 504, "KEYS_UPSTREAM{timeout}"},
		{&dial.Error{What: dial.Blocked, Err: &net.OpError{Op: "dial", Net: "tcp", Err: os.NewSyscallError("connect", syscall.EHOSTUNREACH)}}, 502, "KEYS_UPSTREAM{unreachable}"},
	} {
		f := newFixture(t, nil)
		f.s.Transport = failTransport{c.err}
		resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
		if code, _, _ := denial(t, resp, b); resp.StatusCode != c.status || code != c.code || resp.Header.Get("x-should-retry") != "true" {
			t.Errorf("%v: %d %s, x-should-retry %q", c.err, resp.StatusCode, code, resp.Header.Get("x-should-retry"))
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
	go func() { // rootd: refused.test is unavailable, any other name 127.0.0.1
		for {
			c, err := rootd.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadString('\n')
			rep := `{"ok":true,"addrs":["127.0.0.1"]}`
			if strings.Contains(line, `"host":"refused.test"`) {
				rep = `{"ok":false,"reason":"unavailable"}`
			}
			io.WriteString(c, rep+"\n")
			c.Close()
		}
	}()
	// a port nothing listens on: the local end of a connection the test holds open. The kernel resets a connect to it,
	// and no bind to 127.0.0.1:0 can take it, the listeners' below or another process's, as one could a closed port (#803)
	peer, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer peer.Close()
	held, err := net.Dial("tcp", peer.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	refused := strconv.Itoa(held.LocalAddr().(*net.TCPAddr).Port)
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
		{"connect", "https://example.com:" + refused},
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
