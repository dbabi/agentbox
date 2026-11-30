package keys

import (
	"context"
	"net"
	"os"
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
