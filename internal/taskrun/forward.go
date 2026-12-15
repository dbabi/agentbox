package taskrun

import (
	"bufio"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/ops"
)

// Channel is one forwarder: a loopback listener inside the container relaying to a broker's per-task socket.
type Channel struct {
	Name   string // the BROKER_UNAVAILABLE what: egress, llm or git
	Addr   string // the listener, inside the container only (Network=none)
	Socket string // the broker's socket, in a dir mounted read-only (Appendix C)
	By     string // the enforcer a broker denial on this channel comes from
}

// Channels are the three forwarders (§4.2 Inside the container, step 2): egress is a CONNECT relay, llm and git are
// reverse proxies.
var Channels = []Channel{
	{"egress", "127.0.0.1:8080", "/run/agentbox/egress/proxy.sock", "proxy"},
	{"llm", "127.0.0.1:8081", "/run/agentbox/llm/keys.sock", "keys"},
	{"git", "127.0.0.1:8082", "/run/agentbox/git/git.sock", "git"},
}

// BrokerRetry is how long a forwarder retries a missing or refusing broker socket before it answers 503
// BROKER_UNAVAILABLE: long enough for a broker restart, short enough to answer within pip's 15 s timeout.
const BrokerRetry = 5 * time.Second

const maxDenialBody = 64 << 10

// Forwarder serves one Channel.
type Forwarder struct {
	Ch    Channel
	Rec   *Recorder
	Retry time.Duration // BrokerRetry; shorter only in tests
	rp    *httputil.ReverseProxy
}

// Start listens on every channel and serves until ctx ends. A listen failure is returned at once.
func Start(ctx context.Context, chans []Channel, rec *Recorder) error {
	var lns []net.Listener
	for _, ch := range chans {
		ln, err := net.Listen("tcp", ch.Addr)
		if err != nil {
			for _, l := range lns {
				l.Close()
			}
			return err
		}
		lns = append(lns, ln)
		srv := &http.Server{Handler: (&Forwarder{Ch: ch, Rec: rec, Retry: BrokerRetry}).Handler(), ReadHeaderTimeout: 30 * time.Second}
		go srv.Serve(ln)
		go func() { <-ctx.Done(); srv.Close() }()
	}
	return nil
}

// dial connects to the broker, retrying ENOENT and ECONNREFUSED (a broker restarting) until f.Retry passes.
func (f *Forwarder) dial(ctx context.Context) (net.Conn, error) {
	end := time.Now().Add(f.Retry)
	for {
		c, err := (&net.Dialer{}).DialContext(ctx, "unix", f.Ch.Socket)
		if err == nil || !(errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)) || time.Now().After(end) {
			return c, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Handler is the forwarder: CONNECT on egress is a tunnel; every other request goes through a reverse proxy. Plain HTTP
// on egress reaches the proxy in absolute form, as a client sends it to an HTTP proxy, so the proxy refuses it
// (EGRESS_WRONG_ROUTE{plain_http}) and never reads it as the Go module cache's origin-form /_cache/ path (#286).
func (f *Forwarder) Handler() http.Handler {
	tr := &http.Transport{
		DialContext:        func(ctx context.Context, _, _ string) (net.Conn, error) { return f.dial(ctx) },
		DisableCompression: true,
		// -1 keeps no idle conn, so each request dials afresh: a kept-alive conn to a broker that restarted fails the
		// next POST at once (the transport won't replay a body), and only dial retries ENOENT and ECONNREFUSED inside
		// f.Retry. Not DisableKeepAlives: its Connection: close makes a Go broker that answers before it reads the
		// whole body hang up at once, and the body write's EPIPE can then beat the answer out of RoundTrip (#168)
		MaxIdleConnsPerHost: -1,
	}
	egress := f.Ch.Name == "egress"
	if egress {
		tr.Proxy = func(*http.Request) (*url.URL, error) { return &url.URL{Scheme: "http", Host: "broker"}, nil }
	}
	f.rp = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = "http", "broker"
			if egress {
				r.Out.URL.Host = cmp.Or(r.In.URL.Host, r.In.Host) // the client's target, never https: no TLS here
			}
			r.Out.Host = r.In.Host
		},
		Transport:     tr,
		FlushInterval: -1, // streamed LLM replies and git packs pass through as they arrive
		ModifyResponse: func(resp *http.Response) error {
			f.saw(resp.Header, ops.Subject{})
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			// r carries the client's context: a client that hung up or timed out got no reply, and the broker may be
			// up, so nothing is logged (#223)
			if r.Context().Err() == nil {
				f.unavailable(w)
			}
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect && f.Ch.Name == "egress" {
			f.tunnel(w, r)
			return
		}
		if st, msg := unrelayable(r); st != 0 {
			http.Error(w, msg, st)
			return
		}
		f.rp.ServeHTTP(w, r)
	})
}

// unrelayable is the plain refusal of a request the reverse proxy would refuse before any broker sees it, which its
// error handler would answer as 503 BROKER_UNAVAILABLE, retry, with a log line that blames a box service that is up
// (#401): a CONNECT, which only the egress forwarder tunnels, and an Upgrade to a protocol name that isn't printable
// ASCII, as httputil.ReverseProxy checks it. The client's request is what must change; status 0 for any other request.
func unrelayable(r *http.Request) (int, string) {
	if r.Method == http.MethodConnect {
		return http.StatusMethodNotAllowed, "CONNECT goes to the egress forwarder, " + Channels[0].Addr
	}
	for _, v := range r.Header.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			if strings.EqualFold(strings.Trim(tok, " \t"), "upgrade") && !printable(r.Header.Get("Upgrade")) {
				return http.StatusBadRequest, "the Upgrade header names no printable ASCII protocol"
			}
		}
	}
	return 0, ""
}

func printable(s string) bool {
	for i := range len(s) {
		if s[i] < ' ' || s[i] > '~' {
			return false
		}
	}
	return true
}

// saw logs a broker denial from its response head only: code, what, limit and id from the header, and the subject from
// the forwarder's own request. Next, msg and remedy come from this binary's registry, so no broker byte reaches the log.
func (f *Forwarder) saw(h http.Header, sub ops.Subject) {
	c, hd, ok := ops.ParseDenialHeader(h.Get(ops.DenialHeaderName))
	if !ok {
		return
	}
	d := ops.Deny(c, hd.What, ops.Slots{By: f.Ch.By, Subject: sub, Limit: hd.Limit})
	d.ID = hd.ID
	f.Rec.Record(d)
}

// unavailable is the forwarder's own 503 BROKER_UNAVAILABLE{<channel>}, in that channel's format.
func (f *Forwarder) unavailable(w http.ResponseWriter) {
	d := ops.Deny(ops.BrokerUnavailable, f.Ch.Name, ops.Slots{By: "forwarder"})
	f.Rec.Record(d)
	h := w.Header()
	h.Set(ops.DenialHeaderName, ops.DenialHeader(d))
	var body []byte
	switch f.Ch.Name {
	case "llm":
		body = ops.KeysBody(d)
		ops.KeysHeaders(h, d, time.Now())
	case "git":
		body = ops.GitBody(d)
		h.Set("Content-Type", "text/plain; charset=utf-8")
	default:
		body = ops.ConnectBody(d)
		h.Set("Content-Type", "application/json")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusServiceUnavailable)
	w.Write(body)
}

// tunnel relays one CONNECT. The reply head is written raw, so the client sees the broker's reason phrase
// (`agentbox <CODE> (run: agentbox why)`); http.ResponseWriter can't set one.
func (f *Forwarder) tunnel(w http.ResponseWriter, r *http.Request) {
	host, port, _ := net.SplitHostPort(r.Host)
	p, _ := strconv.ParseInt(port, 10, 32)
	sub := ops.Subject{Host: host, Port: p}
	cc, cbuf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer cc.Close()
	unavailable := func() {
		d := ops.Deny(ops.BrokerUnavailable, f.Ch.Name, ops.Slots{By: "forwarder"})
		f.Rec.Record(d)
		cc.Write(ops.ConnectReply(d))
	}
	var uc net.Conn
	var ubuf *bufio.Reader
	var resp *http.Response
	// a full proxy socket (#115) gets the same f.Retry as a restarting one, asked again from 100 ms to 1 s apart: a slot
	// frees as a tunnel closes, such as go's extra HTTP/2 dials or an npm that exits. Then the client gets the 429, or
	// 503 if the proxy closed with no reply (its refusals past 64 at once, a restart).
	for end, wait := time.Now().Add(f.Retry), 100*time.Millisecond; ; wait = min(2*wait, time.Second) {
		if uc, err = f.dial(r.Context()); err != nil {
			unavailable()
			return
		}
		fmt.Fprintf(uc, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", r.Host, r.Host)
		ubuf = bufio.NewReader(uc)
		resp, err = http.ReadResponse(ubuf, r)
		if err == nil && (!ops.Full(resp) || time.Now().After(end)) {
			break
		}
		uc.Close()
		if time.Now().After(end) {
			unavailable()
			return
		}
		time.Sleep(wait)
	}
	defer uc.Close()
	f.saw(resp.Header, sub)
	head := resp.Proto + " " + resp.Status + "\r\n"
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxDenialBody))
		resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		resp.Header.Set("Connection", "close")
		io.WriteString(cc, head)
		resp.Header.Write(cc)
		io.WriteString(cc, "\r\n")
		cc.Write(body)
		return
	}
	io.WriteString(cc, head)
	resp.Header.Write(cc)
	io.WriteString(cc, "\r\n")
	done := make(chan struct{}, 2)
	go func() { io.Copy(uc, cbuf); closeWrite(uc); done <- struct{}{} }() // cbuf: bytes the client sent after its head
	go func() { io.Copy(cc, ubuf); closeWrite(cc); done <- struct{}{} }()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
}
