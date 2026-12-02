// Package proxy is agentbox-proxy (ARCHITECTURE.md §6.2): the egress path of every task. It holds no secrets. Each
// connection on a task's proxy.sock (bound through internal/gate) carries one HTTP request. A CONNECT to a host:port on
// the agent's allowlist is resolved by rootd, dialed only at rootd's answers, recorded as taint on the task with an
// auditd ACK before any byte flows, and then tunneled as bytes: no TLS interception, no redirects. An origin-form
// /_cache/ request is the Go module cache's (internal/proxy/gocache). Anything else gets a §5.6 refusal in the CONNECT
// format. An attach session's socket only refuses (#90): no allowlist applies to it, and /_cache/ gets a bare 404.
package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentbox/internal/dial"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/resolve"
)

// Dialer is the pinned dialer (§6.3): it asks rootd for e on behalf of task and connects only to rootd's answers, as
// IP literals. A refusal is a *resolve.Refused with one of rootd's four reasons; a dial that reached none of the answers
// is a *dial.Error, whose What is EGRESS_DIAL_FAILED's what.
type Dialer interface {
	Dial(ctx context.Context, task string, e resolve.Entry) (net.Conn, error)
}

// Server is the proxy. Every field but Cache is required.
type Server struct {
	Egress string // the allowlists (resolve.EgressDir), read at every CONNECT
	Dial   Dialer
	// Taint sends one record on auditd's proxy.sock and returns nil only on its ACK (audit.Send).
	Taint func(rec map[string]any) error
	// Deny records one of the proxy's own refusals as a DENY (audit.Coalescer.Deny, §9) and returns the id its reply
	// carries: a repeat's is the first refusal's.
	Deny func(r ops.DenyRecord) string
	// Cache answers every origin-form /_cache/ request on a task's proxy.sock (gocache.Cache.Serve). nil, and on an
	// attach session's socket: a bare 404, or 405 for another method, so go falls back to CONNECT.
	Cache interface {
		Serve(w io.Writer, task, agent string, req *http.Request)
	}

	mu      sync.Mutex
	tunnels map[net.Conn]tunnelOf // each open tunnel's task end, for Recheck and Revoke
}

// tunnelOf is what Recheck and Revoke need of an open tunnel: its task, the task's agent, the CONNECT's entry and its
// upstream connection.
type tunnelOf struct {
	task, agent string
	e           resolve.Entry
	up          net.Conn
}

// MaxConns is how many connections, so tunnels, one task's proxy.sock serves at once. §2.1's 8 for a per-task socket
// would hang npm for good: it keeps up to 15 keep-alive tunnels open per registry, so its fetches on the sockets past
// the cap wait on tunnels that never close (#285).
const MaxConns = 64

const (
	maxHead = 16 << 10
	maxBody = 1 << 20 // read off a refused request first, so the refusal is what the client reads (#168)
	// rootd's resolution (at most 10 s, plus the socket's slack) and dial.Budget fit in connectTimeout
	connectTimeout = 30 * time.Second
)

// headTimeout is how long a request head may take to arrive, the keys broker's (#115); a var for tests.
var headTimeout = 10 * time.Second

// RecheckEvery is how often agentbox-proxy runs Recheck.
const RecheckEvery = 5 * time.Second

// Serve answers one connection on task's proxy.sock: one request, then a tunnel or a refusal.
func (s *Server) Serve(task, agent string, c net.Conn) {
	defer c.Close()
	rc := &lastErr{Reader: c}
	lr := &io.LimitedReader{R: rc, N: maxHead}
	br := bufio.NewReader(lr)
	c.SetReadDeadline(time.Now().Add(headTimeout))
	req, err := http.ReadRequest(br)
	if err != nil {
		switch { // a head cut short or that doesn't parse is no request: nothing to answer
		case lr.N == 0:
			s.capped(c, task, agent, "header_bytes", maxHead)
		case errors.Is(rc.err, os.ErrDeadlineExceeded):
			s.capped(c, task, agent, "header_timeout", headTimeout.Milliseconds())
		}
		return
	}
	if req.Method != http.MethodConnect {
		lr.N = maxBody
		io.Copy(io.Discard, req.Body)
		c.SetReadDeadline(time.Time{})
		s.notConnect(c, task, agent, req)
		return
	}
	c.SetReadDeadline(time.Time{})
	e, ok := s.check(c, task, agent, req.RequestURI)
	if !ok {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	sub := ops.Subject{Host: e.Host, Port: int64(e.Port)}
	up, err := s.Dial.Dial(ctx, task, e)
	if err != nil {
		// rootd's own refusals carry no detail: rootd's DENY for one keeps the addresses and the failed check
		var rf *resolve.Refused
		switch {
		case !errors.As(err, &rf):
			s.refuse(c, task, agent, ops.EgressDialFailed, dialWhat(err), sub, "", dialDetail(err))
		case rf.Reason == resolve.NotAllowlisted: // removed from the list since step 1, or the task ended
			s.refuse(c, task, agent, ops.EgressNotAllowlisted, deputy(e), sub, "", rf.Detail)
		case rf.Reason == resolve.NonPublic:
			s.refuse(c, task, agent, ops.EgressNameRejected, "non_public", sub, "", rf.Detail)
		case rf.Reason == resolve.NoSuchName:
			s.refuse(c, task, agent, ops.EgressResolveFailed, "no_such_name", sub, "", rf.Detail)
		default: // unavailable, or a reason this proxy doesn't know
			s.refuse(c, task, agent, ops.EgressResolveFailed, "unavailable", sub, "", rf.Detail)
		}
		return
	}
	defer up.Close()
	// §6.2 step 4: the taint before any byte flows. Every proxy CONNECT taints: LLM vendors, the one class that
	// doesn't, never reach it.
	if err := s.Taint(map[string]any{"type": "TAINT", "subject": "task:" + task, "source": "proxy:" + e.String()}); err != nil {
		log.Printf("task %s CONNECT %s: taint not ACKed: %v", task, e, err)
		s.refuse(c, task, agent, ops.AuditUnavailable, "", sub, "", err.Error())
		return
	}
	log.Printf("task %s CONNECT %s: tunnel to %s", task, e, up.RemoteAddr())
	s.mu.Lock()
	if s.tunnels == nil {
		s.tunnels = map[net.Conn]tunnelOf{}
	}
	s.tunnels[c] = tunnelOf{task, agent, e, up}
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.tunnels, c); s.mu.Unlock() }()
	if _, err := io.WriteString(c, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
		return
	}
	lr.N = 1<<63 - 1 // the head limit is lifted: from here on these are tunnel bytes
	sent, got := tunnel(c, br, up)
	log.Printf("task %s CONNECT %s: tunnel closed, %d bytes up, %d down", task, e, sent, got)
}

// lastErr keeps its reader's last error. bufio's ReadLine returns a partial line without the error that ended it, so a
// head that stops partway through its request line reaches http.ReadRequest as a malformed line, not a timeout (#509).
type lastErr struct {
	io.Reader
	err error
}

func (r *lastErr) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if err != nil {
		r.err = err
	}
	return n, err
}

// Recheck closes each open tunnel whose agent's lists no longer allow its entry. rootd's refill cuts an entry's flows
// only once no list names it (Appendix B), so without this an agent whose list drops an entry that another agent's
// list still names keeps its tunnels to it. Lists that don't load allow nothing, as at step 1.
func (s *Server) Recheck() {
	l, err := resolve.LoadLists(s.Egress)
	if err != nil {
		log.Printf("recheck: allowlists: %v: every tunnel closes", err)
		l = &resolve.Lists{}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, t := range s.tunnels {
		if !l.Allowed("proxy", t.agent, t.e) {
			log.Printf("task %s CONNECT %s: agent %s's lists no longer allow it: the tunnel closes", t.task, t.e, t.agent)
			s.cut(c, t)
		}
	}
}

// Revoke closes each of task's tunnels, at its revoke: the gate closes only the task's ends.
func (s *Server) Revoke(task string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c, t := range s.tunnels {
		if t.task == task {
			s.cut(c, t)
		}
	}
}

// cut closes both ends of tunnel c and drops it from the table, under s.mu. A tunnel whose task end half-closed reads
// only its upstream, so closing the task's end alone leaves it open while the upstream stays silent (#525).
func (s *Server) cut(c net.Conn, t tunnelOf) {
	c.Close()
	t.up.Close()
	delete(s.tunnels, c)
}

// check is §6.2 step 1, before any rootd call: the CONNECT target canonicalized, the LLM vendor list, an attach
// session's socket, the agent's allowlist. A miss is refused here and names no other entry.
func (s *Server) check(c net.Conn, task, agent, target string) (resolve.Entry, bool) {
	host, _, _ := net.SplitHostPort(target)
	sub := ops.Subject{Host: strings.ToLower(host)} // Deny drops a host that is no A-label, an IP literal among them
	e, err := resolve.ParseEntry(target)            // no IP literal, wildcard or U-label: a list holds none
	if err == nil {
		sub.Port = int64(e.Port) // a port only from a target that parsed, so a remedy never names another spelling
	}
	if slices.Contains(resolve.VendorHosts, strings.TrimSuffix(sub.Host, ".")) {
		s.refuse(c, task, agent, ops.EgressWrongRoute, "llm_vendor", sub, "use :8081", "")
		return resolve.Entry{}, false
	}
	if ids.Is(ids.Session, task) { // an attach session reaches only keys (#90): no list applies to its socket
		s.refuse(c, task, agent, ops.EgressNotAllowlisted, "session", sub, "", "")
		return resolve.Entry{}, false
	}
	if err != nil { // not err's text: it quotes the target, which the task chose
		s.refuse(c, task, agent, ops.EgressNotAllowlisted, "", sub, "", "")
		return resolve.Entry{}, false
	}
	l, err := resolve.LoadLists(s.Egress)
	if err != nil {
		log.Printf("task %s CONNECT %s: allowlists: %v", task, e, err)
		s.refuse(c, task, agent, ops.EgressResolveFailed, "unavailable", sub, "", "allowlists: "+err.Error())
		return resolve.Entry{}, false
	}
	if !l.Allowed("proxy", agent, e) {
		s.refuse(c, task, agent, ops.EgressNotAllowlisted, deputy(e), sub, "", "")
		return resolve.Entry{}, false
	}
	return e, true
}

// capped is the CONNECT refusal for an admission cap (#115): CAP_REACHED{what} with its limit and status, written to
// a request still unread, then a moment for the client to finish sending (#168), at most 1 s or maxBody bytes.
func (s *Server) capped(c net.Conn, task, agent, what string, limit int64) {
	d := s.deny(task, agent, ops.Deny(ops.CapReached, what, ops.Slots{By: "proxy", Limit: &limit}), "")
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write(ops.ConnectReply(d)); err != nil {
		return
	}
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	c.SetReadDeadline(time.Now().Add(time.Second))
	io.Copy(io.Discard, io.LimitReader(c, maxBody))
}

// Busy answers a connection past MaxConns on task's proxy.sock: CAP_REACHED{connections} (gate.Server.Busy).
func (s *Server) Busy(task string, c net.Conn, limit int64) {
	s.capped(c, task, "", "connections", limit)
}

// deputy is EGRESS_NOT_ALLOWLISTED's what: a deputy host gets next human, since only a human adds one (§6.2).
func deputy(e resolve.Entry) string {
	if slices.Contains(resolve.DeputyHosts, e.Host) {
		return "deputy_host"
	}
	return ""
}

// notConnect answers a request that is not a CONNECT. An origin-form /_cache/ request is the Go module cache's; any
// other one is plain HTTP, which never leaves the box.
func (s *Server) notConnect(c net.Conn, task, agent string, req *http.Request) {
	if !strings.HasPrefix(req.RequestURI, "/_cache/") {
		s.refuse(c, task, agent, ops.EgressWrongRoute, "plain_http", ops.Subject{}, "use CONNECT", "")
		return
	}
	log.Printf("task %s %s %q", task, req.Method, req.RequestURI) // the cache logs no hit; this line is its trace
	if s.Cache != nil && !ids.Is(ids.Session, task) {
		s.Cache.Serve(c, task, agent, req)
		return
	}
	// a bare reply with no denial header: go falls back to the next GOPROXY entry only on a plain 404 (§6.2)
	status := "404 Not Found"
	if req.Method != http.MethodGet {
		status = "405 Method Not Allowed"
	}
	io.WriteString(c, "HTTP/1.1 "+status+"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
}

// refuse writes the §5.6 CONNECT refusal (ops.ConnectReply: the status, 502 for a dial refused or blocked, the reason
// phrase, the Agentbox-Denial header and the {error, agentbox} body), then the connection closes. Only the requested
// host:port is named, and only if it passes the A-label grammar. detail, what failed, goes only to the DENY record.
func (s *Server) refuse(c net.Conn, task, agent string, code ops.Code, what string, sub ops.Subject, expect, detail string) {
	c.Write(ops.ConnectReply(s.deny(task, agent, ops.Deny(code, what, ops.Slots{By: "proxy", Subject: sub, Expect: expect}), detail)))
}

// deny records d as a DENY (§9) and logs its journal line. It returns d with the id the record holds, which the reply
// carries.
func (s *Server) deny(task, agent string, d ops.Denial, detail string) ops.Denial {
	d.ID = s.Deny(ops.DenyRecord{ID: d.ID, Code: d.Code, What: d.What, By: d.By, Task: task, Agent: agent, Subject: d.Subject,
		Detail: detail})
	entry := "-"
	if d.Subject != nil && d.Subject.Port != 0 {
		entry = d.Subject.Host + ":" + strconv.FormatInt(d.Subject.Port, 10)
	} else if d.Subject != nil {
		entry = d.Subject.Host
	}
	log.Printf("DENY by=proxy task=%s code=%s what=%s entry=%s id=%s", task, d.Code, d.What, entry, d.ID)
	return d
}

// tunnel relays both ways until both are done, and returns the bytes sent up and down. An EOF half-closes the other
// side, so a client that finished sending still gets its answer; an error on either side (revoke closing the task's
// end, a reset) closes both at once.
func tunnel(c net.Conn, br io.Reader, up net.Conn) (sent, got int64) {
	var wg sync.WaitGroup
	pipe := func(dst net.Conn, src io.Reader, n *int64) {
		defer wg.Done()
		var err error
		*n, err = io.Copy(dst, src)
		if err != nil {
			c.Close()
			up.Close()
			return
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
	}
	wg.Add(2)
	go pipe(up, br, &sent)
	pipe(c, up, &got)
	wg.Wait()
	return sent, got
}

// Pinned is the Dialer on rootd's resolve socket at this path: internal/dial's pinned dialing, naming the task, so rootd
// checks the entry against that task's agent and refuses a task that ended.
type Pinned string

// Dial is Dialer.Dial.
func (p Pinned) Dial(ctx context.Context, task string, e resolve.Entry) (net.Conn, error) {
	return dial.Dialer{Sock: string(p), Task: task}.DialContext(ctx, "tcp", e.String())
}

// dialWhat is a failed dial's EGRESS_DIAL_FAILED what: the *dial.Error's (refused for a reset, timeout when the budget
// ran out), and blocked for any other failure (§6.3).
func dialWhat(err error) string {
	var de *dial.Error
	if errors.As(err, &de) {
		return de.What
	}
	return dial.Blocked
}

// dialDetail is a failed dial's DENY detail: the *dial.Error's last address's failure, or any other error's text.
func dialDetail(err error) string {
	var de *dial.Error
	if errors.As(err, &de) {
		return de.Err.Error()
	}
	return err.Error()
}
