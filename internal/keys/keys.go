// Package keys is agentbox-keys (ARCHITECTURE.md §6.3, §4.3): the LLM broker. Each task reaches it on its own
// keys.sock (internal/broker) with a placeholder key, its canary (#105). keys checks each request against a closed
// schema, reserves its worst-case price against an agent's day share and the task's trace, audits it, swaps in the
// real key and sends it to the vendor over pinned dialing. On the way back it strips what only the box may say, turns
// an auth failure into its own denial, and refuses any reply that carries the key back (#18). An attach session may
// bring its person's own Claude login instead (#370, login.go): it goes to Anthropic in place of the key, unmetered.
package keys

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/canary"
	"agentbox/internal/dial"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/resolve"
)

// Caps on what passes through (#115): a request body as sent and decoded, and a reply keys holds whole to check it.
const (
	MaxBody  = 32 << 20 // Anthropic's own request limit
	MaxReply = 64 << 20
)

// Server is keys' request path, shared by every task socket.
type Server struct {
	Ledger    *Ledger
	Transport http.RoundTripper   // pinned dialing to the vendors (§6.3); tests use their own
	Upstream  map[string]string   // vendor -> base URL: https://api.anthropic.com, https://api.openai.com
	Key       func(string) string // vendor -> the key to inject, "" if none is set (secret.set, #108)
	// Audit sends one record on keys' auditd producer socket and returns nil only on its ACK (audit.Send)
	Audit func(map[string]any) error
	// Deny records one of keys' own denials as a DENY (audit.Coalescer.Deny, §9, #428) and returns the id its reply
	// carries: a repeat's is the first one's. nil: the journal line only
	Deny func(r ops.DenyRecord) string
	// Limits are the caps for one request of agent: its day share, the trace budget and the box backstop
	Limits func(agent string) (Limits, error)
	// ServerTools are the server-tool families the policy allows (web_search, ...); each taints the task. nil: none.
	ServerTools func() []string
	Local       *Local // the local LLM (agentbox-llm@task); nil: /local is refused like any unknown endpoint
	Now         func() time.Time
	// DenyBetas are refused even though they are in the allowlist: AGENTBOX_TEST_KEYS_DENY_BETA, a test VM's way to
	// see Claude Code retry without a value it really sends (#18)
	DenyBetas []string
	// CanaryHit tells rootd that a task's model request carried its canary (#105, canary.hit on resolve-keys.sock):
	// rootd taints the task, audits and alerts. nil: none.
	CanaryHit func(task string) error

	bodies chan struct{} // MaxBodies: the request bodies being read and checked at once, box-wide
	once   sync.Once
	mu     sync.Mutex
	agents map[string]chan struct{} // AgentBodies of the slots per agent
	hits   sync.Map                 // task ids whose canary hit rootd recorded: a canary kept in a conversation alerts once
}

// MaxBodies is how many request bodies keys reads and checks at once, across every task (#115, #315). One slot holds
// at most 64 MiB of body (MaxBody as sent and decoded) and a check's peak: about 110 MiB for a MaxBody of MaxValues
// strings, the costliest shape measured. So the slots stay near 1 GiB, half the unit's MemoryMax=, and its
// GOMEMLIMIT= has the runtime collect garbage before that. AgentBodies of them at most go to one agent, so one agent's
// slow senders never starve another's requests; broker.ReadBody cuts a body that trickles in. An agent's slot stays
// taken until its body has gone upstream, a stream's until its reply head is in (#527), and keys keeps no copy after
// that (#364): so an agent holds at most AgentBodies bodies however long the replies run.
const (
	MaxBodies   = 6
	AgentBodies = 2
)

// slot takes one of the agent's AgentBodies, then one of the box's MaxBodies. free gives the box's back, once the body
// is read and checked; sent gives the agent's back, once the body has gone upstream too (send). Each runs once. ok is false
// when the client went away while it waited.
func (s *Server) slot(ctx context.Context, agent string) (free, sent func(), ok bool) {
	s.once.Do(func() { s.bodies = make(chan struct{}, MaxBodies) })
	s.mu.Lock()
	a := s.agents[agent]
	if a == nil {
		if s.agents == nil {
			s.agents = map[string]chan struct{}{}
		}
		a = make(chan struct{}, AgentBodies)
		s.agents[agent] = a // one per agent on the box, kept: agents are few
	}
	s.mu.Unlock()
	select {
	case a <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, false
	}
	select {
	case s.bodies <- struct{}{}:
	case <-ctx.Done():
		<-a
		return nil, nil, false
	}
	return sync.OnceFunc(func() { <-s.bodies }), sync.OnceFunc(func() { <-a }), true
}

// Format is keys' denial surface for internal/broker (§5.6 Surfaces): the vendor's error envelope with the
// agentbox member, and keys' headers.
func (s *Server) Format(h http.Header, d ops.Denial, status int) []byte {
	ops.KeysHeaders(h, d, s.now())
	return ops.KeysError(d, errorType(status), "")
}

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// errorType is the vendor's error type for status: what an SDK reads to pick its exception.
func errorType(status int) string {
	switch status {
	case 400:
		return "invalid_request_error"
	case 401:
		return "authentication_error"
	case 403:
		return "permission_error"
	case 404:
		return "not_found_error"
	case 413:
		return "request_too_large"
	case 429:
		return "rate_limit_error"
	case 503, 529:
		return "overloaded_error"
	}
	return "api_error"
}

// deny records d, keys' answer to t, as a DENY and logs it. It returns d as the reply carries it: under the id of its
// record (§9). detail, for the record alone, holds grammar-checked request bytes or a fixed string, never a value or a
// vendor's byte.
func (s *Server) deny(t *broker.Task, d ops.Denial, detail string) ops.Denial {
	if s.Deny != nil {
		d.ID = s.Deny(d.Record(t.ID, t.Agent, detail))
	}
	ptr := ""
	if d.Subject != nil && d.Subject.Pointer != "" {
		ptr = " ptr=" + d.Subject.Pointer // the caller's own field, grammar-checked: never a value
	}
	log.Printf("DENY by=keys task=%s code=%s what=%s id=%s%s", t.ID, d.Code, d.What, d.ID, ptr)
	return d
}

// refuse records d and writes it. detail is grammar-checked request bytes or a fixed string only (§5.6 leak rule 1):
// the vendor's wording for a field, or capability_rejected: beta_header:<value>, which Claude Code's retry matches (#18).
func (s *Server) refuse(w http.ResponseWriter, t *broker.Task, d ops.Denial, status int, detail string) {
	s.write(w, s.deny(t, d, detail), status, detail)
}

func (s *Server) write(w http.ResponseWriter, d ops.Denial, status int, detail string) {
	h := w.Header()
	ops.KeysHeaders(h, d, s.now())
	body := ops.KeysError(d, errorType(status), detail)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

// reject is a KEYS_REQUEST_REJECTED: 400, the vendor's status, for a beta value and a field outside the schema, so
// Claude Code retries without them (#18); 403 for every other what, as §6.3 has it.
func (s *Server) reject(w http.ResponseWriter, t *broker.Task, r *rej) {
	var lim *int64
	if r.limit > 0 {
		lim = &r.limit
	}
	sub := ops.Subject{Pointer: r.ptr}
	if r.what == "model" {
		sub.Model = r.name
	}
	d := ops.Deny(ops.KeysRequestRejected, r.what, ops.Slots{By: "keys", Subject: sub, Limit: lim})
	status := http.StatusForbidden
	if r.what == "beta_header" || (r.what == "field" && r.wording != "") {
		status = http.StatusBadRequest
	}
	s.refuse(w, t, d, status, r.wording)
}

// upstreamFail is a KEYS_UPSTREAM. detail goes to its record only: the reply says nothing of what the vendor sent.
func (s *Server) upstreamFail(w http.ResponseWriter, t *broker.Task, what, detail string) {
	d := s.deny(t, ops.Deny(ops.KeysUpstream, what, ops.Slots{By: "keys"}), detail)
	s.write(w, d, ops.Status(d), "")
}

func (s *Server) auditDown(w http.ResponseWriter, t *broker.Task) {
	d := ops.Deny(ops.AuditUnavailable, "", ops.Slots{By: "keys"})
	s.refuse(w, t, d, ops.Status(d), "")
}

// Handler serves t's socket. internal/broker has already checked the peer, the admission caps on the head and that t
// is still registered.
func (s *Server) Handler(t *broker.Task) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serve(w, r, t) })
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request, t *broker.Task) {
	if r.Method == http.MethodHead && r.URL.Path == Hello && r.URL.RawQuery == "" {
		w.Header().Set("Content-Length", "0")
		return
	}
	ep, ok := endpoints[r.URL.Path]
	if ok && ep.vendor == "local" && (s.Local == nil || !s.Local.up()) {
		ok = false // no instance: before the model is in place, PID 1 binds no socket (#287)
	}
	if !ok || r.Method != ep.method || !(r.URL.RawQuery == "" || ep.betaQuery && r.URL.RawQuery == "beta=true") {
		d := ops.Deny(ops.KeysRequestRejected, "endpoint", ops.Slots{By: "keys"})
		s.refuse(w, t, d, http.StatusForbidden, "")
		return
	}
	token, ok := login(r, t, ep.vendor)
	if !ok {
		s.reject(w, t, &rej{what: "login"})
		return
	}
	free, sent, ok := s.slot(r.Context(), t.Agent)
	if !ok {
		return
	}
	defer sent()
	body, err := broker.ReadBody(w, r, MaxBody)
	var c checked
	var rj *rej
	var local []byte
	var dropped []string
	hit := false
	switch {
	case err != nil:
	case ep.vendor == "local":
		var tree map[string]any
		local, tree, dropped, rj = s.Local.rebuild(body)      // it builds the same tree as validate, so it holds the slot too
		hit = rj == nil && carriesCanary(nil, t, local, tree) // the rebuilt body: what the instance would get (#287)
	default:
		c, rj = validate(ep, body, s.allowed)
		hit = rj == nil && carriesCanary(r, t, c.body, c.tree) // while the slot holds the tree it reads
		c.tree = nil
	}
	free()
	var capped *broker.Capped
	switch {
	case errors.As(err, &capped):
		d, st := broker.Cap("keys", capped.What, capped.Limit)
		s.refuse(w, t, d, st, "")
		return
	case errors.Is(err, broker.ErrEncoding):
		s.reject(w, t, &rej{what: "field", ptr: "/", wording: "Content-Encoding: only identity and gzip are accepted"})
		return
	case err != nil:
		return // the client went away
	}
	if ep.vendor == "local" {
		sent() // a local request may wait long for its turn on the instance: its body holds no slot then
		if rj != nil {
			s.reject(w, t, rj)
			return
		}
		if hit {
			s.canaryHit(t) // before the taint lookup: rootd's record of the hit taints the task, so it is served tainted
		}
		s.Local.serve(w, r, t, local, dropped, hit, s)
		return
	}
	allow, hdr := betas, "anthropic-beta"
	switch {
	case ep.vendor == "openai":
		allow, hdr = openaiBetas, "openai-beta"
	case token != "":
		allow = loginBetas
	}
	allow = slices.DeleteFunc(slices.Clone(allow), func(b string) bool { return slices.Contains(s.DenyBetas, b) })
	if rj := checkBetas(r.Header.Values(hdr), allow); rj != nil {
		s.reject(w, t, rj)
		return
	}
	if rj != nil {
		s.reject(w, t, rj)
		return
	}
	cr := credential{token, token != ""}
	if !cr.login {
		cr.secret = s.Key(ep.vendor)
	}
	if cr.secret == "" {
		s.upstreamFail(w, t, "auth", "no key is set") // a human runs agentbox secret set
		return
	}
	metered := !ep.free && !cr.login // a login spends its person's plan, which keys can't price or cap
	id := ids.New(ids.Denial)[3:]    // a ULID for the ledger row, never shown to the task
	reserved := int64(0)
	if metered {
		reserved = c.price.reserve(c.maxOut, int64(len(c.body)), c.searches, c.fileSearches)
		if !s.reserve(w, t, id, c.model, reserved) {
			return
		}
	}
	settled := false
	settle := func(n int64) {
		if !metered || settled {
			return
		}
		settled = true
		if err := s.Ledger.Settle(id, n); err != nil {
			log.Printf("task %s: ledger: %v", t.ID, err)
		}
	}
	defer settle(reserved) // any path that didn't settle from usage is billed in full
	// §6.3: vendor web tools taint the task, or the attach session (#90), and INTENT is ACKed before forwarding
	subject := "task:" + t.ID
	if ids.Is(ids.Session, t.ID) {
		subject = "session:" + t.ID
	}
	for _, f := range c.server {
		if err := s.Audit(map[string]any{"type": "TAINT", "subject": subject, "source": "keys:" + f}); err != nil {
			log.Printf("task %s: TAINT keys:%s not ACKed: %v", t.ID, f, err)
			settle(0)
			s.auditDown(w, t)
			return
		}
	}
	if hit {
		s.canaryHit(t)
	}
	sum := sha256.Sum256(c.body)
	rec := map[string]any{"type": "LLM", "task": t.ID, "agent": t.Agent, "trace": t.Trace, "vendor": ep.vendor,
		"endpoint": ep.path, "model": c.model, "reservedNanos": reserved, "server": c.server,
		"body": map[string]any{"sha256": hex.EncodeToString(sum[:]), "len": len(c.body)}}
	if cr.login {
		rec["login"] = true // which credential it went with, and why nothing is reserved
	}
	if err := s.Audit(rec); err != nil {
		log.Printf("task %s: LLM record not ACKed: %v", t.ID, err)
		settle(0)
		s.auditDown(w, t)
		return
	}
	out := c.body
	c.body = nil // the request takes the bytes, and lets go of them once sent; relay needs only the price (#364)
	resp, wrote, err := s.send(r, ep, out, c.stream, cr, sent)
	if err != nil {
		what := "unreachable"
		var ne net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) && ne.Timeout() {
			what = "timeout"
		}
		log.Printf("task %s: %s %s: %v", t.ID, ep.vendor, ep.path, err)
		if !wrote {
			// no request head was written: the dial or the TLS handshake failed, or the task left first (#364, #407)
			settle(0)
		}
		if errors.Is(err, errDropped) {
			settle(0) // the vendor turned the request away unprocessed, and its body is gone: it ran nothing (#527)
		}
		if r.Context().Err() == nil {
			s.upstreamFail(w, t, what, "")
		}
		return
	}
	defer resp.Body.Close()
	settle(s.relay(w, t, ep, c, cr, resp, reserved))
}

// carriesCanary is #105's check of what leaves for the vendor: the forwarded headers, the checked body, and each
// string of tree, the body decoded. A canary that a tool result folds across lines, or base64 wraps at 76 columns, is
// whole only there: in the body's bytes each line break is a \n escape, whose n the scan keeps (#364). Never the
// client's auth headers: the canary is the task's key slot, so they always hold it, and no task's leave. With r nil
// it checks what keys sends the local LLM, the rebuilt body and its tree, with no header (#287).
func carriesCanary(r *http.Request, t *broker.Task, body []byte, tree any) bool {
	sc := canary.New(t.Canary)
	if sc == nil {
		return false
	}
	for _, k := range forwardHeaders {
		if r == nil {
			break // the local LLM's request: keys forwards it no client header
		}
		for _, v := range r.Header.Values(k) {
			sc.Write([]byte(v + "\n"))
		}
	}
	sc.Write(body)
	scanStrings(sc, tree)
	return sc.Hit()
}

// scanStrings writes every string in v to sc, keys and values as they decode, each with a newline after it.
func scanStrings(sc *canary.Scanner, v any) {
	switch x := v.(type) {
	case string:
		for ; len(x) > 0 && !sc.Hit(); x = x[min(len(x), 64<<10):] {
			sc.Write([]byte(x[:min(len(x), 64<<10)])) // in pieces: a long string costs no copy of its whole size
		}
		sc.Write([]byte{'\n'})
	case map[string]any:
		for k, e := range x {
			scanStrings(sc, k)
			scanStrings(sc, e)
		}
	case []any:
		for _, e := range x {
			scanStrings(sc, e)
		}
	}
}

// canaryHit has rootd record t's canary hit, once per task. keys only alerts (#105): the request still goes to the
// vendor, which holds no credential of the box's in it.
func (s *Server) canaryHit(t *broker.Task) {
	if _, seen := s.hits.LoadOrStore(t.ID, true); seen {
		return
	}
	log.Printf("ALERT keys: task %s: a model request carried the task's canary", t.ID)
	if s.CanaryHit == nil {
		return
	}
	if err := s.CanaryHit(t.ID); err != nil {
		log.Printf("task %s: rootd did not record the canary hit: %v", t.ID, err)
		s.hits.Delete(t.ID) // the next request that carries it tries again
	}
}

func (s *Server) allowed(f string) bool {
	return s.ServerTools != nil && slices.Contains(s.ServerTools(), f)
}

// payer is the agent whose day share pays for the work of trace, and the caps of a request of it now (§6.3). first is the
// first agent in the chain of the trace's tasks: the one that a person or rootd started, so no agent uses up another's
// share with the work that it sends (#1013).
func (s *Server) payer(first, trace string) (agent string, lim Limits, err error) {
	if agent, err = s.Ledger.Payer(first, trace); err == nil {
		lim, err = s.Limits(agent)
	}
	return agent, lim, err
}

// reserve books the request against its caps (§6.3), or refuses it with KEYS_BUDGET: agent (the payer's day share,
// which resets at 00:00 UTC) or trace. A box backstop hit has no what, and alerts.
func (s *Server) reserve(w http.ResponseWriter, t *broker.Task, id, model string, nanos int64) bool {
	now, first := s.now(), t.Agent
	if as := resolve.ChainAgents(t.Chain); len(as) > 0 {
		first = as[0]
	}
	payer, lim, err := s.payer(first, t.Trace)
	if err == nil {
		err = s.Ledger.Reserve(id, payer, t.Trace, t.ID, model, nanos, lim, now)
	}
	var over *Over
	switch {
	case errors.As(err, &over):
		what, sl := over.What, ops.Slots{By: "keys"}
		if what == "agent" {
			r := NextDay(now).UnixMilli()
			sl.ResetsAt = &r
		}
		if what == "box" {
			what = ""
			log.Printf("ALERT keys: the box day cap stopped task %s of agent %s, below the day share of %s", t.ID, t.Agent, payer)
			go s.Audit(map[string]any{"type": "ALERT", "source": "keys", "reason": "box_backstop", "task": t.ID, "agent": t.Agent})
		}
		d := ops.Deny(ops.KeysBudget, what, sl)
		s.refuse(w, t, d, ops.Status(d), "")
		return false
	case err != nil:
		log.Printf("task %s: ledger: %v", t.ID, err)
		s.auditDown(w, t) // the spend can't be recorded, so nothing is sent
		return false
	}
	return true
}

// BudgetLeft answers rootd's budget.left{agent, trace} on svc-keys.sock (§6.3): what the day share of agent, the first in
// the trace's chain, and the trace have left, in whole cents (Ledger.Left), against the caps a request would meet now.
func (s *Server) BudgetLeft(agent, trace string) (int64, error) {
	payer, lim, err := s.payer(agent, trace)
	if err != nil {
		return 0, err
	}
	return s.Ledger.Left(payer, trace, lim, s.now())
}

// forwardHeaders are the client headers keys passes on, besides its own auth: the API version, the checked betas, and
// the content negotiation. Client auth is not one of them: the placeholder key and a cookie never go, and a login that
// matched its session's (#370) goes as the request's credential. Nor does Codex's x-codex-beta-features: it advertises
// remote compaction, which keys refuses; tasks' Codex compacts locally (#295).
var (
	forwardHeaders = []string{"Content-Type", "Accept", "Anthropic-Version", "Anthropic-Beta", "Openai-Beta", "User-Agent",
		"X-Openai-Internal-Codex-Responses-Lite"} // Codex's request format; keys passes only "true"
	reVersion = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)
)

// send is the upstream request: the checked body b, the forwarded headers and the credential. sent runs once keys
// holds b no more: once the transport has read all of it, a stream's once the reply head is in or the request failed,
// and at once for a request with no body. Its error names the step that failed, for keys' log line (#668): resolve
// (rootd's answer on resolve-keys.sock), connect (the pinned dial), tls (the handshake) or request (the request and
// the reply head, on a connection that was up). wrote is whether the transport wrote the request's head: until then
// the vendor got no request it could run or bill (#407).
func (s *Server) send(r *http.Request, ep endpoint, b []byte, stream bool, cr credential, sent func()) (_ *http.Response, wrote bool, _ error) {
	u := s.Upstream[ep.vendor] + ep.path
	if r.URL.RawQuery != "" {
		u += "?" + r.URL.RawQuery // only beta=true reaches here
	}
	var ub *upBody
	var body io.Reader
	if ep.method == http.MethodPost {
		ub = &upBody{b: b, sent: sent, held: stream}
		body = &upReader{b: b, u: ub}
	} else {
		sent()
	}
	var step atomic.Value // atomic: a dial the request gave up on still runs, and its trace with it
	step.Store("connect")
	// set once the transport writes the request's headers, on HTTP/1 and HTTP/2 alike, and never reset: a retry on a
	// new connection whose handshake fails still bills what the first connection may have sent
	var started atomic.Bool
	ctx := httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
		TLSHandshakeStart: func() { step.Store("tls") }, GotConn: func(httptrace.GotConnInfo) { step.Store("request") },
		WroteHeaders: func() { started.Store(true) }})
	req, err := http.NewRequestWithContext(ctx, ep.method, u, body)
	if err != nil {
		return nil, false, err
	}
	for _, k := range forwardHeaders {
		for _, v := range r.Header.Values(k) {
			if k == "Anthropic-Version" && !reVersion.MatchString(v) || k == "X-Openai-Internal-Codex-Responses-Lite" && v != "true" {
				continue
			}
			req.Header.Add(k, v)
		}
	}
	if ep.vendor == "anthropic" && !cr.login {
		req.Header.Set("X-Api-Key", cr.secret)
	} else {
		req.Header.Set("Authorization", "Bearer "+cr.secret)
	}
	req.Header.Set("Accept-Encoding", "identity") // the reply is scanned for the key as sent: no compressed bytes
	var resp *http.Response
	if ub == nil {
		resp, err = s.Transport.RoundTrip(req)
	} else {
		req.ContentLength, req.GetBody = int64(len(b)), ub.rewind
		resp, err = s.Transport.RoundTrip(req)
		ub.drop() // the transport sends the body again no more: the reply head is in, or the request failed
	}
	if err != nil {
		var refused *resolve.Refused
		var unreached *dial.Error
		at := step.Load()
		switch {
		case errors.As(err, &refused):
			at = "resolve"
		case errors.As(err, &unreached):
			at = "connect"
		}
		return nil, started.Load(), fmt.Errorf("%s step: %w", at, err)
	}
	return resp, true, nil
}

// upBody is a request body that keys lets go of once the transport has read it all (#364): a reply that streams for
// minutes, or one the vendor sends only when it is done, holds no copy of the request then. Until that, rewind is the
// request's GetBody: the transport sends the body again for a stream the vendor turned away unprocessed (a GOAWAY
// that names a lower stream, REFUSED_STREAM), and on a stale connection. A held body, a stream's, stays until the reply
// head, so that retry still works then; a stream's head comes at once (#527). Another body's rewind after it went
// fails with errDropped: keeping it would hold the agent's slot until the vendor is done.
type upBody struct {
	mu   sync.Mutex
	b    []byte
	held bool
	sent func() // gives the agent's body slot back
}

// errDropped is a rewind of a body that keys no longer holds. The transport rewinds only a request the vendor did not
// process, so the vendor ran nothing.
var errDropped = errors.New("keys: the request body was sent and dropped")

func (u *upBody) rewind() (io.ReadCloser, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.b == nil {
		return nil, errDropped
	}
	return io.NopCloser(&upReader{b: u.b, u: u}), nil
}

// drop lets the bytes go and gives the agent's body slot back.
func (u *upBody) drop() {
	u.mu.Lock()
	u.b = nil
	u.mu.Unlock()
	u.sent()
}

// upReader reads its upBody's bytes once, and drops them at the end, and the upBody's unless the upBody is held.
type upReader struct {
	b []byte
	u *upBody
}

func (r *upReader) Read(p []byte) (int, error) {
	if r.b == nil {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	if r.b = r.b[n:]; len(r.b) > 0 {
		return n, nil
	}
	r.b = nil
	if !r.u.held {
		r.u.drop()
	}
	return n, io.EOF
}

// hopHeaders never pass from the vendor to the task.
var hopHeaders = []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding",
	"Upgrade", "Content-Length", "Set-Cookie"}

// relay sends the vendor's reply on to the task (§6.3 Upstream responses) and returns what the request spent. A 401
// or 403 is KEYS_UPSTREAM{auth}, or {login} for a session's login, with no upstream byte; Agentbox-* headers and a
// non-2xx body's agentbox member go; a reply that carries the credential in any form never reaches the task:
// KEYS_UPSTREAM{reflect} if it is found before the head goes out, else the stream is cut and an ALERT is audited (#18).
func (s *Server) relay(w http.ResponseWriter, t *broker.Task, ep endpoint, c checked, cr credential, resp *http.Response, reserved int64) int64 {
	kind, what := "key", "auth" // kind is for the log: no line gets cr, which holds the secret
	if cr.login {
		kind, what = "login", "login" // its person makes a new one: no key of the box's is at fault
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		log.Printf("task %s: %s %s: upstream %d: the %s was refused", t.ID, ep.vendor, ep.path, resp.StatusCode, kind)
		s.upstreamFail(w, t, what, fmt.Sprintf("upstream %d", resp.StatusCode))
		return 0
	}
	m := newMatcher(cr.secret)
	reflected := func(where string) int64 {
		log.Printf("ALERT keys: task %s: the %s reply held the injected %s (%s); none of it reached the task", t.ID, ep.vendor, kind, where)
		go s.Audit(map[string]any{"type": "ALERT", "source": "keys", "reason": "reflect", "task": t.ID, "agent": t.Agent, "where": where})
		return reserved
	}
	ops.StripUpstream(resp.Header)
	for k, vs := range resp.Header {
		for _, v := range vs {
			if m.contains(v) {
				s.upstreamFail(w, t, "reflect", "")
				return reflected("header " + strings.ToLower(k))
			}
		}
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
		log.Printf("task %s: %s %s: upstream sent Content-Encoding %q", t.ID, ep.vendor, ep.path, enc)
		s.upstreamFail(w, t, "unreachable", "") // keys asked for identity, and can't scan other bytes
		return reserved
	}
	h := w.Header()
	for k, vs := range resp.Header {
		if !slices.Contains(hopHeaders, http.CanonicalHeaderKey(k)) {
			h[k] = vs
		}
	}
	sse := strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
	if !sse || resp.StatusCode/100 != 2 {
		b, err := io.ReadAll(io.LimitReader(resp.Body, MaxReply+1))
		if err != nil || len(b) > MaxReply {
			for k := range h {
				delete(h, k)
			}
			s.upstreamFail(w, t, "unreachable", "")
			return reserved
		}
		if out, found := m.feed(b); found || m.contains(string(out)) {
			for k := range h {
				delete(h, k)
			}
			s.upstreamFail(w, t, "reflect", "")
			return reflected("body")
		}
		if resp.StatusCode/100 != 2 {
			b = ops.StripMember(b)
		}
		h.Set("Content-Length", strconv.Itoa(len(b)))
		w.WriteHeader(resp.StatusCode)
		w.Write(b)
		if u, ok := fromJSON(ep.vendor, b); ok && resp.StatusCode/100 == 2 {
			return c.price.cost(u)
		}
		if resp.StatusCode/100 != 2 {
			return 0 // the vendor bills no failed request
		}
		return reserved
	}
	w.WriteHeader(resp.StatusCode)
	rc := http.NewResponseController(w)
	rc.Flush()
	us := &sseUsage{vendor: ep.vendor}
	var drop *usageChunks
	if c.dropUsage {
		drop = &usageChunks{}
	}
	pass := func(b []byte) []byte {
		if drop == nil {
			return b
		}
		return drop.feed(b)
	}
	buf := make([]byte, 32<<10)
	for {
		n, err := resp.Body.Read(buf)
		if n > 0 {
			us.feed(buf[:n])
			out, found := m.feed(buf[:n])
			if found {
				reflected("stream")
				panic(http.ErrAbortHandler) // the task sees a cut stream, never the bytes that held the key
			}
			if out = pass(out); len(out) > 0 {
				if _, werr := w.Write(out); werr != nil {
					break
				}
				rc.Flush()
			}
		}
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("task %s: %s %s: stream: %v", t.ID, ep.vendor, ep.path, err)
			}
			break
		}
	}
	w.Write(pass(m.rest()))
	if drop != nil {
		w.Write(drop.rest())
	}
	rc.Flush()
	if us.final {
		return c.price.cost(us.u)
	}
	// cut before the terminal usage event, by the client or the vendor: the vendor may bill up to max_tokens, which
	// only the reservation covers, and message_start's usage counts 1 output token (#315)
	if us.u.known {
		return max(reserved, c.price.cost(us.u))
	}
	return reserved
}

// CredName is each vendor's credential (#108): the name secret.set takes, which agentbox-keys.service loads with
// LoadCredentialEncrypted= into its own credentials dir.
var CredName = map[string]string{"anthropic": "anthropic-api-key", "openai": "openai-api-key"}

// LocalMaxTokens is the local LLM's max_tokens cap, and what a request that names none gets.
const LocalMaxTokens = 8192

// Cents is a budget in cents as nanodollars, the ledger's unit. Past the int64 range it saturates: a wrapped limit
// would refuse every request, or turn its cap off (#364).
func Cents(c int64) int64 {
	switch {
	case c > math.MaxInt64/nanosPerCent:
		return math.MaxInt64
	case c < math.MinInt64/nanosPerCent:
		return math.MinInt64
	}
	return c * nanosPerCent
}
