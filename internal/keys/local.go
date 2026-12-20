package keys

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/ops"
)

// Local is the local LLM path (§6.3 Local LLM): POST /local/v1/chat/completions only, a body rebuilt from a closed
// field list, and instance taint. The instance (agentbox-llm@task, behind Socket) is clean only once rootd restarted it
// for this keys process (llm.recycle) and it has served no tainted request since: a restarted keys can't know what the
// instance served before, so a new Local counts it dirty (#287). A dirty instance serves only tainted requests; a clean
// request waits until the instance is idle, then keys has rootd restart it and serves the clean requests queued by then
// first. Otherwise requests take the one instance in turn, the agent served longest ago first, tainted or not.
type Local struct {
	Socket string // /run/agentbox-llm/llama.sock: PID 1 binds it only once the pinned model is in place
	// Tainted is rootd's view of the task's effective taint; an error wrapping ErrAuditUnavailable says auditd could
	// not answer it
	Tainted   func(task string) (bool, error)
	Recycle   func() error // llm.recycle on resolve-keys.sock: returns once a new, ready instance runs
	MaxTokens int64        // the max_tokens cap

	mu        sync.Mutex
	clean     bool // rootd restarted the instance for this process, and it has served no tainted request since
	busy      bool // a request or a restart holds the instance
	waiting   []*waiter
	lastTurn  map[string]int64 // agent -> the turn it was last served at
	turn      int64
	seq       int64 // the waiters' arrival count
	firstUpTo int64 // after a restart: clean waiters that arrived by then go before the turn order resumes
	transport *http.Transport
}

type waiter struct {
	agent   string
	tainted bool
	seq     int64
	ready   chan error
}

// ErrAuditUnavailable is a taint lookup that auditd could not answer: the request gets AUDIT_UNAVAILABLE, as any
// request whose audit record can't be written does, and reaches no instance.
var ErrAuditUnavailable = errors.New("auditd could not answer the taint lookup")

// localFields are the only fields keys sends the local LLM (§6.3): everything else is dropped, and named. tools and
// tool_choice are dropped too (#287): llama-server turns a tool's parameter schema into a grammar, and its
// json-schema-to-grammar has open crashes and hangs a request's schema can reach (hack/cvewatch/triage.txt), so no
// task text reaches that code.
var localFields = []string{"messages", "max_tokens", "temperature", "top_p", "stop"}

var reField = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// up says the instance's socket is there: PID 1 binds it only once the pinned model is in place (#287). With none, the
// local endpoint is refused like any endpoint keys doesn't serve, never a dial that fails.
func (l *Local) up() bool {
	fi, err := os.Stat(l.Socket)
	return err == nil && fi.Mode().Type() == fs.ModeSocket
}

// rebuild is the body the local LLM gets, its decoded tree, and the names of what it dropped: unknown top-level fields.
func (l *Local) rebuild(body []byte) ([]byte, map[string]any, []string, *rej) {
	v, err := decodeJSON(body)
	if errors.Is(err, ops.ErrTooDeep) || errors.Is(err, ops.ErrTooMany) {
		return nil, nil, nil, decodeRej(err)
	}
	top, ok := v.(map[string]any)
	if err != nil || !ok || !utf8Valid(body) {
		return nil, nil, nil, &rej{what: "field", ptr: "/", wording: "the request body must be one JSON object with unique keys"}
	}
	out, dropped := map[string]any{}, []string{}
	for _, k := range sortedKeys(top) {
		if slices.Contains(localFields, k) {
			out[k] = top[k]
		} else if reField.MatchString(k) {
			dropped = append(dropped, k)
		} else {
			dropped = append(dropped, "field")
		}
	}
	if r := urlScan(map[string]any{"messages": out["messages"]}, root()); r != nil { // the server must fetch nothing either
		return nil, nil, nil, r
	}
	if r := (obj{"messages": list(chatMessage), "max_tokens": num, "temperature": num, "top_p": num, "stop": strOr(list(str))}).check(out, root()); r != nil {
		return nil, nil, nil, r
	}
	if n, ok := out["max_tokens"].(json.Number); ok {
		if i, err := n.Int64(); err != nil || i < 0 || i > l.MaxTokens {
			return nil, nil, nil, &rej{what: "max_tokens", ptr: "/max_tokens", limit: l.MaxTokens}
		}
	} else {
		out["max_tokens"] = l.MaxTokens
	}
	return encodeJSON(out), out, slices.Compact(dropped), nil
}

// serve sends out, the body rebuild made with the names it dropped, to the instance (#287). A taint lookup that fails
// runs nothing: no instance may serve a request of unknown taint, clean or dirty. The LLM record, with the taint keys
// serves the request as, is ACKed before the instance sees a byte; auditd NACKs a clean one the ledger contradicts.
// hit says out carries the task's canary: it is served tainted even if rootd could not record the hit.
func (l *Local) serve(w http.ResponseWriter, r *http.Request, t *broker.Task, out []byte, dropped []string, hit bool, s *Server) {
	tainted, err := l.Tainted(t.ID)
	if err != nil {
		log.Printf("task %s: local LLM: taint unknown (%v): nothing runs", t.ID, err)
		if errors.Is(err, ErrAuditUnavailable) {
			s.auditDown(w, t)
		} else {
			s.upstreamFail(w, t, "unreachable")
		}
		return
	}
	tainted = tainted || hit
	if err := l.acquire(r.Context(), t.Agent, tainted); err != nil {
		if r.Context().Err() == nil {
			log.Printf("task %s: local LLM: %v", t.ID, err)
			s.upstreamFail(w, t, "unreachable")
		}
		return
	}
	defer l.release()
	sum := sha256.Sum256(out)
	if err := s.Audit(map[string]any{"type": "LLM", "task": t.ID, "agent": t.Agent, "trace": t.Trace, "vendor": "local",
		"endpoint": "/v1/chat/completions", "model": "local", "reservedNanos": 0, "server": []string{},
		"body": map[string]any{"sha256": hex.EncodeToString(sum[:]), "len": len(out)}, "requestTainted": tainted}); err != nil {
		log.Printf("task %s: local LLM record not ACKed: %v", t.ID, err)
		s.auditDown(w, t)
		return
	}
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodPost, "http://llama/v1/chat/completions", bytes.NewReader(out))
	req.Header.Set("Content-Type", "application/json")
	resp, err := l.client().RoundTrip(req)
	if err != nil {
		log.Printf("task %s: local LLM: %v", t.ID, err)
		s.upstreamFail(w, t, "unreachable")
		return
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, MaxReply))
	if err != nil {
		s.upstreamFail(w, t, "unreachable")
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	if len(dropped) > 0 {
		d := ops.Deny(ops.KeysRequestRejected, "dropped_field", ops.Slots{By: "keys"})
		h.Set(ops.DenialHeaderName, ops.DenialHeader(d))
		h.Set("Agentbox-Dropped-Fields", strings.Join(dropped, ","))
		log.Printf("DENY by=keys task=%s code=%s what=dropped_field id=%s fields=%s", t.ID, d.Code, d.ID, strings.Join(dropped, ","))
	}
	h.Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(resp.StatusCode)
	w.Write(b)
}

func (l *Local) client() *http.Transport {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.transport == nil {
		l.transport = &http.Transport{DisableKeepAlives: true, DisableCompression: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "unix", l.Socket)
			}, ResponseHeaderTimeout: 10 * time.Minute}
	}
	return l.transport
}

// acquire waits for the instance: the caller's turn, and an instance a clean caller may use.
func (l *Local) acquire(ctx context.Context, agent string, tainted bool) error {
	wt := &waiter{agent: agent, tainted: tainted, ready: make(chan error, 1)}
	l.mu.Lock()
	l.seq++
	wt.seq = l.seq
	l.waiting = append(l.waiting, wt)
	l.mu.Unlock()
	l.dispatch()
	select {
	case err := <-wt.ready:
		return err
	case <-ctx.Done():
		l.mu.Lock()
		if i := slices.Index(l.waiting, wt); i >= 0 {
			l.waiting = slices.Delete(l.waiting, i, i+1)
			l.mu.Unlock()
			return ctx.Err()
		}
		l.mu.Unlock()
		if err := <-wt.ready; err == nil { // dispatch picked it as the context ended: give the turn back
			l.release()
		}
		return ctx.Err()
	}
}

func (l *Local) release() {
	l.mu.Lock()
	l.busy = false
	l.mu.Unlock()
	l.dispatch()
}

// next is the waiter dispatch serves, with l.mu held: right after a restart, a clean waiter that had arrived by then;
// else the waiter whose agent was served longest ago, tainted or not, so no agent's requests starve another's (#287).
// An agent's own requests keep their arrival order.
func (l *Local) next() int {
	pick := func(ok func(*waiter) bool) int {
		p := -1
		for i, w := range l.waiting {
			if ok(w) && (p < 0 || l.lastTurn[w.agent] < l.lastTurn[l.waiting[p].agent]) {
				p = i
			}
		}
		return p
	}
	if p := pick(func(w *waiter) bool { return !w.tainted && w.seq <= l.firstUpTo }); p >= 0 {
		return p
	}
	l.firstUpTo = 0
	return pick(func(*waiter) bool { return true })
}

// dispatch hands the idle instance to the next waiter. A clean waiter on an instance that is not clean gets a restart
// first, so it never sees output of an instance that served a tainted request, or one this process can't vouch for.
func (l *Local) dispatch() {
	l.mu.Lock()
	if l.busy || len(l.waiting) == 0 {
		l.mu.Unlock()
		return
	}
	if l.lastTurn == nil {
		l.lastTurn = map[string]int64{}
	}
	pick := l.next()
	w := l.waiting[pick]
	l.busy = true
	if !w.tainted && !l.clean {
		l.mu.Unlock()
		err := l.Recycle() // the queue drained: busy was false, so nothing runs on the instance now
		l.mu.Lock()
		if err != nil {
			if i := slices.Index(l.waiting, w); i >= 0 { // w, or another waiter, may have left during the restart
				l.waiting = slices.Delete(l.waiting, i, i+1)
			}
			l.busy = false
			l.mu.Unlock()
			w.ready <- err
			l.dispatch()
			return
		}
		l.clean, l.firstUpTo = true, l.seq                        // the clean requests queued by now go first on the new instance
		if pick = l.next(); pick < 0 || l.waiting[pick].tainted { // w left while rootd restarted the instance
			l.busy = false
			l.mu.Unlock()
			l.dispatch()
			return
		}
		w = l.waiting[pick]
	}
	l.waiting = slices.Delete(l.waiting, pick, pick+1)
	l.turn++
	l.lastTurn[w.agent] = l.turn
	if w.tainted {
		l.clean = false
	}
	l.mu.Unlock()
	w.ready <- nil
}
