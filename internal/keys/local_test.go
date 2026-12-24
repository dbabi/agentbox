package keys

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/canary"
)

// fakeLlama is the local LLM: each Recycle starts a new instance, and every reply names the instance that served it.
type fakeLlama struct {
	instance atomic.Int64
	bodies   chan map[string]any
	hold     chan struct{} // a request whose messages say "hold" waits on it
	recycles atomic.Int64
}

func newLocal(t *testing.T, tainted map[string]bool) (*Local, *fakeLlama) {
	dir, err := os.MkdirTemp("", "llm") // short: a socket path holds 104 bytes on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "llama.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	fl := &fakeLlama{bodies: make(chan map[string]any, 64), hold: make(chan struct{})}
	fl.instance.Store(1)
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		fl.bodies <- m
		if b, _ := json.Marshal(m["messages"]); strings.Contains(string(b), "hold") {
			<-fl.hold
		}
		io.WriteString(w, `{"instance":`+itoa(fl.instance.Load())+`}`)
	})}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	var mu sync.Mutex
	l := &Local{Socket: sock, MaxTokens: 100,
		Tainted: func(task string) (bool, error) { mu.Lock(); defer mu.Unlock(); return tainted[task], nil },
		Recycle: func() error { fl.recycles.Add(1); fl.instance.Add(1); return nil }}
	return l, fl
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

// localServer is a keys server for l that records every audit record it ACKs.
func localServer(l *Local) (*Server, *[]map[string]any) {
	var mu sync.Mutex
	recs := &[]map[string]any{}
	return &Server{Local: l, Audit: func(r map[string]any) error {
		mu.Lock()
		defer mu.Unlock()
		*recs = append(*recs, r)
		return nil
	}}, recs
}

func localCall(t *testing.T, s *Server, task *broker.Task, body string) (*http.Response, int64) {
	t.Helper()
	srv := httptest.NewServer(s.Handler(task))
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/local/v1/chat/completions", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var r struct{ Instance int64 }
	json.NewDecoder(resp.Body).Decode(&r)
	return resp, r.Instance
}

var (
	ta = &broker.Task{ID: "task_01JTA1NTEDAAAAAAAAAAAAAAAA", Agent: "ga", Trace: "trace_01JAAAAAAAAAAAAAAAAAAAAAAA"}
	tb = &broker.Task{ID: "task_01JC1EANBBBBBBBBBBBBBBBBBB", Agent: "gb", Trace: "trace_01JBBBBBBBBBBBBBBBBBBBBBBB"}
)

// The local LLM (§6.3): the body rebuilt from the field list, with the dropped names on the 200; a clean caller never
// gets output from an instance that served a tainted request since it started, or from one this keys process did not
// have restarted; queued clean callers go first after a restart.
func TestLocal(t *testing.T) {
	l, fl := newLocal(t, map[string]bool{ta.ID: true})
	s, _ := localServer(l)
	_, next := denyRecs(t, s)
	resp, inst := localCall(t, s, tb, `{"messages":[{"role":"user","content":"hi"}],"grammar":"x","n_probs":3,"model":"m","stream":true,
		"tools":[{"type":"function","function":{"name":"f","parameters":{"type":"array","minItems":9,"maxItems":1}}}],"tool_choice":"required","temperature":0.2}`)
	got := <-fl.bodies
	if resp.StatusCode != 200 || inst != 2 || fl.recycles.Load() != 1 || resp.Header.Get("Agentbox-Dropped-Fields") != "grammar,model,n_probs,stream,tool_choice,tools" ||
		!strings.Contains(resp.Header.Get("Agentbox-Denial"), "code=KEYS_REQUEST_REJECTED") || got["max_tokens"] != 100.0 || got["grammar"] != nil ||
		got["tools"] != nil || got["tool_choice"] != nil || got["temperature"] != 0.2 {
		t.Errorf("rebuild: %d instance %d, %d recycles, %v %v", resp.StatusCode, inst, fl.recycles.Load(), resp.Header, got)
	}
	if r := next(); r["what"] != "dropped_field" || r["task"] != tb.ID || r["detail"] != "grammar,model,n_probs,stream,tool_choice,tools" ||
		!strings.Contains(resp.Header.Get("Agentbox-Denial"), "id="+r["id"].(string)) { // #428
		t.Errorf("header %s, record %v", resp.Header.Get("Agentbox-Denial"), r)
	}
	if resp, _ := localCall(t, s, tb, `{"messages":[],"max_tokens":101}`); resp.StatusCode != 403 {
		t.Errorf("max_tokens over the cap: %d", resp.StatusCode)
	}
	if resp, _ := localCall(t, s, tb, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"http://x/a.png"}}]}]}`); resp.StatusCode != 403 {
		t.Errorf("an image URL for the local LLM: %d", resp.StatusCode)
	}
	if _, inst := localCall(t, s, ta, `{"messages":[]}`); inst != 2 || fl.recycles.Load() != 1 {
		t.Errorf("tainted on the clean instance: instance %d, %d recycles", inst, fl.recycles.Load())
	}
	<-fl.bodies
	// the instance is dirty now: the clean caller gets a fresh one
	if _, inst := localCall(t, s, tb, `{"messages":[]}`); inst != 3 || fl.recycles.Load() != 2 {
		t.Errorf("clean after tainted: instance %d, %d recycles", inst, fl.recycles.Load())
	}
	<-fl.bodies
	// a tainted call holds the instance; a tainted and then a clean call queue; the clean one goes first, on a new
	// instance. The stand-in's order of arrival is the serving order: a reply can be read after the next one's (#327)
	type served struct {
		who  string
		inst int64
	}
	done := make(chan served, 3)
	call := func(who string, tk *broker.Task) {
		_, i := localCall(t, s, tk, `{"messages":[{"role":"user","content":"`+who+`"}]}`)
		done <- served{who, i}
	}
	queued := func(n int) { // n calls wait for the instance: a fixed sleep let a slow runner release it too early
		for i := 0; ; i++ {
			l.mu.Lock()
			k := len(l.waiting)
			l.mu.Unlock()
			if k == n {
				return
			}
			if i == 1000 {
				t.Fatalf("%d calls wait for the instance, want %d", k, n)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	go call("hold", ta)
	<-fl.bodies
	go call("tainted", ta)
	queued(1)
	go call("clean", tb)
	queued(2)
	close(fl.hold)
	ran := map[string]int64{}
	for range 3 {
		r := <-done
		ran[r.who] = r.inst
	}
	var order []string
	for range 2 {
		b, _ := json.Marshal((<-fl.bodies)["messages"])
		order = append(order, map[bool]string{true: "clean", false: "tainted"}[strings.Contains(string(b), "clean")])
	}
	if ran["hold"] != 3 || ran["clean"] != 4 || ran["tainted"] != 4 || strings.Join(order, ",") != "clean,tainted" {
		t.Errorf("instances %v, served %v: want the holder on 3, the clean caller on a fresh 4, then the tainted one", ran, order)
	}
}

// A keys restart forgets nothing it needs (#287, F1.0): a new keys process counts the instance dirty until rootd
// restarted it for that process, so after a tainted request and a keys restart the clean caller gets a fresh instance.
// keys restarts on a secret.set of a vendor key, on a firewall repair and on a crash, while the instance runs on.
func TestLocalKeysRestart(t *testing.T) {
	l, fl := newLocal(t, map[string]bool{ta.ID: true})
	s, _ := localServer(l)
	if _, inst := localCall(t, s, ta, `{"messages":[]}`); inst != 1 || fl.recycles.Load() != 0 {
		t.Fatalf("tainted first: instance %d, %d recycles", inst, fl.recycles.Load())
	}
	<-fl.bodies
	restarted := &Local{Socket: l.Socket, MaxTokens: l.MaxTokens, Tainted: l.Tainted, Recycle: l.Recycle} // as cmdKeys builds it
	s2, _ := localServer(restarted)
	if _, inst := localCall(t, s2, tb, `{"messages":[]}`); inst != 2 || fl.recycles.Load() != 1 {
		t.Errorf("clean after a keys restart: instance %d, %d recycles; want a recycled instance", inst, fl.recycles.Load())
	}
	<-fl.bodies
}

// The LLM record (#287, F1.40): every local request writes one, with the taint keys serves it as, and only its ACK lets
// the request reach the instance (§6.3: INTENT is ACKed before forwarding). With auditd down a request gets
// AUDIT_UNAVAILABLE and the instance sees nothing (ARCH15-6).
func TestLocalRecord(t *testing.T) {
	l, fl := newLocal(t, map[string]bool{ta.ID: true})
	s, recs := localServer(l)
	body := `{"messages":[{"role":"user","content":"hi"}]}`
	for _, tk := range []*broker.Task{tb, ta} {
		if resp, _ := localCall(t, s, tk, body); resp.StatusCode != 200 {
			t.Fatalf("%s: %d", tk.ID, resp.StatusCode)
		}
		<-fl.bodies
	}
	if len(*recs) != 2 {
		t.Fatalf("records %v", *recs)
	}
	for i, tk := range []*broker.Task{tb, ta} {
		r := (*recs)[i]
		if r["type"] != "LLM" || r["vendor"] != "local" || r["endpoint"] != "/v1/chat/completions" || r["task"] != tk.ID || r["agent"] != tk.Agent ||
			r["trace"] != tk.Trace || r["requestTainted"] != (tk == ta) || r["body"].(map[string]any)["len"] == 0 {
			t.Errorf("record %d: %v", i, r)
		}
	}
	recycled := fl.recycles.Load()
	s.Audit = func(map[string]any) error { return errors.New("auditd: connection refused") }
	for _, tk := range []*broker.Task{tb, ta} {
		srv := httptest.NewServer(s.Handler(tk))
		resp, err := http.Post(srv.URL+"/local/v1/chat/completions", "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		srv.Close()
		if code, _, _ := denial(t, resp, b); resp.StatusCode != 503 || code != "AUDIT_UNAVAILABLE{}" {
			t.Errorf("%s with auditd down: %d %s", tk.ID, resp.StatusCode, code)
		}
	}
	select {
	case got := <-fl.bodies:
		t.Errorf("the instance got a request with auditd down: %v", got)
	default:
	}
	if fl.recycles.Load() != recycled+1 { // the clean caller's recycle ran: the instance turned dirty for the tainted one
		t.Errorf("%d recycles with auditd down, want the clean caller's 1", fl.recycles.Load()-recycled)
	}
}

// A taint lookup that fails runs nothing (#287, F1.49): not on a dirty instance, which a clean task must not read, and
// not on a clean one, which a tainted task must not leave dirty unrecorded. auditd as the cause is AUDIT_UNAVAILABLE;
// anything else, rootd down or the task gone, is 502 KEYS_UPSTREAM{unreachable}.
func TestLocalTaintUnknown(t *testing.T) {
	l, fl := newLocal(t, nil)
	s, recs := localServer(l)
	for _, tc := range []struct {
		err    error
		status int
		code   string
	}{
		{errors.Join(ErrAuditUnavailable, errors.New("rootd task.tainted: unavailable")), 503, "AUDIT_UNAVAILABLE{}"},
		{errors.New("rootd task.tainted: not_live"), 502, "KEYS_UPSTREAM{unreachable}"},
		{errors.New("dial unix /run/agentbox-rootd/resolve-keys.sock: connect: no such file or directory"), 502, "KEYS_UPSTREAM{unreachable}"},
	} {
		for _, tainted := range []bool{false, true} {
			l.Tainted = func(string) (bool, error) { return tainted, tc.err }
			srv := httptest.NewServer(s.Handler(tb))
			resp, err := http.Post(srv.URL+"/local/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[]}`))
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			srv.Close()
			if code, _, _ := denial(t, resp, b); resp.StatusCode != tc.status || code != tc.code {
				t.Errorf("%v (tainted %v): %d %s, want %d %s", tc.err, tainted, resp.StatusCode, code, tc.status, tc.code)
			}
		}
	}
	select {
	case got := <-fl.bodies:
		t.Errorf("the instance got a request of unknown taint: %v", got)
	default:
	}
	if fl.recycles.Load() != 0 || len(*recs) != 0 {
		t.Errorf("%d recycles, records %v", fl.recycles.Load(), *recs)
	}
}

// With no instance socket, before the pinned model is in place, /local is an endpoint keys doesn't serve (#287): 403
// KEYS_REQUEST_REJECTED{endpoint}, as for an unknown path, never a dial that fails. A path that is not a socket counts
// as none.
func TestLocalNoSocket(t *testing.T) {
	dir := t.TempDir()
	l := &Local{Socket: filepath.Join(dir, "llama.sock"), MaxTokens: 100,
		Tainted: func(string) (bool, error) { t.Error("a taint lookup with no instance"); return false, nil },
		Recycle: func() error { t.Error("a recycle with no instance"); return nil }}
	s, recs := localServer(l)
	for _, plant := range []func(){func() {}, func() { os.WriteFile(l.Socket, nil, 0o600) }} {
		plant()
		srv := httptest.NewServer(s.Handler(tb))
		resp, err := http.Post(srv.URL+"/local/v1/chat/completions", "application/json", strings.NewReader(`{"messages":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		srv.Close()
		if code, _, _ := denial(t, resp, b); resp.StatusCode != 403 || code != "KEYS_REQUEST_REJECTED{endpoint}" {
			t.Errorf("no instance socket: %d %s", resp.StatusCode, code)
		}
	}
	if len(*recs) != 0 {
		t.Errorf("records %v", *recs)
	}
}

// The canary check on the rebuilt body (#287): the task's canary in what keys would send the instance tells rootd,
// which taints the task, before the taint lookup, and the request is served as tainted, also when rootd could not
// record the hit. A canary only in a field keys drops reaches no instance and raises nothing.
func TestLocalCanary(t *testing.T) {
	l, fl := newLocal(t, nil)
	s, recs := localServer(l)
	c := canary.Mint()
	tk := *tb
	tk.Canary = c
	var hits []string
	tainted := false
	l.Tainted = func(string) (bool, error) { return tainted, nil }
	s.CanaryHit = func(task string) error { hits = append(hits, task); tainted = true; return nil }
	if resp, _ := localCall(t, s, &tk, `{"messages":[{"role":"user","content":"hi"}],"grammar":"`+c+`"}`); resp.StatusCode != 200 || len(hits) != 0 {
		t.Fatalf("the canary in a dropped field: %d, hits %v", resp.StatusCode, hits)
	}
	<-fl.bodies
	if resp, _ := localCall(t, s, &tk, `{"messages":[{"role":"user","content":"key=`+c+`"}]}`); resp.StatusCode != 200 || len(hits) != 1 || hits[0] != tk.ID {
		t.Fatalf("the canary in a message: %d, hits %v", resp.StatusCode, hits)
	}
	<-fl.bodies
	if r := (*recs)[len(*recs)-1]; r["requestTainted"] != true {
		t.Errorf("the request after the hit is served as %v", r["requestTainted"])
	}
	// rootd could not record the hit, so the taint lookup still says clean: the request is served tainted all the same,
	// on the dirty instance with no restart, and leaves it dirty
	tk2 := *tb
	tk2.ID, tk2.Canary = "task_01JCANARYCCCCCCCCCCCCCCCCC", canary.Mint()
	tainted = false
	s.CanaryHit = func(string) error { return errors.New("rootd down") }
	n := fl.recycles.Load()
	if resp, _ := localCall(t, s, &tk2, `{"messages":[{"role":"user","content":"key=`+tk2.Canary+`"}]}`); resp.StatusCode != 200 {
		t.Fatalf("the canary, rootd down: %d", resp.StatusCode)
	}
	<-fl.bodies
	if r := (*recs)[len(*recs)-1]; r["task"] != tk2.ID || r["requestTainted"] != true || fl.recycles.Load() != n {
		t.Errorf("the canary with its hit not recorded: served as %v, %d recycles", r["requestTainted"], fl.recycles.Load()-n)
	}
}

// Requests take the instance by agent turn, tainted or not (#287, F3.33): a clean agent that keeps queueing never
// starves a tainted one. Right after a restart the clean requests queued by then go first, and only those.
func TestLocalTurns(t *testing.T) {
	var recycles atomic.Int64
	l := &Local{clean: true, Recycle: func() error { recycles.Add(1); return nil }}
	l.busy = true // a request of agent a holds the instance while the others queue
	var mu sync.Mutex
	var served []string
	start := func(agent string, tainted bool) {
		ready := make(chan struct{})
		go func() {
			if err := l.acquire(context.Background(), agent, tainted); err != nil {
				t.Error(err)
			}
			mu.Lock()
			served = append(served, agent)
			mu.Unlock()
			close(ready)
		}()
		for {
			l.mu.Lock()
			n := 0
			for _, w := range l.waiting {
				if w.agent == agent {
					n++
				}
			}
			l.mu.Unlock()
			if n > 0 {
				break
			}
			time.Sleep(time.Millisecond)
		}
		_ = ready
	}
	l.lastTurn = map[string]int64{"a": 5}
	l.turn = 5
	start("b", true) // tainted, never served yet
	start("a", false)
	step := func() string {
		mu.Lock()
		n := len(served)
		mu.Unlock()
		l.release()
		for i := 0; ; i++ {
			mu.Lock()
			if len(served) > n {
				s := served[n]
				mu.Unlock()
				return s
			}
			mu.Unlock()
			if i == 5000 {
				t.Fatal("nothing served")
			}
			time.Sleep(time.Millisecond)
		}
	}
	if got := step(); got != "b" {
		t.Fatalf("served %s first, want b: its agent was served longest ago, tainted or not", got)
	}
	// the instance is dirty now. c, clean, never served, is next by turn and gets a restart; then every clean request
	// queued by then goes first, d and a, before e, tainted, which had queued before d
	start("c", false)
	start("e", true)
	start("d", false)
	order := []string{step(), step(), step(), step()}
	if strings.Join(order, ",") != "c,d,a,e" || recycles.Load() != 1 {
		t.Errorf("served %v with %d recycles, want c,d,a,e and 1", order, recycles.Load())
	}
	l.release()
}

// Only POST /local/v1/chat/completions reaches the local LLM (§6.3): llama-server's paths that read or change its
// state, its slots among them, each get 403 KEYS_REQUEST_REJECTED{endpoint}, and the instance sees no request.
func TestLocalPaths(t *testing.T) {
	l, fl := newLocal(t, nil)
	s, _ := localServer(l)
	srv := httptest.NewServer(s.Handler(tb))
	defer srv.Close()
	for _, p := range []string{"/local/slots", "/local/slots/0?action=save", "/local/props", "/local/lora-adapters", "/local/tokenize", "/local/apply-template",
		"/local/v1/messages", "/local/models/load", "/local/health", "/local/v1/chat/completions?x=1"} {
		for _, m := range []string{"GET", "POST"} {
			req, _ := http.NewRequest(m, srv.URL+p, strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if code, _, _ := denial(t, resp, b); resp.StatusCode != 403 || code != "KEYS_REQUEST_REJECTED{endpoint}" {
				t.Errorf("%s %s: %d %s", m, p, resp.StatusCode, code)
			}
		}
	}
	select {
	case got := <-fl.bodies:
		t.Errorf("the instance got a request: %v", got)
	default:
	}
}

// A failed llm.recycle while the picked clean waiter leaves (#332): dispatch removes that waiter, not whichever one
// now sits at its old index, so it neither panics with the lock held nor drops another waiter unsignaled.
func TestLocalRecycleFailsWaiterLeaves(t *testing.T) {
	started, fail := make(chan struct{}), make(chan struct{})
	var calls atomic.Int64
	l := &Local{Recycle: func() error {
		if calls.Add(1) == 1 {
			close(started)
			<-fail
			return errors.New("llm.recycle: unavailable")
		}
		return nil
	}}
	l.busy = true // a tainted request holds the instance, which is not clean, while the waiters queue
	queued := func(n int) {
		for {
			l.mu.Lock()
			k := len(l.waiting)
			l.mu.Unlock()
			if k == n {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}
	got := map[string]chan error{}
	ctxA, cancelA := context.WithCancel(context.Background())
	for i, w := range []struct {
		agent   string
		tainted bool
		ctx     context.Context
	}{{"a", false, ctxA}, {"b", false, context.Background()}, {"t", true, context.Background()}} {
		c := make(chan error, 1)
		got[w.agent] = c
		go func() { c <- l.acquire(w.ctx, w.agent, w.tainted) }()
		queued(i + 1)
	}
	go l.release() // the tainted request ends: a is picked and gets a recycle first
	<-started
	cancelA()
	if err := <-got["a"]; !errors.Is(err, context.Canceled) {
		t.Fatalf("a: %v", err)
	}
	close(fail)
	for _, agent := range []string{"b", "t"} {
		select {
		case err := <-got[agent]:
			if err != nil {
				t.Fatalf("%s: %v", agent, err)
			}
			l.release()
		case <-time.After(5 * time.Second):
			t.Fatalf("%s was never served", agent)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Errorf("%d recycles, want 2: the failed one, then b's", n)
	}
}
