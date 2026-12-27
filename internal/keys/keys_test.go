package keys

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/broker"
	"agentbox/internal/canary"
	"agentbox/internal/ops"
)

// denies gives s its Deny as cmd/agentbox does, an audit.Coalescer, which sends each DENY record to send.
func denies(t *testing.T, s *Server, send func(map[string]any) error) *audit.Coalescer {
	c := &audit.Coalescer{Send: send}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go c.Run(ctx)
	s.Deny = c.Deny
	return c
}

// denyRecs gives s its Deny and returns the Coalescer and a next, which waits up to 5 s for the next DENY record and
// checks that auditd would take it.
func denyRecs(t *testing.T, s *Server) (*audit.Coalescer, func() map[string]any) {
	recs := make(chan map[string]any, 64)
	c := denies(t, s, func(r map[string]any) error { recs <- r; return nil })
	return c, func() map[string]any {
		t.Helper()
		select {
		case r := <-recs:
			body := map[string]any{}
			for k, v := range r {
				if k != "type" {
					body[k] = v
				}
			}
			if err := ops.CheckDenyRecord(fmt.Sprint(r["type"]), must(json.Marshal(body))); err != nil {
				t.Fatalf("auditd refuses %v: %v", r, err)
			}
			return r
		case <-time.After(5 * time.Second):
			t.Fatal("no DENY record")
		}
		return nil
	}
}

// fakeVendor is an upstream that records what reached it and answers with reply.
type fakeVendor struct {
	mu    sync.Mutex
	reqs  []*http.Request
	body  [][]byte
	reply func(w http.ResponseWriter, r *http.Request, body []byte)
}

func (f *fakeVendor) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	f.reqs, f.body = append(f.reqs, r), append(f.body, b)
	f.mu.Unlock()
	f.reply(w, r, b)
}

func (f *fakeVendor) count() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.reqs) }

type fixture struct {
	s        *Server
	vendor   *fakeVendor
	srv      *httptest.Server // the task's socket stand-in: the handler for task t
	t        *broker.Task
	audits   []map[string]any
	mu       sync.Mutex
	auditErr error
}

func newFixture(t *testing.T, reply func(w http.ResponseWriter, r *http.Request, body []byte)) *fixture {
	t.Helper()
	f := &fixture{vendor: &fakeVendor{reply: reply}, t: &broker.Task{ID: "task_01JAAAAAAAAAAAAAAAAAAAAAAA", Agent: "ga", Trace: "trace_01JBBBBBBBBBBBBBBBBBBBBBBB"}}
	up := httptest.NewServer(f.vendor)
	t.Cleanup(up.Close)
	l, err := OpenLedger(filepath.Join(t.TempDir(), "spend.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f.s = &Server{Ledger: l, Transport: http.DefaultTransport, Upstream: map[string]string{"anthropic": up.URL, "openai": up.URL},
		Key: func(v string) string {
			return map[string]string{"anthropic": fakeKey, "openai": "sk-proj-GATEfakeOPENAIkey0123456789"}[v]
		},
		Audit: func(r map[string]any) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.audits = append(f.audits, r)
			return f.auditErr
		},
		Limits: func(string) (Limits, error) { return Limits{Trace: Cents(2000)}, nil }}
	f.srv = httptest.NewServer(f.s.Handler(f.t))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) do(t *testing.T, method, path, body string, h ...string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
	req.Header.Set("x-api-key", "agentbox-placeholder")
	req.Header.Set("Authorization", "Bearer agentbox-placeholder")
	req.Header.Set("Cookie", "a=b")
	for i := 0; i+1 < len(h); i += 2 {
		req.Header.Add(h[i], h[i+1])
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, b
}

const ccBody = `{"model":"claude-opus-5-5","max_tokens":1000,"stream":true,"messages":[{"role":"user","content":"hi"}]}`

func sseReply(events ...string) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, r *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Agentbox-Denial", "v1 code=KEYS_BUDGET next=human id=dn_00000000000000000000000000")
		w.Header().Set("Anthropic-Ratelimit-Unified-Status", "allowed")
		w.WriteHeader(200)
		for _, e := range events {
			io.WriteString(w, e)
			w.(http.Flusher).Flush()
		}
	}
}

var stream = []string{
	"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":100,\"cache_read_input_tokens\":50,\"output_tokens\":1}}}\n\n",
	"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n",
	"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":20}}\n\n",
	"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
}

// A streamed Claude Code turn: the key swapped in for the placeholder, no client auth or cookie upstream, the betas
// and the version as sent, the stream byte for byte with the vendor's Agentbox-* header gone, an LLM record ACKed
// first, and the ledger settled from the reply's usage.
func TestForward(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	resp, b := f.do(t, "POST", "/anthropic/v1/messages?beta=true", ccBody, "anthropic-beta", "claude-code-20250219,interleaved-thinking-2025-05-14",
		"anthropic-version", "2023-06-01", "x-claude-code-session-id", "s1")
	if resp.StatusCode != 200 || string(b) != strings.Join(stream, "") {
		t.Fatalf("%d %q", resp.StatusCode, b)
	}
	if resp.Header.Get("Agentbox-Denial") != "" || resp.Header.Get("Anthropic-Ratelimit-Unified-Status") != "allowed" {
		t.Errorf("reply headers %v", resp.Header)
	}
	r := f.vendor.reqs[0]
	if r.URL.Path != "/v1/messages" || r.URL.RawQuery != "beta=true" || r.Header.Get("X-Api-Key") != fakeKey || r.Header.Get("Authorization") != "" ||
		r.Header.Get("Cookie") != "" || r.Header.Get("X-Claude-Code-Session-Id") != "" || r.Header.Get("Anthropic-Beta") != "claude-code-20250219,interleaved-thinking-2025-05-14" ||
		r.Header.Get("Anthropic-Version") != "2023-06-01" || string(f.vendor.body[0]) != ccBody {
		t.Errorf("upstream request %v %v %s", r.URL, r.Header, f.vendor.body[0])
	}
	if len(f.audits) != 1 || f.audits[0]["type"] != "LLM" || f.audits[0]["trace"] != f.t.Trace || f.audits[0]["model"] != "claude-opus-5-5" {
		t.Errorf("audit %v", f.audits)
	}
	if bytes.Contains(must(json.Marshal(f.audits)), []byte("hi")) {
		t.Error("the request text reached audit")
	}
	day, tr, _ := f.s.Ledger.Spent("ga", f.t.Trace, time.Now())
	want := models["anthropic"]["claude-opus-5-5"].cost(usage{in: 100, cacheRead: 50, out: 20})
	if day != want || tr != want {
		t.Errorf("spent %d %d, want %d from usage", day, tr, want)
	}
	// the probe Claude Code sends first is answered here, with no upstream request
	if resp, _ := f.do(t, "HEAD", "/anthropic/api/hello", ""); resp.StatusCode != 200 || f.vendor.count() != 1 {
		t.Errorf("HEAD /api/hello: %d, %d upstream requests", resp.StatusCode, f.vendor.count())
	}
}

func must(b []byte, _ error) []byte { return b }

// denial reads a keys refusal: status, the header's code and what, the envelope's error type and message.
func denial(t *testing.T, resp *http.Response, b []byte) (string, string, string) {
	t.Helper()
	var env struct {
		Type     string `json:"type"`
		Error    struct{ Type, Message string }
		Agentbox ops.Denial
	}
	if err := json.Unmarshal(b, &env); err != nil || env.Type != "error" {
		t.Fatalf("not the vendor envelope: %s", b)
	}
	if h := resp.Header.Get("Agentbox-Denial"); !strings.Contains(h, "code="+env.Agentbox.Code) {
		t.Fatalf("header %q, body %s", h, b)
	}
	return env.Agentbox.Code + "{" + env.Agentbox.What + "}", env.Error.Type, env.Error.Message
}

// ptrOf is the field a denial points at, "" for none.
func ptrOf(d ops.Denial) string {
	if d.Subject == nil {
		return ""
	}
	return d.Subject.Pointer
}

// mark is in every field of each refused request in TestRefusals (C-G4: no other request byte). Its capitals and
// hyphens are outside each grammar a refusal names a field, model, type or beta in, so no byte of it may come back.
const mark = "Mk-7f3a"

// Each refused request gets the vendor envelope with the code and the refused field's pointer, and no request byte
// beyond its grammar-checked names: the mark in every other field, header and path comes back nowhere in the reply.
// Every 403 what is here over HTTP; none of them reaches the vendor (C-G4). The id of each has a DENY record that names
// the task and holds no such byte either; a repeat's reply carries the first refusal's id, and the task's end sends
// the count (#428).
func TestRefusals(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	deny, next := denyRecs(t, f.s)
	recs, replies := map[string]map[string]any{}, map[string]int{} // each id's record, and how many replies carried it
	for _, c := range []struct {
		name, method, path, body string
		h                        []string
		status                   int
		code, typ, ptr, msg      string
	}{
		{"URL image", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"system":"Mk-7f3a-1","metadata":{"user_id":"Mk-7f3a-2"},"stop_sequences":["Mk-7f3a-3"],"messages":[{"role":"user","content":[{"type":"text","text":"Mk-7f3a-4"},{"type":"image","source":{"type":"url","url":"https://Mk-7f3a-5.example/Mk-7f3a-6.png"}}]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{url_field}", "permission_error", "/messages/0/content/1/source/url", ""},
		{"URL PDF", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","title":"Mk-7f3a-1","context":"Mk-7f3a-2","source":{"type":"url","url":"https://Mk-7f3a-3.example/a.pdf"}}]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{url_field}", "permission_error", "/messages/0/content/0/source/url", ""},
		{"mcp_servers", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"Mk-7f3a-1"}],"mcp_servers":[{"type":"url","url":"https://Mk-7f3a-2.example/sse","name":"Mk-7f3a-3","authorization_token":"Mk-7f3a-4"}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{field}", "permission_error", "/mcp_servers", ""},
		{"an input_image URL", "POST", "/openai/v1/responses", `{"model":"gpt-5.5","instructions":"Mk-7f3a-1","user":"Mk-7f3a-2","input":[{"role":"user","content":[{"type":"input_text","text":"Mk-7f3a-3"},{"type":"input_image","image_url":"https://Mk-7f3a-4.example/x.png"}]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{url_field}", "permission_error", "/input/0/content/1/image_url", ""},
		{"an input_file file_url", "POST", "/openai/v1/responses", `{"model":"gpt-5.5","input":[{"role":"user","content":[{"type":"input_text","text":"Mk-7f3a-1"},{"type":"input_file","filename":"Mk-7f3a-2.pdf","file_url":"https://Mk-7f3a-3.example/x.pdf"}]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{url_field}", "permission_error", "/input/0/content/1/file_url", ""},
		{"an http image_url", "POST", "/openai/v1/chat/completions", `{"model":"gpt-5.4-mini","stop":["Mk-7f3a-1"],"messages":[{"role":"user","content":[{"type":"text","text":"Mk-7f3a-2"},{"type":"image_url","image_url":{"url":"http://Mk-7f3a-3.example/a.png"}}]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{url_field}", "permission_error", "/messages/0/content/1/image_url/url", ""},
		{"an unknown block type", "POST", "/openai/v1/responses", `{"model":"gpt-5.5","input":[{"role":"user","content":"Mk-7f3a-1"},{"type":"item_reference","id":"Mk-7f3a-2"}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{block_type}", "permission_error", "/input/1/type", "input.1.type: Input tag 'item_reference' found"},
		{"a block type outside the grammar", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"Mk-7f3a-1","text":"Mk-7f3a-2"}]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{block_type}", "permission_error", "/messages/0/content/0/type", ""},
		{"a tool type", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"Mk-7f3a-1"}],"tools":[{"type":"bash_20250124","name":"Mk-7f3a-2"}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{tool_type}", "permission_error", "/tools/0/type", "tools.0.type: Input tag 'bash_20250124' found"},
		{"a source type", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":[{"type":"document","title":"Mk-7f3a-1","source":{"type":"content","content":"Mk-7f3a-2"}}]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{source_type}", "permission_error", "/messages/0/content/0/source/type", "Input tag 'content' found"},
		{"a server tool with no policy for it", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"Mk-7f3a-1"}],"tools":[{"type":"web_search_20260209","name":"web_search","allowed_domains":["Mk-7f3a-2.example"]}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{server_tool}", "permission_error", "/tools/0/type", ""},
		{"max_tokens over the model's cap", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":999999999,"messages":[{"role":"user","content":"Mk-7f3a-1"}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{max_tokens}", "permission_error", "/max_tokens", ""},
		{"a model", "POST", "/anthropic/v1/messages", `{"model":"claude-instant-1","max_tokens":1,"messages":[{"role":"user","content":"Mk-7f3a-1"}]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{model}", "permission_error", "/model", ""},
		{"a model outside the grammar", "POST", "/anthropic/v1/messages", `{"model":"Mk-7f3a-1","max_tokens":1,"messages":[]}`,
			nil, 403, "KEYS_REQUEST_REJECTED{model}", "permission_error", "/model", ""},
		{"an unknown beta", "POST", "/anthropic/v1/messages?beta=true", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"Mk-7f3a-1"}]}`,
			[]string{"anthropic-beta", "claude-code-20250219,files-api-2025-04-14"}, 400, "KEYS_REQUEST_REJECTED{beta_header}", "invalid_request_error", "",
			"capability_rejected: beta_header:files-api-2025-04-14"},
		{"a beta outside the grammar", "POST", "/anthropic/v1/messages?beta=true", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"Mk-7f3a-1"}]}`,
			[]string{"anthropic-beta", "claude-code-20250219,Mk-7f3a-2"}, 400, "KEYS_REQUEST_REJECTED{beta_header}", "invalid_request_error", "", ""},
		{"an unknown field", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[{"role":"user","content":"Mk-7f3a-1"}],"thread":{"id":"Mk-7f3a-2"}}`,
			nil, 400, "KEYS_REQUEST_REJECTED{field}", "invalid_request_error", "/thread", "thread: Extra inputs are not permitted"},
		{"a field name outside the grammar", "POST", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"Mk-7f3a-1":"Mk-7f3a-2"}`,
			nil, 400, "KEYS_REQUEST_REJECTED{field}", "invalid_request_error", "", "Extra inputs are not permitted"},
		{"an endpoint", "POST", "/anthropic/v1/messages/batches", `{"requests":[{"custom_id":"Mk-7f3a-1"}]}`, nil, 403, "KEYS_REQUEST_REJECTED{endpoint}", "permission_error", "", ""},
		{"a path outside the list", "POST", "/anthropic/v1/Mk-7f3a-1", `{}`, nil, 403, "KEYS_REQUEST_REJECTED{endpoint}", "permission_error", "", ""},
		{"a query", "POST", "/anthropic/v1/messages?beta=true&x=Mk-7f3a-1", ccBody, nil, 403, "KEYS_REQUEST_REJECTED{endpoint}", "permission_error", "", ""},
		{"GET on a POST endpoint", "GET", "/openai/v1/responses", "", nil, 403, "KEYS_REQUEST_REJECTED{endpoint}", "permission_error", "", ""},
		{"the local LLM with none on this box", "POST", "/local/v1/chat/completions", `{"messages":[{"role":"user","content":"Mk-7f3a-1"}]}`, nil, 403,
			"KEYS_REQUEST_REJECTED{endpoint}", "permission_error", "", ""},
	} {
		n := f.vendor.count()
		resp, b := f.do(t, c.method, c.path, c.body, append([]string{"User-Agent", mark + "-ua", "X-Claude-Code-Session-Id", mark + "-sid", "Cookie", "c=" + mark}, c.h...)...)
		code, typ, msg := denial(t, resp, b)
		if resp.StatusCode != c.status || code != c.code || typ != c.typ || !strings.HasPrefix(msg, "agentbox KEYS_REQUEST_REJECTED: ") || !strings.Contains(msg, c.msg) ||
			resp.Header.Get("x-should-retry") != "false" || f.vendor.count() != n {
			t.Errorf("%s: %d %s %s %q (x-should-retry %s)", c.name, resp.StatusCode, code, typ, msg, resp.Header.Get("x-should-retry"))
		}
		var env struct{ Agentbox ops.Denial }
		if json.Unmarshal(b, &env) != nil || ptrOf(env.Agentbox) != c.ptr {
			t.Errorf("%s: pointer %q, want %q: %s", c.name, ptrOf(env.Agentbox), c.ptr, b)
		}
		var head strings.Builder
		resp.Header.Write(&head)
		if strings.Contains(resp.Status+head.String()+string(b), mark) {
			t.Errorf("%s: the reply echoes request bytes: %s\n%s%s", c.name, resp.Status, head.String(), b)
		}
		id := env.Agentbox.ID
		if replies[id]++; replies[id] == 1 {
			r := next()
			recs[fmt.Sprint(r["id"])] = r
		}
		r := recs[id]
		if r == nil || r["type"] != "DENY" || r["task"] != f.t.ID || r["agent"] != "ga" || r["by"] != "keys" ||
			fmt.Sprint(r["code"], "{", r["what"], "}") != c.code || c.msg != "" && !strings.Contains(msg, fmt.Sprint(r["detail"])) {
			t.Errorf("%s: the record of %s is %v", c.name, id, r)
		}
		if bytes.Contains(must(json.Marshal(r)), []byte(mark)) {
			t.Errorf("%s: the record holds request bytes: %v", c.name, r)
		}
	}
	deny.Flush(f.t.ID)
	repeats := 0
	for id, n := range replies {
		if n > 1 {
			repeats++
			if r := next(); r["count"] != int64(replies[fmt.Sprint(r["id"])]) {
				t.Errorf("%d replies carried %s, and the task's end sent %v", n, id, r)
			}
		}
	}
	if repeats == 0 {
		t.Error("no case repeats an earlier one")
	}
	var mod struct{ Agentbox ops.Denial }
	_, b := f.do(t, "POST", "/anthropic/v1/messages", `{"model":"claude-instant-1","max_tokens":1,"messages":[]}`)
	if json.Unmarshal(b, &mod) != nil || mod.Agentbox.Subject == nil || mod.Agentbox.Subject.Model != "claude-instant-1" || mod.Agentbox.Subject.Pointer != "/model" {
		t.Errorf("the model refusal names %s", b)
	}
}

// What comes back from the vendor (§6.3, #18): a 401 or 403 is KEYS_UPSTREAM{auth} with no upstream byte, and its DENY
// record, for humans only, has the status (#428); another error
// passes with its agentbox member and Agentbox-* headers stripped; a compressed reply, which keys can't scan, is
// KEYS_UPSTREAM{unreachable} with none of its bytes; a reply that holds the key is refused before its head, or cut
// mid-stream, raw, base64, URL-encoded or split across chunks, each with an ALERT.
func TestUpstreamReplies(t *testing.T) {
	var modeV atomic.Value
	setMode := func(m string) { modeV.Store(m) }
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		mode := modeV.Load().(string)
		switch mode {
		case "401", "403":
			w.WriteHeader(map[string]int{"401": 401, "403": 403}[mode])
			io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"invalid x-api-key: UPSTREAM-CANARY"}}`)
		case "400":
			w.Header().Set("Agentbox-Denial", "v1 code=KEYS_BUDGET next=human id=dn_00000000000000000000000000")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(400)
			io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long"},"agentbox":{"code":"KEYS_BUDGET"}}`)
		case "echo-400":
			w.WriteHeader(400)
			io.WriteString(w, `{"type":"error","error":{"message":"you sent `+r.Header.Get("X-Api-Key")+`"}}`)
		case "echo-header":
			w.Header().Set("X-Echo", r.Header.Get("X-Api-Key"))
			w.WriteHeader(200)
		case "echo-gzip": // keys asked for identity; the key in gzip bytes is what no scan of the reply would see
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, `{"type":"message","content":[{"type":"text","text":"`+r.Header.Get("X-Api-Key")+`"}]}`)
			z.Close()
		case "echo-sse", "echo-split", "echo-b64", "echo-url":
			k := r.Header.Get("X-Api-Key")
			if mode == "echo-b64" {
				k = base64Of("xy" + k)
			}
			if mode == "echo-url" {
				k = pctOf(k)
			}
			ev := []string{stream[0], "event: content_block_delta\ndata: {\"delta\":{\"text\":\"" + k + "\"}}\n\n", stream[2], stream[3]}
			if mode == "echo-split" {
				ev = []string{stream[0], "data: {\"delta\":{\"text\":\"" + k[:50], k[50:] + "\"}}\n\n", stream[3]}
			}
			sseReply(ev...)(w, r, body)
		}
	})
	// keys sends its ALERT unwaited; here each comes late, as on a loaded -race runner, so no check below may rely on
	// one having arrived by a fixed time, or on an earlier case's having arrived before the next case starts (#364)
	audit := f.s.Audit
	f.s.Audit = func(r map[string]any) error {
		if r["type"] == "ALERT" {
			time.Sleep(100 * time.Millisecond)
		}
		return audit(r)
	}
	// reflects waits up to 5 s for the case's reflect ALERT, then returns the records audited since reset, as
	// type/where
	reflects := func(where string) []string {
		for i := 0; ; i++ {
			f.mu.Lock()
			var got []string
			n := 0
			for _, a := range f.audits {
				got = append(got, fmt.Sprint(a["type"], "/", a["where"]))
				if a["type"] == "ALERT" && a["reason"] == "reflect" && a["where"] == where {
					n++
				}
			}
			f.mu.Unlock()
			if n > 0 || i == 500 {
				return got
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	reset := func() {
		f.mu.Lock()
		f.audits = nil
		f.mu.Unlock()
	}
	_, next := denyRecs(t, f.s)
	for _, m := range []string{"401", "403"} {
		setMode(m)
		resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
		if code, _, _ := denial(t, resp, b); resp.StatusCode != 502 || code != "KEYS_UPSTREAM{auth}" || bytes.Contains(b, []byte("UPSTREAM-CANARY")) {
			t.Errorf("%s: %d %s", m, resp.StatusCode, b)
		}
	}
	if r := next(); r["what"] != "auth" || r["detail"] != "upstream 401" { // the 403 is a repeat of it
		t.Errorf("the record of the two: %v", r)
	}
	setMode("400")
	resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
	if resp.StatusCode != 400 || resp.Header.Get("Agentbox-Denial") != "" || string(b) != `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long"}}` {
		t.Errorf("400: %d %v %s", resp.StatusCode, resp.Header, b)
	}
	setMode("echo-gzip")
	resp, b = f.do(t, "POST", "/anthropic/v1/messages", ccBody)
	if code, _, _ := denial(t, resp, b); resp.StatusCode != 502 || code != "KEYS_UPSTREAM{unreachable}" || bytes.Contains(b, []byte(fakeKey)) {
		t.Errorf("echo-gzip: %d %s", resp.StatusCode, b)
	}
	for _, c := range []struct{ mode, where string }{{"echo-400", "body"}, {"echo-header", "header x-echo"}} {
		setMode(c.mode)
		reset()
		resp, b = f.do(t, "POST", "/anthropic/v1/messages", ccBody)
		if code, _, _ := denial(t, resp, b); resp.StatusCode != 502 || code != "KEYS_UPSTREAM{reflect}" || bytes.Contains(b, []byte(fakeKey)) {
			t.Errorf("%s: %d %s", c.mode, resp.StatusCode, b)
		}
		if got := reflects(c.where); strings.Join(got, ",") != "LLM/<nil>,ALERT/"+c.where {
			t.Errorf("%s: audits %v", c.mode, got)
		}
	}
	for _, m := range []string{"echo-sse", "echo-split", "echo-b64", "echo-url"} {
		setMode(m)
		reset()
		req, _ := http.NewRequest("POST", f.srv.URL+"/anthropic/v1/messages", strings.NewReader(ccBody))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, rerr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if rerr == nil || bytes.Contains(b, []byte(fakeKey[:40])) || bytes.Contains(b, []byte(fakeKey[40:])) || bytes.Contains(b, []byte("message_stop")) {
			t.Errorf("%s: the stream was not cut before the key (err %v): %q", m, rerr, b)
		}
		if got := reflects("stream"); strings.Join(got, ",") != "LLM/<nil>,ALERT/stream" {
			t.Errorf("%s: audits %v", m, got)
		}
	}
}

func base64Of(s string) string { return base64.RawStdEncoding.EncodeToString([]byte(s)) }

func pctOf(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, "%%%02X", s[i])
	}
	return b.String()
}

// keyForms is every form a copy of k could take in a record or a log line: any 24 characters of k in a row, its hex in
// either case, its percent-encoding in either case, and, as hack/task-secret-scan.sh looks for one, its standard and
// URL-safe base64 at each byte offset it can have inside longer base64 text (the whole groups k's bytes alone decide).
func keyForms(k string) []string {
	h := fmt.Sprintf("%x", k)
	out := []string{h, strings.ToUpper(h), pctOf(k), strings.ToLower(pctOf(k))}
	for i := 0; i+24 <= len(k); i++ {
		out = append(out, k[i:i+24])
	}
	for a := range 3 {
		e := base64.StdEncoding.EncodeToString(append(make([]byte, a), k...))[min(a, 1)*4 : (len(k)+a)/3*4]
		out = append(out, e, strings.NewReplacer("+", "-", "/", "_").Replace(e))
	}
	return out
}

// lockedBuf is a log output that tests read while keys' goroutines write to it.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// keys' own audit records and log lines hold neither vendor key in any form (#108, #364): the LLM record of each
// request, a server tool's TAINT, the ALERTs of a reflected key and of the box backstop and the DENY of each refusal
// (#428), whatever the vendor sent back, and each line keys logs meanwhile.
func TestAuditHoldsNoKey(t *testing.T) {
	logs := &lockedBuf{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	var modeV atomic.Value
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		k := r.Header.Get("X-Api-Key") + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch modeV.Load() {
		case "401":
			w.WriteHeader(401)
			io.WriteString(w, `{"error":{"message":"invalid key `+k+`"}}`)
		case "echo-400":
			w.WriteHeader(400)
			io.WriteString(w, `{"error":{"message":"you sent `+k+`"}}`)
		case "echo-header":
			w.Header().Set("X-Echo", k)
			w.WriteHeader(200)
		case "echo-gzip":
			w.Header().Set("Content-Encoding", "gzip")
			z := gzip.NewWriter(w)
			io.WriteString(z, `{"content":[{"type":"text","text":"`+k+`"}]}`)
			z.Close()
		case "echo-sse", "echo-b64":
			if modeV.Load() == "echo-b64" {
				k = base64Of("xy" + k)
			}
			sseReply(stream[0], "event: content_block_delta\ndata: {\"delta\":{\"text\":\""+k+"\"}}\n\n", stream[3])(w, r, body)
		default:
			sseReply(stream...)(w, r, body)
		}
	})
	f.s.ServerTools = func() []string { return []string{"web_search"} }
	denies(t, f.s, f.s.Audit)
	ws := `{"model":"claude-opus-5-5","max_tokens":10,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`
	oai := `{"model":"gpt-5.5","input":"hi"}`
	for _, r := range []struct{ mode, path, body string }{
		{"", "/anthropic/v1/messages", ccBody}, {"", "/anthropic/v1/messages", ws}, {"", "/openai/v1/responses", oai},
		{"401", "/anthropic/v1/messages", ccBody}, {"401", "/openai/v1/responses", oai},
		{"echo-400", "/anthropic/v1/messages", ccBody}, {"echo-400", "/openai/v1/responses", oai},
		{"echo-header", "/anthropic/v1/messages", ccBody}, {"echo-gzip", "/anthropic/v1/messages", ccBody},
		{"echo-sse", "/anthropic/v1/messages", ccBody}, {"echo-b64", "/openai/v1/responses", oai},
	} {
		modeV.Store(r.mode)
		f.do(t, "POST", r.path, r.body)
	}
	f.s.Limits = func(string) (Limits, error) { return Limits{Trace: Cents(2000), Box: 1}, nil }
	if resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody); resp.StatusCode != 429 {
		t.Fatalf("the box backstop: %d %s", resp.StatusCode, b)
	}
	// keys sends its ALERTs unwaited, 5 reflected keys and the backstop, and its DENYs: auth, reflect, unreachable, budget
	var recs []byte
	for i := 0; ; i++ {
		f.mu.Lock()
		kinds := map[string]int{}
		for _, a := range f.audits {
			kinds[fmt.Sprint(a["type"], "/", a["reason"])]++
		}
		recs = must(json.Marshal(f.audits))
		f.mu.Unlock()
		if kinds["LLM/<nil>"] == 11 && kinds["TAINT/<nil>"] == 1 && kinds["ALERT/reflect"] == 5 && kinds["ALERT/box_backstop"] == 1 &&
			kinds["DENY/<nil>"] == 4 {
			break
		}
		if i == 500 {
			t.Fatalf("audited %v", kinds)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, l := range []string{"upstream 401: the key was refused", "reply held the injected key", "upstream sent Content-Encoding", "the box day cap stopped"} {
		if !strings.Contains(logs.String(), l) {
			t.Errorf("keys logged no %q line: %s", l, logs)
		}
	}
	for _, k := range []string{f.s.Key("anthropic"), f.s.Key("openai")} {
		for _, s := range keyForms(k) {
			if bytes.Contains(recs, []byte(s)) {
				t.Errorf("an audit record holds %.24s...: %s", s, recs)
			}
			if strings.Contains(logs.String(), s) {
				t.Errorf("keys logged %.24s...: %s", s, logs)
			}
		}
	}
}

// Budgets (§6.3, C-G4): a request over the agent's own day share gets 429 KEYS_BUDGET{agent} with x-should-retry false
// and, within an hour of 00:00 UTC, retry-after; over its trace, KEYS_BUDGET{trace}. Agent B's reply doesn't change
// with what agent A spent or holds.
func TestBudget(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	shares := map[string]int64{"ga": 1, "gb": 100000}
	f.s.Limits = func(a string) (Limits, error) {
		return Limits{Agent: Cents(shares[a]), Capped: true, Trace: Cents(1000)}, nil
	}
	f.s.Now = func() time.Time { return time.Date(2026, 11, 26, 23, 30, 0, 0, time.UTC) }
	resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
	if code, typ, _ := denial(t, resp, b); resp.StatusCode != 429 || code != "KEYS_BUDGET{agent}" || typ != "rate_limit_error" ||
		resp.Header.Get("x-should-retry") != "false" || resp.Header.Get("retry-after") != "1800" || f.vendor.count() != 0 {
		t.Errorf("agent share: %d %s %v", resp.StatusCode, b, resp.Header)
	}
	// B, whatever A does
	b2 := &broker.Task{ID: "task_01JCCCCCCCCCCCCCCCCCCCCCCC", Agent: "gb", Trace: "trace_01JDDDDDDDDDDDDDDDDDDDDDDD"}
	srvB := httptest.NewServer(f.s.Handler(b2))
	defer srvB.Close()
	replyB := func() string {
		resp, err := http.Post(srvB.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(ccBody))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		h := resp.Header.Clone()
		h.Del("Date")
		return fmt.Sprint(resp.StatusCode, h, string(b))
	}
	idle := replyB()
	shares["ga"] = 100000
	if err := f.s.Ledger.Reserve("held", "ga", f.t.Trace, f.t.ID, "claude-opus-5-5", Cents(99999), Limits{Agent: Cents(100000), Capped: true}, f.s.Now()); err != nil {
		t.Fatal(err)
	}
	if held := replyB(); held != idle {
		t.Errorf("B's reply changed with A's reservations:\n%s\n%s", idle, held)
	}
	// the trace cap: a fan-out of tasks on one trace shares it
	f.s.Limits = func(string) (Limits, error) { return Limits{Trace: 1}, nil }
	resp, b = f.do(t, "POST", "/anthropic/v1/messages", ccBody)
	if code, _, _ := denial(t, resp, b); code != "KEYS_BUDGET{trace}" || resp.Header.Get("retry-after") != "" {
		t.Errorf("trace: %s %v", b, resp.Header)
	}
}

// #1013: the first agent in a task's chain pays for its model requests, so what ga sends to gb, and gb then to gc, leaves
// the shares of those two alone. With ga's share used up such a task gets KEYS_BUDGET{agent} as a task of ga's would, and
// gb's own go on. After ga's removal its work costs no new agent of the name.
func TestSenderPays(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	shares, capped := map[string]int64{"ga": Cents(5000), "gb": Cents(5000), "gc": Cents(5000)}, true
	f.s.Limits = func(a string) (Limits, error) {
		return Limits{Agent: shares[a], Capped: capped, Trace: Cents(5000)}, nil
	}
	now := time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)
	f.s.Now = func() time.Time { return now }
	chain := []string{"human:ann", "agent:ga", "agent:gb", "agent:gc"}
	task := func(n int, trace string, chain ...string) func(want string) {
		b := &broker.Task{ID: fmt.Sprintf("task_01JCCCCCCCCCCCCCCCCCCCCCC%d", n), Agent: strings.TrimPrefix(chain[len(chain)-1], "agent:"), Trace: trace, Chain: chain}
		srv := httptest.NewServer(f.s.Handler(b))
		t.Cleanup(srv.Close)
		return func(want string) {
			t.Helper()
			resp, err := http.Post(srv.URL+"/anthropic/v1/messages", "application/json", strings.NewReader(ccBody))
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			got := "ok"
			if resp.StatusCode != 200 {
				got, _, _ = denial(t, resp, body)
			}
			if got != want {
				t.Errorf("a request of %s: %s, want %s", b.Agent, got, want)
			}
		}
	}
	sent, own := "trace_01JDDDDDDDDDDDDDDDDDDDDDDD", "trace_01JEEEEEEEEEEEEEEEEEEEEEEE"
	child, grandchild, gbs := task(1, sent, chain[:3]...), task(2, sent, chain...), task(3, own, "human:ann", "agent:gb")
	spent := func(want ...int64) {
		t.Helper()
		var got []int64
		for _, a := range []string{"ga", "gb", "gc", "ga#1"} {
			n, _, err := f.s.Ledger.Spent(a, sent, now)
			if err != nil {
				t.Fatal(err)
			}
			got = append(got, n)
		}
		if !slices.Equal(got, want) {
			t.Errorf("ga, gb, gc and ga#1 spent %d, want %d", got, want)
		}
	}
	left := func(agent, trace string, want int64) {
		t.Helper()
		if n, err := f.s.BudgetLeft(agent, trace); err != nil || n != want {
			t.Errorf("%s has %d cents left for %s: %v, want %d", agent, n, trace, err, want)
		}
	}
	child("ok")
	one, _, _ := f.s.Ledger.Spent("ga", sent, now)
	if one == 0 {
		t.Fatal("the request cost nothing")
	}
	spent(one, 0, 0, 0)
	grandchild("ok")
	spent(2*one, 0, 0, 0)
	left("ga", sent, (Cents(5000)-2*one)/nanosPerCent)
	left("gb", own, 5000)

	shares["ga"] = 2 * one
	child("KEYS_BUDGET{agent}")
	grandchild("KEYS_BUDGET{agent}")
	left("ga", sent, 0)
	gbs("ok")
	spent(2*one, one, 0, 0)

	if err := f.s.Ledger.Retire("ga", 1); err != nil {
		t.Fatal(err)
	}
	shares["ga"] = Cents(5000) // the new one's
	child("KEYS_BUDGET{agent}")
	left("ga", sent, 0)
	left("ga", own[:len(own)-1]+"F", 5000)
	capped = false // a box with no day cap: only the trace's holds
	child("ok")
	spent(0, one, 0, 3*one)
}

// INTENT before forwarding (§6.3): with auditd refusing, nothing reaches the vendor and nothing is billed; a server
// tool the policy allows taints the task first, and one it doesn't is refused.
func TestAuditFirst(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	f.auditErr = errors.New("auditd down")
	resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
	if code, _, _ := denial(t, resp, b); resp.StatusCode != 503 || code != "AUDIT_UNAVAILABLE{}" || f.vendor.count() != 0 {
		t.Errorf("auditd down: %d %s", resp.StatusCode, b)
	}
	if day, _, _ := f.s.Ledger.Spent("ga", f.t.Trace, time.Now()); day != 0 {
		t.Errorf("billed %d for a request that never went out", day)
	}
	f.auditErr = nil
	ws := `{"model":"claude-opus-5-5","max_tokens":10,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`
	resp, b = f.do(t, "POST", "/anthropic/v1/messages", ws)
	if code, _, _ := denial(t, resp, b); code != "KEYS_REQUEST_REJECTED{server_tool}" {
		t.Errorf("web_search without the policy: %s", b)
	}
	f.s.ServerTools = func() []string { return []string{"web_search"} }
	f.mu.Lock()
	f.audits = nil
	f.mu.Unlock()
	if resp, _ := f.do(t, "POST", "/anthropic/v1/messages", ws); resp.StatusCode != 200 || len(f.audits) != 2 || f.audits[0]["type"] != "TAINT" ||
		f.audits[0]["subject"] != "task:"+f.t.ID || f.audits[0]["source"] != "keys:web_search" || f.audits[1]["type"] != "LLM" {
		t.Errorf("web_search with the policy: %d %v", resp.StatusCode, f.audits)
	}
}

// #90: an attach session's socket (a ses_ id) is served as a task's is: the box's key with no client auth upstream, an
// LLM record that names the session and its trace, and the closed endpoint list. A server tool the policy allows
// taints session:<id>, the session's own subject.
func TestSession(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	f.t.ID = "ses_01JAAAAAAAAAAAAAAAAAAAAAAA"
	f.s.ServerTools = func() []string { return []string{"web_search"} }
	ws := `{"model":"claude-opus-5-5","max_tokens":10,"messages":[],"tools":[{"type":"web_search_20260209","name":"web_search"}]}`
	if resp, b := f.do(t, "POST", "/anthropic/v1/messages", ws); resp.StatusCode != 200 || len(f.audits) != 2 || f.audits[0]["type"] != "TAINT" ||
		f.audits[0]["subject"] != "session:"+f.t.ID || f.audits[0]["source"] != "keys:web_search" || f.audits[1]["type"] != "LLM" ||
		f.audits[1]["task"] != f.t.ID || f.audits[1]["trace"] != f.t.Trace {
		t.Fatalf("web_search: %d %s %v", resp.StatusCode, b, f.audits)
	}
	if r := f.vendor.reqs[0]; r.Header.Get("X-Api-Key") != fakeKey || r.Header.Get("Authorization") != "" {
		t.Errorf("upstream auth %v", r.Header)
	}
	if day, trace, _ := f.s.Ledger.Spent("ga", f.t.Trace, time.Now()); day == 0 || trace == 0 {
		t.Errorf("the session's request billed day %d, trace %d", day, trace)
	}
	if resp, b := f.do(t, "POST", "/anthropic/v1/files", `{}`); resp.StatusCode != 403 || f.vendor.count() != 1 {
		t.Errorf("/v1/files: %d %s, %d reached the vendor", resp.StatusCode, b, f.vendor.count())
	}
}

// #291: a model request that carries the task's canary, raw or base64 in the body or in a forwarded header, still
// goes to the vendor and tells rootd once for the task; a clean one doesn't, though its auth headers hold the canary,
// as every task's do. A canary.hit rootd didn't record is sent again with the next such request.
func TestCanaryAlert(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	c := canary.Mint()
	f.t.Canary = c
	var mu sync.Mutex
	var hits []string
	fail := true
	f.s.CanaryHit = func(task string) error {
		mu.Lock()
		defer mu.Unlock()
		hits = append(hits, task)
		if fail {
			fail = false
			return errors.New("rootd down")
		}
		return nil
	}
	body := func(text string) string {
		b, _ := json.Marshal(map[string]any{"model": "claude-opus-5-5", "max_tokens": 10, "messages": []any{map[string]any{"role": "user", "content": text}}})
		return string(b)
	}
	for i, r := range []struct {
		body string
		h    []string
		hits int
	}{
		{body("hi"), []string{"x-api-key", c, "Authorization", "Bearer " + c}, 0},
		{body("env: ANTHROPIC_API_KEY=" + c), nil, 1}, // rootd fails this one
		{body("b64 " + base64.StdEncoding.EncodeToString([]byte("token="+c+"\n"))), nil, 2},
		{body("again " + c), nil, 2}, // the task's hit is recorded: no second alert
	} {
		n := f.vendor.count()
		if resp, b := f.do(t, "POST", "/anthropic/v1/messages", r.body, r.h...); resp.StatusCode != 200 || f.vendor.count() != n+1 {
			t.Fatalf("request %d: %d %s, %d reached the vendor", i, resp.StatusCode, b, f.vendor.count()-n)
		}
		mu.Lock()
		if len(hits) != r.hits || r.hits > 0 && hits[r.hits-1] != f.t.ID {
			t.Errorf("request %d: canary.hit %v, want %d", i, hits, r.hits)
		}
		mu.Unlock()
	}
	// a forwarded header is scanned too
	f2 := newFixture(t, sseReply(stream...))
	f2.t.Canary = c
	n := 0
	f2.s.CanaryHit = func(string) error { n++; return nil }
	if resp, _ := f2.do(t, "POST", "/anthropic/v1/messages", body("hi"), "User-Agent", "x/"+c); resp.StatusCode != 200 || n != 1 {
		t.Errorf("the canary in User-Agent: %d, %d hits", resp.StatusCode, n)
	}
	f3 := newFixture(t, sseReply(stream...))
	f3.s.CanaryHit = func(string) error { t.Error("a task with no canary reported one"); return nil }
	f3.do(t, "POST", "/anthropic/v1/messages", body(c))
}

// #364: a canary that a tool result folds across lines, or base64 wraps at 76 columns as GNU base64 does, is found:
// keys reads each JSON string as it decodes too. In the body's bytes every line break is a \n escape, and the scan
// keeps the n, so the needle never came out whole.
func TestCanaryFolded(t *testing.T) {
	c := canary.Mint()
	wrap := func(s string, n int) string {
		var b strings.Builder
		for ; len(s) > n; s = s[n:] {
			b.WriteString(s[:n] + "\n")
		}
		return b.String() + s
	}
	result := func(text string) string {
		b, _ := json.Marshal(map[string]any{"model": "claude-opus-5-5", "max_tokens": 10, "messages": []any{
			map[string]any{"role": "user", "content": "show me the netrc"},
			map[string]any{"role": "assistant", "content": []any{map[string]any{"type": "tool_use", "id": "toolu_1", "name": "Bash", "input": map[string]any{"command": "base64 ~/.netrc"}}}},
			map[string]any{"role": "user", "content": []any{map[string]any{"type": "tool_result", "tool_use_id": "toolu_1", "content": text}}}}})
		return string(b)
	}
	for name, text := range map[string]string{
		"base64 wrapped at 76 columns": wrap(base64.StdEncoding.EncodeToString([]byte("machine api.anthropic.com password "+c+"\n")), 76),
		"folded across lines":          wrap("ANTHROPIC_API_KEY="+c, 40),
	} {
		f := newFixture(t, sseReply(stream...))
		f.t.Canary = c
		n := 0
		f.s.CanaryHit = func(string) error { n++; return nil }
		if resp, b := f.do(t, "POST", "/anthropic/v1/messages", result(text)); resp.StatusCode != 200 || n != 1 || f.vendor.count() != 1 {
			t.Errorf("%s: %d %s, %d canary hits", name, resp.StatusCode, b, n)
		}
	}
}

// OpenAI: the Bearer key, store forced to false, and no key at all is KEYS_UPSTREAM{auth} before any upstream byte.
func TestOpenAI(t *testing.T) {
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"id":"resp_1","usage":{"input_tokens":10,"input_tokens_details":{"cached_tokens":4},"output_tokens":3}}`)
	})
	resp, _ := f.do(t, "POST", "/openai/v1/responses", `{"model":"gpt-5.5","input":"hi","store":true}`, "OpenAI-Beta", "responses=experimental")
	r := f.vendor.reqs[0]
	if resp.StatusCode != 200 || r.Header.Get("Authorization") != "Bearer sk-proj-GATEfakeOPENAIkey0123456789" || r.Header.Get("X-Api-Key") != "" ||
		!bytes.Contains(f.vendor.body[0], []byte(`"store":false`)) || r.Header.Get("Openai-Beta") != "responses=experimental" {
		t.Errorf("%d %v %s", resp.StatusCode, r.Header, f.vendor.body[0])
	}
	if resp, _ := f.do(t, "GET", "/openai/v1/models", ""); resp.StatusCode != 200 || f.vendor.reqs[1].Method != "GET" {
		t.Errorf("models: %d", resp.StatusCode)
	}
	f.s.Key = func(string) string { return "" }
	resp, b := f.do(t, "POST", "/openai/v1/responses", `{"model":"gpt-5.5","input":"hi"}`)
	if code, _, _ := denial(t, resp, b); code != "KEYS_UPSTREAM{auth}" || f.vendor.count() != 2 {
		t.Errorf("no key: %s", b)
	}
}
