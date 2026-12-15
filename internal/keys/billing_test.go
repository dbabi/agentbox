package keys

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"agentbox/internal/dial"
)

// booked is the ledger's one row: what keys reserved for the request and what it settled at.
func booked(t *testing.T, l *Ledger) (reserved, spent int64) {
	t.Helper()
	var s *int64
	if err := l.db.QueryRow(`SELECT reserved, spent FROM spend`).Scan(&reserved, &s); err != nil {
		t.Fatal(err)
	}
	if s == nil {
		t.Fatal("the request never settled")
	}
	return reserved, *s
}

// jsonReply answers with one JSON body.
func jsonReply(body string) func(http.ResponseWriter, *http.Request, []byte) {
	return func(w http.ResponseWriter, _ *http.Request, _ []byte) {
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, body)
	}
}

// The price table (#364, #391): each model's rates in nanodollars a token ($1 per million tokens is 1000), as the
// vendors' pricing pages gave them on 2026-11-30 (platform.claude.com/docs/en/about-claude/pricing; the standard tier at
// developers.openai.com/api/docs/pricing and its prompt caching guide): input, output, a cache read, and a cache write
// at the shorter and the longer lifetime. Anthropic's are 5 min and 1 h; OpenAI's are 30 min and 12 h, and before
// GPT-5.6 a write costs plain input. Every model keys allows has a row.
func TestPrices(t *testing.T) {
	type rates struct{ in, out, read, write, writeLong int64 }
	want := map[string]map[string]rates{
		"anthropic": {
			"claude-fable-5-2":  {8000, 40000, 200, 10000, 16000},
			"claude-mythos-5-2": {8000, 40000, 200, 10000, 16000},
			"claude-fable-5-1":  {10000, 50000, 250, 12500, 20000},
			"claude-mythos-5-1": {10000, 50000, 250, 12500, 20000},
			"claude-fable-5":    {10000, 50000, 1000, 12500, 20000},
			"claude-opus-5-5":   {4000, 20000, 200, 5000, 8000},
			"claude-opus-5":     {5000, 25000, 500, 6250, 10000},
			"claude-opus-4-8":   {5000, 25000, 500, 6250, 10000},
			"claude-opus-4-7":   {5000, 25000, 500, 6250, 10000},
			"claude-opus-4-6":   {5000, 25000, 500, 6250, 10000},
			"claude-sonnet-5-5": {2000, 10000, 100, 2500, 4000},
			"claude-sonnet-5":   {2000, 10000, 200, 2500, 4000},
			"claude-sonnet-4-6": {3000, 15000, 300, 3750, 6000},
			"claude-haiku-5-5":  {100, 500, 10, 125, 200},
			"claude-haiku-4-5":  {1000, 5000, 100, 1250, 2000},
		},
		"openai": {
			"gpt-6.2-astra": {8000, 40000, 400, 10000, 20000},
			"gpt-6.2-sol":   {2000, 10000, 100, 2500, 5000},
			"gpt-6-astra":   {10000, 50000, 1000, 12500, 25000},
			"gpt-6.1-sol":   {2000, 10000, 100, 2500, 5000},
			"gpt-6.1-terra": {1000, 5000, 50, 1250, 2500},
			"gpt-6-luna":    {100, 500, 10, 125, 250},
			"gpt-6-sol":     {2000, 10000, 200, 2500, 5000},
			"gpt-5.6-sol":   {4000, 20000, 400, 5000, 10000},
			"gpt-5.6-terra": {2000, 12000, 200, 2500, 5000},
			"gpt-5.6-luna":  {200, 1200, 20, 250, 500},
			"gpt-5.5":       {5000, 30000, 500, 5000, 5000},
			"gpt-5.4":       {2500, 15000, 250, 2500, 2500},
			"gpt-5.4-mini":  {750, 4500, 75, 750, 750},
			"gpt-5.4-nano":  {200, 1250, 20, 200, 200},
			"gpt-5.3-codex": {1750, 14000, 175, 1750, 1750},
			"gpt-5.2":       {1750, 14000, 175, 1750, 1750},
			"gpt-5.1":       {1250, 10000, 125, 1250, 1250},
			"gpt-5":         {1250, 10000, 125, 1250, 1250},
			"gpt-5-mini":    {250, 2000, 25, 250, 250},
			"gpt-5-nano":    {50, 400, 5, 50, 50},
		},
	}
	// one written token at each lifetime, as each vendor reports it
	writes := map[string][2]string{
		"anthropic": {`{"usage":{"cache_creation_input_tokens":1,"cache_creation":{"ephemeral_5m_input_tokens":1,"ephemeral_1h_input_tokens":0}}}`,
			`{"usage":{"cache_creation_input_tokens":1,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":1}}}`},
		"openai": {`{"usage":{"input_tokens":1,"input_tokens_details":{"cached_tokens":0,"cache_write_tokens":1,"cache_write_tokens_details":{"ttl_30m_tokens":1,"ttl_12h_tokens":0}}}}`,
			`{"usage":{"input_tokens":1,"input_tokens_details":{"cached_tokens":0,"cache_write_tokens":1,"cache_write_tokens_details":{"ttl_30m_tokens":0,"ttl_12h_tokens":1}}}}`},
	}
	for vendor, ms := range models {
		w5, _ := fromJSON(vendor, []byte(writes[vendor][0]))
		w1, _ := fromJSON(vendor, []byte(writes[vendor][1]))
		for m, p := range ms {
			w, ok := want[vendor][m]
			if !ok {
				t.Errorf("%s %s: no pinned price", vendor, m)
				continue
			}
			if got := (rates{p.cost(usage{in: 1}), p.cost(usage{out: 1}), p.cost(usage{cacheRead: 1}), p.cost(w5), p.cost(w1)}); got != w {
				t.Errorf("%s: %+v nanodollars a token, want %+v", m, got, w)
			}
		}
	}
	for vendor, ms := range want {
		for m := range ms {
			if _, ok := models[vendor][m]; !ok {
				t.Errorf("%s %s is pinned but not allowed", vendor, m)
			}
		}
	}
	// Claude Haiku 5.5 bills a prompt over 100,000 tokens, cache reads and writes included, at its higher rates
	h := models["anthropic"]["claude-haiku-5-5"]
	for _, c := range []struct {
		u    usage
		want int64
	}{
		{usage{in: 100_000, out: 1}, 100_000*100 + 500},
		{usage{in: 100_001, out: 1}, 100_001*500 + 2500},
		{usage{in: 60_000, cacheRead: 40_001}, 60_000*500 + 40_001*50},
	} {
		if got := h.cost(c.u); got != c.want {
			t.Errorf("haiku-5-5 %+v: %d, want %d", c.u, got, c.want)
		}
	}
	long, _ := fromJSON("anthropic", []byte(`{"usage":{"input_tokens":1,"cache_creation_input_tokens":100000,"cache_creation":{"ephemeral_5m_input_tokens":0,"ephemeral_1h_input_tokens":100000}}}`))
	if got, want := h.cost(long), int64(500+100_000*1000); got != want {
		t.Errorf("haiku-5-5 over 100,000 tokens with a 1 h write: %d, want %d", got, want)
	}
}

// OpenAI bills cache writes from GPT-5.6 on (#391): its input counts them, and keys bills them at 1.25x for 30 min and
// 2.5x for 12 h, the cached tokens at the cached rate and only the rest at the plain one.
func TestOpenAICacheWrites(t *testing.T) {
	// gpt-6.2-sol: input 2000, cached 100, a 30 min write 2500, a 12 h write 5000, output 10000
	for _, c := range []struct {
		path, body, reply string
		want              int64
	}{
		{"/openai/v1/responses", `{"model":"gpt-6.2-sol","store":false,"input":"hi"}`,
			`{"usage":{"input_tokens":12000,"input_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000,"cache_write_tokens_details":{"ttl_30m_tokens":3000,"ttl_12h_tokens":4000}},"output_tokens":10}}`,
			1000*2000 + 4000*100 + 3000*2500 + 4000*5000 + 10*10000},
		{"/openai/v1/chat/completions", `{"model":"gpt-6.2-sol","store":false,"messages":[{"role":"user","content":"hi"}]}`,
			`{"usage":{"prompt_tokens":12000,"prompt_tokens_details":{"cached_tokens":4000,"cache_write_tokens":7000},"completion_tokens":10}}`,
			1000*2000 + 4000*100 + 7000*2500 + 10*10000},
	} {
		f := newFixture(t, jsonReply(c.reply))
		if resp, b := f.do(t, "POST", c.path, c.body); resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", c.path, resp.StatusCode, b)
		}
		if _, spent := booked(t, f.s.Ledger); spent != c.want {
			t.Errorf("%s: billed %d nanodollars, want %d", c.path, spent, c.want)
		}
	}
}

// A streamed reply's cache writes (#364): message_start splits them by lifetime, and message_delta repeats only their
// total, so a 1 h write bills once, at 2x. A total that grew during the stream adds 5 min writes, which is what a
// server tool's result writes.
func TestStreamCacheWrites(t *testing.T) {
	start := func(total, h1 int64) string {
		return fmt.Sprintf("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":10,"+
			"\"cache_creation_input_tokens\":%d,\"cache_read_input_tokens\":0,\"cache_creation\":{\"ephemeral_5m_input_tokens\":%d,"+
			"\"ephemeral_1h_input_tokens\":%d},\"output_tokens\":1}}}\n\n", total, total-h1, h1)
	}
	delta := func(total int64) string {
		return fmt.Sprintf("event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},"+
			"\"usage\":{\"input_tokens\":10,\"cache_creation_input_tokens\":%d,\"cache_read_input_tokens\":0,\"output_tokens\":20}}\n\n", total)
	}
	// claude-opus-5-5: input 4000, a 5 min write 5000, a 1 h write 8000, output 20000
	for _, c := range []struct {
		name   string
		events []string
		want   int64
	}{
		{"1 h writes", []string{start(100000, 100000), delta(100000)}, 10*4000 + 100000*8000 + 20*20000},
		{"1 h writes, then a 5 min write", []string{start(100000, 100000), delta(100500)}, 10*4000 + 100000*8000 + 500*5000 + 20*20000},
		{"both lifetimes", []string{start(3000, 1000), delta(3000)}, 10*4000 + 2000*5000 + 1000*8000 + 20*20000},
		{"5 min writes", []string{start(1000, 0), delta(1000)}, 10*4000 + 1000*5000 + 20*20000},
	} {
		f := newFixture(t, sseReply(append(c.events, stream[3])...))
		if resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody); resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", c.name, resp.StatusCode, b)
		}
		if _, spent := booked(t, f.s.Ledger); spent != c.want {
			t.Errorf("%s: billed %d nanodollars, want %d", c.name, spent, c.want)
		}
	}
}

// A reservation prices its input estimate, a token per 3 bytes of body, at the costliest rate an input token can
// bill at (#364): a 1 h cache write (2x) on Anthropic, a 12 h one (2.5x) on OpenAI from GPT-5.6 on, and plain input
// before that. A cache pre-warm (max_tokens 0) reserves nothing else.
func TestReservationInput(t *testing.T) {
	text := strings.Repeat("x", 30000)
	for _, c := range []struct {
		path, body string
		rate       int64 // the input estimate's rate
		out        int64 // the output reservation
	}{
		{"/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":0,"cache_control":{"type":"ephemeral","ttl":"1h"},"messages":[{"role":"user","content":"` + text + `"}]}`,
			4000 * 2, 0},
		{"/anthropic/v1/messages", `{"model":"claude-haiku-4-5","max_tokens":10,"messages":[{"role":"user","content":"` + text + `"}]}`,
			1000 * 2, 10 * 5000},
		{"/openai/v1/responses", `{"model":"gpt-6.2-sol","max_output_tokens":16,"store":false,"input":"` + text + `"}`, 2000 * 10 / 4, 16 * 10000},
		{"/openai/v1/responses", `{"model":"gpt-5.5","max_output_tokens":16,"store":false,"input":"` + text + `"}`, 5000, 16 * 30000},
	} {
		f := newFixture(t, jsonReply(`{"usage":{"input_tokens":1,"output_tokens":1}}`))
		if resp, b := f.do(t, "POST", c.path, c.body); resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", c.body[:40], resp.StatusCode, b)
		}
		if reserved, _ := booked(t, f.s.Ledger); reserved != int64(len(c.body))/3*c.rate+c.out {
			t.Errorf("%s: reserved %d nanodollars, want %d", c.body[:40], reserved, int64(len(c.body))/3*c.rate+c.out)
		}
	}
}

// Web searches cost $10 per 1,000 on both vendors (#364): keys bills each one the reply counts (Anthropic's
// server_tool_use, OpenAI's web_search_call items but those that open a page or find in one), and reserves the
// searches the request allows: a tool's max_uses, OpenAI's max_tool_calls, or 10 when it sets none.
func TestWebSearchFees(t *testing.T) {
	const fee = 10_000_000
	tool := func(extra string) string {
		return `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"web_search_20260209","name":"web_search"` + extra + `}]}`
	}
	opus := models["anthropic"]["claude-opus-5-5"]
	sol := models["openai"]["gpt-6.2-sol"]
	for _, c := range []struct {
		name, path, body, reply string
		reserve, spend          int64 // what the searches add to the reservation and to the bill
	}{
		{"anthropic, max_uses 5, 3 searches", "/anthropic/v1/messages", tool(`,"max_uses":5`),
			`{"usage":{"input_tokens":10,"output_tokens":5,"server_tool_use":{"web_search_requests":3}}}`, 5 * fee, 3 * fee},
		{"anthropic, no max_uses", "/anthropic/v1/messages", tool(""),
			`{"usage":{"input_tokens":10,"output_tokens":5,"server_tool_use":{"web_search_requests":12}}}`, 10 * fee, 12 * fee},
		{"anthropic, max_uses 0", "/anthropic/v1/messages", tool(`,"max_uses":0`),
			`{"usage":{"input_tokens":10,"output_tokens":5,"server_tool_use":{"web_search_requests":0}}}`, 0, 0},
		{"openai, max_tool_calls 4, 2 searches", "/openai/v1/responses", `{"model":"gpt-6.2-sol","max_output_tokens":100,"store":false,"max_tool_calls":4,"input":"hi","tools":[{"type":"web_search"}]}`,
			`{"output":[{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search"}},{"type":"web_search_call","id":"ws_2","status":"completed",` +
				`"action":{"type":"open_page"}},{"type":"web_search_call","id":"ws_3","status":"completed"},{"type":"web_search_call","id":"ws_4","status":"completed",` +
				`"action":{"type":"find_in_page"}},{"type":"message","role":"assistant","content":[]}],"usage":{"input_tokens":10,"output_tokens":5}}`,
			4 * fee, 2 * fee},
		{"openai, no max_tool_calls", "/openai/v1/responses", `{"model":"gpt-6.2-sol","max_output_tokens":100,"store":false,"input":"hi","tools":[{"type":"web_search"}]}`,
			`{"output":[{"type":"web_search_call","id":"ws_1","status":"completed"}],"usage":{"input_tokens":10,"output_tokens":5}}`, 10 * fee, fee},
	} {
		f := newFixture(t, jsonReply(c.reply))
		f.s.ServerTools = func() []string { return []string{"web_search"} }
		if resp, b := f.do(t, "POST", c.path, c.body); resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", c.name, resp.StatusCode, b)
		}
		p, est := opus, int64(len(c.body))/3*opus.in*2+100*opus.out
		if strings.HasPrefix(c.path, "/openai") {
			p, est = sol, int64(len(c.body))/3*sol.in*10/4+100*sol.out
		}
		reserved, spent := booked(t, f.s.Ledger)
		if reserved != est+c.reserve || spent != p.cost(usage{in: 10, out: 5})+c.spend {
			t.Errorf("%s: reserved %d, billed %d; want %d and %d", c.name, reserved, spent, est+c.reserve, p.cost(usage{in: 10, out: 5})+c.spend)
		}
	}
	// a stream's searches: OpenAI lists them in response.completed
	f := newFixture(t, sseReply("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"web_search_call\"},{\"type\":\"web_search_call\"}],\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n\n"))
	f.s.ServerTools = func() []string { return []string{"web_search"} }
	f.do(t, "POST", "/openai/v1/responses", `{"model":"gpt-6.2-sol","stream":true,"store":false,"input":"hi","tools":[{"type":"web_search"}]}`)
	if _, spent := booked(t, f.s.Ledger); spent != sol.cost(usage{in: 10, out: 5})+2*fee {
		t.Errorf("a streamed OpenAI reply with 2 searches billed %d", spent)
	}
	// a max_uses past any budget is refused by the budget, before any request leaves: the reservation can't wrap
	f = newFixture(t, jsonReply(`{"usage":{"input_tokens":1,"output_tokens":1}}`))
	f.s.ServerTools = func() []string { return []string{"web_search"} }
	resp, b := f.do(t, "POST", "/anthropic/v1/messages", tool(`,"max_uses":9223372036854775807`))
	if code, _, _ := denial(t, resp, b); resp.StatusCode != 429 || code != "KEYS_BUDGET{trace}" || f.vendor.count() != 0 {
		t.Errorf("max_uses 2^63-1: %d %s, %d upstream requests", resp.StatusCode, b, f.vendor.count())
	}
}

// #392: each server-tool family keys passes settles through the ledger as the vendor bills it. A web search costs $10
// per 1,000 and an OpenAI file search $2.50 per 1,000 calls; a web fetch, tool search, MCP and computer use cost their
// tokens only, and so does code execution in a request that has a web tool of 20260209 or later. A family keys can't
// bill is refused before anything leaves, even when the policy names it, and books nothing.
func TestServerToolFees(t *testing.T) {
	const search, file = 10_000_000, 2_500_000
	policy := func() []string {
		return []string{"web_search", "web_fetch", "code_execution", "tool_search", "mcp", "file_search", "computer_use", "code_interpreter",
			"image_generation", "advisor"}
	}
	opus, sol := models["anthropic"]["claude-opus-5-5"], models["openai"]["gpt-6.2-sol"]
	for _, c := range []struct {
		name, path, body, reply string
		reserve, spend          int64 // what the tools add to the reservation and to the bill
	}{
		{"web search, web fetch and code execution", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"hi"}],` +
			`"tools":[{"type":"web_search_20260209","name":"web_search","max_uses":2},{"type":"web_fetch_20260209","name":"web_fetch"},{"type":"code_execution_20260120","name":"code_execution"}]}`,
			`{"usage":{"input_tokens":10,"output_tokens":5,"server_tool_use":{"web_search_requests":2,"web_fetch_requests":1,"code_execution_requests":3}}}`, 2 * search, 2 * search},
		{"tool search and MCP", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"hi"}],` +
			`"tools":[{"type":"tool_search_tool_regex_20251119","name":"tool_search_tool_regex"},{"type":"mcp_toolset","mcp_server_name":"docs"}]}`,
			`{"usage":{"input_tokens":10,"output_tokens":5}}`, 0, 0},
		{"computer use and MCP", "/openai/v1/responses", `{"model":"gpt-6.2-sol","max_output_tokens":100,"store":false,"input":"hi",` +
			`"tools":[{"type":"computer_use_preview","display_width":1024,"display_height":768,"environment":"browser"},{"type":"mcp","server_label":"docs","connector_id":"connector_sharepoint"}]}`,
			`{"output":[{"type":"computer_call","id":"cu_1","call_id":"call_1","action":{"type":"screenshot"},"status":"completed"},` +
				`{"type":"mcp_call","id":"mcp_1","server_label":"docs","name":"search","arguments":"{}","output":"ok"}],"usage":{"input_tokens":10,"output_tokens":5}}`, 0, 0},
		{"a file search, no max_tool_calls", "/openai/v1/responses", `{"model":"gpt-6.2-sol","max_output_tokens":100,"store":false,"input":"hi",` +
			`"tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]}`,
			`{"output":[{"type":"file_search_call","id":"fs_1","status":"completed","queries":["a"]},{"type":"file_search_call","id":"fs_2","status":"completed","queries":["b","c"]},` +
				`{"type":"message","role":"assistant","content":[]}],"usage":{"input_tokens":10,"output_tokens":5}}`, 10 * file, 2 * file},
		{"a file search and a web search, max_tool_calls 4", "/openai/v1/responses", `{"model":"gpt-6.2-sol","max_output_tokens":100,"store":false,"max_tool_calls":4,"input":"hi",` +
			`"tools":[{"type":"file_search","vector_store_ids":["vs_1"]},{"type":"web_search"}]}`,
			`{"output":[{"type":"file_search_call","id":"fs_1","status":"completed"},{"type":"web_search_call","id":"ws_1","status":"completed","action":{"type":"search"}},` +
				`{"type":"file_search_call","id":"fs_2","status":"completed"}],"usage":{"input_tokens":10,"output_tokens":5}}`, 4*search + 4*file, search + 2*file},
	} {
		f := newFixture(t, jsonReply(c.reply))
		f.s.ServerTools = policy
		if resp, b := f.do(t, "POST", c.path, c.body); resp.StatusCode != 200 {
			t.Fatalf("%s: %d %s", c.name, resp.StatusCode, b)
		}
		p, est := opus, int64(len(c.body))/3*opus.in*2+100*opus.out
		if strings.HasPrefix(c.path, "/openai") {
			p, est = sol, int64(len(c.body))/3*sol.in*10/4+100*sol.out
		}
		reserved, spent := booked(t, f.s.Ledger)
		if reserved != est+c.reserve || spent != p.cost(usage{in: 10, out: 5})+c.spend {
			t.Errorf("%s: reserved %d, billed %d; want %d and %d", c.name, reserved, spent, est+c.reserve, p.cost(usage{in: 10, out: 5})+c.spend)
		}
	}
	// a stream's file searches: OpenAI lists them in response.completed
	f := newFixture(t, sseReply("event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output\":[{\"type\":\"file_search_call\"},{\"type\":\"file_search_call\"},{\"type\":\"file_search_call\"}],\"usage\":{\"input_tokens\":10,\"output_tokens\":5}}}\n\n"))
	f.s.ServerTools = policy
	f.do(t, "POST", "/openai/v1/responses", `{"model":"gpt-6.2-sol","stream":true,"store":false,"input":"hi","tools":[{"type":"file_search","vector_store_ids":["vs_1"]}]}`)
	if _, spent := booked(t, f.s.Ledger); spent != sol.cost(usage{in: 10, out: 5})+3*file {
		t.Errorf("a streamed OpenAI reply with 3 file searches billed %d", spent)
	}
	for _, c := range []struct{ name, path, body string }{
		{"code execution with no web tool of 20260209 or later", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"hi"}],` +
			`"tools":[{"type":"code_execution_20260120","name":"code_execution"},{"type":"web_search_20250305","name":"web_search"}]}`},
		{"the advisor", "/anthropic/v1/messages", `{"model":"claude-opus-5-5","max_tokens":100,"messages":[{"role":"user","content":"hi"}],` +
			`"tools":[{"type":"advisor_20260301","name":"advisor","model":"claude-opus-5-5"}]}`},
		{"OpenAI's code interpreter", "/openai/v1/responses", `{"model":"gpt-6.2-sol","store":false,"input":"hi","tools":[{"type":"code_interpreter","container":{"type":"auto","memory_limit":"64g"}}]}`},
		{"image generation", "/openai/v1/responses", `{"model":"gpt-6.2-sol","store":false,"input":"hi","tools":[{"type":"image_generation"}]}`},
	} {
		f := newFixture(t, jsonReply(`{"usage":{"input_tokens":1,"output_tokens":1}}`))
		f.s.ServerTools = policy
		resp, b := f.do(t, "POST", c.path, c.body)
		var rows int
		if err := f.s.Ledger.db.QueryRow(`SELECT COUNT(*) FROM spend`).Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if code, _, _ := denial(t, resp, b); resp.StatusCode != 403 || code != "KEYS_REQUEST_REJECTED{server_tool}" || f.vendor.count() != 0 || rows != 0 {
			t.Errorf("%s, the policy naming it: %d %s, %d upstream requests, %d ledger rows", c.name, resp.StatusCode, b, f.vendor.count(), rows)
		}
	}
}

// A Chat Completions stream carries usage only when the client asks for it (#364): keys asks, settles from it, and
// drops the usage chunk the client did not ask for. A client that asked gets it as the vendor sent it.
func TestChatStreamUsage(t *testing.T) {
	const usageChunk = `data: {"id":"c","object":"chat.completion.chunk","choices":[],"usage":{"prompt_tokens":9,"completion_tokens":2}}` + "\n\n"
	vendor := func(w http.ResponseWriter, _ *http.Request, body []byte) {
		var req struct {
			StreamOptions struct {
				IncludeUsage bool `json:"include_usage"`
			} `json:"stream_options"`
		}
		json.Unmarshal(body, &req)
		u := ""
		if req.StreamOptions.IncludeUsage {
			u = `,"usage":null`
		}
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(200)
		io.WriteString(w, `data: {"id":"c","object":"chat.completion.chunk","choices":[{"index":0,"delta":{"content":"hi"}}]`+u+"}\n\n")
		w.(http.Flusher).Flush()
		if req.StreamOptions.IncludeUsage {
			io.WriteString(w, usageChunk)
		}
		io.WriteString(w, "data: [DONE]\n\n")
	}
	p := models["openai"]["gpt-5.4"]
	for _, c := range []struct {
		name, options string
		asked         bool
	}{
		{"no stream_options", "", false},
		{"include_usage false", `"stream_options":{"include_usage":false,"include_obfuscation":false},`, false},
		{"include_usage true", `"stream_options":{"include_usage":true},`, true},
	} {
		f := newFixture(t, vendor)
		resp, b := f.do(t, "POST", "/openai/v1/chat/completions", `{"model":"gpt-5.4","stream":true,`+c.options+`"messages":[{"role":"user","content":"hi"}]}`)
		var sent struct {
			StreamOptions map[string]any `json:"stream_options"`
		}
		json.Unmarshal(f.vendor.body[0], &sent)
		if resp.StatusCode != 200 || sent.StreamOptions["include_usage"] != true || strings.Contains(string(b), `"choices":[]`) != c.asked ||
			!strings.Contains(string(b), `"content":"hi"`) || !strings.HasSuffix(string(b), "data: [DONE]\n\n") {
			t.Errorf("%s: %d, sent %s, the client got %q", c.name, resp.StatusCode, f.vendor.body[0], b)
		}
		if c.options != "" && !c.asked && sent.StreamOptions["include_obfuscation"] != false {
			t.Errorf("%s: the client's other stream options are gone: %s", c.name, f.vendor.body[0])
		}
		if _, spent := booked(t, f.s.Ledger); spent != p.cost(usage{in: 9, out: 2}) {
			t.Errorf("%s: billed %d nanodollars, want %d from usage", c.name, spent, p.cost(usage{in: 9, out: 2}))
		}
	}
	// a non-streamed request is sent as it came: stream_options goes with stream only
	f := newFixture(t, jsonReply(`{"usage":{"prompt_tokens":9,"completion_tokens":2}}`))
	f.do(t, "POST", "/openai/v1/chat/completions", `{"model":"gpt-5.4","store":false,"messages":[{"role":"user","content":"hi"}]}`)
	if string(f.vendor.body[0]) != `{"model":"gpt-5.4","store":false,"messages":[{"role":"user","content":"hi"}]}` {
		t.Errorf("a non-streamed request went out as %s", f.vendor.body[0])
	}
}

// usageChunks drops the usage-only chunk and the blank line that ends its event, however the stream is split; a line
// past 64 KiB passes as it comes, and a stream cut inside a line passes what came of it.
func TestUsageChunks(t *testing.T) {
	content := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n"
	usage := "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":9,\"completion_tokens\":2}}\r\n\r\n"
	long := "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"" + strings.Repeat("x", 70<<10) + "\"}}],\"usage\":null}\n\n"
	done := "data: [DONE]\n\n"
	in := content + usage + long + done
	for _, step := range []int{1, 7, 4096, len(in)} {
		c := &usageChunks{}
		var out []byte
		for i := 0; i < len(in); i += step {
			out = append(out, c.feed([]byte(in[i:min(i+step, len(in))]))...)
		}
		if out = append(out, c.rest()...); string(out) != content+long+done {
			t.Errorf("fed %d bytes at a time: got %d bytes, want %d", step, len(out), len(content+long+done))
		}
	}
	c := &usageChunks{}
	if out := append(c.feed([]byte(content+"data: {\"choi")), c.rest()...); string(out) != content+"data: {\"choi" {
		t.Errorf("a cut stream: %q", out)
	}
}

// failTransport fails every request with err, as a dial that reached no vendor does.
type failTransport struct{ err error }

func (f failTransport) RoundTrip(*http.Request) (*http.Response, error) { return nil, f.err }

// A request that never left the box costs nothing (#364): rootd refused or could not resolve the name, or no address
// answered. Nor does one whose TLS handshake failed (#407): the connection was up, but the transport writes a request
// only after the handshake, and it sends no early data. A request that may have reached the vendor keeps its
// reservation.
func TestUnsentRequestFree(t *testing.T) {
	vendor := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("a request reached the vendor past a failed handshake")
	}))
	vendor.Config.ErrorLog = log.New(io.Discard, "", 0) // its side of each failed handshake
	vendor.StartTLS()
	defer vendor.Close()
	roots := x509.NewCertPool()
	roots.AddCert(vendor.Certificate()) // it names example.com and 127.0.0.1
	// box is the transport keys dials with on the box (dial.Dialer.Transport), with c for its certificate check
	box := func(c *tls.Config) http.RoundTripper {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.TLSClientConfig = c
		return tr
	}
	for _, c := range []struct {
		name, upstream string
		tr             http.RoundTripper
	}{
		{"rootd unreachable", "", dial.Dialer{Sock: filepath.Join(t.TempDir(), "none.sock")}.Transport()},
		{"no address answered", "", failTransport{&dial.Error{What: dial.Refused, Err: syscall.ECONNREFUSED}}},
		{"a certificate for another host", vendor.URL, box(&tls.Config{RootCAs: roots, ServerName: "api.anthropic.com"})},
		{"a certificate that no trusted root signed", vendor.URL, box(nil)},
	} {
		f := newFixture(t, sseReply(stream...))
		f.s.Transport = c.tr
		if c.upstream != "" {
			f.s.Upstream["anthropic"] = c.upstream
		}
		resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
		if code, _, _ := denial(t, resp, b); resp.StatusCode != 502 || code != "KEYS_UPSTREAM{unreachable}" {
			t.Errorf("%s: %d %s", c.name, resp.StatusCode, b)
		}
		if _, spent := booked(t, f.s.Ledger); spent != 0 {
			t.Errorf("%s: billed %d nanodollars for a request that never left", c.name, spent)
		}
	}
	// the vendor took the request and hung up before it answered: it may bill, so the reservation stands
	f := newFixture(t, func(w http.ResponseWriter, _ *http.Request, _ []byte) { panic(http.ErrAbortHandler) })
	resp, b := f.do(t, "POST", "/anthropic/v1/messages", ccBody)
	if code, _, _ := denial(t, resp, b); resp.StatusCode != 502 || code != "KEYS_UPSTREAM{unreachable}" {
		t.Errorf("a vendor that hung up: %d %s", resp.StatusCode, b)
	}
	if reserved, spent := booked(t, f.s.Ledger); spent != reserved || reserved == 0 {
		t.Errorf("a vendor that hung up: billed %d of %d", spent, reserved)
	}
	// so does one over HTTP/2, as the vendors speak it, that read the request and reset its stream
	h2 := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			t.Errorf("the request came over %s", r.Proto)
		}
		io.Copy(io.Discard, r.Body)
		panic(http.ErrAbortHandler)
	}))
	h2.EnableHTTP2 = true
	h2.StartTLS()
	defer h2.Close()
	f = newFixture(t, nil)
	f.s.Transport, f.s.Upstream["anthropic"] = h2.Client().Transport, h2.URL
	resp, b = f.do(t, "POST", "/anthropic/v1/messages", ccBody)
	if code, _, _ := denial(t, resp, b); resp.StatusCode != 502 || code != "KEYS_UPSTREAM{unreachable}" {
		t.Errorf("an HTTP/2 vendor that reset the stream: %d %s", resp.StatusCode, b)
	}
	if reserved, spent := booked(t, f.s.Ledger); spent != reserved || reserved == 0 {
		t.Errorf("an HTTP/2 vendor that reset the stream: billed %d of %d", spent, reserved)
	}
}
