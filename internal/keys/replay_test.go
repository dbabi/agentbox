package keys

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The replay corpus (#18): the requests the pinned Claude Code, Codex and opencode sent in hack/keys-gate.sh, through the
// in-task forwarder to keys and on to the vendors' stand-in, which keeps each body. -record turns that file into
// testdata/replay: the shape of each request with its text replaced (every string but the closed-vocabulary ones the
// schema reads), so the corpus holds no prompt, tool description or system text. TestReplay checks that keys passes
// every one; TestReplayPins ties the corpus to the CLI versions the gates pin, so a version bump fails here until the
// keys gate runs again with the new CLI and the corpus is recorded anew.
var record = flag.String("record", "", "hack/keys-gate.sh's .vm/keysgate/requests.jsonl: write testdata/replay from it")

type replayed struct {
	CLI   string          `json:"cli"`
	Path  string          `json:"path"`
	Query string          `json:"query"`
	Beta  []string        `json:"beta"`
	Body  json.RawMessage `json:"body"`
	// Compaction is the stand-in's tag for Codex's local compaction (#295): "request" for the compaction request,
	// "after" for a request that holds the summary. The scrub removes the text that says so.
	Compaction string `json:"compaction,omitempty"`
	// MCP is its tag for the agentbox tool turn (#101): "offered" for a request that lists agentbox mcp's tools (or,
	// for Codex, its deferred namespace), "result" for one that carries ask.status's view back.
	MCP string `json:"mcp,omitempty"`
}

// keep are the keys whose string values the schema reads; every other string becomes "x".
var keep = []string{"type", "role", "model", "effort", "display", "ttl", "detail", "verbosity", "summary", "generate_summary",
	"service_tier", "truncation", "tool_choice", "include", "prompt_cache_retention", "status", "mode", "phase"}

func scrub(v any, parent string) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = scrub(e, k)
		}
		return x
	case []any:
		for i, e := range x {
			x[i] = scrub(e, parent)
		}
		return x
	case string:
		switch {
		case slices.Contains(keep, parent):
			return x
		case strings.HasPrefix(x, "data:"):
			return "data:x"
		}
		return "x"
	}
	return v
}

// opencode's User-Agent is opencode/latest/<version>/cli.
var reUA = regexp.MustCompile(`^(claude-cli|codex_cli_rs|codex_exec|opencode)/(?:latest/)?([0-9][0-9.]*)`)

func TestReplay(t *testing.T) {
	dir := filepath.Join("testdata", "replay")
	if *record != "" {
		writeReplay(t, dir)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) == 0 {
		t.Fatal("no replay corpus: run hack/keys-gate.sh checks, then go test ./internal/keys -run TestReplay -record <.vm/keysgate/requests.jsonl>")
	}
	clis := map[string]int{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var r replayed
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		ep, ok := endpoints[map[string]string{"/v1/messages": "/anthropic", "/v1/messages/count_tokens": "/anthropic"}[r.Path]+r.Path]
		if !ok {
			ep, ok = endpoints["/openai"+r.Path]
		}
		if !ok || !(r.Query == "" || ep.betaQuery && r.Query == "beta=true") {
			t.Errorf("%s: %s %s?%s is no keys endpoint", f, r.CLI, r.Path, r.Query)
			continue
		}
		if rj := checkBetas(r.Beta, betas); rj != nil {
			t.Errorf("%s: %s: beta refused: %+v", f, r.CLI, *rj)
		}
		body := []byte(r.Body)
		if string(body) == "null" {
			body = nil
		}
		if _, rj := validate(ep, body, nil); rj != nil {
			t.Errorf("%s: %s: refused: %+v", f, r.CLI, *rj)
		}
		clis[strings.Fields(r.CLI)[0]]++
		// #332: the keys gate's stand-in answers each CLI's first turn with a tool call, so the corpus holds the turn after
		var flat bytes.Buffer
		json.Compact(&flat, body)
		for _, typ := range []string{"tool_use", "tool_result", "thinking", "custom_tool_call", "custom_tool_call_output", "function_call", "function_call_output"} {
			if strings.Contains(flat.String(), `"type":"`+typ+`"`) {
				clis[typ]++
			}
		}
		// #364: the stand-in answers as a reasoning model and has Codex spawn a sub-agent, so the corpus holds what Codex
		// sends back from that: reasoning items with "content": null, phased messages, and the agents' mail
		var in struct{ Input []map[string]any }
		json.Unmarshal(body, &in)
		for _, it := range in.Input {
			c, ok := it["content"]
			switch {
			case it["type"] == "reasoning" && ok && c == nil:
				clis["a reasoning item with content null"]++
			case it["type"] == "message" && it["phase"] != nil:
				clis["a message with a phase"]++
			case it["type"] == "agent_message":
				clis["an agent_message item"]++
			}
		}
		// #101: each CLI's first turn calls agentbox mcp's ask.status, so the corpus lists its tools and carries its view;
		// opencode's on both vendors' APIs (#164)
		if cli := "codex"; r.MCP != "" {
			if strings.HasPrefix(r.CLI, "claude-cli ") {
				cli = "claude"
			} else if strings.HasPrefix(r.CLI, "opencode ") {
				cli = "opencode " + r.Path
			}
			clis[cli+" mcp "+r.MCP]++
		}
		// #295: the stand-in has a Codex task fill its context window, so the corpus holds Codex's local compaction
		switch r.Compaction {
		case "request":
			clis["a compaction request"]++
		case "after":
			clis["a request after a compaction"]++
		}
	}
	if clis["claude-cli"] == 0 || clis["codex_cli_rs"]+clis["codex_exec"] == 0 || clis["opencode"] == 0 {
		t.Errorf("the corpus needs all three CLIs: %v", clis)
	}
	for _, typ := range []string{"tool_use", "tool_result", "thinking", "custom_tool_call", "custom_tool_call_output", "function_call", "function_call_output"} {
		if clis[typ] == 0 {
			t.Errorf("the corpus has no request with a %s block or item: record it again from a keys gate run whose CLIs took a tool turn", typ)
		}
	}
	for _, k := range []string{"a reasoning item with content null", "a message with a phase", "an agent_message item"} {
		if clis[k] == 0 {
			t.Errorf("the corpus has no Codex request with %s: record it again from a keys gate run whose stand-in answered as a reasoning model, and in which Codex spawned a sub-agent", k)
		}
	}
	for _, k := range []string{"a compaction request", "a request after a compaction"} {
		if clis[k] == 0 {
			t.Errorf("the corpus has no Codex request tagged as %s: record it again from a keys gate run whose Codex task compacted", k)
		}
	}
	for _, k := range []string{"claude mcp offered", "claude mcp result", "codex mcp offered", "codex mcp result", "opencode /v1/messages mcp offered",
		"opencode /v1/messages mcp result", "opencode /v1/responses mcp offered", "opencode /v1/responses mcp result"} {
		if clis[k] == 0 {
			t.Errorf("the corpus has no %s request: record it again from a keys gate run whose CLIs took agentbox mcp's tool turn (#101)", k)
		}
	}
}

// writeReplay keeps the CLIs' requests from the stand-in's record, scrubbed, one file each.
func writeReplay(t *testing.T, dir string) {
	b, err := os.ReadFile(*record)
	if err != nil {
		t.Fatal(err)
	}
	os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var rec struct {
			Path, Query, Compaction, MCP string
			Headers                      map[string]string
			Body                         json.RawMessage
		}
		if json.Unmarshal([]byte(l), &rec) != nil {
			continue
		}
		m := reUA.FindStringSubmatch(rec.Headers["user-agent"])
		if m == nil {
			continue // the gate's own curl requests
		}
		var body any
		json.Unmarshal(rec.Body, &body)
		sb, _ := json.Marshal(scrub(body, ""))
		var beta []string
		if v := rec.Headers["anthropic-beta"]; v != "" {
			beta = []string{v}
		}
		out, _ := json.MarshalIndent(replayed{CLI: m[1] + " " + m[2], Path: rec.Path, Query: rec.Query, Beta: beta, Body: sb, Compaction: rec.Compaction,
			MCP: rec.MCP}, "", " ")
		n++
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d-%s.json", n, m[1])), append(out, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("recorded %d requests into %s", n, dir)
}

// #1132: agentbox budget show and budget set say what one request of Claude Code may cost, from Answer of ClaudeModel. Each of its requests in the corpus
// is for that model and names its largest max_tokens, so it holds that much and its input.
func TestAnswer(t *testing.T) {
	files, _ := filepath.Glob(filepath.Join("testdata", "replay", "*-claude-cli.json"))
	p, n := models["anthropic"][ClaudeModel], 0
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var r replayed
		var body struct {
			Model     string
			MaxTokens int64 `json:"max_tokens"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			t.Fatal(err)
		}
		if r.Path != "/v1/messages" {
			continue
		}
		if err := json.Unmarshal(r.Body, &body); err != nil || body.Model != ClaudeModel || body.MaxTokens != p.maxOut {
			t.Errorf("%s asks for %s with max_tokens %d (%v), want %s and %d", f, body.Model, body.MaxTokens, err, ClaudeModel, p.maxOut)
		}
		if held := p.reserve(body.MaxTokens, int64(len(r.Body)), 0, 0); held < Answer(ClaudeModel) || held > Answer(ClaudeModel)*3/2 {
			t.Errorf("%s holds %d nanodollars, and Answer says %d and its input", f, held, Answer(ClaudeModel))
		}
		n++
	}
	if n == 0 || Answer(ClaudeModel) != 128_000*20_000 {
		t.Errorf("%d requests of Claude Code; its longest answer costs %d nanodollars, want %d", n, Answer(ClaudeModel), 128_000*20_000)
	}
}

// TestReplayPins: the corpus was recorded with the CLI versions that hack/clis.sh pins for the gates.
func TestReplayPins(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "hack", "clis.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^CLAUDE=([0-9.]+) CODEX=([0-9.]+) OPENCODE=([0-9.]+)$`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("hack/clis.sh: no line with the three versions")
	}
	pins := map[string]string{"claude-cli": m[1], "codex": m[2], "opencode": m[3]}
	files, _ := filepath.Glob(filepath.Join("testdata", "replay", "*.json"))
	for _, f := range files {
		var r replayed
		b, _ := os.ReadFile(f)
		json.Unmarshal(b, &r)
		name, ver, _ := strings.Cut(r.CLI, " ")
		if strings.HasPrefix(name, "codex") {
			name = "codex"
		}
		if pins[name] != ver {
			t.Errorf("%s was recorded with %s, but the gates pin %s %s: run hack/keys-gate.sh checks and record the corpus again", f, r.CLI, name, pins[name])
		}
	}
}
