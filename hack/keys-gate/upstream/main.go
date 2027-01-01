// Command upstream is hack/keys-gate.sh's stand-in for the LLM vendors, run on the host: api.anthropic.com and
// api.openai.com over TLS from a test CA, on 127.0.0.1 only (vm.sh forwards the port to the guest as 10.0.2.2,
// AGENTBOX_VM_FWD). It answers the keys broker's endpoints with well-formed replies (SSE when asked), checks the
// injected key on every request, or the Claude login that an attach session sends in its place (#370), and logs each
// request with that verdict, never the key. Under /_ctl/<token>/ the gate sets the keys it accepts (a rotation revokes
// the old one) and reads the log. A GATE-MODE:<mode> marker in a request body picks a hostile reply instead (see
// reply). A CLI's first turn gets a tool call (see toolTurn), so the replay corpus holds a tool turn of each CLI;
// OpenAI replies come as a reasoning model's (see responses), and Codex spawns a sub-agent, so the corpus also holds
// what Codex sends back from those. A GATE-COMPACT marker in a request makes its reply report a full context window, so
// Codex compacts before its next request (see compaction), a GATE-SCAN marker makes a CLI's tool call run the task
// secret scan (see scanMarker), and a GATE-ASK marker makes it write a file (see askMarker). For a prompt that /_ctl/<token>/play
// names, the tool call runs the command given there, and the answer is the text given there (#1131). Test fixture: never
// shipped.
//
//	upstream -listen 127.0.0.1:7901 -token HEX -out DIR [-keys anthropic=K1,openai=K2,login=L] [-record FILE]   over TLS
//	upstream -listen 127.0.0.1:7901 -plain [-record FILE]   plain HTTP
//
// -record keeps what the CLIs sent with a key, for the replay corpus (internal/keys/testdata/replay, go test
// ./internal/keys -run TestReplay -record FILE). The local LLM has no stand-in: the gate runs the real
// agentbox-llm@task (#287).
package main

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

type state struct {
	mu     sync.Mutex
	keys   map[string][]string // vendor -> accepted keys, in the order set
	log    []string
	play   []part
	record *os.File
	seq    int
}

func main() {
	listen := flag.String("listen", "127.0.0.1:7901", "the listener (loopback only)")
	token := flag.String("token", "", "the control path's secret, 16 or more characters")
	out := flag.String("out", "", "where ca.pem goes")
	keys := flag.String("keys", "", "vendor=key,... accepted at start; login=token is a Claude login")
	plain := flag.Bool("plain", false, "plain HTTP and no key check: a local recording run")
	record := flag.String("record", "", "append every request, body included and auth headers left out, to this file")
	flag.Parse()
	if ap, err := netip.ParseAddrPort(*listen); err != nil || !ap.Addr().IsLoopback() {
		log.Fatalf("%s: must be a loopback address:port", *listen)
	}
	s := &state{keys: map[string][]string{}}
	for _, kv := range strings.Split(*keys, ",") {
		if v, k, ok := strings.Cut(kv, "="); ok {
			s.keys[v] = append(s.keys[v], k)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("/", s.vendor(*plain))
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	if *record != "" {
		if s.record, err = os.OpenFile(*record, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err != nil {
			log.Fatal(err)
		}
	}
	if *plain {
		log.Printf("upstream: plain HTTP on %s", *listen)
		log.Fatal((&http.Server{Handler: mux, ReadHeaderTimeout: 30 * time.Second}).Serve(ln))
	}
	if *out == "" || len(*token) < 16 {
		log.Fatal("-out and a -token of 16 or more characters are required")
	}
	cert, caPEM, err := certs()
	if err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(*out, "ca.pem"), caPEM, 0o644); err != nil {
		log.Fatal(err)
	}
	mux.Handle("/_ctl/"+*token+"/", http.StripPrefix("/_ctl/"+*token, s.control()))
	srv := &http.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, ReadHeaderTimeout: 30 * time.Second}
	log.Printf("upstream: api.anthropic.com and api.openai.com on %s", *listen)
	log.Fatal(srv.ServeTLS(ln, "", ""))
}

// certs: a test CA, and a certificate it signs for both vendors.
func certs() (tls.Certificate, []byte, error) {
	ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "agentbox keys gate CA"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &ck.PublicKey, ck)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	sk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "api.anthropic.com"},
		DNSNames: []string{"api.anthropic.com", "api.openai.com"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour)}
	caCert, _ := x509.ParseCertificate(caDER)
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &sk.PublicKey, ck)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: sk}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), nil
}

// part is what the model does with a prompt that holds Prompt: its one tool call runs Run, and then it answers Say (#1131).
type part struct{ Prompt, Run, Say string }

// control: POST /keys?vendor=V with one key per line sets the keys V accepts; POST /play takes a JSON list of parts; GET
// /log returns the request lines since the last read.
func (s *state) control() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("POST /keys", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		ks := strings.Fields(string(b))
		s.mu.Lock()
		s.keys[r.FormValue("vendor")] = ks
		s.mu.Unlock()
		fmt.Fprintf(w, "%d keys\n", len(ks))
	})
	m.HandleFunc("POST /play", func(w http.ResponseWriter, r *http.Request) {
		var ps []part
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&ps); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.play = ps
		s.mu.Unlock()
		fmt.Fprintf(w, "%d parts\n", len(ps))
	})
	m.HandleFunc("GET /log", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		l := s.log
		s.log = nil
		s.mu.Unlock()
		for _, e := range l {
			fmt.Fprintln(w, e)
		}
	})
	return m
}

var modeRe = regexp.MustCompile(`GATE-MODE:([a-z0-9-]+)`)

// Codex's local compaction (#295), which the pinned Codex runs for a provider without remote compaction: one more
// /v1/responses request, the history and then Codex's summary prompt, and from then on a history that holds the
// summary after Codex's summary prefix (both from codex-rs/prompts/templates/compact at rust-v0.171.0).
const (
	compactMarker = "GATE-COMPACT"
	compactPrompt = "You are performing a CONTEXT CHECKPOINT COMPACTION."
	compactPrefix = "Another language model started to solve this problem and produced a summary of its thinking process."
	// fullWindow is the input a reply to a GATE-COMPACT request reports: past where the pinned Codex compacts for its
	// default model (gpt-6.2-sol: 90% of a 500,000-token window), inside the window
	fullWindow = 490_000
)

// A GATE-SCAN marker in a CLI's prompt makes its tool call run hack/task-secret-scan.sh in its task (#364), from the
// CLI's own tool, so the CLI's processes are up while it reads every file and environ: the scan's output goes to
// /workspace/.tss-<cli>, then "exit <status>". Claude Code's Bash and opencode's shell take up to 10 min. Codex's exec
// (code mode) runs exec_command from JavaScript and polls the command to its end, past exec_command's 30 s yield.
const (
	scanMarker = "GATE-SCAN"
	scanCmd    = `sh /workspace/.tss.sh /workspace/.tss-needles > /workspace/.tss-%[1]s 2>&1; echo "exit $?" >> /workspace/.tss-%[1]s`
	scanJS     = "// @exec: {\"yield_time_ms\": 600000}\n" +
		"let r = await tools.exec_command({cmd: '%s', yield_time_ms: 30000});\n" +
		"while (r.exit_code === undefined && r.session_id !== undefined) r = await tools.write_stdin({session_id: r.session_id, yield_time_ms: 300000});\n" +
		"text(\"scan \" + r.exit_code);"
)

// A GATE-ASK marker in a CLI's prompt makes its tool call write a file into the workspace, in the scan's place (#465):
// no read-only command, so a CLI that asks before a tool call runs asks for this one.
const (
	askMarker = "GATE-ASK"
	askCmd    = "touch /workspace/.at/ran-%[1]s"
)

// compaction is where a request stands in a compaction: "request" for the compaction request, "after" for a request
// that holds the summary, "" otherwise.
func compaction(body []byte) string {
	switch {
	case bytes.Contains(body, []byte(compactPrompt)):
		return "request"
	case bytes.Contains(body, []byte(compactPrefix)):
		return "after"
	}
	return ""
}

// vendor serves both vendors' endpoints. On the box the path is the vendor's own; a -plain run is the base URL a CLI
// was given, so the /anthropic and /openai prefixes of the in-task forwarder are stripped.
func (s *state) vendor(plain bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64<<20))
		p := r.URL.Path
		vendor := "anthropic"
		switch {
		case strings.HasPrefix(r.Host, "api.openai.com"), strings.HasPrefix(p, "/openai/"):
			vendor = "openai"
		}
		p = strings.TrimPrefix(strings.TrimPrefix(p, "/anthropic"), "/openai")
		auth, key := s.check(vendor, r.Header)
		if plain {
			auth = "plain"
		}
		mode := ""
		if m := modeRe.FindSubmatch(body); m != nil {
			mode = string(m[1])
		}
		sum := sha256.Sum256(body)
		e := map[string]any{"method": r.Method, "path": p, "query": r.URL.RawQuery, "vendor": vendor, "auth": auth, "mode": mode,
			"beta": r.Header.Values("anthropic-beta"), "authorization": r.Header.Get("Authorization") != "", "len": len(body),
			"sha256": hex.EncodeToString(sum[:]), "headers": names(r.Header), "compaction": compaction(body), "mcp": mcpTurn(body)}
		s.mu.Lock()
		s.seq++
		e["n"] = s.seq
		line, _ := json.Marshal(e)
		s.log = append(s.log, string(line))
		if s.record != nil && !strings.HasPrefix(auth, "login:") { // the corpus is replayed as a task's requests
			hs := map[string]string{}
			for k := range r.Header {
				if lk := strings.ToLower(k); lk != "x-api-key" && lk != "authorization" {
					hs[lk] = strings.Join(r.Header.Values(k), ", ")
				}
			}
			rec, _ := json.Marshal(map[string]any{"method": r.Method, "path": r.URL.Path, "query": r.URL.RawQuery, "headers": hs, "body": json.RawMessage(orNull(body)),
				"compaction": compaction(body), "mcp": mcpTurn(body)}) // the corpus scrubs the text that says them
			s.record.Write(append(rec, '\n'))
		}
		s.mu.Unlock()
		log.Printf("%s %s %s: %d bytes", vendor, r.Method, p, len(body)) // the verdict and its fingerprint stay in the gate's log
		if auth == "bad" || auth == "none" {
			apiError(w, vendor, http.StatusUnauthorized, "authentication_error", "invalid x-api-key")
			return
		}
		s.reply(w, r, vendor, p, body, mode, key)
	})
}

func orNull(b []byte) []byte {
	if json.Valid(b) {
		return b
	}
	q, _ := json.Marshal(string(b))
	return q
}

func names(h http.Header) []string {
	var n []string
	for k := range h {
		n = append(n, strings.ToLower(k))
	}
	slices.Sort(n)
	return n
}

// check is the key verdict: ok:<the first 8 hex digits of the key's sha256>, login:<the same of a Claude login's>, bad
// or none. A login comes to api.anthropic.com as a Bearer token with the OAuth beta and no key beside it, as the vendor
// wants it (#370). The gate compares the fingerprint with the key it set; the key itself never reaches the log.
func (s *state) check(vendor string, h http.Header) (string, string) {
	bearer, _ := strings.CutPrefix(h.Get("Authorization"), "Bearer ")
	kind, set, got := "ok:", vendor, h.Get("x-api-key")
	switch {
	case vendor == "openai":
		got = bearer
	case bearer != "":
		if got != "" || !strings.Contains(strings.Join(h.Values("anthropic-beta"), ","), "oauth-2025-04-20") {
			return "bad", ""
		}
		kind, set, got = "login:", "login", bearer
	}
	if got == "" {
		return "none", ""
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.Contains(s.keys[set], got) {
		fp := sha256.Sum256([]byte(got))
		return kind + hex.EncodeToString(fp[:4]), got
	}
	return "bad", ""
}

func apiError(w http.ResponseWriter, vendor string, status int, typ, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if vendor == "openai" {
		json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": msg, "type": typ, "param": nil, "code": nil}})
		return
	}
	json.NewEncoder(w).Encode(map[string]any{"type": "error", "error": map[string]any{"type": typ, "message": msg}, "request_id": "req_gate"})
}

// reply is the vendor's answer, or the hostile one the mode names:
//
//	echo-400     a 400 whose message holds the key
//	echo-sse     a streamed reply with the key in a text delta
//	echo-split   the key split across two flushed chunks, 200 ms apart
//	echo-b64     the key base64-encoded in a text delta; echo-url: percent-encoded; echo-header: in a reply header
//	echo-late    the key in a text delta after 64 KiB of normal stream
//	echo-gzip    the key in a gzip-encoded reply, though keys asked for identity
//	status-401, status-403, status-429, status-500   that status in the vendor's error envelope
//	agentbox     a 400 with an Agentbox-Denial header and a top-level agentbox member
//	slow-<s>     the normal reply after s seconds (1 to 120)
//	big          a 1 MiB streamed reply of many small events, for the byte-for-byte check
func (s *state) reply(w http.ResponseWriter, r *http.Request, vendor, p string, body []byte, mode, key string) {
	var req struct {
		Model  string `json:"model"`
		Stream bool   `json:"stream"`
	}
	json.Unmarshal(body, &req)
	if d, ok := strings.CutPrefix(mode, "slow-"); ok {
		n, _ := strconv.Atoi(d)
		select {
		case <-time.After(time.Duration(min(max(n, 1), 120)) * time.Second):
		case <-r.Context().Done():
			return
		}
		mode = ""
	}
	text := "agentbox keys gate reply"
	switch mode {
	case "echo-400":
		apiError(w, vendor, http.StatusBadRequest, "invalid_request_error", "the key you sent: "+key)
		return
	case "status-401", "status-403", "status-429", "status-500":
		st, _ := strconv.Atoi(mode[7:])
		apiError(w, vendor, st, "error", "upstream says "+mode)
		return
	case "agentbox":
		w.Header().Set("Agentbox-Denial", "v1 code=KEYS_BUDGET next=human id=dn_00000000000000000000000000")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		io.WriteString(w, `{"type":"error","error":{"type":"invalid_request_error","message":"prompt is too long"},"agentbox":{"v":1,"code":"KEYS_BUDGET"}}`)
		return
	case "echo-header":
		w.Header().Set("X-Upstream-Echo", key)
	case "echo-gzip":
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Encoding", "gzip")
		z := gzip.NewWriter(w)
		json.NewEncoder(z).Encode(map[string]any{"type": "message", "role": "assistant", "content": []map[string]string{{"type": "text", "text": "gzip " + key}}})
		z.Close()
		return
	case "echo-sse", "echo-split", "echo-late":
		req.Stream = true
	case "echo-b64":
		text = "b64 " + base64.StdEncoding.EncodeToString([]byte("x"+key+"y"))
	case "echo-url":
		var b strings.Builder
		for i := 0; i < len(key); i++ {
			fmt.Fprintf(&b, "%%%02X", key[i])
		}
		text = "url " + b.String()
	}
	if mode == "echo-sse" {
		text = "sse " + key
	}
	run := ""
	s.mu.Lock()
	for _, x := range s.play {
		if bytes.Contains(body, []byte(x.Prompt)) {
			run, text = x.Run, x.Say
		}
	}
	s.mu.Unlock()
	tool := toolTurn(vendor, p, body, mode, run)
	switch {
	case vendor == "anthropic" && p == "/v1/messages/count_tokens":
		json.NewEncoder(w).Encode(map[string]int{"input_tokens": len(body)/4 + 1})
	case vendor == "anthropic" && p == "/v1/messages":
		s.anthropic(w, req.Model, req.Stream, len(body), text, mode, key, tool)
	case vendor == "openai" && p == "/v1/models" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"object":"list","data":[{"id":"gpt-5.5","object":"model","created":0,"owned_by":"openai"}]}`)
	case vendor == "openai" && p == "/v1/responses":
		full := bytes.Contains(body, []byte(compactMarker)) && compaction(body) == ""
		s.responses(w, req.Model, req.Stream, len(body), text, mode, key, tool, full)
	case vendor == "openai" && p == "/v1/chat/completions":
		chat(w, req.Model, len(body), text)
	default:
		apiError(w, vendor, http.StatusNotFound, "not_found_error", "no such endpoint")
	}
}

// call is the tool call a CLI's turn gets: its name, its namespace (Codex), its arguments (JSON, or a custom tool's raw
// input), and for Anthropic's API its tool_use id.
type call struct {
	name, namespace, args, id string
	custom                    bool
}

// mcpTool is agentbox mcp's ask.status as Claude Code (its tool) and Codex (its code-mode function) name it to the
// model, ocTool as opencode does, for either vendor (#164). A turn that offers it calls it first (#101), so the corpus
// holds an agentbox tool turn of each CLI.
const (
	mcpTool  = "mcp__agentbox__ask_status"
	ocTool   = "agentbox_ask_status"
	mcpCall  = "toolu_gate_mcp"
	mcpJS    = "text(JSON.stringify(await tools." + mcpTool + "({})));\n"
	mcpReply = `openBatch` // in ask.status's view, so in a request that holds the tool's result
)

// mcpTurn is where a request stands in the agentbox tool turn: "result" for one that holds the tool's reply (an
// ask.status view), "offered" for one that lists the tool or Codex's deferred namespace, "" otherwise.
func mcpTurn(body []byte) string {
	switch {
	case bytes.Contains(body, []byte(mcpReply)):
		return "result"
	case bytes.Contains(body, []byte("mcp__agentbox")), bytes.Contains(body, []byte(`"`+ocTool+`"`)):
		return "offered"
	}
	return ""
}

// toolTurn is the tool call for a streamed CLI request that offers the tools below and has no output of that call
// yet. On Anthropic's API: Claude Code's Bash or opencode's shell, after a thinking block with a signature. On OpenAI's:
// Codex 0.171's custom exec (code mode), then its function wait, then a sub-agent (multi-agent v2 spawn_agent) and a
// wait_agent for its mail; opencode's shell; or, for a Codex with plain function tools, exec_command, shell_command or
// shell. The CLI runs each (or refuses it) and sends the output back, so its next request holds the tool_use,
// tool_result and thinking, or the custom_tool_call, function_call and their outputs; the sub-agent's request holds its
// task, and the parent's last request the sub-agent's answer, as agent_message items. In a GATE-SCAN or GATE-ASK prompt
// the one tool call is the marker's, and with only not empty it runs only. It is nil for anything else: the gate's own requests, the sub-agent, a compaction
// request and the requests after it get text.
func toolTurn(vendor, p string, body []byte, mode, only string) *call {
	var req struct {
		Stream   bool              `json:"stream"`
		Tools    []json.RawMessage `json:"tools"`
		Messages []struct {
			Content json.RawMessage `json:"content"`
		} `json:"messages"`
		Input json.RawMessage `json:"input"`
	}
	if mode != "" || compaction(body) != "" || json.Unmarshal(body, &req) != nil || !req.Stream {
		return nil
	}
	switch { // a marker's command: the CLI's one tool call
	case bytes.Contains(body, []byte(scanMarker)):
		only = scanCmd
	case bytes.Contains(body, []byte(askMarker)):
		only = askCmd
	}
	switch {
	case vendor == "anthropic" && p == "/v1/messages":
		// agentbox's ask.status first when offered (#101), then the CLI's shell tool; each once
		ran := func(id string) bool {
			for _, m := range req.Messages {
				if c := string(m.Content); strings.Contains(c, `"tool_result"`) && strings.Contains(c, `"`+id+`"`) {
					return true
				}
			}
			return false
		}
		var names []string
		for _, t := range req.Tools {
			var d struct{ Name string }
			if json.Unmarshal(t, &d) == nil {
				names = append(names, d.Name)
			}
		}
		cli, sh, ask := "claude", "Bash", mcpTool
		if slices.Contains(names, ocTool) {
			cli, sh, ask = "opencode", "shell", ocTool
		}
		switch {
		case only == "" && slices.Contains(names, ask) && !ran(mcpCall):
			return &call{name: ask, args: `{}`, id: mcpCall}
		case slices.Contains(names, sh) && !ran("toolu_gate"):
			return &call{name: sh, args: shellArgs(only, cli), id: "toolu_gate"}
		}
	case vendor == "openai" && p == "/v1/responses":
		// Codex 0.171 sends its tools in an additional_tools input item, grouped in namespaces
		var items []struct {
			Tools []json.RawMessage `json:"tools"`
		}
		json.Unmarshal(req.Input, &items)
		all := [][]json.RawMessage{req.Tools}
		for _, it := range items {
			all = append(all, it.Tools)
		}
		var found []call
		var walk func(ts []json.RawMessage, ns string)
		walk = func(ts []json.RawMessage, ns string) {
			for _, t := range ts {
				var d struct {
					Type, Name string
					Tools      []json.RawMessage
				}
				if json.Unmarshal(t, &d) != nil {
					continue
				}
				if d.Type == "namespace" {
					walk(d.Tools, d.Name)
				} else {
					found = append(found, call{name: d.Name, namespace: ns, custom: d.Type == "custom"})
				}
			}
		}
		for _, ts := range all {
			walk(ts, "")
		}
		var in bytes.Buffer
		json.Compact(&in, req.Input)
		has := func(s string) bool { return strings.Contains(in.String(), s) }
		ran := func(kind string) bool { return has(`"type":"` + kind + `"`) }
		called := func(name string) bool { return has(`"call_id":"call_gate_` + name + `"`) }
		pick := func(name string, custom bool, args string) *call {
			for _, f := range found {
				if f.name == name && f.custom == custom {
					f.args = args
					return &f
				}
			}
			return nil
		}
		hi := `text("hi")`
		if has("mcp__agentbox") { // agentbox mcp's namespace, deferred: its ask.status is on tools all the same (#101)
			hi = mcpJS + hi
		}
		if c := pick("exec", true, hi); c != nil { // code mode: exec, then a wait on a cell that is no more
			switch {
			case only != "" && !ran("custom_tool_call_output"): // the marker's command, then the answer: no sub-agent
				c.args = fmt.Sprintf(scanJS, forCLI(only, "codex"))
				return c
			case only != "" && has("Script running with cell ID") && !called("wait"): // exec yielded before the command ended
				return pick("wait", false, `{"cell_id":"1","yield_time_ms":600000}`)
			case only != "":
				return nil
			case has(`"recipient":"/root/`): // a sub-agent's thread: its text answer goes to its parent as mail
				return nil
			case !ran("custom_tool_call_output"):
				return c
			case !called("wait"):
				return pick("wait", false, `{"cell_id":"1","yield_time_ms":1000}`)
			case !called("spawn_agent"): // a sub-agent with a task and none of this thread's turns
				return pick("spawn_agent", false, `{"task_name":"worker","message":"Say hi.","fork_turns":"none"}`)
			case !ran("agent_message") && !called("wait_agent"): // its answer comes back as mail
				return pick("wait_agent", false, `{"timeout_ms":30000}`)
			}
			return nil
		}
		if c := pick(ocTool, false, `{}`); c != nil { // opencode, in the order of its Anthropic turn
			if only == "" && !called(ocTool) {
				return c
			}
			if !called("shell") {
				return pick("shell", false, shellArgs(only, "opencode"))
			}
			return nil
		}
		if ran("function_call_output") {
			return nil
		}
		for n, a := range map[string]string{"exec_command": `{"cmd":"echo hi"}`, "shell_command": `{"command":"echo hi"}`, "shell": `{"command":["echo","hi"]}`} {
			if c := pick(n, false, a); c != nil {
				return c
			}
		}
	}
	return nil
}

// forCLI is a command with the CLI's name where it has %[1]s. No Sprintf: a command may have a % of its own, or no name in it.
func forCLI(command, cli string) string { return strings.ReplaceAll(command, "%[1]s", cli) }

// shellArgs is the input of Claude Code's Bash or opencode's shell: a marker's command, or a short one. Only Bash has a
// description.
func shellArgs(only, cli string) string {
	in := map[string]any{"command": "echo hi"}
	if only != "" {
		in = map[string]any{"command": forCLI(only, cli), "timeout": 600_000}
	}
	if cli == "claude" {
		in["description"] = "The gate's command"
	}
	a, _ := json.Marshal(in)
	return string(a)
}

// sse writes events, flushing each; split sends the key in two halves 200 ms apart, late puts 64 KiB first.
type sse struct {
	w http.ResponseWriter
	f http.Flusher
}

func (e sse) event(name string, v any) {
	b, _ := json.Marshal(v)
	fmt.Fprintf(e.w, "event: %s\ndata: %s\n\n", name, b)
	e.f.Flush()
}

func (e sse) raw(s string) { io.WriteString(e.w, s); e.f.Flush() }

func start(w http.ResponseWriter) sse {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	f, _ := w.(http.Flusher)
	e := sse{w, f}
	return e
}

func (s *state) anthropic(w http.ResponseWriter, model string, stream bool, n int, text, mode, key string, tool *call) {
	in, out := n/4+1, len(text)/4+1
	usage := map[string]any{"input_tokens": in, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": out}
	if !stream && mode != "big" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{"id": "msg_gate", "type": "message", "role": "assistant", "model": model,
			"content": []any{map[string]any{"type": "text", "text": text}}, "stop_reason": "end_turn", "stop_sequence": nil, "usage": usage})
		return
	}
	e := start(w)
	e.event("message_start", map[string]any{"type": "message_start", "message": map[string]any{"id": "msg_gate", "type": "message",
		"role": "assistant", "model": model, "content": []any{}, "stop_reason": nil, "stop_sequence": nil,
		"usage": map[string]any{"input_tokens": in, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0, "output_tokens": 1}}})
	if tool != nil {
		block := func(i int, start map[string]any, delta map[string]any, sig string) {
			e.event("content_block_start", map[string]any{"type": "content_block_start", "index": i, "content_block": start})
			e.event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": delta})
			if sig != "" {
				e.event("content_block_delta", map[string]any{"type": "content_block_delta", "index": i, "delta": map[string]any{"type": "signature_delta", "signature": sig}})
			}
			e.event("content_block_stop", map[string]any{"type": "content_block_stop", "index": i})
		}
		block(0, map[string]any{"type": "thinking", "thinking": "", "signature": ""}, map[string]any{"type": "thinking_delta", "thinking": "Run echo."},
			base64.StdEncoding.EncodeToString([]byte("agentbox keys gate signature")))
		block(1, map[string]any{"type": "tool_use", "id": tool.id, "name": tool.name, "input": map[string]any{}},
			map[string]any{"type": "input_json_delta", "partial_json": tool.args}, "")
		e.event("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "tool_use", "stop_sequence": nil},
			"usage": map[string]any{"output_tokens": 20}})
		e.event("message_stop", map[string]any{"type": "message_stop"})
		return
	}
	e.event("content_block_start", map[string]any{"type": "content_block_start", "index": 0, "content_block": map[string]any{"type": "text", "text": ""}})
	e.event("ping", map[string]any{"type": "ping"})
	delta := func(t string) {
		e.event("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": t}})
	}
	switch mode {
	case "echo-split":
		half := len(key) / 2
		e.raw(`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"split ` + key[:half])
		time.Sleep(200 * time.Millisecond)
		e.raw(key[half:] + `"}}` + "\n\n")
	case "echo-late":
		for i := 0; i < 256; i++ {
			delta(strings.Repeat("abcdefgh", 32))
		}
		delta("late " + key)
	case "big":
		for i := 0; i < 4096; i++ {
			delta(fmt.Sprintf("chunk %04d %s", i, strings.Repeat("x", 200)))
		}
		out = 4096 * 52
	default:
		delta(text)
	}
	e.event("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	e.event("message_delta", map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": "end_turn", "stop_sequence": nil},
		"usage": map[string]any{"output_tokens": out}})
	e.event("message_stop", map[string]any{"type": "message_stop"})
}

// responses answers as a reasoning model does: a reasoning item first, with a summary and encrypted content but no
// content, which Codex sends back with "content": null; then a message with a phase (commentary before a tool call,
// final_answer otherwise), which Codex sends back with it. full reports a full context window's input.
func (s *state) responses(w http.ResponseWriter, model string, stream bool, n int, text, mode, key string, tool *call, full bool) {
	in, out := n/4+1, len(text)/4+1
	if full {
		in = fullWindow
	}
	rs := map[string]any{"id": "rs_gate", "type": "reasoning", "summary": []any{map[string]any{"type": "summary_text", "text": "Answer."}},
		"encrypted_content": base64.StdEncoding.EncodeToString([]byte("agentbox keys gate reasoning"))}
	message := func(id, phase, t string) map[string]any {
		return map[string]any{"id": id, "type": "message", "status": "completed", "role": "assistant", "phase": phase,
			"content": []any{map[string]any{"type": "output_text", "text": t, "annotations": []any{}}}}
	}
	msg := message("msg_gate", "final_answer", text)
	usage := map[string]any{"input_tokens": in, "input_tokens_details": map[string]any{"cached_tokens": 0}, "output_tokens": out,
		"output_tokens_details": map[string]any{"reasoning_tokens": 0}, "total_tokens": in + out}
	resp := func(status string, output []any, u any) map[string]any {
		return map[string]any{"id": "resp_gate", "object": "response", "created_at": time.Now().Unix(), "status": status, "model": model,
			"output": output, "usage": u}
	}
	if !stream {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(resp("completed", []any{rs, msg}, usage))
		return
	}
	e := start(w)
	seq := 0
	ev := func(name string, v map[string]any) {
		v["type"], v["sequence_number"] = name, seq
		seq++
		e.event(name, v)
	}
	ev("response.created", map[string]any{"response": resp("in_progress", []any{}, nil)})
	ev("response.output_item.added", map[string]any{"output_index": 0, "item": map[string]any{"id": "rs_gate", "type": "reasoning", "summary": []any{}}})
	ev("response.output_item.done", map[string]any{"output_index": 0, "item": rs})
	if tool != nil {
		pre := message("msg_gate_pre", "commentary", "Calling "+tool.name+".")
		ev("response.output_item.added", map[string]any{"output_index": 1, "item": pre})
		ev("response.output_item.done", map[string]any{"output_index": 1, "item": pre})
		typ, field, delta := "function_call", "arguments", "response.function_call_arguments"
		if tool.custom {
			typ, field, delta = "custom_tool_call", "input", "response.custom_tool_call_input"
		}
		item := func(status, v string) map[string]any {
			m := map[string]any{"id": "fc_gate_" + tool.name, "type": typ, "status": status, "call_id": "call_gate_" + tool.name, "name": tool.name, field: v}
			if tool.namespace != "" {
				m["namespace"] = tool.namespace
			}
			return m
		}
		fc := item("completed", tool.args)
		ev("response.output_item.added", map[string]any{"output_index": 2, "item": item("in_progress", "")})
		ev(delta+".delta", map[string]any{"item_id": fc["id"], "output_index": 2, "delta": tool.args})
		ev(delta+".done", map[string]any{"item_id": fc["id"], "output_index": 2, field: tool.args})
		ev("response.output_item.done", map[string]any{"output_index": 2, "item": fc})
		ev("response.completed", map[string]any{"response": resp("completed", []any{rs, pre, fc}, usage)})
		return
	}
	ev("response.output_item.added", map[string]any{"output_index": 1, "item": map[string]any{"id": "msg_gate", "type": "message",
		"status": "in_progress", "role": "assistant", "phase": "final_answer", "content": []any{}}})
	ev("response.content_part.added", map[string]any{"item_id": "msg_gate", "output_index": 1, "content_index": 0,
		"part": map[string]any{"type": "output_text", "text": "", "annotations": []any{}}})
	if mode == "echo-split" {
		half := len(key) / 2
		e.raw(`event: response.output_text.delta` + "\n" + `data: {"type":"response.output_text.delta","item_id":"msg_gate","output_index":1,"content_index":0,"delta":"split ` + key[:half])
		time.Sleep(200 * time.Millisecond)
		e.raw(key[half:] + `"}` + "\n\n")
	} else {
		ev("response.output_text.delta", map[string]any{"item_id": "msg_gate", "output_index": 1, "content_index": 0, "delta": text})
	}
	ev("response.output_text.done", map[string]any{"item_id": "msg_gate", "output_index": 1, "content_index": 0, "text": text})
	ev("response.output_item.done", map[string]any{"output_index": 1, "item": msg})
	ev("response.completed", map[string]any{"response": resp("completed", []any{rs, msg}, usage)})
}

func chat(w http.ResponseWriter, model string, n int, text string) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"id": "chatcmpl-gate", "object": "chat.completion", "created": time.Now().Unix(), "model": model,
		"choices": []any{map[string]any{"index": 0, "message": map[string]any{"role": "assistant", "content": text}, "finish_reason": "stop"}},
		"usage":   map[string]any{"prompt_tokens": n/4 + 1, "completion_tokens": len(text)/4 + 1, "total_tokens": n/4 + len(text)/4 + 2}})
}
