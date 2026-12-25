package keys

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Two made-up logins of the shape `claude setup-token` prints.
const (
	madeUp  = LoginPrefix + "01-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ-login-A"
	madeUp2 = LoginPrefix + "02-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz-ABCDEFGHIJKLMNOPQRSTUVWXYZ-login-B"
	oauth   = "claude-code-20250219,oauth-2025-04-20"
)

// session makes f's socket an attach session's, with login's hash when login is set.
func (f *fixture) session(login string) {
	f.t.ID = "ses_01JAAAAAAAAAAAAAAAAAAAAAAA"
	if f.t.Login = ""; login != "" {
		f.t.Login = LoginHash(login)
	}
}

// ask sends a request with just the headers h, in pairs.
func (f *fixture) ask(t *testing.T, method, path, body string, h ...string) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, f.srv.URL+path, strings.NewReader(body))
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

// #370: a session that has a login. Its Anthropic requests go to the vendor with that login, the OAuth beta as Claude
// Code sent it, and no key of the box's: keys never even reads the key. The closed schema and the beta list still hold,
// nothing is reserved or spent, and the audit says which credential each request went with. The session's OpenAI
// requests use the box's OpenAI key, metered as ever.
func TestLogin(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	f.session(madeUp)
	key, read := f.s.Key, []string{}
	f.s.Key = func(v string) string { read = append(read, v); return key(v) }
	f.s.Limits = func(string) (Limits, error) { return Limits{Capped: true}, nil } // no metered request fits
	for _, path := range []string{"/anthropic/v1/messages?beta=true", "/anthropic/v1/messages/count_tokens?beta=true"} {
		body := ccBody
		if strings.Contains(path, "count_tokens") {
			body = `{"model":"claude-opus-5-5","messages":[{"role":"user","content":"hi"}]}`
		}
		resp, b := f.ask(t, "POST", path, body, "Authorization", "Bearer "+madeUp, "X-Api-Key", "agentbox-placeholder", "Anthropic-Beta", oauth, "Cookie", "a=b")
		if resp.StatusCode != 200 || string(b) != strings.Join(stream, "") || resp.Header.Get("Anthropic-Ratelimit-Unified-Status") != "allowed" {
			t.Fatalf("%s: %d %v %s", path, resp.StatusCode, resp.Header, b)
		}
		r := f.vendor.reqs[len(f.vendor.reqs)-1]
		if r.Header.Get("Authorization") != "Bearer "+madeUp || r.Header.Values("X-Api-Key") != nil || r.Header.Get("Anthropic-Beta") != oauth || r.Header.Get("Cookie") != "" {
			t.Errorf("%s: upstream headers %v", path, r.Header)
		}
	}
	if len(read) != 0 {
		t.Errorf("keys read the box's key for %v", read)
	}
	for _, a := range f.audits {
		if a["type"] != "LLM" || a["login"] != true || fmt.Sprint(a["reservedNanos"]) != "0" {
			t.Errorf("audit %v", a)
		}
	}
	if day, tr, _ := f.s.Ledger.Spent("ga", f.t.Trace, time.Now()); day != 0 || tr != 0 || len(f.audits) != 2 {
		t.Errorf("spent %d %d after %d records", day, tr, len(f.audits))
	}
	// the checks of §6.3 are the same with a login
	n := f.vendor.count()
	for _, c := range []struct{ body, beta, code string }{
		{`{"model":"claude-opus-5-5","max_tokens":1,"messages":[],"mcp_servers":[]}`, oauth, "KEYS_REQUEST_REJECTED{field}"},
		{`{"model":"claude-unknown-1","max_tokens":1,"messages":[]}`, oauth, "KEYS_REQUEST_REJECTED{model}"},
		{ccBody, oauth + ",mcp-client-2025-11-20", "KEYS_REQUEST_REJECTED{beta_header}"},
	} {
		resp, b := f.ask(t, "POST", "/anthropic/v1/messages", c.body, "Authorization", "Bearer "+madeUp, "Anthropic-Beta", c.beta)
		if code, _, _ := denial(t, resp, b); code != c.code || f.vendor.count() != n {
			t.Errorf("%s: %s, %d upstream", c.code, b, f.vendor.count()-n)
		}
	}
	f.s.Limits = func(string) (Limits, error) { return Limits{Trace: Cents(2000)}, nil }
	resp, b := f.ask(t, "POST", "/openai/v1/responses", `{"model":"gpt-5.5","input":"hi"}`, "Authorization", "Bearer agentbox-placeholder")
	r := f.vendor.reqs[len(f.vendor.reqs)-1]
	if resp.StatusCode != 200 || r.URL.Path != "/v1/responses" || r.Header.Get("Authorization") != "Bearer "+key("openai") {
		t.Errorf("Codex in the session: %d %s, upstream %s", resp.StatusCode, b, r.URL)
	}
	a := f.audits[len(f.audits)-1]
	if _, tr, _ := f.s.Ledger.Spent("ga", f.t.Trace, time.Now()); tr == 0 || a["vendor"] != "openai" || a["login"] != nil || a["reservedNanos"] == int64(0) {
		t.Errorf("Codex in the session spent %d: %v", tr, a)
	}
}

// #370: a login works on its own session's Anthropic endpoints and nowhere else, and there nothing else works: every
// other request gets KEYS_REQUEST_REJECTED{login}, reaches no vendor, and is refused with no byte of the login in the
// reply or the DENY record. So neither credential ever stands in for the other.
func TestLoginRefusals(t *testing.T) {
	l, fl := newLocal(t, nil)
	f := newFixture(t, sseReply(stream...))
	f.s.Local = l
	_, next := denyRecs(t, f.s)
	const msgs, count, oai, local = "/anthropic/v1/messages?beta=true", "/anthropic/v1/messages/count_tokens", "/openai/v1/responses", "/local/v1/chat/completions"
	for _, c := range []struct {
		name, login, path string // login: the session's; "task": the socket is a task's
		h                 []string
	}{
		{"the placeholder", madeUp, msgs, []string{"Authorization", "Bearer agentbox-placeholder", "X-Api-Key", "agentbox-placeholder"}},
		{"no credential", madeUp, msgs, nil},
		{"no credential on a free endpoint", madeUp, count, nil},
		{"another login", madeUp, msgs, []string{"Authorization", "Bearer " + madeUp2}},
		{"the login as an API key", madeUp, msgs, []string{"X-Api-Key", madeUp}},
		{"the login cut short", madeUp, msgs, []string{"Authorization", "Bearer " + madeUp[:len(madeUp)-1]}},
		{"the login's hash", madeUp, msgs, []string{"Authorization", "Bearer " + LoginHash(madeUp)}},
		{"another login before the right one", madeUp, msgs, []string{"Authorization", "Bearer " + madeUp2, "Authorization", "Bearer " + madeUp}},
		{"the login to OpenAI", madeUp, oai, []string{"Authorization", "Bearer " + madeUp}},
		{"the login to the local model", madeUp, local, []string{"Authorization", "Bearer " + madeUp}},
		{"a session with no login", "", msgs, []string{"Authorization", "Bearer " + madeUp}},
		{"a session with no login, as an API key", "", msgs, []string{"X-Api-Key", madeUp}},
		{"a task", "task", msgs, []string{"Authorization", "Bearer " + madeUp}},
		{"a task, as an API key", "task", count, []string{"X-Api-Key", madeUp}},
		{"a task, behind the placeholder", "task", msgs, []string{"Authorization", "Bearer agentbox-placeholder", "Authorization", "Bearer " + madeUp}},
		{"a task, to OpenAI", "task", oai, []string{"Authorization", "Bearer " + madeUp}},
	} {
		if c.login == "task" {
			f.t.ID, f.t.Login = "task_01JAAAAAAAAAAAAAAAAAAAAAAA", ""
		} else {
			f.session(c.login)
		}
		resp, b := f.ask(t, "POST", c.path, ccBody, append(c.h, "Anthropic-Beta", oauth)...)
		code, typ, msg := denial(t, resp, b)
		if resp.StatusCode != 403 || code != "KEYS_REQUEST_REJECTED{login}" || typ != "permission_error" || !strings.Contains(msg, "A Claude login works only in an attach session") ||
			resp.Header.Get("x-should-retry") != "false" {
			t.Errorf("%s: %d %s", c.name, resp.StatusCode, b)
		}
		for _, s := range keyForms(madeUp) {
			if bytes.Contains(b, []byte(s)) || strings.Contains(fmt.Sprint(resp.Header), s) {
				t.Fatalf("%s: the reply holds %.24s...", c.name, s)
			}
		}
	}
	for _, id := range []any{nil, "task_01JAAAAAAAAAAAAAAAAAAAAAAA"} { // the session's record, then the task's
		if r := next(); r["code"] != "KEYS_REQUEST_REJECTED" || r["what"] != "login" || r["agent"] != "ga" || r["task"] != id || strings.Contains(fmt.Sprint(r), LoginPrefix) {
			t.Errorf("the record for %v: %v", id, r)
		}
	}
	if f.vendor.count() != 0 || len(fl.bodies) != 0 || len(f.audits) != 0 {
		t.Errorf("%d requests upstream, %d to the local model, %d records", f.vendor.count(), len(fl.bodies), len(f.audits))
	}
	// the OAuth beta goes with a login only: with the box's key it is refused as before
	f.session("")
	resp, b := f.ask(t, "POST", msgs, ccBody, "Authorization", "Bearer agentbox-placeholder", "Anthropic-Beta", oauth)
	if code, _, msg := denial(t, resp, b); resp.StatusCode != 400 || code != "KEYS_REQUEST_REJECTED{beta_header}" || !strings.HasSuffix(msg, "capability_rejected: beta_header:oauth-2025-04-20") {
		t.Errorf("the OAuth beta with the box's key: %d %s", resp.StatusCode, b)
	}
}

// #370, #18: whatever Anthropic sends back, no byte of a login reaches the session, an audit record or keys' log. A 401
// or 403 is KEYS_UPSTREAM{login}, which says to save a new login and never falls back to the box's key; a reply that
// carries the login is cut like one that carries the key.
func TestLoginUpstream(t *testing.T) {
	logs := &lockedBuf{}
	log.SetOutput(logs)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	var mode atomic.Value
	f := newFixture(t, func(w http.ResponseWriter, r *http.Request, body []byte) {
		k := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		switch m := mode.Load(); m {
		case "401", "403":
			w.WriteHeader(map[any]int{"401": 401, "403": 403}[m])
			io.WriteString(w, `{"error":{"message":"UPSTREAM-CANARY invalid bearer `+k+`"}}`)
		case "429":
			w.Header().Set("Anthropic-Ratelimit-Unified-Reset", "1770000000")
			w.WriteHeader(429)
			io.WriteString(w, `{"type":"error","error":{"type":"rate_limit_error","message":"your plan's limit"}}`)
		case "body":
			io.WriteString(w, `{"content":[{"type":"text","text":"`+k+`"}]}`)
		case "header":
			w.Header().Set("X-Echo", k)
		case "stream":
			sseReply(stream[0], "event: content_block_delta\ndata: {\"delta\":{\"text\":\""+base64Of("x"+k)+"\"}}\n\n", stream[3])(w, r, body)
		}
	})
	f.session(madeUp)
	denies(t, f.s, f.s.Audit)
	key := f.s.Key
	f.s.Key = func(v string) string { t.Errorf("keys read the box's %s key", v); return key(v) }
	var got []byte
	for _, c := range []struct {
		mode   string
		status int
		code   string
	}{{"401", 502, "KEYS_UPSTREAM{login}"}, {"403", 502, "KEYS_UPSTREAM{login}"}, {"429", 429, ""}, {"body", 502, "KEYS_UPSTREAM{reflect}"},
		{"header", 502, "KEYS_UPSTREAM{reflect}"}, {"stream", 200, ""}} {
		mode.Store(c.mode)
		resp, b := f.ask(t, "POST", "/anthropic/v1/messages", ccBody, "Authorization", "Bearer "+madeUp, "Anthropic-Beta", oauth)
		got = append(append(got, b...), fmt.Sprint(resp.Header)...)
		if resp.StatusCode != c.status {
			t.Errorf("%s: %d %s", c.mode, resp.StatusCode, b)
		}
		if c.code != "" {
			code, _, msg := denial(t, resp, b)
			if code != c.code || resp.Header.Get("x-should-retry") != "false" || c.code == "KEYS_UPSTREAM{login}" && !strings.Contains(msg, "agentbox attach login") {
				t.Errorf("%s: %s", c.mode, b)
			}
		}
		if c.mode == "429" && (resp.Header.Get("Anthropic-Ratelimit-Unified-Reset") != "1770000000" || !bytes.Contains(b, []byte("your plan's limit"))) {
			t.Errorf("the plan's own limit: %v %s", resp.Header, b)
		}
		if c.mode == "stream" && bytes.Contains(b, []byte("message_stop")) {
			t.Errorf("the stream was not cut: %s", b)
		}
	}
	var recs []byte
	for i := 0; ; i++ { // the ALERTs and DENYs go unwaited: 3 reflected logins, and a DENY each for login and reflect
		f.mu.Lock()
		kinds := map[string]int{}
		for _, a := range f.audits {
			kinds[fmt.Sprint(a["type"], "/", a["reason"])]++
		}
		recs = must(json.Marshal(f.audits))
		f.mu.Unlock()
		if kinds["LLM/<nil>"] == 6 && kinds["ALERT/reflect"] == 3 && kinds["DENY/<nil>"] == 2 {
			break
		}
		if i == 500 {
			t.Fatalf("audited %v", kinds)
		}
		time.Sleep(10 * time.Millisecond)
	}
	for _, l := range []string{"upstream 401: the login was refused", "upstream 403: the login was refused", "reply held the injected login"} {
		if !strings.Contains(logs.String(), l) {
			t.Errorf("keys logged no %q line: %s", l, logs)
		}
	}
	for what, b := range map[string][]byte{"a reply": got, "an audit record": recs, "a log line": []byte(logs.String())} {
		for _, s := range append(keyForms(madeUp), LoginHash(madeUp), "UPSTREAM-CANARY") {
			if bytes.Contains(b, []byte(s)) {
				t.Errorf("%s holds %.24s...", what, s)
			}
		}
	}
	if cr := (credential{madeUp, true}); strings.Contains(fmt.Sprintf("%v %+v %s", cr, cr, cr), LoginPrefix) {
		t.Errorf("a credential prints as %+v", cr)
	}
}

// #370: a session's login needs no API key on the box, and a request with none on the box's side still says so.
func TestLoginWithoutKey(t *testing.T) {
	f := newFixture(t, sseReply(stream...))
	f.s.Key = func(string) string { return "" }
	f.session(madeUp)
	if resp, b := f.ask(t, "POST", "/anthropic/v1/messages", ccBody, "Authorization", "Bearer "+madeUp); resp.StatusCode != 200 {
		t.Errorf("the login: %d %s", resp.StatusCode, b)
	}
	f.session("")
	resp, b := f.ask(t, "POST", "/anthropic/v1/messages", ccBody, "Authorization", "Bearer agentbox-placeholder")
	if code, _, _ := denial(t, resp, b); code != "KEYS_UPSTREAM{auth}" || f.vendor.count() != 1 {
		t.Errorf("no key: %d %s", resp.StatusCode, b)
	}
}

func TestValidLogin(t *testing.T) {
	for v, want := range map[string]bool{madeUp: true, madeUp2: true, LoginPrefix + strings.Repeat("~", 22): true, LoginPrefix + strings.Repeat("~", 21): false, LoginPrefix + strings.Repeat("a", 4096-len(LoginPrefix)): true,
		"": false, LoginPrefix + "01-short": false, " " + madeUp: false, madeUp + " ": false, madeUp + "\n": false, madeUp + "\x7f": false, madeUp + "\u00e9": false,
		"Bearer " + madeUp: false, "sk-ant-api03-" + strings.Repeat("a", 90): false, LoginPrefix + strings.Repeat("a", 4097-len(LoginPrefix)): false} {
		if ValidLogin(v) != want {
			t.Errorf("%q: want %v", v, want)
		}
	}
}
