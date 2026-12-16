package audit

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ids"
)

// #736: each milestone 7 ALERT reason comes from rootd only, with exactly its keys: another producer is NOT_ALLOWED,
// with a journal line, and a key missing, added or in another case is BAD_RECORD. An earlier reason keeps its
// producers.
func TestAlertReasons(t *testing.T) {
	b := newBox(t)
	var logged []string
	b.s.Logf = func(f string, a ...any) { logged = append(logged, fmt.Sprintf(f, a...)) }
	if len(alertKeys) != 18 {
		t.Fatalf("%d milestone 7 ALERT reasons, want 18", len(alertKeys))
	}
	rec := func(reason string, keys []string) string {
		m := map[string]any{"type": "ALERT", "reason": reason}
		for i, k := range keys {
			m[k] = map[bool]any{true: "x", false: i}[i%2 == 0]
		}
		r, _ := json.Marshal(m)
		return string(r)
	}
	for _, reason := range slices.Sorted(maps.Keys(alertKeys)) {
		keys := alertKeys[reason]
		b.ok(rootdProducer, rec(reason, keys))
		for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
			n := len(logged)
			b.nack(p, rec(reason, keys), CodeNotAllowed)
			if len(logged) == n || !strings.Contains(logged[len(logged)-1], "comes only from rootd") {
				t.Errorf("ALERT %s from %s: refused with no journal line", reason, p)
			}
		}
		b.nack(rootdProducer, rec(reason, append(slices.Clone(keys), "extra")), CodeBadRecord)
		if len(keys) > 0 {
			b.nack(rootdProducer, rec(reason, keys[1:]), CodeBadRecord)
			b.nack(rootdProducer, rec(reason, append(slices.Clone(keys[1:]), strings.ToUpper(keys[0][:1])+keys[0][1:])), CodeBadRecord)
		}
	}
	// os_update_held's own reason is why: a second reason key would repeat the record's
	b.nack(rootdProducer, `{"type":"ALERT","reason":"os_update_held","held":["hello"],"closureHash":"x","reason":"disk"}`, CodeBadRecord)
	b.ok("keys", `{"type":"ALERT","source":"keys","reason":"reflect","task":"task:T1","agent":"a","where":"body"}`)
	if n := len(b.reasons("ALERT")); n != len(alertKeys)+1 {
		t.Errorf("%d ALERT records in the log, want %d", n, len(alertKeys)+1)
	}
	b.verify()
}

// #736, w3-auditd's CONNECT check: an app's tunnel is a CONNECT record {app, owner, host, port, class: untrusted} from
// the proxy only. It raises no taint row: an app is no taint subject.
func TestConnectRecord(t *testing.T) {
	b := newBox(t)
	const good = `{"type":"CONNECT","app":7,"owner":"claude#3","host":"api.example.com","port":443,"class":"untrusted"}`
	rows := func() int {
		var n int
		if err := b.s.db.QueryRow("SELECT count(*) FROM taint").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := rows()
	b.ok("proxy", good)
	for _, p := range []string{rootdProducer, "agentboxd", "keys", "git"} {
		b.nack(p, good, CodeNotAllowed)
	}
	for _, bad := range []string{
		strings.Replace(good, `"untrusted"`, `"trusted"`, 1),
		strings.Replace(good, `"app":7`, `"app":0`, 1),
		strings.Replace(good, `"app":7`, `"app":1000`, 1),
		strings.Replace(good, `"app":7`, `"app":"7"`, 1),
		strings.Replace(good, `"claude#3"`, `"claude"`, 1),
		strings.Replace(good, `"claude#3"`, `"Claude#3"`, 1),
		strings.Replace(good, `"api.example.com"`, `"10.0.0.1"`, 1),
		strings.Replace(good, `"port":443`, `"port":0`, 1),
		strings.Replace(good, `"port":443`, `"port":443.5`, 1),
		strings.Replace(good, `,"class":"untrusted"`, ``, 1),
		strings.Replace(good, `}`, `,"task":"task:T1"}`, 1),
		strings.Replace(good, `"host"`, `"Host"`, 1),
	} {
		b.nack("proxy", bad, CodeBadRecord)
	}
	if n := rows(); n != before {
		t.Errorf("a CONNECT record raised taint: %d rows, %d before", n, before)
	}
	if n := len(b.reasons("CONNECT")); n != 1 {
		t.Errorf("%d CONNECT records in the log, want 1", n)
	}
	b.verify()
}

// #736: keys' local LLM record is ACKed, and NACKed when it says requestTainted: false for a task the ledger has
// tainted, by its own row or through a workspace it writes, so keys never serves a tainted task's request as a clean
// one's. A vendor record has no requestTainted and is not checked.
func TestLLMRequestTainted(t *testing.T) {
	b := newBox(t)
	clean, dirty, viaWS, ses := ids.New(ids.Task), ids.New(ids.Task), ids.New(ids.Task), ids.New(ids.Session)
	llm := func(task string, rt any) string {
		m := map[string]any{"type": "LLM", "task": task, "agent": "ga", "vendor": "local", "endpoint": "/v1/chat/completions", "model": "local"}
		if rt != nil {
			m["requestTainted"] = rt
		}
		r, _ := json.Marshal(m)
		return string(r)
	}
	b.ok("proxy", `{"type":"TAINT","subject":"task:`+dirty+`","source":"connect:example.com"}`)
	b.ok(rootdProducer, `{"type":"WRITER_ADD","workspace":"workspace:ga#1","holder":"task:`+viaWS+`"}`)
	b.ok("proxy", `{"type":"TAINT","subject":"workspace:ga#1","source":"connect:example.com"}`)
	b.ok("keys", llm(clean, false))
	b.ok("keys", llm(ses, false))
	b.ok("keys", llm(dirty, true))
	b.ok("keys", llm(dirty, nil)) // a vendor request's record
	for _, task := range []string{dirty, viaWS} {
		if r := b.nack("keys", llm(task, false), CodeBadRecord); !strings.Contains(r.Detail, "ledger has tainted") {
			t.Errorf("%s: %+v", task, r)
		}
	}
	b.nack("keys", llm("task:T1", false), CodeBadRecord)
	b.nack("keys", llm(clean, "false"), CodeBadRecord)
	b.nack("keys", strings.Replace(llm(clean, false), "requestTainted", "RequestTainted", 1), CodeBadRecord)
	b.nack("proxy", llm(clean, false), CodeNotAllowed)
	if n := len(b.reasons("LLM")); n != 4 {
		t.Errorf("%d LLM records in the log, want 4", n)
	}
	b.verify()
}
