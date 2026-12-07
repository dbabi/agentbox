package rootd

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

const (
	approvePnd = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"
	approveReg = "reg_01M90Q8680Y1Y2C05BDH67YDC0"
)

func b64(n int) string { return base64.RawURLEncoding.EncodeToString([]byte(strings.Repeat("x", n))) }

// approveJSON is one approve.sock line: m as JSON, with edit applied first.
func approveJSON(m map[string]any, edit func(map[string]any)) string {
	if edit != nil {
		edit(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func getLine(edit func(map[string]any)) string {
	return approveJSON(map[string]any{"op": "pending.get", "id": approvePnd}, edit)
}

func assertionLine(edit func(a map[string]any)) string {
	a := map[string]any{"credentialId": b64(16), "authenticatorData": b64(37), "clientDataJSON": b64(120), "signature": b64(70), "userHandle": b64(16)}
	if edit != nil {
		edit(a)
	}
	return approveJSON(map[string]any{"op": "pending.approve_webauthn", "id": approvePnd, "assertion": a}, nil)
}

func finishLine(edit func(r map[string]any)) string {
	r := map[string]any{"clientDataJSON": b64(140), "attestationObject": b64(300)}
	if edit != nil {
		edit(r)
	}
	return approveJSON(map[string]any{"op": "passkey.finish", "regId": approveReg, "response": r}, nil)
}

// #353: an approve.sock line decodes only as one of the three calls, strictly: one object, no key twice at any depth
// and nothing after it, exactly the call's keys, a pending id or a registration id, and each response field strict
// unpadded base64url in its range. The ALERT names the line's op only when it passes the method grammar.
func TestApproveDecode(t *testing.T) {
	long := "a" + strings.Repeat("b", 63)
	for _, c := range []struct {
		name, line, method string
		ok                 bool
	}{
		{"pending.get", getLine(nil), "pending.get", true},
		{"pending.approve_webauthn", assertionLine(nil), "pending.approve_webauthn", true},
		{"  ... with no userHandle", assertionLine(func(a map[string]any) { delete(a, "userHandle") }), "pending.approve_webauthn", true},
		{"  ... a 1023-byte credential id", assertionLine(func(a map[string]any) { a["credentialId"] = b64(1023) }), "pending.approve_webauthn", true},
		{"passkey.finish", finishLine(nil), "passkey.finish", true},
		{"  ... a 32 KiB attestation object", finishLine(func(r map[string]any) { r["attestationObject"] = b64(32 << 10) }), "passkey.finish", true},
		{"spaces around it", " \t" + getLine(nil) + " \r", "pending.get", true},
		// PLAN-G12's calls outside the three, each as rootd-admin.sock takes it
		{"pending.approve", `{"op":"pending.approve","id":"` + approvePnd + `","sig":"x"}`, "pending.approve", false},
		{"pending.list", `{"op":"pending.list"}`, "pending.list", false},
		{"task.new", `{"op":"task.new","agent":"claude","prompt":"x"}`, "task.new", false},
		{"passkey.confirm", `{"op":"passkey.confirm","args":{"regId":"` + approveReg + `"}}`, "passkey.confirm", false},
		{"approver.add", `{"op":"approver.add","args":{"name":"x","sshPub":"ssh-ed25519 AAAA"}}`, "approver.add", false},
		{"an unknown name", `{"op":"no.such.call","id":"` + approvePnd + `"}`, "no.such.call", false},
		{"a malformed line", `{"op":"pending.get","id":`, "", false},
		{"not JSON", "\x00\xff", "", false},
		{"an array", `[{"op":"pending.get"}]`, "", false},
		{"a string", `"pending.get"`, "", false},
		{"no op", `{"id":"` + approvePnd + `"}`, "", false},
		{"op not a string", `{"op":7,"id":"` + approvePnd + `"}`, "", false},
		{"an op in upper case, which the ALERT does not name", `{"op":"Pending.get","id":"` + approvePnd + `"}`, "", false},
		{"an op of 64 characters", `{"op":"` + long + `"}`, long, false},
		{"an op of 65, not named", `{"op":"` + long + `c"}`, "", false},
		{"an op with a control character", `{"op":"pending.get\u001b[2J"}`, "", false},
		{"op twice", `{"op":"pending.get","op":"pending.get","id":"` + approvePnd + `"}`, "", false},
		{"a key twice, nested", strings.Replace(finishLine(nil), `"attestationObject"`, `"clientDataJSON":"eA","attestationObject"`, 1), "", false},
		{"trailing data", getLine(nil) + "x", "", false},
		{"two objects", getLine(nil) + getLine(nil), "", false},
		{"an extra key", getLine(func(m map[string]any) { m["x"] = 1 }), "pending.get", false},
		{"a missing key", `{"op":"pending.approve_webauthn","id":"` + approvePnd + `"}`, "pending.approve_webauthn", false},
		{"id null", getLine(func(m map[string]any) { m["id"] = nil }), "pending.get", false},
		{"a registration id for pending.get", getLine(func(m map[string]any) { m["id"] = approveReg }), "pending.get", false},
		{"a lower-case id", getLine(func(m map[string]any) { m["id"] = strings.ToLower(approvePnd) }), "pending.get", false},
		{"a pending id for passkey.finish", strings.Replace(finishLine(nil), approveReg, approvePnd, 1), "passkey.finish", false},
		{"an assertion missing its signature", assertionLine(func(a map[string]any) { delete(a, "signature") }), "pending.approve_webauthn", false},
		{"an assertion with an extra field", assertionLine(func(a map[string]any) { a["type"] = "public-key" }), "pending.approve_webauthn", false},
		{"an assertion that is a string", approveJSON(map[string]any{"op": "pending.approve_webauthn", "id": approvePnd, "assertion": "x"}, nil),
			"pending.approve_webauthn", false},
		{"a padded field", assertionLine(func(a map[string]any) { a["signature"] = base64.URLEncoding.EncodeToString([]byte("xx")) }),
			"pending.approve_webauthn", false},
		{"standard base64", assertionLine(func(a map[string]any) { a["signature"] = "+/8" }), "pending.approve_webauthn", false},
		{"base64url with stray low bits", assertionLine(func(a map[string]any) { a["signature"] = "eB" }), "pending.approve_webauthn", false},
		{"a field that is a number", assertionLine(func(a map[string]any) { a["signature"] = 7 }), "pending.approve_webauthn", false},
		{"an empty userHandle", assertionLine(func(a map[string]any) { a["userHandle"] = "" }), "pending.approve_webauthn", false},
		{"a 36-byte authenticatorData", assertionLine(func(a map[string]any) { a["authenticatorData"] = b64(36) }), "pending.approve_webauthn", false},
		{"a 1024-byte credential id", assertionLine(func(a map[string]any) { a["credentialId"] = b64(1024) }), "pending.approve_webauthn", false},
		{"a 769-byte signature", assertionLine(func(a map[string]any) { a["signature"] = b64(769) }), "pending.approve_webauthn", false},
		{"a 65-byte userHandle", assertionLine(func(a map[string]any) { a["userHandle"] = b64(65) }), "pending.approve_webauthn", false},
		{"a response with no attestation object", finishLine(func(r map[string]any) { delete(r, "attestationObject") }), "passkey.finish", false},
		{"a response with the credential id beside it", finishLine(func(r map[string]any) { r["rawId"] = b64(16) }), "passkey.finish", false},
		{"an attestation object over 32 KiB", finishLine(func(r map[string]any) { r["attestationObject"] = b64(32<<10 + 1) }), "passkey.finish", false},
		{"a 769-byte client data", finishLine(func(r map[string]any) { r["clientDataJSON"] = b64(769) }), "passkey.finish", false},
		{"nested too deep", finishLine(func(r map[string]any) { r["clientDataJSON"] = map[string]any{"a": "b"} }), "", false},
	} {
		got, method, ok := decodeApprove([]byte(c.line))
		if ok != c.ok || method != c.method {
			t.Errorf("%s: ok %v, method %q; want %v, %q", c.name, ok, method, c.ok, c.method)
		}
		if ok && (got.op != c.method || got.id == "" && got.regID == "") {
			t.Errorf("%s: decoded %+v", c.name, got)
		}
	}
	c, _, _ := decodeApprove([]byte(finishLine(nil)))
	if c.regID != approveReg || string(c.parts["clientDataJSON"]) != strings.Repeat("x", 140) || len(c.parts["attestationObject"]) != 300 {
		t.Errorf("passkey.finish decoded to %+v", c)
	}
}

// approveRig is a rootd for approve.sock's own tests: rootd.db, a fake clock, and the records and alerts it raised.
type approveRig struct {
	s      *server
	clk    *fakeClock
	mu     sync.Mutex
	recs   []map[string]any
	alerts []string
}

func newApproveRig(t *testing.T) *approveRig {
	t.Helper()
	db, err := OpenDB(filepath.Join(t.TempDir(), "rootd.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	x := &approveRig{clk: &fakeClock{}}
	x.clk.set(time.Now().UnixMilli())
	x.s = &server{db: db, now: x.clk.now, cfg: Config{Tailscale: "/nonexistent/tailscale", Alert: func(title, msg string) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.alerts = append(x.alerts, title+": "+msg)
		return nil
	}}}
	x.s.audit = func(r map[string]any) error {
		x.mu.Lock()
		defer x.mu.Unlock()
		x.recs = append(x.recs, r)
		return nil
	}
	return x
}

// alertCounts waits a moment for the ALERTs, which go out on their own goroutines, then returns each one's count and
// method, in no fixed order, and the ntfy alerts.
func (x *approveRig) alertCounts() (counts []string, ntfy int) {
	time.Sleep(50 * time.Millisecond)
	x.mu.Lock()
	defer x.mu.Unlock()
	for _, r := range x.recs {
		if r["type"] == "ALERT" && r["reason"] == "approve_method" {
			counts = append(counts, fmt.Sprint(r["count"], " ", r["method"]))
		}
	}
	slices.Sort(counts)
	return counts, len(x.alerts)
}

// #353: each approve.sock reply holds fixed words only: pending.get of a row rootd doesn't hold is not_found,
// pending.approve_webauthn of one refused (with an ALERT phone_ineligible, #25), passkey.finish of a window rootd never
// opened is no_window, and anything else is bad_request; another line that decodes writes no ALERT.
func TestApproveSockReplies(t *testing.T) {
	x := newApproveRig(t)
	for _, c := range []struct{ line, want string }{
		{getLine(nil), `{"ok":false,"reason":"not_found"}`},
		{assertionLine(nil), `{"ok":false,"reason":"refused"}`},
		{finishLine(nil), `{"ok":false,"reason":"no_window"}`},
		{`{"op":"pending.approve","id":"` + approvePnd + `","sig":"x"}`, `{"ok":false,"reason":"bad_request"}`},
		{`{"op":"passkey.register","args":{"name":"boxadmin"}}`, `{"ok":false,"reason":"bad_request"}`},
		{"<script>", `{"ok":false,"reason":"bad_request"}`},
	} {
		out := x.s.lineFrom(sockApprove, peer{}, []byte(c.line))
		if string(out) != c.want+"\n" {
			t.Errorf("%s: %s", c.line, out)
		}
		var rep map[string]any
		if json.Unmarshal(out, &rep) != nil || len(rep) != 2 || !slices.Contains(ops.HumanReplies, fmt.Sprint(rep["reason"])) {
			t.Errorf("%s: not a fixed-word reply: %s", c.line, out)
		}
	}
	if counts, n := x.alertCounts(); fmt.Sprint(counts) != "[1 pending.approve]" || n != 2 {
		t.Errorf("ALERTs %v, ntfy %d", counts, n)
	}
	x.mu.Lock()
	ineligible := slices.ContainsFunc(x.recs, func(r map[string]any) bool { return r["reason"] == "phone_ineligible" && r["id"] == approvePnd })
	x.mu.Unlock()
	if !ineligible {
		t.Error("no ALERT phone_ineligible for the approval of a row rootd doesn't hold")
	}
	// a stopping rootd answers a fixed word too
	if rep := stopped(sockApprove, request{}); fmt.Sprint(rep) != "map[ok:false reason:refused]" {
		t.Errorf("stopping: %v", rep)
	}
}

// #353 PLAN-G12's counts: an ALERT approve_method for the first refused line, then at most one a minute, with the
// count of the lines refused since the one before, so the counts add up; flushApprove sends the last count once its
// minute is over. ntfy gets one alert an hour. A refused line writes nothing to rootd.db.
func TestApproveAlerts(t *testing.T) {
	x := newApproveRig(t)
	dump := func() string {
		rows, err := x.s.db.Query(`SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
		if err != nil {
			t.Fatal(err)
		}
		var tables []string
		for rows.Next() {
			var n string
			rows.Scan(&n)
			tables = append(tables, n)
		}
		rows.Close()
		var b strings.Builder
		for _, tb := range tables {
			var n int
			x.s.db.QueryRow(`SELECT count(*) FROM ` + tb).Scan(&n)
			fmt.Fprint(&b, tb, " ", n, "; ")
		}
		return b.String()
	}
	before := dump()
	bad := []string{`{"op":"pending.approve"}`, `{"op":"pending.list"}`, `{"op":"task.new"}`, `{"op":"passkey.confirm"}`, `{"op":"approver.add"}`,
		`{"op":"no.such.call"}`, `{"op":`}
	for _, l := range bad {
		x.s.lineFrom(sockApprove, peer{}, []byte(l))
	}
	if counts, n := x.alertCounts(); fmt.Sprint(counts) != "[1 pending.approve]" || n != 1 {
		t.Fatalf("after %d refused lines: ALERTs %v, ntfy %d", len(bad), counts, n)
	}
	x.clk.add(59_000)
	x.s.flushApprove()
	if counts, _ := x.alertCounts(); len(counts) != 1 {
		t.Errorf("a count sent before its minute: %v", counts)
	}
	x.clk.add(1_000)
	x.s.flushApprove()
	x.s.flushApprove()
	if counts, n := x.alertCounts(); fmt.Sprint(counts) != "[1 pending.approve 6 <nil>]" || n != 1 {
		t.Errorf("after the minute: ALERTs %v, ntfy %d", counts, n)
	}
	// the next refused line, right after that count, waits for its own minute; a new one after it names its method
	x.s.lineFrom(sockApprove, peer{}, []byte(`{"op":"x"}`))
	x.clk.add(60_000)
	x.s.lineFrom(sockApprove, peer{}, []byte(`{"op":"task.stop"}`))
	if counts, n := x.alertCounts(); fmt.Sprint(counts) != "[1 pending.approve 2 task.stop 6 <nil>]" || n != 1 {
		t.Errorf("a minute later: ALERTs %v, ntfy %d", counts, n)
	}
	x.clk.add(int64(time.Hour/time.Millisecond) - 120_000)
	x.s.lineFrom(sockApprove, peer{}, []byte(`{"op":"x"}`))
	if _, n := x.alertCounts(); n != 2 {
		t.Errorf("an hour after the first: %d ntfy alerts", n)
	}
	if after := dump(); after != before {
		t.Errorf("rootd.db changed: %s, then %s", before, after)
	}
}

// FuzzApproveLine: on any bytes, decodeApprove never panics; a method it names passes the grammar; a line it takes is
// one of the three calls, with its id or regId and each response field in range; and approveLine answers every line
// with one JSON line of two keys, ok false and a fixed word.
func FuzzApproveLine(f *testing.F) {
	for _, s := range []string{getLine(nil), assertionLine(nil), finishLine(nil), `{"op":"pending.approve"}`, `{"op":`, "", "{}",
		`{"op":"pending.get","id":"` + approvePnd + `","id":"x"}`, assertionLine(func(a map[string]any) { delete(a, "userHandle") })} {
		f.Add([]byte(s))
	}
	db, err := OpenDB(filepath.Join(f.TempDir(), "rootd.db"))
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { db.Close() })
	s := &server{db: db, cfg: Config{Tailscale: "/nonexistent/tailscale"}} // no audit and no alert: a fuzzed line must not pile up records
	f.Fuzz(func(t *testing.T, line []byte) {
		c, method, ok := decodeApprove(line)
		if method != "" && !reMethod.MatchString(method) {
			t.Fatalf("method %q", method)
		}
		if ok {
			want := map[string]b64Part{}
			switch c.op {
			case "pending.get":
				ok = ids.Is(ids.Pending, c.id) && c.regID == "" && c.parts == nil
			case "pending.approve_webauthn":
				ok, want = ids.Is(ids.Pending, c.id) && c.regID == "", assertionParts
			case "passkey.finish":
				ok, want = ids.Is(ids.Reg, c.regID) && c.id == "", finishParts
			default:
				ok = false
			}
			for k, b := range c.parts {
				if p, known := want[k]; !known || len(b) < p.min || len(b) > p.max {
					ok = false
				}
			}
			if !ok || method != c.op {
				t.Fatalf("took %q as %+v, method %q", line, c, method)
			}
		}
		out := s.lineFrom(sockApprove, peer{}, line)
		var rep map[string]any
		if json.Unmarshal(out, &rep) != nil || len(rep) != 2 || rep["ok"] != false || !slices.Contains(ops.HumanReplies, fmt.Sprint(rep["reason"])) ||
			strings.Count(string(out), "\n") != 1 {
			t.Fatalf("reply %q", out)
		}
	})
}
