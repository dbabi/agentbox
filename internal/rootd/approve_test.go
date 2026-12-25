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

	"agentbox/internal/approvald/wire"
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

// alertCounts waits for n ALERTs, which go out on their own goroutines, then returns each one's count and method, in no
// fixed order, and the ntfy alerts.
func (x *approveRig) alertCounts(n int) (counts []string, ntfy int) {
	untilEnough(func() bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		counts, ntfy = nil, len(x.alerts)
		for _, r := range x.recs {
			if r["type"] == "ALERT" && r["reason"] == "approve_method" {
				counts = append(counts, fmt.Sprint(r["count"], " ", r["method"]))
			}
		}
		return len(counts) >= n
	})
	slices.Sort(counts)
	return counts, ntfy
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
	if counts, n := x.alertCounts(1); fmt.Sprint(counts) != "[1 pending.approve]" || n != 2 {
		t.Errorf("ALERTs %v, ntfy %d", counts, n)
	}
	if !eventually(func() bool {
		x.mu.Lock()
		defer x.mu.Unlock()
		return slices.ContainsFunc(x.recs, func(r map[string]any) bool { return r["reason"] == "phone_ineligible" && r["id"] == approvePnd })
	}) {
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
	if counts, n := x.alertCounts(1); fmt.Sprint(counts) != "[1 pending.approve]" || n != 1 {
		t.Fatalf("after %d refused lines: ALERTs %v, ntfy %d", len(bad), counts, n)
	}
	x.clk.add(59_000)
	x.s.flushApprove()
	if counts, _ := x.alertCounts(1); len(counts) != 1 {
		t.Errorf("a count sent before its minute: %v", counts)
	}
	x.clk.add(1_000)
	x.s.flushApprove()
	x.s.flushApprove()
	if counts, n := x.alertCounts(2); fmt.Sprint(counts) != "[1 pending.approve 6 <nil>]" || n != 1 {
		t.Errorf("after the minute: ALERTs %v, ntfy %d", counts, n)
	}
	// the next refused line, right after that count, waits for its own minute; a new one after it names its method
	x.s.lineFrom(sockApprove, peer{}, []byte(`{"op":"x"}`))
	x.clk.add(60_000)
	x.s.lineFrom(sockApprove, peer{}, []byte(`{"op":"task.stop"}`))
	if counts, n := x.alertCounts(3); fmt.Sprint(counts) != "[1 pending.approve 2 task.stop 6 <nil>]" || n != 1 {
		t.Errorf("a minute later: ALERTs %v, ntfy %d", counts, n)
	}
	x.clk.add(int64(time.Hour/time.Millisecond) - 120_000)
	x.s.lineFrom(sockApprove, peer{}, []byte(`{"op":"x"}`))
	if _, n := x.alertCounts(4); n != 2 {
		t.Errorf("an hour after the first: %d ntfy alerts", n)
	}
	if after := dump(); after != before {
		t.Errorf("rootd.db changed: %s, then %s", before, after)
	}
}

// FuzzApproveLine: on any bytes, wire.DecodeLine never panics; a method it names passes the grammar; a line it takes is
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
		c, method, ok := wire.DecodeLine(line)
		if method != "" && !wire.MethodOK(method) {
			t.Fatalf("method %q", method)
		}
		if ok {
			want := map[string]wire.Part{}
			switch c.Op {
			case "pending.get":
				ok = ids.Is(ids.Pending, c.ID) && c.RegID == "" && c.Parts == nil
			case "pending.approve_webauthn":
				ok, want = ids.Is(ids.Pending, c.ID) && c.RegID == "", wire.AssertionParts
			case "passkey.finish":
				ok, want = ids.Is(ids.Reg, c.RegID) && c.ID == "", wire.FinishParts
			default:
				ok = false
			}
			for k, b := range c.Parts {
				if p, known := want[k]; !known || len(b) < p.Min || len(b) > p.Max {
					ok = false
				}
			}
			if !ok || method != c.Op {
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
