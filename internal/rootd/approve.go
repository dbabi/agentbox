package rootd

import (
	"encoding/base64"
	"log"
	"maps"
	"net"
	"regexp"
	"sync"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// approve.sock (ARCHITECTURE.md §2.1, §5.4 approve.sock calls, #353) is approvald's one channel to rootd, from uid
// agentbox-approve only. approvald may be compromised, so rootd treats every byte on it as hostile: each line, at most
// 64 KiB, must decode strictly into one of three calls, and every reply holds fixed words only (ops.HumanReplies).
// Anything else is bad_request, with an ALERT approve_method.

const (
	sockApprove     = "approve"
	maxApproveLine  = 64 << 10 // a line's bytes, its LF not counted
	maxApproveConns = 16       // approvald has at most 8 calls in flight (#354); more connections close at once
)

// approveCalls are the three calls approvald may make, each with the keys its line holds besides op.
var approveCalls = map[string][]string{
	"pending.get":              {"id"},
	"pending.approve_webauthn": {"id", "assertion"},
	"passkey.finish":           {"regId", "response"},
}

// reMethod is a method an ALERT may name; any other line's op is left out of it, since it may hold anything.
var reMethod = regexp.MustCompile(`^[a-z][a-z0-9_.]{0,63}$`)

// b64Part is one field of a WebAuthn response: unpadded base64url, with no other spelling of its bits, that decodes to
// min to max bytes.
type b64Part struct{ min, max int }

// assertionParts are pending.approve_webauthn's assertion fields, userHandle the one that may be absent. Each but the
// credential id fits a 1 KiB part of the audit record's sig (§9) as base64url; a credential id is 1 to 1023 bytes.
// finishParts are passkey.finish's response fields: the registration's client data and its attestation object, which
// rootd stores raw.
var (
	assertionParts = map[string]b64Part{"credentialId": {1, 1023}, "authenticatorData": {37, 768}, "clientDataJSON": {1, 768},
		"signature": {1, 768}, "userHandle": {1, 64}}
	finishParts = map[string]b64Part{"clientDataJSON": {1, 768}, "attestationObject": {1, 32 << 10}}
)

// approveCall is one approve.sock line that decoded: its call, its id or regId, and its response's fields, decoded.
type approveCall struct {
	op, id, regID string
	parts         map[string][]byte
}

// decodeApprove decodes one approve.sock line strictly: one JSON object, with no key twice at any depth and nothing
// after it, whose op is one of the three calls and whose other keys are exactly that call's, each in its grammar. A
// call's id is a pending id, its regId a registration id. method is the line's op when it passes reMethod, for the
// ALERT; ok is false for any line but such a call.
func decodeApprove(line []byte) (c approveCall, method string, ok bool) {
	v, err := ops.DecodeLimited(line, 2, 16)
	m, obj := v.(map[string]any)
	if err != nil || !obj {
		return c, "", false
	}
	op, _ := m["op"].(string)
	if reMethod.MatchString(op) {
		method = op
	}
	keys, known := approveCalls[op]
	if !known || len(m) != len(keys)+1 {
		return c, method, false
	}
	c.op = op
	for _, k := range keys {
		s, _ := m[k].(string)
		switch k {
		case "id":
			c.id, ok = s, ids.Is(ids.Pending, s)
		case "regId":
			c.regID, ok = s, ids.Is(ids.Reg, s)
		case "assertion":
			c.parts, ok = b64Parts(m[k], assertionParts, "userHandle")
		case "response":
			c.parts, ok = b64Parts(m[k], finishParts, "")
		}
		if !ok {
			return approveCall{}, method, false
		}
	}
	return c, method, true
}

// b64Parts decodes x, an object whose keys are want's, each a b64Part in its range; optional may be absent.
func b64Parts(x any, want map[string]b64Part, optional string) (map[string][]byte, bool) {
	m, ok := x.(map[string]any)
	if !ok {
		return nil, false
	}
	out := map[string][]byte{}
	for k, v := range m {
		p, known := want[k]
		s, str := v.(string)
		if !known || !str {
			return nil, false
		}
		b, err := base64.RawURLEncoding.Strict().DecodeString(s)
		if err != nil || len(b) < p.min || len(b) > p.max {
			return nil, false
		}
		out[k] = b
	}
	for k := range want {
		if _, has := out[k]; !has && k != optional {
			return nil, false
		}
	}
	return out, true
}

// approveLine answers one approve.sock line: pending.get and pending.approve_webauthn are the phone's (phone.go, #25),
// passkey.finish a registration's (passkeys.go).
func (s *server) approveLine(line []byte) reply {
	c, method, ok := decodeApprove(line)
	if !ok {
		s.approveRefused(method)
		return fail("bad_request")
	}
	switch c.op {
	case "pending.get":
		return s.phoneGet(c.id)
	case "pending.approve_webauthn":
		return s.phoneApprove(c)
	}
	return s.passkeyFinish(c)
}

// approveKind is one kind of refused approve.sock call that raises an ALERT: the ALERT's reason, and the title and
// text of its ntfy alert. A call refused for its line is approve_method; a phone approval of a row no phone may approve
// is phone_ineligible, and one whose assertion fails a check phone_assertion (#25).
type approveKind struct{ reason, title, msg string }

var (
	kindMethod = approveKind{"approve_method", "agentbox: approvald", "rootd refused a call from approvald on approve.sock that is " +
		"none of its three, so approvald may be compromised. The ALERT approve_method records in the audit chain count every refused call; " +
		"this alert comes at most once an hour."}
	kindIneligible = approveKind{"phone_ineligible", "agentbox: phone approval refused", "rootd refused a phone approval on approve.sock: " +
		"an approval of an op no phone may approve, or of a pending id rootd doesn't hold, or one whose assertion failed a check, so approvald " +
		"may be compromised. The ALERT phone_ineligible and phone_assertion records in the audit chain count every one; this alert comes at most once an hour."}
	kindAssertion = approveKind{"phone_assertion", kindIneligible.title, kindIneligible.msg}
)

// approveAlerts is what approve.sock's refusals have raised, in memory, so a refused call writes nothing to rootd.db:
// by reason, the last ALERT and the calls refused since it, and by ntfy title, the last ntfy alert.
type approveAlerts struct {
	mu         sync.Mutex
	last, ntfy map[string]time.Time
	held       map[string]int
}

const (
	approveAlertEvery = time.Minute
	approveNtfyEvery  = time.Hour
)

// approveRefused counts one refused approve.sock line: an ALERT approve_method, naming method when it passed reMethod.
func (s *server) approveRefused(method string) {
	more := map[string]any{}
	if method != "" {
		more["method"] = method
	}
	s.refusedCall(kindMethod, more)
}

// refusedCall counts one refused approve.sock call of kind k: an ALERT k.reason with more, at most one a minute, with
// the count of the calls refused since the one before; and one ntfy alert of each title an hour. flushApprove sends a
// count left once its minute is over.
func (s *server) refusedCall(k approveKind, more map[string]any) {
	a := &s.approveAlert
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.held == nil {
		a.last, a.ntfy, a.held = map[string]time.Time{}, map[string]time.Time{}, map[string]int{}
	}
	now := s.clock()
	a.held[k.reason]++
	if now.Sub(a.last[k.reason]) >= approveAlertEvery {
		s.approveALERT(k.reason, more, a.held[k.reason])
		a.last[k.reason], a.held[k.reason] = now, 0
	}
	if now.Sub(a.ntfy[k.title]) < approveNtfyEvery || s.cfg.Alert == nil {
		return
	}
	a.ntfy[k.title] = now
	if err := s.cfg.Alert(k.title, k.msg); err != nil {
		log.Printf("alert not queued: %v", err)
	}
}

// flushApprove sends each reason's ALERT for the calls refused since its last one, once its minute is over: on
// rootd's 30 s timer, so the counts add up within 90 s.
func (s *server) flushApprove() {
	a := &s.approveAlert
	a.mu.Lock()
	defer a.mu.Unlock()
	now := s.clock()
	for reason, n := range a.held {
		if n > 0 && now.Sub(a.last[reason]) >= approveAlertEvery {
			s.approveALERT(reason, nil, n)
			a.last[reason], a.held[reason] = now, 0
		}
	}
}

// approveALERT is one ALERT reason for n refused calls, with more: what the last of them named, or nothing.
func (s *server) approveALERT(reason string, more map[string]any, n int) {
	rec := map[string]any{"type": "ALERT", "reason": reason, "count": n}
	maps.Copy(rec, more)
	log.Printf("ALERT %s: rootd refused %d calls from approvald on approve.sock %v", reason, n, more)
	if s.audit != nil {
		go s.audit(rec)
	}
}

// connSet is the open approve.sock connections, at most maxApproveConns.
type connSet struct {
	mu sync.Mutex
	m  map[*net.UnixConn]bool
}

// add takes c unless max are open already.
func (cs *connSet) add(c *net.UnixConn, max int) bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if len(cs.m) >= max {
		return false
	}
	if cs.m == nil {
		cs.m = map[*net.UnixConn]bool{}
	}
	cs.m[c] = true
	return true
}

func (cs *connSet) del(c *net.UnixConn) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.m, c)
}

// closeAll ends every open connection: passkey.register's, before it opens a window, so no approvald from before
// approvald's restart keeps one.
func (cs *connSet) closeAll() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for c := range cs.m {
		c.Close()
	}
}
