package rootd

import (
	"encoding/base64"
	"log"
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

// approveLine answers one approve.sock line. Until #25, pending.get is not_found and pending.approve_webauthn
// refused, whatever the row.
func (s *server) approveLine(line []byte) reply {
	c, method, ok := decodeApprove(line)
	if !ok {
		s.approveRefused(method)
		return fail("bad_request")
	}
	switch c.op {
	case "pending.get":
		return fail("not_found")
	case "pending.approve_webauthn":
		return fail("refused")
	}
	return s.passkeyFinish(c)
}

// approveAlerts is what approve.sock's refusals have raised, in memory, so a refused line writes nothing to rootd.db:
// the last ALERT approve_method and the lines refused since it, and the last ntfy alert.
type approveAlerts struct {
	mu         sync.Mutex
	last, ntfy time.Time
	held       int
}

const (
	approveAlertEvery = time.Minute
	approveNtfyEvery  = time.Hour
)

// approveRefused counts one refused approve.sock line: an ALERT approve_method, naming method when it passed
// reMethod, at most one a minute, with the count of lines refused since the one before; and one ntfy alert an hour.
// flushApprove sends a count left once its minute is over.
func (s *server) approveRefused(method string) {
	a := &s.approveAlert
	a.mu.Lock()
	defer a.mu.Unlock()
	now := s.clock()
	a.held++
	if now.Sub(a.last) >= approveAlertEvery {
		s.approveALERT(method, a.held)
		a.last, a.held = now, 0
	}
	if now.Sub(a.ntfy) < approveNtfyEvery || s.cfg.Alert == nil {
		return
	}
	a.ntfy = now
	const msg = "rootd refused a call from approvald on approve.sock that is none of its three, so approvald may be compromised. " +
		"The ALERT approve_method records in the audit chain count every refused call; this alert comes at most once an hour."
	if err := s.cfg.Alert("agentbox: approvald", msg); err != nil {
		log.Printf("alert not queued: %v", err)
	}
}

// flushApprove sends the ALERT approve_method for the lines refused since the last one, once its minute is over: on
// rootd's 30 s timer, so the counts add up within 90 s.
func (s *server) flushApprove() {
	a := &s.approveAlert
	a.mu.Lock()
	defer a.mu.Unlock()
	if now := s.clock(); a.held > 0 && now.Sub(a.last) >= approveAlertEvery {
		s.approveALERT("", a.held)
		a.last, a.held = now, 0
	}
}

// approveALERT is one ALERT approve_method for n refused lines, the last of them naming method or "".
func (s *server) approveALERT(method string, n int) {
	rec := map[string]any{"type": "ALERT", "reason": "approve_method", "count": n}
	if method != "" {
		rec["method"] = method
	}
	log.Printf("ALERT approve_method: rootd refused %d calls from approvald on approve.sock (method %q)", n, method)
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
