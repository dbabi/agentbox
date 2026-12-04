package rootd

import (
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"agentbox/internal/audit"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/resolve"
)

// §9's DENY producer rules, for rootd's resolver refusals, through audit.Coalescer: one record per (broker, code,
// entry) per minute, whose repeats reuse its id, and at most 500 records per broker per denyPeriod; past that, only a
// DENY_FLOOD count.
//
// shortcut: only the proxy's resolve names a task (keys and git requests carry none), so the cap runs per broker
// per hour and DENY_FLOOD goes at the hour's end; key it by task, with DENY_FLOOD at task.stop, once every broker
// names its task.
const denyPeriod = time.Hour

// newDenyAudit is rootd's DENY sender. A record is best-effort: a refusal is not an effect, so nothing waits on its
// ACK, and the journal line stays the fallback when auditd is down. Records go out from the coalescer's one goroutine
// (Run), so a broker looping on an unlisted name costs neither a goroutine nor an auditd fsync per request.
func newDenyAudit(send func(map[string]any) error) *audit.Coalescer {
	return &audit.Coalescer{Send: send, Period: denyPeriod}
}

// resolveCodes maps a resolver refusal reason to its §5.6 code and what (§6.2: the proxy maps them the same way).
var resolveCodes = map[string][2]string{
	resolve.NotAllowlisted: {"EGRESS_NOT_ALLOWLISTED", ""},
	resolve.NonPublic:      {"EGRESS_NAME_REJECTED", "non_public"},
	resolve.NoSuchName:     {"EGRESS_RESOLVE_FAILED", "no_such_name"},
	resolve.Unavailable:    {"EGRESS_RESOLVE_FAILED", "unavailable"},
}

// denyOf is the DENY record of one resolver refusal (§9): the broker is the enforcer, the entry is the subject (fields
// that fail their grammar are dropped, so auditd's schema check passes), and the address and check stay in detail.
// false: rootd's own ntfy_dst refresh, no broker's request, has no enforcer to name, so only the journal line (§6.1).
func denyOf(svc, entry, reason, detail string) (ops.DenyRecord, bool) {
	if svc == "ntfy" {
		return ops.DenyRecord{}, false
	}
	c, ok := resolveCodes[reason]
	if !ok {
		c = resolveCodes[resolve.Unavailable]
	}
	host, port, _ := strings.Cut(entry, ":")
	p, _ := strconv.ParseInt(port, 10, 64)
	r := ops.DenyRecord{ID: newDenyID(), Code: c[0], What: c[1], By: svc, Detail: detail}
	if sub := (ops.Subject{Host: host, Port: p}).Clean(); sub != (ops.Subject{}) {
		r.Subject = &sub
	}
	return r, true
}

// trunc keeps at most n bytes of valid UTF-8: a cut rune or invalid byte would come back from JSON as U+FFFD, 3 bytes,
// and push the detail over the sink's 1 KiB.
func trunc(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func newDenyID() string { return ids.New(ids.Denial) }
