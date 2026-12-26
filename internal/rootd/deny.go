package rootd

import (
	"encoding/json"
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

// denyAudit is the DENY record of each denial rootd returns to a task op (§9, #349), best-effort through
// audit.Coalescer: one per (task, code, what, subject) per 60 s, under the first one's id, which the reply then
// carries; a NEEDS_SIGNATURE's is under its pending id. A live task's records are its own group, at most 500 until
// task.stop flushes them with one DENY_FLOOD; a denial that names no live task goes to the hourly bucket and names no
// task. A cap's true reason, which the task never sees, comes in the reply's detail, which this takes out, and so is
// a BUSY's limit (an admission refusal's, #738): the record carries the denial's limit, else that one. Cedar's
// denials have agentboxd's record (#348), and ask.status writes no audit record.
func (s *server) denyAudit(r request, rep reply) {
	detail, _ := rep["detail"].(string)
	limit, hasLimit := rep["limit"].(int64)
	delete(rep, "detail")
	delete(rep, "limit")
	d, ok := rep["denial"].(ops.Denial)
	if !ok || d.By == "cedar" || r.Name == "ask.status" {
		return
	}
	var args map[string]json.RawMessage
	json.Unmarshal(r.Args, &args)
	rec := ops.DenyRecord{ID: d.ID, Code: d.Code, What: d.What, By: d.By, Op: d.Op, Detail: detail, Limit: d.Limit}
	if rec.Limit == nil && hasLimit {
		rec.Limit = &limit
	}
	if sub := ops.SubjectFrom(r.Name, args).Clean(); sub != (ops.Subject{}) {
		rec.Subject = &sub
	}
	c := s.denyHour
	if s.liveOf(r.Task, r.Agent) {
		rec.Task, rec.Agent, c = r.Task, r.Agent, s.denyTask
	} else if ids.Is(ids.Task, r.Task) && detail == "" {
		rec.Detail = "task " + r.Task + " is not live"
	}
	if c == nil {
		return
	}
	d.ID = c.Deny(rec)
	rep["denial"] = d
}

// denyRecord is the DENY record of a denial no task op's reply carries (§9): the effect of an approved row ended failed,
// or a human's binder refused (a file revert's, #28). Its detail holds GitHub's and git's text, for humans only.
func (s *server) denyRecord(d ops.Denial, task, agent, detail string) {
	rec := ops.DenyRecord{ID: d.ID, Code: d.Code, What: d.What, By: d.By, Op: d.Op, Task: task, Agent: agent, Subject: d.Subject, Detail: detail, Limit: d.Limit}
	c := s.denyHour
	if s.liveOf(task, agent) {
		c = s.denyTask
	}
	if c != nil {
		c.Deny(rec)
	}
}

// liveOf reports whether task is a live task_registry row of agent's, from the read pool: a miss reads it twice.
func (s *server) liveOf(task, agent string) bool {
	var x int
	return ids.Is(ids.Task, task) && s.reader().QueryRow(`SELECT 1 FROM task_registry WHERE task=? AND agent=? AND ended_at IS NULL`, task, agent).Scan(&x) == nil
}

// resolveCodes maps a resolver refusal reason to its §5.6 code and what (§6.2: the proxy maps them the same way).
var resolveCodes = map[string][2]string{
	resolve.NotAllowlisted: {"EGRESS_NOT_ALLOWLISTED", ""},
	resolve.NotInChain:     {"EGRESS_NOT_ALLOWLISTED", "chain"},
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
