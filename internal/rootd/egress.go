package rootd

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/resolve"
)

// A new proxy host (ARCHITECTURE.md §4.2 Workspace credential scan, §5.3, §5.4, §6.2, #359) is one CLI-only P that an
// approver signs on the laptop: an agent's net.allow_domain for its own list, or a human's agentbox egress allow for an
// agent's list or common.list. A deputy host goes only on an agent's list, and only a human asks for one.

// egressOp is net.allow_domain's executor.
type egressOp struct{}

// egressBound is net.allow_domain's bound inputs: the entry, the list it goes on (an agent's name, or common for
// common.list) and how many credentials in the workspaces that list reaches worked against the host when P was made.
type egressBound struct {
	Host    string `json:"host"`
	Port    uint16 `json:"port"`
	Agent   string `json:"agent"`
	Secrets int    `json:"secrets"`
}

func (b egressBound) entry() resolve.Entry { return resolve.Entry{Host: b.Host, Port: b.Port} }

// list is the agent EditList takes for b's list: "" for common.list.
func (b egressBound) list() string {
	if b.Agent == "common" {
		return ""
	}
	return b.Agent
}

// Bind is net.allow_domain's binder (§5.3), after the floor's own first check, which bindOp makes for every entry point:
// an LLM vendor host, lowercased with one trailing dot trimmed, is FLOOR_NEVER{vendor_host}. Then, in order: host:port
// must parse (resolve.ParseEntry), else INVALID_ARGS; an entry on common.list or the caller's own list answers
// {ok, result: {alreadyAllowed}} itself, with no row; a deputy host, on any port, is HUMAN_ONLY{deputy_host}. No denial
// here names a subject. Otherwise P's args are {host, port, reason}, the host in lowercase, and P binds the entry, the
// agent from rootd's own row and the hits of its workspace's last credential scan that work against the host (§4.2).
// It reads the lists and rootd.db alone, so a quote runs it whole. A quote's left-out host or port passes the parse with
// a stand-in, and the list check, which can only lower the price, prices its worst case: not listed (§5.2 Quotes).
func (egressOp) Bind(s *server, c *bindCtx, args map[string]any) (binding, reply) {
	const op = "net.allow_domain"
	host, port := str(args, "host"), num(args, "port")
	noHost, noPort := c.absent(args, "host"), c.absent(args, "port")
	if noHost {
		host = "left-out.example"
	}
	if noPort {
		port = 443
	}
	e, err := resolve.ParseEntry(host + ":" + strconv.FormatInt(port, 10))
	if err != nil {
		return binding{}, deny(ops.Deny(ops.InvalidArgs, "", ops.Slots{Op: op, By: "floor", Expect: "valid"}), "floor.egress_entry")
	}
	if fault.On("bind-allows") {
		added, err := resolve.EditList(s.cfg.EgressDir, "proxy", c.row.agent, e, true)
		log.Printf("fault: %v %v", added, err)
	}
	l, err := resolve.LoadLists(s.cfg.EgressDir)
	if err != nil {
		log.Printf("%s task %s: the egress lists: %v", op, c.row.task, err)
		return binding{}, deny(floor(ops.EffectFailed, "", op), "floor.egress_lists")
	}
	if !noHost && !noPort && l.Allowed("proxy", c.row.agent, e) {
		return binding{}, reply{"ok": true, "result": map[string]any{"alreadyAllowed": true}}
	}
	if !noHost && slices.Contains(ops.DeputyHosts, e.Host) {
		return binding{}, deny(floor(ops.HumanOnly, "deputy_host", op), "floor.deputy_host")
	}
	n, err := 0, errors.New("rootd has no task registry")
	if s.tasks != nil {
		n, err = s.tasks.lastHits(c.row.agent, e.Host)
	}
	if err != nil {
		log.Printf("%s task %s: the workspace's last credential scan: %v", op, c.row.task, err)
		return binding{}, deny(floor(ops.EffectFailed, "", op), "floor.secret_scan")
	}
	a := maps.Clone(args)
	a["host"], a["port"] = e.Host, json.Number(strconv.Itoa(int(e.Port)))
	return binding{args: a, bound: map[string]any{"host": e.Host, "port": int64(e.Port), "agent": c.row.agent, "secrets": int64(n)}}, nil
}

// targets is a stored P's bound inputs and the agents whose workspaces its list reaches: the agent, which must still
// be active, or every active agent for common.list.
func (s *server) targets(bound json.RawMessage) (egressBound, []string, error) {
	var b egressBound
	switch {
	case json.Unmarshal(bound, &b) != nil:
		return b, nil, errors.New("the stored bound inputs do not parse")
	case s.tasks == nil:
		return b, nil, errors.New("rootd has no task registry, so no workspace credential scan")
	case b.Agent == "common":
		agents, err := s.activeAgents()
		if err != nil {
			return b, nil, fmt.Errorf("no agent list, so no workspace credential scan: %v", err)
		}
		return b, agents, nil
	}
	if _, err := s.tasks.cfg.Accounts.Lookup(b.Agent); err != nil {
		return b, nil, fmt.Errorf("agent %s: %v", b.Agent, err)
	}
	return b, []string{b.Agent}, nil
}

// Recheck is execute's re-check (§5.2): the list's agent still active, else EFFECT_FAILED; then a fresh scan of every
// workspace the list reaches, which must find the bound count of credentials that work against the host, else
// STALE{secrets_changed}; a scan that fails is EFFECT_FAILED. The scan leaves each workspace unchecked, so its agent's
// next task scans it again (§4.2).
func (egressOp) Recheck(s *server, id string, p pendingP, bound json.RawMessage) reply {
	b, agents, err := s.targets(bound)
	if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), err.Error())
	}
	found, failed, _ := s.tasks.grantScan(agents, b.Host)
	switch {
	case len(failed) > 0:
		return s.refusal(id, floor(ops.EffectFailed, "", p.Name), "the workspace credential scan of "+strings.Join(failed, ", ")+" failed")
	case len(found) != b.Secrets:
		return s.refusal(id, ops.Deny(ops.Stale, "secrets_changed", ops.Slots{Op: p.Name, By: "floor"}),
			fmt.Sprintf("the scan found %d credential(s) that work against %s, and P binds %d", len(found), b.Host, b.Secrets))
	}
	return nil
}

// Effect drops the acknowledgements of credentials for the host in the workspaces the list reaches (§4.2 Grant), then
// adds the entry to the list with one atomic rename, and refills the sets. Acks it can't all drop leave the list as it
// was.
func (egressOp) Effect(s *server, id string, p pendingP, bound json.RawMessage) effectOut {
	b, agents, err := s.targets(bound)
	if err == nil {
		err = s.tasks.dropAcks(agents, b.Host)
	}
	if err == nil {
		_, err = resolve.EditList(s.cfg.EgressDir, "proxy", b.list(), b.entry(), true)
	}
	if err != nil {
		return effectOut{d: floor(ops.EffectFailed, "", p.Name), detail: trunc(err.Error(), 1024), err: err}
	}
	if _, err := refill(s.db, s.svc); err != nil {
		log.Printf("pending %s: %s is on the %s list, but the refill failed: %v; the timer's refill tries again", id, b.entry(), b.Agent, err)
	}
	return effectOut{}
}

// Reconcile reads the list: the entry on it is executed; not on it, the effect never wrote it, and the row ends failed
// BUSY, so the task may ask again. A list that doesn't load is tried again later.
func (egressOp) Reconcile(s *server, row pendingRow, p pendingP) reply {
	var b egressBound
	l, err := resolve.LoadLists(s.cfg.EgressDir)
	if err == nil {
		err = json.Unmarshal(row.Bound, &b)
	}
	if err != nil {
		return reply{"ok": false, "id": row.ID, "state": "executing", "retry": true, "error": err.Error()}
	}
	if b.Agent == "common" && slices.Contains(l.Common, b.entry()) || slices.Contains(l.Agent[b.Agent], b.entry()) {
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	}
	return s.result(row.ID, p, "failed", floor(ops.Busy, "", p.Name), nil, "the entry is not on the list: the effect never wrote it")
}

// egressAdmin is egress.allow and egress.remove on rootd-admin.sock (§5.3, §6.2). --svc keys|git --entry edits
// service.list at once, audited (egressEdit): tasks reach those hosts only through their broker. --svc proxy is gone
// (#359): a proxy grant is the human-started P of egressAllow, and a removal from a proxy list, which can only narrow
// what tasks reach, runs at once, audited.
func (s *server) egressAdmin(r request, p peer) reply {
	bad := func(why string) reply { return reply{"ok": false, "reason": "bad_request", "error": why} }
	switch {
	case r.Svc == "proxy":
		return reply{"ok": false, "reason": "refused", "error": "nothing changed: --svc proxy is gone, since a proxy grant is signed now: run agentbox egress allow " +
			"[--agent A] HOST:PORT [--ack-secrets N], which waits for an approver's signature, or agentbox egress remove [--agent A] HOST:PORT"}
	case r.Svc != "":
		if r.Agent != "" || r.Host != "" || r.Port != 0 {
			return bad("--svc and --entry take no agent, host or port")
		}
		e, err := resolve.ParseEntry(r.Entry)
		if err != nil {
			return bad(err.Error())
		}
		return s.egressEdit(r.Op, r.Svc, "", e, map[string]any{"svc": r.Svc, "entry": e.String()})
	case r.Entry != "" || r.Op == "egress.remove" && r.AckSecrets != 0:
		return bad("--entry goes with --svc keys|git; a proxy list's edit takes a host, a port and an optional agent, and a grant an optional ackSecrets")
	}
	e, err := resolve.ParseEntry(r.Host + ":" + strconv.Itoa(r.Port))
	if err != nil {
		return bad(err.Error())
	}
	if r.Agent != "" && (!accounts.ValidName(r.Agent) || accounts.Reserved(r.Agent)) {
		return bad("agent " + strconv.Quote(r.Agent) + " is no agent name")
	}
	args := map[string]any{"host": e.Host, "port": int64(e.Port)}
	if r.Agent != "" {
		args["agent"] = r.Agent
	}
	if r.Op == "egress.remove" {
		return s.egressEdit(r.Op, "proxy", r.Agent, e, args)
	}
	return s.egressAllow(r, p, e)
}

// egressAllow is egress.allow{agent?, host, port, ackSecrets?} for a proxy list, in order: host:port parsed (by
// egressAdmin), no LLM vendor host, an active agent if named, an entry the list already has (or common.list, which
// reaches the agent too) {ok, changed: false}, and a deputy host only on an agent's list at port 443. Then the scan at
// a grant (§4.2): every workspace the list reaches, the agent's or every active agent's, which must pass --ack-secrets
// (grantRefusal). Last, a human-started net.allow_domain P with reason "", bound to the entry, the list (the agent, or
// common) and the hits the human acknowledged, as secrets: an approver signs it on the laptop, and its effect drops
// their acks and adds the entry (egressOp). Nothing changes until then.
func (s *server) egressAllow(r request, p peer, e resolve.Entry) reply {
	refused := func(why string) reply {
		return reply{"ok": false, "reason": "refused", "error": "nothing changed: " + why}
	}
	switch {
	case s.tasks == nil:
		return fail("bad_request")
	case slices.Contains(resolve.VendorHosts, e.Host):
		return refused(e.Host + " is an LLM vendor host: tasks reach it only through the keys broker (§6.2)")
	}
	agents, list := []string{r.Agent}, r.Agent
	if r.Agent == "" {
		list = "common"
	} else if _, err := s.tasks.cfg.Accounts.Lookup(r.Agent); err != nil {
		return reply{"ok": false, "reason": "not_found", "error": "nothing changed: agent " + r.Agent + ": " + err.Error()}
	}
	l, err := resolve.LoadLists(s.cfg.EgressDir)
	if err != nil {
		return refused("the egress lists do not load: " + err.Error())
	}
	if slices.Contains(l.Common, e) || r.Agent != "" && slices.Contains(l.Agent[r.Agent], e) {
		return reply{"ok": true, "changed": false}
	}
	if slices.Contains(ops.DeputyHosts, e.Host) && (r.Agent == "" || e.Port != 443) {
		return refused(e.Host + " is a deputy host: it fetches from any origin a request names, so it goes only on one agent's list, " +
			"at port 443: agentbox egress allow --agent A " + e.Host + ":443")
	}
	if r.Agent == "" {
		if agents, err = s.activeAgents(); err != nil {
			return reply{"ok": false, "reason": SecretScanFailed, "error": "nothing changed: no agent list, so no workspace credential scan: " + err.Error()}
		}
	}
	found, failed, canaries := s.tasks.grantScan(agents, e.Host) // #104: a workspace token for this host
	rep := grantRefusal(found, failed, r.AckSecrets, e.Host)     // the grant reaches running tasks at once (#222)
	if rep == nil {
		u, err := user.LookupId(strconv.Itoa(int(p.uid)))
		if err != nil {
			return reply{"ok": false, "error": fmt.Sprintf("nothing changed: uid %d names no user on this box, so the P can't name its human", p.uid)}
		}
		o, _ := ops.Lookup("net.allow_domain")
		rep = s.humanP(o, u.Username, r.Agent, map[string]any{"host": e.Host, "port": int64(e.Port), "reason": ""},
			map[string]any{"host": e.Host, "port": int64(e.Port), "agent": list, "secrets": int64(len(found))}, nil)
		if rep["ok"] == true && len(found) > 0 {
			rep["secrets"], rep["warning"] = found, "with "+e.Host+" allowed, a task can use "+grantWarning(found)+
				". Once the grant runs, tasks running then can use it at once, and the agent's next task is refused until it is removed or acknowledged again (--ack-secrets)"
		}
	}
	if len(canaries) > 0 {
		rep["canaries"] = canaries
	}
	return rep
}

// egressEdit is an egress edit rootd runs at once, audited (§9): INTENT, its ACK, the edit, RESULT, and then the
// refill, even with no RESULT ACK, so a removal still revokes. auditd down means the list stays as it is.
func (s *server) egressEdit(op, svc, agent string, e resolve.Entry, args map[string]any) reply {
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": op, "origin": "admin", "args": args, "ts": time.Now().UnixMilli()}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	changed, err := resolve.EditList(s.cfg.EgressDir, svc, agent, e, op == "egress.allow")
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", err.Error()
	}
	aerr := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail, "changed": changed})
	if err != nil {
		return reply{"ok": false, "error": "the list did not change: " + err.Error()}
	}
	rep := s.refill(request{Op: op, Svc: svc, Entry: e.String()})
	rep["changed"] = changed
	if aerr != nil {
		log.Printf("%s %s %s %s: RESULT not audited: %v", op, svc, agent, e, aerr)
		rep["ok"], rep["error"] = false, "the list changed, but its audit RESULT was not ACKed: "+aerr.Error()
	}
	return rep
}
