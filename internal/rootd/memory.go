package rootd

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
)

// What a person does with the facts of shared memory (ARCHITECTURE.md §8, #958): look at them, release or reject one, and purge its
// text from the databases of the box. agentboxd has the facts, and checks each decision against the fact as it is then. rootd has
// the signatures and the audit records, and asks agentboxd on svc-gate.sock. A release and a purge need an approver's signature on
// the laptop. A reject only takes a text from agents, so it runs at once.

// allFacts is the key of the one lock of all decisions about facts (server.facts). A review has it from its read of the fact until
// the approval, with the fact's text, is stored; an approved decision from its Recheck to its RESULT. So no review stores a text
// that a purge has just removed.
const allFacts = "facts"

// factWait is how long a call waits for that lock. A var: tests lower it.
var factWait = 30 * time.Second

// factHold is an approved decision's hold of the lock. It waits for as long as another decision runs.
func (s *server) factHold(p pendingP) (unlock func()) {
	if p.Name != "memory.review" && p.Name != "memory.purge" {
		return func() {}
	}
	return s.facts.lock(allFacts)
}

// noGate is the refusal for want of an answer from agentboxd.
func noGate(detail string) *reviewRefusal { return &reviewRefusal{"gate_unavailable", detail} }

// askFacts sends agentboxd one call about facts. no is why it did nothing, or for a purge why that isn't done: a word that this
// call can end with, and never agentboxd's own text. lost says that nobody knows what the call did: no answer came, or none that
// holds.
func (s *server) askFacts(call string, req map[string]any) (rep map[string]any, no *reviewRefusal, lost bool) {
	if s.tasks == nil || s.tasks.cfg.Svc == nil {
		return nil, noGate(""), false
	}
	req["call"] = call
	rep, err := s.tasks.cfg.Svc("gate", req)
	if err != nil {
		log.Printf("%s: agentboxd: %v", call, err)
		return nil, noGate(""), true
	}
	word, text := str(rep, "reason"), str(rep, "error")
	switch want := map[string]string{"memory.release": memory.Active, "memory.reject": memory.Forgotten}[call]; {
	case rep["ok"] == true && str(rep, "state") == want:
		return rep, nil, false
	case rep["ok"] == true:
		word = ""
	case word == "no_fact", word == "no_agent", word == "gate_unavailable":
		return nil, &reviewRefusal{word: word}, false
	case word == "not_quarantined":
		i := slices.IndexFunc(factStates, func(state string) bool { return text == ops.MemoryRefusals[word]+": "+state })
		if i >= 0 {
			return nil, &reviewRefusal{word, factStates[i]}, false
		}
	case word == "purge_incomplete":
		if why := str(rep, "detail"); why == "" || slices.Contains(memory.Whys, why) {
			return nil, &reviewRefusal{word, why}, false
		}
	case word == ops.DeniedPolicy.String():
		return nil, &reviewRefusal{word, "policy doesn't let the fact's writer write there; agentboxd's journal names the rule"}, false
	case word == ops.PolicyError.String():
		return nil, &reviewRefusal{word, "policy can't decide about the fact's writer; agentboxd's journal says why"}, false
	case word == ops.EffectFailed.String():
		return nil, &reviewRefusal{word, "nothing changed; agentboxd's journal says why"}, false
	}
	return nil, badFact(call, "reason "+ops.Escape(cmp.Or(word, "none"))), true
}

var factStates = []string{memory.Quarantined, memory.Active, memory.Forgotten, memory.Expired}

// badFact is the refusal of an answer that doesn't hold. bad names what is wrong with it and holds nothing of a fact's text.
func badFact(call, bad string) *reviewRefusal {
	log.Printf("%s: agentboxd's answer doesn't hold: %s", call, bad)
	return noGate("its answer doesn't hold; rootd's journal says why")
}

// factMember is a member of a fact in agentboxd's answers, with its check. One whose name ends in ? may be missing.
type factMember struct {
	name string
	ok   func(any) bool
}

// factRow is a fact in a list, and factPage one alone. Its body is checked against its hash too (fact).
var (
	factRow = []factMember{{"id", ops.KindFact.Valid}, {"scope", ops.KindScope.Valid}, {"state", ops.KindFactState.Valid}, {"tainted", ops.KindBool.Valid},
		{"author", factAuthor}, {"task", ops.KindTask.Valid}, {"createdAt", ops.KindTime.Valid},
		{"expiresAt?", ops.KindTime.Valid}, {"bytes", ops.KindCount.Valid}, {"title", ops.KindTitle.Valid}}
	factPage = append(slices.Clip(factRow), factMember{"chain", factChain}, factMember{"trace", func(v any) bool { t, ok := v.(string); return ok && (t == "" || ids.Is(ids.Trace, t)) }},
		factMember{"bound", ops.KindBool.Valid}, factMember{"approvedBy?", texts(`[a-z][a-z0-9-]{0,31}:ssh`)}, factMember{"bodyHash", ops.KindDigest.Valid},
		factMember{"body", func(v any) bool { b, ok := v.(string); return ok && len(b) <= ops.MaxBody }})
)

var factAuthor = texts(`[a-z][a-z0-9-]{0,31}#[1-9][0-9]{0,8}`)

// texts checks for a string that re matches as a whole.
func texts(re string) func(any) bool {
	all := regexp.MustCompile(`^(?:` + re + `)$`)
	return func(v any) bool { t, ok := v.(string); return ok && all.MatchString(t) }
}

var factChainMember = texts(`human:[a-z_][a-z0-9_.-]{0,31}|agent:[a-z][a-z0-9-]{0,31}`)

func factChain(v any) bool {
	l, ok := v.([]any)
	return ok && len(l) >= 1 && len(l) <= ops.MaxChain && !slices.ContainsFunc(l, func(m any) bool { return !factChainMember(m) })
}

// badMember names a member of f that isn't as want has it, or is "".
func badMember(f map[string]any, want []factMember) string {
	n := 0
	for _, m := range want {
		name, may := strings.CutSuffix(m.name, "?")
		v, has := f[name]
		if has && !m.ok(v) || !has && !may {
			return name
		}
		if has {
			n++
		}
	}
	if n != len(f) {
		return "a member that no fact has"
	}
	return ""
}

// fact is the fact id as agentboxd has it now.
func (s *server) fact(id string) (map[string]any, *reviewRefusal) {
	rep, no, _ := s.askFacts("memory.get", map[string]any{"factId": id})
	if no != nil {
		if no.word == "purge_incomplete" {
			no.detail = "agentbox memory purge --id " + id // the person may have run another command
		}
		return nil, no
	}
	f, _ := rep["fact"].(map[string]any)
	bad, body := badMember(f, factPage), str(f, "body")
	switch {
	case bad != "":
	case f["id"] != id:
		bad = "id"
	case f["bodyHash"] != sha(body):
		bad = "bodyHash"
	case num(f, "bytes") != int64(len(body)):
		bad = "bytes"
	}
	if bad != "" {
		return nil, badFact("memory.get", bad)
	}
	return f, nil
}

// writers gives a fact's writer the name that a person sees: without the number while that agent is active, so a removed one shows
// as old#2, also when its name is in use again.
func (s *server) writers() (func(author string) string, *reviewRefusal) {
	all, err := accounts.List(s.db)
	if err != nil {
		return nil, factFailed(err)
	}
	active := map[string]string{}
	for _, a := range all {
		if a.Active {
			active[numbered(a)] = a.Name
		}
	}
	return func(author string) string { return cmp.Or(active[author], author) }, nil
}

func numbered(a accounts.Agent) string { return fmt.Sprintf("%s#%d", a.Name, a.N) }

// factFailed is the refusal for an error of rootd's own.
func factFailed(err error) *reviewRefusal {
	return &reviewRefusal{ops.EffectFailed.String(), "nothing changed: " + err.Error()}
}

// factList is memory.list{agent?, all?, after?}: a page of the facts that wait for a person, or of all, the oldest first. after is the
// last fact of the page before.
func (s *server) factList(r request) reply {
	if r.Agent != "" && !accounts.ValidName(r.Agent) || r.After != "" && !ids.Is(ids.Fact, r.After) {
		return fail("bad_request")
	}
	name, no := s.writers()
	if no != nil {
		return no.reply()
	}
	rep, no, _ := s.askFacts("memory.list", map[string]any{"agent": r.Agent, "all": r.All, "after": r.After})
	if no != nil {
		return no.reply()
	}
	facts, isList := rep["facts"].([]any)
	more, isBool := rep["more"].(bool)
	ended, has := rep["ended"]
	if !isList || !isBool || more && len(facts) == 0 || has && !ops.KindCount.Valid(ended) {
		return badFact("memory.list", "facts, more or ended").reply()
	}
	for _, v := range facts {
		f, _ := v.(map[string]any)
		if bad := badMember(f, factRow); bad != "" {
			return badFact("memory.list", bad).reply()
		}
		f["author"] = name(str(f, "author"))
	}
	out := reply{"ok": true, "facts": facts, "more": more}
	if has {
		out["ended"] = ended
	}
	return out
}

// factGet is memory.get{factId}: one fact in any state, with its text.
func (s *server) factGet(r request) reply {
	if !ids.Is(ids.Fact, r.FactID) {
		return fail("bad_request")
	}
	name, no := s.writers()
	if no != nil {
		return no.reply()
	}
	f, no := s.fact(r.FactID)
	if no != nil {
		return no.reply()
	}
	f["author"] = name(str(f, "author"))
	return reply{"ok": true, "fact": f}
}

// factReview is memory.review{factId, decision, bodyHash} by human user: a release makes the approval that shows the fact's text, and
// a reject runs at once. bodyHash is of the body that the person read.
func (s *server) factReview(r request, user string) reply {
	o, args := factArgs(r.Op, map[string]any{"factId": r.FactID, "decision": r.Decision, "bodyHash": r.BodyHash})
	if args == nil {
		return fail("bad_request")
	}
	if rep := s.fenceDeny(r.Op); rep != nil {
		return rep
	}
	unlock := s.facts.lockWithin(allFacts, factWait)
	if unlock == nil {
		return factBusy.reply()
	}
	defer unlock()
	if r.Decision == "release" {
		if no := s.factRuns(r.FactID, ""); no != nil {
			return no.reply()
		}
	}
	f, no := s.fact(r.FactID)
	if no == nil && f["bodyHash"] != r.BodyHash {
		no = &reviewRefusal{word: "no_fact"}
	}
	if no == nil {
		no = s.factAllows(f, r.Decision)
	}
	if no != nil {
		return no.reply()
	}
	if r.Decision == "reject" {
		return s.factNow(o, args, "memory.reject", memory.Forgotten, user)
	}
	agent, own := strings.CutPrefix(str(f, "scope"), "agent/")
	if !own {
		agent = "" // a project's fact is for all agents; for one agent's, the removal of that agent ends the approval
	}
	return s.factAsk(o, user, agent, args, releaseOf(f))
}

// factPurge is memory.purge{factId} by human user: the approval to delete the fact's text. When a purge of it has begun, it ends that
// one at once: an approver has signed it, and there is nothing left to show.
func (s *server) factPurge(r request, user string) reply {
	o, args := factArgs(r.Op, map[string]any{"factId": r.FactID})
	if args == nil {
		return fail("bad_request")
	}
	if rep := s.fenceDeny(r.Op); rep != nil {
		return rep
	}
	unlock := s.facts.lockWithin(allFacts, factWait)
	if unlock == nil {
		return factBusy.reply()
	}
	defer unlock()
	f, no := s.fact(r.FactID)
	switch {
	case no == nil:
		return s.factAsk(o, user, "", args, map[string]any{"bodyHash": f["bodyHash"], "scope": f["scope"], "state": f["state"]})
	case no.word == "purge_incomplete":
		return s.factNow(o, args, "memory.purge", "purged", user)
	}
	return no.reply()
}

// factAsk makes the approval, for an approver to sign on the laptop. Every refusal of a decision has a word.
func (s *server) factAsk(o ops.Op, user, agent string, args, bound map[string]any) reply {
	rep := s.humanP(o, user, agent, args, bound, nil)
	if rep["ok"] == true && fault.On("phone-tells") {
		box, _ := s.phoneReady()
		queueClick(s.db, "agentbox: an approval waits", str(rep, "pending")+" is "+o.Name, "https://"+box+"/#"+str(rep, "pending"))
	}
	if rep["ok"] != true && rep["reason"] == nil {
		rep["reason"] = ops.EffectFailed.String()
	}
	return rep
}

// factArgs are op's args if they are what the registry says, or nil.
func factArgs(op string, req map[string]any) (ops.Op, map[string]any) {
	o, _ := ops.Lookup(op)
	b, _ := json.Marshal(req)
	args, err := o.ValidateArgs(b)
	if err != nil {
		return o, nil
	}
	return o, args
}

// releaseOf is what the approval of f's release binds: all that the approver sees of it.
func releaseOf(f map[string]any) map[string]any {
	writer, _, _ := strings.Cut(str(f, "author"), "#")
	return map[string]any{"scope": f["scope"], "author": writer, "tainted": f["tainted"], "wsBound": f["bound"], "title": f["title"], "body": f["body"]}
}

// factAllows is why f's state, its date or its scope don't allow decision, or nil.
func (s *server) factAllows(f map[string]any, decision string) *reviewRefusal {
	state := str(f, "state")
	if t := num(f, "expiresAt"); state != memory.Forgotten && t != 0 && t <= s.clock().UnixMilli() {
		state = memory.Expired
	}
	if fault.On("release-forgotten") {
		return nil
	}
	if state != memory.Quarantined && (state != memory.Active || decision == "release") {
		return &reviewRefusal{"not_quarantined", state}
	}
	name, own := strings.CutPrefix(str(f, "scope"), "agent/")
	if decision != "release" || !own {
		return nil
	}
	a, err := accounts.Lookup(s.db, name)
	switch author := str(f, "author"); {
	case err != nil && !errors.Is(err, accounts.ErrNotFound):
		return factFailed(err)
	case err != nil, strings.HasPrefix(author, name+"#") && author != numbered(a): // its own note: a later agent of the name gets none
		return &reviewRefusal{word: "no_agent"}
	}
	return nil
}

var factBusy = &reviewRefusal{ops.Busy.String(), "another decision about this fact, or a purge, isn't done; try again in a minute"}

// factRuns is BUSY while an approved release or purge of the fact, other than row self, is executing. It runs, it waits for the lock
// that the caller has, or a crash left it: then only the sweep says what it did.
func (s *server) factRuns(fact, self string) *reviewRefusal {
	rows, err := s.pendingRows(`state = 'executing' AND id != ? AND json_extract(op, '$.name') IN ('memory.review', 'memory.purge')
		AND json_extract(op, '$.args.factId') = ?`, self, fact)
	switch {
	case err != nil:
		return factFailed(err)
	case len(rows) > 0:
		return factBusy
	}
	return nil
}

// factNow runs a decision that needs no signature, a reject or the end of a purge that has begun: INTENT, agentboxd's call, RESULT.
// With no ACK nothing changes. done is the fact's state then. When agentboxd doesn't answer, the RESULT is indeterminate, and the
// person runs the command again.
func (s *server) factNow(o ops.Op, args map[string]any, call, done, user string) reply {
	op, id := ids.New(ids.Op), str(args, "factId")
	if err := s.audit(map[string]any{"type": "INTENT", "opId": op, "name": o.Name, "origin": "admin", "args": ops.Classify(o.Args, args),
		"ts": time.Now().UnixMilli()}); err != nil {
		log.Printf("%s %s: nothing changed, for want of an ACK of the INTENT: %v", call, id, err)
		return (&reviewRefusal{word: "audit_unavailable"}).reply()
	}
	req := map[string]any{"factId": id}
	if h := str(args, "bodyHash"); h != "" {
		req["bodyHash"] = h
	}
	_, no, lost := s.askFacts(call, req)
	if call == "memory.purge" && no != nil && no.word == "no_fact" {
		no = nil // agentboxd has ended the purge by itself meanwhile
	}
	res := map[string]any{"type": "RESULT", "opId": op, "status": "executed"}
	switch {
	case lost:
		no = noGate("nobody knows yet whether the fact is " + done)
		res["status"], res["detail"] = "indeterminate", no.word
	case no != nil:
		res["status"], res["errorCode"], res["detail"] = "failed", ops.EffectFailed.String(), no.word+": "+no.Error()
	}
	err := s.audit(res)
	log.Printf("%s %s by %s: %s (%s)", call, id, user, res["status"], op)
	switch {
	case no != nil:
		return no.reply()
	case err != nil:
		return reply{"ok": false, "reason": "audit_unavailable", "id": id, "state": done, "error": "the fact is " + done + ", but auditd didn't ACK the RESULT: " + err.Error()}
	}
	return reply{"ok": true, "id": id, "state": done}
}

// releaseExec is memory.review's executor, for the release that an approver signed, and purgeExec memory.purge's. No agent asks for
// either.
type (
	releaseExec struct{}
	purgeExec   struct{}
)

func (releaseExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, denyOp("memory.review", floor(ops.FloorNever, "never_available", "memory.review"), "floor.admin")
}

func (purgeExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, denyOp("memory.purge", floor(ops.FloorNever, "never_available", "memory.purge"), "floor.admin")
}

// signedFact is the fact that row id's P releases, if it is still what the approver saw and still can be released.
func (s *server) signedFact(id string, p pendingP) (map[string]any, *reviewRefusal) {
	fact := str(p.args, "factId")
	if no := cmp.Or(s.factFenced(), s.factRuns(fact, id)); no != nil {
		return nil, no
	}
	f, no := s.fact(fact)
	if no != nil {
		return nil, no
	}
	saw := p.args["decision"] == "release" && p.args["bodyHash"] == f["bodyHash"]
	for k, v := range releaseOf(f) {
		saw = saw && p.bound[k] == v
	}
	if !saw {
		return nil, &reviewRefusal{word: "no_fact"}
	}
	return f, s.factAllows(f, "release")
}

// factFenced is BUSY while the quota fence is up, for a row that was approved before.
func (s *server) factFenced() *reviewRefusal {
	if s.fenced.Load() && !fault.On("fence-signed") {
		return &reviewRefusal{ops.Busy.String(), ops.ReviewRefusals["quota_fence"]}
	}
	return nil
}

func (releaseExec) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	_, no := s.signedFact(id, p)
	return s.factRefused(id, no)
}

// Recheck of a purge takes any state of the fact, also none: the daily sweep may have deleted it since the person asked, and its
// bytes can be in the file still.
func (purgeExec) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	no := s.factFenced()
	if no == nil {
		var f map[string]any
		if f, no = s.fact(str(p.args, "factId")); no == nil && f["bodyHash"] != p.bound["bodyHash"] {
			return s.factRefused(id, &reviewRefusal{word: "no_fact"})
		}
		if no != nil && (no.word == "no_fact" || no.word == "purge_incomplete") {
			no = nil
		}
	}
	return s.factRefused(id, no)
}

// factRefused ends an approved row before its INTENT because of no, or goes on without one. The row keeps the word and the text that
// pending.get shows.
func (s *server) factRefused(id string, no *reviewRefusal) reply {
	if no == nil {
		return nil
	}
	s.finish(id, "refused", no.word, map[string]any{"error": no.Error()})
	log.Printf("pending %s: refused %s: %s", id, no.word, no.Error())
	return reply{"ok": false, "id": id, "state": "refused", "reason": no.word, "error": no.Error()}
}

// Effect of a release: the TAINT of a tainted fact first. auditd then taints everyone who reads it, and until it has said so nobody
// can. Then agentboxd's release.
func (releaseExec) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	f, no := s.signedFact(id, p)
	if no != nil {
		return factEnded(p, no)
	}
	var signer string
	if err := s.db.QueryRow(`SELECT coalesce(signer, '') FROM pending WHERE id = ?`, id).Scan(&signer); err != nil {
		return factEnded(p, factFailed(err))
	}
	if !strings.HasSuffix(signer, ":ssh") {
		return factEnded(p, factFailed(errors.New("only a signature on the laptop releases a fact")))
	}
	if f["tainted"] == true {
		if err := s.audit(map[string]any{"type": "TAINT", "subject": "fact:" + str(f, "id"), "source": "task:" + str(f, "task")}); err != nil {
			return factEnded(p, &reviewRefusal{ops.AuditUnavailable.String(), "nothing was released: auditd didn't ACK that the fact is tainted: " + err.Error()})
		}
	}
	_, no, lost := s.askFacts("memory.release", map[string]any{"factId": f["id"], "bodyHash": f["bodyHash"], "approvedBy": signer})
	if lost {
		return effectOut{unknown: true}
	}
	return factEnded(p, no)
}

// Effect of a purge: rootd.db first, so that nothing is deleted if that fails, then agentboxd's.
func (purgeExec) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	fact := str(p.args, "factId")
	if no := s.dropReviews(id, fact); no != nil {
		return factEnded(p, no)
	}
	_, no, lost := s.askFacts("memory.purge", map[string]any{"factId": fact, "bodyHash": p.bound["bodyHash"]})
	if lost {
		return effectOut{unknown: true}
	}
	return factEnded(p, no)
}

// dropReviews takes the fact's title and body out of rootd.db, for the purge that is row purge. It ends each open review of the fact,
// which overwrites their texts (secure_delete), and empties the log. A release that is executing still has them.
func (s *server) dropReviews(purge, fact string) *reviewRefusal {
	reviews := func(states string) ([]string, error) {
		return s.pendingRows(`state IN (`+states+`) AND json_extract(op, '$.name') = 'memory.review' AND json_extract(op, '$.args.factId') = ?`, fact)
	}
	open, err := reviews(`'pending','approved'`)
	if fault.On("purge-reviews") {
		return nil
	}
	for _, id := range open {
		if rep := s.pendingDeny(request{ID: id}, "the purge "+purge+" of its fact"); rep["ok"] != true {
			log.Printf("pending %s: %v", id, rep["error"])
		}
	}
	var left []string
	if err == nil {
		left, err = reviews(`'pending','approved','executing'`)
	}
	if err == nil && len(left) == 0 && !fault.On("purge-rootd") {
		err = bus.Truncate("rootd.db", s.db)
	}
	switch {
	case errors.Is(err, bus.ErrBusy):
		return &reviewRefusal{ops.Busy.String(), "nothing was deleted: another process uses rootd.db; try again"}
	case err != nil:
		return &reviewRefusal{ops.EffectFailed.String(), "nothing was deleted: " + err.Error()}
	case len(left) > 0:
		return &reviewRefusal{ops.Busy.String(), "nothing was deleted: the review " + left[0] + " of this fact isn't over; try again in a minute"}
	}
	return nil
}

// factEnded is how the effect of a signed decision ended: well, or with no. The row says no's word. RESULT and the DENY record have a
// code, so EFFECT_FAILED for a word that is none.
func factEnded(p pendingP, no *reviewRefusal) effectOut {
	if no == nil {
		return effectOut{}
	}
	c, ok := ops.LookupCode(no.word)
	if !ok {
		c = ops.EffectFailed
	}
	return effectOut{d: floor(c, "", p.Name), detail: no.Error(), word: no.word}
}

// Reconcile of a release asks agentboxd for the fact: only a release gives one an approver.
func (releaseExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	f, no := s.fact(str(p.args, "factId"))
	switch {
	case no == nil && f["approvedBy"] != nil:
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	case no == nil:
		no = &reviewRefusal{ops.EffectFailed.String(), "nothing was released: the release never took place"}
	}
	return s.factSettled(row.ID, p, no)
}

// Reconcile of a purge asks for the fact too: it is gone, it is gone and the purge isn't done, or it is there.
// shortcut: gone counts as purged, also if rootd stopped before its call and the daily sweep took the fact since. That can leave a few
// bytes until the next purge of any fact. Send the purge again here if that ever matters; on a slow disk it must not go on for ever.
func (purgeExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	_, no := s.fact(str(p.args, "factId"))
	switch {
	case no == nil:
		no = &reviewRefusal{ops.EffectFailed.String(), "nothing was deleted: the purge never took place"}
	case no.word == "no_fact":
		return s.result(row.ID, p, "executed", ops.Denial{}, nil, "")
	}
	return s.factSettled(row.ID, p, no)
}

// factSettled ends a row whose effect didn't take place or isn't done. Without an answer of agentboxd's the row waits for the next
// sweep.
func (s *server) factSettled(id string, p pendingP, no *reviewRefusal) reply {
	if no.word == "gate_unavailable" {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": no.Error()}
	}
	return s.ended(id, p, factEnded(p, no))
}
