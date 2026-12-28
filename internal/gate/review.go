package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"slices"
	"strings"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
)

// What a person does with the facts of shared memory (ARCHITECTURE.md §8, #958). rootd asks for it on svc-gate.sock: it has the
// signature and the audit records, and agentboxd has the facts. So agentboxd checks each decision once more against the fact as
// it is now, and policy decides a release as it decides a write.

// maxList is the bytes of an answer to memory.list. factWait is how long a change of facts waits for its turn, and purgeWait
// how long a purge does until it begins; rootd waits three minutes more for its end (svcWait there). Vars: tests lower them.
var (
	maxList   = 64 << 10
	factWait  = 10 * time.Second
	purgeWait = time.Minute
)

// factReq is what a call about facts names, beside an agent.
type factReq struct {
	FactID, BodyHash, ApprovedBy, After string
	All                                 bool
	Epoch                               int64
}

// factRow is a fact in a list, and factPage is one alone. The scope has no agent's number, and the author has.
type factRow struct {
	ID        string `json:"id"`
	Scope     string `json:"scope"`
	State     string `json:"state"`
	Tainted   bool   `json:"tainted"`
	Author    string `json:"author"`
	Task      string `json:"task"`
	CreatedAt int64  `json:"createdAt"`
	ExpiresAt int64  `json:"expiresAt,omitempty"`
	Bytes     int64  `json:"bytes"` // of the body
	Title     string `json:"title"`
}

type factPage struct {
	factRow
	Chain      []string `json:"chain"`
	Trace      string   `json:"trace"`
	Bound      bool     `json:"bound"`
	ApprovedBy string   `json:"approvedBy,omitempty"`
	BodyHash   string   `json:"bodyHash"`
	Body       string   `json:"body"`
}

func rowOf(f memory.Fact, size int64) factRow {
	return factRow{f.ID, unnumbered(f.Scope), f.State, f.Tainted, f.Author, f.Meta.Task, f.Created, f.Expires, size, f.Title}
}

// signerRe is an approver's key on the laptop, as rootd names a signer. A passkey signs no release.
var signerRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}:ssh$`)

var badCall = map[string]any{"ok": false, "error": "bad request"}

// factCall answers each of rootd's calls about facts. n is agent's number, which only the calls about its workspace need.
func (s *Server) factCall(call, agent string, n int, r factReq, gone func() bool) map[string]any {
	switch now := time.Now(); call {
	case "memory.list":
		if agent != "" && !agentRe.MatchString(agent) || r.After != "" && !ids.Is(ids.Fact, r.After) {
			return badCall
		}
		left, err := s.endForPerson("", now)
		if err != nil {
			return factRefusal(call, r.After, err)
		}
		rep, err := s.listFacts(agent, r, now)
		if err != nil {
			return factRefusal(call, r.After, err)
		}
		if left {
			rep["left"] = true
		}
		return rep
	case "memory.counts":
		authors, err := s.memory.Counts(now)
		if err != nil {
			return factRefusal(call, "", err)
		}
		return map[string]any{"ok": true, "authors": authors}
	case "memory.bound", "memory.digest":
		if !agentRe.MatchString(agent) || n < 1 || n > accounts.MaxN || call == "memory.bound" && r.Epoch < 1 || r.After != "" && !ids.Is(ids.Fact, r.After) {
			return badCall
		}
		rep, err := s.notes(call, accounts.WorkspaceSubject(agent, accounts.UIDBase+n), r, now)
		if err != nil {
			return factRefusal(call, "", err)
		}
		return rep
	case "memory.fault":
		return map[string]any{"ok": s.memory.End(accounts.WorkspaceSubject(agent, accounts.UIDBase+n), 1<<40, now) == nil}
	default:
		return s.oneFact(call, r, now, gone)
	}
}

// endForPerson runs endBindings before a person sees facts, or with an id sees or decides about that one, so a fact whose epoch has
// ended is one that waits. Without auditd the call goes on with the facts as they are, and left says so. An error says that a purge has
// the store, or that it doesn't open.
func (s *Server) endForPerson(id string, now time.Time) (left bool, _ error) {
	_, err := s.endBindings(true, id, now)
	if errors.Is(err, memory.ErrNoUse) {
		return false, err
	}
	if err != nil {
		log.Print(err)
	}
	return err != nil, nil
}

// listFacts is memory.list: as many facts as fit in maxList, the oldest first, and whether there are more.
func (s *Server) listFacts(agent string, r factReq, now time.Time) (map[string]any, error) {
	facts, size := []json.RawMessage{}, len(`{"ended":9007199254740991,"facts":[],"more":false,"ok":true}`)
	var bad error
	more, ended, err := s.memory.List(agent, r.All, r.After, now, func(f memory.Fact, n int64) bool {
		var b []byte
		if b, bad = json.Marshal(rowOf(f, n)); bad != nil {
			return false
		}
		if size += len(b) + 1; size > maxList {
			return false
		}
		facts = append(facts, b)
		return true
	})
	rep := map[string]any{"ok": true, "facts": facts, "more": more}
	if !r.All && ended > 0 {
		rep["ended"] = ended
	}
	return rep, errors.Join(err, bad)
}

// notes is memory.bound, the notes of one epoch of workspace and how many facts of an import are bound to it beside them (#117),
// and memory.digest, how many notes are new since a fact and the newest of them (#963). Neither is an operation of the agent, so
// neither ends an epoch's notes: rootd has asked auditd by itself.
func (s *Server) notes(call, workspace string, r factReq, now time.Time) (map[string]any, error) {
	if call == "memory.bound" {
		all, imports, err := s.memory.Notes(workspace, r.Epoch, now)
		rep := map[string]any{"ok": true, "facts": all}
		if imports > 0 {
			rep["imported"] = imports
		}
		return rep, err
	}
	n, newest, err := s.memory.NewNotes(workspace, r.After)
	facts := []map[string]any{}
	for _, f := range newest {
		facts = append(facts, map[string]any{"hash": f.BodySHA256[:8], "len": f.BodyLen})
	}
	rep := map[string]any{"ok": true, "count": n, "facts": facts}
	if len(newest) > 0 {
		rep["last"] = newest[0].ID
	}
	return rep, err
}

// oneFact answers a call about one fact. It waits until nothing else changes facts, and memory.get does too: when a call of
// rootd's gets no answer, what rootd then reads is how that one ended. rootd has hung up by then. So a call that had no turn yet
// does nothing any more: it would come after what rootd has read.
func (s *Server) oneFact(call string, r factReq, now time.Time, gone func() bool) map[string]any {
	var do func(context.Context) (map[string]any, error)
	hash, wait := ops.KindDigest.Valid(r.BodyHash), factWait
	switch {
	case !ids.Is(ids.Fact, r.FactID):
	case call == "memory.get":
		do = func(context.Context) (map[string]any, error) {
			f, err := s.memory.Get(r.FactID)
			return map[string]any{"ok": true, "fact": factPage{rowOf(f, int64(len(f.Body))), f.Meta.Chain, f.Meta.Trace, f.Bound(), f.ApprovedBy, f.BodyHash(), f.Body}}, err
		}
	case call == "memory.release" && hash && signerRe.MatchString(r.ApprovedBy):
		do = func(ctx context.Context) (map[string]any, error) {
			return map[string]any{"ok": true, "state": memory.Active}, s.memory.Release(ctx, r.FactID, r.BodyHash, r.ApprovedBy, now, s.mayRelease)
		}
	case call == "memory.reject" && hash:
		do = func(ctx context.Context) (map[string]any, error) {
			return map[string]any{"ok": true, "state": memory.Forgotten}, s.memory.Reject(ctx, r.FactID, r.BodyHash, now)
		}
	case call == "memory.purge" && (hash || r.BodyHash == ""):
		wait = purgeWait
		do = func(ctx context.Context) (map[string]any, error) {
			return map[string]any{"ok": true}, s.memory.Purge(ctx, r.FactID, r.BodyHash, now)
		}
	}
	if do == nil {
		return badCall
	}
	// before the lock: it may wait for auditd. A purge waits longer for the store, and deletes the fact in any state.
	if _, err := s.endForPerson(r.FactID, now); err != nil && call != "memory.purge" {
		return factRefusal(call, r.FactID, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	unlock, err := s.lockFacts(ctx)
	if err != nil {
		return factRefusal(call, r.FactID, err)
	}
	defer unlock()
	if gone() {
		return factRefusal(call, r.FactID, errors.New("rootd hung up before its turn came"))
	}
	if call != "memory.get" { // it changes what a late RESULT of the op that wrote the fact is made from (#1048)
		if err := s.settleFacts(); err != nil {
			return factRefusal(call, r.FactID, err)
		}
	}
	rep, err := do(ctx)
	if err != nil {
		return factRefusal(call, r.FactID, err)
	}
	if call != "memory.get" {
		log.Printf("%s %s: done", call, r.FactID)
	}
	return rep
}

// lockFacts waits, as long as ctx lets it, until nothing else changes facts. A task's op has the lock until state.db says too
// whether it wrote (ownCall.write), and a purge from its first step to its last. It goes to who came first.
func (s *Server) lockFacts(ctx context.Context) (unlock func(), err error) {
	select {
	case s.facts <- struct{}{}:
		return func() { <-s.facts }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: another change of facts isn't done: %w", memory.ErrNoUse, ctx.Err())
	}
}

// noRelease is why a fact isn't released: a word for the person, and what the journal gets.
type noRelease struct{ word, why string }

func (n noRelease) Error() string { return n.why }

// factRefusal is the answer to a call that did nothing, or to a purge that isn't done: a word of ops.MemoryRefusals or
// ops.ReviewRefusals with its sentence, or a code. The journal has the rest.
func factRefusal(call, id string, err error) map[string]any {
	word, after, detail := ops.EffectFailed.String(), "", ""
	var state memory.StateError
	var begun memory.Incomplete
	var no noRelease
	switch {
	case errors.Is(err, memory.ErrNoFact):
		word = "no_fact"
	case errors.As(err, &state):
		word, after = "not_quarantined", ": "+string(state)
	case errors.As(err, &begun):
		word, detail = "purge_incomplete", begun.Why
	case errors.As(err, &no):
		word = no.word
	case errors.Is(err, memory.ErrNoUse), slices.Contains([]string{"memory.list", "memory.get", "memory.counts", "memory.bound", "memory.digest"}, call):
		word = "gate_unavailable"
	}
	log.Printf("%s %s: %s: %v", call, id, word, err)
	text := ops.MemoryRefusals[word]
	if text == "" {
		text = ops.ReviewRefusals[word]
	}
	if text == "" {
		text = "nothing changed; agentboxd's journal says why"
	}
	rep := map[string]any{"ok": false, "reason": word, "error": text + after}
	if detail != "" {
		rep["detail"] = detail
	}
	return rep
}

// mayRelease has policy decide a release of f as it decides a memory.write by f's writer, and gives the scope that f then has. An
// Ask passes too: the signature that rootd has is the answer. The scope of an agent gets the number of the agent that has the
// name now, so no later agent of that name finds the fact. If f has another number, its agent is gone, and f goes too.
func (s *Server) mayRelease(f memory.Fact) (scope string, err error) {
	scope = unnumbered(f.Scope)
	if d := s.priceRelease(f, scope); d.Outcome == policy.Deny {
		word := ops.DeniedPolicy
		if d.Code == ops.PolicyError {
			word = ops.PolicyError
		}
		return "", noRelease{word.String(), fmt.Sprintf("policy refuses a write by %s: %s %s %s", f.Author, d.Code, d.Rule, d.Diag)}
	}
	name, ok := strings.CutPrefix(scope, "agent/")
	if !ok {
		return scope, nil
	}
	uid, _, err := s.AgentIDs(name)
	if err != nil {
		return "", noRelease{"no_agent", err.Error()}
	}
	now := "agent/" + executor(name, uid)
	if f.Scope != scope && f.Scope != now {
		return "", noRelease{"no_agent", fmt.Sprintf("it is in %s, and the name has %s now", f.Scope, now)}
	}
	return now, nil
}

// priceRelease is Cedar's decision on f as its writer's memory.write to scope: with the chain and the taint that f keeps, no
// binding, no risk and nothing to spend.
func (s *Server) priceRelease(f memory.Fact, scope string) policy.Decision {
	set, writer, agents := s.Policy.Load(), unnumbered(f.Author), int64(0)
	for _, m := range f.Meta.Chain {
		if strings.HasPrefix(m, "agent:") {
			agents++
		}
	}
	c, err := ops.NewCtx(false, f.Tainted, false, false, agents-1, 0, writer)
	rs, rerr := policy.ResourcesFor("memory.write", map[string]any{"scope": scope}, writer, nil)
	switch err = errors.Join(err, rerr); {
	case err != nil:
		return policy.Failed(err.Error())
	case set == nil:
		return policy.Failed("no policy set")
	}
	decide := s.Decide
	if decide == nil {
		decide = (*policy.Set).Authorize
	}
	return decide(set, policy.Input{Op: "memory.write", Chain: f.Meta.Chain, Ctx: c, Resource: rs[0]})
}

// endPurges ends the purges that have begun: agentboxd stopped in the middle of one, or its file couldn't be written anew. Keep
// runs it, so at the start agentboxd is ready before: a slow disk must not hold up the gate of every agent.
func (s *Server) endPurges() error {
	ctx, cancel := context.WithTimeout(context.Background(), purgeWait)
	defer cancel()
	begun, err := s.memory.EndPurges(ctx)
	if len(begun) == 0 {
		return err
	}
	if n := len(begun) - 20; n > 0 {
		begun = append(begun[:20:20], fmt.Sprintf("and %d more", n))
	}
	if err != nil {
		return fmt.Errorf("old bytes of purged facts may remain until the next sweep: %s: %w", strings.Join(begun, ", "), err)
	}
	log.Printf("the purges that had begun are done: %s", strings.Join(begun, ", "))
	return nil
}
