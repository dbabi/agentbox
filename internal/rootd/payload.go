package rootd

import (
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"maps"
	"os"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"agentbox/internal/approval"
	"agentbox/internal/budgets"
	"agentbox/internal/export"
	"agentbox/internal/ids"
	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/cas"
)

// submit stores P for an op the floor asks a human about (§5.2), bound as b with the effective taint the floor read,
// and answers NEEDS_SIGNATURE, which leaves at receipt + 2 s. id is the pending id the binder used (a gh.* body's op
// marker); why is the ask's fine reason, kept in pending.ask_reason and never in a reply. In the row's BEGIN IMMEDIATE,
// the match key goes first (keyOutcome), then the caps in their order (askCaps), so a refused ask writes no row, moves
// no counter and sends no ntfy alert (#349). A budgets.toml that doesn't parse refuses every new ask BUSY. With no
// audit head from auditd there is no row and no budget used (#347). policy is the digest of the set that decided
// Cedar's outcome, which rootd checked against its own: P binds it, so a policy.set since leaves a P that execute's
// policy check refuses (#348). label is decide's (#31): the row keeps it in pending.label, outside P and H, unless the
// task is tainted, whose ask has none; nothing else here reads it.
func (s *server) submit(o ops.Op, row taskRow, id string, b binding, taint ops.Taint, epochs map[string]int64, why, policy string, label *ops.Label) reply {
	agent, task := row.agent, row.task
	if taint.Tainted {
		label = nil
	}
	key, err := matchKey(o, b)
	if err != nil {
		log.Printf("%s task %s: match key: %v", o.Name, task, err)
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.p")
	}
	bud, err := budgets.Read(s.budgetsPath())
	if err != nil {
		log.Printf("%s task %s: %v", o.Name, task, err)
		return denyBecause(floor(ops.Busy, "", o.Name), "floor.budgets", "budgets.toml does not parse: "+trunc(err.Error(), 900))
	}
	now := s.clock().UnixMilli()
	in := pInputs{op: o, args: b.args, bound: b.bound, agent: agent, task: task, trace: row.trace, chain: row.chain, epochs: epochs, policy: policy}
	if err := s.fill(&in, now); err != nil {
		log.Printf("%s task %s: no P: %v", o.Name, task, err)
		if errors.Is(err, errNoHead) {
			return deny(floor(ops.AuditUnavailable, "", o.Name), "audit.no_head")
		}
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.p")
	}

	tx, err := s.db.Begin()
	if err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	defer tx.Rollback()
	// the task's row is still live in this transaction, its agent's (F2.14): one that ended while bind ran keeps no ask
	// (§4.2 step 6). P's quote counters come from the same reads (§5.2).
	if err := tx.QueryRow(`SELECT quote_items, quote_deny FROM task_registry WHERE task=? AND agent=? AND ended_at IS NULL`,
		task, agent).Scan(&in.quotes.TaskItems, &in.quotes.TaskDeny); err != nil {
		return deny(floor(ops.TaskEnded, "", o.Name), "floor.task")
	}
	if err := traceQuotes(tx, row.trace, &in.quotes); err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	// this task's asks past their window end with the new row, so their text goes with them (§5.2 Plaintext lifetime);
	// the match key and the caps count them expired whether or not this commits
	if err := expireAsks(tx, task, now); err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	open, rep, err := keyOutcome(tx, o, task, key, now)
	switch {
	case err != nil:
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	case open != nil:
		return needsSig(o.Name, open.id, taint, open.expiresAt, open.notified, asksLeft(tx, task, now), askChannel(o.Name, b.bound))
	case rep != nil:
		return rep
	}
	if rep := askCaps(tx, o, row, bud, 1, false, now); rep != nil {
		return rep
	}
	st, err := buildP(in)
	if err != nil {
		log.Printf("%s task %s: no P: %v", o.Name, task, err)
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.p")
	}
	if err := insertAsk(tx, askRow{id: id, task: task, agent: agent, trace: row.trace, key: key, kind: "ask", why: why, nonce: in.nonce, st: st,
		expiresAt: in.expiresAt, now: now, label: label}); err != nil {
		log.Printf("%s task %s: pending row: %v", o.Name, task, err)
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	// the binding's CAS objects and the bytes it writes after approval go with the row (#738)
	if err := b.ticket.Bind(tx, id); err != nil {
		log.Printf("%s task %s: CAS: %v", o.Name, task, err)
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.cas")
	}
	left := asksLeft(tx, task, now)
	if err := tx.Commit(); err != nil {
		return deny(floor(ops.EffectFailed, "", o.Name), "floor.db")
	}
	log.Printf("pending %s: %s by task %s (agent %s), tainted %v, expires %s", id, o.Name, task, agent, taint.Tainted, time.UnixMilli(in.expiresAt).UTC().Format(time.RFC3339))
	// a fixed template from P only (§5.4 phone flow step 1): op name, agent, ids
	notified := s.notify(id, "agentbox: ask from "+agent, o.Name+" by task "+task+" waits for a human: agentbox approve "+id)
	return needsSig(o.Name, id, taint, in.expiresAt, notified, left, askChannel(o.Name, b.bound))
}

// humanP stores a human-started P (§5.4, #347): an admin op that a human asked for on rootd-admin.sock and that an
// approver signs. Its row has task "", agent the agent the op affects or "", kind ask and human the peer's user; P's
// chain is that human alone, with no trace and quotes 0, and epochs are the taint epochs of the subjects the op binds,
// as its caller read them. It uses no ask budget or cap, has no match key, is never re-pended and sends no ntfy alert:
// only the laptop CLI approves it. execute then skips the task re-check and writes INTENT origin admin. The reply is
// {ok, pending, h}.
func (s *server) humanP(o ops.Op, user, agent string, args, bound map[string]any, epochs map[string]int64) reply {
	return s.humanPUntil(o, user, agent, args, bound, epochs, 0)
}

// humanPUntil is humanP with P's expiresAt at until when that comes before its 15 min: passkey.confirm's, which ends
// with the credential's probation (#353).
func (s *server) humanPUntil(o ops.Op, user, agent string, args, bound map[string]any, epochs map[string]int64, until int64) reply {
	return s.humanPRow(ids.New(ids.Pending), nil, o, user, agent, args, bound, epochs, until)
}

// humanPRow is humanPUntil as row id, whose insert transaction binds t, the human's CAS admission of the objects its
// binder stored, as an agent's ask's does (#738): a file revert's replaced copy (#28), or an OS change's .debs (#740). t is
// nil for a P that binds none.
func (s *server) humanPRow(id string, t *cas.Ticket, o ops.Op, user, agent string, args, bound map[string]any, epochs map[string]int64, until int64) reply {
	st, exp, err := s.humanRow(id, "ask", "pending", runner{}, t, o, user, agent, args, bound, epochs, until)
	if err != nil {
		rep := reply{"ok": false, "error": o.Name + ": nothing waits for a signature: " + err.Error()}
		if errors.Is(err, errNoHead) {
			rep["reason"] = "audit_unavailable"
		}
		return rep
	}
	log.Printf("pending %s: %s by human %s waits for an approver's signature, expires %s", id, o.Name, user, time.UnixMilli(exp).UTC().Format(time.RFC3339))
	return reply{"ok": true, "pending": id, "h": st.h}
}

// humanRow inserts the row of a P that human user started, with task "", and returns P as the row keeps it and its expiry:
// kind ask in state pending, for an approver to sign, or kind run in state executing, which runs at once (osNow), by root or
// under the update policy that by names. with runs in the row's transaction, and its error leaves no row.
func (s *server) humanRow(id, kind, state string, by runner, t *cas.Ticket, o ops.Op, user, agent string, args, bound map[string]any, epochs map[string]int64,
	until int64, with ...func(*sql.Tx) error) (storedP, int64, error) {
	now := s.clock().UnixMilli()
	in := pInputs{op: o, args: args, bound: bound, agent: agent, chain: []string{"human:" + user}, epochs: epochs}
	if err := s.fill(&in, now); err != nil {
		return storedP{}, 0, err
	}
	if until > 0 {
		in.expiresAt = min(in.expiresAt, until)
	}
	st, err := buildP(in)
	if err != nil {
		return storedP{}, 0, err
	}
	tx, err := s.db.Begin()
	if err != nil {
		return storedP{}, 0, err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO pending(id, task, agent, op, bound, h, nonce, state, match_key, expires_at, created_at, kind, plaintext, human, signer, policy_id)
		VALUES(?,'',?,?,?,?,?,?,'',?,?,?,?,?,nullif(?, ''),nullif(?, ''))`, id, agent, st.op, st.bound, st.h, in.nonce, state, in.expiresAt, now, kind, st.plaintext, user,
		by.signer, by.policyID); err != nil {
		return storedP{}, 0, err
	}
	if err := t.Bind(tx, id); err != nil {
		return storedP{}, 0, err
	}
	for _, f := range with {
		if err := f(tx); err != nil {
			return storedP{}, 0, err
		}
	}
	return st, in.expiresAt, tx.Commit()
}

// pInputs are everything one P binds (§5.2): the op, its checked args with their plaintext (a gh.* body with its op
// marker) and the binder's bound inputs, who asked, the taint epochs the floor read, the release and policy digests,
// the quote counters, a batch member's place, the audit head, the nonce and the expiry. Agent asks, re-offers,
// re-pends, run rows, batch members and human-started P each fill them, and buildP alone makes P from them.
type pInputs struct {
	op                            ops.Op
	args, bound                   map[string]any
	agent, task, trace            string
	chain                         []string
	epochs                        map[string]int64
	version, policy, updatePolicy string
	quotes                        approval.Quotes
	batch                         *approval.Batch
	head                          approval.Head
	nonce                         string
	expiresAt                     int64
}

// storedP is P as rootd.db keeps it: pending.op is its RFC 8785 bytes, pending.bound those of its bound inputs, H their
// SHA-256, and pending.plaintext the texts of its hash-class values, by name.
type storedP struct {
	op, bound, h, plaintext string
}

// buildP is the one builder of P (§5.2), with no side effect. Each hash-class arg, and each text field of the op's
// template, becomes {sha256, len} of its exact UTF-8 bytes, with its text in plaintext. It refuses an op with no
// template, bound inputs other than the template's (the renderer places every key, §5.4), a template field whose value
// fails its kind, and anything ParseP refuses.
func buildP(in pInputs) (storedP, error) {
	o := in.op
	if len(o.Fields) == 0 {
		return storedP{}, errors.New("no approval template")
	}
	var keys []string
	for _, f := range o.Fields {
		if f.From == ops.FromBound {
			keys = append(keys, f.Name)
		}
	}
	if len(keys) != len(in.bound) || slices.ContainsFunc(keys, func(k string) bool { _, ok := in.bound[k]; return !ok }) {
		return storedP{}, errors.New("the bound inputs are not the template's")
	}
	plain := map[string]string{}
	hash := func(m map[string]any, k string) error {
		t, ok := m[k].(string)
		if _, dup := plain[k]; !ok || dup || !utf8.ValidString(t) {
			return fmt.Errorf("%s: not one UTF-8 text", ops.Escape(k))
		}
		plain[k], m[k] = t, hashOf(t)
		return nil
	}
	args, bound, epochs := maps.Clone(in.args), maps.Clone(in.bound), maps.Clone(in.epochs)
	if args == nil {
		args = map[string]any{}
	}
	if bound == nil {
		bound = map[string]any{}
	}
	if epochs == nil {
		epochs = map[string]int64{}
	}
	for k := range args {
		if i := slices.IndexFunc(o.Args, func(f ops.Field) bool { return f.Name == k }); i >= 0 && o.Args[i].Audit == ops.Hash {
			if err := hash(args, k); err != nil {
				return storedP{}, err
			}
		}
	}
	for _, f := range o.Fields {
		src := args
		if f.From == ops.FromBound {
			src = bound
			if f.Kind == ops.KindText {
				if err := hash(bound, f.Name); err != nil {
					return storedP{}, err
				}
			}
		}
		if v, ok := src[f.Name]; ok && !f.Valid(v) {
			return storedP{}, fmt.Errorf("%s %s: not a valid %s", f.From, ops.Escape(f.Name), f.Kind)
		}
	}
	p := approval.P{Name: o.Name, Args: args, Bound: bound, Agent: in.agent, Task: in.task, Chain: in.chain, Trace: in.trace,
		TaintEpochs: epochs, FloorVersion: in.version, PolicyDigest: in.policy, UpdatePolicyDigest: in.updatePolicy, Quotes: in.quotes,
		Batch: in.batch, AuditHead: in.head, Nonce: in.nonce, ExpiresAt: in.expiresAt}
	c, err := p.Canonical()
	if err != nil {
		return storedP{}, err
	}
	b, err := json.Marshal(bound)
	if err == nil {
		b, err = jcs.Canonical(b)
	}
	if err != nil {
		return storedP{}, err
	}
	return storedP{op: string(c), bound: string(b), h: approval.HashHex(c), plaintext: jsonText(plain)}, nil
}

// jsonText is v's JSON with no HTML escaping, so a stored text is its own bytes, and a search of rootd.db for it finds it.
func jsonText(v any) string {
	var b strings.Builder
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v)
	return strings.TrimSuffix(b.String(), "\n")
}

// hashOf is a hash-class text as P holds it.
func hashOf(t string) approval.Hashed {
	h := sha256.Sum256([]byte(t))
	return approval.Hashed{SHA256: hex.EncodeToString(h[:]), Len: int64(len(t))}
}

// errNoHead is P's audit head missing: auditd didn't answer audit.head, so no P is made (AUDIT_UNAVAILABLE).
var errNoHead = errors.New("no audit head")

// fill sets P's inputs that come from the box, not from the op (§5.2): the release version, the loaded policy set's
// digest unless an agent ask names the one that decided it, the update policy's, auditd's head just before the row's
// transaction, a fresh nonce and the expiry, 15 min from now. more are filled with in, from the same reads: a batch's
// rows (fillBatch).
func (s *server) fill(in *pInputs, now int64, more ...*pInputs) error {
	head, err := s.auditHead()
	if err != nil {
		return fmt.Errorf("%w: %v", errNoHead, err)
	}
	upd, err := s.cfg.updatePolicyDigest()
	if err != nil {
		return fmt.Errorf("control/update-policy: %v", err)
	}
	for _, in := range append([]*pInputs{in}, more...) {
		if in.policy == "" {
			in.policy = s.policyDigest()
		}
		nb := make([]byte, 16)
		rand.Read(nb)
		in.version, in.updatePolicy, in.head, in.nonce, in.expiresAt = s.cfg.Version, upd, head, hex.EncodeToString(nb), now+askTTL.Milliseconds()
		if s.fixed != nil {
			in.nonce = s.fixed("nonce")
		}
	}
	return nil
}

// auditHead is auditd's audit.head (§5.2): the newest durable record, which P's auditHead names as it is.
func (s *server) auditHead() (approval.Head, error) {
	rep, err := s.query(map[string]any{"type": "audit.head"})
	if err != nil {
		return approval.Head{}, err
	}
	var r struct {
		OK   bool           `json:"ok"`
		Code string         `json:"code"`
		Head *approval.Head `json:"head"`
	}
	b, _ := json.Marshal(rep)
	if json.Unmarshal(b, &r) != nil || !r.OK || r.Head == nil {
		return approval.Head{}, fmt.Errorf("audit.head: %q", r.Code)
	}
	return *r.Head, nil
}

// UpdatePolicyPath is control/update-policy, the signed update policy (§3.3) whose digest every P binds.
const UpdatePolicyPath = "/var/lib/agentbox/control/update-policy"

func (c *Config) updatePolicyPath() string { return cmp.Or(c.UpdatePolicy, UpdatePolicyPath) }

// updatePolicyDigest is P's updatePolicyDigest: the SHA-256 of control/update-policy, or of no bytes while there is
// none, so the digest keeps one form.
func (c *Config) updatePolicyDigest() (string, error) {
	f, err := os.Open(c.updatePolicyPath())
	if errors.Is(err, fs.ErrNotExist) {
		return approval.HashHex(nil), nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// traceQuotes adds the trace's quote counters to q (§5.2), read in the row's transaction: a trace with no quote yet has
// no trace_quota row, and counts 0.
func traceQuotes(tx *sql.Tx, trace string, q *approval.Quotes) error {
	err := tx.QueryRow(`SELECT quote_items, quote_deny FROM trace_quota WHERE trace=?`, trace).Scan(&q.TraceItems, &q.TraceDeny)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

// matchKey is §5.4 step 5's key of a binding: approval.MatchKey over the op's args minus its free text, and the bound
// inputs minus the op marker, net.allow_domain's credential count (#359), so a new count is the same question, and a
// restore's pre-restore id, which rootd makes new at each bind (#30), so the same restore of the same tree is too. A
// merge's taintsMain is for the reader alone (#949): a denied merge stays denied when its branch is tainted or cleared
// after that. A body's hash in them is taken before rootd appends the marker.
func matchKey(o ops.Op, b binding) (string, error) {
	args := map[string]any{}
	for k, v := range b.args {
		if !slices.Contains(o.FreeText, k) {
			args[k] = v
		}
	}
	bound := maps.Clone(b.bound)
	delete(bound, "marker")
	switch o.Name {
	case "net.allow_domain":
		delete(bound, "secrets")
	case "os.pkg.install", "os.pkg.remove", "os.unit.enable", "os.unit.disable", "os.rollback", benchOp:
		// the words, not the closure (#739) or the base (#743, #758): a quote plans nothing and reads no generation or
		// image, so only the words give it the submit's key, and a human's denial of the words holds in the task whatever
		// snapshot or base a retry would bind
		bound = nil
	case "workspace.restore":
		delete(bound, "preRestore")
	case "repo.merge":
		delete(bound, "taintsMain")
	}
	return approval.MatchKey(o.Name, args, bound)
}

// pendingP is a stored P as the one loader read it (§5.2 Exact execution): P, its bytes, and the texts of its
// hash-class values, each checked against its {sha256, len}. args and bound are P's with those texts in place: the
// effect gets args, never anything else. op is nil for a row an earlier release stored, which only recovery reads
// (legacyP), and for an unsigned op, whose P exists only in its INTENT.
type pendingP struct {
	approval.P
	op          []byte
	plain       map[string]string
	args, bound map[string]any
	due         time.Time // when a reply waits on its effect and any reconcile of it: a run push's (#605); zero for any other
	noReboot    bool      // root's os.plan leaves the reboot into the trial to root (#740); pending.json keeps it across a rootd restart
	signed      bool      // an approver signed the row, so its OS change may write the boot loader (#742)
	night       *nightRun // a nightly os.update's policy and hours (#744), nil for any other row
	hold        *refHold  // the branch that agentbox-git holds for its clear (#959), nil for any other row
}

// errNotP is a stored row that holds no P this release reads, or a text that isn't the one P hashes.
var errNotP = errors.New("the stored P does not hold")

// loadP is the one loader of a stored P (§5.2 Exact execution): execute, a re-offer and pending.get read P only
// through it. op must be the RFC 8785 bytes of a P that ParseP takes, with h their SHA-256, and each text in plaintext
// must be the one its {sha256, len} names. In an open row every hash-class value has its text; a final row keeps none.
func loadP(op, h string, plaintext sql.NullString, open bool) (pendingP, error) {
	if approval.HashHex([]byte(op)) != h {
		return pendingP{}, errNotP
	}
	p, err := approval.ParseP([]byte(op))
	if err != nil {
		return pendingP{}, err
	}
	if c, err := p.Canonical(); err != nil || string(c) != op {
		return pendingP{}, errNotP
	}
	plain := map[string]string{}
	if plaintext.Valid {
		var m map[string]string
		if !open || json.Unmarshal([]byte(plaintext.String), &m) != nil || m == nil {
			return pendingP{}, errNotP
		}
		plain = m
	}
	args, bound := maps.Clone(p.Args), maps.Clone(p.Bound)
	used := map[string]int{}
	for _, m := range []map[string]any{args, bound} {
		for k, v := range m {
			hv, ok := v.(approval.Hashed)
			t, has := plain[k]
			switch {
			case !ok:
			case has && hv == hashOf(t):
				m[k] = t
				used[k]++
			case has || open:
				return pendingP{}, errNotP
			}
		}
	}
	for k := range plain {
		if used[k] != 1 {
			return pendingP{}, errNotP // a text P doesn't hash, or one its args and bound inputs both name
		}
	}
	return pendingP{P: *p, op: []byte(op), plain: plain, args: args, bound: bound}, nil
}

// openState reports whether a row in state may still run: only those rows keep plaintext (§5.2 Plaintext lifetime).
func openState(state string) bool {
	return state == "pending" || state == "approved" || state == "executing"
}

// loadRow is row id with its P, read through loadP.
func (s *server) loadRow(id string) (pendingRow, pendingP, error) {
	var plaintext sql.NullString
	row, err := scanPending(s.db.QueryRow(`SELECT `+pendingCols+`, plaintext FROM pending WHERE id=?`, id), &plaintext)
	if err != nil {
		return row, pendingP{}, err
	}
	p, err := loadP(string(row.Op), row.H, plaintext, openState(row.State))
	return row, p, err
}

// legacyP is an executing row an earlier release stored, as its executor's Reconcile reads it: the op's name, agent
// and task, with no args and no P (#347). Recovery settles it by its op id and never runs it or re-offers it.
func legacyP(op []byte) (pendingP, bool) {
	var l struct{ Name, Agent, Task string }
	if json.Unmarshal(op, &l) != nil {
		return pendingP{}, false
	}
	if _, ok := ops.Lookup(l.Name); !ok {
		return pendingP{}, false
	}
	return pendingP{P: approval.P{Name: l.Name, Agent: l.Agent, Task: l.Task}}, true
}

// pendingGet is rootd-admin.sock's pending.get{id} (§5.4 CLI step 1, #347): {ok, id, state, h, p, plaintext,
// registryDigest, related, reason, next, label, tainted}. p is P's own bytes as a JSON string, which every decoder and
// encoder on the way keeps byte for byte; plaintext holds the texts of its hash-class values while the row is open,
// and is {} once it is final, or past its window (effState); registryDigest is the registry the laptop must share;
// error is why a decision about a fact or an export did nothing, or why a purge isn't done; left, leftMore and leftUnknown, of a clear that
// ran, are what is still tainted now (leftIn, #959);
// related is whether a human denied a related ask of the task (#349); label and tainted are what the renderers show
// after the footer (summaryOf, #31). A batch row adds members[{idx, id, h, p, plaintext, related}]. A malformed id, a
// missing row and a row that isn't a valid P are one not_found.
func (s *server) pendingGet(id string) reply {
	var op, h, state, task string
	var plaintext, reason, next, result sql.NullString
	var exp, approved int64
	if !ids.Is(ids.Pending, id) || s.db.QueryRow(`SELECT op, h, state, plaintext, reason, next, task, expires_at, coalesce(approved_at, 0), result FROM pending WHERE id=?`, id).
		Scan(&op, &h, &state, &plaintext, &reason, &next, &task, &exp, &approved, &result) != nil {
		return fail("not_found")
	}
	shown, why := effState(state, reason.String, exp, approved, s.clock().UnixMilli())
	rep := reply{"ok": true, "id": id, "state": shown, "h": h, "p": op, "plaintext": map[string]string{}, "registryDigest": ops.Digest(),
		"related": false, "reason": why, "next": next.String}
	rep["label"], rep["tainted"] = s.summaryOf(id)
	if _, err := approval.ParseBatchP([]byte(op)); err != nil {
		p, err := loadP(op, h, plaintext, openState(state))
		if err != nil {
			return fail("not_found")
		}
		if openState(shown) {
			rep["plaintext"] = p.plain
		}
		rep["related"] = s.related(id, task, p.Name)
		if p.Name == "memory.review" || p.Name == "memory.purge" || p.Name == export.Op || p.Name == opRepoImport { // the only sentence about its end that a person gets (#958)
			var why struct{ Error string }
			if json.Unmarshal([]byte(result.String), &why) == nil && why.Error != "" {
				rep["error"] = why.Error
			}
		}
		if p.Name == clearOp && shown == "executed" {
			s.leftIn(rep, p.Agent)
		}
		return rep
	}
	// a batch row: its own BatchP, then each member's row, which must be the P whose H the BatchP lists at its place
	b, err := loadBatchP(op, h)
	if err != nil || plaintext.Valid && plaintext.String != "{}" {
		return fail("not_found")
	}
	ms := []map[string]any{}
	for i, m := range b.Members {
		var mid, mop, mh, mstate string
		var mplain sql.NullString
		if s.db.QueryRow(`SELECT id, op, h, state, plaintext FROM pending WHERE batch=? AND batch_idx=?`, id, i).Scan(&mid, &mop, &mh, &mstate, &mplain) != nil {
			return fail("not_found")
		}
		p, err := loadP(mop, mh, mplain, openState(mstate))
		if err != nil || mh != m.H || p.Name != m.Name || p.Batch == nil || *p.Batch != (approval.Batch{ID: id, Idx: int64(i), N: int64(len(b.Members))}) {
			return fail("not_found")
		}
		ms = append(ms, map[string]any{"idx": i, "id": mid, "h": mh, "p": mop, "plaintext": p.plain, "related": s.related(mid, task, p.Name)})
	}
	rep["members"] = ms
	return rep
}

// summaryOf is what pending.get says of row id for the renderers' summary (§5.5, #31): decide's label, nil for a row
// with none, and whether the task was tainted when it asked, whose ask has none. A human-started P has neither.
func (s *server) summaryOf(id string) (label any, tainted bool) {
	var raw sql.NullString
	var why, task string
	if s.db.QueryRow(`SELECT label, coalesce(ask_reason, ''), task FROM pending WHERE id=?`, id).Scan(&raw, &why, &task) != nil || task == "" {
		return nil, false
	}
	if l, err := ops.ParseLabel([]byte(raw.String)); raw.Valid && err == nil {
		label = l
	}
	return label, why == "tainted"
}

// upgradeRows runs at every start, before recovery (#347): a row an earlier release stored holds no P this release
// reads. An open row with no valid P is never approved: pending or approved, it expires; executing, it stays for
// recovery to settle by its op id, never by running it. An earlier release's rows, final ones included, keep their
// args only as the audit classes leave them, so no agent text stays in rootd.db (F1.22).
func (s *server) upgradeRows() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	rows, err := tx.Query(`SELECT id, state, op, h, plaintext FROM pending WHERE state IN ('pending','approved','executing') OR
		json_extract(op, '$.floorVersion') IS NULL`)
	if err != nil {
		return err
	}
	type old struct{ id, state, op string }
	var olds []old
	for rows.Next() {
		var o old
		var h string
		var plaintext sql.NullString
		if err := rows.Scan(&o.id, &o.state, &o.op, &h, &plaintext); err != nil {
			rows.Close()
			return err
		}
		_, perr := loadP(o.op, h, plaintext, openState(o.state))
		if _, berr := loadBatchP(o.op, h); perr != nil && berr != nil { // a batch row's P is its BatchP (#358)
			olds = append(olds, o)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, o := range olds {
		if op := scrubLegacy(o.op); op != o.op {
			if _, err := tx.Exec(`UPDATE pending SET op=? WHERE id=?`, op, o.id); err != nil {
				return err
			}
		}
		if o.state == "pending" || o.state == "approved" {
			if err := settle(tx, final{state: "expired"}, `id=:id`, sql.Named("id", o.id)); err != nil {
				return err
			}
			log.Printf("pending %s: %s by an earlier release, with no P this release reads: expired", o.id, o.state)
		}
	}
	return tx.Commit()
}

// scrubLegacy is an earlier release's stored request with its args as the audit classes leave them (§5.2 Plaintext
// lifetime): each hash-class text as {sha256, len}, each drop-class value gone. Anything else comes back as it is.
func scrubLegacy(op string) string {
	var m map[string]json.RawMessage
	var name string
	if json.Unmarshal([]byte(op), &m) != nil || json.Unmarshal(m["name"], &name) != nil {
		return op
	}
	o, ok := ops.Lookup(name)
	args, err := ops.Decode(m["args"])
	a, isObj := args.(map[string]any)
	if !ok || err != nil || !isObj {
		return op
	}
	changed := false
	for _, f := range o.Args {
		v, has := a[f.Name]
		_, text := v.(string)
		switch {
		case has && f.Audit == ops.Drop:
			delete(a, f.Name)
		case has && f.Audit == ops.Hash && text:
			a[f.Name] = ops.Hashed(v)
		default:
			continue
		}
		changed = true
	}
	if !changed {
		return op
	}
	m["args"], _ = json.Marshal(a)
	b, _ := json.Marshal(m)
	return string(b)
}

// needsSig is the NEEDS_SIGNATURE for pending row id (§5.6 Asks): its reason and taint from the floor's one taint
// read, the row's channel and expiry, whether its ntfy alert went out (pending.notified), and the task's asks left.
func needsSig(op, id string, taint ops.Taint, exp int64, notified bool, left int64, channel string) reply {
	reason := "signed"
	if taint.Tainted {
		reason = "tainted"
	}
	return deny(ops.Deny(ops.NeedsSignature, "", ops.Slots{Op: op, By: "floor", Reason: reason, Taint: &taint, Pending: id,
		ExpiresAt: &exp, Notified: &notified, AsksLeft: &left, Channel: channel}), "floor.ask")
}

// askChannel is an ask's channel when it is not its op's own: cli for a restore of a snapshot P binds as other than
// clean (§5.3 CLI only if the snapshot is tainted, #30), and for a file.write that creates its file, which keeps no copy
// to revert to (#28): no phone may approve either (phoneEligible). "" is the op's own.
func askChannel(op string, bound map[string]any) string {
	if op == "workspace.restore" && fmt.Sprint(bound["snapshotTaint"]) != "0" || op == "file.write" && bound["previousSha256"] == "absent" {
		return "cli"
	}
	return ""
}

// asksLeft is the asks left in task's budget view in q, 0 if q can't say.
func asksLeft(q rowQuerier, task string, now int64) int64 {
	a, _, err := asksOf(q, task, now)
	if err != nil {
		log.Printf("task %s: its asks: %v", task, err)
		return 0
	}
	return a.Left
}

// notify queues the ntfy alert of pending row id, with the phone's view link as its Click when the row has one
// (viewLink, #25), and records in pending.notified whether it went out: a NEEDS_SIGNATURE says notified false only if
// the push failed (§5.6 Asks).
func (s *server) notify(id, title, msg string) bool {
	if s.cfg.Alert == nil || s.alertClick(title, msg, s.viewLink(id)) != nil {
		return false
	}
	if _, err := s.db.Exec(`UPDATE pending SET notified=1 WHERE id=?`, id); err != nil {
		log.Printf("pending %s: its alert went out, but pending.notified says not: %v", id, err)
	}
	return true
}

// notifyTx is notify for row id inside tx, the transaction that makes the row: its alert goes in the outbox and the row
// is marked notified there, so a crash after the commit loses neither (#351). base is viewBase's, read before tx began:
// the alert's Click is base + id for a phone-eligible row. A full outbox queues nothing, and the row stays not
// notified. The caller wakes the outbox after the commit (wakeOutbox).
func (s *server) notifyTx(tx *sql.Tx, id, base, title, msg string) {
	if s.cfg.Alert == nil {
		return
	}
	click := ""
	if base != "" && s.eligible(tx, id) {
		click = base + id
	}
	if err := queueClick(tx, title, msg, click); err != nil {
		log.Printf("pending %s: alert not queued: %v", id, err)
		return
	}
	if _, err := tx.Exec(`UPDATE pending SET notified=1 WHERE id=?`, id); err != nil {
		log.Printf("pending %s: its alert is queued, but pending.notified says not: %v", id, err)
	}
}

// wakeOutbox has the alert outbox send what a transaction queued now (outbox.wake); with no outbox (tests), nothing.
func (s *server) wakeOutbox() {
	if s.tasks != nil && s.tasks.wake != nil {
		s.tasks.wake()
	}
}

// finish moves an executing row to its final state, with its reason code and result, through settle, in one statement
// that also clears its plaintext (§5.2 Plaintext lifetime). An empty reason or a nil result keeps the row's own:
// recovery from auditd's RESULT knows only the status, and keep stored the rest before that RESULT. A row that is not
// executing keeps its state: the claim ends an approved one itself (#350).
func (s *server) finish(id, state, reason string, result map[string]any) {
	if err := settle(s.db, final{state: state, reason: reason, result: result}, `id=:id AND state='executing'`, sql.Named("id", id)); err != nil {
		log.Printf("pending %s: %s: %v", id, state, err)
	}
}

// keep stores an executing row's reason code and result before its RESULT goes to auditd, so a crash after the ACK
// loses neither: recovery takes the state from auditd and the rest from the row.
func (s *server) keep(id, reason string, result map[string]any) {
	rs, res := outcome(reason, result)
	if _, err := s.db.Exec(`UPDATE pending SET reason=?, result=? WHERE id=? AND state='executing'`, rs, res, id); err != nil {
		log.Printf("pending %s: outcome not stored: %v", id, err)
	}
}

// outcome is a reason code and a result as rootd.db stores them, NULL when empty.
func outcome(reason string, result map[string]any) (rs, res any) {
	if reason != "" {
		rs = reason
	}
	if result != nil {
		b, _ := json.Marshal(result)
		res = string(b)
	}
	return rs, res
}

// querier is a *sql.DB or a *sql.Tx.
type querier interface {
	Exec(query string, args ...any) (sql.Result, error)
	Query(query string, args ...any) (*sql.Rows, error)
}

// expireAsks ends the asks of task (of every task if "") that are past their window at now (§5.4 Expiry), through
// settle: pending at or after expires_at, with ASK_EXPIRED, or approved and not executing approvalTTL after the
// approval, with STALE:approval_expired (#349), as effState shows them before. q is the caller's BEGIN IMMEDIATE.
func expireAsks(q querier, task string, now int64) error {
	for _, e := range []struct{ where, reason string }{{`state='pending' AND expires_at <= :now_ms`, ops.AskExpired.String()},
		{`state='approved' AND approved_at <= :now_ms - 900000`, ops.Stale.String() + ":approval_expired"}} {
		where, args := e.where, []any{sql.Named("now_ms", now)}
		if task != "" {
			where, args = where+` AND task=:task`, append(args, sql.Named("task", task))
		}
		if err := settle(q, final{state: "expired", reason: e.reason}, where, args...); err != nil {
			return err
		}
	}
	return nil
}

// expireAll is expireAsks over the whole box, in its own transaction: at start and on a 30 s timer (expiryTick).
func (s *server) expireAll() { s.expireAt(s.clock().UnixMilli()) }

// expireAt is expireAll at now, the caller's instant.
func (s *server) expireAt(now int64) {
	tx, err := s.db.Begin()
	if err == nil {
		defer tx.Rollback()
		if err = expireAsks(tx, "", now); err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("ask expiry: %v", err)
	}
}

// refusal is an execution that stops before its effect: the row ends refused with code, and the admin sees why.
func (s *server) refusal(id string, d ops.Denial, why string) reply {
	reason := d.Code
	if d.What != "" {
		reason += ":" + d.What
	}
	s.finish(id, "refused", reason, nil)
	log.Printf("pending %s: refused %s: %s", id, reason, why)
	return reply{"ok": false, "id": id, "state": "refused", "reason": reason, "error": why}
}
