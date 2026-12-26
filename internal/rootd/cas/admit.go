package cas

import (
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"

	"agentbox/internal/budgets"
	"agentbox/internal/ids"
)

// FileMax is the file kind's cap: a file.write's content or the file it replaces, at most 64 KiB (#28).
const FileMax = 64 << 10

// AgentPending and BoxPending are §5.2's caps on the pending P that bind CAS inputs: one per agent, three per box.
const (
	AgentPending = 1
	BoxPending   = 3
)

// Refusal is an admission's refusal (§5.2 Binding admission): ADMISSION_REJECTED{What} with Limit when What is set,
// else BUSY, which names no reason to the agent. Why is the reason, for the DENY record and the journal only, and a
// BUSY's Limit, the cap it met, goes only in its record.
type Refusal struct {
	What  string
	Limit int64
	Why   string
	full  bool // the store's own limit: rootd's cas_full alert
}

func (r *Refusal) Error() string {
	if r.What != "" {
		return fmt.Sprintf("cas: ADMISSION_REJECTED{%s, limit %d}: %s", r.What, r.Limit, r.Why)
	}
	return "cas: BUSY: " + r.Why
}

// capOf is kind's cap and the what that refuses past it.
func capOf(kind Kind, b budgets.Budgets) (int64, string) {
	switch kind {
	case Debs:
		return b.Get("os.plan_max_bytes"), "closure_too_large"
	case Ctx:
		return b.Get("deploy.ctx_max_bytes"), "context_too_large"
	}
	return FileMax, "file_too_large"
}

// Ticket is one binding's admission (§5.2), from Admit until its binding ends: its slot in the per-agent and box
// counts, the bytes it charged and its objects, all held by its holder, the pending id the binder uses. The floor
// binds them to the row it inserts (Bind), and Close drops whatever no row took, on every exit.
type Ticket struct {
	s             *Store
	holder, agent string
	kind          Kind
	charged       int64
	stage         string // its staging dir's name under cas/.stage, once made
	closed        bool
}

// Admit admits a binding of kind for holder, a fresh pending id, charging n bytes known now, in §5.2's order: the
// kind's cap (closure_too_large, context_too_large or file_too_large, with limit); for an agent's binding, its own
// pending CAS-binding P (own_cas_pending) and the box's three (BUSY); then BUSY while the quota fence is up, while
// pool free space is at or below disk.reserve_bytes, or when stored plus reserved bytes would pass the store's limit.
// agent "" is a human's or maint's binding, which skips only the two counts. Every agent binding takes its slot here,
// whatever its outcome: the floor learns whether it asks only after the bind. A refusal is a *Refusal.
func (s *Store) Admit(holder, agent string, kind Kind, n int64) (*Ticket, error) {
	if !kind.valid() || !ids.Is(ids.Pending, holder) || n < 0 {
		return nil, fmt.Errorf("cas: bad admission %q %q %d", kind, holder, n)
	}
	b, err := s.Budgets()
	if err != nil {
		return nil, &Refusal{Why: "budgets.toml does not parse: " + err.Error()}
	}
	if max, what := capOf(kind, b); n > max {
		return nil, &Refusal{What: what, Limit: max, Why: fmt.Sprintf("%d bytes, over the %s cap", n, kind)}
	}
	s.hold(holder) // before its row: an hourly sweep that reads the live set spares it (dropDangling)
	t := &Ticket{s: s, holder: holder, agent: agent, kind: kind, charged: n}
	if err := s.reserve(t, n, b); err != nil {
		s.release(holder)
		return nil, err
	}
	return t, nil
}

// reserve is Admit's transaction: the counts, the room, and the ticket's reservation row.
func (s *Store) reserve(t *Ticket, n int64, b budgets.Budgets) error {
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if t.agent != "" {
		var own, box int
		if err := tx.QueryRow(`SELECT count(*) FILTER (WHERE agent = ?), count(*) FILTER (WHERE agent != '') FROM cas_reservations`, t.agent).
			Scan(&own, &box); err != nil {
			return err
		}
		switch {
		case own >= AgentPending:
			return &Refusal{What: "own_cas_pending", Limit: AgentPending, Why: "the agent holds a pending CAS-binding P"}
		case box >= BoxPending:
			return &Refusal{Limit: BoxPending, Why: "the box's 3 CAS-binding asks"}
		}
	}
	if err := s.room(tx, n, b); err != nil {
		tx.Rollback()
		return s.refused(err)
	}
	if _, err := tx.Exec(`INSERT INTO cas_reservations(holder, kind, agent, bytes, created_at) VALUES(?,?,?,?,?)`,
		t.holder, t.kind, t.agent, n, s.now().UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

// room is admission's BUSY checks, read in tx for n more bytes: the quota fence, pool free space at or below
// disk.reserve_bytes, and stored plus reserved bytes past the store's limit, cas.max_bytes or 10% of the pool. It
// counts the tables' bytes, not qgroup numbers, which lag and are wrong while inconsistent (#516); EDQUOT stays the
// hard bound.
func (s *Store) room(tx *sql.Tx, n int64, b budgets.Budgets) error {
	if s.Fenced != nil && s.Fenced() {
		return &Refusal{Why: "the quota fence is up"}
	}
	size, free, err := s.Space()
	if err != nil {
		return &Refusal{Why: "pool free space: " + err.Error()}
	}
	if r := b.Get("disk.reserve_bytes"); free <= uint64(r) {
		return &Refusal{Limit: r, Why: fmt.Sprintf("pool free space %d is at or below disk.reserve_bytes", free)}
	}
	var stored, reserved int64
	if err := tx.QueryRow(`SELECT (SELECT coalesce(sum(size), 0) FROM cas), (SELECT coalesce(sum(bytes), 0) FROM cas_reservations)`).
		Scan(&stored, &reserved); err != nil {
		return err
	}
	if limit := int64(b.CASMax(size)); stored+reserved > limit-n {
		return &Refusal{Limit: limit, Why: fmt.Sprintf("%d stored and %d reserved bytes leave no room for %d under the limit", stored, reserved, n), full: true}
	}
	return nil
}

// refused is err once its transaction is over: a refusal at the store's limit raises Full, which writes rootd.db.
func (s *Store) refused(err error) error {
	var r *Refusal
	if errors.As(err, &r) && r.full && s.Full != nil {
		s.Full()
	}
	return err
}

// Add charges n more bytes, a size the binding learned since Admit (§5.2): the kind's cap on all it charged, then the
// room, as Admit checks them.
func (t *Ticket) Add(n int64) error {
	if t == nil || t.closed || n < 0 {
		return errors.New("cas: no live ticket")
	}
	b, err := t.s.Budgets()
	if err != nil {
		return &Refusal{Why: "budgets.toml does not parse: " + err.Error()}
	}
	if max, what := capOf(t.kind, b); n > max-t.charged {
		return &Refusal{What: what, Limit: max, Why: fmt.Sprintf("%d and %d more bytes, over the %s cap", t.charged, n, t.kind)}
	}
	tx, err := t.s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := t.s.room(tx, n, b); err != nil {
		tx.Rollback()
		return t.s.refused(err)
	}
	res, err := tx.Exec(`UPDATE cas_reservations SET bytes = bytes + ? WHERE holder=?`, n, t.holder)
	if err != nil {
		return err
	}
	if k, _ := res.RowsAffected(); k != 1 {
		return errors.New("cas: the ticket's reservation is gone")
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	t.charged += n
	return nil
}

// Settle drops the bytes the ticket still reserves: its binding stored all it writes, as a deploy's context does
// (#747), whose charges ran ahead of its copy.
func (t *Ticket) Settle() error {
	if t == nil || t.closed {
		return errors.New("cas: no live ticket")
	}
	_, err := t.s.DB.Exec(`UPDATE cas_reservations SET bytes = 0 WHERE holder=?`, t.holder)
	return err
}

// Stage is the ticket's own staging dir, cas/.stage/<holder>.t, made 0700 on first use: the binder writes the object
// there, and Put renames it into place. A quote's binding has no ticket (admitCAS), and a closed one stages nothing:
// a dir made after Close would stay live, with no Close left to free it.
func (t *Ticket) Stage() (string, error) {
	if t == nil || t.closed {
		return "", errors.New("cas: no live ticket")
	}
	return t.s.stageFor(&t.stage, t.holder+".t")
}

// Put stores the object staged at src, inside the ticket's staging dir, as an object of the ticket's kind its holder
// keeps, and returns its digest. Its bytes are stored now, so they come off the ticket's reservation.
func (t *Ticket) Put(src string) (string, error) {
	if t == nil || t.closed || t.stage == "" || !inStage(t.s.stagePath(t.stage), src) {
		return "", errors.New("cas: Put takes an object in the ticket's own staging dir")
	}
	return t.s.put(t.kind, t.holder, src)
}

// Bind gives row id, which tx inserts, the ticket's objects and its reservation of the bytes it still writes, such as
// a plan's .debs (§5.2): the floor calls it in the row's insert transaction. An ask's row has the ticket's own id and
// holds them already; a run row has its own. It fails if the reservation is gone, so no row binds a slot it lost.
func (t *Ticket) Bind(tx *sql.Tx, id string) error {
	if t == nil {
		return nil
	}
	if t.closed {
		return errors.New("cas: the ticket is closed")
	}
	if id != t.holder {
		for _, q := range []string{`UPDATE OR IGNORE cas_refs SET holder=? WHERE holder=?`, `UPDATE cas_reservations SET holder=? WHERE holder=?`} {
			if _, err := tx.Exec(q, id, t.holder); err != nil {
				return err
			}
		}
	}
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM cas_reservations WHERE holder=?`, id).Scan(&n); err != nil {
		return err
	}
	if n != 1 {
		return errors.New("cas: the ticket's reservation is gone")
	}
	return nil
}

// Close ends the ticket on every exit of its binding: the refs and the reservation its holder still has go unless a
// pending row of that id took them, and so does its staging dir. A row the ticket bound keeps them until its final
// move. A Close that fails to delete leaves them to the next sweep.
func (t *Ticket) Close() {
	if t == nil || t.closed {
		return
	}
	t.closed = true
	tx, err := t.s.DB.Begin()
	if err == nil {
		defer tx.Rollback()
		for _, q := range []string{`DELETE FROM cas_refs WHERE holder=:h AND NOT EXISTS (SELECT 1 FROM pending WHERE id=:h)`,
			`DELETE FROM cas_reservations WHERE holder=:h AND NOT EXISTS (SELECT 1 FROM pending WHERE id=:h)`} {
			if _, err = tx.Exec(q, sql.Named("h", t.holder)); err != nil {
				break
			}
		}
		if err == nil {
			err = tx.Commit()
		}
	}
	if err != nil {
		log.Printf("cas: ticket %s: %v; the sweep drops what it held", t.holder, err)
	}
	t.s.unstage(t.stage)
	t.s.release(t.holder)
}

// Pin is an effect that writes bytes row holder reserved, such as a plan's .debs after approval (§5.2): it runs no
// admission, and each Put takes the object's bytes off the row's reservation. EDQUOT stays the hard bound.
type Pin struct {
	s      *Store
	holder string
	stage  string
	closed bool
}

// Pin pins row holder, a pending id, for its effect.
func (s *Store) Pin(holder string) (*Pin, error) {
	if !ids.Is(ids.Pending, holder) {
		return nil, fmt.Errorf("cas: bad pin %q", holder)
	}
	return &Pin{s: s, holder: holder}, nil
}

// Stage is the pin's staging dir, cas/.stage/<holder>.p, made 0700 on first use; a closed pin stages nothing.
func (p *Pin) Stage() (string, error) {
	if p == nil || p.closed {
		return "", errors.New("cas: no live pin")
	}
	return p.s.stageFor(&p.stage, p.holder+".p")
}

// Put stores the object staged at src, inside the pin's staging dir, as kind's object the row keeps.
func (p *Pin) Put(kind Kind, src string) (string, error) {
	if p == nil || p.closed || p.stage == "" || !inStage(p.s.stagePath(p.stage), src) {
		return "", errors.New("cas: Put takes an object in the pin's own staging dir")
	}
	return p.s.put(kind, p.holder, src)
}

// Close removes the pin's staging dir. The row keeps what it stored until its final move.
func (p *Pin) Close() {
	if p == nil || p.closed {
		return
	}
	p.closed = true
	p.s.unstage(p.stage)
}

func (s *Store) stagePath(name string) string { return filepath.Join(s.dir(), stageDir, name) }

// stageFor makes staging dir name once, held live before it exists so the sweep spares it, and keeps its name in cur.
func (s *Store) stageFor(cur *string, name string) (string, error) {
	p := s.stagePath(name)
	if *cur != "" {
		return p, nil
	}
	s.hold(name)
	if err := removeTree(p); err != nil { // a leftover of the same name: a binding a crash cut
		s.release(name)
		return "", err
	}
	if err := os.Mkdir(p, 0o700); err != nil {
		s.release(name)
		return "", err
	}
	*cur = name
	return p, nil
}

// unstage removes staging dir name, if made, and lets the sweep take any rest.
func (s *Store) unstage(name string) {
	if name == "" {
		return
	}
	if err := removeTree(s.stagePath(name)); err != nil {
		log.Printf("cas: staging %.200q: %.1024q; the sweep removes it", name, err)
	}
	s.release(name)
}

func (s *Store) hold(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live == nil {
		s.live = map[string]int{}
	}
	s.live[k]++
}

func (s *Store) release(k string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.live[k]--; s.live[k] <= 0 {
		delete(s.live, k)
	}
}

// liveSet is a copy of the live holders and staging dirs.
func (s *Store) liveSet() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := make(map[string]bool, len(s.live))
	for k := range s.live {
		m[k] = true
	}
	return m
}
