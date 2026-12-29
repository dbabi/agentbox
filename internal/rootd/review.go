package rootd

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"agentbox/internal/audit"
	"agentbox/internal/depreport"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/secrets"
	"agentbox/internal/wsfs"
)

// The review of a workspace before its taint is cleared (#165; ARCHITECTURE.md §7 step 1), agentbox taint review: the stream call
// taint.review on rootd-admin.sock. rootd takes a read-only snapshot S of the workspace, sends what changed in it since the
// snapshot of the last clear, the base (reviewtree.go, reviewpage.go), and waits for the human's answer. An answer that accepts the
// changed control paths makes one pending taint.clear of S, for an approver to sign. The review itself clears nothing, and
// without that row it leaves nothing. The review of a branch (#956, refreview.go) is the same call: only what it reads differs.

// What a review takes at most (vars: tests shorten and lower them).
var (
	reviewWait    = 2 * time.Hour   // for the answer
	reviewSend    = 5 * time.Minute // for the client to take the page: no other review reads until it has it
	reviewTime    = wsfs.MaxTime    // for all that it reads
	reviewEntries = wsfs.MaxEntries
	reviewLines   = wsfs.MaxLines
)

const (
	reviewKind = "clean-baseline" // S's kind, whatever becomes of it
	pathsNamed = 50               // changed control paths that a refusal names
	maxText    = 64 << 10         // of the page, in one message
	maxAnswer  = 4 << 10          // of the client's second line
)

// ReviewHead is the first message of a review: what it is about, and its numbers. The times are Unix ms. Snapshot, GitMoves and
// NewObjects are a workspace's, OID a branch's.
type ReviewHead struct {
	Subject       string          `json:"subject"`
	Snapshot      string          `json:"snapshot,omitempty"`
	OID           string          `json:"oid,omitempty"`
	Base          string          `json:"base,omitempty"` // none: the empty tree
	BaseClearedAt int64           `json:"baseClearedAt,omitempty"`
	Epoch         int64           `json:"epoch"`
	Since         int64           `json:"since"`
	Source        string          `json:"source"` // as agentbox status prints it
	Added         int64           `json:"added"`
	Changed       int64           `json:"changed"`
	Deleted       int64           `json:"deleted"`
	NotShown      int64           `json:"notShown"`
	ControlPaths  int64           `json:"controlPaths"`
	ControlDigest string          `json:"controlDigest,omitempty"`
	GitMoves      *int64          `json:"gitMoves,omitempty"`
	NewObjects    *int64          `json:"newObjects,omitempty"`
	Commits       *int64          `json:"commits,omitempty"`
	HighRisk      int64           `json:"highRisk"` // the number that the approver types
	Mismatch      int64           `json:"mismatch"` // and the second one: of these, the signs of an attack in the packages
	Branches      []TaintedBranch `json:"branches"` // the agent's; nil if one can be missing
}

// bound is what the clear of h binds beside its subject and what was reviewed. The other three aren't in h.
func (h *ReviewHead) bound(treeDigest, report, diff string) map[string]any {
	n := func(p *int64) int64 {
		if p == nil {
			return 0
		}
		return *p
	}
	return map[string]any{"epoch": h.Epoch, "base": h.Base, "treeDigest": treeDigest, "controlPaths": h.ControlPaths, "controlDigest": h.ControlDigest,
		"added": h.Added, "changed": h.Changed, "deleted": h.Deleted, "notShown": h.NotShown, "gitMoves": n(h.GitMoves), "commits": n(h.Commits),
		"report": report, "highRisk": h.HighRisk, "mismatch": h.Mismatch, "diff": diff}
}

// reviewRefusal ends a review with one of ops.ReviewRefusals, or a decision about a fact (memory.go) with one of ops.MemoryRefusals too.
// A decision can end with a code as well: that has no sentence, so detail is all that the person reads.
type reviewRefusal struct{ word, detail string }

func (r *reviewRefusal) Error() string {
	s := cmp.Or(ops.ReviewRefusals[r.word], ops.MemoryRefusals[r.word])
	if s != "" && r.detail != "" {
		s += ": "
	}
	return s + r.detail
}

func (r *reviewRefusal) reply() reply {
	return reply{"ok": false, "reason": r.word, "error": r.Error()}
}

// Why a review ends without an answer of its own.
var (
	errReviewEnded = &reviewRefusal{word: "review_ended"}
	errHungUp      = errors.New("the client is gone")
	errStopping    = errors.New("rootd is stopping")
)

// openReview is one taint.review, or one box.export (#117), from its request to its end.
type openReview struct {
	c    net.Conn
	ctx  context.Context // done once it has to end, with the cause
	stop context.CancelCauseFunc
	mu   sync.Mutex    // the end, and the deadlines of c
	of   string        // the subject, once it is its turn; under reviews.mu
	ws   string        // and the workspace of its agent, which is the subject itself unless that is a branch
	pid  int32         // the client's process
	page readPage      // of a branch, once the client has got it whole; under reviews.mu
	done chan struct{} // closed once it left nothing behind but a pending clear
	cut  []byte        // what the client didn't take once the end came: the rest of a message, and any after it
}

// end ends the review because of why, unless it had to end already. What waits for its client returns at once.
func (v *openReview) end(why error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ctx.Err() == nil {
		v.stop(why)
		v.c.SetDeadline(time.Unix(1, 0))
	}
}

// within gives the next read or write on the client's connection the time d, unless the review has to end.
func (v *openReview) within(set func(time.Time) error, d time.Duration) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.ctx.Err() != nil {
		return context.Cause(v.ctx)
	}
	return set(time.Now().Add(d))
}

func (v *openReview) send(r reply) error { return v.write(encode(r)) }

// write sends b, or keeps what of it the client didn't take for last.
func (v *openReview) write(b []byte) error {
	if n, err := v.c.Write(b); err != nil {
		v.cut = append(v.cut, b[n:]...)
		return cmp.Or(context.Cause(v.ctx), errHungUp) // a client that is too slow for reviewSend is as good as gone
	}
	return nil
}

// last sends the review's last message, after what the end cut off, so the client gets whole ones. A slow client has as long for it as
// for the ones before, but the end doesn't wait for that: what it cuts off here has replyTimeout, and nothing cuts that.
func (v *openReview) last(r reply) {
	b := append(v.cut, encode(r)...)
	if v.cut = nil; v.within(v.c.SetWriteDeadline, reviewSend) == nil {
		if v.write(b) == nil {
			return
		}
		b = v.cut
	}
	v.mu.Lock()
	v.stop(nil)
	v.c.SetWriteDeadline(time.Now().Add(replyTimeout))
	v.mu.Unlock()
	v.c.Write(b)
}

// reviews are the open ones.
type reviews struct {
	mu   sync.Mutex
	open map[*openReview]bool
	turn keyLocks // one key, "": rootd reads for one review at a time, and holds what it read until it is sent. An attach's look at the packages counts as one (compareAttach)
}

// read are the branches whose pages v's client has got in other reviews that are still open. agentbox taint review
// AGENT keeps them open until the person has read the workspace too (#959).
func (r *reviews) read(v *openReview) map[string]readPage {
	r.mu.Lock()
	defer r.mu.Unlock()
	pages := map[string]readPage{}
	for o := range r.open {
		if o.page.oid != "" && o.pid == v.pid && o.pid != 0 {
			pages[o.of] = o.page
		}
	}
	return pages
}

// end ends the reviews that which names, all of them at once, and waits until each has cleaned up.
func (r *reviews) end(why error, which func(*openReview) bool) {
	r.mu.Lock()
	var old []*openReview
	for v := range r.open {
		if which(v) {
			old = append(old, v)
		}
	}
	r.mu.Unlock()
	for _, v := range old {
		v.end(why)
	}
	for _, v := range old {
		<-v.done
	}
}

// review is taint.review{subject} on c, from p: the head, the page and end, then the client's one answer {pend, ackControlChanges?}
// and the pending clear that it made. rest is what the client sent after its request.
func (s *server) review(c net.Conn, p peer, r request, rest []byte) {
	s.keepsConn(c, p, r, func(v *openReview) (reply, func(), error) { return s.runReview(v, p, r.Subject, rest) })
}

// cutOff is the last message of a call that rootd's stop ends: unlike one that stopped answers, it has done something.
var cutOff = reply{"ok": false, "reason": "stopping", "error": "rootd is stopping, and that ended the call: run it again once rootd is back"}

// keepsConn answers r, a call that keeps its connection c to its end. run does the work and sends all messages but the last, which it
// returns, or the reason why there is none. drop then cleans up. The client's hang-up and rootd's stop end v.
func (s *server) keepsConn(c net.Conn, p peer, r request, run func(v *openReview) (rep reply, drop func(), err error)) {
	v := &openReview{c: c, pid: p.pid, done: make(chan struct{})}
	v.ctx, v.stop = context.WithCancelCause(context.Background())
	defer v.stop(nil)
	s.reviews.mu.Lock()
	stopping := s.stopping.Load() // before drain ends the open ones, which this one is then among, or after
	if !stopping {
		if s.reviews.open == nil {
			s.reviews.open = map[*openReview]bool{}
		}
		s.reviews.open[v] = true
	}
	s.reviews.mu.Unlock()
	if stopping {
		v.last(stopped(sockAdmin, r))
		return
	}
	defer func() {
		s.reviews.mu.Lock()
		delete(s.reviews.open, v)
		s.reviews.mu.Unlock()
		close(v.done)
	}()
	if p.gone != nil {
		go func() {
			if p.gone(v.ctx.Done()) {
				v.end(errHungUp)
			}
		}()
	}
	rep, drop, err := run(v)
	defer drop()
	var no *reviewRefusal
	switch {
	case err == nil:
		v.last(rep)
	case errors.As(err, &no):
		log.Printf("%s: refused: %s", r.Op, no.word)
		v.last(no.reply())
	case errors.Is(err, errHungUp):
		log.Printf("%s: the client is gone", r.Op)
	case errors.Is(err, errStopping):
		v.last(cutOff)
	default:
		text := escaped(masked(err.Error()))
		log.Printf("%s: %s", r.Op, text)
		v.last(reply{"ok": false, "error": text})
	}
}

// reviewSubject is a subject that a review takes: an agent, or the workspace of one with its number.
var reviewSubject = regexp.MustCompile(`^(?:[a-z][a-z0-9-]{0,31}|workspace:([a-z][a-z0-9-]{0,31})#[1-9][0-9]{0,2})$`)

// runReview runs v up to its last message, or the reason for one. drop then deletes S, or once a pending clear binds it what
// the reviews before this one left.
func (s *server) runReview(v *openReview, p peer, subject string, rest []byte) (rep reply, drop func(), err error) {
	drop = func() {}
	b, isBranch := branchOf(subject)
	agent, ws := b.agent, ""
	if m := reviewSubject.FindStringSubmatch(subject); m != nil {
		if agent = cmp.Or(m[1], subject); m[1] != "" {
			ws = subject
		}
	} else if !isBranch {
		no := &reviewRefusal{word: "bad_subject"}
		if strings.HasPrefix(subject, "task:") {
			no.detail = "a task is never cleared, since its model still holds what it read. End it, then review the workspace of its agent"
		}
		return nil, drop, no
	}
	same := func(uid int, err error) error { // what a lookup of agent gave: a later one of the name has another workspace
		is := accounts.WorkspaceSubject(agent, uid)
		if errors.Is(err, accounts.ErrNotFound) || err == nil && is != cmp.Or(ws, is) {
			return &reviewRefusal{word: "no_agent"}
		}
		if err == nil {
			ws = is
		}
		return err
	}
	// the name goes into P: a uid that names no user is refused, as task.new refuses it (#222)
	human, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return nil, drop, fmt.Errorf("uid %d names no user on this box, so the approval can't name the human: %v", p.uid, err)
	}
	acct, err := s.tasks.cfg.Accounts.Lookup(agent)
	if err := same(int(acct.UID), err); err != nil {
		return nil, drop, err
	}
	turn := s.reviews.turn.take("", v.ctx.Done())
	if turn == nil {
		return nil, drop, context.Cause(v.ctx)
	}
	turn = sync.OnceFunc(turn)
	defer turn()
	s.reviews.mu.Lock()
	v.of, v.ws = cmp.Or(b.subject, ws), ws // from here on the agent's removal ends this review
	s.reviews.mu.Unlock()
	acct, err = s.tasks.cfg.Accounts.Lookup(agent) // again: another review can have read for minutes
	if err := same(int(acct.UID), err); err != nil {
		return nil, drop, err
	}
	shown, left := (*answered)(nil), drop
	if isBranch {
		shown, err = s.showBranch(v, b, human.Username)
	} else {
		shown, left, err = s.showWorkspace(v, acct, ws, human.Username)
	}
	turn()
	if err != nil {
		return nil, left, err
	}
	if shown.clean != nil {
		return shown.clean, drop, nil
	}
	ack, err := v.answer(rest)
	if err != nil {
		return nil, left, err
	}
	if err := shown.refuse(ack, agent); err != nil {
		return nil, left, err
	}
	o, _ := ops.Lookup("taint.clear")
	id := ids.New(ids.Pending)
	still := func(tx *sql.Tx) error { // agent.remove denies the agent's clears once, so none may come after that
		a, err := accounts.Lookup(tx, agent)
		return cmp.Or(context.Cause(v.ctx), same(a.UID(), err))
	}
	st, exp, err := s.humanRow(id, "ask", "pending", runner{}, nil, o, human.Username, agent,
		map[string]any{"subject": v.of, "contentId": cmp.Or(shown.head.OID, shown.head.Snapshot)}, shown.bound, map[string]int64{v.of: shown.head.Epoch}, 0, still)
	if err != nil {
		return nil, left, fmt.Errorf("nothing waits for a signature: %w", err)
	}
	log.Printf("pending %s: taint.clear of %s by human %s waits for an approver's signature, expires %s", id, v.of, human.Username,
		time.UnixMilli(exp).UTC().Format(time.RFC3339))
	return reply{"ok": true, "pending": id, "h": st.h, "expiresAt": exp}, func() { s.cleanSnapshots(agent) }, nil
}

// showWorkspace takes S and shows what changed in it. left deletes S, for a review that ends without a pending clear.
func (s *server) showWorkspace(v *openReview, acct Account, ws, human string) (shown *answered, left func(), err error) {
	left = func() {}
	snap := ids.New(ids.Snap)
	taint, err := s.reviewSnapshot(v, acct, ws, snap)
	if err != nil {
		return nil, left, err
	}
	if !taint.Tainted {
		return &answered{clean: reply{"ok": true, "clean": true, "subject": ws}}, left, nil
	}
	log.Printf("taint.review: snapshot %s of %s, epoch %d", snap, ws, taint.Epoch)
	left = func() { s.tasks.dropSnapshot(acct, snap) }
	shown, err = s.showReview(v, acct, ws, snap, human, taint)
	return shown, left, err
}

// reviewSnapshot makes snap, the S of v, unless the workspace is clean, and gives the taint that it has (§5.3 Snapshots carry
// taint). It holds the agent's task block and the workspace's lock, so nothing changes the workspace from the check of what uses
// it to the snapshot, and lets both go: nobody waits while a human reads. The block is an undo's by its name, so the next start
// lifts one that a crash left (releaseUndos).
func (s *server) reviewSnapshot(v *openReview, acct Account, ws, snap string) (*audit.SubjectView, error) {
	t := s.tasks
	if t.fenced != nil && t.fenced() {
		return nil, &reviewRefusal{word: "quota_fence"}
	}
	release, err := t.hold(acct.Name, "undo:"+snap)
	if err != nil {
		id := s.holder(acct.Name)
		if id == "" && !errors.Is(err, attach.ErrLive) && !errors.Is(err, attach.ErrTaskLive) {
			return nil, err
		}
		return nil, &reviewRefusal{"holder", cmp.Or(id, err.Error())} // it can have ended meanwhile
	}
	defer s.retryRestores(acct.Name) // one that was approved meanwhile waits for the block
	defer release()
	if waits, err := s.pendingRows(`agent=? AND state='approved' AND approved_at > ? AND json_extract(op, '$.name') = 'workspace.restore'`,
		acct.Name, s.clock().UnixMilli()-approvalTTL.Milliseconds()); err != nil {
		return nil, err
	} else if len(waits) > 0 {
		return nil, &reviewRefusal{"holder", waits[0]}
	}
	ctx, cancel := context.WithTimeout(v.ctx, restoreWait)
	defer cancel()
	unlock := t.ws.take(ws, ctx.Done())
	if unlock == nil {
		return nil, cmp.Or(context.Cause(v.ctx), error(&reviewRefusal{"holder", "another snapshot, restore or clear runs"}))
	}
	defer unlock()
	if err := t.noNested(acct); errors.Is(err, errNested) {
		_, which, _ := strings.Cut(err.Error(), "nested subvolumes ")
		return nil, &reviewRefusal{"nested_subvolume", masked(which)}
	} else if err != nil {
		return nil, err
	}
	taint := s.taintOf([]string{ws})[ws]
	if taint == nil {
		return nil, &reviewRefusal{word: "audit_unavailable"}
	}
	if err := context.Cause(v.ctx); err != nil || !taint.Tainted {
		return taint, err
	}
	if err := t.snapshotAt(acct, "", "", reviewKind, snap, "admin", taint.Epoch); errors.Is(err, errNoACK) || errors.Is(err, errView) {
		return nil, &reviewRefusal{"audit_unavailable", err.Error()}
	} else if err != nil {
		return nil, fmt.Errorf("the snapshot: %w", err)
	}
	return taint, nil
}

// holder is what keeps agent's task block (attach.Begin): its live task, the attach session or the leftover task whose block
// stands, or the undo or restore that runs. "" if nothing does any more.
func (s *server) holder(agent string) string {
	var id string
	if s.db.QueryRow(`SELECT task FROM task_registry WHERE agent=? AND ended_at IS NULL ORDER BY task`, agent).Scan(&id) == nil {
		return id
	}
	if b, on, _ := attach.Blocked(s.db, agent); on {
		return strings.TrimPrefix(b.Session, "undo:")
	}
	return strings.TrimPrefix(s.undoing(agent), "undo:")
}

// baseline is the snapshot of a review whose clear ran.
type baseline struct {
	id      string
	cleared int64
}

// endEarlier ends the earlier reviews of v's subject: one that is still open, and each clear that waits for a signature or to run,
// as pending.deny does.
func (s *server) endEarlier(v *openReview, human string) error {
	s.reviews.end(errReviewEnded, func(o *openReview) bool { return o != v && o.of == v.of })
	waiting := func() ([]string, error) {
		return s.pendingRows(`state IN ('pending','approved') AND json_extract(op, '$.name') = 'taint.clear' AND json_extract(op, '$.args.subject') = ?`, v.of)
	}
	open, err := waiting()
	if err != nil {
		return err
	}
	var why any
	for _, id := range open {
		if rep := s.pendingDeny(request{ID: id}, human); rep["ok"] != true {
			why = rep["error"]
		}
	}
	if open, err = waiting(); err != nil {
		return err
	} else if len(open) > 0 {
		return &reviewRefusal{"audit_unavailable", fmt.Sprintf("%s of an earlier review is still open: %v", open[0], why)}
	}
	return nil
}

// supersede ends what earlier reviews of ws left, now that v has its snapshot: those of endEarlier, and a snapshot that no clear
// names, which its review could not delete. That of a clear that ended stays until this review was read too (cleanSnapshots). It gives
// the snapshots that were cleared, the newest first by their rows: ids and created_at come from the wall clock, which can step back
// (#222).
func (s *server) supersede(v *openReview, acct Account, ws, snap, human string) ([]baseline, error) {
	if err := s.endEarlier(v, human); err != nil {
		return nil, err
	}
	subs, err := s.column(`SELECT 'snap:' || id FROM workspace_snapshots WHERE workspace=? AND kind=? AND id != ? ORDER BY rowid DESC`, ws, reviewKind, snap)
	if err != nil || len(subs) == 0 {
		return nil, err
	}
	known, unclaimed := s.taintOf(subs), s.tasks.unclaimed(ws)
	var bases []baseline
	for _, sub := range subs {
		id := strings.TrimPrefix(sub, "snap:")
		switch k := known[sub]; {
		case k == nil:
			return nil, &reviewRefusal{word: "audit_unavailable"}
		case k.ClearedAt == 0 && slices.Contains(unclaimed, id):
			s.tasks.dropSnapshot(acct, id)
		case k.ClearedAt > 0 && !k.Tainted:
			bases = append(bases, baseline{id, k.ClearedAt})
		}
	}
	return bases, nil
}

// answered is what a review keeps of its page once that is sent: what its clear binds, and what the answer has to accept.
type answered struct {
	clean reply // the last message, if there is nothing to clear; then the rest is empty
	head  ReviewHead
	bound map[string]any
	names []string // the first changed control paths
}

// showReview reads what changed in snap and sends it: the head, the page and end.
func (s *server) showReview(v *openReview, acct Account, ws, snap, human string, taint *audit.SubjectView) (*answered, error) {
	bases, err := s.supersede(v, acct, ws, snap, human)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(v.ctx, reviewTime)
	defer func() { cancel() }()
	l := &wsfs.Limit{Ctx: ctx, Entries: reviewEntries, Lines: reviewLines}
	check := func(base, at string, files []depreport.File, gits []string) (*depreport.Report, *depreport.History, error) { // for which l stands still: it has limits of its own
		end, _ := ctx.Deadline()
		left := time.Until(end)
		cancel()
		r, h, err := s.depChecks(v.ctx, accounts.Agent{N: int(acct.UID) - accounts.UIDBase, Name: acct.Name}, snap, base, at, files, gits)
		ctx, cancel = context.WithTimeout(v.ctx, left)
		l.Ctx = ctx
		return r, h, err
	}
	commits, err := s.readCommits(v, acct.Name)
	if err != nil {
		return nil, err
	}
	page, base, err := readSnapshots(l, acct, snap, bases, commits, check)
	if err := cmp.Or(context.Cause(v.ctx), err); err != nil {
		return nil, err
	}
	if _, err := s.db.Exec(`UPDATE workspace_snapshots SET tree_digest=? WHERE id=?`, page.digest, snap); err != nil {
		return nil, err
	}
	page.branches, page.unknown = s.taintedBranches(v.ctx, acct.Name)
	read := s.reviews.read(v)
	for i, b := range page.branches {
		page.branches[i].Read = read[b.Subject].oid == b.OID
	}
	s.notesPart(page, acct, taint.Epoch)
	inGit := page.commits[0] + page.commits[1]
	head := ReviewHead{Subject: ws, Snapshot: snap, Base: base.id, BaseClearedAt: base.cleared, Epoch: taint.Epoch, Since: taint.Since,
		Source: taintSource(taint.Source), Added: page.added, Changed: page.changed, Deleted: page.deleted, NotShown: page.notShown,
		ControlPaths: int64(len(page.control)), ControlDigest: page.controlDigest, GitMoves: &page.moves, NewObjects: &page.objects, Commits: &inGit,
		HighRisk: page.highRisk, Mismatch: page.mismatch}
	if !page.unknown {
		head.Branches = append([]TaintedBranch{}, page.branches...)
	}
	a := &answered{head: head, bound: head.bound(page.digest, page.report, page.diff)}
	if err := s.sinceRead(l, acct, ws, snap, human, page, a.bound, commits); err != nil && v.ctx.Err() == nil {
		log.Printf("taint.review: the page of %s doesn't say what changed since %s read the last one: %s", snap, human, escaped(masked(err.Error())))
	}
	for _, c := range page.control[:min(pathsNamed, len(page.control))] {
		a.names = append(a.names, oneWord(c.path()))
	}
	return a, v.show(head, page.page)
}

// show sends what a review found: the head, the page and end.
func (v *openReview) show(head ReviewHead, page paged) error {
	if err := v.within(v.c.SetWriteDeadline, reviewSend); err != nil {
		return err
	}
	if err := v.send(reply{"ok": true, "head": head}); err != nil {
		return err
	}
	if err := v.sendPage(page); err != nil {
		return err
	}
	return v.send(reply{"end": true})
}

// sinceRead gives page the part that goes before all others (since) if human read a review of ws already: its clear, the newest of ws,
// ended without effect less than readTime ago (#910). A person who has to read the same text twice reads nothing the second time. If
// that clear bound the same tree and the same numbers, its page was this one, so the part is all of it but for the tainted branches and
// the notes. Else it is what changed from that S to snap, and the page follows whole, as it also does alone with an error. root is
// whoever used sudo, so what root read counts for nobody.
func (s *server) sinceRead(l *wsfs.Limit, acct Account, ws, snap, human string, page *reviewed, bound map[string]any, commits map[string]readCommit) error {
	if human == "root" {
		return nil
	}
	now := s.clock().UnixMilli()
	read, err := s.column(`SELECT id FROM (SELECT * FROM pending WHERE task = '' AND json_extract(op, '$.name') = 'taint.clear' AND json_extract(op, '$.args.subject') = ?
		ORDER BY rowid DESC LIMIT 1) WHERE human = ? AND state IN ('denied', 'expired', 'refused', 'failed') AND created_at > ? AND created_at <= ?`,
		ws, human, now-readTime.Milliseconds(), now)
	if err != nil || len(read) == 0 {
		return err
	}
	row, p, err := s.loadRow(read[0])
	if err != nil {
		return err
	}
	c, ok := clearOf(p)
	if !ok {
		return errors.New("the P of " + row.ID + " is not a review's clear of a workspace")
	}
	at := " since the review that you read at " + time.UnixMilli(row.CreatedAt).UTC().Format(time.RFC3339)
	same := true
	for k, v := range bound {
		switch k {
		case "epoch", "report", "diff": // the first moves with no change of a file, the next is looked at below, and the row has a hash of the last
		default:
			same = same && fmt.Sprint(p.bound[k]) == fmt.Sprint(v)
		}
	}
	if same { // the report names S. The proxy's store can have gained or lost a module since, and then the report says something else of the same files
		was := *page.deps
		was.Snapshot = c.snap
		digest, err := was.Digest()
		same = err == nil && digest == p.bound["report"]
	}
	if same {
		again := "to see the whole page again, with all that you skipped: sudo agentbox taint review " + acct.Name + "\n"
		page.since, page.short = &part{name: "no file changed" + at, lines: slices.Values([]string{again})}, true
		return nil
	}
	if c.tree == page.digest { // another base, say: what this page lists is not what that one did
		return nil
	}
	old, new := filepath.Join(acct.Snaps, c.snap), filepath.Join(acct.Snaps, snap)
	var trees [2]attach.Tree
	for t, root := range []string{old, new} {
		if trees[t], err = attach.ReviewTree(l, root); err != nil {
			return err
		}
	}
	d, err := readReview(l, old, new, trees, commits, counted)
	if err != nil {
		return err
	}
	lines := d.differences()
	if len(page.lists[0])+len(page.lists[1]) > 0 { // to compare them too, depcheck would have to run once more
		lines = joined(lines, slices.Values([]string{"commits and staged files: not compared with that review, so read the lists of commits below again\n"}))
	}
	page.since = &part{name: "changed" + at, lines: lines}
	return nil
}

// readSnapshots reads what changed in snap since the newest of bases that can be read, which it returns. One whose subvolume is
// gone, or whose control paths can't be listed any more, is none, and without one all is new.
func readSnapshots(l *wsfs.Limit, acct Account, snap string, bases []baseline, commits map[string]readCommit, check depCheck) (*reviewed, baseline, error) {
	at := func(id string) string { return filepath.Join(acct.Snaps, id) }
	var trees [2]attach.Tree
	var err error
	if trees[1], err = attach.ReviewTree(l, at(snap)); err != nil {
		return nil, baseline{}, unread(err, acct, at(snap), "control_unresolved")
	}
	var base baseline
	old := ""
	for _, b := range bases {
		if trees[0], err = attach.ReviewTree(l, at(b.id)); err == nil {
			base, old = b, at(b.id)
			break
		}
		if err := l.Err(at(b.id), "."); err != nil {
			return nil, baseline{}, unread(err, acct, at(snap), "")
		}
		log.Printf("taint.review: snapshot %s is no base any more: it is gone, or its control paths can't be listed", b.id)
	}
	page, err := readReview(l, old, at(snap), trees, commits, check)
	if err != nil {
		return nil, baseline{}, unread(err, acct, at(snap), "")
	}
	return page, base, nil
}

// inError is a path in an error, as %q writes it, or else a word up to a colon: a *fs.PathError has its path there.
var inError = regexp.MustCompile(`"(?:[^"\\]|\\.)*"|[^\s"]+:`)

// masked is the text of an error, which has paths of a task's, with no name in one that holds a credential. Each path is looked at
// alone: with the colon after it, or once %q has escaped what follows a credential, no rule may know that any more. A quoted
// path is then in ASCII, as wayOut has it: %q lets through what strikes out its neighbour, or can't be seen.
func masked(text string) string {
	return secrets.Clean(inError.ReplaceAllStringFunc(text, func(p string) string {
		if word, colon := strings.CutSuffix(p, ":"); colon {
			return secrets.Clean(word) + ":"
		}
		q, err := strconv.Unquote(p)
		if err != nil {
			return p
		}
		return strconv.QuoteToASCII(secrets.Clean(q))
	}))
}

// unread is err, of a reader of S at the path snap or of its base, as the review ends with it: too_many_paths past a limit, else
// word, or err itself if that is "". What someone has to delete is in the live workspace, and nobody can take it out of a base.
func unread(err error, acct Account, snap, word string) error {
	var te *wsfs.TreeError
	if errors.As(err, &te) {
		live := &wsfs.TreeError{Root: acct.Workspace, Path: te.Path, Why: te.Why}
		if te.Root != snap {
			live.Path = "."
		}
		if word == "" || slices.Contains([]string{wsfs.TooMany, wsfs.TooMuch, wsfs.TooLong, wsfs.TooSlow, tooManyListed}, te.Why) {
			word = "too_many_paths"
		}
		err = live
	} else if word != "" {
		err = errors.New(masked(err.Error()))
	}
	if word == "" {
		return err
	}
	return &reviewRefusal{word, wayOut(err, acct.Name, "run agentbox taint review "+acct.Name+" again")}
}

// sendPage sends the parts of the page. A message holds many lines, or a piece of a long one.
func (v *openReview) sendPage(page paged) error {
	at := ""
	var b strings.Builder
	flush := func() error {
		if b.Len() == 0 {
			return nil
		}
		defer b.Reset()
		return v.send(reply{"text": b.String()})
	}
	err := page(func(part, text string) error {
		if part != at {
			if err := cmp.Or(flush(), v.send(reply{"part": part})); err != nil {
				return err
			}
			at = part
		}
		for b.Len()+len(text) > maxText {
			n := maxText - b.Len()
			for n > 0 && !utf8.RuneStart(text[n]) {
				n--
			}
			b.WriteString(text[:n])
			text = text[n:]
			if err := flush(); err != nil {
				return err
			}
		}
		b.WriteString(text)
		return nil
	})
	return cmp.Or(err, flush())
}

// answer waits for the client's one answer, which starts with rest: the digest of the control paths that the human accepts, or "".
func (v *openReview) answer(rest []byte) (ack string, err error) {
	if err := v.within(v.c.SetReadDeadline, reviewWait); err != nil {
		return "", err
	}
	line, err := bufio.NewReaderSize(io.MultiReader(bytes.NewReader(rest), v.c), maxAnswer).ReadSlice('\n')
	switch {
	case v.ctx.Err() != nil:
		return "", context.Cause(v.ctx)
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "", errReviewEnded
	case err != nil && !errors.Is(err, bufio.ErrBufferFull):
		return "", errHungUp
	}
	var a struct {
		Pend bool   `json:"pend"`
		Ack  string `json:"ackControlChanges"`
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err != nil || d.Decode(&a) != nil || !a.Pend {
		return "", errors.New(`bad_request: the answer to a review is {"pend":true,"ackControlChanges"?}`)
	}
	return a.Ack, nil
}

// oneWord is a path as a line of a review shows it, for a list in a sentence. With a space in it, a task could write how the
// sentence goes on.
func oneWord(shown string) string {
	if strings.Contains(shown, " ") && !strings.Contains(shown, `\u{`) {
		shown = "!" + shown // nothing else in it was escaped
	}
	return strings.ReplaceAll(shown, " ", `\u{0020}`)
}

// refuse is why ack, the digest of the control paths that the human accepts, makes no clear pending. The digest accepts each of
// them, so the refusal has it only with all their names.
func (a *answered) refuse(ack, agent string) error {
	paths, digest := a.head.ControlPaths, a.head.ControlDigest
	if digest == "" || ack == digest { // none changed, or it is a branch: its control files steer no task before a workspace has them
		return nil
	}
	changed := many(paths, "control path") + " changed: " + strings.Join(a.names, ", ")
	if more := paths - int64(len(a.names)); more > 0 {
		return &reviewRefusal{"control_paths", fmt.Sprintf("%s and %d more. agentbox taint review %s lists all of them, with the digest that accepts them",
			changed, more, agent)}
	}
	return &reviewRefusal{"control_paths", fmt.Sprintf("%s. If you accept them: agentbox taint review %s --ack-control-changes=%s", changed, agent, digest)}
}
