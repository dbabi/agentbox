package rootd

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
)

// The clear of a workspace (#910; ARCHITECTURE.md §7 Clearing taint, steps 3 to 6). A review (review.go) made S, a read-only
// snapshot, and one pending taint.clear that names it. Once an approver's SSH key signed that row, rootd puts exactly S in the
// place of the workspace and empties the agent's Go module cache, and auditd clears the taint at the RESULT. The agent's task block
// is held from before the re-checks until the row is final, and with it the workspace's lock while the clear runs. Nothing is held
// while the approval waits.
//
// Too much taint costs one more review, and too little lets a planted file reach a push. So whatever goes wrong ends the row
// with the workspace as tainted as it was, no digest that a task's files can shape ever settles one, and a clear that ended
// is never made again by itself.

const clearOp = "taint.clear"

// clearExec is taint.clear's executor, of a workspace here and of a branch in refclear.go. It runs in rootd.
type clearExec struct{}

// Bind refuses: no agent can ask for a clear. A review makes the row (runReview).
func (clearExec) Bind(*server, *bindCtx, map[string]any) (binding, reply) {
	return binding{}, denyOp(clearOp, floor(ops.FloorNever, "never_available", clearOp), "floor.admin")
}

// clearP is what a clear's P binds: the workspace, S, S's tree digest, and the epoch of the taint that the human saw.
type clearP struct {
	agent, ws, snap, tree string
	epoch                 int64
}

// reviewedOf reads p as what any review makes: started by a human, and the taint of its one subject bound twice.
func reviewedOf(p pendingP) (subject, content string, epoch int64, ok bool) {
	subject, content, epoch = str(p.args, "subject"), str(p.args, "contentId"), num(p.bound, "epoch")
	e, bound := p.TaintEpochs[subject]
	return subject, content, epoch, p.Name == clearOp && p.Task == "" && bound && e == epoch && len(p.TaintEpochs) == 1
}

// clearOf reads p as what a review of a workspace makes.
func clearOf(p pendingP) (clearP, bool) {
	ws, snap, epoch, ok := reviewedOf(p)
	c := clearP{agent: p.Agent, ws: ws, snap: snap, tree: str(p.bound, "treeDigest"), epoch: epoch}
	return c, ok && strings.HasPrefix(ws, "workspace:"+c.agent+"#") && ids.Is(ids.Snap, snap) && c.tree != ""
}

// clearable refuses row id, a claimed taint.clear, for what it is, before anything looks at its subject: one that no
// approver's SSH key signed, and one that no review makes. nil: it may go on.
func (s *server) clearable(id string, row pendingRow, p pendingP) reply {
	_, isWS := clearOf(p)
	_, isRef := refClearOf(p)
	switch {
	case !p.signed || !strings.HasSuffix(row.Signer, ":ssh"):
		return s.refusal(id, floor(ops.EffectFailed, "", clearOp), "no approver's SSH key signed this clear")
	case !isWS && !isRef:
		return s.refusal(id, floor(ops.EffectFailed, "", clearOp), "the stored P is not a review's clear of a workspace or a branch")
	case isWS && !s.snapshots():
		return s.refusal(id, floor(ops.EffectFailed, "", clearOp), "this rootd takes no snapshots, so it clears no workspace")
	}
	return nil
}

// agentOf is the account whose workspace c names: accounts.ErrNotFound once that agent is gone, also if a later one has its name. Only
// for a caller that holds agentMu does it stay so (holdAgent).
func (s *server) agentOf(c clearP) (Account, error) {
	acct, err := s.tasks.cfg.Accounts.Lookup(c.agent)
	if err == nil && accounts.WorkspaceSubject(acct.Name, int(acct.UID)) != c.ws {
		err = accounts.ErrNotFound
	}
	return acct, err
}

// purgeWait bounds a clear's waits for the lock of the account steps, and that of its purge for a proxy that runs: an account step
// can hold that lock for minutes, and the clear blocks the agent's tasks meanwhile. A var: tests shorten it.
var purgeWait = 30 * time.Second

// errAccounts is an account step that still holds the lock of them all once purgeWait is over.
var errAccounts = errors.New("an account step, such as agent.add or budget.set, still runs")

// holdAgent is agentOf in the lock of the account steps, so no agent.remove and agent.add put another agent there until unlock.
func (s *server) holdAgent(c clearP) (acct Account, unlock func(), err error) {
	for end := time.Now().Add(purgeWait); !s.agentMu.TryLock(); time.Sleep(purgeWait / 1000) {
		if time.Now().After(end) {
			return acct, nil, fmt.Errorf("%w after %v", errAccounts, purgeWait)
		}
	}
	if acct, err = s.agentOf(c); err != nil {
		s.agentMu.Unlock()
		return acct, nil, err
	}
	return acct, s.agentMu.Unlock, nil
}

// notHeld refuses row id, which is c, for the err that agentOf, holdAgent or a step after them gave.
func (s *server) notHeld(id string, c clearP, step string, err error) reply {
	switch {
	case errors.Is(err, errAccounts):
		return s.refusal(id, floor(ops.Busy, "", clearOp), err.Error())
	case errors.Is(err, accounts.ErrNotFound):
		return s.refusal(id, floor(ops.NotFoundOrNotOwned, "", clearOp), "agent "+c.agent+" is gone or was replaced")
	}
	return s.refusal(id, floor(ops.EffectFailed, "", clearOp), step+": "+escaped(masked(err.Error())))
}

// stillTainted refuses row id unless its subject has the taint that the human saw, at epoch. auditd's INTENT check is the backstop:
// executeRow compares the epochs only of a row that a task asked for.
func (s *server) stillTainted(id, subject string, epoch int64, again string) reply {
	taint := s.taintOf([]string{subject})[subject]
	switch {
	case taint == nil:
		return s.refusal(id, floor(ops.AuditUnavailable, "", clearOp), "taint.subject: no answer for "+subject)
	case taint.Epoch != epoch || !taint.Tainted:
		return s.refusal(id, ops.Deny(ops.Stale, "taint_moved", ops.Slots{Op: clearOp, By: "floor"}),
			fmt.Sprintf("the taint moved from epoch %d to %d after the review: %s", epoch, taint.Epoch, again))
	}
	return nil
}

// Recheck of a branch, which agentbox-git holds by now, looks at the epoch alone. That of a workspace runs with the agent's task block
// and the workspace's lock held, so nothing writes the workspace any more. The first of
// its checks that fails ends the row: the workspace holds no nested subvolume, the quota fence is down, the epoch is the
// signed one, S is there with the signed digest, and the live tree has that digest too. Last it empties the agent's Go cache, with
// records of its own: an empty cache is always safe, also when the clear then stops.
func (clearExec) Recheck(s *server, id string, p pendingP, _ json.RawMessage) reply {
	if r, isRef := refClearOf(p); isRef {
		return s.stillTainted(id, r.subject, r.epoch, "run agentbox taint review "+r.subject+" again")
	}
	c, _ := clearOf(p)
	t := s.tasks
	log.Printf("pending %s: holds the task block of %s and the lock of %s", id, c.agent, c.ws)
	again := "run agentbox taint review " + c.agent + " again"
	acct, err := s.agentOf(c)
	if err != nil {
		return s.notHeld(id, c, "agent "+c.agent, err)
	}
	if err := t.noNested(acct); errors.Is(err, errNested) {
		return s.refusal(id, floor(ops.NestedSubvolume, "", clearOp), escaped(masked(err.Error())))
	} else if err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", clearOp), escaped(masked(err.Error())))
	}
	if t.fenced != nil && t.fenced() && !fault.On("fence-signed") {
		return s.refusal(id, floor(ops.Busy, "", clearOp), ops.ReviewRefusals["quota_fence"])
	}
	if rep := s.stillTainted(id, c.ws, c.epoch, again); rep != nil {
		return rep
	}
	var n int
	if err := s.db.QueryRow(`SELECT count(*) FROM workspace_snapshots WHERE id=? AND workspace=? AND agent=? AND kind=? AND tree_digest=?`,
		c.snap, c.ws, c.agent, reviewKind, c.tree).Scan(&n); err != nil {
		return s.refusal(id, floor(ops.EffectFailed, "", clearOp), "the workspace_snapshots table: "+err.Error())
	}
	if n != 1 || !exists(filepath.Join(acct.Snaps, c.snap)) {
		return s.refusal(id, floor(ops.NotFoundOrNotOwned, "", clearOp), "snapshot "+c.snap+" is gone, or is not the one that the review read")
	}
	// the review read S within these limits, so a tree past them is another one or on a slow disk: none holds the block for hours
	ctx, cancel := context.WithTimeout(context.Background(), reviewTime)
	defer cancel()
	live, err := reviewedDigest(ctx, acct, acct.Workspace)
	if err != nil {
		return s.notHeld(id, c, "the live tree", err)
	}
	if live != c.tree {
		if live, err = s.onDisk(ctx, c); err != nil {
			return s.notHeld(id, c, "a snapshot of the live tree", err)
		}
	}
	if live != c.tree {
		return s.refusal(id, ops.Deny(ops.Stale, "cas_changed", ops.Slots{Op: clearOp, By: "floor"}), "a file changed after the review: "+again)
	}
	log.Printf("pending %s: %s is as reviewed: epoch %d, tree digest %s", id, c.ws, c.epoch, c.tree)
	if !fault.On("purge-none") {
		if rep := s.clearPurge(id, c); rep != nil {
			return rep
		}
	}
	if fault.On("purge-ends-notes") {
		rep, err := s.tasks.cfg.Svc("gate", map[string]any{"call": "memory.fault", "agent": c.agent, "n": int(acct.UID) - accounts.UIDBase})
		log.Printf("fault: %v %v", rep, err)
	}
	s.crash("taint.clear.purged") // the cache is empty, and no INTENT: recovery refuses the row, and the workspace stays tainted
	return nil
}

// onDisk is the digest of the workspace of c as btrfs has it on the disk: that of one more snapshot of it, at the path of the clear's
// copy, which goes again at once. The live tree may never have S's digest: a write that a full quota or disk refused changes the
// file's ctime in memory alone, and no snapshot gets it. What did change the file reaches the disk before the snapshot is made. No
// account step runs meanwhile: agent.remove would take the snapshot with it, into the archive.
func (s *server) onDisk(ctx context.Context, c clearP) (string, error) {
	acct, unlock, err := s.holdAgent(c)
	if err != nil {
		return "", err
	}
	defer unlock()
	b, p := s.tasks.cfg.Btrfs, undoCopy(acct, c.snap)
	if err := s.overQuota(func() error {
		return b.Snapshot(acct.Workspace, p, quota.AgentQgroup(int(acct.UID)-accounts.UIDBase), true)
	}); err != nil {
		return "", err // cleanSnapshots deletes what there is of it
	}
	d, err := reviewedDigest(ctx, acct, p)
	return d, cmp.Or(err, s.overQuota(func() error { return b.Delete(p) }))
}

// clearPurge is the cache.purge of clear id, which is c (purge).
func (s *server) clearPurge(id string, c clearP) reply {
	_, unlock, err := s.holdAgent(c)
	if err != nil {
		return s.notHeld(id, c, "agent "+c.agent, err)
	}
	defer unlock()
	switch err := s.purge(c.agent, purgeWait); {
	case errors.Is(err, errNoACK):
		return s.refusal(id, floor(ops.AuditUnavailable, "", clearOp), err.Error())
	case err != nil: // a word for humans that is no code (ops.PendingReason), so no denial carries it
		reason := errPurgeFailed.Error()
		s.finish(id, "refused", reason, nil)
		log.Printf("pending %s: refused %s: %v", id, reason, err)
		return reply{"ok": false, "id": id, "state": "refused", "reason": reason, "error": err.Error()}
	}
	log.Printf("pending %s: the Go cache of %s is empty", id, c.agent)
	return nil
}

// undoCopy is where a restore or a clear makes its writable copy of snapshot snap, beside the workspace that it goes in place of.
func undoCopy(acct Account, snap string) string { return acct.Workspace + ".undo-" + snap }

// Effect puts a writable copy of S in the workspace's place, after the INTENT, in one rename under the scan lock, and deletes
// the tree that it replaced, which the re-check found equal. The mark of the credential scan stays, since the tree is the one that
// was there: a scan of a very large workspace never ends in time (§6.3), and would lock the agent out after each clear. btrfs
// commits the exchange with the delete; without that a sync has to, or a power cut could bring the old names back under a
// workspace that auditd calls clean. No account step runs meanwhile: after an agent.remove and an agent.add the exchange would find
// a new agent's workspace there.
func (clearExec) Effect(s *server, id string, p pendingP, _ json.RawMessage) effectOut {
	if r, isRef := refClearOf(p); isRef {
		return r.effect(id, p.hold)
	}
	c, _ := clearOf(p)
	t := s.tasks
	failed := func(step string, err error) effectOut {
		log.Printf("pending %s: %s: %v", id, step, err)
		return effectOut{d: floor(ops.EffectFailed, "", clearOp), detail: step + ": " + err.Error(), err: err}
	}
	acct, unlock, err := s.holdAgent(c)
	if err != nil {
		return failed("agent "+c.agent, err)
	}
	defer unlock()
	next := undoCopy(acct, c.snap)
	if err := s.overQuota(func() error {
		return t.cfg.Btrfs.Snapshot(filepath.Join(acct.Snaps, c.snap), next, quota.AgentQgroup(int(acct.UID)-accounts.UIDBase), false)
	}); err != nil {
		return failed("the copy of "+c.snap, err) // cleanSnapshots deletes what there is of it
	}
	log.Printf("pending %s: copied %s to %s", id, c.snap, next)
	if err := func() error {
		mu := t.scanLock(c.ws)
		mu.Lock()
		defer mu.Unlock()
		return s.overQuota(func() error { return t.cfg.Btrfs.Exchange(next, acct.Workspace) })
	}(); err != nil {
		return failed("the exchange of the copy and the workspace", err)
	}
	log.Printf("pending %s: %s is the copy of %s now", id, acct.Workspace, c.snap)
	s.crash("taint.clear.swapped") // the replaced tree is still there, beside the workspace: a clean-up deletes it
	if err := s.overQuota(func() error { return t.cfg.Btrfs.Delete(next) }); err != nil {
		log.Printf("pending %s: the replaced workspace %s is not deleted: %v; syncing the file system instead", id, next, err)
		if err := s.overQuota(func() error { return t.cfg.Btrfs.Sync(acct.Workspace) }); err != nil {
			return failed("the exchange may not last a power cut: the sync", err)
		}
		return effectOut{} // the next clean-up deletes it
	}
	log.Printf("pending %s: deleted the replaced workspace", id)
	return effectOut{}
}

// cleared sends rec, the RESULT executed of clear id, and ends the row by auditd's answer: only that says whether the subject is
// clean. With none the row stays executing, with its task block or its hold: auditd may have taken the RESULT, and a row that said
// failed would lose the snapshot that auditd names as clean. The next sweep asks (clearEnded).
func (s *server) cleared(id string, p pendingP, rec map[string]any) reply {
	r, isRef := refClearOf(p)
	c, _ := clearOf(p)
	rep, err := s.query(rec)
	if err != nil {
		if isRef {
			p.hold.keep()
		}
		log.Printf("pending %s: auditd gave no answer to the RESULT: %v; the sweep asks what became of %s", id, err, c.ws)
		return reply{"ok": false, "id": id, "state": "executing", "error": "auditd gave no answer to the RESULT: " + err.Error()}
	}
	if rep["ok"] != true {
		why := fmt.Sprintf("auditd refused the RESULT: %v %v", rep["code"], rep["detail"])
		log.Printf("pending %s: %s", id, why)
		return s.result(id, p, "failed", floor(ops.EffectFailed, "", clearOp), nil, why)
	}
	if rep["applied"] != true {
		return s.clearSettled(id, c, false, fmt.Sprintf("auditd didn't clear %s: %v", c.ws, rep["detail"]))
	}
	if isRef {
		s.crash("taint.clear.applied") // the branch is clean, and agentbox-git doesn't know: the sweep tells it
		return s.refSettled(id, r, p.hold)
	}
	return s.clearSettled(id, c, true, "")
}

// clearSettled ends row id once auditd said whether its clear holds. First the control paths of S become accepted: a crash after
// that settles the row again, and one before it can't lose them. They are kept by the agent's name, so no account step runs meanwhile.
func (s *server) clearSettled(id string, c clearP, clean bool, why string) reply {
	if !clean {
		reason := ops.EffectFailed.String()
		s.finish(id, "failed", reason, nil)
		log.Printf("pending %s: failed %s: %s", id, reason, why)
		return reply{"ok": false, "id": id, "state": "failed", "reason": reason, "error": why}
	}
	var paths map[string]string
	acct, unlock, err := s.holdAgent(c)
	if err == nil {
		defer unlock()
		if paths, err = attach.Manifest(filepath.Join(acct.Snaps, c.snap)); err == nil {
			err = attach.SaveWorkspace(s.db, c.agent, paths)
		}
	}
	if err != nil {
		log.Printf("pending %s: the control paths of %s are not accepted: %s; the next attach asks about them", id, c.snap, escaped(masked(err.Error())))
	} else {
		log.Printf("pending %s: accepted the %s of %s", id, many(int64(len(paths)), "control path"), c.snap)
	}
	s.finish(id, "executed", "", nil)
	log.Printf("pending %s: executed: %s is clean, and %s is the base of its next review", id, c.ws, c.snap)
	return reply{"ok": true, "id": id, "state": "executed"}
}

// clearEnded settles row id, an executing taint.clear whose RESULT status auditd holds, after a crash or a lost answer. That status is
// executed only if auditd applied the clear (#959). Then its task block goes. A row that can't be read stays for the sweep, and so does
// one of a branch while agentbox-git doesn't answer.
func (s *server) clearEnded(id, status string) reply {
	row, p, err := s.loadRow(id)
	if row.ID == "" {
		return reply{"ok": false, "id": id, "state": "executing", "retry": true, "error": "the pending table: " + err.Error()}
	}
	r, isRef := refClearOf(p)
	c, isWS := clearOf(p)
	clean, why := status == "executed", "auditd's RESULT says "+status
	switch {
	case err != nil || !isRef && !isWS:
		clean, why = false, "the stored P is not a review's clear of a workspace or a branch"
	case clean && isRef:
		return s.refSettled(id, r, nil)
	}
	rep := s.clearSettled(id, c, clean, why)
	s.undoSettled(id)
	return rep
}

// Reconcile settles a clear whose INTENT has no RESULT: failed, whichever of the two equal trees is in place of a workspace. The swap
// never runs a second time, and a branch may have moved since.
func (clearExec) Reconcile(s *server, row pendingRow, p pendingP) reply {
	rep := s.result(row.ID, p, "failed", floor(ops.EffectFailed, "", clearOp), nil, "rootd stopped before the RESULT, so "+str(p.args, "subject")+" stays tainted")
	s.releaseUndo(p.Agent, row.ID)
	return rep
}

// isClear reports whether row id is a taint.clear. A row that can't be read is an error: only a clear's end asks auditd what became of
// the workspace.
func (s *server) isClear(id string) (bool, error) {
	rows, err := s.pendingRows(`id=? AND json_extract(op, '$.name') = ?`, id, clearOp)
	return len(rows) == 1, err
}

// clearOver runs once a clear of agent's let go of its lock and its task block, however it ended.
func (s *server) clearOver(agent string) {
	s.cleanSnapshots(agent)
	s.retryRestores(agent) // one that was approved meanwhile waits for the block
}

// readTime is how long the S of a clear that ended without effect stays, so that the next review can say what changed since the
// human read it.
const readTime = 24 * time.Hour

// staleClears are the baselines of workspace ?1 that are over by rootd's own rows, by the order in which the rows went in, since the
// clock can step back: those older than the S of the newest executed clear, and the S of each clear that ended without effect, once a
// newer review was read, which left a row of its own, or once it is as old as ?2. Never one that an open clear names.
const staleClears = `WITH clears AS (SELECT rowid AS n, state, created_at, json_extract(op, '$.args.contentId') AS snap FROM pending
	WHERE task = '' AND json_extract(op, '$.name') = 'taint.clear' AND json_extract(op, '$.args.subject') = ?1)
	SELECT id FROM workspace_snapshots s WHERE workspace = ?1 AND kind = 'clean-baseline'
	AND NOT EXISTS (SELECT 1 FROM clears WHERE snap = s.id AND state IN ('pending', 'approved', 'executing'))
	AND (s.rowid < (SELECT b.rowid FROM workspace_snapshots b JOIN clears c ON c.snap = b.id WHERE c.state = 'executed' ORDER BY c.n DESC LIMIT 1)
	OR EXISTS (SELECT 1 FROM clears c WHERE c.snap = s.id AND c.state != 'executed' AND (c.created_at <= ?2 OR c.n < (SELECT max(n) FROM clears))))
	ORDER BY s.rowid`

// cleanSnapshots deletes what clears of agent's workspace left and nothing needs any more: the baselines that are over
// (staleClears), but never the one that auditd names, whatever rootd's rows say, and each copy beside the workspace that no running
// clear or restore uses, unless it is of an older agent of the name: that one's archive gets it. It works in the workspace's lock and
// beside no account step, since agent.remove moves all of this away, and leaves a busy workspace to the next sweep. Without an answer
// from auditd it deletes nothing, and hung says that auditd let the whole time of the question pass.
func (s *server) cleanSnapshots(agent string) (hung bool) {
	if !s.snapshots() || !s.agentMu.TryLock() {
		return false
	}
	defer s.agentMu.Unlock()
	t := s.tasks
	acct, err := t.cfg.Accounts.Lookup(agent)
	if err != nil {
		return false // agent.remove archived them
	}
	ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
	unlock := t.wsLock(ws, cleanWait)
	if unlock == nil {
		return false
	}
	defer unlock()
	over, err := s.column(staleClears, ws, s.clock().UnixMilli()-readTime.Milliseconds())
	if err != nil {
		log.Printf("snapshot clean-up %s: %v", ws, err)
		return false
	}
	copies, _ := filepath.Glob(undoCopy(acct, "*")) // a name has no '.' and no pattern's sign, so these are this workspace's
	if len(over)+len(copies) == 0 {
		return false
	}
	asked := time.Now()
	v := s.taintOf([]string{ws})[ws]
	if v == nil {
		log.Printf("snapshot clean-up %s: auditd doesn't say which snapshot is the base, so all of them stay", ws)
		return time.Since(asked) >= subjectsWait
	}
	for _, snap := range over {
		if snap != v.ContentID {
			log.Printf("snapshot clean-up %s: %s goes: nothing needs it any more", ws, snap)
			t.dropSnapshot(acct, snap)
		}
	}
	for _, p := range copies {
		snap := strings.TrimPrefix(p, undoCopy(acct, ""))
		used, err := s.pendingRows(`agent=? AND state='executing' AND ? IN (json_extract(op, '$.args.contentId'), json_extract(op, '$.args.id'))`, agent, snap)
		if err != nil || len(used) > 0 || !ids.Is(ids.Snap, snap) {
			continue
		}
		if uid, err := ownerOf(p); err != nil || uid != acct.UID {
			continue
		}
		if err := s.overQuota(func() error { return t.cfg.Btrfs.Delete(p) }); err != nil {
			log.Printf("snapshot clean-up %s: %s, which nothing uses: %v", ws, p, err)
			continue
		}
		log.Printf("snapshot clean-up %s: deleted %s, which nothing used", ws, p)
	}
	return false
}

// ownerOf is the uid that owns p. A var: the tests own all that theirs make.
var ownerOf = func(p string) (uint32, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return 0, err
	}
	return fi.Sys().(*syscall.Stat_t).Uid, nil
}

// cleanWait is how long a clean-up waits for a workspace's lock: the next sweep comes within a minute.
const cleanWait = 100 * time.Millisecond

// cleanAll is cleanSnapshots for each active agent, and remakeCaches. First each task block goes that a clear, a restore or an undo kept
// though its row is over: its release failed, as it does on a full disk. A row that is approved has its block too, just before its claim.
// An auditd that hangs isn't asked about the next agent: each question takes seconds then, and rootd's start waits. One that can't answer
// for one agent keeps no other agent's leftovers.
func (s *server) cleanAll() {
	for _, id := range s.pendingIDs(`state NOT IN ('pending', 'approved', 'executing') AND id IN (SELECT substr(session, 6) FROM task_block WHERE session LIKE 'undo:%')`) {
		s.undoSettled(id)
	}
	s.remakeCaches()
	all, err := accounts.List(s.db)
	if err != nil {
		log.Printf("snapshot clean-up: agents: %v", err)
		return
	}
	for _, a := range all {
		if a.Active && s.cleanSnapshots(a.Name) {
			return
		}
	}
}

// overQuota runs step while quota.Override is on: agents can fill 2/0, and each its own 1/N in it, and btrfs then refuses rootd's
// own changes in data/ too, but a person must still be able to review and clear such a box (§11). One lock: the end of a step turns
// the override off for all. Nothing else in rootd calls quota.Override but quota.Past, which runs step again when a removal of a
// tree (rmtree) or reconcile ended the override too soon. No limit changes.
func (s *server) overQuota(step func() error) error {
	s.overMu.Lock()
	defer s.overMu.Unlock()
	if s.past == nil { // a rootd with no quotas: tests
		return step()
	}
	return s.past(step)
}

// endOverride turns off the override that a rootd which ended in a step left on.
func (s *server) endOverride() {
	if err := s.overQuota(func() error { return nil }); err != nil {
		log.Printf("quota override: %v", err)
	}
}

// overQuota is the server's, for a snapshot or a delete of rootd's own; as it is without a server (tests).
func (t *tasks) overQuota(step func() error) error {
	if t.over == nil {
		return step()
	}
	return t.over(step)
}

// column is the first column of what q gives.
func (s *server) column(q string, args ...any) ([]string, error) { return column(s.db, q, args...) }

func column(db *sql.DB, q string, args ...any) (out []string, err error) {
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}
