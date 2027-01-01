package rootd

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/git"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
)

// agentOp is the admin ops agent.add{name, diskBytes?} and agent.remove{name} (§4.1), checked against their registry
// schema, then INTENT, its ACK, the effect, RESULT (§9). add commits the ids row first, with diskBytes, then the stores
// in qgroup 1/N, then the OS half; remove refuses NESTED_SUBVOLUME before anything, then retires the row and the OS half
// tears the account down and archives its subvolumes. A failure after the row leaves it for the next run or reconcile
// to repair, with the limit the add asked for (#209); a remove can't run again, so its failure says what redoes it.
// Nothing keyed by the name reaches a new agent of that name (#363): the retire's transaction drops the agent's remotes
// rows and their push policies and its cache alert window (#471) and denies its open asks, its apps leave the tailnet
// (#749), its list and go.private patterns move into its archive, and once the OS half has stopped its tasks
// agentbox-git moves its repos and agentbox-keys books its spend to <name>#<N> (#480). An add of a removed agent's name
// first clears what a failed or cut removal left, and refuses while agentbox-git can't move the old repos.
func (s *server) agentOp(r request) reply {
	o, _ := ops.Lookup(r.Op)
	args, aerr := o.ValidateArgs(r.Args)
	if aerr != nil {
		return reply{"ok": false, "error": "args " + aerr.Error()}
	}
	name, _ := args["name"].(string)
	if !accounts.ValidName(name) {
		return reply{"ok": false, "error": "args /name: expected [a-z][a-z0-9-]{0,28}"}
	}
	if r.Op == "agent.add" && accounts.Reserved(name) {
		return reply{"ok": false, "error": "args /name: common, service and app-* are reserved egress list names"}
	}
	var limit uint64
	if n, ok := args["diskBytes"].(json.Number); ok {
		v, err := strconv.ParseUint(n.String(), 10, 64)
		if err != nil || v < accounts.MinDisk {
			return reply{"ok": false, "error": "args /diskBytes: expected at least " + strconv.Itoa(accounts.MinDisk)}
		}
		limit = v
	}
	s.agentOpMu.Lock()
	defer s.agentOpMu.Unlock()
	if exists(s.importDir()) { // the box has no agent, and an import brings some
		return reply{"ok": false, "error": r.Op + ": an agentbox import runs here, or rootd still takes back one that failed (its log says why). Nothing changed"}
	}
	s.agentMu.Lock()
	defer s.agentMu.Unlock()
	// a removal purges through the proxy and has agentbox-git move the repos, and an add of a removed agent's name has
	// agentbox-git move the old repos first: while the quota fence freezes both, each is refused BUSY before any step
	// runs (#425). shortcut: a fence that comes up after this check still makes the op wait for a frozen broker, a
	// minute at most each, as before; a check before each call would refuse a removal half done.
	if s.fenced.Load() {
		if old, err := s.removedOf(name); r.Op == "agent.remove" || old.N != 0 || err != nil {
			return fenceReply(r.Op)
		}
	}
	var acct Account // of the agent that goes
	if r.Op == "agent.remove" {
		a, err := accounts.Lookup(s.db, name)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		if rep := s.refuseNested(a); rep != nil {
			return rep
		}
		if s.snapshots() {
			if acct, err = s.tasks.cfg.Accounts.Lookup(name); err != nil {
				return reply{"ok": false, "error": err.Error()}
			}
		}
	}
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": r.Op, "origin": "admin", "args": ops.Classify(o.Args, args)}); err != nil {
		return reply{"ok": false, "error": "audit: the INTENT was not ACKed, nothing changed: " + err.Error()}
	}
	var a accounts.Agent
	var apps []accounts.App
	var err error
	if r.Op == "agent.add" {
		if err = s.leftovers(name); err == nil {
			if a, err = accounts.Add(s.db, name, limit, time.Now()); err == nil {
				if err = s.store(a, a.Disk); err == nil {
					s.testApps(name, false) // a test box's apps of the agent (#746), whose OS half the add's makes too
					err = s.applyOS()
				}
			}
		}
	} else if a, apps, err = s.retire(name); err == nil {
		s.forgetAccepted(name, acct)
		// before the archive takes their snapshots with it (#165)
		s.reviews.end(&reviewRefusal{word: "no_agent"}, func(v *openReview) bool { return v.ws == accounts.WorkspaceSubject(a.Name, a.UID()) })
		s.stopBenches(name) // a build holds files in the store that the OS half deletes (#758)
		// §4.1 Removal: the proxy purges the cache (cancelling its fills) before the OS half deletes data/cache/<name>
		if _, perr := s.proxyPurge(name, svcWait(nil)); perr != nil {
			log.Printf("agent.remove %s: %v; its cache is deleted anyway", name, perr)
		}
		lerr := s.archiveLists(a)
		oerr, terr := s.teardown(apps) // its apps' with it (#752): their own failures don't fail the agent's removal
		if terr != nil {
			log.Printf("agent.remove %s: its apps' teardown: %s; rootd's next start runs it again", name, escaped(terr.Error()))
		}
		if oerr != nil {
			oerr = fmt.Errorf("%v; the agent is retired, so agent remove can't retry the teardown: systemctl start %s, any later agent add or remove, or a reboot redoes it",
				oerr, accounts.Unit)
		}
		// the repos move, the facts go and the spend moves once nothing of it runs any more, on other agents too. cleanupLoop
		// stops, moves and deletes what this can't
		if err = s.stopRemoved(a); err == nil {
			err = errors.Join(s.cleanup(a, "git"), s.cleanup(a, "gate"))
			s.keysRetire(a)
		}
		err = errors.Join(lerr, oerr, err)
		select {
		case s.removed <- struct{}{}:
		default:
		}
	}
	if a.N != 0 { // also when a step after the row failed
		s.refreshShares() // §6.3: the day shares are recomputed at agent.add and agent.remove
	}
	if err == nil && r.Op == "agent.add" && s.tasks != nil {
		if acct, lerr := s.tasks.cfg.Accounts.Lookup(name); lerr == nil {
			s.tasks.rescan(acct, 0, false) // #104: at creation; the first task scans again
			if s.tasks.images != nil {
				s.tasks.images.load(acct) // in the background: the agent's first task waits for what is left of it (#757)
			}
		}
	}
	status, detail := "executed", ""
	if err != nil {
		status, detail = "failed", err.Error()
		log.Printf("%s %s: %v", r.Op, name, err)
	}
	aerr2 := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail})
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	rep := reply{"ok": true, "opId": id, "agent": map[string]any{"name": a.Name, "n": a.N, "uid": a.UID(), "subid": a.SubID(), "active": a.Active}}
	if aerr2 != nil {
		log.Printf("%s %s: RESULT not audited: %v", r.Op, name, aerr2)
		rep["ok"], rep["error"] = false, "the op ran, but its audit RESULT was not ACKed: "+aerr2.Error()
	}
	return rep
}

// retire is agent.remove's transaction, which retires the agent's live apps with it (#746) and queues their teardowns
// (retireApps, #752). It returns those apps too. The agent's saved Claude login goes first (#370): the OS half keeps
// session-home in the archive, and no login may stay there.
func (s *server) retire(name string) (ag accounts.Agent, apps []accounts.App, err error) {
	s.loginMu.Lock() // an attach.login that waits here then finds no agent
	defer s.loginMu.Unlock()
	if err := attach.RemoveLogin(s.db, attach.AgentPaths(s.attachRoot(), name, "").SessionHome, name); err != nil {
		return ag, nil, fmt.Errorf("the agent's saved Claude login was not deleted, so the agent stays: %s", escaped(err.Error()))
	}
	if apps, err = accounts.ListApps(s.db); err != nil {
		return ag, nil, err
	}
	apps = slices.DeleteFunc(apps, func(a accounts.App) bool { return a.Owner != name || !a.Live() })
	err = s.retireApps(apps, func() (err error) {
		ag, err = accounts.Retire(s.db, name, time.Now(), retireRows(name))
		return err
	})
	return ag, apps, err
}

// retireRows is the part of agent.remove in the retire's transaction: the agent's remotes rows and their standing push
// policies go, and so does its cache alert window (#471), the triage setting that names it with the triage rows no
// task started yet (#755), the delegations to it that no task has started (#953), what rootd.db holds of its apps
// (dropApps), its workbench images (#758) and its last devcontainer import (#132), and its open asks end denied, as a
// task's do when it ends other than completed (§4.2 step 6). Its rows in agent_cleanup stay until both services have cleaned
// up after it (#1014).
func retireRows(name string) func(*sql.Tx) error {
	return func(tx *sql.Tx) error {
		if err := dropApps(tx, `owner=?1`, name); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM push_policies WHERE remote IN (SELECT id FROM remotes WHERE owner=?)`, name); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM remotes WHERE owner=?`, name); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM cache_alerts WHERE agent=?`, name); err != nil {
			return err
		}
		for _, table := range []string{"workbench_images", "workbench_imports"} {
			if _, err := tx.Exec(`DELETE FROM `+table+` WHERE agent_n IN (SELECT n FROM ids WHERE kind='agent' AND name=?)`, name); err != nil {
				return err
			}
		}
		if err := triageRetire(tx, name); err != nil { // #755
			return err
		}
		if _, err := tx.Exec(`DELETE FROM delegations WHERE executor=? AND NOT EXISTS(SELECT 1 FROM task_registry t WHERE t.task=delegations.task)`, name); err != nil {
			return err
		}
		if _, err := tx.Exec(queueCleanup, name); err != nil {
			return err
		}
		return settle(tx, final{state: "denied", reason: ops.TaskEnded.String()}, `agent=:agent AND state IN ('pending','approved')`, sql.Named("agent", name))
	}
}

// listFiles are the egress files named for agent: its own list and its go.private patterns.
func listFiles(agent string) []string { return []string{agent + ".list", agent + ".goprivate"} }

// archiveLists moves a removed agent's list and go.private patterns from the egress dir into its archive, egress/,
// then refills, so its entries' answers are revoked. The archive is in another subvolume: each file is written there
// and synced, then removed here. A crash between leaves the file, which the next add of the name deletes.
func (s *server) archiveLists(a accounts.Agent) error {
	dir := a.Archive()
	if s.cfg.ArchiveDir != "" {
		dir = filepath.Join(s.cfg.ArchiveDir, filepath.Base(dir))
	}
	moved := false
	for _, f := range listFiles(a.Name) {
		p := filepath.Join(s.cfg.EgressDir, f)
		b, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			err = s.overQuota(func() error {
				if err := os.MkdirAll(filepath.Join(dir, "egress"), 0o700); err != nil {
					return err
				}
				return gens.WriteAtomic(filepath.Join(dir, "egress", f), b, 0o600)
			})
		}
		if err == nil {
			err = os.Remove(p)
		}
		if err != nil {
			return fmt.Errorf("%s was not moved into the archive: %v; agent add %s deletes it first", p, err, a.Name)
		}
		moved = moved || strings.HasSuffix(f, ".list")
	}
	if moved {
		if _, err := refill(s.db, s.svc); err != nil {
			log.Printf("agent.remove %s: refill: %v; the timer refill revokes the list's answers", a.Name, err)
		}
	}
	return nil
}

// gitRetire has agentbox-git move removed agent a's repos and their rows to git/.retired/<name>#<N> (agent.retire).
func (s *server) gitRetire(a accounts.Agent) error {
	to := "git/" + git.RetiredName(a.Name, a.N)
	var rep map[string]any
	var err error
	ask := func() {
		rep, err = s.gitOK(map[string]any{"call": "agent.retire", "agent": a.Name, "n": a.N}, time.Minute)
	}
	if ask(); err != nil && s.lifted != nil { // git/ is in 2/0, which the agents together can have filled
		if err := s.lifted(ask); err != nil {
			log.Printf("quota: room in 2/0 for agentbox-git: %v", err)
		}
	}
	if err != nil {
		return fmt.Errorf("git/%s was not moved to %s: %v; rootd keeps trying, and so does the next agent add %s, which is refused while it can't", a.Name, to, err, a.Name)
	}
	if rep["moved"] == true {
		log.Printf("agent %s (n %d): agentbox-git moved git/%s to %s", a.Name, a.N, a.Name, to)
	}
	return nil
}

// gateRetire has agentboxd end removed agent a's open tasks in its own databases (agent.retire, #950), so none of them
// waits for an agent that is gone, and delete its facts (#34) and messages (#960).
func (s *server) gateRetire(a accounts.Agent) error {
	if s.tasks == nil || s.tasks.cfg.Svc == nil {
		return nil
	}
	rep, err := s.tasks.cfg.Svc("gate", map[string]any{"call": "agent.retire", "agent": a.Name, "n": a.N})
	if err == nil && rep["ok"] != true {
		err = fmt.Errorf("%v", rep["error"])
	}
	if err != nil {
		return fmt.Errorf("agentboxd did not end the tasks of %s#%d and delete its facts and messages: %v; rootd keeps trying, and so does the next agent add %s, which is refused while it can't", a.Name, a.N, err, a.Name)
	}
	return nil
}

// leftovers is agent.add's step before a new agent takes a removed agent's name: the removed agent's list and
// go.private patterns that a cut removal left are deleted and logged, the egress dir synced, and what still runs of it
// stopped; then agentbox-keys, agentbox-git and agentboxd retire its spend, move its repos and end its tasks if its removal
// could not. An active agent of the name is a rerun that repairs it, so nothing of its own goes.
func (s *server) leftovers(name string) error {
	old, err := s.removedOf(name)
	if err != nil || old.N == 0 {
		return err
	}
	if err := s.stopRemoved(old); err != nil {
		return err
	}
	if err := attach.ForgetBaseline(s.db, name); err != nil { // an attach that outlived the removal can have written one (#453)
		return err
	}
	for _, f := range listFiles(name) {
		p := filepath.Join(s.cfg.EgressDir, f)
		if err := os.Remove(p); err == nil {
			log.Printf("agent.add %s: deleted %s, which the removal of agent %d left", name, p, old.N)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// before the new agent's row commits, which syncs rootd.db alone: a power cut must not bring a list back for it
	// (#533). Also when this add deleted nothing: an earlier, failed one may have. A box with no list has no egress dir
	// (the first list write makes it), and a missing dir holds no list to bring back (#657)
	if err := syncDir(s.cfg.EgressDir); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s: %v; agent add %s runs again once it syncs", s.cfg.EgressDir, err, name)
	}
	s.keysRetire(old)
	// also for an agent whose rows are gone: something can have come under its name since, and rootd asks again if this fails
	if _, err := s.db.Exec(queueCleanup, name); err != nil {
		return err
	}
	return errors.Join(s.cleanup(old, "git"), s.cleanup(old, "gate"))
}

// stopRemoved ends what still runs of removed agent a: its own tasks, whose units the OS half has ended, each with its
// children, then the rest of the work that they sent to other agents. That would go on under the name, with the day share
// and the allowlist of the next agent that takes it (#1013). Its attach session comes last (endAttach). The caller holds agentOpMu, so no
// agent takes the name meanwhile, and agentMu, which is free during each stop: the start that a stop waits for may wait for it (podmanReset).
func (s *server) stopRemoved(a accounts.Agent) error {
	for {
		var task, reason string
		err := s.db.QueryRow(`SELECT task, iif(agent=?1, 'failed', 'parent_stopped') FROM task_registry WHERE ended_at IS NULL
			AND (agent=?1 OR EXISTS(SELECT 1 FROM json_each(chain) WHERE value='agent:'||?1)) ORDER BY agent<>?1 LIMIT 1`, a.Name).Scan(&task, &reason)
		if errors.Is(err, sql.ErrNoRows) {
			if err = s.endAttach(a.Name); err == nil {
				return nil
			}
		} else if err == nil {
			rep := func() reply {
				s.agentMu.Unlock()
				defer s.agentMu.Lock()
				return s.tasks.stop(task, reason)
			}()
			if rep["ok"] == true {
				continue
			}
			err = fmt.Errorf("task %s: %v", task, rep["reason"])
		}
		return fmt.Errorf("work of %s#%d still runs: %v; rootd keeps trying to stop it, and so does the next agent add %s, which is refused while it can't", a.Name, a.N, err, a.Name)
	}
}

// attachEnd bounds endAttach's wait for an attach's end: a stop with no answer and the wait for systemd-run take up to 55 s (attach's stopWait
// and exitWait), the brokers 5 s each, then come drainWait and codexWait. The CLI waits for 5 minutes. Tests shorten it.
var attachEnd = 2 * time.Minute

// endAttach ends the attach of a removed agent, then drops what else rootd keeps under its name: a task block and the token versions. The
// next agent of the name would get those, and a session that is left or about to start would run in its workspace (#1084). An attach whose
// session hasn't begun gets none, since its block goes first. The attach that has the session ends it and drops its block. Of an earlier
// rootd's session, and of one whose end failed, endSession does both. stopRemoved's locks are held.
func (s *server) endAttach(name string) error {
	s.agentMu.Unlock()
	defer s.agentMu.Lock()
	s.seen.Delete(name)
	s.watched.Delete(name)
	if err := attach.Clear(s.db, name); err != nil {
		return err
	}
	for end := time.Now().Add(attachEnd); ; time.Sleep(50 * time.Millisecond) {
		b, open, err := attach.Blocked(s.db, name)
		if err != nil || !open {
			return err
		}
		if id, _ := s.live.Load(name); id != b.Session {
			return s.endSession(name, b.Session)
		}
		if stop, runs := s.ends.Load(b.Session); runs { // each time, since the session can begin only now
			stop.(context.CancelFunc)() // stops its unit, as the OS half did unless it failed, and the wait for it
		}
		if time.Now().After(end) {
			return fmt.Errorf("attach session %s has not ended, %v after its stop", b.Session, attachEnd)
		}
	}
}

// removedOf is the newest removed agent of name, whose leftovers an add of the name clears first, or none (N 0). An
// active agent of the name is a rerun of its add, which clears nothing.
func (s *server) removedOf(name string) (accounts.Agent, error) {
	all, err := accounts.List(s.db)
	if err != nil {
		return accounts.Agent{}, err
	}
	var old accounts.Agent
	for _, a := range all {
		if a.Name == name && a.Active {
			return accounts.Agent{}, nil
		}
		if a.Name == name {
			old = a // List is by N: the newest removed agent of the name
		}
	}
	return old, nil
}

// keysRetire has agentbox-keys book removed agent a's spend to <name>#<N> (agent.retire, #480), so a new agent of the
// name starts its day share with nothing spent; the box's day still counts it. It only logs a failure: that leaves the
// new agent the old spend until 00:00 UTC, which limits it more than its share and gives it nothing.
func (s *server) keysRetire(a accounts.Agent) {
	if s.tasks == nil || s.tasks.cfg.Svc == nil {
		return
	}
	rep, err := s.tasks.cfg.Svc("keys", map[string]any{"call": "agent.retire", "agent": a.Name, "n": a.N})
	if err == nil && rep["ok"] != true {
		err = fmt.Errorf("%v", rep["error"])
	}
	if err != nil && !errors.Is(err, ErrNoSvc) {
		log.Printf("agent %s (n %d): agentbox-keys kept its spend under the name: %v; the next agent add %s asks again", a.Name, a.N, err, a.Name)
	}
}

// syncDir is gens.SyncDir; a var, so a test can fail it.
var syncDir = gens.SyncDir

// looseWait bounds how long agent.remove and workspace.put wait for the workspace's lock: a clear can hold that while it waits for the lock of
// the account steps, which they have (holdAgent). Tests shorten it.
var looseWait = 5 * time.Second

// forgetAccepted drops the accepted state of a retired agent, also while an attach of it is live, so a new agent of the name has none. Its
// reviewed snapshot goes before the archive would take it, and so does each other one that no row names, such as a live attach's (#453).
// acct is the agent's, or empty on a rootd with no snapshots.
func (s *server) forgetAccepted(name string, acct Account) {
	reviewed, err := attach.Reviewed(s.db, name)
	if err = errors.Join(err, attach.ForgetBaseline(s.db, name)); err != nil {
		log.Printf("agent.remove %s: its accepted state: %v", name, err)
	}
	if acct.Name == "" {
		return
	}
	loose := []string{reviewed}
	// in the lock, since a snapshot has no row while it is made
	if unlock := s.tasks.wsLock(accounts.WorkspaceSubject(name, int(acct.UID)), looseWait); unlock != nil {
		defer unlock()
		if loose, err = snapsOf(acct); err != nil {
			log.Printf("agent.remove %s: its snapshots: %v", name, err)
		}
	}
	s.tasks.dropLoose(acct, "agent.remove "+name, loose...)
}

// refuseNested is §4.1's check before removal: a subvolume nested in an agent subvolume would be missing from its
// archive and snapshots, so rootd refuses NESTED_SUBVOLUME, taints the workspace, and never deletes recursively.
func (s *server) refuseNested(a accounts.Agent) reply {
	for _, p := range []string{a.Workspace(), a.Storage(), a.SessionHome()} {
		nested, err := s.nested(p)
		if err != nil {
			return reply{"ok": false, "error": "nested subvolume check: " + err.Error()}
		}
		if len(nested) == 0 {
			continue
		}
		log.Printf("agent.remove %s: NESTED_SUBVOLUME in %s: %q", a.Name, p, nested)
		rep := reply{"ok": false, "code": ops.NestedSubvolume.String(), "error": p + " holds nested subvolumes; remove them by hand first",
			"nested": nested, "tainted": true}
		if err := s.audit(map[string]any{"type": "TAINT", "subject": accounts.WorkspaceSubject(a.Name, a.UID()), "source": "nested_subvolume"}); err != nil {
			log.Printf("agent.remove %s: workspace taint not ACKed: %v", a.Name, err)
			rep["tainted"] = false
		}
		return rep
	}
	return nil
}

// nestedIn is quota.Nested, except that a subvolume a half-made agent never got holds nothing.
func nestedIn(p string) ([]string, error) {
	if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return quota.Nested(p)
}
