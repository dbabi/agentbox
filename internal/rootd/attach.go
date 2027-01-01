package rootd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"agentbox/internal/export"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/task"
)

// lookupAgent is ag-<name>'s uid and gid; tests replace it.
var lookupAgent = func(name string) (int, int, error) {
	u, err := user.Lookup("ag-" + name)
	if err != nil {
		return 0, 0, err
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return uid, gid, nil
}

var streams = []string{"agent.attach", "audit.export", "taint.review", export.Op, opImport, opRepoImport, opRepoExport, opPut, opGet}

// streamRequest reports whether line is an admin socket request whose connection turns into a byte stream once rootd
// answers it: agent.attach, the session's, and audit.export, the tar of the audit segments (#133); or that a call keeps to its
// end: taint.review (#165), box.export and box.import (#117), repo.import (#974), repo.export (#1127), workspace.put and workspace.get (#1138).
func streamRequest(line []byte) (request, bool) {
	var r request
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	return r, dec.Decode(&r) == nil && slices.Contains(streams, r.Op)
}

// alert queues a high-priority ntfy message (Config.Alert); a failure only logs (the block already stands).
func (s *server) alert(agent, msg string) {
	if s.cfg.Alert == nil {
		return
	}
	if err := s.cfg.Alert("agentbox: attach "+agent, msg); err != nil {
		log.Printf("alert not queued: %v", err)
	}
}

// agentSeen is the agent's token versions: a later rescan still matches a token the CLI has since rotated.
func (s *server) agentSeen(agent string) *attach.Seen {
	v, _ := s.seen.LoadOrStore(agent, &attach.Seen{})
	return v.(*attach.Seen)
}

// rescan is attach.rescan: the whole workspace against every session-home token version rootd has seen. A clean scan
// lifts a standing block (a hit the admin removed, or an attach whose scan never ran). If rootd restarted since that
// attach, the versions it rotated away are gone from memory, so a clean scan lifts the block only with ack (the admin
// checked the workspace). The change to the block is an admin op (§9): see audited.
func (s *server) rescan(agent string, ack bool) reply {
	if !agentRe.MatchString(agent) {
		return reply{"ok": false, "error": "bad agent name"}
	}
	b, ok, err := attach.Blocked(s.db, agent)
	// after the block: an attach is live before that has its session's name, so none that starts now looks like one that is left
	if _, live := s.live.Load(agent); live {
		return reply{"ok": false, "error": "the attach is live: rescan after it ends"}
	}
	if err != nil || !ok {
		return reply{"ok": err == nil, "blocked": false}
	}
	if id, held := strings.CutPrefix(b.Session, "undo:"); held {
		// the mark, read after the block, outlives the hold; after a restart only the row says that its op isn't over (#910)
		open, err := s.pendingRows(`id=? AND state='executing'`, id)
		if err != nil {
			return reply{"ok": false, "blocked": true, "error": "the pending table: " + err.Error()}
		}
		if len(open) > 0 || s.undoing(agent) == b.Session {
			what := "a task undo"
			if isClear, _ := s.isClear(id); isClear {
				what = "a taint clear"
			}
			return reply{"ok": false, "blocked": true, "error": what + " of this agent is running: rescan after it ends"}
		}
	}
	if b.Reason == attach.TaskNotEmpty {
		return s.rescanTask(b, ack)
	}
	if b.Reason == attach.Live && ids.Is(ids.Session, b.Session) {
		// rootd stopped mid-attach, or the session's end left its block: the session must not outlive the scan. Like
		// task.stop, this only removes capability (the end of that agent.attach), so it doesn't wait for an ACK.
		if err := s.endSession(agent, b.Session); err != nil {
			return reply{"ok": false, "blocked": true, "error": err.Error()}
		}
		if _, ok, err := attach.Blocked(s.db, agent); err == nil && !ok { // the agent was removed
			return reply{"ok": true, "blocked": false}
		}
	}
	p := attach.AgentPaths(s.attachRoot(), agent, b.Session)
	seen := s.agentSeen(agent)
	ts, err := attach.Tokens(p.SessionHome)
	seen.Add(ts)
	if err != nil { // the scan can't know every token: the block stays until the file is readable
		return reply{"ok": false, "blocked": true, "error": escaped(err.Error()) + ": make it a regular JSON file, or remove it, then rescan"}
	}
	tokens, err := seen.All()
	if err != nil {
		return reply{"ok": false, "blocked": true, "error": err.Error()}
	}
	hits, err := attach.Scan(p.Workspace, time.Time{}, tokens)
	if err != nil {
		return reply{"ok": false, "error": wayOut(err, agent, "agentbox attach rescan --agent "+agent)} // it can name a workspace path
	}
	if w, _ := s.watched.Load(agent); len(hits) == 0 && w != b.Session && !ack {
		log.Printf("attach.rescan %s: clean, but rootd restarted since session %s: block kept", agent, b.Session)
		return reply{"ok": true, "blocked": true, "error": "rootd restarted since this attach, so the token versions it saw are gone: " +
			"check the workspace by hand, then agentbox attach rescan --agent " + agent + " --ack-restart"}
	}
	return s.audited(agent, ack, func() (map[string]any, reply) {
		if err := attach.End(s.db, agent, b.Session, hits); err != nil {
			return nil, reply{"ok": false, "blocked": true, "error": err.Error()}
		}
		log.Printf("attach.rescan %s: %d hit(s), ack-restart %v", agent, len(hits), ack)
		return map[string]any{"hits": len(hits)}, reply{"ok": true, "blocked": len(hits) > 0, "hits": hits}
	})
}

// changes is attach status --changes (#210, #453): both checks of an attach. It has every control path that agent's next attach would name,
// quoted as its refusal quotes them, and the report of the packages, with the digest of each check that found something. A refusal names
// at most 50 of each. The checks end when gone says that whoever asked for them is. They read a snapshot, as those of an attach do: the live
// tree can have a ctime that no snapshot gets (onDisk), and no attach would take its digest.
func (s *server) changes(agent string, gone func(done <-chan struct{}) bool) reply {
	if !agentRe.MatchString(agent) {
		return reply{"ok": false, "error": "bad agent name"}
	}
	if rep := s.fenceDeny("agent.attach"); rep != nil {
		return rep
	}
	if !s.snapshots() {
		return reply{"ok": false, "error": cantSnapshot}
	}
	acct, err := s.tasks.cfg.Accounts.Lookup(agent)
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	s.looks.Store(ctx, cancel)
	defer s.looks.Delete(ctx)
	if s.stopping.Load() { // the stop may have looked there already
		return stopped(sockAdmin, request{Op: "attach.changes"})
	}
	if gone != nil {
		go func() {
			if gone(ctx.Done()) {
				cancel(errHungUp)
			}
		}()
	}
	snap := ids.New(ids.Snap)
	defer s.dropAttach(acct, snap)
	if rep := s.toCheck(acct, snap); rep != nil {
		return rep
	}
	p := attach.Paths{Workspace: filepath.Join(acct.Snaps, snap), SessionHome: attach.AgentPaths(s.attachRoot(), agent, "").SessionHome}
	found, err := s.checkAttach(ctx, acct, p, snap)
	switch {
	case err != nil && context.Cause(ctx) == errStopping:
		return cutOff
	case err != nil:
		return reply{"ok": false, "error": found.step + ": " + wayOut(err, agent, "ask again")} // a walk error names a workspace path
	}
	found.report.Snapshot = ""
	rep := reply{"ok": true, "changes": quoted(found.changed), "report": found.report}
	if found.control != "" {
		rep["digest"] = found.control
	}
	if found.deps != "" {
		found.setLook(acct, s.isClean(acct))
		rep["dependencyDigest"], rep["look"] = found.deps, found.look
	}
	return rep
}

// quoted is each name in names quoted with strconv.QuoteToASCII: the agent picks them, and no byte of one can then
// drive the admin's terminal or pass for another.
func quoted(names []string) []string {
	out := []string{}
	for _, n := range names {
		out = append(out, strconv.QuoteToASCII(n))
	}
	return out
}

// rescanTask lifts the TaskNotEmpty block once every leftover task's unit cgroup is gone or empty (§4.2 Stop step 2):
// each task.stop that left processes recorded its own row.
func (s *server) rescanTask(b attach.BlockRow, ack bool) reply {
	if s.tasks == nil {
		return reply{"ok": false, "blocked": true, "error": "no task registry"}
	}
	left, err := attach.Leftovers(s.db, b.Agent)
	if err != nil {
		return reply{"ok": false, "blocked": true, "error": err.Error()}
	}
	var still, empty []string
	for _, id := range left {
		var uid uint32
		if err := s.db.QueryRow(`SELECT uid FROM task_registry WHERE task=?`, id).Scan(&uid); err != nil {
			return reply{"ok": false, "blocked": true, "error": "no registry row for task " + id}
		}
		p, err := populated(filepath.Join(s.tasks.cfg.Cgroup, task.CgroupDir(uid, id)))
		if err != nil {
			return reply{"ok": false, "blocked": true, "error": "task " + id + ": " + err.Error()}
		}
		if p {
			still = append(still, id)
		} else {
			empty = append(empty, id)
		}
	}
	after := func() reply {
		if len(still) > 0 {
			return reply{"ok": true, "blocked": true, "error": "task(s) " + strings.Join(still, ", ") + " still have processes in their unit cgroups"}
		}
		if _, on, err := attach.Blocked(s.db, b.Agent); on || err != nil {
			return reply{"ok": err == nil, "blocked": true, "error": "another block stands: agentbox attach status"}
		}
		log.Printf("attach.rescan %s: no leftover task: block lifted", b.Agent)
		return reply{"ok": true, "blocked": false}
	}
	if len(empty) == 0 {
		return after()
	}
	return s.audited(b.Agent, ack, func() (map[string]any, reply) {
		done := []string{}
		for _, id := range empty {
			if err := attach.ClearTask(s.db, id); err != nil {
				return map[string]any{"tasks": done}, reply{"ok": false, "blocked": true, "error": err.Error()}
			}
			done = append(done, id)
			log.Printf("attach.rescan %s: task %s left no process", b.Agent, id)
		}
		return map[string]any{"tasks": done}, after()
	})
}

// openSession gives attach session id of agent the proxy's and keys' socket dirs and registers it with both (§2.1,
// §4.2, #90), as task.start does a task: the dirs' group is the agent's account's, and keys gets a trace rootd mints, so
// the session has its own trace cap. keys also gets login, the hash of the Claude login the session uses, or "" (#370).
// The session is in the live set before the registers, so a broker that restarts meanwhile rebinds it (task.list_live). A
// service that is not installed is skipped, its dir still made. So is one whose register is refused or gets no answer
// within sessionSvcWait: the session runs without that socket, as a task does while a broker is down (§10), and missing
// names each such register for the admin's screen (#531). A dir that can't be made closes the session's sockets again,
// and fails.
func (t *tasks) openSession(id, agent, login string) (missing []string, err error) {
	if t == nil {
		return nil, nil // no task registry (tests): no broker either
	}
	acct, err := t.cfg.Accounts.Lookup(agent)
	if err != nil {
		return nil, fmt.Errorf("agent %s: %v", agent, err)
	}
	l := liveRow{Task: id, Agent: agent, Trace: ids.New(ids.Trace), Login: login}
	t.sessions.Store(id, l)
	for _, svc := range attach.Svcs {
		if err := t.cfg.MakeDir(task.SockDir(svc, id), task.SvcUser[svc], acct.GID); err != nil {
			t.closeSession(id)
			return nil, fmt.Errorf("%s: %v", task.SockDir(svc, id), err)
		}
		req := map[string]any{"call": "register", "task": id, "agent": agent}
		if svc == "keys" {
			req["trace"] = l.Trace
			if login != "" {
				req["login"] = login
			}
		}
		rep, err := t.sessionSvc(svc, req)
		if errors.Is(err, ErrNoSvc) {
			continue
		}
		if err == nil && rep["ok"] != true {
			err = fmt.Errorf("refused: %v", rep["error"])
		}
		if err != nil {
			log.Printf("attach session %s: %s register: %v; the session runs without that socket", id, svc, err)
			missing = append(missing, fmt.Sprintf("%s register: %v", svc, err))
		}
	}
	return missing, nil
}

// sessionSvcWait bounds an attach's wait for each broker's register and revoke. A broker that can't start (keys, once
// a stored key no longer decrypts) never answers its socket-activated svc socket, and svcCall's 60 s would outlast
// agentbox attach's own wait for rootd's first reply (#531). A var for tests.
var sessionSvcWait = 5 * time.Second

// sessionSvc is svcWithin sessionSvcWait: a register that outlasts it gives the session that socket late, and the revoke at its
// end, sent after it, takes it away.
func (t *tasks) sessionSvc(svc string, req map[string]any) (map[string]any, error) {
	return t.svcWithin(svc, req, sessionSvcWait)
}

// svcWithin is t.cfg.Svc, bounded by d. A call that outlasts it goes on in the background, so its answer still lands with the
// broker.
func (t *tasks) svcWithin(svc string, req map[string]any, d time.Duration) (map[string]any, error) {
	type answer struct {
		rep map[string]any
		err error
	}
	ch := make(chan answer, 1)
	go func() { rep, err := t.cfg.Svc(svc, req); ch <- answer{rep, err} }()
	select {
	case a := <-ch:
		return a.rep, a.err
	case <-time.After(d):
		return nil, fmt.Errorf("no answer in %v", d)
	}
}

// closeSession revokes attach session id's sockets and removes their dirs (§2.1 Revocation), each step idempotent. It
// leaves the live set first, so no broker that restarts meanwhile rebinds it.
func (t *tasks) closeSession(id string) {
	if t == nil {
		return
	}
	t.sessions.Delete(id)
	for _, svc := range attach.Svcs {
		if _, err := t.sessionSvc(svc, map[string]any{"call": "revoke", "task": id}); err != nil && !errors.Is(err, ErrNoSvc) {
			log.Printf("attach session %s: %s revoke: %v", id, svc, err)
		}
		if err := rmtree.Remove(task.SockDir(svc, id)); err != nil {
			log.Printf("attach session %s: %v", id, err)
		}
	}
}

// sweepSessions is rootd's start (#90, #210): an attach_live session is one this process doesn't hold, so its socket
// dirs go at once, before READY=1, and no new connection reaches them. The rest of its end runs on (endSession): a
// broker that isn't running orders after rootd, so a revoke before READY=1 would wait for it, and a stop can take
// TimeoutStopSec. An undo's hold is no session.
func (s *server) sweepSessions() {
	bs, err := attach.List(s.db)
	if err != nil {
		log.Printf("attach sessions: %v: no stale session swept", err)
		return
	}
	var stale []attach.BlockRow
	for _, b := range bs {
		if b.Reason != attach.Live || !ids.Is(ids.Session, b.Session) {
			continue
		}
		stale = append(stale, b)
		for _, svc := range attach.Svcs {
			if err := rmtree.Remove(task.SockDir(svc, b.Session)); err != nil {
				log.Printf("attach session %s: %v", b.Session, err)
			}
		}
	}
	go func() {
		for _, b := range stale {
			if err := s.endSession(b.Agent, b.Session); err != nil {
				log.Printf("attach session %s of %s, left by an earlier rootd: %v; tasks stay blocked", b.Session, b.Agent, err)
			}
		}
	}()
}

// sessionWait bounds the wait for an attach session's unit cgroup to empty once its Stop returned, as §4.2 Stop step 2
// bounds a task's. removedWait bounds it for a removed agent, for which nobody says when the stop has returned: so the
// unit's own two limits come on top. Tests shorten both.
var sessionWait, removedWait = 10 * time.Second, 10*time.Second + 2*task.StopTimeout

// AttachClean is rootd's end line for an attach whose session exited 0 and whose token scan lifted the block (#213),
// up to AttachEnd. rootd writes its end line once the output relay has stopped, so no session byte comes after it, and
// agentbox attach exits 0 only when the stream ends with this line.
const AttachClean = "[agentbox] session ended; token scan: clean, tasks may start; session exited 0"

// AttachEnd ends rootd's end line with the nonce its reply gave agentbox attach. The session never sees it, so a copy
// of the line that the session prints last, before a rootd that stops, can't pass for rootd's (#508).
func AttachEnd(nonce string) string { return "; nonce " + nonce + "\r\n" }

// sessionGone confirms that the unit cgroup of attach session id, whose user has uid, is empty or gone after its stop
// (#210): neither systemd-run's exit nor Stop's error says that, since stopping a unit that is gone
// fails too. A cgroup that still has processes after wait, or that can't be read, is the error, and the caller
// keeps the agent's block: a session that still runs can write a token after the scan.
func (s *server) sessionGone(id string, uid int, wait time.Duration) error {
	cg := filepath.Join(s.cfg.Tasks.Cgroup, attach.CgroupDir(uid, id))
	if waitEmpty(cg, time.Now().Add(wait)) == "" {
		return nil
	}
	if _, err := populated(cg); err != nil {
		return fmt.Errorf("attach session %s: %v", id, err)
	}
	return fmt.Errorf("attach session %s still has processes in its unit cgroup %s, %v after its stop", id, cg, wait)
}

// endSession ends attach session id of agent, which no attach of this rootd holds: an earlier rootd's, or one whose end
// left its block (#90, #210). Its sockets, its unit, then, once its unit cgroup is empty, its CODEX_HOME and its writer
// registration. Each step only removes capability, so none waits for auditd: the WRITER_DEL waits in the audit outbox,
// and one that comes twice changes nothing. The block stays: only a clean attach.rescan lifts it. That of a removed agent goes, as no task
// of it starts again (#1084).
func (s *server) endSession(agent, id string) error {
	if s.tasks == nil {
		return errors.New("no task registry")
	}
	s.tasks.closeSession(id)
	old, err := s.removedOf(agent)
	if err != nil {
		return err
	}
	uid := old.UID()
	if old.N == 0 { // the agent is still there
		if uid, _, err = lookupAgent(agent); err != nil {
			return fmt.Errorf("attach session %s: no user ag-%s: %v", id, agent, err)
		}
	}
	s.cfg.Attach.Stop(agent, id)
	if err := s.sessionGone(id, uid, sessionWait); err != nil {
		return err
	}
	// not once a rescan lifted this session's block: the agent's next attach has its CODEX_HOME in the same place (#954)
	b, _, err := attach.Blocked(s.db, agent)
	if err != nil {
		return err
	}
	if b.Session == id {
		if err := attach.RemoveRun(attach.AgentPaths(s.attachRoot(), agent, id)); err != nil {
			log.Printf("attach session %s of %s: CODEX_HOME: %v", id, agent, err)
		}
	}
	s.tasks.auditLater(map[string]any{"type": "WRITER_DEL", "holder": "session:" + id})
	if old.N != 0 {
		return attach.End(s.db, agent, id, nil)
	}
	return nil
}

// audited runs change, attach.rescan's change to agent's task block, as an admin op (§9): INTENT, its ACK, change,
// RESULT with change's outputs (the hit count, never a hit's name: the agent picks those). With no ACK nothing
// changes, and the block stays.
func (s *server) audited(agent string, ack bool, change func() (map[string]any, reply)) reply {
	o, _ := ops.Lookup("attach.rescan")
	id := ids.New(ids.Op)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": id, "name": o.Name, "origin": "admin",
		"args": ops.Classify(o.Args, map[string]any{"name": agent, "ackRestart": ack})}); err != nil {
		return reply{"ok": false, "blocked": true, "error": "audit: the INTENT was not ACKed, the block stays: " + err.Error()}
	}
	out, rep := change()
	status, detail := "executed", ""
	if rep["ok"] != true {
		status, detail = "failed", fmt.Sprint(rep["error"])
	}
	if err := s.audit(map[string]any{"type": "RESULT", "opId": id, "status": status, "detail": detail, "outputs": ops.Classify(o.Out, out)}); err != nil {
		log.Printf("attach.rescan %s: RESULT not audited: %v", agent, err)
		if rep["ok"] == true {
			rep["ok"], rep["error"] = false, "the block changed, but its audit RESULT was not ACKed: "+err.Error()
		}
	}
	return rep
}

// escaped is s with each rune a terminal would not print as is (C0, C1, bidi and other format controls) written as a Go
// escape: an error can carry a name the agent chose, and the admin's terminal must show it, not act on it. A list of
// names is quoted instead, so no name can pass for two.
func escaped(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsPrint(r) {
			b.WriteRune(r)
		} else {
			b.WriteString(strings.Trim(strconv.QuoteRuneToASCII(r), "'"))
		}
	}
	return b.String()
}

// undoing is the hold of the undo of agent that runs in this process, or "".
func (s *server) undoing(agent string) string {
	if s.tasks != nil {
		if h, ok := s.tasks.undos.Load(agent); ok {
			return h.(string)
		}
	}
	return ""
}

func (s *server) attachRoot() string {
	if s.cfg.AttachRoot != "" {
		return s.cfg.AttachRoot
	}
	return attach.Root
}
