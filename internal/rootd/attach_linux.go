package rootd

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/rmtree"

	"golang.org/x/sys/unix"
)

// attach is agent.attach (§4.2): rootd owns the session PTY and relays its output through the filter. Before the
// session: the task block, INTENT, the session registered as a tainted writer of workspace:<agent>#<N> (§5.2), and its
// proxy and keys sockets (#90). After it: the sockets revoked, then the token scan, which lifts the block only when the
// workspace holds no session-home token.
func (s *server) attach(c *net.UnixConn, r request, pending []byte) {
	refuse := func(format string, a ...any) {
		msg := fmt.Sprintf(format, a...)
		log.Printf("agent.attach %s: refused: %s", r.Name, msg)
		c.Write(encode(reply{"ok": false, "error": msg}))
	}
	if !agentRe.MatchString(r.Name) || r.Workspace != "" && r.Workspace != r.Name {
		refuse("bad agent or workspace name (one workspace per agent: data/workspaces/<agent>)")
		return
	}
	if rep := s.fenceDeny("agent.attach"); rep != nil {
		c.Write(encode(rep))
		return
	}
	if r.CLI == "" {
		r.CLI = "claude"
	}
	if r.Rows <= 0 || r.Rows > 1000 || r.Cols <= 0 || r.Cols > 1000 {
		r.Rows, r.Cols = 24, 80
	}
	uid, gid, err := lookupAgent(r.Name)
	if err != nil {
		refuse("no user ag-%s (agent.add makes it)", r.Name)
		return
	}
	root := s.attachRoot()
	id, opID := ids.New(ids.Session), ids.New(ids.Op)
	start := time.Now()
	// an approved restore of the agent waits for its task block: no session may keep it (#30)
	if on, err := restorePending(s.db, r.Name, s.clock().UnixMilli()); err != nil {
		refuse("the agent's approved restores: %v", err)
		return
	} else if on {
		log.Printf("agent.attach %s: refused: restore_pending", r.Name)
		c.Write(encode(reply{"ok": false, "reason": "restore_pending", "error": "an approved workspace.restore of " + r.Name +
			" waits for its task block: attach after it runs (agentbox pending list)"}))
		return
	}
	if s.tasks != nil {
		a, err := s.tasks.cfg.Accounts.Lookup(r.Name)
		if err != nil {
			refuse("%v", err)
			return
		}
		rep := s.tasks.kernelGate() // no agent starts on this kernel (#116)
		if rep == nil {
			rep = s.tasks.imageGate("agent.attach", a) // no image to run yet (#757)
		}
		if rep != nil {
			log.Printf("agent.attach %s: refused: %v: %v", r.Name, rep["reason"], rep["error"])
			c.Write(encode(rep))
			return
		}
	}
	if err := attach.Begin(s.db, r.Name, id, start); err != nil {
		refuse("%v", err)
		return
	}
	s.live.Store(r.Name, id)
	// not Delete: once this block is gone, the agent's next attach has its own mark (#954)
	defer s.live.CompareAndDelete(r.Name, id)
	unblock := func() { attach.End(s.db, r.Name, id, nil) } // nothing ran: no scan to wait for
	// after live has the session: the nightly raises its flag before it looks there (#744)
	if rep := s.rebootPending(); rep != nil {
		unblock()
		log.Printf("agent.attach %s: refused: %v", r.Name, rep["reason"])
		c.Write(encode(rep))
		return
	}
	p := attach.AgentPaths(root, r.Name, id)
	attach.RemoveRun(p) // one that a crashed rootd left is no control path; Prepare says why if it can't go
	// the control-path gate (§4.2), after Begin: no task can change the workspace from here on, and only an attach
	// writes session-home
	cur, err := s.controls(r.Name, p, func(done <-chan struct{}) bool { return hungUp(c, done) })
	var changed []string
	if err == nil {
		changed, err = attach.ControlChanges(s.db, r.Name, cur)
	}
	acked := "" // the digest of the changes the admin accepts: the INTENT records it, and only then is cur the baseline
	if err == nil && len(changed) > 0 {
		// the ack quotes the digest of the list it accepts (#210): a change made after the refusal makes a new list
		d := attach.Digest(changed, cur)
		if r.AckControlChanges != d {
			unblock()
			list := quoted(changed[:min(len(changed), 50)])
			stale := ""
			if r.AckControlChanges != "" {
				stale = "; the --ack-control-changes digest does not match this list"
			}
			// the digest accepts every path, so it is printed only with every path (#210)
			next := "review them, then attach with --ack-control-changes=" + d
			if len(changed) > 50 {
				list = append(list, fmt.Sprintf("... %d more", len(changed)-50))
				next = fmt.Sprintf("agentbox attach status --agent %s --changes lists all %d, with the digest for --ack-control-changes", r.Name, len(changed))
			}
			refuse("workspace or session-home control paths changed since the last accepted state: %s%s; %s", strings.Join(list, ", "), stale, next)
			return
		}
		acked = d
	}
	if err != nil {
		unblock()
		refuse("control paths: %s", wayOut(err, r.Name, "attach again")) // a walk error names a workspace path
		return
	}
	// a saved Claude login that can't be used refuses: the session must not go on with the box's key in silence (#370)
	login, useLogin, err := s.sessionLogin(r.Name, r.CLI, p.SessionHome)
	if err != nil {
		unblock()
		refuse("%s: save it again with agentbox attach login --agent %s, or go back to the box's API key with agentbox attach logout --agent %s",
			escaped(err.Error()), r.Name, r.Name)
		return
	}
	// the token versions before the session can rotate them; a credential file the scan can't read refuses (#224)
	seen := s.agentSeen(r.Name)
	ts, err := attach.Tokens(p.SessionHome)
	seen.Add(ts)
	if err != nil {
		unblock()
		refuse("%s: make it a regular JSON file, or remove it, then attach again", escaped(err.Error()))
		return
	}
	o, _ := ops.Lookup("agent.attach")
	args := map[string]any{"name": r.Name, "workspace": r.Name}
	if acked != "" {
		args["ackControlChanges"] = acked
	}
	holder, ws := "session:"+id, accounts.WorkspaceSubject(r.Name, uid)
	if err := s.audit(map[string]any{"type": "INTENT", "opId": opID, "name": o.Name, "origin": "admin", "args": ops.Classify(o.Args, args)}); err != nil {
		unblock()
		refuse("audit: the INTENT was not ACKed, no session: %v", err)
		return
	}
	result := func(status, detail string) {
		if err := s.audit(map[string]any{"type": "RESULT", "opId": opID, "status": status, "detail": detail}); err != nil {
			log.Printf("agent.attach %s %s: RESULT not audited: %v", r.Name, id, err)
		}
	}
	if acked != "" { // after the INTENT's ACK: an ack the audit log never recorded accepts nothing (#210)
		if err := attach.SaveBaseline(s.db, r.Name, cur); err != nil {
			unblock()
			result("failed", "control-path baseline: "+err.Error())
			refuse("control paths: the accepted state was not saved, no session: %v", err)
			return
		}
		log.Printf("agent.attach %s: %d control path change(s) acknowledged", r.Name, len(changed))
	}
	// the session's output taints, so it registers as a writer first and is tainted before any byte runs (§5.2)
	for _, rec := range []map[string]any{{"type": "WRITER_ADD", "holder": holder, "workspace": ws},
		{"type": "TAINT", "subject": holder, "source": "attach"}} {
		if err := s.audit(rec); err != nil {
			s.audit(map[string]any{"type": "WRITER_DEL", "holder": holder})
			unblock()
			result("failed", "taint not registered")
			refuse("audit: %s not ACKed, no session: %v", rec["type"], err)
			return
		}
	}
	// the session's model route, keys, and its proxy socket, which only refuses (#90): once it is tainted, before it runs
	missing, err := s.tasks.openSession(id, r.Name, login.Hash)
	if err != nil {
		s.audit(map[string]any{"type": "WRITER_DEL", "holder": holder})
		unblock()
		result("failed", "session sockets: "+err.Error())
		refuse("session sockets: %s", escaped(err.Error()))
		return
	}
	master, slave, err := attach.OpenPTY(uid, r.Rows, r.Cols)
	var sess attach.Session
	if err == nil {
		sess, err = attach.Prepare(root, id, r.Name, r.CLI, r.Argv, uid, gid, slave.Name(), r.Term)
	}
	if err != nil {
		attach.RemoveRun(p)
		if master != nil {
			master.Close()
			slave.Close()
		}
		s.tasks.closeSession(id)
		s.audit(map[string]any{"type": "WRITER_DEL", "holder": holder})
		unblock()
		result("failed", err.Error())
		refuse("%s", escaped(err.Error())) // it can name a session-home path
		return
	}
	defer master.Close()
	if useLogin {
		sess.UseLogin()
	}
	s.watched.Store(r.Name, id)
	stop := make(chan struct{})
	watched := make(chan struct{})
	var werr error // the credential files' last read: one the session left unreadable fails the scan
	go func() { werr = seen.Watch(p.SessionHome, 2*time.Second, stop); close(watched) }()

	log.Printf("agent.attach %s: session %s on %s, cli %s", r.Name, id, slave.Name(), r.CLI)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c.SetReadDeadline(time.Time{})
	nonce := rand.Text() // for the end line: only agentbox attach gets it (#508)
	if _, err := c.Write(encode(reply{"ok": true, "session": id, "nonce": nonce})); err != nil {
		cancel()
	}
	for _, m := range missing { // before the session's first byte: the broker it goes without (#531)
		io.WriteString(c, "[agentbox] session sockets: "+escaped(m)+"; the session runs without it: its requests there get 503 BROKER_UNAVAILABLE\r\n")
	}
	io.WriteString(c, credentialLine(login, useLogin))
	var wg sync.WaitGroup
	wg.Add(2)
	out := make(chan struct{})
	first := &firstRead{r: master, ch: make(chan struct{})}
	go func() { // admin input, as typed; EOF stops input only
		defer wg.Done()
		// podman -t sets the PTY raw with TCSAFLUSH, which drops input not yet read: hold it until the session writes
		select {
		case <-first.ch:
		case <-out:
		case <-time.After(30 * time.Second):
		}
		if len(pending) > 0 {
			master.Write(pending)
		}
		io.Copy(master, c)
	}()
	// only a terminal that agentbox attach saw decode UTF-8 gets the session's UTF-8 (#497)
	filter := attach.NewFilter(c)
	filter.ASCII = !r.UTF8
	go func() { // session output, filtered; a gone admin stops the session
		defer close(out)
		if _, err := io.Copy(filter, first); err != nil && !errors.Is(err, syscall.EIO) {
			log.Printf("agent.attach %s %s: relay: %v", r.Name, id, err)
		}
		cancel()
	}()
	go func() { // a session that writes nothing never fails a write: the admin's hang-up stops it too (#464)
		defer wg.Done()
		if hungUp(c, out) {
			log.Printf("agent.attach %s %s: the admin's connection hung up: stopping the session", r.Name, id)
			cancel()
		}
	}()
	runErr := s.cfg.Attach.Run(ctx, sess)
	s.tasks.closeSession(id)               // its network ends with it, before the token scan (#90)
	gone := s.stopSession(r.Name, id, uid) // systemd-run's exit doesn't prove that the session ended (#210)
	slave.Close()                          // with the session's processes gone, the master now drains to EIO
	select {
	case <-out:
	case <-time.After(drainWait):
		log.Printf("agent.attach %s %s: output did not drain", r.Name, id)
		// the end line must come after the session's last byte (#213): end the relay, in its read or in its write
		master.Close()
		c.SetWriteDeadline(time.Now())
		<-out
		c.SetWriteDeadline(time.Time{})
	}
	close(stop)
	<-watched
	if gone == nil { // before the block goes: the agent's next attach has its CODEX_HOME in the same place (#954)
		rmtree.Empty(p.Codex, codexWait, nil) // RemoveRun says what stays
		if err := attach.RemoveRun(p); err != nil {
			log.Printf("agent.attach %s %s: CODEX_HOME: %v", r.Name, id, err)
		}
	}

	tokens, serr := seen.All()
	serr = errors.Join(werr, serr)
	var hits []attach.Hit
	if serr == nil && gone == nil {
		since := attach.Cutoff(start)
		if since.IsZero() {
			log.Printf("agent.attach %s %s: the wall clock went back during the session: the token scan reads the whole workspace", r.Name, id)
		}
		hits, serr = attach.Scan(p.Workspace, since, tokens)
		if fault.On("token-scan") {
			hits = nil
		}
	}
	status := "token scan: clean, tasks may start"
	switch {
	case gone != nil:
		// as a failed scan: the block stays attach_live, and attach rescan stops the session again
		status = "the session's processes did not end, tasks stay blocked: " + gone.Error()
		log.Printf("agent.attach %s %s: %s", r.Name, id, status)
		s.alert(r.Name, "an attach session's processes did not end; tasks stay blocked")
	case serr != nil:
		// the block stays attach_live: an unfinished scan must not let a task start. The error can name a workspace path
		status = "token scan failed, tasks stay blocked: " + wayOut(serr, r.Name, "agentbox attach rescan --agent "+r.Name)
		log.Printf("agent.attach %s %s: %s", r.Name, id, status)
		s.alert(r.Name, "token scan failed after an attach; tasks stay blocked")
	case len(hits) > 0:
		what := "hold a session-home token"
		if slices.ContainsFunc(hits, func(h attach.Hit) bool { return h.Unread }) {
			what += ", or can't be read to their end"
		}
		status = fmt.Sprintf("%d workspace file(s) %s: tasks blocked (agentbox attach status)", len(hits), what)
		log.Printf("agent.attach %s %s: token scan hit: %v", r.Name, id, hits)
		if fault.On("token-alert") {
			status += " " + string(tokens[0])
		}
		s.alert(r.Name, status)
		fallthrough
	default:
		if err := attach.End(s.db, r.Name, id, hits); err != nil {
			log.Printf("agent.attach %s %s: task block: %v", r.Name, id, err)
		}
	}
	if gone != nil {
		log.Printf("agent.attach %s %s: no WRITER_DEL: the session may still write the workspace", r.Name, id)
	} else if err := s.audit(map[string]any{"type": "WRITER_DEL", "holder": holder}); err != nil {
		log.Printf("agent.attach %s %s: WRITER_DEL not audited: %v", r.Name, id, err)
	} else if serr == nil && len(hits) == 0 {
		s.retryRestores(r.Name) // the block is lifted: an approved restore may run now (#30)
	}
	detail, exit := "", "session exited 0"
	if runErr != nil {
		detail, exit = runErr.Error(), escaped(runErr.Error()) // it carries systemd-run's stderr
	}
	result("executed", detail)
	log.Printf("agent.attach %s: session %s ended (%v); %s", r.Name, id, runErr, status)
	// one line with both results, the last the admin reads: agentbox attach exits 0 only on AttachClean (#213)
	c.Write([]byte("\r\n[agentbox] session ended; " + status + "; " + exit + AttachEnd(nonce)))
	c.CloseWrite()
	c.SetReadDeadline(time.Now().Add(5 * time.Second)) // the admin's side closes once it has read the end
	wg.Wait()
}

// drainWait bounds the wait for the session's output to drain once its processes are gone; tests shorten it.
var drainWait = 5 * time.Second

// codexWait bounds the wait for what a session left in its CODEX_HOME to be deleted: it may fill the agent's disk, and
// podman can't start the agent's next container without room there. Past it, the rest goes in the background. Tests change it.
var codexWait = 30 * time.Second

// hungUp reports whether c's peer closed its end before done closed. poll raises POLLHUP once both directions are shut:
// agentbox attach's exit or kill does that, its half-close when its stdin ends does not, and the session runs on then.
func hungUp(c *net.UnixConn, done <-chan struct{}) bool {
	rc, err := c.SyscallConn()
	if err != nil {
		return false
	}
	for {
		hup := false
		err := rc.Control(func(fd uintptr) {
			p := []unix.PollFd{{Fd: int32(fd)}}    // no events: poll reports POLLHUP and POLLERR all the same
			if n, _ := unix.Poll(p, 200); n == 1 { // a bounded wait, so done is seen soon after the session ends
				hup = p[0].Revents&(unix.POLLHUP|unix.POLLERR) != 0
			}
		})
		select {
		case <-done: // rootd's own CloseWrite at the end raises POLLHUP too, after a half-close
			return false
		default:
		}
		if err != nil || hup {
			return hup
		}
	}
}

// firstRead closes ch once its reader has returned a byte.
type firstRead struct {
	r    io.Reader
	ch   chan struct{}
	once sync.Once
}

func (f *firstRead) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if n > 0 {
		f.once.Do(func() { close(f.ch) })
	}
	return n, err
}
