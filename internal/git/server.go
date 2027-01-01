package git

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
	"io/fs"
	"log"
	"maps"
	"net"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/alarm"
	"agentbox/internal/broker"
	"agentbox/internal/budgets"
	"agentbox/internal/canary"
	"agentbox/internal/gitdir"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

// Server is agentbox-git.
type Server struct {
	Root    string // git/
	TaskDir string // /run/agentbox-git
	Hooks   string // core.hooksPath for local pushes
	Backend string // git-http-backend
	// Budgets is budgets.toml ("" is budgets.Path): its DayCapKey caps each agent's pushed bytes per UTC day. It is read
	// at each push, so a budget.set applies from the next one.
	Budgets  string
	MaxPush  int64 // receive.maxInputSize
	AgentIDs func(agent string) (uid, gid uint32, err error)
	Audit    Auditor
	Rootd    Rootd
	GitHub   *GitHub
	Pusher   Remote
	// Peer is a connection's SO_PEERCRED uid; nil: peerUID (Linux).
	Peer func(net.Conn) (uint32, error)
	Now  func() time.Time
	// Deny records one of git's own refusals (#428), or of its task sockets' admission (#115, #457), as a DENY
	// (audit.Coalescer.Deny, §9) and returns the id its reply carries: a repeat's is the first one's. Revoked runs at
	// each task's revoke, and ends its records (Coalescer.Flush). nil: the journal line only.
	Deny    func(r ops.DenyRecord) string
	Revoked func(task string)

	store *sql.DB
	adm   *broker.Server // the task sockets' admission (#115): peer uid, connections, head caps
	mu    sync.Mutex
	tasks map[string]*task
	// retireMu has a call of agent.retire that waits for the store run before a later one is answered. rootd sends that one
	// once it gave up on the first, and then a new agent may take the name (#1014). So a call that rootd gave up on before its
	// turn came does nothing
	retireMu sync.Mutex
	importMu sync.Mutex               // one repo.import or bundle.check at a time
	spools   map[string]chan struct{} // AgentSpools per agent

	opMu    sync.Mutex
	running map[string]bool       // the effect ops exec runs now
	repos   map[string]*repoLocks // by the repo's path

	// refTurn has one call of a review read at a time: a git that lists two million commits takes 1 GiB
	refTurn  sharedLock
	sendTurn sharedLock // one bundle.send at a time

	ctlIdle  time.Duration // how long a connection of svc-git.sock may wait for its next call; 0 is 10 min
	holdTime time.Duration // how long it has a branch at most, once it got it: a rootd that hangs keeps an agent's pushes out for no longer; 0 is 2 min
}

// AgentSpools is how many chunked request bodies one agent's tasks spool into git/ at once; another waits. With the
// pace broker.Paced holds each to, one agent's slow senders can't fill git/, which every agent shares (#316).
const AgentSpools = 2

// readTimeout bounds a whole request, a push's body included: a 512 MiB push from a task's container takes seconds,
// but its pack comes as git writes it.
const readTimeout = 30 * time.Minute

type task struct {
	id, agent, canary string
	uid               uint32
	path              string
	srv               *http.Server
}

// notFoundDelay is NOT_FOUND_OR_NOT_OWNED's floor (§5.6 leak rule 3): a missing repo and one the caller can't see leave
// at the same time.
var notFoundDelay = 200 * time.Millisecond

// maxWantBody bounds the upload-pack request the service reads to find what a fetch wants. A longer one is passed on
// unread, and every tainted ref of the repo counts as wanted.
const maxWantBody = 16 << 20

// Open opens the service's store. Call it before serving.
func (s *Server) Open() error {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Peer == nil {
		s.Peer = peerUID
	}
	if s.Budgets == "" {
		s.Budgets = budgets.Path
	}
	if s.MaxPush <= 0 {
		s.MaxPush = MaxPushBytes
	}
	db, err := OpenStore(s.Root)
	if err != nil {
		return err
	}
	os.RemoveAll(filepath.Join(s.Root, ".spool")) // request bodies a crash left
	s.store = db
	s.tasks = map[string]*task{}
	s.spools = map[string]chan struct{}{}
	s.running, s.repos = map[string]bool{}, map[string]*repoLocks{}
	s.adm = &broker.Server{By: "git", Peer: s.Peer, Deny: s.Deny, Format: func(h http.Header, d ops.Denial, _ int) []byte {
		h.Set("Content-Type", "text/plain; charset=utf-8")
		return ops.GitBody(d)
	}}
	return nil
}

// Close closes the store and every task socket.
func (s *Server) Close() error {
	s.mu.Lock()
	for id := range s.tasks {
		s.mu.Unlock()
		s.revoke(id)
		s.mu.Lock()
	}
	s.mu.Unlock()
	return s.store.Close()
}

// ctlReq is one line on svc-git.sock. Only rootd (uid 0) sends them.
type ctlReq struct {
	Call    string          `json:"call"`
	Task    string          `json:"task"`
	Agent   string          `json:"agent"`
	Chain   []string        `json:"chain"`
	Trace   string          `json:"trace"`
	Canary  string          `json:"canary"`
	Project string          `json:"project"`
	OID     string          `json:"oid"`
	Ref     string          `json:"ref"`
	URL     string          `json:"url"`
	ID      string          `json:"id"`
	Name    string          `json:"name"`
	Args    json.RawMessage `json:"args"`
	Bound   json.RawMessage `json:"bound"`
	Since   int64           `json:"since"`
	Number  int64           `json:"number"`  // gh.read: the issue or pull request
	NodeID  string          `json:"nodeId"`  // gh.read: the remotes row's node id
	N       int             `json:"n"`       // agent.retire: the removed agent's N
	Undo    bool            `json:"undo"`    // repo.import: only drop what an earlier call made
	Reach   bool            `json:"reach"`   // repo.check: also reachesTainted for oid (§5.3)
	Merge   bool            `json:"merge"`   // repo.check: also taintsMain, for a merge of oid into ref, which is main
	Base    string          `json:"base"`    // ref.log: without what this commit reaches
	From    string          `json:"from"`    // ref.files: the older commit, or none
	To      string          `json:"to"`      // ref.files: the newer one
	After   int             `json:"after"`   // ref.log, ref.files: how many entries of the list rootd has
	Limit   int             `json:"limit"`   // ref.log: how many commits it wants
	Sum     bool            `json:"sum"`     // ref.blob: the SHA-256 too, of one that is too large to send
	Cleared bool            `json:"cleared"` // no call, but what follows a ref.hold: auditd has applied the clear
}

func ok(kv ...any) map[string]any {
	m := map[string]any{"ok": true}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i].(string)] = kv[i+1]
	}
	return m
}

func bad(err error) map[string]any {
	m := map[string]any{"ok": false, "error": err.Error()}
	if much := gitdir.TooMuch(""); errors.As(err, &much) {
		m["tooMuch"] = string(much) // rootd says so to whoever wants to review the branch
	}
	return m
}

// refused is an effect GitHub or git refused: what for the task's REMOTE_REJECTED, detail for humans only. unknown is
// a write that may have taken effect (APIError.Unknown): rootd reconciles it instead of recording a failure.
func refused(err error) map[string]any {
	var ae *APIError
	if errors.As(err, &ae) {
		m := map[string]any{"ok": false, "what": ae.What, "detail": ae.Detail}
		if ae.Unknown {
			m["unknown"] = true
		}
		return m
	}
	return map[string]any{"ok": false, "what": "other", "detail": err.Error()}
}

// Control answers one line from rootd.
func (s *Server) Control(line []byte) map[string]any {
	var k ctlConn
	defer k.close()
	return s.control(context.Background(), line, &k)
}

// control is Control for one of the lines of the connection k. ctx ends with the connection.
func (s *Server) control(ctx context.Context, line []byte, k *ctlConn) map[string]any {
	var r ctlReq
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return bad(errors.New("bad request"))
	}
	if k.release != nil {
		if r.Call != "" || !r.Cleared {
			return bad(errors.New("this connection holds a branch"))
		}
		return s.cleared(ctx, k.held, true)
	}
	switch r.Call {
	case "register":
		if err := s.register(r.Task, r.Agent, r.Canary); err != nil {
			return bad(err)
		}
		return ok("socket", s.sockPath(r.Task))
	case "revoke":
		return ok("revoked", s.revoke(r.Task))
	case "list":
		s.mu.Lock()
		defer s.mu.Unlock()
		l := []string{}
		for id := range s.tasks {
			l = append(l, id)
		}
		slices.Sort(l)
		return ok("tasks", l)
	case "repo.create":
		if err := CreateRepo(s.Root, r.Agent, r.Project); err != nil {
			return bad(err)
		}
		return ok()
	case "repo.check":
		return s.check(r)
	case "agent.retire":
		moved, err := s.retire(r.Agent, r.N, k.gone)
		if err != nil {
			return bad(err)
		}
		return ok("moved", moved)
	case "repo.import":
		n, err := s.importRepo(ctx, r.Agent, r.Project, r.Undo, k.gone)
		if err != nil {
			return bad(err)
		}
		return ok("branches", n)
	case "bundle.check":
		return s.bundleCheck(ctx, r, k.gone)
	case "bundle.send":
		return s.bundleSend(ctx, r, k.c)
	case "remote.lookup":
		owner, repo, err := ParseRemoteURL(r.URL)
		if err != nil {
			return bad(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		info, err := s.GitHub.Repo(ctx, owner, repo)
		if err != nil {
			return refused(err)
		}
		return ok("nodeId", info.NodeID, "visibility", info.Visibility)
	case "remote.ref":
		return s.remoteRef(r)
	case "exec":
		return s.exec(r)
	case "reconcile":
		return s.reconcile(r)
	case "gh.read":
		return s.read(r)
	case "ref.list", "ref.open", "ref.log", "ref.files", "ref.blob":
		return s.refRead(ctx, r, &k.objects)
	case "ref.hold":
		return s.hold(ctx, r, k)
	case "ref.cleared":
		return s.cleared(context.Background(), r, false) // it holds nothing, so it goes on if rootd hangs up
	}
	return bad(errors.New("unknown call"))
}

// check answers repo.check: whether agent's repo exists, whether a branch contains oid, and ref's tip. With reach, it
// also answers reachesTainted for oid. With merge it answers taintsMain, as merge itself decides it when it runs, for the
// person who is asked to sign the merge.
func (s *Server) check(r ctlReq) map[string]any {
	if !Exists(s.Root, r.Agent, r.Project) {
		return ok("exists", false)
	}
	repo := Repo(s.Root, r.Agent, r.Project)
	out := ok("exists", true)
	if r.OID != "" {
		c, err := Contains(repo, r.OID, "refs/heads/")
		if err != nil {
			return bad(err)
		}
		out["contains"] = c
	}
	if r.Reach {
		out["reachesTainted"] = s.reachesTainted(r.Agent, r.Project, r.OID)
	}
	if r.Ref != "" {
		tip, err := Tip(repo, r.Ref)
		if err != nil {
			return bad(err)
		}
		out["tip"] = tip
		if r.Merge && out["contains"] == true {
			t, err := s.srcTainted(r.Agent, Bound{Project: r.Project, SrcOID: r.OID, DstOID: tip})
			if err != nil {
				return bad(err)
			}
			out["taintsMain"] = t
		}
	}
	return out
}

// reachesTainted is repo.check's reach (§5.3): whether a commit of oid that main doesn't reach is one a tainted push
// brought into agent's repo project, which tainted_commits records. A commit a human merged into main is the human's to
// have reviewed. Any error counts as true, so a push this can't check asks.
func (s *Server) reachesTainted(agent, project, oid string) bool {
	repo := Repo(s.Root, agent, project)
	main, err := Tip(repo, "refs/heads/main")
	var in []string
	if err == nil {
		if !ValidOID(oid) {
			err = errors.New("no oid")
		} else {
			in, err = Between(repo, oid, main)
		}
	}
	t := true
	if err == nil {
		t, err = anyTaintedCommit(s.store, RepoName(agent, project), in)
	}
	if err != nil {
		log.Printf("repo.check reach %s/%s %s: %v: counted as tainted", agent, project, oid, err)
		return true
	}
	return t
}

// RetiredName is where agent.retire moves agent n's repos, under the root: .retired/<agent>#<n>, a name no agent can
// have.
func RetiredName(agent string, n int) string { return ".retired/" + agent + "#" + strconv.Itoa(n) }

// retire answers agent.retire{agent, n} from rootd's agent.remove (§4.1 Removal): git/<agent> moves to RetiredName with
// its push_days, tainted_refs and tainted_commits rows, so a new agent of the same name starts with none of them. The
// move is synced before the rows commit: after a crash the rows still name the repos or follow them, so no repo is left
// without its taint rows, and a second call finishes the move, its sync too. What a push that still ran brought under the
// name since then goes there as well: its rows join those that are there, and its repos get a name of their own beside the
// others, #<n>.2 (#1023). moved says whether git/<agent> was there.
func (s *Server) retire(agent string, n int, gone func() bool) (moved bool, err error) {
	if !reAgent.MatchString(agent) || n < 1 || n > 999 {
		return false, errors.New("bad agent or n")
	}
	s.retireMu.Lock()
	defer s.retireMu.Unlock()
	if gone() {
		return false, errHungUp
	}
	to := RetiredName(agent, n)
	tx, err := s.store.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	run := func(query string, args ...any) {
		if err == nil {
			_, err = tx.Exec(query, args...)
		}
	}
	run(`INSERT INTO push_days SELECT day_start, ?, bytes FROM push_days WHERE agent=? ON CONFLICT DO UPDATE SET bytes=bytes+excluded.bytes`, to, agent)
	run(`DELETE FROM push_days WHERE agent=?`, agent)
	for _, t := range []string{"tainted_refs", "tainted_commits"} { // repo is RepoName: <agent>/<project>
		run(`UPDATE OR IGNORE `+t+` SET repo=?||substr(repo, ?) WHERE substr(repo, 1, ?)=?`, to, len(agent)+1, len(agent)+1, agent+"/")
		run(`DELETE FROM `+t+` WHERE substr(repo, 1, ?)=?`, len(agent)+1, agent+"/")
	}
	if err != nil {
		return false, err
	}
	src, dst := filepath.Join(s.Root, agent), filepath.Join(s.Root, to)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return false, err
	}
	err = os.Rename(src, dst)
	for i := 2; errors.Is(err, fs.ErrExist); i++ {
		dst = filepath.Join(s.Root, to+"."+strconv.Itoa(i))
		err = os.Rename(src, dst)
	}
	if err == nil {
		moved = true
		log.Printf("agent %s (n %d) retired: git/%s moved to git/.retired/%s", agent, n, agent, filepath.Base(dst))
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if err := errors.Join(syncDir(s.Root), syncDir(filepath.Dir(dst))); err != nil {
		return false, err
	}
	return moved, tx.Commit()
}

func (s *Server) sockPath(id string) string { return filepath.Join(s.TaskDir, "t", id, "git.sock") }

// register binds the task's git.sock in the dir rootd made: a real dir, this service's uid, group ag-<agent>, mode
// 2750 (§2.1). Only the agent's uid may connect.
func (s *Server) register(id, agent, c string) error {
	if !ids.Is(ids.Task, id) || !reAgent.MatchString(agent) || c != "" && !canary.Valid(c) {
		return errors.New("bad task, agent or canary")
	}
	uid, gid, err := s.AgentIDs(agent)
	if err != nil {
		return fmt.Errorf("agent %s: %v", agent, err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, dup := s.tasks[id]; dup {
		// rootd's register can come after this service's own rebind took the task (its first call starts the
		// service): the same registration again is a no-op
		if t.agent == agent && t.canary == c {
			return nil
		}
		return errors.New("task already registered")
	}
	p := s.sockPath(id)
	if err := checkDir(filepath.Dir(p), gid); err != nil {
		return err
	}
	if fi, err := os.Lstat(p); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return fmt.Errorf("%s exists and is not a socket", p)
		}
		os.Remove(p) // this service's own socket from before a restart (§2.1)
	}
	ul, err := net.Listen("unix", p)
	if err != nil {
		return err
	}
	ul.(*net.UnixListener).SetUnlinkOnClose(false) // revoke unlinks first
	if err := os.Chmod(p, 0o660); err != nil {
		ul.Close()
		os.Remove(p)
		return err
	}
	t := &task{id: id, agent: agent, canary: c, uid: uid, path: p}
	// the head caps of internal/broker's listener need its head time cap here (#316)
	t.srv = &http.Server{Handler: s.handler(t), ReadHeaderTimeout: broker.DefaultHeadTimeout, ReadTimeout: readTimeout,
		MaxHeaderBytes: broker.DefaultHeadBytes, ErrorLog: log.New(io.Discard, "", 0)}
	t.srv.SetKeepAlivesEnabled(false) // the listener checks each connection's first head; the forwarder dials per request
	s.tasks[id] = t
	go broker.Serve(t.srv, s.adm.Listen(ul, id, agent, uid), id)
	log.Printf("task %s (agent %s) registered: %s", id, agent, p)
	return nil
}

// checkDir is §2.1's check of a per-task dir rootd made.
func checkDir(dir string, gid uint32) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || st.Uid != uint32(os.Getuid()) || st.Gid != gid ||
		fi.Mode()&(os.ModePerm|os.ModeSetgid|os.ModeSetuid|os.ModeSticky) != os.ModeSetgid|0o750 {
		return fmt.Errorf("%s: want a dir owned by this service, group of the agent, mode 2750", dir)
	}
	return nil
}

// revoke unlinks the task's socket, then closes it and every connection it accepted (§2.1).
func (s *Server) revoke(id string) bool {
	s.mu.Lock()
	t := s.tasks[id]
	delete(s.tasks, id)
	s.mu.Unlock()
	if t == nil {
		return false
	}
	os.Remove(t.path)
	t.srv.Close()
	if s.Revoked != nil {
		s.Revoked(id)
	}
	log.Printf("task %s revoked", id)
	return true
}

func (s *Server) live(t *task) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tasks[t.id] == t
}

// ServeControl serves svc-git.sock: one JSON line per call, uid 0 only (§2.1). An accept short of a descriptor or
// kernel memory is retried; any other failure returns, and ends agentbox-git.
func (s *Server) ServeControl(l net.Listener) error {
	idle, holdTime := cmp.Or(s.ctlIdle, 10*time.Minute), cmp.Or(s.holdTime, 2*time.Minute)
	for {
		c, err := broker.AcceptRetry(l, "svc-git.sock")
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			if u, err := s.Peer(c); err != nil || u != 0 {
				log.Printf("svc-git.sock: refused a peer that is not root")
				return
			}
			k := ctlConn{c: c}
			defer k.close()
			c.SetReadDeadline(time.Now().Add(idle))
			ctx, lines, hangUp := ctlLines(c)
			defer hangUp()
			for line := range lines {
				held := k.release != nil
				if !held {
					c.SetReadDeadline(time.Time{}) // a call may take longer
				}
				b := replyLine(s.control(ctx, line, &k))
				c.SetWriteDeadline(time.Now().Add(30 * time.Second))
				if _, err := c.Write(b); err != nil {
					return
				}
				switch {
				case held: // holdTime goes on
				case k.release != nil:
					c.SetReadDeadline(time.Now().Add(holdTime))
				default:
					c.SetReadDeadline(time.Now().Add(idle))
				}
			}
		}()
	}
}

// ctlLines gives the lines that come on c. It reads ahead, so ctx ends soon after the client hangs up, in the middle of a call too. A call
// that has to know it at once asks ctlConn.gone.
func ctlLines(c net.Conn) (ctx context.Context, lines <-chan []byte, hangUp func()) {
	ctx, hangUp = context.WithCancel(context.Background())
	in := make(chan []byte)
	go func() {
		defer close(in)
		defer hangUp()
		br := bufio.NewReaderSize(c, 64<<10)
		for {
			line, err := br.ReadBytes('\n')
			if len(line) > 1<<20 {
				return
			}
			if len(bytes.TrimSpace(line)) > 0 {
				select {
				case in <- line:
				case <-ctx.Done():
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return ctx, in, hangUp
}

// replyLine is v as one svc-git.sock reply line: JSON with no HTML escaping. json.Marshal writes each <, > and & as
// 6 bytes, so GitHub text in a read's projection, which counts these bytes, could pass the 1 MiB rootd reads (#288).
func replyLine(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(v) // Encode ends the line with '\n'
	return b.Bytes()
}

// Rebind registers every live task rootd lists (task.list_live, §2.1) after a restart, with its canary.
func (s *Server) Rebind() error {
	rep, err := s.Rootd.Call(map[string]any{"op": "task.list_live"}, 10*time.Second)
	if err != nil {
		return err
	}
	l, _ := rep["tasks"].([]any)
	for _, x := range l {
		m, _ := x.(map[string]any)
		id, _ := m["task"].(string)
		agent, _ := m["agent"].(string)
		c, _ := m["canary"].(string)
		if err := s.register(id, agent, c); err != nil {
			log.Printf("task %s: rebind: %v", id, err)
		}
	}
	return nil
}

// deny records d, a refusal of t's request, as a DENY and logs it. It returns d as its reply carries it: under the id of
// the record that a repeat in its minute shares (§9). detail is for humans only.
func (s *Server) deny(d ops.Denial, t *task, detail string) ops.Denial {
	if s.Deny != nil {
		d.ID = s.Deny(d.Record(t.id, t.agent, detail))
	}
	log.Printf("DENY by=git task=%s code=%s what=%s id=%s", t.id, d.Code, d.What, d.ID)
	return d
}

// hookDenials serves hook.sock, the socket of one push of t's, until l closes. The push hook, a process of its own, sends
// it the refusal it made and prints that refusal under the id it gets back (§9, #863). One the service can't take the
// hook records itself.
func (s *Server) hookDenials(l net.Listener, t *task) {
	for {
		c, err := broker.AcceptRetry(l, "hook.sock")
		if err != nil {
			return // the push ended
		}
		if err := s.hookDenial(c, t); err != nil {
			log.Printf("task %s: hook.sock: %v", t.id, err)
		}
		c.Close()
	}
}

// hookDenial answers one line {denial, detail} with {id}. Only this service's own uid may connect, and the record names
// t and its agent, whatever the line holds.
func (s *Server) hookDenial(c net.Conn, t *task) error {
	if u, err := s.Peer(c); err != nil || u != uint32(os.Getuid()) {
		return errors.New("refused a peer that is not this service")
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 8<<10)).ReadBytes('\n')
	if err != nil {
		return err
	}
	var m struct {
		Denial json.RawMessage `json:"denial"`
		Detail string          `json:"detail"`
	}
	if err := json.Unmarshal(line, &m); err != nil {
		return err
	}
	d, err := ops.ParseDenial(m.Denial)
	if err != nil || d.By != "git" {
		return fmt.Errorf("not a denial of git's: %v", err)
	}
	_, err = c.Write(replyLine(map[string]any{"id": s.deny(d, t, m.Detail).ID}))
	return err
}

// writeDenial writes a smart-HTTP refusal (§5.6 Surfaces): text/plain, msg then the denial JSON, 404 for
// NOT_FOUND_OR_NOT_OWNED, else the code's status.
func writeDenial(w http.ResponseWriter, d ops.Denial) {
	c, _ := ops.LookupCode(d.Code)
	writeStatus(w, d, ops.HTTPStatus(c))
}

func writeStatus(w http.ResponseWriter, d ops.Denial, status int) {
	body := ops.GitBody(d)
	h := w.Header()
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set(ops.DenialHeaderName, ops.DenialHeader(d))
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

// readTimedOut is a request body that fell below broker.Paced's pace: CAP_REACHED{read_timeout}, as keys answers it.
func (s *Server) readTimedOut(w http.ResponseWriter, t *task) {
	d, st := broker.Cap("git", "read_timeout", 0)
	writeStatus(w, s.deny(d, t, ""), st)
}

// spoolSlot waits for one of agent's AgentSpools; release gives it back. ok is false when the client went away.
func (s *Server) spoolSlot(ctx context.Context, agent string) (release func(), ok bool) {
	s.mu.Lock()
	c := s.spools[agent]
	if c == nil {
		c = make(chan struct{}, AgentSpools)
		s.spools[agent] = c // one per agent on the box, kept: agents are few
	}
	s.mu.Unlock()
	select {
	case c <- struct{}{}:
		return func() { <-c }, true
	case <-ctx.Done():
		return nil, false
	}
}

// rePath is the smart-HTTP surface: info/refs for one of the two services, and their POSTs. Nothing of the dumb
// protocol is served.
var rePath = regexp.MustCompile(`^/([a-z0-9][a-z0-9_-]{0,63})(?:\.git)?/(info/refs|git-upload-pack|git-receive-pack)$`)

// handler is one task's smart HTTP (§6.3): git http-backend over the agent's own repos only, REMOTE_USER the agent.
// A path that names no repo of the agent's (missing, another agent's, or not a smart-HTTP path) is one miss: 404
// NOT_FOUND_OR_NOT_OWNED at receipt + 200 ms.
func (s *Server) handler(t *task) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receipt := time.Now()
		if !s.live(t) {
			writeDenial(w, s.deny(ops.Deny(ops.TaskEnded, "", ops.Slots{By: "git"}), t, ""))
			return
		}
		m := rePath.FindStringSubmatch(r.URL.Path)
		// one variable for the name Exists checks and every path below is made of, so CodeQL's go/path-injection sees the check
		var project string
		if m != nil {
			project = m[1]
		}
		svc := r.URL.Query().Get("service")
		okReq := m != nil && Exists(s.Root, t.agent, project) && (m[2] == "info/refs" && r.Method == http.MethodGet &&
			(svc == "git-upload-pack" || svc == "git-receive-pack") || m[2] != "info/refs" && r.Method == http.MethodPost)
		if !okReq {
			d := s.deny(ops.Deny(ops.NotFoundOrNotOwned, "", ops.Slots{Op: "repo.push", By: "git"}), t, "")
			alarm.Sleep(time.Until(receipt.Add(notFoundDelay))) // on time through a GC cycle too (#659)
			writeDenial(w, d)
			return
		}
		env := Env("GIT_PROJECT_ROOT="+filepath.Join(s.Root, t.agent), "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER="+t.agent)
		kv := [][2]string{
			{"core.hooksPath", s.Hooks},
			{"receive.maxInputSize", strconv.FormatInt(s.MaxPush, 10)},
			// a push stays the pack it came as: unpacked, a delta pack takes each object in full before the hook sizes it
			{"receive.unpackLimit", "1"},
			{"receive.fsckObjects", "true"},
			{"uploadpack.allowAnySHA1InWant", "false"},
			{"uploadpack.allowReachableSHA1InWant", "false"},
			{"uploadpack.allowTipSHA1InWant", "false"},
			{"uploadpack.allowRefInWant", "false"},
		}
		env = append(env, configEnv(append(kv, gitConfig...))...)
		// http-backend speaks the protocol that Git-Protocol names: net/http/cgi maps a Git_Protocol header to
		// HTTP_GIT_PROTOCOL as well, and the last value set wins
		proto := strings.Join(r.Header.Values("Git-Protocol"), ", ")
		env = append(env, "HTTP_GIT_PROTOCOL="+proto)
		// a push's body reaches http-backend whole, from the spool, decoded here and within the cap: http-backend never
		// inflates one, whatever header CGI would map to HTTP_CONTENT_ENCODING, and it never sees one end early, which
		// leaves it waiting for the rest without end, spinning (#438)
		push, limit := m[2] == "git-receive-pack", s.MaxPush+spoolSlack
		enc := strings.Join(r.Header.Values("Content-Encoding"), ", ")
		gz := push && (enc == "gzip" || enc == "x-gzip")
		if push {
			env = append(env, "HTTP_CONTENT_ENCODING=")
		}
		spooled := r.Method == http.MethodPost && (push || r.ContentLength < 0 || len(r.TransferEncoding) > 0)
		if spooled {
			release, ok := s.spoolSlot(r.Context(), t.agent)
			if !ok {
				return
			}
			defer release()
		}
		if r.Method == http.MethodPost {
			// every body at broker's pace, so a sender that trickles holds no spool file, memory or CGI for long (#316);
			// from the time it may flow, after the wait for a spool slot, which is not the sender's
			r.Body = struct {
				io.Reader
				io.Closer
			}{broker.Paced(w, r), r.Body}
		}
		var refs []string // the refs a push's update lines name
		if spooled {
			done, rs, over, err := s.spool(r, limit, gz, push)
			refs = rs
			var hc *headCap
			if errors.As(err, &hc) {
				d := ops.Deny(ops.CapReached, hc.what, ops.Slots{Op: "repo.push", By: "git", Limit: &hc.limit})
				writeStatus(w, s.deny(d, t, hc.detail), ops.Status(d))
				return
			}
			if errors.Is(err, os.ErrDeadlineExceeded) {
				s.readTimedOut(w, t)
				return
			}
			if errors.Is(err, errPushCert) {
				http.Error(w, "agentbox-git: "+err.Error(), http.StatusBadRequest)
				return
			}
			if err != nil {
				http.Error(w, "agentbox-git: the request body could not be read", http.StatusInternalServerError)
				return
			}
			defer done()
			// a plain push over the limit goes on cut to its first limit+1 bytes. More than MaxPush of them are pack,
			// as readHead passed its head, which is at most spoolSlack, so receive.maxInputSize refuses it with git's
			// own message (#304). Any other body over the limit is refused here
			if over && (gz || !push) {
				what := "body_bytes"
				if gz {
					what = "decoded_bytes"
				}
				d, st := broker.Cap("git", what, limit)
				writeStatus(w, s.deny(d, t, ""), st)
				return
			}
		}
		auditDown := func(err error) ops.Denial {
			return s.deny(ops.Deny(ops.AuditUnavailable, "", ops.Slots{By: "git"}), t, "read taint: "+err.Error())
		}
		// info/refs lists every ref, name and tip: a push's, and a v0 or v1 fetch's. Protocol v2's is its capability list
		// only, and its refs come in an ls-refs POST
		seen := map[string]bool{}
		reply := judged{w: w, lines: true, judge: func(part []byte, last bool) error { return s.readListed(t, project, part, last, seen) }}
		release := func() {}
		switch {
		case m[2] == "git-receive-pack":
			// after its body has come, so the clear of a branch never waits for a task that sends slowly
			var err error
			if release, err = s.locks(Repo(s.Root, t.agent, project)).take(r.Context(), false); err != nil {
				return // the task hung up
			}
			defer release()
			s.clearStale(Repo(s.Root, t.agent, project))
			dir, err := os.MkdirTemp("", "agentbox-push-")
			if err != nil {
				http.Error(w, "agentbox-git: no temp dir", http.StatusInternalServerError)
				return
			}
			defer os.RemoveAll(dir)
			b, err := budgets.Read(s.Budgets)
			if err != nil {
				log.Printf("task %s: push: %v", t.id, err)
				http.Error(w, "agentbox-git: the push budget can't be read", http.StatusInternalServerError)
				return
			}
			sock := filepath.Join(dir, "hook.sock") // in the push's own 0700 dir: no other user reaches it
			l, err := net.Listen("unix", sock)
			if err != nil {
				log.Printf("task %s: push: %v", t.id, err)
				http.Error(w, "agentbox-git: no hook socket", http.StatusInternalServerError)
				return
			}
			defer l.Close()
			go s.hookDenials(l, t)
			req, _ := json.Marshal(HookRequest{Task: t.id, Agent: t.agent, Project: project, Canary: t.canary, DayCap: b.Get(DayCapKey),
				Store: s.Root, Resolve: s.Rootd.Sock, Deny: sock, Audit: s.Audit.Sock})
			p := filepath.Join(dir, "push.json")
			if err := os.WriteFile(p, req, 0o600); err != nil {
				http.Error(w, "agentbox-git: no push request", http.StatusInternalServerError)
				return
			}
			env = append(env, HookEnv+"="+p)
		case m[2] == "git-upload-pack":
			var err error
			reply.judge, reply.lines, err = s.readTaint(t, project, r)
			if errors.Is(err, os.ErrDeadlineExceeded) {
				s.readTimedOut(w, t)
				return
			}
			if err != nil {
				http.Error(w, "agentbox-git: the request body could not be read", http.StatusInternalServerError)
				return
			}
		}
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/" + project + ".git/" + m[2] // the name http-backend finds under GIT_PROJECT_ROOT
		// and only the query checked above: http-backend reads a repeated service= as its last value, net/url as its
		// first, so a raw query could run receive-pack's listing for a request that asks for upload-pack's (#526)
		r2.URL.RawQuery = ""
		if m[2] == "info/refs" {
			r2.URL.RawQuery = "service=" + svc
		}
		backend := &cgi.Handler{Path: s.Backend, Root: "/", Dir: s.Root, Env: env, Logger: log.New(io.Discard, "", 0)}
		if !push {
			backend.ServeHTTP(&reply, r2)
			if reply.err == nil && (!reply.out || reply.body.Len() > 0) {
				reply.send(reply.body.Len(), true)
			}
			if reply.err != nil { // no read taint, so nothing more goes out
				d := auditDown(reply.err)
				if reply.out {
					panic(http.ErrAbortHandler) // a listing cut short must not look like a whole one
				}
				writeDenial(w, d)
			}
			return
		}
		// git syncs each pushed ref's lock file, not its rename into place: the report waits for the push's dirs (#433)
		var h held
		backend.ServeHTTP(&h, r2)
		if err := s.syncPush(Repo(s.Root, t.agent, project), t.agent, refs); err != nil {
			log.Printf("task %s: push to %s: %v", t.id, project, err)
			http.Error(w, "agentbox-git: the push did not reach the disk", http.StatusInternalServerError)
			return
		}
		release() // the task may take its time to read the reply
		maps.Copy(w.Header(), h.header)
		w.Header().Set("Content-Length", strconv.Itoa(h.body.Len()))
		w.WriteHeader(cmp.Or(h.code, http.StatusOK))
		w.Write(h.body.Bytes())
	})
}

// clearStale removes what a git left in repo when a SIGKILL or a power cut ended it, once, before the first push, merge or import
// into repo since the service started: its lock files (#829), and what it was writing below objects/, which no git reads.
// That can be all that a push brought, or a new pack of the whole repo. To git a lock is held as long as its file is there:
// with a stale objects/maintenance.lock every later maintenance of the repo skips, and says nothing, so each push adds a
// pack that none removes; with a stale lock of a ref, every push to it fails. packed-refs.new counts as one: git writes the
// next packed-refs there, never over a file that is there, so with a stale one every push that deletes a packed ref fails.
// Each such file here is stale: only this service's pushes, merges and imports write in a repo, systemd ends every process of the
// service's last run, a detached maintenance too, before it starts this one, and none of the three goes on in this run
// before this has.
// shortcut: a git that is killed alone, while the service runs on, leaves them until the next start. The OOM killer
// leaves none: systemd stops the service whose process it took, and starts it again.
func (s *Server) clearStale(repo string) {
	s.locks(repo).stale.Do(func() {
		filepath.WalkDir(repo, func(p string, e fs.DirEntry, err error) error {
			// git gives no other file the suffix .lock, and takes no ref with it in its name. Below objects/ only what it
			// hasn't finished yet starts with tmp_ or .tmp-
			if err == nil && (e.Type().IsRegular() && (strings.HasSuffix(p, ".lock") || p == filepath.Join(repo, "packed-refs.new")) ||
				strings.HasPrefix(p, filepath.Join(repo, "objects")+"/") && (strings.HasPrefix(e.Name(), "tmp_") || strings.HasPrefix(e.Name(), ".tmp-"))) {
				if err = os.RemoveAll(p); err == nil {
					log.Printf("removed %s: the git that wrote it was killed", p)
					if e.IsDir() {
						return filepath.SkipDir
					}
				}
			}
			if err != nil {
				log.Printf("a killed git's files: %v", err)
			}
			return nil
		})
	})
}

// held is receive-pack's reply, as net/http/cgi writes it, kept until the push is on disk (#433).
type held struct {
	header http.Header
	code   int
	body   bytes.Buffer
}

func (h *held) Header() http.Header {
	if h.header == nil {
		h.header = http.Header{}
	}
	return h.header
}

func (h *held) WriteHeader(code int) {
	if h.code == 0 {
		h.code = code
	}
}

func (h *held) Write(b []byte) (int, error) {
	h.WriteHeader(http.StatusOK)
	return h.body.Write(b)
}

// listPart is how much of a ref listing goes out at a time, at least.
const listPart = 64 << 10

// judged is git's reply to a read, as net/http/cgi writes it, held back until judge has applied read taint for it. That
// comes after git has read, not before, as a push may bring something tainted in between. git has found all that a fetch
// wants before it sends the first byte, so its objects wait for one judgement only. A listing (lines) goes out in parts of
// whole lines, each with its own: git still reads refs while it sends them.
type judged struct {
	held
	w     http.ResponseWriter
	judge func(part []byte, last bool) error
	lines bool
	out   bool  // the status and the headers went out
	err   error // judge's
}

func (j *judged) Write(b []byte) (int, error) {
	if j.out && !j.lines {
		return j.w.Write(b)
	}
	j.held.Write(b)
	n := j.body.Len()
	if j.lines {
		if n = bytes.LastIndexByte(j.body.Bytes(), '\n') + 1; n < listPart {
			if j.body.Len() < 2*listPart {
				return len(b), nil
			}
			n = j.body.Len() // git's lines have at most 65,520 bytes, so these are objects
		}
	}
	return len(b), j.send(n, false)
}

// send passes on the first n bytes of what is held, once judge has seen them. last is whether they end the reply.
func (j *judged) send(n int, last bool) error {
	if j.err = j.judge(j.body.Bytes()[:n], last); j.err != nil {
		return j.err
	}
	if !j.out {
		maps.Copy(j.w.Header(), j.header)
		j.w.WriteHeader(cmp.Or(j.code, http.StatusOK))
		j.out = true
	}
	_, err := j.w.Write(j.body.Next(n))
	return err
}

// syncPush syncs what a push changed in repo before receive-pack's report goes out (#433): git syncs each pack and ref
// file it writes, not the renames that put them in place. So the packs' dir, then the dir of each ref in agent's
// namespace that the push names and each dir above it, and the repo, for packed-refs. A dir git removed, the empty
// parent of a deleted ref, is no error: its parent's sync covers it.
func (s *Server) syncPush(repo, agent string, refs []string) error {
	dirs := map[string]bool{}
	for _, ref := range refs {
		if !InNamespace(agent, ref) {
			continue // the hook refused it: git updated no ref
		}
		for d := filepath.Dir(filepath.Join(repo, ref)); d != repo; d = filepath.Dir(d) {
			dirs[d] = true
		}
	}
	order := slices.SortedFunc(maps.Keys(dirs), func(a, b string) int { // a dir before the dirs above it
		return cmp.Or(strings.Count(b, string(filepath.Separator))-strings.Count(a, string(filepath.Separator)), strings.Compare(a, b))
	})
	for _, d := range append(append([]string{filepath.Join(repo, "objects", "pack")}, order...), repo) {
		if err := syncDir(d); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("sync %s: %w", d, err)
		}
	}
	return nil
}

// maxHeadBytes caps a push's head, what receive-pack reads into memory before the pack and the hook (#439): room for
// maxRefUpdates of the longest update lines the hook takes, each a pkt-line of 385 bytes (two sha256 ids and a ref of
// 250 bytes, refs/heads/agent/ with a 32-byte agent name, a slash and a 200-byte branch name), and one pkt-line more
// for the first line's capabilities and any shallow lines.
const maxHeadBytes = maxRefUpdates*(4+64+1+64+1+250+1) + 65520

// spoolSlack is what a push request holds beyond its pack: its head, which readHead caps at maxHeadBytes.
const spoolSlack = maxHeadBytes

// spool makes a request body plain: net/http/cgi refuses a chunked body, and git sends one for every POST over
// http.postBuffer. The body goes to a file in git/.spool, so it counts against git/'s quota, gzip-decoded first if gz,
// and r gets it with its length. The file holds at most limit+1 bytes. over is true when the body had more, or when
// its gzip decode reached broker.Gunzip's bound on deflate blocks (#506): then the rest is read and dropped at the
// body's pace, so the client has sent all of it before any reply, and its write can't fail before it reads the reply.
// A push's head is read as it spools (readHead): one over its caps is a *headCap, with the rest of the body read and
// dropped too, and refs are the refs its update lines name. done removes the file.
func (s *Server) spool(r *http.Request, limit int64, gz, push bool) (done func(), refs []string, over bool, err error) {
	dir := filepath.Join(s.Root, ".spool")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, false, err
	}
	f, err := os.CreateTemp(dir, "body-")
	if err != nil {
		return nil, nil, false, err
	}
	done = func() { f.Close(); os.Remove(f.Name()) }
	var src io.Reader = r.Body
	if gz {
		zr, err := broker.Gunzip(r.Body) // one member, as http-backend inflates it
		if err != nil {
			done()
			return nil, nil, false, err
		}
		src = zr
	}
	src = io.LimitReader(src, limit+1)
	if push {
		// the head reaches the file through the tee as readHead reads it, read-ahead included; the rest follows it
		var hc *headCap
		if refs, err = readHead(io.TeeReader(src, f)); errors.As(err, &hc) {
			if _, derr := io.Copy(io.Discard, r.Body); derr != nil {
				err = derr
			}
		}
	}
	if err == nil {
		_, err = io.Copy(f, src)
	}
	var n int64
	if err == nil {
		n, err = f.Seek(0, io.SeekCurrent)
	}
	if err == nil && n > limit || errors.Is(err, broker.ErrInflate) {
		over = true
		_, err = io.Copy(io.Discard, r.Body)
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		done()
		return nil, nil, false, err
	}
	r.Body, r.ContentLength, r.TransferEncoding = f, n, nil
	r.Header.Del("Transfer-Encoding")
	return done, refs, over, nil
}

// headCap is a push refused for its head (#439): what is the cap, ref_updates or ref_update_bytes, and limit its value.
type headCap struct {
	what   string
	limit  int64
	detail string
}

func (c *headCap) Error() string { return c.detail }

// errPushCert is a push with a certificate. Git writes the certificate into the repo before the hook runs, so its text
// would stay there whatever the hook says. No git client sends one here: the service never advertises push-cert.
var errPushCert = errors.New("signed pushes are not taken here")

// readHead reads a push body's head from r: its pkt-lines up to the first flush, delim or response-end packet, all of
// which receive-pack reads into memory before the pack, and before the hook can count them (#439). It returns the ref
// each update line names, and a *headCap once more than maxRefUpdates update lines, or more than maxHeadBytes bytes,
// came. A shallow line is no update line. A certificate is errPushCert. A line git can't frame, or a body that ends,
// ends the head with no error: git refuses that push, having read no more of it.
func readHead(r io.Reader) ([]string, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	buf := make([]byte, 0xffff)
	var refs []string
	var n int64
	lines := 0
	for {
		if _, err := io.ReadFull(br, buf[:4]); err != nil {
			return refs, ended(err)
		}
		l, err := strconv.ParseUint(string(buf[:4]), 16, 16)
		if err != nil || l == 3 {
			return refs, nil
		}
		n += 4
		if l < 4 { // flush, delim or response-end: the pack, or the end, comes next
			return refs, nil
		}
		line := buf[:l-4]
		if _, err := io.ReadFull(br, line); err != nil {
			return refs, ended(err)
		}
		n += int64(len(line))
		if !(len(line) > 8 && string(line[:8]) == "shallow ") {
			lines++
			cmd, _, _ := strings.Cut(strings.TrimSuffix(string(line), "\n"), "\x00") // the first line's capabilities follow a NUL
			if cmd == "push-cert" {
				return nil, errPushCert
			}
			if f := strings.SplitN(cmd, " ", 3); len(f) == 3 && ValidOID(f[0]) && ValidOID(f[1]) {
				refs = append(refs, f[2])
			}
		}
		switch {
		case lines > maxRefUpdates:
			return nil, &headCap{"ref_updates", maxRefUpdates, fmt.Sprintf("a push of more than %d ref updates", maxRefUpdates)}
		case n > maxHeadBytes:
			return nil, &headCap{"ref_update_bytes", maxHeadBytes, fmt.Sprintf("%d ref update lines in more than %d bytes", lines, maxHeadBytes)}
		}
	}
}

// ended is nil for a body that ended, and any other read error as it is.
func ended(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return err
}

// readTaint reads a fetch's request and gives what applies read taint to git's reply before it goes out (judged): lines says
// that it can be a ref listing, protocol v2's ls-refs. A request that doesn't parse, or is too long, may ask for anything.
func (s *Server) readTaint(t *task, project string, r *http.Request) (judge func(part []byte, last bool) error, lines bool, err error) {
	buf, err := io.ReadAll(io.LimitReader(r.Body, maxWantBody+1))
	if err != nil {
		return nil, false, err
	}
	r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), r.Body))
	q, ok := parseUpload(buf, r.Header.Get("Content-Encoding"))
	if !ok || len(buf) > maxWantBody {
		q, ok = upload{lsRefs: true}, false
	}
	objects := !ok || len(q.wants) > 0 // and not yet judged
	seen := map[string]bool{}
	return func(part []byte, last bool) error {
		if objects {
			if err := s.readWants(r.Context(), t, project, q.wants); err != nil {
				return err
			}
			objects = false
		}
		if q.lsRefs {
			return s.readListed(t, project, part, last, seen)
		}
		return nil
	}, q.lsRefs, nil
}

// readWants applies read taint before the first byte of a fetch's objects (§6.3, §9). A fetch may deliver objects of a
// tainted ref, so auditd gets a READ_INTENT for each such ref and ACKs it first: a fetch whose wants are all tips of clean
// refs needs none, and one whose wants are all tips of live refs needs one for each live tainted ref (F3.14). Protocol v2
// serves any object the repo holds, a deleted ref's too, so any other fetch needs one for each ref a tainted push ever
// moved. A clean push can point a ref at any commit the repo holds, a tainted push's too (#450), so a clean ref's tip
// counts as clean only if it reaches none of those commits (cleanReach). A person may have cleared each of those refs
// and not have seen such a commit: a force push took it off the branch before, or the branch moved to it later. Then the
// commit itself taints the task (#959). Without wants it may be anything that the repo holds. git has found the wants by
// now, and a tainted push is on both lists before git can find what it brought.
func (s *Server) readWants(ctx context.Context, t *task, project string, wants []string) error {
	name := RepoName(t.agent, project)
	tainted, err := taintedRefs(s.store, name)
	if err != nil {
		return err
	}
	some, err := unreviewedCommit(s.store, name)
	if err != nil || len(tainted) == 0 && some == "" {
		return err
	}
	refs, main := tainted, ""
	if wants != nil {
		tips, err := Tips(Repo(s.Root, t.agent, project))
		if err != nil {
			return err
		}
		main = tips["refs/heads/main"]
		live, clean := map[string]bool{}, map[string]bool{}
		for ref, oid := range tips {
			live[oid] = true
			if !slices.Contains(tainted, ref) {
				clean[oid] = true
			}
		}
		allClean, allLive := true, true
		var cleanWants []string
		seen := map[string]bool{} // a body may want one tip many times
		for _, w := range wants {
			allClean, allLive = allClean && clean[w], allLive && live[w]
			if clean[w] && !seen[w] {
				seen[w] = true
				cleanWants = append(cleanWants, w)
			}
		}
		if allLive {
			reach, err := s.cleanReach(t.agent, project, cleanWants, tips, tainted)
			switch {
			case err != nil:
				return err
			case allClean && reach == reachNone:
				return nil
			case allClean && reach == reachMain:
				_, err := s.readIntent(t, project, "refs/heads/main")
				return err
			case reach != reachUncovered:
				refs = slices.DeleteFunc(slices.Clone(tainted), func(ref string) bool { return tips[ref] == "" })
			}
		}
	}
	told := false
	for _, ref := range refs {
		is, err := s.readIntent(t, project, ref)
		if err != nil {
			return err
		}
		told = told || is
	}
	if told {
		return nil
	}
	oid, err := s.unreviewed(ctx, t.agent, project, wants, main, some)
	if err != nil || oid == "" {
		return err
	}
	return s.Audit.Send(map[string]any{"type": "TAINT", "subject": "task:" + t.id, "source": "git:" + name + ":" + oid})
}

// unreviewed is a commit that wants reach, and that main doesn't, of those that a tainted push brought and that nobody has
// reviewed: "" for none. main's own taint covers what main reaches. A tree or a blob may be of any of them, so it gives some.
func (s *Server) unreviewed(ctx context.Context, agent, project string, wants []string, main, some string) (string, error) {
	if some == "" || wants == nil {
		return some, nil
	}
	repo := Repo(s.Root, agent, project)
	from, other, err := peel(ctx, repo, wants)
	if err != nil || other {
		return some, err
	}
	var not []string
	if main != "" {
		not = []string{main}
	}
	if len(from) == 0 {
		return "", nil
	}
	return s.reachesTaintedCommit(repo, RepoName(agent, project), from, not)
}

// What a fetch's clean wants reach of the commits tainted pushes brought in (cleanReach).
const (
	reachNone      = iota // none
	reachMain             // only ones main reaches, which main's taint covers
	reachLive             // ones that live tainted refs reach
	reachUncovered        // one no live tainted ref reaches: its ref was deleted, or never held it
)

// cleanReach is what wants, tips of clean refs, reach of the commits tainted pushes brought into agent's repo project
// (#450). A clean push can point a ref at any commit the repo holds, so a clean ref's tip may reach one. main reaches
// such a commit only through a merge that tainted it (§6.3 Merge taint): its taint covers what it reaches, so a clean
// branch on a main whose taint a human cleared reads clean, and one on a tainted main gets main's read taint.
func (s *Server) cleanReach(agent, project string, wants []string, tips map[string]string, tainted []string) (int, error) {
	if len(wants) == 0 {
		return reachNone, nil
	}
	repo, name := Repo(s.Root, agent, project), RepoName(agent, project)
	var not, covered []string // main's tip; and the tips of every live tainted ref
	if main, ok := tips["refs/heads/main"]; ok {
		not = []string{main}
	}
	for _, ref := range tainted {
		if oid, ok := tips[ref]; ok {
			covered = append(covered, oid)
		}
	}
	if hit, err := s.reachesTaintedCommit(repo, name, wants, not); err != nil || hit == "" {
		if err != nil || !slices.Contains(tainted, "refs/heads/main") {
			return reachNone, err // a main no tainted merge moved holds none of those commits
		}
		if hit, err := s.reachesTaintedCommit(repo, name, wants, nil); err != nil || hit == "" {
			return reachNone, err
		}
		return reachMain, nil
	}
	if hit, err := s.reachesTaintedCommit(repo, name, wants, append(not, covered...)); err != nil || hit != "" {
		return reachUncovered, err
	}
	return reachLive, nil
}

// reachesTaintedCommit gives a commit reachable from from, and from none of not, that a tainted push brought into the repo
// name, "" for none: git rev-list's walk, checked a batch at a time as it goes, and stopped at the first.
func (s *Server) reachesTaintedCommit(repo, name string, from, not []string) (string, error) {
	var in strings.Builder
	for _, o := range from {
		in.WriteString(o + "\n")
	}
	for _, o := range not {
		in.WriteString("^" + o + "\n")
	}
	var stderr strings.Builder
	c := exec.Command("git", "-C", repo, "rev-list", "--stdin")
	c.Env, c.Stdin, c.Stderr = Env(configEnv(gitConfig)...), strings.NewReader(in.String()), &stderr
	out, err := c.StdoutPipe()
	if err != nil {
		return "", err
	}
	if err := c.Start(); err != nil {
		return "", err
	}
	sc := bufio.NewScanner(out)
	var batch []string
	hit := ""
	for err == nil && hit == "" {
		more := sc.Scan()
		if more {
			if batch = append(batch, sc.Text()); len(batch) < 512 {
				continue
			}
		}
		if len(batch) > 0 {
			var tainted map[string]bool
			tainted, err = taintedOf(s.store, name, batch)
			for _, o := range batch {
				if hit == "" && tainted[o] {
					hit = o
				}
			}
			batch = batch[:0]
		}
		if !more {
			break
		}
	}
	if hit != "" || err != nil {
		c.Process.Kill() // the rest of the walk is not needed
	}
	io.Copy(io.Discard, out)
	werr := c.Wait()
	switch {
	case err != nil:
		return "", err
	case hit != "":
		return hit, nil
	case sc.Err() != nil:
		return "", sc.Err()
	case werr != nil:
		return "", fmt.Errorf("rev-list: %v: %s", werr, strings.TrimSpace(stderr.String()))
	}
	return "", nil
}

// readListed applies read taint before part of a ref listing goes out (§6.3): its ref names and tips are the output of
// whoever pushed them, so each tainted ref in it gets a READ_INTENT first. It goes by the names that git sends, not by the
// refs that are there now: one may have come since the request, and gone again. HEAD is main's symref. last is whether the
// part ends the reply. seen holds the refs that an earlier part named: one READ_INTENT for each is enough.
func (s *Server) readListed(t *task, project string, part []byte, last bool, seen map[string]bool) error {
	var names []string
	for l := range bytes.Lines(part) { // the length, a tip, a space and its ref, then a space or a NUL and more
		_, name, _ := strings.Cut(string(l), " ")
		if i := strings.IndexAny(name, " \x00\n"); i >= 0 {
			name = name[:i]
		}
		if name == "HEAD" {
			name = "refs/heads/main"
		}
		if strings.HasPrefix(name, "refs/heads/") { // no push or merge updates any other ref
			names = append(names, name)
		}
		if last && name != "" && !bytes.HasSuffix(l, []byte("\n")) { // git was killed in this line, so its name may be cut short
			all, err := taintedRefs(s.store, RepoName(t.agent, project))
			if err != nil {
				return err
			}
			for _, ref := range all {
				if strings.HasPrefix(ref, name) {
					names = append(names, ref)
				}
			}
		}
	}
	if len(names) == 0 {
		return nil
	}
	tainted, err := taintedIn(s.store, RepoName(t.agent, project), names)
	for _, ref := range tainted {
		if seen[ref] {
			continue
		}
		if _, err := s.readIntent(t, project, ref); err != nil {
			return err
		}
		seen[ref] = true
	}
	return err
}

// readIntent has auditd raise the task by ref's taint (READ_INTENT), and returns once it ACKs. tainted says that ref is tainted, so
// the task is too now.
func (s *Server) readIntent(t *task, project, ref string) (tainted bool, err error) {
	rep, err := s.Audit.Ask(map[string]any{"type": "READ_INTENT", "reader": "task:" + t.id, "source": RefSubject(t.agent, project, ref)})
	return rep.Tainted, err
}

// upload is what an upload-pack request asks for: the objects it wants, or, for protocol v2's ls-refs, a ref listing.
type upload struct {
	wants  []string
	lsRefs bool
}

// parseUpload parses an upload-pack request body (protocol v0 or v2 pkt-lines, gzip if enc says so). git answers one
// request per POST, the body up to its first flush, so the v2 command comes from there only; wants come from the whole
// body. ok is false when the body doesn't parse, asks for a ref by name (want-ref), or
// names a v2 command other than fetch and ls-refs: then a caller must assume it wants anything.
func parseUpload(b []byte, enc string) (upload, bool) {
	var q upload
	if enc == "gzip" || enc == "x-gzip" {
		zr, err := broker.Gunzip(bytes.NewReader(b)) // a decode past its bound doesn't parse (#506)
		if err != nil {
			return q, false
		}
		// one byte past the cap: a longer decoded body may want anything after it, as a longer plain one may
		b, err = io.ReadAll(io.LimitReader(zr, maxWantBody+1))
		if err != nil || len(b) > maxWantBody {
			return q, false
		}
	} else if enc != "" {
		return q, false
	}
	first, cmd := true, "" // in the first request; its command
	for len(b) >= 4 {
		n, err := strconv.ParseUint(string(b[:4]), 16, 16)
		if err != nil {
			return q, false
		}
		if n < 4 { // flush, delim or response-end
			first = first && n != 0
			b = b[4:]
			continue
		}
		if int(n) > len(b) {
			return q, false
		}
		line := strings.TrimRight(string(b[4:n]), "\n")
		b = b[n:]
		if c, found := strings.CutPrefix(line, "command="); found && first && cmd == "" {
			if c != "fetch" && c != "ls-refs" {
				return q, false
			}
			cmd, q.lsRefs = c, c == "ls-refs"
		}
		if strings.HasPrefix(line, "want-ref ") {
			return q, false
		}
		if w, found := strings.CutPrefix(line, "want "); found {
			oid, _, _ := strings.Cut(w, " ")
			if !ValidOID(oid) {
				return q, false
			}
			q.wants = append(q.wants, oid)
		}
	}
	return q, len(b) == 0
}

// Wants parses an upload-pack request body (protocol v0 or v2 pkt-lines, gzip if enc says so) and returns the
// object ids it wants. ok is false as for parseUpload: then a caller must assume it wants anything.
func Wants(b []byte, enc string) ([]string, bool) {
	q, ok := parseUpload(b, enc)
	if !ok {
		return nil, false
	}
	return q.wants, true
}
