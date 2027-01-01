// Package gate is agentboxd's task gate (ARCHITECTURE.md §2.1, §5.2, §5.6): one JSON-RPC socket per task that rootd
// registered, request validation against the op registry, provenance added server-side, Cedar's pass on every request
// (cedar.go), agentbox-denial/v1 for every refusal, and forwarding to rootd, which applies the floor on top and runs
// nothing before auditd ACKs its INTENT.
//
// It also dispatches tasks (rootd's dispatch call, §4.2): it picks the task id, keeps the prompt in state.db (store.go),
// and serves it to the task's taskrun (task.fetch); task.probed marks the end of its isolation probe and names the CLI and
// version it runs next (#122), task.taint_self records the Go module filter's taint with auditd (§6.2), task.output brings
// what the CLI prints while it runs (#1143), and task.result stores the result and ends the task through rootd's task.stop.
// At start, agentboxd re-registers rootd's live tasks (task.list_live), so a running task survives an agentboxd restart
// (§2.1).
//
// The ops that agentboxd runs itself, those of shared memory (memory.go) and of the bus, go through one path (own.go, #292),
// each once its handler is there. One without a handler is UNKNOWN_OP.
package gate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/canary"
	"agentbox/internal/decide"
	"agentbox/internal/ids"
	"agentbox/internal/memory"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/taskrun"
)

// MaxRequest is the longest request line a task may send for any method but ask.batch and ask.quote, whose lines may
// be MaxAskRequest: a full batch, its text escaped (#357). rootd.sock checks each op's args, and the length of the line
// the gate read, against the same caps.
const (
	MaxRequest    = 64 << 10
	MaxAskRequest = 512 << 10
)

// RequestCap is the longest request line a task may send for method (#357).
func RequestCap(method string) int {
	if method == "ask.batch" || method == "ask.quote" {
		return MaxAskRequest
	}
	return MaxRequest
}

// TaintSelfSource is task.taint_self's one source: the Go module cache (§6.2), the taint the proxy records for it too.
const TaintSelfSource = "cache:go"

var (
	taskRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	agentRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	// a chain member is an ancestor task id or rootd's provenance: human:<name>, agent:<agent> (§4.2)
	chainRe = regexp.MustCompile(`^([A-Za-z0-9_-]{1,64}|(human|agent):[a-z_][a-z0-9_.-]{0,31})$`)
	rpcID   = regexp.MustCompile(`^("[A-Za-z0-9_.-]{1,64}"|-?[0-9]{1,15})$`)
)

// Server holds the registered tasks.
type Server struct {
	Dir string // /run/agentbox-gate: rootd makes t/<task>/ (§2.1); the socket is t/<task>/gate.sock
	// Forward sends one request to rootd.sock and returns its reply line.
	Forward func(req map[string]any) ([]byte, error)
	// AgentIDs is the uid and gid of ag-<agent>.
	AgentIDs func(agent string) (uid, gid uint32, err error)
	// Name is the socket's base name in each task dir: "gate" (gate.sock) unless a test broker serves another.
	Name string
	// Handle, if set, answers each line on a task socket instead of the gate (a test stand-in for a broker).
	Handle func(task string, line []byte) []byte
	// Conn, if set, serves each connection on a task socket instead of the line protocol (a broker that speaks HTTP),
	// with the chain rootd registered the task with (none for an attach session). The connection already passed the peer
	// check, closes on any ancillary data, and revoke closes it.
	Conn func(task, agent string, chain []string, c net.Conn)
	// Conns is how many connections one task's socket serves at once; 0 is MaxConns.
	Conns int
	// Idle is how long a line-protocol task connection may send nothing before it closes, after
	// CAP_REACHED{read_timeout} if a line is partway (#115); 0 is 10 minutes.
	Idle time.Duration
	// Busy, if set, answers a connection past Conns in the Conn handler's surface; unset, it gets the gate's
	// CAP_REACHED{connections} line (#115).
	Busy func(task string, c net.Conn, limit int64)
	// CLIs are the agent CLIs dispatch accepts.
	CLIs []string
	// Audit sends one record on agentboxd's auditd producer socket and returns nil only on its ACK (audit.Send):
	// task.taint_self's, and those of agentboxd's own ops (own.go). nil: none is sent.
	Audit func(rec map[string]any) error
	// FactOf is the fact that memory op id was the last to write or to forget, or nil: then the op wrote nothing (§9). An error
	// says that memory.db can't be read now, and so does an unset FactOf. UseMemory sets it.
	FactOf func(id string) (*memory.Fact, error)
	// Budgets is budgets.toml ("" is budgets.Path): the limits of the bus and of an agent's facts, which each write reads, and
	// how long a task's row stays, which each sweep does.
	Budgets string
	// Purge, if set, answers rootd's cache.purge{agent}: the proxy's Go module cache (§6.2). Unset, it is an unknown call.
	Purge func(agent string) error
	// Revoked, if set, runs after a revoke has closed the task's socket and connections (the cache's fills, §6.2).
	Revoked func(task string)
	// Policy is the Cedar set in force (§5.2), loaded at start. LoadPolicy loads it again for rootd's policy.reload
	// (policy.LoadFile); unset, policy.reload is an unknown call.
	Policy     atomic.Pointer[policy.Set]
	LoadPolicy func() (*policy.Set, error)
	// TaintGet sends taint.get{holder} on agentboxd's auditd socket and returns its reply line (§9 Access): Cedar's one
	// source of tainted and workspaceBound (§5.2, §8). nil, an error or a refusal: tainted, and no workspace bound.
	TaintGet func(holder string) ([]byte, error)
	// TaintSubject sends taint.subject{subject} there and returns its reply line: the epoch of a workspace that no task asks for,
	// which ends the facts bound to an older one (§8, #961). nil, an error or a refusal: they stay as they are.
	TaintSubject func(subject string) ([]byte, error)
	// BudgetLeft sends budget.left{task} on rootd.sock and returns its reply line (§6.3): the task's spend left in whole
	// cents, Cedar's budgetLeftCents. nil, an error or a refusal: 0.
	BudgetLeft func(task string) ([]byte, error)
	// Deny records one Cedar denial, or one of a task socket's admission refusals (#115, #457), as a DENY
	// (audit.Coalescer.Deny, §9) and returns the id its reply carries. nil: none is recorded.
	Deny func(r ops.DenyRecord) string
	// RiskOps are the ops whose riskEscalated is true, on a test box (AGENTBOX_TEST_RISK_OPS); never ask.quote or
	// ask.batch.
	RiskOps []string
	// Apps, if set, serves rootd's app.register and app.revoke: the proxy's app sockets (#750). Unset, they are unknown
	// calls.
	Apps *Apps
	// MissingApps are the app names Cedar sees as missing, owned by no agent, on a test box (AGENTBOX_TEST_MISSING_APPS,
	// #746): every other named app is the executor's own. The hook only takes permits away, so the gates can still
	// check what Cedar's missing permit gives, which no real request can get now.
	MissingApps []string
	// PadLog, on a test box, is the file that gets a line for each reply the gate holds to a floor (AGENTBOX_TEST_PAD_LOG).
	PadLog string
	// Decide is Cedar's decision for one resource; nil: (*policy.Set).Authorize. Tests stub it.
	Decide func(set *policy.Set, in policy.Input) policy.Decision
	// Risk is decide's verdict on a side-effect op of a clean task (decide.Client.Risk, §5.5, #31). nil: no decide, as
	// with its socket missing.
	Risk func(ctx context.Context, op string, args map[string]any, deadline time.Time) (decide.Verdict, error)
	// Speed, if set, answers rootd's decide call: whether this box is fast enough for decide (decide.Client.Speed, #983).
	// Unset, it is an unknown call.
	Speed func() decide.Speed

	mu    sync.Mutex // every request takes it, so no query of state runs while it is held
	tasks map[string]*task
	ends  map[string]bus.Ending // the end that a revoke or a failed start named, until the task's row has it
	past  sync.Map              // each task that ended less than keepPrinted ago, for what its CLI printed last

	starts sync.Map // of each task whose start rootd hasn't answered yet: a channel that closes once its row has the answer
	// retired has each agent (executor) that agent.retire came for since the start: a send that waited for rootd meanwhile stores no
	// row for it. rootd never gives its number again.
	retired sync.Map

	// state holds agentboxd's tasks (UseState, store.go); nil on a broker that reuses the task sockets, which keeps none
	state  *bus.DB
	memory *memory.Store // the facts of shared memory (UseMemory, memory.go)
	parts  []storePart
	owed   []string // the tasks whose task.stop Keep sends again: those in bus.Stops, and live ones whose row is final
	// the pauses before a task.stop, an end, and a RESULT or a canary report that didn't get through go out again, the most
	// that a start waits for each write of its row, and the most that the stop of a bus task that ended itself waits for its
	// reply to leave, from the write that ended it; tests change them
	stopEvery, endEvery, oweEvery, storeWait, replyWait time.Duration

	ownMu     sync.Mutex
	ownOps    map[string]int // what each op of own_ops that isn't settled waits for (own.go)
	facts     chan struct{}  // room for one: who changes facts now (lockFacts)
	resultsMu sync.Mutex     // one round of sendResults
	retireMu  sync.Mutex     // one agent.retire (store.go)
	hitsMu    sync.Mutex
	hits      map[bus.Hit]chan struct{} // the canary reports that rootd doesn't have yet (canary.go)
	owedHits  []bus.Hit                 // those from before a restart
}

// MaxPrompt is the longest prompt dispatch takes, as PromptLen counts it. The dispatch line on svc-gate.sock, which
// lines() cuts at MaxRequest, holds it with the other fields; rootd-admin.sock lines hold it with room to spare.
const MaxPrompt = MaxRequest - 1<<10

// PromptLen is p's length in a request line: a JSON string with no HTML escaping, as the CLI and rootd send it. A
// newline or quote takes 2 bytes, another control byte 6, so the raw length alone can overflow the line.
func PromptLen(p string) int {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(p)
	return b.Len() - 1 // Encode's '\n'
}

type task struct {
	id, agent string
	canary    string // #105: taskrun plants it as the task's decoy credentials (task.fetch)
	chain     []string
	trace     string   // the task tree's trace (§4.2)
	skills    []string // the agent's skills, Cedar's Agent entity (Appendix D)
	uid       uint32
	ln        net.Listener
	path      string
	mu        sync.Mutex
	conns     map[net.Conn]bool
	ended     bool
	// probed: taskrun said the isolation probe passed, so the CLI may be running and a probe failure now is forged.
	// rootd keeps it on the task's registry row, and a task rebound after an agentboxd restart takes it from
	// task.list_live: a restart mid-probe loses no alert, and one after the probe lets none be forged (#221).
	probed  bool
	printed taskrun.Tail // what its CLI has printed lately, as taskrun sent it (#1143). It is nowhere else
	// struck: its canary was found, so the gate counts it as tainted from then on, also before rootd has answered (canary.go)
	struck atomic.Bool
	// app is M on an app's socket (Apps), whose id is app-<M> and whose agent is its owner, <agent>#<N>; sock is the
	// socket file it bound.
	app  int
	sock os.FileInfo
	// ctx ends with the task: a handler that waits (own.go) stops then
	ctx    context.Context
	cancel context.CancelFunc
	// unwait ends the task's one open wait on the bus (bus.go), seen is what its last read of each bus task showed it, and mail
	// has the messages of its last read of its inbox (inbox.go); mu guards the three
	unwait context.CancelFunc
	seen   map[string]shown
	mail   map[string]bool
}

// Control is one request from rootd on svc-gate.sock (the caller checked SO_PEERCRED uid 0): register{task, agent,
// chain, trace, skills, canary, deadline} binds the task's gate socket; revoke{task, reason} unlinks it, closes it and
// every connection it accepted (§2.1), and then ends the task's row; app.register{app, uid, owner} and app.revoke{app} do
// the same for an app's egress socket (Apps); dispatch{request, human, agent, cli, prompt} and setup{request, human, agent,
// prompt} start a task; agent.retire{agent, n} ends what is open of a removed agent;
// task.result{task} answers what the task's row keeps of its end, what it said on the bus and which tasks it sent;
// task.output{task, from} what its CLI has printed from the place from on, while it runs and for a minute more;
// cache.purge{agent} goes to Purge; policy.reload, after a policy.set, loads custom.cedar again and answers the new set's
// policyDigest, or its error with the old set kept; decide answers what is known of this box's speed (Speed); memory.list,
// memory.get, memory.counts, memory.release, memory.reject and memory.purge are what a person does with facts, and memory.bound
// and memory.digest what one sees of the notes of a tainted workspace (review.go).
func (s *Server) Control(line []byte) map[string]any {
	return s.control(line, func() bool { return false })
}

// control is Control for a caller of whom gone says whether it has hung up. Only agent.retire, box.import and a call about one fact (oneFact)
// ask that.
func (s *Server) control(line []byte, gone func() bool) map[string]any {
	var r struct {
		Call, Task, Agent string
		Chain             []string
		Canary            string
		// the gate's trace and skills, Cedar's provenance (§5.2); keys gets the trace too (§6.3), and the proxy and a
		// broker-stub keep neither (register)
		Trace        string
		Skills       []string
		Request, CLI string
		Human        string // the user who asked for the task
		Prompt       string
		Deadline     int64  // the gate's: the task's row keeps it, in Unix ms
		From         int64  // task.output's
		Reason       string // the gate's: why rootd ended the task
		App, UID, N  int
		Owner        string
		Undo         bool // box.import's: only take back what an earlier call gave
		factReq
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil {
		return map[string]any{"ok": false, "error": "bad request"}
	}
	switch r.Call {
	case "register":
		if err := s.register(reg{Task: r.Task, Agent: r.Agent, Canary: r.Canary, Trace: r.Trace, Chain: r.Chain, Skills: r.Skills, Deadline: r.Deadline}, false); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return map[string]any{"ok": true, "socket": s.sockPath(r.Task)}
	case "revoke":
		if s.state == nil {
			return map[string]any{"ok": s.revoke(r.Task)}
		}
		return map[string]any{"ok": s.revokeFor(r.Task, r.Reason)}
	case "app.register":
		if s.Apps == nil {
			break
		}
		if err := s.registerApp(r.App, r.UID, r.Owner); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return map[string]any{"ok": true, "socket": s.Apps.sockPath(r.App)}
	case "app.revoke":
		if s.Apps == nil {
			break
		}
		return map[string]any{"ok": s.Apps.revoke(r.App)}
	case "cache.purge":
		if s.Purge == nil {
			break
		}
		if !agentRe.MatchString(r.Agent) {
			return map[string]any{"ok": false, "error": "bad agent name"}
		}
		if err := s.Purge(r.Agent); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return map[string]any{"ok": true}
	case "agent.retire":
		if s.state == nil {
			break
		}
		if !agentRe.MatchString(r.Agent) || r.N < 0 {
			return map[string]any{"ok": false, "error": "bad agent name or number"}
		}
		if err := s.retire(r.Agent, r.N, gone); err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return map[string]any{"ok": true}
	case "task.result":
		if s.state == nil {
			break
		}
		return s.result(r.Task)
	case "task.output":
		if s.state == nil {
			break
		}
		return s.output(r.Task, r.From)
	case "dispatch":
		if s.state == nil {
			break
		}
		if !slices.Contains(s.CLIs, r.CLI) {
			r.CLI = "" // which dispatch refuses
		}
		return s.dispatch(r.Request, r.Human, r.Agent, r.CLI, r.Prompt)
	case "setup": // a devcontainer's commands (#132): no agent CLI, but a shell script that rootd made of them
		if s.state == nil {
			break
		}
		return s.dispatch(r.Request, r.Human, r.Agent, "sh", r.Prompt)
	case "policy.reload":
		if s.LoadPolicy == nil {
			break
		}
		set, err := s.LoadPolicy()
		if err != nil {
			log.Printf("policy.reload: %v; the set in force stays: %v", err, s.Policy.Load())
			return map[string]any{"ok": false, "error": err.Error()}
		}
		s.Policy.Store(set)
		log.Printf("policy.reload: %s", set)
		return map[string]any{"ok": true, "policyDigest": set.Digest()}
	case "decide":
		if s.Speed == nil {
			break
		}
		v := s.Speed()
		return map[string]any{"ok": true, "known": v.Known, "slow": v.Slow, "tookMs": v.Took.Milliseconds()}
	case "memory.list", "memory.get", "memory.counts", "memory.bound", "memory.digest", "memory.release", "memory.reject", "memory.purge":
		if s.memory == nil {
			break
		}
		return s.factCall(r.Call, r.Agent, r.N, r.factReq, gone)
	case "box.import":
		if s.state == nil || s.memory == nil {
			break
		}
		return s.importBox(r.Undo, gone)
	case "list":
		s.mu.Lock()
		defer s.mu.Unlock()
		ids := []string{}
		for id := range s.tasks {
			ids = append(ids, id)
		}
		return map[string]any{"ok": true, "tasks": ids}
	}
	return map[string]any{"ok": false, "error": "unknown call"}
}

func (s *Server) sockPath(id string) string {
	n := s.Name
	if n == "" {
		n = "gate"
	}
	return filepath.Join(s.Dir, "t", id, n+".sock")
}

// dispatch is rootd passing on a human's `agentbox task new` or `agentbox workbench setup` request (§4.2): agentboxd picks
// the task id, stores the prompt, and asks rootd to start the task with origin admin:<request>. rootd derives everything
// else.
func (s *Server) dispatch(req, human, agent, cli, prompt string) map[string]any {
	if !agentRe.MatchString(agent) || !taskRe.MatchString(req) || !chainRe.MatchString("human:"+human) || PromptLen(prompt) > MaxPrompt ||
		cli == "" {
		return map[string]any{"ok": false, "error": "bad dispatch: agent, request, human, prompt size or CLI"}
	}
	uid, _, err := s.AgentIDs(agent)
	if err != nil {
		return map[string]any{"ok": false, "error": fmt.Sprintf("agent %s: %v", agent, err)}
	}
	id := ids.New(ids.Task)
	r, err := s.start(bus.Task{ID: id, Executor: executor(agent, uid), OriginatorKind: "human", OriginatorID: human, CLI: cli, Prompt: prompt,
		Origin: "admin:" + req})
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	return r
}

// reg is rootd's registration of a task, from register or a task.list_live row: its provenance from rootd's registry
// (§4.2), its canary (#105), and for the gate its trace, its agent's skills (§5.2) and its deadline in Unix ms.
type reg struct {
	Task, Agent, Canary, Trace string
	Chain, Skills              []string
	Deadline                   int64
}

// maxChain is the longest chain Cedar takes (Appendix D: a root and at most 4 hops, and a human).
const maxChain = 6

// cedarGate reports whether s serves the task gate's own line protocol, whose every request Cedar decides: not a
// broker that reuses its sockets (the proxy, a broker-stub).
func (s *Server) cedarGate() bool { return s.Handle == nil && s.Conn == nil }

// register checks the dir rootd made (§2.1: a real dir, agentboxd's uid, group ag-<agent>, mode 2750), replaces only
// this service's own stale socket in it, and binds gate.sock 0660. A task registered again with the same provenance
// and canary keeps its socket. probed is task.list_live's, for a task rebound after a restart. The gate refuses a
// chain Cedar can't take: over 6 members, or not ending with the task's own agent, its executor. It refuses a task that
// has ended, or whose row is another agent's, too: that one could go on acting though it counts as ended.
func (s *Server) register(r reg, probed bool) error {
	if !s.cedarGate() {
		// the gate's own: a broker keeps neither, from register (rootd sends keys and its stand-in the trace) or a rebind
		r.Trace, r.Skills = "", nil
	}
	id, agent, chain, c := r.Task, r.Agent, r.Chain, r.Canary
	if !taskRe.MatchString(id) || !agentRe.MatchString(agent) || c != "" && !canary.Valid(c) || r.Trace != "" && !ids.Is(ids.Trace, r.Trace) {
		return errors.New("bad task, agent, canary or trace")
	}
	for _, c := range chain {
		if !chainRe.MatchString(c) {
			return errors.New("bad chain member")
		}
	}
	if s.cedarGate() && (len(chain) > maxChain || len(chain) == 0 || chain[len(chain)-1] != "agent:"+agent) {
		return fmt.Errorf("a chain of %d members, or one that doesn't end agent:%s", len(chain), agent)
	}
	uid, gid, err := s.AgentIDs(agent)
	if err != nil {
		return fmt.Errorf("agent %s: %v", agent, err)
	}
	if s.state != nil {
		row := bus.Task{ID: id, Executor: executor(agent, uid), Chain: chain, Trace: r.Trace, Deadline: r.Deadline}
		if err := s.state.Write(context.Background(), func(tx *sql.Tx) error {
			if s.isNamed(id) { // rootd may come to a start only after agentboxd gave it up
				return bus.ErrEnded
			}
			return bus.Register(tx, row)
		}); errors.Is(err, bus.ErrEnded) || errors.Is(err, bus.ErrOther) {
			return err
		} else if err != nil {
			return fmt.Errorf("%w: %w", errStore, err)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tasks == nil {
		s.tasks = map[string]*task{}
	}
	if t, ok := s.tasks[id]; ok {
		if t.agent == agent && slices.Equal(t.chain, chain) && t.canary == c && t.trace == r.Trace && slices.Equal(t.skills, r.Skills) {
			// rebound from task.list_live while rootd's register waited for this service to start: the socket a
			// socket-activated broker binds before it reads the register that started it
			return nil
		}
		return errors.New("task already registered")
	}
	t := &task{id: id, agent: agent, canary: c, chain: chain, trace: r.Trace, skills: r.Skills, uid: uid, path: s.sockPath(id), conns: map[net.Conn]bool{}, probed: probed}
	t.struck.Store(slices.ContainsFunc(s.owedHits, func(h bus.Hit) bool { return h.Task == id }))
	if err := t.bind(gid, "ag-"+agent); err != nil {
		return err
	}
	s.tasks[id] = t
	go s.accept(t)
	log.Printf("task %s (agent %s) registered: %s", id, agent, t.path)
	return nil
}

// bind binds t's socket 0660 in the dir rootd made for it (§2.1: a real dir, this service's uid, group's gid, mode
// 2750), over only this service's own stale socket.
func (t *task) bind(gid uint32, group string) error {
	dir := filepath.Dir(t.path)
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || st.Uid != uint32(os.Getuid()) || st.Gid != gid || fi.Mode()&(os.ModePerm|os.ModeSetgid|os.ModeSticky|os.ModeSetuid) != os.ModeSetgid|0o750 {
		return fmt.Errorf("%s: want a dir owned by this service, group %s, mode 2750", dir, group)
	}
	if fi, err := os.Lstat(t.path); err == nil {
		if fi.Mode().Type() != os.ModeSocket {
			return fmt.Errorf("%s exists and is not a socket", t.path)
		}
		os.Remove(t.path) // our own stale socket from before a restart (§2.1)
	}
	ln, err := net.Listen("unix", t.path)
	if err != nil {
		return err
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false) // end unlinks first, so a new socket at the path never races the close
	if err := os.Chmod(t.path, 0o660); err != nil {
		ln.Close()
		os.Remove(t.path)
		return err
	}
	t.ln = ln
	t.ctx, t.cancel = context.WithCancel(context.Background())
	return nil
}

// end ends each handler that waits, first, so that no op begins to write from here on (effect), and then unlinks t's socket and
// closes it and every connection it accepted.
func (t *task) end() {
	t.cancel()
	os.Remove(t.path)
	t.ln.Close()
	t.mu.Lock()
	defer t.mu.Unlock()
	t.ended = true
	for c := range t.conns {
		c.Close()
	}
}

// hold adds a connection t accepted to those end closes; false: t ended first.
func (t *task) hold(c net.Conn) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ended {
		return false
	}
	t.conns[c] = true
	return true
}

func (t *task) drop(c net.Conn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.conns, c)
}

// String names t in the log.
func (t *task) String() string {
	if t.app != 0 {
		return t.id
	}
	return "task " + t.id
}

func (s *Server) revoke(id string) bool {
	s.mu.Lock()
	t := s.tasks[id]
	if t != nil {
		s.past.Store(id, t)
		time.AfterFunc(keepPrinted, func() { s.past.Delete(id) })
	}
	delete(s.tasks, id)
	s.mu.Unlock()
	if t == nil {
		return false
	}
	t.end()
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

// Live reports whether rootd registered the task and has not revoked it.
func (s *Server) Live(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tasks[id] != nil
}

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
}

func rpcError(id json.RawMessage, code int, msg string, data any) []byte {
	e := map[string]any{"code": code, "message": msg}
	if data != nil {
		e["data"] = data
	}
	if id == nil {
		id = json.RawMessage("null")
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": id, "error": e})
	return b
}

// denied is the gate JSON-RPC form of a denial (§5.6 Surfaces): error -32010, message the code, data the denial.
func denied(id json.RawMessage, d ops.Denial) []byte {
	return rpcError(id, ops.RPCDenial, d.Code, d)
}

// refused records d, one of the gate's own admission refusals on t's socket (#115, #357), through Deny (§9, #457) and
// logs it. It returns d as its reply carries it: under the id of the record that a repeat in its minute shares. The
// record names d's op, which ops.Deny sets only to a registry op: auditd's sink refuses any other, and a line over its
// cap may name any method. svc-gate.sock's (t nil) has no task, so only its log line.
func (s *Server) refused(t *task, d ops.Denial) ops.Denial {
	if t == nil {
		log.Printf("DENY by=gate code=%s what=%s id=%s", d.Code, d.What, d.ID)
		return d
	}
	if s.Deny != nil {
		d.ID = s.Deny(ops.DenyRecord{ID: d.ID, Code: d.Code, What: d.What, By: d.By, Task: t.id, Agent: t.agent, Op: d.Op})
	}
	op := ""
	if d.Op != "" {
		op = " op=" + d.Op
	}
	log.Printf("DENY by=gate task=%s%s code=%s what=%s id=%s", t.id, op, d.Code, d.What, d.ID)
	return d
}

// exchange is one JSON-RPC request on task t's socket. The task and agent come from the socket, never the request, and rootd
// takes the chain from its own registry row (§4.2): params are only the op's args, and the registry schema refuses any
// field it doesn't declare. Past the registry and schema checks Cedar decides it (§5.2), but for taskrun's own calls,
// an op no agent may call and one agentboxd doesn't run yet. An op that agentboxd runs itself goes on in runOwn (own.go).
// Of the others, which rootd runs, a Read or Coordination Deny is the gate's answer, at its reply floor; a Safe, live or
// os request goes to rootd with Cedar's outcome whatever it is, and one that fails the schema or whose line is past its
// cap with outcome run, so rootd sees each of their denials (the witness check, §5.6, #615). Each carries the length of
// its line, which the floor holds to the same cap. after is what has to wait until the reply has left, or couldn't: a bus
// task that ended itself is stopped only then (bus.go). It is nil for most requests.
func (s *Server) exchange(t *task, line []byte) (reply []byte, after func(sent bool)) {
	reply = s.answer(t, line, &after)
	if observeCall != nil {
		observeCall(line, reply)
	}
	return reply, after
}

// observeCall sees each request line exchange answers, and its reply. It is nil but in this package's tests, whose outcome
// recorder checks every reply with the in-task checks (#26, X-G2).
var observeCall func(line, reply []byte)

// rootdReply is rootd's answer to a task.op.
type rootdReply struct {
	OK     bool            `json:"ok"`
	OpID   string          `json:"opId"`
	Result json.RawMessage `json:"result"`
	Denial json.RawMessage `json:"denial"`
	N      int             `json:"n"` // of the agent that a bus.task.send went to; no task gets to see it
}

// taskOp is the task.op that rootd gets for task t's op o with args, decided under set: the caller puts Cedar's outcome in
// cedar, which is run until then. line is the length of the request's line.
func taskOp(t *task, o ops.Op, args any, set *policy.Set, line int, receipt time.Time) (fwd, cedar map[string]any) {
	// taintEpochs: the taint Cedar's context read, which rootd's floor compares with its own (#639); none with no read
	cedar = map[string]any{"outcome": string(policy.Run), "cause": "", "denial": nil, "policyDigest": set.Digest(), "taintEpochs": map[string]int64{}}
	// receivedAt, the receipt in Unix ms rounded up: rootd's 2 s floor counts from it, so decide's time doesn't show (#31)
	return map[string]any{"op": "task.op", "name": o.Name, "args": args, "task": t.id, "agent": t.agent, "cedar": cedar, "lineLen": line,
		"receivedAt": (receipt.UnixMicro() + 999) / 1000}, cedar
}

func (s *Server) answer(t *task, line []byte, after *func(bool)) (reply []byte) {
	receipt := time.Now()
	var r rpcReq
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&r); err != nil {
		return rpcError(nil, -32700, "parse error", nil)
	}
	if r.JSONRPC != "2.0" || !rpcID.Match(r.ID) {
		return rpcError(nil, -32600, "invalid request", nil)
	}
	if r.Method == "ask.quote" || r.Method == "ask.batch" { // every reply, the gate's own refusals too (§5.2 Quotes, Batches)
		defer func() {
			var e struct{ Error struct{ Data ops.Denial } }
			json.Unmarshal(reply, &e)
			s.hold(e.Error.Data, r.Method, receipt)
		}()
	}
	// gd logs and returns one of the gate's own denials; rule says why, for the journal only (a denial carries a rule
	// only for Cedar, §5.6 leak rule 5).
	gd := func(d ops.Denial, rule string) []byte {
		log.Printf("DENY by=gate task=%s op=%s code=%s rule=%s id=%s", t.id, d.Op, d.Code, rule, d.ID)
		return denied(r.ID, d)
	}
	o, known := ops.Lookup(r.Method)
	floorClass := o.Class == ops.Safe || o.Class == ops.Live || o.Class == ops.OS
	over := len(line) > RequestCap(r.Method)
	if over && !(known && o.AgentCallable() && o.Rootd && floorClass && len(line) <= MaxAskRequest) {
		// lines() takes MaxAskRequest; every method but ask.batch and ask.quote keeps MaxRequest, taskrun's calls too
		// (#357). A Safe, live or os op's line goes on to the floor's own cap check instead (#615).
		n := int64(RequestCap(r.Method))
		return denied(r.ID, s.refused(t, ops.Deny(ops.CapReached, "body_bytes", ops.Slots{Op: r.Method, By: "gate", Limit: &n})))
	}
	if !s.live(t) {
		return gd(ops.Deny(ops.TaskEnded, "", ops.Slots{Op: r.Method, By: "gate"}), "gate.task_ended")
	}
	switch r.Method {
	case "task.fetch", "task.probed", "task.output", "task.result", "task.taint_self":
		return s.taskCall(t, r, gd)
	}
	if !known || !o.AgentCallable() {
		return gd(ops.Deny(ops.UnknownOp, "", ops.Slots{By: "gate"}), "gate.unknown_op")
	}
	if r.Params == nil {
		r.Params = json.RawMessage("{}")
	}
	args, aerr := o.ValidateArgs(r.Params)
	if aerr != nil && !(floorClass && o.Rootd) {
		return gd(aerr.Denial(o.Name, "gate"), "gate.schema")
	}
	if own[o.Name] != nil {
		return s.runOwn(t, r, o, args, len(line), receipt, gd, after)
	}
	if !o.Rootd {
		return gd(ops.Deny(ops.UnknownOp, "", ops.Slots{By: "gate"}), "gate.not_built")
	}
	unavailable := func(rule string) []byte { return gd(noGate(o.Name), rule) }
	set := s.Policy.Load() // the request's one policy set: Cedar's outcome and the digest rootd checks come from it
	if set == nil {
		log.Printf("task %s %s: no Cedar policy set", t.id, o.Name)
		return unavailable("gate.no_policy")
	}
	fwd, cedar := taskOp(t, o, r.Params, set, len(line), receipt)
	// refusal relays rootd's denial, only if it passes the in-task check for this request (§5.6 Integrity), and sent as
	// Deny encodes it: the bytes rootd built, with no repeated or case-folded key that another reader would read apart
	refusal := func(rep []byte, raw json.RawMessage) []byte {
		dn, _, ok := ops.CheckDenial(o.Name, r.Params, ops.Sent{}, raw)
		if !ok {
			log.Printf("task %s %s: rootd refused without a valid denial: %s", t.id, o.Name, bytes.TrimSpace(rep))
			return unavailable("gate.rootd_reply")
		}
		return denied(r.ID, dn)
	}
	if aerr == nil && !over {
		sn := s.snapshot(t, set)
		d := s.price(t, o, args, sn, false)
		cedar["outcome"], cedar["cause"] = string(d.Outcome), d.Cause
		if sn.view.epochs != nil {
			cedar["taintEpochs"] = sn.view.epochs
		}
		if d.Outcome == policy.Deny {
			den := s.cedarDenial(t, o, r.Params, d)
			if !floorClass {
				if o.Name != "ask.quote" { // held to its reply's floor already
					s.hold(den, o.Name, receipt)
				}
				return denied(r.ID, den)
			}
			cedar["denial"] = den
		}
		switch o.Name {
		case "ask.quote":
			fwd["itemsCedar"] = s.priceItems(t, args, sn, false)
		case "ask.batch":
			fwd["membersCedar"] = s.priceItems(t, args, sn, true)
		}
		if s.decides(o, sn, d) {
			// resolveOnly first (#31): a miss leaves at rootd's receipt + 200 ms, and decide never sees it
			ro := maps.Clone(fwd)
			ro["resolveOnly"], ro["cedar"] = true, maps.Clone(cedar)
			rep, err := s.Forward(ro)
			var rr rootdReply
			switch {
			case err != nil:
				log.Printf("task %s %s: rootd: %v", t.id, o.Name, err)
				return unavailable("gate.rootd_unreachable")
			case string(bytes.TrimSpace(rep)) == resolvedReply:
			case json.Unmarshal(rep, &rr) != nil || rr.OK:
				return unavailable("gate.rootd_reply")
			default:
				return refusal(rep, rr.Denial)
			}
			v := s.risk(t, o, args, receipt)
			if v.Risk >= decide.Escalate {
				// priced again with riskEscalated, and the stricter outcome stands (Appendix D)
				if e := policy.Strictest(d, s.price(t, o, args, sn, true)); e != d {
					d = e
					cedar["outcome"], cedar["cause"] = string(d.Outcome), d.Cause
					if d.Outcome == policy.Deny {
						cedar["denial"] = s.cedarDenial(t, o, r.Params, d)
					}
				}
			}
			if v.Label != "" {
				fwd["label"] = ops.Label{Choice: v.Label, P: v.P}
			}
		}
	}
	rep, err := s.Forward(fwd)
	if err != nil {
		log.Printf("task %s %s: rootd: %v", t.id, o.Name, err)
		return unavailable("gate.rootd_unreachable")
	}
	var rr rootdReply
	if json.Unmarshal(rep, &rr) != nil {
		return unavailable("gate.rootd_reply")
	}
	if !rr.OK {
		return refusal(rep, rr.Denial)
	}
	if o.Name == "ask.status" || o.Name == "ask.quote" {
		// rootd's view of the task's asks, or its quote, relayed only as the in-task check re-encodes it (§5.6
		// Integrity, #349, #356)
		out, _, _, ok := ops.CheckAskReply(o.Name, r.Params, rr.Result)
		if !ok {
			log.Printf("task %s %s: rootd's reply fails its check", t.id, o.Name)
			return unavailable("gate.rootd_reply")
		}
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.ID, "result": json.RawMessage(out)})
		return b
	}
	res := map[string]any{"opId": rr.OpID}
	if rr.Result != nil {
		res["result"] = rr.Result
	}
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.ID, "result": res})
	return b
}

// taskCall is taskrun's own calls, outside the op registry (§4.2): task.fetch returns the CLI and the prompt in the
// task's row, task.probed says the isolation probe passed and which CLI and version starts now, and goes on to rootd,
// task.output brings what the CLI has printed from the place at on, for a person who watches (#1143), and
// task.result ends the task: its row gets the result and the end (completed for exit 0, failed otherwise) first, then
// rootd's task.stop goes out, then the answer. A second result changes nothing and gets the first one's answer. A failed
// isolation probe, or a CLI that taskrun did not run because it is below its floor (#122), goes on to rootd, which audits
// it and alerts, unless it comes after task.probed: then the CLI sent it, and the task just fails. The row and the stop
// carry the sha256 and len of the params, which taskrun wrote to the witness as END (§5.6), and the id, code, what, op and
// subject of each of its denials that passes ParseDenial, at most ops.MaxReported (#355). While state.db fails, task.fetch
// and task.result get BROKER_UNAVAILABLE{gate}, and taskrun sends them again.
func (s *Server) taskCall(t *task, r rpcReq, gd func(ops.Denial, string) []byte) []byte {
	ok := func(v any) []byte {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": r.ID, "result": v})
		return b
	}
	noStore := func(err error) []byte {
		log.Printf("task %s: %s: %v", t.id, r.Method, err)
		return gd(ops.Deny(ops.BrokerUnavailable, "gate", ops.Slots{By: "forwarder"}), "gate.state")
	}
	d := json.NewDecoder(bytes.NewReader(r.Params))
	d.DisallowUnknownFields()
	if r.Method == "task.fetch" {
		row, err := bus.Get(s.state.Read(), t.id)
		if err != nil {
			return noStore(err)
		}
		if row.CLI == "" || row.Ended != 0 {
			return rpcError(r.ID, -32001, "no prompt for this task", nil)
		}
		res := map[string]any{"task": t.id, "cli": row.CLI, "prompt": row.Prompt}
		if t.canary != "" {
			res["canary"] = t.canary
		}
		return ok(res)
	}
	if r.Method == "task.probed" {
		var c taskrun.CLISeen
		if r.Params == nil || d.Decode(&c) != nil || !c.Valid() {
			return rpcError(r.ID, -32602, "invalid params", nil)
		}
		t.mu.Lock()
		t.probed = true
		t.mu.Unlock()
		// rootd keeps it, for an agentboxd that restarts, and alerts on no probe failure after it (#221). It checks the
		// CLI's floor again itself. Refused or not kept, the call fails, and taskrun stops before the CLI.
		rep, err := s.Forward(map[string]any{"op": "task.probed", "task": t.id, "cli": c.CLI, "version": c.Version})
		var rr struct{ OK bool }
		if err == nil && (json.Unmarshal(rep, &rr) != nil || !rr.OK) {
			err = fmt.Errorf("refused: %s", bytes.TrimSpace(rep))
		}
		if err != nil {
			log.Printf("task %s: task.probed: rootd: %v", t.id, err)
			return rpcError(r.ID, -32001, "probe state not recorded", nil)
		}
		return ok(map[string]any{})
	}
	if r.Method == "task.output" {
		var p struct {
			At   int64  `json:"at"`
			Text string `json:"text"`
		}
		if r.Params == nil || d.Decode(&p) != nil || p.At < 0 || p.At > 1<<53 || p.Text == "" {
			return rpcError(r.ID, -32602, "invalid params", nil)
		}
		t.mu.Lock()
		t.printed.Put(p.At, p.Text)
		t.mu.Unlock()
		return ok(map[string]any{})
	}
	if r.Method == "task.taint_self" {
		// §6.2: the Go module filter's own taint record, the one a CONNECT to proxy.golang.org:443 would apply, before
		// it asks the proxy for any module byte. It can only add taint to the calling task.
		var p struct {
			Source string `json:"source"`
		}
		if r.Params == nil || d.Decode(&p) != nil || p.Source != TaintSelfSource {
			return rpcError(r.ID, -32602, "invalid params", nil)
		}
		if err := s.audit(map[string]any{"type": "TAINT", "subject": "task:" + t.id, "source": TaintSelfSource}); err != nil {
			log.Printf("task %s: task.taint_self: %v", t.id, err)
			return rpcError(r.ID, -32001, "taint not recorded", nil)
		}
		log.Printf("task %s: tainted by its Go module filter (%s)", t.id, TaintSelfSource)
		return ok(map[string]any{})
	}
	var res struct {
		Exit          int               `json:"exit"`
		Output        string            `json:"output"`
		OutputLen     int64             `json:"outputLen"`
		Probe         string            `json:"probe"`
		ProbeMS       int64             `json:"probeMs"`
		CLIBelowFloor *taskrun.CLISeen  `json:"cliBelowFloor"`
		Denials       []json.RawMessage `json:"denials"`
	}
	if r.Params == nil || d.Decode(&res) != nil || res.Exit < 0 || res.Exit > 255 || res.CLIBelowFloor != nil && !res.CLIBelowFloor.Valid() ||
		len(res.Output) > MaxRequest { // a byte that is no UTF-8 is read as 3; taskrun sends none
		return rpcError(r.ID, -32602, "invalid params", nil)
	}
	// rootd's JSON reader keeps whole numbers up to 2^53. The CLI's output is a file, and one with a hole can be longer
	res.OutputLen = min(max(res.OutputLen, 0), 1<<53)
	state := bus.Completed
	if res.Exit != 0 {
		state = bus.Failed
	}
	sum := sha256.Sum256(r.Params)
	result := bus.Result{Exit: res.Exit, Output: res.Output, OutputLen: res.OutputLen, SHA256: hex.EncodeToString(sum[:]), Len: len(r.Params), Denials: []ops.Reported{}}
	for _, raw := range res.Denials {
		if d, err := ops.ParseDenial(raw); err == nil && len(result.Denials) < ops.MaxReported {
			result.Denials = append(result.Denials, ops.ReportedOf(d))
		}
	}
	probe := res.Probe // the task's own text: only a check taskrun runs is logged or passed on, as rootd alerts (#214)
	if probe != "" && !slices.Contains(taskrun.ProbeChecks, probe) {
		probe = "unknown"
	}
	t.mu.Lock()
	forged := t.probed
	t.mu.Unlock()
	if probe != "" {
		state = bus.Failed
		if forged {
			log.Printf("task %s: a probe failure %q after task.probed: not forwarded", t.id, probe)
		} else {
			result.Probe = probe
		}
	}
	if c := res.CLIBelowFloor; c != nil {
		state = bus.Failed
		if forged {
			log.Printf("task %s: a CLI below its floor after task.probed: not forwarded", t.id)
		} else {
			log.Printf("task %s: %s %q is below its floor: the task ended before it ran", t.id, c.CLI, c.Version)
			result.CLIBelowFloor = c
		}
	}
	tainted := s.taintOf(t).tainted // read after the post came in: a taint from now on is of nothing that is in it
	if canary.Scan([]byte(result.Output), t.canary) {
		// it would go to the task that sent this one. Dropped whole: an encoded canary has no clean edge to cut at
		log.Printf("task %s: its output held its planted credential, so none of it is stored", t.id)
		s.canaryHit(t, r.Method)
		result.Output, result.Withheld, tainted = "", true, true
	}
	var first bool
	if err := s.state.Write(context.Background(), func(tx *sql.Tx) (err error) {
		n, err := s.end(tx, t.id, state, "")
		if err != nil {
			return err
		}
		if first = n > 0; first {
			return bus.Answered(tx, t.id, result, tainted)
		}
		row, err := bus.Get(tx, t.id)
		state = row.State
		return err
	}); err != nil {
		return noStore(err)
	}
	if first {
		log.Printf("task %s result: exit %d, %d output bytes, %d denials, sha256 %x, isolation probe %d ms %q", t.id, res.Exit,
			res.OutputLen, len(res.Denials), sum, res.ProbeMS, probe)
		s.stopTask(t.id, state)
	}
	if state != bus.Completed {
		state = bus.Failed // the word for a canceled task too
	}
	return ok(map[string]any{"stopped": state})
}

// Rebind registers every live task rootd lists (task.list_live), after a restart, with its probe state, for the gate
// with its trace and skills, and for the proxy every live app with an egress list. Before any socket is there, the gate
// ends each open row whose task isn't listed: it ended while agentboxd was down. An error fails the start.
func (s *Server) Rebind(list []byte) error {
	var r struct {
		OK    bool `json:"ok"`
		Tasks []struct {
			reg
			Probed   bool
			Stopping string
		} `json:"tasks"`
		Apps []struct {
			App, UID int
			Owner    string
		} `json:"apps"`
	}
	if err := json.Unmarshal(list, &r); err != nil || !r.OK {
		return fmt.Errorf("task.list_live: %s", bytes.TrimSpace(list))
	}
	if s.state != nil {
		live := map[string]string{}
		for _, t := range r.Tasks {
			live[t.Task] = t.Stopping
		}
		err := s.restarted(live)
		if err == nil {
			s.owed, err = bus.Stops(s.state.Read())
		}
		if err == nil {
			s.owedHits, err = bus.Hits(s.state.Read())
		}
		if err == nil {
			err = s.restartedOps()
		}
		if err != nil {
			return err
		}
	}
	for _, t := range r.Tasks {
		err := s.register(t.reg, t.Probed)
		if errors.Is(err, errStore) {
			return fmt.Errorf("task %s: %w", t.Task, err)
		}
		if errors.Is(err, bus.ErrEnded) && !slices.Contains(s.owed, t.Task) {
			s.owed = append(s.owed, t.Task)
		}
		if err != nil {
			log.Printf("task %s: rebind: %v", t.Task, err)
		}
	}
	for _, a := range r.Apps {
		if s.Apps == nil {
			break // rootd lists apps on the proxy's resolve socket alone
		}
		if err := s.registerApp(a.App, a.UID, a.Owner); err != nil {
			log.Printf("app-%d: rebind: %v", a.App, err)
		}
	}
	return nil
}
