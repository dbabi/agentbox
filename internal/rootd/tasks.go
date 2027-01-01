package rootd

import (
	"bufio"
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/canary"
	"agentbox/internal/ids"
	"agentbox/internal/image"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/rootd/rmtree"
	"agentbox/internal/rootd/witness"
	"agentbox/internal/seccomp"
	"agentbox/internal/secrets"
	"agentbox/internal/task"
	"agentbox/internal/taskenv"
	"agentbox/internal/taskrun"
)

// The task registry (Appendix E), each trace's quote counters (trace_quota, §5.2), each agent's quotes of the last
// 24 h for its recon alert (quote_events, #356) and the human requests behind admin-origin tasks. task_requests is not
// in Appendix E: §4.2 has rootd record each `agentbox task new` request, its human and its agent, and start it once.
// result_sha256, result_len and reported are the first result agentboxd's task.stop sent, after rootd's check (#355).
// commits, boot and alerted are the end alert's (#136, endAlert): the new commits in the task's pushes, the boot it
// started in, and whether its end sent an alert. A request's taint is the source that taints its task from the start (#132).
const taskSchema = `
CREATE TABLE IF NOT EXISTS task_registry(task TEXT PRIMARY KEY, parent TEXT, agent TEXT NOT NULL, uid INTEGER NOT NULL, chain TEXT NOT NULL CHECK(json_valid(chain)),
                           origin TEXT NOT NULL, trace TEXT NOT NULL, deadline INTEGER NOT NULL, started_at INTEGER, ended_at INTEGER,
                           end_reason TEXT CHECK(end_reason IN ('completed','failed','canceled','timeout','deadline','parent_stopped')),
                           asks_budget INTEGER NOT NULL CHECK(asks_budget BETWEEN 0 AND 10),
                           asks_used INTEGER NOT NULL DEFAULT 0, asks_granted INTEGER NOT NULL DEFAULT 0,
                           asks_created INTEGER NOT NULL DEFAULT 0,
                           quote_items INTEGER NOT NULL DEFAULT 0 CHECK(quote_items >= 0), quote_deny INTEGER NOT NULL DEFAULT 0,
                           probed INTEGER NOT NULL DEFAULT 0 CHECK(probed IN (0,1)),
                           result_sha256 TEXT, result_len ` + resultLen + `, reported ` + reportedCol + `,
                           commits ` + commitsCol + `, boot TEXT, alerted ` + alertedCol + `,
                           CHECK(asks_used + asks_granted <= asks_budget)) STRICT;
CREATE INDEX IF NOT EXISTS task_registry_parent ON task_registry(parent, ended_at);
CREATE TABLE IF NOT EXISTS delegations(task TEXT PRIMARY KEY, parent TEXT NOT NULL, executor TEXT NOT NULL, allowed_transitions TEXT NOT NULL CHECK(json_valid(allowed_transitions)),
                         expires_at INTEGER NOT NULL, version INTEGER NOT NULL, asks INTEGER NOT NULL DEFAULT 0, tainted ` + sentTaint + `) STRICT;
CREATE TABLE IF NOT EXISTS trace_quota(trace TEXT PRIMARY KEY, quote_items INTEGER NOT NULL DEFAULT 0 CHECK(quote_items >= 0),
                         quote_deny INTEGER NOT NULL DEFAULT 0, asks_created INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE IF NOT EXISTS quote_events(agent TEXT NOT NULL, trace TEXT NOT NULL, task TEXT NOT NULL, items INTEGER NOT NULL CHECK(items > 0),
                         deny INTEGER NOT NULL CHECK(deny BETWEEN 0 AND items), at_ms INTEGER NOT NULL) STRICT;
CREATE INDEX IF NOT EXISTS quote_events_agent ON quote_events(agent, at_ms);
CREATE TABLE IF NOT EXISTS task_requests(id TEXT PRIMARY KEY, human TEXT NOT NULL, agent TEXT NOT NULL,
                           asks INTEGER NOT NULL CHECK(asks BETWEEN 0 AND 10), deadline INTEGER NOT NULL, created_at INTEGER NOT NULL, task TEXT UNIQUE,
                           taint TEXT) STRICT;
`

// sentTaint is a delegation's tainted: its parent's effective taint at the send (#33). A row that doesn't say is tainted.
const sentTaint = "INTEGER NOT NULL DEFAULT 1 CHECK(tainted IN (0,1))"

// Account is an agent's Unix account (ARCHITECTURE.md §4.1).
type Account struct {
	Name      string // the agent; the user is ag-<name>
	UID, GID  uint32
	SubID     uint32 // the first of its 65536 sub-ids
	Workspace string // data/workspaces/<name>, mounted rw at /workspace
	Snaps     string // data/agents/<name>/snapshots: its workspace snapshots, root-only
	Home, XDG string // the root-owned home and XDG base dirs its podman runs with
	Storage   string // data/agents/<name>/storage: its podman's store
}

// Accounts resolves an agent to its account.
type Accounts interface {
	Lookup(agent string) (Account, error)
}

// idsAccounts is the active agents in rootd's ids table (§4.1).
type idsAccounts struct{ db *sql.DB }

func (i idsAccounts) Lookup(agent string) (Account, error) {
	if !accounts.ValidName(agent) {
		return Account{}, errors.New("bad agent name")
	}
	a, err := accounts.Lookup(i.db, agent)
	if err != nil {
		return Account{}, err
	}
	return Account{Name: a.Name, UID: uint32(a.UID()), GID: uint32(a.UID()), SubID: uint32(a.SubID()), Workspace: a.Workspace(), Snaps: a.Dir() + "/snapshots", Home: a.Home(), XDG: a.XDG(), Storage: a.Storage()}, nil
}

// stillThere is nil while the agent of a is: accounts.ErrNotFound once it was removed, also if a new agent has its name since. Only for a
// caller that holds agentMu does it stay so.
func (t *tasks) stillThere(a Account) error {
	now, err := t.cfg.Accounts.Lookup(a.Name)
	if err == nil && now.UID != a.UID {
		err = accounts.ErrNotFound
	}
	return err
}

func (a Account) podmanEnv() []string {
	return []string{"HOME=" + a.Home, "XDG_RUNTIME_DIR=/run/user/" + strconv.Itoa(int(a.UID)), "XDG_CONFIG_HOME=" + a.XDG + "/config", "XDG_DATA_HOME=" + a.XDG + "/data",
		"CONTAINERS_STORAGE_CONF=" + a.XDG + "/config/containers/storage.conf"}
}

// TaskConfig is what task.start and task.stop act through; tests replace every function.
type TaskConfig struct {
	Accounts Accounts // nil: rootd's ids table
	// Pause is checkPause before every launch and attach; nil skips it.
	Pause func(Account) (string, error)
	// Setup is the podman call in the agent's user manager that makes its pause process there, when Pause finds none
	// live (podmanSetup); nil skips it.
	Setup func(Account) error
	// EnsureImage makes sure the agent's podman has Image; nil skips it.
	EnsureImage func(Account) error
	// Launch runs the task's one systemd-run (task.Argv) and returns when the unit has started.
	Launch func(argv []string) error
	// RunAs runs a command as uid outside the bridge (the task.stop podman rm backup).
	RunAs func(uid uint32, env []string, argv ...string) error
	// Svc sends one call to /run/agentbox-rootd/svc-<svc>.sock and returns the reply; ErrNoSvc if that service has no
	// socket (proxy, keys and git until weeks 7-8).
	Svc func(svc string, req map[string]any) (map[string]any, error)
	// MakeDir makes one per-task dir: mkdirat, fchownat (no symlink follow) to owner:gid, mode 2750 (§2.1).
	MakeDir     func(path, owner string, gid uint32) error
	Cgroup      string // the cgroup2 root, /sys/fs/cgroup
	Exports     string // control/exports
	EgressDir   string // control/egress: the allowlists and go.private patterns the task env comes from; rootd's own if ""
	WitnessRoot string // /run/agentbox-witness/t (§5.6 Witness)
	Btrfs       Btrfs  // the task-start snapshot, an agent's snapshot and a signed restore; nil: none (tests)
	// SnapshotHold is AGENTBOX_TEST_SNAPSHOT_HOLD: while this file exists, a snapshot waits in its workspace's lock,
	// between its INTENT's ACK and the btrfs call (#30). Test VMs only.
	SnapshotHold string
	// SecretScan runs the offline credential scan of a workspace (#104), given the box's key for the hits' MACs (#224)
	// and the SHA-256 (hex) of each canary its tasks were given, and returns the hits and how many matches were one of
	// those canaries (#289); nil: none (tests)
	SecretScan func(acct Account, key []byte, canaries []string) ([]secrets.Hit, int, error)
	Seccomp    string
	// Image is a gate's own task image, with HostUsr the host dirs the stub mounts (StubImage); "" on a box, whose tasks
	// run the image it built (taskimage.go)
	Image   string
	HostUsr []string
	Now     func() time.Time
	// GoingDown reports whether systemd is shutting the box down: a task that fails then is lost with it (#136); nil: no
	GoingDown func() bool
	// Space is quota.Space, which task.start refuses disk_full by (#741); nil: no check (tests)
	Space func() (size, free uint64, err error)
	// NoLaunch is AGENTBOX_TEST_NO_LAUNCH=1, a test box's own: task.start runs every step but the launch and the cgroup
	// watch, so a gate can drive a task's sockets with no task running behind them. A restart watches no such task.
	NoLaunch bool
}

type tasks struct {
	cfg     TaskConfig
	db      *sql.DB
	audit   func(map[string]any) error // waits for the ACK
	query   func(map[string]any) (*auditReply, error)
	alert   func(title, msg string) error // queues an ntfy alert (Config.Alert); nil: none
	wake    func()                        // has the alert outbox send what a transaction queued (outbox.wake); nil: none (tests)
	mu      sync.Mutex
	stops   map[string]*sync.Mutex // one task.stop at a time per task
	watch   map[string]time.Time   // each watched task's deadline, on the monotonic clock (watchTask, due)
	noWatch bool                   // tests: no cgroup to watch
	nested  func(string) ([]string, error)
	fenced  func() bool   // the qgroup fence (fence.go); nil: none
	kernel  func() string // why no agent may start on the running kernel (server.kernelWhy); nil: none (tests)
	witMu   sync.Mutex
	wit     map[string]*witness.W // the live tasks' witnesses, by task id
	outMu   sync.Mutex            // one drain of audit_outbox at a time
	scans   sync.Map              // workspace subject -> *sync.Mutex (scanLock): one credential scan or ack drop at a time per workspace
	undos   sync.Map              // agent -> the hold of an undo's bind or restore of it in this process (attach rescan keeps it)
	ws      keyLocks              // workspace subject -> its lock: one snapshot, restore or clear at a time (wsLock, #30)
	diffs   keyLocks              // workspace subject -> one restore's diff at a time: it holds what two walks may (#914)
	// stopping is task -> the reason of a stop that hasn't ended its row yet, for an agentboxd that restarts meanwhile (#1098)
	stopping sync.Map
	// starts is agent -> its lock, which a task's start holds from its pause check until its unit runs, and an attach
	// through its pause check: ensurePodman may stop the user manager, which must not end what another start began (#851)
	starts keyLocks
	// textSet has one procedural.set run at a time, and text covers its change of the file (§8). A start holds text, shared
	// with other starts, from its read of the text to the last file it writes: a slow one must not put an old text back
	textSet sync.Mutex
	text    sync.RWMutex
	// rebooting: a nightly update waits for the running tasks to end, and then reboots the box (nightly.go); nil: none
	rebooting func() bool
	// podmanReset clears an agent's podman state as a reboot would (server.agentReset)
	podmanReset func(Account) error
	// images is the task image this box built (#757); nil: cfg.Image, on a test box and in tests
	images *taskImages
	// over runs a step of rootd's own past the quota limits (server.overQuota, #910); nil: as it is (tests)
	over func(step func() error) error
	// sessions is ses_<ULID> -> liveRow: the attach sessions whose proxy and keys sockets this process holds (#90)
	sessions sync.Map
	// budgets reads budgets.toml: a daemon task's ask budget (§4.2), and a file that doesn't parse refuses task.start
	// (#349); nil: the defaults (tests)
	budgets func() (budgets.Budgets, error)
	// flushDeny ends a stopped task's DENY records (audit.Coalescer.Flush): one DENY_FLOOD per enforcer past its cap
	// (§9, #349); nil: none (tests)
	flushDeny func(task string)
	// ended runs once a stop ended a task's row: its quote recon alerts (#356) and its agent's waiting restores (#30),
	// server.taskEnded; nil: none (tests)
	ended func(task string)
	boot  string // this boot's id (fw.Clock), which each task's row keeps (#136); "": none (tests)
	// release is this rootd's version: a CLI below its floor alerts once for each (#122)
	release string
}

type auditReply struct {
	OK      bool          `json:"ok"`
	View    *auditView    `json:"view"`
	Subject *ops.TaintRow `json:"subject"` // taint.subject
}

// auditView is auditd's answer to a taint.get: the subjects of the holder's set, and the workspaces that it writes.
type auditView struct {
	Subjects []ops.TaintRow `json:"subjects"`
	Writers  []ops.Writer   `json:"writers"`
}

var errSnapshot = errors.New("task-start snapshot")

// errTaint is a start whose taint auditd did not record or answer: the task never runs.
var errTaint = errors.New("the task's effective taint")

// errFenced is a task-start snapshot that raised the qgroup fence: the task never runs (#205).
var errFenced = errors.New("the task-start snapshot made qgroups inconsistent")

// ErrNoSvc is a service with no svc-<svc>.sock on this box.
var ErrNoSvc = errors.New("service not installed")

// endReasons are task.stop's reasons, each with its words in the end alert (#136). The registry keeps reboot as failed.
var endReasons = map[string]string{"completed": "finished", "failed": "failed", "canceled": "was stopped by a person", "timeout": "reached its deadline",
	"deadline": "reached its deadline", "parent_stopped": "was stopped with its parent", "reboot": "was stopped for the reboot of an OS update"}

// Defaults (§4.2): a top-level task has 2 h. An admin task's ask budget is ask.per_task (3) and a daemon task's
// ask.per_daemon_task (1), from budgets.toml (#349).
const (
	DefaultDeadline = 2 * time.Hour
	minDeadline     = 10 * time.Second
)

// The limits of the tasks that a task starts (§7 Limits): its children in its whole life, the hops of a chain below its
// root, and the live tasks of one trace at one agent.
const (
	maxChildren  = 5
	maxHops      = 4
	maxTraceLive = 8
)

// readBudgets is t.budgets, or the defaults when it is unset.
func (t *tasks) readBudgets() (budgets.Budgets, error) {
	if t.budgets == nil {
		return budgets.Budgets{}, nil
	}
	return t.budgets()
}

func (t *tasks) now() int64 { return t.cfg.Now().UnixMilli() }

// newRequest records a human's `agentbox task new` (rootd-admin.sock) and returns its id.
func (t *tasks) newRequest(human, agent string, asks int, deadline time.Duration) (string, error) {
	return t.newTaintedRequest(human, agent, asks, deadline, "")
}

// newTaintedRequest is newRequest of a task that is tainted from its start, with taint as the source: "" for one that isn't
// (#132).
func (t *tasks) newTaintedRequest(human, agent string, asks int, deadline time.Duration, taint string) (string, error) {
	if _, err := t.cfg.Accounts.Lookup(agent); err != nil {
		return "", fmt.Errorf("agent %s: %v", agent, err)
	}
	if asks < 0 || asks > 10 {
		return "", errors.New("--asks must be 0 to 10")
	}
	if deadline < minDeadline || deadline > DefaultDeadline {
		return "", errors.New("--deadline must be 10s to 2h")
	}
	id := ids.New(ids.Request)
	_, err := t.db.Exec(`INSERT INTO task_requests(id, human, agent, asks, deadline, created_at, taint) VALUES(?,?,?,?,?,?,nullif(?,''))`,
		id, human, agent, asks, t.now()+deadline.Milliseconds(), t.now(), taint)
	return id, err
}

type startInfo struct {
	parent         sql.NullString
	chain          []string
	trace          string
	deadline       int64
	asks           int
	taint          bool
	source, origin string
	request        string // admin:<request>: used up in the transaction that registers the task
	canary         string // #105: planted in the task, watched for at git push, the gh.* binders and keys
	// a triage task's claim (#755), started in the transaction that registers the task, and onfailure.tasks_per_day
	claim     *triageClaim
	triageCap int64
}

// start is task.start{task, agent, origin} from agentboxd (§4.2): rootd derives the provenance, registers the task, makes
// its socket dirs and launches its container. agentboxd supplies no chain, trace or taint.
func (t *tasks) start(id, agent, origin string) reply {
	if !ids.Is(ids.Task, id) {
		return fail("bad_task_id")
	}
	acct, err := t.cfg.Accounts.Lookup(agent)
	if err != nil {
		log.Printf("task.start %s: agent %s: %v", id, agent, err)
		return fail("no_agent")
	}
	b, err := t.readBudgets()
	if err != nil {
		log.Printf("task.start %s: %v", id, err) // no task starts while its ask budget can't be read (#349)
		return fail("budgets")
	}
	si, why := t.provenance(id, agent, origin, b)
	si.canary = canary.Mint()
	// a refused triage start leaves only its alert: its claim turns stale, so it holds no cap's room (#755)
	stale := func() {
		if si.claim != nil {
			t.db.Exec(`UPDATE onfailure_queue SET claimed_at = 0 WHERE id=? AND started_at IS NULL`, si.claim.id)
		}
	}
	if why == "" && t.diskFull(id) {
		why = "disk_full"
	}
	if why == "" {
		rep := t.kernelGate()
		if rep == nil {
			rep = t.imageGate("task.start", acct)
		}
		if rep == nil {
			rep = t.secretGate(acct, 0)
		}
		if rep != nil {
			stale()
			log.Printf("task.start %s: %s: %v", id, rep["reason"], rep["error"])
			return rep
		}
	}
	// held from the registry row through the launch: a task.stop that finds the row waits, then kills what started
	m := t.stopLock(id)
	m.Lock()
	if why == "" {
		why = t.register(id, acct, si)
	}
	if why != "" {
		m.Unlock()
		stale()
		log.Printf("task.start %s: %s", id, why)
		return fail(why)
	}
	tainted, err := t.launch(id, acct, si)
	m.Unlock()
	if err != nil {
		log.Printf("task.start %s: %v; stopping it", id, err)
		t.stop(id, "failed")
		if errors.Is(err, errBusy) {
			// past its wait for the workspace's lock: no snapshot INTENT, and the task never ran (#30). BUSY says retry;
			// no reason word, as ops.StartRefusals holds milestone 7's whole list
			rep := denyOp("task.start", floor(ops.Busy, "", "task.start"), "floor.workspace_lock")
			rep["error"] = err.Error()
			return rep
		}
		return startRefusal("task.start", err)
	}
	return reply{"ok": true, "task": id, "unit": task.Unit(id), "chain": si.chain, "trace": si.trace, "tainted": tainted}
}

// taskFullAt is the pool's use, in percent, at which no task starts (§3.3, #741). An attach still does: a person frees the
// space in one.
const taskFullAt = 92

// diskFull reports a pool at taskFullAt or over, or one whose use can't be read: a task's writes would take what the box
// itself has left.
func (t *tasks) diskFull(id string) bool {
	if t.cfg.Space == nil {
		return false
	}
	size, free, err := t.cfg.Space()
	if err == nil && quota.UsedPct(size, free) < taskFullAt {
		return false
	}
	log.Printf("task.start %s: %d of the pool's %d bytes are free (%v): no task starts at %d%% used", id, free, size, err, taskFullAt)
	return true
}

// startRefusal is the reply to op, a task.start that err ended or an attach whose agent has no image to run.
func startRefusal(op string, err error) reply {
	if errors.Is(err, errFenced) || errors.Is(err, errHeld) {
		return fenceReply(op)
	}
	rep := reply{"ok": false, "reason": "launch_failed", "error": err.Error()}
	var r *image.Refused
	var p *imagePending
	switch {
	case errors.As(err, &r):
		rep["reason"], rep["code"] = "image_refused", r.Code
	case errors.As(err, &p):
		rep["reason"] = "task_image_pending"
	case errors.Is(err, errSnapshot):
		rep["reason"] = "snapshot_failed"
	case errors.Is(err, errTaint):
		rep["reason"] = "audit_unavailable"
	case strings.Contains(err.Error(), "cannot set user namespace"):
		rep["reason"] = "podman_userns" // podman joined a process that is not its pause process (#125)
	}
	return rep
}

// imageGate refuses op, a start or an attach of agent a, while a's podman has no image to run, before anything of it is
// registered: task_image_pending until this box has built and loaded one (#757).
func (t *tasks) imageGate(op string, a Account) reply {
	if t.images == nil {
		return nil
	}
	if err := t.images.ready(a); err != nil {
		return startRefusal(op, err)
	}
	return nil
}

// register is one transaction: the agent's task block (an attach holds the workspace until its token scan is clean, and
// a task that left processes holds it until they are gone, §4.2; an unreadable block refuses too), the human request
// used up, and the registry row. attach.Begin refuses while that row is live, so an attach and a task never overlap.
func (t *tasks) register(id string, acct Account, si startInfo) string {
	tx, err := t.db.Begin()
	if err != nil {
		return "registry"
	}
	defer tx.Rollback()
	// in this transaction: the nightly raises its flag, and then its read of the live tasks waits for this one's end
	if t.rebooting != nil && t.rebooting() {
		return "os_reboot_pending"
	}
	if b, on, err := attach.Blocked(tx, acct.Name); on || err != nil {
		log.Printf("task.start %s: agent %s: block %s %v", id, acct.Name, b.Reason, err)
		if b.Reason == attach.TaskNotEmpty {
			return "agent_blocked"
		}
		return "attach_blocked"
	}
	// an approved restore of the agent waits for its task block: no new task may keep it (#30)
	if on, err := restorePending(tx, acct.Name, t.now()); err != nil {
		log.Printf("task.start %s: the agent's approved restores: %v", id, err)
		return "registry"
	} else if on {
		return "restore_pending"
	}
	var x int
	if si.parent.Valid {
		// provenance's checks again, in this transaction: a parent's task.stop (end) or the delegation's expiry since
		// then refuses the child. BEGIN IMMEDIATE on rootd.db's one connection orders this against end() (#222)
		if tx.QueryRow(`SELECT 1 FROM task_registry WHERE task=? AND ended_at IS NULL`, si.parent.String).Scan(&x) != nil {
			return "parent_ended"
		}
		if tx.QueryRow(`SELECT 1 FROM delegations WHERE task=? AND parent=? AND executor=? AND expires_at > ?`,
			id, si.parent.String, acct.Name, t.now()).Scan(&x) != nil {
			return "no_delegation"
		}
	} else if err := tx.QueryRow(`SELECT 1 FROM delegations WHERE task=?`, id).Scan(&x); !errors.Is(err, sql.ErrNoRows) {
		return "bad_origin" // a send made this id (#953): its task starts as the sender's child or not at all
	}
	if si.request != "" {
		res, err := tx.Exec(`UPDATE task_requests SET task=? WHERE id=? AND task IS NULL`, id, si.request)
		if err != nil {
			return "no_unused_request" // the task id already used up another request (task UNIQUE)
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return "no_unused_request"
		}
	}
	if si.claim != nil {
		if why := startClaim(tx, si.claim, t.now(), si.triageCap); why != "" {
			return why
		}
	}
	chain, _ := json.Marshal(si.chain)
	if _, err := tx.Exec(`INSERT INTO task_registry(task, parent, agent, uid, chain, origin, trace, deadline, started_at, asks_budget, boot)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, si.parent, acct.Name, acct.UID, string(chain), si.origin, si.trace, si.deadline, t.now(), si.asks, t.boot); err != nil {
		log.Printf("task.start %s: registry: %v", id, err)
		return "registry"
	}
	if si.canary != "" {
		if _, err := tx.Exec(`INSERT INTO task_canaries(task, canary) VALUES(?,?)`, id, si.canary); err != nil {
			log.Printf("task.start %s: canary: %v", id, err)
			return "registry"
		}
		// its hash outlives the task, so the workspace credential scan counts a copy the task leaves there apart (#289)
		ws := accounts.WorkspaceSubject(acct.Name, int(acct.UID))
		if _, err := tx.Exec(`INSERT INTO workspace_canaries(workspace, sha256) VALUES(?,?)`, ws, sha(si.canary)); err != nil {
			log.Printf("task.start %s: workspace canary: %v", id, err)
			return "registry"
		}
	}
	if err := tx.Commit(); err != nil {
		return "registry"
	}
	return ""
}

// provenance checks origin and derives chain, trace, deadline, ask budget and taint (§4.2). A non-empty string refuses.
// The budget is the admin's request's, b's ask.per_daemon_task for a daemon task, or the parent's grant.
func (t *tasks) provenance(id, agent, origin string, b budgets.Budgets) (startInfo, string) {
	now := t.now()
	si := startInfo{origin: origin}
	switch {
	case origin == "daemon":
		// no parent and no human request: registered tainted, so every non-read, non-Safe op needs a signature
		si.chain, si.trace, si.deadline, si.asks = []string{"agent:" + agent}, ids.New(ids.Trace), now+DefaultDeadline.Milliseconds(), int(b.Get("ask.per_daemon_task"))
		si.taint, si.source = true, "origin:daemon"
		// a task id onfailure.wait claimed is a triage task (#755), which starts only while its claim holds; any other
		// daemon start has no claim
		c, err := t.claimOf(id)
		if err != nil {
			return si, "registry"
		}
		if c != nil && (c.agent != agent || c.started || c.claimedAt <= now-claimTTL.Milliseconds()) {
			return si, "no_claim"
		}
		si.claim, si.triageCap = c, b.Get("onfailure.tasks_per_day")
	case strings.HasPrefix(origin, "admin:"):
		req := origin[6:]
		var human, ragent string
		var asks int
		var dl int64
		err := t.db.QueryRow(`SELECT human, agent, asks, deadline, coalesce(taint, '') FROM task_requests WHERE id=? AND task IS NULL`, req).Scan(&human, &ragent, &asks, &dl, &si.source)
		if err != nil || ragent != agent {
			return si, "no_unused_request"
		}
		si.taint = si.source != ""
		si.request = req
		si.chain, si.trace, si.deadline, si.asks = []string{"human:" + human, "agent:" + agent}, ids.New(ids.Trace), dl, asks
	case strings.HasPrefix(origin, "parent:"):
		p := origin[7:]
		var pagent, pchain, ptrace string
		var pdl int64
		var ended sql.NullInt64
		if err := t.db.QueryRow(`SELECT agent, chain, trace, deadline, ended_at FROM task_registry WHERE task=?`, p).Scan(&pagent, &pchain, &ptrace, &pdl, &ended); err != nil {
			return si, "no_parent"
		}
		if ended.Valid {
			return si, "parent_ended"
		}
		var asks int
		var until int64
		// taint(child) := the parent's effective taint at the send, which the send's INTENT bound, registered with auditd before
		// the child runs. What the parent reads later reaches the child only over the bus, where each read taints. The child's
		// own set still holds each ancestor's subjects (launch), so a parent tainted later taints what the child asks for.
		if err := t.db.QueryRow(`SELECT asks, expires_at, tainted FROM delegations WHERE task=? AND parent=? AND executor=? AND expires_at > ?`,
			id, p, agent, now).Scan(&asks, &until, &si.taint); err != nil {
			return si, "no_delegation"
		}
		json.Unmarshal([]byte(pchain), &si.chain)
		if len(resolve.ChainAgents(si.chain)) == 0 {
			return si, "registry" // the child of a chain that can't be read would reach every host of its own agent (§6.2)
		}
		si.chain = append(si.chain, "agent:"+agent)
		si.parent = sql.NullString{String: p, Valid: true}
		si.trace, si.deadline, si.asks = ptrace, min(pdl, until), asks // the delegation's expiry is the child's deadline
		si.source = "bus:" + pagent + ":" + p                          // the form that a read from the bus gives its reader's taint (#949)
	default:
		return si, "bad_origin"
	}
	if si.deadline <= now+minDeadline.Milliseconds()/2 {
		return si, "deadline_passed"
	}
	return si, ""
}

// launch is §4.2 Dispatch steps 1-3: auditd learns the writer and any start taint (ACKed), rootd makes the socket dirs
// and has each service bind there, then the one launch over the agent's user bus. It reports whether the task starts
// tainted: by its origin, or by live workspace taint (a tainted workspace taints every task that mounts it, §5.2).
func (t *tasks) launch(id string, acct Account, si startInfo) (bool, error) {
	if err := t.audit(map[string]any{"type": "WRITER_ADD", "holder": "task:" + id, "workspace": accounts.WorkspaceSubject(acct.Name, int(acct.UID))}); err != nil {
		return false, fmt.Errorf("auditd WRITER_ADD: %v", err)
	}
	if si.taint {
		if err := t.audit(map[string]any{"type": "TAINT", "subject": "task:" + id, "source": si.source}); err != nil {
			return false, fmt.Errorf("auditd TAINT: %v", err)
		}
	}
	if err := t.ancestors(id, si.parent); err != nil {
		return false, fmt.Errorf("%w: %v", errTaint, err)
	}
	tainted, _, err := t.effectiveTaint("task:" + id)
	if err != nil {
		return false, fmt.Errorf("%w: %v", errTaint, err)
	}
	tainted = tainted || si.taint // auditd ACKed the start's own TAINT
	if t.cfg.Btrfs != nil {
		// before anything of the task runs: `agentbox task undo` restores this tree (#103)
		if err := t.snapshot(acct, "task:"+id, id, "task-start", ids.New(ids.Snap), startWait); errors.Is(err, errBusy) {
			return false, err
		} else if err != nil {
			return false, fmt.Errorf("%w: %v", errSnapshot, err)
		}
		if t.fenced != nil && t.fenced() {
			return false, errFenced
		}
	}
	for _, v := range task.Svcs {
		if err := t.cfg.MakeDir(task.SockDir(v.Name, id), task.SvcUser[v.Name], acct.GID); err != nil {
			return false, fmt.Errorf("%s: %v", task.SockDir(v.Name, id), err)
		}
		req := map[string]any{"call": "register", "task": id, "agent": acct.Name, "chain": si.chain}
		switch v.Name {
		case "keys":
			req["trace"] = si.trace // keys bills the task's trace (§6.3); the proxy and git take no trace
		case "gate":
			req["trace"], req["skills"] = si.trace, noSkills // the provenance Cedar's request takes (§5.2)
			req["deadline"] = si.deadline                    // for the task's row in state.db (#950)
		}
		if (v.Name == "gate" || v.Name == "git" || v.Name == "keys") && si.canary != "" {
			req["canary"] = si.canary // the gate plants it; git and keys watch pushes and model requests for it (#105)
		}
		rep, err := t.cfg.Svc(v.Name, req)
		if errors.Is(err, ErrNoSvc) && v.Name != "gate" {
			continue // the dir is still made and mounted, so the service can bind there once it is installed
		}
		if err == nil && rep["ok"] != true {
			err = fmt.Errorf("refused: %v", rep["error"])
		}
		if err != nil {
			return false, fmt.Errorf("%s register: %v", v.Name, err)
		}
	}
	env, err := taskenv.ForAgent(t.cfg.EgressDir, acct.Name)
	if err != nil {
		return false, fmt.Errorf("task env: %v", err)
	}
	if err := t.openWitness(id, acct.GID); err != nil {
		return false, fmt.Errorf("witness: %v", err)
	}
	if err := t.writeExports(acct.Name); err != nil {
		return false, fmt.Errorf("exports: %v", err)
	}
	defer t.starts.lock(acct.Name)()
	if err := t.ensurePodman(acct); err != nil {
		return false, err
	}
	img, err := t.image(acct)
	if err != nil {
		return false, err
	}
	dl := time.UnixMilli(si.deadline)
	argv := task.Argv(task.Spec{Task: id, Agent: acct.Name, UID: acct.UID, GID: acct.GID, Runtime: dl.Sub(t.cfg.Now()), Deadline: dl, Workspace: acct.Workspace,
		Seccomp: t.cfg.Seccomp, Image: img, HostUsr: t.cfg.HostUsr, Env: env, Witness: filepath.Join(t.cfg.WitnessRoot, id)})
	if t.cfg.NoLaunch {
		log.Printf("task %s (agent %s): AGENTBOX_TEST_NO_LAUNCH: no launch and no cgroup watch", id, acct.Name)
		return tainted, nil
	}
	t0 := time.Now()
	err = t.cfg.Launch(argv)
	log.Printf("task %s (agent %s): launch %d ms over the user bus: %v", id, acct.Name, time.Since(t0).Milliseconds(), err)
	if err != nil {
		return false, fmt.Errorf("systemd-run: %v", err)
	}
	t.watchTask(id, acct.UID, si.deadline)
	return tainted, nil
}

// effectiveTaint is the one helper that reads a holder's effective taint (§5.2): task:<id> or session:<id>, from
// auditd's taint.get. tainted is whether any subject of its set is tainted, and epochs is the {subject: epoch} map an
// INTENT binds. It serves the task start, every floor check and the claim; on an error the caller fails closed.
func (t *tasks) effectiveTaint(holder string) (tainted bool, epochs map[string]int64, err error) {
	v, err := t.taintGet(holder)
	if err != nil {
		return true, nil, err
	}
	tainted, epochs = v.effective()
	return tainted, epochs, nil
}

// taintGet is auditd's answer to a taint.get for holder.
func (t *tasks) taintGet(holder string) (*auditView, error) {
	if t.query == nil {
		return nil, errors.New("no auditd query")
	}
	rep, err := t.query(map[string]any{"type": "taint.get", "holder": holder})
	if err != nil {
		return nil, err
	}
	if !rep.OK || rep.View == nil {
		return nil, errors.New("auditd refused taint.get")
	}
	return rep.View, nil
}

// effective is effectiveTaint's answer by v.
func (v *auditView) effective() (tainted bool, epochs map[string]int64) {
	epochs = map[string]int64{}
	for _, x := range v.Subjects {
		tainted = tainted || x.Tainted
		epochs[x.Subject] = x.Epoch
	}
	return tainted, epochs
}

// maxDepth bounds the parent walk: a chain is at most 4 hops below its root (§7 Limits), so a longer walk is a broken
// registry.
const maxDepth = 8

// ancestors has auditd add each ancestor's task: and workspace: subjects to the new task's set, parent first, to the
// root, each one ACKed (§5.2 Effective taint): the task's taint then follows theirs for as long as it runs.
func (t *tasks) ancestors(id string, parent sql.NullString) error {
	sent := map[string]bool{}
	for n, p := 0, parent; p.Valid; n++ {
		a := p.String
		var agent string
		var uid int
		if n == maxDepth || t.db.QueryRow(`SELECT agent, uid, parent FROM task_registry WHERE task=?`, a).Scan(&agent, &uid, &p) != nil {
			return errors.New("an ancestor's registry row is missing, or the chain is too deep")
		}
		for _, sub := range []string{"task:" + a, accounts.WorkspaceSubject(agent, uid)} {
			if sent[sub] {
				continue // two ancestors of one agent share its workspace
			}
			sent[sub] = true
			if err := t.audit(map[string]any{"type": "SUBJECT_ADD", "task": "task:" + id, "subject": sub}); err != nil {
				return fmt.Errorf("SUBJECT_ADD %s: %v", sub, err)
			}
		}
	}
	return nil
}

// gateStop is agentboxd's task.stop (§4.2). agentboxd sends it again until it gets ok or no_task (#950). A task that has
// ended isn't stopped again: a service that hangs would hold up each of those stops too. Its stop goes on with what still
// runs below it (#1031). While rootd.db can't keep what the stop says, the task is stopped all the same, but the answer
// isn't ok.
func (t *tasks) gateStop(r request) reply {
	ended, err := t.keepStop(r)
	if err != nil {
		log.Printf("task %.40q: what its task.stop says is not kept: %v", r.Task, err)
	}
	var rep reply
	if ended {
		rep = t.andBelow(reply{"ok": true, "task": r.Task, "stopped": false})
	} else {
		rep = t.stop(r.Task, r.Reason)
	}
	if err != nil && rep["ok"] == true {
		return fail("registry")
	}
	return rep
}

// keepStop keeps what agentboxd's task.stop says of its task in one transaction: the result, and the alerts of a failed
// isolation probe and of a CLI below its floor. So a stop that comes again raises none twice, and loses none. ended says
// that the task has ended. It keeps nothing for a task that isn't in the registry.
func (t *tasks) keepStop(r request) (ended bool, err error) {
	tx, err := t.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	var agent string
	var probed, again bool
	switch err := tx.QueryRow(`SELECT agent, probed, ended_at IS NOT NULL, result_sha256 IS NOT NULL FROM task_registry WHERE task=?`, r.Task).
		Scan(&agent, &probed, &ended, &again); {
	case errors.Is(err, sql.ErrNoRows):
		log.Printf("task.stop: an id that is no registered task: nothing it says is kept")
		return false, nil
	case err != nil || again:
		return ended, err
	}
	if c := r.CLIBelowFloor; probed && (r.Probe != "" || c != nil) {
		log.Printf("task %s: a failed isolation probe, or a CLI below its floor, after task.probed: no alert", r.Task)
	} else {
		if r.Probe != "" {
			err = t.probeFailed(tx, r.Task, agent, r.Probe)
		}
		if err == nil && c != nil {
			_, err = t.queueBelowFloor(tx, r.Task, *c)
		}
	}
	if err == nil {
		err = keepResult(tx, r.Task, r.Result, r.Reported)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		return ended, err
	}
	if r.Probe != "" || r.CLIBelowFloor != nil { // an alert may be queued
		go t.drainAudit()
		if t.wake != nil {
			t.wake()
		}
	}
	return ended, nil
}

// probeFailed queues, in tx, what a task raises whose isolation probe found a way out (taskrun.Probe): an ALERT to auditd
// and one to ntfy. The check name comes from the task, so only a known one is passed on. The id goes into the alert text,
// so only a task in the registry alerts (#222). After task.probed the CLI may be running, so a probe failure then is
// forged: no alert, whatever agentboxd sent (#221).
func (t *tasks) probeFailed(tx *sql.Tx, id, agent, check string) error {
	if !slices.Contains(taskrun.ProbeChecks, check) {
		check = "unknown"
	}
	msg := fmt.Sprintf("task %s (agent %s): %s: the %s check failed inside the task; it stopped before the CLI started", id, agent, taskrun.ProbeFailed, check)
	log.Printf("ALERT %s", msg)
	if t.alert != nil {
		if err := queuePhone(tx, "agentbox: task "+agent, msg); err != nil {
			return err
		}
	}
	return queueAudit(tx, map[string]any{"type": "ALERT", "reason": taskrun.ProbeFailed, "task": id, "check": check})
}

// stopLock is id's task.stop mutex: one stop at a time, and none while task.start is between register and launch's end.
func (t *tasks) stopLock(id string) *sync.Mutex {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.stops == nil {
		t.stops = map[string]*sync.Mutex{}
	}
	m := t.stops[id]
	if m == nil {
		m = &sync.Mutex{}
		t.stops[id] = m
	}
	return m
}

// due reports whether task id is at its deadline: RuntimeMaxSec is whole seconds, so it fires up to 1 s before that. The
// CLI exits on the SIGTERM systemd sends then, so its own failed result can reach rootd before its cgroup is empty (#136).
func (t *tasks) due(id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	dl, ok := t.watch[id]
	return ok && time.Until(dl) <= time.Second
}

// stopWait bounds task.stop's wait for the task's cgroup to empty after cgroup.kill (§4.2 Stop step 2); tests shorten it.
var stopWait = 10 * time.Second

// againEvery is how often rootd tries a stop of its own again; tests shorten it.
var againEvery = 10 * time.Second

// stop is task.stop{task, reason} (§4.2): the task, and then what runs below it, also when its own row didn't end. It is ok
// only once all of them have stopped, so who asked asks again (#1031).
func (t *tasks) stop(id, reason string) reply {
	rep := t.stopOne(id, reason)
	if rep["task"] == nil { // rootd has no such task, or can't read it
		return rep
	}
	return t.andBelow(rep)
}

// andBelow is rep, the answer to the stop of its task, once what runs below that one is stopped too. It names what may still
// run, and then isn't ok.
func (t *tasks) andBelow(rep reply) reply {
	left := t.stopBelow(rep["task"].(string))
	if len(left) == 0 {
		return rep
	}
	log.Printf("task %s: below it may still run: %s", rep["task"], strings.Join(left, ", "))
	rep["below"] = left
	if rep["ok"] == true {
		rep["ok"], rep["reason"] = false, "child_runs"
	}
	return rep
}

// stopBelow stops what runs below task id, also below a task there that has ended before.
func (t *tasks) stopBelow(id string) []string {
	return t.stopEach(id, `WITH RECURSIVE gone(task) AS (SELECT ?1 UNION
			SELECT c.task FROM task_registry c JOIN gone g ON c.parent=g.task WHERE c.ended_at IS NOT NULL)
		SELECT c.task FROM task_registry c JOIN gone g ON c.parent=g.task WHERE c.ended_at IS NULL`, id)
}

// stopEach stops each task that query selects, which are below above, as parent_stopped, and then what runs below that one. It
// tries all of them, and returns which may still run, each with the reason.
func (t *tasks) stopEach(above, query string, args ...any) (left []string) {
	kids, err := column(t.db, query, args...) // read to its end before the stops: rootd.db has one connection
	if err != nil {
		log.Printf("the tasks below %s: %v", above, err)
		return []string{"all below " + above + ": registry"}
	}
	for _, k := range kids {
		if rep := t.stopOne(k, "parent_stopped"); rep["ok"] != true {
			left = append(left, fmt.Sprintf("%s: %v", k, rep["reason"]))
		}
		left = append(left, t.stopBelow(k)...)
	}
	return left
}

// stopOne stops one task, each step idempotent and none waiting for auditd: its records wait in rootd.db's audit_outbox until
// auditd ACKs them. A task that was sent and hasn't started loses its delegation: it counts no longer (mayStart), and a start
// that is still on its way gets no_delegation (#1031).
func (t *tasks) stopOne(id, reason string) reply {
	if endReasons[reason] == "" || !ids.Is(ids.Task, id) {
		return fail("bad_request")
	}
	if reason == "failed" && t.due(id) {
		reason = "timeout"
	}
	var agent string
	var uid uint32
	row := func() error {
		return t.db.QueryRow(`SELECT agent, uid FROM task_registry WHERE task=?`, id).Scan(&agent, &uid)
	}
	err := row()
	if errors.Is(err, sql.ErrNoRows) {
		if _, err = t.db.Exec(`UPDATE delegations SET expires_at=0 WHERE task=?`, id); err == nil {
			err = row() // a start can have come before that, and none can after it (register)
		}
	}
	if errors.Is(err, sql.ErrNoRows) {
		return fail("no_task")
	} else if err != nil {
		log.Printf("task %s: registry: %v", id, err)
		return fail("registry") // no_task would end agentboxd's tries (#950)
	}
	m := t.stopLock(id)
	m.Lock()
	defer m.Unlock()
	t.stopping.Store(id, reason)
	t0 := time.Now()
	cg := filepath.Join(t.cfg.Cgroup, task.CgroupDir(uid, id))
	// 1-2: cgroup.kill is recursive, so it reaches the payload sub-cgroup; then wait for it to be empty
	if err := os.WriteFile(filepath.Join(cg, "cgroup.kill"), []byte("1"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
		log.Printf("task %s: cgroup.kill: %v", id, err)
	}
	empty := false
	var perr error
	for end := time.Now().Add(stopWait); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		var p bool
		if p, perr = populated(cg); !p {
			empty = true
			break
		}
	}
	if perr != nil {
		log.Printf("task %s: cgroup.events: %v: counted as not empty", id, perr)
	}
	if !empty {
		// in rootd.db at once, so a restart keeps it; step 5 writes it again with ended_at. attach.rescan lifts it once
		// this cgroup is empty.
		if err := attach.BlockTask(t.db, agent, id, t.cfg.Now()); err != nil {
			log.Printf("task %s: block agent %s: %v", id, agent, err)
		}
		msg := fmt.Sprintf("task %s: its cgroup is not empty %v after cgroup.kill: agent %s gets no more tasks (agentbox attach status)", id, stopWait, agent)
		log.Printf("ALERT %s", msg)
		t.auditLater(map[string]any{"type": "ALERT", "reason": "task_not_empty", "task": id})
		if t.alert != nil {
			if err := t.alert("agentbox: task "+agent, msg); err != nil {
				log.Printf("alert not queued: %v", err)
			}
		}
	}
	// 2a: with no writer left, the witness holds every line the task wrote: its check (§5.6), with WITNESS, any
	// GATE_MISMATCH and the alert queued, none of them waited for
	checked := t.closeWitness(id)
	// 3: the unit's ExecStopPost already removes the container; this is its backup, outside the user bus
	acct, err := t.cfg.Accounts.Lookup(agent)
	if err == nil {
		if err := t.cfg.RunAs(acct.UID, acct.podmanEnv(), task.Podman, "rm", "-f", "-i", "-t", "0", task.Container(id)); err != nil {
			log.Printf("task %s: podman rm: %v", id, err)
		}
	}
	// 4: revoke the sockets, then remove the dirs. While the quota fence is up, the proxy and agentbox-git answer only
	// at the thaw: their revoke goes on in the background, and waits in its socket for the broker, which runs it then,
	// as it does a call rootd stopped waiting for (#425)
	fenced := t.fenced != nil && t.fenced()
	for _, v := range task.Svcs {
		req := map[string]any{"call": "revoke", "task": id}
		if v.Name == "gate" {
			req["reason"] = reason // the task's row in state.db ends with it (#950); the others refuse a field they don't know
		}
		revoke := func() {
			if _, err := t.cfg.Svc(v.Name, req); err != nil && !errors.Is(err, ErrNoSvc) {
				log.Printf("task %s: %s revoke: %v", id, v.Name, err)
			}
		}
		if _, frozen := frozenSvcs[v.Name]; frozen && fenced {
			go revoke()
		} else {
			revoke()
		}
		if err := rmtree.Remove(task.SockDir(v.Name, id)); err != nil {
			log.Printf("task %s: %v", id, err)
		}
	}
	if !checked {
		// the witness stays held and its task_denials rows stay: the next task.stop checks it, then ends the row
		return reply{"ok": false, "reason": "registry", "task": id, "empty": empty}
	}
	// 5 and 6: the registry, the task's own delegations and, unless it completed, its pending and approved rows
	n, err := t.end(id, agent, reason, !empty)
	if err != nil {
		// the row stays live: no attach starts, and a task.stop again (or resume after a restart) finishes the stop
		log.Printf("task %s: registry: %v", id, err)
		return reply{"ok": false, "reason": "registry", "task": id, "empty": empty}
	}
	t.stopping.Delete(id)
	go t.drainAudit() // the WRITER_DEL end queued, never waited for (§4.2)
	if n == 1 && t.wake != nil {
		t.wake() // the end alert end queued (#136)
	}
	if n == 1 && t.flushDeny != nil {
		t.flushDeny(id) // the task's DENY records end: a DENY_FLOOD per enforcer that passed its 500 (§9)
	}
	if n == 1 && t.ended != nil {
		t.ended(id)
	}
	if n == 1 {
		log.Printf("task %s stopped (%s) in %d ms", id, reason, time.Since(t0).Milliseconds())
	}
	return reply{"ok": true, "task": id, "stopped": n == 1, "empty": empty}
}

// end is stop steps 5 and 6 in one transaction: a leftover task's block, ended_at, the task's delegations expired and,
// from the call that ends the row, its WRITER_DEL queued in the audit outbox, its asks denied unless it completed, and its
// end alert queued. It reports whether this call ended the row.
func (t *tasks) end(id, agent, reason string, leftover bool) (int64, error) {
	how, limit := t.endHow(id, reason)
	if reason == "reboot" {
		reason = "failed"
	}
	tx, err := t.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	now := t.now()
	if leftover {
		if err := attach.BlockTask(tx, agent, id, t.cfg.Now()); err != nil {
			return 0, err
		}
	}
	res, err := tx.Exec(`UPDATE task_registry SET ended_at=?, end_reason=? WHERE task=? AND ended_at IS NULL`, now, reason, id)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM task_canaries WHERE task=?`, id); err != nil {
		return 0, err
	}
	// after the witness check (closeWitness, step 2a), which is what they are kept for (§5.6)
	if _, err := tx.Exec(`DELETE FROM task_denials WHERE task=?`, id); err != nil {
		return 0, err
	}
	if n == 1 {
		if err := queueAudit(tx, map[string]any{"type": "WRITER_DEL", "holder": "task:" + id}); err != nil {
			return 0, err
		}
	}
	// §4.2 step 6, through settle: open asks stay until they expire only if the task completed. Only the stop that ends
	// the row decides: a later one (the unit's cgroup emptying) carries no end reason of the task's own
	if n == 1 && reason != "completed" {
		if err := settle(tx, final{state: "denied", reason: "TASK_ENDED"}, `task=:task AND state IN ('pending','approved')`, sql.Named("task", id)); err != nil {
			return 0, err
		}
	}
	if _, err := tx.Exec(`UPDATE delegations SET expires_at=? WHERE parent=? AND expires_at > ?`, now, id, now); err != nil {
		return 0, err
	}
	if n == 1 && limit > 0 {
		t.endAlert(tx, id, agent, how, limit, now) // after the asks end: it counts the ones still open
	}
	return n, tx.Commit()
}

// liveRow is one task_registry row with ended_at IS NULL.
type liveRow struct {
	Task   string   `json:"task"`
	Agent  string   `json:"agent"`
	Chain  []string `json:"chain"`
	Trace  string   `json:"trace"`  // keys bills the trace (§6.3); the other services but the gate ignore it
	Skills []string `json:"skills"` // the gate's: the agent's skills for Cedar (Appendix D); the other services ignore it
	Canary string   `json:"canary,omitempty"`
	Probed bool     `json:"probed,omitempty"` // the gate's: the probe passed (§4.2); the other services ignore it
	Login  string   `json:"login,omitempty"`  // keys': the SHA-256 of an attach session's Claude login (#370)
	// Deadline is the gate's too, in Unix ms, for the task's row in state.db (#950). An attach session has none.
	Deadline int64 `json:"deadline,omitempty"`
	// Stopping is the gate's too: why rootd is stopping the task, which is live until each of its sockets is closed (#1098).
	Stopping string `json:"stopping,omitempty"`
	uid      uint32
}

// noSkills is every agent's skills, for Cedar's Agent entity (Appendix D).
// shortcut: no agent has skills until agent.skills.set and the board (#971); then rootd reads them per agent.
var noSkills = []string{}

func (t *tasks) live() ([]liveRow, error) {
	rows, err := t.db.Query(`SELECT r.task, r.agent, r.chain, r.trace, r.uid, r.deadline, coalesce(c.canary, ''), r.probed FROM task_registry r
		LEFT JOIN task_canaries c ON c.task = r.task WHERE r.ended_at IS NULL ORDER BY r.task`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []liveRow{}
	for rows.Next() {
		r := liveRow{Skills: noSkills}
		var c string
		if err := rows.Scan(&r.Task, &r.Agent, &c, &r.Trace, &r.uid, &r.Deadline, &r.Canary, &r.Probed); err != nil {
			return nil, err
		}
		json.Unmarshal([]byte(c), &r.Chain)
		out = append(out, r)
	}
	return out, rows.Err()
}

// agentOf is the agent of a task the registry holds live.
func (t *tasks) agentOf(task string) (string, bool) {
	var agent string
	err := t.db.QueryRow(`SELECT agent FROM task_registry WHERE task=? AND ended_at IS NULL`, task).Scan(&agent)
	return agent, err == nil
}

// agentsOf is the resolver's TaskAgents: the agents of the chain of a task the registry holds live, its own last, so a
// proxy resolution is checked against the list of each one, and a task that ended resolves nothing (§6.2).
func (t *tasks) agentsOf(task string) []string {
	var b string
	var chain []string
	if t.db.QueryRow(`SELECT chain FROM task_registry WHERE task=? AND ended_at IS NULL`, task).Scan(&b) != nil || json.Unmarshal([]byte(b), &chain) != nil {
		return nil
	}
	return resolve.ChainAgents(chain)
}

// listLive answers task.list_live (§2.1): a restarted service rebinds these tasks' sockets. Only the gate, git and keys
// get each task's canary (#105). withSessions adds the attach sessions rootd holds, with their traces and no canary:
// the proxy and keys serve them too (#90). Of those two, keys alone gets canaries, and so the sessions' logins (#370).
func (t *tasks) listLive(withCanary, withSessions bool) reply {
	l, err := t.live()
	if err != nil {
		return fail("registry")
	}
	for i := range l {
		if !withCanary {
			l[i].Canary = ""
		}
		if why, ok := t.stopping.Load(l[i].Task); ok {
			l[i].Stopping = why.(string)
		}
	}
	if withSessions {
		t.sessions.Range(func(_, v any) bool {
			r := v.(liveRow)
			if !withCanary {
				r.Login = ""
			}
			l = append(l, r)
			return true
		})
	}
	return reply{"ok": true, "tasks": l}
}

// list answers `agentbox task list` (admin).
func (t *tasks) list() reply {
	rows, err := t.db.Query(`SELECT task, agent, origin, chain, deadline, started_at, ended_at, end_reason FROM task_registry ORDER BY started_at`)
	if err != nil {
		return fail("registry")
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, agent, origin, chain string
		var dl int64
		var st, en sql.NullInt64
		var why sql.NullString
		if rows.Scan(&id, &agent, &origin, &chain, &dl, &st, &en, &why) != nil {
			continue
		}
		r := map[string]any{"task": id, "agent": agent, "origin": origin, "chain": json.RawMessage(chain), "deadline": dl, "started_at": st.Int64}
		if en.Valid {
			r["ended_at"], r["end_reason"] = en.Int64, why.String
		}
		out = append(out, r)
	}
	return reply{"ok": true, "tasks": out}
}

// result answers `agentbox task result` (admin) with agentboxd's own row of the task (#950): its state, and its result
// with the end of what its CLI printed. What it cost stands beside that (addCost).
func (t *tasks) result(id string) reply {
	rep := t.ofGate(id, map[string]any{"call": "task.result", "task": id})
	if rep["ok"] == true {
		t.addCost(rep, id)
	}
	return rep
}

// output answers `agentbox task watch` (admin) with what the CLI of a task that runs has printed from byte from on, which agentboxd has in
// its memory (#1143), and the task's state.
func (t *tasks) output(id string, from int64) reply {
	return t.ofGate(id, map[string]any{"call": "task.output", "task": id, "from": from})
}

// ofGate is agentboxd's reply to req, which is about the task id.
func (t *tasks) ofGate(id string, req map[string]any) reply {
	if !ids.Is(ids.Task, id) {
		return fail("bad_request")
	}
	rep, err := t.cfg.Svc("gate", req)
	if err == nil && rep == nil {
		err = errors.New("no reply object")
	}
	if err != nil {
		return reply{"ok": false, "error": "agentboxd: " + err.Error()}
	}
	return rep
}

// resume runs after a rootd restart. It sends the task.stop records auditd has not ACKed, deletes the denial ids of
// ended tasks, and watches every live task again; a task whose cgroup is gone is stopped as failed. A rootd killed in a
// parent's task.stop between steps 5 and 7 left its children live: each live child of an ended parent is stopped as
// parent_stopped (#222), and rootd tries until none is left (#1031).
func (t *tasks) resume() {
	go t.drainAudit()
	every := againEvery
	go func() {
		for len(t.stopEach("a task that has ended", `SELECT c.task FROM task_registry c JOIN task_registry p ON p.task = c.parent
			WHERE c.ended_at IS NULL AND p.ended_at IS NOT NULL`)) > 0 {
			time.Sleep(every)
		}
	}()
	// a stop's end deletes its task's denials in the transaction that ends the row: these are left from before it did
	if _, err := t.db.Exec(`DELETE FROM task_denials WHERE task IN (SELECT task FROM task_registry WHERE ended_at IS NOT NULL)`); err != nil {
		log.Printf("task_denials: %v", err)
	}
	l, err := t.live()
	if err != nil {
		log.Printf("task registry: %v", err)
		return
	}
	for _, r := range l {
		t.watchTask(r.Task, r.uid, r.Deadline)
	}
}

// watchTask stops the task when its unit's cgroup empties (the task exited, or RuntimeMaxSec stopped it: stop tells the
// two apart) and, as a backstop, at the deadline plus TimeoutStopSec.
func (t *tasks) watchTask(id string, uid uint32, deadline int64) {
	if t.noWatch || t.cfg.NoLaunch {
		return
	}
	// on the monotonic clock, as the unit's RuntimeMaxSec is: a wall-clock step neither ends the task early nor moves
	// the backstop (#222)
	dl := time.Now().Add(time.UnixMilli(deadline).Sub(t.cfg.Now()))
	t.mu.Lock()
	if t.watch == nil {
		t.watch = map[string]time.Time{}
	}
	if _, ok := t.watch[id]; ok {
		t.mu.Unlock()
		return
	}
	t.watch[id] = dl
	t.mu.Unlock()
	every := againEvery
	go func() {
		defer func() { t.mu.Lock(); delete(t.watch, id); t.mu.Unlock() }()
		cg := filepath.Join(t.cfg.Cgroup, task.CgroupDir(uid, id))
		reason := waitEmpty(cg, dl.Add(task.StopTimeout+5*time.Second))
		if reason == "" {
			reason = "failed"
		}
		// nobody else asks again for a stop of rootd's own (#1031)
		for rep := t.stop(id, reason); rep["ok"] != true && rep["reason"] != "no_task"; rep = t.gateStop(request{Task: id, Reason: reason}) {
			time.Sleep(every)
		}
	}()
}

// runAsTimeout bounds RunAs's systemd-run client: its unit ends by RuntimeMaxSec=4 plus TimeoutStopSec=1. A var:
// TestRunAsBounded checks the argv RunAs passes, so its stub need not finish within the bound on a loaded host (#423).
var runAsTimeout = 5 * time.Second

// StubImage has c's tasks and attach sessions run the release's stub image with the host's /usr, and the box build no
// image: AGENTBOX_TEST_NO_IMAGE_BUILD=1, on a test box only.
func (c *TaskConfig) StubImage() {
	c.Image, c.HostUsr, c.EnsureImage = task.Image(), task.HostUsr(), ensureImage
}

// DefaultTaskConfig is the box's: systemd-run, the svc-<svc>.sock sockets, cgroup2 at /sys/fs/cgroup.
func DefaultTaskConfig() TaskConfig {
	return TaskConfig{
		Pause:  func(a Account) (string, error) { return checkPause("/run/user", "/proc", a) },
		Setup:  func(a Account) error { return userPodman(30*time.Second, a, "ps", "-q") },
		Launch: func(argv []string) error { return runFor(30*time.Second, argv...) },
		RunAs: func(uid uint32, env []string, argv ...string) error {
			// a system unit as the agent uid: no login session, and podman's pause process ends with the unit. systemd
			// stops it at RuntimeMaxSec, SIGKILL 1 s after the SIGTERM, also when runFor kills this client first: a
			// simple unit counts as started at its fork, so TimeoutStartSec would bound nothing (#222)
			a := []string{"systemd-run", "--uid=" + strconv.Itoa(int(uid)), "--wait", "--collect", "--quiet", "-p", "RuntimeMaxSec=4", "-p", "TimeoutStopSec=1"}
			for _, e := range env {
				a = append(a, "-E", e)
			}
			return runFor(runAsTimeout, append(a, argv...)...)
		},
		Svc:         svcCall,
		MakeDir:     makeTaskDir,
		Btrfs:       btrfsCmd{},
		Space:       quota.Space,
		SecretScan:  runSecretScan(filepath.Dir(task.ExportsDir)),
		Cgroup:      "/sys/fs/cgroup",
		Exports:     task.ExportsDir,
		WitnessRoot: witness.Root,
		Seccomp:     seccomp.Path,
		Now:         time.Now,
		GoingDown: func() bool { // systemctl fails for every state but running, and runFor's error ends with the state
			err := runFor(5*time.Second, "systemctl", "is-system-running")
			return err != nil && strings.HasSuffix(err.Error(), "stopping")
		},
	}
}

func runFor(d time.Duration, argv ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// past d, a unit that systemd-run --pipe started still holds the output: the wait for that ends too. ErrWaitDelay is
	// an argv that exited 0 and left a child which holds it.
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return fmt.Errorf("%v: %s", err, bytes.TrimSpace(out))
	}
	return nil
}

// svcLine is req as one line with no HTML escaping: json.Marshal would turn each <, > and & of a dispatch prompt into
// 6 bytes, so a prompt within gate.MaxPrompt could pass svc-gate.sock's line limit.
func svcLine(req map[string]any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(req) // Encode ends the line with '\n'
	return b.Bytes()
}

// svcCall sends one line to svc-<svc>.sock (uid 0 only, §2.1) and decodes the reply.
func svcCall(svc string, req map[string]any) (map[string]any, error) {
	return svcCallFor(svc, req, svcWait(req))
}

// svcWait is svcCall's timeout. In a dispatch or a setup agentboxd itself waits 60 s for task.start, and up to 10 s for each
// of its two writes of the task's row, before and after that. Its answer has to come first: else a person reads that a task
// was refused, and it runs (#950).
func svcWait(req map[string]any) time.Duration {
	switch req["call"] {
	case "dispatch", "setup":
		return 90 * time.Second
	case "memory.purge": // agentboxd waits a minute for its turn, and writes up to 128 MiB of facts anew (#958)
		return 4 * time.Minute
	case "memory.bound", "memory.digest", "memory.counts": // nobody waits longer for their answers (askNotes)
		return notesWait
	case opImport: // agentboxd sends a record to auditd for each fact, and copies up to 1 GiB
		return 30 * time.Minute
	}
	return 60 * time.Second
}

// svcDir holds the svc-<svc>.sock sockets (§2.1). A var: tests point it at a temp dir.
var svcDir = "/run/agentbox-rootd"

// maxReply bounds a reply line from a service or auditd, its newline included, so a peer that misbehaves can't fill
// rootd's memory (#222).
const maxReply = 1 << 20

// readReply reads one reply line from c, at most maxReply bytes of it.
func readReply(c net.Conn) ([]byte, error) { return lineIn(bufio.NewReader(c), maxReply) }

// lineIn is the next line of in, if it has at most most bytes.
func lineIn(in *bufio.Reader, most int) (line []byte, err error) {
	for more := true; more; more = err == bufio.ErrBufferFull {
		var b []byte
		b, err = in.ReadSlice('\n')
		if line = append(line, b...); len(line) > most {
			return nil, fmt.Errorf("reply over %d MiB", most>>20)
		}
	}
	return line, err
}

// svcCallFor is svcCall with the caller's timeout for the whole call.
func svcCallFor(svc string, req map[string]any, timeout time.Duration) (map[string]any, error) {
	line, err := svcLineFor(svc, req, timeout)
	if err != nil {
		return nil, err
	}
	var rep map[string]any
	if json.Unmarshal(line, &rep) != nil || rep == nil { // null gives no error
		return nil, errors.New("the reply is no JSON object") // the decoder's own error can hold a part of the reply
	}
	return rep, nil
}

// svcLineFor is svcCallFor's reply line, for a caller that decodes it itself.
func svcLineFor(svc string, req map[string]any, timeout time.Duration) ([]byte, error) {
	p := svcDir + "/svc-" + svc + ".sock"
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoSvc
	}
	c, err := net.DialTimeout("unix", p, min(5*time.Second, timeout))
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write(svcLine(req)); err != nil {
		return nil, err
	}
	line, err := readReply(c)
	if err != nil {
		return nil, fmt.Errorf("no reply: %v", err)
	}
	return line, nil
}

// ensurePodman runs before every launch, attach and image load, under the agent's starts lock: a stale pause.pid is
// removed and audited, and unless the pause process is live in the agent's user manager, a podman call there makes one
// (§4.2, podmanSetup).
func (t *tasks) ensurePodman(a Account) error {
	if t.cfg.Pause == nil {
		return nil
	}
	why, err := t.cfg.Pause(a)
	if err != nil {
		return err
	}
	if why != "" && why != PauseAbsent {
		log.Printf("agent %s: stale pause.pid (%s) removed", a.Name, why)
		if err := t.audit(map[string]any{"type": "PAUSE_PID_STALE", "agent": a.Name, "reason": why}); err != nil {
			log.Printf("agent %s: PAUSE_PID_STALE not audited: %v", a.Name, err)
		}
	}
	if why == "" || t.cfg.Setup == nil {
		return nil
	}
	return podmanSetup("agent "+a.Name, func() error { return t.cfg.Setup(a) },
		func() bool { return t.agentLive(a.UID) }, func() error { return t.podmanReset(a) })
}

// image is the image a task or session of a runs, which its podman has: the one this box built, by its config digest
// (taskImages.of), or cfg.Image. With the agent's starts lock held, after ensurePodman.
func (t *tasks) image(a Account) (string, error) {
	if t.images != nil {
		return t.images.of(a)
	}
	if t.cfg.EnsureImage != nil {
		if err := t.cfg.EnsureImage(a); err != nil {
			return "", fmt.Errorf("task image: %w", err)
		}
	}
	return t.cfg.Image, nil
}

// ensureAttach is ensurePodman, then image, before an attach session of agent. The starts lock covers the check alone:
// the attach blocked the agent's tasks before it, until its session ends.
func (t *tasks) ensureAttach(agent string) (string, error) {
	a, err := t.cfg.Accounts.Lookup(agent)
	if err != nil {
		return "", err
	}
	defer t.starts.lock(a.Name)()
	if err := t.ensurePodman(a); err != nil {
		return "", err
	}
	return t.image(a)
}

// agentLive reports whether a task, an attach session or a podman call of the agent uid runs: rootd starts each as a
// unit in app.slice of its user manager (task.UnitCgroup), where the manager keeps nothing of its own running. An
// app.slice that can't be read counts as live (populated). An app has a user manager of its own (appLive).
func (t *tasks) agentLive(uid uint32) bool {
	live, err := populated(filepath.Join(t.cfg.Cgroup, task.UnitCgroup(strconv.Itoa(int(uid)), "")))
	if err != nil {
		log.Printf("uid %d: %v: its user manager counts as in use", uid, err)
	}
	return live
}

// userPodman is one podman call of agent a in its user manager, so podman's pause process lands there (§4.2), for at
// most d. --pipe brings podman's own words into the error. As in an app's calls (podmanArgv), TMPDIR is the agent's own
// store: podman load copies the archive there first, and the default, the host's /var/tmp, is outside every qgroup.
// MemoryHigh= bounds the call's page cache. A load of the task image (#757) would fill the agent's share of memory with it
// (#218), and when a slow disk can't take it in time, the kernel kills the share's largest process, a live task for one.
// A load has a dir of its own there, emptied before and after it: one that its time limit or a reboot ends leaves podman's
// copies, twice the archive's size, and podman never looks at them again.
func userPodman(d time.Duration, a Account, args ...string) error {
	argv, tmp := []string{"systemd-run", "--user", "-M", "ag-" + a.Name + "@", "--pipe", "--wait", "--quiet", "--collect",
		"-p", "RuntimeMaxSec=" + strconv.Itoa(int(d.Seconds())), "-p", "MemoryHigh=256M"}, a.Storage
	if args[0] == "load" {
		tmp += "/load"
		argv = append(argv, "-p", "ExecStartPre=/usr/bin/rm -rf "+tmp, "-p", "ExecStartPre=/usr/bin/mkdir "+tmp, "-p", "ExecStopPost=/usr/bin/rm -rf "+tmp)
	}
	argv = append(argv, "--setenv=TMPDIR="+tmp, task.Podman)
	if err := runFor(d+5*time.Second, append(argv, args...)...); err != nil {
		return fmt.Errorf("podman %s as ag-%s: %w", args[0], a.Name, err)
	}
	return nil
}

var imported sync.Map // uid: the agent's podman has the checked stub image, named task.Image()

// ensureImage loads the release's stub image into the agent's podman once per uid (userPodman). The archive must be
// the bytes the signed release's SHA256SUMS names, and pass image.ArchiveCheck, before podman reads it (#102, #109,
// #173); then the name points at the checked config digest, so podman runs nothing else under it.
func ensureImage(a Account) error {
	if _, ok := imported.Load(a.UID); ok {
		return nil
	}
	p, sums, err := releaseFiles(task.Release) // check and load the same file, even if current switches between
	if err != nil {
		return err
	}
	if err := image.CheckRelease(sums, task.ArchiveName(runtime.GOARCH), p); err != nil {
		return err
	}
	cfg, err := image.ArchiveCheck(p)
	if err != nil {
		return err
	}
	id := strings.TrimPrefix(cfg, "sha256:")
	if userPodman(30*time.Second, a, "image", "exists", id) != nil {
		if err := userPodman(60*time.Second, a, "load", "-q", "-i", p); err != nil {
			return err
		}
	}
	// podman's image ID is the config digest: by ID, not by the name podman load gave it
	if err := userPodman(30*time.Second, a, "tag", id, task.Image()); err != nil {
		return fmt.Errorf("podman load gave no image %s: %v", id, err)
	}
	imported.Store(a.UID, true)
	return nil
}

// releaseFiles is the task image and the SHA256SUMS of the release current names, resolved once: install.sh moves
// current with mv -T, so two reads through it could check one release's image against another's sums (#217).
func releaseFiles(current string) (img, sums string, err error) {
	rel, err := filepath.EvalSymlinks(current)
	if err != nil {
		return "", "", err
	}
	return rel + strings.TrimPrefix(task.ImageFile, task.Release), rel + strings.TrimPrefix(task.ReleaseSums, task.Release), nil
}
