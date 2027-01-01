// Package rootd is agentbox-rootd (ARCHITECTURE.md §2, §5.2), the root executor. The week-3 skeleton holds the state
// store, the systemd-activated sockets with their peer checks, the resolver that fills the broker destination sets
// (§6.1, §6.3, Appendix B) and audit segment creation and sealing (§9). Pending ops, the floor and the task registry
// come in later weeks on the same sockets and store.
package rootd

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"agentbox/internal/audit"
	"agentbox/internal/budgets"
	"agentbox/internal/fw"
	"agentbox/internal/gate"
	"agentbox/internal/git"
	"agentbox/internal/image/build"
	"agentbox/internal/image/pull"
	"agentbox/internal/ops"
	"agentbox/internal/policy"
	"agentbox/internal/rootd/accounts"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/rootd/cas"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/nl"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/rootd/resolve"
	"agentbox/internal/task"
	"agentbox/internal/taskrun"

	"modernc.org/sqlite"
)

// Config is rootd's command line (agentbox rootd).
type Config struct {
	DB             string        // rootd.db
	EgressDir      string        // control/egress
	AuditDir       string        // audit/
	ElementTimeout time.Duration // dst set element timeout (Appendix B: 10 min)
	RefillInterval time.Duration // timer refill and ntfy_dst refresh (§6.1: 5 min)
	AuditSocket    string        // auditd's rootd producer socket, for DENY records
	GenDir         string        // the release's gen/: the files generated from the op registry (ops.Check)
	UnitsDir       string        // the release's systemd/: the units unit.failed may name (#755); "" is beside GenDir
	SealCrash      func(string)  // AGENTBOX_TEST_CRASH: audit.Files' seal points and the pending points (#351); nil in production
	TestWrite      Effect        // AGENTBOX_TEST_GATE_EFFECT: a test effect in place of file.write's own executor (#28); nil in production
	TestApps       []string      // AGENTBOX_TEST_APPS: the <agent>/<app> pairs rootd makes apps of on a test box (#746); none in production
	RawAudit       bool          // AGENTBOX_TEST_AUDIT_RAW: INTENT args without their audit classes (test VMs only)
	Tasks          TaskConfig    // task.start and task.stop (§4.2)
	Attach         attach.Runner // runs agent.attach sessions; nil: attach.Podman with the task image
	AttachRoot     string        // /var/lib/agentbox (attach.Root) unless a test sets it
	ArchiveDir     string        // the removed agents' archives (the dir of accounts.Agent.Archive) unless a test sets it
	Alert          func(title, msg string) error
	QuotaHold      string        // AGENTBOX_TEST_QUOTA_HOLD: while this file exists, a qgroup repair waits before its rescan (test VMs only)
	QuotaFlag      string        // the file that exists while the quota fence is up; "" is quota.FenceFlag: tests set it
	ClaimHold      string        // AGENTBOX_TEST_CLAIM_HOLD: while this file exists, the runner waits before each claim (test VMs only)
	BatchHold      string        // AGENTBOX_TEST_BATCH_HOLD: while this file exists, the runner waits between a batch's members (test VMs only)
	OSHold         string        // AGENTBOX_TEST_OS_HOLD: while <dir>/<step> exists, an os row waits before that step (osStep; test VMs only)
	AppHold        string        // AGENTBOX_TEST_APP_HOLD: while this file exists, an app op waits once it has its app's lock (test VMs only)
	OSProtected    bool          // AGENTBOX_TEST_OS_PROTECTED: an OS change that root makes or a human plans may touch protected packages (osPlan; test VMs only)
	PadLog         string        // AGENTBOX_TEST_PAD_LOG: each padded reply's op, code and receipt-to-send ms are appended here (test VMs only)
	CommitDelay    time.Duration // AGENTBOX_TEST_COMMIT_DELAY: each commit to rootd.db takes this much longer, as on a slow disk (#623; test VMs only)
	SweepInterval  time.Duration // the cache stores' nested-subvolume sweep and the CAS sweep (§4.1, §5.2: hourly); 0: an hour
	Budgets        string        // budgets.toml; "" is budgets.Path
	Shares         string        // the day shares rootd writes for keys; "" is budgets.SharesPath
	// the brokers' credentials (#108): the store ("" is CredStore), how a value is encrypted and a stored one checked
	// (nil: systemd-creds) and how a broker unit restarts (nil: systemctl); tests replace them
	CredStore string
	Encrypt   func(name, value string) ([]byte, error) // the ciphertext
	Decrypt   func(name, path string) error            // nil when the credential at path decrypts
	Restart   func(unit string, ifRunning bool) error
	Git       GitCall // svc-git.sock; nil: gitCall
	Policy    string  // control/policy/custom.cedar unless a test sets it

	// P's floorVersion and updatePolicyDigest (§5.2, #347): the release version (main.version), and
	// control/update-policy (UpdatePolicyPath) unless a test sets it
	Version      string
	UpdatePolicy string

	// Publish sends one alert, with its Click URL or none (ntfy.Alert). Run puts an outbox in rootd.db in front of it
	// and sets Alert and AlertClick to queue there; with no Publish there is no outbox, and Alert is the caller's (tests).
	Publish    func(title, msg, click string) error
	AlertClick func(title, msg, click string) error

	// the phone path (#344): the tailscale CLI ("" is TailscaleCLI; AGENTBOX_TEST_TAILSCALE on test VMs), and phone
	// setup's ntfy step, which returns the alert topic and the phone user's token (nil: phoneNtfyUnit)
	Tailscale string
	PhoneNtfy func(box string, rotate bool) (topic, token string, err error)

	ApproverFile string // approver #1's key line, which rootd imports (#24); "" is seed.ApproverPath

	// the OS planner (#739): the release's apt/ ("" is task.Release's), AGENTBOX_TEST_OS_ORIGINS' test origins on a
	// test box
	AptDir      string
	TestOrigins []osplan.TestOrigin
	// the kernel floor (kernel.go, #116) on a test box: AGENTBOX_TEST_KERNEL_FLOOR's version in place of the release's, and
	// AGENTBOX_TEST_KERNEL_INDEX's index in place of resolute-security's; "" and nil in production
	KernelFloor     string
	TestKernelIndex *osplan.TestOrigin
	// the image bases (bases.go, #173): bases.list, the archives and the pull dirs ("" is BasesList, BasesDir and
	// PullDir), and AGENTBOX_TEST_REGISTRY's <ip>:<port>, the one private address a pull may reach on a test box
	BasesList, BasesDir, PullDir string
	TestRegistry                 string

	// the local LLM (llm.go, #287): how llm.recycle and the status read, stop and start the instance units (nil:
	// systemctl), the cgroup tree a recycle finds the old instance's processes in ("" is /sys/fs/cgroup), the pinned
	// model the status and the model watch look for ("" is llm.Model), and decide's socket the decide watch looks for
	// ("" is llm.DecideSock, #31)
	Systemctl  func(args ...string) ([]byte, error)
	CgroupRoot string
	Model      string
	DecideSock string
	// AppImages holds each app's image store, app-<M>, where its builds run (#748); "" is accounts.App.Images's dir
	AppImages string
	// SrvDir holds each app's data store, app-<M>, which file.write writes (#28); "" is accounts.Srv
	SrvDir string
	// AppRun holds the apps' run dirs, <M>/in ("" is apprun.RunDir), and AppUnits each app's Quadlet dir, app-<M>, and
	// the shim root ("" is the app's XDG config dir and apprun.ShimRoot): tests set them
	AppRun, AppUnits string
	MemInfo          string // where appLimit reads the box's RAM (#926); "" is /proc/meminfo
}

// Socket names: each .socket unit sets FileDescriptorName= to one of these.
const (
	sockAdmin = "admin"
	sockSeal  = "audit-seal" // auditd's audit-seal.sock: audit.create and audit.seal (audit.SealClient)
)

// OpenDB opens rootd.db with WAL and synchronous=FULL (§2, App. E) and creates the week-3 tables.
func OpenDB(path string) (*sql.DB, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	// agentbox-reconcile opens rootd.db before rootd, under the default umask: create it 0600, and fix one made 0644.
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	err = f.Chmod(0o600)
	f.Close()
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)&_pragma=secure_delete(ON)&_pragma=busy_timeout(10000)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1) // one writer; every transaction is BEGIN IMMEDIATE
	if err := walFull(db); err != nil {
		db.Close()
		return nil, err
	}
	for _, schema := range []string{resolve.Schema, accounts.Schema, accounts.AppSchema, taskSchema, snapSchema, secretSchema, attach.Schema, attach.BaselineSchema, attach.LoginSchema, alertSchema,
		taskAlertSchema, cacheAlertSchema, gitSchema, auditOutboxSchema, approverSchema, passkeySchema, pushPolicySchema, witnessSchema, cas.Schema,
		onfailureSchema, fileSchema, appServeSchema, imageSchema, cliSchema, benchSchema, updatePolicySchema, nightlySchema, kernelSchema, importSchema, cleanupSchema, digestSchema} {
		if _, err := db.Exec(schema); err != nil {
			db.Close()
			return nil, err
		}
	}
	for _, c := range [][3]string{{"alert_outbox", "click", "TEXT NOT NULL DEFAULT ''"}, {"alert_outbox", "unstored", "INTEGER NOT NULL DEFAULT 0"}, // #344, #936
		{"pending", "kind", "TEXT NOT NULL DEFAULT 'ask' CHECK(kind IN ('ask','free','run'))"}, {"pending", "ask_reason", "TEXT"}, {"pending", "next", "TEXT"}, // #23
		{"pending", "plaintext", pendingPlaintext}, {"pending", "human", "TEXT"}, // #347
		{"pending", "notified", pendingNotified},                                                                                           // #349
		{"pending", "sig", "TEXT CHECK(sig IS NULL OR json_valid(sig))"},                                                                   // #24
		{"pending", "policy_id", "TEXT"},                                                                                                   // #303
		{"pending", "label", pendingLabel},                                                                                                 // #31
		{"task_registry", "result_sha256", "TEXT"}, {"task_registry", "result_len", resultLen}, {"task_registry", "reported", reportedCol}, // #355
		{"task_registry", "commits", commitsCol}, {"task_registry", "boot", "TEXT"}, {"task_registry", "alerted", alertedCol}, // #136
		{"task_denials", "n", denialsN},                            // #355
		{"task_requests", "taint", "TEXT"},                         // #132
		{"delegations", "tainted", sentTaint},                      // #33
		{"attach_baseline", "snapshot", attach.BaselineSnapshot}} { // #453
		if err := addColumn(db, c[0], c[1], c[2]); err != nil {
			db.Close()
			return nil, err
		}
	}
	if _, err := db.Exec(pendingMoves + pendingCAS + pendingAsks + osSchema); err != nil { // after the columns and the tables they read (#350, #738, #29)
		db.Close()
		return nil, err
	}
	return db, nil
}

// addColumn adds a column a later release gave a table to a rootd.db an earlier release made: CREATE TABLE IF NOT
// EXISTS leaves that table as it was. One BEGIN IMMEDIATE, so two processes opening the store add it once.
func addColumn(db *sql.DB, table, col, decl string) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var n int
	if err := tx.QueryRow(`SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, col).Scan(&n); err != nil || n > 0 {
		return err
	}
	if _, err := tx.Exec(`ALTER TABLE ` + table + ` ADD COLUMN ` + col + ` ` + decl); err != nil {
		return fmt.Errorf("rootd.db: %s.%s: %v", table, col, err)
	}
	return tx.Commit()
}

// slowCommits makes each commit on db's one connection take d longer (Config.CommitDelay).
func slowCommits(db *sql.DB, d time.Duration) error {
	c, err := db.Conn(context.Background())
	if err != nil {
		return err
	}
	defer c.Close()
	return c.Raw(func(dc any) error {
		dc.(sqlite.HookRegisterer).RegisterCommitHook(func() int32 { time.Sleep(d); return 0 })
		return nil
	})
}

// OpenReader opens a pool that only reads rootd.db, which OpenDB made. In WAL mode its reads don't wait for db's one
// writer, so a read before a task op's receipt (budget.left, Cedar's context) or on a miss's way to its reply (the
// live row, the item it names) doesn't queue behind another request's commit (#26, C-G7).
func OpenReader(path string) (*sql.DB, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(10000)&_pragma=query_only(1)")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	return db, nil
}

// reader is rootd.db's read pool (OpenReader), or db when the server has none.
func (s *server) reader() *sql.DB {
	if s.rdb != nil {
		return s.rdb
	}
	return s.db
}

// walFull is App. E's mode for rootd.db: WAL with synchronous=FULL, and secure_delete, which overwrites the text of a row
// that ends: a purge of a fact counts on it (#958), and TestFactRowLeavesNoRest says why it is enough. A store in another
// mode is set up wrong, so a restart would refuse again: ErrRefused.
func walFull(db *sql.DB) error {
	var mode string
	var syncv, secure int
	if err := db.QueryRow(`PRAGMA journal_mode`).Scan(&mode); err != nil {
		return err
	}
	if err := db.QueryRow(`PRAGMA synchronous`).Scan(&syncv); err != nil {
		return err
	}
	if err := db.QueryRow(`PRAGMA secure_delete`).Scan(&secure); err != nil {
		return err
	}
	if mode != "wal" || syncv != 2 || secure != 1 {
		return fmt.Errorf("rootd.db: journal_mode=%s synchronous=%d secure_delete=%d, need wal, FULL (2) and ON (1): %w", mode, syncv, secure, ErrRefused)
	}
	return nil
}

// auditIDs is agentbox-audit's uid and gid, the owner of every segment rootd creates. sysusers.d makes them, so a box
// without them is set up wrong: ErrRefused.
func auditIDs() (uint32, uint32, error) {
	uid, uok := lookupUID("agentbox-audit")
	gid, gok := lookupGID("agentbox-audit")
	if !uok || !gok {
		return 0, 0, fmt.Errorf("no agentbox-audit user or group (sysusers.d/agentbox.conf): %w", ErrRefused)
	}
	if uid > math.MaxInt32 || gid > math.MaxInt32 { // chown takes ints; -1 there would mean "unchanged"
		return 0, 0, fmt.Errorf("agentbox-audit's uid %d or gid %d is out of range: %w", uid, gid, ErrRefused)
	}
	return uid, gid, nil
}

// lookupUID and lookupGID are a user's and a group's id on the box. Vars, so the peer tests can name their own.
var lookupUID = func(name string) (uint32, bool) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(n), err == nil
}

var lookupGID = func(name string) (uint32, bool) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(g.Gid, 10, 32)
	return uint32(n), err == nil
}

// approveNotAdmin is §2.1's start check: agentbox-approve is never a member of agentbox-admin.
func approveNotAdmin() error {
	u, err := user.Lookup("agentbox-approve")
	if err != nil {
		return nil // no approvald yet: nothing to check
	}
	g, ok := lookupGID("agentbox-admin")
	if !ok {
		return nil
	}
	ids, err := u.GroupIds()
	if err != nil {
		return fmt.Errorf("agentbox-approve's groups: %v", err)
	}
	if slices.Contains(ids, strconv.FormatUint(uint64(g), 10)) {
		return fmt.Errorf("agentbox-approve is a member of agentbox-admin: %w (§2.1)", ErrRefused)
	}
	return nil
}

// ErrRefused marks a start check's refusal (§2.1, §5.1): the box is set up wrong, so a restart would refuse again.
var ErrRefused = errors.New("refusing to start")

// ExitRefused (EX_CONFIG) is agentbox rootd's exit status for ErrRefused. agentbox-rootd.service lists it in
// RestartPreventExitStatus=: in RestartMode=direct an automatic restart never ends the start job, so without it
// systemctl start and restart would hang for as long as rootd refuses (#256).
const ExitRefused = 78

// Run is agentbox-rootd.service (Type=notify): check, open the store, make the dst sets match it, serve the
// activated sockets, and only then send READY=1.
func Run(cfg Config) error {
	if err := ops.Check(cfg.GenDir); err != nil {
		return fmt.Errorf("op registry mismatch, %w (§5.1): %v", ErrRefused, err)
	}
	log.Printf("op registry matches %s: %d ops, digest %s", cfg.GenDir, len(ops.Registry), ops.Digest())
	pol, err := startPolicy(cfg.policyPath())
	if err != nil {
		return err
	}
	if err := approveNotAdmin(); err != nil {
		return err
	}
	lns, err := listeners()
	if err != nil {
		return err
	}
	db, err := OpenDB(cfg.DB)
	if err != nil {
		return err
	}
	defer db.Close()
	if cfg.CommitDelay > 0 {
		if err := slowCommits(db, cfg.CommitDelay); err != nil {
			return err
		}
	}
	rdb, err := OpenReader(cfg.DB)
	if err != nil {
		return err
	}
	defer rdb.Close()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	var ob *outbox
	if cfg.Publish != nil { // every alert goes through rootd.db's outbox: one raised while ntfy is down goes out later (§11)
		ob = &outbox{db: db, send: cfg.Publish, kick: make(chan struct{}, 1)}
		go ob.run(ctx, alertRetry)
		cfg.Alert, cfg.AlertClick = ob.queue, ob.queueClick
	}
	da := newDenyAudit(func(r map[string]any) error { return auditSend(cfg.AuditSocket, r, nil) })
	go da.Run(ctx)
	// the floor's DENY records of live tasks (§9, #349): one group per task, with no period, which task.stop flushes
	dt := &audit.Coalescer{Send: func(r map[string]any) error { return auditSend(cfg.AuditSocket, r, nil) }}
	go dt.Run(ctx)
	svc := &resolve.Service{
		DB: db, Dir: cfg.EgressDir, Resolver: resolve.Varlink{Path: resolve.ResolvedSocket},
		Route: nl.CheckRoute, Own: resolve.OwnAddrs, Nft: resolve.Nft{Path: "nft"}, Flows: nl.DeleteFlows, TCPFlows: nl.TCPFlows,
		Now: time.Now, Clock: fw.Clock, Timeout: cfg.ElementTimeout, Pref64: resolve.Networkd{Path: resolve.NetworkdSocket}.Pref64,
		Deny: func(svc, entry, reason, detail string) {
			log.Printf("DENY by=rootd svc=%s entry=%s code=%s detail=%q", svc, entry, reason, detail)
			if r, ok := denyOf(svc, entry, reason, detail); ok {
				da.Deny(r) // never blocks: a full queue drops the record, with its own log line
			}
		},
	}
	if err := fw.RecordFixed(db); err != nil { // the fixed port_allow rows, before the refill puts them in the set
		return fmt.Errorf("port_allow rows: %v", err)
	}
	if err := syncAppPorts(db, nil); err != nil { // the apps' tuples too (§6.1): an admin may have come or gone
		log.Printf("apps' port_allow rows: %v; the refill keeps the rows rootd.db has", err)
	}
	res, err := refill(db, svc)
	if err = startRefill(err, cfg.Alert); err != nil {
		return fmt.Errorf("sets do not match rootd.db: %v", err)
	}
	log.Printf("sets match rootd.db: %d live elements re-added, %d revoked, %d expired, %d unknown removed",
		res.Added, res.Revoked, res.Expired, res.Extra)

	auid, agid, err := auditIDs()
	if err != nil {
		return err
	}
	files := &audit.Files{Dir: cfg.AuditDir, UID: int(auid), GID: int(agid), Crash: cfg.SealCrash}
	s := &server{cfg: cfg, db: db, svc: svc, seal: files, imports: boxImport(files),
		rdb:      rdb,
		denyHour: da, denyTask: dt, removed: make(chan struct{}, 1),
		store: accounts.EnsureStore, storeApp: accounts.EnsureAppStore, nested: nestedIn,
		applyOS:      func() error { _, err := quota.Run("systemctl", "start", accounts.Unit); return err },
		inconsistent: quota.Inconsistent, qrescan: quota.Rescan, qlimit: quota.Refresh, qcounting: quota.Counting, qparent: quota.ParentUse, qowned: quota.CheckOwned,
		proxyActive: func() (bool, error) { // whether it has a process: one that starts or stops has one, and is-active says no to both
			pid, err := quota.Run("systemctl", "show", "-p", "MainPID", "--value", ProxyUnit)
			return strings.TrimSpace(string(pid)) != "0", err
		},
		limitCache: quota.LimitSubvol, limitCAS: quota.LimitCAS, past: quota.Past, lifted: quota.Lifted, freed: quota.Freed, held: quota.Held,
		bench: benchState{dir: filepath.Join(gens.StateDir, "workbench"), build: build.RunUnit, room: quota.AgentRoom,
			parse: devcontainerUnit(task.ControlDir)}}
	s.audit = func(r map[string]any) error { return auditSend(cfg.AuditSocket, r, s.slowDisk) }
	s.recreateCache = s.recreateCacheStore
	s.depcheck, s.history = s.depcheckUnit(task.ControlDir), s.historyUnit(task.ControlDir)
	s.cas = &cas.Store{DB: db, Dir: gens.CASDir, Budgets: func() (budgets.Budgets, error) { return budgets.Read(s.budgetsPath()) },
		Space: quota.Space, Fenced: s.fenced.Load, Full: s.casFull}
	if err := s.cas.Init(); err != nil {
		log.Printf("cas: %v; every CAS binding is refused until a restart finds cas/", err) // reconcile makes it before rootd
		s.cas = nil
	}
	s.policy.Store(pol)
	if cfg.Tasks.Accounts == nil {
		cfg.Tasks.Accounts = idsAccounts{db}
	}
	if cfg.Tasks.EgressDir == "" {
		cfg.Tasks.EgressDir = cfg.EgressDir
	}
	if cfg.Tasks.Btrfs != nil {
		cfg.Tasks.Btrfs = checkedBtrfs{cfg.Tasks.Btrfs, s.fenceAfter}
	}
	boot, _ := fw.Clock()
	s.tasks = &tasks{cfg: cfg.Tasks, db: db, boot: boot, audit: s.audit, fenced: s.fencedNow, rebooting: s.rebooting.Load, alert: cfg.Alert, nested: s.nested, query: func(r map[string]any) (*auditReply, error) { return auditQuery(cfg.AuditSocket, r) },
		budgets: func() (budgets.Budgets, error) { return budgets.Read(s.budgetsPath()) }, flushDeny: dt.Flush, ended: s.taskEnded, podmanReset: s.agentReset, release: cfg.Version,
		kernel: s.kernelWhy}
	if ob != nil {
		s.tasks.wake = ob.wake // a witness check's alert (#355) and a task's end alert (#136), each queued in its own transaction
	}
	s.tasks.over = s.overQuota
	if cfg.Tasks.Image == "" {
		s.tasks.images = s.newTaskImages()
	}
	svc.TaskAgents = s.tasks.agentsOf // before the accept loops start, so every resolve request sees it
	s.tasks.reopenWitnesses()
	s.tasks.resume()                       // sends the audit outbox's records at start
	go s.tasks.resendLoop(ctx, auditRetry) // and every 10 s: WITNESS and GATE_MISMATCH auditd hasn't ACKed (#355)
	s.endOverride()                        // before the first step of this one
	s.tasks.sweepSnapshots()
	if err := s.dropCopies(); err != nil {
		log.Printf("what an export of an earlier rootd left: %v", err)
	}
	if s.cfg.Attach == nil {
		t := s.tasks.cfg
		s.cfg.Attach = attach.Podman{Seccomp: t.Seccomp, Image: t.Image, HostUsr: t.HostUsr, Ensure: s.tasks.ensureAttach}
	}
	s.sweepSessions() // after the Runner: it stops the sessions an earlier rootd left
	s.startQuota()
	if len(cfg.TestApps) > 0 { // before rootd listens, so a gate's first request finds the apps
		s.agentMu.Lock()
		s.testApps("", true)
		s.agentMu.Unlock()
	}
	if s.git = cfg.Git; s.git == nil {
		s.git = gitCall
	}
	if err := s.denyUnsigned(); err != nil { // before recovery: no admin's approval of an earlier release runs (#24)
		return fmt.Errorf("pending rows approved unsigned: %v", err)
	}
	noLeases()             // before recovery's unlink of a write's temp: no app can hold it up (#28)
	s.reconcileStart()     // §5.2 recovery, before rootd listens: the pending rows auditd alone settles
	s.cleanAll()           // then what clears of an earlier rootd left (#910)
	s.sweepDepchecks()     // and a dependency check that it left running (#35)
	s.reconcileApps()      // every live app's units from its row as recovery left it, before any user manager starts
	s.expirePasskeys(true) // no registration window outlives a rootd (§5.4)
	s.sweepCAS()           // after recovery's final moves, before any binding: nothing live holds the store yet (#738)
	s.startPlanner()       // the lists snapshot, before any os.pkg binding (#739)
	s.ensureBases()        // bases.list before system.info's first read (#173)
	// approver #1 (§5.4): at first boot auditd starts after rootd, so the import retries after READY=1 until it lands
	approver, ierr := s.importApprover()
	if !approver {
		log.Printf("approver #1 not imported yet: %v; rootd tries again every %v", ierr, importRetry)
	}
	for name, ln := range lns {
		go s.accept(name, ln)
	}
	s.ensureCreds() // before READY=1: the broker units order after rootd and load these at start
	s.holdSuper()   // before READY=1, which each agent's and app's user manager waits for
	if err := notify("READY=1\nSTATUS=sets match rootd.db"); err != nil {
		return err
	}
	go s.checkCreds()              // after READY=1: a TPM unseal takes a while, and no start waits on the check
	go s.settleOS()                // after READY=1: the os row an earlier rootd or boot left, whose units ask rootd's quota.check (#29)
	go s.startServices()           // after READY=1, which ntfy waits for: what an earlier rootd stopped for a reboot that never came (#573)
	go s.appsUp()                  // after READY=1: the app user managers order after rootd
	go s.phoneStatus()             // the serve check at start (§5.4): it logs the state, or an ALERT
	go s.serveStart(ctx)           // the apps' serve entries, as their rows sign for them (§5.4, #749)
	go s.sweepLoop(ctx)            // recovery's sweep, every 60 s: approved rows to the runner, executing ones to Reconcile
	go s.importLoop(ctx, approver) // approver #1 until it lands, every 60 s
	go s.imageLoops(ctx)           // the listed bases with no archive, at once and hourly (#173), and the task image (#757)
	go s.modelLoop(ctx)            // the pinned local LLM model, and decide's socket and speed: ALERT model_missing, decide_off, decide_slow (#287, #31, #983)
	go s.sweepAside()              // the trees whose removal an earlier rootd did not finish, however large
	go s.cleanupLoop(ctx)          // what agentbox-git and agentboxd still have of a removed agent (#1014)
	go s.settleLoop(ctx)           // what an import left that a stop or a crash cut off (#117)
	go s.watchKernel()             // the kernel floor's alerts: a boot no agent may run on, a kernel or lists too old (#116)
	s.refresh(ctx)                 // ntfy_dst at start, then on the timer
	s.agentMu.Lock()
	s.refreshShares()
	s.agentMu.Unlock()
	t := time.NewTicker(cfg.RefillInterval)
	defer t.Stop()
	sweep := cfg.SweepInterval
	if sweep <= 0 {
		sweep = time.Hour
	}
	sw := time.NewTicker(sweep)
	defer sw.Stop()
	ex := time.NewTicker(expiryTick)
	defer ex.Stop()
	for {
		select {
		case <-sw.C:
			go s.sweepCaches()
			go s.sweepCAS()
			go s.sweepAside()
		case <-ex.C:
			s.expireAll() // every read path counts a stale ask expired already; this moves it, with its reason (§5.4 Expiry)
			s.flushApprove()
			s.expirePasskeys(false)
			go s.collectCAS() // after the expiries: their final moves dropped their rows' refs (§5.2 CAS cleanup)
			go s.digests()    // the new notes of each tainted workspace, once a day (#963)
		case <-ctx.Done():
			// the listeners stay open: a new request gets "stopping" instead of waiting for the next rootd, and the
			// seal socket keeps serving the RESULTs in flight
			s.drain(drainTimeout) // a request past its INTENT ACK gets its effect and RESULT before rootd exits
			return nil
		case <-t.C:
			if res, err := refill(db, svc); err != nil {
				log.Printf("timer refill: %v", err)
			} else if res != (resolve.RefillResult{Added: res.Added}) {
				log.Printf("timer refill: %+v", res)
			}
			s.refresh(ctx)
			s.holdSuper()
			go s.check(true)
		}
	}
}

// startRefill returns the refill error that stops rootd's start. A COMMIT that failed after nft ran (a full control
// state) left the kernel a subset of rootd.db's rows, which fwcheck accepts: rootd alerts and starts, and its timer
// refill retries (#219 R154).
func startRefill(err error, alert func(title, msg string) error) error {
	if !errors.Is(err, resolve.ErrNotRecorded) {
		return err
	}
	log.Printf("ALERT refill at start: %v; rootd starts with the sets nft holds, and its timer refill retries", err)
	if alert != nil {
		const msg = "rootd.db could not record the refill at start, so the firewall sets hold a subset of its answers. " +
			"rootd started anyway, and its timer refill retries."
		if err := alert("agentbox: rootd.db", msg); err != nil {
			log.Printf("alert not queued: %v", err)
		}
	}
	return nil
}

// refill makes every set rootd fills match rootd.db: the exact sets (fw.Refill), then the dst sets.
func refill(db *sql.DB, svc *resolve.Service) (resolve.RefillResult, error) {
	if err := fw.Refill(db); err != nil {
		return resolve.RefillResult{}, fmt.Errorf("port_allow, allow_private4/6: %v", err)
	}
	return svc.Refill()
}

type server struct {
	cfg    Config
	tasks  *tasks                                       // nil: no task ops (tests)
	git    GitCall                                      // svc-git.sock
	auditQ func(map[string]any) (map[string]any, error) // a query on auditd's rootd socket (op.get); nil: cfg.AuditSocket
	// now and sleep are the reply floors' clock (hold); nil: time.Now and time.Sleep
	now   func() time.Time
	sleep func(time.Duration)
	// fixed is a test's own value for each pending id an ask's rows take (kind ids.Pending) and for P's nonce (kind
	// "nonce"), so it can compare the P of two runs byte for byte (#26); nil: ids.New and crypto/rand
	fixed func(kind string) string
	// inflight is every pending id whose execution or reconcile runs in this process, from before the claim: a
	// reconcile of a row in it answers "running now" (#528)
	inflight sync.Map
	reads    ghReads // gh.*.read per agent per UTC hour
	db       *sql.DB
	rdb      *sql.DB // OpenReader's pool, for a task op's reads before its first write; nil: db (tests)
	svc      *resolve.Service
	seal     audit.Sealer
	super    []byte // the page that holdSuper keeps in memory
	// audit sends one record to auditd's rootd producer socket and returns nil only on its ACK (auditSend)
	audit    func(map[string]any) error
	slowTold atomic.Bool // slowDisk's alert is queued, or on its way there
	// the DENY records (§9): denyHour, the resolver's and those of denials that name no live task, ends its groups
	// hourly; denyTask holds one group per live task until task.stop flushes it (#349). nil: no records (tests).
	denyHour, denyTask *audit.Coalescer
	// statusSlots is task -> *statusSlot: each task's ask.status spacing and open wait (#349)
	statusSlots sync.Map
	denials     denialLog // task_denials' writes (recordDenial)
	// quoting holds each task with an ask.quote in flight, from its receipt to its reply (#356)
	quoting sync.Map
	// canaryTainted holds each task whose canary TAINT auditd ACKed (#395). taint.clear refuses task subjects, so the
	// task stays tainted, and its later canary hits send no TAINT. It only grows by tasks that sent their canary out.
	canaryTainted sync.Map
	// refTaints is task -> *atomic.Int64: how many refs its pushes tainted (#770), a few bytes for each tainted task that
	// pushed, until rootd restarts
	refTaints sync.Map

	asideMu sync.Mutex // one sweepAside at a time
	agentMu sync.Mutex // one agent.add, agent.remove, budget.set or cache.purge at a time, and the day shares each writes
	// agentOpMu is taken before agentMu: one agent.add or agent.remove at a time also while stopRemoved lets go of agentMu
	agentOpMu sync.Mutex
	exporting atomic.Pointer[boxExport] // the box.export or box.import that runs, nil for none (#117)
	imports   importSteps
	removed   chan struct{} // cap 1: agent.remove or an import tells cleanupLoop; nil: no loop (tests)

	store func(accounts.Agent, uint64) error
	// storeApp makes an app's stores in its owner's 1/N (accounts.EnsureAppStore, #746); nil: none (tests)
	storeApp func(accounts.App, uint64) error
	nested   func(subvol string) ([]string, error)
	// applyOS runs accounts.Reconcile in agentbox-accounts.service: rootd's ProtectSystem=strict keeps /etc read-only here
	applyOS func() error

	// reqs is held shared while a request line is handled and its reply written (answer); drain takes it to wait for
	// those in flight. stopping is set once the drain begins: a new attach is refused.
	reqs     sync.RWMutex
	stopping atomic.Bool
	// rebooting: a nightly update waits to reboot the box, so no new task or attach session starts; nightMu plans one
	// night at a time (nightly.go, #744)
	rebooting atomic.Bool
	nightMu   sync.Mutex

	live sync.Map // agent -> session id of each running attach
	ends sync.Map // session id -> the context.CancelFunc that ends it, while it runs
	seen sync.Map // agent -> *attach.Seen: every session-home token version since rootd started, in memory only
	// watched is agent -> the session id whose every token version this rootd process saw: after a restart a rescan
	// can't match the versions the session rotated away, so it doesn't lift that block alone
	watched sync.Map
	// checks is agent -> one control-path check at a time (controls, #920)
	checks  keyLocks
	reviews reviews // the open taint.review calls (review.go, #165)
	// bundles has the id of each repo.import that has no row yet (repoimport.go, #974)
	bundles sync.Map
	// looks has how to end each check that agentbox attach status --changes waits for (changes, #453)
	looks sync.Map
	// depcheck compares the installed packages of two trees in a unit (depcheckUnit), and deps has one run at a time on the box (#35).
	// history lists what only the git dirs of the second tree hold (historyUnit, #964)
	depcheck func(ctx context.Context, a accounts.Agent, id, base, snapshot string) (out []byte, failed string)
	history  func(ctx context.Context, id, base, snapshot string, cleared []string) (out []byte, failed string)
	deps     keyLocks // one key, ""

	// the qgroup fence (checkQuota); fenceMu also guards alerted
	fenced       atomic.Bool
	fenceMu      sync.Mutex
	alerted      bool
	inconsistent func() (bool, error)
	qrescan      func() error
	qlimit       func() error // quota.Refresh, on each consistent check; nil: none
	// qparent is 2/0's referenced bytes and limit (quota.ParentUse), for ALERT shared_stores_full; nil: none.
	// fullAlerted is that alert's episode, under fenceMu as the checks are.
	qparent     func() (rfer, limit uint64, err error)
	fullAlerted bool
	qcounting   func() (bool, error) // quota.Counting, when a check reads the flag 0 with the fence up (#516); nil: none
	qowned      func() error         // quota.CheckOwned, for the admin op quota.check (#950); nil: none

	// the Go module cache (cache.go): whether the proxy unit runs, how rootd re-makes an empty store without it, and the
	// store's own limit (quota.LimitSubvol)
	proxyActive   func() (bool, error)
	recreateCache func(accounts.Agent) error
	limitCache    func(path string, max uint64) error
	// overMu has one step of overQuota at a time, and past runs it past the quota limits (quota.Past); nil: as it is (tests)
	overMu sync.Mutex
	past   func(step func() error) error
	// lifted runs ask if 2/0 is full, with room in it for the service that ask asks (quota.Lifted); nil: it runs nothing (tests)
	lifted func(ask func()) error
	// freed waits until the space of deleted snapshots counts no more (quota.Freed), and held is what each snapshot holds (quota.Held)
	freed func() error
	held  func(paths ...string) ([]quota.Qgroup, error)

	// the OS planner (osplan.go, #739): nil in tests that plan nothing
	osp *osPlanner
	// kernelMu runs one watchKernel at a time (kernel.go, #116)
	kernelMu sync.Mutex
	// the OS executor (osexec.go, #29): what it reads and runs on the box (nil: hostOS, tests replace it), and when the
	// sweep last alerted that a trial waits for its reboot
	osb     *osBox
	armedAt time.Time
	// osUnit runs one osbuild-apply@ unit that no row's own build starts at a time, and guards tendFailed: the last of
	// tendOS's failed (osadmin.go, #740)
	osUnit     sync.Mutex
	tendFailed bool
	// svcMu guards os/stopped.json and what it names: rootd's start again of an earlier stop ends before the next stop
	svcMu sync.Mutex
	bench benchState // the workbenches (workbench.go, #758)
	// the image bases (bases.go, #173): baseMu runs one pull or bases.list change at a time; basePull runs a pull unit
	// and stopPulls stops an earlier rootd's (nil: pull.RunUnit and systemctl, tests replace them); bases is what
	// apps.base.list shows of the pulls
	baseMu    sync.Mutex
	basePull  func(context.Context, pull.Unit) error
	stopPulls func() error
	bases     baseStates

	// the content store (casadmit.go, #738): nil on a box with none, which refuses every CAS binding; casMu runs one
	// collect or sweep at a time; limitCAS applies budgets.toml's cas.max_bytes to cas/ (quota.LimitCAS) at budget.set
	cas      *cas.Store
	casMu    sync.Mutex
	casAlert casAlert
	limitCAS func(budgets.Budgets) error

	llm    llmState   // llm.recycle and the model watch (llm.go, #287)
	credMu sync.Mutex // secret.set and the placeholders: one credential write and its unit restart at a time
	// loginMu guards the saved Claude logins (attachlogin.go, #370): a row and its file in session-home change together
	loginMu sync.Mutex

	alertMu sync.Mutex // taskAlert and cacheAlert: one decision at a time
	digest  digestState

	policy     atomic.Pointer[policy.Set]   // the Cedar set in force (§5.2): loaded at start, swapped by policy.set
	policyMu   sync.Mutex                   // one policy.set at a time
	readPolicy func(string) ([]byte, error) // policy.check's read of custom.cedar; nil: policy.ReadCustom (tests: their files aren't root's)

	phone phoneState // the Tailscale serve check's last state and ALERT, and the lock of whatever writes that config
	// tsCLI is a test's stand-in for the tailscale CLI, which answers in the test's process and gets each call's bound
	// (#709); nil: the CLI at tsPath
	tsCLI func(d time.Duration, args ...string) ([]byte, error)

	// approverMu is the approver lock (#24): pending.approve's key load, Verify and approval, approver.remove's
	// revocation, and every add. executed is a test's view of an approved row's execution once it ends; nil on a box.
	approverMu sync.Mutex
	executed   func(id string, rep reply)

	refs keyLocks // one lock per (remote, ref): gh.pr.create from its Recheck through its effect, and every repo.push effect (§5.3)
	// app builds (build.go, #748): one lock per app, a deploy's from its Recheck through its RESULT and a reconcile's;
	// podman runs podman as an app and stopBuilds stops an app's build units (nil: systemd-run and systemctl; tests fake them)
	appLocks   keyLocks
	facts      keyLocks // one lock for all decisions about facts (memory.go, #958)
	podman     podmanRun
	stopBuilds func(a accounts.App, start bool) error
	// the app runtime (apprun.go): each app's start and stop count (appGen), the agentbox-admin members' uids and the
	// port tuples' nft refill (nil: adminUIDs and fw.Refill), and no failure watches (tests)
	appGensMu   sync.Mutex
	appGens     map[int]int64
	admins      func() ([]int, error)
	refillPorts func() error
	noAppWatch  bool

	// approve.sock (#353): the open connections, and the ALERTs and ntfy alert its refused lines raised
	approveConns connSet
	approveAlert approveAlerts
	// passkey.register (#353): one at a time, and how it stops approvald (nil: stopApprovaldUnit)
	regMu         sync.Mutex
	stopApprovald func() error
}

// drainTimeout bounds the wait at stop for requests in flight, below the unit's TimeoutStopSec=90s.
const drainTimeout = 60 * time.Second

// expiryTick is how often rootd moves the asks past their window to expired (§5.4 Expiry, #349).
const expiryTick = 30 * time.Second

// drain waits up to d for the request lines being handled and their replies; a new one gets the stopping refusal. A review
// ends now, and deletes its snapshot (#165). So does attach status --changes, and first: its answer doesn't wait until each
// review has cleaned up. It reports whether they all ended.
// shortcut: an attach session is not waited for; its block stays, the next start stops it, and attach rescan lifts it.
func (s *server) drain(d time.Duration) bool {
	s.stopping.Store(true)
	log.Printf("stop: new requests get stopping; waiting up to %v for those in flight", d)
	done := make(chan struct{})
	go func() {
		s.looks.Range(func(_, end any) bool { end.(context.CancelCauseFunc)(errStopping); return true })
		s.reviews.end(errStopping, func(*openReview) bool { return true })
		s.reqs.Lock()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(d):
		log.Printf("stop: requests still running after %v; exiting anyway", d)
		return false
	}
}

// refresh re-resolves ntfy.sh:443 into ntfy_dst (§6.1). A failure only logs: ntfy is down until the next try.
func (s *server) refresh(ctx context.Context) {
	if _, _, err := s.svc.Resolve(ctx, "ntfy", "", resolve.NtfyEntry); err != nil {
		log.Printf("ntfy_dst refresh: %v", err)
	}
}

// auditQuery sends a taint.get and returns auditd's reply.
func auditQuery(sock string, rec map[string]any) (*auditReply, error) {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(rec)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return nil, err
	}
	line, err := readReply(c)
	if err != nil {
		return nil, err
	}
	var rep auditReply
	return &rep, json.Unmarshal(line, &rep)
}

// auditSend writes one record on auditd's rootd producer socket and waits for the reply: nil only on an ACK. slow, unless
// it is nil, gets the time the disk took for the record if auditd says that was long: on a goroutine of its own, since
// the alert it raises is a record too.
func auditSend(sock string, rec map[string]any, slow func(ms int64)) error {
	c, err := net.DialTimeout("unix", sock, 2*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	b, _ := json.Marshal(rec)
	if _, err := c.Write(append(b, '\n')); err != nil {
		return err
	}
	line, err := readReply(c)
	var rep audit.Reply
	if err != nil || json.Unmarshal(line, &rep) != nil {
		return fmt.Errorf("no ACK: %v %s", err, bytes.TrimSpace(line))
	}
	if !rep.OK {
		return &auditNACK{code: rep.Code, detail: rep.Detail, moved: rep.Moved}
	}
	if rep.SlowMs > 0 && slow != nil {
		go slow(rep.SlowMs)
	}
	return nil
}

// notify sends sd_notify state to $NOTIFY_SOCKET.
func notify(state string) error {
	p := os.Getenv("NOTIFY_SOCKET")
	if p == "" {
		return nil
	}
	if p[0] == '@' {
		p = "\x00" + p[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: p, Net: "unixgram"})
	if err != nil {
		return err
	}
	defer c.Close()
	_, err = c.Write([]byte(state))
	return err
}

type request struct {
	Op       string `json:"op"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Task     string `json:"task,omitempty"`
	App      int    `json:"app,omitempty"` // resolve-proxy.sock resolve: the app's M, in place of a task (#750)
	Svc      string `json:"svc,omitempty"`
	Entry    string `json:"entry,omitempty"`
	Call     string `json:"call,omitempty"` // audit-seal.sock: auditd's audit.create or audit.seal
	Seg      uint64 `json:"seg,omitempty"`
	LastHash string `json:"last_hash,omitempty"`
	// rootd.sock task.op (§5.2): agentboxd names the task and its agent; args are the agent's, checked again here. No
	// line names a chain: rootd takes it from its own registry row (§4.2), so one that carries chain is bad_request
	Name  string          `json:"name,omitempty"`
	Args  json.RawMessage `json:"args,omitempty"`
	Agent string          `json:"agent,omitempty"`
	// task.op (§5.2): agentboxd's Cedar outcome for the request, the digest of the policy set that decided it and the
	// taint epochs its context read, required (parseCedar); an ask.quote's also has one outcome per item it prices, and
	// an ask.batch's one per member, from the same set (parseItems)
	Cedar        json.RawMessage `json:"cedar,omitempty"`
	ItemsCedar   json.RawMessage `json:"itemsCedar,omitempty"`
	MembersCedar json.RawMessage `json:"membersCedar,omitempty"`
	// task.op (#615): the length of the task's request line as agentboxd read it, which the floor holds to the gate's
	// cap with the args. It can only refuse: a request that leaves it out is held to its args' length alone
	LineLen int `json:"lineLen,omitempty"`
	// task.op (#31): resolveOnly has the floor validate and resolve the op and nothing more, before agentboxd asks decide;
	// label is decide's {choice, p} for a side-effect op of a clean task, outside P and H; receivedAt is the gate's
	// receipt in Unix ms, which the 2 s floor counts from when it lies within 2 s before rootd's own
	ResolveOnly bool            `json:"resolveOnly,omitempty"`
	Label       json.RawMessage `json:"label,omitempty"`
	ReceivedAt  int64           `json:"receivedAt,omitempty"`
	// task.start, task.stop and task.new (§4.2); agent.attach takes cli too
	Origin string `json:"origin,omitempty"`
	Reason string `json:"reason,omitempty"`
	Probe  string `json:"probe,omitempty"` // gate task.stop: the isolation check a task failed (taskrun.ProbeChecks)
	// gate task.stop: the CLI a task ended on before it ran; gate task.probed: the version of cli, which runs now (#122)
	CLIBelowFloor *taskrun.CLISeen `json:"cliBelowFloor,omitempty"`
	Version       string           `json:"version,omitempty"`
	// gate task.stop (#355): the digest and length of the result the task posted, as agentboxd got it, and its
	// task-reported denials. Raw: rootd checks them itself, and a bad one never refuses the stop (keepResult)
	Result   json.RawMessage `json:"result,omitempty"`
	Reported json.RawMessage `json:"reported,omitempty"`
	Prompt   string          `json:"prompt,omitempty"`
	CLI      string          `json:"cli,omitempty"`
	Asks     *int            `json:"asks,omitempty"`
	Deadline string          `json:"deadline,omitempty"` // a Go duration, at most 2h
	// rootd-admin.sock agent.attach (§4.2): name is the agent; the CLI's extra arguments, the terminal
	Workspace string   `json:"workspace,omitempty"`
	Argv      []string `json:"argv,omitempty"`
	Rows      int      `json:"rows,omitempty"`
	Cols      int      `json:"cols,omitempty"`
	Term      string   `json:"term,omitempty"`
	UTF8      bool     `json:"utf8,omitempty"` // agentbox attach saw the terminal decode UTF-8 (#497)
	// agent.attach --ack-control-changes and --ack-dependency-changes (§4.2, #453): the digests of the changes the admin accepts;
	// attach.rescan --ack-restart
	AckControlChanges    string `json:"ackControlChanges,omitempty"`
	AckDependencyChanges string `json:"ackDependencyChanges,omitempty"`
	AckRestart           bool   `json:"ackRestart,omitempty"`
	Subject              string `json:"subject,omitempty"` // taint.review: an agent, or its workspace (#165)
	// go.private.set (§5.3)
	Patterns *string `json:"patterns,omitempty"`
	// budget.set (§5.3): the whole budgets.toml, which rootd parses into the op's budgets arg, an integer per key
	Budgets *string `json:"budgets,omitempty"`
	// budget.set (#1132): in place of budgets, the keys to change, each with its new value or null for its default
	Limits map[string]*int64 `json:"limits,omitempty"`
	// budget.show (#1132): how many UTC days, today included
	Days int `json:"days,omitempty"`
	// secret.set (#108): the value, which rootd encrypts and never logs or audits; attach.login (#370): the Claude login
	Value *string `json:"value,omitempty"`
	// task new --ack-secrets (#104), and workbench setup's: the credential count the admin acknowledges
	AckSecrets int `json:"ackSecrets,omitempty"`
	// rootd-admin.sock workbench.import (#132): the devcontainer.json, relative to agent's workspace
	Path string `json:"path,omitempty"`
	// phone.setup --rotate-token (#344)
	RotateToken bool `json:"rotateToken,omitempty"`
	// pending.get, pending.approve, pending.deny, audit.who: the pending id; snapshot.remove: the snapshot's; remote.list: agent
	ID   string `json:"id,omitempty"`
	From int64  `json:"from,omitempty"` // task.output (#1143): the first byte wanted of what the task's CLI has printed
	// audit.who (#143): a full commit id, in place of id
	OID string `json:"oid,omitempty"`
	// pending.approve (#24): the approver's SSHSIG over H, armored, at most 1 KiB
	Sig string `json:"sig,omitempty"`
	// pending.deny of a batch (#358): the idx values of the members to strike, or all of them
	Strike []int64 `json:"strike,omitempty"`
	All    bool    `json:"all,omitempty"`
	// policy.set (§5.2): the whole custom.cedar
	Policy *string `json:"policy,omitempty"`
	// box.export (#117): the PEM of recovery.pub, the key that can open the file
	Key string `json:"key,omitempty"`
	// procedural.set (§8): the whole standing text
	Body *string `json:"body,omitempty"`
	// rootd-admin.sock memory.* (§8, #958): the fact, what to do with it and the SHA-256 of the body that the person read; after is
	// the last fact of memory.list's page before, which takes agent and all too
	FactID   string `json:"factId,omitempty"`
	Decision string `json:"decision,omitempty"`
	BodyHash string `json:"bodyHash,omitempty"`
	After    string `json:"after,omitempty"`
	Branch   string `json:"branch,omitempty"`  // repo.export (#1127), without refs/heads/
	Replace  bool   `json:"replace,omitempty"` // workspace.put (#1138): a file may take the place of another one
	// resolve-git.sock push.report (#19): the repo <agent>/<project>, the refs the push updates, the gitleaks rules that
	// matched its files, the matches shaped like a canary, by SHA-256 (#420), and how many new commits it has (#136)
	Repo    string       `json:"repo,omitempty"`
	Refs    []string     `json:"refs,omitempty"`
	Secrets []string     `json:"secrets,omitempty"`
	Shaped  []git.Shaped `json:"shaped,omitempty"`
	Commits int64        `json:"commits,omitempty"`
	// rootd-admin.sock unit.failed (#755): the health check's struct of a unit's failure (onfailure.ParseStruct);
	// rootd.sock onfailure.wait: how long to wait for a queued failure
	Struct json.RawMessage `json:"struct,omitempty"`
	WaitMs *int64          `json:"waitMs,omitempty"`
	// rootd-admin.sock os.healthy (#740): the healthy trial's generation; os.settled (#29): the one whose trial ended,
	// which rootd doesn't read
	Gen string `json:"gen,omitempty"`
	// rootd-admin.sock os.plan (#740): the op it asks for, whose args are args; from root, now runs it at once, and
	// noReboot leaves its trial armed; reinstall also installs again what is the newest already
	Target    string `json:"target,omitempty"`
	Now       bool   `json:"now,omitempty"`
	NoReboot  bool   `json:"noReboot,omitempty"`
	Reinstall bool   `json:"reinstall,omitempty"`
}

// peer is a connection's SO_PEERCRED uid and SO_PEERGROUPS groups, and hungUp of the connection (nil in a test: it stays).
type peer struct {
	uid    uint32
	pid    int32
	groups []uint32
	gone   func(done <-chan struct{}) bool
}

type reply map[string]any

func fail(reason string) reply { return reply{"ok": false, "reason": reason} }

func (s *server) handle(sock string, p peer, r request) reply {
	switch {
	case sock == sockSeal:
		err := fmt.Errorf("unknown call %q", r.Call)
		switch r.Call {
		case "audit.create":
			err = s.seal.Create(r.Seg)
		case "audit.seal":
			err = s.seal.Seal(r.Seg, r.LastHash)
		}
		if err != nil {
			log.Printf("audit seal: %s %d: %v", r.Call, r.Seg, err)
			return reply{"ok": false, "error": err.Error()}
		}
		return reply{"ok": true}
	case sock == sockAdmin:
		return s.admin(r, p)
	case sock == sockGate && r.Op == "task.op":
		return s.taskOp(r)
	case sock == sockGate && r.Op == "budget.left":
		return s.budgetLeft(r.Task)
	case sock == "resolve-proxy" && r.Op == "cache.alert":
		return s.cacheAlert(r)
	case sock == "resolve-keys" && r.Op == "llm.recycle":
		return s.llmRecycle()
	case len(sock) > 8 && sock[:8] == "resolve-" && r.Op == "resolve":
		svc := sock[8:]
		if r.App != 0 && (svc != "proxy" || r.Task != "") {
			return fail("bad_request") // only the proxy serves apps, and a CONNECT is a task's or an app's
		}
		e, err := resolve.ParseEntry(r.Host + ":" + strconv.Itoa(r.Port))
		if err != nil {
			return fail(resolve.NotAllowlisted) // a name no list can hold
		}
		var addrs []netip.Addr
		var exp time.Time
		if r.App != 0 {
			addrs, exp, err = s.svc.ResolveApp(context.Background(), r.App, e)
		} else {
			addrs, exp, err = s.svc.Resolve(context.Background(), svc, r.Task, e)
		}
		if err != nil {
			var rf *resolve.Refused
			if errors.As(err, &rf) {
				return fail(rf.Reason)
			}
			return fail(resolve.Unavailable)
		}
		out := make([]string, len(addrs))
		for i, a := range addrs {
			out[i] = a.String()
		}
		return reply{"ok": true, "addrs": out, "expires_at": exp.UnixMilli()}
	case s.tasks == nil: // the task ops below need the registry; resolve above doesn't
	case sock == "resolve-git" && r.Op == "push.report":
		return s.pushReport(r)
	case (sock == "resolve-git" || sock == sockGate) && r.Op == "canary.hit":
		return s.canaryHit(r.Task, r.Name)
	case sock == "resolve-keys" && r.Op == "canary.hit":
		return s.canaryHit(r.Task, "llm") // a model request carried it (#291): keys alerts only
	case sock == sockGate && r.Op == "task.start":
		if rep := s.fenceDeny(r.Op); rep != nil {
			return rep
		}
		return s.tasks.start(r.Task, r.Agent, r.Origin)
	case sock == sockGate && r.Op == "onfailure.wait":
		return s.onfailureWait(r)
	case sock == sockGate && r.Op == "task.probed":
		return s.tasks.probed(r.Task, taskrun.CLISeen{CLI: r.CLI, Version: r.Version})
	case sock == sockGate && r.Op == "task.stop":
		return s.tasks.gateStop(r)
	case (sock == sockGate || strings.HasPrefix(sock, "resolve-")) && r.Op == "task.list_live":
		// the proxy gets no canary; the gate and git get no attach session, which has no socket of theirs (#90)
		rep := s.tasks.listLive(sock == sockGate || sock == "resolve-git" || sock == "resolve-keys", sock == "resolve-proxy" || sock == "resolve-keys")
		if sock == "resolve-proxy" && rep["ok"] == true { // and only the proxy serves apps (#750)
			apps, err := s.liveEgress()
			if err != nil {
				return fail("registry")
			}
			rep["apps"] = apps
		}
		return rep
	case sock == "resolve-keys" && r.Op == "task.tainted":
		return s.taskTainted(r.Task)
	}
	return fail("bad_request")
}

func (s *server) admin(r request, p peer) reply {
	switch r.Op {
	case "task.new", "task.stop", "task.list", "task.undo", "task.show", "task.result", "task.output":
		if s.tasks == nil {
			return fail("bad_request")
		}
		if r.Op == "task.new" || r.Op == "task.undo" {
			if rep := s.fenceDeny(r.Op); rep != nil {
				return rep
			}
		}
		return s.taskAdmin(r, p)
	case "egress.allow", "egress.remove":
		return s.egressAdmin(r, p)
	case "agent.add", "agent.remove":
		return s.agentOp(r)
	case "agent.list":
		all, err := accounts.List(s.db)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		return reply{"ok": true, "agents": s.agentRows(all)}
	case "go.private.set":
		return s.goPrivateSet(r)
	case "cache.purge":
		if rep := s.fenceDeny(r.Op); rep != nil { // the running proxy purges, and the fence freezes it (#425)
			return rep
		}
		return s.cachePurge(r)
	case "snapshot.list", "snapshot.remove":
		if !s.snapshots() {
			return fail("bad_request")
		}
		if rep := s.fenceDeny(r.Op); rep != nil { // what a snapshot holds is no true number then, and a delete disturbs the rescan
			return rep
		}
		if r.Op == "snapshot.list" {
			return s.snapshotList(r.Agent)
		}
		return s.snapshotRemove(r.ID)
	case "secret.set":
		return s.secretSet(r)
	case "attach.login":
		return s.attachLogin(r)
	case "attach.logout":
		return s.attachLogout(r)
	case "budget.set":
		return s.budgetSet(r)
	case "budget.show":
		return s.budgetShow(r.Days)
	case opShow:
		return s.showFiles(r.Agent, r.Path)
	case "remote.set":
		if rep := s.fenceDeny(r.Op); rep != nil { // its lookup and repo.create run in agentbox-git, which the fence freezes
			return rep
		}
		return s.remoteSet(r)
	case "remote.list":
		return s.remoteList(r.Agent)
	case "push.policy.set":
		return s.pushPolicySet(r, p)
	case "update.policy.set":
		return s.updatePolicySet(r, p)
	case "phone.setup":
		return s.phoneSetup(r)
	case "phone.status":
		c := s.phoneStatus()
		return reply{"ok": true, "state": c.State, "box": c.Box, "reason": c.Reason, "detail": c.Detail}
	case "pending.list", "pending.get", "pending.approve", "pending.deny", "op.resolve":
		if s.tasks == nil {
			return fail("bad_request")
		}
		if r.Op == "pending.approve" {
			if rep := s.fenceDeny(r.Op); rep != nil { // its effect runs in the frozen agentbox-git
				return rep
			}
		}
		u, err := user.LookupId(strconv.Itoa(int(p.uid)))
		if err != nil {
			return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the journal can't name its human", p.uid)}
		}
		return s.pendingAdmin(r, u.Username+":admin")
	case "audit.who":
		return s.auditWho(r)
	case "status":
		// agentbox status's sections (#736): the release this rootd runs and its registry digest, the laptop CLI's check,
		// the triage agent (#755), the OS lock (#29), the kernel (#116), the task image (#757), the agent CLIs' floors (#122),
		// the local LLM's model and instances (#287), decide's socket (#31), each agent's taint (#951) and facts (#963), the
		// agents near a cap on asks (#975), and the removed agents that aren't cleaned up after yet (#1014)
		rep := reply{"ok": true, "release": map[string]any{"version": s.cfg.Version, "registryDigest": ops.Digest()}, "onfailure": s.onfailureStatus(),
			"os": s.osStatus(), "kernel": s.kernelStatus(), "image": s.imageStatus(), "clis": s.cliStatus(), "model": s.modelStatus()}
		rows, removed, err := s.activeRows("")
		by := time.Now().Add(notesWait) // for all that agentboxd is asked here, decide's speed first
		rep["decide"] = s.decideStatus()
		if t := s.taintStatus(rows, err); t != nil {
			rep["taint"] = t
		}
		if m := s.memoryStatus(rows, removed, err, by); len(m) > 0 {
			rep["memory"] = m
		}
		if a := s.capStatus(rows, err); len(a) > 0 {
			rep["asks"] = a
		}
		if c := s.cleanupStatus(); c != nil {
			rep["cleanup"] = c
		}
		return rep
	case "taint.left": // the branches that agentbox taint review AGENT shows before the workspace (#959)
		if s.tasks == nil {
			return fail("bad_request")
		}
		return s.leftIn(reply{"ok": true}, r.Agent)
	case "unit.failed":
		return s.unitFailed(r, p)
	case "onfailure.set":
		return s.onfailureSet(r)
	case "memory.list":
		return s.factList(r)
	case "memory.get":
		return s.factGet(r)
	case "memory.bound":
		return s.factBound(r)
	case "file.revert", "apps.remove", "workbench.plan", "workbench.import", "workbench.setup", "memory.review", "memory.purge":
		u, err := user.LookupId(strconv.Itoa(int(p.uid)))
		if err != nil { // the name goes into the op's P (#222)
			return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the audit can't name the human: %v", p.uid, err)}
		}
		switch r.Op {
		case "apps.remove":
			return s.appsRemove(r, u.Username)
		case "workbench.plan":
			return s.benchPlan(r, u.Username)
		case "workbench.import":
			return s.benchImport(r, u.Username)
		case "workbench.setup":
			return s.benchSetup(r, u.Username)
		case "memory.review":
			return s.factReview(r, u.Username)
		case "memory.purge":
			return s.factPurge(r, u.Username)
		}
		return s.fileRevert(r.ID, u.Username)
	case "workbench.rollback":
		return s.benchRollback(r)
	case "apps.list":
		return s.appsList()
	case "apps.stop":
		return s.appsStop(r)
	case "apps.base.add":
		return s.baseAdd(r)
	case "apps.base.remove":
		return s.baseRemove(r)
	case "apps.base.list":
		return s.baseList()
	case "approver.add":
		return s.approverAdd(r, p)
	case "approver.remove":
		return s.approverRemove(r)
	case "approver.list":
		return s.approverList()
	case "passkey.register":
		return s.passkeyRegister(r)
	case "passkey.confirm":
		return s.passkeyConfirm(r, p)
	case "passkey.revoke":
		return s.passkeyRevoke(r)
	case "passkey.list":
		return s.passkeyList()
	case "policy.set":
		return s.policySet(r)
	case "policy.check":
		return s.policyCheck()
	case "procedural.set":
		if s.tasks == nil {
			return fail("bad_request")
		}
		return s.tasks.proceduralSet(r)
	case "sets.refill":
		return s.refill(r)
	case "maint.run":
		return s.maintRun(p)
	case "os.plan":
		return s.osPlan(r, p)
	case "os.status":
		return s.osState()
	case "os.healthy":
		return s.osHealthy(r, p)
	case "os.settled":
		return s.osSettled(p)
	case "quota.check":
		fenced, err := s.checkQuota()
		if err == nil && !fenced && s.qowned != nil {
			if err = s.qowned(); err != nil {
				err = fmt.Errorf("%w: agentbox reconcile sets it right", err)
			}
		}
		if err != nil {
			return reply{"ok": false, "fenced": fenced, "error": err.Error()}
		}
		return reply{"ok": true, "fenced": fenced}
	case "attach.status":
		l, err := attach.List(s.db)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		rep := reply{"ok": true, "blocks": l}
		if ls, err := attach.Logins(s.db); err != nil {
			return reply{"ok": false, "error": err.Error()}
		} else if len(ls) > 0 {
			rep["logins"] = ls
		}
		return rep
	case "attach.rescan":
		return s.rescan(r.Name, r.AckRestart)
	case "attach.changes":
		return s.changes(r.Name, p.gone)
	case "egress.list":
		l, err := resolve.LoadLists(s.cfg.EgressDir)
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		ans, err := s.svc.Entries()
		if err != nil {
			return reply{"ok": false, "error": err.Error()}
		}
		return reply{"ok": true, "lists": l, "answers": ans}
	}
	return fail("bad_request")
}

// refill is the notify path: an allowlist change or an admin refill runs it at once, not at the next timer tick.
func (s *server) refill(r request) reply {
	res, err := refill(s.db, s.svc)
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	log.Printf("%s %s %s: %+v", r.Op, r.Svc, r.Entry, res)
	return reply{"ok": true, "refill": res}
}

// export is audit.export on rootd-admin.sock (#133): {ok:true}, then audit.Export's tar of the segments, ascending,
// then the close. An error before the tar is the reply; one after leaves the tar without its end, which its reader
// refuses.
func (s *server) export(c net.Conn) {
	if _, err := audit.Segments(s.cfg.AuditDir); err != nil {
		c.Write(encode(reply{"ok": false, "error": err.Error()}))
		return
	}
	if _, err := c.Write(encode(reply{"ok": true})); err != nil {
		return
	}
	if err := audit.Export(c, s.cfg.AuditDir); err != nil {
		log.Printf("audit.export: %v; the tar stops there, with no end, which its reader refuses", err)
	}
}

// line answers one request line from socket name with one reply line.
func (s *server) line(name string, b []byte) []byte { return s.lineFrom(name, peer{}, b) }

func (s *server) lineFrom(name string, p peer, b []byte) []byte {
	if name == sockApprove {
		return encode(s.approveLine(b))
	}
	var r request
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	rep := fail("bad_request")
	if dec.Decode(&r) == nil {
		rep = s.handle(name, p, r)
	}
	return encode(rep)
}

// replyTimeout bounds a reply's write: a client that never reads can't hold up the drain. A var: tests shorten it.
var replyTimeout = 5 * time.Second

// answer handles one request line from c and writes its reply. The seal socket and the brokers' resolve sockets are
// outside the drain: their lines run no effect, and one in flight may need them (a RESULT its seal, an approved push
// the address of github.com, F2.13). A gate or admin line that comes once rootd is stopping gets the stopping refusal.
// One in flight writes its reply before it lets the drain end, so rootd can't exit first.
func (s *server) answer(c net.Conn, name string, p peer, line []byte) error {
	var out []byte
	switch {
	case name == sockSeal || strings.HasPrefix(name, "resolve-"):
		out = s.lineFrom(name, p, line)
	case !s.reqs.TryRLock(): // only drain's Lock makes it fail
		var r request
		json.Unmarshal(line, &r) // only for the op a denial names: a line that doesn't decode is refused the same
		out = encode(stopped(name, r))
	default:
		defer s.reqs.RUnlock()
		out = s.lineFrom(name, p, line)
	}
	c.SetWriteDeadline(time.Now().Add(replyTimeout))
	defer c.SetWriteDeadline(time.Time{})
	_, err := c.Write(out)
	return err
}

// stopped is the reply to a gate or admin request that comes while rootd stops: nothing ran, and the client may send it
// again once rootd is back. A task op gets BUSY, a typed denial that agentboxd relays and that never names its reason
// (§5.6).
func stopped(name string, r request) reply {
	if name == sockApprove {
		return fail("refused") // approve.sock replies hold fixed words only
	}
	if name == sockGate && r.Op == "task.op" {
		rep := deny(floor(ops.Busy, "", r.Name), "floor.stopping")
		rep["reason"] = "stopping"
		return rep
	}
	return reply{"ok": false, "reason": "stopping", "error": "rootd is stopping, so nothing ran: send it again once rootd is back"}
}

// taskAdmin is the human side (§4.2): `agentbox task new` records a request and passes it to agentboxd, which starts
// it through task.start; `agentbox task stop` is task.stop with reason canceled.
func (s *server) taskAdmin(r request, p peer) reply {
	switch r.Op {
	case "task.list":
		return s.tasks.list()
	case "task.show":
		return s.tasks.show(r.ID)
	case "task.result":
		return s.tasks.result(r.ID)
	case "task.output":
		return s.tasks.output(r.ID, r.From)
	case "task.stop":
		if r.Reason == "" {
			r.Reason = "canceled"
		}
		return s.tasks.stop(r.Task, r.Reason)
	}
	// the name goes into the task chain and an undo's P: a uid that names no user is refused, never recorded as another
	// user (#222)
	u, err := user.LookupId(strconv.Itoa(int(p.uid)))
	if err != nil {
		return reply{"ok": false, "error": fmt.Sprintf("uid %d names no user on this box, so the audit can't name the human: %v", p.uid, err)}
	}
	human := u.Username
	if r.Op == "task.undo" {
		return s.taskUndo(r.Task, human)
	}
	if rep := s.rebootPending(); rep != nil {
		return rep
	}
	if gate.PromptLen(r.Prompt) > gate.MaxPrompt {
		// the CLI's and agentboxd's dispatch limit, checked here too: a rootd-admin.sock line holds twice as much (#357)
		return reply{"ok": false, "error": fmt.Sprintf("the prompt is over %d bytes as JSON, where a newline or quote counts 2 bytes and another control byte 6", gate.MaxPrompt)}
	}
	if rep := s.tasks.kernelGate(); rep != nil { // here too, so a refused task leaves no request and never reaches agentboxd
		return rep
	}
	if acct, err := s.tasks.cfg.Accounts.Lookup(r.Agent); err == nil {
		// here, not only in task.start: the first scan can take longer than agentboxd waits for task.start
		if rep := s.tasks.secretGate(acct, r.AckSecrets); rep != nil {
			return rep
		}
	}
	// the default budget is the file's, and a file that doesn't parse starts no task (#349)
	b, err := budgets.Read(s.budgetsPath())
	if err != nil {
		return reply{"ok": false, "reason": "budgets", "error": "budgets.toml does not parse, so no task starts: " + err.Error()}
	}
	asks, dl := int(b.Get("ask.per_task")), DefaultDeadline
	if r.Asks != nil {
		asks = *r.Asks
	}
	if r.Deadline != "" {
		d, err := time.ParseDuration(r.Deadline)
		if err != nil {
			return reply{"ok": false, "error": "--deadline: " + err.Error()}
		}
		dl = d
	}
	req, err := s.tasks.newRequest(human, r.Agent, asks, dl)
	if err != nil {
		return reply{"ok": false, "error": err.Error()}
	}
	return s.dispatch(req, map[string]any{"call": "dispatch", "human": human, "agent": r.Agent, "cli": r.CLI, "prompt": r.Prompt})
}

// dispatch has agentboxd start the task of request req, with call: its dispatch of a prompt, or its setup (#132).
func (s *server) dispatch(req string, call map[string]any) reply {
	call["request"] = req
	rep, err := s.tasks.cfg.Svc("gate", call)
	if err == nil && rep == nil {
		err = errors.New("no reply object")
	}
	if err != nil {
		return reply{"ok": false, "request": req, "error": "agentboxd: " + err.Error()}
	}
	rep["request"] = req
	return reply(rep)
}

// encode is a reply line. HTML stays unescaped: json.Marshal writes each '<', '>' and '&' as 6 bytes, so agent text in a
// pending.get could pass the laptop's 4 MiB line limit (#347).
func encode(r reply) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	e.Encode(r) // with its newline
	return b.Bytes()
}
