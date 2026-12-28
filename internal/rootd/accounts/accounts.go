// Package accounts is one Unix account per agent and per app (ARCHITECTURE.md §4.1, Appendix C): rootd's ids table,
// the only allocator, and everything derived from an agent's N: uid/gid 70000+N, the sub-id block 0x70000000+N·0x10000,
// the root-owned XDG dirs, the user@ and slice drop-ins, linger, and the workspace and storage subvolumes in qgroup 1/N
// under 2/0; and from an app's M the same, at 71000+M and 0x74000000+M·0x10000, its stores in its owner's 1/N (apps.go).
// ids rows are never deleted and N and M only grow, so a uid or sub-id range is never reused.
//
// rootd writes the rows and the persistent stores under /var/lib/agentbox; the OS-domain half (/etc, linger) is
// Reconcile, which agentbox-reconcile runs at every boot and agentbox-accounts.service runs when rootd asks (§3.2).
package accounts

import (
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/rootd/rmtree"
)

const (
	UIDBase = 70000
	// UIDEnd ends the agent and app uid band: agents are 70000+N, apps 71000+M (§4.1). No other sub-id range may reach
	// into it, or its owner could map an agent's uid into a namespace of its own.
	UIDEnd  = UIDBase + 2000
	MaxN    = 999
	SubBase = 0x70000000 // agent N's sub-id block starts at SubBase + N·SubSize
	SubSize = 0x10000
	// SubEnd is the end of the agentbox sub-id span (agents and apps, §4.1): no other /etc/subuid entry may reach into it.
	SubEnd  = 0x78000000
	MinDisk = 16 << 20 // the smallest 1/N limit agent.add takes

	Control = "/var/lib/agentbox/control"
)

// Schema is the ids table of Appendix E, plus triggers that keep rows from being deleted, renumbered or reactivated.
const Schema = `
CREATE TABLE IF NOT EXISTS ids(kind TEXT NOT NULL CHECK(kind IN ('agent','app')), n INTEGER NOT NULL CHECK(n BETWEEN 1 AND 999), name TEXT NOT NULL,
  state TEXT NOT NULL CHECK(state IN ('active','retired')), created_at INTEGER NOT NULL, retired_at INTEGER, PRIMARY KEY(kind,n)) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS ids_active_name ON ids(kind,name) WHERE state='active';
CREATE TRIGGER IF NOT EXISTS ids_never_deleted BEFORE DELETE ON ids BEGIN SELECT RAISE(ABORT, 'ids rows are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS ids_never_reused BEFORE UPDATE ON ids
  WHEN NEW.kind IS NOT OLD.kind OR NEW.n IS NOT OLD.n OR NEW.name IS NOT OLD.name OR OLD.state = 'retired'
  BEGIN SELECT RAISE(ABORT, 'ids rows are never renumbered, renamed or reactivated'); END;
CREATE TABLE IF NOT EXISTS agent_disk(n INTEGER PRIMARY KEY CHECK(n BETWEEN 1 AND 999), bytes INTEGER NOT NULL CHECK(bytes > 0)) STRICT;
`

// The user name is ag-<name>, at most 32 characters.
var nameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,28}$`)

// ValidName reports whether name can be an agent name.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Reserved reports whether agent.add must refuse name: an agent's egress list is <name>.list beside the reserved
// common.list, service.list and app-<m>.list (§6.2), so an agent of one of those names would edit a shared list.
func Reserved(name string) bool {
	return name == "common" || name == "service" || strings.HasPrefix(name, "app-")
}

var (
	ErrFull     = errors.New("accounts: all 999 agent ids are used; ids are never reused")
	ErrNotFound = errors.New("accounts: no active agent by that name")
)

// Agent is one ids row of kind agent. Disk is the 1/N limit agent.add asked for (diskBytes), 0 for none: Add keeps it
// in agent_disk in the row's transaction, so a failed add's rerun and reconcile apply it again (#209).
type Agent struct {
	N      int    `json:"n"`
	Name   string `json:"name"`
	Active bool   `json:"active"`
	Disk   uint64 `json:"-"`
}

func (a Agent) UID() int { return UIDBase + a.N }

// WorkspaceSubject is the workspace's taint.db subject, keyed by N as well as the name: a name comes back after
// agent.remove, N never does, so a new agent of an old name starts with a clean workspace (#95).
func WorkspaceSubject(name string, uid int) string {
	return "workspace:" + name + "#" + strconv.Itoa(uid-UIDBase)
}
func (a Agent) User() string    { return "ag-" + a.Name }
func (a Agent) SubID() int      { return SubBase + a.N*SubSize }
func (a Agent) Dir() string     { return quota.Data + "/agents/" + a.Name }
func (a Agent) Home() string    { return a.Dir() + "/account" } // root-owned and empty
func (a Agent) XDG() string     { return Control + "/xdg/" + a.Name }
func (a Agent) Storage() string { return a.Dir() + "/storage" }

// SessionHome is the persistent HOME agent.attach mounts (§4.2), never mounted into tasks.
func (a Agent) SessionHome() string { return a.Dir() + "/session-home" }
func (a Agent) Workspace() string {
	return quota.Data + "/workspaces/" + a.Name
}

// Cache is the agent's Go module cache (§4.1, §6.2): a subvolume rootd makes and only agentbox-proxy writes, mode
// 0700, in qgroup 1/N with its own exclusive limit, cache.agent_max_bytes. Removal deletes it; it holds only public
// module files, so it is never archived.
func (a Agent) Cache() string { return CacheDir + "/" + a.Name }

// CacheDir is data/cache: root-owned, mode 0711, so the proxy can reach each agent's store but never rename one.
const CacheDir = quota.Data + "/cache"

// Workbench is where rootd keeps and builds the agent's workbench images (§4.2, #758): a subvolume in 1/N that only root
// writes and only the agent may enter, as its podman opens an archive there by its path. Removal deletes it.
func (a Agent) Workbench() string { return WorkbenchDir + "/" + a.Name }

// WorkbenchDir is data/images/workbench: root-owned, mode 0711, as data/cache.
const WorkbenchDir = quota.Data + "/images/workbench"

// rootStores are the agent's subvolumes that aren't its own user's, each by name in a root-owned dir: a removal deletes
// them.
func (a Agent) rootStores() []string { return []string{a.Cache(), a.Workbench()} }

// ProxyUser owns every cache store.
const ProxyUser = "agentbox-proxy"

// CacheMax is cache.agent_max_bytes, read from budgets.toml at each EnsureStore, so budget.set re-applies it.
var CacheMax = func() uint64 {
	b, err := budgets.Read(budgets.Path)
	if err != nil {
		b = budgets.Budgets{}
	}
	return uint64(b.Get("cache.agent_max_bytes"))
}

// Archive is where removal moves a retired agent's subvolumes: they still own files in its sub-id range.
func (a Agent) Archive() string { return quota.Data + "/archive/agent-" + strconv.Itoa(a.N) }

// Add allocates the next N for name in one transaction: N = COALESCE(MAX(n),0)+1, over retired rows too. An agent
// that is already active comes back unchanged, so a rerun of agent.add repairs a half-done one. disk, if not 0, is kept
// as the agent's 1/N limit in the same transaction; a rerun with another value replaces it.
func Add(db *sql.DB, name string, disk uint64, now time.Time) (Agent, error) {
	if !ValidName(name) {
		return Agent{}, fmt.Errorf("accounts: bad agent name %q", name)
	}
	if Reserved(name) {
		return Agent{}, fmt.Errorf("accounts: %q is a reserved egress list name (common, service, app-*)", name)
	}
	tx, err := db.Begin()
	if err != nil {
		return Agent{}, err
	}
	defer tx.Rollback()
	a := Agent{Name: name, Active: true}
	err = tx.QueryRow(`SELECT n FROM ids WHERE kind='agent' AND name=? AND state='active'`, name).Scan(&a.N)
	if err == nil {
		if err := keepDisk(tx, &a, disk); err != nil {
			return Agent{}, err
		}
		return a, tx.Commit()
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Agent{}, err
	}
	if err := tx.QueryRow(`SELECT COALESCE(MAX(n),0)+1 FROM ids WHERE kind='agent'`).Scan(&a.N); err != nil {
		return Agent{}, err
	}
	if a.N > MaxN {
		return Agent{}, ErrFull
	}
	if _, err := tx.Exec(`INSERT INTO ids(kind, n, name, state, created_at) VALUES('agent', ?, ?, 'active', ?)`, a.N, name, now.UnixMilli()); err != nil {
		return Agent{}, err
	}
	if err := keepDisk(tx, &a, disk); err != nil {
		return Agent{}, err
	}
	return a, tx.Commit()
}

// keepDisk stores disk as a's limit, unless it is 0, and reads the limit a has into a.Disk.
func keepDisk(tx *sql.Tx, a *Agent, disk uint64) error {
	if disk != 0 {
		_, err := tx.Exec(`INSERT INTO agent_disk(n, bytes) VALUES(?, ?) ON CONFLICT(n) DO UPDATE SET bytes=excluded.bytes`, a.N, disk)
		a.Disk = disk
		return err
	}
	err := tx.QueryRow(`SELECT bytes FROM agent_disk WHERE n=?`, a.N).Scan(&a.Disk)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	return err
}

// Lookup returns the active agent name.
func Lookup(q querier, name string) (Agent, error) {
	a := Agent{Name: name, Active: true}
	err := q.QueryRow(`SELECT ids.n, COALESCE(d.bytes, 0) FROM ids LEFT JOIN agent_disk d ON d.n=ids.n
		WHERE kind='agent' AND name=? AND state='active'`, name).Scan(&a.N, &a.Disk)
	if errors.Is(err, sql.ErrNoRows) {
		return Agent{}, ErrNotFound
	}
	return a, err
}

// Retire marks the active agent name retired, and every live app of it (#746), in one transaction with also (nil:
// nothing else), which drops rootd's own rows of the agent. Its row, N and sub-id range stay reserved forever, as its
// apps' do.
func Retire(db *sql.DB, name string, now time.Time, also func(*sql.Tx) error) (Agent, error) {
	tx, err := db.Begin()
	if err != nil {
		return Agent{}, err
	}
	defer tx.Rollback()
	a := Agent{Name: name}
	err = tx.QueryRow(`SELECT n FROM ids WHERE kind='agent' AND name=? AND state='active'`, name).Scan(&a.N)
	if errors.Is(err, sql.ErrNoRows) {
		return Agent{}, ErrNotFound
	} else if err != nil {
		return Agent{}, err
	}
	if _, err := tx.Exec(`UPDATE ids SET state='retired', retired_at=? WHERE kind='agent' AND n=? AND state='active'`, now.UnixMilli(), a.N); err != nil {
		return Agent{}, err
	}
	if err := RetireApps(tx, a.N, now); err != nil {
		return Agent{}, err
	}
	if also != nil {
		if err := also(tx); err != nil {
			return Agent{}, err
		}
	}
	return a, tx.Commit()
}

// List returns every agent row, retired ones included, by N.
func List(db *sql.DB) ([]Agent, error) {
	rows, err := db.Query(`SELECT ids.n, name, state, COALESCE(d.bytes, 0) FROM ids LEFT JOIN agent_disk d ON d.n=ids.n
		WHERE kind='agent' ORDER BY ids.n`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Agent
	for rows.Next() {
		var a Agent
		var st string
		if err := rows.Scan(&a.N, &a.Name, &st, &a.Disk); err != nil {
			return nil, err
		}
		a.Active = st == "active"
		out = append(out, a)
	}
	return out, rows.Err()
}

func mkdirRoot(p string, mode os.FileMode) error {
	if err := quota.PastIfFull(func() error { return os.MkdirAll(p, mode) }); err != nil {
		return err
	}
	return own(p, 0, 0, mode) // rootd runs with UMask=0077
}

// own gives the dir p its owner and mode, and changes only what differs: an agent can fill its quota, and btrfs then refuses root even
// a chown that changes nothing. Each agent.add, agent.remove and start of an app goes over the stores of every agent, so one step
// that a full quota stops would hold them all up until the next boot (#741). Every step that writes to a store thus goes past it.
func own(p string, uid, gid int, mode fs.FileMode) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if st := fi.Sys().(*syscall.Stat_t); int(st.Uid) == uid && int(st.Gid) == gid && fi.Mode() == fs.ModeDir|mode {
		return nil
	}
	return quota.PastIfFull(func() error {
		if err := os.Lchown(p, uid, gid); err != nil {
			return err
		}
		return os.Chmod(p, mode)
	})
}

// owner is p's uid, or -1 if p doesn't exist.
func owner(p string) (int, error) {
	fi, err := os.Lstat(p)
	if errors.Is(err, os.ErrNotExist) {
		return -1, nil
	} else if err != nil {
		return 0, err
	}
	return statUID(fi), nil
}

// StorageConf is the root-owned containers/storage.conf in the agent's XDG_CONFIG_HOME (Appendix C).
func (a Agent) StorageConf() string {
	return fmt.Sprintf("[storage]\ndriver = \"overlay\"\ngraphroot = %q\nrunroot = \"/run/user/%d/containers\"\n", a.Storage(), a.UID())
}

// EnsureStore makes a's persistent state, idempotently: the root-owned home and XDG dirs with storage.conf, and the
// workspace, storage and session-home subvolumes, each in qgroup 1/N (limit as in quota.EnsureAgent) before the agent
// owns them, the Go module cache in 1/N with its own limit, owned by the proxy, and the workbench images' dir in 1/N.
// A uid or gid 70000+N that another user or group has, or a store still owned by another uid (a retired agent of the
// same name that is not archived yet), is an error, before anything changes.
func EnsureStore(a Agent, limit uint64) error {
	if _, _, err := checkIDs(a); err != nil {
		return err
	}
	stores := []string{a.Workspace(), a.Storage(), a.SessionHome()}
	for _, p := range stores {
		if u, err := owner(p); err != nil {
			return err
		} else if u != -1 && u != 0 && u != a.UID() {
			return fmt.Errorf("accounts: %s belongs to uid %d, not %s (%d)", p, u, a.User(), a.UID())
		}
	}
	// the agent's user manager reads its XDG dirs, so control/ and control/xdg/ are traverse-only for it
	for _, d := range []string{Control, Control + "/xdg"} {
		if err := mkdirRoot(d, 0o711); err != nil {
			return err
		}
	}
	for _, d := range []string{quota.Data + "/workspaces", quota.Data + "/agents", a.Dir(), a.Home(), a.XDG(), a.XDG() + "/config",
		a.XDG() + "/config/containers", a.XDG() + "/data"} {
		if err := mkdirRoot(d, 0o755); err != nil {
			return err
		}
	}
	if err := writeIfChanged(a.XDG()+"/config/containers/storage.conf", a.StorageConf()); err != nil {
		return err
	}
	if err := quota.EnsureAgent(a.N, limit); err != nil { // before the stores, which are in 1/N from the start
		return err
	}
	for _, p := range stores {
		if err := quota.EnsureSubvol(p, a.N); err != nil {
			return err
		}
	}
	if err := ensureRootStores(a); err != nil {
		return err
	}
	if err := quota.EnsureAgent(a.N, limit, append(stores, a.rootStores()...)...); err != nil {
		return err
	}
	for _, p := range stores {
		if err := own(p, a.UID(), a.UID(), 0o700); err != nil {
			return err
		}
	}
	if err := own(a.Workbench(), 0, a.UID(), 0o710); err != nil {
		return err
	}
	return limitCache(a)
}

// ensureRootStores makes a's root stores. One there that another agent's 1/N holds is a retired agent's that its removal
// didn't get to delete, so it goes first: a new agent's cache starts empty, as its workspace starts clean.
func ensureRootStores(a Agent) error {
	for _, p := range a.rootStores() {
		// never the dir above: a plain data/images in the place of reconcile's subvolume would be outside 2/0
		if err := os.Mkdir(filepath.Dir(p), 0o711); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		if err := mkdirRoot(filepath.Dir(p), 0o711); err != nil {
			return err
		}
		if _, err := os.Lstat(p); err == nil {
			if n, err := quota.Owner(p); err != nil {
				return err
			} else if n != 0 && n != a.N {
				if err := quota.DeleteSubvol(p); err != nil {
					return err
				}
			}
		}
		if err := quota.EnsureSubvol(p, a.N); err != nil {
			return err
		}
	}
	return nil
}

// limitCache gives the cache its own limit and hands it to the proxy, after it is in 1/N.
func limitCache(a Agent) error {
	if err := quota.LimitSubvol(a.Cache(), CacheMax()); err != nil {
		return err
	}
	u, err := user.Lookup(ProxyUser)
	if err != nil {
		return fmt.Errorf("accounts: %s: %v (sysusers.d/agentbox.conf)", ProxyUser, err)
	}
	uid, _ := strconv.Atoi(u.Uid)
	gid, _ := strconv.Atoi(u.Gid)
	return own(a.Cache(), uid, gid, 0o700)
}

// removeRootStores deletes a removed agent's root stores, each by name in its root-owned dir, unless another agent's 1/N
// holds it (a new agent of the same name). They are not archived: they hold only public module files, and images built
// from public packages.
func removeRootStores(a Agent) error {
	for _, p := range a.rootStores() {
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) {
			continue
		}
		n, err := quota.Owner(p)
		if err != nil {
			return err
		}
		if n != 0 && n != a.N {
			continue
		}
		if err := quota.DeleteSubvol(p); err != nil {
			return err
		}
	}
	return nil
}

// DropStore deletes what EnsureStore made for a, whom this box then doesn't get: an import that failed (#117).
func DropStore(a Agent) error {
	for _, p := range append([]string{a.Workspace(), a.Storage(), a.SessionHome()}, a.rootStores()...) {
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := quota.DeleteSubvol(p); err != nil {
			return err
		}
	}
	if err := errors.Join(os.RemoveAll(a.Dir()), os.RemoveAll(a.XDG())); err != nil {
		return err
	}
	size, _, err := quota.Space()
	if err != nil {
		return err
	}
	return quota.EnsureAgent(a.N, quota.AgentMax(size)) // so that a later agent with this number starts with the limit of a new one
}

// snapshots are a's workspace snapshots and undo leftovers (§5.3) whose root a's uid owns: each went into 1/N with
// the snapshot that made it, and leaves it only when quotas are lost (#209). An older agent of the name left any other.
func (a Agent) snapshots() ([]string, error) {
	snaps, err := filepath.Glob(a.Dir() + "/snapshots/*")
	if err != nil {
		return nil, err
	}
	undos, err := filepath.Glob(a.Workspace() + ".undo-*") // names have no '.', so no other agent's workspace matches
	if err != nil {
		return nil, err
	}
	var out []string
	for _, p := range append(snaps, undos...) {
		if fi, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue // pruned since the glob
		} else if err != nil {
			return nil, err
		} else if isSubvol(fi) && statUID(fi) == a.UID() {
			out = append(out, p)
		}
	}
	return out, nil
}

// archive moves a retired agent's subvolumes to a.Archive(), with its workspace's undo leftovers (from before the
// swap, one can be the only copy of a snapshot pruned since), only while they are a's: the same name may belong to a
// newer agent by now. The podman store it moved is emptied.
func archive(a Agent) error {
	undos, err := filepath.Glob(a.Workspace() + ".undo-*")
	if err != nil {
		return err
	}
	moves := [][2]string{{a.Workspace(), "workspace"}, {a.Dir(), "agent"}}
	for _, u := range undos {
		moves = append(moves, [2]string{u, filepath.Base(u)})
	}
	for _, m := range moves {
		probe := m[0]
		if m[1] == "agent" {
			probe = a.Storage()
		}
		if ok, err := a.owns(probe); err != nil {
			return err
		} else if !ok {
			continue
		}
		if err := mkdirRoot(a.Archive(), 0o700); err != nil {
			return err
		}
		if err := move(m[0], filepath.Join(a.Archive(), m[1])); err != nil {
			return err
		}
		if m[1] == "agent" {
			if err := a.EmptyStore(30 * time.Second); err != nil {
				log.Printf("accounts: %s: %v: rootd deletes the rest", a.User(), err)
			}
		}
	}
	return nil
}

// move renames a store.
func move(from, to string) error {
	return quota.PastIfFull(func() error { return os.Rename(from, to) })
}

// EmptyStore deletes what the podman store of a, a retired agent, still holds, for up to wait: only images that rootd
// loaded, since each container of an agent is --rm on a read-only root. A copy of the task image is 2 GB, which would
// count in 2/0 for good (#757). rootd's sweep calls it for whatever is left: neither an agent's removal nor a boot waits
// longer than that.
func (a Agent) EmptyStore(wait time.Duration) error {
	return rmtree.Empty(a.Archive()+"/agent/storage", wait, nil)
}

// owns reports whether store p is retired agent a's: a's uid owns it, or root does and no other agent's 1/N holds it.
// Only a half-made agent leaves a root-owned store (EnsureStore stopped before the chown), in its 1/N or, stopped before
// that, in none. It never held data, and it moves too: a new agent of the name gets a store of its own, not one in the
// old 1/N, and none is left below data/ outside 2/0, which quota.Verify refuses (#209).
func (a Agent) owns(p string) (bool, error) {
	u, err := owner(p)
	if err != nil || u != 0 {
		return u == a.UID(), err
	}
	n, err := quota.Owner(p)
	return n == a.N || n == 0, err
}

// archived lists the subvolumes in a's archive, a tree of plain dirs: their 1/N goes when quotas are lost, and isn't
// made again, so Reconcile puts them straight under 2/0 (#209).
func (a Agent) archived() ([]string, error) {
	var out []string
	err := filepath.WalkDir(a.Archive(), func(p string, d fs.DirEntry, err error) error {
		if errors.Is(err, fs.ErrNotExist) && p == a.Archive() {
			return fs.SkipAll
		}
		if err != nil || !d.IsDir() || p == a.Archive() {
			return err
		}
		fi, err := d.Info()
		if err == nil && isSubvol(fi) {
			out = append(out, p)
			return fs.SkipDir
		}
		return err
	})
	return out, err
}
