package accounts

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/quota"
)

// Apps (ARCHITECTURE.md §4.1, #746): one Unix account per app, app-<M>, with uid/gid 71000+M and the sub-id block
// 0x74000000+M·0x10000, and two stores in its owner's qgroup 1/N. rootd's ids table allocates M as it allocates N, so
// an M, its uid and its sub-id range are never reused. An app's name is its owner's: the ids row is <agent>/<app>, and
// rootd resolves a name only in the caller's namespace, so no agent learns whether another has an app of that name.
const (
	AppUIDBase = UIDBase + 1000 // app M's uid and gid: 71000+M
	AppSubBase = 0x74000000     // app M's sub-id block starts at AppSubBase + M·SubSize
	Srv        = "/srv"         // @srv: each app's data store, /srv/app-<M>
)

// AppSchema is rootd.db's apps table: the row of each app, by its M, with its owner's name and N, its own name and
// state, and the digests, port, exposure and egress its deploys record (#747, #748), each beside its previous value.
// Rows are never deleted, renumbered, moved to another owner, renamed or brought back from retired, as ids rows are, and
// apps_live keeps one live app of a name per owner. Every digest is 64 lowercase hex or NULL. app_teardown is the queue
// of the retired apps whose teardown isn't done yet (#752).
var AppSchema = `
CREATE TABLE IF NOT EXISTS apps(m INTEGER PRIMARY KEY CHECK(m BETWEEN 1 AND 999), owner TEXT NOT NULL,
  owner_n INTEGER NOT NULL CHECK(owner_n BETWEEN 1 AND 999),
  name TEXT NOT NULL CHECK(length(name) BETWEEN 1 AND 32 AND name GLOB '[a-z]*' AND name NOT GLOB '*[^a-z0-9]*'),
  state TEXT NOT NULL CHECK(state IN ('building','running','stopped','failed','retired')),
  ` + digestColumns() + `
  port INTEGER CHECK(port IS NULL OR (port BETWEEN 1024 AND 65535 AND port != 8080)),
  exposure TEXT NOT NULL DEFAULT 'none' CHECK(exposure IN ('none','tailnet','service')),
  egress TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(egress) AND json_type(egress) = 'array'),
  deployed_at INTEGER, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL) STRICT;
CREATE UNIQUE INDEX IF NOT EXISTS apps_live ON apps(owner_n, name) WHERE state != 'retired';
CREATE TRIGGER IF NOT EXISTS apps_never_deleted BEFORE DELETE ON apps BEGIN SELECT RAISE(ABORT, 'apps rows are never deleted'); END;
CREATE TRIGGER IF NOT EXISTS apps_never_reused BEFORE UPDATE ON apps
  WHEN NEW.m IS NOT OLD.m OR NEW.owner IS NOT OLD.owner OR NEW.owner_n IS NOT OLD.owner_n OR NEW.name IS NOT OLD.name
    OR NEW.created_at IS NOT OLD.created_at OR OLD.state = 'retired'
  BEGIN SELECT RAISE(ABORT, 'apps rows are never renumbered, moved, renamed or reactivated'); END;
CREATE TABLE IF NOT EXISTS app_teardown(m INTEGER PRIMARY KEY, queued_at INTEGER NOT NULL) STRICT;
`

// digestColumns are the apps table's digest columns and their prev_* copies, each 64 lowercase hex or NULL.
func digestColumns() string {
	var b strings.Builder
	for _, c := range []string{"ctx_digest", "image_digest", "manifest_hash", "containerfile_digest", "base_digest"} {
		for _, n := range []string{c, "prev_" + c} {
			fmt.Fprintf(&b, "%s TEXT CHECK(%s IS NULL OR (length(%s) = 64 AND %s NOT GLOB '*[^0-9a-f]*')),\n  ", n, n, n, n)
		}
	}
	return b.String()
}

var (
	ErrNoApp     = errors.New("accounts: no live app of that name")
	ErrAppExists = errors.New("accounts: the owner has a live app of that name")
	ErrAppsFull  = errors.New("accounts: all 999 app ids are used; ids are never reused")
)

// ValidApp reports whether name can be an app name: the registry's app kind.
func ValidApp(name string) bool { return ops.KindApp.Valid(name) }

// App is one apps row: the fields reconcile and app.status read. Image, Previous and Context are the image digest, the
// previous image digest and the CAS context digest, "" while the app has none; DeployedAt is 0 until its first deploy.
// Egress is the host:port entries of its deployed manifest (#750).
type App struct {
	M, OwnerN                int
	Owner, Name, State       string
	Image, Previous, Context string
	Exposure                 string
	Port                     int // the deployed manifest's port in the pod, 0 before a deploy records one
	Egress                   []string
	DeployedAt, UpdatedAt    int64
}

func (a App) Live() bool     { return a.State != "retired" }
func (a App) UID() int       { return AppUIDBase + a.M }
func (a App) User() string   { return "app-" + strconv.Itoa(a.M) }
func (a App) SubID() int     { return AppSubBase + a.M*SubSize }
func (a App) Srv() string    { return Srv + "/" + a.User() }               // its data, mounted at /srv/<app> in its pod
func (a App) Images() string { return quota.Data + "/images/" + a.User() } // root's, but for storage/
func (a App) Storage() string {
	return a.Images() + "/storage"
}
func (a App) Home() string { return a.Images() + "/account" } // root-owned and empty
func (a App) XDG() string  { return Control + "/xdg/" + a.User() }

// IngressSocket is app M's instance of agentbox-ingress@.socket (§2.1): PID 1 binds 127.0.0.1:IngressPort for it,
// and agentbox-ingress@<M>.service relays each connection to the shim's in.sock.
func (a App) IngressSocket() string { return "agentbox-ingress@" + strconv.Itoa(a.M) + ".socket" }

// IngressService is the instance the socket starts, agentbox-ingress@<M>.service.
func (a App) IngressService() string { return "agentbox-ingress@" + strconv.Itoa(a.M) + ".service" }

// IngressPort is the loopback port PID 1 binds for app M: 45000+M, in the reserved 43000-45999 (§6.1).
func (a App) IngressPort() int { return 45000 + a.M }

// IngressDropIn is the instance's drop-in: the template names no address, since a unit can't compute 45000+M.
func (a App) IngressDropIn() string {
	return fmt.Sprintf("# Written by agentbox from rootd's apps table (ARCHITECTURE.md §2.1): %s's ingress port.\n[Socket]\nListenStream=127.0.0.1:%d\n",
		a.User(), a.IngressPort())
}

func (a App) ingressDropIn() string { return unitDir + "/" + a.IngressSocket() + ".d/50-agentbox.conf" }
func (a App) ingressWants() string  { return unitDir + "/sockets.target.wants/" + a.IngressSocket() }

// SrvArchive and Archive are where a retired app's stores move: they still own files in its sub-id range.
func (a App) SrvArchive() string { return Srv + "/.archive/" + a.User() }
func (a App) Archive() string    { return quota.Data + "/archive/" + a.User() }

// StorageConf is the root-owned containers/storage.conf in the app's XDG_CONFIG_HOME, as an agent's (Appendix C).
func (a App) StorageConf() string {
	return fmt.Sprintf("[storage]\ndriver = \"overlay\"\ngraphroot = %q\nrunroot = \"/run/user/%d/containers\"\n", a.Storage(), a.UID())
}

// querier is a *sql.DB, the read pool, or a *sql.Tx.
type querier interface {
	QueryRow(query string, args ...any) *sql.Row
}

const appCols = `m, owner, owner_n, name, state, coalesce(image_digest, ''), coalesce(prev_image_digest, ''), coalesce(ctx_digest, ''),
	exposure, coalesce(port, 0), egress, coalesce(deployed_at, 0), updated_at`

type scanner interface{ Scan(dest ...any) error }

func scanApp(r scanner) (App, error) {
	var a App
	var egress string
	err := r.Scan(&a.M, &a.Owner, &a.OwnerN, &a.Name, &a.State, &a.Image, &a.Previous, &a.Context, &a.Exposure, &a.Port, &egress, &a.DeployedAt, &a.UpdatedAt)
	if err == nil {
		err = json.Unmarshal([]byte(egress), &a.Egress)
	}
	return a, err
}

// LookupApp is the resolver's app kind (§5.2, #746): the live app name of agent ownerN, looked up only in the owner's
// own rows, so another agent's app of that name and a missing one are the same index miss, ErrNoApp.
func LookupApp(q querier, ownerN int, name string) (App, error) {
	return liveApp(q, `owner_n=? AND name=?`, ownerN, name)
}

// AppByM is the live app with number m, which a P binds, or ErrNoApp.
func AppByM(q querier, m int) (App, error) { return liveApp(q, `m=?`, m) }

func liveApp(q querier, where string, args ...any) (App, error) {
	a, err := scanApp(q.QueryRow(`SELECT `+appCols+` FROM apps WHERE state!='retired' AND `+where, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return App{}, ErrNoApp
	}
	return a, err
}

// LiveApps is how many apps are live: each holds a part of RAM, whether its pod runs or not (AppSliceDropIn).
func LiveApps(q querier) (n int, err error) {
	err = q.QueryRow(`SELECT count(*) FROM apps WHERE state!='retired'`).Scan(&n)
	return n, err
}

// Alloc allocates app M for the active agent ownerN, named owner, in tx: M is one more than the largest app id, retired
// ones included, at most 999 (§4.1). It writes the ids row, named <owner>/<app>, and the apps row, in state building.
// Only #748's effect and the AGENTBOX_TEST_APPS hook call it; the account step (EnsureAppStore, then reconcile) follows
// once tx commits. An owner that is not that active agent is ErrNotFound, and an app it already has of that name
// ErrAppExists: a new app's deploy that a concurrent one beat makes no second app.
func Alloc(tx *sql.Tx, ownerN int, owner, app string) (App, error) {
	if !ValidApp(app) {
		return App{}, fmt.Errorf("accounts: bad app name %q", app)
	}
	var x int
	if err := tx.QueryRow(`SELECT 1 FROM ids WHERE kind='agent' AND n=? AND name=? AND state='active'`, ownerN, owner).Scan(&x); errors.Is(err, sql.ErrNoRows) {
		return App{}, ErrNotFound
	} else if err != nil {
		return App{}, err
	}
	if _, err := LookupApp(tx, ownerN, app); err == nil {
		return App{}, ErrAppExists
	} else if !errors.Is(err, ErrNoApp) {
		return App{}, err
	}
	a := App{OwnerN: ownerN, Owner: owner, Name: app, State: "building", Exposure: "none", UpdatedAt: time.Now().UnixMilli()}
	if err := tx.QueryRow(`SELECT COALESCE(MAX(n),0)+1 FROM ids WHERE kind='app'`).Scan(&a.M); err != nil {
		return App{}, err
	}
	if a.M > MaxN {
		return App{}, ErrAppsFull
	}
	if _, err := tx.Exec(`INSERT INTO ids(kind, n, name, state, created_at) VALUES('app', ?, ?, 'active', ?)`, a.M, owner+"/"+app, a.UpdatedAt); err != nil {
		return App{}, err
	}
	if _, err := tx.Exec(`INSERT INTO apps(m, owner, owner_n, name, state, created_at, updated_at) VALUES(?, ?, ?, ?, 'building', ?, ?)`,
		a.M, owner, ownerN, app, a.UpdatedAt, a.UpdatedAt); err != nil {
		return App{}, err
	}
	return a, nil
}

// RetireApps retires every live app of agent ownerN in tx, its ids rows with them, and queues their teardowns:
// agent.remove's retire transaction (§4.1). Reconcile then takes their accounts down and archives their stores. Their
// rows, M and sub-id ranges stay reserved forever.
func RetireApps(tx *sql.Tx, ownerN int, now time.Time) error {
	_, err := retireApps(tx, `owner_n=?2`, ownerN, now)
	return err
}

// RetireApp is RetireApps for the live app m alone, app.remove's (#752), or ErrNoApp.
func RetireApp(tx *sql.Tx, m int, now time.Time) error {
	n, err := retireApps(tx, `m=?2`, m, now)
	if err == nil && n == 0 {
		return ErrNoApp
	}
	return err
}

// retireApps retires the live apps where, in which ?2 is arg, and returns how many.
func retireApps(tx *sql.Tx, where string, arg int, now time.Time) (int64, error) {
	live := `(SELECT m FROM apps WHERE state!='retired' AND ` + where + `)`
	var res sql.Result
	for _, q := range []string{
		`INSERT INTO app_teardown(m, queued_at) SELECT m, ?1 FROM apps WHERE m IN ` + live,
		`UPDATE ids SET state='retired', retired_at=?1 WHERE kind='app' AND state='active' AND n IN ` + live,
		`UPDATE apps SET state='retired', updated_at=?1 WHERE m IN ` + live,
	} {
		var err error
		if res, err = tx.Exec(q, now.UnixMilli(), arg); err != nil {
			return 0, err
		}
	}
	return res.RowsAffected()
}

// ListApps returns every app row, retired ones included, by M.
func ListApps(db *sql.DB) ([]App, error) { return listApps(db, `true`) }

// Teardowns returns the retired apps whose teardown is queued, by M.
func Teardowns(db *sql.DB) ([]App, error) {
	return listApps(db, `m IN (SELECT m FROM app_teardown)`)
}

func listApps(db *sql.DB, where string) ([]App, error) {
	rows, err := db.Query(`SELECT ` + appCols + ` FROM apps WHERE ` + where + ` ORDER BY m`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []App
	for rows.Next() {
		a, err := scanApp(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// EnsureAppStore makes app a's stores, idempotently: /srv/app-<M> and data/images/app-<M>, subvolumes in its owner's
// qgroup 1/N (limit as quota.EnsureAgent takes it) before the app owns anything in them, so the owner's disk limit
// holds its apps too; the app's root-owned XDG dirs with storage.conf, and its root-owned, empty home. Only /srv/app-<M>
// and storage/ in data/images/app-<M> belong to the app; the rest stays root's, for the logs and build dirs rootd keeps
// there. A uid or gid 71000+M that another user or group has, or a store another uid owns, is an error before
// anything changes.
func EnsureAppStore(a App, limit uint64) error {
	if _, _, err := checkAppIDs(a); err != nil {
		return err
	}
	for _, p := range []string{a.Srv(), a.Storage()} {
		if u, err := owner(p); err != nil {
			return err
		} else if u != -1 && u != 0 && u != a.UID() {
			return fmt.Errorf("accounts: %s belongs to uid %d, not %s (%d)", p, u, a.User(), a.UID())
		}
	}
	for _, d := range []string{Control, Control + "/xdg"} {
		if err := mkdirRoot(d, 0o711); err != nil {
			return err
		}
	}
	for _, d := range []string{a.XDG(), a.XDG() + "/config", a.XDG() + "/config/containers", a.XDG() + "/data"} {
		if err := mkdirRoot(d, 0o755); err != nil {
			return err
		}
	}
	if err := writeIfChanged(a.XDG()+"/config/containers/storage.conf", a.StorageConf()); err != nil {
		return err
	}
	if err := quota.EnsureAgent(a.OwnerN, limit); err != nil { // as for an agent's own stores
		return err
	}
	for _, p := range []string{a.Srv(), a.Images()} {
		if err := quota.EnsureSubvol(p, a.OwnerN); err != nil {
			return err
		}
	}
	if err := quota.EnsureAgent(a.OwnerN, limit, a.Srv(), a.Images()); err != nil {
		return err
	}
	// root's: the app's user manager only passes through to its storage
	if err := mkdirRoot(a.Images(), 0o711); err != nil {
		return err
	}
	if err := mkdirRoot(a.Home(), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(a.Storage(), 0o700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	for _, p := range []string{a.Srv(), a.Storage()} {
		if err := os.Lchown(p, a.UID(), a.UID()); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o700); err != nil {
			return err
		}
	}
	return nil
}

// archiveApp moves a retired app's stores to its archives: /srv/app-<M> to /srv/.archive/app-<M>, data/images/app-<M>
// to data/archive/app-<M>/images. M is never reused, so a store at either path is the app's. Each move is a rename of a
// subvolume, which keeps its qgroup. An archive already there with the store still in place is an error: nothing is
// ever moved over an archive.
func archiveApp(a App) error {
	for _, m := range [][3]string{{a.Srv(), Srv + "/.archive", a.SrvArchive()}, {a.Images(), a.Archive(), a.Archive() + "/images"}} {
		if _, err := os.Lstat(m[0]); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if _, err := os.Lstat(m[2]); err == nil {
			return fmt.Errorf("accounts: %s is there, and so is its archive %s", m[0], m[2])
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		if err := mkdirRoot(m[1], 0o700); err != nil {
			return err
		}
		if err := os.Rename(m[0], m[2]); err != nil {
			return err
		}
	}
	return nil
}

// archivedApp lists the subvolumes in a retired app's archives, for reconcile to put back in a qgroup after quotas
// were lost (#209).
func archivedApp(a App) ([]string, error) {
	var out []string
	for _, p := range []string{a.SrvArchive(), a.Archive() + "/images"} {
		fi, err := os.Lstat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, err
		}
		if isSubvol(fi) {
			out = append(out, filepath.Clean(p))
		}
	}
	return out, nil
}
