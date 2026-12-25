package accounts

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
)

const (
	agentboxBin = "/var/lib/agentbox/current/bin/agentbox"
	unitDir     = "/etc/systemd/system"
	lingerDir   = "/var/lib/systemd/linger"
	// Unit is the oneshot that runs Reconcile live; rootd starts it after each agent.add and agent.remove.
	Unit = "agentbox-accounts.service"
)

// SubidFiles are rewritten from the ids table on every Reconcile.
var SubidFiles = []string{"/etc/subuid", "/etc/subgid"}

func statUID(fi os.FileInfo) int { return int(fi.Sys().(*syscall.Stat_t).Uid) }

// isSubvol reports whether fi is a btrfs subvolume's root dir, inode 256 in every subvolume.
func isSubvol(fi os.FileInfo) bool { return fi.IsDir() && fi.Sys().(*syscall.Stat_t).Ino == 256 }

func userDropInPath(uid int) string {
	return fmt.Sprintf("%s/user@%d.service.d/50-agentbox.conf", unitDir, uid)
}
func sliceDropInPath(uid int) string {
	return fmt.Sprintf("%s/user-%d.slice.d/50-agentbox.conf", unitDir, uid)
}

func (a Agent) userDropIn() string  { return userDropInPath(a.UID()) }
func (a Agent) sliceDropIn() string { return sliceDropInPath(a.UID()) }
func (a App) userDropIn() string    { return userDropInPath(a.UID()) }
func (a App) sliceDropIn() string   { return sliceDropInPath(a.UID()) }

// UserDropIn is Appendix C's user@<uid> drop-in: the user manager starts only behind the firewall, reconcile and rootd,
// passes fwcheck, and reads its config (systemd user units included) only from the root-owned XDG dirs.
// CONTAINERS_STORAGE_CONF makes podman read only the root-owned storage.conf, no storage.conf.d drop-in (podman 6).
// Each explicit restart of one of those three restarts the user manager through Requires=, so it has no start limit,
// as ntfy's drop-in: systemd's default of 5 starts in 10 s left it failed after five rootd restarts in a row (#409).
// While the quota fence is up it starts no user manager (quota.FenceAssert): rootd starts them after the thaw (#898).
func (a Agent) UserDropIn() string { return userDropIn(a.XDG(), "") }

// UserDropIn is an app's user@<uid> drop-in (#746): an agent's, and after the proxy too, which serves the app's egress
// socket. Wants=, not Requires=: a proxy that stops or fails leaves the app's user manager, and so its pod, running.
// QUADLET_UNIT_DIRS names the app's root-owned Quadlet dir alone, so Quadlet reads no unit from a dir the app's uid can
// write (it would read /run/user/<uid>/containers/systemd first) nor from /etc/containers/systemd/users (§4.2).
// The Environment= line keeps podman small, as each of its calls runs in the app's part of RAM (MinAppPart): on arm64
// glibc's malloc asks for huge pages since 2.43, which took half as much again, and podman's own heap may grow by a
// quarter, not double, before Go collects it. No container sees either: podman hands its environment to none.
// OOMScoreAdjust= is 0, as for the box's own services, not a user manager's usual 100: so the pod's units can have 0 too
// (apprun.Files).
func (a App) UserDropIn() string {
	return userDropIn(a.XDG(), "Wants=agentbox-proxy.service\nAfter=agentbox-proxy.service\n") +
		"Environment=QUADLET_UNIT_DIRS=" + a.XDG() + "/config/containers/systemd\n" +
		"Environment=GLIBC_TUNABLES=glibc.malloc.hugetlb=0 GOGC=25\nOOMScoreAdjust=0\n"
}

// userDropIn is the user@ drop-in of a user whose XDG dirs are xdg, with unit's lines after the [Unit] lines all have.
func userDropIn(xdg, unit string) string {
	return `# Written by agentbox from rootd's ids table (ARCHITECTURE.md §4.1, Appendix C).
[Unit]
Requires=agentbox-firewall.service agentbox-reconcile.service agentbox-rootd.service
After=agentbox-firewall.service agentbox-reconcile.service agentbox-rootd.service
StartLimitIntervalSec=0
` + quota.FenceAssert + "\n" + unit + `[Service]
Environment=XDG_CONFIG_HOME=` + xdg + `/config XDG_DATA_HOME=` + xdg + `/data
Environment=CONTAINERS_STORAGE_CONF=` + xdg + `/config/containers/storage.conf
UnsetEnvironment=CONTAINERS_STORAGE_CONF_OVERRIDE
ExecStartPre=+` + agentboxBin + ` fwcheck
`
}

// The parts of RAM, in ‱, that all agents and all live apps hold together (#218, #746): the agents 75% while no app is
// live; while one is, the agents 60% and the apps 15%. A live app row counts, not a running pod: a stopped app can
// start at any time, and then its part must already be there.
const (
	agentsPart        = 7500
	agentsBesideApps  = 6000
	appsPart          = 1500
	agentsPartWords   = "75%"
	agentsBesideWords = "60% (the live apps hold 15%)"
)

// SliceDropIn is Appendix C's slice limits of each of n active agents, with apps live apps beside them (#218, #746).
// The agents share 75% of RAM in equal parts, 60% while any app is live, so no agent's tasks can take the box into a
// global OOM or take another agent's part. systemd reads a percentage of MemoryMax= as a share of physical RAM. No
// swap, so the part bounds all the slice holds, and no MemoryHigh=: with no swap it would throttle a task past it,
// which then stalls until its deadline, instead of letting the OOM killer end it.
func SliceDropIn(n, apps int) string {
	part, words := agentsPart, agentsPartWords
	if apps > 0 {
		part, words = agentsBesideApps, agentsBesideWords
	}
	return sliceDropIn(fmt.Sprintf("Active agents: %d, each with an equal part of %s of RAM and no swap.", n, words), part/n)
}

// AppSliceDropIn is the slice limits of each of n live apps (#746): equal parts of 15% of RAM, the agents' limits
// otherwise, so an app's pods and builds can't take an agent's part or the box's own. While a podman call or a start runs
// in a slice, rootd sets its memory.high by hand (rootd's inPart).
func AppSliceDropIn(n int) string {
	return sliceDropIn(fmt.Sprintf("Live apps: %d, each with an equal part of 15%% of RAM and no swap.", n), appsPart/n)
}

// MinAppPart is the least RAM a live app's part may be (#926). A deploy's podman calls run in the part of the app they
// are for. From the release's own base a new app takes 44 MiB and a redeploy beside a small app 60, measured on amd64 and
// arm64; 12 more are for an app that holds more.
const MinAppPart = 72 << 20

// MaxApps is how many live apps a box with ram bytes of RAM holds: as many as leave each a part (AppSliceDropIn) of at
// least MinAppPart. rootd refuses a new app past it.
func MaxApps(ram uint64) int {
	n := 0
	for n < MaxN && ram/10000*uint64(appsPart/(n+1)) >= MinAppPart {
		n++
	}
	return n
}

// sliceDropIn is a slice drop-in with head as its comment and a MemoryMax= of p ‱ of RAM, the two decimals systemd
// takes.
func sliceDropIn(head string, p int) string {
	return fmt.Sprintf(`# Written by agentbox (ARCHITECTURE.md Appendix C). %s
[Slice]
CPUWeight=100
MemoryMax=%d.%02d%%
MemorySwapMax=0
TasksMax=4096
IOWeight=100
`, head, p/100, p%100)
}

func run(name string, args ...string) error {
	_, err := quota.Run(name, args...)
	return err
}

// writeIfChanged writes p root-owned 0644, atomically, unless it already holds content.
func writeIfChanged(p, content string) error {
	_, err := writeChanged(p, content)
	return err
}

func writeChanged(p, content string) (bool, error) {
	if b, err := os.ReadFile(p); err == nil && string(b) == content {
		return false, nil
	}
	if err := mkdirRoot(p[:strings.LastIndexByte(p, '/')], 0o755); err != nil {
		return false, err
	}
	if err := gens.WriteAtomic(p, []byte(content), 0o644); err != nil {
		return false, err
	}
	return true, os.Lchown(p, 0, 0)
}

// decimal is how a start, count or numeric owner reads the same to shadow and to RenderSubids: shadow takes a 0-prefixed
// start or count as octal (0x as hex), and a numeric owner as a uid.
var decimal = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

// appUser is the name of an app's account, app-<M>, in any spelling of M: RenderSubids writes every such line again.
var appUser = regexp.MustCompile(`^app-[0-9]+$`)

// RenderSubids rewrites one of /etc/subuid or /etc/subgid: every ag-* line comes from the active agents, by N, and
// every app-<M> line from the live apps, by M (#746); any other entry is kept, unless it reaches into the agentbox
// sub-id span or the agent and app uids, or belongs to a uid in that band, which refuses (§4.1). So does a range
// shadow could read differently: a number that isn't plain decimal, a count of 0, or one past 2^32 (shadow's
// start+count-1 then wraps over every id).
func RenderSubids(cur []byte, agents []Agent, apps []App) ([]byte, error) {
	var out bytes.Buffer
	for i, l := range strings.Split(string(cur), "\n") {
		t := strings.TrimSpace(l)
		if t == "" || t[0] == '#' {
			if t != "" {
				out.WriteString(l + "\n")
			}
			continue
		}
		f := strings.Split(t, ":")
		if len(f) != 3 {
			return nil, fmt.Errorf("line %d: not name:start:count", i+1)
		}
		if strings.HasPrefix(f[0], "ag-") || appUser.MatchString(f[0]) {
			continue
		}
		start, err1 := strconv.ParseUint(f[1], 10, 64)
		count, err2 := strconv.ParseUint(f[2], 10, 64)
		if err1 != nil || err2 != nil || !decimal.MatchString(f[1]) || !decimal.MatchString(f[2]) {
			return nil, fmt.Errorf("line %d: not name:start:count in decimal with no leading zeros", i+1)
		}
		if count == 0 || start >= 1<<32 || count > 1<<32-start {
			return nil, fmt.Errorf("line %d: %s's range %d+%d is empty or ends past 2^32", i+1, f[0], start, count)
		}
		if overlaps(start, count, SubBase, SubEnd) {
			return nil, fmt.Errorf("line %d: %s's range %d+%d overlaps the agentbox sub-id span %#x-%#x", i+1, f[0], start, count, SubBase, SubEnd-1)
		}
		if overlaps(start, count, UIDBase, UIDEnd) {
			return nil, fmt.Errorf("line %d: %s's range %d+%d overlaps the agent and app uids %d-%d", i+1, f[0], start, count, UIDBase, UIDEnd-1)
		}
		// shadow matches a numeric owner, also one with a + or leading zeros, to that uid
		if o := strings.TrimPrefix(f[0], "+"); o != "" && strings.Trim(o, "0123456789") == "" {
			if u, err := strconv.ParseUint(o, 10, 64); err == nil && u >= UIDBase && u < UIDEnd {
				return nil, fmt.Errorf("line %d: owner %s is a uid in the agent and app band %d-%d", i+1, f[0], UIDBase, UIDEnd-1)
			}
		}
		out.WriteString(l + "\n")
	}
	for _, a := range agents {
		if a.Active {
			fmt.Fprintf(&out, "%s:%d:%d\n", a.User(), a.SubID(), SubSize)
		}
	}
	for _, a := range apps {
		if a.Live() {
			fmt.Fprintf(&out, "%s:%d:%d\n", a.User(), a.SubID(), SubSize)
		}
	}
	return out.Bytes(), nil
}

// overlaps reports whether [start, start+count) meets [lo, hi), with no sum that can wrap.
func overlaps(start, count, lo, hi uint64) bool {
	return start < hi && (start >= lo || count > lo-start)
}

// checkIDs is ensureUser's lookups alone: uid and gid 70000+N belong to ag-<name> or to no one, and ag-<name>, if
// there, has them. It reports whether the user and the group exist.
func checkIDs(a Agent) (userOK, groupOK bool, err error) { return checkUser(a.User(), a.UID()) }

// checkAppIDs is checkIDs for app-<M> and uid and gid 71000+M (#746).
func checkAppIDs(a App) (userOK, groupOK bool, err error) { return checkUser(a.User(), a.UID()) }

// checkUser reports whether user name and its group exist, with uid and gid id; an id another user or group has, or a
// name with other ids, is an error.
func checkUser(name string, id int) (userOK, groupOK bool, err error) {
	uid := strconv.Itoa(id)
	if u, err := user.LookupId(uid); err == nil && u.Username != name {
		return false, false, fmt.Errorf("accounts: uid %s belongs to %s, not %s", uid, u.Username, name)
	}
	if u, err := user.Lookup(name); err == nil {
		if u.Uid != uid || u.Gid != uid {
			return false, false, fmt.Errorf("accounts: %s has uid %s gid %s, want %s", name, u.Uid, u.Gid, uid)
		}
		return true, true, nil
	}
	g, err := user.LookupGroupId(uid)
	if err == nil && g.Name != name {
		return false, false, fmt.Errorf("accounts: gid %s belongs to group %s, not %s", uid, g.Name, name)
	}
	return false, err == nil, nil
}

// ensureUser creates group and user ag-<name> with uid/gid 70000+N, nologin, and the root-owned home.
func ensureUser(a Agent) error {
	userOK, groupOK, err := checkIDs(a)
	if err != nil || userOK {
		return err
	}
	return addUser(a.User(), a.UID(), a.Home(), "agentbox agent "+a.Name, groupOK)
}

// ensureAppUser creates group and user app-<M> with uid/gid 71000+M, nologin, and the root-owned home (#746). Its
// comment names neither the app nor its owner: /etc/passwd is world-readable, and an app's name is its owner's alone.
func ensureAppUser(a App) error {
	userOK, groupOK, err := checkAppIDs(a)
	if err != nil || userOK {
		return err
	}
	return addUser(a.User(), a.UID(), a.Home(), "agentbox app", groupOK)
}

// addUser adds user name with uid and gid id, nologin, home and comment, and its group first unless groupOK.
func addUser(name string, id int, home, comment string, groupOK bool) error {
	uid := strconv.Itoa(id)
	if !groupOK {
		if err := run("groupadd", "-g", uid, name); err != nil {
			return err
		}
	}
	return run("useradd", "-u", uid, "-g", uid, "-d", home, "-M", "-s", "/usr/sbin/nologin", "-c", comment, name)
}

// stopCmds are the live teardown's best-effort stops: linger, the sessions, user@. A stop that lands while user@ still
// runs its ExecStartPre fails the unit (result signal), and the box reads degraded until a reboot, so reset-failed
// follows it (#276).
func (a Agent) stopCmds() [][]string { return stopCmds(a.User(), a.UID()) }

func stopCmds(name string, uid int) [][]string {
	u := "user@" + strconv.Itoa(uid) + ".service"
	return [][]string{{"loginctl", "disable-linger", name}, {"loginctl", "terminate-user", name},
		{"systemctl", "stop", u}, {"systemctl", "reset-failed", u}}
}

// teardown is §4.1's removal of the OS half: (live) terminate the sessions, stop user@, kill the uid; then delete the
// user, its group, its linger file and its drop-ins. The linger file is by name: while an active agent has a's name
// (nameActive), it is that agent's and stays.
func teardown(a Agent, live, nameActive bool) (changed bool, err error) {
	return teardownUser(a.User(), a.UID(), live, !nameActive, a.userDropIn(), a.sliceDropIn())
}

// teardownApp is teardown for a retired app (#746). Its user name is its M, which is never reused, so its linger
// file always goes, and so do its ingress socket and the socket's drop-in and wants link.
func teardownApp(a App, live bool) (changed bool, err error) {
	if live {
		exec.Command("systemctl", "stop", a.IngressSocket(), a.IngressService()).Run()
	}
	if err := os.Remove(a.ingressWants()); err == nil {
		changed = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	ch, err := teardownUser(a.User(), a.UID(), live, true, a.userDropIn(), a.sliceDropIn(), a.ingressDropIn())
	return changed || ch, err
}

// ensureIngress gives live app a its ingress socket (§2.1): the instance's drop-in and its link in sockets.target's
// wants, so PID 1 binds it at boot. It reports a change, which needs a daemon-reload.
func ensureIngress(a App) (bool, error) {
	ch, err := writeChanged(a.ingressDropIn(), a.IngressDropIn())
	if err != nil {
		return false, err
	}
	const tmpl = unitDir + "/agentbox-ingress@.socket"
	if t, err := os.Readlink(a.ingressWants()); err == nil && t == tmpl {
		return ch, nil
	}
	if err := mkdirRoot(filepath.Dir(a.ingressWants()), 0o755); err != nil {
		return false, err
	}
	if err := os.Remove(a.ingressWants()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	return true, os.Symlink(tmpl, a.ingressWants())
}

// teardownUser takes down user name with uid id: (live) its sessions, user@ and processes, then the user, its group,
// with linger its linger file, and the drop-ins. changed reports a drop-in it removed.
func teardownUser(name string, id int, live, linger bool, dropIns ...string) (changed bool, err error) {
	uid := strconv.Itoa(id)
	u, lerr := user.LookupId(uid)
	if lerr == nil && u.Username != name {
		return false, fmt.Errorf("accounts: uid %s belongs to %s, not the retired %s", uid, u.Username, name)
	}
	if lerr == nil {
		if live {
			err = endUser(name, id)
		} else {
			err = run("userdel", name)
		}
		if err != nil {
			return false, err
		}
	}
	if g, err := user.LookupGroupId(uid); err == nil && g.Name == name {
		if err := run("groupdel", name); err != nil {
			return false, err
		}
	}
	if linger {
		if err := os.Remove(lingerDir + "/" + name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	for _, p := range dropIns {
		if err := os.Remove(p); err == nil {
			changed = true
			os.Remove(p[:strings.LastIndexByte(p, '/')])
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return changed, nil
}

// endTries is how often endUser starts over before it gives up.
const endTries = 10

// endUser ends user name's sessions, user@ and processes, then deletes the user. An app's start or build still under way
// when its agent is removed opens a session of the user at each step, until one fails: that starts user@ again, and userdel
// refuses a user with a process, so the stop then starts over. One more stop follows the delete, for a user@ such a
// session left on its way up or killed: it would stay failed, and the box degraded.
func endUser(name string, id int) error {
	uid := strconv.Itoa(id)
	stop := func() {
		for _, c := range stopCmds(name, id) {
			exec.Command(c[0], c[1:]...).Run()
		}
	}
	for try := 1; ; try++ {
		stop()
		for i := 0; ; i++ {
			exec.Command("pkill", "-KILL", "-U", uid).Run()
			if exec.Command("pgrep", "-U", uid).Run() != nil {
				break
			}
			if i == 100 {
				return fmt.Errorf("accounts: processes of uid %s survive SIGKILL", uid)
			}
			time.Sleep(100 * time.Millisecond)
		}
		err := run("userdel", name)
		if err == nil {
			stop()
			return nil
		}
		if try == endTries {
			return err
		}
	}
}

// Reconcile applies the ids and apps tables to the box, idempotently (§3.2, §4.1). Retired agents and apps lose their
// user and drop-ins, and their subvolumes move to their archives; active agents get their stores (with the limit
// agent.add kept), user, drop-ins and linger, and so do live apps, their stores in their owner's 1/N (#746);
// /etc/subuid and /etc/subgid are rewritten from the active and live rows. live is agentbox-accounts.service on a
// running box: removal stops the sessions and processes, and linger goes through logind, which starts the user manager.
// At boot (reconcile) logind isn't up yet, so linger is its file. Quotas come back only there (quota.Ensure), so only
// there do the subvolumes rootd made besides the stores go back in their qgroups after quotas were lost: an active
// agent's snapshots and undo leftovers in its 1/N, an archive straight under 2/0, since its 1/N is gone, and a retired
// app's archive in its owner's 1/N while the owner is active, else under 2/0 too. One rescan then counts what any
// assign left inconsistent (#209).
//
// Before any of it, cron becomes root's alone (ensureCron), so no user it makes can use crontab.
func Reconcile(db *sql.DB, live bool) error {
	if err := ensureCron(); err != nil {
		return err
	}
	all, err := List(db)
	if err != nil {
		return err
	}
	apps, err := ListApps(db)
	if err != nil {
		return err
	}
	reload := false
	active := map[string]bool{}
	owners := map[int]Agent{} // the active agents, by N
	agents, liveApps := 0, 0
	for _, a := range all {
		active[a.Name] = active[a.Name] || a.Active
		if a.Active {
			agents++
			owners[a.N] = a
		}
	}
	for _, a := range apps {
		if a.Live() {
			liveApps++
		}
	}
	var archived []string
	for _, a := range all {
		if a.Active {
			continue
		}
		ch, err := teardown(a, live, active[a.Name])
		if err != nil {
			return err
		}
		reload = reload || ch
		// rootd purged the cache in the proxy first (agent.remove). An active agent of the name owns its root stores now:
		// ensureRootStores replaced an old one when its 1/N said so, and after quotas are lost no store is in a 1/N yet, so
		// removeRootStores would delete the active agent's (#487)
		if !active[a.Name] {
			if err := removeRootStores(a); err != nil {
				return err
			}
		}
		if err := archive(a); err != nil {
			return err
		}
		if !live {
			subs, err := a.archived()
			if err != nil {
				return err
			}
			archived = append(archived, subs...)
		}
		if !active[a.Name] {
			if err := os.RemoveAll(a.XDG()); err != nil {
				return err
			}
		}
	}
	ownArchived := map[int][]string{} // retired apps' archives whose owner is active, by owner N
	for _, a := range apps {
		if a.Live() {
			continue
		}
		ch, err := teardownApp(a, live)
		if err != nil {
			return err
		}
		reload = reload || ch
		if err := archiveApp(a); err != nil {
			return err
		}
		if !live {
			subs, err := archivedApp(a)
			if err != nil {
				return err
			}
			if _, ok := owners[a.OwnerN]; ok {
				ownArchived[a.OwnerN] = append(ownArchived[a.OwnerN], subs...)
			} else {
				archived = append(archived, subs...)
			}
		}
		if err := os.RemoveAll(a.XDG()); err != nil {
			return err
		}
	}
	for _, a := range all {
		if !a.Active {
			continue
		}
		if err := EnsureStore(a, a.Disk); err != nil {
			return err
		}
		if !live {
			snaps, err := a.snapshots()
			if err != nil {
				return err
			}
			if len(snaps) > 0 {
				if err := quota.EnsureAgent(a.N, 0, snaps...); err != nil {
					return err
				}
			}
		}
		if err := ensureUser(a); err != nil {
			return err
		}
		// an add or a removal changes every agent's part, and so does an app's first or last live row: daemon-reload
		// applies it to the running slices
		for _, f := range [][2]string{{a.userDropIn(), a.UserDropIn()}, {a.sliceDropIn(), SliceDropIn(agents, liveApps)}} {
			ch, err := writeChanged(f[0], f[1])
			if err != nil {
				return err
			}
			reload = reload || ch
		}
	}
	for _, a := range apps {
		if !a.Live() {
			continue
		}
		if err := EnsureAppStore(a, owners[a.OwnerN].Disk); err != nil {
			return err
		}
		if err := ensureAppUser(a); err != nil {
			return err
		}
		for _, f := range [][2]string{{a.userDropIn(), a.UserDropIn()}, {a.sliceDropIn(), AppSliceDropIn(liveApps)}} {
			ch, err := writeChanged(f[0], f[1])
			if err != nil {
				return err
			}
			reload = reload || ch
		}
		ch, err := ensureIngress(a)
		if err != nil {
			return err
		}
		reload = reload || ch
	}
	for n, subs := range ownArchived {
		if len(subs) > 0 {
			if err := quota.EnsureAgent(n, 0, subs...); err != nil {
				return err
			}
		}
	}
	if err := quota.EnsureParent(archived...); err != nil {
		return err
	}
	if err := quota.Settle(); err != nil {
		return err
	}
	for _, f := range SubidFiles {
		cur, err := os.ReadFile(f)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		b, err := RenderSubids(cur, all, apps)
		if err != nil {
			return fmt.Errorf("accounts: %s: %v", f, err)
		}
		if !bytes.Equal(b, cur) {
			if err := gens.WriteAtomic(f, b, 0o644); err != nil {
				return err
			}
		}
	}
	if reload {
		if err := run("systemctl", "daemon-reload"); err != nil {
			return err
		}
	}
	var lingers []string
	for _, a := range all {
		if a.Active {
			lingers = append(lingers, a.User())
		}
	}
	for _, a := range apps {
		if a.Live() {
			lingers = append(lingers, a.User())
		}
	}
	for _, u := range lingers {
		if live {
			if err := run("loginctl", "enable-linger", u); err != nil {
				return err
			}
		} else if err := writeIfChanged(lingerDir+"/"+u, ""); err != nil {
			return err
		}
	}
	// each live app's ingress socket listens from now on: rootd runs this before an app's start, and its first deploy
	// reaches its port with no reboot. At boot sockets.target has its wants link, and the start doesn't wait.
	for _, a := range apps {
		if !a.Live() {
			continue
		}
		args := []string{"start", a.IngressSocket()}
		if !live {
			args = []string{"start", "--no-block", a.IngressSocket()}
		}
		if err := run("systemctl", args...); err != nil {
			return err
		}
	}
	return nil
}
