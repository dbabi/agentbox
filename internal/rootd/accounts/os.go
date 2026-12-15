package accounts

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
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

func (a Agent) userDropIn() string {
	return fmt.Sprintf("%s/user@%d.service.d/50-agentbox.conf", unitDir, a.UID())
}

func (a Agent) sliceDropIn() string {
	return fmt.Sprintf("%s/user-%d.slice.d/50-agentbox.conf", unitDir, a.UID())
}

// UserDropIn is Appendix C's user@<uid> drop-in: the user manager starts only behind the firewall, reconcile and rootd,
// passes fwcheck, and reads its config (systemd user units included) only from the root-owned XDG dirs.
// CONTAINERS_STORAGE_CONF makes podman read only the root-owned storage.conf, no storage.conf.d drop-in (podman 6).
// Each explicit restart of one of those three restarts the user manager through Requires=, so it has no start limit,
// as ntfy's drop-in: systemd's default of 5 starts in 10 s left it failed after five rootd restarts in a row (#409).
func (a Agent) UserDropIn() string {
	return `# Written by agentbox from rootd's ids table (ARCHITECTURE.md §4.1, Appendix C).
[Unit]
Requires=agentbox-firewall.service agentbox-reconcile.service agentbox-rootd.service
After=agentbox-firewall.service agentbox-reconcile.service agentbox-rootd.service
StartLimitIntervalSec=0
[Service]
Environment=XDG_CONFIG_HOME=` + a.XDG() + `/config XDG_DATA_HOME=` + a.XDG() + `/data
Environment=CONTAINERS_STORAGE_CONF=` + a.XDG() + `/config/containers/storage.conf
UnsetEnvironment=CONTAINERS_STORAGE_CONF_OVERRIDE
ExecStartPre=+` + agentboxBin + ` fwcheck
`
}

// SliceDropIn is Appendix C's slice limits of each of n active agents (#218). The agents share 75% of RAM in equal
// parts, so no agent's tasks can take the box into a global OOM or take another agent's part. systemd reads a
// percentage of MemoryMax= as a share of physical RAM. No swap, so the part bounds all the slice holds, and no
// MemoryHigh=: with no swap it would throttle a task past it, which then stalls until its deadline, instead of letting
// the OOM killer end it.
func SliceDropIn(n int) string {
	p := 7500 / n // ‱ of RAM, the two decimals systemd takes
	return fmt.Sprintf(`# Written by agentbox (ARCHITECTURE.md Appendix C). Active agents: %d, each with an equal part of 75%% of RAM and no swap.
[Slice]
CPUWeight=100
MemoryMax=%d.%02d%%
MemorySwapMax=0
TasksMax=4096
IOWeight=100
`, n, p/100, p%100)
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

// RenderSubids rewrites one of /etc/subuid or /etc/subgid: every ag-* line comes from the active agents, by N; any
// other entry is kept, unless it reaches into the agentbox sub-id span or the agent and app uids, or belongs to a uid
// in that band, which refuses (§4.1). So does a range shadow could read differently: a number that isn't plain
// decimal, a count of 0, or one past 2^32 (shadow's start+count-1 then wraps over every id).
func RenderSubids(cur []byte, agents []Agent) ([]byte, error) {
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
		if strings.HasPrefix(f[0], "ag-") {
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
	return out.Bytes(), nil
}

// overlaps reports whether [start, start+count) meets [lo, hi), with no sum that can wrap.
func overlaps(start, count, lo, hi uint64) bool {
	return start < hi && (start >= lo || count > lo-start)
}

// checkIDs is ensureUser's lookups alone: uid and gid 70000+N belong to ag-<name> or to no one, and ag-<name>, if
// there, has them. It reports whether the user and the group exist.
func checkIDs(a Agent) (userOK, groupOK bool, err error) {
	uid := strconv.Itoa(a.UID())
	if u, err := user.LookupId(uid); err == nil && u.Username != a.User() {
		return false, false, fmt.Errorf("accounts: uid %s belongs to %s, not %s", uid, u.Username, a.User())
	}
	if u, err := user.Lookup(a.User()); err == nil {
		if u.Uid != uid || u.Gid != uid {
			return false, false, fmt.Errorf("accounts: %s has uid %s gid %s, want %s", a.User(), u.Uid, u.Gid, uid)
		}
		return true, true, nil
	}
	g, err := user.LookupGroupId(uid)
	if err == nil && g.Name != a.User() {
		return false, false, fmt.Errorf("accounts: gid %s belongs to group %s, not %s", uid, g.Name, a.User())
	}
	return false, err == nil, nil
}

// ensureUser creates group and user ag-<name> with uid/gid 70000+N, nologin, and the root-owned home.
func ensureUser(a Agent) error {
	userOK, groupOK, err := checkIDs(a)
	if err != nil || userOK {
		return err
	}
	uid := strconv.Itoa(a.UID())
	if !groupOK {
		if err := run("groupadd", "-g", uid, a.User()); err != nil {
			return err
		}
	}
	return run("useradd", "-u", uid, "-g", uid, "-d", a.Home(), "-M", "-s", "/usr/sbin/nologin", "-c", "agentbox agent "+a.Name, a.User())
}

// stopCmds are the live teardown's best-effort stops: linger, the sessions, user@. A stop that lands while user@ still
// runs its ExecStartPre fails the unit (result signal), and the box reads degraded until a reboot, so reset-failed
// follows it (#276).
func (a Agent) stopCmds() [][]string {
	u := "user@" + strconv.Itoa(a.UID()) + ".service"
	return [][]string{{"loginctl", "disable-linger", a.User()}, {"loginctl", "terminate-user", a.User()},
		{"systemctl", "stop", u}, {"systemctl", "reset-failed", u}}
}

// teardown is §4.1's removal of the OS half: (live) terminate the sessions, stop user@, kill the uid; then delete the
// user, its group, its linger file and its drop-ins. The linger file is by name: while an active agent has a's name
// (nameActive), it is that agent's and stays.
func teardown(a Agent, live, nameActive bool) (changed bool, err error) {
	uid := strconv.Itoa(a.UID())
	u, lerr := user.LookupId(uid)
	if lerr == nil && u.Username != a.User() {
		return false, fmt.Errorf("accounts: uid %s belongs to %s, not the retired %s", uid, u.Username, a.User())
	}
	if lerr == nil {
		if live {
			for _, c := range a.stopCmds() {
				exec.Command(c[0], c[1:]...).Run()
			}
			for i := 0; ; i++ {
				exec.Command("pkill", "-KILL", "-U", uid).Run()
				if exec.Command("pgrep", "-U", uid).Run() != nil {
					break
				}
				if i == 100 {
					return false, fmt.Errorf("accounts: processes of uid %s survive SIGKILL", uid)
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		if err := run("userdel", a.User()); err != nil {
			return false, err
		}
	}
	if g, err := user.LookupGroupId(uid); err == nil && g.Name == a.User() {
		if err := run("groupdel", a.User()); err != nil {
			return false, err
		}
	}
	if !nameActive {
		if err := os.Remove(lingerDir + "/" + a.User()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	for _, p := range []string{a.userDropIn(), a.sliceDropIn()} {
		if err := os.Remove(p); err == nil {
			changed = true
			os.Remove(p[:strings.LastIndexByte(p, '/')])
		} else if !errors.Is(err, os.ErrNotExist) {
			return false, err
		}
	}
	return changed, nil
}

// Reconcile applies the ids table to the box, idempotently (§3.2, §4.1). Retired agents lose their user and drop-ins,
// and their subvolumes move to the archive; active agents get their stores (with the limit agent.add kept), user,
// drop-ins and linger; /etc/subuid and /etc/subgid are rewritten from the active rows. live is
// agentbox-accounts.service on a running box: removal stops the agent's sessions and processes, and linger goes through
// logind, which starts the user manager. At boot (reconcile) logind isn't up yet, so linger is its file.
// Quotas come back only there (quota.Ensure), so only there do the subvolumes rootd made besides the stores go back in
// their qgroups after quotas were lost: an active agent's snapshots and undo leftovers in its 1/N, an archive straight
// under 2/0, since its 1/N is gone. One rescan then counts what any assign left inconsistent (#209).
func Reconcile(db *sql.DB, live bool) error {
	all, err := List(db)
	if err != nil {
		return err
	}
	reload := false
	active := map[string]bool{}
	agents := 0
	for _, a := range all {
		active[a.Name] = active[a.Name] || a.Active
		if a.Active {
			agents++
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
		// rootd purged it in the proxy first (agent.remove). An active agent of the name owns data/cache/<name> now: its
		// ensureCache replaced an old store when its 1/N said so, and after quotas are lost no store is in a 1/N yet,
		// so RemoveCache would delete the active agent's (#487)
		if !active[a.Name] {
			if err := RemoveCache(a); err != nil {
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
		// an add or a removal changes every agent's part: daemon-reload applies it to the running slices
		for _, f := range [][2]string{{a.userDropIn(), a.UserDropIn()}, {a.sliceDropIn(), SliceDropIn(agents)}} {
			ch, err := writeChanged(f[0], f[1])
			if err != nil {
				return err
			}
			reload = reload || ch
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
		b, err := RenderSubids(cur, all)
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
	for _, a := range all {
		if !a.Active {
			continue
		}
		if live {
			if err := run("loginctl", "enable-linger", a.User()); err != nil {
				return err
			}
		} else if err := writeIfChanged(lingerDir+"/"+a.User(), ""); err != nil {
			return err
		}
	}
	return nil
}
