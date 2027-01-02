// Package quota sets up the disk reserve (ARCHITECTURE.md §3.2, §4.1, §12): btrfs quotas in full mode, one parent
// qgroup 2/0 over every store agents or apps can fill, limited so that max(10%, 4 GiB) of the file system stays free
// when 2/0 is full, and the CAS cap. Control state (releases, control/, rootd.db, audit/ with taint.db), the OS
// generations and the stores with a limit of their own (owned) stay outside 2/0, so they always keep the reserve.
package quota

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/rootd/gens"
)

const (
	Agentbox   = "/var/lib/agentbox"
	Data       = Agentbox + "/data" // @var_lib_agentbox_data
	Parent     = "2/0"
	minReserve = 4 << 30
	// slack is how far below its bound Refresh sets 2/0's limit. What is written outside 2/0 later takes it, not the
	// reserve. Refresh moves a limit with less than half of it left, so the half is there for Verify, which runs next.
	slack = 64 << 20
	// StoreMax is the most each of state/ and memory/ may hold.
	StoreMax = 1 << 30
)

// owned are the subvolumes with an exclusive limit of their own, outside 2/0: each belongs to a service that must go on
// when agents have filled 2/0, and that must not fill the pool itself.
//   - ntfy's, @var_lib_ntfy: alerts still go out. A compromised _ntfy can write nothing else in the pool (#220).
//   - state/ and memory/, agentboxd's databases: without them no agent has a gate (#950).
var owned = []struct {
	dir string
	max uint64
}{{"/var/lib/ntfy", 256 << 20}, {Agentbox + "/state", StoreMax}, {Agentbox + "/memory", StoreMax}}

// FenceFlag is there while rootd's quota fence is up. FenceAssert is the [Unit] line of the user managers and of every
// unit that writes inside 2/0 for rootd: while the file is there, systemd refuses to start them. PID 1 hangs when it
// starts a process in a cgroup the fence froze (#898).
const (
	FenceFlag   = "/run/agentbox-gate/quota-fence"
	FenceAssert = "AssertPathExists=!" + FenceFlag
)

// Fillable are the nested subvolumes this package creates in 2/0.
var Fillable = []string{gens.CASDir, Agentbox + "/git", Data + "/images"}

// Members are the subvolumes assigned to 2/0 here. Agent subvolumes join through their 1/N, which rootd assigns at
// agent.add. @var_lib_agentbox_data itself is a member too, so nothing an agent fills in data/ escapes the cap.
var Members = append(append([]string{}, Fillable...), Data, "/srv")

// Reserve is what 2/0 leaves free for control state and the OS: max(10%, 4 GiB) of the file system.
func Reserve(size uint64) uint64 { return max(size/10, minReserve) }

// Bound is the most 2/0 may reference and still leave the reserve free: what it references now plus the free space
// above the reserve. Usage outside 2/0 (the OS generations, logs, control state) thus comes out of 2/0's share, not
// out of the reserve (#209). Once that usage has eaten into the reserve, Bound is below what 2/0 references, down to 0.
func Bound(size, free, rfer uint64) uint64 { return free + rfer - min(free+rfer, Reserve(size)) }

// ParentLimit is 2/0's referenced limit: slack below Bound, at most size minus the reserve, and at least 1 byte (0
// would mean no limit), which refuses every write once the reserve is gone.
func ParentLimit(size, free, rfer uint64) uint64 {
	b := Bound(size, free, rfer)
	if b <= slack {
		return 1
	}
	return min(b-slack, size-min(size, Reserve(size)))
}

// CASMax is cas/'s exclusive limit on a pool of size bytes: budgets.toml's cas.max_bytes, 0 being 10% of the pool
// (§3.2). Ensure and Verify read the file each time, and budget.set applies a new value at once (LimitCAS). A file that
// doesn't parse reads as the defaults here, as accounts.CacheMax reads it: budget.set writes only a file that parses,
// and rootd starts no task and binds nothing while one doesn't (#349).
func CASMax(size uint64) uint64 {
	b, err := budgets.Read(budgetsPath)
	if err != nil {
		b = budgets.Budgets{}
	}
	return b.CASMax(size)
}

// budgetsPath is budgets.toml; tests point it at their own.
var budgetsPath = budgets.Path

// LimitCAS applies b's cas.max_bytes to cas/ now: budget.set's half of CASMax.
func LimitCAS(b budgets.Budgets) error {
	size, err := fsSize(Agentbox)
	if err != nil {
		return err
	}
	return LimitSubvol(gens.CASDir, b.CASMax(size))
}

// Space is the pool's size and the bytes free to an unprivileged writer: binding admission's room check (#738).
func Space() (size, free uint64, err error) { return fsSpace(Agentbox) }

// UsedPct is the pool's use in percent, rounded down, from Space's size and free: health's disk alert, and what stops new
// tasks (§3.3, #741).
func UsedPct(size, free uint64) uint64 { return (size - min(free, size)) * 100 / max(size, 1) }

// Free is the pool's free bytes with every write counted (#29): statfs counts a write only once btrfs has committed it, up
// to 30 s later, so what buffered and allocated data waits to take comes off it. dir is the pool's AllocationDir.
func Free(dir string) (uint64, error) {
	_, free, err := fsSpace(Agentbox)
	if err != nil {
		return 0, err
	}
	w, err := waiting(dir)
	return free - min(free, w), err
}

// waiting is the data bytes that btrfs has promised to writers and not committed yet.
func waiting(dir string) (uint64, error) {
	var sum uint64
	for _, f := range []string{"bytes_may_use", "bytes_reserved"} {
		n, err := readCount(filepath.Join(dir, f))
		if err != nil {
			return 0, err
		}
		sum += n
	}
	return sum, nil
}

// AllocationDir is where btrfs counts the pool's data space: /sys/fs/btrfs/<fsid>/allocation/data.
func AllocationDir() (string, error) {
	q, err := qgroupsDir()
	return filepath.Join(filepath.Dir(q), "allocation/data"), err
}

func run(name string, args ...string) ([]byte, error) {
	return runIn(context.Background(), name, args...)
}

// runIn is run, killed once ctx ends.
func runIn(ctx context.Context, name string, args ...string) ([]byte, error) {
	var out bytes.Buffer
	err := Write(ctx, &out, name, args...)
	return out.Bytes(), err
}

// Write is runIn with the command's output going to w as it comes.
func Write(ctx context.Context, w io.Writer, name string, args ...string) error {
	var stderr bytes.Buffer
	c := exec.CommandContext(ctx, name, args...)
	c.Env = append(os.Environ(), "LC_ALL=C")
	c.Stdout, c.Stderr = w, &stderr
	if err := c.Run(); err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}

// ensureSubvol creates p as a subvolume, or checks that it is one: a plain directory can't become one in place.
func ensureSubvol(p string, options ...string) error {
	var st syscall.Stat_t
	if err := syscall.Stat(p, &st); errors.Is(err, fs.ErrNotExist) {
		return PastIfFull(func() error {
			_, err := run("btrfs", append(append([]string{"subvolume", "create"}, options...), p)...)
			return err
		})
	} else if err != nil {
		return err
	}
	if st.Ino != 256 { // the root directory of every btrfs subvolume
		return fmt.Errorf("quota: %s is a plain directory, not a btrfs subvolume (§3.2), so qgroup 2/0 can't cap it", p)
	}
	return nil
}

// Override lets root write past every qgroup limit until the returned func runs: the kernel then holds no process with
// CAP_SYS_RESOURCE to one, and no agent, app or broker has it. Reconcile goes over the stores at each boot, and every unit
// waits for it. In a full 2/0, or in the 1/N of an agent that filled its own, btrfs refuses even a chown that changes
// nothing with EDQUOT, so without this the box would stay down until a human frees space (#741).
func Override() (end func() error, err error) {
	p, err := overrideFile()
	if err != nil {
		return nil, err
	}
	return func() error { return os.WriteFile(p, []byte("0"), 0) }, os.WriteFile(p, []byte("1"), 0)
}

// Past runs f past every qgroup limit (Override): one step of a removal in a tree that fills its agent's 1/N (rmtree), so
// rootd's other writes are held to the limits again within a moment. The end of another caller's override, here or in
// another process, ends this one's too, so a step that a limit still stops runs again. No lock keeps them apart: any user
// can read that file, and so could hold a lock on it for good.
func Past(f func() error) error {
	for i := 1; ; i++ {
		end, err := Override()
		if err != nil {
			return err
		}
		err = f()
		if eerr := end(); eerr != nil {
			return errors.Join(err, eerr)
		}
		if !Full(err) || i == pastTries {
			return err
		}
	}
}

const pastTries = 30

// PastIfFull runs f, one step, and past the limits (Past) only if one of them stops it. In a full quota btrfs refuses root too any
// change but the removal of a file or a dir, so without this whoever fills one could hold up what rootd does there (§4.1).
func PastIfFull(f func() error) error {
	err := f()
	if Full(err) {
		err = Past(f)
	}
	return err
}

// Full reports whether err says that a quota is full: a system call's EDQUOT, or the words of the btrfs command.
func Full(err error) bool {
	return errors.Is(err, syscall.EDQUOT) || err != nil && strings.Contains(err.Error(), "Disk quota exceeded")
}

// DeleteSubvol deletes the subvolume p, also from a full quota.
func DeleteSubvol(p string) error {
	return PastIfFull(func() error { _, err := run("btrfs", "subvolume", "delete", p); return err })
}

// Lifted runs f, which asks a service again for a step that a full 2/0 stopped, with 2/0's limit slack above what 2/0 references. Past is
// no help to a service: it has no CAP_SYS_RESOURCE. f doesn't run if 2/0 has that room, since then no quota stopped the step. Agents can
// use the room meanwhile too, 64 MiB at most. If rootd ends before the old limit is back, Refresh moves it once it is above Bound.
func Lifted(f func()) error {
	if _, err := run("btrfs", "filesystem", "sync", Agentbox); err != nil { // else the count can be 30 s old
		return err
	}
	rfer, limit, err := ParentUse()
	if err != nil || limit == 0 || limit >= rfer+slack {
		return err
	}
	if err := limitParent(rfer + slack); err != nil {
		return err
	}
	f()
	return limitParent(limit)
}

// limitParent sets 2/0's limit.
func limitParent(max uint64) error {
	_, err := run("btrfs", "qgroup", "limit", strconv.FormatUint(max, 10), Parent, Agentbox)
	return err
}

var override struct {
	sync.Mutex
	path string
}

// overrideFile is the pool's quota_override, looked up once: a removal may need it a thousand times in a row.
func overrideFile() (string, error) {
	override.Lock()
	defer override.Unlock()
	if override.path == "" {
		d, err := qgroupsDir()
		if err != nil {
			return "", err
		}
		override.path = filepath.Join(filepath.Dir(d), "quota_override")
	}
	return override.path, nil
}

func rootID(p string) (string, error) {
	out, err := run("btrfs", "inspect-internal", "rootid", p)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(out))
	if _, err := strconv.ParseUint(id, 10, 64); err != nil {
		return "", fmt.Errorf("quota: rootid %s: %q", p, id)
	}
	return "0/" + id, nil
}

// fsSpace is the file system's size and the bytes free to an unprivileged writer.
func fsSpace(p string) (size, free uint64, err error) {
	var s syscall.Statfs_t
	if err := syscall.Statfs(p, &s); err != nil {
		return 0, 0, err
	}
	return uint64(s.Blocks) * uint64(s.Bsize), uint64(s.Bavail) * uint64(s.Bsize), nil
}

func fsSize(p string) (uint64, error) {
	size, _, err := fsSpace(p)
	return size, err
}

// Ensure brings quotas to the §4.1 state, idempotently: agentbox-reconcile runs it on every boot, so a hand edit or
// a lost limit comes back at the next one. Once accounts.Reconcile has put the agents' subvolumes back in their qgroups
// too, Refresh sets 2/0's limit and Verify checks the result.
func Ensure() error {
	for _, p := range Fillable {
		if err := ensureSubvol(p); err != nil {
			return err
		}
	}
	mode, err := quotaMode()
	if err != nil {
		return err
	}
	switch mode {
	case "":
		// full mode (no -s): simple quotas let an unprivileged BTRFS_SUBVOL_QGROUP_INHERIT with an empty list skip
		// auto-inherit, and they don't count shared extents
		if _, err := run("btrfs", "quota", "enable", Agentbox); err != nil {
			return err
		}
	case "qgroup":
	default:
		return fmt.Errorf("quota: btrfs quotas are in %q mode; agentbox needs full (qgroup) mode", mode)
	}
	if _, err := run("btrfs", "quota", "rescan", "-W", Agentbox); err != nil {
		return err
	}
	qs, err := Show()
	if err != nil {
		return err
	}
	if _, ok := qs[Parent]; !ok {
		if _, err := run("btrfs", "qgroup", "create", Parent, Agentbox); err != nil {
			return err
		}
	}
	size, err := fsSize(Agentbox)
	if err != nil {
		return err
	}
	if size <= Reserve(size) {
		return fmt.Errorf("quota: a %d-byte file system leaves nothing above the %d-byte reserve", size, Reserve(size))
	}
	for _, p := range Members {
		id, err := rootID(p)
		if err != nil {
			return err
		}
		if !qs[id].hasParent(Parent) {
			if err := assign(id, Parent); err != nil {
				return err
			}
		}
	}
	cas, err := rootID(gens.CASDir)
	if err != nil {
		return err
	}
	if qs[cas].MaxExcl != CASMax(size) {
		if _, err := run("btrfs", "qgroup", "limit", "-e", strconv.FormatUint(CASMax(size), 10), cas, Agentbox); err != nil {
			return err
		}
	}
	for _, o := range owned {
		if err := ensureSubvol(o.dir); err != nil { // rootid names the subvolume of any path: never limit @gen-N
			return err
		}
		id, err := rootID(o.dir)
		if err != nil {
			return err
		}
		if qs[id].MaxExcl != o.max {
			if _, err := run("btrfs", "qgroup", "limit", "-e", strconv.FormatUint(o.max, 10), id, Agentbox); err != nil {
				return err
			}
		}
		if qs[id].hasParent(Parent) { // state/ and memory/, on a box from before #950: never without a limit
			if _, err := run("btrfs", "qgroup", "remove", "--no-rescan", id, Parent, Agentbox); err != nil {
				return err
			}
		}
	}
	// an assign or a remove can leave the numbers inconsistent; Refresh needs them right
	return Settle()
}

// assign puts qgroup child in parent with no rescan. An assign of a subvolume that shares extents outside parent (a
// snapshot, or any store once quotas come back) leaves qgroups inconsistent, and the rescan an assign schedules itself
// fails while another one runs, so the caller runs Settle once after its last assign.
func assign(child, parent string) error {
	_, err := run("btrfs", "qgroup", "assign", "--no-rescan", child, parent, Agentbox)
	return err
}

// Settle rescans once qgroups read inconsistent, and waits for it.
func Settle() error {
	bad, err := Inconsistent()
	if err != nil || !bad {
		return err
	}
	return Rescan()
}

// Refresh moves 2/0's limit to ParentLimit when it is less than slack/2 below Bound (usage outside 2/0 grew towards the
// reserve) or more than 2×slack below ParentLimit (that usage shrank). Run it only while qgroups are consistent: 2/0's
// referenced count is wrong otherwise. agentbox-reconcile runs it at boot and rootd on its qgroup timer.
func Refresh() error {
	size, free, err := fsSpace(Agentbox)
	if err != nil {
		return err
	}
	qs, err := Show()
	if err != nil {
		return err
	}
	q, ok := qs[Parent]
	if !ok {
		return fmt.Errorf("quota: no qgroup %s", Parent)
	}
	if want := ParentLimit(size, free, q.Rfer); !keep(q.MaxRfer, want, Bound(size, free, q.Rfer)) {
		return limitParent(want)
	}
	return nil
}

// ParentUse is 2/0's referenced bytes and its limit (0: none), for the shared stores' alert (§11). Like Refresh, it
// counts right only while qgroups are consistent.
func ParentUse() (rfer, limit uint64, err error) {
	qs, err := Show()
	if err != nil {
		return 0, 0, err
	}
	q, ok := qs[Parent]
	if !ok {
		return 0, 0, fmt.Errorf("quota: no qgroup %s", Parent)
	}
	return q.Rfer, q.MaxRfer, nil
}

// keep says a 2/0 limit cur still holds: set, at least slack/2 below bound (or the 1-byte floor once bound is gone), and
// within 2×slack of want, so a limit isn't rewritten for every byte written outside 2/0.
func keep(cur, want, bound uint64) bool {
	return cur != 0 && (cur+slack/2 <= bound || cur == 1) && cur+2*slack >= want
}

// Verify checks the §4.1 state without changing anything.
func Verify() error {
	size, err := fsSize(Agentbox)
	if err != nil {
		return err
	}
	mode, err := quotaMode()
	if err != nil {
		return err
	}
	if mode != "qgroup" {
		return fmt.Errorf("quota: mode %q, want qgroup", mode)
	}
	qs, err := Show()
	if err != nil {
		return err
	}
	_, free, err := fsSpace(Agentbox)
	if err != nil {
		return err
	}
	// a limit that drifted (usage outside 2/0 changed since Refresh) is still fine while it leaves the reserve
	if q := qs[Parent]; q.MaxRfer == 0 || (q.MaxRfer > Bound(size, free, q.Rfer) && q.MaxRfer != 1) {
		return fmt.Errorf("quota: %s max referenced %d, but %d free and %d referenced leave the %d-byte reserve only below %d",
			Parent, q.MaxRfer, free, q.Rfer, Reserve(size), Bound(size, free, q.Rfer))
	}
	for _, p := range Members {
		id, err := rootID(p)
		if err != nil {
			return err
		}
		if !qs[id].hasParent(Parent) {
			return fmt.Errorf("quota: %s (%s) is not under %s", p, id, Parent)
		}
	}
	// every subvolume below data/ counts in 2/0, through its 1/N or straight: one that doesn't escapes the reserve
	list, err := run("btrfs", "subvolume", "list", Data)
	if err != nil {
		return err
	}
	svs, err := parseList(string(list))
	if err != nil {
		return err
	}
	data, err := rootID(Data)
	if err != nil {
		return err
	}
	if out := outside(svs, qs, strings.TrimPrefix(data, "0/")); len(out) > 0 {
		return fmt.Errorf("quota: subvolume %s (0/%s) below %s is not under %s, so it escapes the reserve: delete it, or assign it to %s",
			out[0].path, out[0].id, Data, Parent, Parent)
	}
	for _, p := range []string{Agentbox, "/"} {
		id, err := rootID(p)
		if err != nil {
			return err
		}
		if qs[id].hasParent(Parent) {
			return fmt.Errorf("quota: %s (%s) is under %s and would lose the reserve", p, id, Parent)
		}
	}
	cas, err := rootID(gens.CASDir)
	if err != nil {
		return err
	}
	if qs[cas].MaxExcl != CASMax(size) {
		return fmt.Errorf("quota: cas %s max exclusive %d, want %d", cas, qs[cas].MaxExcl, CASMax(size))
	}
	return checkOwned(qs, rootID)
}

// CheckOwned is the part of Verify that holds at any time, for `agentbox quota check`: what Verify checks below data/
// fails for a moment during an agent add or an app deploy.
func CheckOwned() error {
	qs, err := Show()
	if err != nil {
		return err
	}
	return checkOwned(qs, rootID)
}

func checkOwned(qs map[string]Qgroup, rootID func(string) (string, error)) error {
	for _, o := range owned {
		id, err := rootID(o.dir)
		if err != nil {
			return err
		}
		if under(qs, id, Parent) {
			return fmt.Errorf("quota: %s (%s) is under %s, so agents that fill %s stop its service", o.dir, id, Parent, Parent)
		}
		if qs[id].MaxExcl != o.max {
			return fmt.Errorf("quota: %s %s max exclusive %d, want %d", o.dir, id, qs[id].MaxExcl, o.max)
		}
	}
	return nil
}

// Fits is an error if a store with a limit of its own holds too much for it once no snapshot shares its data. The limit
// counts what the store holds alone, and an update's trial keeps a copy of each until its commit (#1167).
func Fits() error {
	qs, err := Show()
	if err != nil {
		return err
	}
	return fits(qs, rootID)
}

func fits(qs map[string]Qgroup, rootID func(string) (string, error)) error {
	for _, o := range owned {
		id, err := rootID(o.dir)
		if err != nil {
			return err
		}
		if n := qs[id].Rfer; n >= o.max {
			return fmt.Errorf("quota: %s holds %d bytes with what a snapshot shares, and its limit is %d", o.dir, n, o.max)
		}
	}
	return nil
}

// Qgroup is one row of `btrfs qgroup show`. A zero limit means none.
type Qgroup struct {
	Rfer, Excl, MaxRfer, MaxExcl uint64
	Parents                      []string
}

func (q Qgroup) hasParent(p string) bool {
	for _, v := range q.Parents {
		if v == p {
			return true
		}
	}
	return false
}

// under reports whether qgroup id has p among its ancestors.
func under(qs map[string]Qgroup, id, p string) bool {
	seen := map[string]bool{id: true}
	for todo := []string{id}; len(todo) > 0; todo = todo[1:] {
		for _, v := range qs[todo[0]].Parents {
			if v == p {
				return true
			}
			if !seen[v] {
				seen[v] = true
				todo = append(todo, v)
			}
		}
	}
	return false
}

// subvol is one line of `btrfs subvolume list`, which lists every subvolume of the file system: its id, the id of the
// subvolume that holds it (top level) and its path.
type subvol struct{ id, parent, path string }

// parseList reads `btrfs subvolume list` lines: "ID 267 gen 161 top level 261 path @var_lib_agentbox/cas".
func parseList(s string) ([]subvol, error) {
	var svs []subvol
	for _, l := range strings.Split(s, "\n") {
		if l == "" {
			continue
		}
		head, path, _ := strings.Cut(l, " path ")
		f := strings.Fields(head)
		sv := subvol{path: path}
		for i := 0; i+1 < len(f); i++ {
			switch {
			case f[i] == "ID":
				sv.id = f[i+1]
			case f[i] == "level" && i > 0 && f[i-1] == "top":
				sv.parent = f[i+1]
			}
		}
		if _, err := strconv.ParseUint(sv.id, 10, 64); err != nil || sv.parent == "" || path == "" {
			return nil, fmt.Errorf("quota: subvolume list: %q", l)
		}
		svs = append(svs, sv)
	}
	return svs, nil
}

// outside lists the subvolumes of svs nested below subvolume root, at any depth, that 2/0 doesn't count.
func outside(svs []subvol, qs map[string]Qgroup, root string) []subvol {
	parent := map[string]string{}
	for _, sv := range svs {
		parent[sv.id] = sv.parent
	}
	var out []subvol
	for _, sv := range svs {
		for p, n := sv.parent, 0; p != "" && n <= len(svs); p, n = parent[p], n+1 {
			if p == root {
				if !under(qs, "0/"+sv.id, Parent) {
					out = append(out, sv)
				}
				break
			}
		}
	}
	return out
}

// Show returns every qgroup with its limits and parents.
func Show() (map[string]Qgroup, error) {
	out, err := run("btrfs", "--format=json", "qgroup", "show", "-p", "-r", "-e", Agentbox)
	if err != nil {
		return nil, err
	}
	return parseShow(out)
}

func parseShow(b []byte) (map[string]Qgroup, error) {
	var doc struct {
		Rows []struct {
			ID      string          `json:"qgroupid"`
			Rfer    json.RawMessage `json:"referenced"`
			MaxRfer json.RawMessage `json:"max_referenced"`
			Excl    json.RawMessage `json:"exclusive"`
			MaxExcl json.RawMessage `json:"max_exclusive"`
			Parents []string        `json:"parents"`
		} `json:"qgroup-show"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, fmt.Errorf("quota: qgroup show: %v", err)
	}
	lim := func(r json.RawMessage) (uint64, error) {
		if string(r) == `"none"` {
			return 0, nil
		}
		return strconv.ParseUint(strings.Trim(string(r), `"`), 10, 64)
	}
	qs := map[string]Qgroup{}
	for _, r := range doc.Rows {
		var q Qgroup
		var err error
		if q.Rfer, err = strconv.ParseUint(strings.Trim(string(r.Rfer), `"`), 10, 64); err != nil {
			return nil, fmt.Errorf("quota: %s referenced %s", r.ID, r.Rfer)
		}
		if q.Excl, err = strconv.ParseUint(strings.Trim(string(r.Excl), `"`), 10, 64); err != nil {
			return nil, fmt.Errorf("quota: %s exclusive %s", r.ID, r.Excl)
		}
		if q.MaxRfer, err = lim(r.MaxRfer); err != nil {
			return nil, fmt.Errorf("quota: %s max_referenced %s", r.ID, r.MaxRfer)
		}
		if q.MaxExcl, err = lim(r.MaxExcl); err != nil {
			return nil, fmt.Errorf("quota: %s max_exclusive %s", r.ID, r.MaxExcl)
		}
		q.Parents = r.Parents
		qs[r.ID] = q
	}
	if len(qs) == 0 {
		return nil, fmt.Errorf("quota: qgroup show listed no qgroups")
	}
	return qs, nil
}

// quotaMode is "" with quotas off, else the first word of `btrfs quota status`'s Mode (qgroup or squota).
func quotaMode() (string, error) {
	out, err := run("btrfs", "quota", "status", Agentbox)
	if err != nil {
		return "", err
	}
	return parseMode(string(out))
}

func parseMode(s string) (string, error) {
	on, mode := "", ""
	for _, l := range strings.Split(s, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "Enabled":
			on = strings.TrimSpace(v)
		case "Mode":
			if f := strings.Fields(v); len(f) > 0 {
				mode = f[0]
			}
		}
	}
	switch {
	case on == "no":
		return "", nil
	case on == "yes" && mode != "":
		return mode, nil
	}
	return "", fmt.Errorf("quota: unexpected quota status %q", s)
}

// Run runs a btrfs (or other) command with LC_ALL=C and returns its stdout; the error carries its stderr.
func Run(name string, args ...string) ([]byte, error) { return run(name, args...) }

// EnsureSubvol creates p as a subvolume of agent n, or checks that p is a subvolume. A new one is in 1/N, which has to exist, from the start:
// one below data/ that 2/0 doesn't count would keep the box from starting (Verify), should the power go before an assign is on the disk.
func EnsureSubvol(p string, n int) error { return ensureSubvol(p, "-i", AgentQgroup(n)) }

// AgentMax is an agent's default 1/N exclusive limit, when agent.add gives no diskBytes: a quarter of the pool. 2/0
// still caps all agents together. budget.set doesn't move it: the limits budget.set applies are cache.agent_max_bytes
// on each agent's data/cache/<name> and cas.max_bytes on cas/ (LimitCAS).
func AgentMax(size uint64) uint64 { return size / 4 }

// AgentQgroup is agent N's level-1 qgroup.
func AgentQgroup(n int) string { return "1/" + strconv.Itoa(n) }

// AgentRoom is how many bytes agent n's stores can still take: what its 1/N has left, or 2/0 if that is less (#758).
func AgentRoom(n int) (uint64, error) {
	qs, err := Show()
	if err != nil {
		return 0, err
	}
	return agentRoom(qs, n)
}

func agentRoom(qs map[string]Qgroup, n int) (uint64, error) {
	q, p := qs[AgentQgroup(n)], qs[Parent]
	if q.MaxExcl == 0 {
		return 0, fmt.Errorf("quota: %s has no limit", AgentQgroup(n))
	}
	room := q.MaxExcl - min(q.MaxExcl, q.Excl)
	if p.MaxRfer > 0 {
		room = min(room, p.MaxRfer-min(p.MaxRfer, p.Rfer))
	}
	return room, nil
}

// EnsureAgent puts agent n's subvolumes in its own qgroup 1/N under 2/0 (§4.1), idempotently. limit 0 keeps the
// limit 1/N already has, or sets AgentMax on a new one. Call it before the subvolumes hold data, or run Settle after:
// an assign of a subvolume that holds shared extents leaves qgroups inconsistent.
func EnsureAgent(n int, limit uint64, subvols ...string) error {
	q := AgentQgroup(n)
	qs, err := Show()
	if err != nil {
		return err
	}
	if _, ok := qs[q]; !ok {
		if _, err := run("btrfs", "qgroup", "create", q, Agentbox); err != nil {
			return err
		}
	}
	if !qs[q].hasParent(Parent) {
		if err := assign(q, Parent); err != nil {
			return err
		}
	}
	for _, p := range subvols {
		id, err := rootID(p)
		if err != nil {
			return err
		}
		if !qs[id].hasParent(q) {
			if err := assign(id, q); err != nil {
				return err
			}
		}
	}
	if limit == 0 {
		if limit = qs[q].MaxExcl; limit == 0 {
			size, err := fsSize(Agentbox)
			if err != nil {
				return err
			}
			limit = AgentMax(size)
		}
	}
	if qs[q].MaxExcl != limit {
		if _, err := run("btrfs", "qgroup", "limit", "-e", strconv.FormatUint(limit, 10), q, Agentbox); err != nil {
			return err
		}
	}
	return nil
}

// EnsureParent puts each subvolume of subvols that 2/0 doesn't count straight under it, with no rescan (Settle): an
// archived agent's, whose 1/N went with quotas (#209).
func EnsureParent(subvols ...string) error {
	if len(subvols) == 0 {
		return nil
	}
	qs, err := Show()
	if err != nil {
		return err
	}
	for _, p := range subvols {
		id, err := rootID(p)
		if err != nil {
			return err
		}
		if !under(qs, id, Parent) {
			if err := assign(id, Parent); err != nil {
				return err
			}
		}
	}
	return nil
}

// LimitSubvol sets subvolume p's own exclusive limit, on its level-0 qgroup, unless it already has max (§4.1: an
// agent's data/cache/<name> has one besides its 1/N's).
func LimitSubvol(p string, max uint64) error {
	id, err := rootID(p)
	if err != nil {
		return err
	}
	qs, err := Show()
	if err != nil {
		return err
	}
	if qs[id].MaxExcl == max {
		return nil
	}
	_, err = run("btrfs", "qgroup", "limit", "-e", strconv.FormatUint(max, 10), id, Agentbox)
	return err
}

// Held is what each of the subvolumes paths holds: Rfer is all of it, and Excl what no other subvolume holds. One that is gone holds
// nothing.
func Held(paths ...string) ([]Qgroup, error) {
	if _, err := run("btrfs", "filesystem", "sync", Agentbox); err != nil { // else the counts can be 30 s old
		return nil, err
	}
	qs, err := Show()
	if err != nil {
		return nil, err
	}
	held := make([]Qgroup, len(paths))
	for i, p := range paths {
		id, err := rootID(p)
		if _, gone := os.Lstat(p); errors.Is(gone, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		held[i] = qs[id]
	}
	return held, nil
}

// Owner is the agent N whose qgroup 1/N holds subvolume p, or 0 if no 1/N does.
func Owner(p string) (int, error) {
	id, err := rootID(p)
	if err != nil {
		return 0, err
	}
	qs, err := Show()
	if err != nil {
		return 0, err
	}
	for _, par := range qs[id].Parents {
		if n, ok := strings.CutPrefix(par, "1/"); ok {
			return strconv.Atoi(n)
		}
	}
	return 0, nil
}

// Inconsistent reads the file system's qgroups/inconsistent flag (#79). Full mode marks qgroups inconsistent when it
// skips the accounting of a large dropped subtree (qgroup_drop_subtree_thres), and from then on 2/0 limits nothing
// until a rescan. Simple quotas never get there, but they don't count shared extents (Ensure).
func Inconsistent() (bool, error) {
	dir, err := qgroupsDir()
	if err != nil {
		return false, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "inconsistent"))
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(string(b)) {
	case "0":
		return false, nil
	case "1":
		return true, nil
	}
	return false, fmt.Errorf("quota: qgroups/inconsistent reads %q", b)
}

// Dropped waits until Linux has dropped the deleted subvolumes ids (`btrfs subvolume sync`) and then removed their
// level-0 qgroups. That removal is the drop's last step, and full mode marks qgroups inconsistent there when the
// qgroup still counts bytes, as a generation's does after a prune (#209). The sync returns once the subvolume's root
// item is gone, which can be before it, so only then does the flag say what the drop did.
func Dropped(ids ...string) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := run("btrfs", append([]string{"subvolume", "sync", Agentbox}, ids...)...); err != nil {
		return err
	}
	dir, err := qgroupsDir()
	if err != nil {
		return err
	}
	return qgroupsGone(dir, ids, time.Minute)
}

// qgroupsGone waits up to wait for /sys/fs/btrfs/<fsid>/qgroups/0_<id> to go for each id. With quotas off there is
// no such dir at all.
func qgroupsGone(dir string, ids []string, wait time.Duration) error {
	end := time.Now().Add(wait)
	for _, id := range ids {
		for {
			_, err := os.Stat(filepath.Join(dir, "0_"+id))
			if errors.Is(err, fs.ErrNotExist) {
				break
			}
			if err != nil {
				return err
			}
			if time.Now().After(end) {
				return fmt.Errorf("quota: qgroup 0/%s is still there %v after its subvolume was dropped", id, wait)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	return nil
}

// qgroupsDir is the pool's /sys/fs/btrfs/<fsid>/qgroups.
func qgroupsDir() (string, error) {
	out, err := run("btrfs", "filesystem", "show", Agentbox)
	if err != nil {
		return "", err
	}
	uuid, err := parseUUID(string(out))
	if err != nil {
		return "", err
	}
	return "/sys/fs/btrfs/" + uuid + "/qgroups", nil
}

// parseUUID takes the fsid from `btrfs filesystem show`'s first line, the name of its /sys/fs/btrfs dir.
func parseUUID(s string) (string, error) {
	if _, rest, ok := strings.Cut(s, " uuid: "); ok {
		if f := strings.Fields(rest); len(f) > 0 && len(f[0]) == 36 && strings.Count(f[0], "-") == 4 {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("quota: no uuid in btrfs filesystem show: %q", s)
}

// Rescan starts a qgroup rescan and waits for it (-w; -W only waits for one that already runs). If one already runs,
// it waits for that one instead. Linux 7.0 can end a rescan with qgroup accounting off and the flag at 0 (Counting,
// #516), so Rescan first lets every deleted subvolume finish dropping (`btrfs subvolume sync`) and destroys the
// stale qgroups those drops leave (destroyStale), and a rescan that leaves the flag at 0 must then pass Counting, or
// it runs again, rescanTries times at most.
func Rescan() error { return rescanCounted(rescanOnce, Inconsistent, Counting) }

func rescanOnce() error {
	if err := syncDrops("btrfs", "subvolume", "sync", Agentbox); err != nil {
		return err
	}
	if err := destroyStale(); err != nil {
		return err
	}
	_, err := run("btrfs", "quota", "rescan", "-w", Agentbox)
	if err != nil && strings.Contains(err.Error(), "in progress") {
		_, err = run("btrfs", "quota", "rescan", "-W", Agentbox)
	}
	return err
}

// dropWait bounds Rescan's wait for the deleted subvolumes' drops. Linux drops a deleted subvolume only once no process
// holds it open, and the fence stays up while Rescan waits (#516). A var for tests.
var dropWait = time.Minute

// Freed waits until Linux has dropped the subvolumes that are deleted, for dropWait at most: until then a qgroup counts what they had. Linux
// begins a drop up to 30 s after the delete, unless a sync wakes it, and the count moves with the next commit.
func Freed() error {
	sync := func() error { _, err := run("btrfs", "filesystem", "sync", Agentbox); return err }
	if err := sync(); err != nil {
		return err
	}
	if err := syncDrops("btrfs", "subvolume", "sync", Agentbox); err != nil {
		return err
	}
	return sync()
}

// syncDrops runs argv, `btrfs subvolume sync`, for dropWait at most. Past it the rescan runs anyway: a stale qgroup
// that a later drop leaves stops accounting again, which the probe after the rescan or the next check finds.
func syncDrops(argv ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), dropWait)
	defer cancel()
	_, err := runIn(ctx, argv[0], argv[1:]...)
	if ctx.Err() != nil {
		log.Printf("quota: %s still waits after %v: a deleted subvolume still drops, or a process holds it open; rootd goes on without it", strings.Join(argv, " "), dropWait)
		return nil
	}
	return err
}

// rescanTries bounds Rescan's rescans while a probe write goes uncounted: each rescan turns accounting back on as it
// starts, so only a mark during each one keeps it off, such as one from a stale qgroup a drop left meanwhile.
const rescanTries = 3

// ErrAccountingOff is Rescan's error when, after rescanTries rescans that left the flag at 0, the kernel still
// counted no probe write (#516).
var ErrAccountingOff = errors.New("quota: qgroup accounting is off after 3 rescans: the kernel counted no probe write")

// rescanCounted is Rescan's loop, its steps passed in for tests. A flag that is still set, or can't be read, after a
// rescan is the caller's to see: a probe then shows nothing.
func rescanCounted(rescan func() error, inconsistent, counting func() (bool, error)) error {
	for try := 1; ; try++ {
		if err := rescan(); err != nil {
			return err
		}
		if bad, err := inconsistent(); err != nil || bad {
			return nil
		}
		ok, err := counting()
		if err != nil || ok {
			return err
		}
		if try == rescanTries {
			return ErrAccountingOff
		}
	}
}

// destroyStale destroys each level-0 qgroup that Linux keeps in memory with no item on disk. Linux 7.0 leaves one
// when it removes a dropped subvolume's qgroup from a parent and that needs a rescan: the qgroup still counts bytes,
// as a snapshot's does when its drop skipped the accounting at drop_subtree_threshold, which large workspaces reach
// (Linux 7.4 fixes it: dd906477cc2c, `btrfs: qgroup: do not treat "ret > 0" as error when deleting a qgroup`; the
// sweep then finds none). Each later rescan fails to write that qgroup's item, which stops all accounting, and
// clears the flag all the same (#516). The kernel's destroy removes it, but says the item it didn't find is an
// error, so the qgroup's sysfs dir says whether it went. The kernel refuses a level-0 qgroup whose subvolume still
// exists.
func destroyStale() error {
	dir, err := qgroupsDir()
	if err != nil {
		return err
	}
	ents, err := os.ReadDir(dir) // before Show: a qgroup Linux makes meanwhile is on disk before it is in memory
	if err != nil {
		return err
	}
	qs, err := Show()
	if err != nil {
		return err
	}
	for _, id := range stale(ents, qs) {
		_, derr := run("btrfs", "qgroup", "destroy", id, Agentbox)
		if _, err := os.Stat(filepath.Join(dir, strings.Replace(id, "/", "_", 1))); err == nil {
			return fmt.Errorf("quota: qgroup %s is in memory with no item on disk, and its destroy failed: %v", id, derr)
		}
		log.Printf("quota: destroyed qgroup %s, which Linux kept in memory with no item on disk (#516)", id)
	}
	return nil
}

// stale is each level-0 qgroup of the sysfs qgroups dir's entries ents that qs, the qgroups on disk, lacks.
func stale(ents []fs.DirEntry, qs map[string]Qgroup) []string {
	var out []string
	for _, e := range ents {
		if n, ok := strings.CutPrefix(e.Name(), "0_"); ok && e.IsDir() {
			if _, on := qs["0/"+n]; !on {
				out = append(out, "0/"+n)
			}
		}
	}
	return out
}

// probePath is the file Counting writes: control state in @var_lib_agentbox, outside 2/0, so a full 2/0 can't refuse
// it. probeBytes are random, so compression can't shrink them away.
const (
	probePath  = Agentbox + "/control/qgroup-probe"
	probeBytes = 1 << 20
)

// Counting reports whether full mode's accounting runs. Linux 7.0 can leave it off with qgroups/inconsistent at 0:
// marking qgroups inconsistent also stops all accounting until the next rescan starts, and a mark that comes in a
// rescan's last commit, as a stale qgroup's does (destroyStale), is undone at the rescan's end for the flag alone
// (#516). Nothing written then counts, so no limit holds, until a rescan that ends clean. Counting writes probeBytes
// to probePath and commits: running accounting moves the referenced count of that file's subvolume, and accounting
// that is off leaves it exactly as it was.
func Counting() (bool, error) {
	dir, err := qgroupsDir()
	if err != nil {
		return false, err
	}
	id, err := rootID(filepath.Dir(probePath))
	if err != nil {
		return false, err
	}
	commit := func() error { _, err := run("btrfs", "filesystem", "sync", Agentbox); return err }
	return counting(dir, id, probePath, commit)
}

// counting is Counting's probe of qgroup id ("0/<subvolume id>", as rootID gives it) in the sysfs qgroups dir dir,
// with commit a transaction commit. The probe goes before and after it, each removal committed, so the commit it
// checks frees no bytes of an earlier probe file that would hide the new ones.
func counting(dir, id, probe string, commit func() error) (bool, error) {
	ref := filepath.Join(dir, strings.Replace(id, "/", "_", 1), "referenced")
	if err := os.Remove(probe); err == nil { // a probe file a rootd that stopped mid-probe left
		if err := commit(); err != nil {
			return false, err
		}
	}
	before, err := readCount(ref)
	if err != nil {
		return false, err
	}
	b := make([]byte, probeBytes)
	rand.Read(b)
	if err := os.WriteFile(probe, b, 0o600); err != nil {
		os.Remove(probe)
		return false, err
	}
	defer func() {
		if os.Remove(probe) == nil {
			commit()
		}
	}()
	if err := commit(); err != nil {
		return false, err
	}
	after, err := readCount(ref)
	if err != nil {
		return false, err
	}
	return after != before, nil
}

func readCount(p string) (uint64, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	return strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
}

// Nested lists the subvolumes below subvolume p (`btrfs subvolume list -o`): §4.1 refuses NESTED_SUBVOLUME on any.
func Nested(p string) ([]string, error) {
	out, err := run("btrfs", "subvolume", "list", "-o", p)
	if err != nil {
		return nil, err
	}
	return parseNested(string(out)), nil
}

func parseNested(s string) []string {
	var paths []string
	for _, l := range strings.Split(s, "\n") {
		if _, p, ok := strings.Cut(l, " path "); ok {
			paths = append(paths, p)
		}
	}
	return paths
}
