package gens

import (
	"bytes"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// Paths on the box (ARCHITECTURE.md §3.1, §12). Vars, so the tests can move them off the box.
var (
	GensDir   = "/bootpart/agentbox/gens"
	Committed = "/bootpart/agentbox/committed"
	GrubDir   = "/bootpart/grub"
	// StateDir holds the trial's own records, which the units write under Lock (§3.3): pending.json is the armed trial,
	// failed/ the trials that another generation booted instead, result/ how each build ended. rootd.db's os_lock says
	// which row, if any, holds the OS (#29).
	StateDir   = "/var/lib/agentbox/os"
	CASDir     = "/var/lib/agentbox/cas"
	procDir    = "/proc"
	dpkgStatus = "/var/lib/dpkg/status"
)

// The build's fixed user-namespace range: outside nspawn's automatic pool and every agent or app sub-id block (§2, §4.1).
const nspawnUsers = "--private-users=2130706432:65536" // 0x7F000000

// logf prints a progress line; hack/apply-gate.sh power-cuts the VM on them.
func logf(format string, a ...any) { fmt.Fprintf(os.Stderr, "os: "+format+"\n", a...) }

// noImageLock turns off systemd-nspawn's image lock, a .#@gen-M.lck next to the image on the btrfs top level, which
// holds only @* (§15): a power cut during or just after a build leaves it there. Lock serializes os commands instead.
const noImageLock = "SYSTEMD_NSPAWN_LOCK=0"

func run(name string, args ...string) ([]byte, error) {
	var stderr bytes.Buffer
	c := exec.Command(name, args...)
	c.Env = append(os.Environ(), "LC_ALL=C", noImageLock)
	c.Stderr = &stderr
	out, err := c.Output()
	if err != nil {
		return out, fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return out, nil
}

// stopEvery is how often stream asks its stop.
const stopEvery = 100 * time.Millisecond

// stream runs a command with its output on stderr (apt and dpkg progress), and ends it at stop's first error, once
// more asked when the command ends: a nil stop never ends it. SIGTERM has systemd-nspawn kill its container and wait for
// it. A killed nspawn leaves the container running, in a scope of its own that the unit's end does not reach.
func stream(stop func() error, name string, args ...string) error {
	c := exec.Command(name, args...)
	c.Env = append(os.Environ(), "LC_ALL=C", "DEBIAN_FRONTEND=noninteractive", noImageLock)
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	if stop == nil {
		stop = func() error { return nil }
	}
	if err := c.Start(); err != nil {
		return fmt.Errorf("%s: %v", name, err)
	}
	done := make(chan error, 1)
	go func() { done <- c.Wait() }()
	t := time.NewTicker(stopEvery)
	defer t.Stop()
	for {
		select {
		case err := <-done:
			if serr := stop(); serr != nil {
				return serr
			}
			if err != nil {
				return fmt.Errorf("%s: %v", name, err)
			}
			return nil
		case <-t.C:
			if err := stop(); err != nil {
				c.Process.Signal(syscall.SIGTERM)
				<-done
				return err
			}
		}
	}
}

func readTrim(p string) (string, error) {
	b, err := os.ReadFile(p)
	return strings.TrimSpace(string(b)), err
}

// WriteAtomic replaces p so that a power cut leaves the old or the new content: temp file, fsync, rename, fsync dir.
func WriteAtomic(p string, b []byte, mode os.FileMode) error {
	f, err := os.CreateTemp(filepath.Dir(p), "."+filepath.Base(p)+".new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Chmod(mode)
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(f.Name(), p)
	}
	if err != nil {
		os.Remove(f.Name())
		return err
	}
	return SyncDir(filepath.Dir(p))
}

// WriteIfChanged writes p root-owned with mode, atomically, and reports whether the content changed.
func WriteIfChanged(p, content string, mode os.FileMode) (bool, error) {
	if b, err := os.ReadFile(p); err == nil && string(b) == content {
		if fi, err := os.Stat(p); err == nil && fi.Mode().Perm() == mode {
			return false, os.Lchown(p, 0, 0)
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return false, err
	}
	if err := WriteAtomic(p, []byte(content), mode); err != nil {
		return false, err
	}
	return true, os.Lchown(p, 0, 0)
}

// SyncDir fsyncs dir d, so the names created, renamed or removed in it survive a power cut.
func SyncDir(d string) error {
	f, err := os.Open(d)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// Booted returns the running generation and kernel.
func Booted() (gen, k string, err error) {
	cmdline, err := readTrim(filepath.Join(procDir, "cmdline"))
	if err != nil {
		return "", "", err
	}
	if gen, err = CmdlineGen(cmdline); err != nil {
		return "", "", err
	}
	k, err = readTrim(filepath.Join(procDir, "sys/kernel/osrelease"))
	return gen, k, err
}

// CommittedEntry reads /bootpart/agentbox/committed.
func CommittedEntry() (string, error) {
	id, err := readTrim(Committed)
	if err != nil {
		return "", err
	}
	if _, _, ok := ParseEntry(id); !ok {
		return "", fmt.Errorf("%s holds %q, not an agentbox entry id", Committed, id)
	}
	return id, nil
}

// ReadGrubEnv reads /bootpart/grub/grubenv; a missing or empty one reads as empty (GRUB then boots the committed entry).
func ReadGrubEnv() (map[string]string, error) {
	b, err := os.ReadFile(filepath.Join(GrubDir, "grubenv"))
	if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	return GrubEnv(b), err
}

// SetGrubEnv sets one grubenv variable by atomic replacement (§3.3 step 8). grub-reboot and grub-set-default
// truncate grubenv in place, so a power cut could leave it empty. A file that grub-editenv can't list, which GRUB
// doesn't read either, gives way to a fresh block that names the committed entry again, with one ALERT (#742).
func SetGrubEnv(key, val string) error {
	env := filepath.Join(GrubDir, "grubenv")
	tmp := env + ".new"
	os.Remove(tmp) // a leftover from a cut
	b, err := os.ReadFile(env)
	there := err == nil
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if there {
		if err := os.WriteFile(tmp, b, 0o644); err != nil {
			return err
		}
	}
	set := func(kv string) error { _, err := run("grub-editenv", tmp, "set", kv); return err }
	err = set(key + "=" + val)
	reset := false
	if err != nil && there {
		if _, lerr := run("grub-editenv", tmp, "list"); lerr != nil {
			reset = true
			os.Remove(tmp) // set makes a new 1024-byte block when there is no file
			err = nil
			if c, cerr := CommittedEntry(); cerr == nil && key != "saved_entry" {
				err = set("saved_entry=" + c)
			}
			if err == nil {
				err = set(key + "=" + val)
			}
		}
	}
	if err != nil {
		return err
	}
	if err := replaceForGrub(tmp, env); err != nil {
		return err
	}
	out, err := run("grub-editenv", env, "list")
	if err != nil {
		return err
	}
	if !slices.Contains(strings.Split(string(out), "\n"), key+"="+val) {
		return fmt.Errorf("grubenv does not show %s=%s after the write", key, val)
	}
	if reset {
		alertRecord("grubenv_reset", nil, "grubenv, which GRUB reads at each boot, was damaged: a fresh one took its place, with the committed generation as the default")
	}
	return nil
}

// UpdateGrub regenerates grub.cfg so a power cut leaves the old or the new file, then checks it.
func UpdateGrub() error {
	cfg := filepath.Join(GrubDir, "grub.cfg")
	tmp := cfg + ".agentbox-new"
	if err := makeGrubCfg(tmp); err != nil {
		return err
	}
	return replaceForGrub(tmp, cfg)
}

// makeGrubCfg writes the grub.cfg that this generation's GRUB settings make to tmp, and checks it.
func makeGrubCfg(tmp string) error {
	os.Remove(tmp)
	_, err := run("grub-mkconfig", "-o", tmp)
	if err == nil {
		_, err = run("grub-script-check", tmp)
	}
	if err != nil {
		os.Remove(tmp)
	}
	return err
}

// replaceForGrub renames tmp over dst so that GRUB, too, finds the old or the new file after a power cut at any point.
// GRUB reads ext4 without replaying the journal: it sees each metadata block as it last reached its home location, so
// fsync and rename alone can show it the new directory entry with the new inode not home yet, or the old entry with
// its inode already freed. The first checkpoint puts the new inode home before any entry names it; the hard link keeps
// the old inode and its blocks allocated until the second checkpoint has put the rename home.
func replaceForGrub(tmp, dst string) error {
	f, err := os.Open(tmp)
	if err != nil {
		return err
	}
	err = f.Sync()
	f.Close()
	if err != nil {
		return err
	}
	dir, old := filepath.Dir(dst), dst+".agentbox-old"
	if err := checkpoint(dir); err != nil {
		return err
	}
	// a link left by a cut: the checkpoint made the rename it guarded final at home
	if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Link(dst, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		return err
	}
	if err := SyncDir(dir); err != nil {
		return err
	}
	if err := checkpoint(dir); err != nil {
		return err
	}
	if err := os.Remove(old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// checkpoint commits the journal of dir's ext4 file system, writes every transaction to its home location and flushes
// the disk (EXT4_IOC_CHECKPOINT, Linux 5.13). A variable so the tests, which run off ext4, can stand in for it.
var checkpoint = func(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	var flags uint32
	const ext4IocCheckpoint = 0x4004662b // _IOW('f', 43, __u32)
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), ext4IocCheckpoint, uintptr(unsafe.Pointer(&flags))); e != 0 {
		return fmt.Errorf("EXT4_IOC_CHECKPOINT %s: %v", dir, e)
	}
	return nil
}

// GrubHasEntry is the §3.3 step 5 check: an unknown id silently boots entry 0.
func GrubHasEntry(id string) error {
	b, err := os.ReadFile(filepath.Join(GrubDir, "grub.cfg"))
	if err != nil {
		return err
	}
	if !bytes.Contains(b, []byte("--id '"+id+"'")) {
		return fmt.Errorf("grub.cfg has no menu entry --id '%s'", id)
	}
	return nil
}

// Pending is the trial in flight: written before next_entry is set, removed at commit or when the box booted
// something else. BootID tells the boot that armed it from the trial boot. Op is the pending id of the row that holds
// rootd's os_lock, "" for one that an earlier release's root armed, and Replaces the generation that ran when it was armed
// (#29). NoReboot is root's os apply --no-reboot, which leaves the reboot to root (#740). Base is what the network gave
// that generation, and what health holds the trial to; with none recorded the trial never commits (#741). ServiceState
// says that the plan has one of Services, whose state a fallback restores (#573), and BootMarks what it changes of the
// boot loader (#742). Release is the agentbox release that the trial brings, "" if it brings none. A root's own script reads
// it and Entry before any program of a release runs (install/agentbox-release.sh, #1167).
type Pending struct {
	Gen          string `json:"gen"`
	Kernel       string `json:"kernel"`
	Entry        string `json:"entry"`
	Plan         string `json:"plan"`
	BootID       string `json:"bootId"`
	Op           string `json:"op,omitempty"`
	Replaces     string `json:"replaces,omitempty"`
	NoReboot     bool   `json:"noReboot,omitempty"`
	Base         *Net   `json:"base,omitempty"`
	ServiceState bool   `json:"serviceState,omitempty"`
	Release      string `json:"release,omitempty"`
	BootMarks
}

func ReadPending() (*Pending, error) {
	b, err := os.ReadFile(filepath.Join(StateDir, "pending.json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p Pending
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("pending.json: %v", err)
	}
	return &p, nil
}

// BootID is this boot's id.
func BootID() (string, error) { return readTrim(filepath.Join(procDir, "sys/kernel/random/boot_id")) }

// lockPath is the flock that Lock takes.
var lockPath = filepath.Join(StateDir, "lock")

// ErrLocked is Lock's error with wait=false while another os command holds the lock.
var ErrLocked = errors.New("busy: another agentbox os command is running")

// Lock serializes os commands on the box. With wait=false a held lock fails at once.
func Lock(wait bool) (func(), error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	if err := syscall.Flock(int(f.Fd()), how); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}

// Settle ends a trial that is over: once the box has rebooted since the build and booted any other generation,
// the trial failed (§3.3 step 6: mark it failed, alert, and grubenv names it nowhere). It returns the trial still
// pending.
func Settle() (*Pending, error) {
	p, err := ReadPending()
	if err != nil || p == nil {
		return p, err
	}
	over, booted, err := p.over()
	if err != nil {
		return nil, err
	}
	if !over {
		return p, nil
	}
	if err := endTrial(p, booted); err != nil {
		return nil, err
	}
	fmt.Fprintf(os.Stderr, "agentbox: ALERT: trial %s failed: the box booted %s instead; it stays uncommitted\n", p.Entry, booted)
	alertEnd(p.Release, "failed: the release from before runs again, with its data", "an os apply trial failed: the box booted another entry, and the trial stays uncommitted")
	if p.Release != "" {
		record("update_failed", map[string]any{"release": p.Release})
	}
	settled(p.Gen)
	return nil, nil
}

// over says whether trial p has ended, and which entry runs: the box has restarted since the build, and not into p.
func (p *Pending) over() (over bool, booted string, err error) {
	gen, k, err := Booted()
	id, ierr := BootID()
	booted = Entry(gen, k)
	return id != p.BootID && booted != p.Entry, booted, errors.Join(err, ierr)
}

// Mounts sets up the view an osbuild-apply@ unit works in. Callers run in a private mount namespace (CheckPrivate), so
// none of it shows on the host and it vanishes with the process. top gets the btrfs top level (subvolid=5). /bootpart is
// shared, so the booted /boot/grub and /boot/efi mounts also show inside gens/<booted>/: a non-recursive bind of
// /bootpart over itself hides them, so copies and deletes under gens/ never reach /bootpart/grub or the ESP.
func Mounts(top string) error {
	if err := topLevel(top); err != nil {
		return err
	}
	_, err := run("mount", "--bind", "/bootpart", "/bootpart")
	return err
}

// topLevel mounts the btrfs top level (subvolid=5) at top.
func topLevel(top string) error {
	src, err := run("findmnt", "-n", "-v", "-o", "SOURCE", "/")
	if err != nil {
		return err
	}
	_, err = run("mount", "-o", "subvolid=5", strings.TrimSpace(string(src)), top)
	return err
}

// Generations lists every generation number that has a subvolume or a boot dir.
func Generations(top string) ([]int, error) {
	var all []int
	for _, glob := range []string{filepath.Join(top, "@gen-*"), filepath.Join(GensDir, "gen-*")} {
		ms, err := filepath.Glob(glob)
		if err != nil {
			return nil, err
		}
		for _, m := range ms {
			if n, ok := GenNum(strings.TrimPrefix(filepath.Base(m), "@")); ok && !slices.Contains(all, n) {
				all = append(all, n)
			}
		}
	}
	slices.Sort(all)
	return all, nil
}

// Doomed are those of the generations all that the next prune deletes (§3.3 step 7), by the records on disk: retention keeps
// the others, and a rollback may go to them. It never names the booted generation, saved_entry's, committed's or a pending
// trial's.
func Doomed(all []int) ([]int, error) {
	booted, _, err := Booted()
	c, cerr := CommittedEntry()
	env, eerr := ReadGrubEnv()
	p, perr := ReadPending()
	prev, verr := previous()
	if err := errors.Join(err, cerr, eerr, perr, verr); err != nil {
		return nil, err
	}
	cg, _, _ := ParseEntry(c)
	sg, _, _ := ParseEntry(env["saved_entry"])
	last := append([]string{cg}, prev...)
	named := append(last, booted, sg)
	if p != nil {
		named = append(named, p.Gen)
	}
	var ns []int
	for _, g := range named {
		n, _ := GenNum(g) // 0, which no generation has, if none is named
		ns = append(ns, n)
	}
	return Prune(all, ns[:len(last)], ns), nil
}

// previous reads os/previous: the two generations that the box ran last before the committed one, the latest first. The
// first is the one that the committed one replaced. No file, or one name, is a box that committed fewer trials since (#743).
func previous() ([]string, error) {
	b, err := os.ReadFile(filepath.Join(StateDir, "previous"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	gs := strings.Fields(string(b))
	if len(gs) == 0 || slices.ContainsFunc(gs, func(g string) bool { _, ok := GenNum(g); return !ok }) {
		return nil, fmt.Errorf("os/previous names no generation: %q", b)
	}
	return gs, nil
}

// Target is the kernel that a rollback to gen boots, its newest, or why it can't go there (§3.3, #743): gen must be one of
// the generations all that retention keeps, but not the committed one, and have that kernel's initrd and boot entry.
func Target(gen string, all []int) (k, why string, err error) {
	doomed, err := Doomed(all)
	if err != nil {
		return "", "", err
	}
	c, err := CommittedEntry()
	if err != nil {
		return "", "", err
	}
	cfg, err := os.ReadFile(filepath.Join(GrubDir, "grub.cfg"))
	if err != nil {
		return "", "", err
	}
	names, err := dirNames(filepath.Join(GensDir, gen))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", "", err
	}
	n, _ := GenNum(gen)
	ks := append(Kernels(names), "")
	switch cg, _, _ := ParseEntry(c); {
	case gen == cg:
		why = "the committed generation"
	case !slices.Contains(all, n) || slices.Contains(doomed, n):
		why = "not kept"
	case ks[0] == "":
		why = "no kernel"
	case !slices.Contains(names, "initrd.img-"+ks[0]):
		why = "no initrd.img-" + ks[0]
	case !slices.Contains(MenuIDs(cfg), Entry(gen, ks[0])):
		why = "no menu entry " + Entry(gen, ks[0]) + " in grub.cfg"
	default:
		return ks[0], "", nil
	}
	return "", gen + ": " + why, nil
}

// AfterDelete runs once a prune or a failed build has deleted generation subvolumes, with their subvolume ids. Linux
// drops them in the background and may mark qgroups inconsistent at the end, so the osbuild-apply@ unit waits for that and
// has rootd check qgroups (#209). Nil, as in tests, runs nothing.
var AfterDelete func(ids []string) error

// Alert, if set, sends an ALERT on to the human with fixed text (ntfy). The ALERT line on stderr keeps the details. A key
// names a condition that each health run finds again: it alerts once per boot. Nil, as in tests, sends nothing.
var Alert func(key, title, msg string)

func alert(key, title, msg string) {
	if Alert != nil {
		Alert(key, title, msg)
	}
}

// alertEnd alerts how a change of the OS ended: an update of agentbox to release as update says, any other ("") as apply does.
func alertEnd(release, update, apply string) {
	if release != "" {
		alert("", "agentbox: update", "the update to agentbox "+release+" "+update)
		return
	}
	alert("", "agentbox: os apply", apply)
}

// Record, if set, has rootd append rec, an ALERT, to the audit log (§9). Nil, as in tests, records nothing.
var Record func(rec map[string]any)

// alertRecord is an ALERT that the audit log has too, by its reason and the keys that go with it (#742).
func alertRecord(reason string, keys map[string]any, msg string) {
	fmt.Fprintf(os.Stderr, "agentbox: ALERT: %s: %s\n", reason, msg)
	alert("", "agentbox: os apply", msg)
	record(reason, keys)
}

func record(reason string, keys map[string]any) {
	if Record != nil {
		rec := map[string]any{"type": "ALERT", "reason": reason}
		maps.Copy(rec, keys)
		Record(rec)
	}
}

// Settled, if set, is told the generation of each trial that ended, committed or failed, once pending.json is gone: a
// commit tells rootd, whose row waits for it (#29) and needn't for the prune. Nil, as in tests, tells nothing.
var Settled func(gen string)

func settled(gen string) {
	if Settled != nil {
		Settled(gen)
	}
}

// afterDelete hands the ids of the deleted subvolumes, skipping "" (none was there), to AfterDelete.
func afterDelete(ids ...string) error {
	ids = slices.DeleteFunc(ids, func(id string) bool { return id == "" })
	if len(ids) == 0 || AfterDelete == nil {
		return nil
	}
	return AfterDelete(ids)
}

// PruneGens applies retention (§3.3 step 7). It refuses, deleting nothing, if a kept generation's fstab still binds
// a doomed generation's boot dir. Deleted generations leave grub.cfg in the same step; if that update-grub fails or
// is cut, rootd's next look has FixGrub repair grub.cfg. The qgroup check after the deletes runs either way.
func PruneGens(top string) error {
	all, err := Generations(top)
	if err != nil {
		return err
	}
	drop, err := Doomed(all)
	if err != nil || len(drop) == 0 {
		return err
	}
	return dropGens(top, all, drop)
}

// dropGens deletes the generations drop of all, as PruneGens says.
func dropGens(top string, all, drop []int) error {
	ids, err := deleteGens(top, all, drop)
	return errors.Join(err, afterDelete(ids...))
}

// deleteGens is dropGens without the qgroup check, which the caller has afterDelete run with ids. Each generation goes that
// can. One that has no boot dir any more can't start: GRUB doesn't list it, and a rollback refuses it. So a subvolume that
// btrfs doesn't delete, as one in which somebody made another, is no error. It only takes space: it alerts once in a boot,
// and each later prune tries it again.
func deleteGens(top string, all, drop []int) (ids []string, err error) {
	if err := stillBound(top, all, drop); err != nil {
		return nil, err
	}
	for _, d := range drop {
		g := Gen(d)
		logf("prune %s", g)
		id, derr := discard(top, g)
		if derr == nil {
			ids = append(ids, id)
			continue
		}
		if _, serr := os.Lstat(filepath.Join(GensDir, g)); !errors.Is(serr, fs.ErrNotExist) {
			err = errors.Join(err, derr)
			continue
		}
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: %s can't start any more, but it could not be deleted: %v\n", g, derr)
		alert("left-"+g, "agentbox: os apply", g+", an older system, could not be deleted. It can't start any more, and only takes space. Each later OS change tries again")
	}
	return ids, errors.Join(err, UpdateGrub())
}

// stillBound is the retention guard: an error if the fstab of a generation in all but not in drop binds the boot dir
// of one in drop. top is the mounted btrfs top level.
func stillBound(top string, all, drop []int) error {
	for _, k := range all {
		if slices.Contains(drop, k) {
			continue
		}
		fstab, err := os.ReadFile(filepath.Join(top, "@"+Gen(k), "etc/fstab"))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		for _, d := range drop {
			if References(fstab, filepath.Join(GensDir, Gen(d))) {
				alert("retention", "agentbox: os apply", "retention deleted nothing: a kept generation's fstab still binds the boot dir of one it would delete")
				return fmt.Errorf("ALERT: retention refused: kept %s's fstab still binds %s", Gen(k), filepath.Join(GensDir, Gen(d)))
			}
		}
	}
	return nil
}

// StaleGrub says which entry of grub.cfg has no kernel or initrd any more, "" if each has: a prune or discard whose
// update-grub failed or was cut, which no later prune retries (it finds nothing left to drop).
func StaleGrub() (string, error) {
	cfg, err := os.ReadFile(filepath.Join(GrubDir, "grub.cfg"))
	if err != nil {
		return "", err
	}
	for _, id := range MenuIDs(cfg) {
		g, k, ok := ParseEntry(id)
		if !ok {
			continue
		}
		for _, f := range []string{"vmlinuz-" + k, "initrd.img-" + k} { // what 09_agentbox lists an entry for
			if _, err := os.Stat(filepath.Join(GensDir, g, f)); errors.Is(err, fs.ErrNotExist) {
				return fmt.Sprintf("grub.cfg lists %s, whose %s is gone", id, f), nil
			}
		}
	}
	return "", nil
}

// FixGrub runs update-grub when grub.cfg is stale. Only the committed generation's: a trial's own GRUB settings are its
// commit's to check.
func FixGrub() error {
	why, err := StaleGrub()
	if err != nil || why == "" {
		return err
	}
	if _, _, err := onCommitted(); err != nil {
		return err
	}
	logf("%s: update-grub", why)
	return UpdateGrub()
}

// discard deletes a generation's boot dir, then its subvolume, and returns the subvolume's id ("" if it was gone).
func discard(top, gen string) (string, error) {
	if err := os.RemoveAll(filepath.Join(GensDir, gen)); err != nil {
		return "", err
	}
	sv := filepath.Join(top, "@"+gen)
	if _, err := os.Lstat(sv); errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	return deleteSubvol(sv)
}

// Health is what is wrong with the boot itself (§3.3): systemd's state, the running generation, its /boot and its kernel
// modules. agentbox os health adds the units, the firewall, the disk and the network (#741), and the phone path (#344).
func Health() []string {
	bad := systemDown(func(args ...string) string {
		out, _ := exec.Command("systemctl", args...).Output()
		return strings.TrimSpace(string(out))
	})
	gen, k, err := Booted()
	if err != nil {
		return append(bad, err.Error())
	}
	if root, err := mountRoot("/boot"); err != nil || root != "/agentbox/gens/"+gen {
		bad = append(bad, fmt.Sprintf("/boot is %q, not %s's boot dir (%v)", root, gen, err))
	}
	if _, err := os.Stat("/lib/modules/" + k); err != nil {
		bad = append(bad, "no /lib/modules/"+k)
	}
	return bad
}

// waitOnline is systemd's wait for the network at boot. It fails on a box that has none, or whose router starts later.
const waitOnline = "systemd-networkd-wait-online.service"

// systemDown is what is wrong with systemd's state, which it asks systemctl for. waitOnline alone may have failed: the
// trial's network is held to its base's (Net), so a box that is offline commits one too (#741).
func systemDown(systemctl func(args ...string) string) []string {
	state := systemctl("is-system-running")
	if state == "running" || state == "degraded" && systemctl("show", "--state=failed", "-p", "Id", "--value", "*") == waitOnline {
		return nil
	}
	return []string{"system is " + state + ", not running (boot unfinished or a unit failed)"}
}

func defaultRoute() bool {
	v4, _ := os.ReadFile(filepath.Join(procDir, "net/route"))
	v6, _ := os.ReadFile(filepath.Join(procDir, "net/ipv6_route")) // not there with IPv6 off
	return hasDefault(v4, v6)
}

// mountRoot returns the FSROOT of the topmost mount at mp (findmnt -n -o FSROOT mp).
func mountRoot(mp string) (string, error) {
	b, err := os.ReadFile(filepath.Join(procDir, "self/mountinfo"))
	if err != nil {
		return "", err
	}
	root := ""
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) > 4 && f[4] == mp {
			root = f[3]
		}
	}
	if root == "" {
		return "", fmt.Errorf("%s is not a mount point", mp)
	}
	return root, nil
}

// commitRoom is what a commit needs free on /bootpart: a new grub.cfg and grubenv beside the old ones, and the modules
// that a BIOS box's boot-chain step writes.
var commitRoom uint64 = 16 << 20

// dryRun is what a commit checks before it writes anything (§3.3 step 6). The trial booted the entry that the build's
// update-grub made from its parent's GRUB settings. The commit's update-grub runs the trial's own settings, for every
// entry, so they must make a grub.cfg that GRUB can read (#742) and give the trial the command line it booted with (#215).
// /bootpart must have the room.
func dryRun(entry string) error {
	dir, err := os.MkdirTemp("", "agentbox-grub-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	tmp := filepath.Join(dir, "grub.cfg")
	if err := makeGrubCfg(tmp); err != nil {
		return err
	}
	cfg, err := os.ReadFile(tmp)
	if err != nil {
		return err
	}
	cmdline, err := readTrim(filepath.Join(procDir, "cmdline"))
	if err != nil {
		return err
	}
	if err := CheckEntryArgs(cfg, entry, cmdline); err != nil {
		return err
	}
	var st syscall.Statfs_t
	if err := syscall.Statfs(GrubDir, &st); err != nil {
		return err
	}
	if free := uint64(st.Bavail) * uint64(st.Bsize); free < commitRoom {
		return fmt.Errorf("/bootpart has %d bytes free of the %d a commit needs", free, commitRoom)
	}
	return nil
}

// Commit makes gen, the booted trial, the default (§3.3 step 6), after checking that it is the pending one and really
// booted, and dryRun. In order: grubenv's saved_entry; the committed file and grub.cfg; the boot loader, if the trial's
// plan or an earlier one's changed it (bootChain, #742); the snapshots that a fallback would have restored, of which
// one that stays only takes space, as no pending trial names it any more and the next build deletes it; and, if the trial
// is an update's, what is left of the older release (keepRelease, #1167). pending.json goes last, so a cut anywhere before
// runs the commit again.
func Commit(gen, top string) error {
	p, err := ReadPending()
	if err != nil {
		return err
	}
	if p == nil || p.Gen != gen {
		return fmt.Errorf("no trial of %s is pending: nothing committed", gen)
	}
	cur, k, err := Booted()
	if err != nil {
		return err
	}
	if cur != p.Gen || k != p.Kernel {
		return fmt.Errorf("booted %s, not the trial %s: not committing", Entry(cur, k), p.Entry)
	}
	// before the saved_entry write: the boot deadline leaves up any boot that saved_entry names. Once committed names the
	// trial too, this runs again after a cut, whose half-made copy may take the room on /bootpart
	if c, _ := CommittedEntry(); c != p.Entry {
		err = dryRun(p.Entry)
	}
	if err != nil {
		alert("trial-grub", "agentbox: os apply", "os apply did not commit the trial: its own GRUB settings make another boot entry for it than the one it booted or a grub.cfg that GRUB can't read, or /bootpart is full. The boot deadline falls back")
		return fmt.Errorf("ALERT: not committing %s: with its own GRUB settings, %v; the boot deadline falls back", p.Entry, err)
	}
	if err := SetGrubEnv("saved_entry", p.Entry); err != nil {
		return err
	}
	if err := WriteAtomic(Committed, []byte(p.Entry+"\n"), 0o644); err != nil {
		return err
	}
	hold("previous")
	// from the arm's record: when this runs again after a cut here, the committed file names the trial itself
	if p.Replaces != "" {
		prev, _ := previous() // one that can't be read starts again
		prev = slices.DeleteFunc(prev, func(g string) bool { return g == p.Replaces || g == p.Gen })
		prev = append([]string{p.Replaces}, prev[:min(1, len(prev))]...)
		logf("previous: %s", strings.Join(prev, " "))
		if err := WriteAtomic(filepath.Join(StateDir, "previous"), []byte(strings.Join(prev, "\n")+"\n"), 0o600); err != nil {
			return err
		}
	}
	if err := UpdateGrub(); err != nil { // the empty-grubenv fallback must name the new committed entry
		return err
	}
	left, err := bootChain(p, top) // left has alerted: the commit stands, and the write is the next signed one's
	if err != nil {
		return err // no file has what is left to do
	}
	ids, derr := pruneServices(false)
	if derr != nil {
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: %s is committed, but not all of its service snapshots went: %v\n", p.Entry, derr)
		alert("", "agentbox: os apply", "the new generation is committed, but not all of the service snapshots from before it could be deleted: they take space until the next build deletes them")
	}
	old, err := keepRelease(p, top)
	ids = append(ids, old...)
	if err != nil {
		return errors.Join(err, afterDelete(ids...))
	}
	if err := os.Remove(filepath.Join(StateDir, "pending.json")); err != nil {
		return err
	}
	if err := SyncDir(StateDir); err != nil {
		return err
	}
	logf("committed %s", p.Entry)
	settled(p.Gen)
	return errors.Join(left, derr, PruneGens(top), afterDelete(ids...))
}

// MarkLastGood asserts the booted generation, gen-1, as committed: firstboot's own write, before rootd first starts. It
// commits no trial.
func MarkLastGood() error {
	p, err := ReadPending()
	if err != nil {
		return err
	}
	if p != nil {
		return fmt.Errorf("the trial of %s is pending: nothing marked", p.Entry)
	}
	gen, k, err := Booted()
	if err != nil {
		return err
	}
	id := Entry(gen, k)
	c, err := CommittedEntry()
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	env, err := ReadGrubEnv()
	if err != nil {
		return err
	}
	if c == "" { // installs from before the committed file existed: saved_entry was the only record
		c = env["saved_entry"]
	}
	if c != id {
		return fmt.Errorf("booted %s is not the committed %q; nothing pending to commit", id, c)
	}
	if err := GrubHasEntry(id); err != nil {
		return err
	}
	if env["saved_entry"] != id {
		if err := SetGrubEnv("saved_entry", id); err != nil {
			return err
		}
	}
	if b, _ := os.ReadFile(Committed); string(b) != id+"\n" {
		if err := WriteAtomic(Committed, []byte(id+"\n"), 0o644); err != nil {
			return err
		}
		if err := UpdateGrub(); err != nil {
			return err
		}
	}
	logf("last good: %s", id)
	return nil
}

// HashFile returns a file's SHA-256, its hash under alg (an apt hash name, or "" for none) and its size.
func HashFile(p, alg string) (sum256, sumAlg string, size int64, err error) {
	f, err := os.Open(p)
	if err != nil {
		return "", "", 0, err
	}
	defer f.Close()
	h256 := sha256.New()
	ha := map[string]hash.Hash{"MD5Sum": md5.New(), "SHA1": sha1.New(), "SHA256": sha256.New(), "SHA512": sha512.New(), "": sha256.New()}[alg]
	if ha == nil {
		return "", "", 0, fmt.Errorf("unknown hash %q", alg)
	}
	if size, err = io.Copy(io.MultiWriter(h256, ha), f); err != nil {
		return "", "", 0, err
	}
	return hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(ha.Sum(nil)), size, nil
}

// dirNames lists a directory's entry names.
func dirNames(d string) ([]string, error) {
	es, err := os.ReadDir(d)
	var ns []string
	for _, e := range es {
		ns = append(ns, e.Name())
	}
	return ns, err
}

// relPaths walks d and returns every path below it, relative to d.
func relPaths(d string) ([]string, error) {
	var rel []string
	err := filepath.WalkDir(d, func(p string, _ fs.DirEntry, err error) error {
		if err != nil || p == d {
			return err
		}
		r, _ := filepath.Rel(d, p)
		rel = append(rel, r)
		return nil
	})
	return rel, err
}
