package gens

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"agentbox/internal/rootd/osfloor/units"
)

// AptDir is where the build's nspawn reads its plan's apt config dir, which the plan copied from the release's apt/
// (#739): APT_CONFIG and Dir::Etc there, so the build's apt reads the sources, pins and keyrings its plan read and
// nothing from the new generation's own /etc/apt.
const AptDir = "/run/agentbox-apt"

// Publish moves the finished plan dir w to dst, its content address, under the os lock. Unlocked, a plan of the same
// closure could read dst before another one's rename and RemoveAll it after: the dir that one printed for approval
// would be gone, maybe under an apply (#215). Only this step holds the lock: health skips a run while it is busy.
func Publish(w, dst string, b []byte) error {
	unlock, err := Lock(true)
	if err != nil {
		return err
	}
	defer unlock()
	if old, err := os.ReadFile(filepath.Join(dst, "plan.json")); err == nil && bytes.Equal(old, b) {
		return nil // the same closure planned again: content-addressed, keep the first copy
	}
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	syscall.Sync() // the dir shows under its hash only once every file in it is on disk
	if err := os.Rename(w, dst); err != nil {
		return err
	}
	return SyncDir(filepath.Dir(dst))
}

// Print shows the plan for approval: every action, every .deb with its SHA-256, the base and the plan hash. An origin is
// the suite and key rootd's index found the version in (#739), quoted with only printable characters (§5.4); every
// other field has a grammar.
func (p *Plan) Print(h string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "base: %s, dpkg status sha256 %s\n", p.BaseGen, p.BaseDpkg)
	for _, a := range p.Actions {
		switch {
		case a.Op == "Remv":
			fmt.Fprintf(&b, "  Remv %s %s\n", a.Package, a.Old)
		case a.Old != "":
			fmt.Fprintf(&b, "  Inst %s %s -> %s [%s] (%q)\n", a.Package, a.Old, a.Version, a.Arch, a.Origin)
		default:
			fmt.Fprintf(&b, "  Inst %s %s [%s] (%q) new\n", a.Package, a.Version, a.Arch, a.Origin)
		}
	}
	var total int64
	for _, d := range p.Debs {
		total += d.Size
	}
	fmt.Fprintf(&b, "debs: %d files, %d bytes, in %s\n", len(p.Debs), total, filepath.Join(PlansDir, h))
	for _, d := range p.Debs {
		fmt.Fprintf(&b, "  %s  %s\n", d.SHA256, d.File)
	}
	fmt.Fprintf(&b, "end state: %d installed packages\nplan sha256: %s\napprove: agentbox os apply --approve %s\n", len(p.EndState), h, h)
	return b.String()
}

// The build's scripts run inside the nspawn as the generation's own root. Scaffolding (§3.3 Build): policy-rc.d
// stops service starts, and update-grub and grub-install are diverted to no-ops because GRUB files and the ESP
// change only on the host. The trap removes it all on every exit path; the host checks that it did.
const simScript = `exec apt-get -o Dir::Etc=` + AptDir + `/ -s install "$@"`

const installScript = `set -eu
undo() {
	rm -f /usr/sbin/policy-rc.d
	for f in /usr/sbin/update-grub /usr/sbin/grub-install; do
		if [ -n "$(dpkg-divert --list "$f")" ]; then rm -f "$f"; dpkg-divert --local --rename --remove "$f"; fi
	done
}
trap undo EXIT
trap 'exit 1' HUP INT TERM
printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d
chmod 0755 /usr/sbin/policy-rc.d
for f in /usr/sbin/update-grub /usr/sbin/grub-install; do
	dpkg-divert --local --rename --divert "$f.agentbox" --add "$f"
	printf '#!/bin/sh\nexit 0\n' > "$f"
	chmod 0755 "$f"
done
cd /var/cache/apt/archives
if [ -n "$AGENTBOX_SUMS" ]; then printf '%s\n' "$AGENTBOX_SUMS" | sha256sum --strict --quiet -c -; fi
apt-get -o Dir::Etc=` + AptDir + `/ install -y --no-download -o APT::Get::AutomaticRemove=false \
	-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "$@"
`

// nspawnArgs runs script in gen's subvolume: fixed user-namespace range with id-mapped ownership, no network, only
// the generation's own /boot, the approved .debs, the plan's package lists and its apt config, all but /boot
// read-only.
func nspawnArgs(root, boot string, j Job, env []string, script string, args []string) []string {
	a := []string{"--quiet", "--register=no", "--as-pid2", "--console=pipe", "--resolv-conf=off", "--timezone=off",
		"--link-journal=no", nspawnUsers, "--private-users-ownership=map", "--private-network",
		"-D", root, "--bind=" + boot + ":/boot:rootidmap", "--tmpfs=/var/log",
		"--bind-ro=" + j.DebsDir + ":/var/cache/apt/archives", "--bind-ro=" + j.ListsDir + ":/var/lib/apt/lists",
		"--bind-ro=" + j.EtcDir + ":" + AptDir, "--setenv=APT_CONFIG=" + AptDir + "/apt.conf",
		"--setenv=LC_ALL=C", "--setenv=DEBIAN_FRONTEND=noninteractive"}
	for _, e := range env {
		a = append(a, "--setenv="+e)
	}
	return append(append(a, "/bin/sh", "-c", script, "sh"), args...)
}

// Job is one build (§3.3 step 3): its closure and base, and where its .debs, package lists and apt config lie. PlanJob
// makes it of root's own plan, osplan.Bound's Job of the closure a row binds (#29).
type Job struct {
	Take                      func(last int) (string, error) // names gen-M, given the highest number on disk
	BaseGen, BaseDpkg         string
	Actions                   []Action
	Debs                      []DebSum
	End                       func(end []string) bool // whether the installed set after the build is the closure's end state
	DebsDir, ListsDir, EtcDir string
	Stop                      func() error // while the build's nspawn runs: an error ends it, such as pool free space below the reserve; nil: never
}

// DebSum is one .deb of a job: its file name and the hash its plan bound, with apt's name for the algorithm.
type DebSum struct{ File, Algo, Hash string }

// PlanJob is the job of root's plan with hash, from os/plans/<hash>/ (#739).
func PlanJob(hash string) (Job, error) {
	dir := filepath.Join(PlansDir, hash)
	b, err := os.ReadFile(filepath.Join(dir, "plan.json"))
	if err != nil {
		return Job{}, fmt.Errorf("no plan %s: %v", hash, err)
	}
	p, err := LoadPlan(b, hash)
	if err != nil {
		return Job{}, err
	}
	j := Job{BaseGen: p.BaseGen, BaseDpkg: p.BaseDpkg, Actions: p.Actions, End: func(end []string) bool { return slices.Equal(end, p.EndState) },
		DebsDir: filepath.Join(dir, "debs"), ListsDir: filepath.Join(dir, "state/lists"), EtcDir: filepath.Join(dir, "etc")}
	for _, d := range p.Debs {
		j.Debs = append(j.Debs, DebSum{File: d.File, Algo: "SHA256", Hash: d.SHA256})
	}
	return j, nil
}

// Built is a generation that Build made: Arm sets it up for its trial.
type Built struct{ Gen, Kernel, Entry string }

// Build turns job j into gen-M (§3.3 steps 3 and 4), which nothing boots: Arm sets it up for its trial, as the last step
// before the reboot. It writes nothing under /bootpart/grub, unless retention finds a leftover that grub.cfg lists. Any
// failure after the clone discards gen-M. top is the mounted btrfs top level.
func Build(j Job, top string) (Built, error) {
	if p, err := Settle(); err != nil {
		return Built{}, err
	} else if p != nil {
		return Built{}, fmt.Errorf("%w (%s)", ErrBusy, p.Entry)
	}
	logf("base check")
	cur, _, err := onCommitted()
	if err != nil {
		return Built{}, err
	}
	status, err := os.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		return Built{}, err
	}
	if cur != j.BaseGen || Hash(status) != j.BaseDpkg {
		return Built{}, fmt.Errorf("stale_base: the plan is for %s with dpkg status %.12s, the box runs %s with %.12s", j.BaseGen, j.BaseDpkg, cur, Hash(status))
	}
	var sums []string
	for _, d := range j.Debs {
		s256, sum, _, err := HashFile(filepath.Join(j.DebsDir, d.File), d.Algo)
		if err != nil || sum != d.Hash {
			return Built{}, fmt.Errorf("%s does not match the approved %s (%v)", d.File, strings.ToLower(d.Algo), err)
		}
		sums = append(sums, s256+"  "+d.File)
	}
	all, err := Generations(top) // before pruning, so leftovers keep their numbers
	if err != nil {
		return Built{}, err
	}
	failed, _ := filepath.Glob(filepath.Join(StateDir, "failed", "gen-*.json"))
	m, err := j.Take(LastGen(all, failed))
	if err != nil {
		return Built{}, err
	}
	if n, ok := GenNum(m); !ok || slices.Contains(all, n) {
		return Built{}, fmt.Errorf("%q is no new generation", m)
	}
	if err := PruneGens(top); err != nil { // failed trials and interrupted builds go before a new one starts
		return Built{}, err
	}
	root, boot := filepath.Join(top, "@"+m), filepath.Join(GensDir, m)

	logf("clone %s -> %s", cur, m)
	if _, err := run("btrfs", "subvolume", "snapshot", filepath.Join(top, "@"+cur), root); err != nil {
		return Built{}, err
	}
	k, err := build(j, root, boot, sums)
	if err != nil {
		return Built{}, discardBuild(top, m, err)
	}
	syscall.Sync() // gen-M is complete on disk before anything says it is built, or can boot it
	return Built{Gen: m, Kernel: k, Entry: Entry(m, k)}, nil
}

// onCommitted is the running generation and its entry, which must be the committed one: a trial is built on it, and
// GRUB's one-shot fallback and a failed trial's settle go back to it.
func onCommitted() (gen, entry string, err error) {
	cur, k, err := Booted()
	if err != nil {
		return "", "", err
	}
	c, err := CommittedEntry()
	if err != nil || c != Entry(cur, k) {
		return "", "", fmt.Errorf("booted %s is not the committed generation (%q, %v)", Entry(cur, k), c, err)
	}
	return cur, c, nil
}

// discardBuild is the end of a build, or of an arm that armed nothing, that failed for err: one ALERT, and gen-M is
// gone from the pool, /bootpart and grub.cfg.
func discardBuild(top, m string, err error) error {
	fmt.Fprintf(os.Stderr, "agentbox: ALERT: build %s discarded: %v\n", m, err)
	alert("", "agentbox: os apply", "os apply discarded the generation it was building: the box keeps running the committed one")
	return errors.Join(err, drop(top, m))
}

// drop deletes generation m, its boot dir, subvolume and grub.cfg entries, and has rootd check qgroups. What a failure
// leaves, the next build's prune deletes, and health's FixGrub takes a dead entry out of grub.cfg. A pending trial's
// generation stays: the next boot may try it.
func drop(top, m string) error {
	if p, err := ReadPending(); err != nil || p != nil && p.Gen == m {
		return errors.Join(err, fmt.Errorf("%s is not discarded: its trial may be pending", m))
	}
	id, err := discard(top, m)
	if err != nil {
		return fmt.Errorf("discarding %s failed too: %v", m, err)
	}
	if cfg, _ := os.ReadFile(filepath.Join(GrubDir, "grub.cfg")); bytes.Contains(cfg, []byte("'agentbox-"+m+"-")) {
		if uerr := UpdateGrub(); uerr != nil {
			err = fmt.Errorf("update-grub after the discard failed: %v", uerr)
		}
	}
	return errors.Join(err, afterDelete(id))
}

// build is Build's steps on the clone at root, with boot its boot dir, and returns gen-M's newest kernel.
func build(j Job, root, boot string, sums []string) (string, error) {
	st, err := os.ReadFile(filepath.Join(root, "var/lib/dpkg/status"))
	if err != nil || Hash(st) != j.BaseDpkg {
		return "", fmt.Errorf("stale_base: the clone's dpkg status changed (%v)", err)
	}
	if err := os.Mkdir(boot, 0o755); err != nil {
		return "", err
	}
	cur := j.BaseGen
	// from the per-generation dir, never /boot: /boot has the /boot/grub and /boot/efi binds inside it
	if _, err := run("cp", "-a", "--one-file-system", filepath.Join(GensDir, cur)+"/.", boot+"/"); err != nil {
		return "", err
	}
	logf("fstab: /boot -> %s", boot)
	fstab, err := os.ReadFile(filepath.Join(root, "etc/fstab"))
	if err != nil {
		return "", err
	}
	if fstab, err = RewriteBoot(fstab, boot); err != nil {
		return "", err
	}
	if err := WriteAtomic(filepath.Join(root, "etc/fstab"), fstab, 0o644); err != nil {
		return "", err
	}
	guards, err := units.Read(root) // the clone's protected and masked units, before apt runs any script in it
	if err != nil {
		return "", fmt.Errorf("unit check: %v", err)
	}

	logf("nspawn: apt-get -s")
	sim, err := run("systemd-nspawn", nspawnArgs(root, boot, j, nil, simScript, AptArgs(j.Actions))...)
	if err != nil {
		return "", err
	}
	acts, err := ParseSim(sim)
	if err != nil {
		return "", err
	}
	if !SameActions(acts, j.Actions) {
		return "", fmt.Errorf("apt-get -s in the build differs from the approved closure:\n%s", sim)
	}
	logf("nspawn: apt-get install")
	if err := stream(j.Stop, "systemd-nspawn", nspawnArgs(root, boot, j, []string{"AGENTBOX_SUMS=" + strings.Join(sums, "\n")}, installScript, AptArgs(j.Actions))...); err != nil {
		return "", err
	}

	logf("scaffolding check")
	for _, f := range []string{"/usr/sbin/update-grub", "/usr/sbin/grub-install"} {
		out, err := run("dpkg-divert", "--root="+root, "--list", f)
		if err != nil || len(bytes.TrimSpace(out)) > 0 {
			return "", fmt.Errorf("scaffolding left a diversion of %s: %q %v", f, out, err)
		}
	}
	if out, err := run("dpkg", "--root="+root, "--verify", "grub2-common"); err != nil || len(bytes.TrimSpace(out)) > 0 {
		return "", fmt.Errorf("dpkg --verify grub2-common: %q %v", out, err)
	}
	if _, err := os.Lstat(filepath.Join(root, "usr/sbin/policy-rc.d")); !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("scaffolding left /usr/sbin/policy-rc.d (%v)", err)
	}
	st, err = os.ReadFile(filepath.Join(root, "var/lib/dpkg/status"))
	if err != nil {
		return "", err
	}
	inst, err := Installed(st)
	if err != nil {
		return "", err
	}
	end, _ := EndState(inst, nil, "")
	if !j.End(end) {
		return "", fmt.Errorf("installed set differs from the approved end state")
	}

	// a maintainer script may have enabled, disabled, masked or unmasked a unit that guards the box (§5.3, #126)
	logf("unit check")
	if us, err := units.Read(root); err != nil {
		return "", fmt.Errorf("unit check: %v", err)
	} else if diffs := units.Same(guards, us); len(diffs) > 0 {
		return "", fmt.Errorf("unit check: %s", strings.Join(diffs, "; "))
	}

	logf("GRUB writer check")
	if ws, err := GrubWriters(root); err != nil {
		return "", fmt.Errorf("GRUB writer check: %v", err)
	} else if len(ws) > 0 {
		return "", grubWritersError(ws)
	}

	logf("name check")
	rel, err := relPaths(boot)
	if err != nil {
		return "", err
	}
	if bad := BadNames(rel); len(bad) > 0 {
		return "", fmt.Errorf("%s has file names outside [0-9A-Za-z.+~_-]: %q", boot, bad)
	}

	logf("initrd gate")
	names, err := dirNames(boot)
	if err != nil {
		return "", err
	}
	ks := Kernels(names)
	if len(ks) == 0 {
		return "", fmt.Errorf("%s has no kernel", boot)
	}
	mode, err := bootMode()
	if err != nil {
		return "", err
	}
	conf, err := os.ReadFile(filepath.Join(root, "etc/dracut.conf.d/90-agentbox.conf")) // every generation inherits gen-1's
	if err != nil {
		return "", fmt.Errorf("initrd gate: %v", err)
	}
	for _, k := range ks {
		initrd := filepath.Join(boot, "initrd.img-"+k)
		if _, err := os.Stat(initrd); err != nil {
			return "", fmt.Errorf("initrd gate: %v", err)
		}
		list, err := run("lsinitrd", initrd)
		if err != nil {
			return "", err
		}
		var crypttab []byte
		if mode.Encrypted {
			if crypttab, err = run("lsinitrd", "-f", "etc/crypttab", initrd); err != nil {
				return "", err
			}
		}
		dep, err := os.ReadFile(filepath.Join(root, "usr/lib/modules", k, "modules.dep"))
		if err != nil {
			return "", fmt.Errorf("initrd gate: %v", err)
		}
		builtin, err := os.ReadFile(filepath.Join(root, "usr/lib/modules", k, "modules.builtin")) // shipped in linux-modules-K
		if err != nil {
			return "", fmt.Errorf("initrd gate: %v", err)
		}
		km := mode
		km.Drivers = RecordedDrivers(string(conf), string(dep), string(builtin))
		if miss := InitrdProblems(string(list), string(crypttab), km); len(miss) > 0 {
			return "", fmt.Errorf("initrd gate: initrd.img-%s: %s", k, strings.Join(miss, "; "))
		}
	}

	return ks[0], nil
}

// crootDev exists while the LUKS root is open; a variable so the tests can take it off the box.
var crootDev = "/dev/mapper/croot"

// bootMode reads what the initrds must carry from the running box: a LUKS root while croot is open, whatever
// /etc/crypttab says (an edit there must not turn the gate to none mode, #215), and croot's clevis binding.
func bootMode() (Mode, error) {
	if _, err := os.Stat(crootDev); errors.Is(err, fs.ErrNotExist) {
		return Mode{}, nil
	} else if err != nil {
		return Mode{}, err
	}
	st, err := run("cryptsetup", "status", "croot")
	if err != nil {
		return Mode{}, err
	}
	dev := ""
	for _, l := range strings.Split(string(st), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "device:"); ok {
			dev = strings.TrimSpace(v)
		}
	}
	bind, err := run("clevis", "luks", "list", "-d", dev)
	if err != nil {
		return Mode{}, err
	}
	return luksMode(string(bind)), nil
}

// luksMode is bootMode's rule for an open croot: its initrds need clevis and the tpm2 pin, and sss and tang too if
// its clevis binding (`clevis luks list`) has a tang pin.
func luksMode(clevisList string) Mode {
	return Mode{Encrypted: true, Tang: strings.Contains(clevisList, `"tang"`)}
}
