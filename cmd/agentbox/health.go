package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/budgets"
	"agentbox/internal/onfailure"
	"agentbox/internal/ops"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
)

const (
	ntfyUnit      = "ntfy.service"
	tailscaledSvc = "tailscaled.service"
	deadlineUnit  = "agentbox-boot-deadline.service" // the seed's (internal/seed): it reboots a trial that nothing commits
)

// healthReads is what the checks below read on the box; the tests stand in for each.
var healthReads = struct {
	systemctl func(args ...string) ([]byte, error) // its stdout
	unitDir   func() (string, error)
	stopped   func() ([]string, error) // the services that rootd stopped for a reboot into a trial
	space     func() (size, free uint64, err error)
	fits      func() error
	budgets   string
	net       func() gens.Net
	unitWait  time.Duration
	root      func() (turned bool, boot string, up time.Duration, err error)
	kernelLog func() ([]byte, error)
}{
	func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return exec.CommandContext(ctx, "systemctl", args...).Output()
	},
	releaseUnitDir, rootd.StoppedUnits, quota.Space, quota.Fits, budgets.Path, rootd.ReadNet, time.Second, readRoot,
	func() ([]byte, error) { return exec.Command("dmesg").Output() },
}

// boxHealth is what is wrong with the box (§3.3): the boot itself, the units, the firewall, the free space, the phone path
// (Tailscale and its serve config, #344), what keeps ntfy or Tailscale down (#573), and what the network gave the base of
// the trial that runs but not the trial. An update's trial also needs its databases to fit their limits (#1167). trial is nil
// on any other boot.
func boxHealth(trial *gens.Pending) []string {
	return slices.Concat(gens.Health(), unitHealth(trial != nil), fwHealth(trial != nil), spaceHealth(), updateHealth(trial), netHealth(trial), phoneHealth(), serviceHealth())
}

// unitHealth is what is wrong with the units (#741): one that the release ships and that is not loaded, or is masked, an
// enabled one that doesn't run, ntfy when it doesn't, tailscaled when it is enabled and doesn't, and any agentbox* unit
// that failed. It looks up to five times, one second apart, as a unit that someone restarts is down for a moment. What
// rootd stopped for the reboot into a trial is down on purpose (#573).
func unitHealth(trial bool) []string {
	var bad []string
	for i := range 5 {
		if i > 0 {
			time.Sleep(healthReads.unitWait)
		}
		var err error
		if bad, err = unitsDown(trial); err != nil {
			return []string{"units not checked: " + err.Error()}
		}
		if len(bad) == 0 {
			break
		}
	}
	return bad
}

func unitsDown(trial bool) ([]string, error) {
	dir, err := healthReads.unitDir()
	if err != nil {
		return nil, err
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	names, templates := []string{ntfyUnit, tailscaledSvc}, []string(nil)
	for _, e := range es {
		switch n := e.Name(); {
		case !e.Type().IsRegular() || !ops.KindUnit.Valid(n):
		case strings.Contains(n, "@."): // systemctl show takes no template
			templates = append(templates, n)
		default:
			names = append(names, n)
		}
	}
	named, err := showUnits(names)
	if err != nil {
		return nil, err
	}
	failed, err := showUnits([]string{"agentbox*"}, "--state=failed")
	if err != nil {
		return nil, err
	}
	units, err := onfailure.ParseShow(slices.Concat(named, []byte("\n"), failed))
	if err != nil {
		return nil, err
	}
	stopped, err := healthReads.stopped() // after the states: rootd names a unit before it stops it
	if err != nil {
		return nil, err
	}
	var bad []string
	now := time.Now()
	for _, u := range units {
		if u.ID == tailscaledSvc && !strings.HasPrefix(u.UnitFileState, "enabled") || slices.Contains(stopped, u.ID) {
			continue
		}
		if why := unitDown(u, trial, now); why != "" {
			bad = append(bad, u.ID+" "+why)
		}
	}
	for _, n := range names {
		if !slices.ContainsFunc(units, func(u onfailure.Unit) bool { return u.ID == n }) {
			bad = append(bad, n+" is another unit's name")
		}
	}
	if len(templates) == 0 {
		return bad, nil
	}
	// is-enabled prints a word for each name, and exits non-zero for some words
	out, err := healthReads.systemctl(append([]string{"is-enabled", "--"}, templates...)...)
	words := strings.Fields(string(out))
	if len(words) != len(templates) {
		return nil, fmt.Errorf("systemctl is-enabled printed %q for %d templates: %v", out, len(templates), err)
	}
	for i, w := range words {
		if !slices.Contains([]string{"static", "enabled", "disabled", "indirect"}, w) {
			bad = append(bad, templates[i]+" is "+w+", not loaded")
		}
	}
	return bad, nil
}

// unitDown says what is wrong with u, "" when nothing is. ntfy has to run, and so does an enabled unit unless systemd
// skipped it for its conditions; any other, as one that a socket starts, has only to be loaded and not to have failed. A
// unit that systemd restarts is down until it has stayed up for 10 s: with no start limit one that dies at each start is
// never failed. A start that still goes on, as decide's does while it loads its model, only makes a trial wait.
func unitDown(u onfailure.Unit, trial bool, now time.Time) string {
	up := now.Sub(time.UnixMicro(u.ActiveEnter))
	switch {
	case u.LoadState != "loaded":
		return "is " + u.LoadState + ", not loaded"
	case u.ActiveState == "failed":
		return "failed (" + u.Result + ")"
	case u.ID != ntfyUnit && (!strings.HasPrefix(u.UnitFileState, "enabled") || u.Skipped && u.ActiveState == "inactive"):
		return ""
	case u.NRestarts > 0 && (u.ActiveState == "activating" || up >= 0 && up < 10*time.Second):
		return fmt.Sprintf("does not stay up: systemd restarted it %d times", u.NRestarts)
	case u.ActiveState == "active" || u.ActiveState == "activating" && !trial:
		return ""
	}
	return "is " + u.ActiveState + ", not active"
}

// fwHealth is what fwcheck finds after agentbox-health.service had it repair the firewall (§6.1). A trial whose boot needed
// a repair does not pass, repaired or not: its own boot left the firewall wrong, and would again.
func fwHealth(trial bool) []string {
	bad, err := fwCheck(firstbootOver())
	if err != nil {
		bad = append(bad, err.Error())
	}
	if _, serr := os.Lstat(fwRepaired); trial && !errors.Is(serr, os.ErrNotExist) {
		bad = append(bad, "fwcheck repaired it in this boot, so no trial commits in it")
	}
	for i := range bad {
		bad[i] = "firewall: " + bad[i]
	}
	return bad
}

// spaceHealth wants budgets.toml's disk.reserve_bytes free. A budgets.toml that can't be read says no reserve, so it fails.
func spaceHealth() []string {
	b, err := budgets.Read(healthReads.budgets)
	if err != nil {
		return []string{fmt.Sprintf("free space not checked: %v", err)}
	}
	_, free, err := healthReads.space()
	if err != nil {
		return []string{fmt.Sprintf("free space not checked: %v", err)}
	}
	if reserve := b.Get("disk.reserve_bytes"); free < uint64(reserve) {
		return []string{fmt.Sprintf("%d bytes free, less than budgets.toml's disk.reserve_bytes (%d)", free, reserve)}
	}
	return nil
}

// updateHealth holds the trial of an update to what its commit brings: the copies of the older release's data go, and the
// databases count in full again.
func updateHealth(trial *gens.Pending) []string {
	if trial == nil || trial.Release == "" {
		return nil
	}
	if err := healthReads.fits(); err != nil {
		return []string{"the databases after the update: " + err.Error()}
	}
	return nil
}

// netHealth holds the running trial to what its base had. The committed generation has no base to compare with.
func netHealth(trial *gens.Pending) []string {
	if trial == nil {
		return nil
	}
	if trial.Base == nil {
		return []string{"network: the trial was armed without its base's state, so nothing shows what it lost"}
	}
	var bad []string
	for _, x := range healthReads.net().Lost(*trial.Base) {
		bad = append(bad, "network: the base had a "+x+", and this trial has none")
	}
	return bad
}

// deadlineOn reports whether something falls back from the running trial, entry, if it never gets healthy: the boot
// deadline runs, or it ended because the boot state names entry, as it does when a commit was cut short. What can't be read
// names no entry, as in the deadline itself.
func deadlineOn(entry string) (bool, error) {
	out, err := showUnits([]string{deadlineUnit})
	if err != nil {
		return false, err
	}
	u, err := onfailure.ParseShow(out)
	if err != nil {
		return false, err
	}
	if len(u) == 1 && u[0].ActiveState == "active" {
		return true, nil
	}
	env, _ := gens.ReadGrubEnv()
	c, _ := gens.CommittedEntry()
	return env["saved_entry"] == entry || c == entry, nil
}

// fallBack reboots into the committed generation as the boot deadline does: the trial's one-time boot is used up. --force
// waits for no unit's own stop. On a disk that takes no write, some never end theirs, and nothing they still did is recorded.
func fallBack() error {
	if out, err := systemctl("reboot", "--force"); err != nil {
		return fmt.Errorf("systemctl reboot --force: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// checkDisk alerts once while the pool is at least 85% full, and ends that condition below 80%, as checkMemory does. At 92%
// rootd's task.start refuses (#741).
func checkDisk() {
	size, free, err := healthReads.space()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: disk use not checked: %v\n", err)
		return
	}
	used := quota.UsedPct(size, free)
	if used < 85 {
		if used < 80 {
			alertClear("disk")
		}
		return
	}
	fmt.Fprintf(os.Stderr, "agentbox: ALERT: disk use: %d%% of the pool, %d of %d bytes free\n", used, free, size)
	alert("disk", "agentbox: disk", "the box's disk is at least 85% full. From 92% on no new task starts: free space in the agents' workspaces, apps or caches")
}

// roMark holds the ID of the boot that the box ended because its disk had turned read-only (#936), and what the kernel said
// of it, which the journal on that disk can't keep. /bootpart is a filesystem of its own, so it still takes a write.
var roMark = "/bootpart/agentbox/readonly-boot"

// checkReadOnly reports whether the disk is read-only, and whether the box has to restart for that now (#936, §4.1): btrfs
// turns it read-only once a transaction fails, and takes no write before the next boot. That boot alerts. The box restarts
// itself once an hour at most: a disk that is broken leaves a person time to look at it.
func checkReadOnly() (ro, restart bool) {
	const title = "agentbox: disk"
	ro, boot, up, err := healthReads.root()
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: not checked if the disk is read-only: %v\n", err)
		return false, false
	}
	b, err := os.ReadFile(roMark)
	last, said, _ := strings.Cut(string(b), "\n")
	restarted := last != "" && last != boot // else this boot's own restart is still to come
	switch {
	case ro && up < time.Hour && (restarted || err != nil && !errors.Is(err, os.ErrNotExist)):
		fmt.Fprintln(os.Stderr, "agentbox: ALERT: the disk turned read-only again within an hour of a restart: the box restarts when the hour is over")
		alert("disk-readonly-again", title, "the box's disk turned read-only again within an hour of a restart, so nothing can run. The box restarts itself when the hour is over. To see why before that, run dmesg on it")
	case ro:
		if err := gens.WriteAtomic(roMark, []byte(boot+"\n"+lastWords()), 0o600); err != nil {
			fmt.Fprintf(os.Stderr, "agentbox: ALERT: the disk turned read-only, and the box stays up, since nothing could tell the next boot: %v\n", err)
			alert("disk-readonly-stays", title, "the box's disk turned read-only, and its boot partition takes no write either, so nothing can run. The box stays up as it is: run dmesg on it to see why, then restart it")
			return true, false
		}
		fmt.Fprintln(os.Stderr, "agentbox: ALERT: the disk turned read-only: the box restarts")
		return true, true
	case restarted:
		first, err := reportOnce("disk-readonly "+last, title, "the box's disk turned read-only, and the box was restarted. What ran then is lost. journalctl -u agentbox-health.service has what the kernel said",
			map[string]any{"type": "ALERT", "reason": "disk_readonly"})
		if err != nil {
			fmt.Fprintf(os.Stderr, "agentbox: the disk turned read-only in boot %s, and no alert says so yet: %v\n", last, err)
			break // the next run tries again
		}
		if first {
			fmt.Fprintf(os.Stderr, "agentbox: ALERT: the disk turned read-only in boot %s, and the box was restarted. The kernel said:\n%s", last, said)
		}
		if up >= time.Hour {
			os.Remove(roMark)
		}
	}
	return ro, false
}

// ended is the kernel's line of a process that it ended for its memory, up to the process's name, and its user's ID.
var ended = regexp.MustCompile(`^(.* Killed process \d+) \(.*( UID:\d+) `)

// diskSaid is a line that starts as only the kernel's words on a mounted btrfs or on a failed disk request do. A process
// can choose its name, which starts other lines, but none this long.
var diskSaid = regexp.MustCompile(`^(\[ *[\d.]+\] )?(BTRFS:? \w+ \(device |[\w/ ]+ error, dev \S+, sector |Buffer I/O error on dev )`)

// named is what stands before a file's name in the kernel's words on btrfs (Linux 7.0), and once before a program's.
var named = regexp.MustCompile(`\bname\b|\(path: | reference to | zeroed by `)

// lastWords is what the kernel last said of btrfs, of failed disk requests and of processes that it ended for their memory,
// 40 lines at most. /bootpart is never encrypted, so a line that names a file or a program stays out.
func lastWords() string {
	b, err := healthReads.kernelLog()
	if err != nil {
		return fmt.Sprintf("dmesg: %v\n", err)
	}
	var said []string
	for l := range strings.Lines(string(b)) {
		if m := ended.FindStringSubmatch(l); m != nil {
			said = append(said, m[1]+m[2]+"\n")
		} else if diskSaid.MatchString(l) && !named.MatchString(l) {
			said = append(said, l)
		}
	}
	return strings.Join(said[max(0, len(said)-40):], "")
}

// readRoot is whether the kernel turned the root filesystem read-only, this boot's ID, and for how long it has run.
func readRoot() (turned bool, boot string, up time.Duration, err error) {
	mounts, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		return
	}
	if turned, err = turnedReadOnly(string(mounts)); err != nil {
		return
	}
	if boot, err = gens.BootID(); err != nil {
		return
	}
	b, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return
	}
	first, _, _ := strings.Cut(string(b), " ")
	secs, err := strconv.ParseFloat(first, 64)
	return turned, boot, time.Duration(secs * float64(time.Second)), err
}

// turnedReadOnly is whether /'s filesystem is read-only while its mount is not. That is the kernel's doing: a person who
// remounts / read-only, to repair it say, changes both. Through another mount of the disk the kernel refuses that while a
// file on it is open for writing, as auditd's always is.
func turnedReadOnly(mountinfo string) (turned bool, err error) {
	err = errors.New("/proc/self/mountinfo has no /")
	for l := range strings.Lines(mountinfo) {
		mount, fs, _ := strings.Cut(l, " - ")
		m, s := strings.Fields(mount), strings.Fields(fs) // proc_pid_mountinfo(5)
		if len(m) > 5 && m[4] == "/" && len(s) > 2 {
			turned, err = strings.HasPrefix(m[5]+",", "rw,") && strings.HasPrefix(s[2]+",", "ro,"), nil // the last one is on top
		}
	}
	return
}

// showUnits is systemctl show of onfailure.Props for units, its timestamps in microseconds, in one call.
func showUnits(units []string, opts ...string) ([]byte, error) {
	return healthReads.systemctl(slices.Concat([]string{"show", "--timestamp=us+utc", "-p", onfailure.Props}, opts, []string{"--"}, units)...)
}

// releaseUnitDir is the running release's unit files: <release>/bin/agentbox, then <release>/systemd.
func releaseUnitDir() (string, error) {
	exe, err := os.Executable()
	return filepath.Join(filepath.Dir(filepath.Dir(exe)), "systemd"), err
}
