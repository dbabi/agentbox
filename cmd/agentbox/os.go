package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/quota"
	"agentbox/internal/task"
)

// cmdOS runs `agentbox os ...` as root on the box (ARCHITECTURE.md §3.3). An agent's OS change runs through rootd's row
// and osbuild-apply@ (#29); root's own apply still builds and arms its trial here, until #740 moves it onto a row.
func cmdOS(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("os: expected plan, apply, health, mark-last-good or status\n%s", usage)
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return flag.ErrHelp
	}
	if os.Getenv("AGENTBOX_OS_NS") != "1" {
		// Re-run in a private mount namespace (like PrivateMounts=yes): the btrfs top-level mount never shows on
		// the host and vanishes with the command, even on a crash.
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		unshare, err := exec.LookPath("unshare")
		if err != nil {
			return fmt.Errorf("os: %v (agentbox os runs on the box)", err)
		}
		argv := append([]string{"unshare", "--mount", "--propagation", "private", exe, "os"}, args...)
		return syscall.Exec(unshare, argv, append(os.Environ(), "AGENTBOX_OS_NS=1"))
	}
	gens.AfterDelete = qgroupCheck
	gens.Alert = alert
	gens.Settled = trialSettled
	fs := flag.NewFlagSet("os "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "plan":
		var inst, rm multi
		fs.Var(&inst, "install", "package or package=version to install or upgrade (repeatable)")
		fs.Var(&rm, "remove", "package to remove (repeatable)")
		reinstall := fs.Bool("reinstall", false, "also re-install named packages that are already at that version")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req := []string(inst)
		for _, r := range rm {
			req = append(req, r+"-")
		}
		if len(req) == 0 {
			return errors.New("os plan: give at least one --install or --remove")
		}
		rp, err := rootPlanner()
		if err != nil {
			return err
		}
		p, h, err := rp.Make(req, *reinstall)
		if err != nil {
			return err
		}
		fmt.Print(p.Print(h))
		return nil
	case "apply":
		approve := fs.String("approve", "", "sha256 of the plan, as `agentbox os plan` printed it")
		noReboot := fs.Bool("no-reboot", false, "set up the one-time boot but don't reboot now")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if len(*approve) != 64 || strings.Trim(*approve, "0123456789abcdef") != "" {
			return errors.New("os apply: --approve needs the plan's sha256 (64 hex digits)")
		}
		db, err := rootd.OpenDB(fw.RootdDB) // its os_lock and generation counter (#29)
		if err != nil {
			return err
		}
		defer db.Close()
		if err := rootd.OSFree(db); err != nil { // before the flock, which that row's build holds for minutes
			return fmt.Errorf("os apply: %v", err)
		}
		unlock, err := gens.Lock(true)
		if err != nil {
			return err
		}
		defer unlock()
		top, err := mountTop()
		if err != nil {
			return err
		}
		j, err := gens.PlanJob(*approve)
		if err != nil {
			return err
		}
		j.Take = func(last int) (string, error) { return rootd.TakeGen(db, last) }
		b, err := gens.Build(j, top)
		if err != nil {
			return err
		}
		p, err := gens.Arm(b, "", *approve, top)
		if err != nil {
			return err
		}
		fmt.Printf("built %s: the next boot tries %s once; health commits it, anything else falls back\n", p.Gen, p.Entry)
		if *noReboot {
			return nil
		}
		return exec.Command("systemctl", "reboot").Run()
	case "health":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return osHealth()
	case "mark-last-good":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		unlock, err := gens.Lock(true)
		if err != nil {
			return err
		}
		defer unlock()
		top, err := mountTop()
		if err != nil {
			return err
		}
		return gens.MarkLastGood(top)
	case "status":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		return osStatus()
	}
	return fmt.Errorf("os: unknown subcommand %q", args[0])
}

// rootPlanner is os plan's planner (#739): the lists, plan and debs units in osbuild-fetch@, with the release's apt
// config, which a release switch during the plan doesn't change, and on a test box AGENTBOX_TEST_OS_ORIGINS. Each
// suite's InRelease may not be older than the one rootd's snapshot holds.
func rootPlanner() (osplan.RootPlan, error) {
	rel, err := filepath.EvalSymlinks(task.Release)
	if err != nil {
		return osplan.RootPlan{}, err
	}
	exe, err := os.Executable()
	if err != nil {
		return osplan.RootPlan{}, err
	}
	r := osplan.RootPlan{AptDir: filepath.Join(rel, "apt"), Exe: exe, Arch: runtime.GOARCH, Prev: osplan.ReadPrev(rootd.SnapshotRecord),
		Logf: func(format string, a ...any) { fmt.Fprintf(os.Stderr, "os: "+format+"\n", a...) }}
	if f := os.Getenv("AGENTBOX_TEST_OS_ORIGINS"); f != "" {
		if !onTestBox() {
			return r, fmt.Errorf("os plan: AGENTBOX_TEST_OS_ORIGINS is set but %s is absent: only a gate install writes it, so a test hook runs only on a test box", testBox)
		}
		if r.Tests, err = osplan.ReadTestOrigins(f); err != nil {
			return r, err
		}
	}
	return r, nil
}

// qgroupCheck is gens.AfterDelete. Once Linux has dropped the generation subvolumes this command deleted, and removed
// their qgroups (quota.Dropped), the qgroup flag says whether the drop left qgroups inconsistent, so 1/N and 2/0 limit
// nothing. rootd's quota.check then fences, rescans and thaws at once, not at its 5-minute timer (#209). That timer is
// all that is left when this fails, so a failure alerts.
func qgroupCheck(ids []string) error {
	err := quota.Dropped(ids...)
	var line []byte
	var cerr error
	// "fenced" while another check holds rootd's fence lock: that check may have read the flag before the drop set it,
	// so ask again until rootd itself checked. A repair keeps the fence up for as long as it takes.
	for i := 0; i < 300; i++ {
		if i > 0 {
			time.Sleep(2 * time.Second)
		}
		var rep struct {
			Fenced bool `json:"fenced"`
		}
		if line, cerr = adminLine(map[string]any{"op": "quota.check"}, "rootd quota check"); cerr != nil || json.Unmarshal(line, &rep) != nil || !rep.Fenced {
			break
		}
	}
	if err = errors.Join(err, cerr); err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: qgroups not checked after deleting subvolumes %s: %v %s\n", strings.Join(ids, " "), err, bytes.TrimSpace(line))
		alert("", "agentbox: disk quotas", "qgroups were not checked after agentbox os deleted generation subvolumes, so the disk reserve may limit nothing until rootd's 5-minute check")
		return err
	}
	fmt.Fprintf(os.Stderr, "os: qgroups checked after deleting subvolumes %s: %s\n", strings.Join(ids, " "), bytes.TrimSpace(line))
	return nil
}

// trialSettled is gens.Settled: rootd's row of the trial, if one waits, settles now and not at the next sweep (#29). It is
// told only which generation to look for; a rootd that can't be told finds it within a minute.
func trialSettled(gen string) {
	if _, err := adminLineFor(map[string]any{"op": "os.settled", "gen": gen}, "os.settled", 10*time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: rootd not told that %s settled: %v; its next sweep finds it\n", gen, err)
	}
}

// mountTop mounts the btrfs top level at a fixed dir (gens.Mounts); the mounts exist only in this command's namespace.
func mountTop() (string, error) {
	top := "/run/agentbox-os"
	if err := os.MkdirAll(top, 0o700); err != nil {
		return "", err
	}
	return top, gens.Mounts(top)
}

// healthBox is what osHealth reads and changes on the box: gens' functions, which the tests replace with stand-ins.
var healthBox = struct {
	lock      func(wait bool) (func(), error)
	settle    func() (*gens.Pending, error)
	health    func() []string
	booted    func() (gen, k string, err error)
	committed func() (string, error)
	commit    func(p *gens.Pending) error
	fixGrub   func() error
}{gens.Lock, gens.Settle, boxHealth, gens.Booted, gens.CommittedEntry, commitTrial, gens.FixGrub}

// boxHealth is gens.Health and the phone path's serve check (§3.3: Tailscale and its serve config, #344).
func boxHealth() []string { return append(gens.Health(), phoneHealth()...) }

// commitTrial commits the booted trial p (gens.Commit) on the mounted btrfs top level.
func commitTrial(p *gens.Pending) error {
	top, err := mountTop()
	if err != nil {
		return err
	}
	return gens.Commit(p, top)
}

// osHealth runs from agentbox-health.timer. On the booted trial it commits once healthy, and otherwise waits: the
// boot deadline falls back. On the committed generation it drops deleted generations from grub.cfg (gens.FixGrub), also
// while a trial waits for its boot (os apply --no-reboot). It exits 0 unless it can't run, so a not-yet-healthy trial
// never fails a unit. A run while another os command holds the lock is skipped, with exit 0, but for its memory and
// unit checks.
func osHealth() error {
	checkMemory() // also on a run that the lock skips
	checkUnits()  // so is the unit check (#755)
	b := healthBox
	unlock, err := b.lock(false)
	if errors.Is(err, gens.ErrLocked) {
		fmt.Println(err) // an apply is running; the timer comes back
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock()
	p, err := b.settle()
	if err != nil {
		return err
	}
	bad := b.health()
	for _, x := range bad {
		fmt.Fprintln(os.Stderr, "agentbox: health:", x)
	}
	gen, k, err := b.booted()
	if err != nil {
		return err
	}
	if p != nil && p.Entry == gens.Entry(gen, k) {
		if len(bad) > 0 {
			fmt.Fprintf(os.Stderr, "agentbox: health: trial %s not committed yet; the boot deadline falls back unless it gets healthy\n", p.Entry)
			return nil
		}
		if commitHeld() {
			fmt.Fprintf(os.Stderr, "agentbox: health: trial %s is healthy and held (AGENTBOX_TEST_OS_HOLD)\n", p.Entry)
			return nil
		}
		return b.commit(p)
	}
	if c, err := b.committed(); err != nil || c != gens.Entry(gen, k) {
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: booted %s is not the committed %q (%v); the boot deadline returns to it\n", gens.Entry(gen, k), c, err)
		alert("uncommitted-boot", "agentbox: health", "the box booted a generation that is not the committed one: the boot deadline reboots into the committed one")
		return nil // update-grub runs only the committed generation's grub.d
	}
	alertClear("uncommitted-boot")
	if len(bad) > 0 {
		fmt.Fprintln(os.Stderr, "agentbox: ALERT: the committed generation is unhealthy (see above)")
		alert("unhealthy", "agentbox: health", "the committed generation is unhealthy: journalctl -u agentbox-health.service names the failed checks")
	} else {
		alertClear("unhealthy")
	}
	return b.fixGrub()
}

// commitHeld reports a gate's hold on the trial's commit: while <dir>/commit exists, with AGENTBOX_TEST_OS_HOLD=<dir> in
// the health unit's environment, a healthy trial waits, as an unhealthy one does. Only on a test box: elsewhere the hook
// is not read, as a drop-in copied from a gate must not keep a box from committing.
func commitHeld() bool {
	dir := os.Getenv("AGENTBOX_TEST_OS_HOLD")
	if dir == "" || !onTestBox() {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "commit"))
	return err == nil
}

// memPressure is the kernel's memory PSI; a var so tests can stand in for the box.
var memPressure = "/proc/pressure/memory"

// checkMemory alerts once while every running task waited for memory at least 10% of the last minute (PSI's full
// avg60), and ends that condition below 5%, so a share that hovers near 10% alerts once. Each agent's slice holds at
// most its part of 75% of RAM, so this is the box itself running short (#218).
func checkMemory() {
	full, err := fullAvg60(memPressure)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: memory pressure not checked: %v\n", err)
		return
	}
	if full < 10 {
		if full < 5 {
			alertClear("memory")
		}
		return
	}
	fmt.Fprintf(os.Stderr, "agentbox: ALERT: memory pressure: every running task waited for memory %.2f%% of the last minute (full avg60 in %s)\n", full, memPressure)
	alert("memory", "agentbox: memory", "the box is short of memory: every running task waited for memory at least 10% of the last minute. journalctl -u agentbox-health.service has the share")
}

// fullAvg60 is the full line's avg60 in the PSI file p: the share of the last minute, in percent, in which every
// running task waited.
func fullAvg60(p string) (float64, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if r, ok := strings.CutPrefix(l, "full "); ok {
			for _, kv := range strings.Fields(r) {
				if v, ok := strings.CutPrefix(kv, "avg60="); ok {
					return strconv.ParseFloat(v, 64)
				}
			}
		}
	}
	return 0, fmt.Errorf("%s has no full avg60", p)
}

func osStatus() error {
	gen, k, err := gens.Booted()
	if err != nil {
		return err
	}
	env, err := gens.ReadGrubEnv()
	if err != nil {
		return err
	}
	c, cerr := gens.CommittedEntry()
	if cerr != nil {
		c = "(" + cerr.Error() + ")"
	}
	fmt.Printf("booted:      %s\ncommitted:   %s\nsaved_entry: %s\nnext_entry:  %s\n", gens.Entry(gen, k), c, env["saved_entry"], env["next_entry"])
	p, err := gens.ReadPending()
	if err != nil {
		return err
	}
	if p != nil {
		fmt.Printf("pending:     %s (plan %s)\n", p.Entry, p.Plan)
	}
	failed, _ := filepath.Glob(filepath.Join(gens.StateDir, "failed", "gen-*.json"))
	for _, f := range failed {
		b, _ := os.ReadFile(f)
		fmt.Printf("failed:      %s", b)
	}
	top, err := mountTop()
	if err != nil {
		return err
	}
	all, err := gens.Generations(top)
	if err != nil {
		return err
	}
	for _, n := range all {
		g := gens.Gen(n)
		var ks []string
		if es, err := os.ReadDir(filepath.Join(gens.GensDir, g)); err == nil {
			var names []string
			for _, e := range es {
				names = append(names, e.Name())
			}
			ks = gens.Kernels(names)
		}
		_, serr := os.Stat(filepath.Join(top, "@"+g))
		fmt.Printf("%-7s subvolume=%-5v kernels=%s\n", g, serr == nil, strings.Join(ks, ","))
	}
	return nil
}
