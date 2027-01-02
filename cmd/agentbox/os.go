package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
)

// cmdOS runs `agentbox os ...` on the box (ARCHITECTURE.md §3.3). Every change of the OS is a row of rootd's: plan, unit,
// rollback and update ask for one that an approver signs, and root's apply has rootd run one at once (#740).
// update-policy sets whether the nightly update installs without one (#744). The rest serves the box: health checks it
// and tells rootd, which starts each unit that writes /bootpart, mark-last-good is firstboot's, from before rootd first
// runs, and service-state check holds a packaged service down (#573).
func cmdOS(args []string) error {
	if len(args) == 0 {
		return fmt.Errorf("os: expected plan, unit, rollback, update, update-policy, apply, status, health, mark-last-good or service-state\n%s", usage)
	}
	switch args[0] {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return flag.ErrHelp
	case "plan":
		req, err := osTarget("os plan", args[1:], false)
		if err != nil {
			return err
		}
		return pendingCall(req, "os plan")
	case "unit", "rollback", "update": // os plan of the same words
		req, err := osTarget("os "+args[0], args, false)
		if err != nil {
			return err
		}
		return pendingCall(req, "os "+args[0])
	case "apply":
		return osApply(args[1:])
	case "service-state":
		return osServiceState(args[1:])
	}
	fs := flag.NewFlagSet("os "+args[0], flag.ContinueOnError)
	var run func() error
	switch args[0] {
	case "status":
		run = osStatus
	case "health":
		run = osHealth
	case "mark-last-good":
		run = markLastGood
	case "update-policy":
		policy := fs.String("policy", "", "delta: the box installs its updates by itself at night, once an approver signs this; off: from now on it doesn't")
		run = func() error {
			if *policy != "delta" && *policy != "off" {
				return errors.New("os update-policy: --policy delta or off is required")
			}
			return pendingCall(map[string]any{"op": "update.policy.set", "args": map[string]any{"policy": *policy}}, "os update-policy")
		}
	default:
		return fmt.Errorf("os: unknown subcommand %q", args[0])
	}
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	return run()
}

// osTarget reads the one change that args ask for, as rootd's os.plan takes it: --install or --remove packages, unit
// enable|disable UNIT, rollback GEN, or update. apply adds root's own flags and has rootd run it now. Flags may stand
// between the words.
func osTarget(name string, args []string, apply bool) (map[string]any, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	var inst, rm multi
	fs.Var(&inst, "install", "package or package=version to install or upgrade (repeatable)")
	fs.Var(&rm, "remove", "package to remove (repeatable)")
	noReboot, reinstall := new(bool), new(bool)
	if apply {
		fs.BoolVar(noReboot, "no-reboot", false, "leave the reboot into the new generation to you: the next one, of any cause, tries it")
		fs.BoolVar(reinstall, "reinstall", false, "with --install: also re-install a package that has that version")
	}
	var words []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return nil, err
		} else if err != nil {
			return nil, errUsage
		}
		if fs.NArg() == 0 {
			break
		}
		words, args = append(words, fs.Arg(0)), fs.Args()[1:]
	}
	slices.Sort(inst) // the ops take a package list sorted, each item once
	slices.Sort(rm)
	inst, rm = slices.Compact(inst), slices.Compact(rm)
	req := map[string]any{"op": "os.plan"}
	w := append(words, "", "", "")
	switch {
	case len(words) == 0 && len(inst) > 0 && len(rm) == 0:
		req["target"], req["args"] = "os.pkg.install", map[string]any{"packages": []string(inst)}
	case len(words) == 0 && len(rm) > 0 && len(inst) == 0:
		req["target"], req["args"] = "os.pkg.remove", map[string]any{"packages": []string(rm)}
	case len(inst)+len(rm) > 0:
		return nil, fmt.Errorf("%s: give --install, or --remove, or one of the words' changes: each is a change of its own", name)
	case len(words) == 3 && w[0] == "unit" && (w[1] == "enable" || w[1] == "disable"):
		req["target"], req["args"] = "os.unit."+w[1], map[string]any{"unit": w[2]}
	case len(words) == 2 && w[0] == "rollback":
		n, ok := gens.GenNum("gen-" + strings.TrimPrefix(w[1], "gen-"))
		if !ok {
			return nil, fmt.Errorf("%s: %q is no generation: give gen-N, as agentbox os status lists them", name, w[1])
		}
		req["target"], req["args"] = "os.rollback", map[string]any{"gen": n}
	case len(words) == 1 && w[0] == "update":
		req["target"], req["args"] = "os.update", map[string]any{}
	default:
		return nil, fmt.Errorf("%s: expected --install PKG[=VERSION], --remove PKG, unit enable|disable UNIT, rollback GEN or update", name)
	}
	if apply {
		req["now"] = true
	}
	if *noReboot {
		req["noReboot"] = true
	}
	if *reinstall {
		req["reinstall"] = true
	}
	return req, nil
}

// osApply is root's own change of the OS (#740): rootd runs it at once, with an alert and no approver's signature, as it
// runs a signed one. This follows it until its trial is armed, from where the next boot is the box's or, with
// --no-reboot, root's. rootd runs it whether or not this command does.
func osApply(args []string) error {
	req, err := osTarget("os apply", args, true)
	if err != nil {
		return err
	}
	dir, err := os.MkdirTemp("", "agentbox-os-apply-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cursor := filepath.Join(dir, "cursor")
	if g, ok := req["args"].(map[string]any)["gen"].(int); ok { // a kept generation's unit has run before: osFollow goes on from here
		unitJournal(gens.UnitName(gens.Gen(g)), cursor)
	}
	line, err := adminLine(req, "os apply")
	var rep struct {
		Op    string `json:"op"`
		Gen   int    `json:"gen"`
		Error string `json:"error"`
	}
	if jerr := json.Unmarshal(line, &rep); err != nil && jerr == nil && rep.Error != "" {
		return errors.New("os apply: " + rep.Error)
	} else if err != nil {
		return err
	}
	gen, does, done := gens.Gen(rep.Gen), "builds", "built"
	if req["target"] == "os.rollback" {
		does, done = "goes back to", "armed"
	}
	fmt.Printf("%s %s %s\n", rep.Op, does, gen)
	if err := osFollow(rep.Op, gen, cursor); err != nil {
		return fmt.Errorf("os apply: %w", err)
	}
	p, err := gens.ReadPending()
	if err != nil {
		return err
	}
	if p == nil || p.Op != rep.Op {
		return fmt.Errorf("os apply: %s has no trial of %s pending", rep.Op, gen)
	}
	fmt.Printf("%s %s: the next boot tries %s once; it commits once healthy, anything else falls back\n", done, p.Gen, p.Entry)
	return nil
}

// osPoll is how often osFollow looks, and how long it waits for a rootd that doesn't answer, as one that restarts.
var osPoll, osPatience = 500 * time.Millisecond, 2 * time.Minute

// osFollow prints what gen's osbuild-apply@ units say after cursor, until op's trial is armed. An error says how the row
// ended before that.
func osFollow(op, gen, cursor string) error {
	show := func() { showUnit(gens.UnitName(gen), cursor) }
	var down time.Time
	for ; ; time.Sleep(osPoll) {
		var st struct {
			OSLock *struct{ Op, State string }
		}
		line, err := adminLineFor(map[string]any{"op": "os.status"}, "os.status", 30*time.Second)
		if err == nil {
			err = json.Unmarshal(line, &st)
		}
		if err != nil { // rootd restarts, and settles the row
			now := time.Now()
			if down.IsZero() {
				down = now
			}
			if now.Sub(down) > osPatience {
				return fmt.Errorf("rootd does not say how %s goes on: %v: agentbox pending get --id %s shows how it ended", op, err, op)
			}
			continue
		}
		down = time.Time{}
		show()
		if st.OSLock != nil && st.OSLock.Op == op && st.OSLock.State != "armed" {
			continue
		}
		journalSync() // what the unit wrote last
		show()
		if st.OSLock != nil && st.OSLock.Op == op {
			return nil
		}
		var row struct{ State, Reason string }
		if line, err = adminLine(map[string]any{"op": "pending.get", "id": op}, "pending get"); err == nil {
			err = json.Unmarshal(line, &row)
		}
		if err != nil {
			return fmt.Errorf("%s ended, and agentbox pending get --id %s says how: %v", op, op, err)
		}
		return fmt.Errorf("%s ended %s: journalctl -u agentbox-rootd.service | grep %s says why", op, strings.TrimSpace(row.State+" "+row.Reason), op)
	}
}

// showUnit prints what unit wrote to the journal since the last call with the same cursor file, its os: and agentbox: lines
// alone: the rest there is apt's and the packages'.
func showUnit(unit, cursor string) {
	out, err := unitJournal(unit, cursor)
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: the journal of %s: %v\n", unit, err)
	}
	for l := range strings.Lines(string(out)) {
		if strings.HasPrefix(l, "os: ") || strings.HasPrefix(l, "agentbox: ") {
			fmt.Fprintln(os.Stderr, printable(strings.TrimSuffix(l, "\n")))
		}
	}
}

// unitJournal is what unit wrote to the journal since the last call with the same cursor file. Vars so tests can stand in
// for the journal.
var unitJournal = func(unit, cursor string) ([]byte, error) {
	return exec.Command("journalctl", "--quiet", "--no-pager", "--output=cat", "--unit="+unit, "--cursor-file="+cursor).Output()
}

var journalSync = func() { exec.Command("journalctl", "--sync").Run() }

// osStatus prints os.status: which generation runs and which is the default, how far behind the kernel is, what holds the
// OS, the update policy, and what the last night's maint did.
func osStatus() error {
	line, err := adminLine(map[string]any{"op": "os.status"}, "os status")
	if err != nil {
		fmt.Print(printable(string(line)))
		return err
	}
	var st struct {
		Generations []struct {
			Gen               int
			Kernel            string
			Booted, Committed bool
		}
		OSLock *struct {
			Op, Name, State string
			Gen             int
			Time            int64
		}
		KernelLag *struct {
			Kernel, Newest string
			Days           int
		}
		UpdatePolicy, UpdatePolicyWhy string
		LastMaint                     *struct {
			At                             int64
			OS, Detail, Why, State, Reason string
			Held                           []string
		}
	}
	if err := json.Unmarshal(line, &st); err != nil {
		return err
	}
	booted, committed, lock, kernel := "unknown", "unknown", "free", "unknown"
	for _, g := range st.Generations {
		if g.Booted {
			booted = gens.Entry(gens.Gen(g.Gen), g.Kernel)
		}
		if g.Committed {
			committed = gens.Entry(gens.Gen(g.Gen), g.Kernel)
		}
	}
	if l := st.OSLock; l != nil {
		lock = fmt.Sprintf("%s (%s) for %s: %s, since %s", l.Op, l.Name, gens.Gen(l.Gen), l.State, utcMs(l.Time))
	}
	if k := st.KernelLag; k != nil {
		kernel = k.Kernel + ", no newer signed one seen"
		if k.Newest != "" {
			kernel = fmt.Sprintf("%s, %d days behind (the newest signed one seen is %s)", k.Kernel, k.Days, k.Newest)
		}
	}
	updates := st.UpdatePolicy
	if st.UpdatePolicyWhy != "" {
		updates += ": " + st.UpdatePolicyWhy
	}
	fmt.Print(printable(fmt.Sprintf("booted:      %s\ncommitted:   %s\nkernel:      %s\nOS lock:     %s\nupdates:     %s\n", booted, committed, kernel, lock, updates)))
	if n := st.LastMaint; n != nil {
		ended := ""
		if n.State != "" {
			ended = " (" + strings.TrimSpace(n.State+" "+n.Reason) + ")"
		}
		fmt.Print(printable(fmt.Sprintf("last maint:  %s: %s: %s%s\n", utcMs(n.At), n.OS, n.Detail, ended)))
		if len(n.Held) > 0 {
			fmt.Print(printable(fmt.Sprintf("held:        %s (%s): agentbox os update plans them\n", strings.Join(n.Held, ", "), n.Why)))
		}
	}
	for _, g := range st.Generations {
		fmt.Print(printable(fmt.Sprintf("%-7s kernel=%s\n", gens.Gen(g.Gen), g.Kernel)))
	}
	return nil
}

// markLastGood is firstboot's last step before rootd first starts: it asserts gen-1 as the committed generation. Once
// firstboot is done, rootd starts every unit that writes /bootpart, and this refuses.
func markLastGood() error {
	if _, err := os.Stat(firstbootDone); err == nil {
		return fmt.Errorf("os mark-last-good: only firstboot runs it, and %s says that firstboot is done: rootd restores a lost saved_entry at the next health run", firstbootDone)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	unlock, err := gens.Lock(true)
	if err != nil {
		return err
	}
	defer unlock()
	return gens.MarkLastGood()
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
	if err := tellRootd("os.settled", gen); err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: rootd not told that %s settled: %v; its next sweep finds it\n", gen, err)
	}
}

// tellRootd sends rootd op with gen, and waits no longer than a unit can: rootd answers before it acts.
func tellRootd(op, gen string) error {
	line, err := adminLineFor(map[string]any{"op": op, "gen": gen}, op, 10*time.Second)
	if err != nil && len(line) > 0 {
		err = fmt.Errorf("%v: %s", err, printable(string(bytes.TrimSpace(line))))
	}
	return err
}

// healthBox is what osHealth reads on the box and whom it tells: the tests replace them with stand-ins.
var healthBox = struct {
	lock      func(wait bool) (func(), error)
	pending   func() (*gens.Pending, error)
	health    func(trial *gens.Pending) []string
	booted    func() (gen, k string, err error)
	committed func() (string, error)
	tell      func(op, gen string) error
	deadline  func(entry string) (bool, error)
	fallBack  func() error
}{gens.Lock, gens.ReadPending, boxHealth, gens.Booted, gens.CommittedEntry, tellRootd, deadlineOn, fallBack}

// osHealth runs from agentbox-health.timer. It only reads the box and tells rootd what it found, and rootd starts the unit
// that acts on it (#740): os.healthy has it commit the healthy trial that runs, and os.settled, from the committed
// generation, healthy or not, has it mark a trial the box fell back from failed, restore a lost saved_entry, and repair a
// stale grub.cfg. An unhealthy trial waits: the boot deadline falls back. A trial that runs with no deadline has nothing
// that would, so this alerts and reboots into the committed generation itself (#741). It exits 0 unless it can't run, so a
// not-yet-healthy trial never fails a unit. A run while a unit that writes /bootpart works is skipped, with exit 0, but
// for its memory, disk and unit checks. A disk that turned read-only restarts the box (#936).
func osHealth() error {
	b := healthBox
	if _, restart := checkReadOnly(); restart { // first, since the other checks write
		return b.fallBack() // of a trial too
	}
	checkMemory() // also on a run that the lock skips
	checkDisk()
	checkUnits() // so is the unit check (#755)
	unlock, err := b.lock(false)
	if errors.Is(err, gens.ErrLocked) {
		fmt.Println(err) // the timer comes back
		return nil
	}
	if err != nil {
		return err
	}
	unlock() // rootd's unit takes it
	p, err := b.pending()
	if err != nil {
		return err
	}
	gen, k, err := b.booted()
	var trial *gens.Pending
	if err == nil && p != nil && p.Entry == gens.Entry(gen, k) {
		trial = p
	}
	var bad []string
	if trial != nil {
		if on, derr := b.deadline(trial.Entry); derr != nil {
			bad = []string{fmt.Sprintf("%s not checked: %v", deadlineUnit, derr)}
		} else if !on {
			fmt.Fprintf(os.Stderr, "agentbox: ALERT: trial %s runs without %s; rebooting into the committed generation\n", trial.Entry, deadlineUnit)
			alert("trial-deadline", "agentbox: os apply", "an os apply trial ran without its boot deadline, so nothing would fall back from it: the box reboots into the committed generation now")
			return b.fallBack()
		}
	}
	bad = append(bad, b.health(trial)...)
	for _, x := range bad {
		fmt.Fprintln(os.Stderr, "agentbox: health:", x)
	}
	if err != nil {
		return err
	}
	tell := func(op string) {
		if err := b.tell(op, gen); err != nil {
			fmt.Fprintf(os.Stderr, "agentbox: health: rootd did not take %s of %s: %v; the next run sends it again\n", op, gen, err)
		}
	}
	if trial != nil {
		// a cut in its commit: nothing falls back from it any more, so the commit has to end, whatever else is wrong
		c, _ := b.committed()
		if len(bad) > 0 && c != trial.Entry {
			fmt.Fprintf(os.Stderr, "agentbox: health: trial %s not committed yet; the boot deadline falls back unless it gets healthy\n", trial.Entry)
			return nil
		}
		if commitHeld() {
			fmt.Fprintf(os.Stderr, "agentbox: health: trial %s is healthy and held (AGENTBOX_TEST_OS_HOLD)\n", trial.Entry)
			return nil
		}
		tell("os.healthy")
		return nil
	}
	if c, err := b.committed(); err != nil || c != gens.Entry(gen, k) {
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: booted %s is not the committed %q (%v); the boot deadline returns to it\n", gens.Entry(gen, k), c, err)
		alert("uncommitted-boot", "agentbox: health", "the box booted a generation that is not the committed one: the boot deadline reboots into the committed one")
		return nil
	}
	alertClear("uncommitted-boot")
	if len(bad) > 0 {
		fmt.Fprintln(os.Stderr, "agentbox: ALERT: the committed generation is unhealthy (see above)")
		alert("unhealthy", "agentbox: health", "the committed generation is unhealthy: journalctl -u agentbox-health.service names the failed checks")
	} else {
		alertClear("unhealthy")
	}
	tell("os.settled")
	return nil
}

// commitHeld reports a gate's hold on the trial's commit: while <dir>/commit exists, with AGENTBOX_TEST_OS_HOLD=<dir> in
// the health unit's environment, a healthy trial waits, as an unhealthy one does. Only on a test box: elsewhere the hook
// is not read, as a drop-in copied from a gate must not keep a box from committing.
func commitHeld() bool {
	dir := osHoldDir()
	if dir == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(dir, "commit"))
	return err == nil
}

// osHoldDir is AGENTBOX_TEST_OS_HOLD on a test box, else "".
func osHoldDir() string {
	if !onTestBox() {
		return ""
	}
	return os.Getenv("AGENTBOX_TEST_OS_HOLD")
}

// holdSteps has who, reconcile or an osbuild-apply@ unit, wait before each step that gens.Hold names while osHoldDir has a
// file by the step's name, so that a gate can cut the power there.
func holdSteps(who string) {
	if dir := osHoldDir(); dir != "" {
		gens.Hold = func(point string) {
			rootd.HoldWhile(filepath.Join(dir, point), who+" holds before "+point+" (AGENTBOX_TEST_OS_HOLD)")
		}
	}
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
