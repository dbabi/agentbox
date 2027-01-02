package main

import (
	"bytes"
	"cmp"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/mod/semver"

	"agentbox/internal/budgets"
	"agentbox/internal/fw"
	"agentbox/internal/policy"
	"agentbox/internal/render"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
)

// updateUnit changes the box. Its name doesn't begin with agentbox: health takes each failed unit whose name does for one
// of the release's own.
const updateUnit = "update-agentbox.service"

// maxRelease is the most that a release's archive has (hack/release).
const maxRelease = 64 << 20

// What an update reads, makes and calls on the box: vars for tests.
var (
	updateDirs   = "/run/agentbox-update-"       // and each update's own ending: the folder with the new release. A restart clears it
	firstbootEnv = "/etc/agentbox-firstboot.env" // the installer put the releases' public key there
	currentLink  = "/var/lib/agentbox/current"
	updateBox    = struct {
		root            func() bool
		exec            func(path string, argv, env []string) error
		budgets, policy string
		ready           func(from string) error
		before          func(db string) (rootd.UpdateState, error)
		net             func() gens.Net
		arm             func(u gens.Update, top string) (*gens.Pending, error)
		disarm          func(gen, op, top string) error
		wait            time.Duration // for a restart to begin
	}{func() bool { return os.Geteuid() == 0 }, syscall.Exec, budgets.Path, policy.CustomPath, gens.UpdateReady, rootd.BeforeUpdate,
		rootd.ReadNet, gens.ArmUpdate, gens.Disarm, 10 * time.Minute}
)

// cmdUpdate is `agentbox update FILE` (ARCHITECTURE.md §3.2, #1167), the change of this box to the release in FILE. The
// running release does only this: it checks the signature with the key from the installation, and unpacks the archive. All the
// rest is the new release's own program's, which alone knows what it needs: `agentbox update apply DIR`.
func cmdUpdate(args []string) error {
	if len(args) > 0 && args[0] == "apply" {
		return updateApply(args[1:])
	}
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "go on without the question")
	files, err := paths(fs, args)
	if err != nil {
		return err
	}
	if len(files) != 1 {
		return fmt.Errorf("update: give one file, the release's agentbox-VERSION.tgz, not %d. Its .minisig is found beside it", len(files))
	}
	if !updateBox.root() {
		return errors.New("update: run it on the box as root: sudo agentbox update FILE")
	}
	fmt.Println("Step 1 of 3: checking the release")
	dir, err := os.MkdirTemp(filepath.Dir(updateDirs), filepath.Base(updateDirs))
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	defer ownFolder(dir)()
	to, err := unpackRelease(files[0], dir)
	if err != nil {
		return fmt.Errorf("update: %w. Nothing has changed", err)
	}
	bin := filepath.Join(dir, "bin/linux-"+runtime.GOARCH+"/agentbox")
	argv := []string{"agentbox", "update", "apply", dir}
	if *yes {
		argv = append(argv, "--yes")
	}
	return fmt.Errorf("update: agentbox %s does not start on this PC: %w. Nothing has changed", to, updateBox.exec(bin, argv, os.Environ()))
}

// ownFolder deletes dir if a signal ends this program before keep is called.
func ownFolder(dir string) (keep func()) {
	c := make(chan os.Signal, 1)
	signal.Notify(c, syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		if s, ok := <-c; ok {
			os.RemoveAll(dir)
			os.Exit(128 + int(s.(syscall.Signal)))
		}
	}()
	return sync.OnceFunc(func() { signal.Stop(c); close(c) })
}

// unpackRelease puts the release in file into dir, once its signature is good and it is a newer one, and returns which one it
// is. It works on a copy, which nobody else can change after the check.
func unpackRelease(file, dir string) (to string, err error) {
	tgz := filepath.Join(dir, "release.tgz")
	for _, end := range []string{"", ".minisig"} {
		b, err := readUpTo(file+end, maxRelease)
		if err == nil && len(b) > maxRelease {
			err = fmt.Errorf("%s has more than %d MiB", file+end, maxRelease>>20)
		}
		if err == nil {
			err = os.WriteFile(tgz+end, b, 0o600)
		}
		if err != nil {
			return "", fmt.Errorf("%w: a release is the two files agentbox-VERSION.tgz and agentbox-VERSION.tgz.minisig, in one folder", err)
		}
	}
	env, err := os.ReadFile(firstbootEnv)
	if err != nil {
		return "", err
	}
	_, key, _ := strings.Cut("\n"+string(env), "\nAGENTBOX_MINISIGN_PUBKEY=")
	key, _, _ = strings.Cut(key, "\n")
	out, err := exec.Command("minisign", "-QVm", tgz, "-P", key).CombinedOutput() // prints the comment that the signature covers
	if err != nil {
		return "", fmt.Errorf("%s has no good signature by the key in %s: minisign: %s", file, firstbootEnv, cmp.Or(strings.Join(strings.Fields(string(out)), " "), err.Error()))
	}
	what, to, _ := strings.Cut(strings.TrimSpace(string(out)), " ")
	if what != "agentbox" {
		return "", fmt.Errorf("%s is %q: take agentbox-VERSION.tgz, the box's own file", file, bytes.TrimSpace(out))
	}
	from, err := runningRelease()
	if err == nil {
		err = newer(from, to)
	}
	if err != nil {
		return "", err
	}
	if out, err := exec.Command("tar", "-xzf", tgz, "-C", dir).CombinedOutput(); err != nil {
		return "", fmt.Errorf("tar -xzf %s: %v: %s", file, err, bytes.TrimSpace(out))
	}
	return to, errors.Join(os.Remove(tgz), os.Remove(tgz+".minisig")) // /run is memory
}

// runningRelease is the release that the box runs.
func runningRelease() (string, error) {
	l, err := os.Readlink(currentLink)
	return filepath.Base(l), err
}

// newer says why release to can't follow release from: a release reads what the older ones have written, and no newer one's.
func newer(from, to string) error {
	switch {
	case from == to:
		return fmt.Errorf("this box runs agentbox %s already", to)
	case !semver.IsValid("v"+from) || !semver.IsValid("v"+to):
		return fmt.Errorf("it can't be told which is newer, agentbox %q on this box or %q", from, to)
	case semver.Compare("v"+from, "v"+to) >= 0:
		return fmt.Errorf("this box runs agentbox %s, which is not older than %s: an update can't go back", from, to)
	}
	return nil
}

// updateApply is `agentbox update apply DIR`, by the program of the release that lies unpacked in DIR. An older release's
// cmdUpdate runs it, so these words, --yes and DIR's form stay as they are. It checks the box, asks once, and has updateUnit
// do the rest (--unit), which so goes on when this program ends.
func updateApply(args []string) error {
	fs := flag.NewFlagSet("update apply", flag.ContinueOnError)
	yes := fs.Bool("yes", false, "go on without the question")
	unit := fs.Bool("unit", false, "the command of "+updateUnit)
	dirs, err := paths(fs, args)
	if err != nil {
		return err
	}
	dir := strings.Join(dirs, " ")
	if end, ok := strings.CutPrefix(dir, updateDirs); !ok || end == "" || strings.Contains(end, "/") {
		return errors.New("update apply: agentbox update FILE runs this, with the folder that it has made")
	}
	if !updateBox.root() {
		return errors.New("update apply: run agentbox update FILE as root")
	}
	if *unit {
		return updateNow(dir)
	}
	defer os.RemoveAll(dir)
	keep := ownFolder(dir)
	defer keep()
	fmt.Println("Step 2 of 3: checking the box")
	from, tasks, err := canUpdate(dir)
	if err != nil {
		return fmt.Errorf("update: this box can't go to agentbox %s now, and nothing has changed:\n%w", version, err)
	}
	if !*yes {
		fmt.Print(updateSays(from, tasks))
		if typed(os.Stdout, os.Stdin, []render.Prompt{{Label: "Type yes to update", Want: "yes"}}) != nil {
			return errors.New("update: that was not yes, so nothing has changed")
		}
	}
	if err := underWay(); err != nil { // somebody else answered the question first
		return fmt.Errorf("update: %w. This one has changed nothing", err)
	}
	fmt.Println("Step 3 of 3: building the new system beside the one that runs. It takes a few minutes, also if you press Ctrl-C or lose the connection")
	keep() // from here on the folder is the unit's
	if err := runUpdate(dir); err != nil {
		return fmt.Errorf("update: it stopped (%v), and agentbox %s runs on: sudo journalctl -u %s shows all of it", err, from, updateUnit)
	}
	return nil
}

// canUpdate says what keeps this box from this program's release, a line for each. from is the release that runs, and tasks
// how many run. It changes nothing.
func canUpdate(dir string) (from string, tasks int, err error) {
	if err := underWay(); err != nil {
		return "", 0, fmt.Errorf("- %w", err)
	}
	var why []string
	check := func(err error) {
		if err != nil {
			why = append(why, "- "+err.Error())
		}
	}
	from, err = runningRelease()
	if err == nil {
		err = newer(from, version)
	}
	check(err)
	check(updateBox.ready(from))
	st, err := updateBox.before(fw.RootdDB)
	check(err)
	for _, s := range []string{st.Busy, st.Room} {
		if s != "" {
			check(errors.New(s))
		}
	}
	if !firstbootOver() {
		check(errors.New("the box's first start is not over: sudo journalctl -u agentbox-firstboot.service shows how far it is"))
	}
	if out, err := exec.Command("sh", filepath.Join(dir, "install.sh"), "--check").CombinedOutput(); err != nil {
		check(fmt.Errorf("install.sh --check: %v: %s", err, bytes.TrimSpace(out)))
	}
	if _, err := budgets.Read(updateBox.budgets); err != nil {
		check(fmt.Errorf("the new release can't read %s: %v", updateBox.budgets, err))
	}
	if _, err := policy.LoadFile(updateBox.policy); err != nil {
		check(fmt.Errorf("the new release can't read %s: %v", updateBox.policy, err))
	}
	if why != nil {
		err = errors.New(strings.Join(why, "\n"))
	}
	return from, st.Tasks, err
}

// underWay says that another update changes the box now.
func underWay() error {
	if _, err := systemctl("is-active", "--quiet", updateUnit); err != nil {
		return nil
	}
	return fmt.Errorf("another update is under way: sudo journalctl -fu %s shows it", updateUnit)
}

// updateSays is what a person reads before the one question of an update from release from, while tasks run.
func updateSays(from string, tasks int) string {
	s := fmt.Sprintf(`
This changes agentbox on this box from %s to %s.

- The new system is built beside the one that runs. That takes a few minutes. Then the box restarts by itself.
- The restart ends every session, and every task that runs then. Now %s.
- After it the new release is on trial. For about two minutes the box takes nothing new.
- If all is well then, the box keeps the new release. From there on no way leads back.
- If not, the box restarts once more, within about 15 minutes, with agentbox %[1]s and its data from before.

`, from, version, map[bool]string{true: "no task runs", false: countOf(int64(tasks), "task runs", "tasks run")}[tasks == 0])
	if _, err := os.Stat(filepath.Join(alertDir, "unhealthy")); err == nil {
		s += "WARNING: the health check finds something wrong on this box now, and the new release would most likely fail it too.\nsudo journalctl -u agentbox-health.service says what it is.\n\n"
	}
	return s
}

// runUpdate has updateUnit change the box, and prints what it says until it ends.
func runUpdate(dir string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "agentbox-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	cursor := filepath.Join(tmp, "cursor")
	unitJournal(updateUnit, cursor) // what an earlier update said
	cmd := exec.Command("systemd-run", "--unit="+updateUnit, "--quiet", "--wait", "--collect", "--service-type=exec",
		"-p", "PrivateMounts=yes", "-p", "RuntimeMaxSec=2h", exe, "update", "apply", "--unit", dir)
	cmd.Stderr = os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // a Ctrl-C ends this program alone
	if err := cmd.Start(); err != nil {
		return err
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()
	for {
		select {
		case err := <-ended:
			journalSync()
			showUnit(updateUnit, cursor)
			return err
		case <-time.After(osPoll):
			showUnit(updateUnit, cursor)
		}
	}
}

// updateNow is updateUnit's work, in its own mount namespace: it builds the new release's system, arms it for one trial boot,
// and restarts the box. No other change of the OS begins meanwhile, as it holds gens' lock up to the restart. It never opens
// rootd.db to write, which is the older release's until then.
func updateNow(dir string) error {
	defer os.RemoveAll(dir)
	if err := applyBox.private(); err != nil {
		return fmt.Errorf("update apply: %v", err)
	}
	from, err := runningRelease()
	if err != nil {
		return err
	}
	top, err := applyBox.mount()
	if err != nil {
		return err
	}
	notInstalled = true
	gens.Alert, gens.Settled, gens.Record = alert, trialSettled, auditRecord
	gens.AfterDelete = func(ids []string) error { qgroupCheck(ids); return nil } // rootd can be what the update repairs: then it has alerted
	holdSteps("agentbox update")
	unlock, err := applyBox.lock(true)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := updateBox.before(fw.RootdDB)
	if why := cmp.Or(st.Busy, st.Room); err == nil && why != "" {
		err = errors.New(why)
	}
	if err != nil {
		return err
	}
	net := updateBox.net()
	p, err := updateBox.arm(gens.Update{From: from, To: version, Dir: dir, LastGen: st.LastGen, Base: &net, Busy: func() error {
		st, err := updateBox.before(fw.RootdDB)
		if err == nil && st.Busy != "" {
			err = errors.New(st.Busy)
		}
		return err
	}}, top)
	if err == nil {
		err = updateRestart(from)
	}
	if err != nil && p != nil {
		err = errors.Join(err, updateBox.disarm(p.Gen, "", top))
	}
	return err
}

// updateRestart restarts the box into the armed trial. An error says that no restart came.
func updateRestart(from string) error {
	fmt.Fprintf(os.Stderr, "agentbox: the system of agentbox %s is ready, and the box restarts now to try it. Log in again in a few minutes: agentbox status says which release runs\n", version)
	alert("", "agentbox: update", "the box restarts now to try agentbox "+version+". If that does not run well, the box goes back to "+from+" by itself")
	time.Sleep(4 * osPoll) // whoever follows this still reads the line above
	down := make(chan os.Signal, 1)
	signal.Notify(down, syscall.SIGTERM) // the shutdown's, or that of a person who stops the unit: the trial stays armed
	defer signal.Stop(down)
	if out, err := systemctl("reboot"); err != nil {
		return fmt.Errorf("the box does not restart: %v: %s", err, bytes.TrimSpace(out))
	}
	select {
	case <-down:
		return nil
	case <-time.After(updateBox.wait):
		return fmt.Errorf("the box did not restart within %v", updateBox.wait)
	}
}
