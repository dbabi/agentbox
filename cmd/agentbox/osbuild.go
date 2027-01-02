package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/quota"
)

// cmdOsbuild is `agentbox osbuild fetch MODE`, the one command an osbuild-fetch@ unit runs (#739): apt against the unit's
// work dir and the apt config bound at /etc/apt. rootd starts the unit and reads what it wrote; apt's output stays in the
// unit's journal. --props prints a mode's unit properties, one per line, for the gate's probe unit.
func cmdOsbuild(args []string) error {
	if len(args) < 2 || args[0] != "fetch" {
		return errors.New("osbuild: expected fetch lists|upgrade|full|plan|debs")
	}
	mode := args[1]
	fs := flag.NewFlagSet("osbuild fetch "+mode, flag.ContinueOnError)
	arch := fs.String("arch", "", "the box's Debian architecture")
	reinstall := fs.Bool("reinstall", false, "plan and debs: re-install named packages already at their version")
	props := fs.Bool("props", false, "print the unit properties of this mode and exit")
	if err := fs.Parse(args[2:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if *props {
		if _, ok := osplan.Timeouts[mode]; !ok {
			return fmt.Errorf("osbuild fetch: no mode %q", mode)
		}
		for _, p := range osplan.Props(mode) {
			fmt.Println(p)
		}
		return nil
	}
	return osplan.Run(mode, *arch, fs.Args(), *reinstall)
}

// applyBox is what cmdOsbuildApply runs, in this order: tests check that no mode does any work before the namespace check,
// the mounts and the lock.
var applyBox = struct {
	private func() error
	mount   func() (string, error)
	lock    func(wait bool) (func(), error)
	build   func(u gens.ApplyUnit, top string) error
	arm     func(b gens.Built, op, plan string, noReboot bool, top string) (*gens.Pending, error)
	disarm  func(gen, op, top string) error
	commit  func(gen, top string) error
	settle  func(top string) error
	fixGrub func() error
	save    func(gen string) error
}{gens.CheckPrivate, mountTop, gens.Lock, buildRow, gens.Arm, gens.Disarm, gens.Commit, gens.SettleBoot, gens.FixGrub, gens.SnapshotServices}

// mountTop mounts the btrfs top level at a fixed dir (gens.Mounts); the mounts exist only in the unit's namespace.
func mountTop() (string, error) {
	top := "/run/agentbox-os"
	if err := os.MkdirAll(top, 0o700); err != nil {
		return "", err
	}
	return top, gens.Mounts(top)
}

// cmdOsbuildApply is `agentbox osbuild apply`, the one command an osbuild-apply@ unit runs for rootd (§2, §3.3, #29), and
// the one writer of /bootpart but firstboot's mark-last-good (#740): with no mode flag it builds the generation, from a
// closure or with one unit enabled or disabled (#743), --arm sets its one-time boot up, --rollback does so for a kept
// generation, --disarm takes that back and deletes a generation that isn't kept, --commit makes the healthy trial the
// default, --settle ends a trial the box fell back from, deletes its system if it was an update's (#1167), and restores
// saved_entry, --fixgrub makes a stale grub.cfg anew, and --service-snapshots saves the state of the services that rootd
// stopped before an arm (#573). Each mode runs in the unit's private mount namespace, on gens.Mounts' view, and under gens'
// flock.
func cmdOsbuildApply(args []string) error {
	fs := flag.NewFlagSet("osbuild apply", flag.ContinueOnError)
	u := gens.ApplyUnit{Mode: gens.ApplyBuild}
	fs.StringVar(&u.Gen, "gen", "", "the generation, gen-N")
	fs.StringVar(&u.Op, "op", "", "the pending id of the row that holds the OS lock")
	fs.StringVar(&u.Closure, "closure", "", "build and arm: the closure hash the row binds")
	fs.StringVar(&u.Debs, "debs", "", "build: the dir of the row's checked .debs")
	fs.Int64Var(&u.Reserve, "reserve", 0, "build: the pool free space, in bytes, that stops it")
	fs.StringVar(&u.Entry, "entry", "", "arm and rollback: the generation's boot entry")
	fs.BoolVar(&u.NoReboot, "no-reboot", false, "arm and rollback: root makes the reboot into the trial")
	var base gens.Net
	fs.BoolVar(&base.Route, "base-route", false, "arm and rollback: the running generation has a default route")
	fs.BoolVar(&base.DNS, "base-dns", false, "arm and rollback: DNS answers it")
	fs.BoolVar(&base.Tailscale, "base-tailscale", false, "arm and rollback: its Tailscale is logged in")
	fs.BoolVar(&u.ServiceState, "service-state", false, "arm: the plan has ntfy or tailscale, so a fallback restores their state")
	fs.BoolVar(&u.BootChain, "boot-chain", false, "arm: the plan changes shim or GRUB, which the commit writes")
	fs.BoolVar(&u.NewKernel, "new-kernel", false, "arm: the plan has a kernel")
	fs.BoolVar(&u.Signed, "signed", false, "arm: an approver signed the plan, so its commit may write the boot loader")
	for _, act := range []string{"enable", "disable"} {
		fs.Func(act, "build: "+act+" this systemd `unit`, in place of a closure", func(v string) error {
			if u.Unit != "" {
				return errors.New("one unit at a time")
			}
			u.Action, u.Unit = act, v
			return nil
		})
	}
	back := fs.String("rollback", "", "set the kept generation gen-N up for one trial boot")
	var modes []string
	for _, m := range [][2]string{
		{gens.ApplyArm, "set the built generation up for one trial boot"},
		{gens.ApplyDisarm, "take the one-time boot back and delete the generation"},
		{gens.ApplyCommit, "make the booted trial, which health found healthy, the default"},
		{gens.ApplySettle, "end a trial the box fell back from, and restore saved_entry"},
		{gens.ApplyFixGrub, "run update-grub if grub.cfg names a file that is gone"},
		{gens.ApplyServiceSnapshots, "snapshot ntfy's and Tailscale's state, which rootd stopped, before the arm"},
	} {
		fs.BoolFunc(m[0], m[1], func(v string) error {
			if v != "true" {
				return errors.New("it takes no value")
			}
			modes = append(modes, m[0])
			return nil
		})
	}
	if err := parse(fs, args); err != nil {
		return err
	}
	if *back != "" {
		if u.Gen != "" {
			return errors.New("osbuild apply: --rollback names the generation, not --gen")
		}
		u.Gen, modes = *back, append(modes, gens.ApplyRollback)
	}
	if len(modes) > 1 {
		return fmt.Errorf("osbuild apply: one mode at a time, not --%s", strings.Join(modes, " --"))
	}
	if len(modes) == 1 {
		u.Mode = modes[0]
	}
	if u.Mode == gens.ApplyArm || u.Mode == gens.ApplyRollback || base != (gens.Net{}) {
		u.Base = &base
	}
	if _, err := u.Args(); err != nil {
		return err
	}
	b := applyBox
	if err := b.private(); err != nil {
		return fmt.Errorf("osbuild apply: %v", err)
	}
	top, err := b.mount()
	if err != nil {
		return err
	}
	gens.AfterDelete, gens.Alert, gens.Settled, gens.Record = qgroupCheck, alert, trialSettled, auditRecord
	holdSteps("osbuild apply")
	unlock, err := b.lock(true)
	if err != nil {
		return err
	}
	defer unlock()
	switch u.Mode {
	case gens.ApplyArm, gens.ApplyRollback:
		_, k, _ := gens.ParseEntry(u.Entry)
		plan := cmp.Or(u.Closure, u.Op) // a unit's row and a rollback's have no closure
		_, err := b.arm(gens.Built{Gen: u.Gen, Kernel: k, Entry: u.Entry, Base: u.Base, ServiceState: u.ServiceState, BootMarks: u.BootMarks, Rollback: u.Mode == gens.ApplyRollback}, u.Op, plan, u.NoReboot, top)
		return err
	case gens.ApplyDisarm:
		return b.disarm(u.Gen, u.Op, top)
	case gens.ApplyCommit:
		return b.commit(u.Gen, top)
	case gens.ApplySettle:
		return b.settle(top)
	case gens.ApplyFixGrub:
		return b.fixGrub()
	case gens.ApplyServiceSnapshots:
		return b.save(u.Gen)
	}
	return b.build(u, top)
}

// buildRow builds u's generation from what rootd wrote for it, the closure or the unit its row binds, and writes how that
// ended to os/result/<op>.json, where rootd reads it.
func buildRow(u gens.ApplyUnit, top string) error {
	b, err := func() (gens.Built, error) {
		raw, err := os.ReadFile(filepath.Join(gens.StateDir, gens.JobFile(u.Op)))
		if err != nil {
			return gens.Built{}, err
		}
		if u.Unit != "" {
			var b gens.UnitBound
			if err := json.Unmarshal(raw, &b); err != nil || b.Unit != u.Unit {
				return gens.Built{}, fmt.Errorf("the row's unit is %q, not %q (%v)", b.Unit, u.Unit, err)
			}
			return gens.Build(b.Job(u.Gen, u.Action), top)
		}
		c, err := osplan.LoadPlan(raw, u.Closure)
		if err != nil {
			return gens.Built{}, err
		}
		alloc, err := quota.AllocationDir()
		if err != nil {
			return gens.Built{}, err
		}
		j := c.Job(u.Gen, u.Debs, filepath.Dir(rootd.SnapshotRecord))
		j.Stop = func() error {
			free, err := quota.Free(alloc)
			if err == nil && free < uint64(u.Reserve) {
				err = fmt.Errorf("the pool has %d bytes free, below disk.reserve_bytes (%d): the build stops", free, u.Reserve)
			}
			return err
		}
		return gens.Build(j, top)
	}()
	if werr := gens.WriteResult(u.Op, b, err); werr != nil {
		return errors.Join(err, werr)
	}
	return err
}

// cmdMaint is agentbox-maint.service's root oneshot (#739): maint.run as uid 0 on rootd-admin.sock. Its first step
// refreshes the apt lists snapshot; an unreachable mirror is in rootd's reply and journal and fails no unit.
func cmdMaint(args []string) error {
	fs := flag.NewFlagSet("maint", flag.ContinueOnError)
	if err := parse(fs, args); err != nil {
		return err
	}
	line, err := adminLineFor(map[string]any{"op": "maint.run"}, "maint run", 30*time.Minute)
	fmt.Print(printable(string(line)))
	return err
}
