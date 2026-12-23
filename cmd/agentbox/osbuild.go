package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
	"agentbox/internal/rootd/quota"
)

// cmdOsbuild is `agentbox osbuild fetch lists|plan|debs`, the one command an osbuild-fetch@ unit runs (#739): apt
// against the unit's work dir and the apt config bound at /etc/apt. rootd and the root CLI start the unit and read what
// it wrote; apt's output stays in the unit's journal. --props prints a mode's unit properties, one per line, for the
// gate's probe unit.
func cmdOsbuild(args []string) error {
	if len(args) < 2 || args[0] != "fetch" {
		return errors.New("osbuild: expected fetch lists|plan|debs")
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
	arm     func(b gens.Built, op, plan, top string) (*gens.Pending, error)
	disarm  func(gen, op, top string) error
}{gens.CheckPrivate, mountTop, gens.Lock, buildRow, gens.Arm, gens.Disarm}

// cmdOsbuildApply is `agentbox osbuild apply`, the one command an osbuild-apply@ unit runs for rootd (§2, §3.3, #29):
// with no mode flag it builds the generation, --arm sets its one-time boot up and --disarm takes that back and deletes
// it. Each mode runs in the unit's private mount namespace, on gens.Mounts' view, and under gens' flock, which a health
// run holds for seconds.
func cmdOsbuildApply(args []string) error {
	fs := flag.NewFlagSet("osbuild apply", flag.ContinueOnError)
	u := gens.ApplyUnit{Mode: gens.ApplyBuild}
	fs.StringVar(&u.Gen, "gen", "", "the generation, gen-N")
	fs.StringVar(&u.Op, "op", "", "the pending id of the row that holds the OS lock")
	fs.StringVar(&u.Closure, "closure", "", "build and arm: the closure hash the row binds")
	fs.StringVar(&u.Debs, "debs", "", "build: the dir of the row's checked .debs")
	fs.Int64Var(&u.Reserve, "reserve", 0, "build: the pool free space, in bytes, that stops it")
	fs.StringVar(&u.Entry, "entry", "", "arm: the boot entry the build named")
	arm := fs.Bool("arm", false, "set the built generation up for one trial boot")
	disarm := fs.Bool("disarm", false, "take the one-time boot back and delete the generation")
	if err := parse(fs, args); err != nil {
		return err
	}
	switch {
	case *arm && *disarm:
		return errors.New("osbuild apply: --arm or --disarm, not both")
	case *arm:
		u.Mode = gens.ApplyArm
	case *disarm:
		u.Mode = gens.ApplyDisarm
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
	gens.AfterDelete, gens.Alert, gens.Settled = qgroupCheck, alert, trialSettled
	unlock, err := b.lock(true)
	if err != nil {
		return err
	}
	defer unlock()
	switch u.Mode {
	case gens.ApplyArm:
		_, k, _ := gens.ParseEntry(u.Entry)
		_, err := b.arm(gens.Built{Gen: u.Gen, Kernel: k, Entry: u.Entry}, u.Op, u.Closure, top)
		return err
	case gens.ApplyDisarm:
		return b.disarm(u.Gen, u.Op, top)
	}
	return b.build(u, top)
}

// buildRow builds u's generation from the closure rootd wrote for it, and writes how that ended to os/result/<op>.json,
// where rootd reads it.
func buildRow(u gens.ApplyUnit, top string) error {
	b, err := func() (gens.Built, error) {
		raw, err := os.ReadFile(filepath.Join(gens.StateDir, gens.JobFile(u.Op)))
		if err != nil {
			return gens.Built{}, err
		}
		c, err := osplan.ParseBound(raw)
		if err != nil {
			return gens.Built{}, err
		}
		if c.ClosureHash != u.Closure {
			return gens.Built{}, fmt.Errorf("the closure is %s, not the bound %s", c.ClosureHash, u.Closure)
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
