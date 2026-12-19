package main

import (
	"errors"
	"flag"
	"fmt"
	"time"

	"agentbox/internal/rootd/osplan"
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
