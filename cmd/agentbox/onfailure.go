package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"agentbox/internal/onfailure"
	"agentbox/internal/rootd/gens"
)

// cmdOnfailure is onfailure.set's CLI (#755): set --agent A [--cli C] names the agent whose tasks triage each failed
// agentbox unit, and set --off names none.
func cmdOnfailure(args []string) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New("onfailure: expected set")
	}
	fs := flag.NewFlagSet("onfailure set", flag.ContinueOnError)
	agent := fs.String("agent", "", "the active agent whose tasks triage each failed unit")
	cli := fs.String("cli", "", "the CLI its triage tasks run: claude (the default) or codex")
	off := fs.Bool("off", false, "no triage agent: a failed unit only alerts")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *off == (*agent != "") || *off && *cli != "" {
		return errors.New("onfailure set: give --agent A [--cli claude|codex], or --off alone")
	}
	req := map[string]any{"op": "onfailure.set", "args": map[string]any{}}
	if *agent != "" {
		a := map[string]any{"agent": *agent}
		if *cli != "" {
			a["cli"] = *cli
		}
		req["args"] = a
	}
	if err := adminCall(req, "onfailure set"); err != nil {
		return err
	}
	if *agent != "" {
		fmt.Fprintf(os.Stderr, "agentbox: each triage task starts tainted, so %s's workspace turns tainted at its first one, and its next tasks start tainted until a human clears that taint\n", *agent)
	}
	return nil
}

// unitsBox is what checkUnits reads and calls on the box; tests replace each part.
var unitsBox = struct {
	units func() ([]string, error)
	show  func(units []string) ([]byte, error)
	boot  func() (string, error)
	send  func(s onfailure.Struct) ([]byte, error) // one unit.failed on rootd-admin.sock: rootd's reply line
	state string                                   // units.json
}{releaseUnitFiles, showUnits, bootID, sendUnitFailed, onfailure.Path}

// releaseUnitFiles are the running release's units: <release>/bin/agentbox, then <release>/systemd.
func releaseUnitFiles() ([]string, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	return onfailure.ReleaseUnits(filepath.Join(filepath.Dir(filepath.Dir(exe)), "systemd"))
}

// showUnits is systemctl show of onfailure.Props for units, its timestamps in microseconds, in one call.
func showUnits(units []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "systemctl", append([]string{"show", "--timestamp=us+utc", "-p", onfailure.Props, "--"}, units...)...).Output()
}

// bootID is this boot's id: units.json's counts hold only for the boot that wrote them.
func bootID() (string, error) {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b)), err
}

// sendUnitFailed sends one struct as unit.failed and returns rootd's reply line, nil when rootd didn't answer.
func sendUnitFailed(s onfailure.Struct) ([]byte, error) {
	line, err := adminLineFor(map[string]any{"op": "unit.failed", "struct": s}, "unit.failed", 10*time.Second)
	if line != nil {
		return line, nil // an answer: the caller reads it, refusal or not
	}
	return nil, err
}

// checkUnits is the health check's unit step (#755): each release unit's failure or restart since the last run goes to
// rootd as unit.failed, from uid 0, and units.json takes the units' values only once rootd took or refused every one.
// A run while rootd is down, or that rootd answers with an error, leaves the file as it was, so the next run sends
// them again; rootd takes a struct it has as the one it has. It only logs: no unit check stops the generation checks.
func checkUnits() {
	b := unitsBox
	units, err := b.units()
	var out []byte
	if err == nil {
		out, err = b.show(units)
	}
	var cur []onfailure.Unit
	if err == nil {
		cur, err = onfailure.ParseShow(out)
	}
	var boot string
	if err == nil {
		boot, err = b.boot()
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: health: units not checked: %v\n", err)
		return
	}
	last := onfailure.ReadState(b.state, boot)
	for _, s := range onfailure.Diff(last, cur) {
		line, err := b.send(s)
		var rep struct {
			OK     bool   `json:"ok"`
			Reason string `json:"reason"`
			Queued bool   `json:"queued"`
		}
		if err == nil {
			err = json.Unmarshal(line, &rep)
		}
		switch what := fmt.Sprintf("%s %s (exit code %d, signal %d, restarts %d)", s.Unit, s.Result, s.ExitCode, s.Signal, s.Timestamps.Restarts); {
		case err != nil || !rep.OK && rep.Reason != "refused":
			fmt.Fprintf(os.Stderr, "agentbox: health: %s not taken by rootd: %v %s; units.json stays as it was, so the next run sends it again\n",
				what, err, printable(string(bytes.TrimSpace(line))))
			return
		case !rep.OK:
			fmt.Fprintf(os.Stderr, "agentbox: health: rootd refused %s: %s\n", what, printable(string(bytes.TrimSpace(line))))
		default:
			fmt.Fprintf(os.Stderr, "agentbox: health: %s sent to rootd; triage queued: %v\n", what, rep.Queued)
		}
	}
	next := onfailure.Record(boot, cur)
	if reflect.DeepEqual(next, last) {
		return
	}
	j, _ := json.Marshal(next)
	err = os.MkdirAll(filepath.Dir(b.state), 0o700) // os/, as gens.Lock makes it: this step runs before the lock
	if err == nil {
		err = gens.WriteAtomic(b.state, append(j, '\n'), 0o600)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: health: %s not written: %v; the next run sends its failures again\n", b.state, err)
	}
}
