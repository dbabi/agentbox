package gens

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"time"

	"agentbox/internal/ops"
)

// The modes of `agentbox osbuild apply`, which only an osbuild-apply@<gen-M> unit runs (§2, #29): rootd's sandbox keeps
// /bootpart read-only, so root in a transient unit makes every write there, each under Lock and on Mounts' view of the
// box. Build, arm, rollback and disarm are steps of a row, which they name: a rollback arms a kept generation (#743).
// Commit makes the healthy trial the default, settle ends a trial the box fell back from and restores saved_entry, and
// fixgrub makes a stale grub.cfg anew: rootd starts these when a health report or the state on disk calls for one (#740).
// Service-snapshots saves the state of the Services that rootd stopped, before an arm (#573).
const (
	ApplyBuild            = "build"
	ApplyArm              = "arm"
	ApplyRollback         = "rollback"
	ApplyDisarm           = "disarm"
	ApplyCommit           = "commit"
	ApplySettle           = "settle"
	ApplyFixGrub          = "fixgrub"
	ApplyServiceSnapshots = "service-snapshots"
)

// applyTimeouts are each mode's RuntimeMaxSec. A build installs a closure of up to 1024 packages and remakes the initrds;
// each mode may first wait for the lock, and a disarm or a commit waits for Linux to drop the subvolumes it deleted. Both
// services are down while their snapshots are taken.
var applyTimeouts = map[string]time.Duration{ApplyBuild: 2 * time.Hour, ApplyArm: 30 * time.Minute, ApplyRollback: 30 * time.Minute,
	ApplyDisarm: 30 * time.Minute, ApplyCommit: 30 * time.Minute, ApplySettle: 30 * time.Minute, ApplyFixGrub: 30 * time.Minute,
	ApplyServiceSnapshots: 5 * time.Minute}

// ApplyUnit is one osbuild-apply@<Gen> run. One unit name for every mode of a generation: no two run at once.
type ApplyUnit struct {
	Mode, Gen    string
	Op           string // build, arm, rollback, disarm: the row that holds the OS lock
	Exe          string // the agentbox binary: the running release's
	Closure      string // build, arm: the closure hash os/plans/<op>.json must have, which pending.json names as the plan; "" for a unit's (#743)
	Debs         string // build: the row's .debs, cas/debs/<digest>
	Reserve      int64  // build: disk.reserve_bytes, the pool free space the build stops at
	Action, Unit string // build, in place of Closure, Debs and Reserve: enable or disable, and the systemd unit (#743)
	Entry        string // arm: the boot entry the build's result names; rollback: Gen's
	NoReboot     bool   // arm, rollback: root reboots the box itself (os apply --no-reboot)
	Base         *Net   // arm, rollback: what the network gives the base, which this unit, with no network of its own, can't read
	ServiceState bool   // arm: the build's result says that the plan has one of Services
	BootMarks           // arm: the result's, and whether an approver signed the row
}

var (
	reApplyOp   = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	reApplyHash = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reApplyPath = regexp.MustCompile(`^(/[A-Za-z0-9._+~-]+)+$`)
)

// UnitName is the unit that runs each of gen's modes.
func UnitName(gen string) string { return "osbuild-apply@" + gen + ".service" }

// Args are the words after `agentbox osbuild apply`, each checked: rootd's for the unit, and the unit's own again.
func (u ApplyUnit) Args() ([]string, error) {
	_, okGen := GenNum(u.Gen)
	arms := u.Mode == ApplyArm || u.Mode == ApplyRollback
	row := arms || u.Mode == ApplyBuild || u.Mode == ApplyDisarm
	if !okGen || applyTimeouts[u.Mode] == 0 || row != reApplyOp.MatchString(u.Op) || !row && u.Op != "" ||
		(u.NoReboot || u.Base != nil) && !arms || (u.ServiceState || u.BootMarks != (BootMarks{})) && u.Mode != ApplyArm || u.Unit != "" && u.Mode != ApplyBuild {
		return nil, fmt.Errorf("osbuild-apply: bad unit %q %q %q, no reboot %v, base %v, service state %v, %+v, for unit %q", u.Mode, u.Gen, u.Op, u.NoReboot, u.Base, u.ServiceState, u.BootMarks, u.Unit)
	}
	a := []string{"--gen", u.Gen}
	if !row {
		return append(a, "--"+u.Mode), nil
	}
	a = append(a, "--op", u.Op)
	switch u.Mode {
	case ApplyBuild:
		if u.Unit != "" {
			if u.Action != "enable" && u.Action != "disable" || !ops.KindUnit.Valid(u.Unit) || u.Closure != "" || u.Debs != "" {
				return nil, fmt.Errorf("osbuild-apply build: bad action %q or unit %q, or a closure %q or .debs %q beside them", u.Action, u.Unit, u.Closure, u.Debs)
			}
			return append(a, "--"+u.Action, u.Unit), nil
		}
		if !reApplyHash.MatchString(u.Closure) || !reApplyPath.MatchString(u.Debs) || u.Reserve < 0 {
			return nil, fmt.Errorf("osbuild-apply build: bad closure %q, .debs %q or reserve %d", u.Closure, u.Debs, u.Reserve)
		}
		return append(a, "--closure", u.Closure, "--debs", u.Debs, "--reserve", strconv.FormatInt(u.Reserve, 10)), nil
	case ApplyArm, ApplyRollback:
		if g, _, ok := ParseEntry(u.Entry); !ok || g != u.Gen || u.Base == nil || u.Closure != "" && (u.Mode == ApplyRollback || !reApplyHash.MatchString(u.Closure)) {
			return nil, fmt.Errorf("osbuild-apply %s: bad entry %q, closure %q or base %v", u.Mode, u.Entry, u.Closure, u.Base)
		}
		if a = append(a, "--arm"); u.Mode == ApplyRollback {
			a = []string{"--rollback", u.Gen, "--op", u.Op}
		}
		if u.Closure != "" {
			a = append(a, "--closure", u.Closure)
		}
		a = append(a, "--entry", u.Entry)
		for _, f := range []struct {
			on   bool
			word string
		}{{u.Base.Route, "--base-route"}, {u.Base.DNS, "--base-dns"}, {u.Base.Tailscale, "--base-tailscale"}, {u.NoReboot, "--no-reboot"},
			{u.ServiceState, "--service-state"}, {u.BootChain, "--boot-chain"}, {u.NewKernel, "--new-kernel"}, {u.Signed, "--signed"}} {
			if f.on {
				a = append(a, f.word)
			}
		}
		return a, nil
	}
	return append(a, "--disarm"), nil
}

// Argv is the unit's systemd-run. PrivateMounts is what Mounts needs: none of its mounts, nor the nspawn's, shows on the
// host. The network is private: an approved closure is on the box already, and no maintainer script's host helper needs
// one. There is no --pipe: apt's and dpkg's output goes only to the journal, under the container's gen-N.scope.
func (u ApplyUnit) Argv() ([]string, error) {
	args, err := u.Args()
	if err != nil {
		return nil, err
	}
	if !reApplyPath.MatchString(u.Exe) {
		return nil, fmt.Errorf("osbuild-apply: bad path %q", u.Exe)
	}
	a := []string{"systemd-run", "--unit=" + UnitName(u.Gen), "--quiet", "--wait", "--collect", "--service-type=exec",
		"-p", "PrivateMounts=yes", "-p", "PrivateNetwork=yes", "-p", "Delegate=yes", // systemd-nspawn makes its own cgroups
		"-p", "RuntimeMaxSec=" + strconv.Itoa(int(applyTimeouts[u.Mode].Seconds())), u.Exe, "osbuild", "apply"}
	return append(a, args...), nil
}

// RunApply runs u and waits for it. Its error holds systemd-run's words alone: what the build says is in its Result and
// the unit's journal.
func RunApply(u ApplyUnit) error {
	argv, err := u.Argv()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), applyTimeouts[u.Mode]+time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s (%s): %v: %.1024q", UnitName(u.Gen), u.Mode, err, bytes.TrimSpace(out))
	}
	return nil
}

// ErrHostMounts is CheckPrivate's error in the host's own mount namespace.
var ErrHostMounts = errors.New("this runs only in a private mount namespace, as its osbuild-apply@ unit has: its mounts would show on the host")

// CheckPrivate is every mode's first check: the process is not in PID 1's mount namespace. Mounts' bind of /bootpart hides
// the booted /boot/grub and ESP from deletes under gens/, and on the host's own view it would stay there after the
// command.
func CheckPrivate() error {
	self, err := os.Readlink(filepath.Join(procDir, "self/ns/mnt"))
	if err != nil {
		return err
	}
	init, err := os.Readlink(filepath.Join(procDir, "1/ns/mnt"))
	if err != nil {
		return err
	}
	if self == init {
		return ErrHostMounts
	}
	return nil
}

// Result is os/result/<op>.json, how a build ended: rootd reads it by its row's id, also after a restart. ServiceState
// and BootMarks are Built's, for the arm.
type Result struct {
	OK           bool   `json:"ok"`
	Entry        string `json:"entry"`
	Error        string `json:"error"`
	ServiceState bool   `json:"serviceState,omitempty"`
	BootMarks
}

// maxResult bounds a result's error text, which can quote apt's whole simulation.
const maxResult = 4096

// ResultFile is where the build of row op writes its Result, and JobFile the closure it builds, P's bound inputs as
// rootd.db keeps them, which rootd writes for it: names under StateDir.
func ResultFile(op string) string { return filepath.Join("result", op+".json") }
func JobFile(op string) string    { return filepath.Join("plans", op+".json") }

// WriteResult writes row op's result: b, or err's text.
func WriteResult(op string, b Built, err error) error {
	r := Result{OK: err == nil, Entry: b.Entry, ServiceState: b.ServiceState, BootMarks: b.BootMarks}
	if err != nil {
		if r.Error = err.Error(); len(r.Error) > maxResult {
			r.Error = r.Error[:maxResult]
		}
	}
	j, _ := json.Marshal(r)
	p := filepath.Join(StateDir, ResultFile(op))
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	return WriteAtomic(p, append(j, '\n'), 0o600)
}
