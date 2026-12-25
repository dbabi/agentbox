package main

import (
	"errors"
	"fmt"
	"log"
	"math"
	"os"

	"agentbox/internal/audit"
	"agentbox/internal/git"
	"agentbox/internal/ntfy"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/quota"
)

// osServiceState is `agentbox os service-state check ntfy|tailscale`, an ExecStartPre= of each one's unit (§3.3, #573).
func osServiceState(args []string) error {
	if len(args) != 2 || args[0] != "check" {
		return errors.New("os service-state: expected check ntfy|tailscale")
	}
	return serviceCheck(args[1])
}

// serviceCheck is an error while the service must stay down: this boot owes its state a snapshot or a restore, or
// reconcile could not set ntfy up.
func serviceCheck(name string) error {
	if err := gens.CheckService(name); err != nil || name != "ntfy" {
		return err
	}
	return ntfy.Ready()
}

// serviceHealth is the same check for os health: no trial commits with a service that it keeps down.
func serviceHealth() (bad []string) {
	for _, s := range gens.Services {
		if err := serviceCheck(s.Name); err != nil {
			bad = append(bad, err.Error())
		}
	}
	return bad
}

// tailscaleDropIn keeps Tailscale's daemon down like ntfy's own drop-in does ntfy. A box without Tailscale has it too, for
// the generation that installs it.
const tailscaleDropIn = `# Written by agentbox-reconcile (ARCHITECTURE.md §3.3).
[Service]
ExecStartPre=+/var/lib/agentbox/current/bin/agentbox os service-state check tailscale
`

// settleServices is reconcile's first step (§3.3 steps 5 to 7, #573): it gives the state of ntfy and Tailscale the snapshot
// or the restore that this boot owes it, before quota.Ensure limits the subvolume that is then live and before either
// starts. What fails there fails no reconcile: serviceCheck keeps that service down, and the trial from its commit.
// Without the drop-ins nothing would ask it, so an error in writing them does.
func settleServices() error {
	holdSteps("reconcile")
	if err := gens.SettleServices(); err != nil {
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: the state of a packaged service is not what this boot needs, so it stays down: %v\n", err)
	}
	changed, err := gens.WriteIfChanged("/etc/systemd/system/tailscaled.service.d/50-agentbox.conf", tailscaleDropIn, 0o644)
	if err == nil && changed {
		_, err = quota.Run("systemctl", "daemon-reload")
	}
	return errors.Join(err, ntfy.Guard())
}

// ownStores gives each subvolume that one service alone reads and writes to that service's user, mode 0700: git/ to
// agentbox-git, and state/ and memory/, agentboxd's databases, to agentbox (#950). quota.Ensure made them root's, and only
// there: a tmpfiles.d line could leave a plain directory, which it refuses.
func ownStores() error {
	state, memory := quota.Agentbox+"/state", quota.Agentbox+"/memory"
	for _, s := range []struct{ dir, user string }{{git.Root, "agentbox-git"}, {state, "agentbox"}, {memory, "agentbox"}} {
		if err := ownStore(s.dir, s.user); err != nil {
			return fmt.Errorf("%s: %v", s.dir, err)
		}
	}
	return noCow(memory)
}

func ownStore(dir, user string) error {
	uid, gid, err := uidOf(user)
	if err != nil {
		return fmt.Errorf("no %s user (sysusers.d/agentbox.conf): %v", user, err)
	}
	if uid > math.MaxInt32 || gid > math.MaxInt32 { // Lchown takes ints, and -1 there means "unchanged"
		return fmt.Errorf("%s's uid %d or gid %d is out of range", user, uid, gid)
	}
	if err := os.Lchown(dir, int(uid), int(gid)); err != nil {
		return err
	}
	return os.Chmod(dir, 0o700)
}

// noCow sets the flag of chattr +C on dir while it is empty, and reads it back: btrfs then writes each file made in it in
// place (ARCHITECTURE.md §8). The flag changes nothing for a file that is there already, so with one in dir a missing flag
// is only logged.
func noCow(dir string) error {
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	v, err := audit.GetFlags(f)
	if err == nil && v&audit.FlagNoCow == 0 {
		if names, _ := f.Readdirnames(1); len(names) > 0 {
			log.Printf("%s lacks the flag of chattr +C, and has files already: btrfs copies what is written in them", dir)
			return nil
		}
		if err = audit.AddFlags(f, audit.FlagNoCow); err == nil {
			v, err = audit.GetFlags(f)
		}
		if err == nil && v&audit.FlagNoCow == 0 {
			err = errors.New("the flag reads back unset")
		}
	}
	if err != nil {
		return fmt.Errorf("%s: chattr +C: %v", dir, err)
	}
	return nil
}

// setupNtfy is reconcile's last step (§2). A failure keeps ntfy alone down (ntfy.Ready), and every agentbox unit starts.
// Before firstboot is done it fails reconcile too: firstboot starts that again until it ends well.
func setupNtfy() error {
	err := gens.CheckService("ntfy") // while a restore is owed, its user.db is the failed trial's
	if err == nil {
		err = ntfy.Setup()
	}
	if _, serr := os.Stat(firstbootDone); err != nil && serr == nil {
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: ntfy stays down: %v\n", err)
		return nil
	}
	return err
}
