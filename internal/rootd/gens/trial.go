package gens

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Arm sets generation b, which Build made or a rollback goes back to, up for one trial boot (§3.3 step 5). It is the last
// step before the reboot: an armed trial boots at the next reboot of any cause, and rootd commits it once health finds it
// healthy. op is the row that holds rootd's os_lock, plan names what it does, a closure or op itself, and noReboot says
// that root makes that reboot. An error discards the gen-M that Build made, except a next_entry write that may have landed:
// then Arm returns the trial, still pending, with the error.
func Arm(b Built, op, plan string, noReboot bool, top string) (*Pending, error) {
	p, err := arm(b, op, plan, noReboot, top)
	switch {
	case err == nil || p != nil:
	case b.Rollback:
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: no rollback to %s: %v\n", b.Gen, err)
		alert("", "agentbox: os apply", "an OS rollback did not start: the box keeps running the committed generation")
	default:
		err = discardBuild(top, b.Gen, b.Release, err)
	}
	return p, err
}

func arm(b Built, op, plan string, noReboot bool, top string) (*Pending, error) {
	if p, err := Settle(); err != nil {
		return nil, err
	} else if p != nil {
		return nil, fmt.Errorf("%w (%s)", ErrBusy, p.Entry)
	}
	if b.ServiceState && !noReboot { // an armed trial can boot at any reboot: only root's own takes the snapshots in its boot
		for _, s := range Services {
			if there, err := snapshotThere(s.pre(b.Gen)); err != nil || !there {
				return nil, fmt.Errorf("%s has no snapshot of its state from before %s: nothing armed (%v)", s.Name, b.Gen, err)
			}
		}
	}
	cur, c, err := onCommitted()
	if err != nil {
		return nil, err
	}
	if b.Rollback {
		if err := readyRollback(b, top); err != nil {
			return nil, err
		}
	}
	if err := restoreSaved(c); err != nil {
		return nil, err
	}
	logf("update-grub")
	if err := UpdateGrub(); err != nil {
		return nil, err
	}
	if err := GrubHasEntry(b.Entry); err != nil {
		return nil, err
	}
	logf("boot once: %s", b.Entry)
	syscall.Sync()
	bid, err := BootID()
	if err != nil {
		return nil, err
	}
	p := &Pending{Gen: b.Gen, Kernel: b.Kernel, Entry: b.Entry, Plan: plan, BootID: bid, Op: op, Replaces: cur, NoReboot: noReboot, Base: b.Base, ServiceState: b.ServiceState,
		Release: b.Release, BootMarks: b.BootMarks}
	pb, _ := json.Marshal(p)
	if err := WriteAtomic(filepath.Join(StateDir, "pending.json"), append(pb, '\n'), 0o600); err != nil {
		return nil, err
	}
	if err := SetGrubEnv("next_entry", b.Entry); err != nil {
		// past the rename GRUB may boot gen-M: keep it pending, the state a power cut here leaves; Settle ends it
		if env, rerr := ReadGrubEnv(); rerr != nil || env["next_entry"] == b.Entry {
			return p, fmt.Errorf("%v; %s stays pending: the next boot tries it once or falls back", err, b.Entry)
		}
		os.Remove(filepath.Join(StateDir, "pending.json"))
		return nil, err
	}
	return p, nil
}

// readyRollback checks that b can still boot as its row bound it, and deletes every service snapshot from before a trial: a
// rollback takes none, and restores no service's state, whether it commits or the box falls back (#743).
func readyRollback(b Built, top string) error {
	all, err := Generations(top)
	if err != nil {
		return err
	}
	k, why, err := Target(b.Gen, all)
	if err != nil {
		return err
	}
	if why == "" && k != b.Kernel {
		why = b.Gen + ": its newest kernel is " + k + ", not " + b.Kernel
	}
	if why != "" {
		return errors.New(why)
	}
	if _, err := os.Stat(filepath.Join(top, "@"+b.Gen)); err != nil {
		return err
	}
	ids, err := pruneServices(false)
	return errors.Join(err, afterDelete(ids...))
}

// restoreSaved makes the committed entry c grubenv's saved_entry, GRUB's default and 09_agentbox's one-shot fallback. An
// emptied grubenv, which boots c through the committed file, has none.
func restoreSaved(c string) error {
	env, err := ReadGrubEnv()
	if err != nil || env["saved_entry"] == c {
		return err
	}
	logf("grubenv: saved_entry is %q again, not %q", c, env["saved_entry"])
	return SetGrubEnv("saved_entry", c)
}

// SettleBoot is what a boot leaves to settle (§3.3 steps 6 and 8): it ends a trial the box fell back from, and on the
// committed generation restores saved_entry and says whether a new boot loader booted the box (settleChain, #742). A
// running trial's grubenv is its commit's. Then the system of an update that failed goes: no row has a --disarm that deletes
// it, and agentbox can't run in it, as the data is the older release's again. top is the mounted btrfs top level.
func SettleBoot(top string) error {
	was, err := ReadPending()
	if err != nil {
		return err
	}
	if _, err := Settle(); err != nil {
		return err
	}
	gen, k, err := Booted()
	if err != nil {
		return err
	}
	c, err := CommittedEntry()
	if err != nil || c != Entry(gen, k) {
		return err
	}
	err = errors.Join(restoreSaved(c), settleChain())
	if was != nil && was.Release != "" {
		err = errors.Join(err, PruneGens(top))
	}
	return err
}

// Disarm ends row op's generation gen with no reboot (#29): one its reboot never came for, one that was built and never
// armed, or one whose trial failed, which leaves its subvolume to it. It takes the one-time boot back before anything
// else, so a cut in here leaves the trial armed and pending, and a rerun ends it; then gen-M goes, unless retention keeps
// it, as it does a rollback's (drop). It never touches the booted or the committed generation, or another trial.
func Disarm(gen, op, top string) error {
	cur, k, err := Booted()
	if err != nil {
		return err
	}
	c, err := CommittedEntry()
	if err != nil {
		return err
	}
	if cg, _, _ := ParseEntry(c); gen == cur || gen == cg {
		return fmt.Errorf("%s is the booted or the committed generation: nothing disarmed", gen)
	}
	p, err := ReadPending()
	if err != nil {
		return err
	}
	if p != nil {
		if p.Gen != gen || p.Op != op {
			return fmt.Errorf("pending.json holds trial %s of %q, not %s of %q: nothing disarmed", p.Entry, p.Op, gen, op)
		}
		if err := endTrial(p, Entry(cur, k)); err != nil {
			return err
		}
		fmt.Fprintf(os.Stderr, "agentbox: ALERT: trial %s disarmed: the box never rebooted into it\n", p.Entry)
		alertEnd(p.Release, "is taken back, as no restart came: the release from before runs on",
			"os apply took back a one-time boot that no reboot came for: the box keeps running the committed generation")
	}
	return drop(top, gen)
}

// endTrial takes trial p off grubenv, records it in failed/<gen>.json, with what the box booted, and then drops
// pending.json (§3.3 step 6). A service's state from before p that is not restored keeps p pending: a restore runs for a
// pending trial alone, and not in a boot of p's generation, here with another kernel.
func endTrial(p *Pending, booted string) error {
	// GRUB reads /bootpart without replaying its journal: a cut inside SetGrubEnv can boot the old grubenv while the
	// one Linux reads still arms the trial (next_entry) or makes it the default (saved_entry). This runs before
	// failed/ and pending.json change, so a cut in here either boots the trial, still pending, or runs this again.
	env, err := ReadGrubEnv()
	if err != nil {
		return err
	}
	if env["next_entry"] == p.Entry {
		if err := SetGrubEnv("next_entry", ""); err != nil {
			return err
		}
	}
	if env["saved_entry"] == p.Entry {
		c, err := CommittedEntry()
		if err != nil {
			return err
		}
		if err := SetGrubEnv("saved_entry", c); err != nil {
			return err
		}
	}
	for _, s := range Services {
		if c, err := s.copies(p); err != nil {
			return err
		} else if c != nil && c.pre && !c.failed {
			return fmt.Errorf("the trial %s stays pending: %s's state from before it is not restored", p.Entry, s.Name)
		}
	}
	rec, _ := json.Marshal(Failed{Entry: p.Entry, Plan: p.Plan, Op: p.Op, Booted: booted, At: time.Now().UTC().Format(time.RFC3339)})
	if err := os.MkdirAll(filepath.Join(StateDir, "failed"), 0o700); err != nil {
		return err
	}
	if err := WriteAtomic(filepath.Join(StateDir, "failed", p.Gen+".json"), append(rec, '\n'), 0o600); err != nil {
		return err
	}
	return os.Remove(filepath.Join(StateDir, "pending.json"))
}

// Failed is failed/<gen>.json: a trial that never committed, whose row it was, and the entry the box booted, or ran,
// instead.
type Failed struct {
	At     string `json:"at"`
	Booted string `json:"booted"`
	Entry  string `json:"entry"`
	Op     string `json:"op,omitempty"`
	Plan   string `json:"plan"`
}

// ReadFailed reads gen's failed/ record, nil if there is none.
func ReadFailed(gen string) (*Failed, error) {
	b, err := os.ReadFile(filepath.Join(StateDir, "failed", gen+".json"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var f Failed
	if err == nil {
		err = json.Unmarshal(b, &f)
	}
	if err != nil {
		return nil, fmt.Errorf("failed/%s.json: %v", gen, err)
	}
	return &f, nil
}
