package gens

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

// An update of agentbox in place (#1167) is a trial whose generation is for a new release: pending.json names it (Release).
// In the trial's boot agentbox-release.sh copies the older release's data to os/before, and os/data-release says so.
var (
	releasesDir = "/var/lib/agentbox/releases"
	currentLink = "/var/lib/agentbox/current"
)

// UpdatePlan begins the plan of an update's trial, before the new release's name: failed/<gen>.json keeps it.
const UpdatePlan = "agentbox "

// Update is one update of agentbox to another release, which ArmUpdate prepares.
type Update struct {
	From, To string       // the release that runs, and the one that comes
	Dir      string       // where the new one's archive is unpacked
	LastGen  int          // the highest number that rootd has given a generation
	Base     *Net         // what the network gives the running system
	Busy     func() error // why the box can't take an update now; asked again right before the arm
}

// UpdateReady says why the generations or the data can't take an update from release from now. It changes nothing.
func UpdateReady(from string) error {
	if p, err := ReadPending(); err != nil {
		return err
	} else if p != nil {
		over, _, err := p.over()
		if err == nil && !over { // Build ends one that is over, as rootd may be down, and this update its repair
			err = fmt.Errorf("%w (%s)", ErrBusy, p.Entry)
		}
		if err != nil {
			return err
		}
	}
	if _, _, err := onCommitted(); err != nil {
		return err
	}
	rec, err := os.ReadFile(filepath.Join(StateDir, "data-release"))
	if errors.Is(err, fs.ErrNotExist) { // a release from before the record
		return nil
	}
	if want := "release=" + from + "\n"; err == nil && string(rec) != want {
		err = fmt.Errorf("the data is not agentbox %s's: os/data-release says %q", from, rec)
	}
	return err
}

// ArmUpdate does all of update u that comes before the restart, and returns the trial that the next boot tries once. It
// puts the new release on the disk and into a clone of the running generation. Every kept generation gets the check of
// whose the data is (agentbox-release.sh), the running one last. Up to the arm each boot is one of the older release, and
// nothing of its data has changed. Any failure before that discards the clone. Root makes the reboot, so a trial's first
// boot takes the services' snapshots. top is the mounted btrfs top level.
func ArmUpdate(u Update, top string) (*Pending, error) {
	if err := errors.Join(UpdateReady(u.From), u.Busy()); err != nil {
		return nil, err
	}
	cur, _, err := Booted()
	if err != nil {
		return nil, err
	}
	status, err := os.ReadFile(dpkgStatus)
	if err != nil {
		return nil, err
	}
	all, err := Generations(top)
	if err != nil {
		return nil, err
	}
	// the trial's first boot reads it: without it that boot can't tell whose the data is, and fails
	if err := WriteAtomic(filepath.Join(StateDir, "data-release"), []byte("release="+u.From+"\n"), 0o644); err != nil {
		return nil, err
	}
	failed, _ := filepath.Glob(filepath.Join(StateDir, "failed", "gen-*.json"))
	m := Gen(max(LastGen(all, failed), u.LastGen) + 1)
	b, err := Build(Job{Gen: m, BaseGen: cur, BaseDpkg: Hash(status), Release: u.To, ReleaseDir: u.Dir}, top)
	if err != nil {
		return nil, err
	}
	b.Base = u.Base
	if err = giveCheck(top, m, cur, u.From); err == nil {
		hold("arm")
		err = u.Busy()
	}
	if err != nil {
		return nil, discardBuild(top, m, u.To, err)
	}
	return Arm(b, "", UpdatePlan+u.To, true, top)
}

// giveCheck puts the release check of generation m, which has the new release's, into every other generation on the disk,
// into cur, which runs, last. One with no /etc/agentbox-release is from before that file: it is for release from.
func giveCheck(top, m, cur, from string) error {
	all, err := Generations(top)
	if err != nil {
		return err
	}
	var others []string
	for _, n := range all {
		if g := Gen(n); g != m && g != cur {
			others = append(others, g)
		}
	}
	for _, g := range append(others, cur) {
		logf("release check -> %s", g)
		root := filepath.Join(top, "@"+g)
		if _, err := os.Lstat(filepath.Join(root, "etc/agentbox-release")); errors.Is(err, fs.ErrNotExist) {
			if err := WriteAtomic(filepath.Join(root, "etc/agentbox-release"), []byte(from+"\n"), 0o644); err != nil {
				return err
			}
		} else if err != nil {
			return err
		}
		for _, f := range []struct {
			name string
			mode os.FileMode
		}{{"usr/local/sbin/agentbox-release", 0o755}, {"etc/systemd/system/agentbox-release.service", 0o644}} {
			b, err := os.ReadFile(filepath.Join(top, "@"+m, f.name))
			if err == nil {
				err = WriteAtomic(filepath.Join(root, f.name), b, f.mode)
			}
			if err != nil {
				return err
			}
		}
		// the links last: a boot that has one has the files too
		if _, err := run("systemctl", "--root="+root, "enable", "agentbox-release.service"); err != nil {
			return err
		}
	}
	return nil
}

// keepRelease is what the commit of an update does besides: there is no way back to the older release from here on. First
// every other generation goes, as each is for an older release and could only refuse to start. Then os/data-release says
// that the data is the new release's alone, and the older releases and the copies go. What can't be deleted of those
// two only takes space: agentbox-release.sh deletes the copies at each boot, and the next update's commit the
// releases. Each step can run again after a cut. ids are the deleted subvolumes, for AfterDelete.
func keepRelease(p *Pending, top string) (ids []string, err error) {
	if p.Release == "" {
		return nil, nil
	}
	if cur, err := os.Readlink(currentLink); err != nil || filepath.Base(cur) != p.Release {
		return nil, fmt.Errorf("%s is %q, not the trial's release %s (%v)", currentLink, cur, p.Release, err)
	}
	hold("older-generations")
	all, err := Generations(top)
	if err == nil {
		older := slices.DeleteFunc(slices.Clone(all), func(n int) bool { return Gen(n) == p.Gen })
		ids, err = deleteGens(top, all, older)
	}
	if err != nil {
		alert("older-generations", "agentbox: update", "agentbox "+p.Release+" is kept, but GRUB's menu still has a system of the older release, which can't start any more. "+
			"Every OS change is refused busy until that is gone: the box tries again every minute")
		return ids, err
	}
	hold("data-release")
	syscall.Sync() // the record speaks of all that is on the disk by now
	if err := WriteAtomic(filepath.Join(StateDir, "data-release"), []byte("release="+p.Release+"\n"), 0o644); err != nil {
		return ids, err
	}
	hold("older-releases")
	logf("%s is kept: what is left of the older release goes", p.Release)
	rels, lerr := os.ReadDir(releasesDir)
	for _, r := range rels {
		if r.Name() != p.Release {
			lerr = errors.Join(lerr, os.RemoveAll(filepath.Join(releasesDir, r.Name())))
		}
	}
	before := filepath.Join(StateDir, "before")
	for _, s := range []string{"state", "memory", "git"} { // read-only snapshots, which RemoveAll can't delete
		if _, err := os.Lstat(filepath.Join(before, s)); err != nil {
			continue
		}
		id, err := deleteSubvol(filepath.Join(before, s))
		if err != nil {
			lerr = errors.Join(lerr, err)
			continue
		}
		ids = append(ids, id)
	}
	if lerr = errors.Join(lerr, os.RemoveAll(before)); lerr != nil {
		fmt.Fprintf(os.Stderr, "agentbox: %s is kept, but something of the older release is left: %v\n", p.Release, lerr)
	}
	alert("update-kept", "agentbox: update", "agentbox "+p.Release+" runs well, and the box keeps it")
	record("update_kept", map[string]any{"release": p.Release})
	return ids, nil
}
