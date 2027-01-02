package gens

import (
	"errors"
	"fmt"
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
	return ids, nil
}
