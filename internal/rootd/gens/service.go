package gens

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// Service is a packaged service whose state every generation shares (§3.2): an update can move that state to a form the
// generation before it can't read. So a trial's fallback puts back what it was before the trial (§3.3 steps 5 to 7, #573).
// Name is its package, its name in @snapshots and in `agentbox os service-state check`; Dir is where Subvol is mounted.
type Service struct{ Name, Unit, Dir, Subvol string }

// Services are saved and restored together: a plan that has either marks its trial serviceState.
var Services = []Service{
	{"ntfy", "ntfy.service", "/var/lib/ntfy", "@var_lib_ntfy"},
	{"tailscale", "tailscaled.service", "/var/lib/tailscale", "@var_lib_tailscale"},
}

// Vars, so the tests can move them off the box.
var (
	SnapshotsDir = "/.snapshots"              // where @snapshots is mounted
	reconciled   = "/run/agentbox-reconciled" // reconcile looked at this boot's trial before
	exchange     = Exchange
	// restoreTop is a restore's own mount of the btrfs top level, which has every generation's setuid files. The mount
	// hides the mode of the dir it is on, so only root can enter the dir above.
	restoreTop = "/run/agentbox-service-state/top"
)

// Hold, if set, waits before the step of a restore, a commit or an update that point names, so a gate can cut the power
// there. Nil, as on every box but a test box, waits for nothing.
var Hold func(point string)

func hold(point string) {
	if Hold != nil {
		Hold(point)
	}
}

// The names in @snapshots: pre is s's state from before gen's trial, read-only; pre plus restoring the copy of it that a
// restore swaps in; and failed what the failed trial left.
func (s Service) pre(gen string) string    { return s.Name + "-pre-" + gen }
func (s Service) failed(gen string) string { return s.Name + "-failed-" + gen }

const restoring = ".restore"

// parseServiceSnapshot reads one of those names. A prune deletes nothing else, whatever it looks like.
func parseServiceSnapshot(name string) (service string, failed bool, gen int, ok bool) {
	for _, s := range Services {
		if g, is := strings.CutPrefix(name, s.failed("")); is {
			gen, ok = GenNum(g)
			return s.Name, true, gen, ok
		}
		if g, is := strings.CutPrefix(name, s.pre("")); is {
			gen, ok = GenNum(strings.TrimSuffix(g, restoring))
			return s.Name, false, gen, ok
		}
	}
	return "", false, 0, false
}

// snapshotThere says whether @snapshots has the subvolume name. Anything else by that name is no snapshot.
func snapshotThere(name string) (bool, error) {
	fi, err := os.Lstat(filepath.Join(SnapshotsDir, name))
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil && fi.IsDir(), err
}

// showsSubvol is an error unless subvolume sv is what is mounted at dir.
func showsSubvol(dir, sv string) error {
	root, err := mountRoot(dir)
	if err == nil && root != "/"+sv {
		err = fmt.Errorf("%s shows %s, not %s", dir, root, sv)
	}
	return err
}

// What a service can owe in this boot, before it may start.
const (
	owesSnapshot = "a snapshot of its state from before the trial"
	owesRestore  = "the restore of its state from before the failed trial"
)

// copies are what @snapshots has of s for one trial: its state from before the trial, the copy of that which a restore
// swaps in, and what the failed trial left.
type copies struct{ pre, begun, failed bool }

// copies reads those of the pending trial p, nil while p has nothing to restore: its plan moves no service, this is the
// boot that armed it, or it is the committed default, which a cut in its commit left pending with the snapshots gone.
func (s Service) copies(p *Pending) (*copies, error) {
	if p == nil || !p.ServiceState {
		return nil, nil
	}
	if c, err := CommittedEntry(); err != nil || c == p.Entry {
		return nil, err
	}
	if id, err := BootID(); err != nil || id == p.BootID {
		return nil, err
	}
	if err := showsSubvol(SnapshotsDir, "@snapshots"); err != nil {
		return nil, err
	}
	pre, err := snapshotThere(s.pre(p.Gen))
	begun, berr := snapshotThere(s.pre(p.Gen) + restoring)
	failed, ferr := snapshotThere(s.failed(p.Gen))
	return &copies{pre, begun, failed}, errors.Join(err, berr, ferr)
}

// owes says what s owes in this boot while p is pending, "" for nothing. The trial's own boot needs s's state from before
// it, with no restore of that begun: root's NoReboot trial has none yet, and a trial that boots again after a fallback
// starts over. Any other boot restores it.
func (s Service) owes(p *Pending) (string, error) {
	c, err := s.copies(p)
	if err != nil || c == nil {
		return "", err
	}
	gen, _, err := Booted()
	switch {
	case err != nil:
		return "", err
	case gen == p.Gen && (!c.pre || c.begun || c.failed):
		return owesSnapshot, nil
	case gen != p.Gen && c.pre && !c.failed:
		return owesRestore, nil
	}
	return "", nil
}

// CheckService is `agentbox os service-state check NAME`, an ExecStartPre= of the service's unit (§3.3): it fails while
// this boot owes the service something, or while its state dir shows another subvolume than its own. What can't be read
// fails it too.
func CheckService(name string) error {
	i := slices.IndexFunc(Services, func(s Service) bool { return s.Name == name })
	if i < 0 {
		return fmt.Errorf("no service %q", name)
	}
	s := Services[i]
	p, err := ReadPending()
	var owed string
	if err == nil {
		owed, err = s.owes(p)
	}
	if err != nil {
		return fmt.Errorf("%s: what its state needs is unknown: %w", s.Unit, err)
	}
	if owed != "" {
		return fmt.Errorf("%s stays down: it owes %s, %s: journalctl -u agentbox-reconcile.service says why", s.Unit, owed, p.Entry)
	}
	return showsSubvol(s.Dir, s.Subvol)
}

// SettleServices is agentbox-reconcile's first step, before either service starts (§3.3): in a trial's own boot it takes
// the snapshots that root's NoReboot trial lacks, and in the boot after a fallback it restores the state from before the
// trial. Each service is tried. One that fails stays down (CheckService), and the trial pending.
func SettleServices() error {
	p, err := ReadPending()
	if err != nil || p == nil || !p.ServiceState {
		return err
	}
	unlock, err := Lock(true) // no unit waits for rootd, which waits for reconcile, while a trial is pending
	if err != nil {
		return err
	}
	defer unlock()
	if p, err = ReadPending(); err != nil {
		return err
	}
	f, err := os.OpenFile(reconciled, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	first := err == nil
	if first {
		f.Close()
	} else if !errors.Is(err, fs.ErrExist) {
		return err
	}
	var errs []error
	for _, s := range Services {
		owed, err := s.owes(p)
		switch {
		case owed == owesSnapshot && first:
			err = s.save(p)
		case owed == owesSnapshot:
			err = errors.New("it owes " + owed + ", and only reconcile's first run in a boot takes one")
		case owed == owesRestore:
			err = s.restore(p.Gen)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", s.Name, err))
		}
	}
	return errors.Join(errs...)
}

// save readies s for the trial's own boot. A trial that boots again after a fallback began to restore s (GRUB can miss a
// write of grubenv, and a human can pick it) starts over: what is live becomes the trial's, so the next fallback must
// restore the snapshot again, and not take the first restore for done.
func (s Service) save(p *Pending) error {
	if err := os.Remove(restoreFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	for _, n := range []string{s.pre(p.Gen) + restoring, s.failed(p.Gen)} {
		if there, err := snapshotThere(n); err != nil {
			return err
		} else if there {
			if _, err := deleteCopy(filepath.Join(SnapshotsDir, n)); err != nil {
				return err
			}
		}
	}
	if _, err := run("btrfs", "filesystem", "sync", SnapshotsDir); err != nil { // before s writes: a cut must not bring these back
		return err
	}
	if there, err := snapshotThere(s.pre(p.Gen)); err != nil || there {
		return err
	}
	if !p.NoReboot {
		return errors.New("its snapshot from before the trial is gone")
	}
	return s.snapshot(p.Gen)
}

// snapshot takes s's read-only snapshot from before gen's trial. Its unit must not run.
func (s Service) snapshot(gen string) error {
	if err := errors.Join(showsSubvol(s.Dir, s.Subvol), showsSubvol(SnapshotsDir, "@snapshots")); err != nil {
		return err
	}
	p := filepath.Join(SnapshotsDir, s.pre(gen))
	if _, err := os.Lstat(p); !errors.Is(err, fs.ErrNotExist) { // btrfs would put the new one inside it
		return fmt.Errorf("%s is there already (%v)", p, err)
	}
	logf("snapshot %s", s.pre(gen))
	_, err := run("btrfs", "subvolume", "snapshot", "-r", s.Dir, p)
	return err
}

// SnapshotServices is osbuild-apply@ --service-snapshots (§3.3 step 5): both services' state, which rootd stopped, before
// gen's arm. A failure deletes what it took.
func SnapshotServices(gen string) error {
	if p, err := ReadPending(); err != nil {
		return err
	} else if p != nil {
		return fmt.Errorf("%w (%s)", ErrBusy, p.Entry)
	}
	var taken []string
	for _, s := range Services {
		err := s.snapshot(gen)
		if err == nil {
			taken = append(taken, s.pre(gen))
			continue
		}
		ids, derr := deleteSnapshots(taken)
		return errors.Join(fmt.Errorf("%s: %w", s.Name, err), derr, afterDelete(ids...))
	}
	return nil
}

// swap is what a restore of one service found before it moved anything: the UUIDs of the live subvolume and of the
// snapshot. restoreRec is os/restore.json, which has them for the trial whose restore ran last.
type swap struct {
	Live string `json:"live"`
	Pre  string `json:"pre"`
}

type restoreRec struct {
	Gen      string          `json:"gen"`
	Services map[string]swap `json:"services"`
}

func restoreFile() string { return filepath.Join(StateDir, "restore.json") }

// recorded returns the swap that a restore of s after gen's trial makes, and records it first if no run did yet.
func (s Service) recorded(gen, live, pre string) (swap, error) {
	var r restoreRec
	b, err := os.ReadFile(restoreFile())
	if err == nil {
		err = json.Unmarshal(b, &r)
	} else if errors.Is(err, fs.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return swap{}, fmt.Errorf("restore.json: %v", err)
	}
	if r.Gen != gen || r.Services == nil {
		r = restoreRec{Gen: gen, Services: map[string]swap{}}
	}
	if w, ok := r.Services[s.Name]; ok {
		return w, nil
	}
	l, err := subvolUUID(live)
	if err != nil {
		return swap{}, err
	}
	p, err := subvolUUID(pre)
	if err != nil {
		return swap{}, err
	}
	w := swap{Live: l, Pre: p}
	r.Services[s.Name] = w
	b, _ = json.Marshal(r)
	return w, WriteAtomic(restoreFile(), append(b, '\n'), 0o600)
}

// restore puts s's state from before gen's trial back in the live subvolume's place (§3.3 step 6). A copy of the snapshot
// takes the live name in one rename, so at any cut the live name holds the one or the other, whole; the UUID at each name
// tells a rerun which step is next, so none swaps twice. The last name to change is the failed copy's: once it is there,
// nothing is owed. The live subvolume is mounted at Dir by name again, also after a failure.
func (s Service) restore(gen string) (err error) {
	if err := os.MkdirAll(restoreTop, 0o700); err != nil {
		return err
	}
	if err := topLevel(restoreTop); err != nil {
		return err
	}
	defer run("umount", "-l", restoreTop)
	in := func(name string) string { return filepath.Join(restoreTop, "@snapshots", name) }
	live, pre, copied, failed := filepath.Join(restoreTop, s.Subvol), in(s.pre(gen)), in(s.pre(gen)+restoring), in(s.failed(gen))

	hold(s.Name + "-record")
	w, err := s.recorded(gen, live, pre)
	if err != nil {
		return err
	}
	if id, err := subvolUUID(pre); err != nil || id != w.Pre {
		return fmt.Errorf("%s is %q, not the %s that restore.json names (%v): nothing is swapped", s.pre(gen), id, w.Pre, err)
	}
	hold(s.Name + "-unmount")
	for {
		if _, err := mountRoot(s.Dir); err != nil { // no mount there, or no more
			break
		}
		if _, err := run("umount", "-l", s.Dir); err != nil { // -l: a shell that stands in it keeps no box from its restore
			return err
		}
	}
	defer func() {
		hold(s.Name + "-mount")
		_, merr := run("mount", s.Dir)
		err = errors.Join(err, merr)
	}()

	id, err := subvolUUID(live)
	if err != nil {
		return err
	}
	if id == w.Live { // not swapped yet
		if there, err := snapshotThere(s.pre(gen) + restoring); err != nil {
			return err
		} else if there {
			if _, err := deleteCopy(copied); err != nil {
				return err
			}
		}
		hold(s.Name + "-copy")
		if _, err := run("btrfs", "subvolume", "snapshot", pre, copied); err != nil {
			return err
		}
		hold(s.Name + "-exchange")
		if err := exchange(copied, live); err != nil {
			return fmt.Errorf("swap %s and %s: %w", copied, live, err)
		}
	}
	hold(s.Name + "-move")
	if id, err := subvolUUID(copied); err != nil || id != w.Live {
		return fmt.Errorf("%s is %q, not the %s that was live (%v): it stays there", copied, id, w.Live, err)
	}
	if err := os.Rename(copied, failed); err != nil {
		return err
	}
	logf("%s has its state from before the trial of %s again; the trial's is @snapshots/%s", s.Name, gen, s.failed(gen))
	_, err = run("btrfs", "filesystem", "sync", restoreTop) // before s writes: a cut must not take the swap back
	return err
}

// pruneServices deletes every snapshot from before a trial, and with failed also each service's failed copies but the
// newest. A name it can't delete keeps none of the others.
func pruneServices(failed bool) ([]string, error) {
	names, err := dirNames(SnapshotsDir)
	if err != nil {
		return nil, err
	}
	newest := map[string]int{}
	for _, n := range names {
		if s, f, gen, ok := parseServiceSnapshot(n); ok && f {
			newest[s] = max(newest[s], gen)
		}
	}
	return deleteSnapshots(slices.DeleteFunc(names, func(n string) bool {
		s, f, gen, ok := parseServiceSnapshot(n)
		return !ok || f && (!failed || gen == newest[s])
	}))
}

// deleteSnapshots deletes the subvolumes names of @snapshots, each that it can, and returns their ids for afterDelete.
func deleteSnapshots(names []string) (ids []string, err error) {
	for _, n := range names {
		there, terr := snapshotThere(n)
		if terr == nil && there {
			logf("delete %s", n)
			var id string
			if id, terr = deleteCopy(filepath.Join(SnapshotsDir, n)); terr == nil {
				ids = append(ids, id)
			}
		}
		err = errors.Join(err, terr)
	}
	return ids, err
}

// deleteCopy deletes p, a copy of a service's state, and returns its id. -R: the service's own uid can make a subvolume in
// its state, and no subvolume that holds another can be deleted. A generation gets no -R: what it holds is a human's.
func deleteCopy(p string) (string, error) { return deleteSubvol(p, "-R") }

// deleteSubvol deletes subvolume sv and returns its id.
func deleteSubvol(sv string, opts ...string) (string, error) {
	id, err := run("btrfs", "inspect-internal", "rootid", sv)
	if err != nil {
		return "", err
	}
	_, err = run("btrfs", slices.Concat([]string{"subvolume", "delete"}, opts, []string{sv})...)
	return strings.TrimSpace(string(id)), err
}

// subvolUUID is subvolume sv's UUID, which a rename keeps and a snapshot does not.
func subvolUUID(sv string) (string, error) {
	out, err := run("btrfs", "subvolume", "show", sv)
	if err != nil {
		return "", err
	}
	for l := range strings.Lines(string(out)) {
		if id, ok := strings.CutPrefix(strings.TrimSpace(l), "UUID:"); ok {
			return strings.TrimSpace(id), nil
		}
	}
	return "", fmt.Errorf("btrfs shows no UUID of %s", sv)
}
