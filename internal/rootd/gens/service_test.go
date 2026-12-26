package gens

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// armState has rootd's part before a reboot run: both services' snapshots, then the arm of gen-3, whose plan has ntfy.
func (b *box) armState() {
	b.t.Helper()
	if err := SnapshotServices("gen-3"); err != nil {
		b.t.Fatal(err)
	}
	m := trial3
	m.ServiceState = true
	if _, err := Arm(m, "pnd_1", "h1", false, b.top); err != nil {
		b.t.Fatal(err)
	}
	b.calls()
}

// runs has both services write v, as the generation that runs does.
func (b *box) runs(v string) {
	for _, s := range Services {
		b.write(filepath.Join(s.Dir, "state"), v)
	}
}

// state is what the state dirs of both services hold, or with a name in @snapshots what that holds.
func (b *box) state(name string) (all []string) {
	for _, s := range Services {
		d := s.Dir
		if name != "" {
			d = filepath.Join(SnapshotsDir, s.Name+name)
		}
		v, _ := os.ReadFile(filepath.Join(d, "state"))
		all = append(all, string(v))
	}
	return all
}

// down are the services that their units' check holds down, each with what it owes.
func (b *box) down() (all []string) {
	b.t.Helper()
	for _, s := range Services {
		if err := CheckService(s.Name); err != nil {
			owed := regexp.MustCompile(`it owes (a snapshot|the restore)|shows|not a mount point|unknown`).FindString(err.Error())
			if owed == "" || !strings.HasPrefix(err.Error(), s.Unit) && !strings.Contains(err.Error(), s.Dir) {
				b.t.Errorf("%s: %v", s.Name, err)
			}
			all = append(all, s.Name+" "+owed)
		}
	}
	return all
}

func (b *box) names() []string {
	b.t.Helper()
	all, err := dirNames(SnapshotsDir)
	if err != nil {
		b.t.Fatal(err)
	}
	slices.Sort(all)
	return all
}

func both(v string) []string { return []string{v, v} }

// TestSnapshotServices: osbuild-apply@ --service-snapshots takes a read-only snapshot of each service's state before gen's
// arm (#573). One that fails deletes what it took, and tells rootd of the delete. It takes none while a trial is pending,
// none of a state dir that shows another subvolume, and never touches a name that is there.
func TestSnapshotServices(t *testing.T) {
	b := newBox(t)
	var deleted []string
	AfterDelete = func(ids []string) error { deleted = append(deleted, ids...); return nil }
	if err := SnapshotServices("gen-3"); err != nil {
		t.Fatal(err)
	}
	b.runs("later")
	if c := b.calls(); !slices.Equal(c, []string{"snapshot_ro_ntfy-pre-gen-3", "snapshot_ro_tailscale-pre-gen-3"}) || !slices.Equal(b.state("-pre-gen-3"), both("before")) {
		t.Errorf("took %q, which hold %q", c, b.state("-pre-gen-3"))
	}
	if err := SnapshotServices("gen-3"); err == nil || !strings.Contains(err.Error(), "ntfy-pre-gen-3 is there already") || len(b.calls()) != 0 ||
		!slices.Equal(b.state("-pre-gen-3"), both("before")) || deleted != nil {
		t.Errorf("again: %v; they hold %q", err, b.state("-pre-gen-3"))
	}
	b.write(filepath.Join(b.dir, "fails-tailscale-pre-gen-4"), "")
	if err := SnapshotServices("gen-4"); err == nil || !strings.Contains(err.Error(), "tailscale: ") || !slices.Equal(deleted, []string{"777"}) {
		t.Errorf("the second one fails: %v; rootd told of %q", err, deleted)
	}
	if c := b.calls(); !slices.Equal(c, []string{"snapshot_ro_ntfy-pre-gen-4", "delete_ntfy-pre-gen-4"}) {
		t.Errorf("the second one fails: %q", c)
	}
	mounts := filepath.Join(procDir, "self/mountinfo")
	m, _ := os.ReadFile(mounts)
	for _, sv := range []string{"@var_lib_ntfy", "@snapshots"} {
		b.write(mounts, strings.Replace(string(m), "/"+sv+" ", "/@other ", 1))
		if err := SnapshotServices("gen-5"); err == nil || !strings.Contains(err.Error(), "shows /@other, not "+sv) || len(b.calls()) != 0 {
			t.Errorf("with another subvolume in %s's place: %v", sv, err)
		}
	}
	b.write(mounts, string(m))
	b.arm()
	b.calls()
	if err := SnapshotServices("gen-5"); !errors.Is(err, ErrBusy) || len(b.calls()) != 0 {
		t.Errorf("while a trial is pending: %v", err)
	}
}

// TestArmServiceState: the arm of a plan that has ntfy or tailscale needs both snapshots, as the armed trial can boot at
// any reboot. Only root's --no-reboot, whose own boot takes them, needs none. The flag is in pending.json (#573).
func TestArmServiceState(t *testing.T) {
	m := trial3
	m.ServiceState = true
	for name, take := range map[string]string{"none": "", "one": "ntfy-pre-gen-3", "a file by the other's name": "ntfy-pre-gen-3"} {
		b := newBox(t)
		if take != "" {
			b.write(filepath.Join(SnapshotsDir, take, "state"), "")
		}
		if strings.HasPrefix(name, "a file") {
			b.write(filepath.Join(SnapshotsDir, "tailscale-pre-gen-3"), "")
		}
		if _, err := Arm(m, "pnd_1", "h1", false, b.top); err == nil || !strings.Contains(err.Error(), "no snapshot of its state") {
			t.Errorf("%s: %v", name, err)
		}
		if p, err := ReadPending(); p != nil || err != nil || b.grub()["next_entry"] != "" || b.has("gen-3") {
			t.Errorf("%s: pending %+v (%v), grubenv %v", name, p, err, b.grub())
		}
	}
	b := newBox(t)
	b.armState()
	if p, err := ReadPending(); err != nil || !p.ServiceState || p.NoReboot {
		t.Errorf("pending.json = %+v, %v", p, err)
	}
	if err := Disarm("gen-3", "pnd_1", b.top); err != nil { // in the arm's own boot nothing is owed
		t.Error(err)
	}
	b = newBox(t)
	if _, err := Arm(m, "pnd_1", "h1", true, b.top); err != nil {
		t.Fatal(err)
	}
	if p, err := ReadPending(); err != nil || !p.ServiceState || !p.NoReboot {
		t.Errorf("--no-reboot: pending.json = %+v, %v", p, err)
	}
}

// TestRestore: in the first boot after a trial failed, reconcile puts each service's state from before it back and keeps
// what the trial left (#573, PLAN-10). Until then the units' check holds both services down and nothing ends the trial;
// after it nothing is owed any more, in this boot or a later one.
func TestRestore(t *testing.T) {
	b := newBox(t)
	b.armState()
	if err := SettleServices(); err != nil || len(b.down()) != 0 || len(b.calls()) != 0 {
		t.Errorf("in the boot that armed the trial: %v, down %q", err, b.down())
	}
	b.boot("gen-3", "boot-2")
	if err := SettleServices(); err != nil || len(b.down()) != 0 || len(b.calls()) != 0 {
		t.Errorf("in the trial's boot: %v, down %q", err, b.down())
	}
	b.runs("trial")

	b.boot("gen-2", "boot-3")
	if d := b.down(); !slices.Equal(d, []string{"ntfy it owes the restore", "tailscale it owes the restore"}) {
		t.Errorf("after the fallback, before the restore: down %q", d)
	}
	if p, err := Settle(); err == nil || !strings.Contains(err.Error(), "stays pending: ntfy's state from before it is not restored") || p != nil {
		t.Errorf("a settle before the restore: %+v, %v", p, err)
	}
	if p, _ := ReadPending(); p == nil {
		t.Fatal("the trial ended before its restore")
	}
	b.calls()
	if err := SettleServices(); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, s := range Services {
		n := s.Name
		want = append(want, "umount_"+n, "snapshot_"+n+"-pre-gen-3.restore", "exchange_"+n+"-pre-gen-3.restore_"+s.Subvol, "sync", "mount_"+n)
	}
	if c := b.calls(); !slices.Equal(c, want) {
		t.Errorf("the restore ran %q, want %q", c, want)
	}
	check := func(when string) {
		t.Helper()
		if d := b.down(); len(d) != 0 || !slices.Equal(b.state(""), both("before")) || !slices.Equal(b.state("-failed-gen-3"), both("trial")) || !slices.Equal(b.state("-pre-gen-3"), both("before")) {
			t.Errorf("%s: down %q, live %q, failed %q, pre %q", when, d, b.state(""), b.state("-failed-gen-3"), b.state("-pre-gen-3"))
		}
		if n := b.names(); len(n) != 4 {
			t.Errorf("%s: @snapshots has %q", when, n)
		}
	}
	check("after the restore")
	if err := SettleServices(); err != nil || len(b.calls()) != 0 {
		t.Errorf("a rerun: %v", err)
	}
	if p, err := Settle(); p != nil || err != nil {
		t.Fatalf("a settle after the restore: %+v, %v", p, err)
	}
	if f, err := ReadFailed("gen-3"); f == nil || err != nil {
		t.Errorf("failed/gen-3.json = %+v, %v", f, err)
	}
	b.calls()
	b.boot("gen-2", "boot-4")
	if err := SettleServices(); err != nil || len(b.calls()) != 0 {
		t.Errorf("the boot after: %v", err)
	}
	check("the boot after")
}

// TestRestoreTop: a restore mounts the btrfs top level, which has every generation's setuid files, below a dir that only
// root can enter: the mount hides the mode of the dir it is on (#573).
func TestRestoreTop(t *testing.T) {
	top := restoreTop
	b := newBox(t)
	b.armState()
	b.boot("gen-2", "boot-2")
	restoreTop = filepath.Join(b.dir, top)
	if err := os.Mkdir(filepath.Join(b.dir, "run"), 0o755); err != nil {
		t.Fatal(err)
	}
	SettleServices() // it restores nothing: the box's mount tool mounts nothing there
	fi, err := os.Stat(filepath.Dir(restoreTop))
	if err != nil {
		t.Fatal(err)
	}
	if m := fi.Mode().Perm(); m != 0o700 {
		t.Errorf("%s has mode %v: anyone can reach the mount below it", filepath.Dir(top), m)
	}
}

// restoreSteps are the points at which a power cut stops a restore: before its record, and before each step after it.
var restoreSteps = []string{"record", "unmount", "copy", "exchange", "move", "mount"}

// cutAt runs f until the power goes at point.
func (b *box) cutAt(point string, f func() error) {
	b.t.Helper()
	type cut struct{}
	Hold = func(p string) {
		if p == point {
			panic(cut{})
		}
	}
	defer func() {
		Hold = nil
		if r := recover(); r != (cut{}) {
			b.t.Fatalf("no cut at %s: %v", point, r)
		}
	}()
	f()
}

// TestRestoreCuts: a power cut at any step of a restore, of either service, leaves a box whose next boot ends it: the UUID
// at each name says what is done, so each service's state is swapped once (#573).
func TestRestoreCuts(t *testing.T) {
	for i := range Services {
		for _, step := range restoreSteps {
			point := Services[i].Name + "-" + step
			t.Run(point, func(t *testing.T) {
				b := newBox(t)
				b.armState()
				b.boot("gen-3", "boot-2")
				b.runs("trial")
				b.boot("gen-2", "boot-3")
				b.cutAt(point, SettleServices)
				b.boot("gen-2", "boot-4")
				if done := step == "mount"; slices.Contains(b.down(), Services[i].Name+" it owes the restore") == done {
					t.Errorf("after the cut: down %q", b.down())
				}
				if err := SettleServices(); err != nil {
					t.Fatal(err)
				}
				if d := b.down(); len(d) != 0 || !slices.Equal(b.state(""), both("before")) || !slices.Equal(b.state("-failed-gen-3"), both("trial")) {
					t.Errorf("down %q, live %q, failed %q", d, b.state(""), b.state("-failed-gen-3"))
				}
				swaps := map[string]int{}
				for _, c := range b.calls() {
					if n, ok := strings.CutPrefix(c, "exchange_"); ok {
						swaps[n]++
					}
				}
				if n := b.names(); len(n) != 4 || len(swaps) != 2 || swaps["ntfy-pre-gen-3.restore_@var_lib_ntfy"] != 1 || swaps["tailscale-pre-gen-3.restore_@var_lib_tailscale"] != 1 {
					t.Errorf("@snapshots has %q after the swaps %v", n, swaps)
				}
				if p, err := Settle(); p != nil || err != nil {
					t.Errorf("Settle: %+v, %v", p, err)
				}
			})
		}
	}
}

// TestTrialBootsAgain: a trial can boot once more after a fallback began or ended its restore, when GRUB missed a write of
// grubenv or a human picks it. It starts over, so the next fallback restores the snapshot again, and not the state that
// the second boot left (#573).
func TestTrialBootsAgain(t *testing.T) {
	for _, step := range append(slices.Clone(restoreSteps), "") {
		t.Run("after "+step, func(t *testing.T) {
			b := newBox(t)
			b.armState()
			b.boot("gen-3", "boot-2")
			b.runs("trial")
			b.boot("gen-2", "boot-3")
			if step == "" {
				if err := SettleServices(); err != nil {
					t.Fatal(err)
				}
			} else {
				b.cutAt("ntfy-"+step, SettleServices)
			}
			begun := slices.Contains(b.names(), "ntfy-pre-gen-3.restore") || slices.Contains(b.names(), "ntfy-failed-gen-3")
			b.boot("gen-3", "boot-4")
			if d := b.down(); slices.Contains(d, "ntfy it owes a snapshot") != begun {
				t.Errorf("down %q, with %q", d, b.names())
			}
			b.calls()
			if err := SettleServices(); err != nil || len(b.down()) != 0 || !slices.Equal(b.names(), []string{"ntfy-pre-gen-3", "tailscale-pre-gen-3"}) {
				t.Fatalf("the trial's second boot: %v, down %q, @snapshots %q", err, b.down(), b.names())
			}
			c := b.calls()
			for i, v := range c {
				if strings.HasPrefix(v, "delete_") && !slices.Contains(c[i:], "sync") {
					t.Errorf("a power cut brings %s back: the trial's second boot ran %q", v, c)
				}
			}
			b.runs("trial 2")
			b.boot("gen-2", "boot-5")
			if err := SettleServices(); err != nil || len(b.down()) != 0 || !slices.Equal(b.state(""), both("before")) || !slices.Equal(b.state("-failed-gen-3"), both("trial 2")) {
				t.Errorf("%v: down %q, live %q, failed %q", err, b.down(), b.state(""), b.state("-failed-gen-3"))
			}
		})
	}
}

// TestCheckService: what the units' ExecStartPre= lets start in which boot (#573). Anything it can't read holds a service
// down.
func TestCheckService(t *testing.T) {
	snapshot, restore := "ntfy it owes a snapshot", "ntfy it owes the restore"
	tail := "tailscale it owes "
	pre := func(b *box) { b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3/state"), "before") }
	gone := func(b *box) { os.RemoveAll(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3")) }
	for _, tc := range []struct {
		name string
		set  func(b *box)
		down []string
	}{
		{"no trial", func(b *box) { pre(b) }, nil},
		{"a trial whose plan has neither", func(b *box) { b.arm(); pre(b); b.boot("gen-2", "boot-2") }, nil},
		{"the trial's boot, with both snapshots", func(b *box) { b.armState(); b.boot("gen-3", "boot-2") }, nil},
		{"the trial's boot, one gone", func(b *box) { b.armState(); gone(b); b.boot("gen-3", "boot-2") }, []string{snapshot}},
		{"the trial's boot, a file by its name", func(b *box) {
			b.armState()
			gone(b)
			b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3"), "")
			b.boot("gen-3", "boot-2")
		}, []string{snapshot}},
		{"a fallback", func(b *box) { b.armState(); b.boot("gen-2", "boot-2") }, []string{restore, tail + "the restore"}},
		{"a fallback with one snapshot", func(b *box) { b.armState(); gone(b); b.boot("gen-2", "boot-2") }, []string{tail + "the restore"}},
		{"a boot of a third generation", func(b *box) { b.armState(); b.boot("gen-1", "boot-2") }, []string{restore, tail + "the restore"}},
		{"a trial that a cut left committed", func(b *box) {
			b.armState()
			gone(b)
			b.write(Committed, trial3.Entry+"\n")
			b.boot("gen-3", "boot-2")
		}, nil},
		{"the boot that armed it", func(b *box) { b.armState(); gone(b) }, nil},
		{"pending.json does not parse", func(b *box) { b.write(filepath.Join(StateDir, "pending.json"), "{") }, []string{"ntfy unknown", "tailscale unknown"}},
		{"the committed entry can't be read", func(b *box) { b.armState(); os.Remove(Committed); b.boot("gen-3", "boot-2") }, []string{"ntfy unknown", "tailscale unknown"}},
		{"@snapshots is not mounted", func(b *box) {
			b.armState()
			b.boot("gen-3", "boot-2")
			b.unmount("@snapshots")
		}, []string{"ntfy unknown", "tailscale unknown"}},
		{"a state dir is not mounted", func(b *box) { b.unmount("@var_lib_ntfy") }, []string{"ntfy not a mount point"}},
		{"a state dir shows another subvolume", func(b *box) {
			p := filepath.Join(procDir, "self/mountinfo")
			m, _ := os.ReadFile(p)
			b.write(p, strings.Replace(string(m), "/@var_lib_ntfy ", "/@snapshots/ntfy-failed-gen-3 ", 1))
		}, []string{"ntfy shows"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			tc.set(b)
			if d := b.down(); !slices.Equal(d, tc.down) {
				t.Errorf("down %q, want %q", d, tc.down)
			}
		})
	}
	newBox(t)
	if err := CheckService("ssh"); err == nil {
		t.Error("a check of no such service passed")
	}
}

// unmount takes the mount of subvolume sv out of mountinfo.
func (b *box) unmount(sv string) {
	p := filepath.Join(procDir, "self/mountinfo")
	m, _ := os.ReadFile(p)
	b.write(p, regexp.MustCompile(`(?m)^.* /`+sv+` .*\n`).ReplaceAllString(string(m), ""))
}

// TestNoRebootTrial: root's own reboot has no rootd to stop the services, so that trial's boot takes the snapshots, in
// reconcile's first run alone: later the services may have run (#573). One that fails keeps its service down, with its
// state as it was, and the fallback then restores only the other.
func TestNoRebootTrial(t *testing.T) {
	m := trial3
	m.ServiceState = true
	b := newBox(t)
	if _, err := Arm(m, "pnd_1", "h1", true, b.top); err != nil {
		t.Fatal(err)
	}
	b.boot("gen-3", "boot-2")
	if d := b.down(); !slices.Equal(d, []string{"ntfy it owes a snapshot", "tailscale it owes a snapshot"}) {
		t.Errorf("before reconcile: down %q", d)
	}
	b.calls()
	if err := SettleServices(); err != nil || len(b.down()) != 0 {
		t.Fatalf("%v, down %q", err, b.down())
	}
	if c := b.calls(); !slices.Equal(c, []string{"sync", "snapshot_ro_ntfy-pre-gen-3", "sync", "snapshot_ro_tailscale-pre-gen-3"}) {
		t.Errorf("reconcile's first run: %q", c)
	}
	b.runs("trial")
	b.boot("gen-3", "boot-3") // the trial once more: its first boot's snapshots stay
	if err := SettleServices(); err != nil || len(b.calls()) != 0 || !slices.Equal(b.state("-pre-gen-3"), both("before")) {
		t.Errorf("the trial's second boot: %v; the snapshots hold %q", err, b.state("-pre-gen-3"))
	}
	b.boot("gen-2", "boot-4")
	if err := SettleServices(); err != nil || !slices.Equal(b.state(""), both("before")) {
		t.Errorf("the fallback: %v, live %q", err, b.state(""))
	}

	b = newBox(t)
	if _, err := Arm(m, "pnd_1", "h1", true, b.top); err != nil {
		t.Fatal(err)
	}
	block := filepath.Join(SnapshotsDir, "tailscale-pre-gen-3")
	b.write(block, "")
	b.boot("gen-3", "boot-2")
	if err := SettleServices(); err == nil || !strings.Contains(err.Error(), "tailscale: ") || strings.Contains(err.Error(), "ntfy") || !slices.Equal(b.down(), []string{"tailscale it owes a snapshot"}) {
		t.Errorf("a snapshot that fails: %v, down %q", err, b.down())
	}
	os.Remove(block)
	if err := SettleServices(); err == nil || !strings.Contains(err.Error(), "only reconcile's first run in a boot takes one") || !slices.Equal(b.down(), []string{"tailscale it owes a snapshot"}) {
		t.Errorf("reconcile's second run: %v, down %q", err, b.down())
	}
	b.write(filepath.Join(Services[0].Dir, "state"), "trial")
	b.boot("gen-2", "boot-3")
	b.calls()
	if err := SettleServices(); err != nil || len(b.down()) != 0 || !slices.Equal(b.state(""), both("before")) || slices.Contains(b.calls(), "umount_tailscale") {
		t.Errorf("the fallback: %v, down %q, live %q", err, b.down(), b.state(""))
	}
	if p, err := Settle(); p != nil || err != nil {
		t.Errorf("Settle: %+v, %v", p, err)
	}

	// a trial that rootd armed never takes one itself: its services ran since rootd's snapshot
	b = newBox(t)
	b.armState()
	os.RemoveAll(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3"))
	b.boot("gen-3", "boot-2")
	if err := SettleServices(); err == nil || !strings.Contains(err.Error(), "ntfy: its snapshot from before the trial is gone") || !slices.Equal(b.down(), []string{"ntfy it owes a snapshot"}) {
		t.Errorf("a snapshot that is gone: %v, down %q", err, b.down())
	}
}

// TestRestoreRefuses: a restore swaps nothing unless the snapshot is the one its record names, and takes nothing but what
// was live for the failed copy. One that fails leaves the live state mounted, the trial pending and the service down, and
// the next run ends it. A failure of ntfy's keeps nothing from Tailscale (#573).
func TestRestoreRefuses(t *testing.T) {
	for _, tc := range []struct {
		name, err string
		live      []string // what both state dirs hold after the first run
		set, undo func(b *box)
	}{
		{"another snapshot than the recorded one", "nothing is swapped", []string{"trial", "before"}, func(b *box) {
			b.cutAt("ntfy-unmount", SettleServices)
			b.boot("gen-2", "boot-4")
			b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3/.uuid"), "other\n")
		}, func(b *box) { b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3/.uuid"), "uuid-1\n") }},
		{"a record that does not parse", "restore.json", both("trial"), func(b *box) { b.write(restoreFile(), "{") }, func(b *box) { os.Remove(restoreFile()) }},
		{"no copy", "ntfy-pre-gen-3.restore", []string{"trial", "before"}, func(b *box) { b.write(filepath.Join(b.dir, "fails-ntfy-pre-gen-3.restore"), "") },
			func(b *box) { os.Remove(filepath.Join(b.dir, "fails-ntfy-pre-gen-3.restore")) }},
		{"no swap", "swap ", []string{"trial", "before"}, func(b *box) {
			saved := exchange
			exchange = func(x, y string) error {
				if strings.Contains(x, "ntfy") {
					return errors.New("EINVAL")
				}
				return saved(x, y)
			}
			b.t.Cleanup(func() { exchange = saved })
		}, func(b *box) {
			exchange = func(x, y string) error {
				return errors.Join(os.Rename(x, x+".t"), os.Rename(y, x), os.Rename(x+".t", y))
			}
		}},
		{"another subvolume at the copy's name after the swap", "it stays there", both("before"), func(b *box) {
			b.cutAt("ntfy-move", SettleServices)
			b.boot("gen-2", "boot-4")
			b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3.restore/.uuid"), "other\n")
		}, func(b *box) { b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3.restore/.uuid"), "ntfy-live\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			b.armState()
			b.boot("gen-3", "boot-2")
			b.runs("trial")
			b.boot("gen-2", "boot-3")
			tc.set(b)
			err := SettleServices()
			if err == nil || !strings.Contains(err.Error(), "ntfy: ") || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("%v, want %q", err, tc.err)
			}
			if v := b.state(""); !slices.Equal(v, tc.live) || !slices.Contains(b.down(), "ntfy it owes the restore") || showsSubvol(Services[0].Dir, Services[0].Subvol) != nil {
				t.Errorf("live %q, down %q, %v", v, b.down(), showsSubvol(Services[0].Dir, Services[0].Subvol))
			}
			if p, err := Settle(); p != nil || err == nil {
				t.Errorf("the trial ended: %+v, %v", p, err)
			}
			tc.undo(b)
			if err := SettleServices(); err != nil || len(b.down()) != 0 || !slices.Equal(b.state(""), both("before")) || !slices.Equal(b.state("-failed-gen-3"), both("trial")) {
				t.Errorf("the next run: %v, down %q, live %q, failed %q", err, b.down(), b.state(""), b.state("-failed-gen-3"))
			}
		})
	}
}

// TestCommitServices: a commit's last step deletes both snapshots and has rootd check the qgroups. One that stays keeps
// the commit, alerts once, and never restores anything: two reboots later the state is what the new generation wrote. The
// next build's prune deletes it (#573).
func TestCommitServices(t *testing.T) {
	for _, fails := range []bool{false, true} {
		b := newBox(t)
		var deleted, alerts []string
		AfterDelete = func(ids []string) error { deleted = append(deleted, ids...); return nil }
		Alert = func(_, _, msg string) {
			if p, err := ReadPending(); p == nil {
				t.Errorf("the deletes come after pending.json is gone, so a power cut there leaves the snapshots: %v", err)
			}
			alerts = append(alerts, msg)
		}
		b.armState()
		b.boot("gen-3", "boot-2")
		b.linux("gen-3")
		b.runs("gen-3's")
		stay := filepath.Join(b.dir, "fails-ntfy-pre-gen-3")
		if fails {
			b.write(stay, "")
		}
		if err := Commit("gen-3", b.top); (err != nil) != fails {
			t.Errorf("fails %v: Commit: %v", fails, err)
		}
		if c, err := CommittedEntry(); c != trial3.Entry || err != nil || b.grub()["saved_entry"] != trial3.Entry {
			t.Errorf("fails %v: committed %q (%v), grubenv %v", fails, c, err, b.grub())
		}
		p, err := ReadPending()
		want, wantAlerts, wantIDs := []string(nil), 0, []string{"777", "777"}
		if fails {
			want, wantAlerts, wantIDs = []string{"ntfy-pre-gen-3"}, 1, []string{"777"}
		}
		if n := b.names(); p != nil || err != nil || !slices.Equal(n, want) || len(alerts) != wantAlerts || !slices.Equal(deleted, wantIDs) {
			t.Errorf("fails %v: pending %+v (%v), @snapshots %q, alerts %q, rootd told of %q", fails, p, err, n, alerts, deleted)
		}
		b.calls()
		for _, id := range []string{"boot-3", "boot-4"} {
			b.boot("gen-3", id)
			if err := SettleServices(); err != nil || len(b.down()) != 0 || !slices.Equal(b.state(""), both("gen-3's")) || len(b.calls()) != 0 {
				t.Errorf("fails %v: %s: %v, down %q, live %q", fails, id, err, b.down(), b.state(""))
			}
		}
		os.Remove(stay)
		if _, err := pruneServices(true); err != nil || len(b.names()) != 0 {
			t.Errorf("fails %v: the next build's prune: %v, left %q", fails, err, b.names())
		}
	}
}

// TestPruneServices: a build deletes every snapshot from before a trial and each service's failed copies but the newest,
// and only names it parses exactly (#573).
func TestPruneServices(t *testing.T) {
	b := newBox(t)
	mine := []string{"ntfy-pre-gen-3", "ntfy-pre-gen-3.restore", "tailscale-pre-gen-12", "ntfy-failed-gen-9", "ntfy-failed-gen-10", "tailscale-failed-gen-2"}
	others := []string{"ntfy-pre-gen-03", "ntfy-pre-gen-3x", "ntfy-pre-gen-3.restore.restore", "ntfy-failed-gen-3.restore", "ntfy-pre-", "ntfy-pre-gen-", "ntfy-pre-gen-0",
		"xntfy-pre-gen-3", "ntfy-gen-3", "tailscaled-pre-gen-3", "ws_01", "gen-3", "ntfy-failed-gen-99999999999999999999"}
	for _, n := range append(slices.Clone(mine), others...) {
		b.write(filepath.Join(SnapshotsDir, n, "state"), n)
	}
	b.write(filepath.Join(SnapshotsDir, "tailscale-pre-gen-4"), "a file, not a subvolume")
	b.write(filepath.Join(SnapshotsDir, "ntfy-failed-gen-9", "own", ".uuid"), "a subvolume that the service made in its state")
	left := func(keep ...string) []string {
		l := append(append(keep, others...), "tailscale-pre-gen-4")
		slices.Sort(l)
		return l
	}
	if _, err := pruneServices(false); err != nil || !slices.Equal(b.names(), left("ntfy-failed-gen-9", "ntfy-failed-gen-10", "tailscale-failed-gen-2")) {
		t.Errorf("a commit's: %v, left %q", err, b.names())
	}
	if ids, err := pruneServices(true); err != nil || !slices.Equal(ids, []string{"777"}) || !slices.Equal(b.names(), left("ntfy-failed-gen-10", "tailscale-failed-gen-2")) {
		t.Errorf("a build's: %v, %q, left %q", err, ids, b.names())
	}
	// one that can't go keeps none of the others
	for _, n := range []string{"ntfy-pre-gen-5", "tailscale-pre-gen-5"} {
		b.write(filepath.Join(SnapshotsDir, n, "state"), n)
	}
	b.write(filepath.Join(b.dir, "fails-ntfy-pre-gen-5"), "")
	if ids, err := pruneServices(true); err == nil || !slices.Equal(ids, []string{"777"}) || !slices.Equal(b.names(), left("ntfy-pre-gen-5", "ntfy-failed-gen-10", "tailscale-failed-gen-2")) {
		t.Errorf("one fails: %v, %q, left %q", err, ids, b.names())
	}
}

// buildable gives gen-2, which runs, what a build reads of its base, and the box stand-ins for the tools a build runs: apt
// plans pkg at the version it has. It returns the dpkg status' hash.
func (b *box) buildable(pkg string) string {
	const status = "Package: ntfy\nStatus: install ok installed\nArchitecture: arm64\nVersion: 2.11.0\n"
	root := filepath.Join(b.top, "@gen-2")
	dpkgStatus = filepath.Join(root, "var/lib/dpkg/status")
	for f, c := range map[string]string{dpkgStatus: status, filepath.Join(root, "etc/fstab"): "/bootpart/agentbox/gens/gen-2 /boot none bind\nUUID=E /boot/efi vfat defaults 0 1\n",
		filepath.Join(root, "etc/dracut.conf.d/90-agentbox.conf"): "", filepath.Join(root, "usr/lib/modules/7.0-1/modules.dep"): "", filepath.Join(root, "usr/lib/modules/7.0-1/modules.builtin"): "",
		filepath.Join(root, "usr/lib/modules/7.0-1/modules.alias"): ""} {
		b.write(f, c)
	}
	for f, c := range map[string]string{"dpkg": "", "dpkg-divert": "", "lsinitrd": "echo '-rw-r--r-- 1 root root 1 Jan 1 00:00 usr/lib/modules/7.0-1/btrfs.ko.zst'",
		"systemd-nspawn": `echo nspawn >> "$BOX/calls"; case "$*" in *" -s install "*) echo "Inst ` + pkg + ` [2.11.0] (2.11.0 x [arm64])" ;; esac`,
		"cp":             `[ "$2" != --one-file-system ] || { shift 2; set -- -R "$@"; }; exec /bin/cp "$@"`} { // macOS' cp has no such flag
		b.write(filepath.Join(b.dir, "bin", f), "#!/bin/sh\n"+c+"\n")
		os.Chmod(filepath.Join(b.dir, "bin", f), 0o755)
	}
	return Hash([]byte(status))
}

// TestBuildServices: a build's start deletes the service snapshots that no trial needs, before it clones anything, and what
// it built says whether the plan moves a service (#573) or the boot loader (#742), for the arm. One that can't be deleted
// builds nothing. The box's tools are stand-ins, and apt installs what is there.
func TestBuildServices(t *testing.T) {
	for _, tc := range []struct {
		pkg   string
		fails bool
	}{{"ntfy", false}, {"hello", false}, {"shim-signed", false}, {"ntfy", true}} {
		t.Run(fmt.Sprintf("%s, a delete fails: %v", tc.pkg, tc.fails), func(t *testing.T) {
			b := newBox(t)
			base := b.buildable(tc.pkg)
			for _, n := range []string{"ntfy-failed-gen-1", "ntfy-failed-gen-3", "ntfy-pre-gen-3", "tailscale-pre-gen-3"} {
				b.write(filepath.Join(SnapshotsDir, n, "state"), "")
			}
			if tc.fails {
				b.write(filepath.Join(b.dir, "fails-ntfy-pre-gen-3"), "")
			}
			acts := []Action{{Op: "Inst", Package: tc.pkg, Old: "2.11.0", Version: "2.11.0", Arch: "arm64"}}
			got, err := Build(Job{Gen: "gen-4", BaseGen: "gen-2", BaseDpkg: base, Actions: acts, End: func([]string) bool { return true }}, b.top)
			c := b.calls()
			if tc.fails {
				if err == nil || !strings.Contains(err.Error(), "ntfy-pre-gen-3") || slices.Contains(c, "snapshot_@gen-4") {
					t.Errorf("%v, after %q", err, c)
				}
				return
			}
			if want := (Built{Gen: "gen-4", Kernel: "7.0-1", Entry: "agentbox-gen-4-7.0-1", ServiceState: tc.pkg == "ntfy", BootMarks: BootMarks{BootChain: tc.pkg == "shim-signed"}}); err != nil || got != want {
				t.Fatalf("%+v, %v, want %+v", got, err, want)
			}
			fstab, err := os.ReadFile(filepath.Join(b.top, "@gen-4/etc/fstab"))
			if want := filepath.Join(GensDir, "gen-4") + " /boot none bind\nUUID=E /boot/efi vfat defaults,nofail 0 1\n"; string(fstab) != want {
				t.Errorf("the new generation's fstab: %q, %v, want %q", fstab, err, want)
			}
			if !slices.Equal(b.names(), []string{"ntfy-failed-gen-3"}) || slices.Index(c, "snapshot_@gen-4") < slices.Index(c, "delete_tailscale-pre-gen-3") {
				t.Errorf("left %q, after %q", b.names(), c)
			}
		})
	}
}

// TestMovesServices: a build marks its trial serviceState when the plan has the package ntfy or tailscale, whatever it does
// with it (#573).
func TestMovesServices(t *testing.T) {
	for _, tc := range []struct {
		acts []Action
		want bool
	}{
		{[]Action{{Op: "Inst", Package: "ntfy"}}, true},
		{[]Action{{Op: "Inst", Package: "hello"}, {Op: "Remv", Package: "tailscale"}}, true},
		{[]Action{{Op: "Inst", Package: "tailscale:arm64"}}, true},
		{[]Action{{Op: "Inst", Package: "tailscale-archive-keyring"}, {Op: "Inst", Package: "ntfysh"}}, false},
		{nil, false},
	} {
		if got := movesServices(tc.acts); got != tc.want {
			t.Errorf("%+v: %v", tc.acts, got)
		}
	}
}

// checkServiceSnapshotName is FuzzServiceSnapshotName's body: a name parses only if it is exactly one that agentbox
// writes, so a prune deletes nothing else.
func checkServiceSnapshotName(t *testing.T, name string) {
	svc, failed, gen, ok := parseServiceSnapshot(name)
	var made []string
	for _, s := range Services {
		if ok && s.Name == svc && failed {
			made = append(made, s.failed(Gen(gen)))
		} else if ok && s.Name == svc {
			made = append(made, s.pre(Gen(gen)), s.pre(Gen(gen))+restoring)
		}
	}
	if ok != slices.Contains(made, name) || ok && (gen < 1 || strings.ContainsAny(name, "/\x00")) {
		t.Errorf("%q parses as %q, failed %v, generation %d, %v; agentbox writes %q", name, svc, failed, gen, ok, made)
	}
}

// serviceSnapshotSeeds are its seeds, and which of them parse.
var serviceSnapshotSeeds = map[string]bool{"ntfy-pre-gen-3": true, "ntfy-pre-gen-3.restore": true, "tailscale-failed-gen-12": true, "tailscale-pre-gen-1": true,
	"ntfy-failed-gen-3.restore": false, "ntfy-pre-gen-3.restore.restore": false, "ntfy-pre-gen-03": false, "ntfy-pre-gen-0": false, "ntfy-pre-gen--1": false,
	"ntfy-pre-gen-+1": false, "ntfy-pre-gen-3/../../@gen-1": false, "../ntfy-pre-gen-3": false, "ntfy-pre-": false, "ntfy-pre-gen-3\n": false, "NTFY-pre-gen-3": false,
	"ntfy-failed-gen-99999999999999999999": false, "ntfy": false, "": false, "ntfy-pre-gen-٣": false, "ntfy-pre-ntfy-pre-gen-3": false}

func TestServiceSnapshotName(t *testing.T) {
	for n, want := range serviceSnapshotSeeds {
		if _, _, _, ok := parseServiceSnapshot(n); ok != want {
			t.Errorf("%q parses: %v", n, ok)
		}
	}
}

func FuzzServiceSnapshotName(f *testing.F) {
	for n := range serviceSnapshotSeeds {
		f.Add(n)
	}
	f.Fuzz(checkServiceSnapshotName)
}

// TestRestoreRecord: the record names both services' swaps for one trial, and a later trial's starts anew (#573).
func TestRestoreRecord(t *testing.T) {
	b := newBox(t)
	b.armState()
	b.boot("gen-2", "boot-2")
	if err := SettleServices(); err != nil {
		t.Fatal(err)
	}
	read := func() (r restoreRec) {
		j, err := os.ReadFile(restoreFile())
		if err == nil {
			err = json.Unmarshal(j, &r)
		}
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := read(); r.Gen != "gen-3" || fmt.Sprint(r.Services) != "map[ntfy:{ntfy-live uuid-1} tailscale:{tailscale-live uuid-2}]" {
		t.Errorf("restore.json = %+v", r)
	}
	if _, err := Settle(); err != nil {
		t.Fatal(err)
	}
	b.gen("gen-4")
	if err := SnapshotServices("gen-4"); err != nil {
		t.Fatal(err)
	}
	if _, err := Arm(Built{Gen: "gen-4", Kernel: "7.0-1", Entry: "agentbox-gen-4-7.0-1", ServiceState: true}, "pnd_2", "h2", false, b.top); err != nil {
		t.Fatal(err)
	}
	b.boot("gen-4", "boot-3")
	b.runs("gen-4's")
	b.boot("gen-2", "boot-4")
	if err := SettleServices(); err != nil || !slices.Equal(b.state(""), both("before")) || !slices.Equal(b.state("-failed-gen-4"), both("gen-4's")) {
		t.Errorf("a second trial: %v, live %q, failed %q", err, b.state(""), b.state("-failed-gen-4"))
	}
	if r := read(); r.Gen != "gen-4" || len(r.Services) != 2 || r.Services["ntfy"].Live != "uuid-3" {
		t.Errorf("restore.json = %+v", r)
	}
}
