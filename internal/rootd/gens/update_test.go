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
	"testing"

	"agentbox/internal/ops"
)

const onTrial = "release=B\nfrom=A\ngen=gen-3\n" // what agentbox-release.sh writes in the first boot of gen-3

// menuAll is grub-mkconfig with every generation of the box, each with the command line that a commit compares.
const menuAll = `#!/bin/sh
echo grub-mkconfig >> "$BOX/calls"
for d in "$BOX"/bootpart/agentbox/gens/gen-*; do
	printf "menuentry 'x' --id 'agentbox-%s-7.0-1' {\n linux /k ro rootflags=subvol=@%s\n}\n" "${d##*/}" "${d##*/}"
done | if [ $# = 0 ]; then cat; else cat > "$2"; fi
`

// newUpdate is a box that runs an update's trial (#1167): gen-3 is for release B, and the data was A's. The disk still has two
// older generations, two older releases and what an update that was cut left of another, and the copies of A's data.
func newUpdate(t *testing.T) *box {
	t.Helper()
	b := newBox(t)
	b.gen("gen-1")
	b.arm()
	p, err := ReadPending()
	if err != nil {
		t.Fatal(err)
	}
	p.Release = "B"
	line, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	b.write(filepath.Join(StateDir, "pending.json"), string(line))
	b.boot("gen-3", "boot-2")
	b.write(filepath.Join(b.dir, "bin/grub-mkconfig"), menuAll)
	for _, r := range []string{"A", "older", ".C.new", "B"} {
		b.write(filepath.Join(releasesDir, r, "bin/agentbox"), r)
	}
	if err := os.Symlink("releases/B", currentLink); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"state/.uuid", "state/state.db", "memory/.uuid", "memory/memory.db", "git/.uuid", "git/x.git/HEAD", "rootd.db", "keys/spend.db"} {
		b.write(filepath.Join(StateDir, "before", f), "A's")
	}
	b.write(filepath.Join(StateDir, "data-release"), onTrial)
	b.calls()
	return b
}

// is fails the test unless the disk has the generations gens, the releases rels, that record, and the copies, or none.
func (b *box) is(when string, gens, rels []string, record string, copies bool) {
	b.t.Helper()
	if d := b.disk(); !slices.Equal(d, gens) {
		b.t.Errorf("%s: the generations %q, want %q", when, d, gens)
	}
	if d := b.ls(releasesDir); !slices.Equal(d, rels) {
		b.t.Errorf("%s: the releases %q, want %q", when, d, rels)
	}
	if r, _ := os.ReadFile(filepath.Join(StateDir, "data-release")); string(r) != record {
		b.t.Errorf("%s: the record says %q, want %q", when, r, record)
	}
	var want []string
	if copies {
		want = []string{"git", "keys", "memory", "rootd.db", "state"}
	}
	if d := b.ls(filepath.Join(StateDir, "before")); !slices.Equal(d, want) {
		b.t.Errorf("%s: the copies %q, want %q", when, d, want)
	}
}

// ls are the names in dir, none if it isn't there.
func (b *box) ls(dir string) (names []string) {
	b.t.Helper()
	all, err := os.ReadDir(dir)
	if err != nil && !os.IsNotExist(err) {
		b.t.Fatal(err)
	}
	for _, e := range all {
		names = append(names, e.Name())
	}
	return names
}

var (
	allGens = []string{"gen-1", "gen-2", "gen-3"}
	allRels = []string{".C.new", "A", "B", "older"}
)

// TestCommitUpdate: the commit of an update's trial leaves one generation, one release and a record that says whose the data
// is, and no copy of it. A cut before any of its steps leaves a box whose next boot runs the same commit again. Nothing of A
// goes before both the boot and the record name B (#1167).
func TestCommitUpdate(t *testing.T) {
	for _, tc := range []struct {
		cut    string
		gens   []string
		record string
		ids    int // of the commit that ends it
	}{
		{"", nil, "", 5},
		{"previous", allGens, onTrial, 5},
		{"older-generations", allGens, onTrial, 5},
		{"data-release", []string{"gen-3"}, onTrial, 3},
		{"older-releases", []string{"gen-3"}, "release=B\n", 3},
	} {
		t.Run("cut at "+tc.cut, func(t *testing.T) {
			b := newUpdate(t)
			var told [][]string
			AfterDelete = func(ids []string) error {
				if p, err := ReadPending(); p != nil || err != nil {
					t.Errorf("rootd waits for the quota groups while the trial is still pending: %+v, %v", p, err)
				}
				told = append(told, ids)
				return nil
			}
			var alerts []string
			Alert = func(key, _, msg string) { alerts = append(alerts, key+": "+msg) }
			Record = func(rec map[string]any) { alerts = append(alerts, fmt.Sprint(rec)) }
			if tc.cut != "" {
				b.cutAt(tc.cut, func() error { return Commit("gen-3", b.top) })
				b.is("after the cut", tc.gens, allRels, tc.record, true)
				if c, err := CommittedEntry(); c != trial3.Entry || b.grub()["saved_entry"] != trial3.Entry {
					t.Errorf("after the cut: committed %q (%v), grubenv %v", c, err, b.grub())
				}
				b.boot("gen-3", "boot-3")
			}
			b.calls()
			if err := Commit("gen-3", b.top); err != nil {
				t.Fatal(err)
			}
			b.is("kept", []string{"gen-3"}, []string{"B"}, "release=B\n", false)
			if p, err := ReadPending(); p != nil || err != nil || b.previous() != "gen-2\n" {
				t.Errorf("pending %+v (%v), previous %q", p, err, b.previous())
			}
			if len(told) != 1 || len(told[0]) != tc.ids {
				t.Errorf("rootd was told of %q, want %d deletes at once", told, tc.ids)
			}
			if want := []string{"update-kept: agentbox B runs well, and the box keeps it", "map[reason:update_kept release:B type:ALERT]"}; !slices.Equal(alerts, want) {
				t.Errorf("the alerts %q, want %q", alerts, want)
			}
			// GRUB's menu loses the older ones before the copies go
			if c := b.calls(); tc.ids == 5 && !strings.Contains(strings.Join(c, " "), "delete_@gen-1 delete_@gen-2 grub-mkconfig delete_state delete_memory delete_git") {
				t.Errorf("calls %q", c)
			}
			if c, err := os.ReadFile(filepath.Join(GrubDir, "grub.cfg")); err != nil || strings.Count(string(c), "menuentry") != 1 || !strings.Contains(string(c), trial3.Entry) {
				t.Errorf("grub.cfg, %v:\n%s", err, c)
			}
			if err := PruneGens(b.top); err != nil { // previous names one that is gone
				t.Error(err)
			}
		})
	}
}

// TestCommitUpdateFails: what stops an update's commit leaves the trial pending, with all that it hasn't deleted yet, and the
// next health run's commit ends it. Only what merely takes space stops nothing (#1167).
func TestCommitUpdateFails(t *testing.T) {
	for _, tc := range []struct {
		name   string
		break_ func(b *box) (mend func())
		err    string // "" for a commit that stands
		alerts string // their keys, each with a blank after it
		gens   []string
		rels   []string
		record string
		copies bool
	}{
		{"an older generation's boot dir can't be deleted", func(b *box) func() {
			d := filepath.Join(GensDir, "gen-1")
			os.Chmod(d, 0o500)
			b.t.Cleanup(func() { os.Chmod(d, 0o700) })
			return func() { os.Chmod(d, 0o700) }
		}, "permission denied", "older-generations ", []string{"gen-1", "gen-3"}, allRels, onTrial, true},
		{"a kept system mounts an older one's boot dir", func(b *box) func() {
			b.write(filepath.Join(b.top, "@gen-3/etc/fstab"), filepath.Join(GensDir, "gen-1")+" /boot none bind 0 0\n")
			return func() { b.write(filepath.Join(b.top, "@gen-3/etc/fstab"), "") }
		}, "fstab still binds", "retention older-generations ", allGens, allRels, onTrial, true},
		{"GRUB's menu can't be written once they are gone", func(b *box) func() {
			tool := filepath.Join(b.dir, "bin/grub-mkconfig")
			Hold = func(point string) {
				if point == "older-generations" {
					b.write(tool, "#!/bin/sh\nexit 1\n")
				}
			}
			return func() { Hold = nil; b.write(tool, menuAll) }
		}, "grub-mkconfig", "older-generations ", []string{"gen-3"}, allRels, onTrial, true},
		{"current is another release's", func(b *box) func() {
			os.Remove(currentLink)
			os.Symlink("releases/A", currentLink)
			return func() { os.Remove(currentLink); os.Symlink("releases/B", currentLink) }
		}, `is "releases/A", not the trial's release B`, "", allGens, allRels, onTrial, true},
		{"there is no current", func(b *box) func() {
			os.Remove(currentLink)
			return func() { os.Symlink("releases/B", currentLink) }
		}, "not the trial's release B", "", allGens, allRels, onTrial, true},
		{"the record can't be written", func(b *box) func() {
			os.Remove(filepath.Join(StateDir, "data-release"))
			b.write(filepath.Join(StateDir, "data-release/x"), "")
			return func() { os.RemoveAll(filepath.Join(StateDir, "data-release")) }
		}, "data-release", "", []string{"gen-3"}, allRels, "", true},
		{"a copy can't be deleted", func(b *box) func() {
			b.write(filepath.Join(b.dir, "fails-memory"), "")
			m := filepath.Join(StateDir, "before/memory")
			os.Chmod(m, 0o500)
			b.t.Cleanup(func() { os.Chmod(m, 0o700) })
			return func() {}
		}, "", "update-kept ", []string{"gen-3"}, []string{"B"}, "release=B\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newUpdate(t)
			alerts, told := "", 0
			Alert = func(key, _, _ string) { alerts += key + " " }
			AfterDelete = func(ids []string) error { told = len(ids); return nil }
			mend := tc.break_(b)
			err := Commit("gen-3", b.top)
			if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) || alerts != tc.alerts {
				t.Errorf("Commit: %v, alerts %q", err, alerts)
			}
			p, perr := ReadPending()
			if perr != nil || (p == nil) != (tc.err == "") {
				t.Errorf("pending %+v, %v", p, perr)
			}
			if tc.err == "" { // the copy takes space, and the next boot tries again
				if d := b.ls(filepath.Join(StateDir, "before")); !slices.Equal(d, []string{"memory"}) || told != 4 {
					t.Errorf("the copies %q, and rootd waits for %d deletes, want 4", d, told)
				}
				return
			}
			b.is("after the failure", tc.gens, tc.rels, tc.record, tc.copies)
			if cfg, err := os.ReadFile(filepath.Join(GrubDir, "grub.cfg")); err != nil || strings.Contains(string(cfg), "gen-2-") != (len(tc.gens) == 3 || tc.err == "grub-mkconfig") {
				t.Errorf("after the failure GRUB's menu has %q, %v", cfg, err) // a system that is gone must not stand there, whatever happened to another
			}
			mend()
			if err := Commit("gen-3", b.top); err != nil {
				t.Fatal(err)
			}
			b.is("the next commit", []string{"gen-3"}, []string{"B"}, "release=B\n", false)
			if p, err := ReadPending(); p != nil || err != nil {
				t.Errorf("pending %+v, %v", p, err)
			}
		})
	}
}

// TestLeftGeneration: an older generation in which somebody made a subvolume can't be deleted. Without its boot dir it can't
// start, and only takes space. So it holds up neither an update's commit, nor the deletes of the others, nor any later
// build. Each of them tries it again, and it alerts (#1171).
func TestLeftGeneration(t *testing.T) {
	half := func(b *box, g string) bool { // no boot dir, no entry in GRUB's menu, and its files
		_, e1 := os.Lstat(filepath.Join(GensDir, g))
		_, e2 := os.Lstat(filepath.Join(b.top, "@"+g))
		cfg, e3 := os.ReadFile(filepath.Join(GrubDir, "grub.cfg"))
		return os.IsNotExist(e1) && e2 == nil && e3 == nil && !strings.Contains(string(cfg), g+"-")
	}
	gone := func(b *box, g string) bool {
		_, err := os.Lstat(filepath.Join(b.top, "@"+g))
		return os.IsNotExist(err)
	}

	b := newUpdate(t)
	b.write(filepath.Join(b.top, "@gen-1/root/mine/.uuid"), "a subvolume that somebody made")
	var keys []string
	Alert = func(key, _, msg string) {
		if keys = append(keys, key); key == "left-gen-1" && !strings.HasPrefix(msg, "gen-1, an older system, could not be deleted") {
			t.Errorf("an alert: %s", msg)
		}
	}
	waits := 0 // for so many subvolumes: one that stays never goes
	AfterDelete = func(ids []string) error { waits = len(ids); return nil }
	if err := Commit("gen-3", b.top); err != nil || waits != 4 {
		t.Fatalf("%v, and it waits until %d subvolumes are gone, want 4: gen-2 and the copies of state, memory and git", err, waits)
	}
	if p, err := ReadPending(); p != nil || err != nil || !half(b, "gen-1") || !gone(b, "gen-2") || !slices.Equal(keys, []string{"left-gen-1", "update-kept"}) {
		t.Errorf("pending %+v (%v), gen-1 half there: %v, gen-2 gone: %v, alerts %q", p, err, half(b, "gen-1"), gone(b, "gen-2"), keys)
	}
	if r, err := os.ReadFile(filepath.Join(StateDir, "data-release")); string(r) != "release=B\n" || len(b.ls(filepath.Join(StateDir, "before"))) != 0 {
		t.Errorf("the record says %q (%v), copies %q", r, err, b.ls(filepath.Join(StateDir, "before")))
	}
	if _, why, err := Target("gen-1", []int{1, 3}); err != nil || why == "" {
		t.Errorf("a rollback to it: %q, %v", why, err)
	}

	b = newBox(t)
	bound := UnitBound{Unit: "a.service", BaseGen: 2, BaseDpkg: b.buildable("none")}
	b.units(filepath.Join(b.top, "@gen-2"), "", "l multi-user.target.wants/a.service a.service")
	b.write(filepath.Join(b.top, "@gen-3/root/mine/.uuid"), "a subvolume that somebody made")
	Alert, keys = func(key, _, _ string) { keys = append(keys, key) }, nil
	for _, m := range []string{"gen-4", "gen-5"} { // gen-4 is never armed, and goes
		if _, err := Build(bound.Job(m, "enable"), b.top); err != nil || !b.has(m) || !half(b, "gen-3") {
			t.Fatalf("a build of %s beside what is left of gen-3: %v", m, err)
		}
	}
	if !gone(b, "gen-4") || !slices.Equal(keys, []string{"left-gen-3", "left-gen-3"}) {
		t.Errorf("gen-4 gone: %v, alerts %q", gone(b, "gen-4"), keys)
	}
	os.RemoveAll(filepath.Join(b.top, "@gen-3/root/mine"))
	if err := PruneGens(b.top); err != nil || !gone(b, "gen-3") {
		t.Errorf("once that subvolume is gone: %v, gen-3 gone: %v", err, gone(b, "gen-3"))
	}
}

// TestCommitNoUpdate: the commit of any other trial leaves the releases and the record alone. Retention keeps what it kept
// before (#1167).
func TestCommitNoUpdate(t *testing.T) {
	b := newUpdate(t)
	p, err := ReadPending()
	if err != nil {
		t.Fatal(err)
	}
	p.Release = ""
	line, _ := json.Marshal(p)
	if strings.Contains(string(line), "release") {
		t.Errorf("pending.json of a trial that is no update's: %s", line)
	}
	b.write(filepath.Join(StateDir, "pending.json"), string(line))
	b.write(filepath.Join(StateDir, "data-release"), "release=B\n")
	if err := Commit("gen-3", b.top); err != nil {
		t.Fatal(err)
	}
	b.is("an OS change is kept", allGens, allRels, "release=B\n", true)
}

// newRelease is a box on release A that can take release B (#1167): gen-2 runs and is committed, gen-1 is kept, and gen-3 is
// left of a trial that failed. B's folder has an install.sh that does to a clone what the real one does, and then does does.
func newRelease(t *testing.T, does string) (*box, Update) {
	t.Helper()
	b := newBox(t)
	b.buildable("none")
	b.gen("gen-1")
	b.write(filepath.Join(StateDir, "previous"), "gen-1\n")
	b.units(filepath.Join(b.top, "@gen-2"), "for u in "+strings.Join(ops.MaskedUnits, " ")+"; do ln -s /dev/null $u; done; mkdir -p ../user; for u in "+
		strings.Join(ops.MaskedUserUnits, " ")+"; do ln -s /dev/null ../user/$u; done; echo A > agentbox-rootd.service",
		`[ ! -e "$BOX/systemctl-fails-${1##*/}" ] || { echo "systemctl fails" >&2; exit 1; }; mkdir -p agentbox-health.service.requires; ln -sf ../agentbox-release.service agentbox-health.service.requires/`)
	b.write(filepath.Join(b.top, "@gen-2/etc/agentbox-release"), "A\n")
	for _, g := range []string{"@gen-1", "@gen-2"} {
		b.write(filepath.Join(b.top, g, "usr/local/sbin/agentbox-boot-deadline"), "")
		b.write(filepath.Join(b.top, g, "etc/systemd/system/agentbox-screen.service"), "")
	}
	b.write(filepath.Join(b.dir, "new/install.sh"), `set -eu
echo "install.sh $1 ${2##*/}" >> "$BOX/calls"
echo "B's check" > "$2/usr/local/sbin/agentbox-release"
echo B > "$2/etc/agentbox-release"
cd "$2/etc/systemd/system"
echo "B's unit" > agentbox-release.service
rm agentbox-rootd.service
echo B > agentbox-new.service
`+does)
	b.calls()
	return b, Update{From: "A", To: "B", Dir: filepath.Join(b.dir, "new"), LastGen: 3, Base: &Net{Route: true}, Busy: func() error { return nil }}
}

// checked fails the test unless the generations gens have B's release check, and say that they are for A.
func (b *box) checked(gens ...string) {
	b.t.Helper()
	for _, g := range gens {
		for f, want := range map[string]string{"etc/agentbox-release": "A\n", "usr/local/sbin/agentbox-release": "B's check\n", "etc/systemd/system/agentbox-release.service": "B's unit\n"} {
			p := filepath.Join(b.top, "@"+g, f)
			if c, err := os.ReadFile(p); string(c) != want {
				b.t.Errorf("%s in %s says %q (%v), want %q", f, g, c, err, want)
			} else if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o644 && !strings.HasPrefix(f, "usr/") || fi.Mode().Perm() != 0o755 && strings.HasPrefix(f, "usr/") {
				b.t.Errorf("%s in %s has the mode %v", f, g, fi.Mode())
			}
		}
		if _, err := os.Readlink(filepath.Join(b.top, "@"+g, "etc/systemd/system/agentbox-health.service.requires/agentbox-release.service")); err != nil {
			b.t.Errorf("%s doesn't start the check: %v", g, err)
		}
	}
}

// TestArmUpdate: an update puts the new release into a clone of the running generation, gives every kept generation the
// check of whose the data is, the running one last, and arms the clone for one boot that root makes (#1167). The record
// says whose the data is before anything can boot the clone.
func TestArmUpdate(t *testing.T) {
	for _, last := range []int{0, 2, 4} { // what rootd counted: a build that it discarded has used a number too
		b, u := newRelease(t, "")
		u.LastGen = last
		name := filepath.Join(b.top, "@gen-1/etc/agentbox-release")
		if last == 4 {
			b.write(name, "0\n") // it says already whose it is
		}
		Hold = func(point string) { b.log("hold " + point) }
		Alert = func(_, _, msg string) { t.Errorf("an alert: %s", msg) }
		asked := 0
		u.Busy = func() error { asked++; return nil }
		p, err := ArmUpdate(u, b.top)
		if err != nil {
			t.Fatal(err)
		}
		m := Gen(max(3, last) + 1)
		want := Pending{Gen: m, Kernel: "7.0-1", Entry: "agentbox-" + m + "-7.0-1", Plan: "agentbox B", BootID: "boot-1", Replaces: "gen-2", NoReboot: true,
			Base: u.Base, ServiceState: true, Release: "B"}
		if *p != want {
			t.Errorf("armed %+v, want %+v", *p, want)
		}
		if q, err := ReadPending(); err != nil || q == nil || q.Release != "B" || q.Base == nil || *q.Base != *u.Base {
			t.Errorf("pending.json %+v, %v", q, err)
		}
		if env := b.grub(); env["next_entry"] != want.Entry || env["saved_entry"] != "agentbox-gen-2-7.0-1" {
			t.Errorf("grubenv %v", env)
		}
		if r, err := os.ReadFile(filepath.Join(StateDir, "data-release")); string(r) != "release=A\n" {
			t.Errorf("the record says %q, %v", r, err)
		}
		if d := b.disk(); !slices.Equal(d, []string{"gen-1", "gen-2", m}) {
			t.Errorf("the generations %q", d)
		}
		if last == 4 {
			if r, err := os.ReadFile(name); string(r) != "0\n" {
				t.Errorf("gen-1, which has a release, is for %q now, %v", r, err)
			}
			b.write(name, "A\n")
		}
		b.checked("gen-1", "gen-2")
		if r, err := os.ReadFile(filepath.Join(b.top, "@"+m, "etc/agentbox-release")); string(r) != "B\n" {
			t.Errorf("the clone is for %q, %v", r, err)
		}
		c := b.calls()
		enable := func(g string) string {
			return "systemctl_--root=" + filepath.Join(b.top, "@"+g) + "_enable_agentbox-release.service"
		}
		if i := slices.Index(c, "snapshot_@"+m); i < 0 || len(c) < i+7 || !slices.Equal(c[i:i+6], []string{"snapshot_@" + m, "install.sh_--into_@" + m, enable("gen-1"), enable("gen-2"), "hold_arm", "grub-mkconfig"}) {
			t.Errorf("calls %q", c)
		}
		if asked != 2 {
			t.Errorf("asked %d times whether the box is busy, want 2: before anything and right before the arm", asked)
		}

		// the box falls back from it
		b.boot("gen-2", "boot-2")
		told := tells()
		if err := SettleBoot(b.top); err != nil || !slices.Equal(*told, updateFailed) {
			t.Errorf("after the fallback: %v, alerts %q", err, *told)
		}
		if f, err := ReadFailed(m); err != nil || f == nil || f.Plan != UpdatePlan+"B" {
			t.Errorf("the failed trial's record: %+v, %v", f, err)
		}
		if cfg, err := os.ReadFile(filepath.Join(GrubDir, "grub.cfg")); err != nil || strings.Contains(string(cfg), "-"+m+"-") || !slices.Equal(b.disk(), []string{"gen-1", "gen-2"}) {
			t.Errorf("the failed system stays: %q, %v, GRUB's menu %s", b.disk(), err, cfg)
		}
	}
}

// tells collects what the alerts and the audit log say from here on.
func tells() *[]string {
	told := new([]string)
	Alert = func(_, title, msg string) { *told = append(*told, title+": "+msg) }
	Record = func(rec map[string]any) { *told = append(*told, fmt.Sprint(rec)) }
	return told
}

// updateFailed is what they say once an update's trial has failed.
var updateFailed = []string{"agentbox: update: the update to agentbox B failed: the release from before runs again, with its data", "map[reason:update_failed release:B type:ALERT]"}

// TestUpdateAfterFailed: an update whose trial failed keeps the next one out only until its trial is over, also on a box whose
// rootd, which has a trial ended, doesn't run: the next update can be what repairs it (#1167).
func TestUpdateAfterFailed(t *testing.T) {
	b, u := newRelease(t, "")
	if _, err := ArmUpdate(u, b.top); err != nil {
		t.Fatal(err)
	}
	for _, in := range []struct{ when, gen, boot string }{{"before the restart", "gen-2", "boot-1"}, {"while the trial runs", "gen-4", "boot-2"}} {
		b.boot(in.gen, in.boot)
		if err := UpdateReady("A"); !errors.Is(err, ErrBusy) {
			t.Errorf("%s: %v", in.when, err)
		}
	}
	b.boot("gen-2", "boot-3")
	if err := os.Remove(filepath.Join(procDir, "sys/kernel/random/boot_id")); err != nil {
		t.Fatal(err)
	}
	if err := UpdateReady("A"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("which boot it is can't be told: %v", err)
	}
	b.boot("gen-2", "boot-3")
	told := tells()
	p, err := ArmUpdate(u, b.top)
	if err != nil || p.Gen != "gen-5" || !slices.Equal(b.disk(), []string{"gen-1", "gen-2", "gen-5"}) || !slices.Equal(*told, updateFailed) {
		t.Fatalf("the next update: %+v, %v, on the disk %q, alerts %q", p, err, b.disk(), *told)
	}
	if f, err := ReadFailed("gen-4"); err != nil || f == nil {
		t.Errorf("the failed trial's record: %+v, %v", f, err)
	}

	// no restart comes for this one
	told = tells()
	if err := Disarm("gen-5", "", b.top); err != nil || !slices.Equal(b.disk(), []string{"gen-1", "gen-2"}) ||
		!slices.Equal(*told, []string{"agentbox: update: the update to agentbox B is taken back, as no restart came: the release from before runs on"}) {
		t.Errorf("taken back: %v, on the disk %q, alerts %q", err, b.disk(), *told)
	}
}

// TestSettleUpdateFails: what stops the failed system's end leaves the next boot right: GRUB's default is the committed system's.
func TestSettleUpdateFails(t *testing.T) {
	for breaks, want := range map[string]struct {
		err    bool
		alerts int
	}{"": {false, 0}, "fails-@gen-4": {false, 1}, "mkconfig-fails": {true, 0}} {
		b, u := newRelease(t, "")
		if _, err := ArmUpdate(u, b.top); err != nil {
			t.Fatal(err)
		}
		b.boot("gen-2", "boot-2")
		b.write(filepath.Join(GrubDir, "grubenv"), "")
		if breaks != "" {
			b.write(filepath.Join(b.dir, breaks), "")
		}
		told := tells()
		err := SettleBoot(b.top)
		left := slices.DeleteFunc(*told, func(s string) bool { return !strings.Contains(s, "gen-4, an older system, could not be deleted") })
		if p, perr := ReadPending(); (err != nil) != want.err || len(left) != want.alerts || p != nil || perr != nil || b.grub()["saved_entry"] != "agentbox-gen-2-7.0-1" {
			t.Errorf("%q: %v, alerts %q, pending %+v (%v), grubenv %v", breaks, err, left, p, perr, b.grub())
		}
		if _, err := os.Stat(filepath.Join(GensDir, "gen-4")); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("%q: the failed system can still start: %v", breaks, err)
		}
	}
}

// TestArmUpdateFails: whatever stops an update before its restart arms nothing and leaves the box on the older release, whose
// data it has not touched, and the next try goes through (#1167).
func TestArmUpdateFails(t *testing.T) {
	busy := func(at int) func(*box, *Update) func(*Update) {
		return func(_ *box, u *Update) func(*Update) {
			n := 0
			u.Busy = func() error {
				if n++; n == at {
					return errors.New("an import is unfinished")
				}
				return nil
			}
			return func(*Update) {}
		}
	}
	file := func(name, text string) func(*box, *Update) func(*Update) {
		return func(b *box, _ *Update) func(*Update) {
			p := filepath.Join(b.dir, name)
			old, err := os.ReadFile(p)
			b.write(p, text)
			return func(*Update) {
				if err != nil {
					os.Remove(p)
				} else {
					b.write(p, string(old))
				}
			}
		}
	}
	for _, tc := range []struct {
		name    string
		does    string // the new release's install.sh, besides
		break_  func(*box, *Update) (mend func(*Update))
		want    string
		started bool // the clone was made, so its end is an alert, and the record is there
	}{
		{name: "busy before it starts", break_: busy(1), want: "an import is unfinished"},
		{name: "busy right before the arm", break_: busy(2), want: "an import is unfinished", started: true},
		{name: "the data is another release's", break_: file("os/data-release", "release=older\n"), want: `os/data-release says "release=older\n"`},
		{name: "the data is on trial", break_: file("os/data-release", "release=A\nfrom=older\ngen=gen-2\n"), want: "the data is not agentbox A's"},
		{name: "the committed generation is another", break_: file("bootpart/agentbox/committed", "agentbox-gen-1-7.0-1\n"), want: "is not the committed generation"},
		{name: "a trial is pending", break_: func(b *box, _ *Update) func(*Update) {
			b.arm()
			return func(*Update) {
				if err := Disarm("gen-3", "pnd_1", b.top); err != nil {
					b.t.Error(err)
				}
			}
		}, want: ErrBusy.Error()},
		{name: "the release can't be installed", does: "[ ! -e \"$BOX/broken\" ] || { echo 'install.sh: broken' >&2; exit 1; }", break_: file("broken", ""), want: "install.sh: broken", started: true},
		{name: "a unit that guards the box changes", does: "[ ! -e \"$BOX/broken\" ] || rm multi-user.target.wants/ssh.service", break_: file("broken", ""),
			want: "unit check: ssh.service was enabled by multi-user.target.wants/ssh.service and sshd.service and is now enabled by sshd.service", started: true},
		{name: "a unit that the release masks isn't masked", does: "[ ! -e \"$BOX/broken\" ] || rm snapd.service ../user/podman-auto-update.timer", break_: file("broken", ""),
			want: "unit check: snapd.service is not masked; podman-auto-update.timer (every user's) is not masked", started: true},
		{name: "an older generation doesn't take the check", break_: file("systemctl-fails-@gen-1", ""), want: "systemctl fails", started: true},
		{name: "the running one doesn't", break_: file("systemctl-fails-@gen-2", ""), want: "systemctl fails", started: true},
		{name: "GRUB's menu can't be written for the arm", break_: func(b *box, u *Update) func(*Update) {
			if err := dropGens(b.top, []int{1, 2, 3}, []int{3}); err != nil { // the build would, and fail there
				b.t.Fatal(err)
			}
			return file("mkconfig-fails", "")(b, u)
		}, want: "grub-mkconfig", started: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, u := newRelease(t, tc.does)
			told := tells()
			mend := tc.break_(b, &u)
			before, _ := os.ReadFile(filepath.Join(StateDir, "data-release"))
			p, err := ArmUpdate(u, b.top)
			var end []string
			if tc.started {
				end = []string{"agentbox: update: the update to agentbox B stopped before the restart: the release from before runs on"}
			}
			if p != nil || err == nil || !strings.Contains(err.Error(), tc.want) || b.has("gen-4") || !slices.Equal(*told, end) {
				t.Errorf("%+v, %v, alerts %q, gen-4 there: %v; want %q", p, err, *told, b.has("gen-4"), tc.want)
			}
			if e := b.grub()["next_entry"]; strings.Contains(e, "gen-4") {
				t.Errorf("the next boot tries %s", e)
			}
			if r, _ := os.ReadFile(filepath.Join(StateDir, "data-release")); tc.started && string(r) != "release=A\n" || !tc.started && !slices.Equal(r, before) {
				t.Errorf("the record says %q", r)
			}
			if r, err := os.ReadFile(filepath.Join(b.top, "@gen-2/etc/systemd/system/agentbox-rootd.service")); string(r) != "A\n" {
				t.Errorf("the running system's units changed: %q, %v", r, err)
			}
			mend(&u)
			if p, err := ArmUpdate(u, b.top); err != nil || p.Gen != "gen-4" {
				t.Fatalf("the next try: %+v, %v", p, err)
			}
			b.checked("gen-1", "gen-2")
		})
	}
}
