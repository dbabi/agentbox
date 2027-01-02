package gens

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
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
			Alert = func(_, _, msg string) { t.Errorf("an alert: %s", msg) }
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
		}, "", "", []string{"gen-3"}, []string{"B"}, "release=B\n", false},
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
		if keys = append(keys, key); !strings.HasPrefix(msg, "gen-1, an older system, could not be deleted") {
			t.Errorf("an alert: %s", msg)
		}
	}
	waits := 0 // for so many subvolumes: one that stays never goes
	AfterDelete = func(ids []string) error { waits = len(ids); return nil }
	if err := Commit("gen-3", b.top); err != nil || waits != 4 {
		t.Fatalf("%v, and it waits until %d subvolumes are gone, want 4: gen-2 and the copies of state, memory and git", err, waits)
	}
	if p, err := ReadPending(); p != nil || err != nil || !half(b, "gen-1") || !gone(b, "gen-2") || !slices.Equal(keys, []string{"left-gen-1"}) {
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
