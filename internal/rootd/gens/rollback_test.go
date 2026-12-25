package gens

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// back is the rollback that these tests arm: gen-1, from the committed gen-3.
var back = Built{Gen: "gen-1", Kernel: "7.0-1", Entry: "agentbox-gen-1-7.0-1", Rollback: true}

// newBack is a box that runs the committed gen-3 and keeps gen-1 and gen-2, with grub.cfg listing all three.
func newBack(t *testing.T) *box {
	t.Helper()
	b := newBox(t)
	b.gen("gen-1")
	b.boot("gen-3", "boot-1")
	b.write(Committed, trial3.Entry+"\n")
	b.env("saved_entry=" + trial3.Entry)
	if err := UpdateGrub(); err != nil {
		t.Fatal(err)
	}
	b.calls()
	return b
}

func (b *box) previous() string {
	p, _ := os.ReadFile(filepath.Join(StateDir, "previous"))
	return string(p)
}

// disk is the generations that are there, whole.
func (b *box) disk() (gens []string) {
	for _, g := range []string{"gen-1", "gen-2", "gen-3", "gen-4", "gen-5", "gen-6"} {
		if b.has(g) {
			gens = append(gens, g)
		}
	}
	return gens
}

// TestArmRollback: a rollback arms a kept generation's own entry (§3.3, #743). It clones and snapshots nothing, deletes the
// service snapshots an earlier trial left, and records the generation it replaces.
func TestArmRollback(t *testing.T) {
	b := newBack(t)
	var deleted []string
	AfterDelete = func(ids []string) error { deleted = append(deleted, ids...); return nil }
	for _, n := range []string{"ntfy-pre-gen-1", "tailscale-pre-gen-3", "ntfy-failed-gen-2"} {
		b.write(filepath.Join(SnapshotsDir, n, "state"), n)
	}
	p, err := Arm(back, "pnd_1", "pnd_1", false, b.top)
	want := Pending{Gen: "gen-1", Kernel: "7.0-1", Entry: back.Entry, Plan: "pnd_1", BootID: "boot-1", Op: "pnd_1", Replaces: "gen-3"}
	if err != nil || *p != want {
		t.Fatalf("Arm = %+v, %v", p, err)
	}
	if q, err := ReadPending(); err != nil || *q != want {
		t.Errorf("pending.json = %+v, %v", q, err)
	}
	if env := b.grub(); env["next_entry"] != back.Entry || env["saved_entry"] != trial3.Entry {
		t.Errorf("grubenv %v", env)
	}
	if c := b.calls(); !slices.Equal(c, []string{"delete_ntfy-pre-gen-1", "delete_tailscale-pre-gen-3", "grub-mkconfig",
		"grub-editenv_set_next_entry=" + back.Entry, "grub-editenv_list"}) {
		t.Errorf("calls %q", c)
	}
	if n := b.names(); !slices.Equal(n, []string{"ntfy-failed-gen-2"}) || !slices.Equal(deleted, []string{"777", "777"}) {
		t.Errorf("@snapshots %q, rootd told of %q", n, deleted)
	}
}

// TestArmRollbackRefused: what stops a rollback's arm arms nothing, sends one ALERT, and deletes no generation: the target is
// a kept one, which a later rollback may still go to.
func TestArmRollbackRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  func(b *box, r *Built)
		err  string
	}{
		{"the committed generation", func(b *box, r *Built) { *r = trial3; r.Rollback = true }, "the committed generation"},
		{"a pruned one", func(b *box, r *Built) { r.Gen, r.Entry = "gen-9", "agentbox-gen-9-7.0-1" }, "not kept"},
		{"a failed trial that is still there", func(b *box, r *Built) {
			b.gen("gen-4")
			r.Gen, r.Entry = "gen-4", "agentbox-gen-4-7.0-1"
		}, "not kept"},
		{"no kernel", func(b *box, _ *Built) { os.Remove(filepath.Join(GensDir, "gen-1/vmlinuz-7.0-1")) }, "no kernel"},
		{"no initrd", func(b *box, _ *Built) { os.Remove(filepath.Join(GensDir, "gen-1/initrd.img-7.0-1")) }, "initrd.img-7.0-1"},
		{"no entry in grub.cfg", func(b *box, _ *Built) { b.write(filepath.Join(GrubDir, "grub.cfg"), "") }, "menu entry"},
		{"no subvolume", func(b *box, _ *Built) { os.RemoveAll(filepath.Join(b.top, "@gen-1")) }, "@gen-1"},
		{"another kernel by now", func(b *box, _ *Built) {
			b.write(filepath.Join(GensDir, "gen-1/vmlinuz-7.0-2"), "")
			b.write(filepath.Join(GensDir, "gen-1/initrd.img-7.0-2"), "")
			if err := UpdateGrub(); err != nil {
				b.t.Fatal(err)
			}
		}, "7.0-2"},
		{"another generation runs", func(b *box, _ *Built) { b.boot("gen-2", "boot-2") }, "not the committed generation"},
		{"a trial is pending", func(b *box, _ *Built) {
			b.gen("gen-4")
			if _, err := Arm(Built{Gen: "gen-4", Kernel: "7.0-1", Entry: "agentbox-gen-4-7.0-1"}, "pnd_0", "h", false, b.top); err != nil {
				b.t.Fatal(err)
			}
		}, "busy"},
		{"a snapshot can't be deleted", func(b *box, _ *Built) {
			b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-1/state"), "")
			b.write(filepath.Join(b.dir, "fails-ntfy-pre-gen-1"), "")
		}, "ntfy-pre-gen-1"},
		{"update-grub fails", func(b *box, _ *Built) { b.write(filepath.Join(b.dir, "mkconfig-fails"), "") }, "grub-mkconfig"},
		{"the next_entry write never starts", func(b *box, _ *Built) { b.write(filepath.Join(b.dir, "editenv-fails"), "") }, "grub-editenv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBack(t)
			r := back
			tc.set(b, &r)
			before, gone := b.grub(), slices.Contains([]string{"no subvolume"}, tc.name)
			pend, _ := ReadPending()
			var alerts []string
			Alert = func(_, _, msg string) { alerts = append(alerts, msg) }
			b.calls()
			p, err := Arm(r, "pnd_1", "pnd_1", false, b.top)
			if p != nil || err == nil || !strings.Contains(err.Error(), tc.err) {
				t.Errorf("Arm = %+v, %v, want %q", p, err, tc.err)
			}
			q, _ := ReadPending()
			if (q == nil) != (pend == nil) || q != nil && *q != *pend || b.grub()["next_entry"] != before["next_entry"] {
				t.Errorf("pending.json %+v, grubenv %v", q, b.grub())
			}
			if c := b.calls(); slices.ContainsFunc(c, func(s string) bool { return strings.HasPrefix(s, "delete_@") }) || !gone && !b.has("gen-1") || !b.has("gen-2") || !b.has("gen-3") {
				t.Errorf("a generation was deleted: %q", c)
			}
			if len(alerts) != 1 || !strings.Contains(alerts[0], "rollback") {
				t.Errorf("alerts %q", alerts)
			}
		})
	}
}

// TestRollbackFails: a rollback that the box fell back from, or that no reboot came for, ends as any trial, and the kept
// generation it tried stays (#743): the next rollback to it can still come. Another row's disarm of it changes nothing.
func TestRollbackFails(t *testing.T) {
	for _, tc := range []struct {
		name string
		boot string // the boot after the arm; "" is none
	}{{"it falls back", "boot-2"}, {"no reboot comes", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBack(t)
			if _, err := Arm(back, "pnd_1", "pnd_1", false, b.top); err != nil {
				t.Fatal(err)
			}
			if tc.boot != "" {
				b.boot("gen-3", tc.boot)
				if p, err := Settle(); p != nil || err != nil {
					t.Fatalf("Settle = %+v, %v", p, err)
				}
			}
			b.calls()
			for range 2 { // and a rerun after a cut
				if err := Disarm("gen-1", "pnd_1", b.top); err != nil {
					t.Fatal(err)
				}
			}
			if f, err := ReadFailed("gen-1"); err != nil || f == nil || f.Op != "pnd_1" || f.Booted != trial3.Entry {
				t.Errorf("failed/gen-1.json = %+v, %v", f, err)
			}
			if p, _ := ReadPending(); p != nil || b.grub()["next_entry"] != "" || b.grub()["saved_entry"] != trial3.Entry || b.previous() != "" {
				t.Errorf("pending %+v, grubenv %v, previous %q", p, b.grub(), b.previous())
			}
			if d := b.disk(); !slices.Equal(d, []string{"gen-1", "gen-2", "gen-3"}) {
				t.Errorf("left %q", d)
			}
			if _, err := Arm(back, "pnd_2", "pnd_2", false, b.top); err != nil {
				t.Errorf("a second rollback: %v", err)
			}
		})
	}
}

// TestCommitPrevious: each commit records the generation it replaces in os/previous, from the arm's record, also when it runs
// again after a cut right after the committed-file write, and before it the one that the box ran before that. Retention
// keeps those two, however many rollbacks came (§3.3 step 7, #743). What never committed goes: a failed trial is newer than
// all of them.
func TestCommitPrevious(t *testing.T) {
	for _, cut := range []bool{false, true} {
		b := newBack(t)
		b.gen("gen-4") // a failed trial's, which its discard left
		boot := 1
		commit := func(r Built, prev string, disk ...string) {
			t.Helper()
			was, wasPrev := b.grub()["saved_entry"], b.previous()
			b.write(filepath.Join(b.dir, "bin/grub-mkconfig"), mkconfig)
			if err := UpdateGrub(); err != nil {
				t.Fatal(err)
			}
			if _, err := Arm(r, "pnd_1", "pnd_1", false, b.top); err != nil {
				t.Fatal(err)
			}
			armed, _ := os.ReadFile(filepath.Join(StateDir, "pending.json"))
			boot++
			b.boot(r.Gen, fmt.Sprintf("boot-%d", boot))
			b.linux(r.Gen)
			if cut { // the default is r in both places then, and nothing after them is written
				b.cutAt("previous", func() error { return Commit(r.Gen, b.top) })
				if c, _ := CommittedEntry(); c != r.Entry || b.grub()["saved_entry"] != r.Entry || b.previous() != wasPrev {
					t.Fatalf("after the cut: committed %q, grubenv %v, previous %q", c, b.grub(), b.previous())
				}
				boot++
				b.boot(r.Gen, fmt.Sprintf("boot-%d", boot))
			}
			if err := Commit(r.Gen, b.top); err != nil {
				t.Fatal(err)
			}
			if cut { // one more, with the record written and pending.json still there
				b.write(filepath.Join(StateDir, "pending.json"), string(armed))
				if err := Commit(r.Gen, b.top); err != nil {
					t.Fatal(err)
				}
			}
			if c, _ := CommittedEntry(); c != r.Entry || b.previous() != prev {
				t.Errorf("cut %v: from %s, committed %q, previous %q, want %q", cut, was, c, b.previous(), prev)
			}
			if d := b.disk(); !slices.Equal(d, disk) {
				t.Errorf("cut %v: from %s to %s left %q, want %q", cut, was, r.Gen, d, disk)
			}
		}
		to := func(gen string, rollback bool) Built {
			return Built{Gen: gen, Kernel: "7.0-1", Entry: "agentbox-" + gen + "-7.0-1", Rollback: rollback}
		}
		commit(back, "gen-3\n", "gen-1", "gen-2", "gen-3")
		commit(to("gen-2", true), "gen-1\ngen-3\n", "gen-1", "gen-2", "gen-3")
		commit(to("gen-1", true), "gen-2\ngen-3\n", "gen-1", "gen-2", "gen-3")
		b.gen("gen-5") // built on gen-1: the box ran gen-1 and gen-2 last before it
		commit(to("gen-5", false), "gen-1\ngen-2\n", "gen-1", "gen-2", "gen-5")
	}
	// a record that names no generation keeps them all, and stops every change. A commit writes a new one
	for _, bad := range []string{"gen-0\n", "gen-1\nx\n", ""} {
		b := newBack(t)
		b.gen("gen-4")
		b.write(filepath.Join(StateDir, "previous"), bad)
		if err := PruneGens(b.top); err == nil || !strings.Contains(err.Error(), "previous") || !b.has("gen-4") {
			t.Errorf("previous %q: %v", bad, err)
		}
		if _, err := Arm(back, "pnd_1", "pnd_1", false, b.top); err == nil {
			t.Errorf("previous %q: a rollback is armed", bad)
		}
		os.Remove(filepath.Join(StateDir, "previous"))
		if _, err := Arm(back, "pnd_1", "pnd_1", false, b.top); err != nil {
			t.Fatal(err)
		}
		b.write(filepath.Join(StateDir, "previous"), bad)
		b.boot("gen-1", "boot-2")
		b.linux("gen-1")
		if err := Commit("gen-1", b.top); err != nil || b.previous() != "gen-3\n" || b.has("gen-4") {
			t.Errorf("a commit with previous %q: %v, and then %q", bad, err, b.previous())
		}
	}
	// a trial that was armed before pending.json said what it replaces leaves the record as it is
	b := newBack(t)
	b.write(filepath.Join(StateDir, "previous"), "gen-2\n")
	b.write(filepath.Join(StateDir, "pending.json"), `{"gen":"gen-1","kernel":"7.0-1","entry":"`+back.Entry+`","bootId":"boot-1"}`)
	b.boot("gen-1", "boot-2")
	b.linux("gen-1")
	if err := Commit("gen-1", b.top); err != nil || b.previous() != "gen-2\n" {
		t.Errorf("a trial that replaces none: %v, previous %q", err, b.previous())
	}
	// and a write that fails keeps the trial pending, for the next health run to commit again
	b = newBack(t)
	if _, err := Arm(back, "pnd_1", "pnd_1", false, b.top); err != nil {
		t.Fatal(err)
	}
	b.boot("gen-1", "boot-2")
	b.linux("gen-1")
	b.write(filepath.Join(StateDir, "previous/x"), "")
	if err := Commit("gen-1", b.top); err == nil {
		t.Error("a previous that was not written went unreported")
	}
	if p, err := ReadPending(); p == nil || err != nil || len(b.disk()) != 3 {
		t.Errorf("pending %+v (%v), left %q", p, err, b.disk())
	}
}

// TestDoomed: while a trial is pending, the next prune would delete neither its generation nor, in its place, one that was
// committed: only what a failed trial left. The generation that runs and the one GRUB boots stay as well, however old.
func TestDoomed(t *testing.T) {
	b := newBack(t)
	b.gen("gen-4") // a failed trial's
	b.gen("gen-5")
	if err := UpdateGrub(); err != nil {
		t.Fatal(err)
	}
	if _, err := Arm(Built{Gen: "gen-5", Kernel: "7.0-1", Entry: "agentbox-gen-5-7.0-1"}, "pnd_1", "pnd_1", false, b.top); err != nil {
		t.Fatal(err)
	}
	all := []int{1, 2, 3, 4, 5}
	if d, err := Doomed(all); err != nil || !slices.Equal(d, []int{4}) {
		t.Errorf("Doomed = %v, %v", d, err)
	}
	os.Remove(filepath.Join(StateDir, "pending.json"))
	b.write(Committed, "agentbox-gen-5-7.0-1\n")
	b.write(filepath.Join(StateDir, "previous"), "gen-4\ngen-3\n")
	for _, tc := range []struct {
		booted, saved string
		want          []int
	}{{"gen-5", "gen-5", []int{1, 2}}, {"gen-1", "gen-5", []int{2}}, {"gen-5", "gen-2", []int{1}}} {
		b.boot(tc.booted, "boot-2")
		b.env("saved_entry=agentbox-" + tc.saved + "-7.0-1")
		if d, err := Doomed(all); err != nil || !slices.Equal(d, tc.want) {
			t.Errorf("%s runs and GRUB boots %s: Doomed = %v, %v, want %v", tc.booted, tc.saved, d, err, tc.want)
		}
	}
}

// TestTarget: a rollback may go to a kept generation other than the committed one, whose newest kernel has its initrd and an
// entry in grub.cfg.
func TestTarget(t *testing.T) {
	b := newBack(t)
	all := []int{1, 2, 3}
	if k, why, err := Target("gen-1", all); k != "7.0-1" || why != "" || err != nil {
		t.Errorf("gen-1: %q, %q, %v", k, why, err)
	}
	for g, want := range map[string]string{"gen-3": "the committed generation", "gen-4": "not kept", "gen-0": "not kept", "x": "not kept"} {
		if _, why, err := Target(g, all); !strings.Contains(why, want) || err != nil {
			t.Errorf("%s: %q, %v", g, why, err)
		}
	}
	b.gen("gen-4")
	if _, why, err := Target("gen-4", append(all, 4)); !strings.Contains(why, "not kept") || err != nil {
		t.Errorf("a failed trial's: %q, %v", why, err)
	}
	b.write(filepath.Join(StateDir, "previous"), "gen-4\n") // the one a rollback left: it is newer than the committed one
	if err := UpdateGrub(); err != nil {
		t.Fatal(err)
	}
	if k, why, err := Target("gen-4", append(all, 4)); k != "7.0-1" || why != "" || err != nil {
		t.Errorf("the generation a rollback left: %q, %q, %v", k, why, err)
	}
	os.Remove(Committed)
	if _, _, err := Target("gen-1", all); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("no committed file: %v", err)
	}
}
