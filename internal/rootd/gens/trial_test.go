package gens

import (
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// box is a stand-in box for the trial's functions: /bootpart, os/, /proc and the pool under a temp dir, with GRUB's tools,
// btrfs and the mount tools as shell scripts first on PATH. grub-editenv keeps grubenv as name=value lines, grub-mkconfig
// lists an entry for each boot dir, a subvolume is a dir with its UUID in .uuid, and a service's state dir a link to the
// live one. Each call of GRUB's tools, each subvolume made, deleted or swapped, each sync of the pool, and each service's
// umount and mount goes to calls.
type box struct {
	t        *testing.T
	dir, top string
}

const editenv = `#!/bin/sh
echo grub-editenv $2 $3 >> "$BOX/calls"
if [ -e "$1" ] && { [ ! -s "$1" ] || grep -q '^garbage' "$1"; }; then echo "invalid environment block" >&2; exit 1; fi
[ "$2" != list ] || exec cat "$1"
if [ -e "$BOX/editenv-fails" ]; then exit 1; fi
touch "$1"
grep -v "^${3%%=*}=" "$1" > "$1.t" || :
echo "$3" >> "$1.t"
mv "$1.t" "$1"
`

const mkconfig = `#!/bin/sh
echo grub-mkconfig >> "$BOX/calls"
[ ! -e "$BOX/mkconfig-fails" ] || exit 1
for d in "$BOX"/bootpart/agentbox/gens/gen-*; do
	[ -d "$d" ] || continue
	for k in "$d"/vmlinuz-*; do echo "menuentry 'x' --id 'agentbox-${d##*/}-${k##*/vmlinuz-}' {"; done
done > "$2"
`

const btrfsTool = `#!/bin/sh
case "$1 $2" in
"inspect-internal rootid") echo 777 ;;
"subvolume delete") # a subvolume under it, which has a .uuid here, needs -R
	r=; if [ "$3" = -R ]; then r=1; shift; fi
	echo "delete ${3##*/}" >> "$BOX/calls"
	[ ! -e "$BOX/fails-${3##*/}" ] && { [ -n "$r" ] || [ -z "$(find "$3" -mindepth 2 -name .uuid)" ]; } && rm -r "$3" ;;
"subvolume snapshot")
	ro=; if [ "$3" = -r ]; then ro=" ro"; shift; fi
	[ ! -e "$4" ] && [ ! -e "$BOX/fails-${4##*/}" ] || exit 1
	echo "snapshot$ro ${4##*/}" >> "$BOX/calls"
	n=$(($(cat "$BOX/uuids") + 1)); echo $n > "$BOX/uuids"
	cp -RH "$3" "$4"; echo "uuid-$n" > "$4/.uuid" ;;
"filesystem sync") echo sync >> "$BOX/calls" ;;
"subvolume show") printf '%s\n\tUUID: \t\t\t%s\n\tParent UUID: \t\tuuid-0\n' "$3" "$(cat "$3/.uuid")" ;;
esac
`

// mountTool mounts a service's state dir by name, as fstab has it; the btrfs top level is there already.
const mountTool = `#!/bin/sh
[ "$1" != -o ] || exit 0
echo "mount ${1##*/}" >> "$BOX/calls"
echo "36 1 0:32 /@var_lib_${1##*/} $1 rw - btrfs /dev/x rw" >> "$BOX/proc/self/mountinfo"
`

const umountTool = `#!/bin/sh
case "$2" in */var/lib/*) echo "umount ${2##*/}" >> "$BOX/calls" ;; esac
grep -vF " $2 " "$BOX/proc/self/mountinfo" > "$BOX/mounts"
mv "$BOX/mounts" "$BOX/proc/self/mountinfo"
`

func newBox(t *testing.T) *box {
	t.Helper()
	b := &box{t: t, dir: t.TempDir()}
	b.top = filepath.Join(b.dir, "top")
	savedV := []*string{&GensDir, &Committed, &GrubDir, &StateDir, &procDir, &lockPath, &SnapshotsDir, &restoreTop, &reconciled, &dpkgStatus,
		&espDir, &shimDir, &grubLib, &firmwareDir, &bootDiskFile, &releasesDir, &currentLink}
	old := make([]string, len(savedV))
	for i, v := range savedV {
		old[i] = *v
	}
	cp, al, st, ad, sv, ex, ho, re, dc := checkpoint, Alert, Settled, AfterDelete, Services, exchange, Hold, Record, dropCache
	t.Cleanup(func() {
		for i, v := range savedV {
			*v = old[i]
		}
		checkpoint, Alert, Settled, AfterDelete, Services, exchange, Hold, Record, dropCache = cp, al, st, ad, sv, ex, ho, re, dc
	})
	checkpoint = func(string) error { return nil }
	GensDir, Committed, GrubDir = filepath.Join(b.dir, "bootpart/agentbox/gens"), filepath.Join(b.dir, "bootpart/agentbox/committed"), filepath.Join(b.dir, "bootpart/grub")
	StateDir, procDir = filepath.Join(b.dir, "os"), filepath.Join(b.dir, "proc")
	lockPath = filepath.Join(StateDir, "lock")
	espDir, shimDir, grubLib = filepath.Join(b.dir, "esp"), filepath.Join(b.dir, "lib/shim"), filepath.Join(b.dir, "lib/grub")
	firmwareDir, bootDiskFile = filepath.Join(b.dir, "firmware"), filepath.Join(b.dir, "boot-disk")
	SnapshotsDir, restoreTop, reconciled = filepath.Join(b.top, "@snapshots"), b.top, filepath.Join(b.dir, "reconciled")
	dpkgStatus = filepath.Join(b.dir, "status")
	releasesDir, currentLink = filepath.Join(b.dir, "releases"), filepath.Join(b.dir, "current")
	b.write(dpkgStatus, "")
	os.MkdirAll(SnapshotsDir, 0o755)
	b.write(filepath.Join(b.dir, "uuids"), "0\n")
	Services = slices.Clone(Services)
	for i, s := range Services {
		b.write(filepath.Join(b.top, s.Subvol, ".uuid"), s.Name+"-live\n")
		b.write(filepath.Join(b.top, s.Subvol, "state"), "before")
		Services[i].Dir = filepath.Join(b.dir, s.Dir)
		os.MkdirAll(filepath.Dir(Services[i].Dir), 0o755)
		if err := os.Symlink(filepath.Join(b.top, s.Subvol), Services[i].Dir); err != nil {
			t.Fatal(err)
		}
	}
	exchange = func(x, y string) error {
		b.log("exchange " + filepath.Base(x) + " " + filepath.Base(y))
		return errors.Join(os.Rename(x, x+".t"), os.Rename(y, x), os.Rename(x+".t", y))
	}
	bin := filepath.Join(b.dir, "bin")
	for p, s := range map[string]string{"grub-editenv": editenv, "grub-mkconfig": mkconfig, "grub-script-check": "#!/bin/sh\n", "btrfs": btrfsTool,
		"findmnt": "#!/bin/sh\necho /dev/x\n", "mount": mountTool, "umount": umountTool} {
		b.write(filepath.Join(bin, p), s)
		os.Chmod(filepath.Join(bin, p), 0o755)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	t.Setenv("BOX", b.dir)
	for _, d := range []string{GrubDir, StateDir} {
		os.MkdirAll(d, 0o755)
	}
	b.gen("gen-2")
	b.gen("gen-3")
	b.boot("gen-2", "boot-1")
	b.write(Committed, "agentbox-gen-2-7.0-1\n")
	b.env("saved_entry=agentbox-gen-2-7.0-1")
	return b
}

func (b *box) write(p, s string) {
	b.t.Helper()
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		b.t.Fatal(err)
	}
}

// gen puts a generation's boot dir and subvolume on the box.
func (b *box) gen(g string) {
	for _, f := range []string{"vmlinuz-7.0-1", "initrd.img-7.0-1"} {
		b.write(filepath.Join(GensDir, g, f), g)
	}
	b.write(filepath.Join(b.top, "@"+g, "etc/fstab"), "")
}

// boot has the box run gen with boot id: /run is empty, and fstab's subvolumes are mounted by name.
func (b *box) boot(gen, id string) {
	os.Remove(reconciled)
	m := "35 1 0:32 /@snapshots " + SnapshotsDir + " rw - btrfs /dev/x rw\n37 1 259:1 / " + espDir + " rw - vfat /dev/y rw\n"
	for _, s := range Services {
		m += "36 1 0:32 /" + s.Subvol + " " + s.Dir + " rw - btrfs /dev/x rw\n"
	}
	b.write(filepath.Join(procDir, "self/mountinfo"), m)
	b.write(filepath.Join(procDir, "cmdline"), "ro rootflags=subvol=@"+gen+"\n")
	b.write(filepath.Join(procDir, "sys/kernel/osrelease"), "7.0-1\n")
	b.write(filepath.Join(procDir, "sys/kernel/random/boot_id"), id+"\n")
}

func (b *box) env(lines ...string) {
	b.write(filepath.Join(GrubDir, "grubenv"), strings.Join(lines, "\n")+"\n")
}

func (b *box) log(call string) {
	f, err := os.OpenFile(filepath.Join(b.dir, "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		b.t.Fatal(err)
	}
	defer f.Close()
	f.WriteString(call + "\n")
}

// calls are the tool calls since the last calls.
func (b *box) calls() []string {
	p := filepath.Join(b.dir, "calls")
	c, _ := os.ReadFile(p)
	os.Remove(p)
	return strings.Fields(strings.ReplaceAll(strings.TrimSpace(string(c)), " ", "_"))
}

func (b *box) has(gen string) bool {
	_, e1 := os.Stat(filepath.Join(GensDir, gen))
	_, e2 := os.Stat(filepath.Join(b.top, "@"+gen))
	if (e1 == nil) != (e2 == nil) {
		b.t.Errorf("half of %s is there: boot dir %v, subvolume %v", gen, e1, e2)
	}
	return e1 == nil
}

func (b *box) grub() map[string]string {
	env, err := ReadGrubEnv()
	if err != nil {
		b.t.Fatal(err)
	}
	return env
}

// arm sets gen-3 up for its trial.
func (b *box) arm() {
	b.t.Helper()
	if _, err := Arm(trial3, "pnd_1", "h1", false, b.top); err != nil {
		b.t.Fatal(err)
	}
}

// linux has grub-mkconfig give gen's entry the command line that boot gives gen, which a commit compares.
func (b *box) linux(gen string) {
	p := filepath.Join(b.dir, "bin/grub-mkconfig")
	b.write(p, "#!/bin/sh\nc=\"menuentry 'x' --id 'agentbox-"+gen+"-7.0-1' {\n linux /k ro rootflags=subvol=@"+gen+"\n}\"\n"+
		"if [ $# = 0 ]; then echo \"$c\"; else echo \"$c\" > \"$2\"; fi\n")
}

var trial3 = Built{Gen: "gen-3", Kernel: "7.0-1", Entry: "agentbox-gen-3-7.0-1"}

// TestArm: the arm is the last step before the reboot (#29): update-grub, then pending.json with the row's op and the
// generation it replaces, then next_entry. A failure before that arms nothing and discards gen-M with one ALERT; a
// next_entry write that may have landed leaves the trial pending. A pending trial, whose generation no failure deletes,
// or a boot that is not the committed generation's, arms nothing. An emptied grubenv gets its saved_entry back first, GRUB's one-shot fallback.
func TestArm(t *testing.T) {
	b := newBox(t)
	b.env("other=1")
	alerts := 0
	Alert = func(string, string, string) { alerts++ }
	p, err := Arm(trial3, "pnd_1", "h1", false, b.top)
	want := Pending{Gen: "gen-3", Kernel: "7.0-1", Entry: "agentbox-gen-3-7.0-1", Plan: "h1", BootID: "boot-1", Op: "pnd_1", Replaces: "gen-2"}
	if err != nil || *p != want {
		t.Fatalf("Arm = %+v, %v", p, err)
	}
	if q, err := ReadPending(); err != nil || *q != want {
		t.Errorf("pending.json = %+v, %v", q, err)
	}
	if env := b.grub(); env["next_entry"] != want.Entry || env["saved_entry"] != "agentbox-gen-2-7.0-1" || env["other"] != "1" {
		t.Errorf("grubenv %v", env)
	}
	if c := b.calls(); !slices.Equal(c, []string{"grub-editenv_set_saved_entry=agentbox-gen-2-7.0-1", "grub-editenv_list", "grub-mkconfig",
		"grub-editenv_set_next_entry=agentbox-gen-3-7.0-1", "grub-editenv_list"}) {
		t.Errorf("calls %q", c)
	}
	// a second arm is busy, and what it can't arm goes, but never the generation that is armed
	b.gen("gen-4")
	if p, err := Arm(Built{Gen: "gen-4", Kernel: "7.0-1", Entry: "agentbox-gen-4-7.0-1"}, "pnd_2", "h2", false, b.top); p != nil || !errors.Is(err, ErrBusy) || b.has("gen-4") {
		t.Errorf("a second arm: %+v, %v", p, err)
	}
	if _, err := Arm(trial3, "pnd_2", "h2", false, b.top); !errors.Is(err, ErrBusy) || !b.has("gen-3") {
		t.Errorf("a second arm of the armed generation: %v", err)
	}
	if q, _ := ReadPending(); q == nil || *q != want || alerts != 2 {
		t.Errorf("pending.json = %+v; %d alerts, want one for each discard", q, alerts)
	}
	// a next_entry write that lands and then fails: GRUB may boot gen-3, so nothing discards it or tries to
	b = newBox(t)
	checkpoint = func(string) error {
		if b.grub()["next_entry"] != "" {
			return errors.New("EIO")
		}
		return nil
	}
	if p, err := Arm(trial3, "pnd_1", "h1", false, b.top); p == nil || *p != want || err == nil || !strings.Contains(err.Error(), "stays pending") ||
		strings.Contains(err.Error(), "discard") || !b.has("gen-3") || alerts != 2 {
		t.Errorf("a next_entry write that lands: %+v, %v; %d alerts", p, err, alerts)
	}
	if q, _ := ReadPending(); q == nil || *q != want {
		t.Errorf("a next_entry write that lands: pending.json = %+v", q)
	}
	// root's --no-reboot is in the record: rootd leaves that trial armed after a restart too (#740)
	b = newBox(t)
	want.NoReboot = true
	if _, err := Arm(trial3, "pnd_1", "h1", true, b.top); err != nil {
		t.Fatal(err)
	}
	if q, err := ReadPending(); err != nil || *q != want {
		t.Errorf("no reboot: pending.json = %+v, %v", q, err)
	}
	// and so is what the plan changes of the boot loader, and that an approver signed it (#742)
	b = newBox(t)
	want.NoReboot, want.BootMarks = false, BootMarks{BootChain: true, NewKernel: true, Signed: true}
	marked := trial3
	marked.BootMarks = want.BootMarks
	if _, err := Arm(marked, "pnd_1", "h1", false, b.top); err != nil {
		t.Fatal(err)
	}
	if q, err := ReadPending(); err != nil || *q != want {
		t.Errorf("a plan of the boot loader: pending.json = %+v, %v", q, err)
	}
	// and so is what the network gave the base, a base with none of it told apart from one that was never read (#741)
	for _, base := range []Net{{}, {Route: true, DNS: true, Tailscale: true}, {Route: true}} {
		b = newBox(t)
		trial := trial3
		trial.Base = &base
		if _, err := Arm(trial, "pnd_1", "h1", false, b.top); err != nil {
			t.Fatal(err)
		}
		if q, err := ReadPending(); err != nil || q.Base == nil || *q.Base != base {
			t.Errorf("a base with %+v: pending.json = %+v, %v", base, q, err)
		}
	}
	// a damaged grubenv gives way to a fresh one, with one ALERT (#742). The last one's lines can be read, but not by GRUB
	for _, env := range []string{"", "garbage\n", "garbage\nsaved_entry=agentbox-gen-2-7.0-1\n"} {
		b = newBox(t)
		b.write(filepath.Join(GrubDir, "grubenv"), env)
		recs := b.records()
		if _, err := Arm(trial3, "pnd_1", "h1", false, b.top); err != nil {
			t.Fatal(err)
		}
		if env := b.grub(); env["next_entry"] != want.Entry || env["saved_entry"] != "agentbox-gen-2-7.0-1" || len(env) != 2 || !slices.Equal(*recs, []string{"grubenv_reset"}) {
			t.Errorf("grubenv %v; ALERTs %q", env, *recs)
		}
	}

	for _, tc := range []struct {
		name string
		set  func(b *box)
	}{
		{"update-grub fails", func(b *box) { b.write(filepath.Join(b.dir, "mkconfig-fails"), "") }},
		{"no entry for the trial", func(b *box) { os.Remove(filepath.Join(GensDir, "gen-3/vmlinuz-7.0-1")) }},
		{"another generation boots", func(b *box) { b.boot("gen-3", "boot-2") }},
		{"the next_entry write never starts", func(b *box) { b.write(filepath.Join(b.dir, "editenv-fails"), "") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			tc.set(b)
			if tc.name == "another generation boots" {
				trial3 := Built{Gen: "gen-4", Kernel: "7.0-1", Entry: "agentbox-gen-4-7.0-1"}
				b.gen("gen-4")
				if _, err := Arm(trial3, "", "h", false, b.top); err == nil || b.has("gen-4") {
					t.Errorf("armed: %v", err)
				}
			} else if _, err := Arm(trial3, "", "h", false, b.top); err == nil || b.has("gen-3") {
				t.Errorf("armed: %v", err)
			}
			if p, err := ReadPending(); p != nil || err != nil || b.grub()["next_entry"] != "" {
				t.Errorf("pending %+v (%v), grubenv %v", p, err, b.grub())
			}
		})
	}
}

// TestDisarm: a row's generation ends with no reboot (#29). Armed, the one-time boot goes first, then failed/<gen>.json
// names the row, then pending.json goes, then gen-M with its grub.cfg entry; a rerun after any cut does the rest. Never
// armed, or failed already, it is only deleted. The booted, the committed and another row's generation stay.
func TestDisarm(t *testing.T) {
	b := newBox(t)
	var deleted, told []string
	AfterDelete = func(ids []string) error { deleted = append(deleted, ids...); return nil }
	Alert = func(_, title, msg string) { told = append(told, title+": "+msg) }
	b.boot("gen-3", "boot-0") // root picked it in GRUB's menu: gen-2 is still the committed one
	for _, g := range []string{"gen-2", "gen-3"} {
		if err := Disarm(g, "pnd_1", b.top); err == nil || !b.has(g) {
			t.Errorf("disarmed %s, which is booted or committed: %v", g, err)
		}
	}
	b.boot("gen-2", "boot-1")
	if _, err := Arm(trial3, "pnd_1", "h1", false, b.top); err != nil {
		t.Fatal(err)
	}
	b.calls()
	for _, other := range [][2]string{{"gen-3", "pnd_2"}, {"gen-4", "pnd_1"}, {"gen-2", "pnd_1"}} {
		if err := Disarm(other[0], other[1], b.top); err == nil {
			t.Errorf("disarmed %v", other)
		}
	}
	if p, _ := ReadPending(); p == nil || !b.has("gen-3") || !b.has("gen-2") || len(b.calls()) != 0 {
		t.Fatal("a refused disarm changed the box")
	}
	// the env write fails: the trial stays pending, and nothing else changed
	b.write(filepath.Join(b.dir, "editenv-fails"), "")
	if err := Disarm("gen-3", "pnd_1", b.top); err == nil {
		t.Error("a failed next_entry write went unreported")
	}
	if p, _ := ReadPending(); p == nil || !b.has("gen-3") {
		t.Error("a trial that may still boot is no longer pending")
	}
	os.Remove(filepath.Join(b.dir, "editenv-fails"))
	b.calls()
	if err := Disarm("gen-3", "pnd_1", b.top); err != nil {
		t.Fatal(err)
	}
	if c := b.calls(); !slices.Equal(c, []string{"grub-editenv_set_next_entry=", "grub-editenv_list", "delete_@gen-3", "grub-mkconfig"}) {
		t.Errorf("calls %q", c)
	}
	f, err := ReadFailed("gen-3")
	if err != nil || f == nil || f.Op != "pnd_1" || f.Entry != trial3.Entry || f.Booted != "agentbox-gen-2-7.0-1" || f.Plan != "h1" {
		t.Errorf("failed/gen-3.json = %+v, %v", f, err)
	}
	if p, _ := ReadPending(); p != nil || b.has("gen-3") || !slices.Equal(deleted, []string{"777"}) {
		t.Errorf("pending %+v, gen-3 there %v, deleted %q", p, b.has("gen-3"), deleted)
	}
	if want := []string{"agentbox: os apply: os apply took back a one-time boot that no reboot came for: the box keeps running the committed generation"}; !slices.Equal(told, want) {
		t.Errorf("alerts %q, want %q", told, want)
	}
	if cfg, _ := os.ReadFile(filepath.Join(GrubDir, "grub.cfg")); strings.Contains(string(cfg), "gen-3") || !strings.Contains(string(cfg), "gen-2") {
		t.Errorf("grub.cfg %s", cfg)
	}
	// again, and a generation that was built and never armed: grub.cfg never had it
	if err := Disarm("gen-3", "pnd_1", b.top); err != nil || len(b.calls()) != 0 {
		t.Errorf("a rerun: %v", err)
	}
	b.gen("gen-5")
	if err := Disarm("gen-5", "pnd_1", b.top); err != nil || b.has("gen-5") {
		t.Errorf("never armed: %v", err)
	}
	if c := b.calls(); !slices.Equal(c, []string{"delete_@gen-5"}) {
		t.Errorf("never armed: calls %q", c)
	}
	if f, _ := ReadFailed("gen-5"); f != nil {
		t.Error("a generation that was never armed has a failed trial")
	}
}

// TestSettled: agentbox os tells rootd of each trial that ended, once pending.json is gone (#29): one the box fell back
// from, whose failed/ record names its row, and one that committed. A trial that still waits, or that runs, tells nothing.
func TestSettled(t *testing.T) {
	b := newBox(t)
	var told []string
	Settled = func(gen string) {
		if p, err := ReadPending(); p != nil || err != nil {
			t.Errorf("told of %s while pending.json holds %+v (%v)", gen, p, err)
		}
		told = append(told, gen)
	}
	if _, err := Arm(trial3, "pnd_1", "h1", false, b.top); err != nil {
		t.Fatal(err)
	}
	for _, boot := range [][2]string{{"gen-2", "boot-1"}, {"gen-3", "boot-2"}} {
		b.boot(boot[0], boot[1])
		if p, err := Settle(); p == nil || err != nil || len(told) != 0 {
			t.Errorf("%v: Settle = %+v, %v; told %q", boot, p, err, told)
		}
	}
	b.boot("gen-2", "boot-2")
	b.env("saved_entry="+trial3.Entry, "next_entry="+trial3.Entry) // a cut in a commit, or in the arm, can leave either
	if p, err := Settle(); p != nil || err != nil || !slices.Equal(told, []string{"gen-3"}) {
		t.Fatalf("a fallback: %+v, %v; told %q", p, err, told)
	}
	if env := b.grub(); env["saved_entry"] != "agentbox-gen-2-7.0-1" || env["next_entry"] != "" {
		t.Errorf("after the fallback GRUB still boots the trial: %v", env)
	}
	if f, err := ReadFailed("gen-3"); err != nil || f == nil || f.Op != "pnd_1" {
		t.Errorf("failed/gen-3.json = %+v, %v", f, err)
	}
	// a commit: the stand-in's grub.cfg has no linux line, so the entry's arguments are written here
	b.gen("gen-4")
	built := Built{Gen: "gen-4", Kernel: "7.0-1", Entry: "agentbox-gen-4-7.0-1"}
	if _, err := Arm(built, "pnd_2", "h2", false, b.top); err != nil {
		t.Fatal(err)
	}
	b.boot("gen-4", "boot-3")
	b.linux("gen-4")
	// only the trial that is pending commits: a unit started for another generation changes nothing
	env := b.grub()
	if err := Commit("gen-3", b.top); err == nil || !strings.Contains(err.Error(), "no trial of gen-3 is pending") {
		t.Errorf("a commit of another generation: %v", err)
	}
	b.write(filepath.Join(procDir, "sys/kernel/osrelease"), "7.0-2\n")
	if err := Commit("gen-4", b.top); err == nil || !strings.Contains(err.Error(), "booted agentbox-gen-4-7.0-2, not the trial "+built.Entry) {
		t.Errorf("a commit of a boot with another kernel: %v", err)
	}
	b.boot("gen-4", "boot-3")
	if p, _ := ReadPending(); p == nil || !maps.Equal(b.grub(), env) || len(told) != 1 {
		t.Errorf("a refused commit left %+v, grubenv %v, told %q", p, b.grub(), told)
	}
	if err := Commit("gen-4", b.top); err != nil {
		t.Fatal(err)
	}
	if c, err := CommittedEntry(); c != built.Entry || err != nil || b.grub()["saved_entry"] != built.Entry || !slices.Equal(told, []string{"gen-3", "gen-4"}) {
		t.Errorf("committed %q (%v), grubenv %v, told %q", c, err, b.grub(), told)
	}
	if err := Commit("gen-4", b.top); err == nil {
		t.Error("a second commit found a trial")
	}
}

// TestCommitChecks: a commit writes nothing before it has checked that the box booted the trial's generation and kernel,
// that the trial's own GRUB settings make a grub.cfg which passes GRUB's check and gives it the command line it booted
// with, and that /bootpart has room (§3.3 step 6, #741, #742). A trial that fails one alerts and stays pending, so the
// boot deadline falls back.
func TestCommitChecks(t *testing.T) {
	entry := func(cmdline string) func(b *box) {
		return func(b *box) {
			b.write(filepath.Join(b.dir, "bin/grub-mkconfig"), "#!/bin/sh\necho grub-mkconfig >> \"$BOX/calls\"\n"+
				"echo \"menuentry 'x' --id 'agentbox-gen-3-7.0-1' {\n linux /k "+cmdline+"\n}\" > \"$2\"\n")
		}
	}
	same := "ro rootflags=subvol=@gen-3"
	room := commitRoom
	defer func() { commitRoom = room }()
	for _, tc := range []struct {
		name  string
		set   func(b *box)
		err   string
		calls []string // nil: it ran no tool
	}{
		{"the base booted", func(b *box) { entry(same)(b); b.boot("gen-2", "boot-2") }, "booted agentbox-gen-2-7.0-1, not the trial", nil},
		{"another kernel booted", func(b *box) { entry(same)(b); b.write(filepath.Join(procDir, "sys/kernel/osrelease"), "7.0-2\n") },
			"booted agentbox-gen-3-7.0-2, not the trial", nil},
		{"no command line to read", func(b *box) { entry(same)(b); os.Remove(filepath.Join(procDir, "cmdline")) }, "cmdline", nil},
		{"the trial's settings add an argument", entry(same + " debug"), "not committing", []string{"grub-mkconfig"}},
		{"the trial's settings drop one", entry("rootflags=subvol=@gen-3"), "not committing", []string{"grub-mkconfig"}},
		{"the trial's settings have no entry for it", func(b *box) {
			b.write(filepath.Join(b.dir, "bin/grub-mkconfig"), "#!/bin/sh\necho grub-mkconfig >> \"$BOX/calls\"\n: > \"$2\"\n")
		},
			"not committing", []string{"grub-mkconfig"}},
		{"grub-mkconfig fails", func(b *box) {
			b.write(filepath.Join(b.dir, "bin/grub-mkconfig"), "#!/bin/sh\necho grub-mkconfig >> \"$BOX/calls\"\necho 'Syntax errors are detected' >&2\nexit 1\n")
		},
			"Syntax errors are detected", []string{"grub-mkconfig"}},
		{"a grub.d script writes what grub-script-check refuses", func(b *box) {
			entry(same)(b)
			b.write(filepath.Join(b.dir, "bin/grub-script-check"), "#!/bin/sh\necho 'syntax error' >&2\nexit 1\n")
		},
			"not committing", []string{"grub-mkconfig"}},
		{"/bootpart is full", func(b *box) { entry(same)(b); commitRoom = 1 << 62 }, "not committing", []string{"grub-mkconfig"}},
	} {
		commitRoom = room
		b := newBox(t)
		b.arm()
		b.boot("gen-3", "boot-2")
		tc.set(b)
		alerts := 0
		Alert = func(string, string, string) { alerts++ }
		b.calls()
		before := b.files()
		err := Commit("gen-3", b.top)
		if err == nil || !strings.Contains(err.Error(), tc.err) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.err)
		}
		if c := b.calls(); !slices.Equal(c, tc.calls) || (alerts > 0) != (tc.calls != nil) {
			t.Errorf("%s: ran %q with %d alerts, want %q", tc.name, c, alerts, tc.calls)
		}
		if after := b.files(); !maps.Equal(after, before) {
			t.Errorf("%s: a refused commit wrote: %v, was %v", tc.name, after, before)
		}
	}
	// and the same boot, with settings that match, commits
	commitRoom = room
	b := newBox(t)
	b.arm()
	b.boot("gen-3", "boot-2")
	b.linux("gen-3")
	if err := Commit("gen-3", b.top); err != nil {
		t.Fatal(err)
	}
	if c, err := CommittedEntry(); err != nil || c != trial3.Entry {
		t.Errorf("committed %q, %v", c, err)
	}
}

// files is every file of /bootpart and os/, by path.
func (b *box) files() map[string]string {
	b.t.Helper()
	all := map[string]string{}
	for _, d := range []string{filepath.Join(b.dir, "bootpart"), StateDir} {
		if err := filepath.WalkDir(d, func(p string, e os.DirEntry, err error) error {
			if err != nil || !e.Type().IsRegular() {
				return err
			}
			c, err := os.ReadFile(p)
			all[p] = string(c)
			return err
		}); err != nil {
			b.t.Fatal(err)
		}
	}
	return all
}

// TestSettleBoot: osbuild-apply@ --settle ends a trial the box fell back from, and on the committed generation gives a
// lost or damaged grubenv its saved_entry back, whether a trial ended or not (#740, PLAN-9), with an ALERT for a damaged one
// (#742). It writes nothing that is right already, and nothing at all while a trial, or another uncommitted generation,
// runs.
func TestSettleBoot(t *testing.T) {
	const c2 = "agentbox-gen-2-7.0-1"
	set, reset := []string{"grub-editenv_set_saved_entry=" + c2, "grub-editenv_list"}, []string{"grubenv_reset"}
	twice := slices.Concat(set, set) // the damaged one, then a fresh one
	for _, tc := range []struct {
		name  string
		set   func(b *box)
		saved string
		calls []string
		over  bool // the trial ended
		err   bool
		recs  []string // the audit log's ALERTs
	}{
		{"grubenv emptied, no trial", func(b *box) { b.write(filepath.Join(GrubDir, "grubenv"), "") }, c2, twice, false, false, reset},
		{"grubenv is garbage", func(b *box) { b.env("garbage") }, c2, twice, false, false, reset},
		{"grubenv gone", func(b *box) { os.Remove(filepath.Join(GrubDir, "grubenv")) }, c2, set, false, false, nil},
		{"nothing to settle", func(*box) {}, c2, nil, false, false, nil},
		{"grubenv emptied under an armed trial, so the box fell back", func(b *box) {
			b.arm()
			b.boot("gen-2", "boot-2")
			b.write(filepath.Join(GrubDir, "grubenv"), "")
		}, c2, twice, true, false, reset},
		{"the trial runs", func(b *box) {
			b.arm()
			b.boot("gen-3", "boot-2")
			b.write(filepath.Join(GrubDir, "grubenv"), "")
		}, "", nil, false, false, nil},
		{"an uncommitted generation runs", func(b *box) {
			b.boot("gen-3", "boot-2")
			b.write(filepath.Join(GrubDir, "grubenv"), "")
		}, "", nil, false, false, nil},
		{"no committed file", func(b *box) { os.Remove(Committed); b.write(filepath.Join(GrubDir, "grubenv"), "") }, "", nil, false, true, nil},
		{"the write fails", func(b *box) {
			b.write(filepath.Join(GrubDir, "grubenv"), "")
			b.write(filepath.Join(b.dir, "editenv-fails"), "")
		}, "", twice[:3], false, true, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newBox(t)
			tc.set(b)
			var recs []string
			Record = func(rec map[string]any) { recs = append(recs, rec["reason"].(string)) }
			before, _ := ReadPending()
			b.calls()
			if err := SettleBoot(b.top); (err != nil) != tc.err {
				t.Errorf("SettleBoot: %v", err)
			}
			if got := b.calls(); b.grub()["saved_entry"] != tc.saved || !slices.Equal(got, tc.calls) {
				t.Errorf("saved_entry %q after %q, want %q after %q", b.grub()["saved_entry"], got, tc.saved, tc.calls)
			}
			if !slices.Equal(recs, tc.recs) {
				t.Errorf("records %q, want %q", recs, tc.recs)
			}
			p, err := ReadPending()
			if f, _ := ReadFailed("gen-3"); err != nil || (f != nil) != tc.over || tc.over && p != nil || !tc.over && (p == nil) != (before == nil) {
				t.Errorf("pending %+v (%v), failed %+v", p, err, f)
			}
		})
	}
}

// TestStaleGrub: grub.cfg that lists a generation whose kernel or initrd is gone, as a cut prune leaves it, is stale, and
// osbuild-apply@ --fixgrub makes it anew, only on the committed generation, whose GRUB settings every entry has.
func TestStaleGrub(t *testing.T) {
	b := newBox(t)
	if _, err := StaleGrub(); err == nil {
		t.Error("no grub.cfg is no error")
	}
	if err := UpdateGrub(); err != nil {
		t.Fatal(err)
	}
	b.calls()
	if why, err := StaleGrub(); why != "" || err != nil {
		t.Errorf("a whole grub.cfg: %q, %v", why, err)
	}
	if err := FixGrub(); err != nil || len(b.calls()) != 0 {
		t.Errorf("a whole grub.cfg was made anew (%v)", err)
	}
	for _, f := range []string{"vmlinuz-7.0-1", "initrd.img-7.0-1"} {
		os.Remove(filepath.Join(GensDir, "gen-3", f))
		if why, err := StaleGrub(); !strings.Contains(why, "agentbox-gen-3-7.0-1") || !strings.Contains(why, f) || err != nil {
			t.Errorf("without %s: %q, %v", f, why, err)
		}
		b.gen("gen-3")
	}
	os.RemoveAll(filepath.Join(GensDir, "gen-3"))
	b.boot("gen-3", "boot-2")
	if err := FixGrub(); err == nil || len(b.calls()) != 0 {
		t.Errorf("update-grub ran on an uncommitted generation (%v)", err)
	}
	b.boot("gen-2", "boot-1")
	if err := FixGrub(); err != nil || !slices.Equal(b.calls(), []string{"grub-mkconfig"}) {
		t.Errorf("a stale grub.cfg stayed: %v", err)
	}
	if why, err := StaleGrub(); why != "" || err != nil {
		t.Errorf("after the repair: %q, %v", why, err)
	}
}

// TestMarkLastGood: firstboot marks gen-1 committed, before rootd runs (§3.2). It commits no trial: that is rootd's, once
// health finds it healthy (#740).
func TestMarkLastGood(t *testing.T) {
	const c2 = "agentbox-gen-2-7.0-1"
	b := newBox(t)
	if err := UpdateGrub(); err != nil {
		t.Fatal(err)
	}
	os.Remove(Committed) // an install that wrote only saved_entry
	b.calls()
	if err := MarkLastGood(); err != nil || !slices.Equal(b.calls(), []string{"grub-mkconfig"}) {
		t.Errorf("MarkLastGood: %v", err)
	}
	if c, err := CommittedEntry(); c != c2 || err != nil {
		t.Errorf("committed %q, %v", c, err)
	}
	b.write(filepath.Join(GrubDir, "grubenv"), "")
	if err := MarkLastGood(); err != nil || b.grub()["saved_entry"] != c2 {
		t.Errorf("an emptied grubenv: %v, %v", err, b.grub())
	}
	b.arm()
	b.boot("gen-3", "boot-2")
	env := b.grub()
	b.calls()
	if err := MarkLastGood(); err == nil || !strings.Contains(err.Error(), "the trial of agentbox-gen-3-7.0-1 is pending") || len(b.calls()) != 0 {
		t.Errorf("with a trial pending: %v", err)
	}
	if p, _ := ReadPending(); p == nil || !maps.Equal(b.grub(), env) {
		t.Errorf("a refused mark-last-good left pending %+v, grubenv %v", p, b.grub())
	}
	os.Remove(filepath.Join(StateDir, "pending.json"))
	if err := MarkLastGood(); err == nil || b.grub()["saved_entry"] != c2 {
		t.Errorf("an uncommitted boot was marked: %v, %v", err, b.grub())
	}
}

// TestApplyUnit: each osbuild-apply@ mode runs in a private mount namespace with no network, under one unit name for a
// generation, with only checked words (#29). A mode that is no row's step names no row (#740). A build takes a closure or a
// unit, and a rollback names the generation it goes back to (#743).
func TestApplyUnit(t *testing.T) {
	h := strings.Repeat("a", 64)
	base := ApplyUnit{Gen: "gen-7", Op: "pnd_01MAGRWA7VS7S08QFZAWG0YP90", Exe: "/var/lib/agentbox/releases/0.1~x/bin/agentbox", Closure: h,
		Debs: "/var/lib/agentbox/cas/debs/" + h, Reserve: 2 << 30, Entry: "agentbox-gen-7-7.0.0-43-generic"}
	for mode, want := range map[string][]string{
		ApplyBuild:  {"--gen", "gen-7", "--op", base.Op, "--closure", h, "--debs", base.Debs, "--reserve", "2147483648"},
		ApplyArm:    {"--gen", "gen-7", "--op", base.Op, "--arm", "--closure", h, "--entry", base.Entry, "--base-route", "--base-tailscale"},
		ApplyDisarm: {"--gen", "gen-7", "--op", base.Op, "--disarm"},

		ApplyRollback: {"--rollback", "gen-7", "--op", base.Op, "--entry", base.Entry, "--base-route", "--base-tailscale"},

		ApplyCommit:  {"--gen", "gen-7", "--commit"},
		ApplySettle:  {"--gen", "gen-7", "--settle"},
		ApplyFixGrub: {"--gen", "gen-7", "--fixgrub"},

		ApplyServiceSnapshots: {"--gen", "gen-7", "--service-snapshots"},
	} {
		u := base
		if u.Mode = mode; !slices.Contains(want, "--op") {
			u = ApplyUnit{Mode: mode, Gen: base.Gen, Exe: base.Exe}
		} else if mode == ApplyRollback {
			u.Closure = ""
		}
		if mode == ApplyArm || mode == ApplyRollback {
			u.Base = &Net{Route: true, Tailscale: true}
		}
		argv, err := u.Argv()
		if err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
		limit := "RuntimeMaxSec=1800"
		switch mode {
		case ApplyBuild:
			limit = "RuntimeMaxSec=7200"
		case ApplyServiceSnapshots:
			limit = "RuntimeMaxSec=300"
		}
		for _, p := range []string{"--unit=osbuild-apply@gen-7.service", "--service-type=exec", "PrivateMounts=yes", "PrivateNetwork=yes", "Delegate=yes", limit,
			"--wait", "--collect"} {
			if !slices.Contains(argv, p) {
				t.Errorf("%s: no %s in %q", mode, p, argv)
			}
		}
		if slices.Contains(argv, "--pipe") {
			t.Errorf("%s: apt's output would reach rootd", mode)
		}
		i := slices.Index(argv, base.Exe)
		if i < 0 || !slices.Equal(argv[i+1:], append([]string{"osbuild", "apply"}, want...)) {
			t.Errorf("%s: %q, want osbuild apply %q", mode, argv, want)
		}
	}
	for name, bad := range map[string]func(u *ApplyUnit){
		"gen":                      func(u *ApplyUnit) { u.Gen = "gen-0" },
		"gen path":                 func(u *ApplyUnit) { u.Gen = "../gen-1" },
		"op":                       func(u *ApplyUnit) { u.Op = "a/b" },
		"no op":                    func(u *ApplyUnit) { u.Op = "" },
		"mode":                     func(u *ApplyUnit) { u.Mode = "enable" },
		"a row's commit":           func(u *ApplyUnit) { u.Mode = ApplyCommit },
		"a commit with a bad op":   func(u *ApplyUnit) { u.Mode, u.Op = ApplyCommit, "a/b" },
		"a build with --no-reboot": func(u *ApplyUnit) { u.NoReboot = true },
		"a build with the flag":    func(u *ApplyUnit) { u.ServiceState = true },
		"a signed build":           func(u *ApplyUnit) { u.Signed = true },
		"a row's snapshots":        func(u *ApplyUnit) { u.Mode = ApplyServiceSnapshots },
		"closure":                  func(u *ApplyUnit) { u.Closure = "x" },
		"debs":                     func(u *ApplyUnit) { u.Debs = "/a b" },
		"reserve":                  func(u *ApplyUnit) { u.Reserve = -1 },
		"exe":                      func(u *ApplyUnit) { u.Exe = "agentbox" },
		"arm entry":                func(u *ApplyUnit) { u.Mode, u.Base, u.Entry = ApplyArm, &Net{}, "agentbox-gen-8-7.0" },
		"arm closure":              func(u *ApplyUnit) { u.Mode, u.Base, u.Closure = ApplyArm, &Net{}, "x" },
		"an arm with no base":      func(u *ApplyUnit) { u.Mode = ApplyArm },
		"a build with a base":      func(u *ApplyUnit) { u.Base = &Net{} },
		"a build of nothing":       func(u *ApplyUnit) { u.Closure = "" },
		"rollback entry": func(u *ApplyUnit) {
			u.Mode, u.Base, u.Closure, u.Entry = ApplyRollback, &Net{}, "", "agentbox-gen-8-7.0"
		},
		"a rollback's closure":     func(u *ApplyUnit) { u.Mode, u.Base = ApplyRollback, &Net{} },
		"a rollback with the flag": func(u *ApplyUnit) { u.Mode, u.Base, u.Closure, u.ServiceState = ApplyRollback, &Net{}, "", true },
		"a signed rollback":        func(u *ApplyUnit) { u.Mode, u.Base, u.Closure, u.Signed = ApplyRollback, &Net{}, "", true },
		"a rollback with no base":  func(u *ApplyUnit) { u.Mode, u.Closure = ApplyRollback, "" },
		"a unit and a closure":     func(u *ApplyUnit) { u.Action, u.Unit = "enable", "a.service" },
		"a unit's arm":             func(u *ApplyUnit) { u.Mode, u.Base, u.Action, u.Unit = ApplyArm, &Net{}, "enable", "a.service" },
		"a unit's mask":            func(u *ApplyUnit) { u.Closure, u.Debs, u.Action, u.Unit = "", "", "mask", "a.service" },
		"a unit's path":            func(u *ApplyUnit) { u.Closure, u.Debs, u.Action, u.Unit = "", "", "enable", "/a.service" },
	} {
		u := base
		u.Mode = ApplyBuild
		bad(&u)
		if argv, err := u.Argv(); err == nil {
			t.Errorf("%s: %q", name, argv)
		}
	}
	row := ApplyUnit{Gen: base.Gen, Op: base.Op, Entry: base.Entry}
	for want, set := range map[string]func(u *ApplyUnit){
		"--gen gen-7 --op pnd_01MAGRWA7VS7S08QFZAWG0YP90 --arm --closure " + h + " --entry " + base.Entry + " --base-dns --no-reboot": func(u *ApplyUnit) {
			u.Mode, u.Closure, u.NoReboot, u.Base = ApplyArm, h, true, &Net{DNS: true}
		},
		"--gen gen-7 --op pnd_01MAGRWA7VS7S08QFZAWG0YP90 --arm --closure " + h + " --entry " + base.Entry + " --service-state": func(u *ApplyUnit) {
			u.Mode, u.Closure, u.ServiceState, u.Base = ApplyArm, h, true, &Net{} // #573
		},
		"--gen gen-7 --op pnd_01MAGRWA7VS7S08QFZAWG0YP90 --arm --closure " + h + " --entry " + base.Entry + " --boot-chain --new-kernel --signed": func(u *ApplyUnit) {
			u.Mode, u.Closure, u.BootMarks, u.Base = ApplyArm, h, BootMarks{BootChain: true, NewKernel: true, Signed: true}, &Net{} // #742
		},
		"--gen gen-7 --op pnd_01MAGRWA7VS7S08QFZAWG0YP90 --arm --entry " + base.Entry: func(u *ApplyUnit) { u.Mode, u.Base = ApplyArm, &Net{} },
		"--rollback gen-7 --op pnd_01MAGRWA7VS7S08QFZAWG0YP90 --entry " + base.Entry + " --base-dns --no-reboot": func(u *ApplyUnit) {
			u.Mode, u.NoReboot, u.Base = ApplyRollback, true, &Net{DNS: true}
		},
		"--gen gen-7 --op pnd_01MAGRWA7VS7S08QFZAWG0YP90 --enable getty@tty5.service": func(u *ApplyUnit) { u.Mode, u.Action, u.Unit = ApplyBuild, "enable", "getty@tty5.service" },
		"--gen gen-7 --op pnd_01MAGRWA7VS7S08QFZAWG0YP90 --disable a.timer":           func(u *ApplyUnit) { u.Mode, u.Action, u.Unit = ApplyBuild, "disable", "a.timer" },
	} {
		u := row
		set(&u)
		if args, err := u.Args(); err != nil || strings.Join(args, " ") != want {
			t.Errorf("%q, %v; want %q", args, err, want)
		}
	}
}

// TestCheckPrivate: the namespace check compares this process's mount namespace with PID 1's (#29).
func TestCheckPrivate(t *testing.T) {
	saved := procDir
	t.Cleanup(func() { procDir = saved })
	procDir = t.TempDir()
	link := func(pid, ns string) {
		p := filepath.Join(procDir, pid, "ns/mnt")
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.Remove(p)
		if err := os.Symlink(ns, p); err != nil {
			t.Fatal(err)
		}
	}
	if err := CheckPrivate(); err == nil || errors.Is(err, ErrHostMounts) {
		t.Errorf("no /proc: %v", err)
	}
	link("1", "mnt:[1]")
	link("self", "mnt:[1]")
	if err := CheckPrivate(); !errors.Is(err, ErrHostMounts) {
		t.Errorf("the host's namespace: %v", err)
	}
	link("self", "mnt:[2]")
	if err := CheckPrivate(); err != nil {
		t.Errorf("a private namespace: %v", err)
	}
	if runtime.GOOS == "linux" && os.Getuid() == 0 {
		procDir = "/proc"
		if err := CheckPrivate(); !errors.Is(err, ErrHostMounts) {
			t.Errorf("this test runs in PID 1's namespace: %v", err)
		}
	}
}

// TestStreamStop: a build's command ends once its stop says so, and a stop that only trips as it ends counts too (#29).
func TestStreamStop(t *testing.T) {
	full := errors.New("full")
	n := 0
	t0 := time.Now()
	err := stream(func() error {
		if n++; n > 2 {
			return full
		}
		return nil
	}, "sleep", "60")
	if !errors.Is(err, full) || time.Since(t0) > 30*time.Second {
		t.Errorf("a stop while it runs: %v after %v", err, time.Since(t0))
	}
	// SIGTERM, not SIGKILL: a killed systemd-nspawn can't end its container
	dir := t.TempDir()
	err = stream(func() error {
		if _, err := os.Stat(filepath.Join(dir, "up")); err != nil {
			return nil
		}
		return full
	}, "sh", "-c", `trap 'kill $!; touch "$1/ended"; exit 1' TERM; sleep 60 & touch "$1/up"; wait`, "sh", dir)
	if _, serr := os.Stat(filepath.Join(dir, "ended")); !errors.Is(err, full) || serr != nil {
		t.Errorf("a stopped command could not end its own children: %v, %v", err, serr)
	}
	if err := stream(func() error { return full }, "true"); !errors.Is(err, full) {
		t.Errorf("a stop as it ends: %v", err)
	}
	for _, stop := range []func() error{nil, func() error { return nil }} {
		if err := stream(stop, "true"); err != nil {
			t.Errorf("no stop: %v", err)
		}
		if err := stream(stop, "false"); err == nil {
			t.Error("a failed command passed")
		}
	}
}

// TestWriteResult: a build's end is os/result/<op>.json, its error cut to a bound (#29).
func TestWriteResult(t *testing.T) {
	newBox(t)
	read := func() (r Result) {
		b, err := os.ReadFile(filepath.Join(StateDir, ResultFile("pnd_1")))
		if err == nil {
			err = json.Unmarshal(b, &r)
		}
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if err := WriteResult("pnd_1", trial3, nil); err != nil || read() != (Result{OK: true, Entry: trial3.Entry}) {
		t.Errorf("a build: %v, %+v", err, read())
	}
	b := trial3
	b.ServiceState = true
	if err := WriteResult("pnd_1", b, nil); err != nil || read() != (Result{OK: true, Entry: trial3.Entry, ServiceState: true}) {
		t.Errorf("a build whose plan has ntfy: %v, %+v", err, read())
	}
	b = trial3
	b.BootMarks = BootMarks{BootChain: true, NewKernel: true}
	if err := WriteResult("pnd_1", b, nil); err != nil || read() != (Result{OK: true, Entry: trial3.Entry, BootMarks: b.BootMarks}) {
		t.Errorf("a build whose plan has shim and a kernel: %v, %+v", err, read())
	}
	if err := WriteResult("pnd_1", Built{}, errors.New(strings.Repeat("x", 9000))); err != nil || read() != (Result{Error: strings.Repeat("x", maxResult)}) {
		t.Errorf("a failure: %v, %d bytes", err, len(read().Error))
	}
}
