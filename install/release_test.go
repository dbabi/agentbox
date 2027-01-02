package install

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"agentbox/internal/rootd/gens"
)

// The systems on the disk of a bootDisk: gen-1 runs release A, gen-2 is an older system for A that the box kept, and gen-3
// is the clone that an update made for release B.
var releaseOf = map[string]string{"gen-1": "A", "gen-2": "A", "gen-3": "B"}

const (
	bootKernel = "7.0.0-44-generic"
	trialEntry = "agentbox-gen-3-" + bootKernel
	issue      = "run/issue.d/agentbox-release.issue"
	recordA    = "release=A\n"
	recordB    = "release=B\n"
	onTrial    = "release=B\nfrom=A\ngen=gen-3\n"
)

// bootDisk is a box's disk in a temp dir, for agentbox-release.sh. A subvolume is a folder here, and btrfs a fake. Each
// command that changes the disk counts as a step, at which the power can go.
type bootDisk struct {
	t   *testing.T
	dir string
}

// newBootDisk is a box that runs release A, with A's data.
func newBootDisk(t *testing.T) *bootDisk {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the script needs Linux's cp and mv")
	}
	if _, err := exec.LookPath("dash"); err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("agentbox-release.sh")
	if err != nil {
		t.Fatal(err)
	}
	d := &bootDisk{t, t.TempDir()}
	s := string(src)
	for _, p := range [][2]string{{"A=/var/lib/agentbox\n", "A=$T/A\n"}, {"ETC=/etc\n", "ETC=$T/$GEN\n"}, {"BOOT=/bootpart/agentbox\n", "BOOT=$T/boot\n"},
		{"ISSUE=/run/issue.d/agentbox-release.issue\n", "ISSUE=$T/run/issue.d/agentbox-release.issue\n"}} {
		if strings.Count(s, p[0]) != 1 {
			t.Fatalf("agentbox-release.sh: want %q once, or the runs below use the real path", p[0])
		}
		s = strings.Replace(s, p[0], p[1], 1)
	}
	if m := regexp.MustCompile(`(?m)^[^#\n$]*/(etc|var|run|sys|bootpart|usr)/`).FindString(s); m != "" {
		t.Fatalf("agentbox-release.sh: %q is a path that the runs below would use as it is", m)
	}
	d.write("script", s, 0o755)
	for name, half := range map[string]string{
		"cp": `if [ "$1" = -aT ]; then mkdir "$4" && cp -a "$3/$(ls "$3" | head -n 1)" "$4/"; else head -c 1 "$3" > "$4"; fi`,
		"rm": `if [ "$1" = -rf ]; then rm -rf "$2/$(ls "$2" 2> /dev/null | head -n 1)"; else rm -f "$2"; fi`, "mv": "", "mkdir": "", "ln": "",
		"install": `: > "$4"`, "btrfs": "",
	} {
		real, err := exec.LookPath(name)
		if name == "btrfs" {
			real, err = d.dir+"/btrfs", nil
		}
		if err != nil {
			t.Fatal(err)
		}
		// PATH without bin/: what half does is no step
		d.write("bin/"+name, `#!/bin/sh
PATH=${PATH#"$T/bin:"}
read -r n < "$T/step"; n=$((n + 1)); echo $n > "$T/step"
echo "`+name+` $*" >> "$T/trace"
if [ "$n" = "${AT:-}" ]; then case $HOW in
  before) kill -9 $PPID; exit 1 ;;
  half) `+half+`
    kill -9 $PPID; exit 1 ;;
  fails) echo "`+name+`: No space left on device" >&2; exit 1 ;;
esac; fi
exec `+real+` "$@"
`, 0o755)
	}
	// a snapshot of a folder that is there would go inside it
	d.write("btrfs", `#!/bin/sh
case "$1 $2" in
"subvolume snapshot")
  shift 2; group= read=
  while :; do case $1 in -r) read=only; shift ;; -i) group=$2; shift 2 ;; *) break ;; esac; done
  [ -d "$1" ] && [ ! -e "$2" ] || { echo "no snapshot of $1 as $2" >> "$T/wrong"; exit 1; }
  case $2:$read in */before/*:only) ;; */before/*: | *:only) echo "the snapshot $2 is read-$read" >> "$T/wrong" ;; esac
  case $1:$group in */git:2/0) [ ! -e "$T/no-group" ] || exit 1 ;; */git:) grep -q -e "-i 2/0 $1 $2" "$T/trace" || echo "a snapshot of git/ outside 2/0" >> "$T/wrong" ;;
  *:) ;; *) echo "$1 in the group $group" >> "$T/wrong" ;; esac
  exec cp -a "$1" "$2" ;;
"subvolume delete") [ -d "$3" ] || exit 1; exec rm -rf "$3" ;;
esac
echo "btrfs $*" >> "$T/wrong"; exit 1
`, 0o755)
	d.write("bin/sync", "#!/bin/sh\necho sync >> \"$T/trace\"\n", 0o755)
	d.write("bin/systemctl", "#!/bin/sh\necho \"systemctl $*\" >> \"$T/trace\"; exit 1\n", 0o755) // fails, and the check has passed all the same
	d.write("bin/uname", "#!/bin/sh\necho "+bootKernel+"\n", 0o755)
	d.write("bin/findmnt", "#!/bin/sh\n[ \"$*\" = '-no FSROOT /' ] && echo \"/@$GEN\"\n", 0o755)
	for g, r := range releaseOf {
		d.write(g+"/agentbox-release", r+"\n", 0o644)
		d.write("A/releases/"+r+"/bin/agentbox", "", 0o755)
		d.write("A/releases/"+r+"/seccomp/seccomp-task.json", r, 0o644)
	}
	d.write("boot/committed", "agentbox-gen-1-"+bootKernel+"\n", 0o644)
	d.write("A/os/data-release", recordA, 0o600)
	d.write("A/control/budgets.toml", "", 0o600)
	os.Chmod(filepath.Join(d.dir, "A/control/budgets.toml"), 0o660) // no umask gives this one, and it has to come back
	d.write("A/keys/web/old", "", 0o600)
	d.work("A", 1)
	os.Symlink("releases/A", filepath.Join(d.dir, "A/current"))
	return d
}

func (d *bootDisk) write(name, s string, mode fs.FileMode) {
	d.t.Helper()
	p := filepath.Join(d.dir, name)
	os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(s), mode); err != nil {
		d.t.Fatal(err)
	}
}

func (d *bootDisk) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(d.dir, name))
	return string(b)
}

func (d *bootDisk) gone(name string) {
	if err := os.RemoveAll(filepath.Join(d.dir, name)); err != nil {
		d.t.Fatal(err)
	}
}

// work is what the services of a release do with the data: it has the form of that release then. B also makes files that A
// doesn't know, drops one of A's, and leaves a log beside rootd.db.
func (d *bootDisk) work(release string, n int) {
	files := []string{"state/state.db", "memory/memory.db", "git/web.git/HEAD", "git/.state.db", "keys/spend.db", "control/budgets.toml", "rootd.db"}
	if release == "B" {
		files = append(files, "state/new", "git/new", "keys/new", "control/new", "rootd.db-wal", "rootd.db-shm")
		d.gone("A/keys/web")
	}
	for _, f := range files {
		d.write("A/"+f, fmt.Sprint(release, n), 0o600)
	}
}

// arm is what an update leaves in pending.json. The script reads it with sed, so it is written as rootd does.
func (d *bootDisk) arm(change func(*gens.Pending)) *bootDisk {
	p := gens.Pending{Gen: "gen-3", Kernel: bootKernel, Entry: trialEntry, Plan: `agentbox B "release":"C"`, Replaces: "gen-1", NoReboot: true, Release: "B"}
	if change != nil {
		change(&p)
	}
	b, err := json.Marshal(p)
	if err != nil {
		d.t.Fatal(err)
	}
	d.write("A/os/pending.json", string(b)+"\n", 0o600)
	return d
}

// list is every file below the parts, with its mode and what it holds.
func (d *bootDisk) list(parts ...string) map[string]string {
	got := map[string]string{}
	for _, p := range parts {
		filepath.WalkDir(filepath.Join(d.dir, p), func(name string, e fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			i, err := e.Info()
			if err != nil {
				d.t.Fatal(err)
			}
			s := i.Mode().String()
			if i.Mode().IsRegular() {
				b, _ := os.ReadFile(name)
				s += " " + string(b)
			} else if l, err := os.Readlink(name); err == nil {
				s += " " + l
			}
			got[strings.TrimPrefix(name, d.dir+"/")] = s
			return nil
		})
	}
	return got
}

// profile is the tasks' seccomp profile, which the script sets for the release that runs, or a part of it that a cut left.
func profile(name, _ string) bool { return strings.HasPrefix(name, "A/control/seccomp-task.json") }

// data is all that an update changes and a failed one puts back.
func (d *bootDisk) data() map[string]string {
	got := d.list("A/state", "A/memory", "A/git", "A/keys", "A/control", "A/rootd.db", "A/rootd.db-wal", "A/rootd.db-shm")
	maps.DeleteFunc(got, profile)
	return got
}

// copies is what os/before holds, under the names of data.
func (d *bootDisk) copies() map[string]string {
	got := map[string]string{}
	for name, s := range d.list("A/os/before") {
		if name = strings.TrimPrefix(name, "A/os/before"); name != "" {
			got["A"+name] = s
		}
	}
	maps.DeleteFunc(got, profile)
	return got
}

// current is the release whose programs the units run.
func (d *bootDisk) current() string {
	l, _ := os.Readlink(filepath.Join(d.dir, "A/current"))
	return strings.TrimPrefix(l, "releases/")
}

// wakes says whether the script started, once, all that the boot gave up.
func (d *bootDisk) wakes() bool {
	return strings.Count("\n"+d.read("trace"), "\nsystemctl --no-block start multi-user.target\n") == 1
}

func (d *bootDisk) clone() *bootDisk {
	d.t.Helper()
	c := &bootDisk{d.t, filepath.Join(d.t.TempDir(), "d")}
	if out, err := exec.Command("cp", "-a", d.dir, c.dir).CombinedOutput(); err != nil {
		d.t.Fatalf("%v\n%s", err, out)
	}
	return c
}

// boot starts the system g, in which the script runs once.
func (d *bootDisk) boot(g string, at int, how string) (ok bool, steps int, out string) {
	d.t.Helper()
	d.gone("run")
	return d.start(g, at, how)
}

// start runs the script in the system g. At step at, if that isn't 0, how says what happens: the power goes before the step or
// in the middle of it, or the step fails. steps is how many there were.
func (d *bootDisk) start(g string, at int, how string) (ok bool, steps int, out string) {
	d.t.Helper()
	d.gone("trace")
	d.write("step", "0\n", 0o644)
	c := exec.Command("dash", filepath.Join(d.dir, "script"))
	c.Env = append(os.Environ(), "PATH="+d.dir+"/bin:"+os.Getenv("PATH"), "T="+d.dir, "GEN="+g, "HOW="+how)
	if at > 0 {
		c.Env = append(c.Env, "AT="+strconv.Itoa(at))
	}
	b, err := c.CombinedOutput()
	if w := d.read("wrong"); w != "" {
		d.t.Errorf("%s: %s", g, w)
	}
	steps, _ = strconv.Atoi(strings.TrimSpace(d.read("step")))
	for l := range strings.Lines(d.read(issue)) {
		l = regexp.MustCompile(`(agentbox |for )[ABC]\b`).ReplaceAllString(strings.ReplaceAll(l, d.dir+"/A", "/var/lib/agentbox"), "${1}10.20.30-rc.4")
		if l = strings.ReplaceAll(l, d.dir+"/"+g, "/etc"); len(l) > 80 {
			d.t.Errorf("a screen of 80 characters is too narrow for %q", l)
		}
	}
	return err == nil, steps, string(b)
}

// wants starts g, which must go well, and compares the record, the data and the copies, nil for none.
func (d *bootDisk) wants(g, record string, data, copies map[string]string) {
	d.t.Helper()
	ok, _, out := d.boot(g, 0, "")
	if !ok {
		d.t.Errorf("%s doesn't start:\n%s", g, out)
		return
	}
	if got := d.read("A/os/data-release"); got != record {
		d.t.Errorf("%s: the record says %q, want %q", g, got, record)
	}
	if got := d.data(); !maps.Equal(got, data) {
		d.t.Errorf("%s: the data is\n%v\nwant\n%v", g, got, data)
	}
	if got := d.copies(); !maps.Equal(got, copies) || copies == nil && len(d.list("A/os/before")) > 0 {
		d.t.Errorf("%s: the copies are\n%v\nwant\n%v", g, got, copies)
	}
	if r := releaseOf[g]; d.current() != r || d.read("A/control/seccomp-task.json") != r {
		d.t.Errorf("%s: current is %s, and the tasks' profile is %s's", g, d.current(), d.read("A/control/seccomp-task.json"))
	}
	if strings.Contains(d.read("trace"), "systemctl") {
		d.t.Errorf("%s: no check failed in this boot, and yet:\n%s", g, d.read("trace")) // firstboot starts the units in an order of its own
	}
	// the record is replaced only once all before it is on the disk
	var tr []string
	for l := range strings.Lines(d.read("trace")) {
		tr = append(tr, strings.TrimSpace(l))
	}
	for i, l := range tr {
		if strings.HasPrefix(l, "mv -T ") && strings.HasSuffix(l, "/A/os/data-release") && (i < 2 || i+1 == len(tr) || tr[i-2] != "sync" || tr[i-1] != "sync" || tr[i+1] != "sync") {
			d.t.Errorf("%s: want two syncs before the record is replaced, and one after:\n%s", g, d.read("trace"))
		}
	}
}

// TestReleaseScriptCuts lets the power go before each step of a boot and in the middle of it, and lets each step fail. Then each
// system that can start next does. A must be back with exactly the data that it had, and B must go on, or start anew, with
// whole copies of it. After a failed step the firewall runs the program of the system's own release, and once health has the
// check run again, all that the boot gave up starts.
func TestReleaseScriptCuts(t *testing.T) {
	a := newBootDisk(t)
	before := a.data()
	tried := a.clone()
	tried.arm(nil).wants("gen-3", onTrial, before, before)
	tried.work("B", 1)
	changed := tried.data()
	kept := tried.clone()
	kept.write("A/os/data-release", recordB, 0o600)
	kept.write("boot/committed", trialEntry+"\n", 0o644)
	kept.gone("A/os/pending.json")
	withLog := a.clone() // A's rootd was killed, so its log has the last changes
	withLog.write("A/rootd.db-wal", "A1", 0o600)
	log := withLog.data()
	older := tried.clone()
	older.write("boot/committed", "agentbox-gen-30-"+bootKernel+"\n", 0o644) // not gen-3, which it begins like
	type next struct {
		gen, record  string
		data, copies map[string]string
	}
	for _, c := range []struct {
		name string
		disk *bootDisk
		gen  string
		then []next
	}{
		{"the trial's first boot", a.clone().arm(nil), "gen-3", []next{{"gen-3", onTrial, before, before}, {"gen-1", recordA, before, nil}, {"gen-2", recordA, before, nil}}},
		{"the trial's first boot, with a log", withLog.clone().arm(nil), "gen-3", []next{{"gen-3", onTrial, log, log}, {"gen-1", recordA, log, nil}}},
		{"the way back", tried, "gen-1", []next{{"gen-1", recordA, before, nil}, {"gen-2", recordA, before, nil}, {"gen-3", onTrial, before, before}}},
		{"the way back, by an older system", older, "gen-2", []next{{"gen-1", recordA, before, nil}}},
		{"once B is kept", kept, "gen-3", []next{{"gen-3", recordB, changed, nil}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			_, steps, out := (&bootDisk{t, c.disk.dir}).clone().boot(c.gen, 0, "")
			if steps < 4 {
				t.Fatalf("%d steps:\n%s", steps, out)
			}
			seen := map[string]bool{}
			for at := 1; at <= steps; at++ {
				for _, how := range []string{"before", "half", "fails"} {
					d := (&bootDisk{t, c.disk.dir}).clone()
					ok, _, out := d.boot(c.gen, at, how)
					if ok && how != "fails" {
						t.Fatalf("step %d, %s: the script went on\n%s", at, how, out)
					}
					if how == "fails" && !ok && !strings.Contains(d.read(issue), "agentbox did not start.\n") {
						t.Errorf("step %d fails, and the PC's screen doesn't say that agentbox didn't start:\n%s", at, out)
					}
					if how == "fails" && !ok && c.disk == kept {
						t.Errorf("step %d fails: what is left of the copies keeps agentbox from starting:\n%s", at, out)
					}
					if how == "fails" && d.current() != releaseOf[c.gen] {
						t.Errorf("step %d fails: current is %s\n%s", at, d.current(), out)
					}
					if how == "fails" && !ok {
						e := d.clone()
						if ok, _, out := e.start(c.gen, 0, ""); !ok || !e.wakes() {
							t.Errorf("step %d fails, and then the next check: ok %v\n%s%s", at, ok, e.read("trace"), out)
						}
					}
					if k := fmt.Sprint(d.list("A")); seen[k] {
						continue
					} else {
						seen[k] = true
					}
					for _, n := range c.then {
						if c.disk == tried && n.gen == "gen-3" && d.read("A/os/data-release") == onTrial {
							n.data = changed // the way back hasn't begun, so the trial goes on
						}
						d.clone().wants(n.gen, n.record, n.data, n.copies)
					}
					if t.Failed() {
						t.Fatalf("after step %d of %d, %s:\n%s", at, steps, how, strings.ReplaceAll(d.read("trace")+out, d.dir, ""))
					}
				}
			}
		})
	}
}

// TestReleaseScriptRefuses: where the data is another release's, or nothing says whose it is, no agentbox service starts, and the
// disk stays as it is. Only the link current names the system's own release then, if that is there: the firewall starts.
func TestReleaseScriptRefuses(t *testing.T) {
	const login, back = "Log in here, or over SSH from your own network, and run:", "This PC restarts by itself within 15 minutes, into the system that it kept."
	a := newBootDisk(t)
	tried := a.clone()
	tried.arm(nil).wants("gen-3", onTrial, a.data(), a.data())
	tried.work("B", 1)
	for _, c := range []struct {
		name   string
		disk   *bootDisk
		change func(d *bootDisk)
		gen    string
		says   string // on the screen
		then   string
	}{
		{"no record", a, func(d *bootDisk) { d.gone("A/os/data-release") }, "gen-1", "A/os/data-release doesn't say whose data this is.", login},
		{"an empty record", a, func(d *bootDisk) { d.write("A/os/data-release", "", 0o600) }, "gen-1", "A/os/data-release doesn't say whose data this is.", login},
		{"another release's data", a, func(d *bootDisk) { d.write("A/os/data-release", "release=C\n", 0o600) }, "gen-1", "The data is agentbox C's, and this system is for A.", login},
		{"a system that names no release", a, func(d *bootDisk) { d.gone("gen-1/agentbox-release") }, "gen-1", "gen-1/agentbox-release doesn't name this system's release.", login},
		{"the release isn't there", a, func(d *bootDisk) { d.gone("A/releases/A/bin") }, "gen-1", "agentbox A isn't on the disk.", login},
		{"the release isn't there, after B's trial", tried, func(d *bootDisk) { d.gone("A/releases/A/bin") }, "gen-1", "agentbox A isn't on the disk.", login},
		{"B, and no trial", a, func(*bootDisk) {}, "gen-3", "The data is agentbox A's, and this system is for B.", back},
		{"B, with another kernel than the trial's", a, func(d *bootDisk) { d.arm(func(p *gens.Pending) { p.Entry = "agentbox-gen-3-7.0.0-45-generic" }) }, "gen-3", "The data is agentbox A's, and this system is for B.", back},
		{"B, and the trial is no update's", a, func(d *bootDisk) { d.arm(func(p *gens.Pending) { p.Release = "" }) }, "gen-3", "The data is agentbox A's, and this system is for B.", back},
		{"A, once B is kept", tried, func(d *bootDisk) { d.write("boot/committed", trialEntry+"\n", 0o644) }, "gen-1", "The data is agentbox B's, and this system is for A.", back},
		{"A, and nothing says what is kept", tried, func(d *bootDisk) { d.gone("boot/committed") }, "gen-1", "The data is agentbox B's, and this system is for A.", login},
		{"A, and the record names no generation", tried, func(d *bootDisk) { d.write("A/os/data-release", "release=B\nfrom=A\n", 0o600) }, "gen-1", "The data is agentbox B's, and this system is for A.", login},
		{"A, and a copy is missing", tried, func(d *bootDisk) { d.write("A/os/data-release", onTrial+"back=1\n", 0o600); d.gone("A/os/before/keys") }, "gen-1", "The data of agentbox A could not be put back.", login},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			d := (&bootDisk{t, c.disk.dir}).clone()
			c.change(d)
			want := d.list("A", "boot")
			if r := releaseOf[c.gen]; want["A/releases/"+r+"/bin"] != "" {
				want["A/current"] = "Lrwxrwxrwx releases/" + r
			}
			ok, _, out := d.boot(c.gen, 0, "")
			if ok {
				t.Errorf("the script ended well:\n%s", out)
			}
			if got := d.list("A", "boot"); !maps.Equal(got, want) {
				t.Errorf("the disk is\n%v\nwant\n%v", got, want)
			}
			screen := strings.Split(d.read(issue), "\n")
			if len(screen) < 4 || screen[0] != "agentbox did not start." || !strings.HasSuffix(screen[1], c.says) || screen[2] != c.then {
				t.Errorf("the screen says\n%s", strings.Join(screen, "\n"))
			}
			if !strings.Contains(out, c.says) {
				t.Errorf("the journal lacks the reason:\n%s", out)
			}
		})
	}
}

// TestReleaseScriptScreen: after a failed update the PC's screen says so, until the trial's record is gone. The box had no quota
// group for git/ here, which stops nothing.
func TestReleaseScriptScreen(t *testing.T) {
	d := newBootDisk(t)
	d.write("no-group", "", 0o644)
	before := d.data()
	d.arm(nil).wants("gen-3", onTrial, before, before)
	if s := d.read(issue); s != "" {
		t.Errorf("the trial's own screen says %q", s)
	}
	d.work("B", 1)
	d.wants("gen-1", recordA, before, nil)
	if s := d.read(issue); !strings.HasPrefix(s, "The update to agentbox B failed.\nagentbox A runs again, with its data.\n") || !strings.Contains(s, "sudo journalctl -b -1 ") {
		t.Errorf("after the failed update the screen says %q", s)
	}
	d.gone("A/os/pending.json")
	d.wants("gen-1", recordA, before, nil)
	if s := d.read(issue); s != "" {
		t.Errorf("and later %q", s)
	}
}

// TestReleaseScriptStopped: systemd ends the script after its time. Then the screen says why agentbox didn't start. The next run
// of health starts it once more, and if that goes well, the text goes, and the rest of the box starts.
func TestReleaseScriptStopped(t *testing.T) {
	d := newBootDisk(t)
	d.arm(nil)
	d.write("bin/mkdir", "#!/bin/sh\nPATH=${PATH#\"$T/bin:\"}\ncase $* in *before*) kill -TERM $PPID; sleep 0.1 ;; esac\nexec mkdir \"$@\"\n", 0o755)
	if ok, _, out := d.boot("gen-3", 0, ""); ok || !strings.Contains(d.read(issue), "The check of the data was stopped before its end.\n") {
		t.Errorf("ok %v, the screen says %q\n%s", ok, d.read(issue), out)
	}
	if r := d.read("A/os/data-release"); r != recordA {
		t.Errorf("the record says %q", r)
	}
	d.write("bin/mkdir", "#!/bin/sh\nPATH=${PATH#\"$T/bin:\"} exec mkdir \"$@\"\n", 0o755)
	if ok, _, out := d.start("gen-3", 0, ""); !ok || d.read(issue) != "" || d.read("A/os/data-release") != onTrial || !d.wakes() {
		t.Errorf("the second start: ok %v, the screen says %q\n%s%s", ok, d.read(issue), d.read("trace"), out)
	}
}

// TestReleaseUnit: a service that opens a database, or that says whether the box is well, doesn't start in a boot whose release
// check failed. What may start all the same is named here with its reason. And the check comes before all of them, also at a
// start after the boot has ended: then sysinit.target puts nothing in order any more, so each unit names what it waits for.
func TestReleaseUnit(t *testing.T) {
	anyway := map[string]string{
		"agentbox-firewall": "a box that runs nothing must still be closed",
		"agentbox-modprobe": "only a sleep that keeps a cgroup",
		// each passes a connection on, to a service that isn't there
		"agentbox-ingress@":   "a front proxy, which opens no database",
		"agentbox-ntfy-front": "a front proxy, which opens no database",
	}
	files, err := filepath.Glob("../systemd/*")
	if err != nil {
		t.Fatal(err)
	}
	requires, after, text := map[string][]string{}, map[string][]string{}, map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		u := filepath.Base(f)
		text[u] = string(b)
		for l := range strings.Lines(string(b)) {
			key, v, _ := strings.Cut(strings.TrimSpace(l), "=")
			switch names := strings.Fields(v); key {
			case "Requires":
				requires[u] = append(requires[u], names...)
			case "RequiredBy":
				for _, n := range names {
					requires[n] = append(requires[n], u)
				}
			case "After":
				after[u] = append(after[u], names...)
			case "Before":
				for _, n := range names {
					after[n] = append(after[n], u)
				}
			}
		}
	}
	check := text["agentbox-release.service"]
	for _, l := range []string{"\nDefaultDependencies=no\n", "\nAfter=local-fs.target\n", "\nType=oneshot\n", "\nRemainAfterExit=yes\n", "\nExecStart=/usr/local/sbin/agentbox-release\n",
		"\nBefore=systemd-tmpfiles-setup.service sysinit.target agentbox-firewall.service\n"} {
		if !strings.Contains(check, l) {
			t.Errorf("agentbox-release.service lacks %q", l)
		}
	}
	needs := map[string]bool{"agentbox-release.service": true}
	for more := true; more; {
		more = false
		for u, rs := range requires {
			if !needs[u] && slices.ContainsFunc(rs, func(r string) bool { return needs[r] }) {
				needs[u], more = true, true
			}
		}
	}
	for u, rs := range requires {
		for _, r := range rs {
			if needs[r] && !slices.Contains(after[u], r) {
				t.Errorf("%s needs %s, and doesn't wait for it", u, r)
			}
		}
	}
	for u, s := range text {
		name, service := strings.CutSuffix(u, ".service")
		if why := anyway[name]; service && u != "agentbox-release.service" && needs[u] == (why != "") {
			t.Errorf("%s needs the check: %v (%s)", u, needs[u], why)
		}
		// after sysinit.target, which the check is before, or after the firewall, which it is before too
		if strings.Contains(s, "\nDefaultDependencies=no\n") && u != "agentbox-release.service" && u != "agentbox-firewall.service" && !regexp.MustCompile(`(?m)^After=.*\bagentbox-firewall\.service\b`).MatchString(s) {
			t.Errorf("%s can start before the check", u)
		}
	}
}
