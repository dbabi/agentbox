package install

import (
	"bytes"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/ops"
)

// stage writes install.sh into a temp release with the box's paths moved into box, and puts fake id, dpkg, systemctl,
// sync, mv and the rest first on PATH; stubs adds or replaces fakes. Every fake sees TRACE and BOX. The command runs
// install.sh under dash.
func stage(t *testing.T, stubs map[string]string) (c *exec.Cmd, box, trace string) {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	mv, err := exec.LookPath("mv")
	if err != nil {
		t.Fatal(err)
	}
	src, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	box, bin, rel := t.TempDir(), t.TempDir(), t.TempDir()
	s := string(src)
	for _, p := range []string{"A=/var/lib/agentbox\n", "ETC=$ROOT/etc\n", "L=$ROOT/usr/lib\n", "SB=$ROOT/usr/local/sbin\n", "RCD=/usr/sbin/policy-rc.d\n"} {
		if strings.Count(s, p) != 1 {
			t.Fatalf("install.sh: want %q once, or the run below writes to the real path", p)
		}
	}
	if strings.Count(s, "/etc/") != 0 || strings.Count(s, "/usr/lib/") != 0 || strings.Count(s, "/usr/local/") != 1 || strings.Count(s, "/usr/sbin/") != 1 {
		t.Fatal("install.sh: every /etc, /usr/lib, /usr/local and /usr/sbin path must go through $ETC, $L, $SB and $RCD, or the run below writes to the real one")
	}
	s = strings.NewReplacer("A=/var/lib/agentbox\n", "A="+box+"/var/lib/agentbox\n", "ETC=$ROOT/", "ETC=${ROOT:-"+box+"}/",
		"L=$ROOT/", "L=${ROOT:-"+box+"}/", "SB=$ROOT/", "SB=${ROOT:-"+box+"}/", "RCD=/usr/sbin/policy-rc.d\n", "RCD="+box+"/policy-rc.d\n").Replace(s)
	for name, body := range map[string]string{"install.sh": s, "agentbox-release.sh": "#!/bin/sh\n# x\n", "bin/linux-arm64/agentbox": "#!/bin/sh\n[ \"$1\" = version ] && echo 1.0.0 || echo \"agentbox $*\" >> \"$TRACE\"\n",
		"systemd/agentbox-x.service": "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
		"sysusers.d/agentbox.conf":   "u agentbox-x -\n", "tmpfiles.d/agentbox.conf": "d /run/agentbox-x 0711 root root -\n", "tmpfiles.d/agentbox-disk.conf": "w /x - - - - 1\n",
		"gen/cedar.schema": "namespace Agentbox {}\n", "seccomp/seccomp-task.json": "{}\n", "git-hooks/pre-receive": "#!/bin/sh\n", "kernel/modprobe": "#!/bin/sh\n",
		"image/task/Containerfile": "FROM x\n", "SHA256SUMS": "x  image/task/Containerfile\n", "apt/apt.conf": "//\n",
		"apt/preferences": "#\n", "apt/sources.list.arm64": "#\n", "apt/sources.list.amd64": "#\n", "apt/trusted.gpg.d/a.gpg": "k\n"} {
		os.MkdirAll(filepath.Dir(filepath.Join(rel, name)), 0o755)
		os.WriteFile(filepath.Join(rel, name), []byte(body), 0o755)
	}
	for _, d := range []string{"etc/systemd/system", "usr/lib/sysusers.d", "usr/lib/tmpfiles.d", "usr/local/sbin"} {
		os.MkdirAll(filepath.Join(box, d), 0o755)
	}
	fakes := map[string]string{"id": "echo 0", "dpkg": `[ "$1" = -s ] && echo "Status: install ok installed" || echo arm64`, "systemctl": `echo "systemctl $*" >> "$TRACE"
[ "$1" != enable ] || ls "$BOX/etc/agentbox-release" "$BOX/var/lib/agentbox/os/data-release" "$BOX/usr/local/sbin/agentbox-release" > /dev/null || echo "enabled too early" >> "$TRACE"`, "sync": `echo sync >> "$TRACE"`,
		"systemd-sysusers": `echo "sysusers $*" >> "$TRACE"`, "systemd-tmpfiles": `echo "tmpfiles $*" >> "$TRACE"`,
		"systemd-creds": `echo "creds $*" >> "$TRACE"`,
		"getent":        `[ ! -e "$BOX/no-ntfy" ]`, "apt-get": "exit 1", "dpkg-query": "echo 8681+dfsg-1",
		// GNU mv -T renames onto the link itself; dropping the link first does the same with BSD mv
		"mv": `echo "mv $*" >> "$TRACE"; [ "$1" != -T ] || { shift; rm -f "$2"; }; exec "` + mv + `" "$@"`}
	for name, body := range stubs {
		fakes[name] = body
	}
	for name, body := range fakes {
		os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	trace = filepath.Join(box, "trace")
	c = exec.Command(dash, filepath.Join(rel, "install.sh"), "--from-firstboot")
	c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "TRACE="+trace, "BOX="+box)
	return c, box, trace
}

// TestSyncBeforeRename runs install.sh with the fakes of stage. btrfs can commit the release dir's rename before the
// staged files' data, and every rerun refuses a release dir with other content, so a sync must come right before that
// rename. The last sync covers the links and the unit copies, since firstboot marks itself done next.
func TestSyncBeforeRename(t *testing.T) {
	c, box, trace := stage(t, nil)
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	b, _ := os.ReadFile(trace)
	got := strings.Split(strings.TrimSpace(string(b)), "\n")
	r := box + "/var/lib/agentbox/releases/"
	if i := slices.Index(got, "mv "+r+".1.0.0.new "+r+"1.0.0"); i < 1 || got[i-1] != "sync" || got[len(got)-1] != "sync" {
		t.Errorf("want a sync right before the release dir's rename, and a sync last; got:\n%s", b)
	}
	// the users and dirs the units name exist, and the ruleset that names them passes nft -c, before the units are
	// loaded and enabled; sysusers and tmpfiles run on the installed copies
	var at []int
	for _, w := range []string{"sysusers agentbox.conf", "tmpfiles --create " + box + "/usr/lib/tmpfiles.d/agentbox-disk.conf " + box + "/usr/lib/tmpfiles.d/agentbox.conf",
		"agentbox fw load -c", "systemctl daemon-reload", "systemctl enable agentbox-x.service"} {
		if i := slices.Index(got, w); i < 0 {
			t.Errorf("want %q; got:\n%s", w, b)
		} else {
			at = append(at, i)
		}
	}
	if !slices.IsSorted(at) {
		t.Errorf("want sysusers, tmpfiles --create and fw load -c before daemon-reload and enable; got:\n%s", b)
	}
	if !slices.Contains(got, "systemctl restart systemd-journald.service") { // it reads its cap when it starts
		t.Errorf("want journald restarted; got:\n%s", b)
	}
	if c, err := os.ReadFile(filepath.Join(box, "usr/lib/systemd/journald.conf.d/agentbox.conf")); err != nil ||
		!strings.HasSuffix(string(c), "\n[Journal]\nSystemMaxUse=2G\n") {
		t.Errorf("journald's drop-in: %q %v", c, err)
	}
	if !slices.Contains(got, "creds setup") { // #108: the host key rootd encrypts the brokers' credentials with in none mode
		t.Errorf("want systemd-creds setup; got:\n%s", b)
	}
	if c, err := os.ReadFile(filepath.Join(box, "usr/lib/sysusers.d/agentbox.conf")); err != nil || string(c) != "u agentbox-x -\n" {
		t.Errorf("sysusers copy: %q %v", c, err)
	}
	// what the check at each boot compares, and its script, all before its unit is enabled (#1167)
	for name, want := range map[string]string{"etc/agentbox-release": "1.0.0\n", "var/lib/agentbox/os/data-release": "release=1.0.0\n", "usr/local/sbin/agentbox-release": "#!/bin/sh\n# x\n"} {
		if b, err := os.ReadFile(filepath.Join(box, name)); err != nil || string(b) != want {
			t.Errorf("%s: %q %v, want %q", name, b, err, want)
		}
	}
	if slices.Contains(got, "enabled too early") {
		t.Error("the units are enabled before the files that agentbox-release.service reads are there")
	}
	for name, want := range map[string]fs.FileMode{"var/lib/agentbox/os": 0o700, "usr/local/sbin/agentbox-release": 0o755} {
		if fi, err := os.Stat(filepath.Join(box, name)); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", name, fi, err, want)
		}
	}
	// the release's folder holds these files and no other. The task image's build context is one of them, with the SHA256SUMS that rootd
	// checks it against (#102, #757), and no image is (#970)
	var files []string
	if err := filepath.WalkDir(r+"1.0.0", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			files = append(files, strings.TrimPrefix(p, r+"1.0.0/"))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if g, w := strings.Join(files, " "), "SHA256SUMS apt/apt.conf apt/preferences apt/sources.list apt/trusted.gpg.d/a.gpg bin/agentbox gen/cedar.schema "+
		"git-hooks/pre-receive image/task/Containerfile kernel/modprobe seccomp/seccomp-task.json systemd/agentbox-x.service sysusers.d/agentbox.conf "+
		"tmpfiles.d/agentbox-disk.conf tmpfiles.d/agentbox.conf"; g != w {
		t.Errorf("the release's folder holds\n%s\nwant\n%s", g, w)
	}
	for _, f := range []string{"git-hooks/pre-receive", "kernel/modprobe"} { // git and the kernel run them by their path
		if fi, err := os.Stat(r + "1.0.0/" + f); err != nil {
			t.Error(err)
		} else if fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: mode %v, want 0755", f, fi.Mode())
		}
	}
	masked(t, filepath.Join(box, "etc/systemd"))
}

// masked: each unit that no release starts is masked below dir, an etc/systemd (#109, #126).
func masked(t *testing.T, dir string) {
	t.Helper()
	for sub, list := range map[string][]string{"system": ops.MaskedUnits, "user": ops.MaskedUserUnits} {
		for _, u := range list {
			if l, err := os.Readlink(filepath.Join(dir, sub, u)); err != nil || l != "/dev/null" {
				t.Errorf("%s: %q %v, want masked", u, l, err)
			}
		}
	}
}

// tree lists what is below dir: each file with what it holds, and each link with its target.
func tree(t *testing.T, dir string) map[string]string {
	t.Helper()
	m := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		var b []byte
		if d.Type()&fs.ModeSymlink != 0 {
			l, lerr := os.Readlink(p)
			b, err = []byte("-> "+l), lerr
		} else {
			b, err = os.ReadFile(p)
		}
		m[strings.TrimPrefix(p, dir+"/")] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// older makes a box that runs release 0.9.0, which has two units, a user and a tmpfiles file that 1.0.0 lacks, and a clone of
// its system. It returns the clone. Somebody has deleted the file of one of those units there, but not its link.
func older(t *testing.T, box string) string {
	t.Helper()
	clone := t.TempDir()
	files := map[string]string{}
	for name, s := range map[string]string{"systemd/agentbox-x.service": "[Install]\nWantedBy=x\n", "systemd/agentbox-gone.service": "[Install]\nWantedBy=x\n",
		"systemd/agentbox-plain.service": "[Service]\n", "tmpfiles.d/agentbox.conf": "old\n", "tmpfiles.d/agentbox-gone.conf": "old\n", "sysusers.d/agentbox.conf": "old\n"} {
		files[box+"/var/lib/agentbox/releases/0.9.0/"+name] = s
		in := clone + "/usr/lib/" + name
		if strings.HasPrefix(name, "systemd/") {
			in = clone + "/etc/systemd/system/" + strings.TrimPrefix(name, "systemd/")
		}
		files[in] = s
	}
	delete(files, clone+"/etc/systemd/system/agentbox-gone.service")
	files[box+"/var/lib/agentbox/os/data-release"] = "release=0.9.0\n"
	files[clone+"/etc/agentbox-release"] = "0.9.0\n"
	files[clone+"/etc/systemd/system/ntfy.service"] = "a package's\n"
	files[clone+"/usr/lib/tmpfiles.d/ntfy.conf"] = "a package's\n"
	files[clone+"/usr/local/sbin/agentbox-release"] = "old\n"
	for p, s := range files {
		os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	wants := clone + "/etc/systemd/system/x.wants"
	if err := errors.Join(os.Mkdir(wants, 0o755), os.Symlink("/etc/systemd/system/agentbox-x.service", wants+"/agentbox-x.service"),
		os.Symlink("/etc/systemd/system/agentbox-gone.service", wants+"/agentbox-gone.service"), os.Symlink("/usr/lib/systemd/system/ntfy.service", wants+"/ntfy.service"),
		os.Symlink("releases/0.9.0", box+"/var/lib/agentbox/current")); err != nil {
		t.Fatal(err)
	}
	return clone
}

// TestInto: an update's install puts the release beside the older one and into the clone, and changes nothing else. Of the
// older release's units, their links and its tmpfiles nothing is left in the clone (#1167).
func TestInto(t *testing.T) {
	c, box, trace := stage(t, map[string]string{"systemctl": `echo "systemctl $*" >> "$TRACE"; units=${1#--root=}/etc/systemd/system; ls "$units" | tr '\n' ' ' >> "$TRACE"; echo >> "$TRACE"
[ "$SYSTEMD_LOG_LEVEL" = warning ] || echo "Removed or Created ..." >&2
[ "$2" = disable ] || exit 0; shift 2; for u; do [ -e "$units/$u" ] || exit 1; rm -f "$units"/*.wants/"$u"; done`})
	clone := older(t, box)
	c.Args = append(c.Args[:2], "--into", clone)
	was := tree(t, box)
	if out, err := c.CombinedOutput(); err != nil || len(out) > 0 { // an error of it is all that it has said
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	b, _ := os.ReadFile(trace)
	r := box + "/var/lib/agentbox/releases/"
	masks := slices.Sorted(slices.Values(ops.MaskedUnits))
	want := []string{"sync", "mv " + r + ".1.0.0.new " + r + "1.0.0",
		"systemctl --root=" + clone + " disable agentbox-gone.service agentbox-x.service", "agentbox-gone.service agentbox-plain.service agentbox-x.service ntfy.service x.wants ",
		"sysusers --root=" + clone + " agentbox.conf", "mv -f " + clone + "/etc/.agentbox-release.new " + clone + "/etc/agentbox-release",
		"systemctl --root=" + clone + " reenable agentbox-x.service", strings.Join(slices.Sorted(slices.Values(append(masks, "agentbox-x.service", "ntfy.service", "x.wants"))), " ") + " ", "sync", ""}
	if got := strings.Split(string(b), "\n"); !slices.Equal(got, want) {
		t.Errorf("it ran\n%s\nwant\n%s", b, strings.Join(want, "\n"))
	}
	now := tree(t, box)
	delete(now, "trace")
	for p := range now {
		if strings.HasPrefix(p, "var/lib/agentbox/releases/1.0.0/") {
			delete(now, p)
		}
	}
	if !maps.Equal(now, was) {
		t.Errorf("the box outside the clone: %v\nwant it as before: %v", now, was)
	}
	if fi, err := os.Stat(r + "1.0.0/bin/agentbox"); err != nil || fi.Mode().Perm() != 0o755 {
		t.Errorf("the release's program: %v %v", fi, err)
	}
	masked(t, filepath.Join(clone, "etc/systemd"))
	got := tree(t, clone)
	maps.DeleteFunc(got, func(_, s string) bool { return s == "-> /dev/null" })
	if w := map[string]string{"etc/agentbox-release": "1.0.0\n", "etc/systemd/system/agentbox-x.service": "[Service]\nExecStart=/bin/true\n[Install]\nWantedBy=multi-user.target\n",
		"etc/systemd/system/x.wants/ntfy.service": "-> /usr/lib/systemd/system/ntfy.service", "etc/systemd/system/ntfy.service": "a package's\n", "usr/lib/tmpfiles.d/ntfy.conf": "a package's\n", "usr/lib/sysusers.d/agentbox.conf": "u agentbox-x -\n",
		"usr/lib/tmpfiles.d/agentbox.conf": "d /run/agentbox-x 0711 root root -\n", "usr/lib/tmpfiles.d/agentbox-disk.conf": "w /x - - - - 1\n",
		"usr/lib/systemd/journald.conf.d/agentbox.conf": "# written by agentbox install.sh\n[Journal]\nSystemMaxUse=2G\n", "usr/local/sbin/agentbox-release": "#!/bin/sh\n# x\n"}; !maps.Equal(got, w) {
		t.Errorf("the clone has\n%q\nwant\n%q", got, w)
	}
}

// TestCheck: before an update install.sh says what Ubuntu packages are missing, or that the local LLM's is another version, and
// changes nothing, whatever the answer. --into asks the same, and then the clone stays as it is (#1167).
func TestCheck(t *testing.T) {
	lacks := `case $1 in -s) case $2 in podman) echo "Status: install ok half-configured" ;; crun) ;; curl) echo "Status: hold ok config-files" ;; git) echo "Status: deinstall ok config-files" ;;
*) echo "Status: install ok installed" ;; esac ;; *) echo arm64 ;; esac`
	for name, tc := range map[string]struct {
		stubs  map[string]string
		noNtfy bool
		want   string
	}{
		"all there":                        {nil, false, ""},
		"all there, on hold":               {map[string]string{"dpkg": `[ "$1" = -s ] && echo "Status: hold ok installed" || echo arm64`}, false, ""},
		"never installed, removed, broken": {map[string]string{"dpkg": lacks}, false, "install.sh: this box lacks Ubuntu packages that agentbox 1.0.0 needs: podman crun curl git. The release's notes say how to get them\n"},
		"no ntfy user":                     {nil, true, "install.sh: the ntfy package made no _ntfy user\n"},
		"another llama.cpp":                {map[string]string{"dpkg-query": "echo 9000+dfsg-1"}, false, "install.sh: llama.cpp-tools is not 8681, the version whose llama-server flags the local LLM units fix\n"},
		"no program for its CPU":           {map[string]string{"dpkg": `[ "$1" = -s ] && echo "Status: install ok installed" || echo riscv64`}, false, "install.sh: the release has no linux-riscv64 binary\n"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, mode := range []string{"--check", "--into"} {
				c, box, _ := stage(t, tc.stubs)
				clone := older(t, box)
				if c.Args = append(c.Args[:2], mode); mode == "--into" {
					if tc.want == "" {
						continue
					}
					c.Args = append(c.Args, clone)
				}
				if tc.noNtfy {
					os.WriteFile(filepath.Join(box, "no-ntfy"), nil, 0o644)
				}
				was, wasClone := tree(t, box), tree(t, clone)
				out, err := c.CombinedOutput()
				if string(out) != tc.want || (err == nil) != (tc.want == "") {
					t.Errorf("%s: %v, and it says %q, want %q", mode, err, out, tc.want)
				}
				if now, nowClone := tree(t, box), tree(t, clone); !maps.Equal(now, was) || !maps.Equal(nowClone, wasClone) {
					t.Errorf("%s changed something: %v %v", mode, now, nowClone)
				}
			}
		})
	}
}

// TestUsage: a call with other words changes nothing. An empty ROOT would be the system that runs (#1167).
func TestUsage(t *testing.T) {
	for _, args := range [][]string{{}, {""}, {"--into"}, {"--into", ""}, {"--into", "/a", "/b"}, {"--check", "/a"}, {"--from-firstboot", "/a"}, {"--other"}, {"--into", "/nowhere"}} {
		c, box, trace := stage(t, nil)
		older(t, box) // with no ROOT it would be the box itself that gets the release
		c.Args = append(c.Args[:2], args...)
		was := tree(t, box)
		if out, err := c.CombinedOutput(); err == nil || !strings.HasPrefix(string(out), "install.sh: ") {
			t.Errorf("%q: %v %s", args, err, out)
		}
		if now := tree(t, box); !maps.Equal(now, was) {
			t.Errorf("%q changed the box: %v", args, now)
		}
		if b, err := os.ReadFile(trace); err == nil {
			t.Errorf("%q ran %s", args, b)
		}
	}
}

// TestModprobe: the script that the kernel runs in modprobe's place moves into the cgroup of agentbox-modprobe.service and
// runs modprobe with the arguments it got, with no file open, as the kernel starts it. Without the unit it runs modprobe
// too, and says nothing (#995).
func TestModprobe(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("../kernel/modprobe")
	if err != nil {
		t.Fatal(err)
	}
	unit, err := os.ReadFile("../systemd/agentbox-modprobe.service")
	if err != nil {
		t.Fatal(err)
	}
	// where the script and its cgroup are, and the cgroup's limits; systemd deletes the cgroup of a unit that has no process
	for _, l := range []string{"\nExecStart=/usr/bin/sleep infinity\n", "\nSlice=-.slice\n", " kernel.modprobe=/var/lib/agentbox/current/kernel/modprobe\n",
		"\nCPUWeight=10\n", "\nMemoryMax=256M\n", "\nOOMPolicy=continue\n"} {
		if !strings.Contains(string(unit), l) {
			t.Errorf("the unit lacks %q", l)
		}
	}
	const cgroup, modprobe = "/sys/fs/cgroup/agentbox-modprobe.service/", "exec /sbin/modprobe "
	if strings.Count(string(src), cgroup) != 1 || strings.Count(string(src), modprobe) != 1 {
		t.Fatalf("kernel/modprobe: want %q and %q once each, or the run below uses the real ones", cgroup, modprobe)
	}
	d := t.TempDir()
	script, procs := filepath.Join(d, "script"), filepath.Join(d, "unit", "cgroup.procs")
	os.WriteFile(script, []byte(strings.NewReplacer(cgroup, d+"/unit/", modprobe, "exec "+d+"/modprobe ").Replace(string(src))), 0o755)
	os.WriteFile(filepath.Join(d, "modprobe"), []byte("#!/bin/sh\nprintf '<%s>' \"$@\" > '"+d+"/ran'\n"), 0o755)
	for _, running := range []bool{false, true} {
		if running {
			os.Mkdir(filepath.Dir(procs), 0o755)
		}
		for _, files := range []string{"", " <&- >&- 2>&-"} {
			os.Remove(filepath.Join(d, "ran"))
			os.Remove(procs)
			out, err := exec.Command(dash, "-c", `exec "$0" "$@"`+files, script, "-q", "--", "net-pf-2-proto-200 x").CombinedOutput()
			if err != nil || len(out) > 0 {
				t.Errorf("unit running %v, files %q: %v %q", running, files, err, out)
			}
			if b, _ := os.ReadFile(filepath.Join(d, "ran")); string(b) != "<-q><--><net-pf-2-proto-200 x>" {
				t.Errorf("unit running %v, files %q: modprobe got %q", running, files, b)
			}
			if b, _ := os.ReadFile(procs); running && string(b) != "0\n" {
				t.Errorf("files %q: wrote %q to cgroup.procs", files, b)
			}
		}
	}
}

// TestPolicyRCD: a policy-rc.d with install.sh's own bytes is one that a killed run left, so install.sh removes it,
// even with nothing to install. Any other one stops the apt step. During that step install.sh's own is in place, dpkg
// first configures what an earlier run unpacked, and a TERM, which systemd sends at a stop, still removes it (#218).
func TestPolicyRCD(t *testing.T) {
	own := "#!/bin/sh\n# agentbox install.sh: no service starts during its apt step\nexit 101\n"
	foreign := "#!/bin/sh\nexit 101\n"
	noNtfy := `case $1 in -s) [ "$2" = ntfy ] || echo "Status: install ok installed" ;; --configure) echo "dpkg $*" >> "$TRACE" ;; *) echo arm64 ;; esac`
	apt := `cmp -s "$BOX/policy-rc.d" "$BOX/own" && echo "apt-get $*" >> "$TRACE"` // fails unless install.sh's own is in place
	for _, tc := range []struct {
		name, dpkg, rcd string
		ok              bool
		trace           []string
	}{
		{"its own left behind, nothing to install", "", own, true, nil},
		{"its own left behind, ntfy to install", noNtfy, own, true,
			[]string{"dpkg --configure -a", "apt-get -q -y -o DPkg::Lock::Timeout=300 --no-install-recommends install ntfy"}},
		{"another one, nothing to install", "", foreign, true, nil},
		{"another one, ntfy to install", noNtfy, foreign, false, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubs := map[string]string{"apt-get": apt}
			if tc.dpkg != "" {
				stubs["dpkg"] = tc.dpkg
			}
			c, box, trace := stage(t, stubs)
			rcd := filepath.Join(box, "policy-rc.d")
			os.WriteFile(filepath.Join(box, "own"), []byte(own), 0o644)
			os.WriteFile(rcd, []byte(tc.rcd), 0o755)
			out, err := c.CombinedOutput()
			if (err == nil) != tc.ok || !tc.ok && !strings.Contains(string(out), rcd+" exists; remove it and rerun") {
				t.Fatalf("install.sh: %v\n%s", err, out)
			}
			b, _ := os.ReadFile(trace)
			var got []string
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "dpkg ") || strings.HasPrefix(l, "apt-get ") {
					got = append(got, l)
				}
			}
			if !slices.Equal(got, tc.trace) {
				t.Errorf("dpkg and apt-get calls: got %q, want %q", got, tc.trace)
			}
			left, err := os.ReadFile(rcd)
			if tc.rcd == own && !errors.Is(err, os.ErrNotExist) || tc.rcd == foreign && string(left) != foreign {
				t.Errorf("policy-rc.d after the run: %q %v", left, err)
			}
		})
	}
	// A power cut can leave the file with none of its data on disk: 0 bytes, not install.sh's own, so every rerun would
	// refuse it. The write is synced before the apt step, whose download and unpack take the longest (#218).
	t.Run("synced before the apt step", func(t *testing.T) {
		c, box, trace := stage(t, map[string]string{"dpkg": noNtfy, "apt-get": apt,
			"sync": `if cmp -s "$BOX/policy-rc.d" "$BOX/own"; then echo "sync policy-rc.d" >> "$TRACE"; else echo sync >> "$TRACE"; fi`})
		os.WriteFile(filepath.Join(box, "own"), []byte(own), 0o644)
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("install.sh: %v\n%s", err, out)
		}
		b, _ := os.ReadFile(trace)
		got := strings.Split(strings.TrimSpace(string(b)), "\n")
		if i := slices.Index(got, "dpkg --configure -a"); i < 1 || got[i-1] != "sync policy-rc.d" {
			t.Errorf("want a sync with install.sh's policy-rc.d in place right before the apt step; got:\n%s", b)
		}
	})
	t.Run("TERM during the apt step", func(t *testing.T) {
		c, box, _ := stage(t, map[string]string{"dpkg": noNtfy, "apt-get": `touch "$BOX/apt"; exec sleep 30`})
		c.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
		var out bytes.Buffer
		c.Stdout, c.Stderr = &out, &out
		if err := c.Start(); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { done <- c.Wait() }()
		// A loaded host can take well over 10 s to reach the apt step, so wait for the stub or for install.sh to exit;
		// the deadline only stops a hung script.
		deadline := time.After(5 * time.Minute)
		for {
			if _, err := os.Stat(filepath.Join(box, "apt")); err == nil {
				break
			}
			select {
			case err := <-done:
				t.Fatalf("install.sh exited before the apt step: %v\n%s", err, out.String())
			case <-deadline:
				syscall.Kill(-c.Process.Pid, syscall.SIGKILL)
				<-done
				t.Fatalf("apt-get never ran in 5 min\n%s", out.String())
			case <-time.After(50 * time.Millisecond):
			}
		}
		if _, err := os.Stat(filepath.Join(box, "policy-rc.d")); err != nil {
			t.Errorf("no policy-rc.d during the apt step: %v", err)
		}
		syscall.Kill(-c.Process.Pid, syscall.SIGTERM) // the whole group, as systemd's stop does
		if err := <-done; err == nil {
			t.Error("install.sh exited 0 after a TERM")
		}
		if _, err := os.Stat(filepath.Join(box, "policy-rc.d")); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("policy-rc.d left after a TERM: %v", err)
		}
	})
}

// The local LLM's package (#287): install.sh masks llama-server.service before the apt step, so the package's own unit,
// which takes its flags from the package's defaults file, can never start; installs llama.cpp-tools with the rest, with no recommends,
// so no GPU backend comes along; and stops unless the version is 8681, whose flags the instance units fix.
func TestLlamaServer(t *testing.T) {
	noLlama := `case $1 in -s) [ "$2" = llama.cpp-tools ] || echo "Status: install ok installed" ;; --configure) ;; *) echo arm64 ;; esac`
	apt := `l=$(readlink "$BOX/etc/systemd/system/llama-server.service"); echo "apt-get $* mask=$l" >> "$TRACE"`
	c, box, trace := stage(t, map[string]string{"dpkg": noLlama, "apt-get": apt})
	if out, err := c.CombinedOutput(); err != nil {
		t.Fatalf("install.sh: %v\n%s", err, out)
	}
	b, _ := os.ReadFile(trace)
	if !strings.Contains(string(b), "apt-get -q -y -o DPkg::Lock::Timeout=300 --no-install-recommends install llama.cpp-tools mask=/dev/null\n") {
		t.Errorf("want llama.cpp-tools installed with no recommends, and llama-server.service masked first; got:\n%s", b)
	}
	if l, err := os.Readlink(filepath.Join(box, "etc/systemd/system/llama-server.service")); err != nil || l != "/dev/null" {
		t.Errorf("llama-server.service: %q %v, want masked", l, err)
	}
	for _, v := range []string{"8682+dfsg-1", "8681", ""} {
		c, _, _ := stage(t, map[string]string{"dpkg-query": "echo " + v})
		if out, err := c.CombinedOutput(); err == nil || !strings.Contains(string(out), "llama.cpp-tools is not 8681") {
			t.Errorf("llama.cpp-tools %q: %v\n%s", v, err, out)
		}
	}
}
