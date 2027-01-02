package hack

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// pcFake is a checkout for hack/powercut.sh on VM 3: the script, an empty replay.sh, a fake hack/vm.sh, fakes on the
// PATH, and the work dir with a log and a base disk. Every fake appends its argv to the file in $CALLS.
//   - uname answers $FAKE_UNAME (Darwin unless set); sudo runs the rest of its argv;
//   - podman: `run ... image <entry>` writes the replayed image and "$WANT saved_entry $GG" (the entry GRUB boots and
//     GRUB's agentbox_powercut) to the dir mounted at /w; `run ... marks` prints $MARKS, and then fails with $FAIL_MARKS;
//     $FAIL_REPLAY fails a run;
//   - df reports $DF_AVAIL KiB free, and du $DU_KB KiB for any file; go build -o <file> writes "ELF-$GOARCH" there;
//   - vm.sh boot records the disk it got and runs until poweroff (with AGENTBOX_BLKLOG set it returns at once);
//     vm.sh ssh answers true and `uname -m` ($VMARCH), and keeps the command and stdin of any other call in
//     ssh.<n>.cmd and ssh.<n>.in, answering $CHECKS to a root script, and $MORE to one that gets the log entry.
type pcFake struct{ dash, root, bin, tmp, vm, pc, calls string }

func newPCFake(t *testing.T) *pcFake {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("powercut.sh")
	if err != nil {
		t.Fatal(err)
	}
	f := &pcFake{dash: dash, root: t.TempDir(), bin: t.TempDir(), tmp: t.TempDir()}
	f.vm, f.pc, f.calls = filepath.Join(f.root, ".vm"), filepath.Join(f.tmp, "agentbox-powercut-3"), filepath.Join(f.tmp, "calls")
	for _, d := range []string{filepath.Join(f.root, "hack", "powercut"), f.vm, f.pc} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for p, s := range map[string]string{filepath.Join(f.root, "hack", "powercut.sh"): string(src),
		filepath.Join(f.root, "hack", "powercut", "replay.sh"): "", filepath.Join(f.pc, "log.bin"): "", filepath.Join(f.pc, "base.qcow2"): ""} {
		if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fakes := map[string]string{
		filepath.Join(f.bin, "uname"): `echo "${FAKE_UNAME:-Darwin}"`,
		filepath.Join(f.bin, "sudo"):  `echo "sudo $*" >> "$CALLS"; exec "$@"`,
		filepath.Join(f.bin, "df"): `echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'
echo "/dev/fake 999999999 1 $DF_AVAIL 1% /"`,
		filepath.Join(f.bin, "du"): `for f; do :; done; [ ! -e "$f" ] || echo "$DU_KB $f"`,
		filepath.Join(f.bin, "go"): `echo "go $* GOOS=$GOOS GOARCH=$GOARCH CGO_ENABLED=$CGO_ENABLED" >> "$CALLS"
while [ $# -gt 1 ]; do [ "$1" != -o ] || printf 'ELF-%s' "$GOARCH" > "$2"; shift; done`,
		filepath.Join(f.bin, "podman"): `echo "podman $*" >> "$CALLS"
case " $* " in *" run "*) ;; *) exit 0 ;; esac
[ -z "$FAIL_REPLAY" ] || exit 1
for a; do case $a in *:/w) w=${a%:/w} ;; esac; done
case " $* " in
*" image "*) echo image > "$w/image.qcow2"; echo "$WANT saved_entry $GG" > "$w/image.expect" ;;
*" marks "*) printf '%b\n' "$MARKS"; [ -z "$FAIL_MARKS" ] || exit 1 ;;
esac`,
		filepath.Join(f.root, "hack", "vm.sh"): `VM=$(cd "$(dirname "$0")/../.vm" && pwd)
echo "vm.sh $*" >> "$CALLS"
case $1 in
boot) [ -z "$AGENTBOX_BLKLOG" ] || exit 0
  readlink "$VM/disk.qcow2" >> "$VM/booted"; until [ -e "$VM/off" ]; do sleep 0.1; done; rm "$VM/off" ;;
ssh) shift; case $* in
  true) ;;
  "uname -m") echo "$VMARCH" ;;
  *) n=$(ls "$VM" | grep -c '^ssh\..*\.in$'); printf '%s\n' "$*" > "$VM/ssh.$n.cmd"; cat > "$VM/ssh.$n.in"
    case $* in *" sh -s") if grep -q poweroff "$VM/ssh.$n.in"; then touch "$VM/off"
      elif grep -q '^entry=' "$VM/ssh.$n.in"; then printf '%b\n' "$MORE"; else printf '%b\n' "$CHECKS"; fi ;; esac ;;
  esac ;;
esac`,
	}
	for p, s := range fakes {
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+s+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// run runs powercut.sh with the fakes and the given env on top of passing defaults; calls starts empty.
func (f *pcFake) run(env []string, args ...string) (string, error) {
	os.Remove(f.calls)
	c := exec.Command(f.dash, append([]string{filepath.Join(f.root, "hack", "powercut.sh")}, args...)...)
	c.Env = append(os.Environ(), "PATH="+f.bin+":"+os.Getenv("PATH"), "TMPDIR="+f.tmp, "AGENTBOX_VM_ID=3", "CALLS="+f.calls,
		"PODMAN=", "FAKE_UNAME=", "FAIL_REPLAY=", "FAIL_MARKS=", "WANT=agentbox-gen-1-7.0.0-43-generic", "GG=5", "CHECKS=PASS boots\\nfails=0",
		"MARKS=", "DF_AVAIL="+fmt.Sprint(100<<20), "DU_KB="+fmt.Sprint(6<<20), "VMARCH=x86_64", "AGENTBOX_POWERCUT_CHECKS=", "MORE=")
	c.Env = append(c.Env, env...)
	out, err := c.CombinedOutput()
	return string(out), err
}

func (f *pcFake) read(p string) string { b, _ := os.ReadFile(p); return string(b) }

// sshIn: the stdin of the vm.sh ssh calls whose command contains cmd, in order
func (f *pcFake) sshIn(cmd string) []string {
	var in []string
	for n := 0; ; n++ {
		c, err := os.ReadFile(filepath.Join(f.vm, fmt.Sprintf("ssh.%d.cmd", n)))
		if err != nil {
			return in
		}
		if strings.Contains(string(c), cmd) {
			in = append(in, f.read(filepath.Join(f.vm, fmt.Sprintf("ssh.%d.in", n))))
		}
	}
}

// head: the first two lines of the first script, which carry the values the host passes
func head(s []string) string {
	if len(s) == 0 {
		return ""
	}
	l := strings.SplitN(s[0], "\n", 3)
	return strings.Join(l[:min(2, len(l))], "\n")
}

func (f *pcFake) clearSSH() {
	ms, _ := filepath.Glob(filepath.Join(f.vm, "ssh.*"))
	for _, m := range ms {
		os.Remove(m)
	}
}

// TestPowercutBoot runs powercut.sh boot under dash with fake podman and vm.sh. The disk the logged run left is set
// aside while each replayed image boots, and it is back in place whether the checks pass, fail or the replay fails.
// The VM's checks get GRUB's agentbox_powercut from the replayed disk as a number, or "-" (#216 R136).
func TestPowercutBoot(t *testing.T) {
	f := newPCFake(t)
	run := func(env ...string) (string, error) {
		os.WriteFile(filepath.Join(f.vm, "disk.qcow2"), []byte("run disk"), 0o644)
		os.Remove(filepath.Join(f.vm, "booted"))
		f.clearSSH()
		out, err := f.run(env, "boot", "7", "9")
		if b := f.read(filepath.Join(f.vm, "disk.qcow2")); b != "run disk" {
			t.Errorf("the run's disk is not back in place: %q", b)
		}
		if fi, err := os.Lstat(filepath.Join(f.vm, "disk.qcow2")); err != nil || fi.Mode()&os.ModeSymlink != 0 {
			t.Errorf("disk.qcow2 after boot: %v %v", fi, err)
		}
		for _, p := range []string{filepath.Join(f.vm, "disk.qcow2.powercut"), filepath.Join(f.pc, "image.qcow2")} {
			if _, err := os.Stat(p); err == nil {
				t.Errorf("%s left behind", p)
			}
		}
		return out, err
	}

	out, err := run()
	booted := f.read(filepath.Join(f.vm, "booted"))
	if err != nil || !strings.Contains(out, "boot: 2 entries, 0 failed") ||
		booted != strings.Repeat(filepath.Join(f.pc, "image.qcow2")+"\n", 2) {
		t.Errorf("passing boot: %v, booted %q\n%s", err, booted, out)
	}
	if s := f.sshIn(" sh -s"); len(s) == 0 || !strings.HasPrefix(s[0], "x\nwant=agentbox-gen-1-7.0.0-43-generic from=saved_entry gg=5\n") {
		t.Errorf("the VM's checks do not get GRUB's agentbox_powercut: %q", head(s))
	}
	for _, gg := range []string{"$(reboot)", "", "5x"} {
		if _, err := run("GG=" + gg); err != nil {
			t.Errorf("GG=%q: %v", gg, err)
		}
		if s := f.sshIn(" sh -s"); len(s) == 0 || !strings.HasPrefix(s[0], "x\nwant=agentbox-gen-1-7.0.0-43-generic from=saved_entry gg=-\n") {
			t.Errorf("GRUB's agentbox_powercut %q reaches the VM as other than -: %q", gg, head(s))
		}
	}
	if out, err := run("CHECKS=FAIL boots\\nfails=1"); err == nil || !strings.Contains(out, "boot: 2 entries, 2 failed") {
		t.Errorf("failing checks accepted: %v\n%s", err, out)
	}
	if out, err := run("CHECKS=ssh: connect refused"); err == nil || !strings.Contains(out, "entry 7: FAIL no SSH") {
		t.Errorf("a VM with no SSH accepted: %v\n%s", err, out)
	}
	// the caller's checks: a FAIL line of theirs counts, and so does an end that they don't reach
	mine := filepath.Join(f.tmp, "mine.sh")
	os.WriteFile(mine, []byte("echo PASS mine"), 0o644)
	for _, c := range []struct{ more, want string }{
		{"PASS mine\\nchecks=done", "boot: 2 entries, 0 failed"},
		{"FAIL mine\\nchecks=done", "boot: 2 entries, 2 failed"},
		{"PASS mine", "entry 9: FAIL the caller's checks stopped before their end\nboot: 2 entries, 2 failed"},
	} {
		out, err := run("AGENTBOX_POWERCUT_CHECKS="+mine, "MORE="+c.more)
		if (err == nil) != strings.Contains(c.want, " 0 failed") || !strings.Contains(out, c.want) || !strings.Contains(out, "entry 7: "+c.more[:9]+"\n") {
			t.Errorf("the caller's checks answer %q: %v, want %q\n%s", c.more, err, c.want, out)
		}
		var got []string
		for _, s := range f.sshIn(" sh -s") {
			if strings.HasPrefix(s, "x\nentry=") {
				got = append(got, s)
			}
		}
		if len(got) != 2 || got[0] != "x\nentry=7\necho PASS mine\necho checks=done\n" || !strings.HasPrefix(got[1], "x\nentry=9\n") {
			t.Errorf("the caller's checks as they reach the VM: %q", got)
		}
	}
	if out, err := run("AGENTBOX_POWERCUT_CHECKS="+mine, "CHECKS=ssh: connect refused", "MORE=PASS mine\\nchecks=done"); err == nil || strings.Contains(out, "mine") {
		t.Errorf("the caller's checks ran on a box that didn't boot: %v\n%s", err, out)
	}
	for _, p := range []string{mine + ".gone", f.tmp} { // the second is a directory
		if out, err := run("AGENTBOX_POWERCUT_CHECKS="+p, "MORE=checks=done"); err == nil || !strings.Contains(out, "can't read "+p) || f.read(filepath.Join(f.vm, "booted")) != "" {
			t.Errorf("boot with %s for a file of checks: %v\n%s", p, err, out)
		}
	}
	// one that can't be read to its end goes to the VM without the line that says it is whole
	cat := filepath.Join(f.bin, "cat")
	os.WriteFile(cat, []byte("#!/bin/sh\n[ \"$1\" != '"+mine+"' ] || exit 1\nexec /bin/cat \"$@\"\n"), 0o755)
	run("AGENTBOX_POWERCUT_CHECKS=" + mine)
	os.Remove(cat)
	if s := strings.Join(f.sshIn(" sh -s"), ""); !strings.Contains(s, "x\nentry=7\n") || strings.Contains(s, "checks=done") {
		t.Errorf("a file of checks that can't be read, as it reaches the VM: %q", s)
	}
	// a search for the FAIL lines that doesn't get to its end isn't one that finds none: the same answer passes above
	real, _ := exec.LookPath("grep")
	grep := filepath.Join(f.bin, "grep")
	os.WriteFile(grep, []byte("#!/bin/sh\ncase \"$*\" in *FAIL*/boot.txt) echo fails=0; exit 2 ;; esac\nexec "+real+" \"$@\"\n"), 0o755)
	if out, err := run("AGENTBOX_POWERCUT_CHECKS="+mine, "MORE=PASS mine\\nchecks=done"); err == nil {
		t.Errorf("a pass, though nobody could search for the FAIL lines:\n%s", out)
	}
	os.Remove(grep)
	if out, err := run("WANT=agentbox-gen-1-$(reboot)"); err == nil || !strings.Contains(out, "names no valid entry") {
		t.Errorf("an entry name with shell syntax accepted: %v\n%s", err, out)
	}
	if out, err := run("FAIL_REPLAY=1"); err == nil {
		t.Errorf("a failed replay accepted:\n%s", out)
	}
	// a disk that a killed run set aside is never overwritten
	os.WriteFile(filepath.Join(f.vm, "disk.qcow2.powercut"), []byte("set aside"), 0o644)
	if out, err := f.run(nil, "boot", "7"); err == nil || !strings.Contains(out, "move it back") {
		t.Errorf("boot ran over a set-aside disk: %v\n%s", err, out)
	}
	if b := f.read(filepath.Join(f.vm, "disk.qcow2.powercut")); b != "set aside" {
		t.Errorf("set-aside disk changed: %q", b)
	}
	// each bad argument is refused by its own check: without it the script still fails later, so only the reason
	// tells. The set-aside disk goes, or boot would stop at aside whatever the entry.
	os.Remove(filepath.Join(f.vm, "disk.qcow2.powercut"))
	for args, why := range map[string]string{"boot 7x": "not a number: 7x", "check 0 10 0": "every must be 1 or more",
		"grub 0 1x": "not a number: 1x", "window 0 1x": "not a number: 1x", "window 0 10 0": "n must be 1 or more"} {
		if out, err := f.run(nil, strings.Fields(args)...); err == nil || !strings.Contains(out, why) {
			t.Errorf("powercut.sh %s: %v, want %q:\n%s", args, err, why, out)
		}
	}
}

// TestPowercutPodman: replays run as root in the agentbox-powercut container, through the podman machine's root
// connection on a Mac, under sudo podman on Linux, or with $PODMAN (#127). On Linux the container's root owns what it
// writes to the work dir, and QEMU opens the replayed image read-write as the caller: after each replay the work dir
// goes back to the caller.
func TestPowercutPodman(t *testing.T) {
	f := newPCFake(t)
	chown := fmt.Sprintf("sudo chown -R %d:%d %s\n", os.Getuid(), os.Getgid(), f.pc)
	for _, c := range []struct{ name, os, podman, want, not string }{
		{"Mac", "Darwin", "", "\npodman --connection podman-machine-default-root run ", "sudo"},
		{"Linux", "Linux", "", "\nsudo podman run ", "podman --connection"},
		{"PODMAN on Linux", "Linux", "podman --connection other", "\npodman --connection other run ", "sudo podman"},
	} {
		if out, err := f.run([]string{"FAKE_UNAME=" + c.os, "PODMAN=" + c.podman, "MARKS=entries 3"}, "marks"); err != nil {
			t.Fatalf("%s: powercut.sh marks: %v\n%s", c.name, err, out)
		}
		calls := "\n" + f.read(f.calls)
		run, back := strings.Index(calls, c.want), strings.Index(calls, chown)
		if run < 0 || strings.Contains(calls, c.not) {
			t.Errorf("%s: want %q and no %q:%s", c.name, c.want, c.not, calls)
		}
		if (back > run) != (c.os == "Linux") {
			t.Errorf("%s: the work dir goes back to the caller after the replay: %v, want %v:%s", c.name, back > run, c.os == "Linux", calls)
		}
	}
}

// TestPowercutLogSpace: log refuses to start, before it touches the log or the disk, when the work dir's file system
// has less than 25 GiB free (#127): the run copies the disk as its base, the log grows with every write, and each
// replay writes a whole disk, twice. A disk with a task image on it needs more (#970).
func TestPowercutLogSpace(t *testing.T) {
	f := newPCFake(t)
	os.WriteFile(filepath.Join(f.pc, "log.bin"), []byte("old log"), 0o644)
	out, err := f.run([]string{"DF_AVAIL=" + fmt.Sprint(25<<20-1)}, "log", "boot")
	if err == nil || !strings.Contains(out, "has 24 GiB free") || f.read(filepath.Join(f.pc, "log.bin")) != "old log" ||
		strings.Contains(f.read(f.calls), "vm.sh") {
		t.Errorf("log with 24 GiB free: %v, log.bin %q:\n%s\n%s", err, f.read(filepath.Join(f.pc, "log.bin")), out, f.read(f.calls))
	}
	if out, err := f.run([]string{"DF_AVAIL=" + fmt.Sprint(25<<20)}, "log", "boot"); err != nil ||
		!strings.Contains(f.read(f.calls), "vm.sh boot\n") || f.read(filepath.Join(f.pc, "log.bin")) != "" {
		t.Errorf("log with 25 GiB free: %v:\n%s\n%s", err, out, f.read(f.calls))
	}
	os.WriteFile(filepath.Join(f.vm, "disk.qcow2"), []byte("disk"), 0o644)
	for _, c := range []struct {
		disk, free int // KiB
		want       string
	}{
		{6 << 20, 25<<20 - 1, "has 24 GiB free; a logged run and its replays need 25\n"},
		{6 << 20, 25 << 20, ""},
		{20 << 20, 65<<20 - 1, "has 64 GiB free; a logged run and its replays need 65\n"},
		{20 << 20, 65 << 20, ""},
	} {
		out, err := f.run([]string{"DU_KB=" + fmt.Sprint(c.disk), "DF_AVAIL=" + fmt.Sprint(c.free)}, "room")
		if (err == nil) != (c.want == "") || !strings.HasSuffix(out, c.want) {
			t.Errorf("room with a disk of %d KiB and %d KiB free: %v: %q, want %q", c.disk, c.free, err, out, c.want)
		}
	}
}

// TestPowercutWrites: writes replaces grubenv with the box's own code (#216 R136). It builds hack/powercut/grubenv for
// the VM's architecture, copies it into the VM's /run, and each round of the root script runs it where a copy of the
// replace used to run.
func TestPowercutWrites(t *testing.T) {
	f := newPCFake(t)
	for arch, goarch := range map[string]string{"x86_64": "amd64", "aarch64": "arm64"} {
		f.clearSSH()
		if out, err := f.run([]string{"VMARCH=" + arch}, "writes", "3"); err != nil {
			t.Fatalf("%s: writes: %v\n%s", arch, err, out)
		}
		if b := "go build -o " + filepath.Join(f.pc, "grubenv") + " ./hack/powercut/grubenv GOOS=linux GOARCH=" + goarch + " CGO_ENABLED=0\n"; !strings.Contains(f.read(f.calls), b) {
			t.Errorf("%s: no %q:\n%s", arch, b, f.read(f.calls))
		}
		if up := f.sshIn("/run/agentbox-grubenv"); len(up) != 1 || up[0] != "x\nELF-"+goarch {
			t.Errorf("%s: the helper copied to the VM: %q", arch, up)
		}
		s := f.sshIn(" sh -s")
		if len(s) != 1 || !strings.HasPrefix(s[0], "x\nR=3\n") || !strings.Contains(s[0], "\n  /run/agentbox-grubenv agentbox_powercut $i") ||
			strings.Contains(s[0], "grub-editenv") {
			t.Errorf("%s: the root script does not set agentbox_powercut through the helper: %q", arch, head(s))
		}
	}
	if out, err := f.run([]string{"VMARCH=riscv64"}, "writes"); err == nil || !strings.Contains(out, "no Go build for the VM's riscv64") {
		t.Errorf("writes on riscv64: %v\n%s", err, out)
	}
}

// TestPowercutWindow: at prints where the next log entry goes, in 512-byte log sectors, and window picks n flushes
// spread over the entries logged between two such points (#216 R137: apply-gate.sh boots the disk at flushes during
// a failed trial's Settle and during task starts that snapshot and prune).
func TestPowercutWindow(t *testing.T) {
	f := newPCFake(t)
	os.WriteFile(filepath.Join(f.pc, "log.bin"), make([]byte, 21*512), 0o644)
	if out, err := f.run(nil, "at"); err != nil || out != "21\n" {
		t.Errorf("at on a log of 21 sectors: %v %q", err, out)
	}
	marks := "MARKS=entries 12\\nflush 2 5\\nfua 3 7\\nflush 4 9\\nflush 6 14\\nflush 8 20\\nflush 10 21"
	for _, c := range []struct {
		args, want string
		ok         bool
	}{
		{"window 6 21 2", "6 8\n", true},
		{"window 6 21", "4 6 8\n", true}, // 4 by default, each flush once
		{"window 0 100 1", "10\n", true},
		{"window 5 6 4", "2\n", true},
		{"window 22 30", "no flush in log sectors 22..30", false},
	} {
		out, err := f.run([]string{marks}, strings.Fields(c.args)...)
		if (err == nil) != c.ok || c.ok && out != c.want || !c.ok && !strings.Contains(out, c.want) {
			t.Errorf("powercut.sh %s: %v %q, want %q (ok %v)", c.args, err, out, c.want, c.ok)
		}
	}
	if out, err := f.run([]string{marks, "FAIL_MARKS=1"}, "window", "6", "21"); err == nil || !strings.Contains(out, "could not be read") {
		t.Errorf("window on a log that ends in an entry it can't read: %v %q", err, out)
	}
}

// TestPowercutCheck runs powercut.sh check in the agentbox-powercut container, on a log of one write and two flushes
// over a disk with one fresh btrfs partition. A range with fewer flushes than <every> still checks its first one; a
// range with no flush checks nothing and fails. marks names each flush's log sector, where window finds it. The
// container runs as powercut.sh runs it: through the podman machine on a Mac, under sudo on Linux. The unprivileged
// CI run skips; ci.yml builds the image and runs this as root, where a skip fails the step (#127).
func TestPowercutCheck(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	podman := []string{"podman", "--connection", "podman-machine-default-root"}
	if runtime.GOOS == "linux" {
		podman = []string{"sudo", "-n", "podman"} // -n: never a password prompt in a test
	}
	if exec.Command(podman[0], append(podman[1:], "image", "exists", "agentbox-powercut")...).Run() != nil {
		t.Skipf("no agentbox-powercut image for %s (powercut.sh builds it)", strings.Join(podman, " "))
	}
	tmp := t.TempDir() // under $TMPDIR, which the podman machine mounts
	pc := filepath.Join(tmp, "agentbox-powercut-9")
	os.MkdirAll(pc, 0o755)
	// dm-log-writes as QEMU's blklogwrites writes it: a superblock, then each entry in its own 512-byte sector, a
	// write's data after it. The write lands past the partition.
	sector := func(v ...uint64) []byte {
		b := make([]byte, 512)
		for i, x := range v {
			binary.LittleEndian.PutUint64(b[8*i:], x)
		}
		return b
	}
	log := sector(0x6a736677736872, 1, 3, 512) // magic, version, entries, sector size (a u32, then zeros)
	log = append(append(log, sector(500000, 8, 0, 0)...), bytes.Repeat([]byte{0xab}, 8*512)...)
	log = append(append(log, sector(0, 0, 1, 0)...), sector(0, 0, 1, 0)...) // two flushes, at log sectors 10 and 11
	os.WriteFile(filepath.Join(pc, "log.bin"), log, 0o644)
	mk := exec.Command(podman[0], append(podman[1:], "run", "--rm", "--privileged", "-v", "/dev:/dev", "-v", pc+":/w", "agentbox-powercut", "sh", "-ec", `
truncate -s 300M /var/tmp/b.raw
echo 'start=2048, size=409600, type=L' | sfdisk -q -X gpt /var/tmp/b.raw
l=$(losetup -f --show -o 1048576 --sizelimit 209715200 /var/tmp/b.raw)
mkfs.btrfs -q "$l" || { losetup -d "$l"; exit 1; }
losetup -d "$l"
qemu-img convert -O qcow2 /var/tmp/b.raw /w/base.qcow2`)...)
	if out, err := mk.CombinedOutput(); err != nil {
		t.Fatalf("base disk: %v\n%s", err, out)
	}
	for _, tc := range []struct {
		args, want string
		ok         bool
	}{
		{"check 0 2 50", "entries 0..2: 2 flushes, 1 checked (every 50), 0 failed", true},
		{"check 0 2 1", "entries 0..2: 2 flushes, 2 checked (every 1), 0 failed", true},
		{"check 0 0 1", "no flush in the range: nothing checked", false},
		{"marks", "entries 3\nflush 1 10\nflush 2 11\n", true},
		{"window 10 11", "1\n", true},
		{"window 0 10", "no flush in log sectors 0..10", false},
	} {
		c := exec.Command(dash, append([]string{"powercut.sh"}, strings.Fields(tc.args)...)...)
		c.Env = append(os.Environ(), "TMPDIR="+tmp, "AGENTBOX_VM_ID=9", "PODMAN="+strings.Join(podman, " "))
		out, err := c.CombinedOutput()
		if (err == nil) != tc.ok || !strings.Contains(string(out), tc.want) {
			t.Errorf("powercut.sh %s: %v, want %q (ok %v):\n%s", tc.args, err, tc.want, tc.ok, out)
		}
	}
}

// TestPowercutSnapshotCheck runs powercut.sh boot's rootd.db check on a fake rootd.db and snapshot dirs (#216 R137), with
// plain dirs for subvolumes. A subvolume with no row fails it. A row with no subvolume fails it too, unless it is one that
// prune deletes: it deletes the subvolume before the row, so a cut between leaves that row (#222). What rootd puts right
// while the check waits is no failure.
func TestPowercutSnapshotCheck(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("powercut.sh")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\n(named\(\) \{\n.*?\ns='' && snaps && r=0 \|\| r=1\n)`).FindSubmatch(src)
	if m == nil || !bytes.Contains(m[1], []byte("os.stat(subs[r]).st_ino != 256")) {
		t.Fatal("no snapshot check with its subvolume test in powercut.sh")
	}
	bin := t.TempDir()
	for f, s := range map[string]string{"systemctl": "", "sleep": `[ ! -d "$GOES" ] || rmdir "$GOES"`} {
		if err := os.WriteFile(filepath.Join(bin, f), []byte("#!/bin/sh\n"+s+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		name  string
		rows  string // kind:id, oldest first; t is task-start, c that of a task with a parent, a agent, b clean-baseline, and T and B are those of the removed agent with the same name; n is a row that names another agent, i a removed agent of the name with that number; r is the reviewed snapshot that attach_baseline names; o, p, e and d are those that an approved, a waiting, a running and a denied restore name, q one that another approved op names; z: the index of the rows has a fault
		subs  string // ids, fN a file, aN in the archive of the removed agent, gN a file there, lN in one with the live agent's number, dN one that rootd deletes after the first look, x a snapshots dir that can't be listed
		fails bool
	}{
		{"rows and subvolumes agree", "t:1 t:2 t:3 b:9", "1 2 3 9", false},
		{"rows prune was deleting", "t:1 t:2 t:3 t:4 t:5 t:6 t:7", "3 4 5 6 7", false},
		{"the 5th newest row with no subvolume", "t:1 t:2 t:3 t:4 t:5 t:6 t:7", "4 5 6 7", true},
		{"those of tasks with a parent count apart", "t:1 t:2 t:3 c:4 c:5 c:6", "2 3 4 5 6", true},
		{"so do those of another workspace", "t:1 t:2 t:3 t:4 t:5 T:6", "2 3 4 5 a6", true},
		{"so do an agent's own", "t:1 a:2 a:3 a:4 a:5 a:6", "2 3 4 5 6", true},
		{"one of a task with a parent that prune was deleting", "c:1 c:2 c:3 c:4 c:5 c:6 t:7", "2 3 4 5 6 7", false},
		{"an agent's own that prune was deleting", "a:1 a:2 a:3 a:4 a:5 a:6 a:7 a:8 a:9 a:10 a:11", "2 3 4 5 6 7 8 9 10 11", false},
		{"the 10th newest of an agent's own with no subvolume", "a:1 a:2 a:3 a:4 a:5 a:6 a:7 a:8 a:9 a:10", "2 3 4 5 6 7 8 9 10", true},
		{"one that an open restore names, which prune spares", "t:1 t:2 t:3 t:4 t:5 t:6 o:1", "2 3 4 5 6", true},
		{"one that a restore names which waits for its approval", "t:1 t:2 t:3 t:4 t:5 t:6 p:1", "2 3 4 5 6", true},
		{"one that a restore names which runs", "t:1 t:2 t:3 t:4 t:5 t:6 e:1", "2 3 4 5 6", true},
		{"one that a restore names which is over", "t:1 t:2 t:3 t:4 t:5 t:6 d:1", "2 3 4 5 6", false},
		{"one that another open op names", "t:1 t:2 t:3 t:4 t:5 t:6 q:1", "2 3 4 5 6", false},
		{"one past the 5 while a restore of another is open", "t:1 t:2 t:3 t:4 t:5 t:6 o:2", "2 3 4 5 6", false},
		{"a clean-baseline row with no subvolume", "b:1 t:2", "2", true},
		{"a subvolume with no row", "t:1", "1 8", true},
		{"a snapshot that is no subvolume", "t:1", "f1", true},
		{"a removed agent's", "B:1 T:2 t:3", "a1 a2 3", false},
		{"one of a removed agent that is only among the live one's", "T:1 t:2", "1 2", true},
		{"a live agent's that is only in the archive", "t:1 T:2", "a1 a2", true},
		{"a live agent's that is only in an archive with its number", "t:1", "l1", true},
		{"one that is a file, with a good one in such an archive", "t:1", "l1 f1", true},
		{"a row that names another agent", "n:1", "1", true},
		{"a removed agent of the name with a higher number", "t:1 i:3", "1", false},
		{"snapshots that can't be listed", "t:1", "1 x", true},
		{"a subvolume with no row in an archive", "t:1", "1 a8", true},
		{"the reviewed one of an attach, which has no row", "t:1 r:5", "1 5", false},
		{"the reviewed one is a clear's", "t:1 b:2 r:2", "1 2", false},
		{"no reviewed one yet", "t:1 r:", "1", false},
		{"a reviewed one that is gone", "t:1 r:5", "1", true},
		{"a reviewed one that is gone, and past what prune keeps", "t:1 t:2 t:3 t:4 t:5 t:6 r:1", "2 3 4 5 6", true},
		{"one of another attach beside it", "t:1 r:5", "1 5 6", true},
		{"the one before it, which rootd is about to delete", "t:1 r:5", "1 5 d6", false},
		{"a reviewed one that only an older agent of the name has, in its archive", "T:5 r:5", "a5", true},
		{"one that both have", "T:5 r:5", "a5 5", false},
		{"one that both have, where the live one is no subvolume", "T:5 r:5", "a5 f5", true},
		{"one that both have, where the archived one is no subvolume", "T:5 r:5", "g5 5", true},
		{"a database with a fault", "t:1 z:1", "1", true},
	} {
		dir := t.TempDir()
		code := strings.NewReplacer("/var/lib/agentbox/", dir+"/", "os.stat(subs[r]).st_ino != 256", "not os.path.isdir(subs[r])").Replace(string(m[1]))
		snaps, archived, goes := filepath.Join(dir, "data/agents/pc/snapshots"), filepath.Join(dir, "data/archive/agent-1/agent/snapshots"), ""
		says := "integrity_check ok; "
		if strings.Contains(c.rows, "z:") {
			says = "integrity_check *** in database main ***"
		}
		os.MkdirAll(snaps, 0o755)
		os.MkdirAll(archived, 0o755)
		for _, id := range strings.Fields(c.subs) {
			if a, ok := strings.CutPrefix(id, "a"); ok {
				os.Mkdir(filepath.Join(archived, "snap_"+a), 0o755)
				continue
			}
			if f, ok := strings.CutPrefix(id, "f"); ok { // a file, not a subvolume
				os.WriteFile(filepath.Join(snaps, "snap_"+f), nil, 0o644)
				continue
			}
			if g, ok := strings.CutPrefix(id, "g"); ok {
				os.WriteFile(filepath.Join(archived, "snap_"+g), nil, 0o644)
				continue
			}
			if l, ok := strings.CutPrefix(id, "l"); ok {
				os.MkdirAll(filepath.Join(dir, "data/archive/agent-2/agent/snapshots/snap_"+l), 0o755)
				continue
			}
			if id == "x" { // root could list a dir with no permissions
				os.Mkdir(filepath.Join(dir, "data/agents/other"), 0o755)
				os.WriteFile(filepath.Join(dir, "data/agents/other/snapshots"), nil, 0o644)
				says = "Traceback "
				continue
			}
			id, later := strings.CutPrefix(id, "d")
			os.Mkdir(filepath.Join(snaps, "snap_"+id), 0o755)
			if later {
				goes = filepath.Join(snaps, "snap_"+id)
			}
		}
		mk := `import sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("CREATE TABLE workspace_snapshots(id TEXT PRIMARY KEY, workspace TEXT, agent TEXT, task TEXT, kind TEXT, tree_digest TEXT, created_at INTEGER)")
db.execute("CREATE TABLE ids(kind TEXT, n INTEGER, name TEXT, state TEXT)")
db.executemany("INSERT INTO ids VALUES(?, ?, ?, ?)", [("app", 1, "web", "active"), ("agent", 1, "pc", "retired"), ("agent", 2, "pc", "active")])
db.execute("CREATE TABLE attach_baseline(agent TEXT PRIMARY KEY, snapshot TEXT NOT NULL DEFAULT '')")
db.execute("CREATE TABLE task_registry(task TEXT PRIMARY KEY, parent TEXT)")
db.executemany("INSERT INTO task_registry VALUES(?, ?)", [("t", None), ("c", "t")])
db.execute("CREATE TABLE pending(state TEXT, op TEXT)")
ops = {"o": ("approved", "workspace.restore"), "p": ("pending", "workspace.restore"), "e": ("executing", "workspace.restore"), "d": ("denied", "workspace.restore"), "q": ("approved", "memory.forget")}
fault = 0
for r in sys.argv[2:]:
    k, i = r.split(":")
    if k == "r":
        db.execute("INSERT INTO attach_baseline VALUES('pc', ?)", (i and "snap_" + i,))
    elif k in ops:
        db.execute("INSERT INTO pending VALUES(?, ?)", (ops[k][0], '{"name":"%s","args":{"id":"snap_%s"}}' % (ops[k][1], i)))
    elif k == "z":
        fault, = db.execute("SELECT rootpage FROM sqlite_master WHERE type='index' AND tbl_name='workspace_snapshots'").fetchone()
    elif k == "i":
        db.execute("INSERT INTO ids VALUES('agent', ?, 'pc', 'retired')", (i,))
    else:
        n, a, k = 1 if k.isupper() else 2, "other" if k == "n" else "pc", k.lower()
        db.execute("INSERT INTO workspace_snapshots VALUES(?, ?, ?, ?, ?, '', 0)", ("snap_" + i, "workspace:pc#%d" % n, a, k, {"a": "agent", "b": "clean-baseline"}.get(k, "task-start")))
db.commit()
if fault:  # the index's page says that it has no entry
    size, = db.execute("PRAGMA page_size").fetchone()
    db.close()
    with open(sys.argv[1], "r+b") as f:
        f.seek((fault - 1) * size + 3)
        f.write(bytes(2))`
		if out, err := exec.Command(py, append([]string{"-c", mk, filepath.Join(dir, "rootd.db")}, strings.Fields(c.rows)...)...).CombinedOutput(); err != nil {
			t.Fatalf("%s: fake rootd.db: %v\n%s", c.name, err, out)
		}
		check := exec.Command(dash, "-c", code+`echo "$s"; exit $r`)
		check.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "GOES="+goes)
		out, err := check.CombinedOutput()
		if (err != nil) != c.fails || !strings.HasPrefix(string(out), says) {
			t.Errorf("%s: %v, want fails=%v:\n%s", c.name, err, c.fails, out)
		}
	}
}
