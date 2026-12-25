package gens

import (
	"bytes"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	biosStart = 2048 // where the test disk's BIOS boot partition starts, in sectors, and the size of its halves
	biosHalf  = 1024
)

// biosBox is a box on BIOS firmware that has booted gen-3's trial, with version 1's GRUB on its boot disk as the installer
// left it, in the partition's first half, and version 2's in gen-3. The disk is a file, /dev/sda in the tools' answers.
func biosBox(t *testing.T) (*box, *[]string) {
	b := newBox(t)
	disk := make([]byte, (biosStart+2*biosHalf)*sectorSize)
	for i := range disk[:sectorSize] {
		disk[i] = 0xd1 // the disk's own bytes
	}
	binary.LittleEndian.PutUint64(disk[0x5c:], biosStart)
	copy(disk[biosStart*sectorSize:], "core 1")
	b.write(filepath.Join(b.dir, "sda"), string(disk))
	for _, l := range []string{"ata-QEMU_QM1", "wwn-0x5"} {
		if err := os.Symlink(filepath.Join(b.dir, "sda"), filepath.Join(b.dir, l)); err != nil {
			t.Fatal(err)
		}
	}
	b.write(bootDiskFile, filepath.Join(b.dir, "ata-QEMU_QM1")+" QM 1\n")
	b.grubPC("2")
	b.write(filepath.Join(GrubDir, "i386-pc/normal.mod"), "1")
	b.tool("lsblk", `case "$2" in
SERIAL) echo "QM 1" ;;
*) echo "  2097152"; echo "21686148-6449-6e6f-744e-656564454649 2048 1048576"; echo "0fc63daf-8483-4772-8e79-3d69d8477de4 4096 9999" ;;
esac`)
	b.debconf(b.dir + "/wwn-0x5") // another link to the same disk
	b.tool("findmnt", `case "$*" in *UUID*) printf 'u-1\nu-1\n' ;; *) echo /dev/x ;; esac`)
	b.tool("grub-mkimage", `[ "$1 $2 $3 $5 $6 $7 $9" = "-O i386-pc -d -p /grub -c -o" ] || exit 1
c=$8 o=${10} v=$(cat "$4/normal.mod"); shift 10
{ head -c 1000 /dev/zero | tr '\0' x; echo "core $v: $*"; cat "$c"; } > "$o"`)
	trial := trial3
	trial.BootMarks = BootMarks{BootChain: true, Signed: true}
	if _, err := Arm(trial, "pnd_1", "h1", false, b.top); err != nil {
		t.Fatal(err)
	}
	b.boot("gen-3", "boot-2")
	b.linux("gen-3")
	b.calls()
	return b, b.records()
}

func (b *box) tool(name, script string) {
	p := filepath.Join(b.dir, "bin", name)
	b.write(p, "#!/bin/sh\n"+script+"\n")
	os.Chmod(p, 0o755)
}

// debconf has grub-pc install to devs.
func (b *box) debconf(devs string) {
	b.tool("debconf-show", "[ $1 = grub-pc ] && echo '  grub-pc/timeout: 0' && echo '* grub-pc/install_devices: "+devs+"'")
}

// grubPC gives the running generation version v of grub-pc-bin.
func (b *box) grubPC(v string) {
	lib := filepath.Join(grubLib, "i386-pc")
	b.write(dpkgStatus, "Package: grub-pc-bin\nVersion: "+v+"\n")
	b.write(filepath.Join(lib, "boot.img"), strings.Repeat(v, sectorSize))
	b.write(filepath.Join(lib, "command.lst"), "linux: linux\n*echo: echo\n")
	for _, m := range []string{"normal", "linux", "echo", "part_gpt", "ext2", "biosdisk", "search_fs_uuid", "gzio"} {
		b.write(filepath.Join(lib, m+".mod"), v)
	}
}

// bootsCore says which core.img the test disk's boot sector starts, and in which half.
func (b *box) bootsCore() (core string, half int) {
	b.t.Helper()
	d, err := os.ReadFile(filepath.Join(b.dir, "sda"))
	if err != nil {
		b.t.Fatal(err)
	}
	if !bytes.Equal(d[0x3:0x5a], bytes.Repeat([]byte{0xd1}, 0x57)) || !bytes.Equal(d[0x1b8:0x1fe], bytes.Repeat([]byte{0xd1}, 0x46)) {
		b.t.Error("the boot sector lost the disk's own bytes")
	}
	at := int(binary.LittleEndian.Uint64(d[0x5c:]))
	c := d[at*sectorSize:]
	if bytes.HasPrefix(c, []byte("core 1")) {
		return "core 1", (at - biosStart) / biosHalf
	}
	if d[0x64] != 0xff || d[0x66] != 0x90 || d[0x67] != 0x90 || binary.LittleEndian.Uint64(c[sectorSize-12:]) != uint64(at)+1 {
		b.t.Errorf("the boot sector or the core does not start the core at %d", at)
	}
	_, s, _ := strings.Cut(string(c[:2*sectorSize+sectorSize]), "xcore")
	s, _, _ = strings.Cut("core"+s, "\x00")
	return strings.TrimSpace(s), (at - biosStart) / biosHalf
}

var (
	core2 = "core 2: biosdisk ext2 linux normal part_gpt search_fs_uuid\nsearch.fs_uuid u-1 root\nset prefix=($root)'/grub'"
	core3 = "core 3" + core2[6:]
)

// TestBIOSLoader: on a BIOS box a signed commit writes core.img, with the modules that grub.cfg loads, to the half of the
// BIOS boot partition that is not in use, then the boot sector, then GRUB's modules (#742).
func TestBIOSLoader(t *testing.T) {
	b, alerts := biosBox(t)
	if err := Commit("gen-3", b.top); err != nil {
		t.Fatal(err)
	}
	check := func(want string, half int, modules string) {
		t.Helper()
		if c, h := b.bootsCore(); c != want || h != half {
			t.Errorf("the disk boots %q in half %d, want %q in %d", c, h, want, half)
		}
		if m, _ := os.ReadFile(filepath.Join(GrubDir, "i386-pc/normal.mod")); string(m) != modules {
			t.Errorf("/bootpart/grub/i386-pc has version %s, want %s", m, modules)
		}
		if n, _ := filepath.Glob(filepath.Join(GrubDir, "*agentbox-new")); len(n) > 0 || b.chain() != "" || len(*alerts) > 0 {
			t.Errorf("left %q; %s; alerts %q", n, b.chain(), *alerts)
		}
	}
	check(core2, 1, "2")
	disk, _ := os.ReadFile(filepath.Join(b.dir, "sda"))
	if string(disk[biosStart*sectorSize:][:6]) != "core 1" {
		t.Error("the core before it is gone")
	}
	// the same again writes nothing, and the next version goes over the first
	if b.calls(); writeBIOS() != nil {
		t.Error("the same loader again fails")
	}
	again, _ := os.ReadFile(filepath.Join(b.dir, "sda"))
	if c := b.calls(); !bytes.Equal(disk, again) || len(c) != 0 {
		t.Errorf("the same loader is written again: %q", c)
	}
	b.grubPC("3")
	if err := writeBIOS(); err != nil {
		t.Fatal(err)
	}
	check(core3, 0, "3")
}

// TestBIOSCuts: with the power cut before any write, the disk boots a whole core, and a rerun does the rest. By then the
// modules' copy that the cut left may have taken /bootpart's room.
func TestBIOSCuts(t *testing.T) {
	room := commitRoom
	defer func() { commitRoom = room }()
	for point, want := range map[string]string{"boot-disk core": "core 1", "boot-disk sector": "core 1", "boot-disk modules": core2} {
		b, _ := biosBox(t)
		commitRoom = room
		b.power(point, func() { Commit("gen-3", b.top) })
		commitRoom = 1 << 62
		if c, _ := b.bootsCore(); c != want {
			t.Errorf("a cut before %s: the disk boots %q, want %q", point, c, want)
		}
		b.boot("gen-3", "boot-3")
		if err := Commit("gen-3", b.top); err != nil {
			t.Errorf("the rerun after a cut before %s: %v", point, err)
		}
		diff, err := exec.Command("diff", "-r", filepath.Join(grubLib, "i386-pc"), filepath.Join(GrubDir, "i386-pc")).CombinedOutput()
		if c, _ := b.bootsCore(); c != core2 || err != nil {
			t.Errorf("the rerun after a cut before %s: the disk boots %q, and /bootpart/grub/i386-pc is not the packages': %v, %s", point, c, err, diff)
		}
	}
}

// TestBIOSRefuses: anything that leaves a doubt about the disk, or a write that does not read back, leaves the loader that
// boots the box, with one ALERT.
func TestBIOSRefuses(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(b *box)
		want string
	}{
		"no record of the disk":          {func(b *box) { os.Remove(bootDiskFile) }, "no such file"},
		"the disk is gone":               {func(b *box) { os.Remove(filepath.Join(b.dir, "ata-QEMU_QM1")) }, "no such file"},
		"another disk has the link":      {func(b *box) { b.write(bootDiskFile, filepath.Join(b.dir, "ata-QEMU_QM1")+" QM 2\n") }, "serial"},
		"debconf names no disk":          {func(b *box) { b.debconf("") }, "not a list of disks"},
		"debconf has no answer":          {func(b *box) { b.tool("debconf-show", "exit 0") }, "no grub-pc/install_devices"},
		"debconf names another disk":     {func(b *box) { b.write(filepath.Join(b.dir, "sdb"), ""); b.debconf(filepath.Join(b.dir, "sdb")) }, "not the boot disk"},
		"debconf names another disk too": {func(b *box) { b.debconf(b.dir + "/wwn-0x5, " + b.dir + "/sdb") }, "not the boot disk"},
		"no BIOS boot partition":         {func(b *box) { b.tool("lsblk", `[ "$2" != SERIAL ] || echo "QM 1"`) }, "no BIOS boot partition"},
		"a boot sector that is not ours": {func(b *box) { b.patch(0x5c, []byte{1, 0, 0, 0}) }, "neither half"},
		"two BIOS boot partitions": {func(b *box) {
			b.tool("lsblk", `[ "$2" = SERIAL ] && echo "QM 1" || printf '%s\n' "21686148-6449-6e6f-744e-656564454649 2048 1048576" "21686148-6449-6e6f-744e-656564454649 9000 1048576"`)
		}, "not one BIOS boot partition"},
		"a core that GRUB's boot code can't load": {func(b *box) { b.tool("grub-mkimage", `head -c 460000 /dev/zero > "${10}"`) }, "do not fit"},
		"a core that is larger than its half": {func(b *box) {
			b.tool("lsblk", `[ "$2" = SERIAL ] && echo "QM 1" || echo "21686148-6449-6e6f-744e-656564454649 2048 800000"`)
			b.tool("grub-mkimage", `head -c 420000 /dev/zero > "${10}"`)
		}, "do not fit"},
		"grub-mkimage fails":            {func(b *box) { b.tool("grub-mkimage", "echo no module >&2; exit 1") }, "no module"},
		"the core does not read back":   {func(b *box) { b.tear((biosStart + biosHalf) * sectorSize) }, "does not read back"},
		"the sector does not read back": {func(b *box) { b.tear(0) }, "does not read back"},
	} {
		t.Run(name, func(t *testing.T) {
			b, alerts := biosBox(t)
			before := func() []byte {
				d, _ := os.ReadFile(filepath.Join(b.dir, "sda"))
				return d[:(biosStart+biosHalf)*sectorSize]
			}
			tc.set(b)
			disk := before()
			if err := Commit("gen-3", b.top); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("Commit: %v, want an error with %q", err, tc.want)
			}
			m, _ := os.ReadFile(filepath.Join(GrubDir, "i386-pc/normal.mod"))
			if p, _ := ReadPending(); p != nil || !bytes.Equal(before(), disk) || string(m) != "1" || b.chain() != "failed gen-3" || !slices.Equal(*alerts, []string{"bootchain_failed"}) {
				t.Errorf("pending %+v, the disk is the same: %v, modules %s; %s; alerts %q", p, bytes.Equal(before(), disk), m, b.chain(), *alerts)
			}
		})
	}
}

// patch writes p over the test disk at off.
func (b *box) patch(off int64, p []byte) {
	b.t.Helper()
	f, err := os.OpenFile(filepath.Join(b.dir, "sda"), os.O_RDWR, 0)
	if err != nil {
		b.t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(p, off); err != nil {
		b.t.Fatal(err)
	}
}

// tear has the disk lose the first write at off.
func (b *box) tear(off int64) {
	n := 0
	dropCache = func(f *os.File) error {
		if n++; n == 1 && off != 0 || n == 2 && off == 0 {
			b.patch(off, []byte("torn"))
		}
		return nil
	}
}

// installDevicesSeeds are TestInstallDevices's cases and FuzzInstallDevices's seeds.
var installDevicesSeeds = map[string][]string{
	"* grub-pc/install_devices: /dev/disk/by-id/ata-QEMU_HARDDISK_QM00001\n":                  {"/dev/disk/by-id/ata-QEMU_HARDDISK_QM00001"},
	"  grub-pc/install_devices: /dev/sda, /dev/sdb\n  grub-pc/install_devices_empty: false\n": {"/dev/sda", "/dev/sdb"},
	"  grub-pc/install_devices_disks_changed: /dev/sdc\n* grub-pc/install_devices: /dev/sda":  {"/dev/sda"},
	"":                                     nil,
	"* grub-pc/install_devices:\n":         nil,
	"* grub-pc/install_devices: \n":        nil,
	"* grub-pc/install_devices: /dev/sda,": nil,
	"* grub-pc/install_devices: /dev/sda, sdb\n": nil,
	"* grub-pc/install_devices: ../dev/sda\n":    nil,
	"  grub-pc/install_devices_empty: true":      nil,
	"\x00* grub-pc/install_devices: /dev/sda\n":  nil,
}

// TestInstallDevices: debconf-show's answer gives the disks that grub-pc installs to, or an error.
func TestInstallDevices(t *testing.T) {
	for show, want := range installDevicesSeeds {
		if got, err := installDevices(show); !slices.Equal(got, want) || (err == nil) != (want != nil) {
			t.Errorf("%q: %q, %v; want %q", show, got, err, want)
		}
	}
}

// checkInstallDevices is FuzzInstallDevices's body: whatever debconf-show says, the answer is an error or at least one
// disk, each by its absolute path. One more line with a disk adds that disk to the answer, or leaves the error of a list
// that can't be read: a disk that the step missed would let it write to a box whose admin chose that one for GRUB.
func checkInstallDevices(t *testing.T, show string) {
	const question = "* grub-pc/install_devices: "
	got, err := installDevices(show)
	if (err == nil) != (len(got) > 0) {
		t.Fatalf("%q: %q, %v", show, got, err)
	}
	for _, d := range got {
		if !filepath.IsAbs(d) || strings.ContainsAny(d, ",\n") || d != strings.TrimSpace(d) {
			t.Fatalf("%q: a disk %q", show, d)
		}
	}
	if err == nil {
		if again, err := installDevices(question + strings.Join(got, ", ")); err != nil || !slices.Equal(again, got) {
			t.Fatalf("%q: %q reads as %q, %v", show, got, again, err)
		}
	}
	readable := err == nil || strings.HasPrefix(err.Error(), "debconf has no ")
	more, merr := installDevices(show + "\n" + question + "/dev/one-more\n  grub-pc/install_devices_disks_changed: /dev/other")
	if (merr == nil) != readable || readable && !slices.Equal(more, append(got, "/dev/one-more")) {
		t.Fatalf("%q: %q, %v, and with one more disk %q, %v", show, got, err, more, merr)
	}
}

func FuzzInstallDevices(f *testing.F) {
	for show := range installDevicesSeeds {
		f.Add(show)
	}
	f.Fuzz(checkInstallDevices)
}

// TestCoreModules: the core has each module that a real grub.cfg loads or whose command it runs, less those that GRUB has
// for other platforms only.
func TestCoreModules(t *testing.T) {
	cfg, err := os.ReadFile("testdata/grub.cfg")
	if err != nil {
		t.Fatal(err)
	}
	commands := "[: test\n*echo: echo\ninitrd: linux\nlinux: linux\n*load_env: loadenv\nloadfont: font\n*menuentry: normal\n*search: search\nterminal_output: terminal\nhalt: halt\n*acpi: acpi\n"
	other := []string{"bli", "efi_gop", "efi_uga", "ieee1275_fb"}
	got := coreModules(string(cfg), commands, func(m string) bool { return !slices.Contains(other, m) })
	for _, m := range []string{"all_video", "biosdisk", "echo", "ext2", "font", "gettext", "gfxterm", "gzio", "linux", "loadenv", "normal", "part_gpt", "search", "search_fs_uuid", "terminal", "test", "vbe"} {
		if !slices.Contains(got, m) {
			t.Errorf("no %s in %q", m, got)
		}
	}
	for _, m := range append(other, "acpi", "halt") {
		if slices.Contains(got, m) {
			t.Errorf("%s in %q", m, got)
		}
	}
	if !slices.IsSorted(got) || len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Errorf("modules %q", got)
	}
	if got := coreModules("insmod $x\ninsmod ../../etc/x; insmod png", "", func(string) bool { return true }); slices.ContainsFunc(got, func(m string) bool { return strings.ContainsAny(m, "/$") }) || !slices.Contains(got, "png") {
		t.Errorf("modules %q", got)
	}
}
