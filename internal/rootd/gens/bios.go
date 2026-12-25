package gens

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

// The boot-chain step of a box that BIOS firmware starts (#742). The firmware runs the boot disk's first sector, which has
// the number of the sector where GRUB's core.img starts, in the BIOS boot partition. grub-install writes the new core over
// the running one, so a power cut there leaves a box that does not boot. This step uses the partition's two halves by turns
// instead: the core goes to the half that the boot sector does not name, and then one sector's write names it.

// bootDiskFile is the installer's record of the disk that it installed to: its /dev/disk/by-id link and its serial.
var bootDiskFile = "/var/lib/agentbox/control/boot-disk"

const (
	sectorSize  = 512
	biosPart    = "21686148-6449-6e6f-744e-656564454649" // the BIOS boot partition's type
	maxBIOSCore = 0x78000 - 0x9000                       // the memory that GRUB's boot code loads core.img into
)

// writeBIOS brings the boot disk and the modules in /bootpart/grub to the packages' GRUB.
func writeBIOS() error {
	disk, err := biosDisk()
	if err != nil {
		return err
	}
	start, sectors, err := biosArea(disk)
	if err != nil {
		return err
	}
	img, err := os.ReadFile(filepath.Join(grubLib, "i386-pc/boot.img"))
	if err != nil {
		return err
	}
	core, err := makeCore()
	if err != nil {
		return err
	}
	f, err := os.OpenFile(disk, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := writeCore(f, start, sectors/2, img, core); err != nil {
		return err
	}
	return biosModules() // last: the installer's core loads modules from there
}

// biosDisk is the disk of the installer's record. It must still have the serial of the record, and be the only one that
// debconf has grub-pc install to: else the box's disks changed, or an admin chose another one.
func biosDisk() (string, error) {
	rec, err := readTrim(bootDiskFile)
	if err != nil {
		return "", err
	}
	link, serial, _ := strings.Cut(rec, " ")
	disk, err := filepath.EvalSymlinks(link)
	if err != nil {
		return "", err
	}
	out, err := run("lsblk", "-dno", "SERIAL", disk)
	if err != nil {
		return "", err
	}
	if s := strings.TrimSpace(string(out)); s != serial {
		return "", fmt.Errorf("%s has serial %q, not the %q of %s", link, s, serial, bootDiskFile)
	}
	if out, err = run("debconf-show", "grub-pc"); err != nil {
		return "", err
	}
	devs, err := installDevices(string(out))
	if err != nil {
		return "", err
	}
	for _, d := range devs {
		if r, err := filepath.EvalSymlinks(d); err != nil || r != disk {
			return "", fmt.Errorf("debconf has grub-pc install to %s, which is not the boot disk %s (%v)", d, link, err)
		}
	}
	return disk, nil
}

// installDevices reads the disks that grub-pc installs to from debconf-show's output.
func installDevices(show string) ([]string, error) {
	var devs []string
	for l := range strings.Lines(show) {
		v, ok := strings.CutPrefix(strings.TrimLeft(l, "* "), "grub-pc/install_devices:") // * marks a question that debconf asked
		if !ok {
			continue
		}
		for d := range strings.SplitSeq(v, ",") {
			if d = strings.TrimSpace(d); !filepath.IsAbs(d) {
				return nil, fmt.Errorf("debconf's grub-pc/install_devices is %q, not a list of disks", strings.TrimSpace(v))
			}
			devs = append(devs, d)
		}
	}
	if devs == nil {
		return nil, errors.New("debconf has no grub-pc/install_devices")
	}
	return devs, nil
}

// biosArea is where disk's BIOS boot partition starts, and its size, in sectors.
func biosArea(disk string) (start, sectors int64, err error) {
	out, err := run("lsblk", "-nrbo", "PARTTYPE,START,SIZE", disk)
	if err != nil {
		return 0, 0, err
	}
	for l := range strings.Lines(string(out)) {
		f := strings.Fields(l)
		if len(f) != 3 || f[0] != biosPart {
			continue
		}
		s, err1 := strconv.ParseInt(f[1], 10, 64)
		n, err2 := strconv.ParseInt(f[2], 10, 64)
		if err1 != nil || err2 != nil || s <= 0 || sectors != 0 {
			return 0, 0, fmt.Errorf("%s: not one BIOS boot partition: %q", disk, out)
		}
		start, sectors = s, n/sectorSize
	}
	if sectors == 0 {
		return 0, 0, fmt.Errorf("%s has no BIOS boot partition", disk)
	}
	return start, sectors, nil
}

// makeCore builds core.img as grub-install does, but with every module that grub.cfg loads in it. It then needs no file of
// /bootpart/grub/i386-pc, whose modules may be another version's when power is cut in this step.
func makeCore() ([]byte, error) {
	lib := filepath.Join(grubLib, "i386-pc")
	cfg, err := os.ReadFile(filepath.Join(GrubDir, "grub.cfg"))
	if err != nil {
		return nil, err
	}
	commands, err := os.ReadFile(filepath.Join(lib, "command.lst"))
	if err != nil {
		return nil, err
	}
	uuid, err := run("findmnt", "-n", "-o", "UUID", filepath.Dir(GrubDir))
	if err != nil {
		return nil, err
	}
	id := strings.Fields(string(uuid)) // one for each mount there, all of the same file system
	if len(id) == 0 {
		return nil, errors.New("/bootpart has no UUID")
	}
	dir, err := os.MkdirTemp("", "agentbox-core-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	load, core := filepath.Join(dir, "load.cfg"), filepath.Join(dir, "core.img")
	if err := os.WriteFile(load, []byte("search.fs_uuid "+id[0]+" root\nset prefix=($root)'/grub'\n"), 0o600); err != nil {
		return nil, err
	}
	mods := coreModules(string(cfg), string(commands), func(m string) bool {
		_, err := os.Stat(filepath.Join(lib, m+".mod"))
		return err == nil
	})
	if _, err := run("grub-mkimage", append([]string{"-O", "i386-pc", "-d", lib, "-p", "/grub", "-c", load, "-o", core}, mods...)...); err != nil {
		return nil, err
	}
	return os.ReadFile(core)
}

var reGrubWord = regexp.MustCompile(`[^\s;{}"'()]+`)

// coreModules are the modules that a grub.cfg needs on a BIOS box: what reads it from a GPT disk's ext4, each module that it
// loads by name, and the module of each word in it that is a command, by GRUB's command.lst. has says whether GRUB has a
// module for this platform: grub.cfg names some for others only.
func coreModules(cfg, commands string, has func(string) bool) []string {
	of := map[string]string{}
	for l := range strings.Lines(commands) {
		if c, m, ok := strings.Cut(strings.TrimSpace(l), ": "); ok {
			of[strings.TrimPrefix(c, "*")] = m
		}
	}
	mods := []string{"biosdisk", "ext2", "normal", "part_gpt", "search_fs_uuid"}
	words := reGrubWord.FindAllString(cfg, -1)
	for i, w := range words {
		if i > 0 && words[i-1] == "insmod" {
			mods = append(mods, w)
		} else if m, ok := of[w]; ok {
			mods = append(mods, m)
		}
	}
	slices.Sort(mods)
	return slices.DeleteFunc(slices.Compact(mods), func(m string) bool { return !SafeName.MatchString(m) || !has(m) })
}

// writeCore has the boot sector on f load core, from the half of the BIOS boot partition, half sectors at start and half
// after them, that it doesn't load from yet.
func writeCore(f *os.File, start, half int64, img, core []byte) error {
	if n := len(core); len(img) != sectorSize || n <= sectorSize || n > maxBIOSCore || int64(n) > half*sectorSize {
		return fmt.Errorf("GRUB's boot.img has %d bytes and its core.img %d: they do not fit", len(img), n)
	}
	core = append(core, make([]byte, -len(core)&(sectorSize-1))...)
	old := make([]byte, sectorSize)
	if _, err := f.ReadAt(old, 0); err != nil {
		return err
	}
	// place readies core for the sector at, and returns the boot sector that loads it, both as grub-bios-setup --no-rs-codes
	// makes them (GRUB's util/setup.c and include/grub/i386/pc/boot.h)
	place := func(at int64) []byte {
		binary.LittleEndian.PutUint64(core[sectorSize-12:], uint64(at)+1) // the core's first sector loads the rest of it
		boot := slices.Clone(img)
		copy(boot[0x3:0x5a], old[0x3:0x5a])       // the disk's own DOS parameter block,
		copy(boot[0x1b8:0x1fe], old[0x1b8:0x1fe]) // signature and partition table
		binary.LittleEndian.PutUint64(boot[0x5c:], uint64(at))
		boot[0x64] = 0xff                   // GRUB is on the drive that the BIOS started
		boot[0x66], boot[0x67] = 0x90, 0x90 // some BIOSes give a wrong number for it: check that
		return boot
	}
	at := int64(binary.LittleEndian.Uint64(old[0x5c:]))
	if at != start && at != start+half {
		return fmt.Errorf("the boot sector loads sector %d, which starts neither half of the BIOS boot partition at %d", at, start)
	}
	boot, have := place(at), make([]byte, len(core))
	if _, err := f.ReadAt(have, at*sectorSize); err != nil {
		return err
	}
	if bytes.Equal(have, core) && bytes.Equal(old, boot) {
		return nil
	}
	at = 2*start + half - at // the other half
	boot = place(at)
	hold("boot-disk core")
	logf("boot disk: core.img at sector %d", at)
	if err := writeDisk(f, core, at*sectorSize); err != nil {
		return err
	}
	hold("boot-disk sector")
	logf("boot disk: the boot sector")
	if err := writeDisk(f, boot, 0); err != nil {
		return errors.Join(err, writeDisk(f, old, 0))
	}
	return nil
}

// writeDisk writes b to f at off, and reads it back from the disk.
func writeDisk(f *os.File, b []byte, off int64) error {
	if _, err := f.WriteAt(b, off); err != nil {
		return err
	}
	if err := errors.Join(f.Sync(), dropCache(f)); err != nil {
		return err
	}
	have := make([]byte, len(b))
	if _, err := f.ReadAt(have, off); err != nil || !bytes.Equal(have, b) {
		return fmt.Errorf("%s does not read back at %d as it was written (%v)", f.Name(), off, err)
	}
	return nil
}

// biosModules makes /bootpart/grub/i386-pc the packages' too. A later grub.cfg can load a module from it that the core
// doesn't have, and a module fits only the GRUB that it was built with.
func biosModules() error {
	src, dst := filepath.Join(grubLib, "i386-pc"), filepath.Join(GrubDir, "i386-pc")
	tmp := dst + ".agentbox-new"
	if err := os.RemoveAll(tmp); err != nil { // a cut left it
		return err
	}
	if _, err := run("diff", "-rq", src, dst); err == nil {
		return nil
	}
	if _, err := run("cp", "-r", src, tmp); err != nil {
		return err
	}
	syscall.Sync()
	// GRUB reads ext4 without its journal (replaceForGrub): both are complete at home before the names swap
	if err := checkpoint(GrubDir); err != nil {
		return err
	}
	hold("boot-disk modules")
	if err := errors.Join(exchange(tmp, dst), SyncDir(GrubDir), checkpoint(GrubDir)); err != nil {
		return err
	}
	return os.RemoveAll(tmp)
}
