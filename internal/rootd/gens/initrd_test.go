package gens

import (
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// lsinitrd lines from the tpm2 VM's initrd.img-7.0.0-43-generic (dracut 110), with the sss and tpm2 pins a tpm2+tang
// initrd has (usr/bin, as in the tpm2+tang VM's)
const initrdList = `-rwxr-xr-x   1 root     root        22744 Mar  8  2024 usr/bin/clevis-decrypt-sss
-rwxr-xr-x   1 root     root         3888 Mar  8  2024 usr/bin/clevis-decrypt-tang
-rwxr-xr-x   1 root     root         3345 Mar  8  2024 usr/bin/clevis-decrypt-tpm2
-rwxr-xr-x   1 root     root       134536 Sep 16 14:55 usr/bin/systemd-cryptsetup
-rwxr-xr-x   1 root     root         2466 Mar 16  2026 usr/libexec/clevis-luks-askpass
-rw-r--r--   1 root     root       106633 Oct 23 11:56 usr/lib/modules/7.0.0-43-generic/kernel/drivers/nvme/host/nvme-core.ko.zst
-rw-r--r--   1 root     root        51209 Oct 23 11:56 usr/lib/modules/7.0.0-43-generic/kernel/drivers/nvme/host/nvme.ko.zst
-rw-r--r--   1 root     root      1311090 Oct 23 11:56 usr/lib/modules/7.0.0-43-generic/kernel/fs/btrfs/btrfs.ko.zst
-rw-r--r--   1 root     root         6119 Oct 23 11:56 usr/lib/modules/7.0.0-43-generic/kernel/drivers/watchdog/i6300esb.ko.zst
`

const crypttab = "croot /dev/disk/by-uuid/40c5699d-54cf-46bb-a07e-4adf9e3629c7 none luks,x-initrd.attach,timeout=300s\n"

func TestInitrdProblems(t *testing.T) {
	tang := Mode{Encrypted: true, Tang: true, Drivers: []string{"nvme.ko", "nvme-core.ko", "i6300esb.ko"}}
	if miss := InitrdProblems(initrdList, crypttab, tang); len(miss) != 0 {
		t.Fatalf("a good initrd: %v", miss)
	}
	without := func(ss ...string) string {
		var keep []string
		for _, l := range strings.Split(initrdList, "\n") {
			if !slices.ContainsFunc(ss, func(s string) bool { return strings.Contains(l, s) }) {
				keep = append(keep, l)
			}
		}
		return strings.Join(keep, "\n")
	}
	tpm2 := Mode{Encrypted: true, Drivers: tang.Drivers}
	// what lsinitrd also lists by these names: dracut's module names, the units, the generator, links (#215)
	others := "dracut modules:\nsystemd-cryptsetup\nclevis\nclevis-pin-sss\nclevis-pin-tang\nclevis-pin-tpm2\n" +
		"-rwxr-xr-x   1 root     root        59872 Sep 16 14:55 usr/lib/systemd/system-generators/systemd-cryptsetup-generator\n" +
		"-rw-r--r--   1 root     root          303 Mar 16  2026 usr/lib/systemd/system/clevis-luks-askpass.path\n" +
		"-rw-r--r--   1 root     root          229 Mar 16  2026 usr/lib/systemd/system/clevis-luks-askpass.service\n" +
		"lrwxrwxrwx   1 root     root           28 Sep 16 14:55 usr/lib/systemd/systemd-cryptsetup -> ../../bin/systemd-cryptsetup\n" +
		"lrwxrwxrwx   1 root     root           48 Nov 19 02:34 etc/systemd/system/cryptsetup.target.wants/clevis-luks-askpass.path -> /usr/lib/systemd/system/clevis-luks-askpass.path\n"
	for _, tc := range []struct {
		name, list, crypttab string
		m                    Mode
		want                 []string
	}{
		{"clevis removed", without("clevis"), crypttab, tang, []string{"no clevis-luks-askpass", "no clevis-decrypt-tpm2", "no clevis-decrypt-sss", "no clevis-decrypt-tang"}},
		{"crypttab dropped (dracut could not see the disk)", initrdList, "", tang, []string{"etc/crypttab has no croot line"}},
		// crypttab(5) splits fields on any whitespace and skips blank and # lines (#215)
		{"croot's fields split by a tab", initrdList, strings.ReplaceAll(crypttab, "croot ", "croot\t"), tang, nil},
		{"croot indented, after a comment and a blank line", initrdList, "# root\n\n  " + crypttab, tang, nil},
		{"croot only in a comment", initrdList, "# " + crypttab, tang, []string{"etc/crypttab has no croot line"}},
		{"another name that starts with croot", initrdList, "croot2" + strings.TrimPrefix(crypttab, "croot"), tang, []string{"etc/crypttab has no croot line"}},
		{"no systemd-cryptsetup", without("systemd-cryptsetup"), crypttab, tpm2, []string{"no systemd-cryptsetup"}},
		{"tpm2 pin missing, tpm2 mode", without("clevis-decrypt-tpm2"), crypttab, tpm2, []string{"no clevis-decrypt-tpm2"}},
		{"tpm2 pin missing, tpm2+tang mode", without("clevis-decrypt-tpm2"), crypttab, tang, []string{"no clevis-decrypt-tpm2"}},
		{"sss pin missing, tpm2+tang mode", without("clevis-decrypt-sss"), crypttab, tang, []string{"no clevis-decrypt-sss"}},
		{"only units, a generator, links and module names", without("usr/bin/", "usr/libexec/") + others, crypttab, tang,
			[]string{"no clevis-luks-askpass", "no systemd-cryptsetup", "no clevis-decrypt-tpm2", "no clevis-decrypt-sss", "no clevis-decrypt-tang"}},
		{"recorded storage driver missing", without("/nvme.ko"), crypttab, tang, []string{"no nvme.ko"}},
		{"recorded watchdog driver missing (no unattended fallback 4)", without("i6300esb"), crypttab, tang, []string{"no i6300esb.ko"}},
		{"none mode needs btrfs only", without("clevis"), "", Mode{}, nil},
		{"none mode without btrfs", without("btrfs"), "", Mode{}, []string{"no btrfs.ko"}},
		{"tpm2 mode needs neither sss nor tang", without("clevis-decrypt-sss", "clevis-decrypt-tang"), crypttab, tpm2, nil},
	} {
		if got := InitrdProblems(tc.list, tc.crypttab, tc.m); !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// TestLuksMode: an open croot's initrds need clevis and the tpm2 pin, and sss and tang too if its clevis binding has a
// tang pin. The lines are `clevis luks list` on the tpm2 and tpm2+tang VMs.
func TestLuksMode(t *testing.T) {
	for _, tc := range []struct {
		list string
		want Mode
	}{
		{`1: tpm2 '{"hash":"sha256","key":"ecc"}'` + "\n", Mode{Encrypted: true}},
		{`1: sss '{"t":2,"pins":{"tang":[{"url":"http://10.0.2.2:7507"}],"tpm2":[{"hash":"sha256","key":"ecc"}]}}'` + "\n", Mode{Encrypted: true, Tang: true}},
		{"", Mode{Encrypted: true}}, // no binding: the recovery key alone unlocks it
	} {
		if got := luksMode(tc.list); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("luksMode(%q) = %+v, want %+v", tc.list, got, tc.want)
		}
	}
}

// TestBootMode: the mode comes from the open croot, never from /etc/crypttab (#215), and the clevis binding read is
// that of the device cryptsetup reports for croot. Stand-ins for cryptsetup and clevis answer only those calls.
func TestBootMode(t *testing.T) {
	bin := t.TempDir()
	for name, script := range map[string]string{
		"cryptsetup": `[ "$*" = "status croot" ] && printf '%s\n' '/dev/mapper/croot is active and is in use.' '  type:    LUKS2' '  device:  /dev/vda3'`,
		"clevis":     `[ "$*" = "luks list -d /dev/vda3" ] && echo "1: sss '{\"t\":2,\"pins\":{\"tang\":[{\"url\":\"http://10.0.2.2:7507\"}],\"tpm2\":[{\"hash\":\"sha256\",\"key\":\"ecc\"}]}}'"`,
	} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	saved := crootDev
	t.Cleanup(func() { crootDev = saved })
	crootDev = filepath.Join(t.TempDir(), "croot")
	if m, err := bootMode(); err != nil || !reflect.DeepEqual(m, Mode{}) {
		t.Errorf("croot closed: bootMode() = %+v, %v; want none mode", m, err)
	}
	if err := os.WriteFile(crootDev, nil, 0o600); err != nil { // croot open
		t.Fatal(err)
	}
	if m, err := bootMode(); err != nil || !reflect.DeepEqual(m, Mode{Encrypted: true, Tang: true}) {
		t.Errorf("croot open: bootMode() = %+v, %v; want tpm2+tang mode", m, err)
	}
}

func TestRecordedDrivers(t *testing.T) {
	conf := "hostonly_cmdline=\"no\"\nadd_drivers+=\" nvme nvme_core virtio_blk \"\nforce_drivers+=\" i6300esb \"\n# add_drivers+=\" ignored \"\n"
	dep := "kernel/drivers/nvme/host/nvme-core.ko.zst: kernel/drivers/nvme/common/nvme-auth.ko.zst\n" +
		"kernel/drivers/nvme/host/nvme.ko.zst: kernel/drivers/nvme/host/nvme-core.ko.zst\n" +
		"kernel/drivers/watchdog/i6300esb.ko.zst:\n" +
		"kernel/fs/btrfs/btrfs.ko.zst: kernel/lib/raid6/raid6_pq.ko.zst\n"
	builtin := "kernel/drivers/block/virtio_blk.ko\nkernel/drivers/scsi/sd_mod.ko\n" // 7.0.0-30's own format
	alias := "# Aliases extracted from modules themselves.\nalias pci:v*d*sv*sd*bc01sc08i02* nvme\nalias fs-btrfs btrfs\n"
	// virtio_blk is built into this kernel: no module file, nothing to look for
	if got := RecordedDrivers(conf, dep, builtin, alias); !slices.Equal(got, []string{"nvme.ko", "nvme-core.ko", "i6300esb.ko"}) {
		t.Fatalf("RecordedDrivers = %v", got)
	}
	if got := RecordedDrivers("hostonly_cmdline=\"no\"\n", dep, builtin, alias); got != nil {
		t.Fatalf("no drivers recorded: %v", got)
	}
	// a kernel that ships neither the recorded disk driver nor the watchdog driver: the gate must still look for both
	if got := RecordedDrivers(`add_drivers+=" nvme ahci "`+"\n"+`force_drivers+=" softdog "`, dep, builtin, alias); !slices.Equal(got, []string{"nvme.ko", "ahci.ko", "softdog.ko"}) {
		t.Fatalf("drivers missing from the kernel: %v", got)
	}
	if miss := InitrdProblems(initrdList, "", Mode{Drivers: RecordedDrivers(`add_drivers+=" ahci "`, dep, builtin, alias)}); !slices.Equal(miss, []string{"no ahci.ko"}) {
		t.Fatalf("a recorded driver the kernel lacks passed the gate: %v", miss)
	}
	// a kernel that renamed the driver keeps its old name as an alias, as modprobe and dracut read it: the initrd needs
	// the new module, each one the old name stands for. A name under which the kernel has nothing stays missing (#744).
	for _, tc := range []struct {
		alias string
		want  []string
	}{
		{alias + "alias nvme_disk nvme\n", []string{"nvme.ko"}},
		{alias + "alias nvme-disk nvme\nalias nvme_disk nvme_core\n", []string{"nvme.ko", "nvme-core.ko"}},
		{alias + "alias nvme_disk gone\n", []string{"nvme-disk.ko"}},
		{alias + "alias nvme_disk2 nvme\n#alias nvme_disk nvme\nalias nvme_disk\n", []string{"nvme-disk.ko"}},
		{alias, []string{"nvme-disk.ko"}},
	} {
		if got := RecordedDrivers(`add_drivers+=" nvme-disk "`, dep, builtin, tc.alias); !slices.Equal(got, tc.want) {
			t.Errorf("a renamed driver, aliases %q: %v, want %v", tc.alias, got, tc.want)
		}
	}
	if got := RecordedDrivers(conf, dep, builtin, alias+"alias nvme_core btrfs\nalias virtio_blk btrfs\n"); !slices.Equal(got, []string{"nvme.ko", "nvme-core.ko", "i6300esb.ko"}) {
		t.Errorf("a name that is a module and an alias too: %v", got) // the module counts, built in or not
	}
}
