package seed

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/ops"
	"agentbox/internal/recovery"
	"agentbox/internal/rootd/gens"
)

// One RSA-4096 key per test binary: generating one per subtest made TestValidateRejects take ~10 s.
var testPub = sync.OnceValues(func() ([]byte, error) {
	dir, err := os.MkdirTemp("", "agentbox-seed-test")
	if err != nil {
		return nil, err
	}
	_, pub, _, err := recovery.GenerateKey(dir)
	if err != nil {
		return nil, err
	}
	return os.ReadFile(pub)
})

func testSSHKey(t testing.TB) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var b []byte
	for _, f := range [][]byte{[]byte("ssh-ed25519"), pub} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(b) + " you@laptop"
}

func validConfig(t testing.TB, enc, boot string) *Config {
	t.Helper()
	c := &Config{
		Hostname:          "agentbox",
		AdminUser:         "boxadmin",
		AdminPasswordHash: "$y$j9T$agentboxgatesalt0000$nVjZH1ZaNBH.vEdKjhLQLZVUy6bJDJKQOxEO8qRil23", // libxcrypt crypt("x")
		SSHKeys:           []string{testSSHKey(t)},
		DiskSerial:        "Samsung_SSD_870_EVO_500GB_S4EVNX0N123456",
		Boot:              boot,
		Encryption:        enc,
		MinisignPubKey:    "RWQ" + strings.Repeat("A", 53), // decodes to "Ed..."
		ReleaseURL:        "https://releases.example.com/agentbox/agentbox-2026.11.1.tgz",
		ReleaseSHA256:     testSHA,
	}
	if enc == EncTPM2Tang {
		c.TangURL, c.TangThp = "http://192.168.1.10:7500", "_OsIk0T-E2l6qjfdDiwVmidoZjA"
	}
	if enc != EncNone {
		pub, err := testPub()
		if err != nil {
			t.Fatal(err)
		}
		c.RecoveryPubPEM = pub
	}
	if err := c.Validate(); err != nil {
		t.Fatalf("baseline config invalid: %v", err)
	}
	return c
}

const testSHA = "5a4f3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f0a9b8c7d6e5f4a"

// RE2's . stops at a newline, so this sees the bind line only; -[A-Za-z]*y finds y in any short-option cluster
var reTrustsTang = regexp.MustCompile(`clevis luks bind.*[ \t]-[A-Za-z]*y`)

// trustsTang reports whether a clevis luks bind line in s passes -y, which skips checking Tang's advertisement
// against thp. A line continued with a trailing backslash counts as one line.
func trustsTang(s string) bool { return reTrustsTang.MatchString(strings.ReplaceAll(s, "\\\n", " ")) }

// TestTrustsTang checks the -y guard itself: the old pattern never matched -y right after bind.
func TestTrustsTang(t *testing.T) {
	for _, f := range []string{"-y -k f", "-yk f", "-yk/run/k", "-fy -k f", "-k f -d d -y", "-k f -yd d", " -y", "\t-y", "-k f \\\n        -y -d d"} {
		if !trustsTang("      chroot /mnt/new clevis luks bind " + f + " sss '{}'\n") {
			t.Errorf("misses -y in %q", f)
		}
	}
	if trustsTang("      chroot /mnt/new clevis luks bind -k /run/agentbox-luks.key -d \"$LUKSDEV\" sss '{\"t\":2}'\n" +
		"      chroot /mnt/new env DEBIAN_FRONTEND=noninteractive apt-get purge -y kdump-tools\n") {
		t.Error("flags a -y on a later line")
	}
}

// TestMaskedUnits: the units the seed and install.sh mask are the ones the protected floor keeps masked (#126), so a
// mask added to one is never left out of the other.
func TestMaskedUnits(t *testing.T) {
	out, err := Render(validConfig(t, EncNone, "uefi"))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := os.ReadFile("../../install/install.sh")
	if err != nil {
		t.Fatal(err)
	}
	var system, user []string
	for _, m := range regexp.MustCompile(`(?m)^ *chroot /mnt/new systemctl mask ([^#\n]+)`).FindAllStringSubmatch(strings.ReplaceAll(string(out), "\\\n", " "), -1) {
		system = append(system, strings.Fields(m[1])...)
	}
	for _, m := range regexp.MustCompile(`(?m)^ln -sfn /dev/null "\$ETC/systemd/(system|user)/([^"]+)"$`).FindAllStringSubmatch(string(sh), -1) {
		if m[1] == "user" {
			user = append(user, m[2])
		} else {
			system = append(system, m[2])
		}
	}
	for _, c := range []struct{ got, want []string }{{system, ops.MaskedUnits}, {user, ops.MaskedUserUnits}} {
		got, want := slices.Clone(c.got), slices.Clone(c.want)
		slices.Sort(got)
		slices.Sort(want)
		if got = slices.Compact(got); !slices.Equal(got, want) { // both mask debug-shell.service
			t.Errorf("masked at install: %q\nthe floor's list: %q", got, want)
		}
	}
}

func TestRenderModes(t *testing.T) {
	encWant := map[string][]string{
		EncTPM2Tang: {"keyfile: /run/agentbox-luks.key, options: [luks, x-initrd.attach, timeout=300s]}",
			"{type: format, id: froot, volume: croot, fstype: btrfs}", "ip=dhcp rd.neednet=1",
			`sss '{"pins":{"tang":[{"thp":"_OsIk0T-E2l6qjfdDiwVmidoZjA","url":"http://192.168.1.10:7500"}],"tpm2":{}},"t":2}'`,
			"clevis-dracut", "dracut -f --regenerate-all", "head -c 48", "shred -u /run/agentbox-luks.key", "-pkeyopt rsa_oaep_md:sha256",
			"test -c /dev/tpmrm0",
			// Appendix A items 1-2: forced dracut modules and every kernel's initrd checks, per mode
			`'add_dracutmodules+=" btrfs systemd-cryptsetup clevis clevis-pin-sss clevis-pin-tpm2 clevis-pin-tang "'`,
			"for f in btrfs.ko systemd-cryptsetup clevis-luks-askpass clevis-decrypt-sss clevis-decrypt-tpm2 clevis-decrypt-tang; do",
			`lsinitrd -f etc/crypttab "/boot/initrd.img-$k" | grep -q '^croot '`, `readlink -f "$LUKSDEV"`},
		EncTPM2: {"{type: format, id: froot, volume: croot, fstype: btrfs}", ` tpm2 '{}'`, "clevis-dracut",
			"shred -u /run/agentbox-luks.key", "-pkeyopt rsa_oaep_md:sha256", "test -c /dev/tpmrm0",
			`'add_dracutmodules+=" btrfs systemd-cryptsetup clevis clevis-pin-tpm2 "'`,
			"for f in btrfs.ko systemd-cryptsetup clevis-luks-askpass clevis-decrypt-tpm2; do",
			`lsinitrd -f etc/crypttab "/boot/initrd.img-$k" | grep -q '^croot '`, `readlink -f "$LUKSDEV"`},
		EncNone: {"{type: format, id: froot, volume: proot, fstype: btrfs}", `'add_dracutmodules+=" btrfs "'`, "for f in btrfs.ko; do",
			`readlink -f "$DEV"`},
	}
	encAvoid := map[string][]string{
		EncTPM2Tang: {"volume: proot, fstype: btrfs", "pcr_ids", "clevis-tang", "head -c 64"}, // the tang pin is in clevis
		EncTPM2:     {"volume: proot, fstype: btrfs", "ip=dhcp", " sss ", "pcr_ids", "clevis-pin-tang", "clevis-decrypt-tang", "clevis-pin-sss"},
		EncNone:     {"dm_crypt", "clevis", "cryptsetup", "recovery", "ip=dhcp", "agentbox-luks.key", "tpmrm0", "lsinitrd -f etc/crypttab"},
	}
	bootWant := map[string][]string{
		"uefi": {"{type: partition, id: esp, device: d0, number: 1, size: 1G, flag: boot, grub_device: true}", "mount --bind /target/boot/efi /mnt/new/boot/efi",
			"{type: mount, id: mesp, device: fesp, path: /boot/efi, options: nofail}"},
		"bios": {"wipe: superblock-recursive, preserve: false, grub_device: true}", "{type: partition, id: bg, device: d0, number: 1, size: 1M, flag: bios_grub}"},
	}
	bootAvoid := map[string][]string{"uefi": {"bios_grub", "control/boot-disk"}, "bios": {"id: esp", "fat32", "/boot/efi"}}
	common := []string{"apt: {fallback: abort}", "kernel-crash-dumps: {enabled: false}", `S='Samsung_SSD_870_EVO_500GB_S4EVNX0N123456'`,
		"dists/resolute/InRelease", "btrfs subvolume list -o /target", "mount --make-private /mnt/new/bootpart",
		`mount --make-rslave "/mnt/new/$d"`, "set fallback=%s", "sort -V", "insmod gzio", "rm -f /var/log/installer/autoinstall-user-data /var/log/installer/curtin-install*.yaml",
		`mount -o subvol=@var_log "$DEV" /target/var/log`, "D=/run/agentbox-firstboot", "RuntimeDirectory=agentbox-firstboot", "RuntimeDirectoryMode=0700", "PrivateMounts=yes",
		"@var_lib_agentbox_data /var/lib/agentbox/data", "mkdir -m 0755 /target/@var_lib_agentbox/data", "ports.ubuntu.com/ubuntu-ports",
		"systemctl mask apt-daily.timer apt-daily-upgrade.timer", "RuntimeMaxSec=120", "panic=10 rd.emergency=reboot rd.shell=0 rd.timeout=600",
		// Appendix A item 1: 90-agentbox.conf, with the root disk's driver chain and the watchdog driver from this hardware
		`printf '%s\n' 'hostonly="yes"' 'hostonly_cmdline="no"' 'add_dracutmodules+="`, `"add_drivers+=\"$DRV \"" "force_drivers+=\" ${WD:=softdog} \"" > /mnt/new/etc/dracut.conf.d/90-agentbox.conf`,
		`DRV="$DRV $(basename "$(readlink -f "$p/driver/module")")"`, "/drivers/watchdog/",
		// item 2: every kernel's initrd, including the recorded driver modules
		`for k in $(ls /mnt/new/boot | sed -n 's/^vmlinuz-//p'); do chroot /mnt/new lsinitrd "/boot/initrd.img-$k" > /tmp/initrd.lst`,
		`for m in $DRV $WD; do f=$(chroot /mnt/new modinfo -k "$k" -F filename "$m")`,
		// item 4, watchdog half
		`printf '%s\n' '[Manager]' 'RuntimeWatchdogSec=60s' > $G/etc/systemd/system.conf.d/50-agentbox.conf`,
		// item 5, plus the snapd and dbx policy
		"systemctl mask nftables.service snapd.socket snapd.service snapd.seeded.service snapd.snap-repair.timer \\\n        lxd-installer.socket secureboot-db.service",
		"chroot /mnt/new systemctl mask grub2-common.service grub-initrd-fallback.service\n", // no in-place grubenv rewrites at boot
		"chroot /mnt/new systemctl mask debug-shell.service\n",                               // no root shell without a login (#126)
		"chroot /mnt/new env DEBIAN_FRONTEND=noninteractive apt-get purge -y kdump-tools", "test ! -e /mnt/new/etc/default/grub.d/kdump-tools.cfg",
		`[ -z "$U" ] || chroot /mnt/new env DEBIAN_FRONTEND=noninteractive apt-get install -y $U`,
		// item 6
		"control state (rootd.db, audit, taint.db) that stays in @var_lib_agentbox",
		"mountpoint -q /dev/pts; mountpoint -q /sys/fs/cgroup",
		// day 4: the committed file 09_agentbox falls back to, and the commit deadline
		`printf '%s\n' "agentbox-gen-1-$KV" > /mnt/new/bootpart/agentbox/committed`, "systemctl enable agentbox-boot-deadline.service",
		"'DefaultDependencies=no'", "'WantedBy=sysinit.target'"}
	for _, enc := range []string{EncTPM2Tang, EncTPM2, EncNone} {
		for _, boot := range []string{"uefi", "bios"} {
			t.Run(enc+"/"+boot, func(t *testing.T) {
				out, err := Render(validConfig(t, enc, boot))
				if err != nil {
					t.Fatal(err)
				}
				s := string(out)
				for _, w := range append(append(append([]string{}, common...), encWant[enc]...), bootWant[boot]...) {
					if !strings.Contains(s, w) {
						t.Errorf("missing %q", w)
					}
				}
				for _, a := range append(append([]string{"/tmp/ab", "| head -1", "mktemp -d /run/agentbox-firstboot", "state.db, audit", "modules-load.d"}, encAvoid[enc]...), bootAvoid[boot]...) {
					if strings.Contains(s, a) {
						t.Errorf("unexpected %q", a)
					}
				}
				if i, j := strings.Index(s, "early-commands:"), strings.Index(s, "need exactly 1"); i < 0 || j < i || strings.Count(s[i:j], "\n    - ") != 1 {
					t.Error("the disk guard must be early-commands[0]")
				}
				// firstboot: capped downloads, the sha256 pin, then minisign, and only then does anything unpack or install.
				// It starts the firewall and the health timer before reconcile, the rest after it, and is done only once
				// they run (#218).
				last := -1
				for _, step := range []string{"--max-filesize 64M", `h=$(sha256sum "$D/ab.tgz")`, `[ "$h" = "$AGENTBOX_RELEASE_SHA256" ] || {`,
					`minisign -Vm "$D/ab.tgz" -P "$AGENTBOX_MINISIGN_PUBKEY" || {`, `tar -xzf "$D/ab.tgz"`, `"$D/x/install.sh" --from-firstboot`,
					"systemctl start agentbox-firewall.service agentbox-health.timer\n", "usermod -a -G agentbox-admin boxadmin\n",
					"systemctl start agentbox-reconcile.service", "os mark-last-good", "systemctl start agentbox-rootd.service\n",
					"systemctl start agentbox-modprobe.service agentbox-auditd.service agentboxd.service agentbox-keys.service ntfy.service sockets.target timers.target\n",
					"systemctl start --no-block agentbox-llm@decide.service\n",
					"touch /var/lib/agentbox/.firstboot-done", "'AGENTBOX_RELEASE_SHA256=" + testSHA + "'"} {
					i := strings.Index(s, step)
					if i <= last {
						t.Errorf("firstboot step %q missing or out of order", step)
					}
					last = i
				}
				if trustsTang(s) {
					t.Error("clevis luks bind must not auto-trust Tang (-y)")
				}
				for _, leak := range []string{"<no value>", "{{"} {
					if strings.Contains(s, leak) {
						t.Errorf("template residue %q", leak)
					}
				}
				if strings.Contains(s, "PRIVATE KEY") {
					t.Fatal("private key material in seed")
				}
				inBlock := false
				for _, l := range strings.Split(s, "\n") {
					if strings.HasPrefix(l, "    - |") {
						inBlock = true
						continue
					}
					if inBlock && l != "" && !strings.HasPrefix(l, "      ") {
						t.Fatalf("late-commands line lost indentation: %q", l)
					}
				}
			})
		}
	}
}

func TestValidateRejects(t *testing.T) {
	weak := func() []byte {
		k, _ := rsa.GenerateKey(rand.Reader, 4096)
		pk := k.PublicKey
		pk.E = 1
		der, _ := x509.MarshalPKIXPublicKey(&pk)
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}()
	cases := []struct {
		name, want string
		enc        string
		f          func(c *Config)
	}{
		{"installer-reserved admin", "admin user", EncNone, func(c *Config) { c.AdminUser = "admin" }},
		{"root", "admin user", EncNone, func(c *Config) { c.AdminUser = "root" }},
		{"operator", "admin user", EncNone, func(c *Config) { c.AdminUser = "operator" }},
		{"agentboxd service uid", "admin user", EncNone, func(c *Config) { c.AdminUser = "agentbox" }},
		{"agent namespace", "admin user", EncNone, func(c *Config) { c.AdminUser = "ag-claude" }},
		{"image account", "admin user", EncNone, func(c *Config) { c.AdminUser = "_apt" }},
		{"image group clock", "admin user", EncNone, func(c *Config) { c.AdminUser = "clock" }},
		{"image group rdma", "admin user", EncNone, func(c *Config) { c.AdminUser = "rdma" }},
		{"amd64 image user usbmux", "admin user", EncNone, func(c *Config) { c.AdminUser = "usbmux" }},
		{"33-char user", "admin user", EncNone, func(c *Config) { c.AdminUser = strings.Repeat("a", 33) }},
		// a Linux user name, but not an approver name: the admin is approver #1
		{"--admin box_admin", "admin user", EncNone, func(c *Config) { c.AdminUser = "box_admin" }},
		{"admin that starts with a digit", "admin user", EncNone, func(c *Config) { c.AdminUser = "1admin" }},
		{"serial with space (shell/YAML injection)", "disk serial", EncNone, func(c *Config) { c.DiskSerial = "S4EV 123; rm -rf /" }},
		{"ssh-from with shell (injection)", "--ssh-from", EncNone, func(c *Config) { c.SSHFrom = []string{"10.0.0.0/8'; reboot; '"} }},
		{"ssh-from overlapping", "--ssh-from", EncNone, func(c *Config) { c.SSHFrom = []string{"10.0.0.0/8", "10.1.0.0/16"} }},
		{"serial with quote", "disk serial", EncNone, func(c *Config) { c.DiskSerial = "S4EV'x" }},
		{"serial with newline", "disk serial", EncNone, func(c *Config) { c.DiskSerial = "S4EV\n" }},
		{"--boot without a serial", "--boot only applies with --disk-serial", EncNone, func(c *Config) { c.DiskSerial = "" }},
		{"no boot mode for a serial", "must be uefi or bios", EncNone, func(c *Config) { c.Boot = "" }},
		{"auto with a serial", "encryption auto", EncTPM2, func(c *Config) { c.Encryption = EncAuto }},
		{"auto without a recovery key", "--recovery-pub is required", EncTPM2, func(c *Config) { c.DiskSerial, c.Boot, c.Encryption, c.RecoveryPubPEM = "", "", EncAuto, nil }},
		{"auto with Tang", "tang url/thp", EncTPM2Tang, func(c *Config) { c.DiskSerial, c.Boot, c.Encryption = "", "", EncAuto }},
		{"quote in ssh comment", "ssh key", EncNone, func(c *Config) { c.SSHKeys = []string{"ssh-ed25519 AAAA you'@laptop"} }},
		{"truncated ed25519 blob", "ssh key", EncNone, func(c *Config) { c.SSHKeys = []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb9c8 you@laptop"} }},
		{"no ssh keys", "--ssh-key", EncNone, func(c *Config) { c.SSHKeys = nil }},
		{"plain password", "password hash", EncNone, func(c *Config) { c.AdminPasswordHash = "hunter2" }},
		{"impossible hash tail", "password hash", EncNone, func(c *Config) { c.AdminPasswordHash = "$6$rounds=100000$saltsalt$" + strings.Repeat("a", 86) }},
		{"sha512 default 5000 rounds (openssl passwd -6)", "password hash", EncNone, func(c *Config) {
			c.AdminPasswordHash = "$6$gatesalt$99DJkr0wJ/juWOF.HTWbZKxnJZDHcqny21RN4rr0J/sQAT2xWQXUZNuVdpZn40q3ER/GB5wyxlM0bBcOhZvR8."
		}},
		{"sha512 99999 rounds", "password hash", EncNone, func(c *Config) { c.AdminPasswordHash = "$6$rounds=99999$saltsalt$" + strings.Repeat("a", 85) + "0" }},
		{"sha512 rounds with a leading zero", "password hash", EncNone, func(c *Config) { c.AdminPasswordHash = "$6$rounds=0100000$saltsalt$" + strings.Repeat("a", 85) + "0" }},
		{"md5-crypt", "password hash", EncNone, func(c *Config) { c.AdminPasswordHash = "$1$saltsalt$qjXMvbEw8oaL.CzflDugX/" }},
		{"yescrypt hash cut short", "password hash", EncNone, func(c *Config) {
			c.AdminPasswordHash = "$y$j9T$agentboxgatesalt0000$nVjZH1ZaNBH.vEdKjhLQLZVUy6bJDJKQOxEO8qRil2"
		}},
		{"yescrypt without params", "password hash", EncNone, func(c *Config) {
			c.AdminPasswordHash = "$y$$agentboxgatesalt0000$nVjZH1ZaNBH.vEdKjhLQLZVUy6bJDJKQOxEO8qRil23"
		}},
		{"newline after the hash", "password hash", EncNone, func(c *Config) { c.AdminPasswordHash += "\n" }},
		{"http release", "release url", EncNone, func(c *Config) { c.ReleaseURL = "http://releases.example.com/a.tgz" }},
		{"query in release url", "release url", EncNone, func(c *Config) { c.ReleaseURL = "https://x.example.com/a.tgz?x=1&y=$(id)" }},
		{"vm release url without --dev", "release url", EncNone, func(c *Config) { c.ReleaseURL = "http://10.0.2.2:7600/a.tgz" }},
		{"--dev http url off the vm host", "release url", EncNone, func(c *Config) { c.Dev, c.ReleaseURL = true, "http://192.168.1.5:7600/a.tgz" }},
		{"--dev url without port", "release url", EncNone, func(c *Config) { c.Dev, c.ReleaseURL = true, "http://10.0.2.2/a.tgz" }},
		{"--dev url with query", "release url", EncNone, func(c *Config) { c.Dev, c.ReleaseURL = true, "http://10.0.2.2:7600/a.tgz?$(id)" }},
		{"release port 0", "release url", EncNone, func(c *Config) { c.ReleaseURL = "https://releases.example.com:0/a.tgz" }},
		{"release port 70000", "release url", EncNone, func(c *Config) { c.ReleaseURL = "https://releases.example.com:70000/a.tgz" }},
		{"--dev url port 99999", "release url", EncNone, func(c *Config) { c.Dev, c.ReleaseURL = true, "http://10.0.2.2:99999/a.tgz" }},
		{"no release sha256", "release sha256", EncNone, func(c *Config) { c.ReleaseSHA256 = "" }},
		{"short release sha256", "release sha256", EncNone, func(c *Config) { c.ReleaseSHA256 = testSHA[:63] }},
		{"release sha256 with shell", "release sha256", EncNone, func(c *Config) { c.ReleaseSHA256 = testSHA[:60] + "$(x)" }},
		{"tang without thp", "tang thp", EncTPM2Tang, func(c *Config) { c.TangThp = "" }},
		{"tang url with quote", "tang url", EncTPM2Tang, func(c *Config) { c.TangURL = "http://x'y" }},
		{"tang hostname", "tang url", EncTPM2Tang, func(c *Config) { c.TangURL = "http://tang.lan:7500" }},
		{"tang https", "tang url", EncTPM2Tang, func(c *Config) { c.TangURL = "https://192.168.1.10" }},
		{"tang public ip", "tang url", EncTPM2Tang, func(c *Config) { c.TangURL = "http://203.0.113.5:7500" }},
		{"tang bad ip", "tang url", EncTPM2Tang, func(c *Config) { c.TangURL = "http://999.1.1.1" }},
		{"tang port 0", "tang url", EncTPM2Tang, func(c *Config) { c.TangURL = "http://192.168.1.10:0/tang" }},
		{"tang port 65536", "tang url", EncTPM2Tang, func(c *Config) { c.TangURL = "http://192.168.1.10:65536" }},
		{"tang url in tpm2 mode", "tang url/thp", EncTPM2, func(c *Config) { c.TangURL = "http://192.168.1.10" }},
		{"bad encryption", "encryption", EncNone, func(c *Config) { c.Encryption = "luks" }},
		{"bad boot", "boot", EncNone, func(c *Config) { c.Boot = "efi" }},
		{"uppercase hostname", "hostname", EncNone, func(c *Config) { c.Hostname = "AgentBox" }},
		{"no recovery key", "--recovery-pub is required", EncTPM2, func(c *Config) { c.RecoveryPubPEM = nil }},
		{"recovery key in none mode", "--recovery-pub only applies", EncNone, func(c *Config) { c.RecoveryPubPEM = []byte("x") }},
		{"e=1 recovery key", "e=65537", EncTPM2, func(c *Config) { c.RecoveryPubPEM = weak }},
		{"bad minisign key", "minisign", EncNone, func(c *Config) { c.MinisignPubKey = "RWabc" }},
		{"minisign key not Ed25519", "minisign", EncNone, func(c *Config) { c.MinisignPubKey = "RWzz" + strings.Repeat("z", 52) }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig(t, tc.enc, "uefi")
			tc.f(c)
			err := c.Validate()
			// errors.Join separates errors with "\n": exactly one error, naming the mutated field
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "\n") {
				t.Fatalf("want exactly one %q error, got %v", tc.want, err)
			}
		})
	}
}

// TestSSHFrom runs the rendered ssh-from line under dash: the file holds the parsed prefixes, and no flag writes none
// (fw.DefaultSSHFrom applies).
func TestSSHFrom(t *testing.T) {
	if _, err := exec.LookPath("dash"); err != nil {
		t.Skip("needs dash")
	}
	c := validConfig(t, EncNone, "uefi")
	ud, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(ud), "ssh-from") {
		t.Error("a seed without --ssh-from writes an ssh-from file")
	}
	c.SSHFrom = []string{"192.168.1.7/24", "fd00::/8", "10.0.2.2/32"}
	ud, err = Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var line string
	for _, l := range strings.Split(string(ud), "\n") {
		if strings.Contains(l, "/etc/agentbox/ssh-from") {
			line = strings.TrimSpace(l)
		}
	}
	root := t.TempDir()
	if out, err := exec.Command("dash", "-euc", strings.ReplaceAll(line, "/mnt/new", root)).CombinedOutput(); err != nil {
		t.Fatalf("%q: %v: %s", line, err, out)
	}
	b, err := os.ReadFile(filepath.Join(root, "etc", "agentbox", "ssh-from"))
	if err != nil || string(b) != "192.168.1.0/24\nfd00::/8\n10.0.2.2/32\n" {
		t.Errorf("ssh-from file %q, %v", b, err)
	}
}

func TestValidateAccepts(t *testing.T) {
	for _, s := range []string{"QM00001", "QEMU_NVMe_Ctrl_QM00001_1", "WDC_WD10EZEX-08WN4A0_WD-WCC6Y1234567", "Generic_Flash_Disk_FBA5D7A1-0:0"} {
		c := validConfig(t, EncNone, "uefi")
		c.DiskSerial = s
		if err := c.Validate(); err != nil {
			t.Errorf("serial %q: %v", s, err)
		}
	}
	for _, h := range []string{ // libxcrypt 4.5.1 crypt("x"): sha512 at the floor, and a non-default yescrypt cost
		"$6$rounds=100000$gatesalt$PJzNps4L0wTr6EuAOurqVB/VEVeGKeSEpNIR4BLw3eJyf2vEAyw2ETSqg5VBL1fNrlHAQO7p7ZzCYTHME6iRp1",
		"$y$jFT$0123456789abcdef$DYe.xGroU4Z4Ik0GuQULaEeoxCOS7MfKcL.WEiOxeB/",
	} {
		c := validConfig(t, EncNone, "uefi")
		c.AdminPasswordHash = h
		if err := c.Validate(); err != nil {
			t.Errorf("hash %q: %v", h, err)
		}
	}
	for _, u := range []string{"boxadmin", "ubuntu", "owner"} {
		c := validConfig(t, EncNone, "uefi")
		c.AdminUser = u
		if err := c.Validate(); err != nil {
			t.Errorf("user %q: %v", u, err)
		}
	}
	for _, u := range []string{"https://releases.example.com/a.tgz", "http://10.0.2.2:7600/agentbox-0.0.1-gate.tgz",
		"https://releases.example.com:65535/a.tgz", "http://10.0.2.2:1/a.tgz"} {
		c := validConfig(t, EncNone, "uefi")
		c.Dev, c.ReleaseURL = true, u
		if err := c.Validate(); err != nil {
			t.Errorf("--dev release url %q: %v", u, err)
		}
	}
	for _, u := range []string{"http://192.168.1.10", "http://192.168.1.10:1/tang", "http://192.168.1.10:65535"} {
		c := validConfig(t, EncTPM2Tang, "uefi")
		c.TangURL = u
		if err := c.Validate(); err != nil {
			t.Errorf("tang url %q: %v", u, err)
		}
	}
}

// TestDiskGuard runs the rendered early-commands[0] under dash against a fake sysfs, /dev/disk/by-id and udevadm.
func TestDiskGuard(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	v, err := validConfig(t, EncNone, "uefi").view()
	if err != nil {
		t.Fatal(err)
	}
	const S = "Samsung_SSD_870_EVO_500GB_S4EVNX0N123456"
	run := func(t *testing.T, disks map[string]string, links map[string]string) error {
		root := t.TempDir()
		for _, d := range []string{"bin", "block", "byid", "class", "devs", "serials"} {
			os.MkdirAll(filepath.Join(root, d), 0o755)
		}
		os.WriteFile(filepath.Join(root, "bin/udevadm"), []byte("#!/bin/sh\n[ \"$1\" = settle ] && exit 0\nfor a; do p=$a; done\nf=\""+root+"/serials/${p##*/}\"; [ -f \"$f\" ] && cat \"$f\"; exit 0\n"), 0o755)
		for d, s := range disks {
			os.MkdirAll(filepath.Join(root, "block", d), 0o755)
			os.WriteFile(filepath.Join(root, "serials", d), []byte(s), 0o644)
			os.MkdirAll(filepath.Join(root, "devs", d, d+"p1"), 0o755)
			os.WriteFile(filepath.Join(root, "devs", d, d+"p1", "partition"), nil, 0o644)
			os.Symlink(filepath.Join(root, "devs", d), filepath.Join(root, "class", d))
			os.Symlink(filepath.Join(root, "devs", d, d+"p1"), filepath.Join(root, "class", d+"p1"))
		}
		for name, target := range links {
			os.WriteFile(filepath.Join(root, target), nil, 0o644)
			os.Symlink(filepath.Join(root, target), filepath.Join(root, "byid", name))
		}
		cmd := strings.NewReplacer("/sys/block/", root+"/block/", "/dev/disk/by-id/", root+"/byid/", "/sys/class/block/", root+"/class/").Replace(v.Early[0])
		c := exec.Command(dash, "-c", cmd)
		c.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"))
		return c.Run()
	}
	ok := map[string]string{"nvme-" + S: "nvme0n1", "nvme-" + S + "-part1": "nvme0n1p1"}
	if err := run(t, map[string]string{"nvme0n1": S, "vdb": ""}, ok); err != nil {
		t.Errorf("unique disk rejected: %v", err)
	}
	if run(t, map[string]string{"nvme0n1": "other"}, nil) == nil {
		t.Error("no matching disk accepted")
	}
	if run(t, map[string]string{"nvme0n1": S, "sda": S}, ok) == nil {
		t.Error("duplicate ID_SERIAL accepted")
	}
	collide := map[string]string{"nvme-" + S: "nvme0n1", "usb-X_" + S + "-0:0": "sdb"}
	if run(t, map[string]string{"nvme0n1": S, "sdb": "usb"}, collide) == nil {
		t.Error("by-id substring collision accepted")
	}
}

// lateLines is the part of the rendered late-commands from the line that starts with from to the one that ends with to, with
// each old, new pair of paths swapped, run under dash -eu.
func lateLines(t *testing.T, c *Config, from, to string, paths ...string) (string, error) {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\n      (` + regexp.QuoteMeta(from) + `.*?` + regexp.QuoteMeta(to) + `)\n`).FindSubmatch(out)
	if m == nil {
		t.Fatalf("no late-commands from %q to %q", from, to)
	}
	b, err := exec.Command(dash, "-euc", strings.NewReplacer(paths...).Replace(string(m[1]))).CombinedOutput()
	return string(b), err
}

// TestESPLine: the install fails unless fstab's one ESP line has nofail and an fsck pass, and the box has the fsck for it
// (#742).
func TestESPLine(t *testing.T) {
	const line = "# /boot/efi was on /dev/nvme0n1p1 during curtin installation\n/dev/disk/by-uuid/B4E7-F7D1 /boot/efi vfat nofail 0 1\n" // as curtin writes it
	for _, tc := range []struct {
		fstab    string
		fsck, ok bool
	}{
		{"UUID=a / btrfs noatime 0 1\n" + line, true, true},
		{"UUID=E /boot/efi vfat umask=0077,nofail,x 0 2\n", true, true},
		{line, false, false},
		{"UUID=E /boot/efi vfat defaults 0 1\n", true, false},
		{"UUID=E /boot/efi vfat nofailx 0 1\n", true, false},
		{"UUID=E /boot/efi vfat nofail 0 0\n", true, false},
		{"UUID=E /boot/efi vfat nofail\n", true, false},
		{line + line, true, false},
		{"#UUID=E /boot/efi vfat nofail 0 1\n", true, false},
		{"UUID=a / btrfs nofail 0 1\n", true, false},
	} {
		root := t.TempDir()
		os.WriteFile(filepath.Join(root, "fstab"), []byte(tc.fstab), 0o644)
		if tc.fsck {
			os.MkdirAll(filepath.Join(root, "usr/sbin"), 0o755)
			os.WriteFile(filepath.Join(root, "usr/sbin/fsck.vfat"), nil, 0o755)
		}
		if out, err := lateLines(t, validConfig(t, EncNone, "uefi"), `awk '$1!~/^#/ && $2=="/boot/efi"`, "fsck.vfat ]", "/tmp/fstab", root+"/fstab", "$G", root); (err == nil) != tc.ok {
			t.Errorf("fstab %q, fsck.vfat %v: %v, %s", tc.fstab, tc.fsck, err, out)
		}
	}
}

// TestBootDisk: a BIOS install records the disk that it is on, by a by-id link that leads to the whole disk, and its serial
// (#742). A disk with no such link fails the install.
func TestBootDisk(t *testing.T) {
	root, err := filepath.EvalSymlinks(t.TempDir()) // readlink -f must not leave the fake root (macOS /var -> /private/var)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"bin", "dev/disk/by-id", "target/@var_lib_agentbox"} {
		os.MkdirAll(filepath.Join(root, d), 0o755)
	}
	for _, d := range []string{"sda", "sda3", "sdb"} {
		os.WriteFile(filepath.Join(root, "dev", d), nil, 0o644)
	}
	os.WriteFile(filepath.Join(root, "bin/lsblk"), []byte("#!/bin/sh\ncase \"$2 $3\" in \"PKNAME "+root+"/dev/sda3\") echo sda ;; \"SERIAL "+root+"/dev/sda\") printf '%s\\n' 'S4EV 0N\\c1' ;; *) exit 1 ;; esac\n"), 0o755)
	t.Setenv("PATH", filepath.Join(root, "bin")+":"+os.Getenv("PATH"))
	for _, enc := range []string{EncNone, EncTPM2} {
		run := func() (string, error) {
			return lateLines(t, validConfig(t, enc, "bios"), "D=/dev/$(lsblk", "control/boot-disk", "/target/", root+"/target/", "/dev/", root+"/dev/",
				`"$DEV"`, root+"/dev/sda3", `"$LUKSDEV"`, root+"/dev/sda3")
		}
		link := func(name, dev string) {
			os.Symlink(filepath.Join(root, "dev", dev), filepath.Join(root, "dev/disk/by-id", name))
		}
		link("ata-other", "sdb")
		link("ata-x-part3", "sda3")
		if out, err := run(); err == nil {
			t.Errorf("%s: no link to the disk, and the install goes on: %s", enc, out)
		}
		link("ata-x", "sda")
		link("wwn-1", "sda")
		if out, err := run(); err != nil {
			t.Fatalf("%s: %v, %s", enc, err, out)
		}
		control := filepath.Join(root, "target/@var_lib_agentbox/control")
		b, err := os.ReadFile(filepath.Join(control, "boot-disk"))
		if want := filepath.Join(root, "dev/disk/by-id/ata-x") + " S4EV 0N\\c1\n"; string(b) != want {
			t.Errorf("%s: %q, %v, want %q", enc, b, err, want)
		}
		os.RemoveAll(control)
		os.RemoveAll(filepath.Join(root, "dev/disk/by-id"))
		os.Mkdir(filepath.Join(root, "dev/disk/by-id"), 0o755)
	}
}

// TestGrub09 runs the rendered 09_agentbox under dash: oldest generation first, numeric fallback, hostile names skipped.
func TestGrub09(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := Render(validConfig(t, EncNone, "uefi"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<<'G9'\n(.*?)\n      G9\n`).FindSubmatch(out)
	if m == nil {
		t.Fatal("09_agentbox heredoc not found")
	}
	script := regexp.MustCompile(`(?m)^      `).ReplaceAll(m[1], nil)
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "bin"), 0o755)
	os.WriteFile(filepath.Join(root, "bin/grub-probe"), []byte("#!/bin/sh\necho UUID\n"), 0o755)
	for _, g := range []string{"gen-1", "gen-2", "gen-10", "genX"} {
		for _, k := range []string{"7.0.0-43-generic", "7.0.0-44-generic", "bad'name"} {
			d := filepath.Join(root, "bp/agentbox/gens", g)
			os.MkdirAll(d, 0o755)
			os.WriteFile(filepath.Join(d, "vmlinuz-"+k), nil, 0o644)
			os.WriteFile(filepath.Join(d, "initrd.img-"+k), nil, 0o644)
		}
	}
	script = bytes.Replace(script, []byte("BP=/bootpart"), []byte("BP="+root+"/bp"), 1)
	c := exec.Command(dash, "-c", string(script))
	c.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"))
	got, err := c.Output()
	if err != nil {
		t.Fatal(err)
	}
	ids := regexp.MustCompile(`--id '(agentbox-[^']+)'`).FindAllSubmatch(got, -1)
	var order []string
	for _, id := range ids {
		order = append(order, string(id[1]))
	}
	want := "agentbox-gen-1-7.0.0-44-generic agentbox-gen-1-7.0.0-43-generic agentbox-gen-2-7.0.0-44-generic agentbox-gen-2-7.0.0-43-generic agentbox-gen-10-7.0.0-44-generic agentbox-gen-10-7.0.0-43-generic"
	if strings.Join(order, " ") != want {
		t.Fatalf("entries %v, want %s", order, want)
	}
	if !bytes.Contains(got, []byte(`if [ "${saved_entry}" = "agentbox-gen-10-7.0.0-43-generic" ]; then set agentbox_known=1; if [ -n "${boot_once}" ]; then set fallback=5; fi; fi`)) {
		t.Fatalf("missing numeric fallback for index 5:\n%s", got)
	}
	if bytes.Contains(got, []byte("rd.luks.uuid")) || bytes.Contains(got, []byte("set default")) {
		t.Fatalf("no crypttab and no committed file: want neither rd.luks.uuid nor a default:\n%s", got)
	}

	// encrypted modes: rd.luks.uuid from the croot crypttab line; the committed file names the empty-grubenv default
	os.WriteFile(filepath.Join(root, "crypttab"), []byte("croot UUID=40c5699d-54cf-46bb-a07e-4adf9e3629c7 none luks,x-initrd.attach,timeout=300s\n"), 0o644)
	os.WriteFile(filepath.Join(root, "bp/agentbox/committed"), []byte("agentbox-gen-2-7.0.0-44-generic\n"), 0o644)
	script = bytes.Replace(script, []byte("/etc/crypttab"), []byte(root+"/crypttab"), -1)
	c = exec.Command(dash, "-c", string(script))
	c.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"))
	if got, err = c.Output(); err != nil {
		t.Fatal(err)
	}
	if n := bytes.Count(got, []byte(" rootflags=subvol=@")); n != 6 || bytes.Count(got, []byte(" rd.luks.uuid=40c5699d-54cf-46bb-a07e-4adf9e3629c7 rootflags=subvol=@")) != n {
		t.Fatalf("every entry needs rd.luks.uuid:\n%s", got)
	}
	if !bytes.HasPrefix(got, []byte("set agentbox_known=\n")) || !bytes.HasSuffix(got, []byte(`if [ -z "${boot_once}" ]; then if [ -z "${agentbox_known}" ]; then set default="agentbox-gen-2-7.0.0-44-generic"; fi; fi`+"\n")) {
		t.Fatalf("missing the committed fallback:\n%s", got)
	}
	// What GRUB boots with these lines, modelled under dash: 00_header (GRUB_DEFAULT=saved) loads every grubenv value,
	// then sets default to next_entry (a one-shot boot) or to saved_entry. An id no entry has boots entry 0. A
	// saved_entry that names no entry, damaged or a deleted generation's, must boot the committed entry, as an empty one
	// does: on entry 0 the boot deadline reboots into entry 0 again, forever (#215).
	cfg := regexp.MustCompile(`(?ms)^menuentry .*?^\}\n`).ReplaceAll(got, nil)  // the entries' bodies
	cfg = regexp.MustCompile(`\bset ([a-z_]+)=`).ReplaceAll(cfg, []byte("$1=")) // GRUB's set is an sh assignment
	const committed, trial = "agentbox-gen-2-7.0.0-44-generic", "agentbox-gen-10-7.0.0-44-generic"
	for _, tc := range []struct {
		grubenv        []string
		boot, fallback string
	}{
		{nil, committed, ""}, // an empty or lost grubenv
		{[]string{"saved_entry=" + committed}, committed, ""},
		{[]string{"saved_entry=agentbox-gen-1-7.0.0-43-generic"}, "agentbox-gen-1-7.0.0-43-generic", ""},
		{[]string{"saved_entry=agentbox-gen-2-7.0.0-44-generi"}, committed, ""},  // damaged
		{[]string{"saved_entry=agentbox-gen-3-7.0.0-44-generic"}, committed, ""}, // a deleted generation
		{[]string{"saved_entry=x", "agentbox_known=1"}, committed, ""},           // load_env loads any name
		{[]string{"next_entry=" + trial, "saved_entry=" + committed}, trial, committed},
	} {
		c = exec.Command(dash, "-c", `if [ -n "${next_entry}" ]; then default=$next_entry boot_once=true; else default=$saved_entry; fi`+
			"\n"+string(cfg)+`echo "$default"; echo "$fallback"`)
		c.Env = append([]string{"PATH=" + os.Getenv("PATH")}, tc.grubenv...)
		b, err := c.Output()
		if err != nil {
			t.Fatalf("grubenv %q: %v", tc.grubenv, err)
		}
		v, boot, fallback := strings.Split(string(b), "\n"), order[0], ""
		if slices.Contains(order, v[0]) {
			boot = v[0]
		}
		if i, err := strconv.Atoi(v[1]); err == nil {
			fallback = order[i]
		}
		if boot != tc.boot || fallback != tc.fallback {
			t.Errorf("grubenv %q: GRUB boots %s (fallback %q), want %s (fallback %q)", tc.grubenv, boot, fallback, tc.boot, tc.fallback)
		}
	}
	for _, bad := range []string{"", "Ubuntu\n", "agentbox-gen-2-7.0'x\n"} {
		os.WriteFile(filepath.Join(root, "bp/agentbox/committed"), []byte(bad), 0o644)
		c = exec.Command(dash, "-c", string(script))
		c.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"))
		if out, err := c.Output(); err == nil {
			t.Errorf("committed %q accepted:\n%s", bad, out)
		}
	}
}

// TestBootDeadline runs the rendered agentbox-boot-deadline under dash: it reboots unless the booted entry is
// saved_entry or, with an empty grubenv, the committed one. It looks again under gens' flock, so a commit that ends while
// it waits keeps the box up, and a writer that never ends doesn't.
func TestBootDeadline(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := Render(validConfig(t, EncTPM2, "uefi"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<<'BD'\n(.*?)\n      BD\n`).FindSubmatch(out)
	if m == nil {
		t.Fatal("agentbox-boot-deadline heredoc not found")
	}
	root := t.TempDir()
	script := string(regexp.MustCompile(`(?m)^      `).ReplaceAll(m[1], nil))
	for old, new := range map[string]string{
		"#!/bin/sh":                    "#!" + dash,
		"/boot/grub/grubenv":           root + "/grubenv",
		"/bootpart/agentbox/committed": root + "/committed",
		" /var/lib/agentbox/os/lock ":  " " + root + "/lock ",
	} {
		if !strings.Contains(script, old) {
			t.Fatalf("agentbox-boot-deadline has no %q", old)
		}
		script = strings.ReplaceAll(script, old, new)
	}
	os.MkdirAll(filepath.Join(root, "bin"), 0o755)
	os.WriteFile(filepath.Join(root, "deadline"), []byte(script+"\n"), 0o755)
	for name, body := range map[string]string{
		"findmnt":   "echo /@gen-2",
		"uname":     "echo 7.0.0-44-generic",
		"systemctl": "echo \"$LOCKED$*\" > " + root + "/rebooted",
		// flock -w 300 LOCK COMMAND now: $HELD says what the writer that holds the lock does while the deadline waits
		"flock": "[ \"$1 $2 $3\" = '-w 300 " + root + "/lock' ] || exit 64\nshift 3\ncase $HELD in\n" +
			"commits) echo saved_entry=agentbox-gen-2-7.0.0-44-generic > " + root + "/grubenv ;;\n" +
			"hangs) exit 1 ;;\nesac\nLOCKED='locked ' exec \"$@\"",
	} {
		os.WriteFile(filepath.Join(root, "bin", name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
	}
	const booted = "agentbox-gen-2-7.0.0-44-generic\n"
	for _, tc := range []struct{ name, grubenv, committed, held, reboot string }{
		{"committed", "saved_entry=" + booted, booted, "hangs", ""},
		{"trial", "saved_entry=agentbox-gen-1-7.0.0-43-generic\n", "agentbox-gen-1-7.0.0-43-generic\n", "", "locked reboot --force\n"},
		{"a commit ends while it waits", "saved_entry=agentbox-gen-1-7.0.0-43-generic\n", "agentbox-gen-1-7.0.0-43-generic\n", "commits", ""},
		{"a writer never ends", "saved_entry=agentbox-gen-1-7.0.0-43-generic\n", "agentbox-gen-1-7.0.0-43-generic\n", "hangs", "reboot --force\n"},
		{"other kernel of the committed generation", "saved_entry=agentbox-gen-2-7.0.0-43-generic\n", "agentbox-gen-2-7.0.0-43-generic\n", "", "locked reboot --force\n"},
		{"empty grubenv, booted the committed one", "", booted, "hangs", ""},
		{"empty grubenv, no committed file", "", "", "", "locked reboot --force\n"},
	} {
		os.Remove(filepath.Join(root, "rebooted"))
		os.Remove(filepath.Join(root, "committed"))
		os.WriteFile(filepath.Join(root, "grubenv"), []byte("# GRUB Environment Block\n"+tc.grubenv+"#####\n"), 0o644)
		if tc.committed != "" {
			os.WriteFile(filepath.Join(root, "committed"), []byte(tc.committed), 0o644)
		}
		c := exec.Command(filepath.Join(root, "deadline"))
		c.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"), "AGENTBOX_BOOT_DEADLINE_SEC=0", "HELD="+tc.held)
		c.Run()
		if got, _ := os.ReadFile(filepath.Join(root, "rebooted")); string(got) != tc.reboot {
			t.Errorf("%s: ran %q, want %q", tc.name, got, tc.reboot)
		}
	}
}

// Firstboot starts by hand what a boot starts: its own boot was planned before install.sh enabled the units (#218). A unit
// it left out would wait for the next reboot, and until then health would alert that an enabled unit does not run (#741).
func TestFirstbootStartsEveryUnit(t *testing.T) {
	out, err := Render(validConfig(t, EncNone, "uefi"))
	if err != nil {
		t.Fatal(err)
	}
	var started []string
	for _, l := range regexp.MustCompile(`(?m)^ *systemctl start (.*)$`).FindAllStringSubmatch(string(out), -1) {
		started = append(started, strings.Fields(l[1])...)
	}
	units, err := filepath.Glob("../../systemd/*")
	if err != nil || len(units) == 0 {
		t.Fatalf("the release's units: %d, %v", len(units), err)
	}
	for _, u := range units {
		b, err := os.ReadFile(u)
		if err != nil {
			t.Fatal(err)
		}
		for _, by := range regexp.MustCompile(`(?m)^WantedBy=(.*)$`).FindAllStringSubmatch(string(b), -1) {
			if !slices.Contains(started, filepath.Base(u)) && !slices.Contains(started, by[1]) {
				t.Errorf("firstboot starts neither %s nor %s, which wants it", filepath.Base(u), by[1])
			}
		}
	}
}

// TestFirstbootFirewallFirst runs the rendered agentbox-firstboot under dash, with fakes for the box's commands. The
// firewall and the health timer need nothing reconcile writes, so they start right after install.sh: a failing
// reconcile or mark-last-good ends the run under set -e, and firstboot then retries every 60 s with no reboot, so a
// later start would leave the box with no input chain and no fwcheck all that time (#218). A pending os apply trial
// is health's to commit, after its checks: mark-last-good would commit it with none (#215).
func TestFirstbootFirewallFirst(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := Render(validConfig(t, EncNone, "uefi"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)<<'FB'\n(.*?)\n      FB\n`).FindSubmatch(out)
	if m == nil {
		t.Fatal("agentbox-firstboot heredoc not found")
	}
	// the admin joins agentbox-admin after the firewall starts and before reconcile, whose sshd check reads the group
	start := []string{"install.sh --from-firstboot", "systemctl start agentbox-firewall.service agentbox-health.timer",
		"usermod -a -G agentbox-admin boxadmin", "systemctl start agentbox-reconcile.service", "agentbox os mark-last-good",
		"systemctl start agentbox-rootd.service",
		"systemctl start agentbox-modprobe.service agentbox-auditd.service agentboxd.service agentbox-keys.service ntfy.service sockets.target timers.target",
		"systemctl start --no-block agentbox-llm@decide.service"}
	for _, tc := range []struct {
		fail    string
		pending bool
		want    []string
	}{{"usermod", false, start[:3]}, {"reconcile", false, start[:4]}, {"mark-last-good", false, start[:5]}, {"", false, start},
		{"", true, slices.Delete(slices.Clone(start), 4, 5)}} {
		root := t.TempDir()
		if tc.pending { // where os apply records its trial
			os.MkdirAll(filepath.Join(root, gens.StateDir), 0o700)
			os.WriteFile(filepath.Join(root, gens.StateDir, "pending.json"), []byte("{}\n"), 0o600)
		}
		script := strings.NewReplacer("/etc/agentbox-firstboot.env", root+"/etc/agentbox-firstboot.env",
			"D=/run/agentbox-firstboot", "D="+root+"/run/agentbox-firstboot", "/var/lib/agentbox/", root+"/var/lib/agentbox/").
			Replace(string(regexp.MustCompile(`(?m)^      `).ReplaceAll(m[1], nil)))
		for _, p := range []string{"/etc/", "/run/", "/var/"} { // the run below must write only under root
			if strings.Contains(strings.ReplaceAll(script, root+"/", "@"), p) {
				t.Fatalf("firstboot names %s outside the paths moved into the temp dir", p)
			}
		}
		for _, d := range []string{"bin", "etc", "run/agentbox-firstboot", "var/lib/agentbox/current/bin"} {
			os.MkdirAll(filepath.Join(root, d), 0o755)
		}
		os.WriteFile(filepath.Join(root, "etc/agentbox-firstboot.env"), []byte("AGENTBOX_RELEASE_URL=https://releases.example.com/ab.tgz\n"+
			"AGENTBOX_RELEASE_SHA256="+testSHA+"\nAGENTBOX_MINISIGN_PUBKEY=RWQ"+strings.Repeat("A", 53)+"\n"), 0o644)
		for name, body := range map[string]string{
			"bin/findmnt": "echo /dev/vda3", "bin/mount": ":", "bin/umount": ":", "bin/minisign": ":",
			"bin/curl":      `for a; do [ "$p" = -o ] && : > "$a"; p=$a; done`,
			"bin/sha256sum": "echo '" + testSHA + "  '\"$1\"",
			"bin/tar":       `for a; do [ "$p" = -C ] && d=$a; p=$a; done; printf '#!/bin/sh\necho "install.sh $*" >> "$TRACE"\n' > "$d/install.sh" && chmod 0755 "$d/install.sh"`,
			"bin/systemctl": `echo "systemctl $*" >> "$TRACE"; [ "$*" != "start agentbox-reconcile.service" ] || [ "$FAIL" != reconcile ]`,
			"bin/usermod":   `echo "usermod $*" >> "$TRACE"; [ "$FAIL" != usermod ]`,
			// the release's binary, at the path firstboot runs it from
			"var/lib/agentbox/current/bin/agentbox": `echo "agentbox $*" >> "$TRACE"; [ "$FAIL" != mark-last-good ]`,
		} {
			os.WriteFile(filepath.Join(root, name), []byte("#!/bin/sh\n"+body+"\n"), 0o755)
		}
		c := exec.Command(dash, "-c", script)
		c.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"), "TRACE="+root+"/trace", "FAIL="+tc.fail)
		got, err := c.CombinedOutput()
		if (err == nil) != (tc.fail == "") {
			t.Fatalf("%s failing: firstboot exit %v\n%s", tc.fail, err, got)
		}
		b, _ := os.ReadFile(filepath.Join(root, "trace"))
		if trace := strings.Split(strings.TrimSpace(string(b)), "\n"); !slices.Equal(trace, tc.want) {
			t.Errorf("%s failing, trial pending %v: firstboot ran\n%s\nwant\n%s", tc.fail, tc.pending, b, strings.Join(tc.want, "\n"))
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/agentbox/.firstboot-done")); (err == nil) != (tc.fail == "") {
			t.Errorf("%s failing: .firstboot-done: %v", tc.fail, err)
		}
	}
}

func TestWriteNoCloudAndISO(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "seed")
	c := validConfig(t, EncNone, "uefi")
	if err := WriteNoCloud(c, dir, time.Unix(1762800000, 0)); err != nil {
		t.Fatal(err)
	}
	md, _ := os.ReadFile(filepath.Join(dir, "meta-data"))
	if string(md) != "instance-id: agentbox-agentbox-1762800000\n" {
		t.Fatalf("meta-data = %q", md)
	}
	for _, p := range []string{dir, filepath.Join(dir, "user-data")} {
		if fi, err := os.Stat(p); err != nil || fi.Mode().Perm()&0o077 != 0 {
			t.Fatalf("%s must be private, got %v %v", p, fi.Mode(), err)
		}
	}
	x, err := exec.LookPath("xorriso")
	if err != nil {
		t.Skip("xorriso not installed")
	}
	// xorriso creates its output under the umask: this wrapper fails unless xorriso wrote into a file already 0600
	bin := t.TempDir()
	shim := "#!/bin/sh\numask 022\n'" + x + "' \"$@\" || exit\nfor a; do [ \"$p\" = -o ] && o=$a; p=$a; done\n" +
		"case $(ls -l \"$o\") in -rw-------*) ;; *) ls -l \"$o\" >&2; exit 3 ;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "xorriso"), []byte(shim), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	iso := filepath.Join(filepath.Dir(dir), "seed.iso") // README layout: --out seed --iso seed.iso
	if err := os.WriteFile(iso, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(iso) // a reader who opened an earlier, world-readable seed.iso
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	if err := BuildCidataISO(t.TempDir(), iso); err == nil {
		t.Fatal("BuildCidataISO without user-data succeeded")
	}
	if b, _ := os.ReadFile(iso); string(b) != "old" {
		t.Fatalf("a failed build replaced the earlier ISO (%d bytes)", len(b))
	}
	if err := BuildCidataISO(dir, iso); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(iso); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Fatalf("iso mode %v, want 0600", fi.Mode())
	}
	if b, _ := io.ReadAll(old); string(b) != "old" {
		t.Fatalf("the build wrote %d bytes into the inode an earlier reader holds open", len(b))
	}
	if ents, _ := os.ReadDir(filepath.Dir(dir)); len(ents) != 2 {
		t.Fatalf("temp file left next to the ISO: %v", ents)
	}
	link := filepath.Join(t.TempDir(), "seed.iso")
	if err := os.Symlink(iso, link); err != nil {
		t.Fatal(err)
	}
	if err := BuildCidataISO(dir, link); err == nil {
		t.Fatal("BuildCidataISO replaced a symlink instead of refusing it")
	}
	out, _ := exec.Command(x, "-indev", iso, "-pvd_info", "-find", "/", "-type", "f").CombinedOutput()
	for _, w := range []string{"Volume Id    : cidata", "'/user-data'", "'/meta-data'"} {
		if !bytes.Contains(out, []byte(w)) {
			t.Fatalf("iso missing %q:\n%s", w, out)
		}
	}
}

// TestWriteNoCloudRefusesSharedDir: a local user who can write to the output dir, or to a directory above it, could
// swap user-data before the ISO is built, so WriteNoCloud refuses those dirs and writes nothing (#218).
func TestWriteNoCloudRefusesSharedDir(t *testing.T) {
	c := validConfig(t, EncNone, "uefi")
	write := func(t *testing.T, dir, why string) {
		t.Helper()
		err := WriteNoCloud(c, dir, time.Unix(0, 0))
		if why == "" && err != nil {
			t.Errorf("WriteNoCloud(%s): %v", dir, err)
		}
		if why != "" && (err == nil || !strings.Contains(err.Error(), why)) {
			t.Errorf("WriteNoCloud(%s): %v, want it refused: %s", dir, err, why)
		}
		if _, err := os.Lstat(filepath.Join(dir, "user-data")); (err == nil) != (why == "") {
			t.Errorf("WriteNoCloud(%s): user-data %v", dir, err)
		}
	}
	mkdir := func(t *testing.T, dir string, mode os.FileMode) string {
		t.Helper()
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil { // past the umask
			t.Fatal(err)
		}
		r, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, m := range []os.FileMode{0o777, 0o770, 0o702} {
		d := filepath.Join(t.TempDir(), "seed")
		mkdir(t, d, m)
		write(t, d, d+" is writable by others")
	}
	link := filepath.Join(t.TempDir(), "seed")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	write(t, link, "not a directory")
	// anyone can rename a fresh dir away from a parent everyone can write to, but not from a sticky one, as /tmp is.
	// Group write above it is let through: macOS volumes often come group-writable.
	shared := mkdir(t, filepath.Join(t.TempDir(), "shared"), 0o777)
	write(t, filepath.Join(shared, "seed"), shared+" is writable by others")
	write(t, filepath.Join(mkdir(t, filepath.Join(t.TempDir(), "sticky"), 0o777|os.ModeSticky), "seed"), "")
	write(t, filepath.Join(mkdir(t, filepath.Join(t.TempDir(), "group"), 0o775), "seed"), "")
	// recovery.PrivateDir makes the check; its tests cover a dir, or a directory above it, that another user owns
}

// TestBuildCidataISORefusesSharedDir: a local user who can write to the ISO's directory, or to a directory above it,
// could swap the finished ISO before it goes on a stick, so BuildCidataISO refuses those and leaves no file there. A
// sticky directory, as /tmp is, passes: no one else can rename or delete the ISO in it (#387).
func TestBuildCidataISORefusesSharedDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "seed")
	if err := WriteNoCloud(validConfig(t, EncNone, "uefi"), dir, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	mkdir := func(t *testing.T, p string, mode os.FileMode) string {
		t.Helper()
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // past the umask
			t.Fatal(err)
		}
		r, err := filepath.EvalSymlinks(p)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	shared := mkdir(t, filepath.Join(t.TempDir(), "shared"), 0o777)
	own := mkdir(t, filepath.Join(shared, "own"), 0o700)
	// a symlink in shared, which anyone could point elsewhere once the check is done, to a private dir; and a link of
	// the caller's, in a private dir, that leads through it
	priv := mkdir(t, filepath.Join(t.TempDir(), "priv"), 0o700)
	link, hop := filepath.Join(shared, "link"), filepath.Join(mkdir(t, filepath.Join(t.TempDir(), "hop"), 0o700), "hop")
	for l, target := range map[string]string{link: priv, hop: link} {
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range []string{shared, own, link, hop} {
		iso := filepath.Join(d, "seed.iso")
		if err := BuildCidataISO(dir, iso); err == nil || !strings.Contains(err.Error(), shared+" is writable by others") {
			t.Errorf("BuildCidataISO(%s): %v, want it refused: %s is writable by others", iso, err, shared)
		}
	}
	for d, want := range map[string]int{shared: 2, own: 0, priv: 0} { // shared holds own and link
		if ents, _ := os.ReadDir(d); len(ents) != want {
			t.Errorf("the refused builds left %d entries in %s, want %d", len(ents), d, want)
		}
	}
	if _, err := exec.LookPath("xorriso"); err != nil {
		t.Skip("xorriso not installed")
	}
	iso := filepath.Join(mkdir(t, filepath.Join(t.TempDir(), "sticky"), 0o777|os.ModeSticky), "seed.iso")
	if err := BuildCidataISO(dir, iso); err != nil {
		t.Errorf("BuildCidataISO(%s) in a sticky dir: %v", iso, err)
	} else if fi, err := os.Stat(iso); err != nil || fi.Size() == 0 {
		t.Errorf("no ISO at %s: %v", iso, err)
	}
}

// TestInstallerOpenSSLLine runs the seed's own openssl line and opens the result with `agentbox recovery decrypt`'s code.
func TestInstallerOpenSSLLine(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	if v, _ := exec.Command(openssl, "version").Output(); bytes.HasPrefix(v, []byte("LibreSSL")) {
		t.Skip("LibreSSL lacks OAEP-SHA256")
	}
	dir := t.TempDir()
	priv, pub, _, err := recovery.GenerateKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	c := validConfig(t, EncTPM2, "uefi")
	c.RecoveryPubPEM, _ = os.ReadFile(pub)
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	i := bytes.Index(out, []byte("openssl pkeyutl"))
	j := bytes.Index(out[i:], []byte("recovery.bin"))
	if i < 0 || j < 0 {
		t.Fatal("openssl line not found")
	}
	key, bin := filepath.Join(dir, "luks.key"), filepath.Join(dir, "recovery.bin")
	secret := []byte("012345678901234567890123456789012345678901234567") // installer keyfile: 48 digits, no newline
	os.WriteFile(key, secret, 0o600)
	line := strings.NewReplacer("/run/agentbox-recovery.pub", pub, "/run/agentbox-luks.key", key,
		"/mnt/new/bootpart/agentbox/recovery.bin", bin).Replace(string(out[i : i+j+len("recovery.bin")]))
	if msg, err := exec.Command("sh", "-c", line).CombinedOutput(); err != nil {
		t.Fatalf("installer openssl line failed: %v: %s", err, msg) // fail, don't skip
	}
	ct, _ := os.ReadFile(bin)
	privPEM, _ := os.ReadFile(priv)
	if got, err := recovery.Decrypt(privPEM, ct); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("recovery decrypt can't open the installer's recovery.bin: %v", err)
	}
}

func sshRSALine(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	str := func(b []byte) []byte {
		l := make([]byte, 4)
		binary.BigEndian.PutUint32(l, uint32(len(b)))
		return append(l, b...)
	}
	mpint := func(b []byte) []byte {
		if len(b) > 0 && b[0]&0x80 != 0 {
			b = append([]byte{0}, b...)
		}
		return str(b)
	}
	blob := append(append(str([]byte("ssh-rsa")), mpint(big.NewInt(int64(k.E)).Bytes())...), mpint(k.N.Bytes())...)
	return "ssh-rsa " + base64.StdEncoding.EncodeToString(blob) + " you@laptop"
}

func TestSSHRSAKeySize(t *testing.T) {
	for _, tc := range []struct {
		bits int
		ok   bool
	}{{2048, false}, {3072, true}} {
		c := validConfig(t, EncNone, "uefi")
		c.SSHKeys = append(c.SSHKeys, sshRSALine(t, tc.bits)) // after the ed25519 key that approver #1 needs
		if err := c.Validate(); (err == nil) != tc.ok {
			t.Errorf("ssh-rsa %d bits: err=%v, want ok=%v", tc.bits, err, tc.ok)
		}
	}
}

// sshWire concatenates fields as SSH wire strings (RFC 4251 §5: a uint32 length, then the bytes).
func sshWire(fields ...[]byte) []byte {
	var b []byte
	for _, f := range fields {
		b = binary.BigEndian.AppendUint32(b, uint32(len(f)))
		b = append(b, f...)
	}
	return b
}

// TestSSHKeyBlobs feeds Validate key lines whose blob sshd refuses as an authorized key (#215). Each bad blob here
// failed `ssh-keygen -l` (OpenSSH 10.5p1): a field longer than the bytes left, bytes left over, a key field that is
// wrong for the type. With only such a key, the box has no SSH login (allow-pw: false).
func TestSSHKeyBlobs(t *testing.T) {
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	point := map[string][]byte{}
	for name, c := range map[string]ecdh.Curve{"nistp256": ecdh.P256(), "nistp384": ecdh.P384(), "nistp521": ecdh.P521()} {
		k, err := c.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		point[name] = k.PublicKey().Bytes() // uncompressed: 0x04, x, y
	}
	p := point["nistp256"]
	offCurve := append(slices.Clone(p[:64]), p[64]^1)
	compressed := append([]byte{2 | p[64]&1}, p[1:33]...)
	e, n := []byte{1, 0, 1}, append([]byte{0}, bytes.Repeat([]byte{0xc5}, 384)...) // 65537 and a 3072-bit modulus
	sk, rsaT := []byte("sk-ssh-ed25519@openssh.com"), []byte("ssh-rsa")
	edBlob := sshWire([]byte("ssh-ed25519"), ed)
	ecBlob := func(curve string, pt []byte) []byte { return sshWire([]byte("ecdsa-sha2-"+curve), []byte(curve), pt) }
	line := func(blob []byte) string {
		return string(blob[4:4+binary.BigEndian.Uint32(blob)]) + " " + base64.StdEncoding.EncodeToString(blob) + " you@laptop"
	}
	good := map[string][]byte{
		"ssh-ed25519":    edBlob,
		"sk-ssh-ed25519": sshWire(sk, ed, []byte("ssh:")),
		"ecdsa nistp256": ecBlob("nistp256", p),
		"ecdsa nistp384": ecBlob("nistp384", point["nistp384"]),
		"ecdsa nistp521": ecBlob("nistp521", point["nistp521"]),
		"ssh-rsa 3072":   sshWire(rsaT, e, n),
		// sshd reads a C string (a NUL only at the end) and an mpint of up to 16384 bits in up to 2049 bytes
		"sk-ssh-ed25519, application ending in a NUL": sshWire(sk, ed, []byte("ssh:\x00")),
		"ssh-rsa 16384 bits in 2049 bytes":            sshWire(rsaT, e, append([]byte{0}, bytes.Repeat([]byte{0xc5}, 2048)...)),
	}
	for name, blob := range good {
		c := validConfig(t, EncNone, "uefi")
		c.SSHKeys = append(c.SSHKeys, line(blob))
		if err := c.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	bad := map[string][]byte{
		"ed25519 key length 31, 32 bytes follow": append(sshWire([]byte("ssh-ed25519")), append([]byte{0, 0, 0, 31}, ed...)...),
		"ed25519 key length 0xffffffff":          append(sshWire([]byte("ssh-ed25519")), append([]byte{0xff, 0xff, 0xff, 0xff}, ed...)...),
		"ed25519, then 4 more bytes":             append(slices.Clone(edBlob), 0, 0, 0, 0),
		"ecdsa without a point":                  sshWire([]byte("ecdsa-sha2-nistp256"), []byte("nistp256")),
		"ecdsa type, then 1 junk byte":           append(sshWire([]byte("ecdsa-sha2-nistp256")), 0),
		"ecdsa nistp256 naming nistp384":         sshWire([]byte("ecdsa-sha2-nistp256"), []byte("nistp384"), point["nistp384"]),
		"ecdsa nistp256 with a nistp384 point":   ecBlob("nistp256", point["nistp384"]),
		"ecdsa point off the curve":              ecBlob("nistp256", offCurve),
		"ecdsa compressed point":                 ecBlob("nistp256", compressed),
		"ecdsa, then 1 more byte":                append(ecBlob("nistp256", p), 0),
		"sk-ed25519 type, then 3 junk bytes":     append(sshWire(sk), 1, 2, 3),
		"sk-ed25519 without an application":      sshWire(sk, ed),
		"sk-ed25519 application with a NUL":      sshWire(sk, ed, []byte("ssh\x00:")),
		"sk-ed25519, then 4 more bytes":          append(sshWire(sk, ed, []byte("ssh:")), 0, 0, 0, 0),
		"rsa, then 1 more byte":                  append(sshWire(rsaT, e, n), 0),
		"rsa negative modulus":                   sshWire(rsaT, e, n[1:]),
		"rsa negative exponent":                  sshWire(rsaT, []byte{0x81, 0, 1}, n),
		"rsa modulus over 16384 bits":            sshWire(rsaT, e, append([]byte{1}, bytes.Repeat([]byte{0xc5}, 2048)...)),
		"rsa modulus in 2050 bytes":              sshWire(rsaT, e, append([]byte{0, 0}, bytes.Repeat([]byte{0xc5}, 2048)...)),
	}
	for name, blob := range bad {
		c := validConfig(t, EncNone, "uefi")
		c.SSHKeys = append(c.SSHKeys, line(blob))
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "ssh key") {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
}

// TestRenderedSeedsVerify runs hack/verify-seed.py (real YAML parse, structure asserts, dash -n on every script) on all six
// seeds with a disk serial and the four without one.
func TestRenderedSeedsVerify(t *testing.T) {
	var cmd []string
	if uv, err := exec.LookPath("uv"); err == nil {
		cmd = []string{uv, "run", "-q", "--with", "pyyaml", "python3", "-I"}
	} else if py, err := exec.LookPath("python3"); err == nil && exec.Command(py, "-c", "import yaml").Run() == nil {
		cmd = []string{py, "-I"}
	}
	if _, err := exec.LookPath("dash"); err != nil || cmd == nil {
		if os.Getenv("CI") != "" {
			t.Fatal("CI needs dash plus uv, or python3 with pyyaml, to verify seeds")
		}
		t.Skip("needs dash plus uv, or python3 with pyyaml")
	}
	for _, enc := range []string{EncTPM2Tang, EncTPM2, EncNone, EncAuto} {
		for _, boot := range []string{"uefi", "bios", ""} {
			if boot != "" && enc == EncAuto {
				continue
			}
			dir := t.TempDir()
			var c *Config
			if boot == "" {
				c = askConfig(t, enc)
			} else {
				c = validConfig(t, enc, boot)
			}
			if enc == EncNone {
				c.SSHFrom = []string{"192.168.1.0/24", "fd00::/8"}
			}
			if err := WriteNoCloud(c, dir, time.Unix(0, 0)); err != nil {
				t.Fatal(err)
			}
			args := append(append([]string{}, cmd[1:]...), filepath.Join("..", "..", "hack", "verify-seed.py"), filepath.Join(dir, "user-data"))
			if out, err := exec.Command(cmd[0], args...).CombinedOutput(); err != nil {
				t.Errorf("%s/%s: %v\n%s", enc, boot, err, out)
			}
		}
	}
}

// TestDracutHardware runs the rendered late-commands lines that record the root disk's driver chain and the box's
// watchdog driver under dash -eu, against a fake sysfs and fake modprobe and modinfo.
func TestDracutHardware(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := Render(validConfig(t, EncNone, "uefi"))
	if err != nil {
		t.Fatal(err)
	}
	const conf = "/mnt/new/etc/dracut.conf.d/90-agentbox.conf"
	m := regexp.MustCompile(`(?s)\n      (DRV=; P=.*?` + regexp.QuoteMeta(conf) + `)\n`).FindSubmatch(out)
	if m == nil {
		t.Fatal("driver chain and watchdog lines not found")
	}
	run := func(t *testing.T, watchdog, shared bool) string {
		root, err := filepath.EvalSymlinks(t.TempDir()) // readlink -f must not leave the fake root (macOS /var -> /private/var)
		if err != nil {
			t.Fatal(err)
		}
		// nvme behind a PCIe root port: the port's built-in driver has a module link but no initstate, and must not be recorded
		port := root + "/sys/devices/pci0000:00/0000:00:1c.0"
		dev := port + "/0000:01:00.0"
		for _, d := range []string{"bin", "dev", dev + "/nvme/nvme0/nvme0n1/nvme0n1p3", "sys/class/block", "sys/bus/pci/drivers/nvme", "sys/module/nvme",
			"sys/bus/pci/drivers/pcieport", "sys/module/pcieportdrv", "sys/bus/acpi/devices/QEMU0002:00", "sys/bus/pci/devices/0000:01:00.0",
			"sys/bus/pci/devices/0000:00:04.0"} {
			os.MkdirAll(filepath.Join(root, strings.TrimPrefix(d, root)), 0o755)
		}
		os.WriteFile(root+"/dev/nvme0n1p3", nil, 0o644)
		os.WriteFile(root+"/sys/module/nvme/initstate", []byte("live\n"), 0o644)
		part := dev + "/nvme/nvme0/nvme0n1/nvme0n1p3"
		if shared { // the disk says that it can have several controllers: only its subsystem names them
			subsys := root + "/sys/devices/virtual/nvme-subsystem/nvme-subsys0"
			part = subsys + "/nvme0n1/nvme0n1p3"
			os.MkdirAll(part, 0o755)
			os.Symlink(dev+"/nvme/nvme0", subsys+"/nvme0")
		}
		os.Symlink(part, root+"/sys/class/block/nvme0n1p3")
		os.Symlink(root+"/sys/bus/pci/drivers/nvme", dev+"/driver")
		os.Symlink(root+"/sys/module/nvme", root+"/sys/bus/pci/drivers/nvme/module")
		os.Symlink(root+"/sys/bus/pci/drivers/pcieport", port+"/driver")
		os.Symlink(root+"/sys/module/pcieportdrv", root+"/sys/bus/pci/drivers/pcieport/module")
		os.WriteFile(root+"/sys/bus/acpi/devices/QEMU0002:00/modalias", []byte("acpi:QEMU0002:\n"), 0o644) // sorts first and resolves to nothing
		os.WriteFile(root+"/sys/bus/pci/devices/0000:01:00.0/modalias", []byte("pci:v00001B36d00000010sv00001AF4sd00001100bc01sc08i02\n"), 0o644)
		if watchdog {
			os.WriteFile(root+"/sys/bus/pci/devices/0000:00:04.0/modalias", []byte("pci:v00008086d000025ABsv00001AF4sd00001100bc08sc80i00\n"), 0o644)
		}
		os.WriteFile(root+"/bin/modprobe", []byte("#!/bin/sh\ncase $2 in pci:v00008086d000025AB*) echo i6300esb ;; pci:v00001B36d00000010*) echo nvme ;; *) exit 1 ;; esac\n"), 0o755)
		os.WriteFile(root+"/bin/modinfo", []byte("#!/bin/sh\nshift 2; for m; do case $m in nvme) echo /lib/modules/7.0.0-43-generic/kernel/drivers/nvme/host/nvme.ko.zst ;;\n"+
			"i6300esb) echo /lib/modules/7.0.0-43-generic/kernel/drivers/watchdog/i6300esb.ko.zst ;; *) exit 1 ;; esac; done\n"), 0o755)
		script := strings.NewReplacer("/sys/", root+"/sys/", conf, root+"/90-agentbox.conf").Replace(string(m[1]))
		c := exec.Command(dash, "-euc", script)
		c.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"), "DEV="+root+"/dev/nvme0n1p3")
		if msg, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, msg)
		}
		b, _ := os.ReadFile(root + "/90-agentbox.conf")
		return string(b)
	}
	for _, tc := range []struct {
		watchdog, shared bool
		want             string
	}{{true, false, `force_drivers+=" i6300esb "`}, {false, false, `force_drivers+=" softdog "`}, {true, true, `force_drivers+=" i6300esb "`}} {
		got := run(t, tc.watchdog, tc.shared)
		for _, w := range []string{`hostonly="yes"`, `add_dracutmodules+=" btrfs "`, `add_drivers+=" nvme "`, tc.want} {
			if !strings.Contains(got, w+"\n") {
				t.Errorf("watchdog device %v, disk behind an NVMe subsystem %v: 90-agentbox.conf lacks %q:\n%s", tc.watchdog, tc.shared, w, got)
			}
		}
	}
}

// TestKernelSwap runs the rendered late-commands lines that replace the installer's leftover linux-image-unsigned-K
// with the signed linux-image-K under dash -eu, with a fake chroot: one apt call for every installed unsigned image,
// none (and no failure) when there is none, and all of it before the initrds are rebuilt.
func TestKernelSwap(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	out, err := Render(validConfig(t, EncTPM2, "uefi"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	var lines []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimPrefix(l, "      "); strings.HasPrefix(l, "U=$(chroot /mnt/new dpkg-query ") || strings.HasPrefix(l, `[ -z "$U" ] || `) {
			lines = append(lines, l)
		}
	}
	if len(lines) != 2 {
		t.Fatalf("kernel swap lines not found: %q", lines)
	}
	if i, j := strings.Index(s, lines[1]), strings.Index(s, "chroot /mnt/new dracut -f --regenerate-all"); j < 0 || i > j {
		t.Fatal("the kernel swap must run before dracut --regenerate-all")
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "apt.log")
	// dpkg-query -W -f '${db:Status-Abbrev}${Package}\n' prints "ii " for installed, "rc " for removed with config files
	os.WriteFile(filepath.Join(bin, "chroot"), []byte(`#!/bin/sh
[ "$1" = /mnt/new ] || exit 1; shift
case $1 in
dpkg-query) [ -n "$PKGS" ] || { echo "dpkg-query: no packages found matching $5" >&2; exit 1; }; printf "$PKGS" ;;
env) shift; echo "$*" >> "$LOG" ;;
*) exit 1 ;;
esac
`), 0o755)
	for _, tc := range []struct{ pkgs, want string }{
		{"ii linux-image-unsigned-7.0.0-30-generic\\nrc linux-image-unsigned-6.19.0-5-generic\\n",
			"DEBIAN_FRONTEND=noninteractive apt-get install -y linux-image-7.0.0-30-generic\n"},
		{"ii linux-image-unsigned-7.0.0-30-generic\\nii linux-image-unsigned-7.0.0-43-generic\\n",
			"DEBIAN_FRONTEND=noninteractive apt-get install -y linux-image-7.0.0-30-generic linux-image-7.0.0-43-generic\n"},
		{"", ""},
	} {
		os.Remove(log)
		c := exec.Command(dash, "-euc", strings.Join(lines, "\n"))
		c.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "PKGS="+tc.pkgs, "LOG="+log)
		if msg, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%q: %v: %s", tc.pkgs, err, msg)
		}
		if got, _ := os.ReadFile(log); string(got) != tc.want {
			t.Errorf("%q: apt ran %q, want %q", tc.pkgs, got, tc.want)
		}
	}
}

// keyLine is the OpenSSH public key line for blob, whose first wire string names its type.
func keyLine(blob []byte, comment string) string {
	return string(blob[4:4+binary.BigEndian.Uint32(blob)]) + " " + base64.StdEncoding.EncodeToString(blob) + " " + comment
}

// TestApprover: approver #1 is the first ssh-ed25519 or sk-ssh-ed25519@openssh.com key in --ssh-key order, with the
// admin as its comment, and its wire form holds at most 512 bytes, so an SSHSIG over it stays under auditd's 1 KiB. A
// seed with only ECDSA and RSA keys is refused. The rendered line writes the key, 0644, under dash -eu.
func TestApprover(t *testing.T) {
	ed, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	skT, edT := []byte("sk-ssh-ed25519@openssh.com"), []byte("ssh-ed25519")
	sk := func(app string) []byte { return sshWire(skT, ed, []byte(app)) }
	edBlob := sshWire(edT, ed)
	edLine := keyLine(edBlob, "you@laptop")
	ecLine := keyLine(sshWire([]byte("ecdsa-sha2-nistp256"), []byte("nistp256"), ec.PublicKey().Bytes()), "you@laptop")
	rsaLine := sshRSALine(t, 3072)
	one := func(t *testing.T, err error, want string) { // exactly one error (errors.Join separates them with "\n"), naming want
		t.Helper()
		if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "\n") {
			t.Fatalf("want exactly one %q error, got %v", want, err)
		}
	}

	c := validConfig(t, EncNone, "uefi")
	c.SSHKeys = []string{ecLine, rsaLine}
	err = c.Validate()
	one(t, err, "ssh-keygen -t ed25519")
	for _, w := range []string{"ssh-ed25519", "sk-ssh-ed25519@openssh.com"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("only ECDSA and RSA keys: %q does not name %s", err, w)
		}
	}

	for _, tc := range []struct {
		name string
		keys []string
		want []byte
	}{
		{"ecdsa, sk, ed25519", []string{ecLine, keyLine(sk("ssh:"), "fido@laptop"), edLine}, sk("ssh:")},
		{"rsa, ed25519, sk", []string{rsaLine, edLine, keyLine(sk("ssh:"), "fido@laptop")}, edBlob},
	} {
		c := validConfig(t, EncNone, "uefi")
		c.SSHKeys = tc.keys
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		sum := sha256.Sum256(tc.want)
		want := strings.Fields(keyLine(tc.want, "boxadmin"))
		if line, fp := c.Approver(); line != strings.Join(want, " ") || fp != "SHA256:"+base64.RawStdEncoding.EncodeToString(sum[:]) {
			t.Errorf("%s: approver %q %s, want %q", tc.name, line, fp, want)
		}
	}

	for name, blob := range map[string][]byte{
		"sk application length 5, 4 bytes follow": append(sshWire(skT, ed), 0, 0, 0, 5, 's', 's', 'h', ':'),
		"sk key length 31, 32 bytes follow":       append(sshWire(skT), append(append([]byte{0, 0, 0, 31}, ed...), sshWire([]byte("ssh:"))...)...),
		"ed25519 key length 33, 32 bytes follow":  append(sshWire(edT), append([]byte{0, 0, 0, 33}, ed...)...),
	} {
		c := validConfig(t, EncNone, "uefi")
		c.SSHKeys = append(c.SSHKeys, keyLine(blob, "you@laptop"))
		t.Run(name, func(t *testing.T) { one(t, c.Validate(), "ssh key") })
	}

	for _, n := range []int{512, 513} { // type 4+26, key 4+32, then the application string's
		blob := sk("ssh:" + strings.Repeat("a", n-70-4))
		if len(blob) != n {
			t.Fatalf("built a %d-byte sk key, want %d", len(blob), n)
		}
		c := validConfig(t, EncNone, "uefi")
		c.SSHKeys = []string{keyLine(blob, "fido@laptop")}
		if err := c.Validate(); n == 512 && err != nil {
			t.Errorf("a %d-byte sk key: %v", n, err)
		} else if n == 513 {
			one(t, err, strconv.Itoa(n)+" bytes")
		}
	}

	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("needs dash")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("needs ssh-keygen")
	}
	c = validConfig(t, EncNone, "uefi")
	c.SSHKeys = []string{ecLine, edLine}
	ud, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(ud), "\n") {
		if strings.Contains(l, ApproverPath) {
			lines = append(lines, strings.TrimSpace(l))
		}
	}
	if len(lines) != 1 {
		t.Fatalf("want one line that writes %s, got %q", ApproverPath, lines)
	}
	root := t.TempDir()
	if out, err := exec.Command(dash, "-euc", "umask 077; "+strings.ReplaceAll(lines[0], "/mnt/new", root)).CombinedOutput(); err != nil {
		t.Fatalf("%q: %v: %s", lines[0], err, out)
	}
	p := filepath.Join(root, ApproverPath)
	b, err := os.ReadFile(p)
	if want := strings.Join(strings.Fields(keyLine(edBlob, "boxadmin")), " ") + "\n"; err != nil || string(b) != want {
		t.Errorf("%s holds %q, %v; want %q", ApproverPath, b, err, want)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("%s: %v, %v; want mode 0644 whatever the umask", ApproverPath, fi.Mode(), err)
	}
	// ssh-keygen reads the file as rootd's import will, and agrees with the fingerprint agentbox seed prints
	out, err := exec.Command(keygen, "-lf", p).Output()
	if _, fp := c.Approver(); err != nil || len(strings.Fields(string(out))) < 3 || strings.Fields(string(out))[1] != fp || strings.Fields(string(out))[2] != "boxadmin" {
		t.Errorf("ssh-keygen -lf: %q, %v; want %s and the comment boxadmin", out, err, fp)
	}
	// a failure stops the line under set -e: mkdir can't make a directory under a file
	f := filepath.Join(t.TempDir(), "file")
	os.WriteFile(f, nil, 0o600)
	if out, err := exec.Command(dash, "-euc", strings.ReplaceAll(lines[0], "/mnt/new", f)+"; echo went on").CombinedOutput(); err == nil || strings.Contains(string(out), "went on") {
		t.Errorf("the line went on past a failed mkdir: %v: %s", err, out)
	}
}
