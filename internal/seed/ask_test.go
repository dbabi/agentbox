package seed

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/recovery"
)

// askConfig is a seed without a disk serial.
func askConfig(t testing.TB, enc string) *Config {
	t.Helper()
	fixed := enc
	if enc == EncAuto {
		fixed = EncTPM2
	}
	c := validConfig(t, fixed, "uefi")
	c.DiskSerial, c.Boot, c.Encryption = "", "", enc
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c
}

// seedFiles are the files that cloud-init writes for a rendered seed. Those with a password hash are root's alone.
func seedFiles(t testing.TB, out []byte) map[string]string {
	t.Helper()
	files := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^  - \{path: (\S+),( permissions: '0600',)? content: (".*")\}$`).FindAllSubmatch(out, -1) {
		var s string
		if err := json.Unmarshal(m[3], &s); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(s, "$y$") && len(m[2]) == 0 {
			t.Errorf("%s holds the password hash and is not 0600", m[1])
		}
		files[string(m[1])] = s
	}
	return files
}

// disk is a block device of a fake PC: a normal internal one, but for the sysfs files in attr.
type disk struct {
	name, id, sn, model string // id, sn and model as udev's ID_SERIAL, ID_SERIAL_SHORT and ID_MODEL have them
	gb                  int
	path                string // where its device is in sysfs, if not under a PCI controller
	attr                map[string]string
}

type pc struct {
	uefi, tpm bool
	disks     []disk
}

var (
	evo  = disk{name: "sda", id: "Samsung_SSD_870_EVO_500GB_S4EVNX0N123456", sn: "S4EVNX0N123456", model: "Samsung_SSD_870_EVO_500GB", gb: 500}
	nvme = disk{name: "nvme0n1", id: "WD_BLACK_SN850X_1000GB_23123X801234_1", sn: "23123X801234", model: "WD_BLACK_SN850X_1000GB", gb: 1000}
)

// boot renders c and gives the root of a fake PC with the files that cloud-init writes for it, and a udevadm that knows
// the PC's disks.
func (p pc) boot(t *testing.T, c *Config) string {
	t.Helper()
	out, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	if want := "  early-commands:\n    - sh /run/agentbox-seed/ask.sh " + c.Encryption + "\n    - sh /run/agentbox-seed/early.sh\n"; !strings.Contains(string(out), want) {
		t.Fatalf("the seed lacks %q", want)
	}
	root := t.TempDir()
	put := func(name, s string, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(s), mode); err != nil {
			t.Fatal(err)
		}
	}
	link := func(target, name string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	for name, s := range seedFiles(t, out) {
		put(name, s, 0o600)
	}
	put("bin/udevadm", "#!/bin/sh\nfor a; do case $a in --property=*) p=${a#*=} ;; esac; done\n[ \"$1\" = settle ] || sed -n \"s/^$p=//p\" \"$a/udev\"\n", 0o755)
	if p.uefi {
		put("sys/firmware/efi/runtime", "", 0o644)
	}
	if p.tpm {
		link("/dev/null", "dev/tpmrm0") // a character device
	}
	for _, d := range p.disks {
		dir := d.path
		if dir == "" {
			dir = "pci0000:00/0000:00:17.0"
		}
		dir = "sys/devices/" + dir + "/block/" + d.name
		for f, s := range map[string]string{"removable": "0", "ro": "0", "hidden": "0", "size": fmt.Sprint(d.gb * 1953125)} {
			if a, ok := d.attr[f]; ok {
				s = a
			}
			put(dir+"/"+f, s+"\n", 0o644)
		}
		udev := ""
		for _, prop := range [][2]string{{"ID_SERIAL", d.id}, {"ID_SERIAL_SHORT", d.sn}, {"ID_MODEL", d.model}, {"ID_BUS", "ata"}} {
			if prop[1] != "" {
				udev += prop[0] + "=" + prop[1] + "\n"
			}
		}
		put(dir+"/udev", udev, 0o644)
		link(filepath.Join(root, dir), "sys/block/"+d.name)
	}
	return root
}

// asks starts c's seed on the PC and types those lines at its question. replies are what the screen shows before each
// answer, and after the last one.
func (p pc) asks(t *testing.T, c *Config, typed ...string) (root string, replies []string, log string, err error) {
	t.Helper()
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	root = p.boot(t, c)
	x := exec.Command(dash, filepath.Join(root, "run/agentbox-seed/ask.sh"), c.Encryption, root)
	x.Env = append(os.Environ(), "PATH="+root+"/bin:"+os.Getenv("PATH"))
	x.Stdin = strings.NewReader(strings.Join(append(typed, ""), "\n"))
	var screen, errs bytes.Buffer
	x.Stdout, x.Stderr = &screen, &errs
	err = x.Run()
	for l := range strings.Lines(screen.String()) { // whatever a disk says about itself: plain text that fits a screen of 80 columns
		if !regexp.MustCompile(`^[ -~]{0,79}\n?$`).MatchString(l) {
			t.Errorf("not safe for a screen: %q", l)
		}
	}
	for _, f := range []string{"autoinstall.yaml", "run/agentbox-seed/early.sh"} {
		fi, no := os.Stat(filepath.Join(root, f))
		if (no == nil) != (err == nil) {
			t.Errorf("ended with %v, but %s: %v", err, f, no)
		} else if no == nil && fi.Mode() != 0o600 { // autoinstall.yaml holds the password's hash
			t.Errorf("%s has mode %v", f, fi.Mode())
		}
	}
	return root, strings.Split(screen.String(), "\n> "), errs.String(), err
}

// chosen fails unless root's next autoinstall is the one of a seed made for that disk, boot mode and encryption.
func chosen(t *testing.T, c *Config, root, id, boot, enc string) {
	t.Helper()
	fixed := *c
	fixed.DiskSerial, fixed.Boot, fixed.Encryption = id, boot, enc
	if enc == EncNone {
		fixed.RecoveryPubPEM = nil
	}
	out, err := Render(&fixed)
	if err != nil {
		t.Fatal(err)
	}
	_, want, _ := strings.Cut(string(out), "\nautoinstall:\n")
	got, err := os.ReadFile(filepath.Join(root, "autoinstall.yaml"))
	if err != nil || string(got) != "autoinstall:\n"+want {
		t.Errorf("not the install of --disk-serial %s --boot %s --encryption %s (%v): %.300s", id, boot, enc, err, got)
	}
}

// TestAsk: the disk whose serial number a person types is the one that the install takes, with the PC's own boot mode
// and TPM, exactly as if the seed had been made for it. The screen says before the answer whether the disk gets encrypted.
func TestAsk(t *testing.T) {
	const tang, tpm, open = "This PC's TPM and your Tang server together\nunlock it", "This PC's TPM unlocks it", "NOT be"
	for _, tc := range []struct {
		name, enc string
		uefi, tpm bool
		typed     string
		d         disk
		got, says string
	}{
		{"the last four characters", EncTPM2Tang, true, true, "3456", evo, EncTPM2Tang, tang},
		{"in lower case, on a PC with BIOS", EncTPM2Tang, false, true, "801234", nvme, EncTPM2Tang, tang},
		{"a whole serial number", EncTPM2, true, true, "s4evnx0n123456", evo, EncTPM2, tpm},
		{"blanks around it", EncTPM2, false, true, "  X801234\t", nvme, EncTPM2, tpm},
		{"none", EncNone, true, false, "3456", evo, EncNone, open},
		{"none on a PC with a TPM", EncNone, false, true, "3456", evo, EncNone, open},
		{"auto with a TPM", EncAuto, true, true, "1234", nvme, EncTPM2, tpm},
		{"auto with a TPM and BIOS", EncAuto, false, true, "1234", nvme, EncTPM2, tpm},
		{"auto without a TPM", EncAuto, true, false, "1234", nvme, EncNone, open},
		{"auto without a TPM, with BIOS", EncAuto, false, false, "1234", nvme, EncNone, open},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, boot := askConfig(t, tc.enc), "bios"
			if tc.uefi {
				boot = "uefi"
			}
			root, replies, log, err := pc{tc.uefi, tc.tpm, []disk{evo, nvme}}.asks(t, c, tc.typed)
			if err != nil {
				t.Fatalf("%v: %s%s", err, replies, log)
			}
			chosen(t, c, root, tc.d.id, boot, tc.got)
			model := strings.ReplaceAll(tc.d.model, "_", " ")
			if want := fmt.Sprintf("agentbox: installing on %s, %d GB, serial number %s, and erasing it (--boot=%s --encryption=%s)\n", model, tc.d.gb, tc.d.sn, boot, tc.got); log != want {
				t.Errorf("log %q, want %q", log, want)
			}
			screen := replies[0]
			for _, w := range []string{"    500 GB  Samsung SSD 870 EVO 500GB       serial number S4EVNX0N123456\n",
				"   1000 GB  WD BLACK SN850X 1000GB          serial number 23123X801234\n", "The install erases that whole disk.", tc.says} {
				if !strings.Contains(screen, w) {
					t.Errorf("the screen lacks %q:\n%s", w, screen)
				}
			}
			for _, other := range []string{tang, tpm, open} {
				if other != tc.says && strings.Contains(screen, other) {
					t.Errorf("the screen also says %q:\n%s", other, screen)
				}
			}
			if pto := strings.Contains(screen, "This PC has no TPM 2.0"); pto != (tc.enc == EncAuto && tc.got == EncNone) {
				t.Errorf("the screen speaks of a missing TPM: %v\n%s", pto, screen)
			}
		})
	}
}

// TestAskAgain: an answer that names no disk, or more than one, changes nothing: the screen says what was wrong and asks
// again, as often as it takes.
func TestAskAgain(t *testing.T) {
	c := askConfig(t, EncNone)
	short := "That was too short: type at least 4 characters.\n"
	none := func(s string) string {
		return "No serial number in this list ends with " + s + ".\nNothing was erased. Please check it and type it again.\n"
	}
	two := func(s string) string { return "More than one serial number ends with " + s + ". Type more of it.\n" }
	same := func(s string) string {
		return "Two disks have the serial number " + s + ".\nSwitch the PC off, unplug one of them, and start again.\n"
	}
	d := func(name, sn string) disk { return disk{name: name, id: "M_" + sn, sn: sn, model: "M", gb: 100} }
	p := pc{disks: []disk{evo, d("sdb", "WXYZ123456"), d("sdc", "123456"), d("sdd", "QQ7777"), d("sde", "QQ7777"), d("sdf", "AB1"), {name: "sdg", model: "Nameless", gb: 100}}}
	answers := []struct{ typed, reply string }{
		{"", short},
		{"456", short},
		{"9999", none("9999")},
		{"s4ev", none("S4EV")}, // the start of one
		{"500GB_S4EVNX0N123456", none("500GB_S4EVNX0N123456")}, // udev's name for the disk, not what its label has
		{"3456", two("3456")},
		{"7777", two("7777")},
		{"qq7777", same("QQ7777")},
		{"\x1b[A123456", none("[A123456")}, // an arrow key
		{"*", short},
		{"****", none("****")},
		{"[0-9]*", none("[0-9]*")},
		{"Nameless", none("NAMELESS")},
		{"$(id)", none("$(ID)")},
	}
	var typed []string
	for _, a := range answers {
		typed = append(typed, a.typed)
	}
	root, replies, log, err := p.asks(t, c, append(slices.Clone(typed), "N123456")...)
	if err != nil || len(replies) != len(answers)+2 {
		t.Fatalf("%v, %d replies: %s%s", err, len(replies), replies, log)
	}
	chosen(t, c, root, evo.id, "bios", EncNone)
	const ask = "Type the last 4 or more characters of its serial number, then press Enter.\nNothing is erased before that. To stop, switch the PC off."
	for i, r := range replies[:len(answers)+1] {
		reply := "\n"
		if i > 0 {
			reply = "\n" + answers[i-1].reply + "\n"
		}
		if !strings.HasSuffix(r, "anyone who gets the disk can read it.\n"+reply+ask) || strings.Count(r, "GB  M ") != 5 {
			t.Errorf("after %q the screen shows\n%s\nwant the list, then\n%s", append([]string{"the start"}, typed...)[i], r, reply+ask)
		}
	}
	if last := replies[len(answers)+1]; last != "" {
		t.Errorf("after the right answer the screen shows %q", last)
	}
	// a whole serial number counts more than an ending, and may be shorter than four characters
	for typed, id := range map[string]string{"123456": "M_123456", "ab1": "M_AB1"} {
		if root, replies, log, err := p.asks(t, c, typed); err != nil {
			t.Errorf("%q: %v: %s%s", typed, err, replies, log)
		} else {
			chosen(t, c, root, id, "bios", EncNone)
		}
	}
	// no more answers: nothing is chosen
	for _, typed := range [][]string{nil, {"9999"}} {
		if _, _, log, err := p.asks(t, c, typed...); err == nil || log != "agentbox: the screen's keyboard gave no answer\n" {
			t.Errorf("typed %q: %v, %q", typed, err, log)
		}
	}
}

// TestAskLists: the question offers the PC's own disks, and no other block device: not the USB stick that it started
// from, not a backup disk on USB, whatever udev calls its bus. What a disk says about itself can't reach the terminal or
// the installer's configuration.
func TestAskLists(t *testing.T) {
	c := askConfig(t, EncNone)
	usb := "pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host7/target7:0:0/7:0:0:0"
	others := []disk{
		{name: "sdb", path: usb, attr: map[string]string{"removable": "1"}}, // a stick
		{name: "sdc", path: usb}, // a disk in a case
		{name: "sdd", attr: map[string]string{"removable": "1"}},
		{name: "sde", attr: map[string]string{"ro": "1"}},
		{name: "sdf", attr: map[string]string{"size": "0"}},
		{name: "nvme0c0n1", attr: map[string]string{"hidden": "1"}}, // one path of several to a disk
		{name: "loop0"}, {name: "ram0"}, {name: "zram0"}, {name: "sr0"}, {name: "fd0"}, {name: "nbd0"}, {name: "dm-0"}, {name: "md0"},
	}
	var typed []string
	for i := range others {
		sn := fmt.Sprintf("OTHER%02d", i)
		others[i].id, others[i].sn, others[i].model, others[i].gb = "Other_"+sn, sn, "Other", 64
		typed = append(typed, sn)
	}
	_, replies, _, err := pc{disks: append([]disk{evo}, others...)}.asks(t, c, typed...)
	if err == nil || len(replies) != len(others)+2 {
		t.Fatalf("%v, %d replies:\n%s", err, len(replies), replies)
	}
	for i, d := range others {
		if strings.Contains(replies[i], "Other") || !strings.Contains(replies[i+1], "No serial number in this list ends with "+d.sn+".\n") {
			t.Errorf("%s is in the list, or can be picked:\n%s", d.name, replies[i+1])
		}
	}

	odd := []struct{ id, sn, model, shows, says string }{
		{"", "", "Plain", "Plain", ""},
		{"", "", "", "sdc", ""},              // not even a model
		{"QM00002", "", "V", "V", "QM00002"}, // a virtio disk
		{"V_1", "\x1b[2J", "V", "V", "V_1"},
		{"V|g;w /x", "GOOD1", "V", "V", ""}, // these three would end the shell's or sed's text
		{"V'; id; '", "GOOD2", "V", "V", ""},
		{"V&V", "GOOD3", "V", "V", ""},
		{"V_2", "V2", "\x1b[31mRed|\a%s\\n", "31mRedsn", "V2"},
		{"V_3", "V3", strings.Repeat("Long", 20), strings.Repeat("Long", 8)[:30], "V3"},
		{"V_4", "V4", "\xe2\x98\x83", "sdk", "V4"},
	}
	p := pc{disks: []disk{evo}}
	var want strings.Builder
	for i, d := range odd {
		p.disks = append(p.disks, disk{name: "sd" + string(rune('b'+i)), id: d.id, sn: d.sn, model: d.model, gb: 64})
		says := "serial number " + d.says
		if d.says == "" {
			says = "no serial number: cannot be used"
		}
		fmt.Fprintf(&want, "     64 GB  %-30s  %s\n", d.shows, says)
	}
	_, replies, _, err = p.asks(t, c, "GOOD1", "GOOD2", "GOOD3")
	if err == nil || len(replies) != 5 || !strings.Contains(replies[0], want.String()) || strings.Count(strings.Join(replies, ""), "No serial number in this list ends with GOOD") != 3 {
		t.Errorf("%v, want the disks\n%s\ngot\n%s", err, want.String(), replies)
	}

	// with no disk to pick, the install ends with the list and no question
	_, replies, log, err := pc{disks: []disk{{name: "sda", model: "Plain", gb: 64}}}.asks(t, c, "Plain")
	if err == nil || len(replies) != 1 || !strings.Contains(replies[0], "Plain   ") || log != "agentbox: no internal disk has a serial number that the installer can use\n" {
		t.Errorf("no disk to pick: %v, %q, %q", err, log, replies)
	}
}

// TestAskNoTPM: a seed that wants a TPM ends the install on a PC without one before anyone types an answer.
func TestAskNoTPM(t *testing.T) {
	for _, enc := range []string{EncTPM2, EncTPM2Tang} {
		_, replies, log, err := pc{uefi: true, disks: []disk{evo}}.asks(t, askConfig(t, enc), "3456")
		if err == nil || replies[0] != "" || log != "agentbox: no TPM2 (/dev/tpmrm0): enable it in firmware or use --encryption=none\n" {
			t.Errorf("%s: %v, %q, %q", enc, err, log, replies)
		}
	}
}

// TestAskEarly runs the early.sh that the question leaves: the early commands of the chosen install, in order, up to the
// first that fails.
func TestAskEarly(t *testing.T) {
	c := askConfig(t, EncAuto)
	for _, tc := range []struct {
		name   string
		break_ func(root string) // what goes wrong after the answer
		calls  string
		key    bool
	}{
		{"all of them", func(string) {}, "curl\n", true},
		{"the disk is gone", func(root string) { os.Remove(root + "/sys/block/sda") }, "", false},
		{"no network", func(root string) {
			os.WriteFile(root+"/bin/curl", []byte("#!/bin/sh\necho curl >> "+root+"/calls\nexit 6\n"), 0o755)
		}, "curl\n", false},
		{"the TPM is gone", func(root string) { os.Remove(root + "/dev/tpmrm0") }, "curl\n", false},
	} {
		root, replies, log, err := pc{uefi: true, tpm: true, disks: []disk{evo, nvme}}.asks(t, c, "3456")
		if err != nil {
			t.Fatalf("%v: %s%s", err, replies, log)
		}
		for name, s := range map[string]string{"curl": "echo curl >> " + root + "/calls", "dpkg": "echo amd64"} {
			os.WriteFile(filepath.Join(root, "bin", name), []byte("#!/bin/sh\n"+s+"\n"), 0o755)
		}
		tc.break_(root)
		sh, err := os.ReadFile(root + "/run/agentbox-seed/early.sh")
		if err != nil {
			t.Fatal(err)
		}
		x := exec.Command("dash", "-c", strings.NewReplacer("/sys/", root+"/sys/", "/dev/disk/", root+"/dev/disk/", "/dev/tpmrm0", root+"/dev/tpmrm0", "/run/agentbox-", root+"/run/agentbox-").Replace(string(sh)))
		x.Env = append(os.Environ(), "LC_ALL=C", "PATH="+root+"/bin:"+os.Getenv("PATH"))
		out, err := x.CombinedOutput()
		calls, _ := os.ReadFile(root + "/calls")
		key, _ := os.ReadFile(root + "/run/agentbox-luks.key")
		if (err == nil) != tc.key || string(calls) != tc.calls || regexp.MustCompile(`^[0-9]{48}$`).Match(key) != tc.key {
			t.Errorf("%s: %v, called %q, a key of %d bytes\n%s", tc.name, err, calls, len(key), out)
		}
		if tc.key {
			pub, _ := os.ReadFile(root + "/run/agentbox-recovery.pub")
			got, err := recovery.ParsePublic(pub)
			if want, _ := recovery.ParsePublic(c.RecoveryPubPEM); err != nil || !want.Equal(got) {
				t.Errorf("%s: not the seed's recovery key (%v): %q", tc.name, err, pub)
			}
		}
	}
}
