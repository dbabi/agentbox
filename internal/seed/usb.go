package seed

import (
	"bytes"
	"crypto/md5" // casper checks its own files by md5
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"

	"agentbox/internal/recovery"
)

// ubuntuISOs is the pinned Ubuntu Server installer for each CPU, as in hack/SHA256SUMS, and where Ubuntu keeps it until
// the next point release. After that it is in oldReleases.
var ubuntuISOs = map[string]struct{ name, sha256, dir string }{
	"amd64": {"ubuntu-26.04.1-live-server-amd64.iso", "cc8a95cde20f6ced61a322420de00f10cc3c90ced545daa46cb9c1a117f1d927",
		"https://releases.ubuntu.com/26.04.1/"},
	"arm64": {"ubuntu-26.04.1-live-server-arm64.iso", "af78753c94b924c85c4964c670692a853f7c80299a4064e317edad95462e3168",
		"https://cdimage.ubuntu.com/releases/26.04.1/release/"},
}

const oldReleases = "https://old-releases.ubuntu.com/releases/26.04.1/"

// ubuntuISO returns the path of arch's pinned installer in dir. If it isn't there, curl downloads it, about 3 GB, and goes
// on with a download that broke off. Either way its SHA-256 is checked.
func ubuntuISO(dir, arch string) (string, error) {
	u := ubuntuISOs[arch]
	pinned := func(path string) error {
		f, err := os.Open(path)
		if err != nil {
			return err
		}
		defer f.Close()
		h := sha256.New()
		if _, err := io.Copy(h, f); err != nil {
			return err
		}
		if got := fmt.Sprintf("%x", h.Sum(nil)); got != u.sha256 {
			return fmt.Errorf("%s is not Ubuntu's installer: its SHA-256 is %s, not %s. Delete it and start again", path, got, u.sha256)
		}
		return nil
	}
	path := filepath.Join(dir, u.name)
	if _, err := os.Stat(path); err == nil || !errors.Is(err, os.ErrNotExist) {
		return path, pinned(path)
	}
	part := path + ".part"
	var err error
	for _, from := range []string{u.dir, oldReleases} {
		c := exec.Command("curl", "-fL", "--retry", "5", "-C", "-", "-o", part, from+u.name)
		c.Stderr = os.Stderr // its progress
		if err = c.Run(); err == nil {
			break
		}
	}
	if err != nil {
		return "", fmt.Errorf("could not download %s: curl: %v. Start again: it goes on where it stopped", u.name, err)
	}
	if err := pinned(part); err != nil {
		return "", err
	}
	return path, os.Rename(part, path)
}

var (
	reCasper  = regexp.MustCompile(`(?m)^[ \t]*linux[ \t].*/casper/.*$`)
	reGrubSum = regexp.MustCompile(`(?m)^[0-9a-f]{32}(  \./boot/grub/grub\.cfg)$`)
	reBoot    = regexp.MustCompile(`(?m)^System area summary:.*$|^El Torito boot img .* `) // without the last column, where a boot image starts
	reConsole = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9,]*$`)
)

// USB is the image for one USB stick: Ubuntu's installer with a seed in /agentbox.
type USB struct {
	Seed     string   // the seed's directory (WriteNoCloud)
	Out      string   // the image
	ISO      string   // Ubuntu's installer; empty: Arch's pinned one beside Out, which is downloaded if it isn't there
	Arch     string   // the PC's CPU, only without an ISO: amd64 or arm64
	Consoles []string // the kernel's, for a PC with no screen: the installer asks on the last one, and the installed system keeps them
}

// Build writes the image. GRUB starts the installer with the seed, and with `autoinstall`, or it would wait for a typed
// "yes". Nothing else changes but grub.cfg's line in /md5sum.txt, which casper checks. The boot setup (El Torito, MBR and
// GPT, the EFI partition with the signed shim and GRUB) is replayed, so the stick boots as Ubuntu's own does, Secure Boot
// included: GRUB does not verify grub.cfg.
func (u USB) Build() error {
	// the image decides the admin password hash, SSH keys and release: no other local user may swap it, or the installer
	// beside it, before it is copied.
	// Clean: the check, the temp file and the rename then all name one directory, also for a path with a link/.. in it
	out := filepath.Clean(u.Out)
	if err := recovery.SafeDirs("--usb "+out, filepath.Dir(out)); err != nil {
		return err
	}
	if _, ok := ubuntuISOs[u.Arch]; !ok && u.ISO == "" {
		return fmt.Errorf("arch %q: must be amd64 or arm64", u.Arch)
	}
	args := ""
	for _, c := range u.Consoles {
		if !reConsole.MatchString(c) {
			return fmt.Errorf("console %q: a name such as ttyS0 or ttyS0,115200n8", c)
		}
		args += " console=" + c
	}
	x, err := exec.LookPath("xorriso")
	if err != nil {
		return errors.New("xorriso not found (brew install xorriso / apt install xorriso)")
	}
	// a rename would replace a device node or symlink at out instead of writing through it
	if fi, err := os.Lstat(out); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("--usb %s: not a regular file; write the image to a file, then copy it to the stick", out)
	}
	iso := u.ISO
	if iso == "" {
		if iso, err = ubuntuISO(filepath.Dir(out), u.Arch); err != nil {
			return err
		}
	}
	xorriso := func(args ...string) ([]byte, error) {
		msg, err := exec.Command(x, append([]string{"-no_rc"}, args...)...).CombinedOutput()
		if err != nil {
			return nil, fmt.Errorf("xorriso: %v: %s", err, bytes.TrimSpace(msg))
		}
		return msg, nil
	}
	t, err := os.MkdirTemp("", "agentbox-usb-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(t)
	cfg, sums, back := filepath.Join(t, "grub.cfg"), filepath.Join(t, "md5sum.txt"), filepath.Join(t, "back.cfg")
	if _, err := xorriso("-osirrox", "on", "-indev", iso, "-extract", "/boot/grub/grub.cfg", cfg, "-extract", "/md5sum.txt", sums); err != nil {
		return err
	}
	b, err := os.ReadFile(cfg)
	if err != nil {
		return err
	}
	// before ` ---`: the installer reads them there, and curtin copies only console= and what stands after ` ---` into the
	// installed system
	odd := !reCasper.Match(b)
	b = reCasper.ReplaceAllFunc(b, func(l []byte) []byte {
		before, after, ok := bytes.Cut(l, []byte(" ---"))
		odd = odd || !ok
		return fmt.Appendf(nil, `%s autoinstall ds=nocloud\;s=/cdrom/agentbox/ ---%s%s`, before, bytes.TrimRight(after, " \t"), args)
	})
	s, err := os.ReadFile(sums)
	if err != nil {
		return err
	}
	if odd || !reGrubSum.Match(s) {
		return fmt.Errorf("%s: its /boot/grub/grub.cfg or /md5sum.txt isn't as in Ubuntu 26.04.1's installer", iso)
	}
	s = reGrubSum.ReplaceAll(s, fmt.Appendf(nil, "%x$1", md5.Sum(b)))
	// xorriso extracts them read-only
	for name, b := range map[string][]byte{cfg: b, sums: s} {
		if err := errors.Join(os.Remove(name), os.WriteFile(name, b, 0o644)); err != nil {
			return err
		}
	}
	// The image carries the password hash too. xorriso creates its output under the umask but keeps an existing file's mode,
	// so it fills this 0600 file; the rename gives out a fresh inode that no reader of an earlier image holds open.
	f, err := os.CreateTemp(filepath.Dir(out), "."+filepath.Base(out)+"-*")
	if err != nil {
		return err
	}
	f.Close()
	defer os.Remove(f.Name()) // a failed build leaves no partial image; a no-op once renamed
	if _, err := xorriso("-indev", iso, "-outdev", f.Name(), "-map", cfg, "/boot/grub/grub.cfg", "-map", sums, "/md5sum.txt",
		"-map", filepath.Join(u.Seed, "user-data"), "/agentbox/user-data", "-map", filepath.Join(u.Seed, "meta-data"), "/agentbox/meta-data",
		"-boot_image", "any", "replay"); err != nil {
		return err
	}
	if _, err := xorriso("-osirrox", "on", "-indev", f.Name(), "-extract", "/boot/grub/grub.cfg", back); err != nil {
		return err
	}
	if got, err := os.ReadFile(back); err != nil || !bytes.Equal(got, b) {
		return fmt.Errorf("the image doesn't have the new grub.cfg (%v)", err)
	}
	boot := func(image string) (string, error) {
		r, err := xorriso("-indev", image, "-report_el_torito", "plain", "-report_system_area", "plain")
		return string(bytes.Join(reBoot.FindAll(r, -1), []byte("\n"))), err
	}
	was, err := boot(iso)
	if err != nil {
		return err
	}
	if is, err := boot(f.Name()); err != nil || is != was {
		return fmt.Errorf("the image lost part of Ubuntu's boot setup (%v):\n%s\nand was:\n%s", err, is, was)
	}
	return os.Rename(f.Name(), out)
}
