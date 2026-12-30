package seed

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// stockGrub has the shapes of the two stock grub.cfg: arm64's `$cmdline  ---  console=tty0`, amd64's trailing `--- `, a
// tab, and a line for something else.
const stockGrub = "set timeout=30\nmenuentry \"Try or Install Ubuntu Server\" {\n" +
	"    linux  /casper/vmlinuz $cmdline  ---  console=tty0\n    initrd /casper/initrd\n}\n" +
	"menuentry \"HWE\" {\n\tlinux\t/casper/hwe-vmlinuz  --- \n}\nmenuentry 'Test memory' {\n    linux16 /boot/memtest86+x64.bin\n}\n"

// md5sums is /md5sum.txt for that grub.cfg.
func md5sums(cfg string) string {
	return fmt.Sprintf("%x  ./casper/x\n%x  ./boot/grub/grub.cfg\n%x  ./boot/x.img\n", md5.Sum([]byte("x")), md5.Sum([]byte(cfg)), md5.Sum(make([]byte, 2048)))
}

// stockISO makes a small installer with that grub.cfg and md5sum.txt, and a boot image, and skips without xorriso.
func stockISO(t *testing.T, cfg, sums string) string {
	t.Helper()
	x, err := exec.LookPath("xorriso")
	if err != nil {
		t.Skip("xorriso not installed")
	}
	tree := t.TempDir()
	for name, s := range map[string]string{"boot/grub/grub.cfg": cfg, "md5sum.txt": sums, "boot/x.img": string(make([]byte, 2048))} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(tree, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(tree, name), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	iso := filepath.Join(t.TempDir(), "stock.iso")
	if msg, err := exec.Command(x, "-no_rc", "-as", "mkisofs", "-quiet", "-o", iso, "-V", "stock", "-J", "-r",
		"-b", "boot/x.img", "-no-emul-boot", "-boot-load-size", "4", tree).CombinedOutput(); err != nil {
		t.Fatalf("xorriso: %v\n%s", err, msg)
	}
	return iso
}

// noCloud writes a seed into a new directory of its own.
func noCloud(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "seed")
	if err := WriteNoCloud(validConfig(t, EncNone, "uefi"), dir, time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestUSB: the image is Ubuntu's own but for its GRUB lines, that file's line in md5sum.txt and the seed: `autoinstall` and
// the seed's place stand before ` ---`, the consoles at the end. It still boots, it is private at every moment, and only a
// whole one ever takes the place of an earlier image.
func TestUSB(t *testing.T) {
	iso, dir := stockISO(t, stockGrub, md5sums(stockGrub)), noCloud(t)
	x, _ := exec.LookPath("xorriso")
	// xorriso creates its output under the umask: this wrapper fails unless it wrote into a file already 0600
	bin := t.TempDir()
	shim := "#!/bin/sh\numask 022\n'" + x + "' \"$@\" || exit\no=\nfor a; do [ \"$p\" = -outdev ] && o=$a; p=$a; done\n" +
		"[ -z \"$o\" ] || case $(ls -l \"$o\") in -rw-------*) ;; *) ls -l \"$o\" >&2; exit 3 ;; esac\n"
	if err := os.WriteFile(filepath.Join(bin, "xorriso"), []byte(shim), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	out := filepath.Join(filepath.Dir(dir), "agentbox.iso")
	if err := os.WriteFile(out, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	old, err := os.Open(out) // a reader who opened an earlier, world-readable image
	if err != nil {
		t.Fatal(err)
	}
	defer old.Close()
	odd := strings.Replace(stockGrub, "$cmdline  ---", "$cmdline", 1)
	const other = "isn't as in Ubuntu 26.04.1's installer"
	for name, tc := range map[string]struct {
		u    USB
		want string
	}{
		"no seed":                         {USB{Seed: t.TempDir(), ISO: iso}, "user-data"},
		"a GRUB line without ---":         {USB{Seed: dir, ISO: stockISO(t, odd, md5sums(odd))}, other},
		"no line for the installer":       {USB{Seed: dir, ISO: stockISO(t, "set timeout=30\n", md5sums("set timeout=30\n"))}, other},
		"md5sum.txt doesn't name GRUB's":  {USB{Seed: dir, ISO: stockISO(t, stockGrub, "")}, other},
		"no installer":                    {USB{Seed: dir, ISO: filepath.Join(dir, "none.iso")}, "none.iso"},
		"a console that ends the command": {USB{Seed: dir, ISO: iso, Consoles: []string{"ttyS0;reboot"}}, `console "ttyS0;reboot"`},
		"a CPU that Ubuntu isn't for":     {USB{Seed: dir, Arch: "riscv64"}, `arch "riscv64"`},
	} {
		tc.u.Out = out
		if err := tc.u.Build(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q in the error", name, err, tc.want)
		}
		if b, _ := os.ReadFile(out); string(b) != "old" {
			t.Fatalf("%s: a failed build replaced the earlier image (%d bytes)", name, len(b))
		}
	}
	if err := (USB{Seed: dir, ISO: iso, Out: out, Consoles: []string{"ttyS1", "ttyS0,115200n8"}}).Build(); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(out); err != nil {
		t.Fatal(err)
	} else if fi.Mode().Perm() != 0o600 {
		t.Errorf("image mode %v, want 0600", fi.Mode())
	}
	if b, _ := io.ReadAll(old); string(b) != "old" {
		t.Errorf("the build wrote %d bytes into the inode that an earlier reader holds open", len(b))
	}
	if ents, _ := os.ReadDir(filepath.Dir(dir)); len(ents) != 2 {
		t.Errorf("temp file left next to the image: %v", ents)
	}
	want := "set timeout=30\nmenuentry \"Try or Install Ubuntu Server\" {\n" +
		"    linux  /casper/vmlinuz $cmdline  autoinstall ds=nocloud\\;s=/cdrom/agentbox/ ---  console=tty0 console=ttyS1 console=ttyS0,115200n8\n    initrd /casper/initrd\n}\n" +
		"menuentry \"HWE\" {\n\tlinux\t/casper/hwe-vmlinuz  autoinstall ds=nocloud\\;s=/cdrom/agentbox/ --- console=ttyS1 console=ttyS0,115200n8\n}\nmenuentry 'Test memory' {\n    linux16 /boot/memtest86+x64.bin\n}\n"
	ud, _ := os.ReadFile(filepath.Join(dir, "user-data"))
	md, _ := os.ReadFile(filepath.Join(dir, "meta-data"))
	flat := t.TempDir() // the image's own directories are read-only
	for name, want := range map[string]string{"/boot/grub/grub.cfg": want, "/md5sum.txt": md5sums(want), "/agentbox/user-data": string(ud), "/agentbox/meta-data": string(md)} {
		f := filepath.Join(flat, filepath.Base(name))
		msg, err := exec.Command(x, "-no_rc", "-osirrox", "on", "-indev", out, "-extract", name, f).CombinedOutput()
		if got, _ := os.ReadFile(f); err != nil || string(got) != want || want == "" {
			t.Errorf("%s (%v, %.300s):\n%s\nwant:\n%s", name, err, msg, got, want)
		}
	}
	msg, _ := exec.Command(x, "-no_rc", "-indev", out, "-pvd_info", "-report_el_torito", "plain").CombinedOutput()
	for _, w := range []string{"Volume Id    : stock", "El Torito boot img :   1  BIOS"} {
		if !bytes.Contains(msg, []byte(w)) {
			t.Errorf("the image lost %q:\n%s", w, msg)
		}
	}
	link := filepath.Join(t.TempDir(), "agentbox.iso")
	if err := os.Symlink(out, link); err != nil {
		t.Fatal(err)
	}
	if err := (USB{Seed: dir, ISO: iso, Out: link}).Build(); err == nil {
		t.Error("the build replaced a symlink instead of refusing it")
	}
}

// TestUSBChecksImage: whatever xorriso says, an image without the new grub.cfg, or without Ubuntu's boot setup, is no image.
func TestUSBChecksImage(t *testing.T) {
	iso, dir := stockISO(t, stockGrub, md5sums(stockGrub)), noCloud(t)
	x, _ := exec.LookPath("xorriso")
	bin := t.TempDir()
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, tc := range []struct{ from, to, want string }{
		{"/boot/grub/grub.cfg", "/boot/grub/other.cfg", "doesn't have the new grub.cfg"},
		{"replay", "discard", "lost part of Ubuntu's boot setup"},
	} {
		// as it writes the image, this xorriso takes from for to
		sh := "#!/bin/sh\ncase \"$*\" in *-outdev*) for a; do shift; [ \"$a\" != '" + tc.from + "' ] || a='" + tc.to + "'; set -- \"$@\" \"$a\"; done ;; esac\nexec '" + x + "' \"$@\"\n"
		if err := os.WriteFile(filepath.Join(bin, "xorriso"), []byte(sh), 0o755); err != nil {
			t.Fatal(err)
		}
		out := filepath.Join(t.TempDir(), "agentbox.iso")
		if err := (USB{Seed: dir, ISO: iso, Out: out}).Build(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s for %s: %v, want %q in the error", tc.to, tc.from, err, tc.want)
		}
		if left, _ := os.ReadDir(filepath.Dir(out)); len(left) != 0 {
			t.Errorf("%s for %s: it left %v", tc.to, tc.from, left)
		}
	}
}

// TestUSBRefusesSharedDir: a local user who can write to the image's directory, or to a directory above it, could swap the
// finished image, or the installer beside it, so the build refuses those and leaves no file there. A sticky directory, as
// /tmp is, passes: no one else can rename or delete the image in it (#387).
func TestUSBRefusesSharedDir(t *testing.T) {
	dir := noCloud(t)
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
	t.Run("refused", func(t *testing.T) {
		curl(t, "exit 1") // no download before the check
		for _, d := range []string{shared, own, link, hop} {
			out := filepath.Join(d, "agentbox.iso")
			if err := (USB{Seed: dir, Out: out, Arch: "amd64"}).Build(); err == nil || !strings.Contains(err.Error(), shared+" is writable by others") {
				t.Errorf("%s: %v, want it refused: %s is writable by others", out, err, shared)
			}
		}
	})
	for d, want := range map[string]int{shared: 2, own: 0, priv: 0} { // shared holds own and link
		if ents, _ := os.ReadDir(d); len(ents) != want {
			t.Errorf("the refused builds left %d entries in %s, want %d", len(ents), d, want)
		}
	}
	out := filepath.Join(mkdir(t, filepath.Join(t.TempDir(), "sticky"), 0o777|os.ModeSticky), "agentbox.iso")
	if err := (USB{Seed: dir, ISO: stockISO(t, stockGrub, md5sums(stockGrub)), Out: out}).Build(); err != nil {
		t.Errorf("%s in a sticky dir: %v", out, err)
	} else if fi, err := os.Stat(out); err != nil || fi.Size() == 0 {
		t.Errorf("no image at %s: %v", out, err)
	}
	// to/.. is priv for the check and shared for the kernel: the image goes where the check looked
	if err := os.Symlink(own, filepath.Join(priv, "to")); err != nil {
		t.Fatal(err)
	}
	if err := (USB{Seed: dir, ISO: stockISO(t, stockGrub, md5sums(stockGrub)), Out: priv + "/to/../agentbox.iso"}).Build(); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(priv, "agentbox.iso")); err != nil {
		t.Errorf("the image isn't in the directory that was checked: %v", err)
	}
	if ents, _ := os.ReadDir(shared); len(ents) != 2 {
		t.Errorf("the image is in a directory that others can write to: %v", ents)
	}
}

// curl puts a curl first in PATH that logs its last argument, the URL, and then runs body: $o is the file to write.
func curl(t *testing.T, body string) (log func() string) {
	t.Helper()
	bin := t.TempDir()
	sh := "#!/bin/sh\nfor a; do [ \"$p\" = -o ] && o=$a; p=$a; done\necho \"$a\" >> '" + bin + "/log'\n" + body + "\n"
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(sh), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() string { b, _ := os.ReadFile(filepath.Join(bin, "log")); return string(b) }
}

// TestUbuntuISO: the pinned installer is downloaded once, from old-releases when Ubuntu has moved it, a download that broke
// off goes on, and none with another SHA-256 is ever used.
func TestUbuntuISO(t *testing.T) {
	was := ubuntuISOs["amd64"]
	t.Cleanup(func() { ubuntuISOs["amd64"] = was })
	u := was
	u.sha256 = fmt.Sprintf("%x", sha256.Sum256([]byte("installer\n")))
	ubuntuISOs["amd64"] = u
	for _, tc := range []struct {
		name, curl string
		urls       string // what curl is asked for
		want       string // in the error; empty: no error
	}{
		{"where it is now", "echo installer > \"$o\"", was.dir + was.name + "\n", ""},
		{"moved", "case $a in *//old-*) echo installer > \"$o\" ;; *) exit 22 ;; esac", was.dir + was.name + "\n" + oldReleases + was.name + "\n", ""},
		{"broken off", "[ -s \"$o\" ] || { printf inst > \"$o\"; exit 18; }; case \"$*\" in *' -C - '*) ;; *) : > \"$o\" ;; esac; echo aller >> \"$o\"",
			was.dir + was.name + "\n" + oldReleases + was.name + "\n", ""},
		{"nowhere", "exit 6", was.dir + was.name + "\n" + oldReleases + was.name + "\n", "it goes on where it stopped"},
		{"another file", "echo other > \"$o\"", was.dir + was.name + "\n", "Delete it and start again"},
	} {
		dir := t.TempDir()
		log := curl(t, tc.curl)
		for i := range 2 { // the second time it is there, if it is right
			path, err := ubuntuISO(dir, "amd64")
			b, _ := os.ReadFile(filepath.Join(dir, was.name))
			if tc.want == "" && (err != nil || string(b) != "installer\n") || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want) || b != nil) {
				t.Errorf("%s, time %d: %s, %v, and the installer is %q; want %q in the error", tc.name, i+1, path, err, b, tc.want)
			}
		}
		if got := log(); tc.want == "" && got != tc.urls || tc.want != "" && got != tc.urls+tc.urls {
			t.Errorf("%s: asked for\n%swant\n%s", tc.name, got, tc.urls)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, was.name), []byte("other\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	log := curl(t, "echo installer > \"$o\"")
	if _, err := ubuntuISO(dir, "amd64"); err == nil || !strings.Contains(err.Error(), "is not Ubuntu's installer") || log() != "" {
		t.Errorf("another file with the installer's name: %v, and curl got %q", err, log())
	}
}

// TestUbuntuPins: `agentbox seed --usb` and the VM's scripts take the same installers.
func TestUbuntuPins(t *testing.T) {
	b, err := os.ReadFile("../../hack/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	for arch, u := range ubuntuISOs {
		if !strings.Contains("\n"+string(b), "\n"+u.sha256+"  "+u.name+"\n") || !strings.HasSuffix(u.name, "-live-server-"+arch+".iso") {
			t.Errorf("hack/SHA256SUMS lacks %s  %s", u.sha256, u.name)
		}
	}
}
