package gens

import (
	"bytes"
	"crypto/sha256"
	"debug/pe"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
)

// The post-commit boot-chain step (ARCHITECTURE.md §3.3 step 6, §10, #742). shim and GRUB lie on the EFI system partition,
// or in a BIOS disk's boot area (bios.go), which all generations share. A build's grub-install does nothing, so an update
// of theirs waits for its trial's commit. That write is outside A/B, and nothing catches a new loader's first boot but the
// loader before it. So only a plan that an approver signed makes it.

// BootMarks are what a plan changes of what boots the box. BootChain is a package with files on the ESP or in the BIOS boot
// area, NewKernel a linux-image-*. Signed says that an approver signed the plan.
type BootMarks struct {
	BootChain bool `json:"bootChain,omitempty"`
	NewKernel bool `json:"newKernel,omitempty"`
	Signed    bool `json:"signed,omitempty"`
}

var reBootChain = regexp.MustCompile(`^(shim-signed|grub-efi-(amd64|arm64)-(signed|bin)|grub-pc(-bin)?)$`)

// bootMarks reads a plan's marks off its packages.
func bootMarks(acts []Action) (m BootMarks) {
	for _, a := range acts {
		name, _, _ := strings.Cut(a.Package, ":") // apt's name:arch
		m.BootChain = m.BootChain || reBootChain.MatchString(name)
		m.NewKernel = m.NewKernel || strings.HasPrefix(name, "linux-image-")
	}
	return m
}

// Vars, so the tests can move them off the box.
var (
	espDir      = "/boot/efi"
	shimDir     = "/usr/lib/shim"
	grubLib     = "/usr/lib/grub"
	firmwareDir = "/sys/firmware/efi" // there only if UEFI firmware booted the box
	dropCache   = dropPages
)

// The ESP has two loader paths. The firmware's boot entry starts live, EFI/ubuntu. When that fails it starts the disk's
// own path, EFI/BOOT. As grub-install leaves it, EFI/BOOT has shim's fallback program, which starts EFI/ubuntu again and
// puts back a boot entry that the firmware lost. Without that program and with a GRUB it boots the box by itself: kept.
// GRUB finds its grub.cfg through EFI/ubuntu/grub.cfg from either, and no step writes that file.
var (
	efiArch     = map[string]string{"amd64": "x64", "arm64": "aa64"}[runtime.GOARCH]
	efiGrub     = map[string]string{"amd64": "x86_64-efi", "arm64": "arm64-efi"}[runtime.GOARCH]
	live        = names{"EFI/ubuntu/grub" + efiArch + ".efi", "EFI/ubuntu/mm" + efiArch + ".efi", "EFI/ubuntu/BOOT" + strings.ToUpper(efiArch) + ".CSV", "EFI/ubuntu/shim" + efiArch + ".efi"}
	kept        = names{"EFI/BOOT/grub" + efiArch + ".efi", "EFI/BOOT/mm" + efiArch + ".efi", "", "EFI/BOOT/BOOT" + strings.ToUpper(efiArch) + ".EFI"}
	fallbackEFI = "EFI/BOOT/fb" + efiArch + ".efi"
	// while a new loader waits for the boot that settles it, EFI/BOOT has no fallback program. The one of the loader before
	// it and the new loader's own lie next to where it was: the packages of that boot may be a rollback's, or unsigned
	oldFallback, newFallback = fallbackEFI + ".old", fallbackEFI + ".next"
)

// A loader is the bytes of GRUB, MokManager, the text that shim's fallback program makes the boot entry from, and shim; a
// file that is not there is nil. names are its files in one of the two paths. shim, which starts the others, is written
// last.
type (
	loader [4][]byte
	names  [4]string
)

const (
	loaderGrub = 0
	loaderShim = 3
)

func (l loader) digest() string {
	h := sha256.New()
	for _, b := range l {
		s := sha256.Sum256(b)
		h.Write(s[:])
	}
	return hex.EncodeToString(h.Sum(nil))
}

// readLoader reads the loader at n on the ESP. What can't be read is as good as gone.
func readLoader(n names) (l loader) {
	for i, f := range n {
		if f != "" {
			l[i], _ = os.ReadFile(filepath.Join(espDir, f))
		}
	}
	return l
}

// packagedLoader reads the loader of the running generation's packages, with shim-signed's latest or previous shim.
func packagedLoader(shim string) (l loader, err error) {
	for i, f := range []string{filepath.Join(grubLib, efiGrub+"-signed", "grub"+efiArch+".efi.signed"), filepath.Join(shimDir, "mm"+efiArch+".efi"),
		filepath.Join(shimDir, "BOOT"+strings.ToUpper(efiArch)+".CSV"), filepath.Join(shimDir, "shim"+efiArch+".efi.signed."+shim)} {
		if l[i], err = os.ReadFile(f); err != nil {
			return l, err
		}
	}
	return l, nil
}

// put writes l's files at n on the ESP, those whose bytes differ, and then reads each one back from the disk. l must have
// what a loader can't boot without.
func (l loader) put(n names) error {
	if len(l[loaderGrub]) == 0 || len(l[loaderShim]) == 0 {
		return errors.New("a loader with no GRUB or no shim: not written")
	}
	for i, f := range n {
		if f != "" && l[i] != nil {
			if err := putESP(f, l[i]); err != nil {
				return err
			}
		}
	}
	for i, f := range n {
		if f != "" && l[i] != nil {
			if b, err := readDisk(filepath.Join(espDir, f)); err != nil || !bytes.Equal(b, l[i]) {
				return fmt.Errorf("%s does not read back as it was written (%v)", f, err)
			}
		}
	}
	return nil
}

// putESP makes b the content of the ESP's file f, if it isn't yet. vfat has no journal, so the order of the writes keeps a
// power cut from tearing the file: the new content is on the disk before the name points at it, and the old one keeps its
// clusters, by being open, until the name's change is on the disk. A cut can leave both names on the new content, which
// fsck mends at the next boot by emptying one of them.
func putESP(f string, b []byte) error {
	p := filepath.Join(espDir, f)
	old, err := os.Open(p)
	if err == nil {
		defer old.Close()
		if have, err := io.ReadAll(old); err == nil && bytes.Equal(have, b) {
			return nil
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	hold("esp " + f)
	logf("ESP: %s", f)
	w, err := os.Create(p + ".new") // over what a cut left
	if err != nil {
		return err
	}
	defer w.Close()
	if _, err = w.Write(b); err == nil {
		err = w.Sync()
	}
	if err == nil {
		err = os.Rename(p+".new", p)
	}
	if err == nil {
		err = errors.Join(w.Sync(), SyncDir(filepath.Dir(p))) // vfat keeps a file's size and first cluster by its name
	}
	if err != nil {
		os.Remove(p + ".new")
	}
	return err
}

// readDisk reads p's content past the page cache.
func readDisk(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := dropCache(f); err != nil {
		return nil, err
	}
	return io.ReadAll(f)
}

// chainRecord is os/bootchain.json: what boot-chain steps left to do. With nothing left there is no file.
type chainRecord struct {
	BootChain  string   `json:"bootChain,omitempty"`  // deferred, refused or failed: the next signed commit tries the write that Gen's owes
	Gen        string   `json:"gen,omitempty"`        // none until the alert is out
	Packages   string   `json:"packages,omitempty"`   // that write's (loaderPackages)
	DidNotBoot string   `json:"didNotBoot,omitempty"` // the digest of a loader that was written and did not boot the box: never written again
	Written    *written `json:"written,omitempty"`    // a new loader that no later boot has come through yet
}

// written is a loader on its way to live, or there, by Gen's commit in the boot BootID. The kept path is whole from
// before this is recorded until a later boot has settled it.
type written struct {
	Gen    string `json:"gen"`
	BootID string `json:"bootId"`
	SHA256 string `json:"sha256"`
}

func chainFile() string { return filepath.Join(StateDir, "bootchain.json") }

// readChain reads the record. One that is damaged owes a write: the step looks at the ESP itself, so it needs no more.
func readChain() (r chainRecord, err error) {
	b, err := os.ReadFile(chainFile())
	if errors.Is(err, fs.ErrNotExist) {
		return r, nil
	}
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		logf("bootchain.json: %v", err)
		return chainRecord{BootChain: "failed"}, nil
	}
	return r, nil
}

func (r chainRecord) save() error {
	if r == (chainRecord{}) {
		if err := os.Remove(chainFile()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return SyncDir(StateDir)
	}
	b, _ := json.Marshal(r)
	return WriteAtomic(chainFile(), append(b, '\n'), 0o600)
}

// errRefused: the packages' shim would not start the kernel of the generation that was just committed.
var errRefused = errors.New("the newest shim refuses the committed generation's kernel")

// loaderPackages is the versions that the running generation has of the packages with files in the boot chain.
func loaderPackages() (string, error) {
	b, err := os.ReadFile(dpkgStatus)
	name, have := "", []string(nil)
	for l := range strings.Lines(string(b)) {
		switch k, v, _ := strings.Cut(strings.TrimRight(l, "\n"), ": "); {
		case k == "Package":
			name = v
		case k == "Version" && reBootChain.MatchString(name):
			have = append(have, name+" "+v)
		}
	}
	slices.Sort(have)
	return strings.Join(have, ", "), err
}

// bootChain is the commit's boot-chain step for p, which is the default by now (§3.3 step 6). It runs when p's plan, or an
// earlier one whose write is owed, changed the loader; when a cut left p's own write half done; or when a new kernel may let
// the newest shim take the place of the previous one. An unsigned plan's write waits for the next signed one. left says why
// the loader is still the one that boots the box; its write is owed too. err says that no file has what is owed, so the
// commit must run again. A cut runs all of it again, and what it finds done it leaves.
func bootChain(p *Pending, top string) (left, err error) {
	if !p.Signed && !p.BootChain {
		return nil, nil
	}
	r, err := readChain()
	if err != nil {
		return nil, err
	}
	have, err := loaderPackages()
	if err != nil {
		return nil, err
	}
	owe := func(state, msg string) error {
		again := r.BootChain == state && r.Gen == p.Gen // a cut or an error ran this commit again
		r.BootChain, r.Packages = state, have
		if !again {
			r.Gen = ""
			if err := r.save(); err != nil { // before the alert: the commit runs again until this is saved
				return err
			}
			alertRecord("bootchain_"+state, nil, msg)
			r.Gen = p.Gen
		}
		return r.save()
	}
	if !p.Signed {
		return nil, owe("deferred", "an OS change that nobody signed has a boot loader update: it waits, and the next OS change that you sign writes it")
	}
	_, err = os.Stat(firmwareDir)
	uefi := err == nil
	// a write that is owed for other packages waits on: a rollback left them, and those that run now are older
	owed := r.BootChain != "" && (r.Packages == "" || r.Packages == have)
	if !p.BootChain && !owed && (r.Written == nil || r.Written.Gen != p.Gen) && !(p.NewKernel && uefi && liveShim("previous")) {
		return nil, nil
	}
	if uefi {
		err = writeESP(p, &r, top)
	} else {
		err = writeBIOS()
	}
	switch {
	case errors.Is(err, errRefused):
		return nil, owe("refused", "the boot loader was not updated: the newest shim would refuse the kernel that the box runs. The next OS change that you sign looks again")
	case err != nil:
		return fmt.Errorf("the boot-chain step: %w", err),
			owe("failed", "the boot loader was not updated: the one before it still boots the box, and the next OS change that you sign tries again")
	}
	r.BootChain, r.Gen, r.Packages = "", "", ""
	return nil, r.save()
}

// liveShim says whether the ESP has the running generation's latest or previous shim. An earlier step chose the previous one
// for a kept kernel.
func liveShim(v string) bool {
	p, err := packagedLoader(v)
	return err == nil && bytes.Equal(readLoader(live)[loaderShim], p[loaderShim])
}

// writeESP brings live to the packages' loader. It first checks the kernel that each kept generation boots against the
// newest shim, and makes the kept path whole.
func writeESP(p *Pending, r *chainRecord, top string) error {
	if _, err := mountRoot(espDir); err != nil {
		return err
	}
	id, err := BootID()
	if err != nil {
		return err
	}
	// a loader that an earlier boot wrote: this one says whether it works. One that a cut left half written says nothing
	if w := r.Written; w != nil && w.BootID != id && (w.Gen != p.Gen || w.SHA256 == readLoader(live).digest()) {
		if err := settleESP(r); err != nil {
			return err
		}
	}
	want, err := packagedLoader("latest")
	if err != nil {
		return err
	}
	now := readLoader(live)
	done := func(l loader) bool {
		if l.digest() == r.DidNotBoot {
			logf("the packages have the boot loader that did not boot this box: it is not written again")
			return true
		}
		return l.digest() == now.digest()
	}
	if done(want) {
		return nil
	}
	level, err := efiVar("SbatLevelRT-605dab50-e046-4300-abb6-3dd810dd8b23")
	if err != nil && !errors.Is(err, fs.ErrNotExist) { // none: no shim that has a level started this box
		return err
	}
	for _, i := range []int{loaderShim, loaderGrub} {
		if err := meetsSBAT(string(level), want[i]); err != nil {
			return err
		}
	}
	if r.Written == nil { // else a run of this commit that was cut has checked it, and made the kept path whole
		if booted, err := bootedLive(); err != nil {
			return err
		} else if !booted {
			return errors.New("the firmware did not start this boot by an entry for EFI/ubuntu, so it would not start a new loader there either")
		}
	}
	all, doomed, refused, err := refusedGens(top, p)
	if err != nil {
		return err
	}
	if len(refused) > 0 {
		// is-not-revoked knows only what the newest shim revokes. The one before it starts every other kernel, if this box
		// starts it: a newer shim that has run here may have raised the level past it
		prev, err := packagedLoader("previous")
		if err != nil && !errors.Is(err, fs.ErrNotExist) { // it may be there, and no generation is deleted for that
			return err
		}
		if err == nil {
			err = meetsSBAT(string(level), prev[loaderShim])
		}
		if err == nil {
			if want = prev; done(want) {
				return nil
			}
		} else {
			logf("no previous shim: %v", err)
			for _, g := range refused {
				alertRecord("bootchain_retired", map[string]any{"gen": g}, Gen(g)+" is deleted: the newest shim refuses its kernel, and the shim before it can't take its place")
			}
			// with the doomed ones: retention would keep one of those, whose kernel no one checked, in the place of a refused one
			if err := dropGens(top, all, append(doomed, refused...)); err != nil {
				return err
			}
		}
	}

	fb, err := os.ReadFile(filepath.Join(shimDir, "fb"+efiArch+".efi"))
	if err != nil {
		return err
	}
	if r.Written == nil {
		if err := now.put(kept); err != nil {
			return err
		}
	}
	// a rerun does this too: a run that put the loader before it back, and was cut then, has its fallback program back
	if err := putESP(newFallback, fb); err != nil {
		return err
	}
	if err := moveESP(fallbackEFI, oldFallback); err != nil { // last: from here on EFI/BOOT boots the box by itself
		return err
	}
	next := *r
	next.Written, next.DidNotBoot = &written{p.Gen, id, want.digest()}, ""
	if err := next.save(); err != nil {
		return err // r stays as it was: nothing is written, so no boot is to judge this loader
	}
	*r = next
	err = want.put(live)
	if err != nil {
		if berr := moveLoader(kept, live, oldFallback); berr != nil {
			return errors.Join(err, berr) // the kept path boots the box, and a later boot settles this
		}
		r.Written = nil
	}
	return err
}

// moveLoader copies the loader at from over the one at to, and puts its fallback program back. That comes last: with it in
// EFI/BOOT, only a whole EFI/ubuntu boots the box.
func moveLoader(from, to names, fallback string) error {
	if err := readLoader(from).put(to); err != nil {
		return err
	}
	if err := moveESP(fallback, fallbackEFI); err != nil {
		return err
	}
	for _, f := range []string{oldFallback, newFallback} { // the other loader's
		if err := os.Remove(filepath.Join(espDir, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return SyncDir(filepath.Join(espDir, "EFI/BOOT"))
}

// moveESP moves the ESP's file from to the name to, if it is there. A cut leaves it whole at one of the two. One while from
// is removed can leave that name with less of the file, or nothing: then to has all of it, and stays.
func moveESP(from, to string) error {
	b, err := os.ReadFile(filepath.Join(espDir, from))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if have, _ := os.ReadFile(filepath.Join(espDir, to)); !bytes.HasPrefix(have, b) {
		if err := putESP(to, b); err != nil {
			return err
		}
	}
	return errors.Join(os.Remove(filepath.Join(espDir, from)), SyncDir(filepath.Join(espDir, filepath.Dir(from))))
}

// refusedGens has is-not-revoked, shim-signed's own check for its newest shim, look at the kernel that each kept generation
// boots: the committed entry's, and the newest of each other. It returns all generations, those that retention deletes next,
// and the kept ones whose kernel that shim refuses. A kernel that the check can't read a signer of is an error.
func refusedGens(top string, p *Pending) (all, doomed, refused []int, err error) {
	if all, err = Generations(top); err != nil {
		return nil, nil, nil, err
	}
	if doomed, err = Doomed(all); err != nil {
		return nil, nil, nil, err
	}
	for _, g := range all {
		if slices.Contains(doomed, g) {
			continue
		}
		k := p.Kernel
		if Gen(g) != p.Gen {
			names, err := dirNames(filepath.Join(GensDir, Gen(g)))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, nil, nil, err
			}
			ks := Kernels(names)
			if len(ks) == 0 { // a cut left it half deleted, or half built
				if err := dropGens(top, all, []int{g}); err != nil {
					return nil, nil, nil, err
				}
				continue
			}
			k = ks[0]
		}
		_, err := run(filepath.Join(shimDir, "is-not-revoked"), filepath.Join(GensDir, Gen(g), "vmlinuz-"+k))
		if err == nil {
			logf("is-not-revoked: %s passes", Entry(Gen(g), k))
			continue
		}
		if !strings.Contains(err.Error(), ": revoked key ") { // it could not tell, and no generation is deleted for that
			return nil, nil, nil, err
		}
		logf("is-not-revoked: %s is refused: %v", Entry(Gen(g), k), err)
		if Gen(g) == p.Gen {
			return nil, nil, nil, errRefused
		}
		refused = append(refused, g)
	}
	return all, doomed, refused, nil
}

// settleChain looks at a new loader in a boot after the one that wrote it. LoaderWaits says when.
func settleChain() error {
	r, err := readChain()
	if err != nil || r.Written == nil {
		return err
	}
	if id, err := BootID(); err != nil || id == r.Written.BootID {
		return err
	}
	return settleESP(&r)
}

// LoaderWaits says whether a new boot loader, which a commit in an earlier boot wrote, waits for this boot's --settle.
func LoaderWaits() (bool, error) {
	r, err := readChain()
	if err != nil || r.Written == nil {
		return false, err
	}
	id, err := BootID()
	return err == nil && id != r.Written.BootID, err
}

// settleESP ends the wait of a new loader. The one that this boot came through goes to both paths. If that was the kept
// one, the new loader did not boot, and no commit writes it again. But one whose write failed says nothing: it stays owed.
func settleESP(r *chainRecord) error {
	if _, err := mountRoot(espDir); err != nil {
		return err
	}
	booted, err := bootedLive()
	if err != nil {
		return err
	}
	// A settle that was cut may have moved the one that booted already. With the fallback program back, each boot comes
	// through live. If live is no longer the new loader, the kept one was on its way there
	_, err = os.Stat(filepath.Join(espDir, fallbackEFI))
	if booted = (booted || err == nil) && readLoader(live).digest() == r.Written.SHA256; booted {
		err = moveLoader(live, kept, newFallback)
	} else {
		err = moveLoader(kept, live, oldFallback)
	}
	if err != nil {
		return err
	}
	switch {
	case booted:
		logf("the new boot loader of %s booted the box", r.Written.Gen)
	case r.Gen == r.Written.Gen: // its own commit could not write all of it
		logf("the write of %s's boot loader failed: the one before it is back in its place", r.Written.Gen)
	default:
		alertRecord("bootchain_failed", nil, "the new boot loader did not boot the box, which came up through the one before it. That one is back in its place, and the new one is not tried again")
		r.DidNotBoot = r.Written.SHA256
	}
	r.Written = nil
	return r.save()
}

// bootedLive says whether the firmware started live this boot, by the boot entry that it says it used. Without one it took
// the disk's own path.
func bootedLive() (bool, error) {
	const global = "-8be4df61-93ca-11d2-aa0d-00e098032b8c"
	n, err := efiVar("BootCurrent" + global)
	if err == nil && len(n) != 2 {
		err = fmt.Errorf("the firmware's BootCurrent has %d bytes", len(n))
	}
	var entry []byte
	if err == nil {
		entry, err = efiVar(fmt.Sprintf("Boot%04X", binary.LittleEndian.Uint16(n)) + global)
	}
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	path := bytes.ToLower(bytes.ReplaceAll(entry, []byte{0}, nil)) // UTF-16
	return bytes.Contains(path, []byte(`\efi\ubuntu\`)), nil
}

// efiVar reads a firmware variable, less the attributes that efivarfs puts first.
func efiVar(name string) ([]byte, error) {
	b, err := os.ReadFile(filepath.Join(firmwareDir, "efivars", name))
	if err == nil && len(b) < 4 {
		err = fmt.Errorf("%s has no attributes", name)
	}
	if err != nil {
		return nil, err
	}
	return b[4:], nil
}

// meetsSBAT is an error if this box's shim would not start the EFI program img: level, its SbatLevelRT, asks for a newer
// generation of a component than img's .sbat section has. A shim that finds itself below the level powers the box off.
func meetsSBAT(level string, img []byte) error {
	f, err := pe.NewFile(bytes.NewReader(img))
	if err != nil {
		return err
	}
	s := f.Section(".sbat")
	if s == nil {
		return errors.New("an EFI program with no .sbat section")
	}
	b, err := s.Data()
	if err != nil {
		return err
	}
	least, err := sbat(level)
	if err != nil {
		return err
	}
	have, err := sbat(string(bytes.TrimRight(b, "\x00")))
	if err != nil {
		return err
	}
	for c, n := range have {
		if n < least[c] {
			return fmt.Errorf("%s has SBAT generation %d, and this box starts none below %d", c, n, least[c])
		}
	}
	return nil
}

// sbat reads the generation of each component in SBAT's CSV: the first two fields of a line.
func sbat(csv string) (map[string]int, error) {
	m := map[string]int{}
	for l := range strings.Lines(strings.TrimRight(csv, "\x00")) {
		f := strings.Split(strings.TrimSpace(l), ",")
		if len(f) < 2 {
			if f[0] == "" {
				continue
			}
			return nil, fmt.Errorf("the SBAT line %q has no generation", l)
		}
		n, err := strconv.Atoi(f[1])
		if err != nil {
			return nil, fmt.Errorf("the SBAT line %q has no generation", l)
		}
		m[f[0]] = n
	}
	return m, nil
}
