package gens

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestBootMarks: what of a plan is the loader's and what is a kernel, by the packages' names (#742).
func TestBootMarks(t *testing.T) {
	loader, kernel := BootMarks{BootChain: true}, BootMarks{NewKernel: true}
	for name, want := range map[string]BootMarks{
		"shim-signed": loader, "grub-efi-amd64-signed": loader, "grub-efi-arm64-signed": loader, "grub-efi-amd64-bin": loader,
		"grub-efi-arm64-bin": loader, "grub-pc": loader, "grub-pc-bin": loader, "shim-signed:amd64": loader,
		"linux-image-7.0.0-12-generic": kernel, "linux-image-generic:arm64": kernel,
		"shim": {}, "grub-common": {}, "grub2-common": {}, "grub-efi-amd64": {}, "linux-modules-7.0.0-12-generic": {}, "xshim-signed": {}, "hello": {},
	} {
		if got := bootMarks([]Action{{Package: "hello"}, {Package: name}}); got != want {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if got, want := bootMarks([]Action{{Package: "linux-image-7.0-2"}, {Package: "grub-pc"}}), (BootMarks{BootChain: true, NewKernel: true}); got != want {
		t.Errorf("both: %+v", got)
	}
}

// efi is as much of an EFI program as the step reads: a PE file with an .sbat section. Its version follows the #.
func efi(sbat, version string) string {
	data := []byte("sbat,1,SBAT Version,sbat,1,https://example.com\n" + sbat + "\n\x00\x00\x00")
	b := binary.LittleEndian.AppendUint32(append([]byte("MZ"), make([]byte, 0x3a)...), 0x40)
	w := bytes.NewBuffer(append(b, "PE\x00\x00"...))
	binary.Write(w, binary.LittleEndian, pe.FileHeader{Machine: pe.IMAGE_FILE_MACHINE_AMD64, NumberOfSections: 1})
	sec := pe.SectionHeader32{SizeOfRawData: uint32(len(data)), PointerToRawData: uint32(w.Len() + binary.Size(pe.SectionHeader32{}))}
	copy(sec.Name[:], ".sbat")
	binary.Write(w, binary.LittleEndian, sec)
	return w.String() + string(data) + "#" + version
}

// packages gives the running generation version v of shim-signed and the signed GRUB. Its previous shim is v with a p, at
// SBAT generation prevSBAT; with 0 there is none.
func (b *box) packages(v string, prevSBAT int) {
	a := strings.ToUpper(efiArch)
	b.write(filepath.Join(grubLib, efiGrub+"-signed/grub"+efiArch+".efi.signed"), efi("grub,5", v))
	b.write(filepath.Join(shimDir, "mm"+efiArch+".efi"), "mm#"+v)
	b.write(filepath.Join(shimDir, "fb"+efiArch+".efi"), "fb#"+v)
	b.write(filepath.Join(shimDir, "BOOT"+a+".CSV"), "csv#"+v)
	b.write(filepath.Join(shimDir, "shim"+efiArch+".efi.signed.latest"), efi("shim,4", v))
	os.Remove(filepath.Join(shimDir, "shim"+efiArch+".efi.signed.previous"))
	if prevSBAT > 0 {
		b.write(filepath.Join(shimDir, "shim"+efiArch+".efi.signed.previous"), efi(fmt.Sprintf("shim,%d", prevSBAT), v+"p"))
	}
}

// startedBy has the firmware say that it started this boot by an entry with path.
func (b *box) startedBy(path string) {
	entry := "\x07\x00\x00\x00\x01\x00\x00\x00\x62\x00" + "u\x00b\x00\x00\x00\x04\x01\x2a\x00"
	for _, c := range path {
		entry += string([]byte{byte(c), 0})
	}
	b.write(filepath.Join(firmwareDir, "efivars/BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c"), "\x06\x00\x00\x00\x1a\x00")
	b.write(filepath.Join(firmwareDir, "efivars/Boot001A-8be4df61-93ca-11d2-aa0d-00e098032b8c"), entry)
}

const (
	viaLive = `\EFI\Ubuntu\shimx64.efi`
	viaDisk = "" // the disk's own entry names no file
)

// uefiBox is a box on UEFI firmware, with version 1's loader where grub-install puts it, that has booted gen-3's trial.
// gen-3 has version 2's, and shim's SBAT level is at 2. calls has the ESP's writes and is-not-revoked's runs, which refuses
// a kernel that says revoked. It returns the audit log's ALERT records.
func uefiBox(t *testing.T, m BootMarks) (*box, *[]string) {
	b := newBox(t)
	b.packages("1", 0)
	want, err := packagedLoader("latest")
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range live {
		b.write(filepath.Join(espDir, f), string(want[i]))
	}
	b.write(filepath.Join(espDir, "EFI/ubuntu/grub.cfg"), "configfile /grub/grub.cfg")
	b.write(filepath.Join(espDir, kept[loaderShim]), string(want[loaderShim]))
	b.write(filepath.Join(espDir, kept[1]), "mm#1")
	b.write(filepath.Join(espDir, fallbackEFI), "fb#1")
	b.write(filepath.Join(firmwareDir, "efivars/SbatLevelRT-605dab50-e046-4300-abb6-3dd810dd8b23"), "\x06\x00\x00\x00sbat,1,2023012900\nshim,2\ngrub,3\ngrub.debian,4\n")
	b.startedBy(viaLive)
	isNot := filepath.Join(shimDir, "is-not-revoked")
	b.write(isNot, "#!/bin/sh\nd=${1%/*}; echo \"is-not-revoked ${d##*/}\" >> \"$BOX/calls\"\ncase $(cat \"$1\") in revoked) echo \"E: $1: revoked key CN=Old used\" ;; no*) echo \"E: $1: Could not find signing subject\" ;; *) exit 0 ;; esac >&2\nexit 1\n")
	os.Chmod(isNot, 0o755)
	trial := trial3
	trial.BootMarks = m
	if _, err := Arm(trial, "pnd_1", "h1", false, b.top); err != nil {
		t.Fatal(err)
	}
	b.boot("gen-3", "boot-2")
	b.linux("gen-3")
	b.packages("2", 0)
	b.calls()
	Hold = b.log
	return b, b.records()
}

// records collects the audit log's ALERT records, by reason and generation. Each comes with one alert to the human.
func (b *box) records() *[]string {
	recs, sent := new([]string), 0
	Alert = func(key, _, msg string) {
		if sent++; key != "" || msg == "" {
			b.t.Errorf("alert %q %q", key, msg)
		}
	}
	Record = func(rec map[string]any) {
		if sent--; sent != 0 || rec["type"] != "ALERT" {
			b.t.Errorf("%v, with %d alerts too many", rec, sent)
		}
		r := fmt.Sprint(rec["reason"])
		if g, ok := rec["gen"]; ok {
			r += fmt.Sprintf(" %d", g)
		}
		*recs = append(*recs, r)
	}
	return recs
}

// esp shows the versions of GRUB, MokManager, the CSV and shim in the ESP's live and kept paths, and whether shim's
// fallback program is in the latter.
func (b *box) esp() string {
	b.t.Helper()
	if n, _ := filepath.Glob(filepath.Join(espDir, "EFI/*/*.new")); len(n) > 0 {
		b.t.Errorf("left on the ESP: %q", n)
	}
	s := []string{}
	for _, f := range slices.Concat(live[:], []string{"|"}, kept[:], []string{fallbackEFI}) {
		if f == "|" || f == "" {
			s = append(s, f)
			continue
		}
		c, err := os.ReadFile(filepath.Join(espDir, f))
		_, v, _ := strings.Cut(string(c), "#")
		if err != nil {
			v = "-"
		}
		s = append(s, v)
	}
	if c, _ := os.ReadFile(filepath.Join(espDir, "EFI/ubuntu/grub.cfg")); string(c) != "configfile /grub/grub.cfg" {
		b.t.Errorf("EFI/ubuntu/grub.cfg is %q", c)
	}
	return strings.Join(slices.DeleteFunc(s, func(v string) bool { return v == "" }), " ")
}

// chain is bootchain.json, less its digests; "" is no file.
func (b *box) chain() string {
	r, err := readChain()
	if err != nil {
		b.t.Fatal(err)
	}
	s := []string{r.BootChain, r.Gen}
	if r.DidNotBoot != "" {
		s = append(s, "didNotBoot")
	}
	if r.Written != nil {
		s = append(s, "written", r.Written.Gen, r.Written.BootID)
	}
	return strings.TrimSpace(strings.Join(s, " "))
}

const (
	stock    = "1 1 1 1 | - 1 1 1" // version 1 as grub-install left it
	updated  = "2 2 2 2 | 1 1 1 -" // version 2 after its commit: version 1 is whole in EFI/BOOT, with no fallback program
	settled2 = "2 2 2 2 | 2 2 2 2" // and once it has booted the box
	back1    = "1 1 2 1 | 1 1 1 2" // version 1 back in its place, but for the CSV, which EFI/BOOT has no copy of
)

// TestBootChain: what the step writes, by who signed the plan, what the plan and earlier ones changed, and which kept
// kernels the newest shim refuses (#742).
func TestBootChain(t *testing.T) {
	signed := BootMarks{BootChain: true, Signed: true}
	revoke := func(b *box, gen string) { b.write(filepath.Join(GensDir, gen, "vmlinuz-7.0-1"), "revoked") }
	for _, tc := range []struct {
		name   string
		marks  BootMarks
		set    func(b *box)
		esp    string
		chain  string
		alerts []string
		checks []string // the generations whose kernel is-not-revoked sees
		gens   []int    // left after the commit; nil is both
		err    string
	}{
		{"a signed update", signed, nil, updated, "written gen-3 boot-2", nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"a plan with nothing of the loader's", BootMarks{Signed: true}, nil, stock, "", nil, nil, nil, ""},
		{"a new kernel", BootMarks{NewKernel: true, Signed: true}, nil, stock, "", nil, nil, nil, ""},
		{"an unsigned update waits", BootMarks{BootChain: true}, nil, stock, "deferred gen-3", []string{"bootchain_deferred"}, nil, nil, ""},
		{"a second unsigned update waits too", BootMarks{BootChain: true}, func(b *box) { chainRecord{BootChain: "deferred", Gen: "gen-2"}.save() }, stock, "deferred gen-3",
			[]string{"bootchain_deferred"}, nil, nil, ""},
		{"an unsigned update whose commit runs again", BootMarks{BootChain: true}, func(b *box) { chainRecord{BootChain: "deferred", Gen: "gen-3"}.save() }, stock, "deferred gen-3",
			nil, nil, nil, ""},
		{"an unsigned plan leaves what waits", BootMarks{NewKernel: true}, func(b *box) { chainRecord{BootChain: "deferred", Gen: "gen-2"}.save() }, stock, "deferred gen-2", nil, nil, nil, ""},
		{"any signed plan writes what waits", BootMarks{Signed: true}, func(b *box) { chainRecord{BootChain: "deferred", Gen: "gen-2"}.save() }, updated, "written gen-3 boot-2",
			nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"the ESP has the packages' loader", signed, func(b *box) { b.packages("1", 0) }, stock, "", nil, nil, nil, ""},

		{"the shim refuses the committed kernel", signed, func(b *box) { revoke(b, "gen-3") }, stock, "refused gen-3", []string{"bootchain_refused"}, []string{"gen-2", "gen-3"}, nil, ""},
		{"it refuses another, and the previous shim boots here", signed, func(b *box) { revoke(b, "gen-2"); b.packages("2", 2) }, "2 2 2 2p | 1 1 1 -", "written gen-3 boot-2",
			nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"it refuses another, and the previous shim is below the box's SBAT level", signed, func(b *box) { revoke(b, "gen-2"); b.packages("2", 1) }, updated, "written gen-3 boot-2",
			[]string{"bootchain_retired 2"}, []string{"gen-2", "gen-3"}, []int{3}, ""},
		{"it refuses another, and there is no previous shim", signed, func(b *box) { revoke(b, "gen-2") }, updated, "written gen-3 boot-2",
			[]string{"bootchain_retired 2"}, []string{"gen-2", "gen-3"}, []int{3}, ""},
		{"it can't tell for another", signed, func(b *box) { b.write(filepath.Join(GensDir, "gen-2/vmlinuz-7.0-1"), "no signature") }, stock, "failed gen-3",
			[]string{"bootchain_failed"}, []string{"gen-2"}, nil, "signing subject"},
		{"a new kernel on a box with the previous shim", BootMarks{NewKernel: true, Signed: true}, func(b *box) {
			b.packages("2", 2)
			p, _ := packagedLoader("previous")
			p.put(live)
		}, "2 2 2 2 | 2 2 2p -", "written gen-3 boot-2", nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"a new kernel with an older one still refused", BootMarks{NewKernel: true, Signed: true}, func(b *box) {
			revoke(b, "gen-2")
			b.packages("2", 2)
			p, _ := packagedLoader("previous")
			p.put(live)
		}, "2 2 2 2p | - 1 1 1", "", nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"an older kernel in a kept generation", signed, func(b *box) { b.write(filepath.Join(GensDir, "gen-2/vmlinuz-6.9-1"), "revoked") }, updated, "written gen-3 boot-2",
			nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"a newer kernel than the committed entry's", signed, func(b *box) { b.write(filepath.Join(GensDir, "gen-3/vmlinuz-7.1-1"), "revoked") }, updated, "written gen-3 boot-2",
			nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"a new kernel's write, cut while the old loader was put back", BootMarks{NewKernel: true, Signed: true}, func(b *box) {
			w, _ := packagedLoader("latest")
			readLoader(live).put(kept)
			os.Remove(filepath.Join(espDir, fallbackEFI))
			b.write(filepath.Join(espDir, live[loaderShim]), string(w[loaderShim]))
			chainRecord{Written: &written{"gen-3", "boot-1", w.digest()}}.save()
		}, updated, "written gen-3 boot-2", nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"a generation that a cut left half deleted", signed, func(b *box) { os.RemoveAll(filepath.Join(GensDir, "gen-2")) }, updated, "written gen-3 boot-2", nil, []string{"gen-3"}, []int{2, 3}, ""},

		{"the newest shim is below the SBAT level", signed, func(b *box) {
			b.write(filepath.Join(shimDir, "shim"+efiArch+".efi.signed.latest"), efi("shim,1", "2"))
		}, stock, "failed gen-3", []string{"bootchain_failed"}, nil, nil, "SBAT"},
		{"GRUB is", signed, func(b *box) {
			b.write(filepath.Join(grubLib, efiGrub+"-signed/grub"+efiArch+".efi.signed"), efi("grub,4\ngrub.debian,3", "2"))
		}, stock, "failed gen-3", []string{"bootchain_failed"}, nil, nil, "SBAT"},
		{"no SBAT level", signed, func(b *box) {
			os.Remove(filepath.Join(firmwareDir, "efivars/SbatLevelRT-605dab50-e046-4300-abb6-3dd810dd8b23"))
		}, updated, "written gen-3 boot-2", nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"an SBAT level that can't be read", signed, func(b *box) {
			b.write(filepath.Join(firmwareDir, "efivars/SbatLevelRT-605dab50-e046-4300-abb6-3dd810dd8b23"), "\x06\x00")
		}, stock, "failed gen-3", []string{"bootchain_failed"}, nil, nil, "no attributes"},
		{"EFI/ubuntu has no GRUB", signed, func(b *box) { os.Remove(filepath.Join(espDir, live[loaderGrub])) }, "- 1 1 1 | - 1 1 1", "failed gen-3",
			[]string{"bootchain_failed"}, []string{"gen-2", "gen-3"}, nil, "no GRUB"},
		{"the ESP is not mounted", signed, func(b *box) {
			b.write(filepath.Join(procDir, "self/mountinfo"), "35 1 0:32 / /x rw - btrfs /dev/x rw\n")
		}, stock, "failed gen-3",
			[]string{"bootchain_failed"}, nil, nil, "not a mount point"},
		{"the firmware lost its boot entry", signed, func(b *box) { b.startedBy(viaDisk) }, stock, "failed gen-3", []string{"bootchain_failed"}, nil, nil, "entry"},
		{"the firmware's BootCurrent is damaged", signed, func(b *box) {
			b.write(filepath.Join(firmwareDir, "efivars/BootCurrent-8be4df61-93ca-11d2-aa0d-00e098032b8c"), "\x06\x00\x00\x00\x1a\x00\x00")
		}, stock, "failed gen-3", []string{"bootchain_failed"}, nil, nil, "BootCurrent has 3 bytes"},
		{"the firmware has no boot entries", signed, func(b *box) { os.RemoveAll(filepath.Join(firmwareDir, "efivars")) }, stock, "failed gen-3",
			[]string{"bootchain_failed"}, nil, nil, "entry"},
		{"the newest loader did not boot this box", signed, func(b *box) {
			revoke(b, "gen-2")
			w, _ := packagedLoader("latest")
			chainRecord{DidNotBoot: w.digest()}.save()
		}, stock, "didNotBoot", nil, nil, nil, ""},
		{"no signed GRUB", signed, func(b *box) { os.RemoveAll(grubLib) }, stock, "failed gen-3", []string{"bootchain_failed"}, nil, nil, "no such file"},
		{"a signed plan tries a failed write again", BootMarks{Signed: true}, func(b *box) { chainRecord{BootChain: "failed", Gen: "gen-2"}.save() }, updated, "written gen-3 boot-2",
			nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"a damaged record", BootMarks{Signed: true}, func(b *box) { b.write(chainFile(), `{"bootChain":"def`) }, updated, "written gen-3 boot-2", nil, []string{"gen-2", "gen-3"}, nil, ""},
		{"a damaged record and an unsigned plan", BootMarks{NewKernel: true}, func(b *box) { b.write(chainFile(), "") }, stock, "failed", nil, nil, nil, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, alerts := uefiBox(t, tc.marks)
			if tc.set != nil {
				tc.set(b)
			}
			err := Commit("gen-3", b.top)
			if (err == nil) != (tc.err == "") || err != nil && !strings.Contains(err.Error(), tc.err) {
				t.Errorf("Commit: %v, want an error with %q", err, tc.err)
			}
			if p, _ := ReadPending(); p != nil || b.grub()["saved_entry"] != trial3.Entry {
				t.Errorf("not committed: pending %+v, grubenv %v", p, b.grub())
			}
			if got := b.esp(); got != tc.esp {
				t.Errorf("the ESP has %s, want %s", got, tc.esp)
			}
			if b.chain() != tc.chain {
				t.Errorf("bootchain.json: %s, want %s", b.chain(), tc.chain)
			}
			if !slices.Equal(*alerts, tc.alerts) {
				t.Errorf("alerts %q, want %q", *alerts, tc.alerts)
			}
			var checks []string
			for _, c := range b.calls() {
				if g, ok := strings.CutPrefix(c, "is-not-revoked_"); ok {
					checks = append(checks, g)
				}
			}
			if !slices.Equal(checks, tc.checks) {
				t.Errorf("is-not-revoked saw %q, want %q", checks, tc.checks)
			}
			want := tc.gens
			if want == nil {
				want = []int{2, 3}
			}
			if got, _ := Generations(b.top); !slices.Equal(got, want) {
				t.Errorf("generations %v, want %v", got, want)
			}
		})
	}
	// retention deletes gen-2 right after the step, so a shim that refuses its kernel changes nothing
	t.Run("a generation past retention", func(t *testing.T) {
		b, alerts := uefiBox(t, signed)
		for _, g := range []string{"gen-4", "gen-5", "gen-6"} {
			b.gen(g)
		}
		revoke(b, "gen-2")
		b.packages("2", 2)
		b.write(Committed, "agentbox-gen-6-7.0-1\n")
		b.env("saved_entry=agentbox-gen-6-7.0-1")
		b.boot("gen-6", "boot-3")
		if err := bootChain(&Pending{Gen: "gen-6", Kernel: "7.0-1", BootMarks: signed}, b.top); err != nil || b.esp() != updated || len(*alerts) != 0 {
			t.Errorf("%v: the ESP has %s; alerts %q", err, b.esp(), *alerts)
		}
	})
	// and none that retention was about to delete, whose kernel no one checked, stays in the place of a refused one
	t.Run("a refused generation, and others past retention", func(t *testing.T) {
		b, alerts := uefiBox(t, signed)
		for _, g := range []string{"gen-4", "gen-5", "gen-6"} {
			b.gen(g)
		}
		revoke(b, "gen-3")
		revoke(b, "gen-4")
		b.write(Committed, "agentbox-gen-6-7.0-1\n")
		b.env("saved_entry=agentbox-gen-6-7.0-1")
		b.boot("gen-6", "boot-3")
		os.Remove(filepath.Join(StateDir, "pending.json"))
		err := errors.Join(bootChain(&Pending{Gen: "gen-6", Kernel: "7.0-1", BootMarks: signed}, b.top), PruneGens(b.top))
		if err != nil || b.esp() != updated || !slices.Equal(*alerts, []string{"bootchain_retired 4"}) {
			t.Errorf("%v: the ESP has %s; alerts %q", err, b.esp(), *alerts)
		}
		if got, _ := Generations(b.top); !slices.Equal(got, []int{5, 6}) {
			t.Errorf("generations %v stay, and the newest shim's check saw the kernels of 5 and 6 alone", got)
		}
	})
}

// TestCommitOrder: the dry run, saved_entry, the record of the generation it replaces, grub.cfg, the kernels' check, the
// loader that boots the box to EFI/BOOT, the new one over EFI/ubuntu with shim last, the snapshots' deletes, and then
// pending.json (§3.3 step 6, #742).
func TestCommitOrder(t *testing.T) {
	b, _ := uefiBox(t, BootMarks{BootChain: true, Signed: true})
	b.write(filepath.Join(b.dir, "bin/grub-mkconfig"), "#!/bin/sh\necho grub-mkconfig >> \"$BOX/calls\"\n"+
		"echo \"menuentry 'x' --id 'agentbox-gen-3-7.0-1' {\n linux /k ro rootflags=subvol=@gen-3\n}\" > \"$2\"\n")
	b.write(filepath.Join(SnapshotsDir, "ntfy-pre-gen-3/.uuid"), "x")
	Settled = func(string) { b.log("settled") }
	if err := Commit("gen-3", b.top); err != nil {
		t.Fatal(err)
	}
	want := []string{"grub-mkconfig", "grub-editenv_set_saved_entry=" + trial3.Entry, "grub-editenv_list", "previous", "grub-mkconfig", "is-not-revoked_gen-2", "is-not-revoked_gen-3",
		"esp_" + kept[loaderGrub]}
	for _, f := range live {
		want = append(want, "esp_"+f)
	}
	if got, want := b.calls(), append(want, "delete_ntfy-pre-gen-3", "settled"); !slices.Equal(got, want) {
		t.Errorf("a commit did\n%q, want\n%q", got, want)
	}
}

// boots is the box's next boot, of the committed gen-3, through live or by the disk's own path.
func (b *box) boots(id, via string) {
	b.boot("gen-3", id)
	b.startedBy(via)
}

// TestNewLoaderBoots: a new loader's first boot says whether it works. If it booted the box, it goes to EFI/BOOT too; if
// the box came up through the one before it, that one goes back to EFI/ubuntu, and no commit writes the same one again.
func TestNewLoaderBoots(t *testing.T) {
	signed := BootMarks{BootChain: true, Signed: true}
	commit := func(t *testing.T) (*box, *[]string) {
		b, alerts := uefiBox(t, signed)
		if err := Commit("gen-3", b.top); err != nil || b.esp() != updated {
			t.Fatalf("Commit: %v; the ESP has %s", err, b.esp())
		}
		return b, alerts
	}
	t.Run("it boots the box", func(t *testing.T) {
		b, alerts := commit(t)
		if w, err := LoaderWaits(); w || err != nil {
			t.Errorf("it waits in the boot that wrote it: %v", err)
		}
		if err := SettleBoot(); err != nil || b.esp() != updated {
			t.Errorf("the same boot settled it: %v; the ESP has %s", err, b.esp())
		}
		b.boots("boot-3", viaLive)
		if w, err := LoaderWaits(); !w || err != nil {
			t.Errorf("it does not wait in the next boot: %v", err)
		}
		if err := SettleBoot(); err != nil || b.esp() != settled2 || b.chain() != "" || len(*alerts) != 0 {
			t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
		}
		if _, err := os.Stat(chainFile()); err == nil {
			t.Error("bootchain.json stays with nothing in it")
		}
		if w, err := LoaderWaits(); w || err != nil {
			t.Errorf("it still waits: %v", err)
		}
	})
	for name, lose := range map[string]func(b *box){"it does not": func(*box) {}, "the firmware has no entry any more": func(*box) { os.RemoveAll(filepath.Join(firmwareDir, "efivars")) }} {
		t.Run(name, func(t *testing.T) {
			b, alerts := commit(t)
			b.write(filepath.Join(espDir, live[loaderGrub]), "tor")
			b.boots("boot-3", viaDisk)
			lose(b)
			if err := SettleBoot(); err != nil || b.esp() != back1 || b.chain() != "failed gen-3 didNotBoot" || !slices.Equal(*alerts, []string{"bootchain_failed"}) {
				t.Fatalf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
			}
			// the next signed plan does not write it again, but the next version's
			next := &Pending{Gen: "gen-4", Kernel: "7.0-1", BootMarks: signed}
			b.gen("gen-4")
			b.write(Committed, "agentbox-gen-4-7.0-1\n")
			b.boot("gen-4", "boot-4")
			b.startedBy(viaLive)
			if err := bootChain(next, b.top); err != nil || b.esp() != back1 || b.chain() != "didNotBoot" || len(*alerts) != 1 {
				t.Errorf("the same loader again: %v; the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
			}
			b.packages("3", 0)
			if err := bootChain(next, b.top); err != nil || b.esp() != "3 3 3 3 | 1 1 1 -" || b.chain() != "written gen-4 boot-4" || len(*alerts) != 1 {
				t.Errorf("the next loader: %v; the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
			}
		})
	}
	t.Run("it has the previous shim", func(t *testing.T) {
		b, alerts := uefiBox(t, signed)
		b.write(filepath.Join(GensDir, "gen-2/vmlinuz-7.0-1"), "revoked")
		b.packages("2", 2)
		if err := Commit("gen-3", b.top); err != nil {
			t.Fatal(err)
		}
		b.boots("boot-3", viaLive)
		if err := SettleBoot(); err != nil || b.esp() != "2 2 2 2p | 2 2 2p 2" || b.chain() != "" || len(*alerts) != 0 {
			t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
		}
	})
	// a rollback is the next boot: its older packages' fallback program may be one that the new shim refuses
	t.Run("a generation with older packages boots through it", func(t *testing.T) {
		b, alerts := commit(t)
		b.packages("1", 0)
		b.boots("boot-3", viaLive)
		if err := SettleBoot(); err != nil || b.esp() != "2 2 2 2 | 2 2 2 -" || b.chain() != "" || len(*alerts) != 0 {
			t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
		}
	})
	t.Run("the ESP does not mount in that boot", func(t *testing.T) {
		b, alerts := commit(t)
		b.boots("boot-3", viaLive)
		b.write(filepath.Join(procDir, "self/mountinfo"), "35 1 0:32 / /x rw - btrfs /dev/x rw\n")
		if err := SettleBoot(); err == nil || b.esp() != updated || b.chain() != "written gen-3 boot-2" || len(*alerts) != 0 {
			t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
		}
	})
	t.Run("the next trial's commit settles it first", func(t *testing.T) {
		b, alerts := commit(t)
		b.gen("gen-4")
		b.write(Committed, "agentbox-gen-4-7.0-1\n")
		b.boot("gen-4", "boot-3")
		b.packages("3", 0)
		if err := bootChain(&Pending{Gen: "gen-4", Kernel: "7.0-1", BootMarks: signed}, b.top); err != nil || b.esp() != "3 3 3 3 | 2 2 2 -" || b.chain() != "written gen-4 boot-3" || len(*alerts) != 0 {
			t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
		}
	})
	// an unsigned plan's commit leaves it to the next boot, and the one that waits next to it
	t.Run("an unsigned update after it", func(t *testing.T) {
		b, alerts := commit(t)
		b.boot("gen-3", "boot-3")
		if err := bootChain(&Pending{Gen: "gen-4", BootMarks: BootMarks{BootChain: true}}, b.top); err != nil || b.chain() != "deferred gen-4 written gen-3 boot-2" {
			t.Errorf("%v: %s", err, b.chain())
		}
		if err := SettleBoot(); err != nil || b.esp() != settled2 || b.chain() != "deferred gen-4" || !slices.Equal(*alerts, []string{"bootchain_deferred"}) {
			t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
		}
	})
}

// power runs f until the power goes at point.
func (b *box) power(point string, f func()) {
	b.t.Helper()
	type cut struct{}
	Hold = func(p string) {
		if p == point {
			panic(cut{})
		}
	}
	defer func() {
		Hold = nil
		if r := recover(); r != (cut{}) {
			b.t.Fatalf("no cut at %s: %v", point, r)
		}
	}()
	f()
}

// TestLoaderCuts: at each write of a loader the power goes. EFI/BOOT boots the box from before the first write to
// EFI/ubuntu, by itself; the next boot, through either, runs the commit again; and the boot after it settles the loader.
// fsck may have emptied the file whose rename was cut, as both its names had the same clusters. The same holds for the
// writes that settle a loader.
func TestLoaderCuts(t *testing.T) {
	points := []string{"esp " + kept[loaderGrub]}
	for _, f := range live {
		points = append(points, "esp "+f)
	}
	for i, point := range points {
		for _, torn := range []string{"", live[loaderGrub], live[loaderShim]} {
			if torn != "" && i < 2 {
				continue // EFI/ubuntu is not written yet
			}
			t.Run(point+" "+torn, func(t *testing.T) {
				b, alerts := uefiBox(t, BootMarks{BootChain: true, Signed: true})
				b.power(point, func() { Commit("gen-3", b.top) })
				via := viaLive
				if torn != "" {
					b.write(filepath.Join(espDir, torn), "")
					via = viaDisk
				}
				if got := b.esp(); i > 0 && !strings.HasSuffix(got, "| 1 1 1 -") || i > 0 && b.chain() != "written gen-3 boot-2" || i == 0 && got != stock {
					t.Fatalf("after the cut the ESP has %s; %s", got, b.chain())
				}
				b.boots("boot-3", via)
				if err := Commit("gen-3", b.top); err != nil || b.esp() != updated || b.chain() != "written gen-3 boot-3" {
					t.Fatalf("the rerun: %v; the ESP has %s; %s", err, b.esp(), b.chain())
				}
				b.boots("boot-4", viaLive)
				if err := SettleBoot(); err != nil || b.esp() != settled2 || b.chain() != "" || len(*alerts) != 0 {
					t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
				}
			})
		}
	}
	// a cut after the last write: the boot after it says that the loader works, and the rerun writes nothing over it
	b, _ := uefiBox(t, BootMarks{BootChain: true, Signed: true})
	p, err := ReadPending()
	if err := errors.Join(err, WriteAtomic(Committed, []byte(p.Entry+"\n"), 0o644), bootChain(p, b.top)); err != nil {
		t.Fatal(err)
	}
	b.boots("boot-3", viaLive)
	if err := Commit("gen-3", b.top); err != nil || b.esp() != settled2 || b.chain() != "" {
		t.Errorf("%v: the ESP has %s; %s", err, b.esp(), b.chain())
	}

	settle := map[string][]string{viaLive: {"esp " + kept[0], "esp " + kept[1], "esp " + kept[3], "esp " + fallbackEFI}, viaDisk: {"esp " + live[0], "esp " + live[1], "esp " + live[3], "esp " + fallbackEFI}}
	for via, points := range settle {
		for _, point := range points {
			t.Run("settle "+via+" "+point, func(t *testing.T) {
				b, alerts := uefiBox(t, BootMarks{BootChain: true, Signed: true})
				if err := Commit("gen-3", b.top); err != nil {
					t.Fatal(err)
				}
				b.boots("boot-3", via)
				b.power(point, func() { SettleBoot() })
				if got, whole := b.esp(), map[string]string{viaLive: "2 2 2 2 |", viaDisk: "| 1 1 1 -"}[via]; !strings.Contains(got, whole) || !strings.HasSuffix(got, " -") {
					t.Fatalf("after the cut the ESP has %s", got)
				}
				b.boots("boot-4", via)
				want, chain, alert := settled2, "", []string(nil)
				if via == viaDisk {
					want, chain, alert = back1, "failed gen-3 didNotBoot", []string{"bootchain_failed"}
				}
				if err := SettleBoot(); err != nil || b.esp() != want || b.chain() != chain || !slices.Equal(*alerts, alert) {
					t.Errorf("%v: the ESP has %s; %s; alerts %q", err, b.esp(), b.chain(), *alerts)
				}
			})
		}
		// a cut before the record says so: both paths have the one that booted, and now each boot comes through EFI/ubuntu
		b, alerts := uefiBox(t, BootMarks{BootChain: true, Signed: true})
		if err := Commit("gen-3", b.top); err != nil {
			t.Fatal(err)
		}
		r, _ := readChain()
		b.boots("boot-3", via)
		if err := errors.Join(SettleBoot(), r.save()); err != nil {
			t.Fatal(err)
		}
		*alerts = nil
		settled := b.esp()
		b.boots("boot-4", viaLive)
		if err := SettleBoot(); err != nil || b.esp() != settled || (b.chain() == "") != (via == viaLive) || len(*alerts) != map[string]int{viaLive: 0, viaDisk: 1}[via] {
			t.Errorf("a cut after settling a boot by %q: %v; the ESP has %s; %s; alerts %q", via, err, b.esp(), b.chain(), *alerts)
		}
	}
}

// TestLoaderVerify: a file that does not read back as it was written puts the loader before it back, with one ALERT. If
// that fails too, EFI/BOOT stays as it is and boots the box.
func TestLoaderVerify(t *testing.T) {
	for _, tc := range []struct {
		name  string
		bad   int // how many writes of EFI/ubuntu's shim go wrong
		esp   string
		chain string
	}{
		{"once", 1, back1, "failed gen-3"},
		{"and again", 2, "1 1 2 bad | 1 1 1 -", "failed gen-3 written gen-3 boot-2"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, alerts := uefiBox(t, BootMarks{BootChain: true, Signed: true})
			dropCache = func(f *os.File) error {
				if f.Name() == filepath.Join(espDir, live[loaderShim]) && tc.bad > 0 {
					tc.bad--
					b.write(f.Name(), "#bad")
				}
				return nil
			}
			if err := Commit("gen-3", b.top); err == nil || !strings.Contains(err.Error(), "does not read back") {
				t.Errorf("Commit: %v", err)
			}
			if p, _ := ReadPending(); p != nil || b.esp() != tc.esp || b.chain() != tc.chain || !slices.Equal(*alerts, []string{"bootchain_failed"}) {
				t.Errorf("pending %+v; the ESP has %s; %s; alerts %q", p, b.esp(), b.chain(), *alerts)
			}
		})
	}
}

// TestSBAT: a component's generation in the box's level holds for the images that have the component, and what can't be
// read is an error.
func TestSBAT(t *testing.T) {
	for _, tc := range []struct{ level, have, want string }{
		{"sbat,1,2023012900\nshim,2\ngrub,3\n", "shim,2,UEFI shim,shim,1,https://x\nshim.ubuntu,1,Ubuntu,shim,1,x", ""},
		{"shim,2", "shim,1", "below 2"},
		{"grub,3\ngrub.debian,4", "grub,5\ngrub.debian,3", "below 4"},
		{"shim,2\x00\x00", "grub,1", ""},
		{"", "shim,1", ""},
		{"shim", "shim,1", "no generation"},
		{"shim,2", "shim,two", "no generation"},
	} {
		if err := meetsSBAT(tc.level, []byte(efi(tc.have, "1"))); (err == nil) != (tc.want == "") || err != nil && !strings.Contains(err.Error(), tc.want) {
			t.Errorf("level %q, image %q: %v, want %q", tc.level, tc.have, err, tc.want)
		}
	}
	for _, img := range []string{"", "MZ", strings.Replace(efi("shim,4", "1"), ".sbat", ".text", 1)} {
		if err := meetsSBAT("shim,2", []byte(img)); err == nil {
			t.Errorf("%q passes", img)
		}
	}
}
