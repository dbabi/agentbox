package osfloor

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/osplan"
)

const (
	security  = "ubuntu/resolute-security"
	updates   = "ubuntu/resolute-updates"
	tailscale = "tailscale/resolute"
)

// debVersions has Older compare as deb-version(7) says, so the tests run where dpkg isn't; TestOlder runs dpkg.
func debVersions(t *testing.T) {
	saved := Older
	t.Cleanup(func() { Older = saved })
	Older = func(a, b string) (bool, error) { return osplan.CompareVersions(a, b) < 0, nil }
}

// stanza is a dpkg status stanza of an installed package, or a Packages stanza; extra are more fields.
func stanza(name, ver string, extra ...string) string {
	s := fmt.Sprintf("Package: %s\nStatus: install ok installed\nArchitecture: arm64\nVersion: %s\nSize: 1\n", name, ver)
	for _, x := range extra {
		s += x + "\n"
	}
	return s + "\n"
}

// kernelStanzas are the packages of one generic kernel build of an ABI, as Ubuntu 26.04 names them.
func kernelStanzas(abi string) string {
	var s string
	for _, n := range []string{"linux-image-%s-generic", "linux-modules-%s-generic", "linux-main-modules-zfs-%s-generic", "linux-headers-%s", "linux-headers-%s-generic"} {
		s += stanza(fmt.Sprintf(n, abi), abi+".1")
	}
	return s
}

// metas are Ubuntu's kernel metapackages at an ABI, whose Depends name its build.
func metas(abi string) string {
	return stanza("linux-generic", abi+".1", fmt.Sprintf("Depends: linux-image-generic (= %s.1), linux-headers-generic (= %s.1)", abi, abi)) +
		stanza("linux-image-generic", abi+".1", fmt.Sprintf("Depends: linux-image-%s-generic, linux-modules-%s-generic, linux-main-modules-zfs-%s-generic, linux-firmware", abi, abi, abi)) +
		stanza("linux-headers-generic", abi+".1", fmt.Sprintf("Depends: linux-headers-%s-generic", abi))
}

// box is the base of these tests: the real stanzas in testdata/status, three kernels, and the packages the cases change.
func box(t testing.TB, extra ...string) *Base {
	t.Helper()
	b, err := os.ReadFile("testdata/status")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b) + kernelStanzas("7.0.0-43") + kernelStanzas("7.0.0-44") + kernelStanzas("7.0.0-48") + metas("7.0.0-48") +
		stanza("sudo", "1.9.17p2-1ubuntu3.3") + stanza("sudo-rs", "0.2.13-0ubuntu1.3") + stanza("systemd", "259.5-0ubuntu3.4") +
		stanza("tailscale", "1.90.1") + stanza("linux-firmware", "20260319") + stanza("nano", "8.7-1") + strings.Join(extra, "")
	base, err := ParseStatus([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	return base
}

// inst is an Inst of version ver of name over what base has, from suite and its key; remv is a Remv of what base has.
func inst(base *Base, name, ver, suite string) osplan.Entry {
	old, _ := base.Instance(name, "arm64")
	e := osplan.Entry{Op: "Inst", Package: name, Arch: "arm64", Old: old.Version, Version: ver, Suite: suite}
	for _, o := range ops.Origins {
		if o.Suite == suite {
			e.Key = o.Key
		}
	}
	return e
}

func remv(base *Base, name string) osplan.Entry {
	old, _ := base.Instance(name, "")
	return osplan.Entry{Op: "Remv", Package: name, Arch: old.Arch, Old: old.Version}
}

// plan is a closure of es on base, with a .deb for each Inst.
func plan(base *Base, es ...osplan.Entry) *osplan.Plan {
	p := &osplan.Plan{Kind: osplan.KindHost, BaseGen: 1, BaseDpkg: base.Dpkg, Entries: es}
	for _, e := range es {
		if e.Op == "Inst" {
			p.Debs = append(p.Debs, osplan.Deb{File: gens.DebFile(gens.Action{Package: e.Package, Version: e.Version, Arch: e.Arch}), Size: 1,
				Algo: "sha256", Hash: strings.Repeat("a", 64)})
		}
	}
	return p
}

// index is a snapshot's index whose stanzas are pkgs, all of resolute-security.
func index(t testing.TB, pkgs string) *osplan.Index {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "Packages"), []byte(pkgs), 0o644); err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256([]byte(pkgs))
	x, err := osplan.LoadIndex(dir, &osplan.Snapshot{ID: "lists-test", Origins: []osplan.SnapOrigin{{Suite: security, Key: ops.UbuntuArchiveKey,
		Packages: []string{"Packages"}, Files: map[string]osplan.FileSum{"Packages": {SHA256: hex.EncodeToString(h[:]), Size: int64(len(pkgs))}}}}},
		[]osplan.Source{{Suite: security, Key: ops.UbuntuArchiveKey}}, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	return x
}

// kernelUpgrade is the closure of a kernel update to 7.0.0-56 on box: its new build and its metapackages.
func kernelUpgrade(base *Base) []osplan.Entry {
	var es []osplan.Entry
	for _, n := range []string{"linux-generic", "linux-image-generic", "linux-headers-generic", "linux-image-7.0.0-56-generic", "linux-modules-7.0.0-56-generic",
		"linux-main-modules-zfs-7.0.0-56-generic", "linux-headers-7.0.0-56", "linux-headers-7.0.0-56-generic"} {
		es = append(es, inst(base, n, "7.0.0-56.1", security))
	}
	return es
}

// refused are the packages of rs, in order.
func refused(rs Refusals) string {
	var ns []string
	for _, r := range rs {
		ns = append(ns, r.Entry.Package)
	}
	return strings.Join(ns, " ")
}

// letters are rules as one letter each, - for none.
func letters(rs []Rule) string {
	s := ""
	for _, r := range rs {
		if r == NoRule {
			r = "-"
		}
		s += string(r)
	}
	return s
}

// TestFloorGolden is ARCH15-2's closures and the floor's outcome of each, for every kind and against the update delta:
// a kernel upgrade from resolute-security passes in an os.update, wholly inside the delta; an nftables removal pulled in
// by a dependency, a downgrade, and a third party's repository offering a higher systemd are refused in every kind, as
// is the removal of each package that only the coreutils and sudo rewrites added. A removal of an unprotected package
// passes, outside the delta.
func TestFloorGolden(t *testing.T) {
	debVersions(t)
	base := box(t)
	x := index(t, metas("7.0.0-56")+kernelStanzas("7.0.0-56")+stanza("openssh-server", "1:10.2p1-2ubuntu3.9"))
	kernel := kernelUpgrade(base)
	higher := inst(base, "systemd", "999-1", tailscale)
	evil := inst(base, "systemd", "999-1", "")
	evil.Suite, evil.Key = "evil/resolute", strings.Repeat("AB", 20)
	all := func(s string) map[Kind]string { return map[Kind]string{Pkg: s, Workbench: s, Update: s} }
	images := "linux-image-generic linux-image-7.0.0-56-generic linux-modules-7.0.0-56-generic"
	for _, c := range []struct {
		name    string
		es      []osplan.Entry
		refused map[Kind]string // the packages each kind refuses
		delta   string
	}{
		{"a kernel upgrade from resolute-security", kernel, map[Kind]string{Pkg: images, Workbench: images, Update: ""}, "aaabbbbb"},
		{"  ... that also removes the oldest kernel", append(slices.Clone(kernel), remv(base, "linux-image-7.0.0-43-generic"), remv(base, "linux-modules-7.0.0-43-generic"),
			remv(base, "linux-main-modules-zfs-7.0.0-43-generic"), remv(base, "linux-headers-7.0.0-43-generic"), remv(base, "linux-headers-7.0.0-43")),
			map[Kind]string{Pkg: images + " linux-image-7.0.0-43-generic linux-modules-7.0.0-43-generic",
				Workbench: images + " linux-image-7.0.0-43-generic linux-modules-7.0.0-43-generic", Update: ""}, "aaabbbbbccccc"},
		{"an nftables removal pulled in by a dependency", []osplan.Entry{remv(base, "libnftables1"), remv(base, "nftables")}, all("nftables"), "--"},
		{"a downgrade", []osplan.Entry{inst(base, "openssh-server", "1:10.2p1-2ubuntu3.7", security)}, all("openssh-server"), "-"},
		{"a downgrade of an unprotected package", []osplan.Entry{inst(base, "nano", "8.6-1", updates)}, all("nano"), "-"},
		{"Tailscale's repository offering a higher systemd", []osplan.Entry{higher}, all("systemd"), "-"},
		{"another repository offering a higher systemd", []osplan.Entry{evil}, all("systemd"), "-"},
		{"os.pkg.remove coreutils", []osplan.Entry{remv(base, "coreutils")}, all("coreutils"), "-"},
		{"os.pkg.remove rust-coreutils", []osplan.Entry{remv(base, "rust-coreutils")}, all("rust-coreutils"), "-"},
		{"os.pkg.remove coreutils-from-uutils", []osplan.Entry{remv(base, "coreutils-from-uutils"), inst(base, "coreutils-from-gnu", "0.0.0~ubuntu25", security)},
			map[Kind]string{Pkg: "coreutils-from-uutils coreutils-from-gnu", Workbench: "coreutils-from-uutils coreutils-from-gnu", Update: "coreutils-from-uutils"}, "--"},
		{"os.pkg.remove sudo-rs", []osplan.Entry{remv(base, "sudo-rs")}, all("sudo-rs"), "-"},
		{"os.pkg.remove of an unprotected package", []osplan.Entry{remv(base, "nano")}, all(""), "-"},
		{"an openssh upgrade from resolute-security", []osplan.Entry{inst(base, "openssh-server", "1:10.2p1-2ubuntu3.9", security)},
			map[Kind]string{Pkg: "openssh-server", Workbench: "openssh-server", Update: ""}, "a"},
		{"Tailscale's own upgrade, from its repository", []osplan.Entry{inst(base, "tailscale", "1.92.0", tailscale)},
			map[Kind]string{Pkg: "tailscale", Workbench: "tailscale", Update: ""}, "-"},
	} {
		p := plan(base, c.es...)
		for _, k := range slices.Sorted(maps.Keys(c.refused)) {
			if rs, err := Check(k, p, base); err != nil || refused(rs) != c.refused[k] {
				t.Errorf("%s, %s: refuses %q (%s), %v; want %q", c.name, k, refused(rs), rs.Text(500), err, c.refused[k])
			}
		}
		if got := letters(InDelta(p, base, x)); got != c.delta {
			t.Errorf("%s: delta rules %s, want %s", c.name, got, c.delta)
		}
	}
}

// TestCheck: each rule of the floor alone, in the kinds it holds in, what each rule lets pass at its edge, and several
// refusals in one closure, each with its reason.
func TestCheck(t *testing.T) {
	debVersions(t)
	base := box(t, stanza("kdump-tools", "1:1.10"), stanza("vim", "2:9.1", "Essential: no"), stanza("gcc-16-base", "16-1"))
	const uns, kdump = "an unsigned kernel, which shim refuses under Secure Boot", "it reserves memory for a crash kernel that can't unlock the disk"
	origin := func(e osplan.Entry) string {
		return "no origin of this release gives it: " + e.Suite + " " + e.Key
	}
	purge := remv(base, "nano")
	purge.Op = "Purg"
	test := osplan.Source{Suite: "test/proposed", Key: strings.Repeat("CD", 20), Only: []string{"nano", "dracut"}, Test: true}
	kinds := []Kind{Pkg, Workbench, Update, PkgTest}
	tested := func(name, ver string) osplan.Entry {
		e := inst(base, name, ver, "")
		e.Suite, e.Key = test.Suite, test.Key
		return e
	}
	wrongKey, wrongTest := inst(base, "nano", "8.8-1", security), tested("nano", "8.8-1")
	wrongKey.Key, wrongTest.Key = ops.TailscaleKey, ops.UbuntuArchiveKey
	proposed := inst(base, "nano", "8.8-1", security)
	proposed.Suite = "ubuntu/resolute-proposed" // the archive signs every pocket with one key
	for _, c := range []struct {
		name  string
		kinds []Kind // nil: every kind
		e     osplan.Entry
		tests []osplan.Source
		why   string // "": it passes
	}{
		{"a new package", nil, inst(base, "hello-traditional", "2.10-5", updates), nil, ""},
		{"an upgrade", nil, inst(base, "nano", "8.7-2", updates), nil, ""},
		{"a reinstall", nil, inst(base, "nano", "8.7-1", updates), nil, ""},
		{"an upgrade of an Essential package no list names", nil, inst(base, "base-files", "14ubuntu6.4", updates), nil, ""},
		{"an upgrade of a Protected package no list names", nil, inst(base, "libgcc-s1", "16-20260322-1ubuntu1.2", updates), nil, ""},
		{"a protected package installed", []Kind{Pkg, Workbench}, inst(base, "podman", "5.7.0", updates), nil, "a protected package"},
		{"a protected package upgraded", []Kind{Pkg, Workbench}, inst(base, "sudo", "1.9.17p2-1ubuntu3.4", security), nil, "a protected package"},
		{"  ... in an os.update, or in a test box's os.pkg", []Kind{Update, PkgTest}, inst(base, "sudo", "1.9.17p2-1ubuntu3.4", security), nil, ""},
		{"  ... from an origin that may not give it", []Kind{PkgTest}, inst(base, "podman", "5.7.0", tailscale), nil, origin(inst(base, "podman", "5.7.0", tailscale))},
		{"  ... downgraded", []Kind{Update, PkgTest}, inst(base, "sudo", "1.9.17p2-1ubuntu3.2", updates), nil, "a downgrade"},
		{"a downgrade", nil, inst(base, "vim", "1:9.9", updates), nil, "a downgrade"},
		{"an unsigned kernel", nil, inst(base, "linux-image-unsigned-7.0.0-56-generic", "7.0.0-56.1", security), nil, uns},
		{"kdump-tools", nil, inst(base, "kdump-tools", "1:1.11", updates), nil, kdump},
		{"an Essential package removed", nil, remv(base, "base-files"), nil, "an Essential package"},
		{"a Protected package removed", nil, remv(base, "libgcc-s1"), nil, "a package its base marks Protected"},
		{"a protected package removed", []Kind{Pkg, Workbench, Update}, remv(base, "sudo"), nil, "a protected package"},
		{"  ... in a test box's os.pkg", []Kind{PkgTest}, remv(base, "sudo"), nil, ""},
		{"kdump-tools removed", []Kind{Pkg, Workbench, Update}, remv(base, "kdump-tools"), nil, "a protected package"},
		{"an old kernel removed in an os.pkg", []Kind{Pkg, Workbench}, remv(base, "linux-image-7.0.0-43-generic"), nil, "a protected package"},
		{"  ... in an os.update", []Kind{Update}, remv(base, "linux-image-7.0.0-43-generic"), nil, ""},
		{"one of the two newest kernels removed", []Kind{Pkg, Workbench, Update}, remv(base, "linux-image-7.0.0-44-generic"), nil, "a protected package"},
		{"the kernel metapackage removed", []Kind{Pkg, Workbench, Update}, remv(base, "linux-image-generic"), nil, "a protected package"},
		{"a purge", nil, purge, nil, "no OS change purges a package"},
		{"an unprotected package removed", nil, remv(base, "vim"), nil, ""},
		{"Tailscale's repository giving another package", nil, inst(base, "nano", "9.0-1", tailscale), nil, origin(inst(base, "nano", "9.0-1", tailscale))},
		{"an Ubuntu suite with another key", nil, wrongKey, nil, origin(wrongKey)},
		{"an Ubuntu pocket that is no origin", nil, proposed, nil, origin(proposed)},
		{"a test origin's package on a test box", nil, tested("nano", "8.8-1"), []osplan.Source{test}, ""},
		{"  ... on any other box", nil, tested("nano", "8.8-1"), nil, origin(tested("nano", "8.8-1"))},
		{"  ... its suite with another key", nil, wrongTest, []osplan.Source{test}, origin(wrongTest)},
		{"  ... one the origin may not give", nil, tested("vim", "2:9.2"), []osplan.Source{test}, origin(tested("vim", "2:9.2"))},
		{"  ... a protected one", []Kind{Pkg, Workbench}, tested("dracut", "111-1"), []osplan.Source{test}, "a protected package"},
		{"a source that is no test origin counts for nothing", nil, tested("nano", "8.8-1"), []osplan.Source{{Suite: test.Suite, Key: test.Key}}, origin(tested("nano", "8.8-1"))},
	} {
		for _, k := range kinds {
			if c.kinds != nil && !slices.Contains(c.kinds, k) {
				continue
			}
			rs, err := Check(k, plan(base, c.e), base, c.tests...)
			got := ""
			if len(rs) == 1 && rs[0].Entry == c.e {
				got = rs[0].Why
			}
			if err != nil || got != c.why || len(rs) > 1 {
				t.Errorf("%s, %s: %+v, %v; want %q", c.name, k, rs, err, c.why)
			}
		}
	}
	// several in one closure, beside entries that pass
	rs, err := Check(Update, plan(base, inst(base, "nano", "8.8-1", updates), remv(base, "nftables"), inst(base, "vim", "1:9.9", updates), remv(base, "vim"),
		inst(base, "kdump-tools", "1:1.11", updates), remv(base, "coreutils")), base)
	if want := "Remv nftables 1.1.6-1: a protected package; Inst vim 2:9.1 -> 1:9.9: a downgrade; Inst kdump-tools 1:1.10 -> 1:1.11: " + kdump +
		"; Remv coreutils 9.5-1ubuntu2+0.0.0~ubuntu25: an Essential package"; err != nil || rs.Text(1000) != want {
		t.Errorf("mixed: %v\n%s\nwant\n%s", err, rs.Text(1000), want)
	}
}

// TestCheckFailsClosed: a closure the floor can't judge is an error, never a pass: one of another base, an entry whose
// old version, architecture or presence is not the base's, an Inst with no suite, no key or no .deb hash, an action or a
// kind it doesn't know, and a dpkg that fails.
func TestCheckFailsClosed(t *testing.T) {
	debVersions(t)
	base := box(t)
	up := inst(base, "nano", "8.8-1", updates)
	edit := func(e osplan.Entry, f func(*osplan.Entry)) osplan.Entry { f(&e); return e }
	noHash, noDeb, other, conf := plan(base, up), plan(base, up), plan(base, up), plan(base, up)
	noHash.Debs[0].Hash = ""
	noDeb.Debs[0].File = "nano_8.8-2_arm64.deb"
	other.BaseDpkg = strings.Repeat("0", 64)
	conf.Entries[0].Op = "Conf"
	if rs, err := Check(Pkg, plan(base, up), base); err != nil || len(rs) != 0 {
		t.Fatalf("the closure these cases change: %v, %v", rs, err)
	}
	for name, p := range map[string]*osplan.Plan{
		"another base":               other,
		"no .deb hash":               noHash,
		"no .deb of its version":     noDeb,
		"no suite":                   plan(base, edit(up, func(e *osplan.Entry) { e.Suite = "" })),
		"no key":                     plan(base, edit(up, func(e *osplan.Entry) { e.Key = "" })),
		"an Inst over no version":    plan(base, edit(up, func(e *osplan.Entry) { e.Old = "" })),
		"an Inst over another":       plan(base, edit(up, func(e *osplan.Entry) { e.Old = "9.0" })),
		"an Inst over one not there": plan(base, edit(up, func(e *osplan.Entry) { e.Package = "micro" })),
		"a Remv not there":           plan(base, osplan.Entry{Op: "Remv", Package: "ed", Arch: "arm64", Old: "1.22.5-1"}), // its config files are
		"a Remv with no version":     plan(base, osplan.Entry{Op: "Remv", Package: "micro", Arch: "arm64"}),
		"a Remv with no arch either": plan(base, osplan.Entry{Op: "Remv", Package: "micro"}),
		"a Remv of another version":  plan(base, edit(remv(base, "nano"), func(e *osplan.Entry) { e.Old = "8.6-1" })),
		"a Remv of another arch":     plan(base, edit(remv(base, "nano"), func(e *osplan.Entry) { e.Arch = "all" })),
		"another action":             conf,
	} {
		for _, k := range []Kind{Pkg, Workbench, Update} {
			if rs, err := Check(k, p, base); err == nil {
				t.Errorf("%s, %s: %v, no error", name, k, rs)
			}
		}
	}
	if _, err := Check("os.pkgs", plan(base, up), base); err == nil {
		t.Error("an unknown kind passed")
	}
	Older = func(a, b string) (bool, error) { return false, errors.New("no dpkg") }
	if _, err := Check(Pkg, plan(base, up), base); err == nil {
		t.Error("a failed dpkg call passed")
	}
	if _, err := Check(Pkg, plan(base, inst(base, "micro", "2.0", updates)), base); err != nil {
		t.Errorf("a new package needs no dpkg: %v", err)
	}
}

// TestRequest: the packages a request names, before any plan: a removal of each new entry of the lists, of an Essential
// and of a Protected package, an install of a protected one and a downgrade are refused; anything else is Check's to
// judge.
func TestRequest(t *testing.T) {
	debVersions(t)
	base := box(t)
	for _, c := range []struct {
		remove bool
		pkgs   string
		want   string
	}{
		{true, "coreutils rust-coreutils coreutils-from-uutils sudo-rs", "coreutils rust-coreutils coreutils-from-uutils sudo-rs"},
		{true, "base-files libgcc-s1 nano libnftables1 linux-image-7.0.0-43-generic", "base-files libgcc-s1 linux-image-7.0.0-43-generic"},
		{true, "nano hello", ""},
		{false, "podman kdump-tools=1:1.11 linux-image-unsigned-7.0.0-56-generic systemd-boot agentbox", "podman kdump-tools linux-image-unsigned-7.0.0-56-generic systemd-boot agentbox"},
		{false, "nano=8.6-1 base-files=14ubuntu6 nano=8.7-1 nano=8.8-1 base-files", "nano base-files"},
		{false, "libsystemd0 git-lfs golang=2:1.26", ""},
	} {
		if rs, err := Request(Pkg, c.remove, strings.Fields(c.pkgs), base); err != nil || refused(rs) != c.want {
			t.Errorf("Request(%v, %s) refuses %q, %v; want %q", c.remove, c.pkgs, refused(rs), err, c.want)
		}
	}
	// a test box's hook lifts the protected list alone (#740)
	if rs, err := Request(PkgTest, true, []string{"sudo-rs", "coreutils", "libgcc-s1"}, base); err != nil || refused(rs) != "coreutils libgcc-s1" {
		t.Errorf("PkgTest removals refused: %q, %v", refused(rs), err)
	}
	if rs, err := Request(PkgTest, false, []string{"podman", "sudo=1.9", "kdump-tools", "linux-image-unsigned-7.0.0-56-generic"}, base); err != nil ||
		refused(rs) != "sudo kdump-tools linux-image-unsigned-7.0.0-56-generic" {
		t.Errorf("PkgTest installs refused: %q, %v", refused(rs), err)
	}
	rs, _ := Request(Pkg, false, []string{"podman", "sudo=1.9", "base-files=14ubuntu6"}, base)
	if want := "Inst podman: a protected package; Inst sudo 1.9.17p2-1ubuntu3.3 -> 1.9: a protected package; Inst base-files 14ubuntu6.3 -> 14ubuntu6: a downgrade"; rs.Text(200) != want {
		t.Errorf("Text = %q, want %q", rs.Text(200), want)
	}
	Older = func(a, b string) (bool, error) { return false, errors.New("no dpkg") }
	if _, err := Request(Pkg, false, []string{"nano=8.8-1"}, base); err == nil {
		t.Error("a failed dpkg call passed")
	}
}

// TestRefusalsText: whole refusals in at most n bytes, then how many more there are.
func TestRefusalsText(t *testing.T) {
	var rs Refusals
	for i := range 40 {
		rs = append(rs, Refusal{osplan.Entry{Op: "Remv", Package: fmt.Sprintf("p%02d", i), Old: "1"}, "a protected package"})
	}
	one := rs[0].String()
	for _, c := range []struct {
		n    int
		rs   Refusals
		want string
	}{
		{900, nil, ""},
		{900, rs[:2], one + "; " + rs[1].String()},
		{len(one) + 2, rs[:1], one},
		{len(one) + 2 + 12, rs[:2], one + "; and 1 more"},
		{12, rs, "and 40 more"},
	} {
		if got := c.rs.Text(c.n); got != c.want {
			t.Errorf("%d refusals in %d bytes: %q, want %q", len(c.rs), c.n, got, c.want)
		}
	}
	for n := 20; n < 1500; n += 7 {
		s := rs.Text(n)
		if k := strings.Count(s, "Remv "); len(s) > n || k < 40 && !strings.HasSuffix(s, fmt.Sprintf("and %d more", 40-k)) {
			t.Errorf("Text(%d) = %d bytes: %s", n, len(s), s)
		}
	}
}

// TestInDelta: each rule at its edges. (a) takes only an upgrade, and only from an Ubuntu pocket with Ubuntu's key. (b)
// takes a package of a kernel build of an installed flavor, or of every flavor's share of such a build, and a package
// that a new dependency group of an upgraded one names, unless the base already has what the group asks for; it takes no
// dependency of a package that is itself new. (c) takes only what OldKernels names.
func TestInDelta(t *testing.T) {
	base := box(t, stanza("app", "1.0", "Depends: libc6 (>= 2.38), liba (>= 1)", "Pre-Depends: init"), stanza("liba", "1.0"), stanza("postfix", "3.10", "Provides: mail-transport-agent"), stanza("broken", "1.0", "Depends: libg1"))
	x := index(t, stanza("app", "2.0", "Pre-Depends: init, libpre1", "Depends: libc6 (>= 2.41), liba (>= 2), libb1:any (>= 1) | libb1-compat <!nocheck>,\n libc1 [arm64], default-mta | mail-transport-agent")+
		stanza("libb1", "1.0", "Depends: libd1")+stanza("nano", "8.8-1", "Depends: libe1")+stanza("nano", "8.6-1", "Depends: libf1")+
		stanza("broken", "2.0", "Depends: libg1"))
	up := inst(base, "app", "2.0", security)
	other := func(e osplan.Entry, suite, key string) osplan.Entry { e.Suite, e.Key = suite, key; return e }
	for _, c := range []struct {
		name string
		es   []osplan.Entry
		want string
	}{
		{"(a) an upgrade", []osplan.Entry{up}, "a"},
		{"(a) from each pocket", []osplan.Entry{inst(base, "nano", "8.8-1", "ubuntu/resolute"), inst(base, "liba", "1.1", updates), inst(base, "sudo", "2", security)}, "aaa"},
		{"(a) a reinstall and a downgrade", []osplan.Entry{inst(base, "nano", "8.7-1", updates), inst(base, "nano", "8.6-1", updates)}, "--"},
		{"(a) from Tailscale's repository", []osplan.Entry{inst(base, "tailscale", "2.0", tailscale)}, "-"},
		{"(a) from a test origin", []osplan.Entry{other(up, "test/proposed", ops.UbuntuArchiveKey)}, "-"},
		{"(a) with another key", []osplan.Entry{other(up, security, ops.TailscaleKey)}, "-"},
		{"(b) each new dependency of an upgrade", []osplan.Entry{up, inst(base, "libpre1", "1", updates), inst(base, "libb1", "1.0", updates), inst(base, "libb1-compat", "1", updates),
			inst(base, "libc1", "1", updates)}, "abbbb"},
		{"(b) one another repository gives", []osplan.Entry{up, other(inst(base, "libc1", "1", ""), "test/proposed", ops.UbuntuArchiveKey)}, "a-"},
		{"(b) a dependency of a new package", []osplan.Entry{up, inst(base, "libb1", "1.0", updates), inst(base, "libd1", "1", updates)}, "ab-"},
		{"(b) an alternative the base already provides", []osplan.Entry{up, inst(base, "default-mta", "1", updates)}, "a-"},
		{"(b) a dependency the installed version has too", []osplan.Entry{inst(base, "broken", "2.0", updates), inst(base, "libg1", "1", updates)}, "a-"},
		{"(b) a dependency of no upgrade", []osplan.Entry{inst(base, "libc1", "1", updates)}, "-"},
		{"(b) a dependency of a downgrade", []osplan.Entry{inst(base, "nano", "8.6-1", updates), inst(base, "libf1", "1", updates)}, "--"},
		{"(b) a dependency of a version the lists don't hold", []osplan.Entry{inst(base, "nano", "8.9-1", updates), inst(base, "libe1", "1", updates)}, "a-"},
		{"(b) a kernel build of an installed flavor", []osplan.Entry{inst(base, "linux-tools-7.0.0-56-generic", "1", updates), inst(base, "linux-image-7.0.0-56-generic", "1", updates),
			inst(base, "linux-tools-7.0.0-56", "1", updates)}, "bbb"},
		{"(b) a kernel build of another flavor", []osplan.Entry{inst(base, "linux-image-7.0.0-1007-aws", "1", updates), inst(base, "linux-aws-headers-7.0.0-1007", "1", updates),
			inst(base, "linux-image-7.0.0-56-generic-64k", "1", updates)}, "---"},
		{"(b) the share of a build whose image is not there", []osplan.Entry{inst(base, "linux-headers-7.0.0-57", "1", updates)}, "-"},
		{"(b)   ... beside another package of that build", []osplan.Entry{inst(base, "linux-tools-7.0.0-57-generic", "1", updates), inst(base, "linux-tools-7.0.0-57", "1", updates)}, "b-"},
		{"(b) the share of a build the base has", []osplan.Entry{inst(base, "linux-tools-7.0.0-48", "1", updates)}, "b"},
		{"(b) a package with a kernel's name but no ABI", []osplan.Entry{inst(base, "linux-tools-common", "1", updates)}, "-"},
		{"(b) a protected package nothing needs", []osplan.Entry{up, inst(base, "systemd-boot", "259", updates)}, "a-"},
		{"(c) an old kernel", []osplan.Entry{remv(base, "linux-image-7.0.0-43-generic"), remv(base, "linux-headers-7.0.0-43")}, "cc"},
		{"(c) one of the two newest, and a package that is no kernel", []osplan.Entry{remv(base, "linux-image-7.0.0-44-generic"), remv(base, "nano")}, "--"},
	} {
		if got := letters(InDelta(plan(base, c.es...), base, x)); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// TestOldKernels: each flavor keeps the packages of its two newest kernel images' ABIs, whatever packages of other ABIs
// are installed; a package every flavor shares stays while one flavor keeps its ABI.
func TestOldKernels(t *testing.T) {
	st := func(names ...string) string {
		s := ""
		for _, n := range names {
			s += stanza(n, "1")
		}
		return s
	}
	for _, c := range []struct {
		name, status, want string
	}{
		{"none", st("bash"), ""},
		{"two", kernelStanzas("7.0.0-44") + kernelStanzas("7.0.0-48"), ""},
		{"three, by version and not by text", kernelStanzas("7.0.0-9") + kernelStanzas("7.0.0-48") + kernelStanzas("7.0.0-10") + metas("7.0.0-48"),
			"linux-headers-7.0.0-9 linux-headers-7.0.0-9-generic linux-image-7.0.0-9-generic linux-main-modules-zfs-7.0.0-9-generic linux-modules-7.0.0-9-generic"},
		{"packages of other ABIs with no image", kernelStanzas("7.0.0-40") + kernelStanzas("7.0.0-44") + kernelStanzas("7.0.0-48") + st("linux-headers-7.0.0-39", "linux-tools-7.0.0-39-generic",
			"linux-headers-7.0.0-56-generic", "linux-headers-7.0.0-56"),
			"linux-headers-7.0.0-40 linux-headers-7.0.0-40-generic linux-image-7.0.0-40-generic linux-main-modules-zfs-7.0.0-40-generic linux-modules-7.0.0-40-generic linux-tools-7.0.0-39-generic"},
		{"newer headers don't age the images", kernelStanzas("7.0.0-43") + kernelStanzas("7.0.0-44") + st("linux-headers-7.0.0-48-generic", "linux-headers-7.0.0-56-generic"), ""},
		{"two flavors", st("linux-image-7.0.0-40-generic", "linux-image-7.0.0-44-generic", "linux-image-7.0.0-48-generic", "linux-image-7.0.0-40-generic-64k", "linux-image-7.0.0-44-generic-64k",
			"linux-headers-7.0.0-40", "linux-headers-7.0.0-44"), "linux-image-7.0.0-40-generic"},
		{"an unsigned image counts", st("linux-image-unsigned-7.0.0-40-generic", "linux-image-7.0.0-44-generic", "linux-image-unsigned-7.0.0-48-generic"), "linux-image-unsigned-7.0.0-40-generic"},
		{"the HWE kernel's shared headers", st("linux-image-7.0.0-44-generic", "linux-image-7.0.0-48-generic", "linux-image-7.3.0-23-generic", "linux-hwe-7.3-headers-7.3.0-23", "linux-headers-7.0.0-44"),
			"linux-headers-7.0.0-44 linux-image-7.0.0-44-generic"},
	} {
		base, err := ParseStatus([]byte(c.status))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(OldKernels(base), " "); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// TestOlder: Older is dpkg's own order, which CompareVersions matches, and a version dpkg can't read is an error.
func TestOlder(t *testing.T) {
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg not installed")
	}
	vs := []string{"1.0", "1.0~rc1", "1.0-1", "1.0-1ubuntu1", "1:0.9", "2.10-5", "2.9-9", "0", "1.0+b1", "1.0a", "7.0.0-9.9", "7.0.0-48.48", "9.5-1ubuntu2+0.0.0~ubuntu25"}
	for _, a := range vs {
		for _, b := range vs {
			if got, err := Older(a, b); err != nil || got != (osplan.CompareVersions(a, b) < 0) {
				t.Errorf("Older(%s, %s) = %v, %v; CompareVersions says %d", a, b, got, err, osplan.CompareVersions(a, b))
			}
		}
	}
	if _, err := Older("--root=/", "1"); err == nil {
		t.Error("an option for a version passed")
	}
}

// TestCheckUnit: over the four actions, a protected unit is refused in each, a masked one only an enable and an unmask,
// and any other unit in none, by the name as sent or by the unit it is an alias of in the base.
func TestCheckUnit(t *testing.T) {
	root := t.TempDir()
	link := func(p, to string) {
		os.MkdirAll(filepath.Join(root, filepath.Dir(p)), 0o755)
		if err := os.Symlink(to, filepath.Join(root, p)); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{"ssh.service", "ssh.socket", "nftables.service", "debug-shell.service", "systemd-resolved.service", "cron.service", "agentbox-llm@.service", "getty@.service"} {
		p := filepath.Join(root, "usr/lib/systemd/system", u)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte("[Service]\nExecStart=/bin/true\n"), 0o644)
	}
	link("usr/lib/systemd/system/sshd.service", "ssh.service")
	link("usr/lib/systemd/system/autovt@.service", "getty@.service")
	link("usr/lib/systemd/system/rescue-shell.service", "debug-shell.service")
	link("etc/systemd/system/debug-shell.service", "/dev/null")
	link("etc/systemd/system/tailscaled.service", "/usr/lib/systemd/system/cron.service")
	link("etc/systemd/system/dbus-org.freedesktop.resolve1.service", "/usr/lib/systemd/system/systemd-resolved.service")
	for _, c := range []struct{ unit, name, refused string }{
		{"ssh.service", "ssh.service", "enable disable mask unmask"},
		{"sshd.service", "ssh.service", "enable disable mask unmask"},
		{"ssh.socket", "ssh.socket", "enable disable mask unmask"},
		{"dbus-org.freedesktop.resolve1.service", "systemd-resolved.service", "enable disable mask unmask"},
		{"nftables.service", "nftables.service", "enable disable mask unmask"},
		{"agentbox-llm@task.service", "agentbox-llm@task.service", "enable disable mask unmask"},
		{"agentboxd.service", "agentboxd.service", "enable disable mask unmask"}, // not there, and still agentbox's
		{"tailscaled.service", "cron.service", "enable disable mask unmask"},     // an alias of another unit, by the name as sent
		{"debug-shell.service", "debug-shell.service", "enable unmask"},
		{"rescue-shell.service", "debug-shell.service", "enable unmask"},
		{"snapd.socket", "snapd.socket", "enable unmask"},
		{"cron.service", "cron.service", ""},
		{"autovt@tty2.service", "getty@tty2.service", ""},
		{"nosuch.timer", "nosuch.timer", ""},
	} {
		var got []string
		for _, a := range Actions {
			name, no, err := CheckUnit(a, c.unit, root)
			if err != nil || name != c.name {
				t.Errorf("CheckUnit(%s, %s) = %q, %v, %v; want %q", a, c.unit, name, no, err, c.name)
			}
			if no {
				got = append(got, a)
			}
		}
		if strings.Join(got, " ") != c.refused {
			t.Errorf("%s: refused %q, want %q", c.unit, got, c.refused)
		}
	}
	if _, _, err := CheckUnit("start", "cron.service", root); err == nil {
		t.Error("an action that is none passed")
	}
	for _, u := range []string{"ssh", "/usr/lib/systemd/system/ssh.service", "ssh.service ", "ssh*.service", ""} { // systemctl takes the first two for ssh.service
		if _, _, err := CheckUnit("disable", u, root); err == nil {
			t.Errorf("%q, no unit name, passed", u)
		}
	}
	if _, _, err := CheckUnit("enable", "cron.service", filepath.Join(root, "missing")); err == nil {
		t.Error("a missing base passed")
	}
}
