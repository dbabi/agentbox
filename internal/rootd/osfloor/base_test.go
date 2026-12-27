package osfloor

import (
	"os"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/rootd/gens"
)

// TestParseStatus reads real stanzas of an Ubuntu 26.04 box: each installed package's version, architecture, marks,
// dependency groups and provided names. A removed package that keeps its config files is not installed. A file it can't
// read whole is an error.
func TestParseStatus(t *testing.T) {
	b, err := os.ReadFile("testdata/status")
	if err != nil {
		t.Fatal(err)
	}
	base, err := ParseStatus(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(base.Pkgs) != 9 || base.Dpkg != gens.Hash(b) {
		t.Fatalf("%d packages, dpkg %s", len(base.Pkgs), base.Dpkg)
	}
	for n, w := range map[string]Package{
		"base-files": {"arm64", "14ubuntu6.3", true, false, []string{"awk", "libc6 (>= 2.34)", "libcrypt1 (>= 1:4.4.10-10ubuntu3)"}, []string{"base", "usr-is-merged"}},
		"coreutils":  {"all", "9.5-1ubuntu2+0.0.0~ubuntu25", true, false, []string{"coreutils-from-uutils | coreutils-from-gnu"}, nil},
		"coreutils-from-uutils": {"all", "0.0.0~ubuntu25", false, true, []string{"rust-coreutils (>> 0.1.0+git20250813)", "gnu-coreutils"},
			[]string{"coreutils", "coreutils-from"}},
		"libgcc-s1": {"arm64", "16-20260322-1ubuntu1.1", false, true, []string{"gcc-16-base (= 16-20260322-1ubuntu1.1)", "libc6 (>= 2.35)"}, []string{"libgcc1"}},
		"nftables":  {"arm64", "1.1.6-1", false, false, []string{"libnftables1 (= 1.1.6-1)", "libc6 (>= 2.34)", "libedit2 (>= 3.1-20130611-0)"}, nil},
	} {
		got, ok := base.Instance(n, "")
		if !ok || got.Arch != w.Arch || got.Version != w.Version || got.Essential != w.Essential || got.Protected != w.Protected ||
			!slices.Equal(got.Depends, w.Depends) || !slices.Equal(got.Provides, w.Provides) {
			t.Errorf("%s: %+v\nwant %+v", n, got, w)
		}
	}
	if p, ok := base.Instance("ed", ""); ok {
		t.Errorf("ed, whose config files are all that is left: %+v", p)
	}
	old, err := ParseStatus([]byte(stanza("e2fsprogs", "1.47.2-3ubuntu4", "Important: yes")))
	if err != nil || !old.Pkgs["e2fsprogs"][0].Protected {
		t.Errorf("e2fsprogs, which has only the mark's older name: %+v, %v", old, err)
	}
	whole := strings.TrimSuffix(stanza("a", "1"), "\n")
	for name, s := range map[string]string{
		"a line that is no field":        whole + "no field\n",
		"a field with no name":           whole + ": x\n",
		"a continuation of nothing":      " x\n" + whole,
		"a field twice":                  whole + "Version: 2\n",
		"no status":                      "Package: a\nArchitecture: arm64\nVersion: 1\n",
		"a status over two lines":        "Package: a\nStatus: install ok installed\n x\nArchitecture: arm64\nVersion: 1\n",
		"no version":                     "Package: a\nStatus: install ok installed\nArchitecture: arm64\n",
		"no architecture":                "Package: a\nStatus: install ok installed\nVersion: 1\n",
		"no name":                        "Status: install ok installed\nVersion: 1\nArchitecture: arm64\n",
		"a version over two lines":       "Package: a\nStatus: install ok installed\nVersion: 1\n 2\nArchitecture: arm64\n",
		"a package installed twice":      stanza("a", "1") + stanza("a", "2"),
		"a line after a cut-off stanza":  "Package: a\nStatus: install ok inst",
		"a stanza cut off in its fields": stanza("a", "1") + "Package: b\nStatus: install ok installed\nVers",
	} {
		_, err := ParseStatus([]byte(s))
		if ok := name == "a line after a cut-off stanza"; (err == nil) != ok {
			t.Errorf("%s: %v", name, err)
		}
	}
	marked := whole + "Essential: yes\nProtected: yes\nImportant: yes\n"
	if _, err := ParseStatus([]byte(marked)); err != nil {
		t.Error(err)
	}
	for _, n := range oneLine { // gens.Installed reads the field's own line only
		below := strings.Replace(marked, n+": ", n+":\n ", 1)
		if _, err := ParseStatus([]byte(below)); below == marked || err == nil {
			t.Errorf("%s with its value in the next line: %v", n, err)
		}
	}
}

// TestInstance: an entry's architecture names the installed package dpkg keeps in its slot: its own, or all's for the
// native one and the other way around; a second architecture's is another package.
func TestInstance(t *testing.T) {
	foreign := strings.Replace(stanza("libfoo", "1.1"), "arm64", "armhf", 1)
	base, err := ParseStatus([]byte(stanza("libfoo", "1.0") + foreign + stanza("bar", "2") + strings.Replace(stanza("doc", "3"), "arm64", "all", 1)))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, arch, want string }{
		{"libfoo", "arm64", "1.0"}, {"libfoo", "armhf", "1.1"}, {"libfoo", "all", ""}, {"libfoo", "", ""},
		{"bar", "arm64", "2"}, {"bar", "all", "2"}, {"bar", "", "2"}, {"bar", "armhf", ""},
		{"doc", "all", "3"}, {"doc", "arm64", "3"}, {"doc", "", "3"}, {"none", "arm64", ""},
	} {
		if p, ok := base.Instance(c.name, c.arch); p.Version != c.want || ok != (c.want != "") {
			t.Errorf("Instance(%s, %q) = %+v, %v; want %q", c.name, c.arch, p, ok, c.want)
		}
	}
}

// statusSeeds are FuzzParseStatus' seeds, beside testdata/status.
var statusSeeds = []string{
	"Package: a\nStatus: install ok installed\nArchitecture: arm64\nVersion: 1\nDepends: b (>= 1) | c:any, d [arm64] <!x>\nProvides: e (= 1), f\n",
	"Package:a\nStatus:install ok installed\nArchitecture:arm64\nVersion:1\n",
	"Package: a\nStatus: hold ok installed\nArchitecture: all\nVersion: 1:1.0~rc1-2\nEssential: yes\nProtected: yes\nConffiles:\n /etc/a 00\n\t/etc/b 00\n",
	"Package: a\nStatus: install ok unpacked\nVersion: 1\n\n\n\nPackage: b\nStatus: deinstall ok config-files\n",
	"Package: a\nPackage: b\n", " x", "x", ":", "a:\n b\n\nc:", "Depends: ,,|, (, |<\nStatus: install ok installed\nPackage: p\nVersion: v\nArchitecture: a\n",
	"Package: a\r\nStatus: install ok installed\r\nVersion: 1\r\nArchitecture: arm64\r\n",
	"Package: :\nStatus: install ok installed\nArchitecture: a\nVersion: 1\n",
	"Package: 0\nStatus: 0 0 installed\nArchitecture: 0\nVersion:  \n 0",
	"",
}

func FuzzParseStatus(f *testing.F) {
	b, err := os.ReadFile("testdata/status")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	for _, s := range statusSeeds {
		f.Add([]byte(s))
	}
	f.Fuzz(checkParseStatus)
}

// checkParseStatus is FuzzParseStatus' body: a file it takes gives each package a version and an architecture of one
// word, no empty provided name, and every package that gens.Installed, whose set the plan and the build compare, finds
// in it, at the same version.
func checkParseStatus(t *testing.T, b []byte) {
	t.Helper()
	base, err := ParseStatus(b)
	if err != nil {
		return
	}
	for n, ps := range base.Pkgs {
		for _, p := range ps {
			if len(strings.Fields(n)) != 1 || len(strings.Fields(p.Version)) != 1 || len(strings.Fields(p.Arch)) != 1 || slices.Contains(p.Provides, "") {
				t.Fatalf("ParseStatus(%q): %q is %+v", b, n, p)
			}
		}
	}
	inst, err := gens.Installed(b)
	if err != nil {
		return
	}
	for k, v := range inst {
		n, arch, _ := strings.Cut(k, ":")
		if strings.Contains(arch, ":") {
			continue // dpkg takes no name or architecture with a colon, and with one this key could be two packages'
		}
		if p, ok := base.Instance(strings.TrimSpace(n), strings.TrimSpace(arch)); !ok || p.Version != strings.TrimSpace(v) {
			t.Fatalf("ParseStatus(%q): %s is %+v, gens.Installed says %q", b, k, p, v)
		}
	}
}
