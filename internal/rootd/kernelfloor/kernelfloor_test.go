package kernelfloor

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"agentbox/internal/rootd/osfloor"
	"agentbox/internal/rootd/osplan"
)

const (
	security = "ubuntu/resolute-security"
	updates  = "ubuntu/resolute-updates"
)

// meta is a kernel metapackage's stanza as Ubuntu 26.04 writes it, for a dpkg status file or a Packages file.
func meta(name, version, depends string) string {
	return fmt.Sprintf("Package: %s\nStatus: install ok installed\nArchitecture: arm64\nVersion: %s\nSource: linux-meta\nDepends: %s\nSize: 1\n\n", name, version, depends)
}

// image is linux-image-<flavor> at version, whose build is abi.
func image(flavor, version, abi string) string {
	return meta("linux-image-"+flavor, version, fmt.Sprintf("linux-image-%s-%s, linux-modules-%s-%s, linux-main-modules-zfs-%s-%s, linux-firmware", abi, flavor, abi, flavor, abi, flavor))
}

// index is a snapshot's index of each suite's stanzas.
func index(t *testing.T, pkgs map[string]string) *osplan.Index {
	t.Helper()
	dir, s := t.TempDir(), &osplan.Snapshot{ID: "lists-test"}
	var srcs []osplan.Source
	for _, suite := range []string{security, updates} {
		name, b := filepath.Base(suite), []byte(pkgs[suite])
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(b)
		s.Origins = append(s.Origins, osplan.SnapOrigin{Suite: suite, Packages: []string{name}, Files: map[string]osplan.FileSum{name: {SHA256: hex.EncodeToString(h[:]), Size: int64(len(b))}}})
		srcs = append(srcs, osplan.Source{Suite: suite})
	}
	x, err := osplan.LoadIndex(dir, s, srcs, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func TestRelease(t *testing.T) {
	for k, want := range map[string][2]string{
		"7.0.0-30-generic":            {"7.0.0-30", "generic"},
		"7.0.0-1021-raspi-realtime":   {"7.0.0-1021", "raspi-realtime"},
		"7.0.0-48-generic-64k":        {"7.0.0-48", "generic-64k"},
		"7.0.0-30":                    {},
		"7.0-30-generic":              {},
		"7.0.0-generic":               {},
		"7.0.0-30-generic.old":        {},
		"unsigned-7.0.0-30-generic":   {},
		"7.0.0-30-generic\n7.0.0-99":  {},
		"headers-7.0.0-30-generic":    {},
		"":                            {},
		"7.0.0-rc4+":                  {},
		"7.0.0-30-generic 7.0.0-99-x": {},
	} {
		v, f, ok := Release(k)
		if ok != (want[0] != "") || ok && (v != want[0] || f != want[1]) {
			t.Errorf("Release(%q) = %q, %q, %v, want %q", k, v, f, ok, want)
		}
	}
	if _, _, ok := Release(Minimum + "-generic"); !ok {
		t.Errorf("Minimum %q is no kernel version", Minimum)
	}
}

// TestNewest: the next kernel is the one that the newest version of an installed metapackage in resolute-security depends
// on, whatever higher ABIs other pockets, other metapackages and leftover builds there have.
func TestNewest(t *testing.T) {
	ga := meta("linux-generic", "7.0.0-30.30", "linux-image-generic (= 7.0.0-30.30), linux-headers-generic (= 7.0.0-30.30)") + image("generic", "7.0.0-30.30", "7.0.0-30") +
		meta("linux-image-7.0.0-30-generic", "7.0.0-30.30", "kmod") + meta("linux-modules-extra-7.0.0-30-generic", "7.0.0-30.30", "linux-image-7.0.0-30-generic | linux-image-unsigned-7.0.0-30-generic")
	pocket := map[string]string{
		security: image("generic", "7.0.0-43.43", "7.0.0-43") + image("generic", "7.0.0-48.48", "7.0.0-48") + image("generic", "7.0.0-9.9", "7.0.0-9") +
			meta("linux-image-7.0.0-99-generic", "7.0.0-99.99", "kmod") + // a build no metapackage names yet
			meta("linux-modules-extra-7.0.0-30-generic", "7.0.0-30.31", "linux-image-7.0.0-30-generic") +
			meta("linux-image-generic-hwe-26.04", "7.3.0-23.23~26.04.1", "linux-image-7.3.0-23-generic, linux-firmware") + image("aws", "7.0.0-1021.21", "7.0.0-1021"),
		updates: image("generic", "7.0.0-56.56", "7.0.0-56"),
	}
	for _, c := range []struct {
		name, status string
		pkgs         map[string]string
		want         map[string]string
		err          string
	}{
		{"the GA metapackage", ga, pocket, map[string]string{"generic": "7.0.0-48"}, ""},
		{"the HWE metapackage", meta("linux-image-generic-hwe-26.04", "7.0.0-30.30", "linux-image-7.0.0-30-generic"), pocket, map[string]string{"generic": "7.3.0-23"}, ""},
		{"two metapackages of a flavor", ga + meta("linux-image-generic-hwe-26.04", "7.0.0-30.30", "linux-image-7.0.0-30-generic"), pocket, map[string]string{"generic": "7.3.0-23"}, ""},
		{"two flavors", ga + image("aws", "7.0.0-1002.2", "7.0.0-1002"), pocket, map[string]string{"generic": "7.0.0-48", "aws": "7.0.0-1021"}, ""},
		{"none in resolute-security yet", ga, map[string]string{updates: pocket[updates]}, map[string]string{}, ""},
		{"no metapackage", meta("linux-image-7.0.0-30-generic", "7.0.0-30.30", "kmod") + meta("linux-modules-extra-7.0.0-30-generic", "7.0.0-30.30", "linux-image-7.0.0-30-generic"), pocket, nil, "no installed package"},
		{"a metapackage that names no kernel", ga, map[string]string{security: meta("linux-image-generic", "7.0.0-60.60", "linux-image-60-generic")}, nil, "linux-image-generic 7.0.0-60.60"},
	} {
		base, err := osfloor.ParseStatus([]byte(c.status))
		if err != nil {
			t.Fatal(err)
		}
		got, err := Newest(base, index(t, c.pkgs), security)
		if (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) || !maps.Equal(got, c.want) {
			t.Errorf("%s: %v, %v, want %v %q", c.name, got, err, c.want, c.err)
		}
	}
}

// TestLag: a box is behind since the first sight of a kernel of its flavor newer than the one it runs, not since the
// newest one's, and catches up only when it boots the newest.
func TestLag(t *testing.T) {
	now := time.Date(2026, 12, 24, 3, 0, 0, 0, time.UTC)
	ago := func(days int) time.Time { return now.AddDate(0, 0, -days) }
	seen := []Seen{{"generic", "7.0.0-48", ago(3)}, {"generic", "7.0.0-43", ago(15)}, {"generic", "7.0.0-9", ago(90)}, {"aws", "7.0.0-1021", ago(60)}}
	for _, c := range []struct {
		k, newest string
		seen      []Seen
		days      int
	}{
		{"7.0.0-30-generic", "7.0.0-48", seen, 15},
		{"7.0.0-43-generic", "7.0.0-48", seen, 3},
		{"7.0.0-48-generic", "", seen, 0},
		{"7.0.0-56-generic", "", seen, 0}, // resolute-updates may be ahead of resolute-security
		{"7.0.0-1021-aws", "", seen, 0},
		{"7.0.0-30-generic-64k", "", seen, 0},
		{"7.0.0-30-generic", "", nil, 0},
		{"7.0.0-30-generic", "7.0.0-48", []Seen{{"generic", "7.0.0-48", now.Add(time.Hour)}}, 0}, // the clock went back
		{"", "", seen, 0},
	} {
		newest, lag := Lag(c.k, c.seen, now)
		if newest != c.newest || lag != time.Duration(c.days)*24*time.Hour {
			t.Errorf("Lag(%q, %v) = %q, %v, want %q, %d days", c.k, c.seen, newest, lag, c.newest, c.days)
		}
	}
}

// TestFloor: agents run only on the committed entry or the trial's own, at or above the floor.
func TestFloor(t *testing.T) {
	const c, tr = "agentbox-gen-3-7.0.0-43-generic", "agentbox-gen-4-7.0.0-48-generic"
	for _, x := range []struct{ booted, committed, trial, minimum, why string }{
		{c, c, "", "7.0.0-43", ""},
		{c, c, tr, "7.0.0-43", ""},
		{tr, c, tr, "7.0.0-48", ""},
		{tr, tr, tr, "7.0.0-48", ""}, // committed, and pending.json not yet gone
		{"agentbox-gen-3-7.0.0-100-generic", "agentbox-gen-3-7.0.0-100-generic", "", "7.0.0-43", ""}, // versions, not strings
		{c, c, "", "7.0.0-44", "below this release's floor 7.0.0-44"},
		{c, c, "", "7.0.1-1", "below this release's floor 7.0.1-1"},
		{tr, c, tr, "7.0.0-49", "below this release's floor 7.0.0-49"},
		{"agentbox-gen-3-7.0.0-30-generic", c, "", "7.0.0-30", "not the committed"}, // the committed generation's older kernel
		{"agentbox-gen-2-7.0.0-43-generic", c, "", "7.0.0-30", "not the committed"},
		{tr, c, "", "7.0.0-30", "not the committed"}, // a trial that is over
		{tr, c, "agentbox-gen-5-7.0.0-48-generic", "7.0.0-30", "not the committed"},
		{"agentbox-gen-3-7.0.0-custom", "agentbox-gen-3-7.0.0-custom", "", "7.0.0-30", "no Ubuntu kernel"},
		{"agentbox-gen-3-", "agentbox-gen-3-", "", "7.0.0-30", "no Ubuntu kernel"},
		{"", "", "", "7.0.0-30", "no Ubuntu kernel"},
	} {
		if why := Floor(x.booted, x.committed, x.trial, x.minimum); (why == "") != (x.why == "") || !strings.Contains(why, x.why) {
			t.Errorf("Floor(%q, %q, %q, %q) = %q, want %q", x.booted, x.committed, x.trial, x.minimum, why, x.why)
		}
	}
}
