package osplan

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/fw"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
)

const aptDir = "../../../apt" // the release's apt/

// fakeGpgv stands in for gpgv: the file's text is the signed text, signed by the one key of keyring, unless signer
// names another fingerprint.
func fakeGpgv(t *testing.T, signer string) {
	t.Helper()
	saved := Gpgv
	t.Cleanup(func() { Gpgv = saved })
	Gpgv = func(keyring, file string) ([]byte, []byte, error) {
		kb, err := os.ReadFile(keyring)
		if err != nil {
			return nil, nil, err
		}
		fp, err := Fingerprints(kb)
		if err != nil {
			return nil, nil, err
		}
		if signer != "" {
			fp = []string{signer}
		}
		text, err := os.ReadFile(file)
		return text, []byte("[GNUPG:] GOODSIG X n\n[GNUPG:] VALIDSIG " + fp[0] + " 2026-12-19 1 0 4 0 1 10 01 " + fp[0] + "\n"), err
	}
}

func sumOf(b string) string  { h := sha256.Sum256([]byte(b)); return hex.EncodeToString(h[:]) }
func sum512(b string) string { h := sha512.Sum512([]byte(b)); return hex.EncodeToString(h[:]) }

// stanza is a Packages stanza of a .deb whose bytes are body: its SHA-256 and SHA-512 unless weak.
func stanza(name, ver, arch, body string, weak bool) string {
	s := fmt.Sprintf("Package: %s\nVersion: %s\nArchitecture: %s\nInstalled-Size: 12\nDepends: libc6 (>= 2.38)\n"+
		"Filename: pool/main/%c/%s/%s_%s_%s.deb\nSize: %d\nMD5sum: 00\n", name, ver, arch, name[0], name, name,
		strings.ReplaceAll(ver, ":", "%3a"), arch, len(body))
	if !weak {
		s += "SHA256: " + sumOf(body) + "\nSHA512: " + sum512(body) + "\n"
	}
	return s + "Description: a test package\n with a second line\n"
}

// fixture is a lists dir of the release's sources on arm64, the Packages of each suite's main component (Ubuntu's
// other components empty), each InRelease dated date or 19 Dec 2026, as fakeGpgv reads them.
func fixture(t *testing.T, pkgs map[string]string, date map[string]string) (string, []Source) {
	t.Helper()
	srcs, err := Sources(aptDir, "arm64", nil)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for _, s := range srcs {
		var sums strings.Builder
		for _, c := range s.Components {
			body := ""
			if c == "main" {
				body = pkgs[s.Suite]
			}
			p := c + "/binary-arm64/Packages"
			fmt.Fprintf(&sums, " %s %d %s\n", sumOf(body), len(body), p)
			if err := os.WriteFile(filepath.Join(dir, ListName(s, p)), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		d := date[s.Suite]
		if d == "" {
			d = "Sat, 19 Dec 2026  3:57:29 UTC"
		}
		rel := fmt.Sprintf("Origin: x\nSuite: %s\nCodename: resolute\nDate: %s\nSHA256:\n%s", s.Dist(), d, sums.String())
		if err := os.WriteFile(filepath.Join(dir, ListName(s, "InRelease")), []byte(rel), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, srcs
}

var basePkgs = map[string]string{
	"ubuntu/resolute": stanza("hello", "2.10-5", "arm64", "hello5", false) + "\n" + stanza("libfoo", "1:1.0-1", "all", "libfoo", false) + "\n" +
		stanza("weak", "1.0", "arm64", "weak", true) + "\n" + stanza("other", "1.0", "amd64", "other", false) + "\n" +
		stanza("linux-image-unsigned-7.0.0-43-generic", "7.0.0-43.43", "arm64", "unsigned", false) + "\n" +
		stanza("linux-image-7.0.0-43-generic", "7.0.0-43.43", "arm64", "signed", false) + "\n" +
		stanza("x"+strings.Repeat("y", 70), "1.0", "arm64", "long", false) + "\n" +
		stanza("sha256only", "1.0", "arm64", "s256", false)[:0] + "Package: sha256only\nVersion: 1.0\nArchitecture: arm64\nFilename: pool/s.deb\nSize: 4\nSHA256: " + sumOf("s256") + "\n",
	"ubuntu/resolute-updates":  stanza("hello", "2.10-6", "arm64", "hello6", false),
	"ubuntu/resolute-security": stanza("hello", "2.10-6", "arm64", "hello6", false),
	"tailscale/resolute":       stanza("tailscale", "1.90.1", "arm64", "ts", false) + "\n" + stanza("systemd", "999", "arm64", "evil", false),
}

func index(t *testing.T) (*Index, *Snapshot) { t.Helper(); return indexOf(t, basePkgs) }

// indexOf is a verified snapshot, and its index, whose origins list pkgs.
func indexOf(t *testing.T, pkgs map[string]string) (*Index, *Snapshot) {
	t.Helper()
	fakeGpgv(t, "")
	dir, srcs := fixture(t, pkgs, nil)
	s, err := Verify(dir, srcs, "arm64", nil)
	if err != nil {
		t.Fatal(err)
	}
	x, err := LoadIndex(dir, s, srcs, "arm64")
	if err != nil {
		t.Fatal(err)
	}
	return x, s
}

// TestReleaseApt: the release's apt/ files say what ops.Origins says (#739): each keyring holds exactly its origin's
// key, each architecture's sources.list names each origin's URI, suite, components and key, and apt/preferences takes
// only Tailscale's tailscale.
func TestReleaseApt(t *testing.T) {
	for _, o := range ops.Origins {
		b, err := os.ReadFile(filepath.Join(aptDir, o.Keyring))
		if err != nil {
			t.Fatal(err)
		}
		if fp, err := Fingerprints(b); err != nil || !slices.Equal(fp, []string{o.Key}) {
			t.Errorf("%s: %s holds keys %v (%v), want only %s", o.Suite, o.Keyring, fp, err, o.Key)
		}
	}
	for _, arch := range []string{"arm64", "amd64"} {
		b, err := os.ReadFile(filepath.Join(aptDir, "sources.list."+arch))
		if err != nil {
			t.Fatal(err)
		}
		var got, want []string
		for _, l := range strings.Split(string(b), "\n") {
			if l != "" && !strings.HasPrefix(l, "#") {
				got = append(got, l)
			}
		}
		for _, o := range ops.Origins {
			want = append(want, fmt.Sprintf("deb [signed-by=%s] %s %s %s", o.Key, o.URI[arch], o.Dist(), strings.Join(o.Components, " ")))
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("sources.list.%s:\n%s\nwant:\n%s", arch, strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	pref, _ := os.ReadFile(filepath.Join(aptDir, "preferences"))
	for _, w := range []string{"Package: *\nPin: origin \"pkgs.tailscale.com\"\nPin-Priority: -1\n", "Package: tailscale\nPin: origin \"pkgs.tailscale.com\"\nPin-Priority: 500\n"} {
		if !strings.Contains(string(pref), w) {
			t.Errorf("apt/preferences lacks %q", w)
		}
	}
	conf, _ := os.ReadFile(filepath.Join(aptDir, "apt.conf"))
	for _, w := range []string{`Dir::Etc::Parts "/dev/null";`, `Dir::Etc::Main "/dev/null";`, `Acquire::AllowInsecureRepositories "false";`,
		`Acquire::AllowWeakRepositories "false";`, `Acquire::Languages "none";`, `APT::Install-Recommends "false";`, `APT::Sandbox::User "_apt";`} {
		if !strings.Contains(string(conf), w) {
			t.Errorf("apt/apt.conf lacks %s", w)
		}
	}
}

func TestListName(t *testing.T) {
	for _, c := range []struct{ uri, path, want string }{
		{"http://ports.ubuntu.com/ubuntu-ports", "InRelease", "ports.ubuntu.com_ubuntu-ports_dists_resolute_InRelease"},
		{"http://ports.ubuntu.com/ubuntu-ports/", "main/binary-arm64/Packages", "ports.ubuntu.com_ubuntu-ports_dists_resolute_main_binary-arm64_Packages"},
		{"https://pkgs.tailscale.com/stable/ubuntu", "InRelease", "pkgs.tailscale.com_stable_ubuntu_dists_resolute_InRelease"},
		{"http://u:p@mirror.test:8080/a_b~c", "InRelease", "mirror.test:8080_a%5fb%7ec_dists_resolute_InRelease"},
	} {
		if got := ListName(Source{Suite: "x/resolute", URI: c.uri}, c.path); got != c.want {
			t.Errorf("ListName(%s, %s) = %s, want %s", c.uri, c.path, got, c.want)
		}
	}
}

// TestGpgv runs the real gpgv: a signed InRelease passes with its key and gives the text it signed; with another
// keyring, or with one byte changed, nothing does.
func TestGpgv(t *testing.T) {
	if _, err := exec.LookPath("gpgv"); err != nil {
		t.Skip("gpgv not installed")
	}
	const fpr = "F8A4872713B3DD7937A94B0AE600C26207A13884"
	if b, _ := os.ReadFile("testdata/test-key.gpg"); !slices.Equal(must(Fingerprints(b)), []string{fpr}) {
		t.Fatal("the test key's fingerprint")
	}
	text, st, err := Gpgv("testdata/test-key.gpg", "testdata/InRelease.signed")
	if err != nil || signedBy(st, fpr) != nil || !strings.HasPrefix(string(text), "Origin: test\nSuite: proposed\n") {
		t.Fatalf("Gpgv = %q, %q, %v", text, st, err)
	}
	if signedBy(st, ops.UbuntuArchiveKey) == nil {
		t.Error("the test key's signature passed as Ubuntu's")
	}
	if _, st, err := Gpgv(filepath.Join(aptDir, "trusted.gpg.d/ubuntu-archive.gpg"), "testdata/InRelease.signed"); err == nil && signedBy(st, fpr) == nil {
		t.Error("the Ubuntu keyring verified the test key's signature")
	}
	b, _ := os.ReadFile("testdata/InRelease.signed")
	bad := filepath.Join(t.TempDir(), "InRelease")
	os.WriteFile(bad, []byte(strings.Replace(string(b), "Date: Sat, 19 Dec", "Date: Sun, 20 Dec", 1)), 0o644)
	if _, st, err := Gpgv("testdata/test-key.gpg", bad); err == nil && signedBy(st, fpr) == nil {
		t.Error("a changed InRelease passed")
	}
	// a second signer the keyring doesn't hold, as in a key rotation: gpgv exits 2, and the known key's signature counts
	const fpr2 = "C22FFF9AAFDBC6DDD0B77AA489331F93FE3B68DE"
	if text2, st, err := Gpgv("testdata/test-key2.gpg", "testdata/InRelease.two"); err != nil || signedBy(st, fpr2) != nil || string(text2) != string(text) {
		t.Errorf("two signers, one known: %q, %q, %v", text2, st, err)
	}
	if _, st, err := Gpgv("testdata/test-key.gpg", "testdata/InRelease.two"); err == nil && signedBy(st, fpr) == nil {
		t.Error("two signers, neither the keyring's, passed")
	}
	// two signed messages in one file: gpgv exits 2 with an ERROR, which fails whatever else it says
	twice := filepath.Join(t.TempDir(), "InRelease")
	os.WriteFile(twice, append(append([]byte{}, b...), b...), 0o644)
	if _, _, err := Gpgv("testdata/test-key.gpg", twice); err == nil {
		t.Error("two messages in one InRelease passed")
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestSignedBy(t *testing.T) {
	k := ops.UbuntuArchiveKey
	good := "[GNUPG:] GOODSIG 1 x\n[GNUPG:] VALIDSIG " + k + " 2026-12-19 1 0 4 0 1 10 01 " + k + "\n"
	for st, ok := range map[string]bool{good: true, good + "[GNUPG:] ERRSIG 2 1 8 01 1 9 X\n": true, good + "[GNUPG:] BADSIG 2 y\n": false,
		good + "[GNUPG:] EXPKEYSIG 2 y\n": false, "[GNUPG:] VALIDSIG " + k + " 2026-12-19 1 0 4 0 1 10 01 " + ops.TailscaleKey + "\n": false, "": false} {
		if (signedBy([]byte(st), k) == nil) != ok {
			t.Errorf("signedBy(%q) passed %v", st, !ok)
		}
	}
	// gpgv's exit 2 is a missing key's only with an ERRSIG of reason 9 and no other failure
	nokey := "[GNUPG:] ERRSIG 2 22 10 01 1 9 X\n[GNUPG:] NO_PUBKEY 2\n"
	for st, ok := range map[string]bool{good + nokey: true, nokey: true, good: false, good + "[GNUPG:] ERRSIG 2 22 10 01 1 4 X\n": false,
		good + nokey + "[GNUPG:] ERROR proc_pkt.plaintext 89_BAD_DATA\n": false, nokey + "[GNUPG:] NODATA 1\n": false,
		nokey + "[GNUPG:] FAILURE gpg-exit 33554433\n": false} {
		if missingKeysOnly([]byte(st)) != ok {
			t.Errorf("missingKeysOnly(%q) = %v", st, !ok)
		}
	}
}

func TestParseRelease(t *testing.T) {
	r, err := ParseRelease([]byte("Origin: Ubuntu\nSuite: resolute-security\nCodename: resolute\nDate: Sat, 19 Dec 2026  3:57:02 UTC\n" +
		"MD5Sum:\n 00 1 main/binary-arm64/Packages\nSHA256:\n " + sumOf("a") + "          1 main/binary-arm64/Packages\n"))
	if err != nil || r.Suite != "resolute-security" || r.Date != time.Date(2026, 12, 19, 3, 57, 2, 0, time.UTC) ||
		r.Files["main/binary-arm64/Packages"] != (FileSum{SHA256: sumOf("a"), Size: 1}) || len(r.Files) != 1 {
		t.Fatalf("ParseRelease = %+v, %v", r, err)
	}
	// Ubuntu's list only SHA512 from 26.10 on (#744), and an archive may list both
	if r, err := ParseRelease([]byte("Date: Sat, 19 Dec 2026  3:57:02 UTC\nSHA512:\n " + sum512("a") + " 1 a\n")); err != nil ||
		r.Files["a"] != (FileSum{SHA512: sum512("a"), Size: 1}) {
		t.Errorf("SHA512 alone: %+v, %v", r, err)
	}
	if r, err := ParseRelease([]byte("Date: Sat, 19 Dec 2026  3:57:02 UTC\nSHA512:\n " + sum512("a") + " 1 a\nSHA256:\n " + sumOf("a") + " 1 a\n")); err != nil ||
		r.Files["a"] != (FileSum{SHA256: sumOf("a"), SHA512: sum512("a"), Size: 1}) {
		t.Errorf("SHA512 and SHA256: %+v, %v", r, err)
	}
	// a real pocket's other paths, such as dep11's icons
	if r, err := ParseRelease([]byte("Date: Sat, 19 Dec 2026  3:57:02 UTC\nSHA256:\n " + sumOf("i") + "             1024 main/dep11/icons-128x128@2.tar\n")); err != nil ||
		r.Files["main/dep11/icons-128x128@2.tar"].Size != 1024 {
		t.Errorf("dep11's icons: %+v, %v", r, err)
	}
	for _, bad := range []string{"Suite: a\n", "Date: tomorrow\n", "Date: Sat, 19 Dec 2026 03:57:02 UTC\nDate: Sat, 19 Dec 2026 03:57:02 UTC\n",
		"Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA256:\n zz 1 a\n", "Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA256:\n " + sumOf("") + " 1 ../x\n",
		"Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA256:\n " + sumOf("") + " 1 a\n " + sumOf("") + " 2 a\n", "no field\n",
		"Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA256:\n " + sumOf("") + " 1 /etc/x\n", "Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA256:\n " + sumOf("") + " 1 a b\n",
		"Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA256:\n " + sum512("") + " 1 a\n", "Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA512:\n " + sumOf("") + " 1 a\n",
		"Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA512:\n " + sum512("") + " 1 a\n " + sum512("") + " 1 a\n",
		"Date: Sat, 19 Dec 2026 03:57:02 UTC\nSHA512:\n " + sum512("") + " 1 a\nSHA256:\n " + sumOf("") + " 2 a\n"} {
		if _, err := ParseRelease([]byte(bad)); err == nil {
			t.Errorf("ParseRelease accepted %q", bad)
		}
	}
}

// TestVerify: a lists dir passes only with each InRelease signed by its origin's key, for its suite, no older than the
// box has seen, and each Packages file as its InRelease lists it; the snapshot's id is its InRelease files' hashes.
func TestVerify(t *testing.T) {
	x, s := index(t)
	_ = x
	if len(s.Origins) != len(ops.Origins) || s.Origins[0].Suite != "ubuntu/resolute-security" || !strings.HasPrefix(s.ID, "lists-") || len(s.ID) != 38 {
		t.Fatalf("snapshot %+v", s)
	}
	if lists := s.Lists(); len(lists) != 4 || lists["tailscale/resolute"] == "" {
		t.Errorf("Lists = %v", lists)
	}
	run := func(t *testing.T, signer string, edit func(dir string, srcs []Source), prev map[string]time.Time) error {
		fakeGpgv(t, signer)
		dir, srcs := fixture(t, basePkgs, map[string]string{"ubuntu/resolute": "Thu, 23 Apr 2026 17:07:15 UTC"})
		if edit != nil {
			edit(dir, srcs)
		}
		_, err := Verify(dir, srcs, "arm64", prev)
		return err
	}
	if err := run(t, "", nil, map[string]time.Time{"ubuntu/resolute": time.Date(2026, 4, 23, 17, 7, 15, 0, time.UTC)}); err != nil {
		t.Errorf("the same Date again: %v", err)
	}
	if err := run(t, "", func(d string, s []Source) { // as Tailscale's: no Suite field, its Codename the suite
		p := filepath.Join(d, ListName(s[3], "InRelease"))
		b, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(strings.Replace(string(b), "Suite: resolute\n", "", 1)), 0o644)
	}, nil); err != nil {
		t.Errorf("an InRelease with no Suite, named by its Codename: %v", err)
	}
	// Ubuntu's InRelease lists only SHA-512 from 26.10 on (#744), and the snapshot has each file's SHA-256 all the same
	only512 := func(d string, s []Source) {
		p := filepath.Join(d, ListName(s[2], "InRelease"))
		b, _ := os.ReadFile(p)
		rel, _, _ := strings.Cut(string(b), "SHA256:\n")
		rel += "SHA512:\n"
		for _, c := range s[2].Components {
			f := c + "/binary-arm64/Packages"
			b, _ := os.ReadFile(filepath.Join(d, ListName(s[2], f)))
			rel += fmt.Sprintf(" %s %d %s\n", sum512(string(b)), len(b), f)
		}
		os.WriteFile(p, []byte(rel), 0o644)
	}
	if err := run(t, "", func(d string, s []Source) {
		only512(d, s)
		snap, err := Verify(d, s, "arm64", nil)
		if err != nil {
			t.Fatalf("an InRelease with SHA-512 sums alone: %v", err)
		}
		if _, err := LoadIndex(d, snap, s, "arm64"); err != nil {
			t.Errorf("the index of an InRelease with SHA-512 sums alone: %v", err)
		}
	}, nil); err != nil {
		t.Errorf("an InRelease with SHA-512 sums alone: %v", err)
	}
	// apt-get update fetches no index its InRelease lists as empty, such as resolute-backports' main (#757)
	if err := run(t, "", func(d string, s []Source) {
		if err := os.Remove(filepath.Join(d, ListName(s[1], "universe/binary-arm64/Packages"))); err != nil {
			t.Fatal(err)
		}
	}, nil); err != nil {
		t.Errorf("an empty Packages apt did not fetch: %v", err)
	}
	// with no network apt-get update still ends well: the error says so, not gpgv's of a missing file
	if err := run(t, "", func(d string, s []Source) { os.Remove(filepath.Join(d, ListName(s[0], "InRelease"))) }, nil); err == nil ||
		!strings.HasPrefix(err.Error(), "ubuntu/resolute-security: no InRelease fetched: the network or the mirror did not answer") {
		t.Errorf("a missing InRelease: %v", err)
	}
	for name, c := range map[string]struct {
		signer string
		edit   func(string, []Source)
		prev   map[string]time.Time
	}{
		"another signer": {signer: ops.TailscaleKey},
		"an older Date":  {prev: map[string]time.Time{"ubuntu/resolute": time.Date(2026, 4, 24, 0, 0, 0, 0, time.UTC)}},
		"another pocket's InRelease, with its Packages": {edit: func(d string, s []Source) {
			// resolute-security's, signed by the same key, its Codename resolute: only its Suite tells it from resolute's
			paths := []string{"InRelease"}
			for _, c := range s[0].Components {
				paths = append(paths, c+"/binary-arm64/Packages")
			}
			for _, p := range paths {
				b, _ := os.ReadFile(filepath.Join(d, ListName(s[0], p)))
				os.WriteFile(filepath.Join(d, ListName(s[2], p)), b, 0o644)
			}
		}},
		"a changed Packages": {edit: func(d string, s []Source) {
			os.WriteFile(filepath.Join(d, ListName(s[1], "main/binary-arm64/Packages")), []byte("Package: evil\n"), 0o644)
		}},
		"a changed Packages of an InRelease with SHA-512 sums alone": {edit: func(d string, s []Source) {
			only512(d, s)
			p := filepath.Join(d, ListName(s[2], "main/binary-arm64/Packages"))
			b, _ := os.ReadFile(p)
			b[0] ^= 1
			os.WriteFile(p, b, 0o644)
		}},
		"a missing Packages": {edit: func(d string, s []Source) {
			os.Remove(filepath.Join(d, ListName(s[1], "main/binary-arm64/Packages")))
		}},
		// a symlink root in the lists unit made, even to the same bytes: it would point anywhere on the host
		"a symlinked InRelease": {edit: func(d string, s []Source) { symlinkTo(filepath.Join(d, ListName(s[3], "InRelease"))) }},
		"a symlinked Packages":  {edit: func(d string, s []Source) { symlinkTo(filepath.Join(d, ListName(s[1], "main/binary-arm64/Packages"))) }},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(t, c.signer, c.edit, c.prev); err == nil {
				t.Error("passed")
			}
		})
	}
}

// symlinkTo moves file p aside and leaves a symlink to it in its place.
func symlinkTo(p string) {
	os.Rename(p, p+".moved")
	os.Symlink(p+".moved", p)
}

// TestIndex: the index takes each version from its first origin (security before updates), leaves out what its origin
// may not give (Tailscale's systemd), another architecture's and a name outside the entry grammar, and reads a stanza
// again for its hashes, Depends and Installed-Size.
func TestIndex(t *testing.T) {
	x, s := index(t)
	if vs := x.Lookup("hello", "2.10-6", "arm64"); len(vs) != 2 || x.Origins[vs[0].Origin].Suite != "ubuntu/resolute-security" {
		t.Errorf("hello 2.10-6: %+v", vs)
	}
	if x.Has("systemd") || x.Has("other") || !x.Has("tailscale") || !x.Has("libfoo") || x.Skipped() != 2 { // the long name and Tailscale's systemd
		t.Errorf("Has: systemd %v, other %v, tailscale %v, libfoo %v, skipped %d", x.Has("systemd"), x.Has("other"), x.Has("tailscale"), x.Has("libfoo"), x.Skipped())
	}
	st, err := x.Stanza(x.Lookup("libfoo", "1:1.0-1", "arm64")[0])
	if err != nil || st.SHA512 != sum512("libfoo") || st.InstalledSize != 12 || st.Depends != "libc6 (>= 2.38)" || st.Size != 6 {
		t.Errorf("Stanza = %+v, %v", st, err)
	}
	if rows := x.Search("hello", 50); len(rows) != 1 || rows[0] != (Row{"hello", "2.10-6", "arm64", "ubuntu/resolute-security"}) {
		t.Errorf("Search(hello) = %+v", rows)
	}
	if rows := x.Search("l", 2); len(rows) != 2 || rows[0].Name != "libfoo" {
		t.Errorf("Search(l, 2) = %+v", rows)
	}
	for _, c := range []struct{ name, suite, version, from string }{ // the newest a suite lists (#116); "" is any suite
		{"hello", "", "2.10-6", "ubuntu/resolute-security"},
		{"hello", "ubuntu/resolute-updates", "2.10-6", "ubuntu/resolute-updates"},
		{"hello", "ubuntu/resolute", "2.10-5", "ubuntu/resolute"},
		{"libfoo", "ubuntu/resolute-security", "", ""},
		{"nosuch", "", "", ""},
	} {
		if v, ok := x.Newest(c.name, c.suite); ok != (c.version != "") || v.Version != c.version || ok && x.Origins[v.Origin].Suite != c.from {
			t.Errorf("Newest(%s, %q) = %+v, %v; want %s of %s", c.name, c.suite, v, ok, c.version, c.from)
		}
	}
	// a file changed since its snapshot: an InRelease left empty, a Packages file with other bytes
	srcs, _ := Sources(aptDir, "arm64", nil)
	for f, b := range map[string]string{ListName(srcs[3], "InRelease"): "", s.Origins[1].Packages[0]: "Package: evil\n"} {
		p := filepath.Join(x.Dir, f)
		was, _ := os.ReadFile(p)
		os.WriteFile(p, []byte(b), 0o644)
		if _, err := LoadIndex(x.Dir, s, srcs, "arm64"); err == nil {
			t.Errorf("LoadIndex read %s changed", f)
		}
		os.WriteFile(p, was, 0o644)
	}
	if _, err := LoadIndex(x.Dir, s, srcs, "arm64"); err != nil {
		t.Errorf("LoadIndex of the snapshot as it was: %v", err)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.0", "1.0", 0}, {"1.0~rc1", "1.0", -1}, {"1:0.1", "2.0", 1}, {"2.10-5", "2.10-6", -1}, {"2.10", "2.9", 1}, {"1.0-1ubuntu1", "1.0-1", 1},
		{"1.0a", "1.0", 1}, {"7.0.0-43.43", "7.0.0-9.9", 1}, {"1.0+b1", "1.0", 1}, {"1.0~", "1.0~~", 1}} {
		if got := CompareVersions(c.a, c.b); (got > 0) != (c.want > 0) || (got < 0) != (c.want < 0) {
			t.Errorf("CompareVersions(%s, %s) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// TestWords: each word must name a listed package (at a listed version), or for a removal an installed one, else its
// index is the INVALID_ARGS pointer; apt gets name, name=version or name-.
func TestWords(t *testing.T) {
	x, _ := index(t)
	inst := map[string]string{"hello:arm64": "2.10-5", "libfoo:all": "1:1.0-1"}
	for _, c := range []struct {
		remove bool
		pkgs   []string
		want   []string
		bad    int
	}{
		{false, []string{"hello", "libfoo=1:1.0-1"}, []string{"hello", "libfoo=1:1.0-1"}, -1},
		{false, []string{"hello", "nosuch"}, nil, 1},
		{false, []string{"hello=9.9"}, nil, 0},
		{false, []string{"systemd"}, nil, 0},       // only Tailscale lists it, and Tailscale may give only tailscale
		{false, []string{"hello-"}, nil, 0},        // apt would read it as a removal
		{false, []string{"hello=2.10-6-"}, nil, 0}, // no removal, and must not install 2.10-6
		{true, []string{"hello", "libfoo"}, []string{"hello-", "libfoo-"}, -1},
		{true, []string{"tailscale"}, nil, 0}, // listed, not installed
	} {
		w, bad := Words(c.remove, c.pkgs, x, inst, "arm64")
		if bad != c.bad || !slices.Equal(w, c.want) {
			t.Errorf("Words(%v, %v) = %v, %d; want %v, %d", c.remove, c.pkgs, w, bad, c.want, c.bad)
		}
	}
}

// TestClosure: each Inst takes its origin and its .deb's SHA-512, else SHA-256, and size from the index; a version no
// origin lists, a stanza with only MD5 or SHA1, and apt files that are not the Insts' all fail; a Remv takes the base's
// architecture and version. A debs unit's words are the closure's own.
func TestClosure(t *testing.T) {
	x, _ := index(t)
	inst := map[string]string{"hello:arm64": "2.10-5", "libfoo:all": "1:1.0-1"}
	sim := "Inst hello [2.10-5] (2.10-6 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [arm64])\n" +
		"Inst sha256only (1.0 Ubuntu:26.04/resolute [arm64])\nRemv libfoo [1:1.0-1]\n"
	uri := func(f string, n int, h string) string {
		return fmt.Sprintf("'http://m/%s' %s %d SHA512:%s\n", f, f, n, h)
	}
	uris := uri("hello_2.10-6_arm64.deb", 6, sum512("hello6")) + fmt.Sprintf("'http://m/s.deb' sha256only_1.0_arm64.deb 4 SHA256:%s\n", sumOf("s256"))
	acts, _ := gens.ParseSim([]byte(sim))
	us, err := gens.ParseURIs([]byte(uris))
	if err != nil {
		t.Fatal(err)
	}
	es, debs, err := Closure(acts, us, x, inst)
	if err != nil {
		t.Fatal(err)
	}
	want := []Entry{{"Inst", "hello", "arm64", "2.10-5", "2.10-6", "ubuntu/resolute-security", ops.UbuntuArchiveKey},
		{"Remv", "libfoo", "all", "1:1.0-1", "", "", ""}, {"Inst", "sha256only", "arm64", "", "1.0", "ubuntu/resolute", ops.UbuntuArchiveKey}}
	if !slices.Equal(es, want) {
		t.Errorf("entries %+v", es)
	}
	if len(debs) != 2 || debs[0] != (Deb{"hello_2.10-6_arm64.deb", 6, "sha512", sum512("hello6")}) || debs[1] != (Deb{"sha256only_1.0_arm64.deb", 4, "sha256", sumOf("s256")}) {
		t.Errorf("debs %+v", debs)
	}
	// a debs unit downloads the closure at its versions, with its removals
	if w := DebsWords(es); !slices.Equal(w, []string{"hello=2.10-6", "libfoo-", "sha256only=1.0"}) {
		t.Errorf("DebsWords = %q", w)
	}
	// apt prints no hash where the index has only a SHA-512 (Ubuntu 26.10): the closure takes the index's
	acts, _ = gens.ParseSim([]byte("Inst hello [2.10-5] (2.10-6 x [arm64])\n"))
	us, err = gens.ParseURIs([]byte("'http://m/h' hello_2.10-6_arm64.deb 6 \n"))
	if err != nil {
		t.Fatal(err)
	}
	if _, debs, err := Closure(acts, us, x, inst); err != nil || len(debs) != 1 || debs[0] != (Deb{"hello_2.10-6_arm64.deb", 6, "sha512", sum512("hello6")}) {
		t.Errorf("no hash from apt: debs %+v, %v", debs, err)
	}
	for name, c := range map[string][2]string{
		"an MD5-only stanza":       {"Inst weak (1.0 x [arm64])\n", "'http://m/w' weak_1.0_arm64.deb 4 MD5Sum:00\n"},
		"a version none lists":     {"Inst hello [2.10-5] (2.10-7 x [arm64])\n", uri("hello_2.10-7_arm64.deb", 6, sum512("hello6"))},
		"a file apt adds":          {"Inst hello [2.10-5] (2.10-6 x [arm64])\n", uri("hello_2.10-6_arm64.deb", 6, sum512("hello6")) + uri("extra_1_arm64.deb", 1, sum512("x"))},
		"apt's size":               {"Inst hello [2.10-5] (2.10-6 x [arm64])\n", uri("hello_2.10-6_arm64.deb", 7, sum512("hello6"))},
		"apt's hash":               {"Inst hello [2.10-5] (2.10-6 x [arm64])\n", uri("hello_2.10-6_arm64.deb", 6, sum512("other"))},
		"Tailscale's systemd":      {"Inst systemd (999 x [arm64])\n", uri("systemd_999_arm64.deb", 4, sum512("evil"))},
		"a removal not installed":  {"Remv tailscale [1.90.1]\n", ""},
		"a removal of another ver": {"Remv hello [2.10-4]\n", ""},
	} {
		acts, _ := gens.ParseSim([]byte(c[0]))
		us, _ := gens.ParseURIs([]byte(c[1]))
		if _, _, err := Closure(acts, us, x, inst); err == nil {
			t.Errorf("%s: Closure passed", name)
		}
	}
	// the signed image an unsigned kernel needs
	acts, _ = gens.ParseSim([]byte("Inst linux-image-unsigned-7.0.0-43-generic (7.0.0-43.43 x [arm64])\nInst hello (2.10-6 x [arm64])\n"))
	if add := Unsigned(acts, x); !slices.Equal(add, []string{"linux-image-7.0.0-43-generic"}) {
		t.Errorf("Unsigned = %v", add)
	}
}

// recorded is part of what apt-get 3.2.1 wrote for `-s --with-new-pkgs upgrade` on Ubuntu 26.04 arm64, a kernel and
// openssh-server held at the release pocket's versions (#744).
const recorded = `Reading package lists...
Calculating upgrade...
The following NEW packages will be installed:
  linux-image-7.0.0-56-generic linux-modules-7.0.0-56-generic
51 upgraded, 5 newly installed, 0 to remove and 0 not upgraded.
Inst libc6 [2.43-2ubuntu2.7] (2.43-2ubuntu2.9 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [arm64])
Conf libc6 (2.43-2ubuntu2.9 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [arm64])
Inst libuuid1 [2.41.3-3ubuntu2.2] (2.41.3-3ubuntu2.4 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [arm64]) [util-linux:arm64 on libuuid1:arm64] [util-linux:arm64 ]
Inst apt [3.2.1ubuntu0.1] (3.2.2ubuntu0.1 Ubuntu:26.04/resolute-updates [arm64])
Inst openssh-server [1:10.2p1-2ubuntu3] (1:10.2p1-2ubuntu3.8 Ubuntu:26.04/resolute-updates, Ubuntu:26.04/resolute-security [arm64]) []
Inst grub2-common [2.14-2ubuntu2] (2.14-2ubuntu2.1 Ubuntu:26.04/resolute-updates [arm64])
Inst linux-firmware-misc [20260319.git217ca6e4-0ubuntu2] (20260319.git217ca6e4-0ubuntu2.2 Ubuntu:26.04/resolute-updates [all])
Inst linux-modules-7.0.0-56-generic (7.0.0-56.56 Ubuntu:26.04/resolute-updates [arm64]) []
Inst linux-image-7.0.0-56-generic (7.0.0-56.56 Ubuntu:26.04/resolute-updates [arm64])
Inst linux-image-generic [7.0.0-14.14] (7.0.0-56.56 Ubuntu:26.04/resolute-updates [arm64]) []
Conf linux-image-7.0.0-56-generic (7.0.0-56.56 Ubuntu:26.04/resolute-updates [arm64])
`

// upgradeIndex lists what recorded installs, where the archive lists it, and Tailscale's own upgrade.
func upgradeIndex(t *testing.T) *Index {
	st := func(name, ver, arch string) string { return stanza(name, ver, arch, name, false) + "\n" }
	sec := st("libc6", "2.43-2ubuntu2.9", "arm64") + st("libuuid1", "2.41.3-3ubuntu2.4", "arm64") + st("openssh-server", "1:10.2p1-2ubuntu3.8", "arm64")
	x, _ := indexOf(t, map[string]string{"ubuntu/resolute-security": sec, "ubuntu/resolute-updates": sec + st("apt", "3.2.2ubuntu0.1", "arm64") +
		st("grub2-common", "2.14-2ubuntu2.1", "arm64") + st("linux-firmware-misc", "20260319.git217ca6e4-0ubuntu2.2", "all") +
		st("linux-modules-7.0.0-56-generic", "7.0.0-56.56", "arm64") + st("linux-image-7.0.0-56-generic", "7.0.0-56.56", "arm64") +
		st("linux-image-generic", "7.0.0-56.56", "arm64"), "tailscale/resolute": st("tailscale", "1.92.0", "arm64")})
	return x
}

// TestUpgrades: what apt would upgrade is read from its recorded simulation, and a unit that failed, that wrote nothing
// or whose output can't be read gives an error.
func TestUpgrades(t *testing.T) {
	u := Unit{Mode: ModeUpgrade, Work: t.TempDir()}
	write := func(text string) func(Unit) error {
		return func(u Unit) error { return os.WriteFile(filepath.Join(u.Work, SimFile), []byte(text), 0o644) }
	}
	if _, err := Upgrades(func(Unit) error { return nil }, u); err == nil {
		t.Error("a unit that wrote no simulation passed")
	}
	acts, err := Upgrades(write(recorded), u)
	if err != nil || len(acts) != 9 || acts[0] != (gens.Action{Op: "Inst", Package: "apt", Old: "3.2.1ubuntu0.1", Version: "3.2.2ubuntu0.1", Arch: "arm64"}) {
		t.Errorf("%d actions, %v: %+v", len(acts), err, acts)
	}
	if acts, err := Upgrades(write("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n"), u); err != nil || len(acts) != 0 {
		t.Errorf("nothing to upgrade: %+v, %v", acts, err)
	}
	if _, err := Upgrades(write("Purg libc6 [2.43-2ubuntu2.7]\n"), u); err == nil {
		t.Error("a purge passed")
	}
	if _, err := Upgrades(func(Unit) error { return errors.New("exit status 100") }, u); err == nil || err.Error() != "exit status 100" {
		t.Errorf("a failed unit: %v", err)
	}
}

// TestUpdateWords: an os.update asks apt for each upgrade at its version and each old kernel's removal, what
// resolute-security gives first, then the protected packages, then by name, so a cut list drops what matters least; an
// old kernel goes even where apt upgrades it, and nothing comes from Tailscale's repository.
func TestUpdateWords(t *testing.T) {
	x := upgradeIndex(t)
	acts, err := gens.ParseSim([]byte(recorded + "Inst tailscale [1.90.1] (1.92.0 Tailscale:resolute [arm64])\nInst linux-headers-7.0.0-43 [7.0.0-43.43] (7.0.0-43.44 x [all])\n" +
		"Remv hello [2.10-5]\nRemv nftables [1.1.6-1]\nInst unlisted (1.0 x [arm64])\n"))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"libc6=2.43-2ubuntu2.9", "libuuid1=2.41.3-3ubuntu2.4", "openssh-server=1:10.2p1-2ubuntu3.8",
		"apt=3.2.2ubuntu0.1", "grub2-common=2.14-2ubuntu2.1", "linux-image-7.0.0-43-generic-", "linux-image-7.0.0-56-generic=7.0.0-56.56", "linux-image-generic=7.0.0-56.56",
		"linux-modules-7.0.0-43-generic-", "linux-modules-7.0.0-56-generic=7.0.0-56.56", "nftables-",
		"hello-", "linux-firmware-misc=20260319.git217ca6e4-0ubuntu2.2", "linux-headers-7.0.0-43-", "unlisted=1.0"}
	olds := []string{"linux-headers-7.0.0-43", "linux-image-7.0.0-43-generic", "linux-modules-7.0.0-43-generic"}
	got := UpdateWords(acts, olds, x)
	if !slices.Equal(got, want) {
		t.Errorf("UpdateWords:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if err := checkWords(ModePlan, got); err != nil {
		t.Error(err)
	}
	if got := UpdateWords(nil, nil, x); len(got) != 0 {
		t.Errorf("no upgrade: %q", got)
	}
}

// TestPlanBound: a closure's bound inputs are exactly the os.pkg templates' bound keys, each of its kind (#737), and
// its closure hash is the entries' JCS hash.
func TestPlanBound(t *testing.T) {
	p := Plan{Kind: KindHost, BaseGen: 3, BaseDpkg: sumOf("status"), Entries: []Entry{{"Inst", "hello", "arm64", "2.10-5", "2.10-6", "ubuntu/resolute-security", ops.UbuntuArchiveKey},
		{"Remv", "libfoo", "all", "1:1.0-1", "", "", ""}}, EndState: []string{"hello:arm64=2.10-6"},
		Lists: map[string]string{"ubuntu/resolute-security": sumOf("r")}, Snapshot: "lists-0123456789abcdef0123456789abcdef"}
	for _, name := range []string{"os.pkg.install", "os.pkg.remove"} {
		o, _ := ops.Lookup(name)
		b, err := p.Bound()
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, f := range o.Fields {
			if f.From != ops.FromBound {
				continue
			}
			n++
			if v, ok := b[f.Name]; !ok || !f.Valid(v) {
				t.Errorf("%s: bound %s = %v is not a valid %s", name, f.Name, v, f.Kind)
			}
		}
		if n != len(b) {
			t.Errorf("%s: %d bound keys, the template has %d", name, len(b), n)
		}
	}
	h, _ := p.ClosureHash()
	if e, _ := digest(p.Entries); h != e || p.Bytes() != 0 {
		t.Errorf("ClosureHash %s, Bytes %d", h, p.Bytes())
	}
}

// TestUnitArgv: each unit runs in osbuild-fetch@<id> with the release's APT_CONFIG, its one writable dir and its binds. In
// each mode its root is empty but for /usr and the /etc files which that mode reads (#877), so it has none of agentbox's
// state, credentials or sockets, the host's apt dirs or the apps' data; it sees no process but its own, and opens no unix
// socket by any system call. Plan mode has no network, lists and debs deny every private range of Appendix B but resolved's
// stub. Words outside apt's grammar never reach a unit.
func TestUnitArgv(t *testing.T) {
	u := Unit{Mode: ModePlan, ID: "plan-1", Work: "/var/lib/agentbox/os/fetch/plan-1", Etc: "/var/lib/agentbox/os/lists/x/etc",
		Lists: "/var/lib/agentbox/os/lists/x/lists", Exe: "/var/lib/agentbox/releases/0.3.0~rc1/bin/agentbox", Arch: "arm64", Words: []string{"hello", "hello2=1:1.0-1", "gone-"}}
	a, err := u.Argv()
	if err != nil {
		t.Fatal(err)
	}
	s := strings.Join(a, "\n")
	for _, w := range []string{"--unit=osbuild-fetch@plan-1.service", "--wait", "PrivateNetwork=yes", "Environment=APT_CONFIG=/etc/apt/apt.conf LC_ALL=C DEBIAN_FRONTEND=noninteractive",
		"BindPaths=" + u.Work + ":/tmp/w", "BindReadOnlyPaths=" + u.Exe + ":/tmp/agentbox",
		"BindReadOnlyPaths=" + u.Etc + ":/etc/apt", "BindReadOnlyPaths=" + u.Lists + ":/tmp/w/state/lists", "RuntimeMaxSec=25",
		"\n/usr/bin/env\n/tmp/agentbox\nosbuild\nfetch\nplan\n--arch\narm64\n--\nhello\nhello2=1:1.0-1\ngone-"} {
		if !strings.Contains(s, w) {
			t.Errorf("plan unit lacks %q:\n%s", w, s)
		}
	}
	if strings.Contains(s, "IPAddress") || strings.Contains(s, "--pipe") {
		t.Errorf("plan unit: %s", s)
	}
	for _, m := range []string{ModePlan, ModeUpgrade, ModeFull, ModeLists, ModeDebs} {
		props := Props(m)
		for _, w := range []string{
			// the host's root dirs hold the password hashes, agentbox's and tailscaled's state, the brokers' decrypted
			// credentials, the sockets that take uid 0, and more: none is there but what is bound in (below). An owner's
			// programs are in /usr/local, and an admin types a password at a terminal in /dev/pts
			"TemporaryFileSystem=/:ro /run:ro", "InaccessiblePaths=-/sys -/usr/local -/dev/hugepages -/dev/mqueue -/dev/pts -/dev/shm",
			// a /tmp that goes with the unit: with yes, systemd deletes the host's dirs for it, with one open for each level (#979)
			"PrivateTmp=disconnected",
			// root there has CAP_SETUID, so the /proc/<pid>/root of any process of the host would give it every host file
			"PrivatePIDs=yes",
			// RestrictAddressFamilies sees no io_uring socket (@aio) and no call of the 32-bit x86 ABI; root's keyring may
			// hold the disk's passphrase
			"SystemCallFilter=@system-service", "SystemCallFilter=~@aio @keyring", "SystemCallArchitectures=native",
			// Run could not install its own filter without it, and the call would kill the unit (#903)
			"SystemCallFilter=seccomp"} {
			if !slices.Contains(props, w) {
				t.Errorf("%s unit lacks %s: %q", m, w, props)
			}
		}
		// systemd keeps the stricter of two mounts on one path, so ProtectSystem=strict would leave the host's root there
		if slices.ContainsFunc(props, func(p string) bool { return strings.HasPrefix(p, "ProtectSystem=") }) {
			t.Errorf("%s unit sets ProtectSystem=, so it may lose its empty root: %q", m, props)
		}
		if i, j := slices.Index(props, "SystemCallFilter=@system-service"), slices.Index(props, "SystemCallFilter=~@aio @keyring"); i > j {
			t.Errorf("%s unit: a deny-list before the allow-list allows every other call", m)
		}
		// no unix socket at all, as in osbuild-pull@ and the model fetch: a socket that takes uid 0 may be anywhere
		// the offline modes: an empty allow-list, which systemd-run sends as one that denies every family; "none" would
		// go to PID 1 as a family name, and it refuses the unit
		want := []string{"RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK"}
		if off := m == ModePlan || m == ModeUpgrade || m == ModeFull; off {
			want = []string{"RestrictAddressFamilies="}
			if !slices.Contains(props, "PrivateNetwork=yes") {
				t.Errorf("%s unit has a network: %q", m, props)
			}
		}
		fam := slices.DeleteFunc(slices.Clone(props), func(p string) bool { return !strings.HasPrefix(p, "RestrictAddressFamilies=") })
		if !slices.Equal(fam, want) {
			t.Errorf("%s unit's address families: %q, want %q", m, fam, want)
		}
		// all it has of the host, whole: a file more is a file root there could send away
		const offline = "-/etc/passwd -/etc/group -/etc/nsswitch.conf -/etc/ld.so.cache -/etc/machine-id"
		etc := map[string]string{
			ModeLists: "-/etc/passwd -/etc/group -/etc/nsswitch.conf -/etc/ld.so.cache -/etc/hosts -/etc/host.conf -/etc/resolv.conf " +
				"-/etc/gai.conf -/etc/services -/etc/ssl/openssl.cnf -/etc/ssl/certs/ca-certificates.crt",
			ModePlan: offline, ModeUpgrade: offline, ModeFull: offline,
			ModeDebs: "-/etc/passwd -/etc/group -/etc/nsswitch.conf -/etc/ld.so.cache -/etc/machine-id -/etc/hosts -/etc/host.conf " +
				"-/etc/resolv.conf -/etc/gai.conf -/etc/services -/etc/ssl/openssl.cnf -/etc/ssl/certs/ca-certificates.crt",
		}
		binds := slices.DeleteFunc(slices.Clone(props), func(p string) bool { return !strings.HasPrefix(p, "Bind") })
		if want := []string{"BindReadOnlyPaths=/usr /bin /lib -/lib64 /sbin " + etc[m]}; !slices.Equal(binds, want) {
			t.Errorf("%s unit's binds: %q, want %q", m, binds, want)
		}
	}
	for _, m := range []string{ModeLists, ModeDebs} {
		p := strings.Join(Props(m), "\n")
		deny := "IPAddressDeny=" + strings.Join(append(append([]string{}, fw.Private4...), fw.Private6...), " ")
		if !strings.Contains(p, deny+"\n") || !strings.Contains(p, "IPAddressAllow=127.0.0.53\n") || strings.Contains(p, "PrivateNetwork") {
			t.Errorf("%s props:\n%s", m, p)
		}
	}
	for _, bad := range [][]string{{"-o", "APT::x"}, {"a b"}, {"hello/resolute"}, {"$(x)"}} {
		v := u
		v.Words = bad
		if _, err := v.Argv(); err == nil {
			t.Errorf("words %q passed", bad)
		}
	}
	// the unit writes only its work dir: root in it must not reach the apt config, lists or binary a later unit, rootd
	// or the build reads, and plan and debs read the checked lists, never the work dir's own
	for name, f := range map[string]func(*Unit){
		"the apt config in the work dir": func(v *Unit) { v.Etc = v.Work + "/etc" },
		"the lists in the work dir":      func(v *Unit) { v.Lists = v.Work + "/state/lists" },
		"the binary in the work dir":     func(v *Unit) { v.Exe = v.Work + "/agentbox" },
		"the work dir the apt config":    func(v *Unit) { v.Work = v.Etc },
		"the work dir in the lists":      func(v *Unit) { v.Work = v.Lists + "/w" },
		"a plan with no checked lists":   func(v *Unit) { v.Lists = "" },
		"an upgrade with no lists":       func(v *Unit) { v.Mode, v.Words, v.Lists = ModeUpgrade, nil, "" },
		"an upgrade with words":          func(v *Unit) { v.Mode = ModeUpgrade },
		"a full upgrade with words":      func(v *Unit) { v.Mode = ModeFull },
		"a plan with no words":           func(v *Unit) { v.Words = nil },
		"a lists unit with lists bound":  func(v *Unit) { v.Mode, v.Words = ModeLists, nil },
	} {
		v := u
		f(&v)
		if _, err := v.Argv(); err == nil {
			t.Errorf("%s passed", name)
		}
	}
	if v := u; true {
		v.Etc = u.Work + "-etc" // a sibling whose name starts with the work dir's
		if _, err := v.Argv(); err != nil {
			t.Error(err)
		}
	}
	for _, m := range []string{ModeUpgrade, ModeFull} {
		v := u
		v.Mode, v.Words = m, nil
		if a, err := v.Argv(); err != nil || !strings.HasSuffix(strings.Join(a, " "), " /tmp/agentbox osbuild fetch "+m+" --arch arm64 --") {
			t.Errorf("%s unit: %q, %v", m, a, err)
		}
	}
	u.Words, u.Mode, u.Lists = nil, ModeLists, ""
	if _, err := u.Argv(); err != nil {
		t.Error(err)
	}
	u.Work = "/tmp/a b"
	if _, err := u.Argv(); err == nil {
		t.Error("a path with a space passed")
	}
}

func TestAptArgv(t *testing.T) {
	plan := AptArgv(ModePlan, "arm64", []string{"hello"}, true)
	if len(plan) != 2 || !slices.Contains(plan[0], "-s") || !slices.Contains(plan[1], "--print-uris") || !slices.Contains(plan[0], "--reinstall") ||
		!slices.Contains(plan[0], "Dir::State::status=/tmp/w/state/status") || !slices.Contains(plan[0], "APT::Architectures=arm64") ||
		plan[0][len(plan[0])-2] != "--" {
		t.Errorf("plan: %q", plan)
	}
	if l := AptArgv(ModeLists, "arm64", nil, false); len(l) != 1 || l[0][len(l[0])-1] != "update" {
		t.Errorf("lists: %q", l)
	}
	// neither of an os.update's requests names a package, and only full may remove one (#744)
	for m, want := range map[string]string{ModeUpgrade: "-s --with-new-pkgs upgrade", ModeFull: "-s dist-upgrade"} {
		if a := AptArgv(m, "arm64", nil, false); len(a) != 1 || !strings.HasSuffix(strings.Join(a[0], " "), " "+want) ||
			!slices.Contains(a[0], "Dir::State::status=/tmp/w/state/status") {
			t.Errorf("%s: %q, want %s", m, a, want)
		}
	}
	if d := AptArgv(ModeDebs, "amd64", []string{"hello"}, false); len(d) != 1 || !slices.Contains(d[0], "--download-only") || slices.Contains(d[0], "--reinstall") {
		t.Errorf("debs: %q", d)
	}
}

// TestCheckDebs: the downloaded .debs must be the closure's, each at its size and hash; anything else fails, and
// nothing behind a symlink in a unit's work dir is removed or read.
func TestCheckDebs(t *testing.T) {
	d := t.TempDir()
	os.WriteFile(filepath.Join(d, "a_1_arm64.deb"), []byte("aaaa"), 0o644)
	os.Mkdir(filepath.Join(d, "partial"), 0o700)
	debs := []Deb{{"a_1_arm64.deb", 4, "sha512", sum512("aaaa")}}
	if err := CheckDebs(d, debs); err != nil {
		t.Fatal(err)
	}
	// the build's apt reads the dir read-only, and wants its partial dir there, empty
	if st, err := os.Stat(filepath.Join(d, "partial")); err != nil || !st.IsDir() {
		t.Errorf("no partial dir: %v", err)
	}
	os.WriteFile(filepath.Join(d, "partial", "a_1_arm64.deb"), []byte("aa"), 0o644)
	if err := CheckDebs(d, debs); err == nil {
		t.Error("a partial download passed")
	}
	os.Remove(filepath.Join(d, "partial", "a_1_arm64.deb"))
	os.WriteFile(filepath.Join(d, "b.deb"), nil, 0o644)
	if err := CheckDebs(d, debs); err == nil {
		t.Error("an extra file passed")
	}
	os.Remove(filepath.Join(d, "b.deb"))
	if err := CheckDebs(d, []Deb{{"a_1_arm64.deb", 4, "sha256", sumOf("bbbb")}}); err == nil {
		t.Error("a wrong hash passed")
	}
	// a symlink root in the unit made in place of debs/: refused before anything behind it goes, such as the os lock
	host := t.TempDir()
	os.WriteFile(filepath.Join(host, "lock"), nil, 0o600)
	l := filepath.Join(t.TempDir(), "debs")
	os.Symlink(host, l)
	if err := CheckDebs(l, nil); err == nil {
		t.Error("a symlinked debs dir passed")
	}
	if _, err := os.Stat(filepath.Join(host, "lock")); err != nil {
		t.Errorf("CheckDebs removed the lock behind a symlink: %v", err)
	}
	// and ReadOut reads only a file the unit wrote, never a symlink's target
	os.WriteFile(filepath.Join(host, SimFile), []byte("Inst a"), 0o644)
	os.Symlink(filepath.Join(host, SimFile), filepath.Join(d, SimFile))
	if b, err := ReadOut(d, SimFile, MaxOut); err == nil {
		t.Errorf("ReadOut read %q through a symlink", b)
	}
	if b, err := ReadOut(host, SimFile, MaxOut); err != nil || string(b) != "Inst a" {
		t.Errorf("ReadOut = %q, %v", b, err)
	}
}

// TestEtc: a plan's apt config is the release's apt/ and, for test origins, their source, pin and keyring.
func TestEtc(t *testing.T) {
	keys := t.TempDir()
	key := filepath.Join(keys, "k.gpg")
	b, _ := os.ReadFile("testdata/test-key.gpg")
	os.WriteFile(key, b, 0o644)
	d := filepath.Join(t.TempDir(), "etc")
	tests := []TestOrigin{{URI: "http://ports.ubuntu.com/ubuntu-ports", Suite: "resolute-proposed", KeyFile: key, Packages: []string{"dracut", "dracut-core"}}}
	old := syscall.Umask(0o077) // rootd's (its unit's UMask=)
	err := Etc(aptDir, d, tests)
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	// _apt reads the keyrings and every file under 0077: dirs 0755, files 0644
	filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
		if st, err := os.Stat(p); err != nil || st.Mode().Perm() != map[bool]fs.FileMode{true: 0o755, false: 0o644}[e.IsDir()] {
			t.Errorf("%s: %v %v", p, st.Mode(), err)
		}
		return nil
	})
	for f, want := range map[string]string{"apt.conf": "APT::Sandbox::User", "trusted.gpg.d/ubuntu-archive.gpg": "", "trusted.gpg.d/test-0.gpg": "",
		"sources.list.d/agentbox-test.list": "deb [signed-by=F8A4872713B3DD7937A94B0AE600C26207A13884] http://ports.ubuntu.com/ubuntu-ports resolute-proposed main\n",
		"preferences.d/agentbox-test":       "Package: *\nPin: release a=resolute-proposed\nPin-Priority: -1\n\nPackage: dracut dracut-core\nPin: release a=resolute-proposed\nPin-Priority: 500\n"} {
		got, err := os.ReadFile(filepath.Join(d, f))
		if err != nil || !strings.Contains(string(got), want) {
			t.Errorf("%s: %q, %v", f, got, err)
		}
	}
	srcs, err := Sources(d, "arm64", tests)
	if err != nil || len(srcs) != 5 || srcs[4].Suite != "test/resolute-proposed" || !srcs[4].Test || srcs[4].Key != "F8A4872713B3DD7937A94B0AE600C26207A13884" {
		t.Errorf("Sources = %+v, %v", srcs, err)
	}
}

// TestMkdirs: root, each dir and the dirs between are 0755 under any umask; a dir out of root fails.
func TestMkdirs(t *testing.T) {
	w := filepath.Join(t.TempDir(), "w")
	old := syscall.Umask(0o077)
	err := Mkdirs(w, "state/lists", "debs")
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", "state", "state/lists", "debs"} {
		if st, err := os.Stat(filepath.Join(w, p)); err != nil || st.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v", p, st.Mode(), err)
		}
	}
	if err := Mkdirs(w, "../x"); err == nil {
		t.Error("a dir out of root passed")
	}
}

func TestReadTestOrigins(t *testing.T) {
	d := t.TempDir()
	for js, ok := range map[string]bool{
		`[{"uri":"http://ports.ubuntu.com/ubuntu-ports","suite":"resolute-proposed","keyFile":"/k.gpg","packages":["dracut"]}]`: true,
		`[{"uri":"file:/srv/repo","suite":"x","keyFile":"/k.gpg","packages":["a1"]}]`:                                           false,
		`[{"uri":"http://m/x","suite":"x","keyFile":"k.gpg","packages":["a1"]}]`:                                                false,
		`[{"uri":"http://m/x","suite":"x","keyFile":"/k.gpg","packages":[]}]`:                                                   false,
		`[{"uri":"http://m/x","suite":"x","keyFile":"/k.gpg","packages":["a1"],"trusted":true}]`:                                false,
		`[{"uri":"http://m/../x","suite":"x","keyFile":"/k.gpg","packages":["a1"]}]`:                                            false,
		`[]`: false,
	} {
		p := filepath.Join(d, "o.json")
		os.WriteFile(p, []byte(js), 0o644)
		if _, err := ReadTestOrigins(p); (err == nil) != ok {
			t.Errorf("ReadTestOrigins(%s): %v", js, err)
		}
	}
}

// TestReadTestIndex: AGENTBOX_TEST_KERNEL_INDEX's file is one repository and its key, whose resolute-security suite may give
// the kernel step linux-image-generic (#116).
func TestReadTestIndex(t *testing.T) {
	p := filepath.Join(t.TempDir(), "i.json")
	for js, ok := range map[string]bool{
		`{"uri":"http://192.0.2.1:8000/ubuntu","keyFile":"/k.gpg"}`:                     true,
		`{"uri":"file:/srv/repo","keyFile":"/k.gpg"}`:                                   false,
		`{"uri":"http://m/../x","keyFile":"/k.gpg"}`:                                    false,
		`{"uri":"http://m/x","keyFile":"k.gpg"}`:                                        false,
		`{"uri":"http://m/x","keyFile":"/a/../k.gpg"}`:                                  false,
		`{"uri":"http://m/x"}`:                                                          false,
		`{"uri":"http://m/x","keyFile":"/k.gpg","suite":"resolute"}`:                    false,
		`[{"uri":"http://m/x","keyFile":"/k.gpg"}]`:                                     false,
		`{"uri":"http://m/x","keyFile":"/k.gpg","packages":["linux-image-7.0.0-99-x"]}`: false,
	} {
		os.WriteFile(p, []byte(js), 0o644)
		x, err := ReadTestIndex(p)
		if (err == nil) != ok || ok && (x.Suite != "resolute-security" || !slices.Equal(x.Packages, []string{"linux-image-generic"})) {
			t.Errorf("ReadTestIndex(%s): %+v, %v", js, x, err)
		}
	}
	if _, err := ReadTestIndex(p + ".none"); err == nil {
		t.Error("a missing file passed")
	}
}

// TestKeep: once verified, a lists dir holds only what its snapshot checked, and an empty partial dir. The build binds
// the dir read-only, and an upgrade of apt, whose package has that dir, fails there without it.
func TestKeep(t *testing.T) {
	_, s := index(t)
	d := t.TempDir()
	for _, f := range []string{"lock", "x_Translation-en", s.Origins[0].Packages[0]} {
		os.WriteFile(filepath.Join(d, f), nil, 0o644)
	}
	os.Mkdir(filepath.Join(d, "partial"), 0o700)
	os.WriteFile(filepath.Join(d, "partial", "x_InRelease"), nil, 0o644)
	if err := Keep(d, s); err != nil {
		t.Fatal(err)
	}
	es, _ := os.ReadDir(d)
	if len(es) != 2 || es[0].Name() != "partial" || !es[0].IsDir() || es[1].Name() != s.Origins[0].Packages[0] {
		t.Errorf("left %v", es)
	}
	if in, err := os.ReadDir(filepath.Join(d, "partial")); err != nil || len(in) != 0 {
		t.Errorf("partial holds %v (%v)", in, err)
	}
	// Dirs: what rootd keeps of a lists unit is a dir all the way down, never a symlink root in the unit made
	w := t.TempDir()
	os.MkdirAll(filepath.Join(w, "state", "lists"), 0o755)
	if err := Dirs(w, "state/lists"); err != nil {
		t.Error(err)
	}
	evil := t.TempDir()
	os.Symlink(filepath.Join(w, "state"), filepath.Join(evil, "state"))
	if err := Dirs(evil, "state/lists"); err == nil {
		t.Error("Dirs passed a symlinked state/")
	}
	if err := Dirs(w, "state/none"); err == nil {
		t.Error("Dirs passed a missing dir")
	}
}

// checkOrigin is FuzzOrigin's body: the InRelease and Packages readers that give each closure entry its origin never
// panic, and what they accept holds only the grammars a snapshot's index and entries take.
func checkOrigin(t *testing.T, b []byte) {
	if r, err := ParseRelease(b); err == nil {
		if r.Date.IsZero() {
			t.Fatal("a Release with no Date")
		}
		for p, f := range r.Files {
			if !reSumLine.MatchString(fmt.Sprintf(" %s %d %s", f.SHA256+f.SHA512, f.Size, p)) || len(f.SHA256)%64 != 0 || len(f.SHA512)%128 != 0 ||
				strings.HasPrefix(p, "/") || slices.Contains(strings.Split(p, "/"), "..") {
				t.Fatalf("a file %q %+v outside the grammar", p, f)
			}
		}
	}
	if st, err := ParseStanza(string(b)); err == nil && (st.Size < 0 || st.InstalledSize < 0) {
		t.Fatalf("a negative size %+v", st)
	}
	if fp, err := Fingerprints(b); err == nil {
		for _, f := range fp {
			if len(f) != 40 && len(f) != 64 || strings.Trim(f, "0123456789ABCDEF") != "" {
				t.Fatalf("a fingerprint %q", f)
			}
		}
	}
}

// originSeeds are FuzzOrigin's seeds, beside a signed InRelease, its key and a Packages file.
var originSeeds = []string{
	"Origin: Ubuntu\nSuite: resolute\nDate: Thu, 23 Apr 2026 17:07:15 UTC\nSHA256:\n " + strings.Repeat("a", 64) + " 1 main/binary-arm64/Packages\n",
	"Date: Sat, 19 Dec 2026  3:57:29 +0000\nSHA256:\n " + strings.Repeat("0", 64) + " 0 a\n\nSuite: after\n",
	"Date: Sat, 19 Dec 2026  3:57:29 +0000\nSHA512:\n " + strings.Repeat("0", 128) + " 0 a\n",
	"Package: hello\nVersion: 2.10-6\nArchitecture: arm64\nSize: 6\nInstalled-Size: 12\nSHA512: 00\n",
	"Package: x\nSize: -1\n", "Package: x\n continued\nSize: 1\n", " lead\n", "Date: \x00\n", "SHA256:\n " + strings.Repeat("f", 64) + " 99999999999999999 x\n",
	"\x99\x00\x01\x04", "\xc6\x01\x04", "\x98\x05\x06abcde",
	// what the kernel floor reads (#116): resolute-security's Date, and a kernel metapackage's Source and Depends
	"Origin: Ubuntu\nSuite: resolute-security\nVersion: 26.04\nCodename: resolute\nDate: Fri, 25 Dec 2026  5:27:56 UTC\nSHA256:\n " + strings.Repeat("b", 64) +
		"          1154039 main/binary-arm64/Packages.gz\n",
	"Package: linux-image-generic\nSource: linux-meta\nArchitecture: arm64\nVersion: 7.0.0-48.48\nProvides: wireguard-modules (= 1.0.0)\n" +
		"Depends: linux-image-7.0.0-48-generic, linux-modules-7.0.0-48-generic, linux-main-modules-zfs-7.0.0-48-generic, linux-firmware\nSize: 2482\n",
	"Package: linux-image-generic\nSource: linux-meta (7.0.0-48.48)\nDepends: linux-image-7.0.0-48-generic |\n linux-image-unsigned-7.0.0-48-generic\nSize: 1\n",
}

func FuzzOrigin(f *testing.F) {
	for _, s := range append(originSeeds, basePkgs["ubuntu/resolute"]) {
		f.Add([]byte(s))
	}
	for _, p := range []string{"testdata/InRelease.signed", "testdata/test-key.gpg"} {
		b, err := os.ReadFile(p)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(checkOrigin)
}
