package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/canary"
	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/recovery"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/gens"
	"agentbox/internal/secrets"
)

func TestFlagParsing(t *testing.T) {
	if err := run([]string{"seed", "-h"}); !errors.Is(err, flag.ErrHelp) {
		t.Errorf("seed -h: %v", err)
	}
	if err := run([]string{"seed", "--nope"}); !errors.Is(err, errUsage) {
		t.Errorf("seed --nope: %v", err)
	}
	out := filepath.Join(t.TempDir(), "seed")
	err := run([]string{"seed", "--encryption", "none", "--out", out, "stray", "--boot", "bios"})
	if err == nil || !strings.Contains(err.Error(), `"stray"`) {
		t.Fatalf("stray positional accepted: %v", err)
	}
	if _, err := os.Stat(filepath.Join(out, "user-data")); err == nil {
		t.Fatal("user-data written despite the error")
	}
}

const testLUKSKey = "012345678901234567890123456789012345678901234567" // installer keyfile: 48 digits, no newline

// recoveryBin makes a recovery key pair in a new dir and a recovery.bin that holds testLUKSKey, as the installer does.
func recoveryBin(t *testing.T) (priv, bin string) {
	t.Helper()
	dir := t.TempDir()
	priv, pub, _, err := recovery.GenerateKey(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, _ := os.ReadFile(pub)
	pk, err := recovery.ParsePublic(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := recovery.Encrypt(pk, []byte(testLUKSKey))
	if err != nil {
		t.Fatal(err)
	}
	bin = filepath.Join(dir, "recovery.bin")
	if err := os.WriteFile(bin, ct, 0o600); err != nil {
		t.Fatal(err)
	}
	return priv, bin
}

// stdout runs f with os.Stdout on a pipe and returns what f wrote there.
func stdout(t *testing.T, f func() error) ([]byte, error) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	got := make(chan []byte)
	go func() { b, _ := io.ReadAll(r); got <- b }()
	old := os.Stdout
	os.Stdout = w
	err = f()
	os.Stdout = old
	w.Close()
	return <-got, err
}

func TestDecryptRefusesExistingOutput(t *testing.T) {
	priv, bin := recoveryBin(t)
	existing := filepath.Join(filepath.Dir(bin), "luks.key")
	os.WriteFile(existing, []byte("keep"), 0o600)
	if err := run([]string{"recovery", "decrypt", "--key", priv, "--in", bin, "--out", existing}); err == nil {
		t.Fatal("decrypt overwrote an existing file")
	}
	if b, _ := os.ReadFile(existing); string(b) != "keep" {
		t.Fatal("existing file changed")
	}
}

// TestDecryptToStdout: `--out -` puts the key on standard output and in no file. Into a pipe it writes the 48 digits
// alone, for `| cryptsetup open --key-file -`, which keeps every byte it reads, a newline included (#215).
func TestDecryptToStdout(t *testing.T) {
	priv, bin := recoveryBin(t)
	t.Chdir(t.TempDir())
	got, err := stdout(t, func() error { return run([]string{"recovery", "decrypt", "--key", priv, "--in", bin, "--out", "-"}) })
	if err != nil || string(got) != testLUKSKey {
		t.Fatalf("decrypt --out - into a pipe printed %q, %v; want the 48 digits alone", got, err)
	}
	if entries, _ := os.ReadDir("."); len(entries) != 0 {
		t.Fatalf("decrypt --out - wrote %v", entries)
	}
}

// TestWriteKey: on a terminal the key comes in groups of 8, for typing at the box's prompt; anywhere else, the digits
// alone. The key's bytes, and the grouped copy, are zeroed once written (#215).
func TestWriteKey(t *testing.T) {
	for tty, want := range map[bool]string{false: testLUKSKey, true: "01234567 89012345 67890123 45678901 23456789 01234567\n"} {
		pt := []byte(testLUKSKey)
		var w keptWrites
		if err := writeKey(&w, pt, tty); err != nil || w.String() != want {
			t.Errorf("tty=%v: wrote %q, %v; want %q", tty, w.String(), err, want)
		}
		for _, b := range append(w.kept, pt) {
			if strings.Trim(string(b), "\x00") != "" {
				t.Errorf("tty=%v: %q is still in memory after the write", tty, b)
			}
		}
	}
}

// keptWrites records each write and keeps the caller's slice, to check that it is zeroed after the write.
type keptWrites struct {
	strings.Builder
	kept [][]byte
}

func (w *keptWrites) Write(p []byte) (int, error) {
	w.kept = append(w.kept, p)
	return w.Builder.Write(p)
}

// TestRecoveryPubSHA256: keygen prints recovery.pub's SHA-256, the value `shasum -a 256` gives, and seed prints it
// again when it embeds the key, so an operator sees a recovery.pub that another user swapped in between (#215).
func TestRecoveryPubSHA256(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	got, err := stdout(t, func() error { return run([]string{"recovery", "keygen", "--no-passphrase", "--out", dir}) })
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := os.ReadFile(filepath.Join(dir, "recovery.pub"))
	line := fmt.Sprintf("recovery.pub SHA-256: %x ", sha256.Sum256(pub))
	if !strings.Contains(string(got), line) {
		t.Fatalf("keygen printed %q, want a line that starts %q", got, line)
	}
	args := seedArgs(t, filepath.Join(dir, "recovery.pub"), filepath.Join(t.TempDir(), "seed"))
	got, err = stdout(t, func() error { return run(args) })
	if err != nil || !strings.Contains(string(got), line) {
		t.Fatalf("seed printed %q, %v; want a line that starts %q", got, err, line)
	}
}

func edLine(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	str := func(b []byte) []byte {
		l := make([]byte, 4)
		binary.BigEndian.PutUint32(l, uint32(len(b)))
		return append(l, b...)
	}
	return "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append(str([]byte("ssh-ed25519")), str(pub)...)) + " k@laptop"
}

// seedArgs is a seed command line in the default mode, tpm2+tang. args[4] and args[6] are its two admin keys.
func seedArgs(t *testing.T, pub, out string) []string {
	return []string{"seed", "--disk-serial", "QEMU_NVMe_Ctrl_QM00001_1", "--ssh-key", edLine(t), "--ssh-key", edLine(t),
		"--password-hash", "$y$j9T$agentboxgatesalt0000$nVjZH1ZaNBH.vEdKjhLQLZVUy6bJDJKQOxEO8qRil23", "--minisign-pubkey", "RWQ" + strings.Repeat("A", 53),
		"--release-url", "https://releases.example.com/a.tgz", "--tang-url", "http://192.168.1.10:7500",
		"--tang-thp", "_OsIk0T-E2l6qjfdDiwVmidoZjA", "--recovery-pub", pub, "--out", out, "--release-sha256", strings.Repeat("0a", 32)}
}

// The default flags must render an installable seed: this is the case that would have caught the reserved `admin`.
func TestSeedDefaultsRender(t *testing.T) {
	_, pub, _, err := recovery.GenerateKey(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "seed")
	args := seedArgs(t, pub, out)
	if err := run(args); err != nil {
		t.Fatal(err)
	}
	ud, err := os.ReadFile(filepath.Join(out, "user-data"))
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{`username: "boxadmin"`, args[4], args[6], "# encryption=tpm2+tang boot=uefi"} {
		if !strings.Contains(string(ud), w) {
			t.Errorf("default seed lacks %q", w)
		}
	}
}

// TestSeedAsks: without --disk-serial and --boot the seed is one that asks on the PC's screen, and the command says so.
func TestSeedAsks(t *testing.T) {
	_, pub, _, err := recovery.GenerateKey(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		enc  string
		args []string // more flags
		head string   // of the seed; "" if the command fails
		says bool
	}{
		{"tpm2+tang", nil, "# encryption=tpm2+tang boot=auto\n", true},
		{"tpm2+tang", []string{"--disk-serial", "S1"}, "# encryption=tpm2+tang boot=uefi\n", false},
		{"tpm2+tang", []string{"--disk-serial", "S1", "--boot", "bios"}, "# encryption=tpm2+tang boot=bios\n", false},
		{"tpm2+tang", []string{"--boot", "uefi"}, "", false},
		{"auto", []string{"--tang-url", "", "--tang-thp", ""}, "# encryption=auto boot=auto\n", true},
		{"auto", []string{"--tang-url", "", "--tang-thp", "", "--disk-serial", "S1"}, "", false},
		{"tpm2+tang", []string{"--arch", "arm64"}, "", false}, // no image that they could go in
		{"tpm2+tang", []string{"--console", "ttyS0"}, "", false},
	} {
		dir := filepath.Join(t.TempDir(), "seed")
		args := slices.Concat([]string{"seed", "--encryption", tc.enc}, seedArgs(t, pub, dir)[3:], tc.args) // seedArgs without its --disk-serial
		var out []byte
		var err error
		warned := stderr(t, func() { out, err = stdout(t, func() error { return run(args) }) })
		ud, _ := os.ReadFile(filepath.Join(dir, "user-data"))
		if (err == nil) != (tc.head != "") || !strings.Contains(string(ud), tc.head) || strings.Contains(string(out), "the installer lists the PC's disks on its screen") != tc.says {
			t.Errorf("%s %q: %v, printed %q, wrote %.300q", tc.enc, tc.args, err, out, ud)
		}
		for _, w := range []string{"a PC without a TPM 2.0 gets a disk that is NOT encrypted", "tpm2 mode protects against disk removal only"} {
			if strings.Contains(warned, w) != (tc.enc == "auto" && err == nil) {
				t.Errorf("%s %q: warned %q", tc.enc, tc.args, warned)
			}
		}
	}
}

// TestSeedPasswordHashFile: --password-hash-file takes the hash from a file, as `agentbox password-hash > FILE` leaves it, and
// neither what the command prints nor its errors hold what the file holds.
func TestSeedPasswordHashFile(t *testing.T) {
	_, pub, _, err := recovery.GenerateKey(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	const hash = "$2b$12$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	for _, tc := range []struct{ name, file, more, fails string }{
		{"a hash", hash + "\n", "", ""},
		{"an empty file, as a failed password-hash leaves it", "", "", "admin password hash: need what"},
		{"a password", "correct horse\n", "", "admin password hash: need what"},
		{"both flags", hash + "\n", hash, "leave one out"},
	} {
		dir := t.TempDir()
		f, seed := filepath.Join(dir, "admin.hash"), filepath.Join(dir, "seed")
		if err := os.WriteFile(f, []byte(tc.file), 0o600); err != nil {
			t.Fatal(err)
		}
		args := seedArgs(t, pub, seed)
		args[7], args[8] = "--password-hash-file", f
		if tc.more != "" {
			args = append(args, "--password-hash", tc.more)
		}
		var out []byte
		warned := stderr(t, func() { out, err = stdout(t, func() error { return run(args) }) })
		said := string(out) + warned
		if err != nil {
			said += err.Error()
		}
		ud, _ := os.ReadFile(filepath.Join(seed, "user-data"))
		if (err == nil) != (tc.fails == "") || !strings.Contains(said, tc.fails) || strings.Contains(string(ud), hash) != (tc.fails == "") {
			t.Errorf("%s: %v, wrote %.300q", tc.name, err, ud)
		}
		if s := strings.TrimSpace(tc.file); s != "" && strings.Contains(said, s) {
			t.Errorf("%s: the command says what the file holds: %q", tc.name, said)
		}
	}
	args := seedArgs(t, pub, filepath.Join(t.TempDir(), "seed"))
	args[7], args[8] = "--password-hash-file", filepath.Join(t.TempDir(), "none")
	if err := run(args); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("no such file: %v", err)
	}
}

// TestSeedOwnRelease: the laptop CLI of a published release takes that release for a seed that names none, and says so. A
// seed that names only a part of a release is refused, so none mixes two.
func TestSeedOwnRelease(t *testing.T) {
	_, pub, _, err := recovery.GenerateKey(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { releaseURL, releaseSHA256, releaseKey = "", "", "" })
	inSeed := func(url, sum, key string) string {
		return "'AGENTBOX_RELEASE_URL=" + url + "' 'AGENTBOX_RELEASE_SHA256=" + sum + "' 'AGENTBOX_MINISIGN_PUBKEY=" + key + "'"
	}
	url, sum, key := "https://github.com/acme/box/releases/download/v1/agentbox-1.tgz", strings.Repeat("ab", 32), "RWQ"+strings.Repeat("B", 53)
	var other []string // seedArgs' release flags
	rest := []string{"seed"}
	for args := seedArgs(t, pub, "")[1:]; len(args) > 0; args = args[2:] {
		switch args[0] {
		case "--minisign-pubkey", "--release-url", "--release-sha256":
			other = append(other, args[:2]...)
		case "--out":
		default:
			rest = append(rest, args[:2]...)
		}
	}
	for _, tc := range []struct {
		name  string
		stamp bool
		flags []string
		want  string // in the seed; "": refused
	}{
		{"its own", true, nil, inSeed(url, sum, key)},
		{"another one", true, other, inSeed(other[3], other[5], other[1])},
		{"another key alone", true, other[:2], ""},
		{"an agentbox of no published release", false, nil, ""},
	} {
		releaseURL, releaseSHA256, releaseKey = "", "", ""
		if tc.stamp {
			releaseURL, releaseSHA256, releaseKey = url, sum, key
		}
		dir := filepath.Join(t.TempDir(), "seed")
		out, err := stdout(t, func() error { return run(slices.Concat(rest, []string{"--out", dir}, tc.flags)) })
		ud, _ := os.ReadFile(filepath.Join(dir, "user-data"))
		if (err == nil) != (tc.want != "") || (ud != nil) != (tc.want != "") || !strings.Contains(string(ud), tc.want) {
			t.Errorf("%s: %v, and the seed lacks %q: %.300q", tc.name, err, tc.want, ud)
		}
		if err != nil && !strings.Contains(err.Error(), "release url \"\"") {
			t.Errorf("%s: %v doesn't name the missing URL", tc.name, err)
		}
		if says := strings.Contains(string(out), "\nrelease: agentbox dev, as this laptop CLI, from "+url+"\n"); says != (tc.stamp && tc.flags == nil) {
			t.Errorf("%s: printed\n%s", tc.name, out)
		}
	}
}

// TestSeedUSB: --usb, --arch and --console reach the build of the stick's image. It fails here, since the file beside the
// image isn't the installer for that CPU, or for a console's name.
func TestSeedUSB(t *testing.T) {
	if _, err := exec.LookPath("xorriso"); err != nil {
		t.Skip("xorriso not installed")
	}
	_, pub, _, err := recovery.GenerateKey(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "live-server-amd64.iso is not Ubuntu's installer"},
		{[]string{"--arch", "arm64"}, "live-server-arm64.iso is not Ubuntu's installer"},
		{[]string{"--console", "ttyS0", "--console", "a b"}, `console "a b"`},
	} {
		dir := t.TempDir()
		for _, arch := range []string{"amd64", "arm64"} {
			if err := os.WriteFile(filepath.Join(dir, "ubuntu-26.04.1-live-server-"+arch+".iso"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		err := run(slices.Concat(seedArgs(t, pub, filepath.Join(dir, "seed")), []string{"--usb", filepath.Join(dir, "agentbox.iso")}, tc.args))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%q: %v, want %q in the error", tc.args, err, tc.want)
		}
	}
}

// TestSeedPrintsApprover: seed prints approver #1's name, key type and fingerprint, the first --ssh-key's as
// `ssh-keygen -l` prints it, so the operator can check the key the box will trust for approvals.
func TestSeedPrintsApprover(t *testing.T) {
	_, pub, _, err := recovery.GenerateKey(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	args := seedArgs(t, pub, filepath.Join(t.TempDir(), "seed"))
	got, err := stdout(t, func() error { return run(args) })
	if err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(strings.Fields(args[4])[1])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	fp := "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
	if want := "approver #1: boxadmin, ssh-ed25519 " + fp + " ("; !strings.Contains(string(got), "\n"+want) {
		t.Fatalf("seed printed\n%s\nwant a line that starts %q", got, want)
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("needs ssh-keygen to compare the fingerprint")
	}
	k := filepath.Join(t.TempDir(), "id.pub")
	os.WriteFile(k, []byte(args[4]+"\n"), 0o644)
	if out, err := exec.Command(keygen, "-lf", k).Output(); err != nil || len(strings.Fields(string(out))) < 2 || strings.Fields(string(out))[1] != fp {
		t.Errorf("ssh-keygen -lf %s: %q, %v; seed printed %s", k, out, err, fp)
	}
}

func TestRecoveryHelp(t *testing.T) {
	for _, a := range []string{"-h", "--help", "help"} {
		if err := run([]string{"recovery", a}); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("recovery %s: %v", a, err)
		}
	}
}

// #213: os health skips a run only while a unit that writes /bootpart holds the lock (gens.ErrLocked). Any other lock error
// fails agentbox-health.service, so a health check that can never run shows. It changes nothing itself (#740): it lets go
// of the lock before it tells rootd, whose unit takes it. Only a healthy booted trial is reported healthy, and the
// committed generation asks rootd to look at the boot state, unhealthy or not, also while a trial waits for its boot (os
// apply --no-reboot). A rootd that can't be told fails nothing. AGENTBOX_TEST_OS_HOLD's commit file holds a trial's report
// on a test box, and on no other (#29). The checks learn which trial runs, and only its deadline counts: a trial that runs
// without one alerts and reboots, whatever its health, and one whose deadline can't be looked at waits (#741).
func TestOSHealth(t *testing.T) {
	healthStandIn(t)
	saved, marks, sock, tok, db, psi := healthBox, alertDir, alertSock, alertToken, alertDB, memPressure
	defer func() {
		healthBox, alertDir, alertSock, alertToken, alertDB, memPressure = saved, marks, sock, tok, db, psi
	}()
	dir := t.TempDir()
	// ntfy is not there, so rootd.db's outbox takes each alert, and the condition's mark shows it went out
	alertSock, alertToken, alertDB = filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token"), filepath.Join(dir, "rootd.db")
	memPressure = filepath.Join(dir, "memory") // none: not the host's
	const k = "7.0.0-44-generic"
	trial := &gens.Pending{Gen: "gen-3", Kernel: k, Entry: gens.Entry("gen-3", k)}
	tb, hold := testBox, filepath.Join(dir, "hold")
	defer func() { testBox = tb }()
	testBox = filepath.Join(dir, "test-box")
	os.MkdirAll(hold, 0o755)
	os.WriteFile(filepath.Join(hold, "commit"), nil, 0o644)
	rofs := &fs.PathError{Op: "mkdir", Path: "/var/lib/agentbox/os", Err: syscall.EROFS}
	for i, tc := range []struct {
		name    string
		lock    error
		pending *gens.Pending
		booted  string
		bad     []string
		err     error  // errors.Is
		want    string // the steps taken
	}{
		{"a unit holds the lock", gens.ErrLocked, nil, "gen-2", nil, nil, ""},
		{"the lock's dir is on a read-only /var", rofs, nil, "gen-2", nil, syscall.EROFS, ""},
		{"the committed generation, healthy", nil, nil, "gen-2", nil, nil, "unlock os.settled gen-2"},
		{"the committed generation, unhealthy", nil, nil, "gen-2", []string{"x"}, nil, "unlock os.settled gen-2 alerted"},
		{"a trial waits for its boot, the committed generation unhealthy", nil, trial, "gen-2", []string{"x"}, nil, "unlock os.settled gen-2 alerted"},
		{"a trial waits for its boot, the committed generation healthy", nil, trial, "gen-2", nil, nil, "unlock os.settled gen-2"},
		{"rootd is down", nil, trial, "gen-2", nil, nil, "unlock os.settled gen-2"},
		{"a boot of neither the trial nor the committed generation", nil, trial, "gen-1", nil, nil, "unlock uncommitted"},
		{"the booted trial, unhealthy", nil, trial, "gen-3", []string{"x"}, nil, "unlock"},
		{"the booted trial, healthy", nil, trial, "gen-3", nil, nil, "unlock os.healthy gen-3"},
		{"held on a box that is no test box", nil, trial, "gen-3", nil, nil, "unlock os.healthy gen-3"},
		{"held on a test box", nil, trial, "gen-3", nil, nil, "unlock"},
		{"the hold's file is gone", nil, trial, "gen-3", nil, nil, "unlock os.healthy gen-3"},
		{"the booted trial, healthy, its deadline gone", nil, trial, "gen-3", nil, nil, "unlock reboot trial-deadline"},
		{"the booted trial, unhealthy, its deadline gone", nil, trial, "gen-3", []string{"x"}, nil, "unlock reboot trial-deadline"},
		{"the booted trial, its deadline gone, and no reboot", nil, trial, "gen-3", nil, syscall.EPERM, "unlock reboot trial-deadline"},
		{"the booted trial, healthy, its deadline not read", nil, trial, "gen-3", nil, nil, "unlock"},
		{"the booted trial, unhealthy, and the power went in its commit", nil, trial, "gen-3", []string{"x"}, nil, "unlock os.healthy gen-3"},
	} {
		switch tc.name {
		case "held on a box that is no test box":
			t.Setenv("AGENTBOX_TEST_OS_HOLD", hold)
		case "held on a test box":
			os.WriteFile(testBox, nil, 0o644)
		case "the hold's file is gone":
			os.Remove(filepath.Join(hold, "commit"))
		}
		alertDir = filepath.Join(dir, "alerts"+strconv.Itoa(i))
		var steps []string
		step := func(s string) { steps = append(steps, s) }
		healthBox.lock = func(wait bool) (func(), error) {
			if wait { // a build holds the lock for up to two hours, and fwcheck's next run comes after this one
				t.Errorf("%s: health waits for the lock", tc.name)
			}
			if tc.lock != nil {
				return nil, tc.lock
			}
			return func() { step("unlock") }, nil
		}
		healthBox.pending = func() (*gens.Pending, error) { return tc.pending, nil }
		healthBox.health = func(p *gens.Pending) []string {
			if (p == trial) != (tc.booted == "gen-3") || p != nil && p != trial {
				t.Errorf("%s: health checks the trial %+v", tc.name, p)
			}
			return tc.bad
		}
		healthBox.deadline = func(entry string) (bool, error) {
			if tc.booted != "gen-3" || entry != trial.Entry {
				t.Errorf("%s: asks for the deadline of %s", tc.name, entry)
			}
			if strings.HasSuffix(tc.name, "its deadline not read") {
				return false, errors.New("no answer from systemd")
			}
			return !strings.Contains(tc.name, "its deadline gone"), nil
		}
		healthBox.fallBack = func() error { step("reboot"); return tc.err }
		healthBox.booted = func() (string, string, error) { return tc.booted, k, nil }
		healthBox.committed = func() (string, error) {
			if strings.HasSuffix(tc.name, "in its commit") {
				return trial.Entry, nil
			}
			return gens.Entry("gen-2", k), nil
		}
		healthBox.tell = func(op, gen string) error {
			step(op + " " + gen)
			if tc.name == "rootd is down" {
				return errors.New("connection refused")
			}
			return nil
		}
		err := osHealth()
		for mark, what := range map[string]string{"unhealthy": "alerted", "uncommitted-boot": "uncommitted", "trial-deadline": "trial-deadline"} {
			if _, serr := os.Stat(filepath.Join(alertDir, mark)); serr == nil {
				step(what)
			}
		}
		if got := strings.Join(steps, " "); !errors.Is(err, tc.err) || got != tc.want {
			t.Errorf("%s: %v, steps %q; want %v, %q", tc.name, err, got, tc.err, tc.want)
		}
	}
}

// #218 R222: os health alerts once while PSI's full avg60 in /proc/pressure/memory, the share of the last minute in
// which every running task waited for memory, is 10% or more, also on a run that another os command's lock skips. It
// sends no more while the share stays at 5% or more, and ends the condition below 5%, so the next rise alerts again.
// The some line counts for nothing, and a file with no full line alerts nothing.
func TestOSHealthMemoryPressure(t *testing.T) {
	healthStandIn(t)
	saved, marks, sock, tok, db, psi := healthBox, alertDir, alertSock, alertToken, alertDB, memPressure
	defer func() {
		healthBox, alertDir, alertSock, alertToken, alertDB, memPressure = saved, marks, sock, tok, db, psi
	}()
	dir := t.TempDir()
	// ntfy is not there, so rootd.db's outbox takes each alert
	alertSock, alertToken, alertDB = filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token"), filepath.Join(dir, "rootd.db")
	alertDir, memPressure = filepath.Join(dir, "alerts"), filepath.Join(dir, "memory")
	healthBox.lock = func(bool) (func(), error) { return nil, gens.ErrLocked }
	for _, s := range []struct {
		full string // full avg60; "" for no full line
		want int    // memory alerts queued so far
	}{{"0.00", 0}, {"9.99", 0}, {"10.00", 1}, {"57.31", 1}, {"5.00", 1}, {"4.99", 1}, {"12.50", 2}, {"", 2}} {
		body := "some avg10=80.00 avg60=80.00 avg300=80.00 total=912\n"
		if s.full != "" {
			body += "full avg10=0.00 avg60=" + s.full + " avg300=0.00 total=307\n"
		}
		if err := os.WriteFile(memPressure, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := osHealth(); err != nil {
			t.Fatalf("full avg60 %q: %v", s.full, err)
		}
		d, err := rootd.OpenDB(alertDB)
		if err != nil {
			t.Fatal(err)
		}
		var n int
		err = d.QueryRow(`SELECT count(*) FROM alert_outbox WHERE title = 'agentbox: memory'`).Scan(&n)
		d.Close()
		if err != nil || n != s.want {
			t.Fatalf("full avg60 %q: %d memory alerts (%v), want %d", s.full, n, err, s.want)
		}
	}
}

// A gate request near MaxRequest full of '<' stays within rootd.sock's line: forwarded args are copied, not escaped.
func TestEncodeLineCopiesArgs(t *testing.T) {
	args := json.RawMessage(`{"path":"/srv/a/x","content":"` + strings.Repeat("<", gate.MaxRequest-100) + `"}`)
	b := encodeLine(map[string]any{"op": "task.op", "name": "file.write", "args": args, "task": "T1", "agent": "a"})
	if len(b) > len(args)+200 || !strings.Contains(string(b), string(args)) || b[len(b)-1] != '\n' {
		t.Fatalf("line of %d bytes for %d bytes of args", len(b), len(args))
	}
}

// #213: task new bounds the prompt as its request line carries it: '<' counts 1 byte and a newline 2. At gate.MaxPrompt
// the CLI goes on to rootd-admin.sock; one newline more is refused first, naming the limit.
func TestTaskNewPromptLimit(t *testing.T) {
	p := strings.Repeat("<<<<<<<<<\n", gate.MaxPrompt/11-1) // 11 bytes each as JSON
	p += strings.Repeat("<", gate.MaxPrompt-gate.PromptLen(p))
	stdin := os.Stdin
	defer func() { os.Stdin = stdin }()
	for _, tc := range []struct {
		prompt string
		over   bool
	}{{p, false}, {p + "\n", true}} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		go func() { w.WriteString(tc.prompt); w.Close() }()
		os.Stdin = r
		err = run([]string{"task", "new", "--agent", "a"})
		r.Close()
		if over := err != nil && strings.Contains(err.Error(), "over 64512 bytes as JSON"); over != tc.over || err == nil {
			t.Fatalf("a prompt of %d bytes as JSON: %v", gate.PromptLen(tc.prompt), err)
		}
	}
}

// #289, #224: secretscan --stdin first reads the box's key and the canary hashes rootd sends on stdin: a copy of a
// canary is counted, not a hit, a key of the same shape beside it still is, and each hit carries a MAC. Without the
// flag it reads nothing from stdin, and a hit has no MAC.
func TestSecretscanStdin(t *testing.T) {
	ws := t.TempDir()
	c, key := canary.Prefix+strings.Repeat("c", 93)+"AA", canary.Prefix+strings.Repeat("k", 93)+"AA" // a minted one can hold a token's shape (#881)
	os.WriteFile(filepath.Join(ws, "env.txt"), []byte("ANTHROPIC_API_KEY="+c+"\nKEY="+key+"\n"), 0o644)
	h := sha256.Sum256([]byte(c))
	line := strings.Repeat("07", secrets.KeyLen) + "\n" + hex.EncodeToString(h[:]) + "\n"
	stdin := os.Stdin
	defer func() { os.Stdin = stdin }()
	for _, tc := range []struct {
		flags          []string
		hits, canaries int
		left           string
	}{{[]string{"--stdin"}, 1, 1, ""}, {nil, 2, 0, line}} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		go func() { w.WriteString(line); w.Close() }()
		os.Stdin = r
		out, err := stdout(t, func() error { return run(append([]string{"secretscan", "--dir", ws}, tc.flags...)) })
		left, _ := io.ReadAll(r)
		r.Close()
		var rep secrets.Report
		if err != nil || json.Unmarshal(out, &rep) != nil || len(rep.Hits) != tc.hits || rep.Canaries != tc.canaries || string(left) != tc.left ||
			(len(rep.Hits[0].MAC) == 64) != (tc.flags != nil) {
			t.Fatalf("secretscan %v: %s, %v; stdin left %q", tc.flags, out, err, left)
		}
	}
	// a dir that no walk takes in is in the report, for rootd to name (#914); any other failure is the command's
	os.MkdirAll(filepath.Join(ws, strings.Repeat("d/", 256)), 0o755)
	var rep secrets.Report
	if out, err := stdout(t, func() error { return run([]string{"secretscan", "--dir", ws}) }); err != nil || json.Unmarshal(out, &rep) != nil || rep.Stopped == nil {
		t.Errorf("secretscan of a tree too deep: %s, %v", out, err)
	}
	if out, err := stdout(t, func() error { return run([]string{"secretscan", "--dir", filepath.Join(ws, "none")}) }); err == nil {
		t.Errorf("secretscan of no dir: %s", out)
	}
}

// fakeAdmin serves rootd-admin.sock for one test, one request a connection, and answers each with reply; got returns
// the request lines so far.
func fakeAdmin(t *testing.T, reply string) (got func() []string) {
	t.Helper()
	return fakeAdminBytes(t, []byte(reply+"\n"))
}

// fakeAdminBytes is fakeAdmin with the reply's bytes as they are, a stream's (#133).
func fakeAdminBytes(t *testing.T, reply []byte) (got func() []string) {
	t.Helper()
	return fakeAdminFunc(t, func(string) string { return string(reply) })
}

// fakeAdminFunc is fakeAdminBytes with the answer to each request line from reply.
func fakeAdminFunc(t *testing.T, reply func(line string) string) (got func() []string) {
	t.Helper()
	return fakeAdminTalk(t, func(line string, _ func() string, w io.Writer) { io.WriteString(w, reply(line)) })
}

// fakeAdminTalk is fakeAdminFunc for a call whose client writes more lines after its request, which next reads: "" is the end
// of the connection (#165).
func fakeAdminTalk(t *testing.T, talk func(line string, next func() string, w io.Writer)) (got func() []string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "admin") // sun_path is 104 bytes on macOS: t.TempDir is too long
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	saved := AdminSocket
	t.Cleanup(func() { AdminSocket = saved })
	AdminSocket = filepath.Join(dir, "admin.sock")
	l, err := net.Listen("unix", AdminSocket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	var mu sync.Mutex
	var lines []string
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			r := bufio.NewReader(c)
			next := func() string {
				line, _ := r.ReadString('\n')
				line = strings.TrimSpace(line)
				if line != "" {
					mu.Lock()
					lines = append(lines, line)
					mu.Unlock()
				}
				return line
			}
			go func() {
				defer c.Close()
				talk(next(), next, c)
			}()
		}
	}()
	return func() []string { mu.Lock(); defer mu.Unlock(); return slices.Clone(lines) }
}

// #967: each command that milestone 8 adds has its line in the usage text, and sends its call to rootd-admin.sock, which
// answers no agent.
func TestMilestone8Commands(t *testing.T) {
	if unit, err := os.ReadFile("../../systemd/agentbox-rootd-admin.socket"); err != nil || !strings.Contains(string(unit), "\nListenStream="+AdminSocket+"\n") {
		t.Errorf("the commands ask %s, which isn't where rootd-admin.sock listens: %v", AdminSocket, err)
	}
	got := fakeAdmin(t, `{"ok":false,"error":"the test"}`)
	text := filepath.Join(t.TempDir(), "text")
	if err := os.WriteFile(text, []byte("Answer in German."), 0o600); err != nil {
		t.Fatal(err)
	}
	fact, task := ids.New(ids.Fact), ids.New(ids.Task)
	for i, c := range []struct {
		usage string
		args  []string
		call  string
	}{
		{`agentbox taint review AGENT\|SUBJECT `, []string{"taint", "review", "workspace:claude#1"}, `{"op":"taint.review","subject":"workspace:claude#1"}`},
		{`agentbox memory review \[--agent A\] \[--all\] `, []string{"memory", "review"}, `{"agent":"","all":false,"op":"memory.list"}`},
		{`agentbox memory review --bound \[--agent A\] \[--text\] `, []string{"memory", "review", "--bound"}, `{"op":"memory.bound"}`},
		{`agentbox memory .*\| purge --id FACT `, []string{"memory", "purge", "--id", fact}, `{"factId":"` + fact + `","op":"memory.purge"}`},
		{`agentbox procedural set --file F `, []string{"procedural", "set", "--file", text}, `{"body":"Answer in German.","op":"procedural.set"}`},
		{`agentbox task result --task T `, []string{"task", "result", "--task", task}, `{"id":"` + task + `","op":"task.result"}`},
		{`agentbox task watch --task T `, []string{"task", "watch", "--task", task}, `{"from":0,"id":"` + task + `","op":"task.output"}`},
	} {
		if n := len(regexp.MustCompile(`(?m)^  `+c.usage).FindAllString(usage, -1)); n != 1 {
			t.Errorf("%q: %d usage lines have %s", c.args, n, c.usage)
		}
		if _, err := stdout(t, func() error { return run(c.args) }); err == nil {
			t.Errorf("%q: no error for a refusal", c.args)
		}
		if g := got(); len(g) != i+1 || g[i] != c.call {
			t.Fatalf("%q: rootd-admin.sock got %q, want %s last", c.args, g, c.call)
		}
	}
}

// #213: goprivate set needs --patterns. Without it the CLI sent "", which rootd takes as a clear, so the agent's
// GOPRIVATE patterns were gone with no word. An empty --patterns still clears them.
func TestGoPrivateNeedsPatterns(t *testing.T) {
	got := fakeAdmin(t, `{"changed":true,"ok":true}`)
	_, err := stdout(t, func() error { return run([]string{"goprivate", "set", "--agent", "foo"}) })
	if err == nil || err.Error() != "goprivate set: --patterns is required (--patterns '' clears them)" {
		t.Errorf("no --patterns: %v", err)
	}
	for _, p := range []string{"", "corp.example/*"} {
		if _, err := stdout(t, func() error { return run([]string{"goprivate", "set", "--agent", "foo", "--patterns", p}) }); err != nil {
			t.Errorf("--patterns %q: %v", p, err)
		}
	}
	want := []string{`{"agent":"foo","op":"go.private.set","patterns":""}`, `{"agent":"foo","op":"go.private.set","patterns":"corp.example/*"}`}
	if !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
}

// #349: budget set --task ID --asks N sends budget.set{task, asks}, and needs both and no --file; task new sends asks
// only when --asks names it, so rootd takes budgets.toml's ask.per_task otherwise.
func TestBudgetSetTaskCLI(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true}`)
	for _, bad := range [][]string{{"--task", "task_x"}, {"--asks", "4"}, {"--task", "task_x", "--asks", "4", "--file", "b.toml"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"budget", "set"}, bad...)) }); err == nil {
			t.Errorf("budget set %q: no error", bad)
		}
	}
	if _, err := stdout(t, func() error { return run([]string{"budget", "set", "--task", "task_x", "--asks", "4"}) }); err != nil {
		t.Fatal(err)
	}
	stdin := os.Stdin
	defer func() { os.Stdin = stdin }()
	for _, asks := range [][]string{nil, {"--asks", "0"}} {
		r, w, _ := os.Pipe()
		w.WriteString("a prompt")
		w.Close()
		os.Stdin = r
		if _, err := stdout(t, func() error { return run(append([]string{"task", "new", "--agent", "a"}, asks...)) }); err != nil {
			t.Fatal(err)
		}
		r.Close()
	}
	l := got()
	if len(l) != 3 || l[0] != `{"asks":4,"op":"budget.set","task":"task_x"}` || strings.Contains(l[1], `"asks"`) || !strings.Contains(l[2], `"asks":0`) {
		t.Errorf("rootd got %q", l)
	}
}

// #210: attach status --changes asks rootd for every control path the agent's next attach would name, with the digest
// that attach takes; a refusal names at most 50. It needs --agent.
func TestAttachStatusChanges(t *testing.T) {
	got := fakeAdmin(t, `{"ok":true}`)
	if _, err := stdout(t, func() error { return run([]string{"attach", "status", "--changes"}) }); err == nil ||
		err.Error() != "attach status --changes: --agent is required" {
		t.Errorf("--changes with no --agent: %v", err)
	}
	for _, args := range [][]string{{"attach", "status"}, {"attach", "status", "--agent", "foo", "--changes"}} {
		if _, err := stdout(t, func() error { return run(args) }); err != nil {
			t.Errorf("%q: %v", args, err)
		}
	}
	if want := []string{`{"op":"attach.status"}`, `{"name":"foo","op":"attach.changes"}`}; !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
}

// #453: rootd's reply is all that attach status --changes prints on standard output. On standard error it says how to see the files of the
// packages, and how the next attach starts, with a flag for each check that found something. A check that takes more than 3 s says first what
// the human waits for.
func TestAttachStatusChangesNext(t *testing.T) {
	const next, checks = "agentbox attach --agent foo", "agentbox: rootd is checking foo's workspace, which can take minutes\n"
	for _, c := range []struct{ reply, errs string }{
		{`{"changes":[],"ok":true}`, next + "\n"},
		{`{"digest":"c1","ok":true}`, next + " --ack-control-changes=c1\n"},
		{`{"dependencyDigest":"d1","ok":true}`, next + " --ack-dependency-changes=d1\n"},
		{`{"dependencyDigest":"d1","look":"a review","ok":true}`, "a review\n" + next + " --ack-dependency-changes=d1\n"},
		{`{"dependencyDigest":"d1","digest":"c1","ok":true}`, checks + next + " --ack-control-changes=c1 --ack-dependency-changes=d1\n"},
		{`{"error":"control paths: no","ok":false}`, ""},
	} {
		errs := stderrTo(t)
		said := func() string { b, _ := os.ReadFile(errs); return string(b) }
		fakeAdminFunc(t, func(string) string {
			for range 1000 { // until the CLI said it, if it has to
				if !strings.HasPrefix(c.errs, checks) || said() == checks {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			return c.reply + "\n"
		})
		out, err := stdout(t, func() error { return run([]string{"attach", "status", "--agent", "foo", "--changes"}) })
		if string(out) != c.reply+"\n" || said() != c.errs || (err == nil) != strings.Contains(c.reply, `"ok":true`) {
			t.Errorf("%s: printed %q, standard error %q, %v", c.reply, out, said(), err)
		}
	}
}

// #453: a session is an untrusted read of the workspace. The one that taints a clean workspace says so before it starts, on standard error.
// With no terminal nobody is asked about changed packages: attach fails with rootd's words, and sends nothing more.
func TestAttachSaysTaint(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdin
	os.Stdin = null
	t.Cleanup(func() { os.Stdin = saved; null.Close() })
	const session = "\n\r\n" + rootd.AttachClean + "; nonce N\r\n"
	for _, c := range []struct{ answer, errs, err string }{
		{`{"nonce":"N","ok":true,"wasClean":true}` + session, "agentbox: this session taints foo's workspace until the next clear\n", ""},
		{`{"nonce":"N","ok":true}` + session, "", ""},
		{`{"dependencyDigest":"d1","error":"high-risk \u001b[2K","ok":false,"report":{"high":[{"name":"x","why":"new code"}]}}` + "\n", "", "attach: refused: high-risk \x1b[2K"},
		{`{"ok":false,"report":1}` + "\n", "", "attach: refused: rootd's answer is not one that this CLI reads"},
	} {
		errs := stderrTo(t)
		got := fakeAdminFunc(t, func(string) string { return c.answer })
		_, err := stdout(t, func() error { return run([]string{"attach", "--agent", "foo", "--ack-dependency-changes", "d0"}) })
		b, _ := os.ReadFile(errs)
		if string(b) != c.errs || (err == nil) != (c.err == "") || err != nil && err.Error() != c.err {
			t.Errorf("%s: standard error %q, %v", c.answer, b, err)
		}
		if r := got(); len(r) != 1 || !strings.HasPrefix(r[0], `{"ackControlChanges":"","ackDependencyChanges":"d0",`) {
			t.Errorf("%s: rootd got %q", c.answer, r)
		}
	}
}

// #370: attach login sends the token it reads from standard input, joined if a paste broke it over lines, and says
// nothing of it. attach logout sends the agent alone. Both need --agent, and neither takes the token as an argument.
func TestAttachLogin(t *testing.T) {
	const token = "sk-ant-oat01-MADEUP-0123456789abcdefghijklmnopqrstuvwxyz"
	got := fakeAdmin(t, `{"ok":true}`)
	stdin := os.Stdin
	defer func() { os.Stdin = stdin }()
	login := func(in string, args ...string) error {
		t.Helper()
		p := filepath.Join(t.TempDir(), "in")
		os.WriteFile(p, []byte(in), 0o600)
		f, err := os.Open(p)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		os.Stdin = f
		out, err := stdout(t, func() error { return run(append([]string{"attach"}, args...)) })
		if strings.Contains(string(out), "MADEUP") || err != nil && strings.Contains(err.Error(), "MADEUP") {
			t.Errorf("%q shows the token: %q %v", args, out, err)
		}
		return err
	}
	for _, in := range []string{token, token + "\n", "  " + token[:20] + "\r\n" + token[20:] + "\n\n"} {
		if err := login(in, "login", "--agent", "foo"); err != nil {
			t.Error(err)
		}
	}
	if err := login("", "logout", "--agent", "foo"); err != nil {
		t.Error(err)
	}
	for _, args := range [][]string{{"login"}, {"logout"}} {
		if err := login(token, args...); err == nil || err.Error() != "attach "+args[0]+": --agent is required" {
			t.Errorf("%q: %v", args, err)
		}
	}
	if err := login("", "login", "--agent", "foo", token[:12]); err == nil {
		t.Error("the token as an argument passes")
	}
	req := `{"name":"foo","op":"attach.login","value":"` + token + `"}`
	if want := []string{req, req, req, `{"name":"foo","op":"attach.logout"}`}; !slices.Equal(got(), want) {
		t.Errorf("rootd got %d requests, want %d", len(got()), len(want))
	}
}

// #213: attach exits 0 only when the stream's last line is rootd's clean end line: the session exited 0 and the token
// scan lifted the block. rootd writes its end line after the session's last byte, so a copy the session printed
// counts for nothing. #508: the line ends with the nonce of rootd's reply, which the session never sees, so a copy the
// session printed last, before a rootd that stopped, counts for nothing either. attach rescan fails while the block
// stands.
func TestAttachExit(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stdin
	os.Stdin = null // the admin types nothing
	t.Cleanup(func() { os.Stdin = saved; null.Close() })
	const nonce = "NB2HI4DTHIXS6ZLYMFWXA3DFFZXX"
	start, end := `{"nonce":"`+nonce+`","ok":true,"session":"ses_x"}`+"\nhello\r\n", "\r\n[agentbox] session ended; "
	clean := rootd.AttachClean + "; nonce " + nonce + "\r"
	for _, tc := range []struct {
		stream string // all rootd sends but the last "\n", which fakeAdmin adds
		clean  bool
	}{
		{start + "\r\n" + clean, true},
		{start + "\r\n" + clean + end + "token scan: clean, tasks may start; session exited 3; nonce " + nonce + "\r", false},
		{start + end + "token scan failed, tasks stay blocked: x; session exited 0; nonce " + nonce + "\r", false},
		{start + end + "1 workspace file(s) hold a session-home token: tasks blocked (agentbox attach status); session exited 0; nonce " + nonce + "\r", false},
		{start + "\r\n" + clean + "\nlate", false},
		{strings.TrimSuffix(start, "\n"), false}, // no end line: rootd stopped
		// the session's copy of the clean line, the last bytes of a rootd that stopped before its own
		{start + "\r\n" + rootd.AttachClean + "\r", false},
		{start + "\r\n" + rootd.AttachClean + "; nonce " + strings.ToLower(nonce) + "\r", false},
		// a reply with no nonce: even a line that ends with an empty one is no proof
		{`{"ok":true,"session":"ses_x"}` + "\nhello\r\n\r\n" + rootd.AttachClean + "; nonce \r", false},
	} {
		got := fakeAdmin(t, tc.stream)
		out, err := stdout(t, func() error { return run([]string{"attach", "--agent", "foo", "--cli", "bash"}) })
		_, want, _ := strings.Cut(tc.stream+"\n", "\n")
		if string(out) != want || (err == nil) != tc.clean ||
			err != nil && err.Error() != "attach: the session failed or tasks stay blocked (agentbox attach status)" {
			t.Errorf("stream %q: printed %q, %v", tc.stream, out, err)
		}
		// #497: stdin and stdout are no terminal, so no terminal said it decodes UTF-8, and rootd must send ASCII
		if r := got(); len(r) != 1 || !strings.Contains(r[0], `"utf8":false`) {
			t.Errorf("stream %q: rootd got %q, want utf8 false", tc.stream, r)
		}
	}
	for _, tc := range []struct{ reply, err string }{
		{`{"blocked":false,"ok":true}`, ""},
		{`{"blocked":true,"hits":[{"path":"\"notes.md\""}],"ok":true}`, "attach rescan: the block stands"},
		{`{"blocked":true,"error":"rootd restarted since this attach, so the token versions it saw are gone","ok":true}`, "attach rescan: the block stands"},
		{`{"blocked":true,"error":"a task undo of this agent is running: rescan after it ends","ok":false}`, "attach rescan: refused"},
	} {
		got := fakeAdmin(t, tc.reply)
		out, err := stdout(t, func() error { return run([]string{"attach", "rescan", "--agent", "foo"}) })
		if string(out) != tc.reply+"\n" || (err == nil) != (tc.err == "") || err != nil && err.Error() != tc.err {
			t.Errorf("rescan, rootd says %s: printed %q, %v", tc.reply, out, err)
		}
		if want := []string{`{"ackRestart":false,"name":"foo","op":"attach.rescan"}`}; !slices.Equal(got(), want) {
			t.Errorf("rootd got %q, want %q", got(), want)
		}
	}
}

// #198: an error or reply rootd sends can carry names a task chose; the CLI prints it with every terminal control
// escaped, and a JSON reply still decodes to the same value. #346: it escapes the runes internal/escape does, so a
// combining mark can't strike through its neighbor and an invisible letter can't hide.
func TestPrintable(t *testing.T) {
	for in, want := range map[string]string{
		"refused: \"a\\x1b[2K\" b\x1b]52;c;ZXZpbA==\x07 c\u202ed\u009b\nline 2\tx \u00e9\U000e0001": `refused: "a\x1b[2K" b\u001b]52;c;ZXZpbA==\u0007 c\u202ed\u009b` +
			"\nline 2\tx \u00e9" + `\udb40\udc01`,
		"s\u0336t \u0489 \u3164\u115f\u1160\uffa0 \u2800 \u2764\ufe0f e\u0301 a\U000e0100 \u034f\u17b4": `s\u0336t \u0489 \u3164\u115f\u1160\uffa0 \u2800 ` +
			"\u2764" + `\ufe0f e\u0301 a\udb40\udd00 \u034f\u17b4`,
		"x\u1161y\u11a8 z\ud7b0 \uac00": `x\u1161y\u11a8 z\ud7b0 ` + "\uac00",
	} {
		if got := printable(in); got != want {
			t.Errorf("printable(%q) = %q, want %q", in, got, want)
		}
	}
	hits := map[string]string{"path": "notes/a\u009b2J\u202eb\U000e0001 s\u0336 \u3164"}
	line, _ := json.Marshal(hits)
	var back map[string]string
	if out := printable(string(line)); strings.ContainsAny(out, "\u009b\u202e\U000e0001\u0336\u3164") || json.Unmarshal([]byte(out), &back) != nil || back["path"] != hits["path"] {
		t.Fatalf("printable(%s) = %s: decodes to %q", line, out, back)
	}
}

// #213: fwcheck --repair, os health and os apply send their ALERTs to ntfy's alert topic with fixed text. A keyed
// condition goes out once, and again after alertClear. #220: one ntfy doesn't take goes in rootd.db's outbox for
// rootd to send, which counts as sent; one that can't be queued either leaves it to the next run. #936: ntfy sends an alert
// that it can't store to the connected phones. It is queued too, as one that went out, and counts as sent also where it
// can't be queued.
func TestAlert(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "alert") // sun_path is 104 bytes on macOS: t.TempDir is too long
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock, tok, topic, marks, db := alertSock, alertToken, alertTopic, alertDir, alertDB
	defer func() { alertSock, alertToken, alertTopic, alertDir, alertDB = sock, tok, topic, marks, db }()
	alertSock, alertToken, alertDir = filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token"), filepath.Join(dir, "alerts")
	if err := os.WriteFile(alertToken, []byte("tk_x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// #220: the box's own alert topic, which reconcile mints
	const box = "agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	alertTopic = filepath.Join(dir, "alerts.topic")
	if err := os.WriteFile(alertTopic, []byte(box+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	alertDB = filepath.Join(alertToken, "rootd.db") // under a file: it can't be opened
	alert("firewall", "agentbox: firewall", "down") // ntfy isn't up yet, and the outbox can't take it
	if _, err := os.Stat(filepath.Join(alertDir, "firewall")); err == nil {
		t.Fatal("an alert neither sent nor queued marked the condition as alerted")
	}
	alertDB = filepath.Join(dir, "rootd.db")
	alert("firewall", "agentbox: firewall", "down") // rootd.db's outbox takes it
	alert("firewall", "agentbox: firewall", "down") // the next health run: it is queued already
	if _, err := os.Stat(filepath.Join(alertDir, "firewall")); err != nil {
		t.Fatalf("a queued alert left the condition unmarked: %v", err)
	}
	outbox := func(want ...string) {
		t.Helper()
		d, err := rootd.OpenDB(filepath.Join(dir, "rootd.db"))
		if err != nil {
			t.Fatal(err)
		}
		defer d.Close()
		var q []string
		rows, err := d.Query(`SELECT iif(unstored = 0, '', 'went out: ') || title || ': ' || msg FROM alert_outbox ORDER BY id`)
		for err == nil && rows.Next() {
			var a string
			err = rows.Scan(&a)
			q = append(q, a)
		}
		if err != nil || !slices.Equal(q, want) {
			t.Fatalf("outbox %q, %v; want %q", q, err, want)
		}
	}
	outbox("agentbox: firewall: down")
	alertClear("firewall")
	var mu sync.Mutex
	var got []string
	var full atomic.Bool // ntfy can store nothing
	l, err := net.Listen("unix", alertSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.URL.Path+" "+r.Header.Get("Authorization")+" "+r.Header.Get("Title")+": "+string(b))
		if full.Load() && r.Header.Get("Cache") != "no" {
			w.WriteHeader(http.StatusInternalServerError)
		}
		mu.Unlock()
	})}
	go srv.Serve(l)
	defer srv.Close()
	alert("firewall", "agentbox: firewall", "altered")
	alert("firewall", "agentbox: firewall", "altered") // the next health run: still altered
	alert("", "agentbox: os apply", "discarded")
	alert("", "agentbox: os apply", "discarded")
	alertClear("firewall")
	alert("firewall", "agentbox: firewall", "altered")
	sent := func() (g []string) { // the tries since the last call
		mu.Lock()
		defer mu.Unlock()
		g, got = got, nil
		return g
	}
	f, o := "/"+box+" Bearer tk_x agentbox: firewall: altered", "/"+box+" Bearer tk_x agentbox: os apply: discarded"
	if s, want := sent(), []string{f, o, o, f}; !slices.Equal(s, want) {
		t.Fatalf("sent %q, want %q", s, want)
	}
	full.Store(true)
	alertClear("firewall")
	alert("firewall", "agentbox: firewall", "altered")
	outbox("agentbox: firewall: down", "went out: agentbox: firewall: altered")
	alertDB = filepath.Join(alertToken, "rootd.db")
	alertClear("firewall")
	alert("firewall", "agentbox: firewall", "altered")
	alert("firewall", "agentbox: firewall", "altered") // the next health run
	if s, want := sent(), []string{f, f, f, f}; !slices.Equal(s, want) {
		t.Fatalf("with a full disk, sent %q, want %q", s, want)
	}
}

// #218: fwcheck --repair also repairs after a failed start of agentbox-firewall.service, since that stopped every unit that
// Requires= it, even once the table checks out. It goes by the mark that the start left, and not by the unit's state, which
// something else's start may have changed since (#1109). After the restart it starts those units, rootd first, and the TCP
// sockets (#354). A failed restart starts nothing, and keeps the mark. Once the firewall is up the mark goes, also when one of
// those units doesn't start: else each run would restart the firewall. Without --repair, fwcheck only checks. #532: until the
// first boot is done, ntfy's unit is
// reconcile's to set up and the units firstboot's to start, so a repair leaves ntfy's unit unchecked and restarts only
// the firewall: no alert and no restart for a first boot whose reconcile fails or runs long. #741: a repair, and nothing
// else, leaves its mark before it restarts anything.
func TestFWCheckRepair(t *testing.T) {
	healthStandIn(t)
	dir := t.TempDir()
	check, ctl, marks, sock, tok, db, done, mark, fail := fwCheck, systemctl, alertDir, alertSock, alertToken, alertDB, firstbootDone, fwRepaired, fwFailed
	defer func() {
		fwCheck, systemctl, alertDir, alertSock, alertToken, alertDB, firstbootDone, fwRepaired, fwFailed = check, ctl, marks, sock, tok, db, done, mark, fail
	}()
	alertDir, alertSock, alertToken = filepath.Join(dir, "alerts"), filepath.Join(dir, "none"), filepath.Join(dir, "token") // no ntfy
	alertDB, firstbootDone, fwRepaired = filepath.Join(dir, "rootd.db"), filepath.Join(dir, ".firstboot-done"), filepath.Join(dir, "repaired")
	fwFailed = filepath.Join(dir, "failed")
	marked := func() bool { _, err := os.Stat(fwRepaired); return err == nil }
	// #354: approvald's and the ntfy front's sockets Require= the firewall too
	all := [][]string{{"restart", "agentbox-firewall.service"}, {"start", "agentbox-rootd.service"},
		{"start", "agentbox-auditd.service", "agentboxd.service", "agentbox-keys.service", "ntfy.service", "agentbox-approvald.socket", "agentbox-ntfy-front.socket"}}
	for _, tc := range []struct {
		name            string
		firstboot       bool // .firstboot-done is not there yet
		altered, failed bool
		fails           string // the systemctl command that fails
		want            [][]string
	}{
		{"intact", false, false, false, "", nil},
		{"an altered table", false, true, false, "", all},
		{"a failed start, an intact table", false, false, true, "", all},
		{"a restart that fails", false, true, false, "restart", all[:1]},
		{"a failed start, and a restart that fails", false, false, true, "restart", all[:1]},
		{"a failed start, and a rootd that doesn't start", false, false, true, "start", all[:2]},
		{"first boot, ntfy's unit not set up yet", true, false, false, "", nil},
		{"first boot, an altered table", true, true, false, "", all[:1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.RemoveAll(alertDir)
			os.Remove(alertDB)
			os.Remove(firstbootDone)
			os.Remove(fwRepaired)
			if !tc.firstboot {
				os.WriteFile(firstbootDone, nil, 0o644)
			}
			os.Remove(fwFailed)
			if tc.failed {
				os.WriteFile(fwFailed, nil, 0o644)
			}
			var calls [][]string
			restarted := false
			fwCheck = func(ntfyToo bool) ([]string, error) {
				if ntfyToo != !tc.firstboot {
					t.Errorf("fwcheck --repair checks ntfy's unit: %v", ntfyToo)
				}
				if ntfyToo && tc.firstboot {
					return []string{"ntfy.service has ProtectSystem=no, not strict"}, nil // no drop-in before reconcile
				}
				if tc.altered && !restarted {
					return []string{"set confined: missing element 70001-70999"}, nil
				}
				return nil, nil
			}
			systemctl = func(args ...string) ([]byte, error) {
				calls = append(calls, args)
				if !marked() {
					t.Errorf("systemctl %q before the mark", args)
				}
				if args[0] == tc.fails {
					return []byte("Job for " + args[1] + " failed."), errors.New("exit status 1")
				}
				restarted = restarted || args[0] == "restart"
				return nil, nil
			}
			err := cmdFWCheck([]string{"--repair"})
			if (err == nil) != (tc.fails == "") || !slices.EqualFunc(calls, tc.want, slices.Equal[[]string]) {
				t.Fatalf("err %v, systemctl %q; want %q", err, calls, tc.want)
			}
			if marked() != (tc.want != nil) {
				t.Errorf("the mark of a repair: %v", marked())
			}
			if _, err := os.Stat(fwFailed); (err == nil) != (tc.failed && tc.fails == "restart") {
				t.Errorf("the mark of a failed start: %v", err)
			}
			queued := 0 // no ntfy here, so an alert waits in rootd.db's outbox
			if db, err := rootd.OpenDB(alertDB); err == nil {
				db.QueryRow(`SELECT count(*) FROM alert_outbox`).Scan(&queued)
				db.Close()
			}
			if (queued > 0) != (tc.want != nil) {
				t.Errorf("%d firewall alerts queued, want one only with a restart", queued)
			}
		})
	}
	// without --repair, as ntfy's own ExecStartPre=+, fwcheck checks ntfy's unit on the first boot too
	os.Remove(firstbootDone)
	os.Remove(fwRepaired)
	systemctl = func(args ...string) ([]byte, error) { t.Errorf("systemctl %q without --repair", args); return nil, nil }
	fwCheck = func(ntfyToo bool) ([]string, error) {
		if !ntfyToo {
			return nil, nil
		}
		return []string{"altered"}, nil
	}
	if err := cmdFWCheck(nil); err == nil || marked() {
		t.Errorf("fwcheck of an altered table: %v, and the mark of a repair: %v", err, marked())
	}
}

// #1109: a start of agentbox-firewall.service that fails, however it fails, leaves the mark that fwcheck --repair looks for. A
// stop leaves none: each repair stops the unit first.
func TestFirewallUnitMark(t *testing.T) {
	u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentbox-firewall.service"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^ExecStopPost=-/bin/sh -c '(.*)'$`).FindSubmatch(u)
	if m == nil || !strings.Contains(string(m[1]), fwFailed) {
		t.Fatalf("agentbox-firewall.service: no ExecStopPost= line that makes %s", fwFailed)
	}
	mark := filepath.Join(t.TempDir(), "failed")
	script := strings.NewReplacer("$$", "$", fwFailed, mark).Replace(string(m[1])) // as systemd passes it
	for result, want := range map[string]bool{"success": false, "exit-code": true, "signal": true, "oom-kill": true} {
		os.Remove(mark)
		c := exec.Command("sh", "-c", script)
		c.Env = []string{"SERVICE_RESULT=" + result}
		if out, err := c.CombinedOutput(); err != nil {
			t.Errorf("%s: %v %s", result, err, out)
		}
		if _, err := os.Stat(mark); (err == nil) != want {
			t.Errorf("%s: the mark: %v, want it: %v", result, err, want)
		}
	}
}

// #936: on a disk that turned read-only, fwcheck --repair restarts the box and neither checks nor repairs the firewall. While
// the box stays up it repairs an altered firewall, but none that it only couldn't check, as it does on a sound disk: a repair
// stops rootd and ntfy, which can't start again there. As a unit's ExecStartPre=, without --repair, it only checks.
func TestFWCheckReadOnly(t *testing.T) {
	healthStandIn(t)
	check, ctl, mark, hooks, marks, db, repaired := fwCheck, systemctl, roMark, resolveHookDir, alertDir, alertDB, fwRepaired
	defer func() {
		fwCheck, systemctl, roMark, resolveHookDir, alertDir, alertDB, fwRepaired = check, ctl, mark, hooks, marks, db, repaired
	}()
	dir := t.TempDir()
	roMark, resolveHookDir, alertDir = filepath.Join(dir, "readonly-boot"), filepath.Join(dir, "hooks"), filepath.Join(dir, "alerts")
	alertDB, fwRepaired = filepath.Join(dir, "rootd.db"), filepath.Join(dir, "repaired")
	healthReads.root = func() (bool, string, time.Duration, error) { return true, "B", time.Minute, nil }
	healthReads.kernelLog = func() ([]byte, error) { return nil, nil }
	checks, calls := 0, []string(nil)
	fwCheck = func(bool) ([]string, error) { checks++; return nil, nil }
	systemctl = func(args ...string) ([]byte, error) { calls = append(calls, args...); return nil, nil }
	if err := cmdFWCheck(nil); err != nil || checks != 1 || calls != nil {
		t.Errorf("without --repair: %v, %d checks, systemctl %q", err, checks, calls)
	}
	if err := cmdFWCheck([]string{"--repair"}); err != nil || checks != 1 || !slices.Equal(calls, []string{"reboot", "--force"}) {
		t.Errorf("--repair: %v, %d checks, systemctl %q; want only a restart", err, checks-1, calls)
	}
	if err := os.WriteFile(roMark, []byte("A\n"), 0o600); err != nil { // the box restarted itself within the hour
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		ro     bool
		bad    []string
		err    error
		repair bool
	}{
		{"as it should be", true, nil, nil, false},
		{"not checked", true, nil, errors.New("attempt to write a readonly database"), false},
		{"not checked on a sound disk", false, nil, errors.New("no such table: agents"), true},
		{"altered", true, []string{"a rule is gone"}, nil, true},
		{"altered, the rest not checked", true, []string{"a rule is gone"}, errors.New("attempt to write a readonly database"), true},
	} {
		calls, checks = nil, 0
		healthReads.root = func() (bool, string, time.Duration, error) { return c.ro, "B", time.Minute, nil }
		fwCheck = func(bool) ([]string, error) {
			if checks++; checks > 1 { // after the repair
				return nil, nil
			}
			return c.bad, c.err
		}
		err := cmdFWCheck([]string{"--repair"})
		if got := slices.Contains(calls, "restart"); got != c.repair || slices.Contains(calls, "reboot") || (err != nil) != (c.err != nil && !c.repair) {
			t.Errorf("%s: %v, systemctl %q; want a repair: %v", c.name, err, calls, c.repair)
		}
	}
}

// #297: fwcheck --repair alerts on a resolve hook that is not systemd's own: once while it stays, none once it is gone,
// and again for a new one. A hook never fails fwcheck or restarts the firewall, and fwcheck without --repair skips them.
func TestFWCheckResolveHooks(t *testing.T) {
	healthStandIn(t)
	dir, err := os.MkdirTemp("/tmp", "hooks") // sun_path is 104 bytes on macOS: t.TempDir is too long
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	check, ctl, marks, sock, tok, db, hooks := fwCheck, systemctl, alertDir, alertSock, alertToken, alertDB, resolveHookDir
	topic := alertTopic
	defer func() {
		fwCheck, systemctl, alertDir, alertSock, alertToken, alertDB, resolveHookDir = check, ctl, marks, sock, tok, db, hooks
		alertTopic = topic
	}()
	alertSock, alertToken, alertDir = filepath.Join(dir, "ntfy.sock"), filepath.Join(dir, "token"), filepath.Join(dir, "alerts")
	alertDB, resolveHookDir = filepath.Join(dir, "rootd.db"), filepath.Join(dir, "resolve.hook")
	alertTopic = filepath.Join(dir, "alerts.topic")
	if err := os.WriteFile(alertToken, []byte("tk_x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(alertTopic, []byte("agentbox-alerts-ABCDEFGHIJKLMNOPQRSTUVWXYZ\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fwCheck = func(bool) ([]string, error) { return nil, nil }
	systemctl = func(args ...string) ([]byte, error) {
		t.Errorf("systemctl %q for a resolve hook", args)
		return nil, nil
	}
	var mu sync.Mutex
	var got []string
	l, err := net.Listen("unix", alertSock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, r.Header.Get("Title")+": "+string(b))
		mu.Unlock()
	})}
	go srv.Serve(l)
	defer srv.Close()
	// plant binds a hook socket as a service would; closing the listener removes it
	plant := func(name string) net.Listener {
		l, err := net.Listen("unix", filepath.Join(resolveHookDir, name))
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	run := func(step string, want int, args ...string) {
		t.Helper()
		if err := cmdFWCheck(args); err != nil {
			t.Fatalf("%s: fwcheck %q: %v", step, args, err)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(got) != want || slices.ContainsFunc(got, func(a string) bool { return !strings.HasPrefix(a, "agentbox: resolve hook: ") }) {
			t.Fatalf("%s: alerts %q, want %d resolve hook alerts", step, got, want)
		}
	}
	run("no hook dir", 0, "--repair")
	if err := os.Mkdir(resolveHookDir, 0o755); err != nil {
		t.Fatal(err)
	}
	defer plant("io.systemd.Network").Close()
	defer plant("io.systemd.Machine").Close()
	run("systemd's own hooks: networkd's and machined's", 0, "--repair")
	h := plant("dial-gate")
	run("a planted hook, fwcheck without --repair", 0)
	run("a planted hook", 1, "--repair")
	run("the next run, the hook still there", 1, "--repair")
	h.Close()
	run("the run after the hook is gone", 1, "--repair")
	if _, err := os.Stat(filepath.Join(alertDir, "resolve-hook")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the hook is gone, the condition is not cleared: %v", err)
	}
	defer plant("other").Close()
	run("a new hook", 2, "--repair")
}

// #256: a start check's refusal exits with rootd.ExitRefused, which agentbox-rootd.service lists in
// RestartPreventExitStatus=, so the start ends as failed instead of under a start job that never ends. Any other
// start error still exits 1, and systemd restarts rootd; #273: JobRunningTimeoutSec= then ends its start job.
func TestRootdRefusalExitStatus(t *testing.T) {
	err := run([]string{"rootd", "--gen-dir", t.TempDir()}) // an empty gen/: an op registry mismatch
	if !errors.Is(err, rootd.ErrRefused) || !strings.HasPrefix(err.Error(), "op registry mismatch, refusing to start (§5.1): ") || exitStatus(err) != rootd.ExitRefused {
		t.Fatalf("empty gen/: exit %d: %v", exitStatus(err), err)
	}
	// the repo's gen/ matches, so rootd passes the check and fails later: on Linux at its sockets, which come from the
	// units, so that is a refusal too (#273)
	err = run([]string{"rootd", "--gen-dir", filepath.Join("..", "..", "gen")})
	if want := map[bool]int{true: rootd.ExitRefused, false: 1}[runtime.GOOS == "linux"]; err == nil || exitStatus(err) != want {
		t.Fatalf("matching gen/: exit %d, want %d: %v", exitStatus(err), want, err)
	}
	if exitStatus(errors.New("sets do not match rootd.db: nft: exit status 1")) != 1 {
		t.Error("a start error that is no refusal does not exit 1")
	}
	u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentbox-rootd.service"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(strings.Split(string(u), "\n"), "RestartPreventExitStatus="+strconv.Itoa(rootd.ExitRefused)) {
		t.Errorf("agentbox-rootd.service has no RestartPreventExitStatus=%d line", rootd.ExitRefused)
	}
}

// #814: a call on one of rootd's sockets starts rootd when it is down, and a start that refuses leaves the call queued,
// so the socket starts rootd again and again, each start refusing the same way. systemd's trigger limit (20 starts in
// 2 s) ends that only while 20 starts fit in 2 s. So after a refusal, and only then, ExecStopPost= stops each unit
// that triggers rootd: its sockets, which a start of rootd starts again (Sockets= wants them). A stop, a crash or a
// kill leaves them listening, so the calls that queue meanwhile reach the next rootd. The stop ignores requirements:
// auditd Requires= the seal socket, and a plain stop of that socket would stop auditd too.
func TestRootdRefusalStopsSockets(t *testing.T) {
	u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentbox-rootd.service"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, l := range strings.Split(string(u), "\n") {
		if strings.HasPrefix(l, "ExecStopPost=") {
			lines = append(lines, l)
		}
	}
	s, ok := "", len(lines) == 1
	if ok {
		s, ok = strings.CutPrefix(lines[0], "ExecStopPost=-/bin/sh -c '")
	}
	if !ok || !strings.HasSuffix(s, "'") {
		t.Fatalf("agentbox-rootd.service: ExecStopPost= lines %q, want one, ExecStopPost=-/bin/sh -c '...'", lines)
	}
	script := strings.NewReplacer("$$", "$", "%n", "agentbox-rootd.service").Replace(strings.TrimSuffix(s, "'")) // as systemd passes it
	dir := t.TempDir()
	calls := filepath.Join(dir, "calls")
	stub := "#!/bin/sh\necho \"$*\" >> " + calls + "\n[ \"$*\" != \"show -P TriggeredBy agentbox-rootd.service\" ] || echo a.socket b.socket\n"
	if err := os.WriteFile(filepath.Join(dir, "systemctl"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	refused := strconv.Itoa(rootd.ExitRefused)
	for _, c := range [][2]string{{"exited", refused}, {"exited", "0"}, {"exited", "1"}, {"exited", "7" + refused}, {"killed", "TERM"}, {"dumped", "SEGV"}} {
		os.Remove(calls)
		cmd := exec.Command("sh", "-c", script)
		cmd.Env = []string{"PATH=" + dir + ":/usr/bin:/bin", "EXIT_CODE=" + c[0], "EXIT_STATUS=" + c[1]}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s %s: %v %s", c[0], c[1], err, out)
		}
		got, _ := os.ReadFile(calls)
		want := ""
		if c == [2]string{"exited", refused} {
			want = "show -P TriggeredBy agentbox-rootd.service\nstop --no-block --job-mode=ignore-requirements a.socket b.socket\n"
		}
		if string(got) != want {
			t.Errorf("%s %s: systemctl calls %q, want %q", c[0], c[1], got, want)
		}
	}
}

// #273: a stop sends SIGTERM to rootd alone (KillMode=mixed), so the helpers its drained requests wait for keep
// running; rootd starts after auditd, so it stops first and its drained RESULTs reach auditd; a start job that never
// sees READY=1 ends.
func TestRootdUnitStop(t *testing.T) {
	u, err := os.ReadFile(filepath.Join("..", "..", "systemd", "agentbox-rootd.service"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(u), "\n")
	sec, cur := map[string]string{}, ""
	for _, l := range lines {
		if strings.HasPrefix(l, "[") {
			cur = l
		} else {
			sec[l] = cur
		}
	}
	// #277: systemd ignores a key outside its section
	for l, want := range map[string]string{"KillMode=mixed": "[Service]", "TimeoutStopSec=90s": "[Service]", "JobRunningTimeoutSec=3min": "[Unit]"} {
		if sec[l] != want {
			t.Errorf("agentbox-rootd.service has no %s line in %s (section of that line: %q)", l, want, sec[l])
		}
	}
	after := ""
	for _, l := range lines {
		if a, ok := strings.CutPrefix(l, "After="); ok {
			after += " " + a
		}
	}
	if !slices.Contains(strings.Fields(after), "agentbox-auditd.service") {
		t.Errorf("agentbox-rootd.service is not ordered after agentbox-auditd.service: After=%s", after)
	}
}

// #359: egress allow [--agent A] HOST:PORT [--ack-secrets N] sends egress.allow{agent?, host, port, ackSecrets?}, with
// HOST:PORT between the flags or after them, and prints rootd's reply, then the pending id and the laptop step; remove
// sends egress.remove{agent?, host, port}. --svc keys|git --entry stay as they were, and take nothing else.
func TestEgressCLI(t *testing.T) {
	const pnd = "pnd_01M96BYZT9QVWXBQYNZ8J8446F"
	got := fakeAdmin(t, `{"h":"`+strings.Repeat("a", 64)+`","ok":true,"pending":"`+pnd+`"}`)
	for _, args := range [][]string{{"allow", "GitHub.com:443"}, {"allow", "--agent", "ea", "github.com:443", "--ack-secrets", "1"},
		{"allow", "--agent=ea", "--ack-secrets=2", "github.com:443"}, {"remove", "--agent", "ea", "github.com:443"}, {"remove", "pypi.org:443"},
		{"allow", "--svc", "keys", "--entry", "api.anthropic.com:443"}, {"remove", "--svc", "git", "--entry", "github.com:443"}} {
		out, err := stdout(t, func() error { return run(append([]string{"egress"}, args...)) })
		step := pnd + " waits for an approver's signature: on the laptop, run agentbox approve " + pnd + "\n"
		if err != nil || strings.HasSuffix(string(out), step) != (args[0] == "allow" && args[1] != "--svc") {
			t.Errorf("egress %q: %q %v", args, out, err)
		}
	}
	want := []string{`{"host":"github.com","op":"egress.allow","port":443}`, `{"ackSecrets":1,"agent":"ea","host":"github.com","op":"egress.allow","port":443}`,
		`{"ackSecrets":2,"agent":"ea","host":"github.com","op":"egress.allow","port":443}`, `{"agent":"ea","host":"github.com","op":"egress.remove","port":443}`,
		`{"host":"pypi.org","op":"egress.remove","port":443}`, `{"entry":"api.anthropic.com:443","op":"egress.allow","svc":"keys"}`,
		`{"entry":"github.com:443","op":"egress.remove","svc":"git"}`}
	if !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
	for _, bad := range [][]string{{"allow"}, {"allow", "a.example:443", "b.example:443"}, {"allow", "a.example"}, {"allow", "a.example:0"},
		{"allow", "--svc", "keys", "a.example:443"}, {"allow", "--svc", "keys", "--entry", "a.example:443", "--agent", "ea"},
		{"allow", "--entry", "a.example:443"}, {"remove", "--ack-secrets", "1", "a.example:443"}, {"allow", "--svc", "keys", "--entry", "a.example:443", "--ack-secrets", "1"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"egress"}, bad...)) }); err == nil {
			t.Errorf("egress %q: no error", bad)
		}
	}
	if g := got(); len(g) != len(want) {
		t.Errorf("a refused command reached rootd: %q", g)
	}
	// a refusal prints rootd's reply and no laptop step
	fakeAdmin(t, `{"error":"nothing changed: proxy.golang.org is a deputy host","ok":false,"reason":"refused"}`)
	if out, err := stdout(t, func() error { return run([]string{"egress", "allow", "proxy.golang.org:443"}) }); err == nil || strings.Contains(string(out), "laptop") {
		t.Errorf("a refused grant: %q %v", out, err)
	}
}

// #360: task undo sends task.undo{task} and prints rootd's reply, then for the workspace.restore P it made the laptop
// step that signs it, and how to free what the undo keeps (#1090); a refusal prints the reply alone, and fails.
func TestUndoCLI(t *testing.T) {
	const id, pre = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ", "snap_01M90Q8680Y1Y2C05BDH67YDC1"
	got := fakeAdmin(t, `{"h":"`+strings.Repeat("a", 64)+`","ok":true,"pending":"`+id+`","preRestore":"`+pre+`"}`)
	out, err := stdout(t, func() error { return run([]string{"task", "undo", "--task", "task_01M90Q8680Y1Y2C05BDH67YDC0"}) })
	if err != nil || !strings.HasSuffix(string(out), "\n"+id+" waits for an approver's signature: on the laptop, run agentbox approve "+id+"\n"+
		"The undo keeps the files that it replaces in snapshot "+pre+", on the agent's disk. To free that room afterwards: agentbox snapshot remove --id "+pre+"\n") ||
		!slices.Equal(got(), []string{`{"op":"task.undo","task":"task_01M90Q8680Y1Y2C05BDH67YDC0"}`}) {
		t.Errorf("task undo: %v\n%s\nrootd got %q", err, out, got())
	}
	fakeAdmin(t, `{"error":"no start snapshot for task_x","ok":false}`)
	if out, err := stdout(t, func() error { return run([]string{"task", "undo", "--task", "task_x"}) }); err == nil || strings.Contains(string(out), "agentbox approve") {
		t.Errorf("a refused undo: %v\n%s", err, out)
	}
}

// #28: file revert sends file.revert{id} and prints rootd's reply, then for the file.write P it made the laptop step
// that signs it; any other argument sends nothing, and a refusal prints the reply alone, and fails.
func TestFileRevertCLI(t *testing.T) {
	const id, write = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ", "pnd_01M90Q8680Y1Y2C05BDH67YDC0"
	got := fakeAdmin(t, `{"h":"`+strings.Repeat("a", 64)+`","ok":true,"pending":"`+id+`"}`)
	out, err := stdout(t, func() error { return run([]string{"file", "revert", write}) })
	if err != nil || !strings.HasSuffix(string(out), "\n"+id+" waits for an approver's signature: on the laptop, run agentbox approve "+id+"\n") ||
		!slices.Equal(got(), []string{`{"id":"` + write + `","op":"file.revert"}`}) {
		t.Errorf("file revert: %v\n%s\nrootd got %q", err, out, got())
	}
	for _, args := range [][]string{{"file"}, {"file", "revert"}, {"file", "undo", write}, {"file", "revert", "task_x"}, {"file", "revert", write, write}} {
		if err := run(args); err == nil {
			t.Errorf("%q: no error", args)
		}
	}
	if g := got(); len(g) != 1 {
		t.Errorf("a refused command reached rootd: %q", g)
	}
	fakeAdmin(t, `{"error":"write `+write+` keeps no copy","ok":false}`)
	if out, err := stdout(t, func() error { return run([]string{"file", "revert", write}) }); err == nil || strings.Contains(string(out), "agentbox approve") {
		t.Errorf("a refused revert: %v\n%s", err, out)
	}
}

// #758: workbench plan sends workbench.plan{agent, packages}, the packages sorted and each once, and prints rootd's reply,
// then for the P it made the laptop step that signs it. workbench rollback sends workbench.rollback, with taskImage only
// for --task-image, and prints the reply. A command with an argument missing or left over sends nothing.
func TestWorkbenchCLI(t *testing.T) {
	const id = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"
	got := fakeAdmin(t, `{"h":"`+strings.Repeat("a", 64)+`","ok":true,"pending":"`+id+`"}`)
	step := "\n" + id + " waits for an approver's signature: on the laptop, run agentbox approve " + id + "\n"
	for _, args := range [][]string{{"plan", "--install", "pandoc", "--agent", "claude", "--install", "jq", "--install", "pandoc"},
		{"rollback", "--agent", "claude"}, {"rollback", "--task-image", "--agent", "claude"}} {
		out, err := stdout(t, func() error { return run(append([]string{"workbench"}, args...)) })
		if err != nil || !strings.HasPrefix(string(out), `{"h":"aa`) || strings.HasSuffix(string(out), step) != (args[0] == "plan") {
			t.Errorf("workbench %q: %q %v", args, out, err)
		}
	}
	want := []string{`{"args":{"agent":"claude","packages":["jq","pandoc"]},"op":"workbench.plan"}`, `{"args":{"agent":"claude"},"op":"workbench.rollback"}`,
		`{"args":{"agent":"claude","taskImage":true},"op":"workbench.rollback"}`}
	if !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
	for _, bad := range [][]string{{}, {"list"}, {"plan"}, {"plan", "--agent", "claude"}, {"plan", "--install", "jq"}, {"plan", "--agent", "claude", "--install", "jq", "pandoc"},
		{"plan", "--agent", "claude", "--install", "jq", "--task-image"}, {"rollback"}, {"rollback", "--agent", "claude", "--install", "jq"}, {"rollback", "claude"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"workbench"}, bad...)) }); err == nil {
			t.Errorf("workbench %q: no error", bad)
		}
	}
	if g := got(); len(g) != len(want) {
		t.Errorf("a refused command reached rootd: %q", g)
	}
	fakeAdmin(t, `{"error":"FLOOR_NEVER: Inst sudo: a protected package","ok":false}`)
	if out, err := stdout(t, func() error { return run([]string{"workbench", "plan", "--agent", "claude", "--install", "sudo"}) }); err == nil || strings.Contains(string(out), "agentbox approve") {
		t.Errorf("a refused plan: %v\n%s", err, out)
	}
}

// #752: app list and app stop print rootd's reply to apps.list and apps.stop{agent, app}; app remove prints its reply to
// apps.remove{agent, app}, then for the app.remove P it made the laptop step that signs it. A command with an argument
// missing or left over sends nothing.
func TestAppCLI(t *testing.T) {
	const id = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"
	got := fakeAdmin(t, `{"h":"`+strings.Repeat("a", 64)+`","ok":true,"pending":"`+id+`"}`)
	step := "\n" + id + " waits for an approver's signature: on the laptop, run agentbox approve " + id + "\n"
	for _, args := range [][]string{{"list"}, {"stop", "--agent", "claude", "--app", "web"}, {"remove", "--agent", "claude", "--app", "web"}} {
		out, err := stdout(t, func() error { return run(append([]string{"app"}, args...)) })
		if err != nil || !strings.HasPrefix(string(out), `{"h":"aa`) || strings.HasSuffix(string(out), step) != (args[0] == "remove") {
			t.Errorf("app %q: %q %v", args, out, err)
		}
	}
	want := []string{`{"op":"apps.list"}`, `{"args":{"agent":"claude","app":"web"},"op":"apps.stop"}`, `{"args":{"agent":"claude","app":"web"},"op":"apps.remove"}`}
	if !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
	for _, bad := range [][]string{{}, {"start"}, {"list", "x"}, {"stop"}, {"stop", "web"}, {"stop", "--app", "web"}, {"stop", "--agent", "claude"},
		{"remove", "--agent", "claude"}, {"remove", "--agent", "claude", "--app", "web", "db"}, {"base"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"app"}, bad...)) }); err == nil {
			t.Errorf("app %q: no error", bad)
		}
	}
	if g := got(); len(g) != len(want) {
		t.Errorf("a refused command reached rootd: %q", g)
	}
	fakeAdmin(t, `{"error":"apps.remove: no agent claude with an app web","ok":false,"reason":"not_found"}`)
	if out, err := stdout(t, func() error { return run([]string{"app", "remove", "--agent", "claude", "--app", "web"}) }); err == nil || strings.Contains(string(out), "agentbox approve") {
		t.Errorf("a refused removal: %v\n%s", err, out)
	}
}
