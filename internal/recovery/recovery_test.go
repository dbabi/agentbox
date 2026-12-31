package recovery

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestKeygenEncryptDecryptRoundTrip(t *testing.T) {
	dir := t.TempDir()
	privPath, pubPath, sum, err := GenerateKey(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(privPath); fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode %v, want 0600", fi.Mode().Perm())
	}
	pubPEM, _ := os.ReadFile(pubPath)
	if want := fmt.Sprintf("%x", sha256.Sum256(pubPEM)); sum != want { // what `shasum -a 256 recovery.pub` prints
		t.Fatalf("GenerateKey returned SHA-256 %s, recovery.pub has %s", sum, want)
	}
	pub, err := ParsePublic(pubPEM)
	if err != nil {
		t.Fatal(err)
	}
	// the same key has the same number, whatever its file looks like: the approval of an export names it (#117)
	odd, err := ParsePublic(bytes.ReplaceAll(append([]byte("recovery.pub of box one\n"), pubPEM...), []byte("\n"), []byte("\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []*rsa.PublicKey{pub, odd} {
		if got, err := SHA256(k); err != nil || got != sum {
			t.Fatalf("SHA256 gives %s, %v; GenerateKey gave %s", got, err, sum)
		}
	}
	secret := []byte("012345678901234567890123456789012345678901234567") // installer keyfile: 48 ASCII digits, no newline
	ct, err := Encrypt(pub, secret)
	if err != nil {
		t.Fatal(err)
	}
	privPEM, _ := os.ReadFile(privPath)
	got, err := Decrypt(privPEM, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("round trip mismatch")
	}
	if _, _, _, err := GenerateKey(dir, ""); err == nil {
		t.Fatal("GenerateKey overwrote an existing key")
	}
}

func TestParsePublicRejectsWeakAndJunk(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	weak := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err := ParsePublic(weak); err == nil {
		t.Fatal("accepted a 2048-bit key")
	}
	if _, err := ParsePublic([]byte("not a key")); err == nil {
		t.Fatal("accepted junk")
	}
	if _, err := ParsePublic(append(weak, []byte("trailing")...)); err == nil {
		t.Fatal("accepted trailing data")
	}
	// one bit over the cap: 2^16384+5 is odd and divisible by 3, so without the cap the prime check passes it at once
	huge := &rsa.PublicKey{N: new(big.Int).Add(new(big.Int).Lsh(big.NewInt(1), 16384), big.NewInt(5)), E: 65537}
	der, err := x509.MarshalPKIXPublicKey(huge)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParsePublic(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})); err == nil || !strings.Contains(err.Error(), "16384-bit cap") {
		t.Fatalf("a 16385-bit key: %v, want the 16384-bit cap", err)
	}
}

// TestOpenSSLInterop proves the installer's exact openssl invocation decrypts
// with Decrypt. Skips when the local openssl lacks OAEP-SHA256 (e.g. LibreSSL).
func TestOpenSSLInterop(t *testing.T) {
	openssl, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl not installed")
	}
	dir := t.TempDir()
	privPath, pubPath, _, err := GenerateKey(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	in := filepath.Join(dir, "luks.key")
	secret := []byte("012345678901234567890123456789012345678901234567")
	os.WriteFile(in, secret, 0o600)
	out := filepath.Join(dir, "recovery.bin")
	cmd := exec.Command(openssl, "pkeyutl", "-encrypt", "-pubin", "-inkey", pubPath,
		"-pkeyopt", "rsa_padding_mode:oaep", "-pkeyopt", "rsa_oaep_md:sha256", "-in", in, "-out", out)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("local openssl can't do OAEP-SHA256: %s", bytes.TrimSpace(msg))
	}
	ct, _ := os.ReadFile(out)
	privPEM, _ := os.ReadFile(privPath)
	got, err := Decrypt(privPEM, ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, secret) {
		t.Fatal("openssl ciphertext did not decrypt to the original key")
	}
}

func TestParsePublicRejectsInvertibleKeys(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 4096)
	enc := func(pk *rsa.PublicKey) []byte {
		der, err := x509.MarshalPKIXPublicKey(pk)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	}
	for _, e := range []int{1, 2, 3} {
		pk := k.PublicKey
		pk.E = e
		if _, err := ParsePublic(enc(&pk)); err == nil {
			t.Errorf("accepted e=%d", e)
		}
	}
	even := k.PublicKey
	even.N = new(big.Int).Lsh(k.Primes[0], 1) // 2*p: even
	even.N.Mul(even.N, k.Primes[1])
	if _, err := ParsePublic(enc(&even)); err == nil {
		t.Error("accepted an even modulus")
	}
	prime := k.PublicKey
	for p := new(big.Int).Lsh(big.NewInt(1), 4095).Add(new(big.Int).Lsh(big.NewInt(1), 4095), big.NewInt(1)); ; p.Add(p, big.NewInt(2)) {
		if p.ProbablyPrime(20) {
			prime.N = p
			break
		}
	}
	if _, err := ParsePublic(enc(&prime)); err == nil {
		t.Error("accepted a prime modulus")
	}
}

func TestGenerateKeyKeepsPublicKey(t *testing.T) {
	dir := t.TempDir()
	priv, pub, _, err := GenerateKey(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(pub)
	os.Remove(priv) // the operator moved recovery.key offline
	if _, _, _, err := GenerateKey(dir, ""); err == nil {
		t.Fatal("GenerateKey replaced recovery.pub")
	}
	if after, _ := os.ReadFile(pub); !bytes.Equal(before, after) {
		t.Fatal("recovery.pub changed")
	}
	if _, err := os.Stat(priv); err == nil {
		t.Fatal("a failed GenerateKey left a private key behind")
	}
}

// TestGenerateKeyRefusesSharedDir: a local user who can change the --out dir, or a directory above it, could swap
// recovery.pub before `agentbox seed` embeds it, so GenerateKey refuses those dirs and writes nothing (#215).
func TestGenerateKeyRefusesSharedDir(t *testing.T) {
	gen := func(t *testing.T, dir, why string) {
		t.Helper()
		_, _, _, err := GenerateKey(dir, "")
		if why == "" && err != nil {
			t.Errorf("GenerateKey(%s): %v", dir, err)
		}
		if why != "" && (err == nil || !strings.Contains(err.Error(), why)) {
			t.Errorf("GenerateKey(%s): %v, want it refused: %s", dir, err, why)
		}
		want := 2 // recovery.key and recovery.pub
		if why != "" {
			want = 0
		}
		if entries, _ := os.ReadDir(dir); len(entries) != want {
			t.Errorf("GenerateKey(%s) left %d files, want %d", dir, len(entries), want)
		}
	}
	mkdir := func(t *testing.T, dir string, mode os.FileMode) string {
		t.Helper()
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, mode); err != nil { // past the umask
			t.Fatal(err)
		}
		r, err := filepath.EvalSymlinks(dir)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	for _, m := range []os.FileMode{0o777, 0o770, 0o702} {
		d := mkdir(t, filepath.Join(t.TempDir(), "keys"), m)
		gen(t, d, d+" is writable by others")
	}
	// a symlink to a private dir, also with a trailing slash, which makes Lstat follow it
	link := filepath.Join(t.TempDir(), "keys")
	if err := os.Symlink(mkdir(t, filepath.Join(t.TempDir(), "private"), 0o700), link); err != nil {
		t.Fatal(err)
	}
	gen(t, link, "not a directory")
	gen(t, link+"/", "not a directory")
	// anyone can rename a fresh dir away from a parent everyone can write to, but not from a sticky one, as /tmp is.
	// Group write above it is let through: macOS volumes often come group-writable.
	shared := mkdir(t, filepath.Join(t.TempDir(), "shared"), 0o777)
	gen(t, filepath.Join(shared, "keys"), shared+" is writable by others")
	gen(t, filepath.Join(mkdir(t, filepath.Join(t.TempDir(), "sticky"), 0o777|os.ModeSticky), "keys"), "")
	gen(t, filepath.Join(mkdir(t, filepath.Join(t.TempDir(), "group"), 0o775), "keys"), "")
	// a symlink on the path: one of the caller's to a private dir passes. One in a dir everyone can write to, which
	// anyone could point elsewhere once the check is done, is refused, and so is a path through a link of the caller's
	// that leads through it (#387)
	privs := []string{}
	for _, n := range []string{"priv1", "priv2"} {
		d := mkdir(t, filepath.Join(t.TempDir(), n), 0o700)
		privs = append(privs, mkdir(t, filepath.Join(d, "keys"), 0o700))
	}
	mine, theirs, hop := filepath.Join(t.TempDir(), "mine"), filepath.Join(shared, "theirs"), filepath.Join(t.TempDir(), "hop")
	for l, target := range map[string]string{mine: filepath.Dir(privs[0]), theirs: filepath.Dir(privs[1]), hop: theirs} {
		if err := os.Symlink(target, l); err != nil {
			t.Fatal(err)
		}
	}
	gen(t, filepath.Join(mine, "keys"), "")
	gen(t, filepath.Join(theirs, "keys"), shared+" is writable by others")
	gen(t, filepath.Join(hop, "keys"), shared+" is writable by others")
	// another owner, of the dir itself or of a directory above it
	euid = func() int { return os.Geteuid() + 1 }
	defer func() { euid = os.Geteuid }()
	top, err := os.MkdirTemp("/tmp", "agentbox-recovery-test-") // its parents are root's, so only the dir itself is not
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(top)
	gen(t, top, fmt.Sprintf("%s is owned by uid %d", top, os.Geteuid()))
	if os.Geteuid() != 0 { // a symlink another user owns, in /tmp, where only its owner can point it elsewhere
		link := top + ".link"
		if err := os.Symlink("/", link); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(link)
		if err := SafeDirs("--out x", link); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("/%s is a symlink owned by uid %d", filepath.Base(link), os.Geteuid())) {
			t.Errorf("SafeDirs(%s): %v, want it refused: a symlink owned by uid %d", link, err, os.Geteuid())
		}
	}
	if os.Geteuid() != 0 { // the dirs above it that root owns pass: the first one the caller owns is refused
		gen(t, filepath.Join(t.TempDir(), "keys"), fmt.Sprintf(" is owned by uid %d,", os.Geteuid()))
	}
}

// TestGenerateKeySyncs: recovery.key and its directory entry reach the disk before recovery.pub exists, and then
// recovery.pub and its entry, so a crash can't leave a recovery.pub for seed to embed without the key that opens its
// recovery.bin. A failed sync leaves neither file, so a retry is not refused (#215).
func TestGenerateKeySyncs(t *testing.T) {
	defer func() { syncFile = (*os.File).Sync }()
	dir := t.TempDir()
	var got []string
	syncFile = func(f *os.File) error {
		_, err := os.Lstat(filepath.Join(dir, "recovery.pub"))
		got = append(got, fmt.Sprintf("%s pub=%v", filepath.Base(f.Name()), err == nil))
		return f.Sync()
	}
	if _, _, _, err := GenerateKey(dir, ""); err != nil {
		t.Fatal(err)
	}
	d := filepath.Base(dir)
	if want := []string{"recovery.key pub=false", d + " pub=false", "recovery.pub pub=true", d + " pub=true"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("syncs %q, want %q", got, want)
	}
	for i := range len(got) {
		dir := t.TempDir()
		n := 0
		syncFile = func(f *os.File) error {
			if n++; n == i+1 {
				return errors.New("injected sync failure")
			}
			return f.Sync()
		}
		if _, _, _, err := GenerateKey(dir, ""); err == nil || !strings.Contains(err.Error(), "injected sync failure") {
			t.Errorf("sync %d failing: GenerateKey returned %v", i+1, err)
		}
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("sync %d failing: GenerateKey left %v", i+1, entries)
		}
	}
}
