// Package recovery manages the offline LUKS recovery key pair.
//
// The installer encrypts the random LUKS keyfile to the RSA public key with
// RSA-OAEP-SHA256 (openssl pkeyutl -pkeyopt rsa_padding_mode:oaep -pkeyopt
// rsa_oaep_md:sha256, which also uses SHA-256 for MGF1). The private key never
// leaves the operator's machine.
package recovery

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// MinBits is the minimum accepted recovery key size.
const MinBits = 4096

// syncFile is (*os.File).Sync; tests record the order of the syncs and fail one.
var syncFile = (*os.File).Sync

// GenerateKey writes recovery.key (PKCS#8, mode 0600) and recovery.pub (PKIX) into dir, each synced to disk with its
// directory entry, and returns recovery.pub's SHA-256 in hex, as `shasum -a 256` prints it. It refuses a dir another
// local user could change (PrivateDir) and an existing key file, and removes what it wrote if it fails.
func GenerateKey(dir string) (privPath, pubPath, pubSHA256 string, err error) {
	privPath = filepath.Join(dir, "recovery.key")
	pubPath = filepath.Join(dir, "recovery.pub")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", "", "", err
	}
	// another local user who can change dir could swap recovery.pub before `agentbox seed` reads it
	if err := PrivateDir(dir); err != nil {
		return "", "", "", err
	}
	for _, p := range []string{privPath, pubPath} { // recovery.key is moved offline, so recovery.pub alone must not be replaced
		if _, err := os.Lstat(p); err == nil {
			return "", "", "", fmt.Errorf("%s already exists; refusing to overwrite recovery key material", p)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, MinBits)
	if err != nil {
		return "", "", "", err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", "", err
	}
	defer clear(privDER) // shortcut: the key's big.Int limbs and pem.Encode's buffers can't be scrubbed
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return "", "", "", err
	}
	pub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	// recovery.key and its entry are on disk before recovery.pub exists: a crash can't leave a recovery.pub for seed
	// to embed without the key that opens its recovery.bin
	if err := writeSynced(privPath, 0o600, func(f *os.File) error {
		return pem.Encode(f, &pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	}); err != nil {
		return "", "", "", err
	}
	if err := writeSynced(pubPath, 0o644, func(f *os.File) error { _, err := f.Write(pub); return err }); err != nil {
		os.Remove(privPath) // created above by this call; a lone private key would block every retry
		return "", "", "", err
	}
	return privPath, pubPath, fmt.Sprintf("%x", sha256.Sum256(pub)), nil
}

// writeSynced creates p, O_EXCL so it never clobbers a file made since GenerateKey's check, fills it with write, then
// syncs it and its directory entry. It removes p if any step fails.
func writeSynced(p string, mode os.FileMode, write func(*os.File) error) error {
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if err = write(f); err == nil {
		err = syncFile(f)
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = syncDir(filepath.Dir(p))
	}
	if err != nil {
		os.Remove(p)
	}
	return err
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return syncFile(d)
}

// euid is os.Geteuid; tests stand in another owner.
var euid = os.Geteuid

// PrivateDir refuses an --out dir that another local user could change before what is written there is read back:
// recovery.pub before `agentbox seed` embeds it (#215), and the seed before its ISO is built (#218). dir must be a real
// directory of the caller's with no group or other write. Each directory above it, with symlinks resolved, must be
// root's or the caller's, and not writable by everyone unless it is sticky, as /tmp is: whoever can write there can
// rename dir away and put another in its place.
// shortcut: group write above dir is let through, because macOS volumes often come group-writable (staff); so are
// macOS ACLs and a symlink on dir's path that another user can swap. keygen and seed print recovery.pub's SHA-256, so a
// swapped key still shows. Tighten it if keygen or seed must run on shared machines.
func PrivateDir(dir string) error {
	fi, err := os.Lstat(filepath.Clean(dir)) // Clean: a trailing slash makes Lstat follow a symlink
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("--out %s: not a directory (a symlink to one is refused too)", dir)
	}
	res, err := filepath.Abs(dir)
	if err == nil {
		res, err = filepath.EvalSymlinks(res)
	}
	if err != nil {
		return err
	}
	if err := SafeDirs("--out "+dir, filepath.Dir(res)); err != nil {
		return err
	}
	return badDir("--out "+dir, dir, fi, true)
}

// SafeDirs refuses dir if it, or a directory above it, with symlinks resolved, is neither root's nor the caller's, or
// everyone can write to it and it is not sticky: whoever can write there can rename what is below it away and put
// another in its place. PrivateDir checks the directories above --out with it, and seed the directory of --iso, whose
// ISO another user could swap before it is copied to a stick (#387). what names the flag and path in the error.
// shortcut: as above --out (PrivateDir), group write is let through, and so are ACLs and a symlink on the path that
// another user can swap. Ubuntu gives each user a group of their own; on macOS a group-writable dir trusts every
// account in staff. Tighten it if seed must run on shared machines.
func SafeDirs(what, dir string) error {
	p, err := filepath.Abs(dir)
	if err == nil {
		p, err = filepath.EvalSymlinks(p)
	}
	if err != nil {
		return err
	}
	for ; ; p = filepath.Dir(p) {
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		if err := badDir(what, p, fi, false); err != nil {
			return err
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// badDir refuses p unless the caller or root owns it, and no one else can write to it. The caller's own --out dir
// (self) must be theirs, with no group write either; a directory above it may be sticky.
func badDir(what, p string, fi os.FileInfo, self bool) error {
	u, m := int(fi.Sys().(*syscall.Stat_t).Uid), fi.Mode()
	if u != euid() && (self || u != 0) {
		return fmt.Errorf("%s: %s is owned by uid %d, not by you or root: use a directory of your own (mktemp -d makes one)", what, p, u)
	}
	if (self && m.Perm()&0o022 != 0) || (!self && m.Perm()&0o002 != 0 && m&os.ModeSticky == 0) {
		return fmt.Errorf("%s: %s is writable by others (%v): use a directory of your own (mktemp -d makes one)", what, p, m)
	}
	return nil
}

// ParsePublic parses a PKIX PEM RSA public key of at least MinBits.
func ParsePublic(pemBytes []byte) (*rsa.PublicKey, error) {
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, errors.New("recovery public key: expected a PEM \"PUBLIC KEY\" block")
	}
	if len(trimSpace(rest)) != 0 {
		return nil, errors.New("recovery public key: unexpected data after the PEM block")
	}
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("recovery public key: %w", err)
	}
	rk, ok := k.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("recovery public key: must be RSA")
	}
	if rk.N.BitLen() > 16384 {
		return nil, fmt.Errorf("recovery public key: %d bits is above the 16384-bit cap", rk.N.BitLen())
	}
	if rk.N.BitLen() < MinBits {
		return nil, fmt.Errorf("recovery public key: %d bits, need at least %d", rk.N.BitLen(), MinBits)
	}
	// e=1 makes RSA the identity, and an even or prime modulus is trivially invertible: recovery.bin would then
	// expose the LUKS key to anyone who reads /bootpart.
	if rk.E != 65537 || rk.N.Bit(0) == 0 || rk.N.ProbablyPrime(20) {
		return nil, errors.New("recovery public key: need e=65537 and an odd composite modulus")
	}
	return rk, nil
}

// Encrypt is the Go equivalent of the installer's openssl call (used in tests).
func Encrypt(pub *rsa.PublicKey, plaintext []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plaintext, nil)
}

// Decrypt recovers the LUKS keyfile from recovery.bin.
func Decrypt(privPEM, ciphertext []byte) ([]byte, error) {
	block, _ := pem.Decode(privPEM)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("recovery private key: expected a PEM \"PRIVATE KEY\" block")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	clear(block.Bytes) // the key's DER; shortcut: the parsed key's big.Int limbs can't be scrubbed
	if err != nil {
		return nil, fmt.Errorf("recovery private key: %w", err)
	}
	rk, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("recovery private key: must be RSA")
	}
	return rsa.DecryptOAEP(sha256.New(), nil, rk, ciphertext, nil)
}

func trimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	return b
}
