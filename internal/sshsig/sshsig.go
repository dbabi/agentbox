// Package sshsig verifies an approval's SSH signature (ARCHITECTURE.md §5.4): an OpenSSH SSHSIG (PROTOCOL.sshsig) over
// H's hex, under one namespace, by one of the approvers' keys. It takes ssh-ed25519 and sk-ssh-ed25519@openssh.com keys
// only, sha512 only, and nothing around or after the signature, so one reading of the bytes is the only one.
package sshsig

import (
	"bytes"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	// MaxArmored caps a signature in its armor: auditd keeps no record string over 1 KiB, and the INTENT carries it.
	MaxArmored = 1024
	// MaxKey caps an approver key's wire form, so a signature by it fits under MaxArmored: x/crypto takes an sk key's
	// application string of any length.
	MaxKey = 512
)

const (
	begin    = "-----BEGIN SSH SIGNATURE-----"
	end      = "-----END SSH SIGNATURE-----"
	magic    = "SSHSIG"
	hashAlg  = "sha512"
	presence = 0x01 // a FIDO assertion's user-presence flag
)

// ErrUnknownKey is a signature that parses and holds every rule but is by none of the keys Verify was given.
var ErrUnknownKey = errors.New("sshsig: signed by none of the keys")

var errBad = errors.New("sshsig: not an SSHSIG this box takes")

// Verify reports which of keys made armored, an SSHSIG over message under namespace. armored is the armor alone, at most
// MaxArmored bytes; the blob is version 1 with an empty reserved field, hash sha512 and nothing after its signature.
// The embedded key must be byte-equal to one of keys, of type ssh-ed25519 or sk-ssh-ed25519@openssh.com (no
// certificate). An sk key's signature must carry the user-presence flag. ErrUnknownKey is returned only for a blob
// that holds all that with a key not in keys; every other refusal is another error.
func Verify(armored, namespace string, message []byte, keys []ssh.PublicKey) (int, error) {
	blob, err := dearmor(armored)
	if err != nil {
		return -1, err
	}
	r := reader{b: blob}
	if string(r.next(len(magic))) != magic || r.u32() != 1 {
		return -1, errBad
	}
	pub, ns, reserved, alg, sigb := r.str(), r.str(), r.str(), r.str(), r.str()
	if r.bad || len(r.b) != 0 || string(ns) != namespace || len(reserved) != 0 || string(alg) != hashAlg {
		return -1, errBad
	}
	k, err := ssh.ParsePublicKey(pub)
	if err != nil || !allowed(k.Type()) {
		return -1, errBad
	}
	i := -1
	for j, x := range keys {
		if bytes.Equal(x.Marshal(), pub) {
			i = j
			break
		}
	}
	if i < 0 {
		return -1, ErrUnknownKey
	}
	var sig ssh.Signature
	if ssh.Unmarshal(sigb, &sig) != nil { // k.Verify checks its format
		return -1, errBad
	}
	switch {
	case k.Type() == ssh.KeyAlgoED25519 && len(sig.Rest) != 0:
		return -1, errBad
	// flags, then the counter; x/crypto v0.59.0 checks presence too, but the rule is this box's
	case k.Type() == ssh.KeyAlgoSKED25519 && (len(sig.Rest) != 5 || sig.Rest[0]&presence == 0):
		return -1, errBad
	}
	// PROTOCOL.sshsig's signed data: the magic, the namespace, the reserved field, the hash and H(message)
	h := sha512.Sum512(message)
	var signed []byte
	signed = append(signed, magic...)
	for _, f := range [][]byte{ns, reserved, alg, h[:]} {
		signed = binary.BigEndian.AppendUint32(signed, uint32(len(f)))
		signed = append(signed, f...)
	}
	if k.Verify(signed, &sig) != nil {
		return -1, errBad
	}
	return i, nil
}

// ParseKey reads an approver key line, <type> <base64> [comment], into its key, dropping the comment. It refuses
// options, certificates, any type but ssh-ed25519 and sk-ssh-ed25519@openssh.com, a key that doesn't parse whole, one
// over MaxKey bytes, and a line break anywhere.
func ParseKey(line string) (ssh.PublicKey, error) {
	f := strings.SplitN(line, " ", 3)
	if len(f) < 2 || !allowed(f[0]) || strings.ContainsAny(line, "\r\n") { // one line: base64 decoding skips CR and LF
		return nil, errors.New("sshsig: not an ssh-ed25519 or sk-ssh-ed25519@openssh.com key line")
	}
	b, err := base64.StdEncoding.Strict().DecodeString(f[1])
	if err != nil || len(b) > MaxKey {
		return nil, errors.New("sshsig: the key is not strict base64 of at most 512 bytes")
	}
	k, err := ssh.ParsePublicKey(b)
	if err != nil || k.Type() != f[0] { // ParsePublicKey refuses trailing bytes
		return nil, errors.New("sshsig: the key does not parse as its type")
	}
	return k, nil
}

// Line is k as an approver key line with no comment: <type> <base64>.
func Line(k ssh.PublicKey) string {
	return k.Type() + " " + base64.StdEncoding.EncodeToString(k.Marshal())
}

func allowed(typ string) bool { return typ == ssh.KeyAlgoED25519 || typ == ssh.KeyAlgoSKED25519 }

// dearmor is the blob of an armor: the BEGIN line, base64 lines, the END line, and at most one newline after it.
func dearmor(s string) ([]byte, error) {
	if len(s) > MaxArmored {
		return nil, errBad
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) < 3 || lines[0] != begin || lines[len(lines)-1] != end {
		return nil, errBad
	}
	body := strings.Join(lines[1:len(lines)-1], "")
	if strings.Contains(body, "\r") { // base64 decoding skips it
		return nil, errBad
	}
	return base64.StdEncoding.Strict().DecodeString(body)
}

// reader takes SSH wire fields off b; bad is set once a field runs past the end.
type reader struct {
	b   []byte
	bad bool
}

func (r *reader) next(n int) []byte {
	if n < 0 || n > len(r.b) {
		r.bad, r.b = true, nil
		return nil
	}
	x := r.b[:n]
	r.b = r.b[n:]
	return x
}

func (r *reader) u32() uint32 {
	x := r.next(4)
	if x == nil {
		return 0
	}
	return binary.BigEndian.Uint32(x)
}

func (r *reader) str() []byte { return r.next(int(r.u32())) }
