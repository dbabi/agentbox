package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"

	"agentbox/internal/sshsig/sshsigtest"

	"golang.org/x/crypto/ssh"
)

const (
	v1    = "agentbox-approve-v1"
	batch = "agentbox-approve-batch-v1"
)

func read(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// pub is a .pub file's key, whatever its type: Verify must refuse a signature by a key ParseKey refuses even when the
// key is in its list.
func pub(t testing.TB, name string) ssh.PublicKey {
	t.Helper()
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(read(t, name)))
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return k
}

func blobOf(t testing.TB, armored string) []byte {
	t.Helper()
	l := strings.Split(strings.TrimSpace(armored), "\n")
	b, err := base64.StdEncoding.DecodeString(strings.Join(l[1:len(l)-1], ""))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// #24: ssh-keygen -Y sign's output (OpenSSH 10.5p1, testdata/gen/mktestdata.sh) for both key types verifies under its
// namespace and names its key; each negative is refused, and ErrUnknownKey only for a sound signature by another key.
func TestVerifyVectors(t *testing.T) {
	msg := []byte(read(t, "message"))
	ed, sk := pub(t, "ed25519.pub"), pub(t, "sk.pub")
	keys := []ssh.PublicKey{sk, ed}
	cases := []struct {
		name, sig, ns string
		keys          []ssh.PublicKey
		want          int
		err           error
	}{
		{"ed25519", "ed25519.sig", v1, keys, 1, nil},
		{"sk-ssh-ed25519, touched", "sk.sig", v1, keys, 0, nil},
		{"ed25519 under the batch namespace", "ed25519-batch.sig", batch, keys, 1, nil},
		{"sk under the batch namespace", "sk-batch.sig", batch, keys, 0, nil},
		{"control: a file signature under file", "ed25519-file.sig", "file", keys, 1, nil},
		{"control: another key, in the list", "other.sig", v1, []ssh.PublicKey{pub(t, "other.pub")}, 0, nil},
		{"a batch signature for a single op", "ed25519-batch.sig", v1, keys, -1, errBad},
		{"a single op's signature for a batch", "ed25519.sig", batch, keys, -1, errBad},
		{"sk: a batch signature for a single op", "sk-batch.sig", v1, keys, -1, errBad},
		{"sk: a single op's signature for a batch", "sk.sig", batch, keys, -1, errBad},
		{"ed25519, namespace file", "ed25519-file.sig", v1, keys, -1, errBad},
		{"ed25519, namespace git", "ed25519-git.sig", v1, keys, -1, errBad},
		{"sk, namespace file", "sk-file.sig", v1, keys, -1, errBad},
		{"sk, namespace git", "sk-git.sig", batch, keys, -1, errBad},
		{"sk, no touch (user verification only)", "sk-notouch.sig", v1, []ssh.PublicKey{pub(t, "sk-notouch.pub")}, -1, errBad},
		{"sk, flags 0", "sk-flags0.sig", v1, []ssh.PublicKey{pub(t, "sk-flags0.pub")}, -1, errBad},
		{"another key", "other.sig", v1, keys, -1, ErrUnknownKey},
		{"sha256", "ed25519-sha256.sig", v1, keys, -1, errBad},
		{"ECDSA, its key in the list", "ecdsa.sig", v1, append(keys, pub(t, "ecdsa.pub")), -1, errBad},
		{"ECDSA", "ecdsa.sig", v1, keys, -1, errBad},
		{"RSA, its key in the list", "rsa.sig", v1, append(keys, pub(t, "rsa.pub")), -1, errBad},
		{"a certificate, its key in the list", "cert.sig", v1, append(keys, pub(t, "cert.pub")), -1, errBad},
		{"a certificate, itself in the list", "cert.sig", v1, append(keys, pub(t, "cert-cert.pub")), -1, errBad},
	}
	for _, c := range cases {
		i, err := Verify(read(t, c.sig), c.ns, msg, c.keys)
		if i != c.want || !errors.Is(err, c.err) {
			t.Errorf("%s: %d, %v; want %d, %v", c.name, i, err, c.want, c.err)
		}
	}
	if i, err := Verify(read(t, "ed25519.sig"), v1, append(msg, '\n'), keys); i != -1 || !errors.Is(err, errBad) {
		t.Errorf("H with a newline: %d, %v", i, err)
	}
}

// #24: OpenSSH's own regress/unittests/sshsig vectors (testdata/openssh): its ed25519 and ed25519-sk signatures verify,
// every other type is refused, and none is ErrUnknownKey.
func TestVerifyOpenSSH(t *testing.T) {
	ns, msg := read(t, "openssh/namespace"), []byte(read(t, "openssh/signed-data"))
	for _, c := range []struct {
		name string
		ok   bool
	}{{"ed25519", true}, {"ed25519_sk", true}, {"rsa", false}, {"ecdsa", false}, {"ecdsa_sk", false}, {"ecdsa_sk_webauthn", false},
		{"mldsa44-ed25519", false}} {
		keys := []ssh.PublicKey{pub(t, "openssh/ed25519.pub"), pub(t, "openssh/ed25519_sk.pub")}
		if k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(read(t, "openssh/"+c.name+".pub"))); err == nil {
			keys = append(keys, k)
		}
		i, err := Verify(read(t, "openssh/"+c.name+".sig"), ns, msg, keys)
		if c.ok != (err == nil) || errors.Is(err, ErrUnknownKey) || err == nil && keys[i].Type() != pub(t, "openssh/"+c.name+".pub").Type() {
			t.Errorf("%s: %d, %v", c.name, i, err)
		}
	}
}

// #24: a flipped byte anywhere in the blob, bytes after the signature or around the armor, a CR, and an armor over
// 1 KiB are refused.
func TestVerifyMangled(t *testing.T) {
	msg, keys := []byte(read(t, "message")), []ssh.PublicKey{pub(t, "ed25519.pub"), pub(t, "sk.pub")}
	for _, name := range []string{"ed25519.sig", "sk.sig"} {
		good := read(t, name)
		blob := blobOf(t, good)
		for i := range blob {
			for _, bit := range []byte{0x01, 0x80} {
				b := bytes.Clone(blob)
				b[i] ^= bit
				if _, err := Verify(sshsigtest.Armor(b), v1, msg, keys); err == nil {
					t.Errorf("%s: byte %d ^ %#x verifies", name, i, bit)
				}
			}
		}
		for what, s := range map[string]string{
			"a byte after the signature": sshsigtest.Armor(append(bytes.Clone(blob), 0)),
			"text before the armor":      "x\n" + good,
			"text after the armor":       good + "x\n",
			"a second newline":           good + "\n",
			"CRLF":                       strings.ReplaceAll(good, "\n", "\r\n"),
			"a CR in a base64 line":      good[:len(begin)+11] + "\r" + good[len(begin)+11:],
			"a space in the base64":      strings.Replace(good, "\n", " \n", 2),
			"no END line":                strings.TrimSuffix(good, end+"\n"),
		} {
			if _, err := Verify(s, v1, msg, keys); !errors.Is(err, errBad) {
				t.Errorf("%s, %s: %v", name, what, err)
			}
		}
		if _, err := Verify(strings.TrimSuffix(good, "\n"), v1, msg, keys); err != nil {
			t.Errorf("%s with no final newline: %v", name, err)
		}
	}
	if _, err := Verify(begin+"\n"+strings.Repeat("AAAA", 260)+"\n"+end, v1, msg, keys); !errors.Is(err, errBad) {
		t.Errorf("an armor over 1 KiB: %v", err)
	}
	// a sound signature by an sk key with a long application string: under the cap it verifies, over it it doesn't
	for _, c := range []struct {
		app int
		ok  bool
	}{{100, true}, {700, false}} {
		k, a := skSign(t, c.app, msg)
		if _, err := Verify(a, v1, msg, []ssh.PublicKey{k}); (err == nil) != c.ok || c.ok != (len(a) <= MaxArmored) {
			t.Errorf("an sk key with a %d-byte application, a %d-byte armor: %v", c.app, len(a), err)
		}
	}
}

// skSign is an sk-ssh-ed25519@openssh.com key whose application string has app bytes, and its touched SSHSIG over msg,
// made as a security key makes one (testdata/gen/skprov).
func skSign(t *testing.T, app int, msg []byte) (ssh.PublicKey, string) {
	pubk, priv, _ := ed25519.GenerateKey(rand.Reader)
	application := "ssh:" + strings.Repeat("a", app-4)
	k, err := ssh.ParsePublicKey(ssh.Marshal(struct{ Type, Key, App string }{ssh.KeyAlgoSKED25519, string(pubk), application}))
	if err != nil {
		t.Fatal(err)
	}
	field := func(b, f []byte) []byte { return append(binary.BigEndian.AppendUint32(b, uint32(len(f))), f...) }
	h := sha512.Sum512(msg)
	signed := []byte(magic)
	for _, f := range [][]byte{[]byte(v1), nil, []byte("sha512"), h[:]} {
		signed = field(signed, f)
	}
	ah, dh := sha256.Sum256([]byte(application)), sha256.Sum256(signed)
	buf := append(append(ah[:], presence, 0, 0, 0, 1), dh[:]...)
	sig := ssh.Marshal(struct {
		Format string
		Sig    []byte
		Flags  byte
		Count  uint32
	}{ssh.KeyAlgoSKED25519, ed25519.Sign(priv, buf), presence, 1})
	blob := binary.BigEndian.AppendUint32([]byte(magic), 1)
	for _, f := range [][]byte{k.Marshal(), []byte(v1), nil, []byte("sha512"), sig} {
		blob = field(blob, f)
	}
	return k, sshsigtest.Armor(blob)
}

// #24: each field Verify checks, in a blob that is otherwise sound and signed: version 1, an empty reserved field,
// sha512, the exact namespace; the version, which the signed data leaves out, is checked too.
func TestVerifyFields(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := ssh.NewSignerFromKey(priv)
	msg := []byte("5e4c0fd10b0e1ed9b4a3a4bfc2e07c0b3a0c7d6f2d43fbc9e4b1c3a3f0a9d6e2")
	keys := []ssh.PublicKey{s.PublicKey()}
	build := func(version uint32, ns, reserved, alg string, after ...byte) string {
		h := sha512.Sum512(msg) // whatever alg names: only Verify's own check refuses another name
		field := func(b, f []byte) []byte { return append(binary.BigEndian.AppendUint32(b, uint32(len(f))), f...) }
		signed := []byte(magic)
		for _, f := range [][]byte{[]byte(ns), []byte(reserved), []byte(alg), h[:]} {
			signed = field(signed, f)
		}
		sig, _ := s.Sign(nil, signed)
		blob := binary.BigEndian.AppendUint32([]byte(magic), version)
		for _, f := range [][]byte{s.PublicKey().Marshal(), []byte(ns), []byte(reserved), []byte(alg), append(ssh.Marshal(sig), after...)} {
			blob = field(blob, f)
		}
		return sshsigtest.Armor(blob)
	}
	if i, err := Verify(build(1, v1, "", "sha512"), v1, msg, keys); i != 0 || err != nil {
		t.Fatalf("control: %d, %v", i, err)
	}
	for what, a := range map[string]string{"version 2": build(2, v1, "", "sha512"), "version 0": build(0, v1, "", "sha512"),
		"a reserved field": build(1, v1, "x", "sha512"), "SHA512": build(1, v1, "", "SHA512"), "sha256": build(1, v1, "", "sha256"),
		"a namespace prefix": build(1, v1+"x", "", "sha512"), "a byte after the ed25519 signature": build(1, v1, "", "sha512", 0)} {
		if _, err := Verify(a, v1, msg, keys); !errors.Is(err, errBad) {
			t.Errorf("%s: %v", what, err)
		}
	}
	sig, err := sshsigtest.Sign(s, v1, msg)
	if i, verr := Verify(sig, v1, msg, keys); err != nil || i != 0 || verr != nil {
		t.Errorf("sshsigtest.Sign: %d, %v, %v", i, err, verr)
	}
}

// #24: ParseKey takes <type> <base64> [comment] for the two approver key types and drops the comment; it refuses
// options, certificates, other types, a key that doesn't parse whole or as its type, and a key over 512 bytes.
func TestParseKey(t *testing.T) {
	for _, name := range []string{"ed25519.pub", "sk.pub", "openssh/ed25519_sk.pub"} {
		line := strings.TrimSuffix(read(t, name), "\n")
		k, err := ParseKey(line)
		f := strings.Fields(line)
		if err != nil || Line(k) != f[0]+" "+f[1] {
			t.Errorf("%s: %v, %v", name, k, err)
		}
		if k2, err := ParseKey(f[0] + " " + f[1]); err != nil || !bytes.Equal(k2.Marshal(), k.Marshal()) {
			t.Errorf("%s with no comment: %v", name, err)
		}
	}
	ed := strings.Fields(read(t, "ed25519.pub"))
	sk := strings.Fields(read(t, "sk.pub"))
	edBlob, _ := base64.StdEncoding.DecodeString(ed[1])
	skKey := func(app int) string { // an sk-ssh-ed25519 key whose application string has app bytes
		b := ssh.Marshal(struct {
			Type, Key, App string
		}{ssh.KeyAlgoSKED25519, string(make([]byte, 32)), "ssh:" + strings.Repeat("a", app-4)})
		return ssh.KeyAlgoSKED25519 + " " + base64.StdEncoding.EncodeToString(b)
	}
	if k, err := ParseKey(skKey(512 - 70)); err != nil || len(k.Marshal()) != 512 {
		t.Errorf("a 512-byte key: %v", err)
	}
	for what, line := range map[string]string{
		"a 513-byte key":               skKey(513 - 70),
		"ECDSA":                        read(t, "ecdsa.pub"),
		"RSA":                          read(t, "rsa.pub"),
		"a certificate":                read(t, "cert-cert.pub"),
		"options":                      `command="x" ` + strings.Join(ed, " "),
		"no-pty":                       "no-pty " + strings.Join(ed, " "),
		"no key":                       ed[0],
		"a tab":                        ed[0] + "\t" + ed[1],
		"two spaces":                   ed[0] + "  " + ed[1],
		"the type of the other kind":   sk[0] + " " + ed[1],
		"trailing bytes in the blob":   ed[0] + " " + base64.StdEncoding.EncodeToString(append(bytes.Clone(edBlob), 0)),
		"unpadded base64":              sk[0] + " " + strings.TrimRight(sk[1], "="),
		"non-zero padding bits":        ed[0] + " " + ed[1][:len(ed[1])-2] + "F=",
		"a line with a newline":        strings.Join(ed[:2], " ") + "\n",
		"a CR in the comment":          strings.Join(ed[:2], " ") + " a\rb",
		"the type in another case":     "SSH-ED25519 " + ed[1],
		"an empty line":                "",
		"a cut key":                    ed[0] + " " + ed[1][:20],
		"the OpenSSH regress ECDSA-SK": read(t, "openssh/ecdsa_sk.pub"),
	} {
		if _, err := ParseKey(line); err == nil {
			t.Errorf("%s: accepted", what)
		}
	}
}

// FuzzVerify (#24) feeds Verify and ParseKey any armor, namespace and key line. Neither panics; a key ParseKey takes
// is at most 512 bytes and round-trips through Line; Verify accepts only a 1 KiB armor and names a key it was given,
// whose signature over the message ssh-keygen's verifier would take.
func FuzzVerify(f *testing.F) {
	msg := read(f, "message")
	for _, s := range []string{"ed25519.sig", "sk.sig", "sk-notouch.sig", "cert.sig", "rsa.sig", "ed25519-sha256.sig", "other.sig"} {
		f.Add(read(f, s), v1, msg, strings.TrimSpace(read(f, "ed25519.pub")))
	}
	f.Add(read(f, "sk-batch.sig"), batch, msg, strings.TrimSpace(read(f, "sk.pub")))
	f.Add(read(f, "openssh/ed25519_sk.sig"), "unittest", read(f, "openssh/signed-data"), strings.TrimSpace(read(f, "openssh/ed25519_sk.pub")))
	f.Fuzz(func(t *testing.T, armored, ns, msg, line string) {
		var keys []ssh.PublicKey
		if k, err := ParseKey(line); err == nil {
			if len(k.Marshal()) > MaxKey {
				t.Fatalf("ParseKey took a %d-byte key", len(k.Marshal()))
			}
			k2, err := ParseKey(Line(k))
			if err != nil || !bytes.Equal(k2.Marshal(), k.Marshal()) {
				t.Fatalf("Line does not round-trip: %v", err)
			}
			keys = append(keys, k)
		}
		keys = append(keys, pub(t, "ed25519.pub"), pub(t, "sk.pub"))
		i, err := Verify(armored, ns, []byte(msg), keys)
		if err != nil {
			if i != -1 {
				t.Fatalf("an error with index %d", i)
			}
			return
		}
		if len(armored) > MaxArmored || i < 0 || i >= len(keys) || !strings.HasPrefix(armored, begin+"\n") {
			t.Fatalf("accepted %q as key %d", armored, i)
		}
		if !bytes.Contains(blobOf(t, armored), keys[i].Marshal()) {
			t.Fatalf("key %d is not in the blob", i)
		}
	})
}
