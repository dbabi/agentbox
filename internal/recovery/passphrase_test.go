package recovery

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// TestUnlock: only the right passphrase opens a key. One without a passphrase comes back as it is, unasked. A damaged file,
// and one whose passphrase was set in another way, is refused before anyone types.
func TestUnlock(t *testing.T) {
	defer func(n int) { rounds = n }(rounds)
	rounds = 1
	k, err := rsa.GenerateKey(rand.Reader, 2048) // the form, not the size, is under test
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	plain := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	b, err := lock(bytes.Clone(der), "right")
	if err != nil {
		t.Fatal(err)
	}
	if nullPRF := []byte("\x30\x0c\x06\x08\x2a\x86\x48\x86\xf7\x0d\x02\x09\x05\x00"); !bytes.Contains(b, nullPRF) {
		t.Errorf("no HMAC-SHA256 with NULL parameters, as RFC 8018 has it, in %x", b[:120])
	}
	asked := 0
	unlock := func(b []byte, typed string) ([]byte, error) {
		return Unlock(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: b}), func() (string, error) { asked++; return typed, nil })
	}
	if got, err := unlock(b, "right"); err != nil || !bytes.Equal(got, plain) || asked != 1 {
		t.Fatalf("the right passphrase: %v, asked %d times, the same key %v", err, asked, bytes.Equal(got, plain))
	}
	for i := range 3000 { // one in 16 leaves noise that ends as padding can
		if got, err := unlock(b, fmt.Sprint("wrong", i)); err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
			t.Fatalf("a wrong passphrase: %v, %q", err, got)
		}
	}
	var short lockedKey
	if _, err := asn1.Unmarshal(b, &short); err != nil {
		t.Fatal(err)
	}
	short.Key = short.Key[:16] // most noise says that more than these 16 bytes are padding
	c, _ := asn1.Marshal(short)
	for i := range 20 {
		if _, err := unlock(c, fmt.Sprint("wrong", i)); err == nil || !strings.Contains(err.Error(), "wrong passphrase") {
			t.Errorf("a key of 16 bytes: %v", err)
		}
	}
	if _, err := Unlock(pem.EncodeToMemory(&pem.Block{Type: "ENCRYPTED PRIVATE KEY", Bytes: b}), func() (string, error) { return "right", errors.New("no terminal") }); err == nil || err.Error() != "no terminal" {
		t.Errorf("nobody typed: %v", err)
	}
	asked = 0
	for _, b := range [][]byte{plain, []byte("junk"), nil} { // what has no passphrase is Decrypt's to judge
		if got, err := Unlock(b, func() (string, error) { asked++; return "", nil }); err != nil || !bytes.Equal(got, b) || asked != 0 {
			t.Errorf("%.40q: %v, asked %d times, %.40q", b, err, asked, got)
		}
	}
	other := asn1.ObjectIdentifier{1, 2, 3}
	for name, change := range map[string]func(l *lockedKey){
		"another scheme":     func(l *lockedKey) { l.Alg.ID = other },
		"another KDF":        func(l *lockedKey) { l.Alg.Params.KDF.ID = other },
		"another PRF":        func(l *lockedKey) { l.Alg.Params.KDF.Params.PRF.ID = other },
		"another cipher":     func(l *lockedKey) { l.Alg.Params.Cipher.ID = other },
		"a short IV":         func(l *lockedKey) { l.Alg.Params.Cipher.Params = l.Alg.Params.Cipher.Params[:15] },
		"no rounds":          func(l *lockedKey) { l.Alg.Params.KDF.Params.Rounds = 0 },
		"too many rounds":    func(l *lockedKey) { l.Alg.Params.KDF.Params.Rounds = maxRounds + 1 },
		"no key":             func(l *lockedKey) { l.Key = nil },
		"a key of odd bytes": func(l *lockedKey) { l.Key = l.Key[:17] },
	} {
		var l lockedKey
		if _, err := asn1.Unmarshal(b, &l); err != nil {
			t.Fatal(err)
		}
		change(&l)
		c, err := asn1.Marshal(l)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := unlock(c, "right"); err == nil || !strings.Contains(err.Error(), "damaged") || asked != 0 {
			t.Errorf("%s: %v, asked %d times", name, err, asked)
		}
	}
	for name, c := range map[string][]byte{"cut short": b[:len(b)-1], "a byte too many": append(bytes.Clone(b), 0), "empty": {}} {
		if _, err := unlock(c, "right"); err == nil || !strings.Contains(err.Error(), "damaged") || asked != 0 {
			t.Errorf("%s: %v, asked %d times", name, err, asked)
		}
	}
}
