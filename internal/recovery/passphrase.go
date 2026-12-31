package recovery

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
)

// A recovery.key with a passphrase is PKCS#8's ENCRYPTED PRIVATE KEY (RFC 5958), made as PKCS#5 v2.1 (RFC 8018) says:
// PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC. OpenSSL and the LibreSSL of macOS read this form, so the disk can be
// opened without agentbox.
var (
	oidPBES2      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 13}
	oidPBKDF2     = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 5, 12}
	oidHMACSHA256 = asn1.ObjectIdentifier{1, 2, 840, 113549, 2, 9}
	oidAES256CBC  = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 1, 42}
)

// rounds makes one guess at a passphrase take about 0.2 s on a laptop of 2026. Tests lower it.
var rounds = 2_000_000

// maxRounds takes about 20 s there. More in a damaged file would look like a hang.
const maxRounds = 200_000_000

type algorithm[T any] struct {
	ID     asn1.ObjectIdentifier
	Params T
}

type lockedKey struct {
	Alg algorithm[struct {
		KDF algorithm[struct {
			Salt   []byte
			Rounds int
			PRF    algorithm[asn1.RawValue]
		}]
		Cipher algorithm[[]byte] // its IV
	}]
	Key []byte
}

func (l *lockedKey) cipher(passphrase string) (cipher.Block, error) {
	p := &l.Alg.Params.KDF.Params
	k, err := pbkdf2.Key(sha256.New, passphrase, p.Salt, p.Rounds, 32)
	if err != nil {
		return nil, err
	}
	return aes.NewCipher(k)
}

func lock(der []byte, passphrase string) ([]byte, error) {
	var l lockedKey
	a, iv := &l.Alg.Params, make([]byte, aes.BlockSize)
	l.Alg.ID, a.KDF.ID, a.KDF.Params.PRF.ID, a.Cipher.ID = oidPBES2, oidPBKDF2, oidHMACSHA256, oidAES256CBC
	a.KDF.Params.Salt, a.KDF.Params.Rounds, a.KDF.Params.PRF.Params, a.Cipher.Params = make([]byte, 16), rounds, asn1.NullRawValue, iv
	rand.Read(a.KDF.Params.Salt)
	rand.Read(iv)
	c, err := l.cipher(passphrase)
	if err != nil {
		return nil, err
	}
	pad := aes.BlockSize - len(der)%aes.BlockSize
	l.Key = append(bytes.Clone(der), bytes.Repeat([]byte{byte(pad)}, pad)...)
	cipher.NewCBCEncrypter(c, iv).CryptBlocks(l.Key, l.Key)
	return asn1.Marshal(l)
}

// Unlock is the recovery key privPEM without its passphrase, which ask gives. A key that has none comes back as it is, and
// ask isn't called.
func Unlock(privPEM []byte, ask func() (string, error)) ([]byte, error) {
	block, _ := pem.Decode(privPEM)
	if block == nil || block.Type != "ENCRYPTED PRIVATE KEY" {
		return privPEM, nil
	}
	var l lockedKey
	rest, err := asn1.Unmarshal(block.Bytes, &l)
	a := &l.Alg.Params
	if err != nil || len(rest) > 0 || !l.Alg.ID.Equal(oidPBES2) || !a.KDF.ID.Equal(oidPBKDF2) || !a.KDF.Params.PRF.ID.Equal(oidHMACSHA256) ||
		!a.Cipher.ID.Equal(oidAES256CBC) || len(a.Cipher.Params) != aes.BlockSize || len(l.Key) == 0 || len(l.Key)%aes.BlockSize != 0 ||
		a.KDF.Params.Rounds < 1 || a.KDF.Params.Rounds > maxRounds {
		return nil, errors.New("recovery private key: damaged, or its passphrase was set in another way than PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC")
	}
	passphrase, err := ask()
	if err != nil {
		return nil, err
	}
	c, err := l.cipher(passphrase)
	if err != nil {
		return nil, err
	}
	cipher.NewCBCDecrypter(c, a.Cipher.Params).CryptBlocks(l.Key, l.Key)
	defer clear(l.Key)
	n := len(l.Key) - int(l.Key[len(l.Key)-1]) // without the padding, whose bytes each hold its length
	if n < 0 {
		n = 0
	}
	// a wrong passphrase gives noise, and an RSA key's numbers have to fit together
	if _, err := x509.ParsePKCS8PrivateKey(l.Key[:n]); err != nil {
		return nil, errors.New("recovery private key: wrong passphrase")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: l.Key[:n]}), nil
}
