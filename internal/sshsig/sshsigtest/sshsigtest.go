// Package sshsigtest signs as ssh-keygen -Y sign does, for tests: the box never signs an approval, the laptop's
// ssh-keygen does (ARCHITECTURE.md §5.4).
package sshsigtest

import (
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"strings"

	"golang.org/x/crypto/ssh"
)

// Sign is s's SSHSIG over message under namespace, armored as ssh-keygen writes it: sha512, 70 columns.
func Sign(s ssh.Signer, namespace string, message []byte) (string, error) {
	h := sha512.Sum512(message)
	field := func(b []byte, f []byte) []byte { return append(binary.BigEndian.AppendUint32(b, uint32(len(f))), f...) }
	signed := []byte("SSHSIG")
	for _, f := range [][]byte{[]byte(namespace), nil, []byte("sha512"), h[:]} {
		signed = field(signed, f)
	}
	sig, err := s.Sign(nil, signed)
	if err != nil {
		return "", err
	}
	blob := binary.BigEndian.AppendUint32([]byte("SSHSIG"), 1)
	for _, f := range [][]byte{s.PublicKey().Marshal(), []byte(namespace), nil, []byte("sha512"), ssh.Marshal(sig)} {
		blob = field(blob, f)
	}
	return Armor(blob), nil
}

// Armor is blob in an SSH SIGNATURE armor, in lines of 70.
func Armor(blob []byte) string {
	b64 := base64.StdEncoding.EncodeToString(blob)
	var out strings.Builder
	out.WriteString("-----BEGIN SSH SIGNATURE-----\n")
	for len(b64) > 70 {
		out.WriteString(b64[:70] + "\n")
		b64 = b64[70:]
	}
	out.WriteString(b64 + "\n-----END SSH SIGNATURE-----\n")
	return out.String()
}
