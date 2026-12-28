// Package export is the file of `agentbox export` (ARCHITECTURE.md §3.2, #117), as the box writes it and `agentbox import` reads it.
//
// The file is encrypted to an RSA public key as `agentbox recovery keygen` makes them (seal.go). Inside is the box.export that an
// approver signed, with the signature, then the manifest whose SHA-256 it binds, then the parts in the manifest's order (manifest.go).
// The manifest has the SHA-256 of each piece of each part, so nothing of a part is used unchecked, however long the part is.
package export

import (
	"bufio"
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"agentbox/internal/recovery"
)

const (
	// magic is the file's first line, with the format's version.
	magic = "agentbox export v1\n"
	// chunk is the plaintext of one AES-256-GCM message. The last one's nonce says that it is the last, so a file that was cut short
	// doesn't open, wherever the cut is.
	chunk = 64 << 10
	// maxWrapped is a 16,384-bit key's ciphertext, the longest that recovery.ParsePublic allows.
	maxWrapped = 2 << 10
)

var errChanged = errors.New("export: the file was changed or cut short")

// Sealed reports whether head, a file's first bytes, begins an export.
func Sealed(head []byte) bool { return bytes.HasPrefix(head, []byte(magic)) }

func aead(secret []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, secret, nil, magic, 32)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// nonce is message n's. Each file has a secret of its own, so no nonce is used twice with one key.
func nonce(n uint64, last bool) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint64(b[3:], n)
	if last {
		b[11] = 1
	}
	return b
}

type sealer struct {
	w   io.Writer
	a   cipher.AEAD
	n   uint64
	buf []byte // plaintext not sealed yet, at most a chunk
	out []byte
	err error
}

// Seal encrypts what is written to it to pub, and writes that to w. Close writes the last message, without which Open refuses the
// file; it doesn't close w.
func Seal(w io.Writer, pub *rsa.PublicKey) (io.WriteCloser, error) {
	secret := make([]byte, 32)
	rand.Read(secret)
	wrapped, err := recovery.Encrypt(pub, secret)
	if err != nil {
		return nil, err
	}
	a, err := aead(secret)
	if err != nil {
		return nil, err
	}
	if _, err := w.Write(append(binary.BigEndian.AppendUint16([]byte(magic), uint16(len(wrapped))), wrapped...)); err != nil {
		return nil, err
	}
	return &sealer{w: w, a: a, buf: make([]byte, 0, chunk), out: make([]byte, 0, chunk+a.Overhead())}, nil
}

func (s *sealer) Write(p []byte) (n int, err error) {
	for len(p) > 0 {
		if len(s.buf) == chunk {
			if s.seal(false); s.err != nil {
				return n, s.err
			}
		}
		k := copy(s.buf[len(s.buf):chunk], p)
		s.buf, p, n = s.buf[:len(s.buf)+k], p[k:], n+k
	}
	return n, s.err
}

func (s *sealer) Close() error {
	s.seal(true)
	return s.err
}

func (s *sealer) seal(last bool) {
	if s.err == nil {
		_, s.err = s.w.Write(s.a.Seal(s.out[:0], nonce(s.n, last), s.buf, nil))
		s.n, s.buf = s.n+1, s.buf[:0]
	}
}

type opener struct {
	r     *bufio.Reader
	a     cipher.AEAD
	n     uint64
	buf   []byte // a chunk and its tag
	plain []byte // opened, not read yet
	err   error  // io.EOF once the last message is open
}

// Open reads a file that Seal wrote, with the private key of `agentbox recovery keygen`. It gives out nothing that it hasn't
// authenticated, and io.EOF only after the message that Close wrote. That shows that the file is whole, not who wrote it: anyone can
// encrypt to a public key.
func Open(r io.Reader, privPEM []byte) (io.Reader, error) {
	head := make([]byte, len(magic)+2)
	if _, err := io.ReadFull(r, head); err != nil || !Sealed(head) {
		return nil, errors.New("export: not a file that agentbox export wrote")
	}
	n := int(binary.BigEndian.Uint16(head[len(magic):]))
	if n > maxWrapped {
		return nil, errChanged
	}
	wrapped := make([]byte, n)
	if _, err := io.ReadFull(r, wrapped); err != nil {
		return nil, errChanged
	}
	secret, err := recovery.Decrypt(privPEM, wrapped)
	if err != nil {
		return nil, fmt.Errorf("export: this key doesn't open the file: %w", err)
	}
	if len(secret) != 32 {
		return nil, errChanged
	}
	a, err := aead(secret)
	if err != nil {
		return nil, err
	}
	return &opener{r: bufio.NewReaderSize(r, chunk), a: a, buf: make([]byte, chunk+a.Overhead())}, nil
}

func (o *opener) Read(p []byte) (int, error) {
	for len(o.plain) == 0 && o.err == nil {
		o.next()
	}
	n := copy(p, o.plain)
	o.plain = o.plain[n:]
	if n > 0 || len(p) == 0 {
		return n, nil
	}
	return 0, o.err
}

func (o *opener) next() {
	n, err := io.ReadFull(o.r, o.buf)
	last := err == io.ErrUnexpectedEOF
	if err == nil {
		_, err = o.r.Peek(1)
		last = err == io.EOF
	}
	if err != nil && !last {
		o.err = err
		if err == io.EOF { // at the end of a message that wasn't the last
			o.err = errChanged
		}
		return
	}
	if o.plain, err = o.a.Open(o.buf[:0], nonce(o.n, last), o.buf[:n], nil); err != nil {
		o.err = errChanged
		return
	}
	if o.n++; last {
		o.err = io.EOF
	}
}
