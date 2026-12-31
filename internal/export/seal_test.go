package export

import (
	"bytes"
	"crypto/rsa"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"sync"
	"testing"

	"agentbox/internal/recovery"
)

// keys is one key pair for all tests: 4,096 bits take a second or more to make.
var keys = sync.OnceValues(func() (*rsa.PublicKey, []byte) {
	dir, err := os.MkdirTemp("", "export-keys")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	priv, pub, _, err := recovery.GenerateKey(dir, "")
	if err != nil {
		panic(err)
	}
	b, _ := os.ReadFile(priv)
	p, _ := os.ReadFile(pub)
	k, err := recovery.ParsePublic(p)
	if err != nil {
		panic(err)
	}
	return k, b
})

func random(n int) []byte {
	b := make([]byte, n)
	r := rand.NewChaCha8([32]byte{1})
	r.Read(b)
	return b
}

func sealed(t *testing.T, plain []byte, step int) []byte {
	t.Helper()
	pub, _ := keys()
	var b bytes.Buffer
	w, err := Seal(&b, pub)
	if err != nil {
		t.Fatal(err)
	}
	for p := plain; len(p) > 0; p = p[min(step, len(p)):] {
		if n, err := w.Write(p[:min(step, len(p))]); err != nil || n != min(step, len(p)) {
			t.Fatal(n, err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// opened is what Open gives of b before its error, nil at a whole file's end.
func opened(b []byte) ([]byte, error) {
	_, priv := keys()
	r, err := Open(bytes.NewReader(b), priv)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestSeal(t *testing.T) {
	for _, n := range []int{0, 1, chunk - 1, chunk, chunk + 1, 3 * chunk, 3*chunk + 7} {
		plain := random(n)
		for _, step := range []int{1000, chunk, 5 * chunk} {
			b := sealed(t, plain, step)
			if !Sealed(b) || bytes.Contains(b, plain[:min(n, 16)]) && n >= 16 {
				t.Errorf("%d bytes: a clear text", n)
			}
			if got, err := opened(b); err != nil || !bytes.Equal(got, plain) {
				t.Errorf("%d bytes in steps of %d: %d bytes back, %v", n, step, len(got), err)
			}
		}
	}
}

// A file that isn't as Seal wrote it fails, and what comes out of it before that is the start of what went in.
func TestOpenRefuses(t *testing.T) {
	plain := random(3 * chunk)
	b := sealed(t, plain, chunk)
	const tag = 16
	head := len(b) - 3*(chunk+tag)
	bad := map[string][]byte{"a byte more": append(bytes.Clone(b), 0), "two chunks swapped": append(append(append(bytes.Clone(b[:head]), b[head+chunk+tag:head+2*(chunk+tag)]...), b[head:head+chunk+tag]...), b[head+2*(chunk+tag):]...),
		"the last chunk alone": append(bytes.Clone(b[:head]), b[len(b)-chunk-tag:]...), "the last chunk twice": append(bytes.Clone(b), b[len(b)-chunk-tag:]...), "nothing": nil, "another file": []byte("PK\x03\x04 and some more bytes than a head has"),
		"the end of another export": append(bytes.Clone(b[:len(b)-chunk-tag]), sealed(t, plain, chunk)[len(b)-chunk-tag:]...)}
	for _, cut := range []int{1, len(magic), head - 1, head, head + 1, head + tag, head + chunk + tag, head + chunk + tag + 5, head + 2*(chunk+tag), len(b) - 1} {
		bad[fmt.Sprint("cut at ", cut)] = b[:cut]
	}
	for _, at := range []int{0, len(magic) - 1, len(magic), len(magic) + 1, len(magic) + 2, head - 1, head, head + chunk, head + chunk + tag, len(b) - 1} {
		c := bytes.Clone(b)
		c[at] ^= 1
		bad[fmt.Sprint("changed at ", at)] = c
	}
	for name, c := range bad {
		if got, err := opened(c); err == nil || !bytes.HasPrefix(plain, got) {
			t.Errorf("%s: %d bytes, %v", name, len(got), err)
		}
	}
	dir := t.TempDir()
	priv, _, _, err := recovery.GenerateKey(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	other, _ := os.ReadFile(priv)
	if _, err := Open(bytes.NewReader(b), other); err == nil {
		t.Error("another key opens it")
	}
	a, c := sealed(t, plain[:100], chunk), sealed(t, plain[:100], chunk)
	if bytes.Equal(a[head:], c[head:]) {
		t.Error("two files of the same text have the same bytes")
	}
}

// A full disk: Seal says so, at the latest in Close.
func TestSealFullDisk(t *testing.T) {
	pub, _ := keys()
	for _, room := range []int{0, 600, chunk + 700} {
		w, err := Seal(&short{room}, pub)
		if err == nil {
			_, err = w.Write(random(2 * chunk))
			if cerr := w.Close(); err == nil {
				err = cerr
			}
		}
		if err != io.ErrShortWrite {
			t.Errorf("room for %d bytes: %v", room, err)
		}
	}
}

type short struct{ room int }

func (s *short) Write(p []byte) (int, error) {
	n := min(s.room, len(p))
	if s.room -= n; n < len(p) {
		return n, io.ErrShortWrite
	}
	return n, nil
}
