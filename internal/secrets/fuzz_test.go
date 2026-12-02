package secrets

import (
	"bytes"
	"crypto/sha256"
	"slices"
	"testing"
)

// FuzzFind: Find matches the bytes of any workspace file. It never panics, each hit names a vendored rule and a line
// of the file, a token on a line of its own after the file's bytes is always found, and a canary in the set after it
// is always counted and never a hit (#289).
func FuzzFind(f *testing.F) {
	gh := tok("gh"+"p_", 36, alnum)
	ant := tok("sk-ant-"+"api03-", 93, alnum+"_-") + "AA"
	set := Input{Canaries: map[[sha256.Size]byte]bool{sha256.Sum256([]byte(ant)): true}}
	f.Add([]byte("x = 1\nGH_TOKEN=" + gh + "\n"))
	f.Add([]byte("-----BEGIN " + "RSA PRIVATE KEY-----\n" + string(bytes.Repeat([]byte("A"), 80)) + "\n-----END RSA " + "PRIVATE KEY-----"))
	f.Add([]byte("sk-ant-" + "api03-" + "\x00\xff\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		lines := 1 + bytes.Count(b, []byte{'\n'})
		hits, n := Find("f", b, Input{})
		for _, h := range hits {
			if _, ok := Lookup(h.Rule); !ok || h.Path != "f" || h.Line < 1 || h.Line > lines {
				t.Fatalf("hit %+v in %d lines", h, lines)
			}
		}
		if n != 0 {
			t.Fatalf("%d canaries with none given", n)
		}
		hits, n = Find("f", append(append(slices.Clip(b), '\n'), gh+"\n"+ant+"\n"...), set)
		if !slices.Contains(hits, Hit{"f", "github-pat", lines + 1, ""}) || slices.Contains(hits, Hit{"f", "anthropic-api-key", lines + 2, ""}) || n < 1 {
			t.Fatalf("a token and a canary after %q: hits %v, %d canaries", b, hits, n)
		}
	})
}
