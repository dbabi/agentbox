package jcs

import (
	"bufio"
	"bytes"
	"errors"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/go-json-experiment/json/jsontext"
)

// The reference test data RFC 8785 points to (testdata/rfc/NOTICE), byte for byte.
func TestRFCVectors(t *testing.T) {
	ins, _ := filepath.Glob("testdata/rfc/input/*.json")
	if len(ins) != 6 {
		t.Fatalf("%d RFC inputs, want 6", len(ins))
	}
	for _, in := range ins {
		b, _ := os.ReadFile(in)
		want, err := os.ReadFile(filepath.Join("testdata/rfc/output", filepath.Base(in)))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := Canonical(b); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s: %q, %v\nwant %q", in, got, err, want)
		}
	}
}

// RFC 8785 Appendix B: each double, from its shortest spelling and from 17 significant digits, comes out as the table
// writes it. NaN and Infinity have no JSON number, and a decimal past float64's range is refused.
func TestAppendixB(t *testing.T) {
	f, err := os.Open("testdata/appendix-b.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	for sc := bufio.NewScanner(f); sc.Scan(); {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			continue
		}
		hex, want, _ := strings.Cut(line, ",")
		bits, err := strconv.ParseUint(hex, 16, 64)
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		n++
		v := math.Float64frombits(bits)
		if want == "" {
			if !math.IsNaN(v) && !math.IsInf(v, 0) {
				t.Errorf("%s has no JSON form in the table but is %v", hex, v)
			}
			for _, in := range []string{"NaN", "Infinity", "-Infinity", "1e309", "-1e309"} {
				if _, err := Canonical([]byte(in)); !errors.Is(err, ErrInvalid) {
					t.Errorf("%s: %v", in, err)
				}
			}
			continue
		}
		for _, in := range []string{strconv.FormatFloat(v, 'g', -1, 64), strconv.FormatFloat(v, 'e', 16, 64)} {
			if got, err := Canonical([]byte(in)); err != nil || string(got) != want {
				t.Errorf("%s as %s: %q, %v, want %s", hex, in, got, err, want)
			}
		}
	}
	if n != 26 {
		t.Fatalf("%d Appendix B lines, want 26", n)
	}
}

// testdata/shared, the set #354's page must match: each <name>.json gives <name>.jcs, and each refuse-<name>.json is
// refused.
func TestShared(t *testing.T) {
	ins, _ := filepath.Glob("testdata/shared/*.json")
	jcs, _ := filepath.Glob("testdata/shared/*.jcs")
	if len(ins) < 40 {
		t.Fatalf("%d shared inputs", len(ins))
	}
	outs := 0
	for _, in := range ins {
		b, _ := os.ReadFile(in)
		name := strings.TrimSuffix(filepath.Base(in), ".json")
		want, werr := os.ReadFile(filepath.Join("testdata/shared", name+".jcs"))
		got, err := Canonical(b)
		switch refuse := strings.HasPrefix(name, "refuse-"); {
		case refuse && werr == nil:
			t.Errorf("%s has a .jcs", name)
		case refuse:
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: %q, %v, want refused", name, got, err)
			}
		case werr != nil:
			t.Errorf("%s: no .jcs", name)
		default:
			outs++
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s: %q, %v\nwant %q", name, got, err, want)
			}
		}
	}
	if outs != len(jcs) {
		t.Errorf("%d .jcs files, %d of them with an input", len(jcs), outs)
	}
}

// Each refusal, with a fixed error that never quotes the input: the bytes may be an agent's.
func TestRefusals(t *testing.T) {
	for _, in := range []string{
		`[1e400]`, `[-1e400]`, `{"n":1e400}`, `{"a":[{"b":-1e400}]}`, `17976931348623159e292`, // past float64's range
		`{"sk-k":1,"sk-k":2}`, `{"sk-k":1,"sk-k":2}`, `[{"x":{"sk-k":1,"sk-k":1}}]`, // a repeated name
		"[\"sk-\xff\"]", "{\"sk-\xc0\xaf\":1}", "[\"sk-\xed\xa0\x80\"]", // invalid UTF-8
		`["sk-\ud800"]`, `["sk-\udc00"]`, `{"sk-\udead":1}`, `["sk-\ude00\ud83d"]`, // a lone surrogate
		`{"sk-k":1} {"sk-k":2}`, `{"sk-k":1}sk`, `1 2`, // trailing data
		`[NaN]`, `[Infinity]`, `[-Infinity]`, ``, ` `, "\xef\xbb\xbf{}", `{"sk-k":1`, `[01]`, `[+1]`, "[\"sk\x01\"]",
	} {
		got, err := Canonical([]byte(in))
		if !errors.Is(err, ErrInvalid) || got != nil {
			t.Errorf("%q: %q, %v, want refused", in, got, err)
			continue
		}
		if strings.Contains(err.Error(), "sk") {
			t.Errorf("%q: the error quotes the input: %v", in, err)
		}
	}
	// the edge of the range: the largest double, and a decimal that rounds to it, still canonicalize
	for in, want := range map[string]string{`1.7976931348623157e308`: `1.7976931348623157e+308`, `17976931348623158e292`: `1.7976931348623157e+308`,
		`-1.7976931348623157e308`: `-1.7976931348623157e+308`, `1e-400`: `0`, `-1e-400`: `0`} {
		if got, err := Canonical([]byte(in)); err != nil || string(got) != want {
			t.Errorf("%s: %q, %v, want %s", in, got, err, want)
		}
	}
}

// Names sort by UTF-16 code units: U+1F600 is the surrogate pair D83D DE00, so it sorts before U+FB33, unlike in
// UTF-8 or code-point order.
func TestUTF16Order(t *testing.T) {
	got, err := Canonical([]byte(`{"\ufb33":3,"\ud83d\ude00":2,"\u20ac":1,"\uffff":4,"\u0080":0}`))
	if want := "{\"\u0080\":0,\"\u20ac\":1,\"\U0001F600\":2,\"\ufb33\":3,\"\uffff\":4}"; err != nil || string(got) != want {
		t.Fatalf("%q, %v, want %q", got, err, want)
	}
}

// Canonical reads b and writes a new slice: Canonicalize rewrites its value in place.
func TestInputUnchanged(t *testing.T) {
	b := []byte(` { "b" : [ 1.0 , "A" ] , "a" : 1E2 } `)
	orig := bytes.Clone(b)
	got, err := Canonical(b)
	if err != nil || string(got) != `{"a":100,"b":[1,"A"]}` {
		t.Fatalf("%q, %v", got, err)
	}
	for i := range got {
		got[i] = 'x'
	}
	if !bytes.Equal(b, orig) {
		t.Fatalf("the input changed: %q", b)
	}
}

// canonicalSeeds are FuzzCanonical's seeds: every input under testdata, and some more.
func canonicalSeeds(t testing.TB) [][]byte {
	var seeds [][]byte
	for _, g := range []string{"testdata/rfc/input/*.json", "testdata/rfc/output/*.json", "testdata/shared/*.json", "testdata/shared/*.jcs"} {
		fs, _ := filepath.Glob(g)
		for _, f := range fs {
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			seeds = append(seeds, b)
		}
	}
	for _, s := range []string{`{}`, `[]`, `""`, `0`, `-0`, `{"a":{"b":{"c":[[{}]]}}}`, `[1e308, 1e309, 5e-324, 2e-324]`, `"  "`,
		`{"\u0000":0,"\u0001":1}`, `[123456789012345678901234567890e-10]`} {
		seeds = append(seeds, []byte(s))
	}
	return seeds
}

// checkCanonical is FuzzCanonical's property: a refusal is ErrInvalid; otherwise the result is valid JSON, already
// canonical, and b is unchanged.
func checkCanonical(t *testing.T, b []byte) {
	orig := bytes.Clone(b)
	got, err := Canonical(b)
	if !bytes.Equal(b, orig) {
		t.Fatalf("%q: the input changed", orig)
	}
	if err != nil {
		if !errors.Is(err, ErrInvalid) || got != nil {
			t.Fatalf("%q: %q, %v", b, got, err)
		}
		return
	}
	if !jsontext.Value(got).IsValid() {
		t.Fatalf("%q: invalid output %q", b, got)
	}
	if again, err := Canonical(got); err != nil || !bytes.Equal(again, got) {
		t.Fatalf("%q: %q canonicalizes again to %q, %v", b, got, again, err)
	}
}

// FuzzCanonical: whatever the bytes, Canonical refuses them with ErrInvalid or returns valid JSON in its own canonical
// form, and leaves its input as it was (#342, #361).
func FuzzCanonical(f *testing.F) {
	seeds := canonicalSeeds(f)
	if len(seeds) < 60 {
		f.Fatalf("%d seeds", len(seeds))
	}
	for _, s := range seeds {
		f.Add(s)
	}
	f.Fuzz(checkCanonical)
}
