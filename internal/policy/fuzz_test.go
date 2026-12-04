package policy

import (
	"bytes"
	"errors"
	"regexp"
	"testing"
	"unicode/utf8"

	cedar "github.com/cedar-policy/cedar-go"
)

var hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)

// FuzzLoad: whatever the custom text, Load returns a set or an *Error with 1 to MaxProblems problems. A set it returns
// holds every Appendix D policy unreplaced and only valid forbids beside them, came from at most MaxCustom bytes of the
// allowed alphabet, and has the digest a second Load of the same bytes gives.
func FuzzLoad(f *testing.F) {
	for _, c := range validationCases {
		f.Add([]byte(c.src))
	}
	for _, s := range []string{"", "// nothing\n", "\xff", "@id(\"x\") forbid(principal, action, resource);\u202e", "@id(\"tainted-ask\") forbid(principal, action, resource);",
		`@id("x") permit(principal, action, resource);`, `forbid(principal, action, resource);`, `@id("x") forbid(principal == ?principal, action, resource);`,
		`@id("x") forbid(principal, action, resource) when { context.hop > 9223372036854775807 };`} {
		f.Add([]byte(s))
	}
	f.Add(appD) // every id repeats a default's
	f.Add(bytes.Repeat([]byte("/"), MaxCustom+1))
	def, _ := defaults()
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := Load(b)
		var pe *Error
		if err != nil {
			if s != nil || !errors.As(err, &pe) || len(pe.Problems) == 0 || len(pe.Problems) > MaxProblems {
				t.Fatalf("a refusal with set %v, error %#v", s, err)
			}
			return
		}
		if len(b) > MaxCustom || !utf8.Valid(b) || !hex64.MatchString(s.Digest()) || s.def != len(def) {
			t.Fatalf("accepted %d bytes, valid UTF-8 %v, digest %q, %d defaults", len(b), utf8.Valid(b), s.Digest(), s.def)
		}
		var p problems
		if text(&p, customName, b); len(p) > 0 {
			t.Fatalf("accepted text with %q", p)
		}
		for _, d := range def {
			if s.ps.Get(cedar.PolicyID(d.Annotations()["id"])) != d {
				t.Fatalf("default %s replaced", d.Annotations()["id"])
			}
		}
		n := 0
		for id, pol := range s.ps.All() {
			if !reID.MatchString(string(id)) || pol.Annotations()["id"] != cedar.String(id) {
				t.Fatalf("policy %q under id %q", pol.Annotations()["id"], id)
			}
			if pol.Effect() == cedar.Permit {
				n++
			}
		}
		if wantPermits := countPermits(def); n != wantPermits || count(s.ps) != s.def+s.custom {
			t.Fatalf("%d permits (Appendix D has %d), %d policies for %d+%d", n, wantPermits, count(s.ps), s.def, s.custom)
		}
		if again, err := Load(b); err != nil || again.Digest() != s.Digest() {
			t.Fatalf("a second Load: %v, digest %v", err, again)
		}
	})
}

// count is the number of policies in ps.
func count(ps *cedar.PolicySet) int {
	n := 0
	for range ps.All() {
		n++
	}
	return n
}

func countPermits(pl cedar.PolicyList) int {
	n := 0
	for _, p := range pl {
		if p.Effect() == cedar.Permit {
			n++
		}
	}
	return n
}
