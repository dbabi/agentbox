package escape

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// payloads are the runes §15 row 9-10 and #346 feed every string field: C0 and C1 controls, bidi controls, invisible
// format characters, a line separator, a tag, combining marks, invisible letters, the braille blank, variation
// selectors, and Hangul vowel and final jamo, which a terminal draws over the cell before them.
var payloads = []rune{0x1B, 0x9B, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x200B, 0x2028, 0xFEFF, 0xE0001, 0x0336, 0x0489,
	0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0xFE0F, 0xE0100, 0x0301, 0x1161, 0x11A8, 0x11FF, 0xD7B0, 0xD7FB}

// TestAllowlist checks every code point against the rule's own categories and properties, not unicode.IsPrint: L, N,
// P, S and U+0020 pass, minus each mark, variation selector, default-ignorable code point, Hangul vowel and final jamo
// (U+1160-U+11FF, U+D7B0-U+D7FF) and U+2800. A precomposed syllable and a leading jamo pass.
func TestAllowlist(t *testing.T) {
	for r := rune(0); r <= unicode.MaxRune; r++ {
		want := (unicode.In(r, unicode.L, unicode.N, unicode.P, unicode.S) || r == ' ') && r != 0x2800 &&
			!(r >= 0x1160 && r <= 0x11FF || r >= 0xD7B0 && r <= 0xD7FF) &&
			!unicode.In(r, unicode.M, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
		if Passes(r) != want {
			t.Errorf("Passes(%U) = %v", r, !want)
		}
		if !utf8.ValidRune(r) {
			continue // a surrogate: no string holds it
		}
		out, flagged := String(string(r))
		if want && (out != string(r) || flagged) || !want && (out != fmt.Sprintf(`\u{%04X}`, r) || !flagged) {
			t.Errorf("String(%U) = %q, %v", r, out, flagged)
		}
	}
	for _, r := range payloads {
		if Passes(r) {
			t.Errorf("Passes(%U) is true", r)
		}
	}
	for _, r := range []rune{0xAC00, 0xD7A3, 0x1100, 0x115E, 0xA960} {
		if !Passes(r) {
			t.Errorf("Passes(%U) is false", r)
		}
	}
	// why IsPrint alone is not the rule: on Go 1.26 it passes marks, invisible letters, U+2800, variation selectors and
	// the jamo a terminal draws over the cell before them
	for _, r := range []rune{0x0336, 0x0489, 0x0301, 0x3164, 0x115F, 0x1160, 0xFFA0, 0x2800, 0xFE0F, 0xE0100, 0x1161, 0x11A8, 0xD7B0} {
		if !unicode.IsPrint(r) {
			t.Errorf("unicode.IsPrint(%U) is false", r)
		}
	}
}

type golden struct {
	Unicode string `json:"unicode"`
	Cases   []struct {
		In      string `json:"in"`
		Out     string `json:"out"`
		Flagged bool   `json:"flagged"`
	} `json:"cases"`
}

func readGolden(t testing.TB) golden {
	b, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(b, &g); err != nil {
		t.Fatal(err)
	}
	return g
}

// TestEscapeGolden: testdata/golden.json holds the cases approvald's page (#354) must pass. Each rune in them is
// assigned in Unicode 15.0, or private use, or a noncharacter, so a later Unicode gives the same answers. Bytes that
// are not UTF-8, which no JSON string holds, are checked here.
func TestEscapeGolden(t *testing.T) {
	g := readGolden(t)
	if g.Unicode != "15.0.0" || len(g.Cases) < 30 {
		t.Fatalf("golden.json: Unicode %q, %d cases", g.Unicode, len(g.Cases))
	}
	for _, c := range g.Cases {
		for _, r := range c.In {
			if !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.C) &&
				!(r >= 0xFDD0 && r <= 0xFDEF || r&0xFFFE == 0xFFFE) {
				t.Errorf("golden %q: %U is not assigned in Unicode 15.0", c.In, r)
			}
		}
		if out, flagged := String(c.In); out != c.Out || flagged != c.Flagged {
			t.Errorf("String(%q) = %q, %v, want %q, %v", c.In, out, flagged, c.Out, c.Flagged)
		}
	}
	for in, want := range map[string]string{"\xff": `\u{00FF}`, "a\xc3": `a\u{00C3}`, "\xed\xa0\x80": `\u{00ED}\u{00A0}\u{0080}`,
		"\xc0\xaf": `\u{00C0}\u{00AF}`, "\xf4\x90\x80\x80": `\u{00F4}\u{0090}\u{0080}\u{0080}`} {
		if out, flagged := String(in); out != want || !flagged {
			t.Errorf("String(%q) = %q, %v, want %q", in, out, flagged, want)
		}
	}
	if out, flagged := String("\xef\xbf\xbd"); out != "\xef\xbf\xbd" || flagged { // U+FFFD itself is a symbol
		t.Errorf("String(U+FFFD) = %q, %v", out, flagged)
	}
}

// escapeSeeds are FuzzEscape's seeds: the golden cases and each payload rune between two letters.
func escapeSeeds(t testing.TB) []string {
	var seeds []string
	for _, c := range readGolden(t).Cases {
		seeds = append(seeds, c.In)
	}
	for _, r := range payloads {
		seeds = append(seeds, "a"+string(r)+"b")
	}
	return append(seeds, "\xff", "a\xc3", "\xed\xa0\x80", `\u{202E} is text`, strings.Repeat("\x1b", 300))
}

// checkEscape is FuzzEscape's property: the output is UTF-8 of passing runes only, flagged exactly when it differs from
// the input, at most 8 bytes per input byte, and its own escape.
func checkEscape(t *testing.T, s string) {
	out, flagged := String(s)
	if !utf8.ValidString(out) || strings.ContainsFunc(out, func(r rune) bool { return !Passes(r) }) {
		t.Fatalf("String(%q) = %q: a rune that doesn't pass", s, out)
	}
	if flagged != (out != s) || len(out) > 8*len(s) {
		t.Fatalf("String(%q) = %q, %v", s, out, flagged)
	}
	if again, f := String(out); again != out || f {
		t.Fatalf("String(%q) = %q, %v: not its own escape", out, again, f)
	}
}

// FuzzEscape: whatever the string, String's output holds only passing runes, is flagged exactly when it differs, and
// is its own escape (#346, #361).
func FuzzEscape(f *testing.F) {
	for _, s := range escapeSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(checkEscape)
}

// #165: in the text of a file a tab is an arrow up to the next stop of 8. A real arrow is escaped, and so is the backslash of what
// reads like an escaped character, so no two texts look alike. Everything else is String's. A name has "!" before it if any of
// that changed it.
func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"":                        "",
		"plain → text":            `plain \u{2192} text`,
		"\tif x {":                "→       if x {",
		"1234567\tx":              "1234567→x",
		"12345678\tx":             "12345678→       x",
		"a\t\tb":                  "a→      →       b",
		"é\tb":                    "é→      b",
		"\x1b[31m\u202e\xff\tend": `\u{001B}[31m\u{202E}\u{00FF}→   end`,
		`\u{202E}\u202e \u{`:      `\u{005C}u{202E}\u202e \u{005C}u{`,
		`C:\users \\u{41}`:        `C:\users \\u{005C}u{41}`,
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"": "", "a b/c": "a b/c", "a\tb": `!a\u{0009}b`, `a\u{0009}b`: `!a\u{005C}u{0009}b`, "!a": "!a", `\u`: `\u`} {
		if got := Name(in); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}
	for _, r := range payloads {
		if out, _ := String("a" + string(r)); Text("a"+string(r)) != out {
			t.Errorf("Text(%U) = %q, String has %q", r, Text("a"+string(r)), out)
		}
	}
}
