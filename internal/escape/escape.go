// Package escape is the one escaper for text a human reads before signing (ARCHITECTURE.md §5.4 CLI rendering step
// 3): the approval renderer, the box CLI and approvald's page, which ports it, print agent text through it. A rune
// passes only if unicode.IsPrint takes it and it is not a mark, a Variation_Selector, an
// Other_Default_Ignorable_Code_Point, a Hangul vowel or final jamo or U+2800: on Go 1.26 IsPrint passes combining marks
// such as U+0336, which strikes through its neighbor, and invisible letters such as U+3164, so agent text could
// overstrike or hide in what a human signs. Terminals draw a vowel or final jamo (U+1160-U+11FF, U+D7B0-U+D7FF, width 0
// in glibc's, xterm's and VTE's tables) in the cell before it, as they do a mark, though it is a letter. An escaped
// mark costs readability, never correctness. A precomposed Hangul syllable passes.
package escape

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Passes reports whether r prints as itself: L, N, P, S or U+0020 as unicode.IsPrint has them, and no mark,
// variation selector, default-ignorable code point, Hangul vowel or final jamo, or U+2800 BRAILLE PATTERN BLANK.
func Passes(r rune) bool {
	return unicode.IsPrint(r) && r != 0x2800 && !(r >= 0x1160 && r <= 0x11FF || r >= 0xD7B0 && r <= 0xD7FF) &&
		!unicode.In(r, unicode.M, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// String is s with every rune that doesn't pass written as \u{XXXX}, 4 to 6 uppercase hex digits, and each byte that
// is not UTF-8 as \u{00XX}; flagged reports whether anything was escaped.
func String(s string) (out string, flagged bool) {
	var b strings.Builder
	from := 0 // s[from:i] passes
	for i := 0; i < len(s); {
		if ' ' <= s[i] && s[i] <= '~' { // nearly all of a review's text, which can be gigabytes (#165)
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		if bad := r == utf8.RuneError && n == 1; bad || !Passes(r) {
			if bad {
				r = rune(s[i])
			}
			b.WriteString(s[from:i])
			fmt.Fprintf(&b, `\u{%04X}`, r)
			from, flagged = i+n, true
		}
		i += n
	}
	if !flagged {
		return s, false
	}
	b.WriteString(s[from:])
	return b.String(), true
}

// Exact is String, with the backslash of a \u{ in s escaped too (#165), so that it doesn't pass for a character that was.
func Exact(s string) (out string, flagged bool) {
	out, flagged = String(strings.ReplaceAll(s, `\u{`, `\u{005C}u{`))
	return out, flagged || out != s
}

// Name is a path, or another name that an agent chose, at the end of a line: Exact, with "!" before it if anything was escaped.
func Name(s string) string {
	if out, flagged := Exact(s); flagged {
		return "!" + out
	}
	return s
}

// Text is a line of a file as a review's diff shows it (#165): Exact, but a tab is an arrow and spaces up to the next stop
// of 8, so code stays readable and a tab never looks like spaces. An arrow in the file itself is escaped.
func Text(s string) string {
	var b strings.Builder
	for {
		upTo, rest, tab := strings.Cut(s, "\t")
		out, _ := Exact(upTo)
		out = strings.ReplaceAll(out, "→", `\u{2192}`)
		b.WriteString(out)
		if !tab {
			return b.String()
		}
		b.WriteString("→" + strings.Repeat(" ", 7-utf8.RuneCountInString(out)%8))
		s = rest
	}
}
