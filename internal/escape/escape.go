// Package escape is the one escaper for text a human reads before signing (ARCHITECTURE.md §5.4 CLI rendering step
// 3): the approval renderer, the box CLI and approvald's page, which ports it, print agent text through it. A rune
// passes only if unicode.IsPrint takes it and it is not a mark, a Variation_Selector, an
// Other_Default_Ignorable_Code_Point or U+2800: on Go 1.26 IsPrint passes combining marks such as U+0336, which strikes
// through its neighbor, and invisible letters such as U+3164, so agent text could overstrike or hide in what a human
// signs. An escaped mark costs readability, never correctness.
package escape

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Passes reports whether r prints as itself: L, N, P, S or U+0020 as unicode.IsPrint has them, and no mark,
// variation selector, default-ignorable code point or U+2800 BRAILLE PATTERN BLANK.
func Passes(r rune) bool {
	return unicode.IsPrint(r) && r != 0x2800 &&
		!unicode.In(r, unicode.M, unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point)
}

// String is s with every rune that doesn't pass written as \u{XXXX}, 4 to 6 uppercase hex digits, and each byte that
// is not UTF-8 as \u{00XX}; flagged reports whether anything was escaped.
func String(s string) (out string, flagged bool) {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\u{%04X}`, s[i])
			flagged = true
		case Passes(r):
			b.WriteString(s[i : i+n])
		default:
			fmt.Fprintf(&b, `\u{%04X}`, r)
			flagged = true
		}
		i += n
	}
	return b.String(), flagged
}
