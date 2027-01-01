package taskrun

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// #1143: a Tail gives what comes after a place, or its newest 64 KiB. A part that comes twice stands there once, also if a newer one came in
// between. After one that is missing, only the new part is there, and the place says how much is gone.
func TestTail(t *testing.T) {
	type put struct {
		at   int64
		text string
	}
	long := strings.Repeat("0123456789abcde\n", 10_000) // 160,000 bytes
	for _, c := range []struct {
		name string
		puts []put
		from int64
		at   int64
		text string
		end  int64
	}{
		{"nothing yet", nil, 0, 0, "", 0},
		{"all of it", []put{{0, "one\n"}, {4, "two\n"}}, 0, 0, "one\ntwo\n", 8},
		{"what is new", []put{{0, "one\n"}, {4, "two\n"}}, 4, 4, "two\n", 8},
		{"from the middle of a line", []put{{0, "one\n"}, {4, "two\n"}}, 5, 5, "wo\n", 8},
		{"from the middle of a letter", []put{{0, "aßb\n"}}, 2, 3, "b\n", 5},
		{"from before the start", []put{{0, "one\n"}}, -7, 0, "one\n", 4},
		{"nothing new", []put{{0, "one\n"}}, 4, 4, "", 4},
		{"a place that it hasn't got to", []put{{0, "one\n"}}, 9, 9, "", 4},
		{"a part that comes twice", []put{{0, "one\n"}, {4, "two\n"}, {4, "two\nthree\n"}}, 0, 0, "one\ntwo\nthree\n", 14},
		{"a part that comes a second time, late", []put{{0, "one\n"}, {4, "two\n"}, {0, "one\n"}, {8, "three\n"}}, 0, 0, "one\ntwo\nthree\n", 14},
		{"a part that it has in part", []put{{0, "one\n"}, {2, "e\ntwo\n"}}, 0, 0, "one\ntwo\n", 8},
		{"a missing part", []put{{0, "one\n"}, {100, "two\nthree\n"}}, 4, 100, "two\nthree\n", 110},
		{"a start in the middle", []put{{100, "two\nthree\n"}}, 0, 100, "two\nthree\n", 110},
		{"a part from before the start", []put{{100, "two\n"}, {50, "one\n"}}, 50, 100, "two\n", 104},
		{"more than it gives", []put{{0, long}}, 0, 160_000 - TailMax, long[:TailMax], 160_000},
		{"more than it gives, in parts", []put{{0, long[:80_000]}, {80_000, long[80_000:]}, {160_000, long}}, 0, 320_000 - TailMax, long[:TailMax], 320_000},
		{"the newest of much", []put{{0, long}, {160_000, "end\n"}}, 160_000, 160_000, "end\n", 160_004},
		{"one long line", []put{{0, strings.Repeat("x", 2*TailMax+5)}}, 0, TailMax + 5, strings.Repeat("x", TailMax), 2*TailMax + 5},
		{"one long line and its end", []put{{0, strings.Repeat("x", 2*TailMax) + "\n"}}, 0, TailMax + 1, strings.Repeat("x", TailMax-1) + "\n", 2*TailMax + 1},
		{"a long line, then a short one", []put{{0, strings.Repeat("x", TailMax) + "\nend\n"}}, 0, 5, strings.Repeat("x", TailMax-5) + "\nend\n", TailMax + 5},
		{"one long line of letters with two bytes", []put{{0, "x" + strings.Repeat("ß", TailMax)}}, 0, TailMax + 1, strings.Repeat("ß", TailMax/2), 2*TailMax + 1},
		{"one long line of letters with three bytes", []put{{0, strings.Repeat("€", TailMax)}}, 0, 2*TailMax + 1, strings.Repeat("€", TailMax/3), 3 * TailMax},
	} {
		var tail Tail
		for _, p := range c.puts {
			tail.Put(p.at, p.text)
		}
		at, text := tail.From(c.from)
		if at != c.at || text != c.text || tail.End() != c.end || !utf8.ValidString(text) {
			t.Errorf("%s: from %d: %d bytes at %d, %.60q, the end is %d; want %d bytes at %d, %.60q, %d", c.name, c.from, len(text), at, text, tail.End(),
				len(c.text), c.at, c.text, c.end)
		}
		if cap(tail.text) > 5*TailMax {
			t.Errorf("%s: it holds %d bytes", c.name, cap(tail.text))
		}
	}
}

// A task that prints without end leaves no more than twice what a Tail gives in memory, whatever the parts are.
func TestTailHolds(t *testing.T) {
	var tail Tail
	for i := range 20_000 {
		tail.Put(tail.End(), strings.Repeat("x", i%2000)+"\n")
		if len(tail.text) > 2*TailMax {
			t.Fatalf("after %d parts it has %d bytes", i, len(tail.text))
		}
		at, text := tail.From(tail.End() - 1)
		if text != "\n" || at != tail.End()-1 {
			t.Fatalf("after %d parts the last byte is %q at %d", i, text, at)
		}
	}
	if at, text := tail.From(0); len(text) != TailMax || at+TailMax != tail.End() {
		t.Errorf("%d bytes at %d of %d", len(text), at, tail.End())
	}
}
