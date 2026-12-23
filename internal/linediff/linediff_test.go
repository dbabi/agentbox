package linediff

import (
	"fmt"
	"math/rand"
	"strconv"
	"strings"
	"testing"
	"time"
)

// patch applies diff to old, as a reader of it would: each hunk's header places it, its " " and "-" lines must be old's
// lines there, and NoNewline drops the newline of the line before it. It returns the new text.
func patch(t *testing.T, old, diff string) string {
	t.Helper()
	a := split(old)
	var out []string
	pos := 0 // a's lines taken
	lines := strings.SplitAfter(diff, "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, "@@ ") {
			var as, ac, bs, bc int
			if _, err := fmt.Sscanf(l, "@@ -%d,%d +%d,%d @@\n", &as, &ac, &bs, &bc); err != nil {
				t.Fatalf("header %q: %v", l, err)
			}
			start := as - 1
			if ac == 0 {
				start = as
			}
			if start < pos {
				t.Fatalf("hunk %q overlaps the one before", l)
			}
			out = append(out, a[pos:start]...)
			pos = start
			if want := len(out) + 1; bc > 0 && bs != want || bc == 0 && bs != want-1 {
				t.Fatalf("hunk %q: new start %d, want %d", l, bs, want)
			}
			continue
		}
		text := l[1:]
		if i+1 < len(lines) && lines[i+1] == NoNewline+"\n" {
			text = strings.TrimSuffix(text, "\n")
			i++
		}
		switch l[0] {
		case ' ', '-':
			if pos >= len(a) || a[pos] != text {
				t.Fatalf("line %q is not old's line %d", l, pos+1)
			}
			if l[0] == ' ' {
				out = append(out, text)
			}
			pos++
		case '+':
			out = append(out, text)
		default:
			t.Fatalf("line %q", l)
		}
	}
	return strings.Join(append(out, a[pos:]...), "")
}

func TestDiff(t *testing.T) {
	ten := ""
	for i := 1; i <= 10; i++ {
		ten += strconv.Itoa(i) + "\n"
	}
	for _, c := range []struct{ old, new, want string }{
		{"a\nb\n", "a\nb\n", ""},
		{"", "", ""},
		{"", "a\nb\n", "@@ -0,0 +1,2 @@\n+a\n+b\n"},
		{"a\n", "", "@@ -1,1 +0,0 @@\n-a\n"},
		{"a", "a\n", "@@ -1,1 +1,1 @@\n-a\n" + NoNewline + "\n+a\n"},
		{"a\nb", "a\nc", "@@ -1,2 +1,2 @@\n a\n-b\n" + NoNewline + "\n+c\n" + NoNewline + "\n"},
		{ten, strings.Replace(ten, "5\n", "five\n", 1), "@@ -2,7 +2,7 @@\n 2\n 3\n 4\n-5\n+five\n 6\n 7\n 8\n"},
		// two changes 7 kept lines apart are two hunks; 6 apart, one
		{ten, strings.NewReplacer("1\n", "one\n", "9\n", "nine\n").Replace(ten), "@@ -1,4 +1,4 @@\n-1\n+one\n 2\n 3\n 4\n@@ -6,5 +6,5 @@\n 6\n 7\n 8\n-9\n+nine\n 10\n"},
		{ten, strings.NewReplacer("2\n", "two\n", "9\n", "nine\n").Replace(ten), "@@ -1,10 +1,10 @@\n 1\n-2\n+two\n 3\n 4\n 5\n 6\n 7\n 8\n-9\n+nine\n 10\n"},
		{"x\ny\n", "y\nx\n", "@@ -1,2 +1,2 @@\n-x\n y\n+x\n"}, // of two shortest edits, the one that deletes first
	} {
		got := Diff(c.old, c.new)
		if got != c.want {
			t.Errorf("Diff(%q, %q) =\n%s\nwant\n%s", c.old, c.new, got, c.want)
		}
		if p := patch(t, c.old, got); p != c.new {
			t.Errorf("patching %q with its diff gives %q, want %q", c.old, p, c.new)
		}
	}
}

// lcs is the length of the longest common subsequence of a and b's lines, by the textbook table.
func lcs(a, b []string) int {
	t := make([][]int, len(a)+1)
	for i := range t {
		t[i] = make([]int, len(b)+1)
	}
	for i := len(a) - 1; i >= 0; i-- {
		for j := len(b) - 1; j >= 0; j-- {
			if a[i] == b[j] {
				t[i][j] = t[i+1][j+1] + 1
			} else {
				t[i][j] = max(t[i+1][j], t[i][j+1])
			}
		}
	}
	return t[0][0]
}

// Random texts over a few lines: each diff patches the old text to the new one, and changes exactly the lines a
// shortest edit must, so the human reads no line as changed that is not.
func TestDiffRandom(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	words := []string{"a\n", "b\n", "c\n", "d\n", "a", "b", ""}
	text := func() string {
		var b strings.Builder
		for i := r.Intn(14); i > 0; i-- {
			b.WriteString(words[r.Intn(4)])
		}
		return b.String() + words[4+r.Intn(3)]
	}
	for i := 0; i < 3000; i++ {
		old, new := text(), text()
		d := Diff(old, new)
		if p := patch(t, old, d); p != new {
			t.Fatalf("Diff(%q, %q) = %q patches to %q", old, new, d, p)
		}
		changed := strings.Count(d, "\n-") + strings.Count(d, "\n+")
		if strings.HasPrefix(d, "-") || strings.HasPrefix(d, "+") {
			changed++
		}
		a, b := split(old), split(new)
		if want := len(a) + len(b) - 2*lcs(a, b); changed != want {
			t.Fatalf("Diff(%q, %q) changes %d lines, a shortest edit %d:\n%s", old, new, changed, want, d)
		}
	}
}

// A 64 KiB file replaced by another of no common line, and two that differ in more lines than MaxEdits, diff fast
// and exactly: the whole middle out, the new one in.
func TestDiffBounds(t *testing.T) {
	var a, b, c strings.Builder
	for i := 0; i < 32<<10; i++ {
		fmt.Fprintf(&a, "%c\n", 'a'+i%13)
		fmt.Fprintf(&b, "%c\n", 'n'+i%13)
	}
	for i := 0; i < 32<<10; i++ {
		if i%4 == 0 {
			c.WriteString("x\n")
		} else {
			fmt.Fprintf(&c, "%c\n", 'a'+i%13)
		}
	}
	for _, p := range [][2]string{{a.String(), b.String()}, {a.String(), c.String()}, {"", a.String()}} {
		start := time.Now()
		d := Diff(p[0], p[1])
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("a diff of %d and %d bytes took %v", len(p[0]), len(p[1]), took)
		}
		if got := patch(t, p[0], d); got != p[1] {
			t.Errorf("the diff of %d and %d bytes does not patch", len(p[0]), len(p[1]))
		}
	}
}
