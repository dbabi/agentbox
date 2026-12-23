// Package linediff is the line diff a file.write's approval shows (ARCHITECTURE.md §5.4 step 5, #28): the file it
// replaces against its content, computed in Go, never by an external diff. P binds it as a text, and the renderer shows
// it through the one escaper, so a line here is the file's bytes as they are.
package linediff

import (
	"fmt"
	"strings"
)

// Context is how many unchanged lines a hunk shows around a change.
const Context = 3

// MaxEdits bounds the search for the shortest edit (Myers): two middles that differ in more lines than this are shown
// as the old middle deleted and the new one added, a diff that is still exact, only longer.
const MaxEdits = 1000

// NoNewline follows a last line that has no newline.
const NoNewline = `\ No newline at end of file`

// Diff is the unified diff, by lines, of old to new: hunks headed "@@ -start,count +start,count @@", start 1-based (the
// line before an empty range), each line after " ", "-" or "+", and NoNewline after a last line with no newline.
// Equal texts give "". A line is up to and with its newline, so a last line that gains or loses one changes.
func Diff(old, new string) string {
	a, b := split(old), split(new)
	ia, ib := intern(a, b)
	ops := edits(ia, ib)
	var out strings.Builder
	for _, h := range hunks(ops) {
		fmt.Fprintf(&out, "@@ -%s +%s @@\n", span(h.a0, h.a1), span(h.b0, h.b1))
		for _, o := range ops[h.i0:h.i1] {
			l := ""
			switch o.k {
			case same:
				l = " " + a[o.a]
			case del:
				l = "-" + a[o.a]
			case add:
				l = "+" + b[o.b]
			}
			if strings.HasSuffix(l, "\n") {
				out.WriteString(l)
			} else {
				out.WriteString(l + "\n" + NoNewline + "\n")
			}
		}
	}
	return out.String()
}

// split is s's lines, each with its newline; a last line with none is one too.
func split(s string) []string {
	var out []string
	for s != "" {
		i := strings.IndexByte(s, '\n') + 1
		if i == 0 {
			i = len(s)
		}
		out = append(out, s[:i])
		s = s[i:]
	}
	return out
}

// intern maps each distinct line to one int, so the search compares ints.
func intern(a, b []string) ([]int, []int) {
	ids := map[string]int{}
	conv := func(ls []string) []int {
		out := make([]int, len(ls))
		for i, l := range ls {
			id, ok := ids[l]
			if !ok {
				id = len(ids)
				ids[l] = id
			}
			out[i] = id
		}
		return out
	}
	return conv(a), conv(b)
}

type kind byte

const (
	same kind = iota
	del
	add
)

// op is one line of the edit script: a line of a kept, deleted, or one of b added.
type op struct {
	k    kind
	a, b int
}

// edits is the edit script from a to b: the common head and tail kept, and the middle's shortest edit, or past
// MaxEdits its whole replacement.
func edits(a, b []int) []op {
	h := 0
	for h < len(a) && h < len(b) && a[h] == b[h] {
		h++
	}
	t := 0
	for t < len(a)-h && t < len(b)-h && a[len(a)-1-t] == b[len(b)-1-t] {
		t++
	}
	var out []op
	for i := 0; i < h; i++ {
		out = append(out, op{same, i, i})
	}
	am, bm := a[h:len(a)-t], b[h:len(b)-t]
	mid, ok := myers(am, bm)
	if !ok {
		mid = nil
		for i := range am {
			mid = append(mid, op{del, i, 0})
		}
		for j := range bm {
			mid = append(mid, op{add, 0, j})
		}
	}
	for _, o := range mid {
		o.a, o.b = o.a+h, o.b+h
		out = append(out, o)
	}
	for i := 0; i < t; i++ {
		out = append(out, op{same, len(a) - t + i, len(b) - t + i})
	}
	return out
}

// myers is the shortest edit script from a to b (Myers 1986, the greedy forward search), or false past MaxEdits. Each
// round's furthest reaches are kept, int32 each, for the walk back: at most about MaxEdits² of them.
func myers(a, b []int) ([]op, bool) {
	n, m := len(a), len(b)
	if n == 0 && m == 0 {
		return nil, true
	}
	maxD := min(n+m, MaxEdits)
	off := maxD + 1
	v := make([]int32, 2*maxD+3)
	var trace [][]int32
	for d := 0; d <= maxD; d++ {
		for k := -d; k <= d; k += 2 {
			var x int
			if k == -d || k != d && v[off+k-1] < v[off+k+1] {
				x = int(v[off+k+1])
			} else {
				x = int(v[off+k-1]) + 1
			}
			y := x - k
			for x < n && y < m && a[x] == b[y] {
				x, y = x+1, y+1
			}
			v[off+k] = int32(x)
			if x >= n && y >= m {
				trace = append(trace, append([]int32(nil), v[off-d:off+d+1]...))
				return back(trace, n, m), true
			}
		}
		trace = append(trace, append([]int32(nil), v[off-d:off+d+1]...))
	}
	return nil, false
}

// back walks the kept reaches from the end to the start: trace[d][k+d] is round d's furthest x on diagonal k. Each
// round back is one edit, from where round d-1 reached on the diagonal it came from, and the run of kept lines after it.
func back(trace [][]int32, n, m int) []op {
	var rev []op
	x, y := n, m
	for d := len(trace) - 1; d > 0; d-- {
		k := x - y
		at := func(k int) int { return int(trace[d-1][k+d-1]) }
		pk := k - 1
		if k == -d || k != d && at(k-1) < at(k+1) {
			pk = k + 1 // down: a line of b added
		}
		px := at(pk)
		py := px - pk
		mx := px
		if pk == k-1 {
			mx++ // right: a line of a deleted
		}
		for x > mx {
			x, y = x-1, y-1
			rev = append(rev, op{same, x, y})
		}
		if pk == k+1 {
			rev = append(rev, op{add, px, py})
		} else {
			rev = append(rev, op{del, px, py})
		}
		x, y = px, py
	}
	for x > 0 {
		x, y = x-1, y-1
		rev = append(rev, op{same, x, y})
	}
	out := make([]op, len(rev))
	for i, o := range rev {
		out[len(rev)-1-i] = o
	}
	return out
}

// hunk is one hunk: ops[i0:i1], over a's lines a0 to a1 and b's b0 to b1, half-open.
type hunk struct{ i0, i1, a0, a1, b0, b1 int }

// hunks groups the changes of ops with up to Context kept lines around each, merging two whose context meets.
func hunks(ops []op) []hunk {
	var out []hunk
	for i := 0; i < len(ops); {
		if ops[i].k == same {
			i++
			continue
		}
		start := max(0, i-Context)
		end := i
		for end < len(ops) {
			if ops[end].k != same {
				end++
				continue
			}
			run := end
			for run < len(ops) && ops[run].k == same {
				run++
			}
			if run == len(ops) || run-end > 2*Context {
				end = min(end+Context, len(ops))
				break
			}
			end = run
		}
		h := hunk{i0: start, i1: end}
		h.a0, h.b0 = lineAt(ops, start)
		h.a1, h.b1 = h.a0, h.b0
		for _, o := range ops[start:end] {
			if o.k != add {
				h.a1++
			}
			if o.k != del {
				h.b1++
			}
		}
		out = append(out, h)
		i = end
	}
	return out
}

// lineAt is where ops[i] sits in a and in b: the count of a's and b's lines before it.
func lineAt(ops []op, i int) (int, int) {
	na, nb := 0, 0
	for _, o := range ops[:i] {
		if o.k != add {
			na++
		}
		if o.k != del {
			nb++
		}
	}
	return na, nb
}

// span is a hunk's range as the header has it: start 1-based and count, the line before for an empty range.
func span(lo, hi int) string {
	if hi == lo {
		return fmt.Sprintf("%d,0", lo)
	}
	return fmt.Sprintf("%d,%d", lo+1, hi-lo)
}
