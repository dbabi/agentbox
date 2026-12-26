package render

import (
	"bufio"
	"fmt"
	"io"
	"iter"
	"os"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/sys/unix"

	"agentbox/internal/escape"
)

const (
	// cont starts each row a long line wraps onto. No Doc line starts with it, so a wrapped row never passes for a
	// line of its own.
	cont        = "  | "
	moreLine    = "-- Enter: the next page. q, then Enter: skip the rest of the untrusted text -- "
	partLine    = "-- Enter: the next page. q, then Enter: the next part -- "
	endLine     = "-- Enter: the next page. q, then Enter: the end -- "
	skippedLine = "  (the rest of the untrusted text is skipped)"
	leftLine    = "left before the end: "
	minCols     = 20 // the narrowest terminal Pager writes to; moreLine takes at most 5 rows there
)

// Part is one named part of a text that a human leaves a part at a time (#165). Text holds its lines, each with an LF, and
// the first of them says what the part is.
type Part struct{ Name, Text string }

// Pager is the built-in pager (§5.4 step 5): it writes d to w, the header, the fields, the untrusted text, the footer
// and the summary, then each of a batch's pages the same way, one line per row. A line wider than cols columns wraps onto rows
// that start with cont; each rune outside ASCII counts as 2 columns, the most a terminal draws one with. Only when in
// and w are both terminals does it stop, each time the rows it wrote and the more line, wrapped the same way, fill
// rows: Enter shows the next page, and q skips the rest of the untrusted text, with a note on each page it skips, but
// never a footer or a stop. rows or cols 0 is a size TIOCGWINSZ did not give: 24 rows, 80 columns. A terminal under
// 20 columns is refused, and one too short to show a row above the more line too: there the terminal would wrap rows
// itself, and agent text would reach column 0 with no cont. Each line goes through escape.String first, so even a
// Doc built by hand sends the terminal no control.
//
// In a Doc with Parts, q goes to the next part, and a q at the very next stop goes to the footer, which then ends in the name
// of each part that the human didn't see whole. Neither skips the text of a page after it. A row is made when it is shown,
// because a review can have millions (#165).
func Pager(w io.Writer, in io.Reader, d Doc, rows, cols int) error {
	return pager(w, in, d, rows, cols, terminal(w) && terminal(in))
}

// TermSize is the size of the terminal f is, from TIOCGWINSZ, or an error when f is no terminal.
func TermSize(f *os.File) (rows, cols int, err error) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil {
		return 0, 0, err
	}
	return int(ws.Row), int(ws.Col), nil
}

func terminal(x any) bool {
	f, ok := x.(*os.File)
	if !ok {
		return false
	}
	_, _, err := TermSize(f)
	return err == nil
}

func pager(w io.Writer, in io.Reader, d Doc, rows, cols int, pause bool) error {
	if rows == 0 {
		rows = 24
	}
	if cols == 0 {
		cols = 80
	}
	if cols < minCols {
		return fmt.Errorf("render: the terminal is %d columns wide: the pager needs %d", cols, minCols)
	}
	more := moreLine
	if len(d.Parts) > 0 {
		more = partLine // longer than endLine
	}
	below := len(slices.Collect(wrap(more, cols)))
	if pause && rows <= below {
		return fmt.Errorf("render: the terminal is %d rows tall: the pager needs %d at %d columns", rows, below+1, cols)
	}
	s := &screen{w: bufio.NewWriter(w), in: in, cols: cols, room: rows - below, pause: pause, more: more}
	for _, p := range append([]Doc{d}, d.Pages...) {
		s.whole(p.Header, p.Fields)
		s.text(p.Text)
		left := s.parts(p.Parts)
		s.whole(p.Footer)
		if len(left) > 0 {
			s.whole([]string{leftLine + strings.Join(left, ", ")})
		}
		s.whole(p.Summary)
	}
	return s.w.Flush()
}

// screen is where pager writes, a row at a time, and what the human typed at its stops.
type screen struct {
	w     *bufio.Writer // it keeps its first error
	in    io.Reader
	cols  int
	room  int    // rows above the more line
	n     int    // rows since the last stop
	pause bool   // it stops when they fill the room
	more  string // the line it stops with
	q     bool   // the answer to the last stop was q
	skip  bool   // so was one before it
	ended bool   // nothing more can be typed or shown
}

// rows are the rows of one line of a Doc.
func (s *screen) rows(line string) iter.Seq[string] {
	e, _ := escape.String(line)
	return wrap(e, s.cols)
}

func (s *screen) row(r string) {
	s.w.WriteString(r)
	s.w.WriteByte('\n')
	s.n++
}

// stop waits for the human's line before a row that has no room, and reports whether it did.
func (s *screen) stop() bool {
	if !s.pause || s.n < s.room {
		return false
	}
	// its last row with no LF: the terminal echoes the human's Enter, so the page and the more line fill the screen
	s.w.WriteString(strings.Join(slices.Collect(wrap(s.more, s.cols)), "\n"))
	var a string
	err := s.w.Flush()
	if err == nil {
		a, err = answer(s.in)
	}
	if err != nil { // EOF: nothing more can be typed, and nothing ended the line
		s.w.WriteByte('\n')
		s.pause, s.ended = false, true
	}
	s.n, s.q = 0, strings.EqualFold(strings.TrimSpace(a), "q")
	s.skip = s.skip || s.q
	return true
}

// whole writes lines that no q skips.
func (s *screen) whole(blocks ...[]string) {
	for _, lines := range blocks {
		for _, l := range lines {
			for r := range s.rows(l) {
				s.stop()
				s.row(r)
			}
		}
	}
}

// text writes the untrusted text of one page, or, from a q on, one note in its place.
func (s *screen) text(lines []string) {
	for _, l := range lines {
		for r := range s.rows(l) {
			s.stop()
			if s.skip || s.ended {
				s.row(skippedLine) // and no stop for a row that doesn't show
				return
			}
			s.row(r)
		}
	}
}

// parts writes ps and returns the names of those that the human left before their end.
func (s *screen) parts(ps []Part) (left []string) {
	if len(ps) == 0 {
		return nil
	}
	defer func() { s.skip, s.more = false, endLine }()
part:
	for i, p := range ps {
		begun := false
		for l := range strings.Lines(p.Text) {
			for r := range s.rows(strings.TrimSuffix(l, "\n")) {
				again := s.q
				s.more = partLine
				if again || i == len(ps)-1 {
					s.more = endLine
				}
				stopped := s.stop()
				if s.ended || stopped && s.q && again {
					for _, p := range ps[i:] {
						left = append(left, p.Name)
					}
					return left
				}
				if stopped && s.q && begun {
					left = append(left, p.Name)
					continue part
				}
				s.row(r)
				begun = true
			}
		}
	}
	return left
}

// wrap are the rows of an escaped line, of at most cols columns, every row after the first starting with cont.
func wrap(s string, cols int) iter.Seq[string] {
	return func(yield func(string) bool) {
		lead, from, w := "", 0, 0
		for i, r := range s {
			n := 1
			if r >= utf8.RuneSelf {
				n = 2
			}
			if w+n > cols {
				if !yield(lead + s[from:i]) {
					return
				}
				lead, from, w = cont, i, len(cont)
			}
			w += n
		}
		yield(lead + s[from:])
	}
}

// answer reads one line from in a byte at a time, so the prompts that follow the pager get every later byte. It keeps
// at most 256 bytes of it.
func answer(in io.Reader) (string, error) {
	var b []byte
	c := make([]byte, 1)
	for {
		n, err := in.Read(c)
		if n == 1 && c[0] == '\n' {
			return string(b), nil
		}
		if n == 1 && len(b) < 256 {
			b = append(b, c[0])
		}
		if err != nil {
			return string(b), err
		}
	}
}
