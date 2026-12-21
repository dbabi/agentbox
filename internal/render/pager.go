package render

import (
	"fmt"
	"io"
	"os"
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
	skippedLine = "  (the rest of the untrusted text is skipped)"
	minCols     = 20 // the narrowest terminal Pager writes to; moreLine takes at most 5 rows there
)

// Pager is the built-in pager (§5.4 step 5): it writes d to w, the header, the fields, the untrusted text, the footer
// and the summary, then each of a batch's pages the same way, one line per row. A line wider than cols columns wraps onto rows
// that start with cont; each rune outside ASCII counts as 2 columns, the most a terminal draws one with. Only when in
// and w are both terminals does it stop, each time the rows it wrote and the more line, wrapped the same way, fill
// rows: Enter shows the next page, and q skips the rest of the untrusted text, with a note on each page it skips, but
// never a footer or a stop. rows or cols 0 is a size TIOCGWINSZ did not give: 24 rows, 80 columns. A terminal under
// 20 columns is refused, and one too short to show a row above the more line too: there the terminal would wrap rows
// itself, and agent text would reach column 0 with no cont. Each line goes through escape.String first, so even a
// Doc built by hand sends the terminal no control.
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

type row struct {
	s     string
	agent bool // the agent's text, which q skips
	page  int  // 0 for the Doc's own rows, k for its kth page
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
	more := wrap(moreLine, cols)
	if pause && rows <= len(more) {
		return fmt.Errorf("render: the terminal is %d rows tall: the pager needs %d at %d columns", rows, len(more)+1, cols)
	}
	var all []row
	add := func(lines []string, agent bool, page int) {
		for _, l := range lines {
			s, _ := escape.String(l)
			for _, r := range wrap(s, cols) {
				all = append(all, row{r, agent, page})
			}
		}
	}
	for k, p := range append([]Doc{d}, d.Pages...) {
		add(p.Header, false, k)
		add(p.Fields, false, k)
		add(p.Text, true, k)
		add(p.Footer, false, k)
		add(p.Summary, false, k)
	}
	n, skip, noted := 0, false, -1
	for _, r := range all {
		if skip && r.agent && noted == r.page {
			continue // its page's note is out: no stop for a row the pager doesn't show
		}
		if pause && n == rows-len(more) {
			// its last row with no LF: the terminal echoes the human's Enter, so the page and the more line fill the screen
			if _, err := io.WriteString(w, strings.Join(more, "\n")); err != nil {
				return err
			}
			a, err := answer(in)
			if err != nil { // EOF: nothing more can be typed, and nothing ended the line
				if _, err := io.WriteString(w, "\n"); err != nil {
					return err
				}
				pause = false
			}
			if err != nil || strings.EqualFold(strings.TrimSpace(a), "q") {
				skip = true
			}
			n = 0
		}
		s := r.s
		if skip && r.agent {
			s, noted = skippedLine, r.page
		}
		if _, err := io.WriteString(w, s+"\n"); err != nil {
			return err
		}
		n++
	}
	return nil
}

// wrap splits an escaped line into rows of at most cols columns, every row after the first starting with cont.
func wrap(s string, cols int) []string {
	var rows []string
	var b strings.Builder
	w := 0
	for _, r := range s {
		n := 1
		if r >= utf8.RuneSelf {
			n = 2
		}
		if w+n > cols {
			rows = append(rows, b.String())
			b.Reset()
			b.WriteString(cont)
			w = len(cont)
		}
		b.WriteRune(r)
		w += n
	}
	return append(rows, b.String())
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
