package render

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"agentbox/internal/ptytest"
)

// noRead fails the test if the pager reads what the human types.
type noRead struct{ t *testing.T }

func (r noRead) Read([]byte) (int, error) { r.t.Fatal("the pager read its input"); return 0, io.EOF }

// TestPager: long lines wrap after cols columns, a rune outside ASCII counting as 2, onto rows that start with the
// continuation prefix; the pager stops only when its input and output are both terminals, each time its rows and the
// more line, wrapped too, fill the terminal; q skips the rest of the agent's rows, with a note on each page, but never
// a footer or a stop; an input that ends at a stop is an error, after the rest; and a terminal under 20 columns, or too
// short for a row above the more line, is refused.
func TestPager(t *testing.T) {
	a := strings.Repeat("a", 100)
	if got := wrap(a, 40); !slices.Equal(got, []string{a[:40], cont + a[:36], cont + a[:24]}) {
		t.Errorf("wrap: %q", got)
	}
	e := strings.Repeat(string(rune(0xE9)), 30)
	if got := wrap(e, 20); !slices.Equal(got, []string{e[:20], cont + e[:16], cont + e[:16], cont + e[:8]}) {
		t.Errorf("wrap: %q", got)
	}
	if got := wrap("", 20); !slices.Equal(got, []string{""}) {
		t.Errorf("wrap of nothing: %q", got)
	}

	d := Doc{Header: []string{"h1", "h2"}, Fields: []string{"f1", "f2"},
		Text:   []string{"untrusted text", "  a (1 bytes, 1 code points)", `    "a"`, "  b (1 bytes, 1 code points)", `    "b"`},
		Footer: []string{ruleLine, "f1"}}
	all := strings.Join(lines(d), "\n") + "\n"
	var b bytes.Buffer
	if err := Pager(&b, noRead{t}, d, 3, 80); err != nil || b.String() != all {
		t.Errorf("not a terminal: %q, %v", b.String(), err)
	}
	for in, want := range map[string]string{
		"\n\n\n\n\n":  "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + strings.Join(d.Text[:2], "\n") + "\n" + moreLine + strings.Join(d.Text[2:4], "\n") + "\n" + moreLine + d.Text[4] + "\n" + ruleLine + "\n" + moreLine + "f1\n",
		"\nq\n\n":     "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + skippedLine + "\n" + ruleLine + "\n" + moreLine + "f1\n", // q skips rows, not stops
		"\n\n q \n\n": "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + strings.Join(d.Text[:2], "\n") + "\n" + moreLine + skippedLine + "\n" + ruleLine + "\n" + moreLine + "f1\n",
		"Q\n\n\n":     "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + skippedLine + "\n" + ruleLine + "\n" + moreLine + "f1\n", // q on the first page still shows the fields
		"q\n":         "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + "\n" + skippedLine + "\n" + ruleLine + "\nf1\n",
		"":            "h1\nh2\n" + moreLine + "\n" + "f1\nf2\n" + skippedLine + "\n" + ruleLine + "\nf1\n", // EOF: nothing more can be typed
	} {
		b.Reset()
		if err := pager(&b, strings.NewReader(in), d, 3, 80, true); err != map[string]error{"q\n": io.EOF, "": io.EOF}[in] || b.String() != want {
			t.Errorf("typed %q: %v\n%s\nwant\n%s", in, err, b.String(), want)
		}
	}
	// the pager reads one line at a time, leaving the rest to the prompts after it
	in := strings.NewReader("q\nyes\n")
	if err := pager(io.Discard, in, d, 10, 80, true); err != nil || in.Len() != len("yes\n") {
		t.Errorf("the pager left %d bytes, %v", in.Len(), err)
	}
	// a batch (#358): after q each page's untrusted text is a note, and the pager still stops before each later page's rows
	page := func(k string) Doc {
		return Doc{Header: []string{"[" + k + "/3] op"}, Fields: []string{"field " + k}, Text: []string{"untrusted text", "  body " + k}, Footer: []string{ruleLine}}
	}
	b.Reset()
	if err := pager(&b, strings.NewReader("q\n\n\n\n"), Doc{Header: []string{"ask.batch"}, Pages: []Doc{page("1"), page("2"), page("3")}}, 4, 80, true); err != nil ||
		b.String() != "ask.batch\n[1/3] op\nfield 1\n"+moreLine+skippedLine+"\n"+ruleLine+"\n[2/3] op\n"+moreLine+"field 2\n"+skippedLine+"\n"+ruleLine+"\n"+
			moreLine+"[3/3] op\nfield 3\n"+skippedLine+"\n"+moreLine+ruleLine+"\n" {
		t.Errorf("a batch after q:\n%s, %v", b.String(), err)
	}
	// the more line wraps as a row does, and a stop leaves room for all of it: at 12 by 60 it takes 2 rows, so 10 rows
	// of the page come before each stop, and none scrolls off (#346)
	var many []string
	for i := range 25 {
		many = append(many, fmt.Sprintf("row %d", i))
	}
	more := moreLine[:60] + "\n" + cont + moreLine[60:]
	b.Reset()
	if err := pager(&b, strings.NewReader("\n\n"), Doc{Fields: many}, 12, 60, true); err != nil ||
		b.String() != strings.Join(many[:10], "\n")+"\n"+more+strings.Join(many[10:20], "\n")+"\n"+more+strings.Join(many[20:], "\n")+"\n" {
		t.Errorf("12 by 60:\n%s, %v", b.String(), err)
	}
	// an unknown size is 24 by 80, and a hand-built Doc's controls are escaped before they reach the terminal
	b.Reset()
	if err := Pager(&b, noRead{t}, Doc{Header: []string{a, "a\x1bb" + string(rune(0x202E))}}, 0, 0); err != nil ||
		b.String() != a[:80]+"\n"+cont+a[:20]+"\n"+`a\u{001B}b\u{202E}`+"\n" {
		t.Errorf("an unknown size: %q, %v", b.String(), err)
	}
	// a terminal under 20 columns would wrap rows itself, agent text reaching column 0 with no prefix, so it is refused,
	// stops or not; and so is one with no row above the more line, which takes 5 rows at 20 columns and 1 at 80
	for _, c := range []struct {
		rows, cols int
		pause      bool
	}{{24, 19, true}, {24, 19, false}, {24, 1, false}, {5, 20, true}, {1, 80, true}} {
		b.Reset()
		if err := pager(&b, noRead{t}, d, c.rows, c.cols, c.pause); err == nil || b.Len() != 0 {
			t.Errorf("%d by %d, stops %v: %q, %v", c.rows, c.cols, c.pause, b.String(), err)
		}
	}
	for _, c := range [][2]int{{6, 20}, {2, 80}} {
		if err := pager(io.Discard, strings.NewReader(strings.Repeat("\n", 20)), d, c[0], c[1], true); err != nil {
			t.Errorf("%d by %d: %v", c[0], c[1], err)
		}
	}

	// terminals: TermSize reads TIOCGWINSZ, and the pager stops only when both ends are terminals
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, _, err := TermSize(r); err == nil || terminal(r) || terminal(&b) {
		t.Errorf("a pipe or a buffer is a terminal: %v", err)
	}
	master, slave := ptytest.Open(t, 33, 99)
	defer master.Close()
	out := make(chan string)
	go func() {
		var got bytes.Buffer
		io.Copy(&got, master) // until the slave closes, or the master does
		out <- got.String()
	}()
	if rows, cols, err := TermSize(slave); err != nil || rows != 33 || cols != 99 || !terminal(slave) {
		t.Fatalf("TermSize: %d, %d, %v", rows, cols, err)
	}
	if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 3, Col: 80}); err != nil {
		t.Fatal(err)
	}
	w.Close() // the pipe is at its end, so a pager that wrongly reads it gets EOF at once
	done := make(chan error, 1)
	go func() {
		var b bytes.Buffer
		err := Pager(&b, slave, d, 3, 80) // the output is no terminal
		if err == nil && b.String() != all {
			err = fmt.Errorf("into a buffer: %q", b.String())
		}
		if err == nil {
			err = Pager(slave, r, d, 3, 80) // the input is no terminal
		}
		if err == nil {
			_, err = master.WriteString("q\n\n\n")
		}
		if err == nil {
			err = Pager(slave, slave, d, 3, 80) // both are: q skips the agent's rows
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		master.Close() // a hangup ends the pager's read
		t.Fatal("the pager waited for input")
	}
	slave.Close()
	var got string
	select {
	case got = <-out:
	case <-time.After(10 * time.Second):
		master.Close()
		got = <-out
	}
	got = strings.ReplaceAll(got, "\r\n", "\n")
	if strings.Count(got, moreLine) != 3 || strings.Count(got, skippedLine) != 1 || strings.Count(got, `    "a"`) != 1 ||
		!strings.HasSuffix(got, skippedLine+"\n"+ruleLine+"\n"+moreLine+"f1\n") {
		t.Errorf("on a terminal:\n%s", got)
	}
}

// #165: a review's parts. q goes to the next part, a second q at the very next stop goes to the footer, and the footer ends
// in the parts that didn't show whole. A part that ended at a stop isn't one of them, and a q there skips nothing. An input that
// ends at a stop is an error, after all of that.
func TestPagerParts(t *testing.T) {
	ends := func(in string) error {
		if in == "" {
			return io.EOF
		}
		return nil
	}
	part := func(name string, lines int) Part {
		text := "== " + name + " ==\n"
		for i := 1; i < lines; i++ {
			text += fmt.Sprintf("%s %d\n", name, i)
		}
		return Part{name, text}
	}
	// at 6 by 80 a page has 5 rows and the more line
	d := Doc{Header: []string{"head"}, Parts: []Part{part("one", 24), part("two", 2), part("three", 20)}, Footer: []string{ruleLine, "foot"}}
	rows := func(d Doc, from, n int) string {
		all := strings.SplitAfter(strings.Join(d.Header, "\n")+"\n"+d.Parts[0].Text+d.Parts[1].Text+d.Parts[2].Text+strings.Join(d.Footer, "\n")+"\n", "\n")
		return strings.Join(all[from:from+n], "")
	}
	foot := ruleLine + "\nfoot\n"
	short := Doc{Header: []string{"head"}, Parts: []Part{part("one", 4), part("two", 9), part("three", 2)}, Footer: d.Footer}
	for _, c := range []struct {
		name string
		d    Doc
		in   string
		want string
	}{
		{"Enter alone", d, strings.Repeat("\n", 20), rows(d, 0, 5) + partLine + rows(d, 5, 5) + partLine + rows(d, 10, 5) + partLine + rows(d, 15, 5) + partLine + rows(d, 20, 5) +
			partLine + rows(d, 25, 5) + endLine + rows(d, 30, 5) + endLine + rows(d, 35, 5) + endLine + rows(d, 40, 5) + endLine + rows(d, 45, 4)},
		{"q, then Enter", d, "q\n" + strings.Repeat("\n", 20), rows(d, 0, 5) + partLine + rows(d, 25, 5) + endLine + rows(d, 30, 5) + endLine + rows(d, 35, 5) + endLine +
			rows(d, 40, 5) + endLine + rows(d, 45, 4) + leftLine + "one\n"},
		{"q q", d, "\nq\n Q \n", rows(d, 0, 5) + partLine + rows(d, 5, 5) + partLine + rows(d, 25, 5) + endLine + foot + leftLine + "one, three\n"},
		{"q at a part's end, then q", short, "q\nq\n", rows(short, 0, 5) + partLine + rows(short, 5, 5) + endLine + foot + leftLine + "two, three\n"},
		{"q at a part's end, Enter, q", short, "q\n\nq\n", rows(short, 0, 5) + partLine + rows(short, 5, 5) + endLine + rows(short, 10, 5) + endLine + foot + leftLine + "three\n"},
		{"q in the last part", d, strings.Repeat("\n", 6) + "q\n", rows(d, 0, 5) + partLine + rows(d, 5, 5) + partLine + rows(d, 10, 5) + partLine + rows(d, 15, 5) + partLine +
			rows(d, 20, 5) + partLine + rows(d, 25, 5) + endLine + rows(d, 30, 5) + endLine + foot + leftLine + "three\n"},
		{"the input ends", d, "", rows(d, 0, 5) + partLine + "\n" + foot + leftLine + "one, two, three\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			var b bytes.Buffer
			if err := pager(&b, strings.NewReader(c.in), c.d, 6, 80, true); err != ends(c.in) || b.String() != c.want {
				t.Errorf("%v\n%s\nwant\n%s", err, b.String(), c.want)
			}
		})
	}
	// it stops in a long head and a long footer too, and skips no row of them; an input that ends in the head shows no part
	long := Doc{Header: strings.Split("h1 h2 h3 h4 h5 h6 h7", " "), Parts: []Part{part("one", 3), part("two", 3)}, Footer: strings.Split("f1 f2 f3 f4 f5 f6 f7", " ")}
	for in, want := range map[string]string{
		"q\nq\n\n\n\n": "h1\nh2\nh3\nh4\nh5\n" + partLine + "h6\nh7\n== one ==\none 1\none 2\n" + endLine + "f1\nf2\nf3\nf4\nf5\n" + pageLine + "f6\nf7\n" + leftLine + "two\n",
		"":             "h1\nh2\nh3\nh4\nh5\n" + partLine + "\nh6\nh7\nf1\nf2\nf3\nf4\nf5\nf6\nf7\n" + leftLine + "one, two\n",
	} {
		var b bytes.Buffer
		if err := pager(&b, strings.NewReader(in), long, 6, 80, true); err != ends(in) || b.String() != want {
			t.Errorf("typed %q: %v\n%s\nwant\n%s", in, err, b.String(), want)
		}
	}
	// a page after the parts goes on in the same screen, and no q skips a row of it
	paged := short
	paged.Pages = []Doc{{Header: []string{"again:"}, Fields: []string{"a1", "a2", "a3", "a4", "a5", "a6", "a7"}, Text: []string{"text"}}}
	again := rows(short, 0, 5) + partLine + rows(short, 5, 5) + endLine + foot + leftLine + "two, three\nagain:\na1\n" + pageLine + "a2\na3\na4\na5\na6\n" + pageLine + "a7\n"
	for in, want := range map[string]string{
		"q\nq\n\n\n":   again + "text\n", // the parts' q is none for the text of a later page
		"q\nq\nq\nq\n": again + skippedLine + "\n",
		"":             rows(short, 0, 5) + partLine + "\n" + foot + leftLine + "two, three\nagain:\na1\na2\na3\na4\na5\na6\na7\n" + skippedLine + "\n",
	} {
		var b bytes.Buffer
		if err := pager(&b, strings.NewReader(in), paged, 6, 80, true); err != ends(in) || b.String() != want {
			t.Errorf("typed %q: %v\n%s\nwant\n%s", in, err, b.String(), want)
		}
	}
	var b bytes.Buffer
	if err := Pager(&b, noRead{t}, d, 6, 80); err != nil || b.String() != rows(d, 0, 49) {
		t.Errorf("not a terminal: %v\n%s", err, b.String())
	}
	// at 20 columns each more line takes 4 rows, so 5 rows are too few and the page of 6 has 2
	if err := pager(io.Discard, noRead{t}, d, 4, 20, true); err == nil {
		t.Error("a terminal with no row above the more line")
	}
	// the longest of the more lines leaves the room for rows, whichever is the next one
	s := &screen{pause: true, more: endLine}
	if err := s.fit(8, len(endLine)+1); err != nil || s.room != 6 {
		t.Errorf("%v, room for %d rows", err, s.room)
	}
	// a row is made when it shows: a review can hold more than 100 MiB
	big := Doc{Header: []string{"head"}, Parts: []Part{{"one", "== one ==\n" + strings.Repeat(strings.Repeat("x", 99)+"\n", 200_000)}, {"two", strings.Repeat("y", 20<<20)}}, Footer: d.Footer}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	b.Reset()
	if err := pager(&b, strings.NewReader("\nq\nq\n"), big, 24, 80, true); err != nil || !strings.HasSuffix(b.String(), foot+leftLine+"one, two\n") {
		t.Errorf("%v\n%s", err, b.String())
	}
	if runtime.ReadMemStats(&after); after.TotalAlloc-before.TotalAlloc > 1<<20 {
		t.Errorf("four pages took %d bytes", after.TotalAlloc-before.TotalAlloc)
	}
}

// #165: a human can make the window smaller at a stop. From the next page on each row fits it, those of a line that began on the
// page before too, so no text of a task's comes to the left edge. A window that is too small ends the pager with no row more.
func TestPagerResized(t *testing.T) {
	master, slave := ptytest.Open(t, 6, 80)
	defer master.Close()
	defer time.AfterFunc(20*time.Second, func() { master.Close() }).Stop() // a hangup ends every read
	x := func(cols, rows int) string {
		return strings.Repeat(cont+strings.Repeat("x", cols-len(cont))+"\n", rows)
	}
	want := strings.Repeat("x", 80) + "\n" + x(80, 4) + moreLine + "\n" + x(40, 5) + strings.Join(wrap(moreLine, 40), "\n") + "\n"
	sizes := []unix.Winsize{{Row: 8, Col: 40}, {Row: 8, Col: 19}}
	done := make(chan error, 1)
	go func() {
		err := Pager(slave, slave, Doc{Fields: []string{strings.Repeat("x", 2000)}, Footer: []string{ruleLine}}, 6, 80)
		slave.Close()
		done <- err
	}()
	var got []byte
	for b := make([]byte, 4096); ; {
		n, err := master.Read(b)
		if got = append(got, b[:n]...); err != nil || n == 0 {
			break
		}
		if strings.HasSuffix(string(got), " -- ") && len(sizes) > 0 {
			if err := unix.IoctlSetWinsize(int(slave.Fd()), unix.TIOCSWINSZ, &sizes[0]); err != nil {
				t.Fatal(err)
			}
			sizes = sizes[1:]
			master.WriteString("\n")
		}
	}
	if err := <-done; err == nil || !strings.Contains(err.Error(), "19 columns wide") {
		t.Errorf("the pager ends with %v", err)
	}
	if got := strings.ReplaceAll(string(got), "\r\n", "\n"); got != want {
		t.Errorf("the terminal has\n%s\nwant\n%s", got, want)
	}
}
