package render

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"testing"
	"time"
)

// noRead fails the test if the pager reads what the human types.
type noRead struct{ t *testing.T }

func (r noRead) Read([]byte) (int, error) { r.t.Fatal("the pager read its input"); return 0, io.EOF }

// TestPager: long lines wrap after cols columns, a rune outside ASCII counting as 2, onto rows that start with the
// continuation prefix; the pager stops only when its input and output are both terminals; and q skips the rest of the
// agent's rows but never the footer.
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
		"\n\n\n\n\n": "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + strings.Join(d.Text[:2], "\n") + "\n" + moreLine + strings.Join(d.Text[2:4], "\n") + "\n" + moreLine + d.Text[4] + "\n" + ruleLine + "\n" + moreLine + "f1\n",
		"\nq\n":      "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + skippedLine + "\n" + ruleLine + "\nf1\n",
		"\n\n q \n":  "h1\nh2\n" + moreLine + "f1\nf2\n" + moreLine + strings.Join(d.Text[:2], "\n") + "\n" + moreLine + skippedLine + "\n" + ruleLine + "\nf1\n",
		"Q\n":        "h1\nh2\n" + moreLine + "f1\nf2\n" + skippedLine + "\n" + ruleLine + "\nf1\n",        // q on the first page still shows the fields
		"":           "h1\nh2\n" + moreLine + "\n" + "f1\nf2\n" + skippedLine + "\n" + ruleLine + "\nf1\n", // EOF: nothing more can be typed
	} {
		b.Reset()
		if err := pager(&b, strings.NewReader(in), d, 3, 80, true); err != nil || b.String() != want {
			t.Errorf("typed %q:\n%s\nwant\n%s", in, b.String(), want)
		}
	}
	// the pager reads one line at a time, leaving the rest to the prompts after it
	in := strings.NewReader("q\nyes\n")
	if err := pager(io.Discard, in, d, 3, 80, true); err != nil || in.Len() != len("yes\n") {
		t.Errorf("the pager left %d bytes, %v", in.Len(), err)
	}
	// a narrow terminal wraps at 80, and a hand-built Doc's controls are escaped before they reach it
	b.Reset()
	if err := Pager(&b, noRead{t}, Doc{Header: []string{a, "a\x1bb" + string(rune(0x202E))}}, 2, 5); err != nil ||
		b.String() != a[:80]+"\n"+cont+a[:20]+"\n"+`a\u{001B}b\u{202E}`+"\n" {
		t.Errorf("narrow: %q, %v", b.String(), err)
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
	master, slave := openPTY(t, 33, 99)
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
			_, err = master.WriteString("q\n")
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
	if strings.Count(got, moreLine) != 1 || strings.Count(got, skippedLine) != 1 || strings.Count(got, `    "a"`) != 1 ||
		!strings.HasSuffix(got, skippedLine+"\n"+ruleLine+"\nf1\n") {
		t.Errorf("on a terminal:\n%s", got)
	}
}
