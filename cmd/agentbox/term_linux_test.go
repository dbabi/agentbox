package main

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"

	"agentbox/internal/rootd/attach"

	"golang.org/x/sys/unix"
)

// #497: utf8Term asks the terminal where ä left the cursor. Column 2 is a terminal that decodes UTF-8; column 3, as a
// Latin-1 one answers, and no answer in 2 s are not. What the admin typed meanwhile comes back for the session, the
// terminal's mode is restored, and ä is erased.
func TestUTF8Term(t *testing.T) {
	for _, c := range []struct {
		reply string // what the terminal sends once it got the request; "" sends nothing
		utf8  bool
		typed string
		wait  bool // utf8Term waits out its 2 s
	}{
		{"\x1b[7;2R", true, "", false},
		{"ab\x1b[12;3Rc", false, "abc", false},
		{"\u009b1;2R", true, "", false},
		{"\x9b1;3R", false, "\x9b1;3R", true}, // a raw 8-bit CSI: only a terminal outside UTF-8 mode sends one
		{"", false, "", true},
	} {
		m, s, err := attach.OpenPTY(os.Getuid(), 24, 80)
		if err != nil {
			t.Skip("no PTY:", err)
		}
		before, _ := unix.IoctlGetTermios(int(s.Fd()), unix.TCGETS)
		probe := make(chan []byte, 1)
		go func() { // the terminal
			var got []byte
			b := make([]byte, 64)
			for !bytes.HasSuffix(got, []byte("\x1b[6n")) {
				n, err := m.Read(b)
				if err != nil {
					break
				}
				got = append(got, b[:n]...)
			}
			m.WriteString(c.reply)
			probe <- got
		}()
		t0 := time.Now()
		u8, typed := utf8Term(s, s)
		took := time.Since(t0)
		after, _ := unix.IoctlGetTermios(int(s.Fd()), unix.TCGETS)
		m.SetReadDeadline(time.Now().Add(5 * time.Second))
		erase := make([]byte, 4)
		_, err = io.ReadFull(m, erase)
		if p := <-probe; string(p) != "\rä\x1b[6n" || u8 != c.utf8 || string(typed) != c.typed || err != nil || string(erase) != "\r\x1b[K" ||
			*after != *before || c.wait != (took >= 2*time.Second) {
			t.Errorf("reply %q: probe %q, utf8 %v, typed %q, then %q %v, %v; mode restored %v", c.reply, p, u8, typed, erase, err, took, *after == *before)
		}
		m.Close()
		s.Close()
	}
	if u8, typed := utf8Term(os.Stdin, os.Stdout); u8 || typed != nil { // go test's stdout is no terminal
		t.Errorf("no terminal: utf8 %v, typed %q", u8, typed)
	}
}

// #370: a token that is pasted over two lines arrives whole and unshown, and nothing of it is left for the shell. The
// terminal's mode is restored.
func TestReadLoginPasted(t *testing.T) {
	const a, b = "sk-ant-oat01-MADEUP-0123456789", "abcdefghijklmnopqrstuvwxyz"
	for _, paste := range []string{a + b + "\r", a + "\r" + b, a + "\r" + b + "\r", a + "\r\r" + b} {
		m, s, err := attach.OpenPTY(os.Getuid(), 24, 80)
		if err != nil {
			t.Skip("no PTY:", err)
		}
		before, _ := unix.IoctlGetTermios(int(s.Fd()), unix.TCGETS)
		go func() {
			for { // a paste that comes before the echo is off would show: noEcho is quick, a person is not
				if n, _ := unix.IoctlGetTermios(int(s.Fd()), unix.TCGETS); n.Lflag&unix.ECHO == 0 {
					break
				}
				time.Sleep(time.Millisecond)
			}
			m.WriteString(paste)
		}()
		got, err := readLogin(s)
		after, _ := unix.IoctlGetTermios(int(s.Fd()), unix.TCGETS)
		if got != a+b || err != nil || *after != *before {
			t.Errorf("%q: got %q, %v; mode restored %v", paste, got, err, *after == *before)
		}
		if n, err := unix.IoctlGetInt(int(s.Fd()), unix.TIOCINQ); n != 0 || err != nil {
			t.Errorf("%q: %d bytes left for the shell, %v", paste, n, err)
		}
		m.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if shown, _ := io.ReadAll(m); bytes.Contains(shown, []byte("MADEUP")) || bytes.Contains(shown, []byte(b)) {
			t.Errorf("%q: the terminal shows %q", paste, shown)
		}
		m.Close()
		s.Close()
	}
}
