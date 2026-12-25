package main

import (
	"io"
	"os"
	"regexp"
	"time"

	"golang.org/x/sys/unix"
)

// termSize is the admin terminal's size, or 24x80 when stdout is not a terminal.
func termSize(f *os.File) (int, int) {
	ws, err := unix.IoctlGetWinsize(int(f.Fd()), unix.TIOCGWINSZ)
	if err != nil || ws.Row == 0 || ws.Col == 0 {
		return 24, 80
	}
	return int(ws.Row), int(ws.Col)
}

// rawTerm puts a terminal stdin in raw mode, so keys reach the session as typed; it returns the restore.
func rawTerm(f *os.File) func() {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return func() {}
	}
	t := *old
	t.Iflag &^= unix.IGNBRK | unix.BRKINT | unix.PARMRK | unix.ISTRIP | unix.INLCR | unix.IGNCR | unix.ICRNL | unix.IXON
	t.Oflag &^= unix.OPOST
	t.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON | unix.ISIG | unix.IEXTEN
	t.Cflag &^= unix.CSIZE | unix.PARENB
	t.Cflag |= unix.CS8
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 1, 0
	if unix.IoctlSetTermios(fd, unix.TCSETS, &t) != nil {
		return func() {}
	}
	return func() { unix.IoctlSetTermios(fd, unix.TCSETS, old) }
}

// noEcho turns off a terminal stdin's echo for a secret typed at a prompt, keeping line editing; it returns the
// restore, and false when f is no terminal.
func noEcho(f *os.File) (func(), bool) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return func() {}, false
	}
	t := *old
	t.Lflag &^= unix.ECHO
	t.Lflag |= unix.ICANON | unix.ECHONL
	if unix.IoctlSetTermios(fd, unix.TCSETS, &t) != nil {
		return func() {}, false
	}
	return func() { unix.IoctlSetTermios(fd, unix.TCSETS, old) }, true
}

// pasted is what a paste left on terminal f after the line that was read (#370): the terminal would hand it to the shell,
// which shows it and keeps it in its history. It waits 0.2 s for more. The caller restores the terminal (noEcho).
func pasted(f *os.File) []byte {
	fd := int(f.Fd())
	t, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil
	}
	t.Lflag &^= unix.ICANON // the rest has no line end yet
	t.Cc[unix.VMIN], t.Cc[unix.VTIME] = 0, 2
	if unix.IoctlSetTermios(fd, unix.TCSETS, t) != nil {
		return nil
	}
	b, _ := io.ReadAll(io.LimitReader(f, 64<<10)) // a read that times out returns 0 bytes: the end
	return b
}

// utf8Term reports whether the admin's terminal decodes UTF-8, and returns what the admin typed meanwhile (#497). With
// stdin and stdout on a terminal, it writes a CR, ä (two bytes in UTF-8) and a cursor position request, and reads the
// reply: a terminal that decodes UTF-8 moved one column for ä, a Latin-1 one two. ä, not é: é has ambiguous East Asian
// width, which a CJK terminal may draw two columns wide. One that doesn't answer in 2 s counts as not, and so does a
// stdin or stdout that is no terminal, whose bytes may still reach one (ssh with no -t). It erases the ä again.
func utf8Term(in, out *os.File) (bool, []byte) {
	fd := int(in.Fd())
	if _, err := unix.IoctlGetTermios(int(out.Fd()), unix.TCGETS); err != nil {
		return false, nil
	}
	if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err != nil {
		return false, nil
	}
	defer rawTerm(in)()
	out.WriteString("\r\u00e4\x1b[6n")
	defer out.WriteString("\r\x1b[K")
	var got []byte
	for end := time.Now().Add(2 * time.Second); ; {
		if m := cpr.FindSubmatchIndex(got); m != nil {
			return string(got[m[2]:m[3]]) == "2", append(got[:m[0]:m[0]], got[m[1]:]...)
		}
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		// poll takes whole milliseconds: rounded up, so the wait never ends before end
		n, err := unix.Poll(p, max(0, int((time.Until(end)+time.Millisecond-1)/time.Millisecond)))
		if err == unix.EINTR {
			continue
		}
		if n != 1 {
			return false, got
		}
		b := make([]byte, 64)
		if n, _ = unix.Read(fd, b); n <= 0 {
			return false, got
		}
		got = append(got, b[:n]...)
	}
}

// cpr is a terminal's cursor position report, CSI row;column R, with its CSI as ESC [ or as U+009B in UTF-8. A raw 0x9B
// byte doesn't match: only a terminal outside UTF-8 mode sends one, and the timeout counts that as not UTF-8.
var cpr = regexp.MustCompile(`(?:\x1b\[|\x{9b})[0-9]+;([0-9]+)R`)
