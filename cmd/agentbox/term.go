package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.org/x/sys/unix"
)

// noEcho turns off a terminal stdin's echo for a secret typed at a prompt, keeping line editing; it returns the
// restore, and false when f is no terminal.
func noEcho(f *os.File) (func(), bool) {
	fd := int(f.Fd())
	old, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return func() {}, false
	}
	t := *old
	t.Lflag &^= unix.ECHO
	t.Lflag |= unix.ICANON | unix.ECHONL
	if unix.IoctlSetTermios(fd, setTermios, &t) != nil {
		return func() {}, false
	}
	return func() { unix.IoctlSetTermios(fd, setTermios, old) }, true
}

// isTTY reports that f is a terminal, so a person types what the command reads from it. isTerminal also says yes to /dev/null.
func isTTY(f *os.File) bool {
	_, err := unix.IoctlGetTermios(int(f.Fd()), getTermios)
	return err == nil
}

// secretLine reads one line from standard input. On a terminal it asks with prompt, and shows nothing of what is typed.
func secretLine(prompt string) (line string, asked bool, err error) {
	restore, asked := noEcho(os.Stdin)
	defer restore()
	if asked {
		fmt.Fprint(os.Stderr, prompt)
	}
	line, err = bufio.NewReader(io.LimitReader(os.Stdin, 64<<10)).ReadString('\n')
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return strings.TrimRight(line, "\r\n"), asked, err
}

// newSecret is a secret that is made now, so nothing can tell a slip of the finger: on a terminal it is typed twice.
func newSecret(name string) (string, error) {
	s, asked, err := secretLine(name + " (not shown): ")
	if err != nil || !asked {
		return s, err
	}
	again, _, err := secretLine("The same again: ")
	if err == nil && again != s {
		err = errors.New("the two are not the same. Nothing was made: run it again")
	}
	return s, err
}
