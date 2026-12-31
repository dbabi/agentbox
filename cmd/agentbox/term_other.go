//go:build !linux

package main

import (
	"os"

	"golang.org/x/sys/unix"
)

const getTermios, setTermios = unix.TIOCGETA, unix.TIOCSETA

// attach runs on the box (Linux); elsewhere the terminal is left as it is.
func termSize(*os.File) (int, int)          { return 24, 80 }
func rawTerm(*os.File) func()               { return func() {} }
func pasted(*os.File) []byte                { return nil }
func utf8Term(_, _ *os.File) (bool, []byte) { return false, nil }
