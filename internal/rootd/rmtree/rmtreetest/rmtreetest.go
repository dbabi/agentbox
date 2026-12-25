// Package rmtreetest makes trees that a removal with one dir open for each level can't delete (internal/rootd/rmtree).
package rmtreetest

import (
	"errors"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// Chain makes a chain of n dirs in dir, each with a name of size bytes, and a file in the last. It starts from the last and
// moves the chain into a new dir each time: where something looks up the path of each call, as a Mac's security client
// does, a call far down takes milliseconds.
func Chain(t testing.TB, dir string, n, size int) {
	t.Helper()
	if runtime.GOOS != "linux" { // a Mac takes ten times as long, and no test lets the process have 1,200 files open
		n = min(n, 1200)
	}
	must := func(errs ...error) {
		if err := errors.Join(errs...); err != nil {
			t.Helper()
			t.Fatal(err)
		}
	}
	at, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	must(err)
	defer unix.Close(at)
	name, chain := strings.Repeat("d", size), "1"
	must(unix.Mkdirat(at, chain, 0o700))
	f, err := unix.Openat(at, chain+"/file", unix.O_WRONLY|unix.O_CREAT|unix.O_CLOEXEC, 0o600)
	must(err, unix.Close(f))
	for i := 2; i <= n; i++ {
		over := strconv.Itoa(i)
		must(unix.Mkdirat(at, over, 0o700), unix.Renameat(at, chain, at, over+"/"+name))
		chain = over
	}
	must(unix.Renameat(at, chain, at, name))
}

// FewFiles lets the process have at most n files open until the test ends.
func FewFiles(t testing.TB, n uint64) {
	t.Helper()
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &old); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &syscall.Rlimit{Cur: n, Max: old.Max}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Setrlimit(syscall.RLIMIT_NOFILE, &old) })
}
