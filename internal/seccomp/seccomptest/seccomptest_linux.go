// Package seccomptest checks that a unit's command takes the services' filter (seccomp.InstallService) before its work.
package seccomptest

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TakesFilter fails t unless run takes the services' filter, and stops when it can't. run is the command with arguments
// it refuses, so it does nothing after the filter. A filter stays, so each case has a process of its own.
func TakesFilter(t *testing.T, run func() error) {
	t.Helper()
	const env = "AGENTBOX_TEST_FILTER"
	switch os.Getenv(env) {
	case "":
		for _, c := range []string{"free", "blocked"} {
			cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
			cmd.Env = append(os.Environ(), env+"="+c)
			if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
				t.Errorf("%s: %v\n%s", c, err, out)
			}
		}
	case "free":
		f, err := os.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		btrfs := func() error {
			_, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), 0xd0009411, 0) // BTRFS_IOC_TREE_SEARCH
			return e
		}
		if err := btrfs(); err == unix.EOPNOTSUPP {
			t.Fatalf("a btrfs ioctl before the filter: %v, so this test can't see the filter", err)
		}
		if err := run(); err == nil || strings.Contains(err.Error(), "service filter") {
			t.Fatalf("the command, with arguments to refuse: %v", err)
		}
		if err := btrfs(); err != unix.EOPNOTSUPP {
			t.Errorf("a btrfs ioctl after the command: %v, want %v", err, unix.EOPNOTSUPP)
		}
	case "blocked": // a thread with another filter can't take the process's
		held := make(chan error)
		go func() {
			runtime.LockOSThread()
			allow := unix.SockFilter{Code: unix.BPF_RET | unix.BPF_K, K: unix.SECCOMP_RET_ALLOW}
			err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
			if err == nil {
				err = unix.Prctl(unix.PR_SET_SECCOMP, unix.SECCOMP_MODE_FILTER, uintptr(unsafe.Pointer(&unix.SockFprog{Len: 1, Filter: &allow})), 0, 0)
			}
			held <- err
			select {}
		}()
		if err := <-held; err != nil {
			t.Fatal(err)
		}
		if err := run(); err == nil || !strings.Contains(err.Error(), "service filter") {
			t.Errorf("the command went on without the filter: %v", err)
		}
	}
}
