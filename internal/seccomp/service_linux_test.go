package seccomp

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"golang.org/x/sys/unix"
)

const subvolCreate = 0x5000940e // BTRFS_IOC_SUBVOL_CREATE

// ioctl with a NULL argument: with no filter the kernel answers ENOTTY, or EFAULT on btrfs, and never makes anything.
func ioctl(fd int, cmd uint64) error {
	_, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(cmd), 0)
	if e != 0 {
		return e
	}
	return nil
}

// The filter as a service installs it, in a child process since it can't be lifted: BTRFS_IOC_SUBVOL_CREATE gets
// EOPNOTSUPP, also with 0xdead00000000 in cmd; another ioctl still reaches the kernel; every thread has exactly one
// filter more than before (A-G13).
func TestInstallService(t *testing.T) {
	if os.Getenv("AGENTBOX_SECCOMP_CHILD") != "1" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestInstallService$", "-test.v")
		cmd.Env = append(os.Environ(), "AGENTBOX_SECCOMP_CHILD=1")
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestInstallService") {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return
	}
	d, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := ioctl(d, subvolCreate); errors.Is(err, unix.EOPNOTSUPP) {
		t.Fatalf("before the filter: %v, so this check can't tell the filter from the kernel", err)
	}
	before, after, err := InstallService()
	if err != nil {
		t.Fatal(err)
	}
	if after != before+1 {
		t.Errorf("Seccomp_filters %d -> %d, want one more", before, after)
	}
	for _, cmd := range []uint64{subvolCreate, 0xdead00000000 | subvolCreate, 0x9400} {
		if err := ioctl(d, cmd); !errors.Is(err, unix.EOPNOTSUPP) {
			t.Errorf("ioctl %#x: %v, want EOPNOTSUPP", cmd, err)
		}
	}
	var p [2]int
	if err := unix.Pipe(p[:]); err != nil {
		t.Fatal(err)
	}
	if _, err := unix.IoctlGetInt(p[0], unix.TIOCINQ); err != nil {
		t.Errorf("FIONREAD (TIOCINQ) on a pipe under the filter: %v", err)
	}
	tasks, _ := filepath.Glob("/proc/self/task/*/status")
	for _, f := range tasks {
		b, _ := os.ReadFile(f)
		for _, l := range strings.Split(string(b), "\n") {
			if v, ok := strings.CutPrefix(l, "Seccomp_filters:"); ok {
				if n, _ := strconv.Atoi(strings.TrimSpace(v)); n != after {
					t.Errorf("%s: %d filters, want %d on every thread (TSYNC)", f, n, after)
				}
			}
		}
	}
	if len(tasks) < 2 {
		t.Errorf("%d threads: the TSYNC check needs the Go runtime's", len(tasks))
	}
}

// garbage keeps the busy child's allocations on the heap.
var garbage atomic.Pointer[[]byte]

// skipUnderRace is why TestInstallServiceBusy skips, set by race_linux_test.go under -race only.
var skipUnderRace string

// #705: a service started without no_new_privs installs the filter, as the tasks gate's broker stand-ins start. Each
// child runs with GOGC=1 and two goroutines per P allocating, so the GC stops its goroutines for stack scans and the
// scheduler moves them between threads. no_new_privs is a thread's, and seccomp(2) refuses with EACCES on a thread
// without it or CAP_SYS_ADMIN. Without the thread held from the prctl through the seccomp call, about 1 child in 15
// failed, on 4 CPUs.
func TestInstallServiceBusy(t *testing.T) {
	if os.Getenv("AGENTBOX_SECCOMP_CHILD") == "busy" {
		debug.SetGCPercent(1)
		for range 2 * runtime.GOMAXPROCS(0) {
			go func() {
				for {
					b := make([]byte, 32<<10)
					garbage.Store(&b)
				}
			}()
		}
		if _, _, err := InstallService(); err != nil {
			t.Fatal(err)
		}
		return
	}
	if skipUnderRace != "" {
		t.Skip(skipUnderRace)
	}
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		t.Fatal(err)
	}
	st := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, ":"); ok {
			st[k] = strings.TrimSpace(v)
		}
	}
	if c, _ := strconv.ParseUint(st["CapEff"], 16, 64); c&(1<<unix.CAP_SYS_ADMIN) != 0 || st["NoNewPrivs"] != "0" {
		t.Skipf("CapEff %s, NoNewPrivs %s: a child would install the filter from any thread", st["CapEff"], st["NoNewPrivs"])
	}
	const children = 200
	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		fail []string
		slot = make(chan struct{}, 4)
	)
	for range children {
		wg.Add(1)
		slot <- struct{}{}
		go func() {
			defer func() { <-slot; wg.Done() }()
			cmd := exec.Command(os.Args[0], "-test.run=^TestInstallServiceBusy$", "-test.v")
			cmd.Env = append(os.Environ(), "AGENTBOX_SECCOMP_CHILD=busy")
			out, err := cmd.CombinedOutput()
			if err != nil || !strings.Contains(string(out), "--- PASS: TestInstallServiceBusy") {
				mu.Lock()
				fail = append(fail, fmt.Sprintf("%v: %s", err, out))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(fail) > 0 {
		t.Errorf("%d of %d children could not install the filter; the first:\n%s", len(fail), children, fail[0])
	}
}
