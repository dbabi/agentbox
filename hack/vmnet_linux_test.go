package hack

import (
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// TestVMNetNoIOURing: QEMU 10.2.1 can miss the end of a disk read while it waits with io_uring (#1113), so what vmnet
// starts must get ENOSYS from io_uring_setup, which QEMU takes as a kernel that has no io_uring. The control is the same
// call outside vmnet: a kernel that has it fails it in another way, since the call has no parameters.
func TestVMNetNoIOURing(t *testing.T) {
	_, _, got := unix.Syscall(unix.SYS_IO_URING_SETUP, 1, 0, 0)
	if os.Getenv("VMNET_URING") != "" { // run by vmnet, as QEMU is
		if got != unix.ENOSYS {
			t.Fatalf("io_uring_setup under vmnet: %v", got)
		}
		return
	}
	if got == unix.ENOSYS {
		t.Skip("this kernel has no io_uring")
	}
	vmnet := buildVMNet(t)
	l, err := net.Listen("tcp4", "127.0.0.1:0") // a free port for vmnet's SSH forward, which nothing uses here
	if err != nil {
		t.Fatal(err)
	}
	port := strconv.Itoa(l.Addr().(*net.TCPAddr).Port)
	l.Close()
	cmd := exec.Command(vmnet, port, "--", os.Args[0], "-test.run=^TestVMNetNoIOURing$", "-test.v")
	cmd.Env = append(os.Environ(), "VMNET_URING=1")
	if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestVMNetNoIOURing") {
		t.Errorf("%v\n%s", err, out)
	}
}
