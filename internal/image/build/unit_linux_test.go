package build

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

// Before it reads anything, the unit's process takes the filter that podman and each RUN step inherit: no btrfs ioctl,
// which with CAP_SYS_ADMIN reads and deletes any subvolume, whatever the unit sees of the host.
func TestRunTakesFilter(t *testing.T) {
	if os.Getenv("AGENTBOX_TEST_RUN") == "" { // a process of its own: a filter stays
		cmd := exec.Command(os.Args[0], "-test.run=^TestRunTakesFilter$", "-test.v")
		cmd.Env = append(os.Environ(), "AGENTBOX_TEST_RUN=1")
		if out, err := cmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestRunTakesFilter") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	if err := Run("arm64", "sha256:"+strings.Repeat("a", 64)); err == nil || !strings.Contains(err.Error(), unitRelease) {
		t.Fatalf("Run with no release: %v", err)
	}
	f, err := os.Open(".")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	const treeSearch = 0xd0009411 // BTRFS_IOC_TREE_SEARCH
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, f.Fd(), treeSearch, 0); e != unix.EOPNOTSUPP {
		t.Errorf("a btrfs ioctl after Run: %v, want %v", e, unix.EOPNOTSUPP)
	}
}
