package hack

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
)

// TestAuditGateLib runs each line of audit-gate.sh that sends guest_lib to the VM under dash, CI's /bin/sh, with a root
// that keeps what it reads: the VM must get guest_lib byte for byte. dash's echo turned headok's \1 into byte 0x01,
// so the #342 audit.head checks failed on every amd64 run and passed on the Mac, whose sh is bash.
func TestAuditGateLib(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("audit-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	lib := regexp.MustCompile(`(?s)\nguest_lib='([^']*)'\n`).FindSubmatch(src)
	if lib == nil || !regexp.MustCompile(`\\1`).Match(lib[1]) {
		t.Fatal("guest_lib, with headok's \\1, not found in audit-gate.sh")
	}
	sends := regexp.MustCompile(`(?m)^.*"\$guest_lib".*<<'EOF'.*$`).FindAll(src, -1)
	if len(sends) != 2 {
		t.Fatalf("found %d lines that send guest_lib, want 2 (before and after the reboot)", len(sends))
	}
	for i, send := range sends {
		got := filepath.Join(t.TempDir(), "guest")
		script := "OUT=/dev/null\nguest_lib='" + string(lib[1]) + "'\nroot() { cat > \"" + got + "\"; }\n" + string(send) + "\nchecks\nEOF\n"
		if out, err := exec.Command(dash, "-euc", script).CombinedOutput(); err != nil {
			t.Fatalf("send %d: %v\n%s", i+1, err, out)
		}
		b, _ := os.ReadFile(got)
		if want := string(lib[1]) + "\nchecks\n"; string(b) != want {
			n := 0
			for n < len(b) && n < len(want) && b[n] == want[n] {
				n++
			}
			t.Errorf("send %d: the VM gets guest_lib changed at byte %d: %q, want %q", i+1, n, b[n:min(n+40, len(b))], want[n:min(n+40, len(want))])
		}
	}
}
