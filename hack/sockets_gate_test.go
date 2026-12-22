package hack

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestSocketsGate runs two of sockets-gate.sh's functions under dash. reports(), with a shell function for agentbox: a
// change is reported only if sockets check fails and prints the wanted line, and the check log still gets what it
// printed. live(), with one for sleep: a socket that comes late, as ntfy's does (#802), is waited for, and one that never
// comes is named.
func TestSocketsGate(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("sockets-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	fn := func(name string) string {
		m := regexp.MustCompile(`(?m)^` + name + `\(\) \{.*\}$`).Find(src)
		if m == nil {
			t.Fatal(name + "() not found in sockets-gate.sh")
		}
		return string(m)
	}
	reports := strings.ReplaceAll(fn("reports"), "/tmp/sc.out", filepath.Join(t.TempDir(), "sc.out"))
	for _, c := range []struct {
		line, status string
		ok           bool
	}{
		{"WANT", "1", true},
		{"WANT", "0", false},  // the line, but sockets check passed
		{"OTHER", "1", false}, // a mismatch, but not the wanted one
	} {
		script := "ab() { echo " + c.line + "; return " + c.status + "; }\nA=ab\n" + reports + "\nreports WANT"
		out, err := exec.Command(dash, "-c", script).CombinedOutput()
		if (err == nil) != c.ok || !strings.Contains(string(out), c.line) {
			t.Errorf("sockets check printed %s and exited %s: reports gave %v and %q; want ok=%v and the output", c.line, c.status, err, out, c.ok)
		}
	}
	dir, err := os.MkdirTemp("", "live") // not t.TempDir: a socket's path has 104 bytes at most on macOS
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	for _, s := range []string{"rootd.sock", "late"} {
		l, err := net.Listen("unix", filepath.Join(dir, s))
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
	}
	script := "cd " + dir + "; n=0\nsleep() { n=$((n+1)); [ $n != 3 ] || mv late ntfy.sock; }\n" + fn("live") +
		"\nLIVE='rootd.sock ntfy.sock'; live; echo \"$n:$missing\"\nLIVE='rootd.sock gone.sock ntfy.sock'; live; echo \"$missing\""
	if out, err := exec.Command(dash, "-uc", script).CombinedOutput(); err != nil || string(out) != "3:\n gone.sock\n" {
		t.Errorf("live: %v %q, want ntfy.sock found after 3 waits, then gone.sock missing", err, out)
	}
}
