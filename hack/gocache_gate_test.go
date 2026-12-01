package hack

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestGocacheGateChecksFail runs two of gocache-gate.sh's checks under dash, with the gate's own check() and stand-ins
// for the box: each fails when what it checks did not happen (#365). The EDQUOT check took its status from its cleanup,
// and on a rerun A-G8 (d) passed on the request log an earlier run left, whatever its diff found.
func TestGocacheGateChecksFail(t *testing.T) {
	dash, err := exec.LookPath("dash")
	if err != nil {
		t.Skip("dash not installed")
	}
	src, err := os.ReadFile("gocache-gate.sh")
	if err != nil {
		t.Fatal(err)
	}
	def := regexp.MustCompile(`(?m)^check\(\) \{.*\}$`).Find(src)
	call := func(title string) string {
		t.Helper()
		m := regexp.MustCompile(`check "` + regexp.QuoteMeta(title) + `[^"]*" '[^']*'`).Find(src)
		if def == nil || m == nil {
			t.Fatalf("check() or the check %q not found in gocache-gate.sh", title)
		}
		return string(m)
	}
	edquot, hostile := call("A-G10 a direct write past the kernel limit"), call("A-G8 (d) a hostile proxy")
	reqs := `printf '12:00:00 GET /_cache/go/example.com/m/@v/v1.1.0.%s\n' mod zip > $P`
	for _, c := range []struct {
		name, setup, call string
		pass              bool
	}{
		{"dd refused with EDQUOT", `setpriv() { echo "dd: error writing 'big': Disk quota exceeded" >&2; return 1; }`, edquot, true},
		{"dd wrote every byte", `setpriv() { :; }`, edquot, false},
		{"dd failed on another error", `setpriv() { echo "dd: error writing 'big': No space left on device" >&2; return 1; }`, edquot, false},
		{"the same version and time, only .mod and .zip requests", "echo v > $G/d0; echo v > $G/d1; " + reqs, hostile, true},
		{"another version, and the last run's request log", "echo v > $G/d0; echo w > $G/d1; " + reqs + "; cp $P $G/hreq", hostile, false},
		{"a forged list request", `echo v > $G/d0; echo v > $G/d1; echo "12:00:00 GET /_cache/go/example.com/m/@v/list" > $P`, hostile, false},
		{"no request", "echo v > $G/d0; echo v > $G/d1; : > $P", hostile, false},
	} {
		dir := t.TempDir()
		script := strings.ReplaceAll(string(def), "/tmp/gate-check.log", filepath.Join(dir, "check.log")) + "\n" +
			"G=" + dir + " C=" + dir + " A4=gd1 P=" + dir + "/standin.log hl=0\n" + c.setup + "\n" + c.call + "\n"
		out, err := exec.Command(dash, "-c", script).CombinedOutput()
		if err != nil || strings.HasPrefix(string(out), "PASS ") != c.pass {
			log, _ := os.ReadFile(filepath.Join(dir, "check.log"))
			t.Errorf("%s: %q %v, want pass %v; the check printed %q", c.name, out, err, c.pass, log)
		}
	}
}
