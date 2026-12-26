package hack

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
)

// segments makes auditd's segments without chattr, which needs root.
type segments string

func (d segments) Create(seg uint64) error {
	return os.WriteFile(filepath.Join(string(d), audit.SegName(seg)), nil, 0o640)
}
func (d segments) Seal(seg uint64, _ string) error { return d.Create(seg + 1) }

// TestClearrec gives a real auditd the two records that clearrec prints (#951), and they clear the subject: every gate suite
// clears with them. The INTENT's sig is a signature over its h, as rootd's will be. The test takes the function out of
// pending-gate/lib.sh as the suites do, and runs it under dash, CI's /bin/sh, with its files in a dir of the test's.
func TestClearrec(t *testing.T) {
	for _, tool := range []string{"dash", "python3", "ssh-keygen"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " not installed")
		}
	}
	dir := t.TempDir()
	c := exec.Command("dash", "-euc", `sed -n '/^clearrec() {/,/^}/p' pending-gate/lib.sh | sed "s|dir=\"/run\"|dir=\"$0\"|" > "$0/clearrec.sh"
		. "$0/clearrec.sh"; clearrec workspace:a 1`, dir)
	c.Stderr = os.Stderr
	out, err := c.Output()
	recs := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	if err != nil || len(recs) != 2 {
		t.Fatalf("clearrec printed %d lines (%v), want an INTENT and its RESULT:\n%s", len(recs), err, out)
	}
	// auditd takes any text as the signature, so ssh-keygen says that it is one over h
	var intent struct {
		H   string
		Sig struct{ Armored string }
	}
	sig := filepath.Join(t.TempDir(), "sig")
	if err := json.Unmarshal([]byte(recs[0]), &intent); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sig, []byte(intent.Sig.Armored), 0o600); err != nil {
		t.Fatal(err)
	}
	c = exec.Command("ssh-keygen", "-Y", "check-novalidate", "-n", approval.Namespace, "-s", sig)
	c.Stdin = strings.NewReader(intent.H)
	if out, err := c.CombinedOutput(); err != nil {
		t.Errorf("the sig is not a signature over h: %v: %s", err, out)
	}
	a := &audit.Server{Dir: dir, Seal: segments(dir), ReserveBytes: 1 << 20, Logf: t.Logf}
	if err := a.Start(); err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	var rep audit.Reply
	for _, r := range append([]string{`{"type":"TAINT","subject":"workspace:a","source":"gate"}`}, recs...) {
		if rep = a.Handle("rootd", 0, 1, []byte(r)); !rep.OK {
			t.Fatalf("auditd answers %+v to %s", rep, r)
		}
	}
	if rep.Applied == nil || !*rep.Applied {
		t.Fatalf("the RESULT clears nothing: %+v", rep)
	}
}
