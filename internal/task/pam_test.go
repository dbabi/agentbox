package task

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/rootd/accounts"
)

const ubuntuLogin = `auth       optional   pam_faildelay.so  delay=3000000
session    required     pam_env.so readenv=1
# Prints the message of the day upon successful login.
session    optional   pam_motd.so motd=/run/motd.dynamic
session    optional   pam_motd.so noupdate
session    optional   pam_mail.so standard
@include common-session
`

func TestSkipMotd(t *testing.T) {
	out, err := SkipMotd(ubuntuLogin)
	if err != nil {
		t.Fatal(err)
	}
	l := strings.Split(out, "\n")
	if l[3] != "session [success=2 default=ignore] pam_succeed_if.so quiet uid >= 70001 uid <= 71999" || !strings.Contains(l[4], "motd=/run/motd.dynamic") {
		t.Fatalf("got:\n%s", out)
	}
	// #746: one line for the agent and app uids, which replaces an earlier release's ag-* line wherever it is
	old := strings.Replace(ubuntuLogin, "# Prints", "session [success=2 default=ignore] pam_succeed_if.so quiet user =~ ag-*\n# Prints", 1)
	if up, err := SkipMotd(old); err != nil || up != out || strings.Contains(up, "ag-*") {
		t.Fatalf("an earlier release's line: %v\n%s", err, up)
	}
	if lo, hi := accounts.UIDBase+1, accounts.UIDEnd-1; skipMark != fmt.Sprintf("pam_succeed_if.so quiet uid >= %d uid <= %d", lo, hi) {
		t.Errorf("the skip line's band is not the agent and app uids %d-%d: %s", lo, hi, skipMark)
	}
	again, _ := SkipMotd(out)
	if again != out {
		t.Fatalf("not idempotent:\n%s", again)
	}
	moved := strings.Replace(out, l[3]+"\n", "", 1) + l[3] + "\n"
	if fixed, _ := SkipMotd(moved); fixed != out {
		t.Fatalf("a misplaced line must move back:\n%s", fixed)
	}
	if _, err := SkipMotd("session optional pam_motd.so a\nsession optional pam_env.so\nsession optional pam_motd.so b\n"); err == nil {
		t.Fatal("non-adjacent pam_motd lines must be an error")
	}
	// #223: once the admin comments the motd lines out, the agent line goes too. Linux-PAM doesn't count comments in a
	// jump, so [success=2] would skip pam_mail and the first common-session line for every agent login.
	off := strings.ReplaceAll(out, "session    optional   pam_motd.so", "#session    optional   pam_motd.so")
	if got, err := SkipMotd(off); err != nil || strings.Contains(got, skipMark) ||
		got != strings.ReplaceAll(ubuntuLogin, "session    optional   pam_motd.so", "#session    optional   pam_motd.so") {
		t.Fatalf("%v:\n%s", err, got)
	}
}

// #223 R192: EnsureSkipMotd keeps the file's mode and leaves no temp file. It writes through gens.WriteAtomic (fsync,
// rename, fsync dir), so a power cut leaves the old or the new /etc/pam.d/login, never an empty one.
func TestEnsureSkipMotd(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "login")
	if err := os.WriteFile(p, []byte(ubuntuLogin), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := EnsureSkipMotd(p); err != nil {
		t.Fatal(err)
	}
	want, _ := SkipMotd(ubuntuLogin)
	b, _ := os.ReadFile(p)
	fi, _ := os.Stat(p)
	es, _ := os.ReadDir(dir)
	if string(b) != want || fi.Mode().Perm() != 0o640 || len(es) != 1 {
		t.Fatalf("mode %v, %d entries, content:\n%s", fi.Mode().Perm(), len(es), b)
	}
	if err := EnsureSkipMotd(filepath.Join(dir, "none")); err != nil {
		t.Fatalf("a missing file: %v", err)
	}
}
