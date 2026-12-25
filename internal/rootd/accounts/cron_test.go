package accounts

import (
	"bytes"
	"log"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Reconcile takes away the crontab of an agent's or an app's user and puts its text in the journal. It leaves everyone
// else's, and what cron would not run.
func TestRemoveCrontabs(t *testing.T) {
	var journal bytes.Buffer
	log.SetOutput(&journal)
	defer log.SetOutput(os.Stderr)
	me := os.Getuid()
	for _, c := range []struct {
		name    string
		lo, hi  int
		removed bool
	}{{"below the band", me + 1, me + 2, false}, {"the band's first uid", me, me + 1, true}, {"past its last", me - 1, me, false}} {
		journal.Reset()
		spool := t.TempDir()
		tab, link := filepath.Join(spool, "ag-x"), filepath.Join(spool, "link")
		os.WriteFile(tab, []byte("* * * * * echo \x1b[2J"+strings.Repeat("x", 4000)), 0o600)
		os.Symlink(tab, link)
		if err := removeCrontabs(spool, c.lo, c.hi); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(tab); (err != nil) != c.removed {
			t.Errorf("%s: the crontab: %v", c.name, err)
		}
		if _, err := os.Lstat(link); err != nil {
			t.Errorf("%s: the link: %v", c.name, err)
		}
		if got := journal.String(); strings.Contains(got, tab) != c.removed || strings.Contains(got, `* * * * * echo \x1b[2Jxxx`) != c.removed ||
			strings.Contains(got, "\x1b") || len(got) > 1400 {
			t.Errorf("%s: the journal got %q", c.name, got)
		}
	}
	if err := removeCrontabs(filepath.Join(t.TempDir(), "none"), 0, me+1); err != nil {
		t.Errorf("a box with no cron: %v", err)
	}
}
