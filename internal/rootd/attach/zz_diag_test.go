package attach

// diag only, never merged: the tests as on main, beside the new ones (#520 group)

import (
	"slices"
	"testing"
	"time"
)

func TestDiagOld405(t *testing.T) {
	home := t.TempDir()
	creds(t, home, access)
	var s Seen
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { s.Watch(home, 10*time.Millisecond, stop); close(done) }()
	time.Sleep(50 * time.Millisecond)
	creds(t, home, "gate-oauth-at-rotated-EEEEEEEEEEEEEEEEEEE")
	close(stop)
	<-done
	if all, err := s.All(); err != nil || !slices.Contains(all, access) || !slices.Contains(all, "gate-oauth-at-rotated-EEEEEEEEEEEEEEEEEEE") {
		t.Fatalf("seen %q %v", all, err)
	}
}
