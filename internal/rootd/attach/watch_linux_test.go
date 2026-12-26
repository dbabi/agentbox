package attach

import (
	"slices"
	"testing"
	"time"
)

// #154: inotify sees a token version that lives far less than one poll interval.
func TestWatchSeesShortLivedToken(t *testing.T) {
	home := t.TempDir()
	creds(t, home, access)
	var s Seen
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { s.Watch(home, time.Hour, stop); close(done) }()
	sees := func(token string) { // its first read comes after its inotify watches
		t.Helper()
		for end := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
			all, err := s.All()
			if slices.Contains(all, token) {
				return
			}
			if err != nil || time.Now().After(end) {
				t.Fatalf("not seen: %s: %q %v", token, all, err)
			}
		}
	}
	sees(access)
	short := "gate-oauth-at-short-lived-FFFFFFFFFFFFFFF"
	creds(t, home, short)
	sees(short)
	creds(t, home, "gate-oauth-at-final-GGGGGGGGGGGGGGGGGGGG")
	close(stop)
	<-done
}
