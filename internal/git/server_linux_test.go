package git

import (
	"net/http/httptest"
	"testing"
	"time"

	"agentbox/internal/alarm/alarmtest"
)

// #659: a 404's floor that comes due while a GC mark worker holds the only P ends on time, as rootd's reply floors do
// (#656): the check of alarm's TestFloorSleepThroughGC, with the floor at 3 ms here too.
func TestServe404FloorThroughGC(t *testing.T) {
	b := newHTTPBox(t)
	h := b.s.handler(b.t)
	defer func(d time.Duration) { notFoundDelay = d }(notFoundDelay)
	notFoundDelay = 3 * time.Millisecond
	miss := func() time.Time { // when a 404 left
		w := &stamped{ResponseWriter: httptest.NewRecorder()}
		h.ServeHTTP(w, httptest.NewRequest("GET", "/nosuch/info/refs?service=git-upload-pack", nil))
		return w.at
	}
	miss()
	// that first miss's DENY goes out on the Coalescer's goroutine: once auditd has it, none of its socket events can wake the
	// P during a counted floor, which would end a floor on runtime timers on time too
	for end := time.Now().Add(time.Minute); len(b.audit.seen("type", "DENY")) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the first miss's DENY never reached auditd")
		}
	}
	time.Sleep(10 * time.Millisecond) // its reply and close
	alarmtest.ThroughGC(t, notFoundDelay, 5*time.Millisecond, miss)
}
