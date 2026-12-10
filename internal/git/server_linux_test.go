package git

import (
	"net/http/httptest"
	"runtime"
	"slices"
	"testing"
	"time"
)

// #659: a 404's floor that comes due while a GC mark worker holds the only P ends on time, as rootd's reply floors do
// (#656). As in rootd's TestFloorSleepThroughGC, the floor is 3 ms here, and a GC starts with each request and runs
// past it. The second fastest of 7 counts: a busy CI runner can hold up a wake-up for its own CPU, and now and then a
// runtime timer fires before the GC's mark workers start.
func TestServe404FloorThroughGC(t *testing.T) {
	b := newHTTPBox(t)
	h := b.s.handler(b.t)
	defer func(d time.Duration) { notFoundDelay = d }(notFoundDelay)
	notFoundDelay = 3 * time.Millisecond
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	type node struct{ next *node }
	var head *node
	for range 8 << 20 { // a list the GC marks one node after another, for tens of ms on one P
		head = &node{head}
	}
	h.ServeHTTP(&stamped{ResponseWriter: httptest.NewRecorder()}, httptest.NewRequest("GET", "/nosuch/info/refs?service=git-upload-pack", nil))
	var late, took []time.Duration
	for range 7 {
		gc := make(chan time.Duration)
		w, start := &stamped{ResponseWriter: httptest.NewRecorder()}, time.Now()
		go func() {
			runtime.GC()
			gc <- time.Since(start)
		}()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/nosuch/info/refs?service=git-upload-pack", nil))
		late = append(late, w.at.Sub(start)-notFoundDelay)
		if took = append(took, <-gc); took[len(took)-1] < notFoundDelay+10*time.Millisecond {
			t.Fatalf("a GC took %v, too short to show a floor waits through it", took[len(took)-1])
		}
	}
	runtime.KeepAlive(head)
	t.Logf("each 404's time past its %v floor: %v, through GCs of %v", notFoundDelay, late, took)
	if slices.Sort(late); late[0] < 0 || late[1] > 5*time.Millisecond {
		t.Errorf("the second fastest 404 through a GC cycle left %v after its floor, want 0 to 5ms", late[1])
	}
}
