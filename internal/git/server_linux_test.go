package git

import (
	"net/http/httptest"
	"runtime"
	"slices"
	"testing"
	"time"
)

// #659: a 404's floor that comes due while a GC mark worker holds the only P ends on time, as rootd's reply floors do
// (#656): the GC starts 3 ms before the floor and runs past it. A first 404 warms the path up uncounted. The second
// fastest of 5 counts: a busy CI runner can hold up a wake-up for its own CPU, and a runtime timer now and then fires
// before the GC's mark workers start.
func TestServe404FloorThroughGC(t *testing.T) {
	b := newHTTPBox(t)
	h := b.s.handler(b.t)
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	type node struct{ next *node }
	var head *node
	for range 8 << 20 { // a list the GC marks one node after another, for tens of ms on one P
		head = &node{head}
	}
	var late []time.Duration
	for i := range 6 {
		gc := make(chan time.Duration)
		w, start := &stamped{ResponseWriter: httptest.NewRecorder()}, time.Now()
		go func() {
			time.Sleep(notFoundDelay - 3*time.Millisecond)
			runtime.GC()
			gc <- time.Since(start)
		}()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/nosuch/info/refs?service=git-upload-pack", nil))
		if end := <-gc; end < notFoundDelay+10*time.Millisecond {
			t.Fatalf("a GC ended %v after receipt, too soon to show the floor waits through it", end)
		}
		if i > 0 {
			late = append(late, w.at.Sub(start)-notFoundDelay)
		}
	}
	runtime.KeepAlive(head)
	t.Logf("each 404's time past its floor through a GC cycle: %v", late)
	if slices.Sort(late); late[0] < 0 || late[1] > 5*time.Millisecond {
		t.Errorf("the second fastest 404 left %v after its floor, want 0 to 5ms", late[1])
	}
}
