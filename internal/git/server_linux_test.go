package git

import (
	"net/http/httptest"
	"runtime"
	"slices"
	"testing"
	"time"
)

// #659: a 404's floor that comes due while a GC mark worker holds the only P ends on time, as rootd's reply floors do
// (#656). As in alarm's TestFloorSleepThroughGC, the floor is 3 ms here, and the fastest of 7 counts: a busy CI runner
// can hold up any wake-up for its own CPU. Each GC's mark phase is under way before its request comes in and runs past
// the floor, so no runtime timer fires before the mark workers start, and a floor on time.Sleep waits for a mark
// worker to yield (#696).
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
	// that first miss sends its DENY on a goroutine of its own: once auditd has it, none of its socket events can wake the
	// P during a counted floor, which would end a floor on runtime timers on time too
	for end := time.Now().Add(5 * time.Second); len(b.audit.seen("type", "DENY")) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the first miss's DENY never reached auditd")
		}
	}
	time.Sleep(10 * time.Millisecond) // its reply and close
	var late, past []time.Duration
	for range 7 {
		marking, gc := make(chan struct{}), make(chan time.Time)
		go func() {
			close(marking)
			runtime.GC()
			gc <- time.Now()
		}()
		<-marking // with one P, this goroutine runs again only once runtime.GC has started the mark phase and waits
		w, start := &stamped{ResponseWriter: httptest.NewRecorder()}, time.Now()
		h.ServeHTTP(w, httptest.NewRequest("GET", "/nosuch/info/refs?service=git-upload-pack", nil))
		late = append(late, w.at.Sub(start)-notFoundDelay)
		if past = append(past, (<-gc).Sub(start.Add(notFoundDelay))); past[len(past)-1] < 10*time.Millisecond {
			t.Fatalf("a GC ended %v after the floor came due, too soon to show a floor waits through it", past[len(past)-1])
		}
	}
	runtime.KeepAlive(head)
	t.Logf("each 404's time past its %v floor: %v, the GC's end past the floor: %v", notFoundDelay, late, past)
	if slices.Sort(late); late[0] < 0 || late[0] > 5*time.Millisecond {
		t.Errorf("the fastest 404 through a GC cycle left %v after its floor, want 0 to 5ms", late[0])
	}
}
