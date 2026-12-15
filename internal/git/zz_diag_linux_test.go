package git

// diag only, never merged: the tests as on main, beside the new ones (#520 group)

import (
	"net/http/httptest"
	"runtime"
	"slices"
	"testing"
	"time"
)

func TestDiagOld696(t *testing.T) {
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
