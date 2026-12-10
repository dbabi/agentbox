package alarm

import (
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"
)

// #656: a reply floor that comes due while a GC mark worker holds the only P ends on time. A runtime timer waits for
// the worker to yield, which an idle one does only for a runnable goroutine or network events, or when sysmon preempts
// it after 10 ms; the alarm's SIGALRM readies one at once. The fastest of 7 counts, as a busy CI runner can hold up
// any wake-up for its own CPU.
func TestFloorSleepThroughGC(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	type node struct{ next *node }
	var head *node
	for range 8 << 20 { // a list the GC marks one node after another, for tens of ms on one P
		head = &node{head}
	}
	Sleep(time.Millisecond) // the alarm starts outside the counted waits
	const d = 3 * time.Millisecond
	var late, took []time.Duration
	for range 7 {
		gc := make(chan time.Duration)
		start := time.Now()
		go func() {
			runtime.GC()
			gc <- time.Since(start)
		}()
		Sleep(d)
		late = append(late, time.Since(start)-d)
		if took = append(took, <-gc); took[len(took)-1] < d+10*time.Millisecond {
			t.Fatalf("a GC took %v, too short to show a floor waits through it", took[len(took)-1])
		}
	}
	runtime.KeepAlive(head)
	t.Logf("each floor's time past %v: %v, through GCs of %v", d, late, took)
	if slices.Sort(late); late[0] > 5*time.Millisecond { // rootd's padLate
		t.Errorf("each floor through a GC cycle ended more than 5ms late, the fastest %v", late[0])
	}
}

// #656: the floors share ITIMER_REAL, and each ends at its own time or after it, never before, whatever order they
// come in.
func TestFloorSleepNeverEarly(t *testing.T) {
	var wg sync.WaitGroup
	for i := range 60 {
		d := time.Duration(i*37%60+1) * time.Millisecond / 2 // 0.5-30 ms, out of order
		wg.Go(func() {
			start := time.Now()
			Sleep(d)
			if took := time.Since(start); took < d {
				t.Errorf("a floor of %v ended after %v", d, took)
			}
		})
	}
	wg.Wait()
}
