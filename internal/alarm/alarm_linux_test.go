package alarm

import (
	"sync"
	"testing"
	"time"

	"agentbox/internal/alarm/alarmtest"
)

// #656: a reply floor that comes due while a GC mark worker holds the only P ends on time. A runtime timer waits for
// the worker to yield, which an idle one does only for a runnable goroutine or network events, or when sysmon preempts
// it after 10 ms; the alarm's SIGALRM readies one at once. On time is within 5 ms, rootd's padLate.
func TestFloorSleepThroughGC(t *testing.T) {
	const d = 3 * time.Millisecond
	alarmtest.ThroughGC(t, d, 5*time.Millisecond, func() time.Time {
		Sleep(d)
		return time.Now()
	})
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
