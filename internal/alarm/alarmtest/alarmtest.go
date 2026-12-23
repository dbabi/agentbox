// Package alarmtest checks that a reply floor ends on time through a GC cycle (#656, #659). It is never part of a
// release.
package alarmtest

import (
	"runtime"
	"runtime/metrics"
	"testing"
	"time"
)

// ThroughGC fails t unless a floor of d that comes due while a GC mark worker holds the only P ends within late of it.
// floor waits one out from its call on, and returns when it ended.
//
// A busy host can hold up any wake-up, for as long as it likes, so a floor that ends late shows nothing, and ThroughGC
// goes on, for a minute at most, until one ends on time (#826). That one shows that floors don't wait for the worker to
// yield: a runtime timer does, until sysmon preempts the worker, 10 ms or more after it took the P. A floor counts only
// if the worker had the P before the floor came due, and still had marking to do 10 ms after: else a runtime timer could
// be on time too.
func ThroughGC(t *testing.T, d, late time.Duration, floor func() time.Time) {
	t.Helper()
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	type node struct{ next *node }
	var head *node
	for range 3 << 20 { // a list the GC marks one node after another, for tens of ms on one P
		head = &node{head}
	}
	runtime.GC()             // so no cycle that the list started ends during a floor
	var past []time.Duration // when each floor ended, past its time
	for end := time.Now().Add(time.Minute); time.Now().Before(end); {
		waiting, marked, n := make(chan time.Time, 1), make(chan time.Time, 1), pauses()
		go func() {
			runtime.GC()
			marked <- time.Now()
		}()
		// the mark phase starts as the GC's first pause ends. Gosched gives the one P to the GC, and once more after that:
		// the first worker runs for its short share of the P only, and the next one for as long as nothing else can run
		for started := false; !started; runtime.Gosched() {
			started = pauses() != n
		}
		go func() { waiting <- time.Now() }() // runs once floor waits, and after it only the GC can run
		due := time.Now().Add(d)
		p := floor().Sub(due)
		past = append(past, p)
		if p < 0 {
			t.Fatalf("a floor of %v ended %v early", d, -p)
		}
		if w, m := <-waiting, <-marked; p <= late && w.Before(due.Add(-time.Millisecond)) && m.After(due.Add(10*time.Millisecond)) {
			t.Logf("each floor's time past %v: %v", d, past)
			return
		}
	}
	runtime.KeepAlive(head)
	t.Errorf("no floor of %v through a GC cycle ended within %v of its time and counted, of %d: %v", d, late, len(past), past)
}

// pauses is how many times the GC has stopped the world: twice a cycle, before its mark phase and after it.
func pauses() (n uint64) {
	s := []metrics.Sample{{Name: "/sched/pauses/total/gc:seconds"}}
	metrics.Read(s)
	for _, c := range s[0].Value.Float64Histogram().Counts {
		n += c
	}
	return n
}
