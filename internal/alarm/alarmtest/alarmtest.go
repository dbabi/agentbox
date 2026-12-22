// Package alarmtest checks that a reply floor ends on time through a GC cycle (#656, #659). It is never part of a
// release.
package alarmtest

import (
	"runtime"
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
	var past []time.Duration // when each floor ended, past its time
	for end := time.Now().Add(time.Minute); time.Now().Before(end); {
		marking, waiting, marked := make(chan struct{}), make(chan time.Time, 1), make(chan time.Time, 1)
		go func() {
			close(marking)
			runtime.GC()
			marked <- time.Now()
		}()
		// with one P, this goroutine runs again only once runtime.GC has started the mark phase and waits, and the next one
		// only once floor waits too: after it, the P has a mark worker to run, and nothing else
		<-marking
		go func() { waiting <- time.Now() }()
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
