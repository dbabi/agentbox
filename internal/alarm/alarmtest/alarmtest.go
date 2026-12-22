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
// A busy host can hold up any wake-up, for as long as it likes, so a floor that ends late shows nothing. One that ends
// on time shows that it did not wait for the worker: a runtime timer fires once sysmon has the worker yield, 10 ms or
// more after it took the P. So ThroughGC goes on, for up to a minute, until a floor ends on time (#826). It counts one
// only if the worker had the P by the time it came due, and still marked 10 ms later.
func ThroughGC(t *testing.T, d, late time.Duration, floor func() time.Time) {
	t.Helper()
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
	type node struct{ next *node }
	var head *node
	for range 4 << 20 { // a list the GC marks one node after another, for tens of ms on one P
		head = &node{head}
	}
	var took []time.Duration // each floor's time past d
	for end := time.Now().Add(time.Minute); time.Now().Before(end); {
		marking, waits, marked := make(chan struct{}), make(chan time.Time, 1), make(chan time.Time)
		go func() {
			close(marking)
			runtime.GC()
			marked <- time.Now()
		}()
		<-marking                           // with one P, this goroutine runs again only once runtime.GC has started the mark phase and waits
		go func() { waits <- time.Now() }() // runs once floor waits, before the P has nothing but the GC to run
		due := time.Now().Add(d)
		past := floor().Sub(due)
		took = append(took, past)
		if past < 0 {
			t.Fatalf("a floor of %v ended %v early", d, -past)
		}
		if w, m := <-waits, <-marked; past <= late && w.Before(due.Add(-time.Millisecond)) && m.After(due.Add(10*time.Millisecond)) {
			t.Logf("each floor's time past %v: %v", d, took)
			return
		}
	}
	runtime.KeepAlive(head)
	t.Errorf("no floor of %v through a GC cycle ended within %v of it: %v", d, late, took)
}
