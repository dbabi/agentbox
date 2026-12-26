// Package alarm is the reply floors' sleep (§5.6): rootd's padded replies (#656), agentbox-git's 404s (#659) and the
// replies that agentboxd holds itself (#292). Each floor must end on time even while the Go runtime is in a GC cycle.
package alarm

import (
	"log"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// Sleep is a reply floor's sleep on a box (#656, #659). A runtime timer fires only when its P next runs the scheduler,
// and a GC mark worker can keep a P for 10 ms or more without looking at the P's timers, so a reply floor that came due
// during a GC cycle left its reply late. So the floors of a process also share ITIMER_REAL: its SIGALRM wakes the
// runtime's signal thread, which holds no P, and the goroutine that thread readies makes the mark workers yield. A
// runtime timer of d stays the backstop, so the wait ends no sooner than d, and no later than time.Sleep(d) would if
// the alarm failed. Nothing else in the process may use ITIMER_REAL or SIGALRM.
func Sleep(d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-alarms().at(time.Now().Add(d)):
	case <-t.C:
	}
}

// alarm is the floors' ITIMER_REAL: due is each waiting floor's channel by its time, earliest first, and the timer is
// set for the first. failed is whether the last setitimer failed, so a failure logs once.
type alarm struct {
	mu     sync.Mutex
	due    []wake
	failed bool
}

type wake struct {
	at time.Time
	ch chan struct{}
}

var alarms = sync.OnceValue(func() *alarm {
	a, sig := &alarm{}, make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGALRM)
	go func() {
		for range sig {
			a.mu.Lock()
			a.next()
			a.mu.Unlock()
		}
	}()
	return a
})

// at is a channel closed at t or soon after, never before.
func (a *alarm) at(t time.Time) <-chan struct{} {
	ch := make(chan struct{})
	a.mu.Lock()
	defer a.mu.Unlock()
	i := len(a.due)
	for i > 0 && a.due[i-1].at.After(t) {
		i--
	}
	a.due = slices.Insert(a.due, i, wake{t, ch})
	a.next()
	return ch
}

// next closes the channels whose time has come, here too so they don't pile up if SIGALRM never comes, and sets
// ITIMER_REAL for the first one left, rounded up to the µs and 1 µs at least, as 0 clears it; with none left it clears
// it. The caller holds mu.
func (a *alarm) next() {
	now, n := time.Now(), 0
	for ; n < len(a.due) && !a.due[n].at.After(now); n++ {
		close(a.due[n].ch)
	}
	a.due = slices.Delete(a.due, 0, n)
	var it unix.Itimerval
	if len(a.due) > 0 {
		it.Value = unix.NsecToTimeval(max(a.due[0].at.Sub(now), time.Microsecond).Nanoseconds())
	}
	_, err := unix.Setitimer(unix.ItimerReal, it)
	if err != nil && !a.failed {
		log.Printf("reply floors: ITIMER_REAL not set, so they wait on runtime timers alone: %v", err)
	}
	a.failed = err != nil
}
