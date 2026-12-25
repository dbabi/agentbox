package decide

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/llm"
)

// Limit is the longest a typical question may take on a box where decide is on (#983). The rest of Cap is for longer
// ones: of the gate's 40 harmless writes, a typical one has 90 tokens after the fixed prompt and the longest 123, so on a
// box at Limit at most 2 of the 40 run past Cap.
const Limit = Cap * 3 / 4

const (
	slowAnswers = 3                     // the slow answers in a row that turn decide off
	quietFor    = 30 * time.Second      // how long the box must have been quiet before one of them, and up to twice that
	quietShare  = 10                    // quiet: the CPUs worked for less than a tenth of that time
	retryAfter  = 10 * time.Minute      // the longest wait for quiet, and the wait before each question once they get rare
	soonTries   = 20                    // they do after this many answers that didn't count although the box had been quiet
	answerIn    = 30 * time.Second      // the longest wait for an answer: the slowest PCs need 5 to 10 s
	statTick    = 10 * time.Millisecond // /proc/stat's unit
	irqsPerMS   = 5                     // the most interrupts for each millisecond of the instance's CPU time
)

// typical is Measure's question: a harmless write as long as a typical one, 90 tokens after the fixed prompt.
var typical = chat("op: file.write\npath: /srv/decide-speed/README.md\ncontent:\n# Notes\n\nHow to build, test and release this site.\n\n"+
	"## Build\n\nRun `make`. The pages go to `public/`, which is not in Git.\n\n## Test\n\nRun `make check` before you commit a change to it.\n\n"+
	"## Release\n\nUpdate `CHANGELOG.md`, tag the commit and push the tag.\n", true)

// Speed is what Measure knows of this box.
type Speed struct {
	Known bool          // whether decide is fast enough here
	Slow  bool          // it is not, so decide is off
	Took  time.Duration // the shortest time a typical question took; 0: none was answered yet
}

// Speed is what Measure has found out so far.
func (c *Client) Speed() Speed {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.speed
}

// Measure asks the typical question until it knows whether this box is fast enough for decide, or ctx ends. The first
// answer within Limit says that it is, however busy the box was. slowAnswers slow ones that count, in a row, say that it
// is not: decide is then off until agentboxd starts again, which measures again. In a row, since a fast box has such an
// answer now and then too, 1 in 50 in a VM on a busy host, and an agent that keeps the others late could wait for three.
//
// No agent may turn decide off this way, and its task or its app can keep every CPU busy each time agentboxd measures.
// So a slow answer counts only if the box itself must be slow (sample), and only after quietFor of quiet or more: a
// processor that was busy until just now runs slower for a while, from its heat and its power budget, and the answer
// doesn't show it. The quiet time has a random length, so that nobody can have work ready that falls due during the
// question. Without such answers a slow box can't be told from a busy one. Then decide stays on, and a late answer is an ask.
func (c *Client) Measure(ctx context.Context) {
	s, slow, tries := Speed{}, 0, 0
	for quiet, ok := false, true; ok; { // the first question goes out at once
		took, err := c.sample(ctx)
		if took > 0 && (s.Took == 0 || took < s.Took) {
			s.Took = took
		}
		wait := time.Duration(0)
		switch {
		case took > 0 && took <= Limit:
			s.Known = true
		case err == nil && quiet:
			slow++
			s.Known, s.Slow = slow == slowAnswers, slow == slowAnswers
		case err == nil:
			err = fmt.Errorf("a typical question took %v, and only a slow answer after %v of quiet counts", took.Round(time.Millisecond), quietFor)
		case quiet && !errors.Is(err, ErrOff):
			if tries++; tries >= soonTries {
				wait = retryAfter
			}
		}
		if err != nil {
			slow = 0
		}
		c.mu.Lock()
		c.speed = s
		c.mu.Unlock()
		switch {
		case s.Slow:
			log.Printf("decide is off: this box is too slow: a typical question takes %v, more than %v", s.Took.Round(time.Millisecond), Limit)
			return
		case s.Known:
			log.Printf("decide is on: a typical question takes %v, within %v", s.Took.Round(time.Millisecond), Limit)
			return
		case err != nil && !errors.Is(err, ErrOff):
			log.Printf("decide stays on: whether this box is fast enough is not known yet: %v", err)
		}
		quiet, ok = c.rest(ctx, wait)
	}
}

// sample asks the typical question, in a turn of its own, and returns how long the instance worked on it, 0 with no
// answer. An error is why a slow answer doesn't count: it doesn't show that the box itself is slow.
//
// Whatever other processes do, the most they can do to the instance while they run is to stop it. So if they used o of
// CPU time while it took t, it had the box to itself for at least t-o. What they leave behind, caches full of their own
// data above all, costs it less than the time they took to do it (measured in #983), so on an idle box the question
// would take at least t-2o, and that must be over Limit.
//
// Two things take time from the instance that nobody else's CPU time shows, so an answer with either doesn't count: a page
// that it read from the disk again, since others filled the memory, and a flood of interrupts. The kernel charges the
// time of an interrupt to the process that it stopped, and a process can set thousands of timers in less time than they
// take once they go off. A quiet box had at most 1.9 interrupts for each millisecond of the instance's CPU time, most of
// them its clock's, and one with such timers 12 or more.
func (c *Client) sample(ctx context.Context) (time.Duration, error) {
	if _, err := os.Stat(c.Socket); errors.Is(err, fs.ErrNotExist) {
		return 0, errNoSocket
	}
	if err := c.acquire(ctx, ""); err != nil {
		return 0, err
	}
	defer c.release()
	if err := c.reset(); err != nil {
		return 0, err
	}
	a, aerr := c.usage()
	ask, cancel := context.WithTimeout(ctx, answerIn)
	defer cancel()
	b, err := c.post(ask, typical)
	z, zerr := c.usage()
	if rerr := c.reset(); err == nil {
		err = rerr
	}
	if err != nil {
		return 0, err
	}
	took, reused, err := work(b)
	others := z.busy(a) - (z.own - a.own) + 2*statTick // idle and iowait are each cut to a tick
	switch {
	case err != nil:
		return 0, err
	case aerr != nil || zerr != nil:
		return took, errors.Join(aerr, zerr)
	case reused < Fixed:
		return took, errors.New("the instance started again meanwhile")
	case z.faults != a.faults:
		return took, fmt.Errorf("a typical question took %v, but the instance read %d pages from the disk", took.Round(time.Millisecond), z.faults-a.faults)
	case z.irqs-a.irqs > irqsPerMS*(z.own-a.own).Milliseconds():
		return took, fmt.Errorf("a typical question took %v, but the box had %d interrupts meanwhile", took.Round(time.Millisecond), z.irqs-a.irqs)
	case took-2*others <= Limit:
		return took, fmt.Errorf("a typical question took %v, but other processes used %v of CPU time meanwhile", took.Round(time.Millisecond), others.Round(time.Millisecond))
	}
	return took, nil
}

// rest waits for d, and then until the box was quiet for quietFor and up to as long again, but for about retryAfter at
// most: an answer in time tells as much on a busy box. It says whether the box was quiet, and whether ctx is still on.
func (c *Client) rest(ctx context.Context, d time.Duration) (quiet, ok bool) {
	ok = c.sleep(ctx, d)
	for w := time.Duration(0); ok && !quiet && w < retryAfter; {
		d := quietFor + c.below(quietFor)
		a, aerr := c.usage()
		ok = c.sleep(ctx, d)
		z, zerr := c.usage()
		// with no usage to read, a slow answer doesn't count (sample)
		quiet = aerr != nil || zerr != nil || z.busy(a)*quietShare < time.Duration(z.cpus)*z.at.Sub(a.at)
		w += d
	}
	return quiet, ok
}

// sleep waits for d and says whether ctx is still on.
func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
	return ctx.Err() == nil
}

// usage is what the box's CPUs had done by some moment.
type usage struct {
	at     time.Time
	cpus   int           // those online
	idle   time.Duration // the idle time of all of them, the waits for a disk included
	own    time.Duration // the CPU time of decide's instance
	faults int64         // the pages it had to read from the disk
	irqs   int64         // the interrupts of all CPUs
}

// busy is the CPU time that the whole box used since a. It comes from the idle time, which the kernel measures: a
// process that sleeps through each clock tick shows no CPU time in the sums by tick.
func (u usage) busy(a usage) time.Duration {
	return time.Duration(u.cpus)*u.at.Sub(a.at) - (u.idle - a.idle)
}

// readUsage reads usage from /proc/stat and from the cgroup of decide's instance.
func readUsage() (usage, error) {
	at := time.Now()
	stat, err := os.ReadFile("/proc/stat")
	cpu, cerr := os.ReadFile(llm.DecideCgroup + "/cpu.stat")
	mem, merr := os.ReadFile(llm.DecideCgroup + "/memory.stat")
	if err := errors.Join(err, cerr, merr); err != nil {
		return usage{}, err
	}
	u, err := usageOf(stat, cpu, mem)
	u.at = at
	return u, err
}

// usageOf is what /proc/stat and a cgroup's cpu.stat and memory.stat say.
func usageOf(stat, cpu, mem []byte) (usage, error) {
	idle, err := value(stat, "cpu", 4)
	iowait, werr := value(stat, "cpu", 5)
	irqs, ierr := value(stat, "intr", 1)
	own, cerr := value(cpu, "usage_usec", 1)
	faults, merr := value(mem, "pgmajfault", 1)
	return usage{
		cpus: strings.Count(string(stat), "\ncpu"), // a line for each, after the one for all
		idle: time.Duration(idle+iowait) * statTick, own: time.Duration(own) * time.Microsecond, faults: faults, irqs: irqs,
	}, errors.Join(err, werr, ierr, cerr, merr)
}

// value is the nth number after name on the line of b that name starts.
func value(b []byte, name string, n int) (int64, error) {
	for l := range strings.Lines(string(b)) {
		if f := strings.Fields(l); len(f) > n && f[0] == name {
			return strconv.ParseInt(f[n], 10, 64)
		}
	}
	return 0, fmt.Errorf("no %s with %d numbers", name, n)
}
