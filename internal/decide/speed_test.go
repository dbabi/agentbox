package decide

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"agentbox/internal/decide/decidetest"
)

// answer is what a box does while decide's instance works on one typical question.
type answer struct {
	took   time.Duration // the instance's own time, which its reply tells
	others time.Duration // the CPU time that everything else used meanwhile
	faults int64         // the pages the instance read from the disk
	irqs   int64         // the interrupts of all CPUs
}

// box is a box of 4 CPUs with a clock of its own, which only its waits and its answers move.
type box struct {
	usage
	load    int      // how busy the CPUs are between two questions, in percent
	hidden  bool     // nothing says how busy they are
	answers []answer // one for each question, the last one for all after it
	asked   int
	waits   []time.Duration // Measure's, 100 at most
	onWait  func()
}

// measure is a client of b's stand-in after its Measure, for a synctest bubble.
func (b *box) measure(t *testing.T) *Client {
	c := bubbled(t, &decidetest.Server{Typical: func() []byte {
		a := b.answers[min(b.asked, len(b.answers)-1)]
		b.asked++
		// it may take longer than Cap, which is for an op's question alone
		time.Sleep(a.took)
		b.at, b.own, b.faults, b.irqs = b.at.Add(a.took), b.own+2*a.took, b.faults+a.faults, b.irqs+a.irqs // the instance works on two of the CPUs
		b.idle += 2*a.took - a.others
		return decidetest.Timed(decidetest.Digit(1, 0.95), Fixed, a.took)
	}})
	b.run(c)
	return c
}

func (b *box) run(c *Client) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.usage = usage{at: time.Now(), cpus: 4}
	c.usage = func() (usage, error) {
		if b.hidden {
			return usage{}, errors.New("no cgroup")
		}
		return b.usage, nil
	}
	c.below = func(d time.Duration) time.Duration { return d / 2 }
	c.sleep = func(ctx context.Context, d time.Duration) bool {
		b.waits = append(b.waits, d)
		b.at, b.idle = b.at.Add(d), b.idle+4*d*time.Duration(100-b.load)/100
		if b.onWait != nil {
			b.onWait()
		}
		if len(b.waits) == 100 {
			cancel()
		}
		return ctx.Err() == nil
	}
	c.Measure(ctx)
}

// quiet is Measure's waits before a question, and rare those once 20 answers after a quiet time didn't count.
var quiet, rare = []time.Duration{0, 45 * time.Second}, []time.Duration{10 * time.Minute, 45 * time.Second}

// #983 TestMeasure: the first typical question that is answered within 450 ms leaves decide on, however busy the box is.
// Three slow answers in a row, each after 30 to 60 s of quiet, here 45, and with too little other work to explain it, turn
// decide off: Risk then asks the instance nothing, and its error is ErrOff. The first question goes out at once, so it never
// counts as slow. While others keep the CPUs busy, flood them with interrupts or push the model out of memory, or while
// nothing says how busy the box is, no number of slow answers turns decide off; after 20 of them the questions get rare.
func TestMeasure(t *testing.T) { synctest.Test(t, testMeasure) }

func testMeasure(t *testing.T) {
	const ms, many = time.Millisecond, 40
	for _, c := range []struct {
		name  string
		b     box
		want  Speed
		asked int             // or more, for many
		waits []time.Duration // nil: not checked
	}{
		{"in time on a busy box", box{load: 100, answers: []answer{{450 * ms, 900 * ms, 9, 9000}}}, Speed{Known: true, Took: 450 * ms}, 1, []time.Duration{}},
		{"slow", box{answers: []answer{{812 * ms, 5 * ms, 0, 0}}}, Speed{Known: true, Slow: true, Took: 812 * ms}, 4, slices.Repeat(quiet, 3)},
		{"slow by a hair", box{answers: []answer{{511 * ms, 10 * ms, 0, 0}}}, Speed{Known: true, Slow: true, Took: 511 * ms}, 4, nil},
		{"others may be why it is slow, by a hair", box{answers: []answer{{510 * ms, 10 * ms, 0, 0}}}, Speed{Took: 510 * ms}, many, nil},
		{"busy during each question", box{answers: []answer{{812 * ms, 1600 * ms, 0, 0}}}, Speed{Took: 812 * ms}, many,
			slices.Concat(slices.Repeat(quiet, 20), slices.Repeat(rare, 30))},
		{"the model read from the disk again", box{answers: []answer{{812 * ms, 5 * ms, 1, 0}}}, Speed{Took: 812 * ms}, many, nil},
		{"a flood of interrupts", box{answers: []answer{{812 * ms, 5 * ms, 0, 8121}}}, Speed{Took: 812 * ms}, many, nil},
		{"as many interrupts as may be", box{answers: []answer{{812 * ms, 5 * ms, 0, 8120}}}, Speed{Known: true, Slow: true, Took: 812 * ms}, 4, nil},
		{"no word of how busy it is", box{hidden: true, answers: []answer{{812 * ms, 5 * ms, 0, 0}}}, Speed{Took: 812 * ms}, many, nil},
		{"busy between the questions", box{load: 10, answers: []answer{{812 * ms, 5 * ms, 0, 0}}}, Speed{Took: 812 * ms}, 7, nil},
		{"in time on a busy box, 10 minutes on", box{load: 100, answers: []answer{{900 * ms, 1800 * ms, 0, 0}, {440 * ms, 880 * ms, 0, 0}}},
			Speed{Known: true, Took: 440 * ms}, 2, append([]time.Duration{0}, slices.Repeat(quiet[1:], 14)...)},
		{"a little work between the questions", box{load: 9, answers: []answer{{812 * ms, 5 * ms, 0, 0}}}, Speed{Known: true, Slow: true, Took: 812 * ms}, 4, nil},
		{"slow twice, then in time", box{answers: []answer{{900 * ms, 0, 0, 0}, {900 * ms, 0, 0, 0}, {900 * ms, 0, 0, 0}, {440 * ms, 0, 0, 0}}}, Speed{Known: true, Took: 440 * ms}, 4, nil},
		{"slow, with an answer that doesn't count", box{answers: []answer{{900 * ms, 0, 0, 0}, {700 * ms, 0, 0, 0}, {800 * ms, 900 * ms, 0, 0}, {800 * ms, 0, 0, 0}}},
			Speed{Known: true, Slow: true, Took: 700 * ms}, 6, slices.Repeat(quiet, 5)},
		{"slow twice, then an answer that doesn't count, again and again", box{answers: slices.Repeat([]answer{{800 * ms, 900 * ms, 0, 0}, {900 * ms, 0, 0, 0}, {900 * ms, 0, 0, 0}}, 40)},
			Speed{Took: 800 * ms}, many, nil},
	} {
		cl := c.b.measure(t)
		if v := cl.Speed(); v != c.want || c.b.asked != c.asked && (c.asked < many || c.b.asked < many) {
			t.Errorf("%s: %+v after %d questions, want %+v after %d", c.name, v, c.b.asked, c.want, c.asked)
		}
		if c.waits != nil && !slices.Equal(c.b.waits, c.waits) {
			t.Errorf("%s: waited for %v, want %v", c.name, c.b.waits, c.waits)
		}
		v, err := cl.Risk(context.Background(), "file.write", write, time.Now().Add(time.Second))
		switch off := errors.Is(err, ErrOff); {
		case off != c.want.Slow, off && (v != Verdict{} || err.Error() != "decide is off: this box is too slow"), !off && (err != nil || v.Risk != 1):
			t.Errorf("%s: an op's question then: %+v, %v", c.name, v, err)
		}
	}
	// two that count, then a question after 10 minutes with no quiet time, then three
	b := box{answers: []answer{{900 * ms, 0, 0, 0}}}
	b.onWait = func() {
		b.load = 0
		if n := len(b.waits); n >= 4 && n < 19 {
			b.load = 100
		}
	}
	if v := b.measure(t).Speed(); v != (Speed{Known: true, Slow: true, Took: 900 * ms}) || b.asked != 7 {
		t.Errorf("busy after two that count: %+v after %d questions, want off after 7", v, b.asked)
	}
	// others' work brings interrupts and reads from the disk with it, so the journal names that work
	var lb strings.Builder
	log.SetOutput(&lb)
	defer log.SetOutput(os.Stderr)
	b = box{answers: []answer{{812 * ms, 1600 * ms, 3, 9000}}}
	b.measure(t)
	if want := "a typical question took 812ms, but other processes used 1.62s of CPU time meanwhile"; !strings.Contains(lb.String(), want) {
		t.Errorf("no journal line %q in %.400q", want, lb.String())
	}
}

// #983 TestMeasureNoAnswer: with no socket, Measure asks nothing until there is one. An instance that fails, and one that
// started again since the reset and so read the fixed prompt too, tell nothing, and after 20 of them the questions get rare.
func TestMeasureNoAnswer(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "llama.sock")
	c, s := New(sock), &decidetest.Server{}
	asked := 0
	s.Typical = func() []byte {
		asked++
		return decidetest.Timed(decidetest.Digit(1, 0.95), Fixed, 100*time.Millisecond)
	}
	up := serve(t, s)
	b := box{}
	b.onWait = func() {
		if len(b.waits) == 51 {
			os.Symlink(up, sock)
		}
	}
	if b.run(c); c.Speed() != (Speed{Known: true, Took: 100 * time.Millisecond}) || asked != 1 || len(b.waits) != 52 || slices.Max(b.waits) != 45*time.Second {
		t.Errorf("a socket that comes late: %+v after %d questions and %d waits of up to %v", c.Speed(), asked, len(b.waits), slices.Max(b.waits))
	}

	for name, h := range map[string]http.Handler{
		"an instance that fails": http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(500) }),
		"an instance that started again": &decidetest.Server{Typical: func() []byte {
			return decidetest.Timed(decidetest.Digit(1, 0.95), 0, 700*time.Millisecond)
		}},
	} {
		b := box{}
		c := New(serve(t, h))
		b.run(c)
		if v := c.Speed(); v.Known || v.Slow || !slices.Equal(b.waits[:42], slices.Concat(slices.Repeat(quiet, 20), rare)) {
			t.Errorf("%s: %+v, waits %v", name, v, b.waits[:42])
		}
	}
}

// #983 TestMeasureTurn: the typical question waits for its turn and holds it, between two resets, so it never meets an
// op's question in the instance.
func TestMeasureTurn(t *testing.T) { synctest.Test(t, testMeasureTurn) }

func testMeasureTurn(t *testing.T) {
	s, during := &decidetest.Server{}, -1
	c := bubbled(t, s)
	s.Typical = func() []byte {
		during = s.Resets()
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.busy {
			t.Error("the instance was free during the typical question")
		}
		return decidetest.Digit(1, 0.95)
	}
	if err := c.acquire(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	done := make(chan bool)
	go func() { c.Measure(context.Background()); close(done) }()
	synctest.Wait()
	if s.Resets() != 0 {
		t.Error("a request with no turn")
	}
	c.release()
	<-done
	if during != 1 || s.Resets() != 2 || c.busy {
		t.Errorf("%d resets before the question, %d in all, and the instance busy: %v", during, s.Resets(), c.busy)
	}
}

// #983 TestUsage: the idle time is that of all CPUs, their waits for a disk included, and so are the interrupts; the
// instance's CPU time and its pages read from the disk come from its cgroup. A file without them is an error.
func TestUsage(t *testing.T) {
	const stat = "cpu  4705 356 584 3699 23 23 0 7 0 0\ncpu0 1393 280 32 1848 11 10 0 3 0 0\ncpu1 3312 76 552 1851 12 13 0 4 0 0\nintr 114930548 113199788 3 0\nctxt 1990473\n"
	const cpu = "usage_usec 815000\nuser_usec 800000\nsystem_usec 15000\n"
	const mem = "anon 1048576\nfile 675713024\npgfault 1234\npgmajfault 12\n"
	u, err := usageOf([]byte(stat), []byte(cpu), []byte(mem))
	if want := (usage{cpus: 2, idle: 37220 * time.Millisecond, own: 815 * time.Millisecond, faults: 12, irqs: 114930548}); err != nil || u != want {
		t.Errorf("%+v, %v; want %+v", u, err, want)
	}
	for _, f := range [][3]string{{"", cpu, mem}, {stat, "", mem}, {stat, cpu, "anon 1\n"}, {strings.Replace(stat, "3699", "x", 1), cpu, mem},
		{strings.Replace(stat, "intr", "x", 1), cpu, mem}} {
		if u, err := usageOf([]byte(f[0]), []byte(f[1]), []byte(f[2])); err == nil {
			t.Errorf("%.40q, %.40q, %.40q: %+v and no error", f[0], f[1], f[2], u)
		}
	}
	a := usage{at: time.Unix(100, 0), cpus: 4, idle: 10 * time.Second}
	if b := (usage{at: time.Unix(101, 0), cpus: 4, idle: 12500 * time.Millisecond}).busy(a); b != 1500*time.Millisecond {
		t.Errorf("4 CPUs that idled for 2.5 s of 4 worked for %v", b)
	}
}
