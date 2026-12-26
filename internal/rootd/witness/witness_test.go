package witness

import (
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
)

func writer(t *testing.T, root, task string) *os.File {
	t.Helper()
	fd, err := syscall.Open(filepath.Join(root, task, "witness"), syscall.O_WRONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	return os.NewFile(uintptr(fd), "witness")
}

// cpu is the CPU time this process has used. A machine that is busy or stands still stretches the clock's time, not this.
func cpu() time.Duration {
	var u syscall.Rusage
	syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}

func TestWitness(t *testing.T) {
	root := t.TempDir()
	w, err := Create(root, "task_1", -1)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(root, "task_1", "witness")); fi.Mode()&os.ModeNamedPipe == 0 || fi.Mode().Perm() != 0o620 {
		t.Fatalf("FIFO mode %v", fi.Mode())
	}
	if _, err := Create(root, "task_1", -1); err == nil {
		t.Fatal("a second Create of the same task")
	}
	if _, err := Create(root, "../x", -1); err == nil {
		t.Fatal("bad task id accepted")
	}
	d := ops.Deny(ops.BrokerUnavailable, "egress", ops.Slots{By: "forwarder"})
	good := ops.WitnessLine(d)
	end := "END " + strings.Repeat("a", 64)
	f := writer(t, root, "task_1")
	f.WriteString(good + "\n" + "junk line\n" + strings.Repeat("x", 1000) + "\n")
	// 1 MiB of well-formed lines: rootd keeps at most MaxKept bytes, counts the rest, and still keeps the last END
	junk := ops.WitnessLine(ops.Deny(ops.BrokerUnavailable, "llm", ops.Slots{By: "forwarder"})) + "\n"
	for n := 0; n < 1<<20; n += len(junk) {
		if _, err := f.WriteString(junk); err != nil {
			t.Fatal(err)
		}
	}
	f.WriteString(end + "\n")
	f.Close()
	r := w.Drain()
	kept := 0
	for _, l := range r.Lines {
		kept += len(l) + 1
	}
	if r.Lines[0] != good || r.Bad != 2 || r.Dropped == 0 || kept > MaxKept || r.End != strings.Repeat("a", 64) || r.Incomplete {
		t.Fatalf("lines %d (%d bytes), first %q, bad %d, dropped %d, end %q", len(r.Lines), kept, r.Lines[0], r.Bad, r.Dropped, r.End)
	}
	if err := w.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "task_1")); !os.IsNotExist(err) {
		t.Fatal("Remove left the dir")
	}
}

func TestReopen(t *testing.T) {
	root := t.TempDir()
	w, err := Create(root, "task_2", -1)
	if err != nil {
		t.Fatal(err)
	}
	w.f.Close() // rootd stopped: nothing reads the FIFO
	<-w.done
	// a writer that finds no reader is refused at open, so nothing queues while rootd is down
	if _, err := os.OpenFile(filepath.Join(root, "task_2", "witness"), os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
		t.Fatal("open with no reader succeeded")
	}
	w2, err := Reopen(root, "task_2")
	if err != nil {
		t.Fatal(err)
	}
	f := writer(t, root, "task_2")
	f.WriteString(ids.New(ids.Denial) + " - BROKER_UNAVAILABLE forwarder\n")
	f.Close()
	if r := w2.Drain(); !r.Incomplete || len(r.Lines) != 1 {
		t.Fatalf("%+v", r)
	}
	w2.Remove()
}

// #935: Drain takes all that the pipe holds, also when rootd gets to read only after it, and it waits for no writer that
// is still there. One that goes on writing gets about maxPipe more bytes read.
func TestWitnessLateDrain(t *testing.T) {
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()
	defer pw.Close() // open until the end: a writer that is still there
	line := ops.WitnessLine(ops.Deny(ops.BrokerUnavailable, "egress", ops.Slots{By: "forwarder"})) + "\n"
	if _, err := pw.WriteString(strings.Repeat(line, 3) + "END " + strings.Repeat("a", 64) + "\n"); err != nil {
		t.Fatal(err)
	}
	w := &W{f: pr, done: make(chan struct{})}
	pr.SetReadDeadline(time.Now()) // as Drain does, before the reader has read a byte
	go w.read()
	if r := w.Drain(); len(r.Lines) != 3 || r.Bad != 0 || r.Dropped != 0 || r.End != strings.Repeat("a", 64) {
		t.Errorf("a reader that comes after Drain: %+v", r)
	}

	more := strings.Repeat(line, 20) // more than one read takes, and less than the smallest pipe holds, 4 KiB
	if _, err := pw.WriteString(more); err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(&fifo{pr, 1}); err != nil || len(b) == 0 || len(b) == len(more) {
		t.Errorf("a reader with 1 byte left to take: %d bytes, %v", len(b), err)
	}
}

// #222 R55: END lines after the first and bytes with no newline count against MaxKept, so a flood of either shows in
// Dropped; the last END is still kept.
func TestWitnessFloodCounted(t *testing.T) {
	end := "END " + strings.Repeat("a", 64) + "\n"
	for name, flood := range map[string]string{"END lines": strings.Repeat(end, 2*MaxKept/len(end)), "no newline": strings.Repeat("x", 2*MaxKept)} {
		root := t.TempDir()
		w, err := Create(root, "task_3", -1)
		if err != nil {
			t.Fatal(err)
		}
		f := writer(t, root, "task_3")
		if _, err := f.WriteString(flood); err != nil {
			t.Fatal(err)
		}
		f.Close()
		r := w.Drain()
		w.Remove()
		if r.Dropped == 0 || name == "END lines" && r.End != strings.Repeat("a", 64) {
			t.Errorf("%s: %+v", name, r)
		}
	}
}

// #222 R188: once one line is past MaxKept, every later line only counts in Dropped, also one that would still fit the
// bytes left, so no choice of line length keeps rootd parsing past the budget.
func TestWitnessPastBudget(t *testing.T) {
	root := t.TempDir()
	w, err := Create(root, "task_5", -1)
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Repeat("x", 254) + "\n" // a bad line, within maxLine
	f := writer(t, root, "task_5")
	// MaxKept/len(line) lines fit with 1 byte to spare; the next one doesn't, and then a 1-byte line would
	if _, err := f.WriteString(strings.Repeat(line, MaxKept/len(line)+1) + "\n"); err != nil {
		t.Fatal(err)
	}
	f.Close()
	r := w.Drain()
	w.Remove()
	if r.Bad != MaxKept/len(line) || r.Dropped != 2 {
		t.Fatalf("bad %d, dropped %d; want %d and 2", r.Bad, r.Dropped, MaxKept/len(line))
	}
}

// #222 R188: past MaxKept a flood costs rootd one read(2) per 64 KiB and no pattern match per line. 64 MiB of 2-byte
// lines take rootd's reader not much more CPU than a reader that only copies them out of a FIFO; 256-byte reads and a
// match per line took over 50 times as much. Every line still counts, and the END line after the flood is kept.
func TestWitnessFloodCheap(t *testing.T) {
	root := t.TempDir()
	chunk := []byte(strings.Repeat("x\n", 32<<10))
	flood := func(task string) time.Duration { // the pipe holds 64 KiB: the writes end once the reader took nearly all
		f := writer(t, root, task)
		defer f.Close()
		t0 := cpu()
		for i := 0; i < 1024; i++ {
			if _, err := f.Write(chunk); err != nil {
				t.Fatal(err)
			}
		}
		took := cpu() - t0
		f.WriteString("END " + strings.Repeat("b", 64) + "\n")
		return took
	}
	if err := os.Mkdir(filepath.Join(root, "copy"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(root, "copy", "witness"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Open(filepath.Join(root, "copy", "witness"), syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	cf := os.NewFile(uintptr(fd), "copy")
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := cf.Read(buf); err != nil {
				return
			}
		}
	}()
	// three floods through each reader, taken in turn, and the cheapest of each counts: caches that other processes fill
	// during one flood fail nothing (#427)
	var copies, reads []time.Duration
	for range 3 {
		copies = append(copies, flood("copy"))
		w, err := Create(root, "task_6", -1)
		if err != nil {
			t.Fatal(err)
		}
		reads = append(reads, flood("task_6"))
		r := w.Drain()
		w.Remove()
		if lines := 1024 * 32 << 10; r.Bad != MaxKept/2 || r.Dropped != lines-MaxKept/2 || r.End != strings.Repeat("b", 64) || len(r.Lines) != 0 {
			t.Fatalf("bad %d, dropped %d, end %q", r.Bad, r.Dropped, r.End)
		}
	}
	cf.Close()
	floor, took := slices.Min(copies), slices.Min(reads)
	t.Logf("64 MiB, 3 times each: rootd's reader %v of CPU, a copy %v", reads, copies)
	if took > 8*floor+100*time.Millisecond {
		t.Fatalf("64 MiB of lines past MaxKept took rootd's reader %v of CPU, a reader that only copies them %v", took, floor)
	}
}
