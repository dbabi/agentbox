package task

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"agentbox/internal/gate"
	"agentbox/internal/ops"
	"agentbox/internal/taskrun"
)

// openPrinted is a printed with two empty files.
func openPrinted(t *testing.T) *printed {
	p := new(printed)
	for i := range p.files {
		f, err := os.OpenFile(filepath.Join(t.TempDir(), "f"), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		p.files[i] = f
	}
	return p
}

// #1143: each look takes the whole lines that came since the last one, from both files, as a person can read them.
func TestPrintedLook(t *testing.T) {
	p := openPrinted(t)
	var from int64
	long := strings.Repeat("0123456789abcde\n", 10_000)
	for _, c := range []struct {
		name, out, errs string // what is printed, and "0" in front empties the file before it
		gone            int64
		want            string
	}{
		{"both files", "an answer\n", "a step\n", 0, "an answer\na step\n"},
		{"nothing new", "", "", 0, ""},
		{"a line that isn't whole", "half", "", 0, ""},
		{"its end", " a line\nand", "", 0, "half a line\n"},
		{"a file that was emptied", "", "0again\n", 0, "again\n"},
		{"colors", "", "\x1b[0m\n> build\n\x1b[91;1mError: \x1b[0mno\n", 0, "\n> build\nError: no\n"},
		{"a bar that shows progress", "", "10%\r20%\r\ndone\n", 0, "10%\n20%\ndone\n"},
		{"bytes that are no text", "", "a\xff\xfeb\n", 0, "a\uFFFDb\n"},
		{"more than the tail takes", "", long, 160_000 - taskrun.TailMax + 16, long[:taskrun.TailMax-16]},
		{"the next line after it, and the end of one that began in an earlier look", " so on\n", "next\n", 0, "and so on\nnext\n"},
	} {
		for i, s := range []string{c.out, c.errs} {
			if rest, ok := strings.CutPrefix(s, "0"); ok && i == 1 && len(s) < 100 {
				if err := p.files[i].Truncate(0); err != nil {
					t.Fatal(err)
				}
				s = rest
			}
			if _, err := p.files[i].WriteString(s); err != nil {
				t.Fatal(err)
			}
		}
		if err := p.look(); err != nil {
			t.Fatal(err)
		}
		at, got := p.tail.From(from)
		if got != c.want || at-from != c.gone {
			t.Errorf("%s: %d bytes left out, then %d: %.200q; want %d, then %d: %.200q", c.name, at-from, len(got), got, c.gone, len(c.want), c.want)
		}
		from = p.tail.End()
	}
}

// #1143: of an event that is longer than what the file may hold, nothing is read: not as an event, and not as words of the CLI's. The next one
// counts again.
func TestPrintedLookLong(t *testing.T) {
	p := openPrinted(t)
	p.events = new(events)
	const size = maxHeld + 20_000_000
	for _, s := range []string{"", "x", "\n" + `{"type":"result","result":"Done."}` + "\n"} {
		if fi, err := p.files[0].Stat(); err != nil {
			t.Fatal(err)
		} else if err := p.files[0].Truncate(max(size, fi.Size())); err != nil { // zeros that take no room
			t.Fatal(err)
		}
		if _, err := p.files[0].WriteString(s); err != nil {
			t.Fatal(err)
		}
		if err := p.look(); err != nil {
			t.Fatal(err)
		}
	}
	if out, n, err := p.answer(); out != "Done.\n" || n != 6 || err != nil || p.tail.End() != 0 {
		t.Errorf("%d bytes: %.99q, %v, and %d to watch", n, out, err, p.tail.End())
	}
	if _, err := p.files[0].WriteString(strings.Repeat("x", 100)); err != nil {
		t.Fatal(err)
	}
	p.cut = true // as a look leaves it if such an event is the last thing that the CLI prints
	if out, _, _ := p.answer(); out != "Done.\n" {
		t.Errorf("the rest of such an event is in the answer: %.99q", out)
	}
}

// #1143: a file system that can't free a part of a file costs memory, and no word of the answer.
func TestPrintedLookNotFreed(t *testing.T) {
	p := openPrinted(t)
	p.events = new(events)
	name := p.files[0].Name()
	if err := os.WriteFile(name, []byte(`{"type":"result","result":"Done."}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(name) // a hole takes the right to write
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	p.files[0] = f
	if _, err := p.files[1].WriteString("a step\n"); err != nil {
		t.Fatal(err)
	}
	if err := p.look(); err == nil {
		t.Error("it says nothing of what it can't free")
	}
	if at, s := p.tail.From(0); at != 0 || s != "a step\n" {
		t.Errorf("the lines: %q at %d", s, at)
	}
	if out, n, err := p.answer(); out != "Done.\n" || n != 6 || err != nil {
		t.Errorf("the answer: %q, %d bytes, %v", out, n, err)
	}
}

// #1143: a CLI that prints events: the task's answer is the one that they hold, and the person who watches gets lines. Once an event is read, the
// file keeps none of it.
func TestRunEvents(t *testing.T) {
	t.Cleanup(func() { signal.Reset(syscall.SIGTERM, syscall.SIGINT) })
	const says = `{"type":"assistant","message":{"content":[{"type":"text","text":"Done."}]}}`
	const ends = `{"type":"result","subtype":"success","result":"Done."}`
	for _, c := range []struct {
		name, script string
		code         int
		out          string
		n            int
	}{
		{"a good end", `echo '` + says + `'; echo '` + ends + `'; echo step 1 >&2`, 0, "Done.\n", 6},
		{"it failed", `echo '` + ends + `'; echo why >&2; exit 1`, 1, "Done.\nwhy\n", 10},
		{"it was killed", `echo '` + says + `'; echo why >&2; kill -9 $$`, 137, "why\n", 4},
		{"half an event", `echo '` + ends + `'; printf '{"type":"result"'`, 0, "Done.\n", 6},
		{"no events", `echo the answer`, 0, "the answer\n", 11},
		{"its last words have no new line", `echo '` + ends + `'; printf 'bad key'; exit 1`, 1, "Done.\nbad key", 13},
		{"a long answer", `printf '{"type":"result","result":"'; head -c 70000 /dev/zero | tr '\0' x; echo '"}'`, 0, strings.Repeat("x", MaxResultOutput-1) + "\n", 70001},
	} {
		home := t.TempDir()
		if err := os.Mkdir(filepath.Join(home, ".agentbox"), 0o700); err != nil {
			t.Fatal(err)
		}
		code, out, n := (&Runner{Home: home, Work: home}).run([]string{"sh", "-c", c.script, eventForm}, "")
		if code != c.code || out != c.out || n != int64(c.n) {
			t.Errorf("%s: exit %d, %d bytes of %d: %.300q\nwant exit %d, %d bytes of %d: %.300q", c.name, code, len(out), n, out, c.code, len(c.out), c.n, c.out)
		}
	}
}

// fakeGate answers each call on a task's gate socket with what answer gives for it, or hangs up if that is nothing. got has the calls.
type fakeGate struct {
	sock string
	mu   sync.Mutex
	got  []string
}

func newFakeGate(t *testing.T, answer func(n int, at int64, text string) string) *fakeGate {
	g := &fakeGate{sock: filepath.Join(t.TempDir(), "gate.sock")}
	ln, err := net.Listen("unix", g.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for n := 0; ; n++ {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			line, _ := bufio.NewReader(c).ReadBytes('\n')
			var r struct {
				Method string
				Params struct {
					At   int64
					Text string
				}
			}
			if err := json.Unmarshal(line, &r); err != nil || len(line) > gate.MaxRequest {
				t.Errorf("a call of %d bytes: %v", len(line), err)
			}
			g.mu.Lock()
			g.got = append(g.got, fmt.Sprintf("%s %d %s", r.Method, r.Params.At, r.Params.Text))
			g.mu.Unlock()
			if s := answer(n, r.Params.At, r.Params.Text); s != "" {
				c.Write([]byte(s + "\n"))
			}
			c.Close()
		}
	}()
	return g
}

// calls waits until there are n calls, and for a while for one more, and returns all.
func (g *fakeGate) calls(t *testing.T, n int) []string {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		g.mu.Lock()
		got := slices.Clone(g.got)
		g.mu.Unlock()
		if len(got) >= n || time.Now().After(end) {
			return got
		}
	}
}

// #1143: what the CLI prints goes to agentboxd part by part. A part that agentboxd can't take now goes out again, with what came after it. Once it
// refuses one for good it gets no more.
func TestTell(t *testing.T) {
	limit := int64(8)
	refuses := func(d ops.Denial) string {
		b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": ops.RPCDenial, "message": d.Code, "data": d}})
		return string(b)
	}
	const good = `{"jsonrpc":"2.0","id":1,"result":{}}`
	big := strings.Repeat("\x01", 25_000) // six bytes each in the request
	wide := "x" + strings.Repeat("ß", 7000)
	for _, c := range []struct {
		name   string
		answer func(n int, at int64, text string) string
		prints []string // each once there were that many calls
		want   []string
	}{
		{"one by one", func(int, int64, string) string { return good }, []string{"one\n", "two\n"}, []string{"task.output 0 one\n", "task.output 4 two\n"}},
		{"more than one call takes", func(int, int64, string) string { return good }, []string{big}, []string{"task.output 0 " + big[:10_000], "task.output 10000 " + big[:10_000], "task.output 20000 " + big[:5000]}},
		{"no cut in a letter", func(int, int64, string) string { return good }, []string{wide}, []string{"task.output 0 " + wide[:9999], "task.output 9999 " + wide[9999:]}},
		{"no room for a connection", func(n int, _ int64, _ string) string {
			if n == 0 {
				return refuses(ops.Deny(ops.CapReached, "connections", ops.Slots{By: "gate", Limit: &limit}))
			}
			return good
		}, []string{"one\n"}, []string{"task.output 0 one\n", "task.output 0 one\n"}},
		{"it hangs up", func(n int, _ int64, _ string) string {
			if n < 2 {
				return ""
			}
			return good
		}, []string{"one\n"}, []string{"task.output 0 one\n", "task.output 0 one\n", "task.output 0 one\n"}},
		{"it doesn't know the call", func(n int, _ int64, _ string) string {
			return refuses(ops.Deny(ops.UnknownOp, "", ops.Slots{By: "gate"}))
		},
			[]string{"one\n", "two\n"}, []string{"task.output 0 one\n"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			g, p := newFakeGate(t, c.answer), new(printed)
			over, left := make(chan struct{}), make(chan struct{})
			go func() { (&Runner{Sock: g.sock}).tell(p, 5*time.Millisecond, over); close(left) }()
			for i, s := range c.prints {
				p.mu.Lock()
				p.add(0, s)
				p.mu.Unlock()
				g.calls(t, min(i+1, len(c.want)))
			}
			g.calls(t, len(c.want))
			time.Sleep(50 * time.Millisecond)
			if got := g.calls(t, 0); !slices.Equal(got, c.want) {
				t.Errorf("calls %.300q, want %.300q", got, c.want)
			}
			close(over)
			select {
			case <-left:
			case <-time.After(20 * time.Second):
				t.Error("it goes on after the CLI's end")
			}
		})
	}
}

// #1143: with agentboxd away for a while, nothing that the tail still has is lost, and the CLI runs on.
func TestTellAway(t *testing.T) {
	g := newFakeGate(t, func(int, int64, string) string { return `{"jsonrpc":"2.0","id":1,"result":{}}` })
	away := g.sock + ".away"
	if err := os.Rename(g.sock, away); err != nil {
		t.Fatal(err)
	}
	p, over := new(printed), make(chan struct{})
	defer close(over)
	go (&Runner{Sock: g.sock}).tell(p, 5*time.Millisecond, over)
	for _, s := range []string{"one\n", "two\n", "three\n"} {
		p.mu.Lock()
		p.add(0, s)
		p.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	if got := g.calls(t, 0); len(got) != 0 {
		t.Fatalf("calls %q while it is away", got)
	}
	if err := os.Rename(away, g.sock); err != nil {
		t.Fatal(err)
	}
	if got := g.calls(t, 1); !slices.Equal(got, []string{"task.output 0 one\ntwo\nthree\n"}) {
		t.Errorf("calls %q", got)
	}
}

// #1143: a whole run: the gate has a step before the CLI goes on.
func TestRunTells(t *testing.T) {
	t.Cleanup(func() { signal.Reset(syscall.SIGTERM, syscall.SIGINT) })
	home := t.TempDir()
	if err := os.Mkdir(filepath.Join(home, ".agentbox"), 0o700); err != nil {
		t.Fatal(err)
	}
	g := newFakeGate(t, func(_ int, _ int64, text string) string {
		if strings.Contains(text, "step 1\n") {
			if err := os.WriteFile(filepath.Join(home, "seen"), nil, 0o600); err != nil {
				t.Error(err)
			}
		}
		return `{"jsonrpc":"2.0","id":1,"result":{}}`
	})
	code, out, _ := (&Runner{Sock: g.sock, Home: home, Work: home}).run([]string{"sh", "-c", `echo step 1 >&2; i=0
		while [ ! -e seen ]; do sleep 0.05; i=$((i + 1)); [ $i -lt 400 ] || exit 3; done; echo the answer`}, "")
	if got := g.calls(t, 1); code != 0 || out != "the answer\n" || got[0] != "task.output 0 step 1\n" {
		t.Errorf("exit %d, %q, the calls %q", code, out, got)
	}
}
