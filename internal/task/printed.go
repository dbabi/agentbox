package task

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"agentbox/internal/taskrun"
)

// printed is what the CLI prints: its two files in HOME, and the newest lines of both, on their way to agentboxd for agentbox task watch
// (#1143).
type printed struct {
	mu     sync.Mutex // held for a look, and for the read of the end: an orphan's next 50 MB must not free it in between
	files  [2]*os.File
	seen   [2]int64 // how far the looks have read each
	events *events  // reads the first, if the CLI prints events
	cut    bool     // the next line that it reads lacks its start
	tail   taskrun.Tail
}

// breaks are what ends a line on a terminal. A bar that shows progress goes back to the line's start instead of on to the next.
var breaks = strings.NewReplacer("\r\n", "\n", "\r", "\n")

// look takes in the whole lines that are new in the files. Then it frees what is in them before the newest maxHeld bytes, or before the
// first event that isn't read yet. Its error says that it can't free them.
func (p *printed) look() error {
	var errs error
	for i, f := range p.files {
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		size := fi.Size()
		if size < p.seen[i] { // a shell's "> /dev/stderr" has opened it by its name, and so emptied it
			p.seen[i] = 0
		}
		old := size - maxHeld
		if i == 0 && p.events != nil {
			if p.seen[i] < old { // one event alone has more than that
				p.seen[i], p.cut = old, true
			}
			p.seen[i] += lines(io.NewSectionReader(f, p.seen[i], size-p.seen[i]), func(l []byte) {
				if !p.cut {
					p.add(0, p.events.line(l))
				}
				p.cut = false
			})
			old = p.seen[i]
		} else {
			skip := max(0, size-p.seen[i]-taskrun.TailMax) // the tail has no room for more
			b := make([]byte, size-p.seen[i]-skip)
			n, _ := f.ReadAt(b, p.seen[i]+skip)
			if b = b[:bytes.LastIndexByte(b[:n], '\n')+1]; len(b) > 0 {
				p.add(skip, color.ReplaceAllString(breaks.Replace(string(b)), ""))
				p.seen[i] += skip + int64(len(b))
			}
		}
		errs = errors.Join(errs, freeTo(f, old))
	}
	return errs
}

// add puts s at the tail's end, after skip bytes that nobody gets to see.
func (p *printed) add(skip int64, s string) {
	p.tail.Put(p.tail.End()+skip, strings.ToValidUTF8(s, "\uFFFD"))
}

// lines gives each whole line of r to fn, and returns how many bytes those have.
func lines(r io.Reader, fn func(l []byte)) (n int64) {
	for in := bufio.NewReaderSize(r, 64<<10); ; {
		l, err := in.ReadBytes('\n')
		if err != nil {
			return n
		}
		n += int64(len(l))
		fn(l)
	}
}

// answer is the end of what the CLI printed to its stdout, and how much that was.
func (p *printed) answer() (string, int64, error) {
	if p.events == nil {
		return endOf(p.files[0], MaxResultOutput)
	}
	p.look()
	last, err := io.ReadAll(io.NewSectionReader(p.files[0], p.seen[0], MaxResultOutput)) // it may lack its line feed
	if len(last) > 0 && !p.cut {
		p.events.line(last)
	}
	_, out := p.events.answer.From(0)
	return out, p.events.answer.End(), err
}

// tellMost is how much goes to agentboxd in one call. A byte of it can take six in the request, which has at most gate.MaxRequest.
const tellMost = 10_000

// tell sends what is new in the tail to agentboxd after each pause, until ended closes. What agentboxd can't take goes out again after the
// next pause. If it refuses a call for good, it gets no more of them: then nobody can watch this task, which goes on.
func (r *Runner) tell(p *printed, pause time.Duration, ended <-chan struct{}) {
	for sent := int64(0); ; {
		select {
		case <-ended:
			return
		case <-time.After(pause):
		}
		p.mu.Lock()
		at, s := p.tail.From(sent)
		p.mu.Unlock()
		for s != "" {
			n := min(len(s), tellMost)
			for n < len(s) && !utf8.RuneStart(s[n]) {
				n--
			}
			err := r.call(request("task.output", map[string]any{"at": at, "text": s[:n]}), nil)
			if later(err) {
				break
			}
			if err != nil {
				return
			}
			at, s = at+int64(n), s[n:]
			sent = at
		}
	}
}
