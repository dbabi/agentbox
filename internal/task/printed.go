package task

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"os"
	"regexp"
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
	seen   [2]int64  // how far the looks have read each
	last   [2]string // the end of that, of a file without events
	events *events   // reads the first, if the CLI prints events
	cut    bool      // the next line that it reads lacks its start
	tail   taskrun.Tail
}

// overwritten is the states of a line before its last one: a bar that shows progress goes back to the line's start with \r.
var overwritten = regexp.MustCompile("[^\n]*\r([^\r\n])")

// shown is s in whole lines, as they stand on a terminal in the end, without colors.
func shown(s string) string {
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += "\n"
	}
	return color.ReplaceAllString(strings.ReplaceAll(overwritten.ReplaceAllString(s, "$1"), "\r", ""), "")
}

// look takes in the whole lines that are new in the files, and at the end also what no new line ends. Then it frees what is in them before the
// newest maxHeld bytes, or before the first event that isn't read yet. Its error says that it can't free them.
func (p *printed) look(end bool) error {
	var errs error
	for i := 1; i >= 0; i-- { // the steps on stderr come before the answer on stdout
		f := p.files[i]
		fi, err := f.Stat()
		if err != nil {
			return err
		}
		size := fi.Size()
		if size < p.seen[i] || p.emptied(i) {
			p.seen[i], p.last[i] = 0, ""
		}
		old := size - maxHeld
		if i == 0 && p.events != nil {
			if p.seen[i] < old { // one event alone has more than that
				p.seen[i], p.cut = old, true
			}
			p.seen[i] += lines(io.NewSectionReader(f, p.seen[i], size-p.seen[i]), end, func(l []byte) {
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
			if b = b[:n]; !end {
				b = b[:bytes.LastIndexByte(b, '\n')+1]
			}
			if len(b) > 0 {
				p.add(skip, shown(string(b)))
				p.seen[i] += skip + int64(len(b))
				p.last[i] = string(b[max(0, len(b)-64):])
			}
		}
		errs = errors.Join(errs, freeTo(f, old))
	}
	return errs
}

// emptied is whether file i was emptied since the last look. A shell's "> /dev/stderr" does that, since it opens the file by its name. What came
// in since then can be as long as what was there, so the size doesn't tell.
func (p *printed) emptied(i int) bool {
	b := make([]byte, len(p.last[i]))
	p.files[i].ReadAt(b, p.seen[i]-int64(len(b)))
	return string(b) != p.last[i]
}

// add puts s at the tail's end, after skip bytes that nobody gets to see.
func (p *printed) add(skip int64, s string) {
	p.tail.Put(p.tail.End()+skip, strings.ToValidUTF8(s, "\uFFFD"))
}

// lines gives each whole line of r to fn, and at the end also what no new line ends. It returns how many bytes those have.
func lines(r io.Reader, end bool, fn func(l []byte)) (n int64) {
	for in := bufio.NewReaderSize(r, 64<<10); ; {
		l, err := in.ReadBytes('\n')
		if err != nil && (!end || len(l) == 0) {
			return n
		}
		n += int64(len(l))
		fn(l)
	}
}

// said is what the task's result gets, once the CLI has ended with code: the end of what it printed, and how much that was. That is stdout alone,
// if the CLI ended well and said something there. Else the end of stderr comes after it, without colors: there Codex and opencode say why a
// run failed (#1137). Of a CLI that prints events, it is the text in them (events).
func (p *printed) said(code int) (string, int64) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.look(true)
	var out string
	var n int64
	var err error
	if p.events != nil {
		_, out = p.events.answer.From(0)
		n = p.events.answer.End()
	} else if out, n, err = endOf(p.files[0], MaxResultOutput); err != nil {
		return err.Error(), 0
	}
	if code == 0 && strings.TrimSpace(out) != "" {
		return out, n
	}
	errs, of, err := endOf(p.files[1], maxErrors+1) // one more, to see if a line begins there
	if err != nil {
		return err.Error(), 0
	}
	if i := strings.IndexByte(errs, '\n') + 1; int64(len(errs)) < of && i < len(errs) {
		errs = errs[i:] // from the first whole line on
	}
	plain := color.ReplaceAllString(errs, "")
	n += of - int64(len(errs)-len(plain))
	if out != "" && !strings.HasSuffix(out, "\n") && plain != "" {
		out, n = out+"\n", n+1
	}
	out += plain
	return out[max(0, len(out)-MaxResultOutput):], n
}

// tellMost is how much goes to agentboxd in one call. A byte of it can take six in the request, which has at most gate.MaxRequest.
const tellMost = 10_000

// tell sends what is new in the tail to agentboxd after each pause. What agentboxd can't take goes out again after the next one. If it refuses a
// call for good, it gets no more of them: then nobody can watch this task, which goes on. Once the CLI has ended, ended brings what the task's
// result says. Then the rest goes out once, without that at its end.
func (r *Runner) tell(p *printed, pause time.Duration, ended <-chan string) {
	for sent, on := int64(0), true; on; {
		said := ""
		select {
		case said = <-ended:
			on = false
		case <-time.After(pause):
		}
		p.mu.Lock()
		at, s := p.tail.From(sent)
		p.mu.Unlock()
		if rest := strings.TrimSuffix(s, shown(said)); rest == "" || strings.HasSuffix(rest, "\n") {
			s = rest
		}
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
