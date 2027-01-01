package taskrun

import (
	"bytes"
	"unicode/utf8"
)

// TailMax is how much a Tail gives.
const TailMax = 64 << 10

// Tail is the newest part of a text that grows: what a task's CLI prints, for agentbox task watch (#1143). taskrun has one, and sends
// what comes into it to agentboxd, which has another for each task. A place in the text is counted from its first byte, whether that is
// still there or not. So either side may miss a part, or get one twice, and both go on.
type Tail struct {
	at   int64 // the place where text begins
	text []byte
}

// End is the place where the text ends.
func (t *Tail) End() int64 { return t.at + int64(len(t.text)) }

// Put writes s at the place at, over what is there. If some is missing between that and what t has, t begins anew with s.
func (t *Tail) Put(at int64, s string) {
	if at < t.at || at > t.End() {
		t.at, t.text = at, t.text[:0]
	}
	t.text = append(t.text[:at-t.at], s...)
	if over := len(t.text) - TailMax; over > TailMax { // now and then, as each time moves what stays
		t.at, t.text = t.at+int64(over), append(t.text[:0], t.text[over:]...)
	}
}

// From is the text from the place at on, and the place where that begins. This is later than at if t doesn't have all of it. Then it begins
// with a whole line, unless that would leave out more than 1 KiB.
func (t *Tail) From(at int64) (int64, string) {
	end := t.End()
	if at >= end {
		return at, ""
	}
	from := max(at, t.at, end-TailMax)
	if from > at {
		rest := t.text[from-t.at:]
		if i := bytes.IndexByte(rest[:min(len(rest), 1<<10)], '\n') + 1; i < len(rest) {
			from += int64(i)
		}
		for from < end && !utf8.RuneStart(t.text[from-t.at]) {
			from++
		}
	}
	return from, string(t.text[from-t.at:])
}
