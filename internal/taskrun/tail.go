package taskrun

import "unicode/utf8"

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

// Put adds what t doesn't have yet of s, which begins at the place at. If some is missing between that and t's end, t begins anew with s.
func (t *Tail) Put(at int64, s string) {
	if at > t.End() {
		t.at, t.text = at, t.text[:0]
	}
	t.text = append(t.text, s[min(t.End()-at, int64(len(s))):]...)
	if over := len(t.text) - TailMax; over > TailMax { // now and then, as each time moves what stays
		t.at, t.text = t.at+int64(over), append(t.text[:0], t.text[over:]...)
	}
}

// From is the text from the place at on, and the place where that begins. This is later than at if t doesn't have all of it.
func (t *Tail) From(at int64) (int64, string) {
	end := t.End()
	if at >= end {
		return at, ""
	}
	from := max(at, t.at, end-TailMax)
	for from > at && from < end && !utf8.RuneStart(t.text[from-t.at]) {
		from++
	}
	return from, string(t.text[from-t.at:])
}
