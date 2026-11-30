package witness

import (
	"bytes"
	"os"
	"reflect"
	"testing"
)

// FuzzLines: whatever a task writes, rootd keeps at most MaxKept bytes of well-formed lines, and every kept line passes
// the anchored pattern. read, which takes the lines past MaxKept in bulk, ends with the result of adding them one by one.
func FuzzLines(f *testing.F) {
	f.Add([]byte("dn_00000000000000000000000000 - BROKER_UNAVAILABLE forwarder\njunk\nEND " + string(bytes.Repeat([]byte("a"), 64)) + "\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		// one over-long line, counted but not parsed, takes all of MaxKept but 128 bytes; the input repeated 64 times
		// then crosses the cap
		in := append(bytes.Repeat([]byte("x"), MaxKept-128), '\n')
		for i := 0; i < 64; i++ {
			in = append(in, b...)
		}
		w := &W{}
		for _, l := range bytes.SplitAfter(in, []byte("\n")) {
			if len(l) > maxLine {
				w.add(nil, len(l)) // as read does: an over-long line counts every byte
			} else if len(l) > 0 {
				w.add(l, len(l))
			}
		}
		n := 0
		for _, l := range w.r.Lines {
			n += len(l) + 1
			if bytes.ContainsAny([]byte(l), "\n\x00") {
				t.Fatalf("kept %q", l)
			}
		}
		if n > MaxKept+64 || w.kept > MaxKept {
			t.Fatalf("kept %d bytes", n)
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer pr.Close()
		rd := &W{f: pr, done: make(chan struct{})}
		go rd.read()
		pw.Write(in)
		pw.Close()
		<-rd.done
		if !reflect.DeepEqual(rd.r, w.r) {
			t.Fatalf("read: bad %d, dropped %d, end %q, %d lines; one by one: bad %d, dropped %d, end %q, %d lines",
				rd.r.Bad, rd.r.Dropped, rd.r.End, len(rd.r.Lines), w.r.Bad, w.r.Dropped, w.r.End, len(w.r.Lines))
		}
	})
}
