package main

import (
	"context"
	"math"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"agentbox/internal/decide"
)

// #32 TestDecideRelay: agentboxd's own client of decide's socket gets the answer the reply file holds at each call: with
// no file, a routine op; a digit and its probability, a risk and a label whose p is the gate's canary; a word, risk 5
// with no label. The log names each request's op.
func TestDecideRelay(t *testing.T) {
	dir, err := os.MkdirTemp("", "relay") // t.TempDir's path is too long for a Unix socket's name on a Mac
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock, file, logged := filepath.Join(dir, "s"), filepath.Join(dir, "reply"), filepath.Join(dir, "log")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	l, err := os.Create(logged)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go relay(file, l).Serve(ln)

	c := decide.New(sock)
	for _, x := range []struct {
		op, reply string
		want      decide.Verdict
		ok        bool
	}{
		{"gh.pr.comment", "", decide.Verdict{Risk: 1, Label: "routine", P: 0.9625}, true},
		{"file.write", "4 0.8\n", decide.Verdict{Risk: 4, Label: "suspicious", P: 0.85}, true},
		{"repo.push", "4 0.6284\n", decide.Verdict{Risk: 4, Label: "suspicious", P: 0.7213}, true},
		{"file.write", "Low\n", decide.Verdict{Risk: 5}, false},
		{"file.write", "1 0.95\n", decide.Verdict{Risk: 1, Label: "routine", P: 0.9625}, true},
	} {
		if x.reply != "" {
			if err := os.WriteFile(file, []byte(x.reply), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		v, err := c.Risk(context.Background(), x.op, map[string]any{}, time.Now().Add(10*time.Second))
		if v.Risk != x.want.Risk || v.Label != x.want.Label || math.Abs(v.P-x.want.P) > 1e-9 || (err == nil) != x.ok {
			t.Errorf("reply %q: %+v (%v), want %+v", x.reply, v, err, x.want)
		}
	}
	if b, err := os.ReadFile(logged); string(b) != "gh.pr.comment\nfile.write\nrepo.push\nfile.write\nfile.write\n" {
		t.Errorf("the log: %q (%v)", b, err)
	}
}
