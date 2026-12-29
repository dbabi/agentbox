package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"agentbox/internal/depreport"
)

// #453: on a terminal, an attach that changed packages alone keep out lists each high-risk one with its number and asks for the last. The
// right answer sends the same request again, with what the human typed ahead and the digest of the list that showed. Any other answer, or
// none, sends nothing more. A change in between is another list with a question of its own.
func TestAttachAsks(t *testing.T) {
	errs := stderrTo(t)
	const typedAhead = "make test"
	// longer than the terminal is wide: a human has to be able to copy it
	const look = "sudo diff -rq --no-dereference /var/lib/agentbox/data/agents/claude/snapshots/snap_x /var/lib/agentbox/data/workspaces/claude | cat -v names the files"
	refused := func(digest string, names ...string) string {
		rep := map[string]any{"ok": false, "error": "high-risk changes", "dependencyDigest": digest, "look": look}
		r := depreport.Report{By: "depcheck", Base: "snap_x"}
		for _, n := range names {
			r.High = append(r.High, depreport.Item{Class: depreport.NewCode, Eco: "npm", Name: n, Version: "1.0.0", Why: depreport.Installed})
		}
		r.Routine.Rest, r.Routine.Count = []depreport.Item{{Eco: "npm", Name: "quiet", Why: depreport.NoCode}}, 1
		rep["report"] = r
		b, _ := json.Marshal(rep)
		return string(b)
	}
	with := func(rep, fields string) string { return strings.TrimSuffix(rep, "}") + "," + fields + "}" }
	list := func(names ...string) string {
		s := "high-risk dependency changes in claude's workspace since the last accepted state:\n"
		for i, n := range names {
			s += fmt.Sprintf("%d. %q 1.0.0 (new code)\n", i+1, n)
		}
		return s + "an acknowledgement also accepts 1 routine dependency change\n" + look + "\nType the number of high-risk changes to accept them: "
	}
	const ok, wrong, ended = `{"ok":true,"nonce":"N","wasClean":true}`, "no session: that is not their number\n", "no session: the input ended before the list did\n"
	two := refused("d1", "left-pad", "lodash")
	var many []string
	for i := range 51 {
		many = append(many, fmt.Sprintf("p%02d", i))
	}
	for _, c := range []struct {
		name    string
		answers []string // rootd's to each request
		number  string
		pages   []string
		screen  string
		sent    []string // the digest in each request
		err     string   // "" for a session, "1" for an exit status with no more words
	}{
		{"the number", []string{two, ok}, "2\n", nil, list("left-pad", "lodash") + "2\n", []string{"", "d1"}, ""},
		{"no way to see their files", []string{strings.Replace(two, look, "", 1), ok}, "2\n", nil, strings.Replace(list("left-pad", "lodash"), look+"\n", "", 1) + "2\n", []string{"", "d1"}, ""},
		{"another number", []string{two, ok}, "1\n", nil, list("left-pad", "lodash") + "1\n" + wrong, []string{""}, "1"},
		{"yes", []string{two, ok}, "yes\n", nil, list("left-pad", "lodash") + "yes\n" + wrong, []string{""}, "1"},
		{"an empty answer", []string{two, ok}, "\n", nil, list("left-pad", "lodash") + "\n" + wrong, []string{""}, "1"},
		{"the end of the input", []string{two, ok}, "\x04", nil, list("left-pad", "lodash") + wrong, []string{""}, "1"},
		{"a closed terminal", []string{two, ok}, hangUp, nil, list("left-pad", "lodash"), []string{""}, "1"},
		{"51 of them, and a q, which skips none", []string{refused("d1", many...), ok}, "51\n", []string{"q\n", "\n"}, list(many...) + "51\n", []string{"", "d1"}, ""},
		{"51 of them, and the end of the input", []string{refused("d1", many...), ok}, "51\n", []string{"\x04"}, "", []string{""}, "1"},
		{"a change in between", []string{two, refused("d2", "left-pad", "evil"), ok}, "2\n", nil, list("left-pad", "lodash") + "2\n" + list("left-pad", "evil") + "2\n",
			[]string{"", "d1", "d2"}, ""},
		{"a control path in between", []string{two, with(two, `"digest":"c1"`)}, "2\n", nil, list("left-pad", "lodash") + "2\n", []string{"", "d1"}, "attach: refused: high-risk changes"},
		{"a control path too", []string{with(two, `"digest":"c1"`), ok}, "2\n", nil, "", []string{""}, "attach: refused: high-risk changes"},
		{"a control path alone", []string{`{"ok":false,"error":"control paths","digest":"c1"}`, ok}, "2\n", nil, "", []string{""}, "attach: refused: control paths"},
		{"another refusal", []string{`{"ok":false,"error":"no user ag-claude"}`, ok}, "2\n", nil, "", []string{""}, "attach: refused: no user ag-claude"},
		{"no question", []string{ok}, "2\n", nil, "", []string{""}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			var n atomic.Int32
			got := fakeAdminTalk(t, func(_ string, next func() string, w io.Writer) {
				next() // what was typed ahead
				io.WriteString(w, c.answers[n.Add(1)-1]+"\n")
				if n.Load() == int32(len(c.answers)) {
					io.WriteString(w, "hello\n")
				}
			})
			out, err := onTerminal(t, 24, 100, func(tty *os.File) error {
				conn, r, rep, err := openAttach(map[string]any{"op": "agent.attach", "name": "claude"}, []byte(typedAhead+"\n"), tty, tty)
				if err != nil {
					return err
				}
				defer conn.Close()
				if line, err := r.ReadString('\n'); line != "hello\n" || rep.Nonce != "N" || !rep.WasClean {
					t.Errorf("the session starts with %q, %v; %+v", line, err, rep)
				}
				return nil
			}, c.number, c.pages...)
			switch {
			case c.err == "1" && exitStatusOf(err) != 1, c.err == "" && err != nil, c.err != "" && err == nil, len(c.err) > 1 && err.Error() != c.err:
				t.Errorf("%v, want %q", err, c.err)
			}
			const more = "-- Enter: the next page. q, then Enter: skip the rest of the untrusted text -- " // the list is none
			shown := strings.NewReplacer(more+"\n", "", more+"q\n", "").Replace(out)
			if c.name == "51 of them, and the end of the input" {
				if strings.Contains(shown, "Type the number") || !strings.HasSuffix(shown, ended) {
					t.Errorf("the terminal shows\n%s", out)
				}
			} else if shown != c.screen {
				t.Errorf("the terminal shows\n%s\nwant\n%s", shown, c.screen)
			}
			var want []string
			for _, d := range c.sent {
				req := `"cols":100,"name":"claude","op":"agent.attach","rows":24}`
				if d != "" {
					req = `"ackDependencyChanges":"` + d + `",` + req
				}
				want = append(want, "{"+req, typedAhead)
			}
			if !slices.Equal(got(), want) {
				t.Errorf("rootd got %q\nwant %q", got(), want)
			}
		})
	}
	if b, _ := os.ReadFile(errs); len(b) > 0 {
		t.Errorf("standard error: %q", b)
	}
}

// #453: the question is for a human who sees the list and types the answer. With a pipe on either side the refusal is all there is.
func TestAttachAsksNoPipe(t *testing.T) {
	refusal, err := json.Marshal(map[string]any{"ok": false, "error": "high-risk changes", "dependencyDigest": "d1",
		"report": depreport.Report{High: []depreport.Item{{Class: depreport.NewCode, Eco: "npm", Name: "left-pad", Version: "1.0.0", Why: depreport.Installed}}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, side := range []string{"input", "output"} {
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer r.Close()
		defer w.Close()
		io.WriteString(w, "1\n")
		got := fakeAdminTalk(t, func(_ string, _ func() string, w io.Writer) { io.WriteString(w, string(refusal)+"\n") })
		screen, err := onTerminal(t, 24, 100, func(tty *os.File) error {
			in, out := r, tty
			if side == "output" {
				in, out = tty, w
			}
			_, _, _, err := openAttach(map[string]any{"op": "agent.attach", "name": "claude"}, nil, in, out)
			return err
		}, "1\n")
		if err == nil || err.Error() != "attach: refused: high-risk changes" || screen != "" || len(got()) != 1 {
			t.Errorf("a pipe as the %s: %v, %d requests, the terminal shows %q", side, err, len(got()), screen)
		}
	}
}
