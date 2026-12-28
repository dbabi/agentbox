package main

import (
	"os"
	"strings"
	"testing"

	"agentbox/internal/memory"
)

// #958: on a terminal the page of a fact stops at each full screen. A q, or the end of the input, skips the rest of the agent's text,
// and never the end of the page or the mark above that text. The list doesn't stop. No row of either is wider than the terminal, so
// that never breaks one.
func TestMemoryOnTerminal(t *testing.T) {
	const rows, cols = 20, 100
	const keep = "to keep a note for good, put it into the standing text of all agents: agentbox procedural show, then set\n"
	body := "first\n" + strings.Repeat(strings.Repeat("x", 3*cols)+"\n", 20) + "last"
	var facts []memory.Fact
	for i := range 30 {
		facts = append(facts, noteOf(1+i, says(strings.Repeat("y", 200), body)))
	}
	factBox(t, none, facts...)
	show := func(rows int, line string, answers ...string) string {
		t.Helper()
		out, err := onTerminal(t, rows, cols, func(tty *os.File) error {
			in, to := os.Stdin, os.Stdout
			defer func() { os.Stdin, os.Stdout = in, to }()
			os.Stdin, os.Stdout = tty, tty
			return run(strings.Fields(line))
		}, "", answers...)
		if err != nil {
			t.Errorf("%s: %v", line, err)
		}
		for l := range strings.Lines(out) {
			if len(l) > cols+1 && l != keep { // no word of a task is in that one, so the terminal may break it
				t.Errorf("%s: a row of %d columns: %s", line, len(l)-1, l)
			}
		}
		return out
	}
	const stop, skipped = " -- ", "  (the rest of the untrusted text is skipped)\n"
	one := "memory review --id " + facts[0].ID
	end := "== end of the agent's text ==\nto release: agentbox " + one + " --release\nto reject:  agentbox " + one + " --reject\nto purge:   agentbox memory purge --id " + facts[0].ID + "\n"
	if out := show(rows, one); strings.Count(out, stop) < 4 || !strings.HasSuffix(out, "    \"last\"\n"+end) || strings.Contains(out, skipped) {
		t.Errorf("the whole page:\n%s", out)
	}
	for _, answer := range []string{"q\n", "\x04"} {
		if out := show(rows, one, answer); strings.Count(out, stop) != 1 || !strings.Contains(out, `"first"`) || !strings.HasSuffix(out, skipped+end) {
			t.Errorf("after %q:\n%s", answer, out)
		}
	}
	if out := show(5, one, "q\n"); !strings.Contains(out, "\n== written by an agent: untrusted text ==\n") || strings.Contains(out, `"first"`) {
		t.Errorf("after a q above the agent's text:\n%s", out)
	}
	if out := show(rows, "memory review"); strings.Contains(out, stop) || strings.Count(out, "\n") <= 2*rows || !strings.HasSuffix(out, "\n30 facts wait: agentbox memory review --id FACT\n") {
		t.Errorf("the list:\n%s", out)
	}

	// #963: the list of --bound doesn't stop either. With --text a q goes to the next note and not to the end, so a long one hides no
	// other. The end names those left early.
	note := func(n int, title string) memory.Fact {
		return noteOf(n, boundTo, says(title, body), func(f *memory.Fact) { f.State = memory.Active })
	}
	var notes []memory.Fact
	for i := range 30 {
		notes = append(notes, note(1+i, "t"))
	}
	factBox(t, none, notes...)
	if out := show(rows, "memory review --bound --agent claude"); strings.Contains(out, stop) || strings.Count(out, "\nfact_") != 30 || !strings.HasSuffix(out, "--reject\n") {
		t.Errorf("the list of notes:\n%s", out)
	}
	factBox(t, none, note(1, "kestrel"), note(2, "merlin"), note(3, "osprey"))
	out := show(rows, "memory review --bound --agent claude --text", "q\n", "\n", "q\n")
	if n := strings.Count(out, `"last"`); n != 1 || !strings.HasSuffix(out, "\nleft before the end: "+noteOf(3).ID+", "+noteOf(2).ID+"\nto hide one:  agentbox memory review --id FACT --reject\n"+keep) {
		t.Errorf("after a q in two of three notes, %d show to their end:\n%s", n, out)
	}
	for _, title := range []string{"kestrel", "merlin", "osprey"} {
		if !strings.Contains(out, `"`+title+`"`) {
			t.Errorf("%s doesn't show:\n%s", title, out)
		}
	}
}
