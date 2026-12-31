package ops

import (
	"maps"
	"strings"
	"testing"
)

// nineLines is this test's own copy of ARCHITECTURE.md §8's nine lines: a comparison with FixedLines would pass after a
// line changed there.
const nineLines = `Blocked actions return agentbox-denial/v1 <JSON> (an MCP tool error, an HTTP error body, or a git remote: line). Act on its next field.
next: fix = change the request; wait = a human is deciding, run agentbox ask wait <id>; ask = you may submit the remedy op; retry = after afterMs; human or stop = don't retry, report it.
A call that fails with no detail (bare 403, CONNECT tunnel failed, timeout, name resolution failure): run agentbox why.
Before acting, quote your whole plan once with ask.quote. Send a push and its PR (or, on a private remote, a push and its replies to one PR) as one ask.batch.
Your task has a small ask budget; ask.status shows it. Don't submit an op again while it is open. If an ask is denied or the budget is spent, stop at the local branch and report.
Open asks stay open if your task ends normally, until they expire. They die if your task fails or is canceled.
Go modules come from a read-only cache. If go reports GOPROXY=off, this agent has no module access: report it; only a human can enable it.
The MCP servers that a repo's own files name are off in a task, and no ask turns them on. Work without them, and say so in your final result.
List every blocked action in your final result as op, code and id.
`

// §8 Exports: INSTRUCTIONS.md is the standing text byte for byte, CLAUDE.md imports it, AGENTS.md starts with it, and both
// end with the nine lines, with a text and without.
func TestExports(t *testing.T) {
	for _, c := range []struct{ name, text, agents string }{
		{"no text", "", nineLines},
		{"a text", "Answer in German.\n\nNever edit `legacy/`.\n", "Answer in German.\n\nNever edit `legacy/`.\n\n" + nineLines},
		{"no last newline", "Answer in German.", "Answer in German.\n\n" + nineLines},
		{"empty lines at its end", "a\n\n\n", "a\n\n\n\n" + nineLines},
		{"one newline", "\n", "\n\n" + nineLines},
	} {
		got := map[string]string{}
		for n, b := range Exports(c.text) {
			got[n] = string(b)
		}
		want := map[string]string{"INSTRUCTIONS.md": c.text, "CLAUDE.md": "@/opt/agentbox/exports/INSTRUCTIONS.md\n\n" + nineLines, "AGENTS.md": c.agents}
		if !maps.Equal(got, want) {
			t.Errorf("%s: %q\nwant %q", c.name, got, want)
		}
	}
	if n := strings.Count(nineLines, "\n"); n != 9 {
		t.Errorf("%d lines", n)
	}
}
