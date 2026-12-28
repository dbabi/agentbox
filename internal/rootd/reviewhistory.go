package rootd

import (
	"fmt"
	"iter"
	"strings"

	"agentbox/internal/depreport"
	"agentbox/internal/escape"
)

// What only the git dirs of a workspace hold, in its review (#964; ARCHITECTURE.md §7 step 1). No file shows a commit that a task took off
// its branch, or what is staged and in no file. depcheck lists them (depHistory), and the page has its texts below lines of rootd's own.
// Each git dir that it didn't read, each commit that its texts lack and each file that they only name is one that a human has to look at.

// whyUnread is what a page says of a git dir that depcheck didn't read. A reason that it lacks is that of a run without an answer.
var whyUnread = map[string]string{
	depreport.BadObjects: "its objects don't pass the check",
	depreport.BadTable:   "its commit-graph or multi-pack-index doesn't fit its objects",
	depreport.BadIndex:   "its index doesn't pass the check",
	depreport.Elsewhere:  "its objects are in another place",
	depreport.BadFormat:  "its ids are SHA-256 ones, which agentbox doesn't read",
	depreport.GitFailed:  "git failed or took too long",
}

// gitText is what a list of commits has of one git dir: a line of rootd's, and depcheck's text for below it.
type gitText struct{ line, text string }

// takeHistory puts h into the page.
func (r *reading) takeHistory(h *depreport.History) error {
	p := &r.page
	for i := range h.Dirs {
		d := &h.Dirs[i]
		at := ": " + d.Dir + "/\n"
		var hidden string // the lines for what doesn't show
		var lists [2]gitText
		if d.Unread != "" {
			why := whyUnread[d.Unread]
			if why == "" {
				why = "the check failed (" + d.Unread + ")"
			}
			hidden = "git dir, unread, " + why + at
			if p.notShown, lists[0].line = p.notShown+1, hidden; d.At != "" {
				lists[0].text = d.At + "\n"
			}
		} else {
			p.commits[0], p.commits[1] = p.commits[0]+d.Alone.Commits, p.commits[1]+d.Other.Commits
			if d.Alone.Commits > 0 || d.Alone.Text != "" {
				lists[0] = gitText{"git dir, " + many(d.Alone.Commits, "commit") + at, d.Alone.Text}
			}
			covered := ""
			if d.Covered > 0 {
				covered = fmt.Sprintf(", and %d cleared with a branch", d.Covered)
			}
			if d.Other.Commits > 0 || d.Covered > 0 {
				lists[1] = gitText{"git dir, " + many(d.Other.Commits, "commit") + covered + at, d.Other.Text}
			}
			if left := int64(len(d.Left)) + d.More; left > 0 {
				p.notShown += left
				hidden = leftOut(d, left, at)
			}
		}
		if hidden != "" {
			p.hidden = append(p.hidden, hidden)
		}
		for n, l := range lists {
			if l.line != "" {
				p.lists[n] = append(p.lists[n], l)
			}
		}
		if err := r.count(cost(hidden + lists[0].line + lists[1].line)); err != nil {
			return err
		}
	}
	if p.notShown += h.NotShown; h.NotShown > 0 {
		p.hidden = append(p.hidden, "in the lists of commits: "+many(h.NotShown, "item")+"\n")
	}
	return nil
}

// leftOut are the lines for the commits of d that its texts lack.
func leftOut(d *depreport.GitDir, left int64, at string) string {
	var b strings.Builder
	b.WriteString("git dir, " + many(left, "commit") + " left out")
	if d.More > 0 {
		fmt.Fprintf(&b, ", %d of them without a line here", d.More)
	}
	b.WriteString(at)
	for _, l := range d.Left {
		b.WriteString("    " + l.OID)
		if l.Size > 0 {
			b.WriteString(", " + many(l.Size, "byte"))
		}
		b.WriteString("\n")
	}
	return b.String()
}

// listLines are the lines of a list of commits, with first before them. depcheck has escaped its texts, and to escape them again changes
// nothing in them.
func listLines(first string, list []gitText) iter.Seq[string] {
	return func(yield func(string) bool) {
		if len(list) == 0 || first != "" && !yield(first) {
			return
		}
		for _, l := range list {
			if !yield(l.line) {
				return
			}
			for line := range strings.Lines(l.text) {
				text, _ := escape.String(strings.TrimSuffix(line, "\n"))
				if !yield("    " + text + "\n") {
					return
				}
			}
		}
	}
}
