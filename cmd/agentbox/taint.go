package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd"
)

// cmdTaint is agentbox taint review AGENT|SUBJECT [--ack-control-changes=DIGEST] (§7, #165, #956): what changed in a workspace
// since its last clear, or what a branch holds, and then one pending clear for an approver to sign. The option may also come last,
// as in the command that a refusal prints.
func cmdTaint(args []string) error {
	if len(args) == 0 || args[0] != "review" {
		return usageError("taint: expected review")
	}
	fs := flag.NewFlagSet("taint review", flag.ContinueOnError)
	ack := fs.String("ack-control-changes", "", "accept the changed control paths with no question, for a script: the digest that an earlier review printed")
	var subjects []string
	for args = args[1:]; ; args = fs.Args()[1:] {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return err
		} else if err != nil {
			return errUsage
		}
		if fs.NArg() == 0 {
			break
		}
		subjects = append(subjects, fs.Arg(0))
	}
	if len(subjects) != 1 {
		return usageError("taint review: expected one agent, one workspace such as workspace:claude#3, or one branch such as ref:claude/app:refs/heads/main")
	}
	if *ack != "" && isBranch(subjects[0]) {
		return usageError("taint review: --ack-control-changes is for a workspace: the clear of a branch names its commit")
	}
	return taintReview(subjects[0], *ack, os.Stdin, os.Stdout)
}

// isBranch is whether subject names a branch of an agent's local repo, and not an agent or its workspace.
func isBranch(subject string) bool { return strings.HasPrefix(subject, "ref:") }

// reviewMessage is a line of rootd's in a review.
type reviewMessage struct {
	OK        *bool             `json:"ok"`
	Reason    string            `json:"reason"`
	Error     string            `json:"error"`
	Clean     bool              `json:"clean"`
	Subject   string            `json:"subject"`
	Commits   int64             `json:"commits"` // of a clean branch: those that a tainted push brought in, and what is on them
	Head      *rootd.ReviewHead `json:"head"`
	Part      string            `json:"part"`
	Text      string            `json:"text"`
	End       bool              `json:"end"`
	Pending   string            `json:"pending"`
	ExpiresAt int64             `json:"expiresAt"`
}

// taintReview reads rootd's whole review of subject, shows it on out, and then asks rootd for the clear. With changed control
// paths, rootd wants the digest of their list: ack, or what a right answer on the terminal stands for. No time limit ends it
// here: rootd reads for up to 10 minutes, and waits 2 hours for a human.
func taintReview(subject, ack string, in, out *os.File) error {
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return err
	}
	defer c.Close()
	what := "workspace"
	if isBranch(subject) {
		what = "branch"
	}
	fmt.Fprintf(os.Stderr, "agentbox: rootd is reading the %s, which can take minutes\n", what)
	if _, err := c.Write(encodeLine(map[string]any{"op": "taint.review", "subject": subject})); err != nil {
		return err
	}
	d := json.NewDecoder(c)
	next := func() (m reviewMessage, err error) {
		if err := d.Decode(&m); err != nil {
			return m, fmt.Errorf("taint review: rootd closed the connection: %v", err)
		}
		if m.OK != nil && !*m.OK {
			return m, &reviewRefused{m.Reason, m.Error}
		}
		return m, nil
	}
	m, err := next()
	if err != nil {
		return err
	}
	if m.Clean {
		text := printable(m.Subject) + " is clean: nothing to clear\n"
		if m.Commits > 0 {
			text += "it holds commits of a tainted push that nobody reviewed, so a push of it still asks for a signature: merge it into main, then review main\n"
		}
		_, err := io.WriteString(out, text)
		return err
	}
	h := m.Head
	if h == nil {
		return errors.New("taint review: rootd's first line is not a review's")
	}
	var parts []render.Part
	var text strings.Builder
	for !m.End {
		if m, err = next(); err != nil {
			return err
		}
		if (m.Part != "" || m.End) && len(parts) > 0 {
			parts[len(parts)-1].Text = text.String()
			text.Reset()
		}
		if m.Part != "" {
			parts = append(parts, render.Part{Name: m.Part})
		}
		text.WriteString(m.Text)
	}

	_, _, noIn := render.TermSize(in)
	rows, cols, noOut := render.TermSize(out)
	ask := h.ControlPaths > 0 && ack != h.ControlDigest && noIn == nil && noOut == nil
	doc := reviewDoc(h, parts)
	if again := controlLines(parts); ask && len(again) > 0 { // none on the page of a tree that the human has read already (#910)
		doc.Pages = []render.Doc{{Header: []string{"the changed control paths again:"}, Fields: again}} // no q skips a field
	}
	if err := render.Pager(out, in, doc, rows, cols); err == io.EOF {
		fmt.Fprintln(out, "nothing is pending: the input ended before the review did")
		return exitCode(1)
	} else if err != nil {
		return err
	}
	if ask {
		if typed(out, in, []render.Prompt{{Label: "Type the number of changed control paths to accept them", Want: strconv.FormatInt(h.ControlPaths, 10)}}) != nil {
			fmt.Fprintln(out, "nothing is pending: that is not their number")
			return exitCode(1)
		}
		ack = h.ControlDigest
	}

	pend := map[string]any{"pend": true}
	if ack != "" {
		pend["ackControlChanges"] = ack
	}
	c.Write(encodeLine(pend)) // a review that ended meanwhile takes no answer, and its last line says why
	m, err = next()
	var no *reviewRefused
	if errors.As(err, &no) && no.word == "control_paths" {
		fmt.Fprintf(out, "nothing is pending: %s\n", printable(strings.TrimPrefix(no.text, ops.ReviewRefusals[no.word]+": ")))
		return exitCode(1)
	}
	if err != nil {
		return err
	}
	if !ids.Is(ids.Pending, m.Pending) {
		return errors.New("taint review: rootd's last line names no pending op")
	}
	_, err = fmt.Fprintf(out, "pending %s, expires %s\n%[1]s waits for an approver's signature: on the laptop, run agentbox approve %[1]s\n", m.Pending, utc(m.ExpiresAt))
	return err
}

// reviewRefused is rootd's end of a review: a word of ops.ReviewRefusals, or none when the box failed, and its text.
type reviewRefused struct{ word, text string }

func (r *reviewRefused) Error() string {
	if r.word == "" {
		return "taint review: " + r.text
	}
	return "taint review: refused: " + r.word + ": " + r.text
}

func utc(ms int64) string { return time.UnixMilli(ms).UTC().Format(time.RFC3339) }

// reviewDoc is the page of a review: its head, rootd's parts, and what the clear will bind.
func reviewDoc(h *rootd.ReviewHead, parts []render.Part) render.Doc {
	base := ": the empty tree"
	if h.Base != "" {
		base = " " + h.Base
	}
	var of, reviewed string
	var head, foot []string // the last lines of both ends
	if h.OID != "" {
		of, reviewed = "commit "+h.OID, "branch "+h.Subject+" at "+h.OID
		head = []string{"if your own clone has this commit on a branch that you trust, this branch holds nothing else:",
			"git branch -a --contains " + h.OID} // on a line of its own it fits in 80 columns, so no pager breaks it
	} else {
		of, reviewed = "snapshot "+h.Snapshot, "reviewed snapshot "+h.Snapshot
		if h.Base != "" {
			base += " (cleared " + utc(h.BaseClearedAt) + ")"
		}
		branches := "tainted branches: unknown"
		if h.Branches != nil {
			branches = fmt.Sprintf("tainted branches: %d", len(h.Branches))
		}
		head, foot = []string{branches}, []string{branches}
	}
	return render.Doc{
		Header: append([]string{
			fmt.Sprintf("%s is tainted since %s (source: %s), epoch %d", h.Subject, utc(h.Since), h.Source, h.Epoch),
			reviewed + ", base" + base,
			fmt.Sprintf("changed: %d added, %d changed, %d deleted; content not shown: %d", h.Added, h.Changed, h.Deleted, h.NotShown),
		}, head...),
		Parts: parts,
		Footer: append([]string{
			strings.Repeat("-", 40),
			fmt.Sprintf("%s, %s, epoch %d", h.Subject, of, h.Epoch),
			fmt.Sprintf("changed control paths: %d; high-risk items: %d; content not shown: %d", h.ControlPaths, h.HighRisk, h.NotShown),
		}, foot...),
	}
}

// controlLines are the lines of the changed control paths, with none of what changed in them: a line at the left edge is
// agentbox's, and what a task wrote is indented.
func controlLines(parts []render.Part) (lines []string) {
	for _, p := range parts {
		if p.Name != rootd.ControlPart {
			continue
		}
		for l := range strings.Lines(p.Text) {
			if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "== ") && !strings.HasPrefix(l, rootd.ControlsLast) {
				lines = append(lines, strings.TrimSuffix(l, "\n"))
			}
		}
	}
	return lines
}
