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

// cmdTaint is agentbox taint review AGENT|SUBJECT [--ack-control-changes=DIGEST] (§7, #165): what changed in a workspace since
// its last clear, and then one pending clear for an approver to sign. The option may also come last, as in the command that a
// refusal prints.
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
		return usageError("taint review: expected one agent, or one workspace such as workspace:claude#3")
	}
	return taintReview(subjects[0], *ack, os.Stdin, os.Stdout)
}

// reviewMessage is a line of rootd's in a review.
type reviewMessage struct {
	OK        *bool             `json:"ok"`
	Reason    string            `json:"reason"`
	Error     string            `json:"error"`
	Clean     bool              `json:"clean"`
	Subject   string            `json:"subject"`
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
	fmt.Fprintln(os.Stderr, "agentbox: rootd is reading the workspace, which can take minutes")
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
		_, err := fmt.Fprintf(out, "%s is clean: nothing to clear\n", printable(m.Subject))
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
		base = fmt.Sprintf(" %s (cleared %s)", h.Base, utc(h.BaseClearedAt))
	}
	return render.Doc{
		Header: []string{
			fmt.Sprintf("%s is tainted since %s (source: %s), epoch %d", h.Subject, utc(h.Since), h.Source, h.Epoch),
			fmt.Sprintf("reviewed snapshot %s, base%s", h.Snapshot, base),
			fmt.Sprintf("changed: %d added, %d changed, %d deleted; content not shown: %d", h.Added, h.Changed, h.Deleted, h.NotShown),
		},
		Parts: parts,
		Footer: []string{
			strings.Repeat("-", 40),
			fmt.Sprintf("%s, snapshot %s, epoch %d", h.Subject, h.Snapshot, h.Epoch),
			fmt.Sprintf("changed control paths: %d; high-risk items: %d; content not shown: %d", h.ControlPaths, h.HighRisk, h.NotShown),
		},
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
