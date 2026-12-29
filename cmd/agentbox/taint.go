package main

import (
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"agentbox/internal/fault"
	"agentbox/internal/ids"
	"agentbox/internal/ops"
	"agentbox/internal/render"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/accounts"
)

// cmdTaint is agentbox taint review AGENT|SUBJECT [--ack-control-changes=DIGEST] (§7, #165, #956): what changed in a workspace
// since its last clear, or what a branch holds, and then one pending clear for an approver to sign. For an agent, that is all of it:
// its tainted branches and then its workspace, with one clear each (#959). The option may also come last, as in the command that a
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
		return usageError("taint review: expected one agent, one workspace such as workspace:claude#3, or one branch such as ref:claude/app:refs/heads/main")
	}
	if *ack != "" && isBranch(subjects[0]) {
		return usageError("taint review: --ack-control-changes is for a workspace: the clear of a branch names its commit")
	}
	more := 0
	if agent := subjects[0]; accounts.ValidName(agent) {
		branches, n, err := taintedBranches(agent)
		if err != nil {
			return err
		}
		subjects, more = append(branches, agent), n
	}
	return taintReview(subjects, more, *ack, os.Stdin, os.Stdout)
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

// taintedBranches are the branches that the review of agent shows before its workspace: the next fetch of one that is still tainted
// would taint the workspace again (#959). more is how many there are beside those: rootd names 50 at most.
func taintedBranches(agent string) (branches []string, more int, err error) {
	line, err := adminLine(map[string]any{"op": "taint.left", "agent": agent}, "taint review")
	var rep struct {
		Left        []string `json:"left"`
		LeftMore    int      `json:"leftMore"`
		LeftUnknown bool     `json:"leftUnknown"`
		Reason      string   `json:"reason"`
		Error       string   `json:"error"`
	}
	if bad := json.Unmarshal(line, &rep); err != nil && bad == nil {
		return nil, 0, &reviewRefused{rep.Reason, rep.Error}
	}
	if err != nil {
		return nil, 0, err
	}
	if rep.LeftUnknown {
		fmt.Fprintf(os.Stderr, "agentbox: agentbox-git or auditd didn't answer for all branches of %s, so the review of one can be missing\n", agent)
	}
	return slices.DeleteFunc(rep.Left, func(s string) bool { return !isBranch(s) }), rep.LeftMore, nil
}

// review is rootd's review of one subject, on a connection of its own.
type review struct {
	subject string
	c       net.Conn
	d       *json.Decoder
	head    *rootd.ReviewHead
	parts   []render.Part
	ack     string // the digest of the changed control paths that the person accepts
	pending string // the clear, once rootd made it
	expires int64
}

func (r *review) next() (m reviewMessage, err error) {
	if err := r.d.Decode(&m); err != nil {
		return m, fmt.Errorf("taint review: rootd closed the connection: %v", err)
	}
	if m.OK != nil && !*m.OK {
		return m, &reviewRefused{m.Reason, m.Error}
	}
	return m, nil
}

// read takes rootd's whole review. If there is nothing to clear, it says so on out, and r has no head.
func (r *review) read(out io.Writer) (err error) {
	if r.c, err = net.Dial("unix", AdminSocket); err != nil {
		return err
	}
	r.d = json.NewDecoder(r.c)
	if _, err := r.c.Write(encodeLine(map[string]any{"op": "taint.review", "subject": r.subject})); err != nil {
		return err
	}
	m, err := r.next()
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
	head := m.Head
	if head == nil {
		return errors.New("taint review: rootd's first line is not a review's")
	}
	var text strings.Builder
	for !m.End {
		if m, err = r.next(); err != nil {
			return err
		}
		if (m.Part != "" || m.End) && len(r.parts) > 0 {
			r.parts[len(r.parts)-1].Text = text.String()
			text.Reset()
		}
		if m.Part != "" {
			r.parts = append(r.parts, render.Part{Name: m.Part})
		}
		text.WriteString(m.Text)
	}
	r.head, r.subject = head, head.Subject
	return nil
}

// show has the person read r, and accept the changed control paths of a workspace: with ack, or with their number on a terminal.
func (r *review) show(ack string, in, out *os.File) error {
	_, _, noIn := render.TermSize(in)
	rows, cols, noOut := render.TermSize(out)
	if r.head.OID == "" {
		r.ack = ack
	}
	ask := r.head.ControlPaths > 0 && r.ack != r.head.ControlDigest && noIn == nil && noOut == nil
	doc := reviewDoc(r.head, r.parts)
	if again := controlLines(r.parts); ask && len(again) > 0 { // none on the page of a tree that the human has read already (#910)
		doc.Pages = []render.Doc{{Header: []string{"the changed control paths again:"}, Fields: again}} // no q skips a field
	}
	if err := render.Pager(out, in, doc, rows, cols); err == io.EOF {
		fmt.Fprintln(out, "nothing is pending: the input ended before the review did")
		return exitCode(1)
	} else if err != nil {
		return err
	}
	if noIn == nil && noOut == nil && fault.On("review-asks") {
		fmt.Fprint(out, "Type yes to end the notes: ")
	}
	if ask {
		if typed(out, in, []render.Prompt{{Label: "Type the number of changed control paths to accept them", Want: strconv.FormatInt(r.head.ControlPaths, 10)}}) != nil {
			fmt.Fprintln(out, "nothing is pending: that is not their number")
			return exitCode(1)
		}
		r.ack = r.head.ControlDigest
	}
	return nil
}

// pend asks rootd for the clear.
func (r *review) pend() error {
	pend := map[string]any{"pend": true}
	if r.ack != "" {
		pend["ackControlChanges"] = r.ack
	}
	r.c.Write(encodeLine(pend)) // a review that ended meanwhile takes no answer, and its last line says why
	m, err := r.next()
	if err != nil {
		return err
	}
	if !ids.Is(ids.Pending, m.Pending) {
		return errors.New("taint review: rootd's last line names no pending op")
	}
	r.pending, r.expires = m.Pending, m.ExpiresAt
	return nil
}

// taintReview shows rootd's review of each of subjects on out, one after the other, and then asks rootd for all the clears, so that no
// approval gets old while the person reads (#959). Of several, the workspace is the last, and ack is for it. more is how many other branches
// of the agent are tainted, for its last line. rootd wants that digest if control paths changed. What rootd refuses of one among several goes to standard error, and the others go on. No time limit ends it
// here: rootd reads for up to 10 minutes, and waits 2 hours for a human.
func taintReview(subjects []string, more int, ack string, in, out *os.File) error {
	var refused error
	goOn := func(r *review, err error) bool { // after err, about r alone
		var no *reviewRefused
		if len(subjects) == 1 || !errors.As(err, &no) {
			return false
		}
		fmt.Fprintf(os.Stderr, "agentbox: %s: %s\n", printable(r.subject), printable(err.Error()))
		refused = exitCode(1)
		return true
	}
	var open []*review
	for i, subject := range subjects {
		nth, what := "", "workspace"
		if len(subjects) > 1 {
			nth = fmt.Sprintf("%d of %d: ", i+1, len(subjects))
		}
		if isBranch(subject) {
			what = "branch"
		}
		fmt.Fprintf(os.Stderr, "agentbox: %srootd is reading the %s, which can take minutes\n", nth, what)
		r := &review{subject: subject}
		err := r.read(out)
		if r.c != nil {
			defer r.c.Close()
		}
		if err != nil {
			if goOn(r, err) {
				continue
			}
			return err
		}
		if r.head == nil {
			continue
		}
		if err := r.show(ack, in, out); err != nil {
			return err
		}
		r.parts = nil // up to 64 MiB of text, and there can be many branches
		open = append(open, r)
	}

	var err error
	for _, r := range slices.Backward(open) { // the workspace first: if rootd doesn't take ack, nothing is pending yet
		err = r.pend()
		var no *reviewRefused
		if errors.As(err, &no) && no.word == "control_paths" {
			fmt.Fprintf(out, "nothing is pending: %s\n", printable(strings.TrimPrefix(no.text, ops.ReviewRefusals[no.word]+": ")))
			return exitCode(1)
		}
		if err != nil && !goOn(r, err) {
			break
		}
		err = nil
	}
	open = slices.DeleteFunc(open, func(r *review) bool { return r.pending == "" })
	if len(open) == 0 {
		return cmp.Or(err, refused)
	}
	var text strings.Builder
	waits := make([]string, len(open))
	for i, r := range open {
		waits[i] = r.pending
		fmt.Fprintf(&text, "pending %s, expires %s", r.pending, utc(r.expires))
		if len(open) > 1 {
			text.WriteString(": " + printable(r.subject))
		}
		text.WriteString("\n")
	}
	who := waits[0]
	if len(open) > 1 {
		who = "each"
	}
	fmt.Fprintf(&text, "%s waits for an approver's signature: on the laptop, run agentbox approve %s\n", who, strings.Join(waits, " "))
	if more > 0 {
		fmt.Fprintf(&text, "more tainted branches: %d. Once these clears ran, run agentbox taint review %s again\n", more, subjects[len(subjects)-1])
	}
	_, werr := io.WriteString(out, text.String())
	if _, _, noIn := render.TermSize(in); noIn == nil && fault.On("review-waits") {
		fmt.Fprint(out, "Go on? ")
		in.Read(make([]byte, 1))
	}
	return cmp.Or(err, refused, werr)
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
			read := 0
			for _, b := range h.Branches {
				if b.Read {
					read++
				}
			}
			switch {
			case read > 0 && read == len(h.Branches):
				branches += ", which you just reviewed"
			case read > 0:
				branches += fmt.Sprintf(", %d of which you just reviewed", read)
			}
		}
		head, foot = []string{branches}, []string{branches}
		agent, _, _ := strings.Cut(strings.TrimPrefix(h.Subject, "workspace:"), "#")
		read := ": agentbox memory review --bound --agent " + agent + " --text"
		switch n := boundNotes(parts); {
		case n == 1:
			foot = append(foot, "this clear ends this note; to read it"+read)
		case n > 1 && fault.On("review-silent"):
		case n > 1:
			foot = append(foot, fmt.Sprintf("this clear ends these %d notes; to read them%s", n, read))
		}
	}
	odd := "" // which the approval asks for as well
	switch {
	case h.Mismatch == 1:
		odd = ", 1 of them doesn't match what it should be"
	case h.Mismatch > 1:
		odd = fmt.Sprintf(", %d of them don't match what they should be", h.Mismatch)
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
			fmt.Sprintf("changed control paths: %d; high-risk items: %d%s; content not shown: %d", h.ControlPaths, h.HighRisk, odd, h.NotShown),
		}, foot...),
	}
}

// boundNotes is how many notes the page lists, which the clear ends (#963).
func boundNotes(parts []render.Part) (n int) {
	for _, p := range parts {
		if p.Name == rootd.NotesPart {
			n += strings.Count(p.Text, "\nfact_") // each line but the heading
		}
	}
	return n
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
