package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/render"
	"agentbox/internal/rootd"
	"agentbox/internal/rootd/attach"
)

const hangUp = "hang up" // an answer that closes the terminal

// onTerminal runs f on a terminal of rows by cols and gives all that it showed. The human types number at the question for one,
// and at the stops of the pager each of pages, and then Enter.
func onTerminal(t *testing.T, rows, cols int, f func(tty *os.File) error, number string, pages ...string) (string, error) {
	t.Helper()
	m, s, err := attach.OpenPTY(os.Getuid(), rows, cols)
	if err != nil {
		t.Skip("no PTY:", err)
	}
	defer m.Close()
	done := make(chan error, 1)
	go func() {
		err := f(s)
		s.Close()
		done <- err
	}()
	m.SetReadDeadline(time.Now().Add(time.Minute))
	var got []byte
	b := make([]byte, 4096)
	for {
		n, err := m.Read(b)
		got = append(got, b[:n]...)
		if err != nil { // f closed its end, or the human did
			break
		}
		answer := "\n"
		switch {
		case strings.HasSuffix(string(got), " accept them: "):
			answer = number
		case !strings.HasSuffix(string(got), " -- "):
			continue
		case len(pages) > 0:
			answer, pages = pages[0], pages[1:]
		}
		if answer == hangUp {
			m.Close()
			continue
		}
		m.WriteString(answer)
	}
	select {
	case err := <-done:
		return strings.ReplaceAll(string(got), "\r\n", "\n"), err
	case <-time.After(time.Minute):
		t.Fatalf("the program still waits:\n%s", got)
		return "", nil
	}
}

// #165: on a terminal the review lists the changed control paths again and asks for their number. The right one makes the clear
// pending in the same run, with the digest of the list that showed. Any other answer makes nothing.
func TestTaintReviewAsks(t *testing.T) {
	t.Setenv("PATH", "")
	stderrTo(t)
	const (
		question = "changed control paths: 2; high-risk items: 1; content not shown: 1\ntainted branches: 0\nthe changed control paths again:\n" +
			"add directory, mode 0755: .vscode/\nadd mode 0644, 20 bytes: .vscode/tasks.json\nType the number of changed control paths to accept them: "
		pending = "pending " + reviewPending + ", expires 2026-12-24T10:15:00Z\n" + reviewPending +
			" waits for an approver's signature: on the laptop, run agentbox approve " + reviewPending + "\n"
		nothing  = "nothing is pending: that is not their number\n"
		accepted = `{"ackControlChanges":"` + reviewDigest + `","pend":true}`
	)
	for _, c := range []struct {
		name, fields, ack, number string
		end                       string // of the screen
		sent                      string // the answer that rootd got
		ok                        bool
	}{
		{"the number", `{}`, "", "2\n", question + "2\n" + pending, accepted, true},
		{"the number and spaces", `{}`, strings.Repeat("0", 64), " 2 \n", question + " 2 \n" + pending, accepted, true},
		{"another number", `{}`, "", "1\n", question + "1\n" + nothing, "", false},
		{"yes", `{}`, "", "yes\n", question + "yes\n" + nothing, "", false},
		{"an empty answer", `{}`, "", "\n", question + "\n" + nothing, "", false},
		{"the end of the input", `{}`, "", "\x04", question + nothing, "", false},
		{"a closed terminal", `{}`, "", hangUp, question, "", false},
		{"the digest", `{}`, reviewDigest, hangUp, "content not shown: 1\ntainted branches: 0\n" + pending, accepted, true},
		{"no changed control path", `{"controlPaths":0,"controlDigest":""}`, "", hangUp, "content not shown: 1\ntainted branches: 0\n" + pending, `{"pend":true}`, true},
		{"a branch", `{"oid":"` + strings.Repeat("a", 40) + `","controlDigest":null}`, "", hangUp, "content not shown: 1\n" + pending, `{"pend":true}`, true},
		{"a digest for none", `{"controlPaths":0,"controlDigest":""}`, reviewDigest, hangUp, "content not shown: 1\ntainted branches: 0\n" + pending, accepted, true},
		{"notes", `{"controlPaths":0,"controlDigest":""}`, "", hangUp, // #963: they add a line at the end, and no question
			"tainted branches: 0\nthis clear ends these 2 notes; to read them: agentbox memory review --bound --agent claude --text\n" + pending, `{"pend":true}`, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			page := examplePage
			if c.name == "notes" {
				page = append(slices.Clip(page), render.Part{Name: rootd.NotesPart, Text: "== facts bound to this epoch: 2 ==\nfact_2 active\nfact_1 forgotten\n"})
			}
			got := reviewBox(t, c.fields, page)
			out, err := onTerminal(t, 50, 100, func(tty *os.File) error { return taintReview([]string{"claude"}, 0, c.ack, tty, tty) }, c.number)
			if !strings.HasSuffix(out, c.end) || (err == nil) != c.ok || err != nil && exitStatus(err) != 1 {
				t.Errorf("%v\n%s\nwant the end\n%s", err, out, c.end)
			}
			want := []string{`{"op":"taint.review","subject":"claude"}`}
			if c.sent != "" {
				want = append(want, c.sent)
			}
			if !slices.Equal(got(), want) {
				t.Errorf("rootd got %q", got())
			}
		})
	}
}

// #165: q goes to the next part of a review and q q to its footer, which is always whole and names what didn't show whole, as is
// the list before the question. No text of a task's starts a row of the terminal, not even one that wraps in that list.
func TestTaintReviewPages(t *testing.T) {
	stderrTo(t)
	const cols = 80
	fake := strings.Repeat("FAKE pending "+reviewPending+"  ", 8)
	files := "== files ==\n"
	for i := range 220 { // ten pages
		files += fmt.Sprintf("add mode 0644, 5 bytes: f%03d.txt\n", i)
	}
	parts := []render.Part{
		{Name: "changed control paths", Text: "== changed control paths: 2 ==\nadd directory, mode 0755: .vscode/\nadd mode 0644, 20 bytes: .vscode/" + fake +
			"\n    @@ -0,0 +1,1 @@\n    +" + fake + "\ndigest: " + reviewDigest + "\n"},
		{Name: "files", Text: files},
		{Name: "git logs", Text: "== git logs: 31 new lines ==\nlog: .git/logs/HEAD\n" + strings.Repeat("    a line\n", 30) + "    the last line\n"},
	}
	footer := "----------------------------------------\nworkspace:claude#3, snapshot snap_01KFMRX0000000000000000000, epoch 7\n" +
		"changed control paths: 2; high-risk items: 1; content not shown: 1\ntainted branches: 0\n"
	const next, end, page = "-- Enter: the next page. q, then Enter: the next part -- ", "-- Enter: the next page. q, then Enter: the end -- ", "-- Enter: the next page -- "
	last := []string{"f219.txt", "the last line"}
	for _, c := range []struct {
		name   string
		pages  []string
		left   string
		has    []string
		hasNot []string
	}{
		{"q on the first page", []string{"q\n"}, "left before the end: files\n", []string{next + "q\n== git logs: 31 new lines ==\nlog: .git/logs/HEAD\n", end, last[1]}, last[:1]},
		{"q q", []string{"\n", "q\n", "q\n"}, "left before the end: files, git logs\n", []string{"f002.txt", end + "q\n" + footer}, last},
		{"q, Enter, q", []string{"\n", "\n", "q\n", "\n", "q\n"}, "left before the end: files\n", []string{"f025.txt", last[1]}, last[:1]},
		{"every page", nil, "", last, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			reviewBox(t, `{}`, parts)
			out, err := onTerminal(t, 24, cols, func(tty *os.File) error { return taintReview([]string{"claude"}, 0, "", tty, tty) }, "2\n", c.pages...)
			again := footer + c.left + "the changed control paths again:\nadd directory, mode 0755: .vscode/\nadd mode 0644, 20 bytes: .vscode/FAKE"
			if out := strings.NewReplacer(end+"\n", "", end+"q\n", "", page+"\n", "", page+"q\n", "").Replace(out); err != nil || !strings.Contains(out, again) {
				t.Errorf("%v\n%s", err, out)
			}
			for _, s := range c.has {
				if !strings.Contains(out, s) {
					t.Errorf("the terminal lacks %q:\n%s", s, out)
				}
			}
			for _, s := range c.hasNot {
				if strings.Contains(out, s) {
					t.Errorf("the terminal has %q:\n%s", s, out)
				}
			}
			asked := 0
			for l := range strings.Lines(out) {
				if len(l) > cols+1 && !strings.Contains(l, " waits for an approver's signature") {
					t.Errorf("a row of %d columns: %q", len(l), l)
				}
				if strings.HasPrefix(l, "Type the number") {
					asked++
				}
				if own := strings.HasPrefix(l, "  | ") || strings.HasPrefix(l, "    +") || strings.HasPrefix(l, "add mode 0644, 20 bytes: .vscode/FAKE"); strings.Contains(l, "FAKE") && !own {
					t.Errorf("a task's text starts a row: %q", l)
				}
			}
			if asked != 1 || strings.Count(out, "FAKE") == 0 {
				t.Errorf("asked %d times\n%s", asked, out)
			}
		})
	}
}

// #165: an input that ends at a stop ends the review: nobody read what comes after it, so no clear is asked for, though the
// command has the digest already. That holds for a review that found no change too.
func TestTaintReviewInputEnds(t *testing.T) {
	stderrTo(t)
	const ctrlD = "\x04"
	for _, c := range []struct {
		name  string
		rows  int
		parts []render.Part
		pages []string
	}{
		{"at the first stop", 10, examplePage, []string{ctrlD}},
		{"at a later one", 10, examplePage, []string{"\n", ctrlD}},
		{"after q", 10, examplePage, []string{"q\n", ctrlD}},
		{"without a part", 4, nil, []string{ctrlD}},
	} {
		got := reviewBox(t, `{}`, c.parts)
		out, err := onTerminal(t, c.rows, 100, func(tty *os.File) error { return taintReview([]string{"claude"}, 0, reviewDigest, tty, tty) }, "", c.pages...)
		if exitStatus(err) != 1 || !strings.HasSuffix(out, "\nnothing is pending: the input ended before the review did\n") || !slices.Equal(got(), []string{`{"op":"taint.review","subject":"claude"}`}) {
			t.Errorf("%s: %v, rootd got %q\n%s", c.name, err, got(), out)
		}
	}
}

// #959: of several reviews on a terminal, each stops at its own pages, and the question comes with the workspace's. An input that ends in
// any of them, or a wrong number, leaves nothing pending for the ones that were read either. The right number makes all the clears.
func TestTaintReviewAllOnTerminal(t *testing.T) {
	stderrTo(t)
	const x, ctrlD = "ref:claude/app:refs/heads/agent/claude/x", "\x04"
	reviews := []string{`{"op":"taint.review","subject":"` + x + `"}`, `{"op":"taint.review","subject":"claude"}`}
	skip := []string{"q\n", "q\n"} // to the footer of a page
	for _, c := range []struct {
		name   string
		number string
		pages  []string
		end    string
		sent   []string
	}{
		{"the input ends in the first", "", []string{ctrlD}, "nothing is pending: the input ended before the review did\n", reviews[:1]},
		{"in the second", "", append(slices.Clone(skip), ctrlD), "nothing is pending: the input ended before the review did\n", reviews},
		{"a wrong number", "3\n", append(slices.Clone(skip), skip...), "accept them: 3\nnothing is pending: that is not their number\n", reviews},
		{"the right one", "2\n", append(slices.Clone(skip), skip...), "agentbox approve " + reviewPending + " " + reviewPending + "\n",
			append(slices.Clone(reviews), `{"ackControlChanges":"`+reviewDigest+`","pend":true}`, `{"pend":true}`)},
	} {
		got := allBox(t, nil, nil)
		out, err := onTerminal(t, 10, 100, func(tty *os.File) error { return taintReview([]string{x, "claude"}, 0, "", tty, tty) }, c.number, c.pages...)
		if (err == nil) != (len(c.sent) == 4) || err != nil && exitStatus(err) != 1 || !strings.HasSuffix(out, c.end) || !slices.Equal(got(), c.sent) {
			t.Errorf("%s: %v, rootd got %q\n%s", c.name, err, got(), out)
		}
		if n := strings.Count(out, "Type the number of changed control paths"); n != len(c.number)/2 {
			t.Errorf("%s: asked %d times\n%s", c.name, n, out)
		}
	}
}

// approve signs nothing once the input ended at a stop: nobody read what comes after it. A terminal gives more after a Ctrl+D, here
// the right answers.
func TestApproveInputEnds(t *testing.T) {
	r := newRig(t)
	ps, plain := replyBatch()
	line, _ := batchLine(t, "push+reply", ps, plain, nil)
	r.set("get", line)
	out, err := onTerminal(t, 10, 100, func(tty *os.File) error {
		return (&laptop{box: "box", key: filepath.Join(r.dir, "approver"), in: tty, out: tty, errw: os.Stderr}).approve(pendingID, nil)
	}, "", "\x043\n7\n")
	if err == nil || err.Error() != "typed_mismatch: the input ended before the page did: nothing was signed" || strings.Contains(out, "Type the ") || strings.Count(r.read("log"), "\n") != 1 || r.heads() != "" {
		t.Errorf("%v, it ran\n%s\n%s", err, r.read("log"), out)
	}
}

// pending get asks for nothing, so it goes on to the last member and the H though the input ends at a stop. As after a q, a note
// stands for the rest of each member's untrusted text.
func TestPendingGetInputEnds(t *testing.T) {
	ps, plain := replyBatch()
	line, _ := batchLine(t, "push+reply", ps, plain, nil)
	fakeAdmin(t, strings.TrimSuffix(line, "\n"))
	was := os.Stdin
	t.Cleanup(func() { os.Stdin = was })
	out, err := onTerminal(t, 10, 100, func(tty *os.File) error { os.Stdin = tty; return pendingShow(pendingID, tty) }, "", "\x04")
	if err != nil || !strings.Contains(out, "[3/3] gh.pr.comment, expires ") || strings.Count(out, "\n  (the rest of the untrusted text is skipped)\n") != 3 || !strings.Contains(out, "\nH \"") {
		t.Errorf("%v\n%s", err, out)
	}
}

// #165: the human accepts each changed control path with their number, so no q skips one of them in the list before the question.
func TestTaintReviewListsAll(t *testing.T) {
	stderrTo(t)
	list := ""
	for i := range 60 {
		list += fmt.Sprintf("add mode 0644, 5 bytes: .vscode/%02d.json\n", i)
	}
	reviewBox(t, `{"controlPaths":60}`, []render.Part{{Name: "changed control paths", Text: "== changed control paths: 60 ==\n" + list + "digest: " + reviewDigest + "\n"}})
	out, err := onTerminal(t, 24, 80, func(tty *os.File) error { return taintReview([]string{"claude"}, 0, "", tty, tty) }, "60\n", slices.Repeat([]string{"q\n"}, 9)...)
	_, again, _ := strings.Cut(out, "the changed control paths again:\n")
	if got := strings.ReplaceAll(again, "-- Enter: the next page -- q\n", ""); err != nil || !strings.HasPrefix(got, list+"Type the number of changed control paths to accept them: 60\n") {
		t.Errorf("%v\n%s", err, out)
	}
}

// #910: the page of a tree that the human has read already names no control path, so the terminal has none to list again. It still asks
// for their number, which is on the page, and the right one sends the digest as ever.
func TestTaintReviewReadBefore(t *testing.T) {
	stderrTo(t)
	const part = "no file changed since the review that you read at 2026-12-24T08:30:00Z"
	const again = "to see the whole page again, with all that you skipped: sudo agentbox taint review claude\n"
	got := reviewBox(t, `{}`, []render.Part{{Name: part, Text: "== " + part + " ==\n" + again}})
	out, err := onTerminal(t, 50, 100, func(tty *os.File) error { return taintReview([]string{"claude"}, 0, "", tty, tty) }, "2\n")
	want := "\n== " + part + " ==\n" + again + "----------------------------------------\nworkspace:claude#3, snapshot snap_01KFMRX0000000000000000000, epoch 7\n" +
		"changed control paths: 2; high-risk items: 1; content not shown: 1\ntainted branches: 0\nType the number of changed control paths to accept them: 2\npending " + reviewPending + ", expires"
	if err != nil || !strings.Contains(out, want) {
		t.Errorf("%v\n%s\nwant in it\n%s", err, out, want)
	}
	if want := []string{`{"op":"taint.review","subject":"claude"}`, `{"ackControlChanges":"` + reviewDigest + `","pend":true}`}; !slices.Equal(got(), want) {
		t.Errorf("rootd got %q", got())
	}
}

// #165: with a terminal on one side alone nobody can answer: the review stops nowhere, asks nothing, and ends as in a script.
func TestTaintReviewHalfTerminal(t *testing.T) {
	stderrTo(t)
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	file, err := os.Create(filepath.Join(t.TempDir(), "out"))
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	for name, sides := range map[string]func(tty *os.File) (in, out *os.File){
		"no terminal to type at": func(tty *os.File) (in, out *os.File) { return null, tty },
		"no terminal to read at": func(tty *os.File) (in, out *os.File) { return tty, file },
	} {
		got := reviewBox(t, `{}`, examplePage)
		toFile := false
		shown, err := onTerminal(t, 10, 100, func(tty *os.File) error {
			in, out := sides(tty)
			toFile = out == file
			return taintReview([]string{"claude"}, 0, "", in, out)
		}, hangUp)
		if toFile {
			b, _ := os.ReadFile(file.Name())
			shown = string(b)
		}
		if exitStatus(err) != 1 || strings.Contains(shown, " -- ") || !strings.HasSuffix(shown, "content not shown: 1\ntainted branches: 0\nnothing is pending: "+reviewAcks+"\n") {
			t.Errorf("%s: %v\n%s", name, err, shown)
		}
		for _, p := range examplePage {
			if !strings.Contains(shown, "\n"+p.Text) {
				t.Errorf("%s: it lacks\n%s\n%s", name, p.Text, shown)
			}
		}
		if want := []string{`{"op":"taint.review","subject":"claude"}`, `{"pend":true}`}; !slices.Equal(got(), want) {
			t.Errorf("%s: rootd got %q", name, got())
		}
	}
}
