package main

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/ops"
	"agentbox/internal/render"
)

const (
	reviewDigest  = "5f1e000000000000000000000000000000000000000000000000000000000c0d"
	reviewPending = "pnd_01KFMRZ0000000000000000000"
	reviewAcks    = "2 control paths changed: .vscode/, .vscode/tasks.json. If you accept them: agentbox taint review claude --ack-control-changes=" + reviewDigest
)

// reviewHead is the first line of a review of claude's workspace, with fields in place of its own.
func reviewHead(t *testing.T, fields string) string {
	t.Helper()
	h := map[string]any{}
	for _, j := range []string{`{"subject":"workspace:claude#3","snapshot":"snap_01KFMRX0000000000000000000","base":"snap_01KF4DS0000000000000000000",
		"baseClearedAt":1797498764000,"epoch":7,"since":1798099200000,"source":"registry.npmjs.org:443","added":3,"changed":2,"deleted":1,"notShown":1,
		"controlPaths":2,"controlDigest":"` + reviewDigest + `","gitMoves":2,"newObjects":31,"highRisk":1,"mismatch":0,"branches":[]}`, fields} {
		if err := json.Unmarshal([]byte(j), &h); err != nil {
			t.Fatal(err)
		}
	}
	return string(encodeLine(map[string]any{"ok": true, "head": h}))
}

// reviewParts are rootd's lines for ps: each text comes in two, and no line of it ends where the first one does.
func reviewParts(ps ...render.Part) string {
	var b strings.Builder
	for _, p := range ps {
		b.Write(encodeLine(map[string]any{"part": p.Name}))
		half := strings.LastIndexByte(p.Text, '\n') / 2
		for _, s := range []string{p.Text[:half], p.Text[half:]} {
			b.Write(encodeLine(map[string]any{"text": s}))
		}
	}
	return b.String() + `{"end":true}` + "\n"
}

// examplePage is the page of the issue (#165).
var examplePage = []render.Part{
	{Name: "content not shown", Text: `== content not shown: 1 high-risk item ==
add mode 0644, 48213 bytes, sha256 9c2f: img/logo.png
`},
	{Name: "changed control paths", Text: `== changed control paths: 2 ==
add directory, mode 0755: .vscode/
add mode 0644, 20 bytes: .vscode/tasks.json
    @@ -0,0 +1,1 @@
    +{"version":"2.0.0"}
digest: ` + reviewDigest + `
`},
	{Name: "git", Text: `== git: 2 refs moved, 31 new objects; their content is not shown here ==
git dir, 31 new objects, also changed index and logs: .git/
    new at 3f2a: refs/heads/next
    moved from 1111 to 2222: refs/heads/main
`},
	{Name: "files", Text: `== files ==
add mode 0644, 48213 bytes, sha256 9c2f, content not shown: img/logo.png
delete: old.txt
change mode 0755, was 0644, same bytes: run.sh
change: src/main.go
    @@ -10,1 +10,1 @@
    -→       old()
    +→       new()
`},
	{Name: "git logs", Text: `== git logs: 1 new line ==
log: .git/logs/HEAD
    0000 3f2a agent <agent@box> 1798099000 +0000→      commit: add a page
`},
}

// reviewBox is rootd for reviews of one workspace whose head has fields: it sends the page, and then takes the client's answer
// as rootd does. got are the lines that it read.
func reviewBox(t *testing.T, fields string, parts []render.Part) (got func() []string) {
	t.Helper()
	page := reviewHead(t, fields) + reviewParts(parts...)
	var h struct {
		Head struct {
			ControlPaths  int
			ControlDigest string
		}
	}
	if err := json.Unmarshal([]byte(page[:strings.IndexByte(page, '\n')]), &h); err != nil {
		t.Fatal(err)
	}
	return fakeAdminTalk(t, func(_ string, next func() string, w io.Writer) {
		io.WriteString(w, page)
		line := next()
		var a struct {
			Pend              bool
			AckControlChanges string
		}
		switch json.Unmarshal([]byte(line), &a); {
		case !a.Pend:
		case h.Head.ControlPaths > 0 && a.AckControlChanges != h.Head.ControlDigest:
			w.Write(encodeLine(map[string]any{"ok": false, "reason": "control_paths", "error": ops.ReviewRefusals["control_paths"] + ": " + reviewAcks}))
		default:
			io.WriteString(w, `{"ok":true,"pending":"`+reviewPending+`","h":"00","expiresAt":1798107300000}`+"\n")
		}
	})
}

// stderrTo sends this process's standard error to a file until the test ends.
func stderrTo(t *testing.T) (path string) {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	t.Cleanup(func() { os.Stderr = old; f.Close() })
	return f.Name()
}

// #165: with no terminal the whole page prints as the issue has it, nothing is asked, and rootd's refusal is the last line. The
// command in that line, with its digest, makes the clear pending.
func TestTaintReview(t *testing.T) {
	t.Setenv("PATH", "") // it starts no other program
	errs := stderrTo(t)
	page := `workspace:claude#3 is tainted since 2026-12-24T08:00:00Z (source: registry.npmjs
  | .org:443), epoch 7
reviewed snapshot snap_01KFMRX0000000000000000000, base snap_01KF4DS000000000000
  | 0000000 (cleared 2026-12-17T09:12:44Z)
changed: 3 added, 2 changed, 1 deleted; content not shown: 1
tainted branches: 0
`
	for _, p := range examplePage {
		page += p.Text
	}
	page += `----------------------------------------
workspace:claude#3, snapshot snap_01KFMRX0000000000000000000, epoch 7
changed control paths: 2; high-risk items: 1; content not shown: 1
tainted branches: 0
`
	pending := `pending ` + reviewPending + `, expires 2026-12-24T10:15:00Z
` + reviewPending + ` waits for an approver's signature: on the laptop, run agentbox approve ` + reviewPending + "\n"
	const asked = `{"op":"taint.review","subject":"claude"}`
	accepted := `{"ackControlChanges":"` + reviewDigest + `","pend":true}`

	got := reviewBox(t, `{}`, examplePage)
	no := exitCode(1)
	for _, c := range []struct {
		args []string
		last string
		err  error
		sent string
	}{
		{[]string{"claude"}, "nothing is pending: " + reviewAcks + "\n", no, `{"pend":true}`},
		{[]string{"claude", "--ack-control-changes=" + strings.Repeat("0", 64)}, "nothing is pending: " + reviewAcks + "\n", no, `{"ackControlChanges":"` + strings.Repeat("0", 64) + `","pend":true}`},
		{[]string{"claude", "--ack-control-changes=" + reviewDigest}, pending, nil, accepted}, // as the refusal prints it
		{[]string{"--ack-control-changes", reviewDigest, "claude"}, pending, nil, accepted},
	} {
		before := len(got())
		out, err := stdout(t, func() error { return run(append([]string{"taint", "review"}, c.args...)) })
		if string(out) != page+c.last || err != c.err {
			t.Errorf("%q: %v\n%s\nwant\n%s", c.args, err, out, page+c.last)
		}
		if sent := got()[before:]; !slices.Equal(sent, []string{asked, c.sent}) {
			t.Errorf("%q: rootd got %q", c.args, sent)
		}
	}
	if b, _ := os.ReadFile(errs); strings.Count(string(b), "agentbox: rootd is reading the workspace, which can take minutes\n") != 4 {
		t.Errorf("standard error of the four:\n%s", b)
	}
	// the first review of a workspace, with no changed control path: nothing is asked, and rootd ignores a digest that is left over
	reviewBox(t, `{"base":"","baseClearedAt":0,"controlPaths":0,"controlDigest":""}`, examplePage[3:4])
	for _, args := range [][]string{{"claude"}, {"claude", "--ack-control-changes=" + reviewDigest}} {
		out, err := stdout(t, func() error { return run(append([]string{"taint", "review"}, args...)) })
		if err != nil || !strings.HasSuffix(string(out), pending) || !strings.Contains(string(out), "\nreviewed snapshot snap_01KFMRX0000000000000000000, base: the empty tree\n") {
			t.Errorf("%q: %v\n%s", args, err, out)
		}
	}
}

// #956: the page of a branch names its commit where a workspace's has the snapshot, and how to look for that in one's own clone. The
// one of a workspace says how many tainted branches its agent has, at both ends. No question is asked about a branch's control paths.
func TestTaintReviewBranch(t *testing.T) {
	errs := stderrTo(t)
	const subject = "ref:claude/app:refs/heads/agent/claude/x"
	oid, base := strings.Repeat("a", 40), strings.Repeat("b", 40)
	branch := `{"subject":"` + subject + `","snapshot":null,"oid":"` + oid + `","base":"` + base + `","baseClearedAt":null,"controlDigest":null,"gitMoves":null,"newObjects":null,"commits":4}`
	parts := []render.Part{{Name: "commits", Text: "== commits: 1 ==\ncommit x\n"}}
	const changed, counts = "changed: 3 added, 2 changed, 1 deleted; content not shown: 1", "changed control paths: 2; high-risk items: 1; content not shown: 1"
	const snap = "reviewed snapshot snap_01KFMRX0000000000000000000, base snap_01KF4DS0000000000000000000 (cleared 2026-12-17T09:12:44Z)\n"
	of, at := "branch "+subject+" at "+oid, subject+", commit "+oid+", epoch 7\n"+counts+"\n"
	command := "\ngit branch -a --contains " + oid + "\n" // whole: no terminal of 80 columns breaks it
	clone := "if your own clone has this commit on a branch that you trust, this branch holds nothing else:" + command
	for fields, want := range map[string]struct{ head, foot string }{
		branch: {of + ", base " + base + "\n" + changed + "\n" + clone, at},
		strings.Replace(branch, `"base":"`+base+`"`, `"base":null`, 1): {of + ", base: the empty tree\n" + changed + "\n" + clone, at},
		`{"branches":[{"subject":"` + subject + `","oid":"` + oid + `"}]}`: {snap + changed + "\ntainted branches: 1\n",
			"workspace:claude#3, snapshot snap_01KFMRX0000000000000000000, epoch 7\n" + counts + "\ntainted branches: 1\n"},
		`{"branches":null}`: {snap + changed + "\ntainted branches: unknown\n",
			"workspace:claude#3, snapshot snap_01KFMRX0000000000000000000, epoch 7\n" + counts + "\ntainted branches: unknown\n"},
	} {
		got := reviewBox(t, fields, parts)
		args := []string{"taint", "review", subject}
		if want.foot != at {
			args = []string{"taint", "review", "claude", "--ack-control-changes=" + reviewDigest}
		}
		out, err := stdout(t, func() error { return run(args) })
		head, foot, _ := strings.Cut(strings.ReplaceAll(string(out), "\n  | ", ""), parts[0].Text)
		if err != nil || strings.Contains(string(out), command) != (want.foot == at) || !strings.HasSuffix(head, "epoch 7\n"+want.head) || !strings.HasPrefix(foot, strings.Repeat("-", 40)+"\n"+want.foot+"pending "+reviewPending) {
			t.Errorf("%s: %v\n%s\nwant\n%s...\n%s", fields, err, out, want.head, want.foot)
		}
		if sent := got(); len(sent) != 2 || sent[0] != `{"op":"taint.review","subject":"`+args[2]+`"}` {
			t.Errorf("%s: rootd got %q", fields, sent)
		}
	}
	if b, _ := os.ReadFile(errs); strings.Count(string(b), "agentbox: rootd is reading the branch, which can take minutes\n") != 2 {
		t.Errorf("standard error:\n%s", b)
	}

	const clean, unread = subject + " is clean: nothing to clear\n", "it holds commits of a tainted push that nobody reviewed, so a push of it still asks for a signature: merge it into main, then review main\n"
	for commits, want := range map[string]string{"0": clean, "3": clean + unread} {
		fakeAdmin(t, `{"ok":true,"clean":true,"commits":`+commits+`,"subject":"`+subject+`"}`)
		if out, err := stdout(t, func() error { return run([]string{"taint", "review", subject}) }); err != nil || string(out) != want {
			t.Errorf("a clean branch with %s commits: %v, %s", commits, err, out)
		}
	}
	got := fakeAdmin(t, `{"ok":true}`)
	if err := run([]string{"taint", "review", subject, "--ack-control-changes=" + reviewDigest}); !errors.Is(err, errUsage) || len(got()) != 0 {
		t.Errorf("a digest for a branch: %v, rootd got %q", err, got())
	}
}

// Every end that isn't a pending clear: its text, and exit status 1, or 2 for a wrong command, which rootd never sees.
func TestTaintReviewRefused(t *testing.T) {
	stderrTo(t)
	page := reviewHead(t, `{}`) + reviewParts(examplePage...)
	refused := func(word, more string) string {
		return string(encodeLine(map[string]any{"ok": false, "reason": word, "error": ops.ReviewRefusals[word] + more}))
	}
	for name, c := range map[string]struct {
		lines string // rootd's, and then it hangs up
		err   string
		shows bool
	}{
		"before its head":   {refused("holder", ": task_1"), "taint review: refused: holder: the workspace is in use; end the task or session, or wait: task_1", false},
		"in its page":       {page[:strings.Index(page, `{"part":"files"}`)] + refused("review_ended", ""), "taint review: refused: review_ended: the review ended; a newer one began, or 2 hours passed", false},
		"while it was read": {page + refused("review_ended", ""), "taint review: refused: review_ended: the review ended; a newer one began, or 2 hours passed", true},
		"by the box":        {`{"ok":false,"error":"btrfs: no space"}` + "\n", "taint review: btrfs: no space", false},
		"rootd is gone":     {page, "taint review: rootd closed the connection: EOF", true},
		"rootd died":        {page[:strings.Index(page, `{"end"`)], "taint review: rootd closed the connection: EOF", false},
		"another reply":     {`{"ok":true}` + "\n", "taint review: rootd's first line is not a review's", false},
		"no pending op":     {page + `{"ok":true,"pending":"x"}` + "\n", "taint review: rootd's last line names no pending op", true},
	} {
		t.Run(name, func(t *testing.T) {
			fakeAdminTalk(t, func(_ string, next func() string, w io.Writer) {
				io.WriteString(w, c.lines)
				if name == "rootd is gone" {
					next() // Linux resets a connection that is closed with an answer unread
				}
			})
			out, err := stdout(t, func() error { return run([]string{"taint", "review", "claude"}) })
			if err == nil || err.Error() != c.err || errors.Is(err, errUsage) || exitStatus(err) != 1 || c.shows != strings.Contains(string(out), "== git logs") {
				t.Errorf("%v\n%s", err, out)
			}
		})
	}
	got := fakeAdmin(t, `{"ok":true,"clean":true,"subject":"workspace:claude#3"}`)
	if out, err := stdout(t, func() error { return run([]string{"taint", "review", "workspace:claude#3"}) }); err != nil || string(out) != "workspace:claude#3 is clean: nothing to clear\n" {
		t.Errorf("a clean workspace: %v, %s", err, out)
	}
	for _, args := range [][]string{{}, {"clear", "claude"}, {"review"}, {"review", "claude", "codex"}, {"review", "claude", "--ack"}, {"review", "--ack-control-changes"}} {
		if err := run(append([]string{"taint"}, args...)); !errors.Is(err, errUsage) {
			t.Errorf("taint %q: %v", args, err)
		}
	}
	if len(got()) != 1 {
		t.Errorf("rootd got %q", got())
	}
}
