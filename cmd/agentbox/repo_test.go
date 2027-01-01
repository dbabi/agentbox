package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// #974: agentbox repo import gives rootd what comes on standard input, and its end. It tells the human which commit came, what main gets
// by it and which row waits for a signature. A refusal is an error with rootd's reason, also one that comes before rootd has read it all.
func TestRepoImportCommand(t *testing.T) {
	stdin := func(p string) {
		t.Helper()
		old := os.Stdin
		os.Stdin = must1(os.Open(p))(t)
		t.Cleanup(func() { os.Stdin = old })
	}
	file := strings.Repeat("a line of the bundle\n", 200_000) // more than a socket holds
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	stdin(in)
	oid := strings.Repeat("3f", 20)
	const first = "reading the branch from standard input. Then the box checks each object of it, which can take minutes for a large repo\n"
	const id = "pnd_01MB6GMNZCHWSH511751CMM6P2"
	at := `"branch":"refs/heads/main","oid":"` + oid + `","ok":true`
	odd := strings.Replace(at, "main", `\u001b[2J`, 1)
	for _, c := range []struct{ name, early, reply, out, err string }{
		{name: "a new branch", reply: `{"commits":3,"files":12,"h":"x","main":"","pending":"` + id + `",` + at + "}\n",
			out: first + "refs/heads/main of your clone is at " + oid + "\nnew commits for main of claude/website: 3. Files in it afterwards: 12. Nothing has changed yet\n" +
				id + " waits for an approver's signature: on the laptop, run agentbox approve " + id + "\n"},
		{name: "main is there", reply: `{"main":"` + oid + `",` + at + "}\n",
			out: first + "main of claude/website has " + oid + " already, refs/heads/main of your clone. There is nothing to do\n"},
		{name: "main is further on", reply: `{"main":"` + strings.Repeat("a1", 20) + `",` + at + "}\n",
			out: first + "main of claude/website has " + oid + " already, refs/heads/main of your clone, and is further on, at " + strings.Repeat("a1", 20) + ". There is nothing to do\n"},
		{name: "an odd name", reply: `{"commits":1,"files":2,"main":"","pending":"` + id + `",` + odd + "}\n",
			out: first + `refs/heads/\u001b[2J of your clone is at ` + oid + "\nnew commits for main of claude/website: 1. Files in it afterwards: 2. Nothing has changed yet\n" +
				id + " waits for an approver's signature: on the laptop, run agentbox approve " + id + "\n"},
		{name: "main is there, by an odd name", reply: `{"main":"` + oid + `",` + odd + "}\n",
			out: first + "main of claude/website has " + oid + ` already, refs/heads/\u001b[2J of your clone. There is nothing to do` + "\n"},
		{name: "rootd refuses the bundle", reply: `{"error":"the bundle must have one branch","ok":false,"reason":"one_branch"}` + "\n", err: "repo import: the bundle must have one branch"},
		{name: "rootd refuses at once", early: `{"error":"no such active agent","ok":false,"reason":"no_agent"}` + "\n", err: "repo import: no such active agent"},
		{name: "a reason alone", early: `{"ok":false,"reason":"quota_fence"}` + "\n", err: "repo import: quota_fence"},
		{name: "rootd goes", err: "repo import: rootd has ended the call: EOF. Look at agentbox pending list."},
		{name: "no such line", reply: "hello\n", err: "repo import: rootd answers with a line that this agentbox doesn't know"},
	} {
		got := fakeAdminTalk(t, func(_ string, next func() string, w io.Writer) {
			if c.early == "" {
				for next() != "" { // up to the end of what the client sends
				}
			}
			io.WriteString(w, c.early+c.reply)
		})
		if _, err := os.Stdin.Seek(0, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		out, err := stdout(t, func() error { return run([]string{"repo", "import", "--agent", "claude", "--repo", "website"}) })
		if (err == nil) != (c.err == "") || err != nil && !strings.HasPrefix(err.Error(), c.err) || c.err == "" && string(out) != c.out {
			t.Errorf("%s: %v\n%s\nwant %s\n%s", c.name, err, out, c.err, c.out)
		}
		if l := got(); len(l) == 0 || l[0] != `{"agent":"claude","op":"repo.import","repo":"website"}` || c.early == "" && strings.Join(l[1:], "\n")+"\n" != file {
			t.Errorf("%s: rootd got %d lines, the first %q", c.name, len(l), l[0])
		}
	}

	got := fakeAdmin(t, "{}")
	stdin(os.DevNull)
	for want, args := range map[string][]string{
		"  git bundle create - refs/heads/main | ssh BOX agentbox repo import --agent claude --repo website": {"import", "--agent", "claude", "--repo", "website"},
		"--agent and --repo are required":              {"import", "--agent", "claude"},
		"repo import: --agent and --repo are required": {"import", "--repo", "website"},
		"missing subcommand":                           nil,
		`unknown subcommand "list"`:                    {"list"},
		`unexpected argument "main"`:                   {"import", "--agent", "claude", "--repo", "website", "main"},
	} {
		if err := run(append([]string{"repo"}, args...)); err == nil || !strings.HasSuffix(err.Error(), want) && !strings.Contains(err.Error(), want+": ") {
			t.Errorf("repo %v: %v, want %s", args, err, want)
		}
	}
	if l := got(); len(l) > 0 {
		t.Errorf("rootd got %q", l)
	}
}

// #1127: agentbox repo export puts the bundle alone on standard output. Standard error has the branch's commit, whether anybody has to review
// it first, and the command that takes it into a clone. An export that ends early is an error, and it says that there is no whole file.
func TestRepoExportCommand(t *testing.T) {
	defer func(d time.Duration) { exportWait = d }(exportWait)
	exportWait = time.Hour
	file := []byte(strings.Repeat("a line of the bundle\n", 1000))
	oid := strings.Repeat("3f", 20)
	line := `{"oid":"` + oid + `","ok":true,"reaches":false,"stream":true,"tainted":false}` + "\n"
	const whole = "the box has sent the whole file, 21000 bytes. In your clone on the laptop, run this with its name in place of FILE:\n  git fetch FILE "
	for _, c := range []struct {
		name, branch, reply, err string
		out                      []byte
		said                     string
	}{
		{name: "main", reply: line + framed(file) + `{"ok":true}` + "\n", out: file,
			said: "main of claude/website is at " + oid + "\n" + whole + "main:from-box\n"},
		{name: "a tainted branch", branch: "agent/claude/fix", reply: strings.Replace(line, `"tainted":false`, `"tainted":true`, 1) + framed(file) + `{"ok":true}` + "\n", out: file,
			said: "agent/claude/fix of claude/website is at " + oid + "\na tainted task wrote a part of it, and nobody has reviewed that. Review it on the box before you run anything of it:\n" +
				"  agentbox taint review ref:claude/website:refs/heads/agent/claude/fix\n" + whole + "agent/claude/fix:from-box\n"},
		{name: "a clean branch with a commit of a tainted one", branch: "agent/claude/fix", reply: strings.Replace(line, `"reaches":false`, `"reaches":true`, 1) + framed(file) + `{"ok":true}` + "\n", out: file,
			said: "agent/claude/fix of claude/website is at " + oid + "\na tainted task wrote a part of it, and nobody has reviewed that. The box can't review that part before it is in main. " +
				"So read it in your clone before you run anything of it\n" + whole + "agent/claude/fix:from-box\n"},
		{name: "no such repo", reply: `{"error":"claude has no repo website. It has: app","ok":false,"reason":"no_repo"}` + "\n", err: "repo export: claude has no repo website. It has: app"},
		{name: "a reason alone", reply: `{"ok":false,"reason":"no_agent"}` + "\n", err: "repo export: no_agent"},
		{name: "it fails in the middle", reply: line + framed(file[:9000]) + `{"error":"no space","ok":false}` + "\n", err: "repo export: no space. The file is cut short, so delete it", out: file[:9000],
			said: "main of claude/website is at " + oid + "\n"},
		{name: "rootd goes in the middle", reply: line + framed(file[:9000])[:8000], err: "repo export: the file is cut short, so delete it: EOF", out: file[:7992], said: "main of claude/website is at " + oid + "\n"},
		{name: "rootd goes at the end", reply: line + framed(file), err: "repo export: rootd has ended the call: EOF. The file is cut short, so delete it", out: file, said: "main of claude/website is at " + oid + "\n"},
		{name: "rootd goes at once", err: "repo export: rootd has ended the call: EOF"},
		{name: "no such line", reply: "hello\n", err: "repo export: rootd answers with a line that this agentbox doesn't know"},
		{name: "no such last line", reply: line + framed(file) + "{}\n", err: "repo export: rootd answers with a line that this agentbox doesn't know. The file is cut short, so delete it", out: file,
			said: "main of claude/website is at " + oid + "\n"},
	} {
		got := fakeAdminBytes(t, []byte(c.reply))
		text := stderrTo(t)
		args, branch := []string{"repo", "export", "--agent", "claude", "--repo", "website"}, "main"
		if c.branch != "" {
			args, branch = append(args, "--branch", c.branch), c.branch
		}
		out, err := stdout(t, func() error { return run(args) })
		if (err == nil) != (c.err == "") || err != nil && err.Error() != c.err || !bytes.Equal(out, c.out) {
			t.Errorf("%s: %v\nwant %s\nand %d bytes, want %d", c.name, err, c.err, len(out), len(c.out))
		}
		if said, _ := os.ReadFile(text); string(said) != c.said {
			t.Errorf("%s: it says\n%s\nwant\n%s", c.name, said, c.said)
		}
		if l := got(); len(l) != 1 || l[0] != `{"agent":"claude","branch":"`+branch+`","op":"repo.export","repo":"website"}` {
			t.Errorf("%s: rootd got %q", c.name, l)
		}
	}

	exportWait = time.Millisecond
	text := stderrTo(t)
	fakeAdminFunc(t, func(string) string {
		for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(time.Millisecond) {
			if said, _ := os.ReadFile(text); len(said) > 0 {
				break
			}
		}
		return line + framed(file) + `{"ok":true}` + "\n"
	})
	out, err := stdout(t, func() error { return run([]string{"repo", "export", "--agent", "claude", "--repo", "website"}) })
	said, _ := os.ReadFile(text)
	if want := "waiting for the box: it makes one such file at a time, and a very long history takes it some seconds\nmain of claude/website is at " + oid + "\n" + whole + "main:from-box\n"; err != nil ||
		!bytes.Equal(out, file) || string(said) != want {
		t.Errorf("a box that answers late: %v, %d bytes, and it says\n%s\nwant\n%s", err, len(out), said, want)
	}

	got := fakeAdmin(t, "{}")
	for want, args := range map[string][]string{
		"repo export: --agent and --repo are required": {"--agent", "claude"},
		"--agent and --repo are required":              {"--repo", "website"},
		`unexpected argument "main"`:                   {"--agent", "claude", "--repo", "website", "main"},
	} {
		if out, err := stdout(t, func() error { return run(append([]string{"repo", "export"}, args...)) }); err == nil || !strings.Contains(err.Error(), want) || len(out) > 0 {
			t.Errorf("repo export %v: %v, and %d bytes; want %s", args, err, len(out), want)
		}
	}
	old := os.Stdout
	os.Stdout = must1(os.OpenFile(os.DevNull, os.O_WRONLY, 0))(t)
	err = run([]string{"repo", "export", "--agent", "claude", "--repo", "website", "--branch", "agent/claude/fix"})
	os.Stdout = old
	if want := "  ssh BOX agentbox repo export --agent claude --repo website --branch agent/claude/fix > website.bundle"; err == nil || !strings.HasSuffix(err.Error(), want) {
		t.Errorf("a file to a terminal: %v, want %s", err, want)
	}
	if l := got(); len(l) > 0 {
		t.Errorf("rootd got %q", l)
	}
}
