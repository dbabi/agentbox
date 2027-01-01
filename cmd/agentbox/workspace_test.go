package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// #1138: agentbox workspace put gives rootd what comes on standard input, and its end. It tells the human which files the agent has now and
// under which names, what the box left out, and that the workspace is tainted from then on.
func TestWorkspacePut(t *testing.T) {
	stdin := func(p string) {
		t.Helper()
		old := os.Stdin
		os.Stdin = must1(os.Open(p))(t)
		t.Cleanup(func() { os.Stdin = old })
	}
	file := strings.Repeat("a line of the archive\n", 200_000) // more than a socket holds
	in := filepath.Join(t.TempDir(), "in")
	if err := os.WriteFile(in, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	const one = `{"bytes":5,"files":1,"left":0,"more":0,"ok":true,"paths":["/workspace/report.pdf"],"wasClean":false}` + "\n"
	const now = "1 file is in the workspace of claude now, 5 bytes:\n  /workspace/report.pdf\n"
	for _, c := range []struct {
		name, early, reply, out, err string
		replace                      bool
	}{
		{name: "one file", reply: one, out: now},
		{name: "one that takes the place of another", reply: one, out: now, replace: true},
		{name: "into a clean workspace", reply: strings.Replace(one, "false", "true", 1), out: now +
			"That came from outside, so the workspace is tainted from now on: almost everything that claude asks for needs your signature. To clear it, run this on the box:\n" +
			"  agentbox taint review claude\n"},
		{name: "many", reply: `{"bytes":7000,"files":70,"left":3,"more":1,"ok":true,"paths":["/workspace/a","/workspace/b\u202e"],"wasClean":false}` + "\n",
			out: "70 files are in the workspace of claude now, 7000 bytes:\n  /workspace/a\n  /workspace/b\\u202e\n  and 1 more\nLeft out: 3 files that macOS adds, with names that begin with ._\n"},
		{name: "from a Mac", reply: strings.Replace(one, `"left":0`, `"left":1`, 1), out: now + "Left out: 1 file that macOS adds, with a name that begins with ._\n"},
		{name: "rootd refuses the archive", reply: `{"error":"the archive has no file","ok":false,"reason":"bad_archive"}` + "\n", err: "workspace put: the archive has no file"},
		{name: "rootd refuses at once", early: `{"error":"no such active agent","ok":false,"reason":"no_agent"}` + "\n", err: "workspace put: no such active agent"},
		{name: "a reason alone", early: `{"ok":false,"reason":"quota_fence"}` + "\n", err: "workspace put: quota_fence"},
		{name: "rootd goes", err: "workspace put: rootd has ended the call: EOF"},
		{name: "no such line", reply: "hello\n", err: "workspace put: rootd answers with a line that this agentbox doesn't know"},
	} {
		got := fakeAdminTalk(t, func(_ string, next func() string, w io.Writer) {
			if c.early == "" {
				for next() != "" { // up to the end of what the client sends
				}
			}
			io.WriteString(w, c.early+c.reply)
		})
		stdin(in) // opened anew: after a refusal the row before can still read from its own
		args, req := []string{"workspace", "put", "--agent", "claude"}, `{"agent":"claude","op":"workspace.put"}`
		if c.replace {
			args, req = append(args, "--replace"), `{"agent":"claude","op":"workspace.put","replace":true}`
		}
		out, err := stdout(t, func() error { return run(args) })
		if (err == nil) != (c.err == "") || err != nil && err.Error() != c.err || string(out) != c.out {
			t.Errorf("%s: %v\n%s\nwant %s\n%s", c.name, err, out, c.err, c.out)
		}
		if l := got(); len(l) == 0 || l[0] != req || c.early == "" && strings.Join(l[1:], "\n")+"\n" != file {
			t.Errorf("%s: rootd got %d lines, the first %q", c.name, len(l), l[0])
		}
	}

	got := fakeAdmin(t, "{}")
	stdin(os.DevNull)
	for want, args := range map[string][]string{
		"\n  tar cf - FILE... | ssh BOX agentbox workspace put --agent claude": {"put", "--agent", "claude"},
		"workspace put: --agent is required":                                   {"put"},
		"missing subcommand":                                                   nil,
		`unknown subcommand "list"`:                                            {"list"},
		`unexpected argument "report.pdf"`:                                     {"put", "--agent", "claude", "report.pdf"},
	} {
		if err := run(append([]string{"workspace"}, args...)); err == nil || !strings.HasSuffix(err.Error(), want) && !strings.Contains(err.Error(), want+": ") {
			t.Errorf("workspace %v: %v, want %s", args, err, want)
		}
	}
	if l := got(); len(l) > 0 {
		t.Errorf("rootd got %q", l)
	}
}

// #1138: agentbox workspace get puts the archive alone on standard output. Standard error says what comes, whether the workspace is tainted,
// and what came. One that ends early is an error.
func TestWorkspaceGet(t *testing.T) {
	file := []byte(strings.Repeat("a line of the archive\n", 1000))
	const line = `{"bytes":12,"files":2,"ok":true,"stream":true,"tainted":false}` + "\n"
	const end = `{"bytes":12,"files":2,"left":null,"more":0,"ok":true}` + "\n"
	const says = "data of claude has 2 files, 12 bytes\n"
	const sent = "the box has sent 2 files, 12 bytes\n"
	const cut = ". So what tar has written isn't all, and its last file may be cut short"
	for _, c := range []struct {
		name, reply, err, said string
		out                    []byte
	}{
		{name: "a folder", reply: line + framed(file) + end, out: file, said: says + sent},
		{name: "one file of a tainted workspace", reply: `{"bytes":5,"files":1,"ok":true,"stream":true,"tainted":true}` + "\n" + framed(file) + `{"bytes":5,"files":1,"left":null,"more":0,"ok":true}` + "\n", out: file,
			said: "data of claude has 1 file, 5 bytes\nthe workspace is tainted, so what somebody outside wrote may be in there. Read a file before you run it\nthe box has sent 1 file, 5 bytes\n"},
		{name: "not all", reply: line + framed(file) + `{"bytes":4,"files":1,"left":["/workspace/data/link","/workspace/data/\\x1b"],"more":3,"ok":true}` + "\n", out: file,
			said: says + "not sent, as these are links or other things that aren't files, or have names that a terminal can't show:\n  /workspace/data/link\n  /workspace/data/\\x1b\n  and 3 more\nthe box has sent 1 file, 4 bytes\n"},
		{name: "no such file", reply: `{"error":"/workspace/data isn't there","ok":false,"reason":"no_file"}` + "\n", err: "workspace get: /workspace/data isn't there"},
		{name: "a reason alone", reply: `{"ok":false,"reason":"no_agent"}` + "\n", err: "workspace get: no_agent"},
		{name: "it fails in the middle", reply: line + framed(file[:9000]) + `{"error":"/workspace/data/a got shorter","ok":false,"reason":"changed"}` + "\n", err: "workspace get: /workspace/data/a got shorter" + cut,
			out: file[:9000], said: says},
		{name: "rootd goes in the middle", reply: line + framed(file[:9000])[:8000], err: "workspace get: the archive ends in its middle: EOF" + cut, out: file[:7992], said: says},
		{name: "rootd goes at the end", reply: line + framed(file), err: "workspace get: rootd has ended the call: EOF" + cut, out: file, said: says},
		{name: "rootd goes at once", err: "workspace get: rootd has ended the call: EOF"},
		{name: "no such line", reply: "hello\n", err: "workspace get: rootd answers with a line that this agentbox doesn't know"},
		{name: "no such last line", reply: line + framed(file) + "{}\n", err: "workspace get: rootd answers with a line that this agentbox doesn't know" + cut, out: file, said: says},
	} {
		for _, args := range [][]string{{"--agent", "claude", "data"}, {"data", "--agent", "claude"}} {
			got := fakeAdminBytes(t, []byte(c.reply))
			text := stderrTo(t)
			out, err := stdout(t, func() error { return run(append([]string{"workspace", "get"}, args...)) })
			if (err == nil) != (c.err == "") || err != nil && err.Error() != c.err || !bytes.Equal(out, c.out) {
				t.Errorf("%s: %v\nwant %s\nand %d bytes, want %d", c.name, err, c.err, len(out), len(c.out))
			}
			if said, _ := os.ReadFile(text); string(said) != c.said {
				t.Errorf("%s: it says\n%s\nwant\n%s", c.name, said, c.said)
			}
			if l := got(); len(l) != 1 || l[0] != `{"agent":"claude","op":"workspace.get","path":"data"}` {
				t.Errorf("%s: rootd got %q", c.name, l)
			}
		}
	}

	got := fakeAdmin(t, "{}")
	stderrTo(t) // the flag package's own words
	const both = "workspace get: --agent and a PATH are required. The path . stands for the whole workspace"
	for want, all := range map[string][][]string{
		both: {{"--agent", "claude"}, {"data"}, nil},
		`workspace get: expected one PATH, not 2. If a name has a blank, ssh needs quotes of both kinds: ssh BOX "agentbox workspace get --agent A 'my file.pdf'"`: {
			{"--agent", "claude", "my", "file.pdf"}, {"my", "--agent", "claude", "file.pdf"}},
		"usage": {{"--agent", "claude", "--from", "data"}, {"data", "--from"}},
	} {
		for _, args := range all {
			if out, err := stdout(t, func() error { return run(append([]string{"workspace", "get"}, args...)) }); err == nil || err.Error() != want || len(out) > 0 {
				t.Errorf("workspace get %v: %v, and %d bytes; want %s", args, err, len(out), want)
			}
		}
	}
	old := os.Stdout
	os.Stdout = must1(os.OpenFile(os.DevNull, os.O_WRONLY, 0))(t)
	defer func() { os.Stdout = old }()
	for at, in := range map[string]string{"data/2026": "data/2026", "my file.pdf": "PATH"} {
		want := "workspace get: a tar archive goes to standard output, and that is a terminal or /dev/null here. On the laptop, in the folder that should get it, run\n" +
			"  ssh BOX agentbox workspace get --agent claude " + in + " | tar xf -\nTo read a text file here: agentbox workspace show --agent claude " + in
		if err := run([]string{"workspace", "get", "--agent", "claude", at}); err == nil || err.Error() != want {
			t.Errorf("an archive to a terminal: %v, want %s", err, want)
		}
	}
	if l := got(); len(l) > 0 {
		t.Errorf("rootd got %q", l)
	}
}

// #1138: agentbox workspace show prints a folder's entries a line each, or a text as a terminal can have it.
func TestWorkspaceShow(t *testing.T) {
	const ask = `{"agent":"claude","op":"workspace.show","path":"data"}`
	for _, c := range []struct{ name, reply, out, said, err string }{
		{name: "a folder", reply: `{"entries":[{"name":"2026","kind":"folder"},{"name":"a\\x1b","kind":"file"},{"name":"b\u202e.csv","kind":"file","bytes":1234567},{"name":"l","kind":"link"},{"name":"p","kind":"other"}],"more":0,"ok":true}`,
			out: "folder               2026\nfile              0  a\\x1b\nfile        1234567  b\\u202e.csv\nlink                 l\nother                p\n"},
		{name: "a large folder", reply: `{"entries":[{"name":"a","kind":"folder"}],"more":7,"ok":true}`, out: "folder               a\nand 7 more\n"},
		{name: "an empty folder", reply: `{"entries":[],"more":0,"ok":true}`, said: "the folder is empty\n"},
		{name: "a text", reply: `{"bytes":8,"cut":false,"ok":true,"text":"a\tb\u001b[2J\r\nc\n"}`, out: "a\tb\\u001b[2J\nc\n"},
		{name: "one with no last line feed", reply: `{"bytes":8,"cut":false,"ok":true,"text":"a\nb"}`, out: "a\nb\n"},
		{name: "a long one", reply: `{"bytes":70000,"cut":true,"ok":true,"text":"a\n"}`, out: "a\n",
			said: "that is only its beginning: the file has 70000 bytes. agentbox workspace get brings all of it to your laptop\n"},
		{name: "an empty file", reply: `{"bytes":0,"cut":false,"ok":true,"text":""}`, said: "the file is empty\n"},
		{name: "a refusal", reply: `{"error":"/workspace/data isn't there","ok":false,"reason":"no_file"}`, err: "workspace show: /workspace/data isn't there"},
		{name: "a reason alone", reply: `{"ok":false,"reason":"no_agent"}`, err: "workspace show: no_agent"},
		{name: "no such line", reply: `hello`, err: "workspace show: rootd answers with a line that this agentbox doesn't know"},
	} {
		got := fakeAdmin(t, c.reply)
		text := stderrTo(t)
		out, err := stdout(t, func() error { return run([]string{"workspace", "show", "data", "--agent", "claude"}) })
		if (err == nil) != (c.err == "") || err != nil && err.Error() != c.err || string(out) != c.out {
			t.Errorf("%s: %v\n%s\nwant %s\n%s", c.name, err, out, c.err, c.out)
		}
		if said, _ := os.ReadFile(text); string(said) != c.said {
			t.Errorf("%s: it says\n%s\nwant\n%s", c.name, said, c.said)
		}
		if l := got(); len(l) != 1 || l[0] != ask {
			t.Errorf("%s: rootd got %q", c.name, l)
		}
	}
	got := fakeAdmin(t, `{"entries":[],"more":0,"ok":true}`)
	stderrTo(t)
	if err := run([]string{"workspace", "show", "--agent", "claude"}); err != nil {
		t.Error(err)
	}
	if err := run([]string{"workspace", "show", "data"}); err == nil || err.Error() != "workspace show: --agent is required" {
		t.Error(err)
	}
	if l := got(); len(l) != 1 || l[0] != strings.Replace(ask, "data", "", 1) {
		t.Errorf("the whole workspace: rootd got %q", l)
	}
}
