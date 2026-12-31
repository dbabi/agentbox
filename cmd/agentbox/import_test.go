package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/export"
	"agentbox/internal/recovery"
)

// #117: agentbox import gives rootd what comes on standard input, and its end, and tells the human what rootd restored, what is left to do
// and that nothing of it is trusted. A refusal is an error with rootd's reason, also one that comes before rootd has read the file.
func TestImportCommand(t *testing.T) {
	stdin := func(s string) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "in")
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
		old := os.Stdin
		os.Stdin = must1(os.Open(p))(t)
		t.Cleanup(func() { os.Stdin = old })
	}
	file := strings.Repeat("a line of the file\n", 200_000) // more than a socket holds
	const parts = `{"bytes":1500000,"ok":true,"part":"workspace/claude"}
`
	const repos = `{"branches":3,"ok":true,"repo":"claude/app"}
{"branches":0,"ok":true,"repo":"claude/lib"}
`
	const end = `{"agents":2,"facts":5,"messages":4,"ok":true,"repos":2,"tasks":3`
	const said = `reading the export from standard input
received workspace/claude: 1.5 MB
all of it is here, as the approver signed it
restored claude/app, branches: 3
restored claude/lib, branches: 0
restored: agents 2, repos 2, tasks 3, messages 4, facts 5
`
	const next = `All of it is tainted until a person reviews it: agentbox taint review AGENT, and agentbox memory review.
An export has no keys, logins, settings or apps. Set them again before the agents work.
`
	for _, c := range []struct {
		name, early, reply, out, err string
	}{
		{name: "a whole one", reply: parts + repos + end + "}\n", out: said + next},
		{name: "no repo", reply: parts + `{"agents":1,"facts":0,"messages":0,"ok":true,"repos":0,"tasks":0}` + "\n", out: `reading the export from standard input
received workspace/claude: 1.5 MB
all of it is here, as the approver signed it
restored: agents 1, repos 0, tasks 0, messages 0, facts 0
` + next},
		{name: "a last step is left", reply: parts + repos + end + `,"left":"systemctl: no"}` + "\n", out: said + "rootd still has some steps to do, and tries again until they work: systemctl: no\n" + next},
		{name: "rootd refuses the file", reply: parts + `{"error":"git: its bytes are not the ones","ok":false,"reason":"bad_file"}` + "\n", err: "import: git: its bytes are not the ones"},
		{name: "rootd refuses at once", early: `{"error":"only a box that never had an agent","ok":false,"reason":"not_empty"}` + "\n", err: "import: only a box that never had an agent"},
		{name: "a reason alone", early: `{"ok":false,"reason":"quota_fence"}` + "\n", err: "import: quota_fence"},
		{name: "rootd goes", reply: parts, err: "import: rootd has ended the call: EOF. Look at agentbox agent list. "},
		{name: "no such line", reply: "hello\n", err: "import: rootd answers with a line that this agentbox doesn't know"},
	} {
		got := fakeAdminTalk(t, func(_ string, next func() string, w io.Writer) {
			if c.early == "" {
				for next() != "" { // up to the end of what the client sends
				}
			}
			io.WriteString(w, c.early+c.reply)
		})
		stdin(file)
		out, err := stdout(t, func() error { return run([]string{"import"}) })
		if (err == nil) != (c.err == "") || err != nil && !strings.HasPrefix(err.Error(), c.err) || c.err == "" && string(out) != c.out {
			t.Errorf("%s: %v\n%s\nwant %s\n%s", c.name, err, out, c.err, c.out)
		}
		if l := got(); len(l) == 0 || l[0] != `{"op":"box.import"}` || c.early == "" && strings.Join(l[1:], "\n")+"\n" != file {
			t.Errorf("%s: rootd got %d lines, the first %q", c.name, len(l), l[0])
		}
	}

	got := fakeAdmin(t, "{}")
	stdin(string(anExport(t, nil)))
	if _, err := stdout(t, func() error { return run([]string{"import"}) }); err == nil || !strings.Contains(err.Error(), "still encrypted") || !strings.Contains(err.Error(), "agentbox export decrypt") {
		t.Errorf("an encrypted file: %v", err)
	}
	if err := run([]string{"import", "box.export"}); err == nil || !strings.Contains(err.Error(), "unexpected argument") {
		t.Errorf("a file as an argument: %v", err)
	}
	os.Stdin = must1(os.Open(os.DevNull))(t)
	if err := run([]string{"import"}); err == nil || !strings.Contains(err.Error(), "a terminal or /dev/null here") {
		t.Errorf("a terminal: %v", err)
	}
	if l := got(); len(l) > 0 {
		t.Errorf("rootd got %q", l)
	}
}

// #117: export decrypt writes what the file holds, for an import, and fails if the file is not whole or the key is another one.
func TestExportDecrypt(t *testing.T) {
	dir, _ := exportKeys()
	other := t.TempDir()
	if _, _, _, err := recovery.GenerateKey(other, ""); err != nil {
		t.Fatal(err)
	}
	file := anExport(t, nil)
	key, err := os.ReadFile(filepath.Join(dir, "recovery.key"))
	if err != nil {
		t.Fatal(err)
	}
	plain := must1(io.ReadAll(must1(export.Open(bytes.NewReader(file), key))(t)))(t)
	decrypt := func(b []byte, key string) ([]byte, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "box.export")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return stdout(t, func() error {
			return run([]string{"export", "decrypt", "--key", filepath.Join(key, "recovery.key"), "--in", p})
		})
	}
	if out, err := decrypt(file, dir); err != nil || !bytes.Equal(out, plain) {
		t.Errorf("a whole file: %v, %d bytes of %d", err, len(out), len(plain))
	}
	if out, err := decrypt(file[:len(file)-1], dir); err == nil || !strings.HasPrefix(err.Error(), "export decrypt: ") || !bytes.HasPrefix(plain, out) {
		t.Errorf("a file cut short: %v, %d bytes", err, len(out))
	}
	if out, err := decrypt(file, other); err == nil || !strings.Contains(err.Error(), "this key doesn't open the file") || len(out) > 0 {
		t.Errorf("another key: %v, %d bytes", err, len(out))
	}
	if _, err := stdout(t, func() error { return run([]string{"export", "decrypt", "--in", "x"}) }); err == nil || err.Error() != "export decrypt: --key and --in are required" {
		t.Errorf("no key: %v", err)
	}
	old := os.Stdout
	os.Stdout = must1(os.OpenFile(os.DevNull, os.O_WRONLY, 0))(t)
	err = run([]string{"export", "decrypt", "--key", filepath.Join(dir, "recovery.key"), "--in", "x"})
	os.Stdout = old
	if err == nil || !strings.Contains(err.Error(), "a terminal or /dev/null here") {
		t.Errorf("to a terminal: %v", err)
	}
}
