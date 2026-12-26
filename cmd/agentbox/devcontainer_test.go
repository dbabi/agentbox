package main

import (
	"net"
	"os"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/devcontainer"
)

// #132: devcontainer parse writes the report of the file on its stdin, and nothing else, or the one line that says why the
// file has none. It reads no file where it sees a network, so an import whose unit had one fails.
func TestDevcontainerParse(t *testing.T) {
	defer func(f func() ([]net.Interface, error)) { netInterfaces = f }(netInterfaces)
	ifs := []net.Interface{{Name: "lo", Flags: net.FlagUp | net.FlagLoopback}}
	netInterfaces = func() ([]net.Interface, error) { return ifs, nil }
	parse := func(file string, args ...string) (string, error) {
		t.Helper()
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		go func() { w.WriteString(file); w.Close() }()
		old := os.Stdin
		os.Stdin = r
		defer func() { os.Stdin = old; r.Close() }()
		out, err := stdout(t, func() error { return run(append([]string{"devcontainer"}, args...)) })
		return string(out), err
	}
	const file, report = `{"postCreateCommand": "a && b", "mounts": [], /* */ }`, `{"v":1,"image":"","packages":[],"lifecycle":[{"at":"/postCreateCommand","sh":"a && b"}],"refused":["/mounts"]}`
	if out, err := parse(file, "parse"); err != nil || out != report {
		t.Errorf("parse: %q %v", out, err)
	}
	if out, err := parse("{\n\"a\":1,\"a\":2}", "parse"); err == nil || err.Error() != "refused: a repeated key, at line 2" || out != "" {
		t.Errorf("a repeated key: %q %v", out, err)
	}
	if out, err := parse("{}"+strings.Repeat(" ", devcontainer.MaxBytes-1), "parse"); err == nil || err.Error() != "refused: it is over 65536 bytes" || out != "" {
		t.Errorf("a file that is too big: %q %v", out, err)
	}
	for _, bad := range [][]string{{}, {"import"}, {"parse", "x"}} {
		if out, err := parse(file, bad...); err == nil || out != "" {
			t.Errorf("devcontainer %q: %q %v", bad, out, err)
		}
	}
	ifs = append(ifs, net.Interface{Name: "eth0", Flags: net.FlagUp})
	if out, err := parse(file, "parse"); err == nil || !strings.Contains(err.Error(), "eth0") || out != "" {
		t.Errorf("with a network: %q %v", out, err)
	}
}

// #132: workbench import sends workbench.import{agent, path} and shows the report: each list by name, a command's lines below
// its pointer and never at the left edge, and a pointer with nothing that a terminal acts on. It ends with the laptop's step
// that signs the packages and the setup that runs the commands, each if there is one. workbench setup sends
// workbench.setup{agent, ackSecrets?} and prints the reply, as task new does.
func TestWorkbenchImportCLI(t *testing.T) {
	const id = "pnd_01M90Q8680Y1Y2C05BDH67YDBZ"
	reply := func(pending, report string) string { return `{"ok":true,"report":` + report + pending + `}` }
	const signed = `,"pending":"` + id + `","h":"aa"`
	const rich = `{"v":1,"image":"ubuntu:26.04","packages":["hello","jq"],"lifecycle":[{"at":"/onCreateCommand/a\u001b[8m","sh":"make\n` + id + ` waits"},` +
		`{"at":"/postCreateCommand","argv":["echo","a\nb","<c>"]}],"refused":["/mounts","/x\nnot taken:\n  none"]}`
	const lists = "image:\n  ubuntu:26.04\npackages:\n  hello\n  jq\ncommands:\n  /onCreateCommand/a\\u{001B}[8m\n    make\n    " + id + " waits\n  /postCreateCommand\n    [\"echo\",\"a\\nb\",\"<c>\"]\n" +
		"not taken:\n  /mounts\n  /x\\u{000A}not taken:\\u{000A}  none\n"
	const none = `{"v":1,"image":"","packages":[],"lifecycle":[],"refused":[]}`
	const noLists = "image:\n  none\npackages:\n  none\ncommands:\n  none\nnot taken:\n  none\n"
	setup := "agentbox workbench setup claude runs the commands"
	for _, c := range []struct{ rep, want string }{
		{reply(signed, rich), lists + id + " waits for an approver's signature: on the laptop, run agentbox approve " + id + "\n" + setup + ", once the packages are installed, in a task that is tainted from its start\n"},
		{reply("", rich), lists + "agent claude's image has these packages: there is nothing to sign\n" + setup + ", in a task that is tainted from its start\n"},
		{reply("", none), noLists},
	} {
		got := fakeAdmin(t, c.rep)
		out, err := stdout(t, func() error { return run([]string{"workbench", "import", "claude", "app/.devcontainer.json"}) })
		if want := []string{`{"agent":"claude","op":"workbench.import","path":"app/.devcontainer.json"}`}; err != nil || string(out) != c.want || !slices.Equal(got(), want) {
			t.Errorf("workbench import: %v, rootd got %q\n got %s\nwant %s", err, got(), out, c.want)
		}
	}
	const refusal = `{"error":"workbench.import: the packages of a wait","ok":false,"reason":"import_pending"}`
	got := fakeAdmin(t, refusal)
	if out, err := stdout(t, func() error { return run([]string{"workbench", "import", "claude", ".devcontainer.json"}) }); err == nil || string(out) != refusal+"\n" {
		t.Errorf("a refused import: %v\n%s", err, out)
	}
	for _, bad := range [][]string{{"import"}, {"import", "claude"}, {"import", "claude", "a", "b"}, {"import", "--agent", "claude"}, {"setup"}, {"setup", "--agent"}, {"setup", "claude", "x"}, {"setup", "claude", "--cli", "sh"}} {
		if _, err := stdout(t, func() error { return run(append([]string{"workbench"}, bad...)) }); err == nil {
			t.Errorf("workbench %q: no error", bad)
		}
	}
	if len(got()) != 1 {
		t.Errorf("a refused command reached rootd: %q", got())
	}

	got = fakeAdmin(t, `{"ok":true,"task":"T1"}`)
	for _, args := range [][]string{{"setup", "claude"}, {"setup", "claude", "--ack-secrets", "2"}} {
		if out, err := stdout(t, func() error { return run(append([]string{"workbench"}, args...)) }); err != nil || string(out) != `{"ok":true,"task":"T1"}`+"\n" {
			t.Errorf("workbench %q: %q %v", args, out, err)
		}
	}
	if want := []string{`{"agent":"claude","op":"workbench.setup"}`, `{"ackSecrets":2,"agent":"claude","op":"workbench.setup"}`}; !slices.Equal(got(), want) {
		t.Errorf("rootd got %q, want %q", got(), want)
	}
}
