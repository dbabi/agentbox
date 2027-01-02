package main

import (
	"bufio"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"regexp"
	"strings"

	"agentbox/internal/broker"
)

// cmdWorkspace is agentbox workspace: files go from a person's laptop into an agent's workspace, and back (§5.3, #1138). rootd does the work,
// and internal/rootd/workfiles.go has the protocol.
func cmdWorkspace(args []string) error {
	if len(args) == 0 {
		return errors.New("workspace: missing subcommand")
	}
	switch args[0] {
	case "put":
		return workspacePut(args[1:])
	case "get":
		return workspaceGet(args[1:])
	case "show":
		return workspaceShow(args[1:])
	}
	return fmt.Errorf("workspace: unknown subcommand %q", args[0])
}

// workspaceReply is what rootd answers to any of the three.
type workspaceReply struct {
	OK                     bool
	Reason, Error          string
	Files, Bytes           int64
	Paths                  []string // of a put
	More                   int64    // paths or entries that aren't named
	WasClean, Tainted, Cut bool
	Left                   json.RawMessage // how many files a put left out, and the paths that a get did
	Entries                []struct {
		Name, Kind string
		Bytes      int64
	}
	Text string
}

// workspaceSaid is rootd's answer in line, or its refusal.
func workspaceSaid(what string, line []byte, err error) (m workspaceReply, _ error) {
	if err != nil && len(line) == 0 {
		return m, fmt.Errorf("%s: rootd has ended the call: %w", what, err)
	}
	if json.Unmarshal(line, &m) != nil || !m.OK {
		return m, fmt.Errorf("%s: %s", what, cmp.Or(m.Error, m.Reason, "rootd answers with a line that this agentbox doesn't know"))
	}
	return m, nil
}

func workspacePut(args []string) error {
	const what = "workspace put"
	fs := flag.NewFlagSet(what, flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent that gets the files")
	replace := fs.Bool("replace", false, "let a file take the place of the one that has its name")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *agent == "" {
		return errors.New(what + ": --agent is required")
	}
	if isTerminal(os.Stdin) {
		return fmt.Errorf("%s: the files come on standard input as a tar archive, and that is a terminal or /dev/null here. On the laptop, in the folder that has them, run\n"+
			"  tar cf - FILE... | ssh BOX agentbox workspace put --agent %s", what, *agent)
	}
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return err
	}
	defer c.Close()
	req := map[string]any{"op": "workspace.put", "agent": *agent}
	if *replace {
		req["replace"] = true
	}
	if _, err := c.Write(encodeLine(req)); err != nil {
		return err
	}
	go func(files io.Reader) {
		io.Copy(c, files) // if it fails, rootd's answer says why
		c.(*net.UnixConn).CloseWrite()
	}(os.Stdin)
	line, err := bufio.NewReader(c).ReadBytes('\n')
	m, err := workspaceSaid(what, line, err)
	if err != nil {
		return err
	}
	fmt.Printf("%s in the workspace of %s now, %d bytes:\n", countOf(m.Files, "file is", "files are"), *agent, m.Bytes)
	for _, p := range m.Paths {
		fmt.Println("  " + printable(p))
	}
	if m.More > 0 {
		fmt.Printf("  and %d more\n", m.More)
	}
	var left int64
	if json.Unmarshal(m.Left, &left); left > 0 {
		fmt.Printf("Left out: %s\n", countOf(left, "file that macOS adds, with a name that begins with ._", "files that macOS adds, with names that begin with ._"))
	}
	if m.WasClean {
		fmt.Printf("That came from outside, so the workspace is tainted from now on: almost everything that %s asks for needs your signature. To clear it, run this on the box:\n  agentbox taint review %[1]s\n", *agent)
	}
	return nil
}

// countOf is n with the word for it.
func countOf(n int64, one, many string) string {
	if n == 1 {
		many = one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// paths parses args, which have paths before, between or after the flags.
func paths(fs *flag.FlagSet, args []string) (at []string, err error) {
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			return nil, err
		} else if err != nil {
			return nil, errUsage
		}
		if fs.NArg() == 0 {
			return at, nil
		}
		at, args = append(at, fs.Arg(0)), fs.Args()[1:]
	}
}

// withPath is paths for at most one.
func withPath(fs *flag.FlagSet, args []string) (string, error) {
	at, err := paths(fs, args)
	if err != nil {
		return "", err
	}
	if len(at) > 1 {
		return "", fmt.Errorf("%s: expected one PATH, not %d. If a name has a blank, ssh needs quotes of both kinds: ssh BOX \"agentbox %[1]s --agent A 'my file.pdf'\"", fs.Name(), len(at))
	}
	return strings.Join(at, ""), nil
}

// plainPath is a path that no shell reads as anything else.
var plainPath = regexp.MustCompile(`^[A-Za-z0-9._/@%+=:,-]+$`)

func workspaceGet(args []string) (err error) {
	const what = "workspace get"
	fs := flag.NewFlagSet(what, flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent whose workspace it is")
	at, err := withPath(fs, args)
	if err != nil {
		return err
	}
	if *agent == "" || at == "" {
		return errors.New(what + ": --agent and a PATH are required. The path . stands for the whole workspace")
	}
	if isTerminal(os.Stdout) {
		if !plainPath.MatchString(at) {
			at = "PATH"
		}
		return fmt.Errorf("%s: a tar archive goes to standard output, and that is a terminal or /dev/null here. On the laptop, in the folder that should get it, run\n"+
			"  ssh BOX agentbox workspace get --agent %s %s | tar xf -\nTo read a text file here: agentbox workspace show --agent %[2]s %[3]s", what, *agent, at)
	}
	c, ended, err := adminFor(what, os.Stdout)
	if err != nil {
		return err
	}
	defer func() { err = ended(err) }()
	if _, err := c.Write(encodeLine(map[string]any{"op": "workspace.get", "agent": *agent, "path": at})); err != nil {
		return err
	}
	in := bufio.NewReader(c)
	next := func() (workspaceReply, error) {
		line, err := in.ReadBytes('\n')
		return workspaceSaid(what, line, err)
	}
	say := func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
	m, err := next()
	if err != nil {
		return err
	}
	say("%s of %s has %s, %d bytes", printable(at), *agent, countOf(m.Files, "file", "files"), m.Bytes)
	if m.Tainted {
		say("the workspace is tainted, so what somebody outside wrote may be in there. Read a file before you run it")
	}
	const cut = "So what tar has written isn't all, and its last file may be cut short"
	if _, err = broker.CopyFrames(os.Stdout, in); err != nil {
		return fmt.Errorf("%s: the archive ends in its middle: %w. %s", what, err, cut)
	}
	if m, err = next(); err != nil {
		return fmt.Errorf("%w. %s", err, cut)
	}
	var left []string
	json.Unmarshal(m.Left, &left)
	if len(left) > 0 {
		say("not sent, as these are links or other things that aren't files, or have names that a terminal can't show:\n  %s", printable(strings.Join(left, "\n  ")))
	}
	if m.More > 0 {
		say("  and %d more", m.More)
	}
	say("the box has sent %s, %d bytes", countOf(m.Files, "file", "files"), m.Bytes) // not that they are on the laptop: ssh there doesn't say so
	return nil
}

func workspaceShow(args []string) error {
	const what = "workspace show"
	fs := flag.NewFlagSet(what, flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent whose workspace it is")
	at, err := withPath(fs, args)
	if err != nil {
		return err
	}
	if *agent == "" {
		return errors.New(what + ": --agent is required")
	}
	line, err := adminLine(map[string]any{"op": "workspace.show", "agent": *agent, "path": at}, what)
	m, err := workspaceSaid(what, line, err)
	if err != nil {
		return err
	}
	say := func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
	if m.Entries == nil {
		fmt.Print(wholeLines(printable(strings.ReplaceAll(m.Text, "\r\n", "\n"))))
		switch {
		case m.Bytes == 0:
			say("the file is empty")
		case m.Cut:
			say("that is only its beginning: the file has %d bytes. agentbox workspace get brings all of it to your laptop", m.Bytes)
		}
		return nil
	}
	for _, e := range m.Entries {
		size := ""
		if e.Kind == "file" {
			size = fmt.Sprint(e.Bytes)
		}
		fmt.Printf("%-6s %12s  %s\n", printable(e.Kind), size, printable(e.Name))
	}
	if m.More > 0 {
		fmt.Printf("and %d more\n", m.More)
	}
	if len(m.Entries) == 0 {
		say("the folder is empty")
	}
	return nil
}
