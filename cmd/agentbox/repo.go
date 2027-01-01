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
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/git"
)

// cmdRepo is agentbox repo: a branch goes from a person's own clone to an agent's repo, and back, with no GitHub in between (§6.3).
func cmdRepo(args []string) error {
	if len(args) == 0 {
		return errors.New("repo: missing subcommand")
	}
	switch args[0] {
	case "import":
		return repoImport(args[1:])
	case "export":
		return repoExport(args[1:])
	}
	return fmt.Errorf("repo: unknown subcommand %q", args[0])
}

// exportWait is how long the box gives an export no answer before the command says what it can wait for.
var exportWait = 3 * time.Second

// repoExport is agentbox repo export (#1127): a branch of an agent's repo goes to standard output as a git bundle, which git fetch takes
// into the person's clone. What the person has to know goes to standard error. internal/rootd/repoexport.go has the protocol.
func repoExport(args []string) (err error) {
	fs := flag.NewFlagSet("repo export", flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent whose repo it is")
	repo := fs.String("repo", "", "the repo's name on the box")
	branch := fs.String("branch", "main", "the branch")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *agent == "" || *repo == "" {
		return errors.New("repo export: --agent and --repo are required")
	}
	if isTerminal(os.Stdout) {
		return fmt.Errorf("repo export: the branch goes to standard output, and that is a terminal or /dev/null here. On the laptop, run\n"+
			"  ssh BOX agentbox repo export --agent %s --repo %[2]s --branch %s > %[2]s.bundle", *agent, *repo, *branch)
	}
	c, ended, err := adminFor("repo export", os.Stdout)
	if err != nil {
		return err
	}
	defer func() { err = ended(err) }()
	if _, err := c.Write(encodeLine(map[string]any{"op": "repo.export", "agent": *agent, "repo": *repo, "branch": *branch})); err != nil {
		return err
	}
	in := bufio.NewReader(c)
	var m struct {
		OK, Tainted, Reaches bool
		OID, Reason, Error   string
	}
	next := func() error {
		line, err := in.ReadBytes('\n')
		if err != nil {
			return fmt.Errorf("repo export: rootd has ended the call: %w", err)
		}
		if m.OK = false; json.Unmarshal(line, &m) != nil || !m.OK {
			return fmt.Errorf("repo export: %s", cmp.Or(m.Error, m.Reason, "rootd answers with a line that this agentbox doesn't know"))
		}
		return nil
	}
	say := func(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...) }
	wait := time.AfterFunc(exportWait, func() {
		say("waiting for the box: it makes one such file at a time, and a very long history takes it some seconds")
	})
	err = next()
	if wait.Stop(); err != nil {
		return err
	}
	say("%s of %s/%s is at %s", *branch, *agent, *repo, m.OID)
	const unread = "a tainted task wrote a part of it, and nobody has reviewed that. "
	switch {
	case m.Tainted:
		say(unread+"Review it on the box before you run anything of it:\n  agentbox taint review %s", git.RefSubject(*agent, *repo, "refs/heads/"+*branch))
	case m.Reaches:
		say(unread + "The box can't review that part before it is in main. So read it in your clone before you run anything of it")
	}
	sent, err := broker.CopyFrames(os.Stdout, in)
	if err != nil {
		return fmt.Errorf("repo export: the file is cut short, so delete it: %w", err)
	}
	if err := next(); err != nil {
		return fmt.Errorf("%w. The file is cut short, so delete it", err)
	}
	// not that the file is whole: ssh on the laptop doesn't say when the disk there is full
	say("the box has sent the whole file, %d bytes. In your clone on the laptop, run this with its name in place of FILE:\n  git fetch FILE %s:from-box", sent, *branch)
	return nil
}

// repoImport is agentbox repo import (#974): a branch of a person's own clone, which comes as a git bundle on standard input, becomes main
// of an agent's repo once an approver signs it. rootd does the work (internal/rootd/repoimport.go has the protocol).
func repoImport(args []string) error {
	fs := flag.NewFlagSet("repo import", flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent whose repo it is")
	repo := fs.String("repo", "", "the repo's name on the box, which makes it if there is none")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *agent == "" || *repo == "" {
		return errors.New("repo import: --agent and --repo are required")
	}
	if isTerminal(os.Stdin) {
		return fmt.Errorf("repo import: the branch comes on standard input, and that is a terminal or /dev/null here. On the laptop, in your clone, run\n"+
			"  git bundle create - refs/heads/main | ssh BOX agentbox repo import --agent %s --repo %s", *agent, *repo)
	}
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write(encodeLine(map[string]any{"op": "repo.import", "agent": *agent, "repo": *repo})); err != nil {
		return err
	}
	fmt.Println("reading the branch from standard input. Then the box checks each object of it, which can take minutes for a large repo")
	go func(bundle io.Reader) {
		io.Copy(c, bundle) // if it fails, rootd's answer says why
		c.(*net.UnixConn).CloseWrite()
	}(os.Stdin)
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return fmt.Errorf("repo import: rootd has ended the call: %w. Look at agentbox pending list. If it doesn't show the import, run it again", err)
	}
	var m struct {
		OK                                        bool
		Reason, Error, Pending, OID, Main, Branch string
		Commits, Files                            int64
	}
	if err := json.Unmarshal(line, &m); err != nil || !m.OK {
		return fmt.Errorf("repo import: %s", cmp.Or(m.Error, m.Reason, "rootd answers with a line that this agentbox doesn't know"))
	}
	name := *agent + "/" + *repo
	if m.Pending == "" {
		on := ""
		if m.Main != m.OID {
			on = ", and is further on, at " + m.Main
		}
		fmt.Printf("main of %s has %s already, %s of your clone%s. There is nothing to do\n", name, m.OID, printable(m.Branch), on)
		return nil
	}
	fmt.Printf("%s of your clone is at %s\nnew commits for main of %s: %d. Files in it afterwards: %d. Nothing has changed yet\n",
		printable(m.Branch), m.OID, name, m.Commits, m.Files)
	fmt.Printf("%s waits for an approver's signature: on the laptop, run agentbox approve %s\n", m.Pending, m.Pending)
	return nil
}
