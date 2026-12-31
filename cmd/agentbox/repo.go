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
)

// cmdRepo is agentbox repo import (§6.3, #974): a branch of a person's own clone, which comes as a git bundle on standard input, becomes
// main of an agent's repo once an approver signs it. rootd does the work (internal/rootd/repoimport.go has the protocol).
func cmdRepo(args []string) error {
	if len(args) == 0 {
		return errors.New("repo: missing subcommand")
	}
	if args[0] != "import" {
		return fmt.Errorf("repo: unknown subcommand %q", args[0])
	}
	fs := flag.NewFlagSet("repo import", flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent whose repo it is")
	repo := fs.String("repo", "", "the repo's name on the box, which makes it if there is none")
	if err := parse(fs, args[1:]); err != nil {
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
	go func() {
		io.Copy(c, os.Stdin) // if it fails, rootd's answer says why
		c.(*net.UnixConn).CloseWrite()
	}()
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
