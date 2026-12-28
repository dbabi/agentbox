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

	"agentbox/internal/export"
)

// cmdImport is agentbox import (§3.2, #117): on a box that never had an agent, it restores an export, which comes decrypted on standard
// input. rootd does the work (internal/rootd/import.go has the protocol).
func cmdImport(args []string) error {
	if err := parse(flag.NewFlagSet("import", flag.ContinueOnError), args); err != nil {
		return err
	}
	const how = "On the laptop, run\n  agentbox export decrypt --key recovery.key --in box.export | ssh BOX agentbox import"
	if isTerminal(os.Stdin) {
		return errors.New("import: the export comes on standard input, and that is a terminal or /dev/null here. " + how)
	}
	fmt.Println("reading the export from standard input")
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	if head, _ := in.Peek(64); export.Sealed(head) {
		return errors.New("import: the file is still encrypted, and the key to it never goes to the box. " + how)
	}
	c, err := net.Dial("unix", AdminSocket)
	if err != nil {
		return err
	}
	defer c.Close()
	if _, err := c.Write(encodeLine(map[string]any{"op": "box.import"})); err != nil {
		return err
	}
	go func() {
		io.Copy(c, in)                 // if it fails, rootd's answer says why
		c.(*net.UnixConn).CloseWrite() // the end, whether of the whole file or not
	}()
	whole := false
	for out := bufio.NewReader(c); ; {
		line, err := out.ReadBytes('\n')
		if err != nil {
			return fmt.Errorf("import: rootd has ended the call: %w. Look at agentbox agent list. If it shows the agents, the import is done. If not, wait a minute and run it again", err)
		}
		var m struct {
			OK                                    bool
			Reason, Error, Part, Repo, Left       string
			Bytes, Branches                       int64
			Agents, Repos, Tasks, Messages, Facts int64
		}
		if err := json.Unmarshal(line, &m); err != nil || !m.OK {
			return fmt.Errorf("import: %s", cmp.Or(m.Error, m.Reason, "rootd answers with a line that this agentbox doesn't know"))
		}
		if m.Part == "" && !whole {
			fmt.Println("all of it is here, as the approver signed it")
			whole = true
		}
		switch {
		case m.Part != "":
			fmt.Printf("received %s: %s\n", m.Part, megabytes(m.Bytes))
		case m.Repo != "":
			fmt.Printf("restored %s, branches: %d\n", m.Repo, m.Branches)
		default:
			fmt.Printf("restored: agents %d, repos %d, tasks %d, messages %d, facts %d\n", m.Agents, m.Repos, m.Tasks, m.Messages, m.Facts)
			if m.Left != "" {
				fmt.Printf("rootd still has some steps to do, and tries again until they work: %s\n", m.Left)
			}
			fmt.Print("All of it is tainted until a person reviews it: agentbox taint review AGENT, and agentbox memory review.\n" +
				"An export has no keys, logins, settings or apps. Set them again before the agents work.\n")
			return nil
		}
	}
}
