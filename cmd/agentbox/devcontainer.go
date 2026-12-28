package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"agentbox/internal/devcontainer"
	"agentbox/internal/escape"
	"agentbox/internal/ids"
)

// netInterfaces is net.Interfaces. A var for tests, whose host has a network.
var netInterfaces = net.Interfaces

// noNetwork is an error if it sees a network. cmd reads what, which an attacker can have written, only in its unit.
func noNetwork(cmd, what string) error {
	ifs, err := netInterfaces()
	if err != nil {
		return err
	}
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback == 0 {
			return fmt.Errorf("%s: it sees network interface %s, and reads %s only in a unit with no network", cmd, i.Name, what)
		}
	}
	return nil
}

// cmdDevcontainer is an import's entry in its transient unit (#132): it reads a devcontainer.json on stdin and writes the
// report, which rootd checks again, or says why the file has none. It reads nothing where it sees a network.
func cmdDevcontainer(args []string) error {
	if len(args) != 1 || args[0] != "parse" {
		return errors.New("devcontainer: expected parse")
	}
	if err := noNetwork("devcontainer parse", "a repo's file"); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(os.Stdin, devcontainer.MaxBytes+1)) // Parse refuses one over MaxBytes
	if err != nil {
		return err
	}
	r, err := devcontainer.Parse(b)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(r.JSON())
	return err
}

// benchImport is workbench import AGENT PATH: it shows what the file maps to and what it doesn't, and then what is left to
// do: the laptop's step for the packages it asks for, and the setup that runs its commands.
func benchImport(args []string) error {
	if len(args) != 2 || strings.HasPrefix(args[0], "-") {
		return errors.New("workbench import: expected AGENT PATH, a devcontainer.json relative to the agent's workspace")
	}
	agent := args[0]
	line, err := adminLine(map[string]any{"op": "workbench.import", "agent": agent, "path": args[1]}, "workbench import")
	var rep struct {
		Report  devcontainer.Report `json:"report"`
		Pending string              `json:"pending"`
	}
	if err == nil {
		err = json.Unmarshal(line, &rep)
	}
	if err != nil {
		fmt.Print(printable(string(line)))
		return err
	}
	fmt.Print(printable(importText(rep.Report)))
	first := ""
	switch {
	case ids.Is(ids.Pending, rep.Pending):
		fmt.Printf("%s waits for an approver's signature: on the laptop, run agentbox approve %s\n", rep.Pending, rep.Pending)
		first = ", once the packages are installed"
	case len(rep.Report.Packages) > 0:
		fmt.Printf("agent %s's image has these packages: there is nothing to sign\n", agent)
	}
	if len(rep.Report.Lifecycle) > 0 {
		fmt.Printf("agentbox workbench setup %s runs the commands%s, in a task that is tainted from its start\n", agent, first)
	}
	return nil
}

// importText is a file's report for the admin. The file chose the commands and the pointers: a command holds only text that
// prints as it is, but may have many lines, so each is indented, and a pointer may hold anything.
func importText(r devcontainer.Report) string {
	var b strings.Builder
	list := func(title string, items []string) {
		if len(items) == 0 {
			items = []string{"none"}
		}
		fmt.Fprintf(&b, "%s:\n  %s\n", title, strings.Join(items, "\n  "))
	}
	safe := func(pointer string) string { s, _ := escape.String(pointer); return s }
	var image, commands, refused []string
	if r.Image != "" {
		image = []string{r.Image}
	}
	for _, s := range r.Lifecycle {
		text := s.Sh
		if text == "" {
			text = strings.TrimSpace(string(encodeLine(s.Argv)))
		}
		commands = append(commands, safe(s.At)+"\n    "+strings.ReplaceAll(text, "\n", "\n    "))
	}
	for _, at := range r.Refused {
		refused = append(refused, safe(at))
	}
	list("image", image)
	list("packages", r.Packages)
	list("commands", commands)
	list("not taken", refused)
	return b.String()
}

// benchSetup is workbench setup AGENT: rootd starts the task that runs the commands of the agent's last import.
func benchSetup(args []string) error {
	if len(args) == 0 || strings.HasPrefix(args[0], "-") {
		return errors.New("workbench setup: expected AGENT [--ack-secrets N]")
	}
	fs := flag.NewFlagSet("workbench setup", flag.ContinueOnError)
	ack := fs.Int("ack-secrets", 0, "start although the workspace scan found this many credentials (the count it reported)")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	req := map[string]any{"op": "workbench.setup", "agent": args[0]}
	if *ack > 0 {
		req["ackSecrets"] = *ack
	}
	return adminCall(req, "workbench setup")
}
