package main

import (
	"errors"
	"flag"
	"fmt"
	"slices"
	"time"
)

// cmdWorkbench is the admin CLI of the agents' workbench images (#758), on rootd-admin.sock. plan makes the ask that the
// agent can make itself, packages added to its image, which an approver signs on the laptop. rollback gives the agent's
// next tasks the image before the current one, or with --task-image the task image, at once. import and setup take a
// devcontainer.json as a recipe for it (#132, devcontainer.go).
func cmdWorkbench(args []string) error {
	sub := ""
	if len(args) > 0 {
		sub = args[0]
	}
	fs := flag.NewFlagSet("workbench "+sub, flag.ContinueOnError)
	agent := fs.String("agent", "", "the agent whose image it is")
	var pkgs multi
	taskImage := new(bool)
	switch sub {
	case "import":
		return benchImport(args[1:])
	case "setup":
		return benchSetup(args[1:])
	case "plan":
		fs.Var(&pkgs, "install", "Ubuntu package to add or upgrade (repeatable)")
	case "rollback":
		fs.BoolVar(taskImage, "task-image", false, "back to the task image, not one image back")
	default:
		return errors.New("workbench: expected plan --agent A --install PKG ... | rollback --agent A [--task-image] | import AGENT PATH | setup AGENT [--ack-secrets N]")
	}
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	req := map[string]any{"agent": *agent}
	switch {
	case *agent == "":
		return fmt.Errorf("workbench %s: --agent is required", sub)
	case sub == "plan" && len(pkgs) == 0:
		return errors.New("workbench plan: --install is required")
	case sub == "plan":
		slices.Sort(pkgs) // the op takes them sorted, each once
		req["packages"] = slices.Compact(pkgs)
		return pendingCall(map[string]any{"op": "workbench.plan", "args": req}, "workbench plan")
	case *taskImage:
		req["taskImage"] = true
	}
	// the agent's podman may have to load the image again, which takes minutes
	line, err := adminLineFor(map[string]any{"op": "workbench.rollback", "args": req}, "workbench rollback", 30*time.Minute)
	fmt.Print(printable(string(line)))
	return err
}
