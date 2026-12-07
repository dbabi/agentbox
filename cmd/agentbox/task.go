package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"time"

	"agentbox/internal/gate"
	"agentbox/internal/ids"
	"agentbox/internal/rootd"
	"agentbox/internal/secrets"
	"agentbox/internal/task"
)

// cmdTask is the human side of tasks (§4.2), on rootd-admin.sock: new reads the prompt on stdin.
func cmdTask(args []string) error {
	if len(args) == 0 {
		return errors.New("task: expected new, stop, list or undo")
	}
	fs := flag.NewFlagSet("task "+args[0], flag.ContinueOnError)
	req := map[string]any{"op": "task." + args[0]}
	switch args[0] {
	case "new":
		agent := fs.String("agent", "", "the agent that runs it")
		cli := fs.String("cli", "claude", "claude or codex")
		asks := fs.Int("asks", 0, "the task's ask budget, 0 to 10 (default: budgets.toml's ask.per_task, 3)")
		deadline := fs.Duration("deadline", rootd.DefaultDeadline, "how long it may run, at most 2h")
		ack := fs.Int("ack-secrets", 0, "start although the workspace scan found this many credentials (the count it reported)")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if *ack > 0 {
			req["ackSecrets"] = *ack
		}
		p, err := io.ReadAll(io.LimitReader(os.Stdin, gate.MaxPrompt+1))
		if err != nil {
			return err
		}
		if gate.PromptLen(string(p)) > gate.MaxPrompt {
			return fmt.Errorf("task new: the prompt on stdin is over %d bytes as JSON, where a newline or quote counts 2 bytes and another control byte 6", gate.MaxPrompt)
		}
		req["agent"], req["cli"], req["deadline"], req["prompt"] = *agent, *cli, deadline.String(), string(p)
		fs.Visit(func(f *flag.Flag) { // rootd takes budgets.toml's default when --asks is not given (#349)
			if f.Name == "asks" {
				req["asks"] = *asks
			}
		})
	case "stop":
		id := fs.String("task", "", "task id")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req["task"] = *id
	case "list":
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
	case "undo":
		id := fs.String("task", "", "the task whose start snapshot the workspace goes back to, once an approver signs it")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		req["task"] = *id
		return taskUndo(req)
	default:
		return fmt.Errorf("task: unknown subcommand %q", args[0])
	}
	return adminCall(req, "task "+args[0])
}

// taskUndo is task undo (#360): rootd's reply line, then for the workspace.restore P it made the laptop step, an
// approver's agentbox approve of its id. Nothing changes until it runs.
func taskUndo(req map[string]any) error {
	line, err := adminLine(req, "task undo")
	fmt.Print(printable(string(line)))
	var rep struct {
		Pending string `json:"pending"`
	}
	if err == nil && json.Unmarshal(line, &rep) == nil && ids.Is(ids.Pending, rep.Pending) {
		fmt.Printf("%s waits for an approver's signature: on the laptop, run agentbox approve %s\n", rep.Pending, rep.Pending)
	}
	return err
}

// cmdTaskrun is the task container's PID 1.
func cmdTaskrun(args []string) error {
	if err := parse(flag.NewFlagSet("taskrun", flag.ContinueOnError), args); err != nil {
		return err
	}
	os.Exit(task.Taskrun())
	return nil
}

// cmdBrokerStub stands in for a broker (proxy, keys or git, weeks 7-8) on a test box: it binds each task's
// /run/agentbox-<svc>/t/<task>/<svc>.sock on rootd's register, rebinds rootd's live tasks at start, and answers every
// line with its pid, so a task sees a restart as a new pid on the same socket path.
func cmdBrokerStub(args []string) error {
	fs := flag.NewFlagSet("broker-stub", flag.ContinueOnError)
	svc := fs.String("svc", "", "proxy, keys or git")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *svc != "proxy" && *svc != "keys" && *svc != "git" {
		return errors.New("broker-stub: --svc must be proxy, keys or git")
	}
	if err := serviceFilter(); err != nil { // as the broker it stands in for
		return err
	}
	ls, err := listenFDs()
	if err != nil {
		return err
	}
	ctl, ok := ls["svc-"+*svc]
	if !ok {
		return errors.New("broker-stub: want the svc-" + *svc + " socket from systemd")
	}
	pid := strconv.Itoa(os.Getpid())
	s := &gate.Server{Dir: "/run/agentbox-" + *svc, Name: *svc, AgentIDs: func(a string) (uint32, uint32, error) { return uidOf("ag-" + a) },
		Handle: func(t string, _ []byte) []byte {
			return []byte(`{"ok":true,"svc":"` + *svc + `","task":"` + t + `","pid":` + pid + `}`)
		}}
	if err := rebindLive("/run/agentbox-rootd/resolve-"+*svc+".sock", 10*time.Second, s.Rebind); err != nil {
		return err
	}
	sdNotify("READY=1")
	return s.ServeControl(ctl)
}

// cmdSecretscan is the credential scan's entry in its transient unit (#104): rootd binds the workspace at --dir and reads
// the JSON report on stdout. It names the network interfaces it can see, so rootd can refuse a scan that had a network.
// With --stdin it first reads the box's key, which each hit's MAC is made under (#224), and the SHA-256 of each canary
// the workspace's tasks were given (#289): a match that is one of them is counted, not a hit.
func cmdSecretscan(args []string) error {
	fs := flag.NewFlagSet("secretscan", flag.ContinueOnError)
	dir := fs.String("dir", "", "the tree to scan")
	fromStdin := fs.Bool("stdin", false, "first read from stdin the key for each hit's MAC, then canary SHA-256s, one hex line each: a match that is a canary is no hit")
	if err := parse(fs, args); err != nil {
		return err
	}
	var in secrets.Input
	if *fromStdin {
		var err error
		if in, err = secrets.ReadInput(os.Stdin); err != nil {
			return err
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return err
	}
	r, err := secrets.Scan(*dir, in)
	if err != nil {
		return err
	}
	r.Netdevs = []string{}
	for _, i := range ifs {
		r.Netdevs = append(r.Netdevs, i.Name)
	}
	return json.NewEncoder(os.Stdout).Encode(r)
}
