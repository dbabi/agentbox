package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"agentbox/internal/ids"
	"agentbox/internal/mcp"
	"agentbox/internal/ops"
	"agentbox/internal/task"
	"agentbox/internal/taskrun"
)

// inTask logs and witnesses each denial an in-task client shows (§5.6): agentbox mcp, gate call and ask wait, at fixed
// paths, whatever env or config ran them. Tests point it elsewhere.
var inTask = &taskrun.Recorder{Log: taskrun.TaskLog, Witness: taskrun.WitnessPath}

// gateSock is the task's gate socket inside the container; tests point it elsewhere.
var gateSock = task.GateSock

// exitCode ends agentbox with that status and no message: the command already printed what it had.
type exitCode int

func (e exitCode) Error() string { return fmt.Sprintf("exit status %d", int(e)) }

// cmdMCP is `agentbox mcp` (§4.2, §13), the task's one MCP server, which the generated CLI configs name: MCP on stdio,
// with the task's gate socket, witness and log at fixed paths and no flag to move them.
func cmdMCP(args []string) error {
	if err := parse(flag.NewFlagSet("mcp", flag.ContinueOnError), args); err != nil {
		return err
	}
	s := &mcp.Server{Gate: mcp.NewGate(gateSock), Rec: inTask, Version: version}
	return s.Serve(os.Stdin, os.Stdout)
}

// The ask wait exit statuses (§4.2 In-task CLI): the ask executed; it ended any other way; --max passed first.
const (
	waitExecuted = 0
	waitEnded    = 77
	waitOpen     = 75
	waitDenied   = 1
	maxHops      = 8 // re-pends and re-offers ask wait follows from one id (#101)
)

// cmdAsk is `agentbox ask wait <pnd id> [--max 600s]` in a task (§4.2 In-task CLI), for a CLI that can't hold a 25 s
// tool call: ask.status{id, waitMs} again and again, each reply through the in-task check, following a row's next to
// the re-pend or re-offer that took its place, at most 8 hops. It prints the last reply it checked as an MCP tool
// shows it, and exits 0 when the ask executed, 77 when it ended any other way, 75 when --max passes first, 1 on a
// denial no retry changes, and 2 on a usage error.
func cmdAsk(args []string) error {
	if len(args) == 0 || args[0] != "wait" {
		return fmt.Errorf("ask: expected wait <pnd id> [--max D] (%w)", errUsage)
	}
	fs := flag.NewFlagSet("ask wait", flag.ContinueOnError)
	max := fs.Duration("max", 600*time.Second, "how long to wait in all")
	if fs.Parse(args[1:]) != nil {
		return errUsage
	}
	id := fs.Arg(0)
	if fs.NArg() > 0 && fs.Parse(fs.Args()[1:]) != nil { // --max after the id
		return errUsage
	}
	if !ids.Is(ids.Pending, id) || fs.NArg() > 0 || *max <= 0 {
		return fmt.Errorf("ask wait: want one pending id (pnd_...) and a --max above 0 (%w)", errUsage)
	}
	if c := askWait(context.Background(), mcp.NewGate(gateSock), id, *max, os.Stdout); c != waitExecuted {
		return exitCode(c)
	}
	return nil
}

// askWait waits on ask id for up to max and returns ask wait's exit status.
func askWait(ctx context.Context, g *mcp.Gate, id string, max time.Duration, out io.Writer) int {
	end := time.Now().Add(max)
	var last *mcp.Reply
	done := func(code int) int {
		if last != nil {
			if last.Denial != nil {
				inTask.RecordLine(*last.Denial, last.Witness)
			}
			t, _ := last.Text()
			fmt.Fprintln(out, t)
		}
		return code
	}
	for hops := 0; ; {
		left := time.Until(end)
		if left <= 0 {
			return done(waitOpen)
		}
		params, _ := json.Marshal(map[string]any{"id": id, "waitMs": min(25_000, left.Milliseconds())})
		r := g.Call(ctx, "ask.status", params)
		last = &r
		if d := r.Denial; d != nil {
			if d.Next != ops.Retry {
				return done(waitDenied)
			}
			pause := time.Second
			if d.AfterMs != nil {
				pause = time.Duration(*d.AfterMs) * time.Millisecond
			}
			time.Sleep(min(pause, time.Until(end)))
			continue
		}
		var v ops.StatusReply
		json.Unmarshal(r.Result, &v) // the check passed it, with id's row
		switch v.Ask.State {
		case "executed":
			return done(waitExecuted)
		case "pending", "approved", "executing":
			continue
		}
		if v.Ask.Next == "" || hops == maxHops {
			return done(waitEnded)
		}
		id, hops = v.Ask.Next, hops+1
	}
}
