package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"agentbox/internal/bus"
	"agentbox/internal/ids"
	"agentbox/internal/mcp"
	"agentbox/internal/ops"
	"agentbox/internal/task"
	"agentbox/internal/taskrun"
)

// inTask logs and witnesses each denial an in-task client shows (§5.6): agentbox mcp, gate call, ask wait and bus wait, at
// fixed paths, whatever env or config ran them. Tests point it elsewhere.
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

// The exit statuses of ask wait and bus wait (§4.2 In-task CLI): the ask executed, or the task completed; it ended any other
// way, or the task asks for input; --max passed first; a denial that no retry changes.
const (
	waitDone   = 0
	waitEnded  = 77
	waitOpen   = 75
	waitDenied = 1
	maxHops    = 8 // re-pends and re-offers ask wait follows from one id (#101)
)

// cmdAsk is `agentbox ask wait <pnd id> [--max 600s]` in a task (§4.2 In-task CLI), for a CLI that can't hold a 25 s
// tool call: ask.status{id, waitMs} again and again, each reply through the in-task check, following a row's next to
// the re-pend or re-offer that took its place, at most 8 hops. It prints the last reply it checked as an MCP tool
// shows it, and exits 0 when the ask executed, 77 when it ended any other way, 75 when --max passes first, 1 on a
// denial no retry changes, and 2 on a usage error.
func cmdAsk(args []string) error {
	id, max, err := waitArgs("ask", ids.Pending, args, nil)
	if err != nil {
		return err
	}
	return exited(askWait(context.Background(), mcp.NewGate(gateSock), id, max, os.Stdout))
}

// cmdBus is `agentbox bus wait <task id> [--max 600s] [--raise]` in a task (§7), for a wait longer than one call of
// bus.task.get can be, without a turn of the model for each 25 s: the read again and again, until the task ended or asks for
// input. It prints the last reply as the tool shows it, and exits 0 when the task completed, 77 when it ended any other way
// or asks, 75 when --max passes first, 1 on a denial no retry changes, and 2 on a usage error.
func cmdBus(args []string) error {
	var raise bool
	id, max, err := waitArgs("bus", ids.Task, args, func(fs *flag.FlagSet) {
		fs.BoolVar(&raise, "raise", false, "also show the text of a tainted task, which taints the task that runs this")
	})
	if err != nil {
		return err
	}
	return exited(busWait(context.Background(), mcp.NewGate(gateSock), id, raise, max, os.Stdout))
}

func exited(status int) error {
	if status == 0 {
		return nil
	}
	return exitCode(status)
}

// waitArgs reads `<cmd> wait <id> [--max D]`: an id of kind, and the flags before it or after it.
func waitArgs(cmd, kind string, args []string, more func(*flag.FlagSet)) (id string, max time.Duration, err error) {
	if len(args) == 0 || args[0] != "wait" {
		return "", 0, fmt.Errorf("%s: expected wait <%s id> [--max D] (%w)", cmd, kind, errUsage)
	}
	fs := flag.NewFlagSet(cmd+" wait", flag.ContinueOnError)
	fs.DurationVar(&max, "max", 600*time.Second, "how long to wait in all")
	if more != nil {
		more(fs)
	}
	if fs.Parse(args[1:]) != nil {
		return "", 0, errUsage
	}
	id = fs.Arg(0)
	if fs.NArg() > 0 && fs.Parse(fs.Args()[1:]) != nil {
		return "", 0, errUsage
	}
	if !ids.Is(kind, id) || fs.NArg() > 0 || max <= 0 {
		return "", 0, fmt.Errorf("%s wait: want one id (%s_...) and a --max above 0 (%w)", cmd, kind, errUsage)
	}
	return id, max, nil
}

// askWait waits on ask id for up to max and returns ask wait's exit status.
func askWait(ctx context.Context, g *mcp.Gate, id string, max time.Duration, out io.Writer) int {
	args, hops := map[string]any{"id": id}, 0
	return waitOn(ctx, g, "ask.status", args, max, out, func(b json.RawMessage, _ bool) (int, bool) {
		var v ops.StatusReply
		json.Unmarshal(b, &v) // the check passed it, with the id's row
		switch v.Ask.State {
		case "executed":
			return waitDone, true
		case "pending", "approved", "executing":
			return 0, false
		}
		if v.Ask.Next == "" || hops == maxHops {
			return waitEnded, true
		}
		args["id"], hops = v.Ask.Next, hops+1
		return 0, false
	})
}

// busWait waits on bus task id for up to max and returns bus wait's exit status.
func busWait(ctx context.Context, g *mcp.Gate, id string, raise bool, max time.Duration, out io.Writer) int {
	args, began := map[string]any{"taskId": id}, time.Now()
	if raise {
		args["raise"] = true
	}
	return waitOn(ctx, g, "bus.task.get", args, max, out, func(b json.RawMessage, early bool) (int, bool) {
		var v struct{ Result struct{ Task bus.A2ATask } }
		json.Unmarshal(b, &v) // the check passed it
		s := v.Result.Task.Status
		changed, _ := time.Parse(time.RFC3339, s.Timestamp)
		switch bus.StateOf(s.State) {
		case bus.Completed:
			return waitDone, true
		case bus.Failed, bus.Canceled:
			return waitEnded, true
		case bus.InputRequired:
			// agentboxd holds a read until something is new to this task. So a question that lasted a whole wait is one that
			// the task has read, and may have answered, unless it came in the wait's last moment.
			if early || changed.After(began) {
				return waitEnded, true
			}
		}
		if early {
			time.Sleep(250 * time.Millisecond) // two waits of one task end each other's reads at once
		}
		return 0, false
	})
}

// waitOn calls op with args and a waitMs of at most 25 s, again and again for up to max, until ended says that a result ends
// the wait, and with which exit status. early says that the result came before its waitMs had passed. waitOn prints the last
// reply as an MCP tool shows it, and returns the exit status.
func waitOn(ctx context.Context, g *mcp.Gate, op string, args map[string]any, max time.Duration, out io.Writer, ended func(result json.RawMessage, early bool) (int, bool)) int {
	end, status := time.Now().Add(max), waitOpen
	var last mcp.Reply
	for left := max; left > 0; left = time.Until(end) {
		at, wait := time.Now(), min(25*time.Second, left.Truncate(time.Millisecond))
		args["waitMs"] = wait.Milliseconds()
		params, _ := json.Marshal(args)
		last = g.Call(ctx, op, params)
		if d := last.Denial; d != nil {
			if d.Next != ops.Retry {
				status = waitDenied
				break
			}
			pause := time.Second
			if d.AfterMs != nil {
				pause = time.Duration(*d.AfterMs) * time.Millisecond
			}
			time.Sleep(min(pause, time.Until(end)))
		} else if s, ok := ended(last.Result, time.Since(at) < wait); ok {
			status = s
			break
		}
	}
	if last.Denial != nil {
		inTask.RecordLine(*last.Denial, last.Witness)
	}
	t, _ := last.Text(op)
	fmt.Fprintln(out, t)
	return status
}
