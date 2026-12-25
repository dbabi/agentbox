package main

import (
	"errors"
	"flag"
	"os"

	"agentbox/internal/ids"
	"agentbox/internal/task"
)

// cmdAttachrun is an attach session container's PID 1 (§4.2, #90): agentbox attachrun --session <ses> [--login] -- CLI
// [ARGS...]. rootd's argv for the session runs it; the session's id names the socket dirs the isolation probe expects.
func cmdAttachrun(args []string) error {
	fs := flag.NewFlagSet("attachrun", flag.ContinueOnError)
	session := fs.String("session", "", "the attach session's id, ses_<ULID>")
	login := fs.Bool("login", false, "the CLI uses the agent's saved Claude login (#370)")
	if err := fs.Parse(args); err != nil { // the CLI's argv follows --, so parse's no-positional rule doesn't fit
		if errors.Is(err, flag.ErrHelp) {
			return err
		}
		return errUsage
	}
	if !ids.Is(ids.Session, *session) || fs.NArg() == 0 {
		return errors.New("attachrun: want --session ses_<ULID> -- CLI [ARGS...]")
	}
	os.Exit(task.Attachrun(*session, *login, fs.Args()))
	return nil
}
