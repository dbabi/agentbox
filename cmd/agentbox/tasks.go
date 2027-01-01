package main

import (
	"errors"
	"flag"
	"os"

	"agentbox/internal/taskrun"
)

// cmdGoPrivate is go.private.set (§5.3), an admin op on rootd-admin.sock.
func cmdGoPrivate(args []string) error {
	if len(args) == 0 || args[0] != "set" {
		return errors.New("goprivate: expected set")
	}
	fs := flag.NewFlagSet("goprivate set", flag.ContinueOnError)
	agent := fs.String("agent", "", "agent name")
	patterns := fs.String("patterns", "", "comma-separated module path globs (GOPRIVATE); \"\" clears them")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *agent == "" {
		return errors.New("goprivate set: --agent is required")
	}
	given := false // rootd takes "" as a clear, so a missing --patterns must not send it (#213)
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "patterns" })
	if !given {
		return errors.New("goprivate set: --patterns is required (--patterns '' clears them)")
	}
	return adminCall(map[string]any{"op": "go.private.set", "agent": *agent, "patterns": *patterns}, "goprivate")
}

// cmdCache is cache.purge's CLI: the agent's Go module cache empties, its fills in flight cancelled.
func cmdCache(args []string) error {
	if len(args) == 0 || args[0] != "purge" {
		return errors.New("cache: expected purge")
	}
	fs := flag.NewFlagSet("cache purge", flag.ContinueOnError)
	agent := fs.String("agent", "", "agent name")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *agent == "" {
		return errors.New("cache purge: --agent is required")
	}
	return adminCall(map[string]any{"op": "cache.purge", "agent": *agent}, "cache purge")
}

func cmdWhy(args []string) error { return taskrun.Why(os.Stdout, args) }
