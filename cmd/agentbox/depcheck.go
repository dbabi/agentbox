package main

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"runtime/debug"

	"agentbox/internal/depdiff"
)

// cmdDepcheck is the dependency check's entry in its transient unit (#35): rootd binds the two trees at --base and --snapshot, and the
// Go modules that the proxy keeps for the agent at --cache. It writes the report, which rootd checks again, or an error and no report.
// It reads nothing where it sees a network.
func cmdDepcheck(args []string) error {
	fs := flag.NewFlagSet("depcheck", flag.ContinueOnError)
	base := fs.String("base", "", "the tree that a human reviewed last, an empty directory if there is none")
	snapshot := fs.String("snapshot", "", "the tree to compare with it")
	cache := fs.String("cache", "", "the Go modules that the proxy keeps for the agent")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *base == "" || *snapshot == "" {
		return errors.New("depcheck: --base and --snapshot are required")
	}
	if err := noNetwork("depcheck", "a workspace"); err != nil {
		return err
	}
	debug.SetMemoryLimit(1536 << 20) // the unit has 2 GiB
	r, err := depdiff.Report(*base, *snapshot, *cache)
	if err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}
