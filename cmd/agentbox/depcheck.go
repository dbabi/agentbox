package main

import (
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"

	"agentbox/internal/depdiff"
	"agentbox/internal/githistory"
)

// cmdDepcheck is the dependency check's entry in its transient unit (#35): rootd binds the two trees at --base and --snapshot, and the
// Go modules that the proxy keeps for the agent at --cache. It writes the report, which rootd checks again, or an error and no report.
// With --history it writes what only the git dirs of the snapshot hold instead (#964), and only counts what the commits of --cleared reach.
// It reads nothing where it sees a network.
func cmdDepcheck(args []string) error {
	fs := flag.NewFlagSet("depcheck", flag.ContinueOnError)
	base := fs.String("base", "", "the tree that a human reviewed last, an empty directory if there is none")
	snapshot := fs.String("snapshot", "", "the tree to compare with it")
	cache := fs.String("cache", "", "the Go modules that the proxy keeps for the agent")
	history := fs.Bool("history", false, "list what only the git dirs of the snapshot hold, and no packages")
	cleared := fs.String("cleared", "", "with --history, the commits that a human signed for, with a comma after each but the last")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *base == "" || *snapshot == "" {
		return errors.New("depcheck: --base and --snapshot are required")
	}
	if *history && *cache != "" || !*history && *cleared != "" {
		return errors.New("depcheck: --cache is for the packages, and --cleared for --history")
	}
	if err := noNetwork("depcheck", "a workspace"); err != nil {
		return err
	}
	debug.SetMemoryLimit(1536 << 20) // the unit has 2 GiB
	var b []byte
	var err error
	if *history {
		b, err = gitDirs(*base, *snapshot, *cleared)
	} else {
		b, err = packages(*base, *snapshot, *cache)
	}
	if err != nil {
		return err
	}
	_, err = os.Stdout.Write(b)
	return err
}

func packages(base, snapshot, cache string) ([]byte, error) {
	r, err := depdiff.Report(base, snapshot, cache)
	if err != nil {
		return nil, err
	}
	return json.Marshal(r)
}

// gitDirs is the answer to --history. git runs in a directory of its own, so the trees need their whole paths.
func gitDirs(base, snapshot, cleared string) ([]byte, error) {
	for _, p := range []*string{&base, &snapshot} {
		var err error
		if *p, err = filepath.Abs(*p); err != nil {
			return nil, err
		}
	}
	var ids []string
	if cleared != "" {
		ids = strings.Split(cleared, ",")
	}
	h, err := githistory.Report(base, snapshot, ids, os.Stderr)
	if err != nil {
		return nil, err
	}
	return h.Encode()
}
