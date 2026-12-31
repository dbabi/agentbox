package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"agentbox/internal/ids"
)

// cmdSnapshot is what a person does with the snapshots of an agent's workspace (#1090): list them with the room that each one holds, and
// remove one, so that an agent whose disk is full can write again.
func cmdSnapshot(args []string) error {
	if len(args) == 0 || args[0] != "list" && args[0] != "remove" {
		return usageError("snapshot: expected list or remove")
	}
	what := "snapshot " + args[0]
	fs := flag.NewFlagSet(what, flag.ContinueOnError)
	if args[0] == "remove" {
		id := fs.String("id", "", "the snapshot (snap_...), which the list names")
		if err := parse(fs, args[1:]); err != nil {
			return err
		}
		if !ids.Is(ids.Snap, *id) {
			return usageError(what + ": --id must be a snapshot's id, snap_ and a ULID")
		}
		return adminCall(map[string]any{"op": "snapshot.remove", "id": *id}, what)
	}
	agent := fs.String("agent", "", "agent name")
	if err := parse(fs, args[1:]); err != nil {
		return err
	}
	if *agent == "" {
		return usageError(what + ": --agent is required")
	}
	line, err := adminLine(map[string]any{"op": "snapshot.list", "agent": *agent}, what)
	if err != nil {
		fmt.Print(printable(string(line)))
		return err
	}
	return printSnapshots(os.Stdout, *agent, line)
}

// printSnapshots prints a line for each snapshot of line, rootd's answer, then what the agent can still write and how to get room back.
func printSnapshots(w io.Writer, agent string, line []byte) error {
	var rep struct {
		Snapshots []struct {
			ID        string `json:"id"`
			Kind      string `json:"kind"`
			Task      string `json:"task"`
			CreatedAt int64  `json:"createdAt"`
			Bytes     uint64 `json:"bytes"`
			Alone     uint64 `json:"alone"`
			Keep      string `json:"keep"`
		} `json:"snapshots"`
		Room *uint64 `json:"room"`
	}
	if err := json.Unmarshal(line, &rep); err != nil {
		return err
	}
	for _, s := range rep.Snapshots {
		l := s.ID + " " + s.Kind
		if s.CreatedAt != 0 {
			l += " " + utc(s.CreatedAt)
		}
		l += fmt.Sprintf(", holds %s, %s of it alone", mib(s.Bytes), mib(s.Alone))
		if s.Task != "" {
			l += ", task " + s.Task
		}
		if s.Keep != "" {
			l += ", stays: " + s.Keep
		}
		fmt.Fprintln(w, printable(l))
	}
	if len(rep.Snapshots) == 0 {
		fmt.Fprintf(w, "%s has no snapshot.\n", printable(agent))
	}
	if rep.Room != nil {
		fmt.Fprintf(w, "%s can write %s more.\n", printable(agent), mib(*rep.Room))
	}
	if len(rep.Snapshots) > 0 {
		fmt.Fprintln(w, "agentbox snapshot remove --id SNAP frees what a snapshot holds alone. What two snapshots hold is free once both are gone.")
	}
	return nil
}

// mib is n bytes in MiB.
func mib(n uint64) string { return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20)) }
