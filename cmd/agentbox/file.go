package main

import (
	"errors"

	"agentbox/internal/ids"
)

// cmdFile is agentbox file revert <id> (#28), on rootd-admin.sock: rootd makes the human-started file.write P that
// writes back the copy write <id> kept of the file it replaced. Nothing changes until an approver signs it on the laptop.
func cmdFile(args []string) error {
	if len(args) != 2 || args[0] != "revert" {
		return errors.New("file: expected revert ID, the pnd_ id of a write whose replaced file goes back")
	}
	if !ids.Is(ids.Pending, args[1]) {
		return errors.New("file revert: ID is a write's pnd_ id, the opId of its audit records")
	}
	return pendingCall(map[string]any{"op": "file.revert", "id": args[1]}, "file revert")
}
