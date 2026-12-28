package rootd

import (
	"os"
	"path/filepath"
	"testing"

	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
)

// anyAccount is the one account every agent name resolves to.
type anyAccount Account

func (a anyAccount) Lookup(string) (Account, error) { return Account(a), nil }

// attachable gives s, whose tasks know one agent, what the check before an attach needs (#453): the agent's directories under the attach
// root, a store that copies trees, and the check of the packages itself, in this process.
func attachable(t *testing.T, s *server) *copyBtrfs {
	t.Helper()
	acct := s.tasks.cfg.Accounts.(anyAccount)
	acct.Workspace = attach.AgentPaths(s.cfg.AttachRoot, acct.Name, "").Workspace
	acct.Snaps = filepath.Join(s.cfg.AttachRoot, "snaps", acct.Name)
	must(t, os.MkdirAll(acct.Workspace, 0o755), os.MkdirAll(acct.Snaps, 0o700))
	fb := &copyBtrfs{}
	s.tasks.cfg.Accounts, s.tasks.cfg.Btrfs = acct, fb
	s.tasks.nested = func(string) ([]string, error) { return nil, nil }
	s.depcheck = depcheckHere(t)
	lower(t, &treediff.Stamp, contentStamp)
	return fb
}
