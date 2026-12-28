package rootd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"agentbox/internal/controlpaths"
	"agentbox/internal/depreport"
	"agentbox/internal/rootd/attach"
	"agentbox/internal/treediff"
)

// anyAccount is the one account every agent name resolves to.
type anyAccount Account

func (a anyAccount) Lookup(string) (Account, error) { return Account(a), nil }

// What the parts of a refusal start with, and what one says that had nothing to compare the packages with.
const (
	asksControl  = "workspace or session-home control paths changed since the last accepted state: "
	asksPackages = "high-risk dependency changes since the last accepted state: "
	noAccepted   = "there is no accepted snapshot to compare with, so every installed package is new"
)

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

// #453: the digest of the packages is over each lockfile, by its name. A ref in a git dir can have such a name.
func TestIsLockfile(t *testing.T) {
	for rel, want := range map[string]bool{
		"go.mod": true, "a/go.sum": true, "go.work": true, "go.work.sum": true, "a/b/package-lock.json": true, "npm-shrinkwrap.json": true,
		"Cargo.lock": true, "a/uv.lock": true, "yarn.lock": true, "requirements.txt": true, "a/requirements-dev.txt": true, ".git/go.sum": true,
		"package.json": false, "go.sum/a": false, "dev-requirements.txt": false, "requirements.md": false, "yarn.lock.orig": false,
		".git/refs/heads/go.sum": false, "a/.git/refs/tags/yarn.lock": false, ".git/logs/refs/heads/requirements.txt": false,
	} {
		if got := isLockfile(controlpaths.Roots{}, rel); got != want {
			t.Errorf("%s: %v", rel, got)
		}
	}
}

// #453: a refusal says only what the digest that is missing accepts. What an acknowledgement of control paths accepts too is the number of
// routine changes. A list that is too long counts only for the check that refuses.
func TestAttachRefusal(t *testing.T) {
	paths := func(n int) (names []string) {
		for i := range n {
			names = append(names, fmt.Sprint("d", i, "/.mcp.json"))
		}
		return names
	}
	one, routine := depreport.Item{Class: "new", Eco: "npm", Name: "left-pad", Version: "1.3.0", Why: "new code"}, []depreport.Item{{}}
	const digests = "--ack-control-changes=c --ack-dependency-changes=d"
	for _, c := range []struct {
		name          string
		changed       int
		control, deps string // that come with the attach
		want          string
	}{
		{"the control paths alone", 1, "", "d", asksControl + `"d0/.mcp.json"; an acknowledgement also accepts 3 routine dependency changes; review them, then attach with ` + digests},
		{"the packages alone, after a long list of control paths", 51, "c", "", asksPackages + `"left-pad" 1.3.0 (new code); ` + noAccepted + "; the check of the packages failed (oom), so every one that changed is high-risk; " +
			"an acknowledgement also accepts 3 routine dependency changes; review them (agentbox taint review claude shows their files), then attach with " + digests},
		{"a long list", 51, "", "d", asksControl + firstOf(quoted(paths(51))) + "; an acknowledgement also accepts 3 routine dependency changes; " +
			"agentbox attach status --agent claude --changes lists all 52, with the digests for --ack-control-changes and --ack-dependency-changes"},
	} {
		f := &attachCheck{changed: paths(c.changed), control: "c", deps: "d",
			report: depreport.Report{Failed: "oom", High: []depreport.Item{one}, Routine: depreport.Routine{Direct: routine, Rest: append(routine, routine...)}}}
		if got := f.refusal("claude", c.control, c.deps); got["error"] != c.want || got["ok"] != false || f.routine() != 3 {
			t.Errorf("%s:\n got %v\nwant %s", c.name, got["error"], c.want)
		}
	}
	if got := (&attachCheck{control: "c", deps: "d"}).refusal("claude", "c", "d"); got != nil {
		t.Errorf("with both digests: %v", got)
	}
}
