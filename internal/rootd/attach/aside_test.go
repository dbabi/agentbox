package attach

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/rootd/rmtree"
)

// What rootd still deletes of an earlier session's CODEX_HOME is no control path, so an attach passes it by, however deep it
// is and wherever its links lead (#979), also under a name that a session gave it. A session's own dir of that depth stops
// the attach.
func TestControlsAside(t *testing.T) {
	p := AgentPaths(t.TempDir(), "a", "s")
	aside := filepath.Join(p.SessionHome, rmtree.Aside+"1")
	for _, err := range []error{os.MkdirAll(p.Workspace, 0o755), os.MkdirAll(filepath.Join(aside, strings.Repeat("d/", 300)), 0o700),
		os.Symlink("/proc", filepath.Join(aside, "l")), os.Chmod(aside, 0o700|os.ModeSticky)} { // as rmtree marks it
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"x", "bin"} { // the second is a control path
		to := filepath.Join(p.SessionHome, name)
		if err := os.Rename(aside, to); err != nil {
			t.Fatal(err)
		}
		if m, err := Controls(t.Context(), p); err != nil || len(m) != 0 {
			t.Errorf("what rootd deletes, as %s: %q, %v", name, m, err)
		}
		aside = to
	}
	if err := os.Chmod(aside, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Controls(t.Context(), p); err == nil || !strings.Contains(err.Error(), "deep") {
		t.Errorf("a session's own dir as deep: %v", err)
	}
}
