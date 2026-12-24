package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/rootd/gens"
)

// TestServiceState: each packaged service's unit runs the check, as root in the host's namespaces, and what the check
// can't vouch for holds the service down and makes the box unhealthy (#573). Here /var/lib/ntfy is no mount.
func TestServiceState(t *testing.T) {
	const line = "\nExecStartPre=+/var/lib/agentbox/current/bin/agentbox os service-state check tailscale\n"
	if !strings.Contains(tailscaleDropIn, "\n[Service]"+line) {
		t.Errorf("tailscaled.service's drop-in: %s", tailscaleDropIn)
	}
	saved := gens.StateDir
	t.Cleanup(func() { gens.StateDir = saved })
	gens.StateDir = t.TempDir()
	bad := serviceHealth()
	if len(bad) != len(gens.Services) {
		t.Fatalf("health says %q", bad)
	}
	for i, s := range gens.Services {
		if err := run([]string{"os", "service-state", "check", s.Name}); err == nil || err.Error() != bad[i] {
			t.Errorf("%s: %v, and health says %q", s.Name, err, bad[i])
		}
	}
	fakeAdmin(t, `{"ok":true,"state":"off"}`)
	if all := boxHealth(nil); !slices.Equal(all[max(0, len(all)-len(bad)):], bad) {
		t.Errorf("os health leaves them out: %q", all)
	}
}

// TestSetupNtfy: an ntfy that reconcile can't set up fails reconcile only until firstboot is done, which starts reconcile
// again until it ends well. Later it is ntfy's own check that keeps it down, and every agentbox unit starts (#573). No setup
// runs while nothing vouches for the state: ntfy's CLI would migrate a failed trial's user.db, or be refused by it.
func TestSetupNtfy(t *testing.T) {
	mark, dir := firstbootDone, gens.StateDir
	t.Cleanup(func() { firstbootDone, gens.StateDir = mark, dir })
	firstbootDone, gens.StateDir = filepath.Join(t.TempDir(), ".firstboot-done"), t.TempDir()
	if err := os.WriteFile(filepath.Join(gens.StateDir, "pending.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setupNtfy(); err == nil || !strings.HasPrefix(err.Error(), "ntfy.service: what its state needs is unknown") {
		t.Errorf("on the first boot, reconcile hides that ntfy is not set up, or set it up: %v", err)
	}
	if err := os.WriteFile(firstbootDone, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := setupNtfy(); err != nil {
		t.Errorf("a box whose ntfy can't be set up starts no agentbox unit: %v", err)
	}
}
