package main

import (
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/audit"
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

// TestOwnStore: reconcile gives a store to its service's user, mode 0700, each time it runs (#950). An empty directory
// has the flag of chattr +C afterwards, or is an error on a file system that has no such flag. Files in it are neither.
func TestOwnStore(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "memory")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := ownStore(dir, me.Username); err != nil {
			t.Fatal(err)
		}
		if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
			t.Fatalf("mode %v, %v", fi.Mode(), err)
		}
		os.Chmod(dir, 0o755)
	}
	if err := ownStore(dir, "agentbox-none"); err == nil || !strings.Contains(err.Error(), "no agentbox-none user") {
		t.Fatalf("a user that isn't there: %v", err)
	}
	f, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	err = noCow(dir)
	if v, _ := audit.GetFlags(f); (err == nil) != (v&audit.FlagNoCow != 0) || err != nil && !strings.HasPrefix(err.Error(), dir+": chattr +C: ") {
		t.Fatalf("an empty directory: flags %#x, %v", v, err)
	}
	if err := os.WriteFile(filepath.Join(dir, "memory.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := noCow(dir); err != nil {
		t.Fatalf("a directory with a file: %v", err)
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
