package main

import (
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"

	"agentbox/internal/audit"
)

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
