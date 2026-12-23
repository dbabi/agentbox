package main

import (
	"path/filepath"
	"slices"
	"testing"
	"time"

	"agentbox/internal/rootd"
	"agentbox/internal/rootd/accounts"
)

// fwcheck --repair starts each live app's ingress socket with approvald's and the ntfy front's: a failed load stopped
// every socket that Requires= the firewall (§2.1). A retired app's is not started, and no rootd.db adds none.
func TestTCPSocketsApps(t *testing.T) {
	db0 := alertDB
	t.Cleanup(func() { alertDB = db0 })
	alertDB = filepath.Join(t.TempDir(), "rootd.db")
	base := []string{"agentbox-approvald.socket", "agentbox-ntfy-front.socket"}
	if got := tcpSockets(); !slices.Equal(got, base) {
		t.Fatalf("no rootd.db: %q", got)
	}
	db, err := rootd.OpenDB(alertDB)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	o, err := accounts.Add(db, "claude", 0, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"web", "old"} {
		tx, _ := db.Begin()
		if _, err := accounts.Alloc(tx, o.N, "claude", name); err != nil {
			t.Fatal(err)
		}
		tx.Commit()
	}
	db.Exec(`UPDATE apps SET state='retired' WHERE name='old'`)
	if got := tcpSockets(); !slices.Equal(got, append(base, "agentbox-ingress@1.socket")) {
		t.Fatalf("a live app and a retired one: %q", got)
	}
}
