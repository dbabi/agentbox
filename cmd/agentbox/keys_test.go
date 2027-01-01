package main

import (
	"os"
	"path/filepath"
	"testing"

	"agentbox/internal/budgets"
	"agentbox/internal/keys"
)

// #364: keys gets every agent's share and when rootd split the cap, so a split made during the day keeps the spend
// before it.
func TestKeysLimits(t *testing.T) {
	d := t.TempDir()
	sp, bp := filepath.Join(d, "day-shares.json"), filepath.Join(d, "budgets.toml")
	sh := budgets.Shares{CapCents: 100, Agents: map[string]int64{"ga": 60, "gb": 40}, At: 1764504000000}
	if err := os.WriteFile(sp, sh.JSON(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bp, []byte("keys.trace_cents = 7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lim, err := limitsFrom(sp, bp, "gb")
	if err != nil || lim.Agent != keys.Cents(40) || !lim.Capped || lim.Trace != keys.Cents(7) || lim.Box != keys.Cents(100) ||
		lim.SplitAt != sh.At || len(lim.Split) != 2 || lim.Split["ga"] != keys.Cents(60) || lim.Split["gb"] != keys.Cents(40) {
		t.Fatalf("%+v %v", lim, err)
	}
	// #1132: the report of what each agent spent asks for no agent's limits: the box's own, with each share
	if lim, err := limitsFrom(sp, bp, ""); err != nil || lim.Agent != 0 || !lim.Capped || lim.Box != keys.Cents(100) || len(lim.Split) != 2 {
		t.Errorf("of no agent: %+v %v", lim, err)
	}
}
