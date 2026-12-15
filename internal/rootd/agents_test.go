package rootd

import (
	"os"
	"slices"
	"testing"
)

// #471: agent.remove ends the agent's cache alert window. A new agent of the name sends its first cache alert to ntfy at
// once, with only its own count, not the old agent's.
func TestAgentReAddCacheAlert(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	var alerts []string
	s.cfg.Alert = func(title, msg string) error { alerts = append(alerts, msg); return nil }
	for range 2 { // the second waits, counted, for the next alert of the window
		s.cacheAlert(request{Agent: "claude", Reason: "sum_mismatch"})
	}
	for _, op := range []string{"agent.remove", "agent.add"} {
		if rep := agentCall(s, op, "claude"); rep["ok"] != true {
			t.Fatalf("%s: %v", op, rep)
		}
	}
	s.cacheAlert(request{Agent: "claude", Reason: "blob_corrupt"})
	if want := []string{"agent claude: sum_mismatch 1 (details in audit)", "agent claude: blob_corrupt 1 (details in audit)"}; !slices.Equal(alerts, want) {
		t.Fatalf("ntfy alerts %q, want %q", alerts, want)
	}
}

// #657: on a box that never had an egress list, control/egress doesn't exist. agent add of a removed agent's name
// still gets a new N, then and at every later add: a missing dir holds no list for a power cut to bring back.
func TestAgentReAddNoEgressDir(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	if err := os.RemoveAll(s.cfg.EgressDir); err != nil {
		t.Fatal(err)
	}
	for _, n := range []int{2, 3} {
		if rep := agentCall(s, "agent.remove", "claude"); rep["ok"] != true {
			t.Fatalf("remove: %v", rep)
		}
		if rep := agentCall(s, "agent.add", "claude"); rep["ok"] != true || rep["agent"].(map[string]any)["n"] != n {
			t.Fatalf("add claude again, with no egress dir: %v", rep)
		}
	}
}
