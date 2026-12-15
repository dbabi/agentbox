package rootd

import (
	"os"
	"testing"
)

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
