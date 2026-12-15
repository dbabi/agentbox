package rootd

import (
	"os"
	"slices"
	"testing"
	"time"

	"agentbox/internal/rootd/accounts"
)

// #402: cache.purge holds agentMu from its agent lookup to its RESULT. An agent.remove sent while the purge's INTENT
// waits for its ACK runs after the purge, so the purge never re-makes the stores of an agent the removal tore down. A
// purge after the removal finds no active agent and makes nothing.
func TestCachePurgeBesideRemove(t *testing.T) {
	g, _ := agentRig(t)
	s := g.s
	var made []bool // at each EnsureStore: is the agent still active
	s.store = func(a accounts.Agent, _ uint64) error {
		_, err := accounts.Lookup(s.db, a.Name)
		made = append(made, err == nil)
		return nil
	}
	s.recreateCache = func(a accounts.Agent) error { return s.store(a, 0) } // the proxy is stopped: rootd re-makes the store
	in, out := make(chan struct{}), make(chan struct{})
	audit := s.audit
	s.audit = func(r map[string]any) error {
		if r["type"] == "INTENT" && r["name"] == "cache.purge" {
			close(in)
			<-out
		}
		return audit(r)
	}
	purged, removed := make(chan reply, 1), make(chan reply, 1)
	go func() { purged <- s.cachePurge(request{Agent: "claude"}) }()
	<-in
	go func() { removed <- agentCall(s, "agent.remove", "claude") }()
	select {
	case rep := <-removed:
		close(out)
		<-purged
		t.Fatalf("agent.remove ran while cache.purge waited for its INTENT's ACK: %v; active at each store call: %v", rep, made)
	case <-time.After(200 * time.Millisecond): // the removal waits for the purge
	}
	close(out)
	if rep := <-purged; rep["ok"] != true {
		t.Fatalf("purge: %v", rep)
	}
	if rep := <-removed; rep["ok"] != true {
		t.Fatalf("remove: %v", rep)
	}
	if !slices.Equal(made, []bool{true}) {
		t.Fatalf("active at each store call: %v", made)
	}
	if rep := s.cachePurge(request{Agent: "claude"}); rep["ok"] != false || len(made) != 1 {
		t.Fatalf("a purge after the removal: %v, active at each store call: %v", rep, made)
	}
}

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
