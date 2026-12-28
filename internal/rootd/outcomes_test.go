package rootd

import (
	"os"
	"testing"
	"time"

	"agentbox/internal/ops/opstest"
)

// outcomes is the agent outcome recorder (#26, X-G2): every reply taskOp sends in this package's tests, as agentboxd
// relays it and the in-task binary reads it, pinned in testdata/agent-outcomes.golden. exactOutcomes is false in a race
// run (race_test.go), where D-G4's property test runs a fifth of its cases.
var (
	outcomes      opstest.Recorder
	exactOutcomes = true
)

func TestMain(m *testing.M) {
	serveSync = func() {} // the tests' serve config is a fake, and sync(2) waits for all of the machine's disks: minutes on a busy one
	// a machine that stands still for 3 seconds is no service that hangs
	notesWait, subjectsWait = 2*time.Minute, 2*time.Minute
	observeTaskOp = func(r request, rep reply) {
		if r.ResolveOnly && rep["ok"] == true { // a resolveOnly hit's reply stays in agentboxd, which asks decide next (#31)
			return
		}
		outcomes.Rootd(r.Name, r.Args, encode(rep))
	}
	os.Exit(outcomes.Main(m, "testdata/agent-outcomes.golden", "# X-G2 (#26): every outcome of an agent's op that rootd's tests produce, each through the in-task check of\n"+
		"# what agentboxd relays: op, code{what} and enforcer for a denial, ok with the result's fields, an ask.quote's items and an\n"+
		"# ask.status row and its members. go test ./internal/rootd -update rewrites it; it needs every outcome X-G2 names.\n", update, exactOutcomes))
}
