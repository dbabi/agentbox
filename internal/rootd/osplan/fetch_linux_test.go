package osplan

import (
	"testing"

	"agentbox/internal/seccomp/seccomptest"
)

// apt runs as root in the unit. A btrfs subvolume that it made in the work dir and set read-only would stay there: rootd
// can't delete one (#903). hack/osplan-gate.sh tries that in the unit.
func TestRunTakesFilter(t *testing.T) {
	seccomptest.TakesFilter(t, func() error { return Run("", "arm64", nil, false) })
}
