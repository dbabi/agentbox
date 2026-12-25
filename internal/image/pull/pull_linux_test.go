package pull

import (
	"testing"

	"agentbox/internal/seccomp/seccomptest"
)

func TestRunTakesFilter(t *testing.T) {
	seccomptest.TakesFilter(t, func() error { return Run("", "arm64", "") })
}
