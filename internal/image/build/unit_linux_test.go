package build

import (
	"strings"
	"testing"

	"agentbox/internal/seccomp/seccomptest"
)

// Before it reads anything, the unit's process takes the filter that podman and each RUN step inherit: no btrfs ioctl,
// which with CAP_SYS_ADMIN reads and deletes any subvolume, whatever the unit sees of the host.
func TestRunTakesFilter(t *testing.T) {
	seccomptest.TakesFilter(t, func() error { return Run("arm64", "sha256:"+strings.Repeat("a", 64)) })
}

func TestFetchArchivesTakesFilter(t *testing.T) {
	seccomptest.TakesFilter(t, func() error { return FetchArchives("arm64") })
}
