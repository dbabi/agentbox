package hack

import (
	"os"
	"regexp"
	"strings"
	"testing"

	"agentbox/internal/task"
)

// The older suites' task image (hack/gate-image) takes only pinned inputs (ARCHITECTURE.md §10 Supply chain; #283, #223):
// the release's own base; apt from image/task's snapshot, with the archive's signature checked, as apt's --snapshot
// skips a source it can't map; every curl download bounded in time and checked; and Go and uv alone from image/task's
// mise.lock, under locked = true. internal/image/build's TestImagePins checks image/task's own files.
func TestGateImagePins(t *testing.T) {
	read := func(name string) string {
		b, err := os.ReadFile("../" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cf := read("hack/gate-image/Containerfile")
	if from := regexp.MustCompile(`(?m)^FROM .*`).FindAllString(cf, -1); len(from) != 1 || from[0] != "FROM "+task.Base {
		t.Errorf("FROM lines %q, want the release's base alone, %s", from, task.Base)
	}
	if c := strings.Index(cf, "\nCOPY ubuntu.sources /etc/apt/sources.list.d/ubuntu.sources\n"); c < 0 || c > strings.Index(cf, "apt-get") {
		t.Error("ubuntu.sources does not replace the base's sources before the first apt-get")
	}
	if regexp.MustCompile(`(?i)allow-?(unauthenticated|insecure|weak|downgrade)|trusted\s*[:=]\s*(yes|true)`).MatchString(cf) {
		t.Error("apt takes a source without the Ubuntu archive key's signature")
	}
	// curl as a command, not the apt package of that name
	curls := regexp.MustCompile(`(?m)(?:^\s*|RUN\s+|[;&|(]\s*)curl\s.*`).FindAllString(cf, -1)
	for _, c := range curls {
		for _, o := range []string{"--retry ", "--connect-timeout ", "--speed-limit ", "--speed-time "} {
			if !strings.Contains(c, o) {
				t.Errorf("a curl with no %s: %q", strings.TrimSpace(o), strings.TrimSpace(c))
			}
		}
	}
	if len(curls) != 1 || !strings.Contains(cf, "| sha256sum -c -") {
		t.Errorf("%d curl commands, want mise's alone, its SHA-256 checked", len(curls))
	}
	if !strings.Contains(cf, "\nCOPY mise.lock /etc/mise/mise.lock\n") || !strings.Contains(cf, "\nRUN mise install --yes go uv && ") ||
		!strings.Contains(read("image/task/mise.toml"), "\nlocked = true\n") {
		t.Error("mise doesn't install Go and uv alone from the lock, or mise.toml does not set locked = true")
	}
}
