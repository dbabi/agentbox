package seed

import (
	"os"
	"strings"
	"testing"
)

// The published release's real path (#99): the GitHub asset URL and the committed project key pass without --dev.
func TestPublishedReleaseFlags(t *testing.T) {
	b, err := os.ReadFile("../../keys/release-minisign.pub")
	if err != nil {
		t.Fatal(err)
	}
	c := validConfig(t, EncNone, "bios")
	c.MinisignPubKey = strings.Split(string(b), "\n")[1]
	c.ReleaseURL = "https://github.com/dbabi/agentbox/releases/download/v0.1.0/agentbox-0.1.0.tgz"
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
}
