package hack

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// TestNoStubImage: a task and an attach session run in one image, the one that the box built (#970). Two others stood in for it: a
// skeleton on the host's /usr, which was in every release, and an image that the gates built. Nothing names a part of them any more. The
// same search finds the setting that leaves a gate's box without an image, so it looks in the right place.
func TestNoStubImage(t *testing.T) {
	gone := []string{"AGENTBOX_TEST_TASK" + "_IMAGE", "Host" + "Usr", "task.oci" + ".tar", "gate" + "-image", "image" + "-fixtures"}
	setting := 0
	for _, dir := range []string{".github", "cmd", "docs/wiki", "hack", "image", "install", "internal"} {
		if err := filepath.WalkDir(filepath.Join("..", dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || !d.Type().IsRegular() {
				return err
			}
			b, err := os.ReadFile(p)
			for _, name := range gone {
				if bytes.Contains(b, []byte(name)) {
					t.Errorf("%s names %s", p, name)
				}
			}
			if bytes.Contains(b, []byte("AGENTBOX_TEST_NO_IMAGE_BUILD")) {
				setting++
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	if setting == 0 {
		t.Error("the search finds no AGENTBOX_TEST_NO_IMAGE_BUILD")
	}
}
