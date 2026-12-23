package wsfs

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// #28: while an app's racer makes a file's name a canary's second name and renames a file over it, as fast as it can, no
// read of the name returns the canary's bytes: not in the middle of a rename, which drops the canary's link count before
// its name, nor once the canary is linked in again.
func TestReadTargetRacer(t *testing.T) {
	root := t.TempDir()
	canary, f := filepath.Join(root, ".canary"), filepath.Join(root, "f")
	os.WriteFile(canary, []byte("canary"), 0o600)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			os.Link(canary, f+".c")
			os.Rename(f+".c", f)
			os.WriteFile(f+".r", []byte("racer"), 0o600)
			os.Rename(f+".r", f)
		}
	})
	reads, landed, leaked := 0, 0, 0
	for end := time.Now().Add(2 * time.Second); time.Now().Before(end); reads++ {
		b, err := ReadTarget(root, "f")
		switch {
		case err == nil && string(b) == "canary":
			leaked++
		case err == nil:
			landed++
		}
	}
	close(stop)
	wg.Wait()
	if leaked > 0 || landed == 0 {
		t.Errorf("of %d reads, %d returned the canary's bytes and %d the racer's file", reads, leaked, landed)
	}
	t.Logf("%d reads, %d returned the racer's file", reads, landed)
}
