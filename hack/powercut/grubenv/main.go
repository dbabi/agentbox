// Command grubenv sets one variable in the box's grubenv with the box's own code, gens.SetGrubEnv (ARCHITECTURE.md
// §3.3 step 8), under the lock os commands hold. hack/powercut.sh writes cross-builds it for the VM, so the replace it
// logs is the one rootd's osbuild-apply@ units run, not a copy of it.
//
//	grubenv <key> <value>
package main

import (
	"fmt"
	"os"

	"agentbox/internal/rootd/gens"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: grubenv <key> <value>")
		os.Exit(2)
	}
	unlock, err := gens.Lock(true)
	if err == nil {
		err = gens.SetGrubEnv(os.Args[1], os.Args[2])
		unlock()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "grubenv:", err)
		os.Exit(1)
	}
}
