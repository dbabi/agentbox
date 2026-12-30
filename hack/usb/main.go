// Command usb writes the image of a VM's install stick, as `agentbox seed --usb` writes a PC's: hack/vm.sh runs it.
//
//	go run ./hack/usb SEED-DIR UBUNTU.iso OUT.iso [CONSOLE ...]
package main

import (
	"fmt"
	"os"

	"agentbox/internal/seed"
)

func main() {
	if len(os.Args) < 4 {
		fmt.Fprintln(os.Stderr, "usage: go run ./hack/usb SEED-DIR UBUNTU.iso OUT.iso [CONSOLE ...]")
		os.Exit(2)
	}
	if err := (seed.USB{Seed: os.Args[1], ISO: os.Args[2], Out: os.Args[3], Consoles: os.Args[4:]}).Build(); err != nil {
		fmt.Fprintln(os.Stderr, "usb:", err)
		os.Exit(1)
	}
}
