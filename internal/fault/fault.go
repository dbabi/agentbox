// Package fault turns one defect on for a fault run of a gate. It is on a scratch branch alone.
package fault

import (
	"os"
	"path/filepath"
)

// On reports whether the defect name is on.
func On(name string) bool {
	for _, dir := range []string{"/run/agentbox-fault", filepath.Join(os.Getenv("HOME"), ".agentbox-fault")} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return true
		}
	}
	return false
}
