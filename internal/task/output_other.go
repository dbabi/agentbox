//go:build !linux

package task

import "os"

// freeOldest frees nothing here: taskrun runs only on Linux.
func freeOldest(*os.File, int64) error { return nil }
