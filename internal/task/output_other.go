//go:build !linux

package task

import "os"

// freeTo frees nothing here: taskrun runs only on Linux.
func freeTo(*os.File, int64) error { return nil }
