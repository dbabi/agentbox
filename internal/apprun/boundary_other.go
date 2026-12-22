//go:build !linux

package apprun

import "errors"

// Read off Linux has nothing to read: an app's pod runs only on the box.
func Read(bool) Facts { return Facts{Err: errors.New("not linux")} }
