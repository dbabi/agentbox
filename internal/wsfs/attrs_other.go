//go:build !linux

package wsfs

// attrs off Linux (the unit tests on a Mac) finds none: macOS puts one of its own on each new file.
func attrs(int, func(string, []byte) error) error { return nil }
