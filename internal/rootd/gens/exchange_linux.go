package gens

import "golang.org/x/sys/unix"

// Exchange swaps the paths a and b in one step.
func Exchange(a, b string) error {
	return unix.Renameat2(unix.AT_FDCWD, a, unix.AT_FDCWD, b, unix.RENAME_EXCHANGE)
}
