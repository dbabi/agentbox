package gens

import (
	"bytes"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"
)

// RewriteBoot points the one fstab line whose mountpoint is /boot at src, keeping every other byte (§3.3 Build:
// a clone must not keep its parent's /boot bind). It fails unless exactly one line matched.
func RewriteBoot(fstab []byte, src string) ([]byte, error) {
	lines := strings.SplitAfter(string(fstab), "\n")
	n := 0
	for i, l := range lines {
		f := strings.Fields(l)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") || path.Clean(f[1]) != "/boot" {
			continue
		}
		n++
		at := strings.Index(l, f[0])
		lines[i] = l[:at] + src + l[at+len(f[0]):]
	}
	if n != 1 {
		return nil, fmt.Errorf("fstab has %d lines with mountpoint /boot, want exactly 1", n)
	}
	return []byte(strings.Join(lines, "")), nil
}

var reESP = regexp.MustCompile(`(?m)^[ \t]*[^#\s]\S*[ \t]+/boot/efi/?[ \t]+\S+[ \t]+\S+`)

// NoFailESP adds nofail to the options of the fstab line that mounts the ESP, and keeps every other byte: a box whose ESP
// does not mount still boots, as only the boot-chain step needs it (§3.3 step 6). A box that BIOS firmware starts has no
// such line.
func NoFailESP(fstab []byte) []byte {
	return reESP.ReplaceAllFunc(fstab, func(l []byte) []byte {
		if slices.Contains(strings.Split(string(bytes.Fields(l)[3]), ","), "nofail") {
			return l
		}
		return append(slices.Clip(l), ",nofail"...)
	})
}

// References reports whether any fstab line mounts src (the retention guard: a kept generation must not bind a
// generation's boot dir that is about to be deleted).
func References(fstab []byte, src string) bool {
	for _, l := range strings.Split(string(fstab), "\n") {
		if f := strings.Fields(l); len(f) > 0 && !strings.HasPrefix(f[0], "#") && path.Clean(f[0]) == src {
			return true
		}
	}
	return false
}
