// Package apprun is an app's pod (ARCHITECTURE.md §1, §2.1, §4.2): the Quadlet files rootd writes for it from its
// apps row, and the two programs of the release binary that run in it, app-exec and app-shim. Each checks the network
// boundary before anything else runs: an app reaches nothing but its own loopback, and traffic reaches it only
// through the shim's socket.
package apprun

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"agentbox/internal/taskrun"
)

// ExitBoundary is app-exec's and app-shim's exit status when the boundary check fails (EX_CONFIG): the unit's
// ExecMainStatus, which rootd reads.
const ExitBoundary = 78

// Probes are the public addresses the check connects to, over UDP: a connect sends no packet, and with no route out
// it fails at once with ENETUNREACH. With IPv6 off (ipv6.disable=1) there is no AF_INET6, so the IPv6 one gives
// EAFNOSUPPORT, which is no way out either, as for the task probe.
var Probes = []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"}

// Facts are what the boundary check reads in the network namespace it runs in.
type Facts struct {
	Links  []string         // the links netlink lists (RTM_GETLINK) that count (counted)
	SysNet []string         // the devices /sys/class/net lists that count (sysNet), as the app reads it
	Routes int              // unicast routes with prefix length 0, IPv4 and IPv6, in any table
	Dials  map[string]error // each probe's UDP connect
	Err    error            // a read that failed: the check fails too
	// Joined is the shim's: it runs in the app container's network namespace, which it joined, and crun gives such a
	// container a bind of the host's /sys, so SysNet is not read. app-exec read that namespace's own sysfs.
	Joined bool
}

// Judge is the boundary rule: only lo, in netlink and in /sys/class/net; no default route; ENETUNREACH from every
// probe. Its error names each part that failed. A sysfs that shows the host's links (crun binds the host's /sys when
// it can't mount one for the namespace) fails as a second link does. Links and devices count as the task probe counts
// them (#223), so a box with bonding, a tunnel module loaded or IPv6 off still runs its apps.
func (f Facts) Judge() error {
	var bad []string
	if f.Err != nil {
		bad = append(bad, f.Err.Error())
	}
	if !slices.Equal(f.Links, []string{"lo"}) {
		bad = append(bad, fmt.Sprintf("links %q, not lo alone", f.Links))
	}
	if !f.Joined && !slices.Equal(f.SysNet, []string{"lo"}) {
		bad = append(bad, fmt.Sprintf("/sys/class/net lists %q, not lo alone", f.SysNet))
	}
	if f.Routes > 0 {
		bad = append(bad, fmt.Sprintf("%d default routes", f.Routes))
	}
	for _, p := range Probes {
		err, ok := f.Dials[p]
		switch {
		case !ok:
			bad = append(bad, p+": not probed")
		case errors.Is(err, syscall.ENETUNREACH), strings.HasPrefix(p, "[") && errors.Is(err, syscall.EAFNOSUPPORT):
		default:
			bad = append(bad, fmt.Sprintf("%s: connect gave %v, not ENETUNREACH", p, err))
		}
	}
	if len(bad) > 0 {
		return errors.New("boundary: " + strings.Join(bad, "; "))
	}
	return nil
}

// Boundary is app-exec's check in the namespace this process runs in, its own container's: netlink and sysfs both.
func Boundary() error { return Read(true).Judge() }

// ShimBoundary is app-shim's: netlink, the routes and the connects of the namespace it joined, the app container's
// (Facts.Joined).
func ShimBoundary() error { return Read(false).Judge() }

// iffUp is Linux's IFF_UP, in a link's flags.
const iffUp = 0x1

// counted are the names of the links that count, in their order: a fallback tunnel, which the kernel adds down to
// every new netns while its module is loaded (taskrun.Fallback), counts only while it is up (up), and no process of the
// pod can set one up: none has CAP_NET_ADMIN.
func counted(names []string, up func(string) bool) []string {
	var out []string
	for _, n := range names {
		if !slices.Contains(taskrun.Fallback, n) || up(n) {
			out = append(out, n)
		}
	}
	return out
}

// sysNet lists the devices in dir, /sys/class/net, that count (counted), sorted. Only devices count, each a link to
// its dir: bonding adds a bonding_masters file to every netns's. A device whose flags can't be read counts as up.
func sysNet(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	var names []string
	for _, e := range ents {
		if fi, err := os.Stat(filepath.Join(dir, e.Name())); err == nil && !fi.IsDir() {
			continue // a class file, not a device
		}
		names = append(names, e.Name())
	}
	return counted(names, func(n string) bool {
		b, err := os.ReadFile(filepath.Join(dir, n, "flags"))
		fl, perr := strconv.ParseUint(strings.TrimSpace(string(b)), 0, 32)
		return err != nil || perr != nil || fl&iffUp != 0
	}), err
}
