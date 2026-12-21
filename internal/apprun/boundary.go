// Package apprun is an app's pod (ARCHITECTURE.md §1, §2.1, §4.2): the Quadlet files rootd writes for it from its
// apps row, and the two programs of the release binary that run in it, app-exec and app-shim. Each checks the network
// boundary before anything else runs: an app reaches nothing but its own loopback, and traffic reaches it only
// through the shim's socket.
package apprun

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
)

// ExitBoundary is app-exec's and app-shim's exit status when the boundary check fails (EX_CONFIG): the unit's
// ExecMainStatus, which rootd reads.
const ExitBoundary = 78

// Probes are the public addresses the check connects to, over UDP: a connect sends no packet, and with no route out
// it fails at once with ENETUNREACH.
var Probes = []string{"1.1.1.1:53", "[2606:4700:4700::1111]:53"}

// Facts are what the boundary check reads in the network namespace it runs in.
type Facts struct {
	Links  []string         // the links netlink lists (RTM_GETLINK)
	SysNet []string         // /sys/class/net, as the app reads it
	Routes int              // unicast routes with prefix length 0, IPv4 and IPv6, in any table
	Dials  map[string]error // each probe's UDP connect
	Err    error            // a read that failed: the check fails too
}

// Judge is the boundary rule: only lo, in netlink and in /sys/class/net; no default route; ENETUNREACH from every
// probe. Its error names each part that failed. A sysfs that shows the host's links (crun binds the host's /sys when
// it can't mount one for the namespace) fails as a second link does.
func (f Facts) Judge() error {
	var bad []string
	if f.Err != nil {
		bad = append(bad, f.Err.Error())
	}
	if !slices.Equal(f.Links, []string{"lo"}) {
		bad = append(bad, fmt.Sprintf("links %q, not lo alone", f.Links))
	}
	if !slices.Equal(f.SysNet, []string{"lo"}) {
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
		case !errors.Is(err, syscall.ENETUNREACH):
			bad = append(bad, fmt.Sprintf("%s: connect gave %v, not ENETUNREACH", p, err))
		}
	}
	if len(bad) > 0 {
		return errors.New("boundary: " + strings.Join(bad, "; "))
	}
	return nil
}

// Boundary is the check in the namespace this process runs in.
func Boundary() error { return Read().Judge() }
