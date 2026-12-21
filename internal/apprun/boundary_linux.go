package apprun

import (
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"

	"agentbox/internal/rootd/nl"

	"golang.org/x/sys/unix"
)

const (
	rtmGetLink = 18
	rtmNewLink = 16
	iflaIfname = 3
	rtnUnicast = 1
)

// Read reads the boundary facts of this process's network namespace: the links from netlink and from sysfs, the
// default routes, and a UDP connect to each probe.
func Read() Facts {
	var f Facts
	var errs []string
	note := func(what string, err error) {
		if err != nil {
			errs = append(errs, what+": "+err.Error())
		}
	}
	var err error
	f.Links, err = links()
	note("netlink links", err)
	ents, err := os.ReadDir("/sys/class/net")
	note("/sys/class/net", err)
	for _, e := range ents {
		f.SysNet = append(f.SysNet, e.Name())
	}
	for _, fam := range []netip.Addr{netip.IPv4Unspecified(), netip.IPv6Unspecified()} {
		msgs, err := nl.Do(unix.NETLINK_ROUTE, nl.DumpRoutesReq(1, fam), true)
		note("netlink routes", err)
		rs, err := nl.ParseRoutes(msgs)
		note("netlink routes", err)
		for _, r := range rs {
			if r.DstLen == 0 && r.Type == rtnUnicast {
				f.Routes++
			}
		}
	}
	f.Dials = map[string]error{}
	for _, p := range Probes {
		f.Dials[p] = dialUDP(p)
	}
	if len(errs) > 0 {
		f.Err = fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return f
}

// links lists the names of this namespace's links, sorted (RTM_GETLINK dump, IFLA_IFNAME).
func links() ([]string, error) {
	msgs, err := nl.Do(unix.NETLINK_ROUTE, nl.Encode(rtmGetLink, nl.FRequest|nl.FDump, 1, make([]byte, 16)), true)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, m := range msgs {
		if m.Type != rtmNewLink {
			continue
		}
		if len(m.Data) < 16 {
			return nil, fmt.Errorf("short ifinfomsg")
		}
		at, err := nl.Attrs(m.Data[16:])
		if err != nil {
			return nil, err
		}
		out = append(out, strings.TrimRight(string(at[iflaIfname]), "\x00"))
	}
	slices.Sort(out)
	return out, nil
}

// dialUDP is one UDP socket(2) and connect(2) to the probe a, with no name lookup and no packet sent.
func dialUDP(a string) error {
	ap, err := netip.ParseAddrPort(a)
	if err != nil {
		return err
	}
	dom, sa := unix.AF_INET, unix.Sockaddr(&unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()})
	if ap.Addr().Is6() {
		dom, sa = unix.AF_INET6, &unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()}
	}
	fd, err := unix.Socket(dom, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Connect(fd, sa)
}
