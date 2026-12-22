package apprun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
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

// Read reads the boundary facts of this process's network namespace: the links from netlink and, with sysfs, from
// /sys/class/net (else the facts are Joined), the default routes, and a UDP connect to each probe.
func Read(sysfs bool) Facts {
	f := Facts{Joined: !sysfs}
	var errs []string
	note := func(what string, err error) {
		if err != nil {
			errs = append(errs, what+": "+err.Error())
		}
	}
	var err error
	f.Links, err = links()
	note("netlink links", err)
	if sysfs {
		f.SysNet, err = sysNet("/sys/class/net")
		note("/sys/class/net", err)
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

// links lists the names of this namespace's links that count (counted), sorted (RTM_GETLINK dump: IFLA_IFNAME, and
// ifi_flags for IFF_UP).
func links() ([]string, error) {
	msgs, err := nl.Do(unix.NETLINK_ROUTE, nl.Encode(rtmGetLink, nl.FRequest|nl.FDump, 1, make([]byte, 16)), true)
	if err != nil {
		return nil, err
	}
	var out []string
	up := map[string]bool{}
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
		n := strings.TrimRight(string(at[iflaIfname]), "\x00")
		up[n] = binary.NativeEndian.Uint32(m.Data[8:12])&iffUp != 0 // ifinfomsg's ifi_flags
		out = append(out, n)
	}
	out = counted(out, func(n string) bool { return up[n] })
	slices.Sort(out)
	return out, nil
}

// dialUDP is one UDP socket(2) and connect(2) to the probe a, with no name lookup and no packet sent.
func dialUDP(a string) error {
	ap, err := netip.ParseAddrPort(a)
	if err != nil {
		return err
	}
	dom, sa := unix.AF_INET6, unix.Sockaddr(&unix.SockaddrInet6{Port: int(ap.Port()), Addr: ap.Addr().As16()})
	if ap.Addr().Is4() {
		dom, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(ap.Port()), Addr: ap.Addr().As4()}
	}
	fd, err := unix.Socket(dom, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Connect(fd, sa)
}
