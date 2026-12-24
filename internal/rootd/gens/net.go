package gens

import (
	"strconv"
	"strings"
)

// Net is what the network gives the running generation. The arm records the base's in pending.json, and health holds the
// trial to it (§3.3, #741): a box that was offline or IPv6-only before a change still commits it, and a trial that lost
// the tailnet does not.
type Net struct {
	Route     bool `json:"route"`     // a default route, IPv4 or IPv6
	DNS       bool `json:"dns"`       // a DNS answer
	Tailscale bool `json:"tailscale"` // tailscaled is logged in and Running
}

// ReadNet reads the running generation's Net. dns and tailscale are rootd's readers (rootd.ReadNet).
func ReadNet(dns, tailscale func() bool) Net {
	return Net{Route: defaultRoute(), DNS: dns(), Tailscale: tailscale()}
}

// Lost names what base had and n has not.
func (n Net) Lost(base Net) []string {
	var lost []string
	for _, x := range []struct {
		had, has bool
		what     string
	}{
		{base.Route, n.Route, "default route"},
		{base.DNS, n.DNS, "DNS answer"},
		{base.Tailscale, n.Tailscale, "running Tailscale"},
	} {
		if x.had && !x.has {
			lost = append(lost, x.what)
		}
	}
	return lost
}

// The kernel's route flags (linux/route.h).
const (
	rtfUp     = 0x1
	rtfReject = 0x200
)

// hasDefault reports whether v4 (/proc/net/route) or v6 (/proc/net/ipv6_route) lists a default route that carries
// traffic: up, through a device, and not one that rejects, as the kernel's own IPv6 entry for no route does.
func hasDefault(v4, v6 []byte) bool {
	carries := func(flags, dev string) bool {
		f, err := strconv.ParseUint(flags, 16, 32)
		return err == nil && f&(rtfUp|rtfReject) == rtfUp && dev != "*" // "*": an IPv4 blackhole
	}
	for l := range strings.Lines(string(v4)) {
		if f := strings.Fields(l); len(f) > 7 && f[1] == "00000000" && f[7] == "00000000" && carries(f[3], f[0]) {
			return true
		}
	}
	for l := range strings.Lines(string(v6)) {
		if f := strings.Fields(l); len(f) > 9 && f[0] == strings.Repeat("0", 32) && f[1] == "00" && carries(f[8], f[9]) {
			return true
		}
	}
	return false
}
