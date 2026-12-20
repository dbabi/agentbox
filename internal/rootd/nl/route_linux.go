package nl

import (
	"net/netip"

	"golang.org/x/sys/unix"
)

// CheckRoute runs RouteCheck against the kernel's routing for a: the default routes at the lowest metric, and the one
// the kernel matched for a, if a default route at a higher metric routes it now (WithMatched). A lookup error refuses
// the address. With no default route for a's family it returns NoDefaultRoute: the box can't reach that family at all
// (an IPv4-only LAN).
func CheckRoute(a netip.Addr) string {
	msgs, err := Do(unix.NETLINK_ROUTE, DumpRoutesReq(2, a), true)
	if err != nil {
		return "route_dump: " + err.Error()
	}
	all, err := ParseRoutes(msgs)
	if err != nil {
		return "route_dump: " + err.Error()
	}
	def, ok := Default(all)
	if !ok {
		return NoDefaultRoute
	}
	// the default routes Default took, at its metric, that name only a nexthop object get their paths from it
	nh := func(id uint32) ([]Msg, error) { return Do(unix.NETLINK_ROUTE, GetNexthopReq(3, id), false) }
	for i := range all {
		if IsDefault(all[i]) && all[i].Prio == def.Prio {
			if err := all[i].FillHops(nh); err != nil {
				return "nexthop_lookup: " + err.Error()
			}
		}
	}
	def, _ = Default(all)
	msgs, err = Do(unix.NETLINK_ROUTE, GetRouteReq(1, a), false)
	if err != nil {
		return "route_lookup: " + err.Error()
	}
	got, err := ParseRoutes(msgs)
	if err != nil || len(got) != 1 {
		return "route_lookup: no single route"
	}
	if err := got[0].FillHops(nh); err != nil {
		return "nexthop_lookup: " + err.Error()
	}
	// the FIB entry the kernel matched: a default route at a higher metric counts while the kernel sends by it (#451)
	msgs, err = Do(unix.NETLINK_ROUTE, FibMatchReq(4, a), false)
	if err != nil {
		return "route_lookup: " + err.Error()
	}
	fib, err := ParseRoutes(msgs)
	if err != nil || len(fib) != 1 {
		return "route_lookup: no single FIB entry"
	}
	if IsDefault(fib[0]) {
		if err := fib[0].FillHops(nh); err != nil {
			return "nexthop_lookup: " + err.Error()
		}
	}
	return RouteCheck(got[0], WithMatched(def, fib[0]), ok)
}
