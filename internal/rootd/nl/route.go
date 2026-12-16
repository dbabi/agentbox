package nl

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
)

// Route message constants (linux/rtnetlink.h).
const (
	rtmNewRoute  = 24
	rtmGetRoute  = 26
	rtaDst       = 1
	rtaOIF       = 4
	rtaGateway   = 5
	rtaPriority  = 6
	rtaMultipath = 9
	rtaTable     = 15
	rtaVia       = 18
	rtaNhID      = 30
	rtmNewNh     = 104
	rtmGetNh     = 106
	nhaID        = 1
	nhaGroup     = 2
	nhaOIF       = 5
	nhaGateway   = 6
	rtnUnicast   = 1
	rtmFFibMatch = 0x2000 // RTM_F_FIB_MATCH: the reply is the FIB entry the lookup matched
	tableMain    = 254
	afInet       = 2
	afInet6      = 10
)

// Hop is one path of a route: the interface and the gateway (RTA_GATEWAY, RTA_VIA or NHA_GATEWAY), which is the zero
// Addr for an on-link path.
type Hop struct {
	OIF     uint32
	Gateway netip.Addr
}

// Route is the part of an RTM_NEWROUTE that Appendix B check 3 reads.
type Route struct {
	Type   uint8
	DstLen uint8
	Table  uint32
	Prio   uint32
	Hops   []Hop  // RTA_OIF and the gateway, or each RTA_MULTIPATH entry (multipath, or a nexthop group in compat mode)
	NhID   uint32 // a nexthop-object route (RA defaults on 26.04): with no Hops of its own, FillHops reads them
}

func family(a netip.Addr) byte {
	if a.Is4() {
		return afInet
	}
	return afInet6
}

// GetRouteReq asks the kernel which route it would use for a (ip route get).
func GetRouteReq(seq uint32, a netip.Addr) []byte { return getRouteReq(seq, a, 0) }

// FibMatchReq asks the kernel which FIB entry routes a (ip route get fibmatch): the route itself, with its prefix
// length, table, metric and every path.
func FibMatchReq(seq uint32, a netip.Addr) []byte { return getRouteReq(seq, a, rtmFFibMatch) }

func getRouteReq(seq uint32, a netip.Addr, flags uint32) []byte {
	rt := make([]byte, 12)
	rt[0], rt[1] = family(a), byte(a.BitLen())
	binary.NativeEndian.PutUint32(rt[8:], flags)
	return Encode(rtmGetRoute, FRequest, seq, Attr(rt, rtaDst, a.AsSlice()))
}

// DumpRoutesReq dumps the routes of a's family.
func DumpRoutesReq(seq uint32, a netip.Addr) []byte {
	rt := make([]byte, 12)
	rt[0] = family(a)
	return Encode(rtmGetRoute, FRequest|FDump, seq, rt)
}

// ParseRoutes reads the RTM_NEWROUTE messages among msgs.
func ParseRoutes(msgs []Msg) ([]Route, error) {
	var out []Route
	for _, m := range msgs {
		if m.Type != rtmNewRoute {
			continue
		}
		if len(m.Data) < 12 {
			return nil, errShort("rtmsg")
		}
		at, err := Attrs(m.Data[12:])
		if err != nil {
			return nil, err
		}
		r := Route{Type: m.Data[7], DstLen: m.Data[1], Table: uint32(m.Data[4])}
		if v := at[rtaTable]; len(v) == 4 {
			r.Table = binary.NativeEndian.Uint32(v)
		}
		if v := at[rtaPriority]; len(v) == 4 {
			r.Prio = binary.NativeEndian.Uint32(v)
		}
		if v := at[rtaNhID]; len(v) == 4 {
			r.NhID = binary.NativeEndian.Uint32(v)
		}
		if r.Hops, err = hops(at); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// hops reads a route's paths: each RTA_MULTIPATH entry (a struct rtnexthop: length, flags, hops and ifindex, then the
// path's attributes), or else the one path that RTA_OIF and the gateway give. A route that names only a nexthop object
// has none.
func hops(at map[uint16][]byte) ([]Hop, error) {
	mp, ok := at[rtaMultipath]
	if !ok {
		h, err := hop(at)
		if err != nil || h == (Hop{}) {
			return nil, err
		}
		return []Hop{h}, nil
	}
	var out []Hop
	for len(mp) >= 8 {
		l := int(binary.NativeEndian.Uint16(mp))
		if l < 8 || l > len(mp) {
			return nil, errors.New("netlink: bad rtnexthop length")
		}
		at, err := Attrs(mp[8:l])
		if err != nil {
			return nil, err
		}
		h, err := hop(at)
		if err != nil {
			return nil, err
		}
		h.OIF = binary.NativeEndian.Uint32(mp[4:])
		out = append(out, h)
		if align(l) >= len(mp) {
			break
		}
		mp = mp[align(l):]
	}
	return out, nil
}

// hop reads one path's RTA_OIF and gateway: RTA_GATEWAY, or RTA_VIA (struct rtvia: a 2-byte family, then the address),
// which names an IPv6 gateway for an IPv4 route (RFC 5549).
func hop(at map[uint16][]byte) (Hop, error) {
	var h Hop
	if v := at[rtaOIF]; len(v) == 4 {
		h.OIF = binary.NativeEndian.Uint32(v)
	}
	gw, ok := at[rtaGateway]
	if v, via := at[rtaVia]; !ok && via {
		gw, ok = v[min(2, len(v)):], true
	}
	if ok {
		if h.Gateway, ok = netip.AddrFromSlice(gw); !ok {
			return Hop{}, errors.New("netlink: bad gateway")
		}
	}
	return h, nil
}

// GetNexthopReq asks for nexthop object id.
func GetNexthopReq(seq, id uint32) []byte {
	return Encode(rtmGetNh, FRequest, seq, Attr(make([]byte, 8), nhaID, binary.NativeEndian.AppendUint32(nil, id)))
}

// ParseNexthop reads the RTM_NEWNEXTHOP among msgs: its path (NHA_OIF and NHA_GATEWAY), or the member ids of a group
// (NHA_GROUP, a struct nexthop_grp of 8 bytes for each).
func ParseNexthop(msgs []Msg) (Hop, []uint32, error) {
	for _, m := range msgs {
		if m.Type != rtmNewNh {
			continue
		}
		if len(m.Data) < 8 {
			return Hop{}, nil, errShort("nhmsg")
		}
		at, err := Attrs(m.Data[8:])
		if err != nil {
			return Hop{}, nil, err
		}
		if g, ok := at[nhaGroup]; ok {
			if len(g) == 0 || len(g)%8 != 0 {
				return Hop{}, nil, errors.New("netlink: bad nexthop group")
			}
			var ids []uint32
			for ; len(g) > 0; g = g[8:] {
				ids = append(ids, binary.NativeEndian.Uint32(g))
			}
			return Hop{}, ids, nil
		}
		var h Hop
		if v := at[nhaOIF]; len(v) == 4 {
			h.OIF = binary.NativeEndian.Uint32(v)
		}
		if v, ok := at[nhaGateway]; ok {
			if h.Gateway, ok = netip.AddrFromSlice(v); !ok {
				return Hop{}, nil, errors.New("netlink: bad nexthop gateway")
			}
		}
		return h, nil, nil
	}
	return Hop{}, nil, errShort("nexthop reply")
}

// FillHops gives a route that names a nexthop object, and lists no path of its own (net.ipv4.nexthop_compat_mode=0),
// the object's path, or each member's for a group. get fetches the RTM_NEWNEXTHOP for an id.
func (r *Route) FillHops(get func(id uint32) ([]Msg, error)) error {
	if r.NhID == 0 || len(r.Hops) > 0 {
		return nil
	}
	nh := func(id uint32) (Hop, []uint32, error) {
		msgs, err := get(id)
		if err != nil {
			return Hop{}, nil, err
		}
		return ParseNexthop(msgs)
	}
	h, group, err := nh(r.NhID)
	if err != nil {
		return err
	}
	if group == nil {
		r.Hops = []Hop{h}
		return nil
	}
	var out []Hop
	for _, id := range group {
		h, sub, err := nh(id)
		if err != nil {
			return err
		}
		if sub != nil {
			return errors.New("netlink: a nexthop group in a group") // the kernel refuses one
		}
		out = append(out, h)
	}
	r.Hops = out
	return nil
}

// IsDefault reports whether r is a default route of the main table.
func IsDefault(r Route) bool { return r.DstLen == 0 && r.Table == tableMain && r.Type == rtnUnicast }

// Default picks the main table's default route with the lowest metric, if any. The default routes at that metric count
// as one, with all their paths: the kernel may send by any of them (IPv4's fib_select_default, IPv6's router choice).
func Default(rs []Route) (Route, bool) {
	var best Route
	ok := false
	for _, r := range rs {
		switch {
		case !IsDefault(r):
		case !ok || r.Prio < best.Prio:
			best, ok = r, true
		case r.Prio == best.Prio:
			best.Hops = append(slices.Clip(best.Hops), r.Hops...)
		}
	}
	return best, ok
}

// WithMatched adds to def the paths of fib, the FIB entry the kernel matched for an address (FibMatchReq), when fib is
// a main-table default route at another metric. IPv6 sends by a default route at a higher metric while no router at
// the lowest is usable (find_rr_leaf), as a LAN's backup router takes over from a preferred one that failed: for that
// address, the kernel's default route is then that one (#451). A more specific route through that router, or a default
// route of another table, adds nothing.
func WithMatched(def, fib Route) Route {
	if IsDefault(fib) && fib.Prio != def.Prio {
		def.Hops = append(slices.Clip(def.Hops), fib.Hops...)
	}
	return def
}

// NoDefaultRoute is RouteCheck's answer when the address's family has no default route.
const NoDefaultRoute = "no_default_route"

// RouteCheck is Appendix B check 3: the address must route as unicast on one of the default route's paths, out of its
// interface and through its gateway whenever it has one. That refuses the box's own addresses (local), on-link LAN
// addresses (no gateway), routes through another router on the LAN (another gateway) and tailnet or other interface
// routes. It returns the failed check's name, or "".
func RouteCheck(got Route, def Route, haveDef bool) string {
	switch {
	case !haveDef:
		return NoDefaultRoute
	case got.Type != rtnUnicast:
		return "route_not_unicast"
	case len(got.Hops) == 0:
		return "route_not_default_interface"
	}
	for _, g := range got.Hops {
		if why := hopCheck(g, def.Hops); why != "" {
			return why
		}
	}
	return ""
}

// hopCheck is RouteCheck for one path of the address's route.
func hopCheck(g Hop, def []Hop) string {
	why := "route_not_default_interface"
	for _, d := range def {
		switch {
		case d.OIF != g.OIF:
		case !d.Gateway.IsValid() || d.Gateway == g.Gateway:
			return ""
		case !g.Gateway.IsValid():
			why = "route_on_link"
		default:
			why = "route_other_gateway"
		}
	}
	return why
}
