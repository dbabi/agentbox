package nl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
)

func TestEncodeParse(t *testing.T) {
	payload := Attr(Attr(make([]byte, 12), rtaOIF, binary.NativeEndian.AppendUint32(nil, 3)), rtaGateway, []byte{10, 0, 2, 2})
	b := append(Encode(rtmNewRoute, 0, 1, payload), Encode(typeDone, 0, 1, nil)...)
	msgs, done, err := Parse(b)
	if err != nil || !done || len(msgs) != 1 || msgs[0].Type != rtmNewRoute {
		t.Fatalf("%v %v %v", msgs, done, err)
	}
	at, err := Attrs(msgs[0].Data[12:])
	if err != nil || binary.NativeEndian.Uint32(at[rtaOIF]) != 3 || len(at[rtaGateway]) != 4 {
		t.Fatalf("%v %v", at, err)
	}
	if _, _, err := Parse(b[:len(b)-20][:20]); err == nil {
		t.Fatal("a truncated message parsed")
	}
}

func TestRouteCheck(t *testing.T) {
	gw, gw2 := netip.MustParseAddr("192.168.1.1"), netip.MustParseAddr("192.168.1.254")
	def := Route{Type: rtnUnicast, Table: tableMain, Hops: []Hop{{2, gw}}, Prio: 100}
	other := Route{Type: rtnUnicast, Table: tableMain, Hops: []Hop{{2, gw}}, Prio: 50}
	if d, ok := Default([]Route{def, {Type: rtnUnicast, DstLen: 24, Table: tableMain, Hops: []Hop{{OIF: 9}}}, other}); !ok || d.Prio != 50 {
		t.Fatalf("Default picked %+v", d)
	}
	for name, c := range map[string]struct {
		got  Route
		want string
	}{
		"public via the gateway": {Route{Type: rtnUnicast, Hops: []Hop{{2, gw}}}, ""},
		"the box's own address":  {Route{Type: 2 /* RTN_LOCAL */, Hops: []Hop{{OIF: 1}}}, "route_not_unicast"},
		"on-link LAN address":    {Route{Type: rtnUnicast, Hops: []Hop{{OIF: 2}}}, "route_on_link"},
		"tailnet subnet route":   {Route{Type: rtnUnicast, Hops: []Hop{{7, gw}}}, "route_not_default_interface"},
		"a second LAN router":    {Route{Type: rtnUnicast, Hops: []Hop{{2, gw2}}}, "route_other_gateway"},
		"no interface at all":    {Route{Type: rtnUnicast}, "route_not_default_interface"},
	} {
		if got := RouteCheck(c.got, def, true); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	// a default route with no gateway (a point-to-point uplink) takes any route out of its interface
	if got := RouteCheck(Route{Type: rtnUnicast, Hops: []Hop{{OIF: 2}}}, Route{Type: rtnUnicast, Hops: []Hop{{OIF: 2}}}, true); got != "" {
		t.Errorf("on-link out of a point-to-point default route: %q", got)
	}
	if RouteCheck(Route{Type: rtnUnicast}, Route{}, false) != NoDefaultRoute {
		t.Error("no default route")
	}
}

// rtMsg is one RTM_NEWROUTE in the main table: family, destination length, type, then its attributes.
func rtMsg(fam, dstLen, typ byte, attrs ...[]byte) Msg {
	rt := make([]byte, 12)
	rt[0], rt[1], rt[4], rt[7] = fam, dstLen, tableMain, typ
	return Msg{rtmNewRoute, append(rt, bytes.Join(attrs, nil)...)}
}

func u32(typ uint16, v uint32) []byte {
	return Attr(nil, typ, binary.NativeEndian.AppendUint32(nil, v))
}

func gwAttr(a string) []byte { return Attr(nil, rtaGateway, netip.MustParseAddr(a).AsSlice()) }

// via is RTA_VIA (struct rtvia: a 2-byte family, then the address), an IPv6 gateway for an IPv4 route (RFC 5549).
func via(a string) []byte {
	return Attr(nil, rtaVia, append(binary.NativeEndian.AppendUint16(nil, afInet6), netip.MustParseAddr(a).AsSlice()...))
}

// rtnh is one RTA_MULTIPATH entry: a struct rtnexthop (length, flags, hops, ifindex), then the path's attributes.
func rtnh(oif uint32, attrs ...[]byte) []byte {
	at := bytes.Join(attrs, nil)
	b := append(binary.NativeEndian.AppendUint16(nil, uint16(8+len(at))), 0, 0) // rtnh_len, rtnh_flags, rtnh_hops
	return append(binary.NativeEndian.AppendUint32(b, oif), at...)
}

// #219 R146: a default route with no RTA_OIF of its own lists its paths in RTA_MULTIPATH (ECMP, or a nexthop group
// listed in compat mode), and an answer's route must leave on one of them. Default routes that share the lowest metric
// are one route: IPv4 may use any of them (fib_select_default). #219 F1.5: the answer's route must also go through
// that path's gateway: one through a second router on the LAN is refused route_other_gateway. RTA_VIA names an IPv6
// gateway for an IPv4 route. #451: a default route at a higher metric counts while the kernel's FIB match for the
// answer (fib, when given) is that route: IPv6's failover to a backup router.
func TestRouteCheckPaths(t *testing.T) {
	check := func(name string, dump []Msg, got Msg, want string, fib ...Msg) {
		t.Helper()
		rs, err := ParseRoutes(dump)
		if err != nil {
			t.Fatalf("%s: dump: %v", name, err)
		}
		g, err := ParseRoutes([]Msg{got})
		if err != nil || len(g) != 1 {
			t.Fatalf("%s: answer's route: %v %v", name, g, err)
		}
		def, ok := Default(rs)
		if f, err := ParseRoutes(fib); err != nil || len(f) > 1 {
			t.Fatalf("%s: FIB match: %v %v", name, f, err)
		} else if len(f) == 1 {
			def = WithMatched(def, f[0])
		}
		if r := RouteCheck(g[0], def, ok); r != want {
			t.Errorf("%s: %q, want %q (default %+v, answer's route %+v)", name, r, want, def, g[0])
		}
	}
	answer := func(attrs ...[]byte) Msg { return rtMsg(afInet, 32, rtnUnicast, attrs...) }
	mp := []Msg{rtMsg(afInet, 0, rtnUnicast, u32(rtaPriority, 100),
		Attr(nil, rtaMultipath, append(rtnh(2, gwAttr("192.168.1.1")), rtnh(3, gwAttr("10.0.0.1"))...)))}
	check("multipath: the first path", mp, answer(u32(rtaOIF, 2), gwAttr("192.168.1.1")), "")
	check("multipath: the second path", mp, answer(u32(rtaOIF, 3), gwAttr("10.0.0.1")), "")
	check("multipath: a second LAN router", mp, answer(u32(rtaOIF, 2), gwAttr("192.168.1.254")), "route_other_gateway")
	check("multipath: on-link", mp, answer(u32(rtaOIF, 3)), "route_on_link")
	check("multipath: another interface", mp, answer(u32(rtaOIF, 7), gwAttr("10.0.0.1")), "route_not_default_interface")

	one := []Msg{rtMsg(afInet, 0, rtnUnicast, u32(rtaOIF, 2), gwAttr("192.168.1.1"), u32(rtaPriority, 100))}
	check("a plain default: its gateway", one, answer(u32(rtaOIF, 2), gwAttr("192.168.1.1")), "")
	check("a plain default: a second LAN router", one, answer(u32(rtaOIF, 2), gwAttr("192.168.1.254")), "route_other_gateway")

	v6gw := []Msg{rtMsg(afInet, 0, rtnUnicast, u32(rtaOIF, 2), via("fe80::1"))}
	check("RTA_VIA: its gateway", v6gw, answer(u32(rtaOIF, 2), via("fe80::1")), "")
	check("RTA_VIA: another router", v6gw, answer(u32(rtaOIF, 2), via("fe80::2")), "route_other_gateway")

	v6 := []Msg{rtMsg(afInet6, 0, rtnUnicast, u32(rtaPriority, 1024),
		Attr(nil, rtaMultipath, append(rtnh(2, gwAttr("fe80::1")), rtnh(2, gwAttr("fe80::2"))...)))}
	check("IPv6 ECMP: either router", v6, rtMsg(afInet6, 128, rtnUnicast, u32(rtaOIF, 2), gwAttr("fe80::2")), "")
	check("IPv6 ECMP: a third router", v6, rtMsg(afInet6, 128, rtnUnicast, u32(rtaOIF, 2), gwAttr("fe80::3")), "route_other_gateway")

	same := []Msg{rtMsg(afInet, 0, rtnUnicast, u32(rtaOIF, 2), gwAttr("192.168.1.1"), u32(rtaPriority, 100)),
		rtMsg(afInet, 0, rtnUnicast, u32(rtaOIF, 3), gwAttr("10.0.0.1"), u32(rtaPriority, 100)),
		rtMsg(afInet, 0, rtnUnicast, u32(rtaOIF, 9), gwAttr("10.9.0.1"), u32(rtaPriority, 200))}
	check("two defaults at one metric: the second", same, answer(u32(rtaOIF, 3), gwAttr("10.0.0.1")), "")
	check("a default at a higher metric", same, answer(u32(rtaOIF, 9), gwAttr("10.9.0.1")), "route_not_default_interface")
	// #451: the kernel sends by that default because the lower ones' interfaces are down (RTNH_F_DEAD)
	check("a default at a higher metric that the kernel matched", same, answer(u32(rtaOIF, 9), gwAttr("10.9.0.1")), "",
		same[2])

	// #451: a LAN's preferred router (networkd's metric 512 for a high preference) and its backup (2048, low)
	r1 := rtMsg(afInet6, 0, rtnUnicast, u32(rtaOIF, 2), gwAttr("fe80::1"), u32(rtaPriority, 512))
	r2 := rtMsg(afInet6, 0, rtnUnicast, u32(rtaOIF, 2), gwAttr("fe80::2"), u32(rtaPriority, 2048))
	lan := []Msg{r1, r2}
	via2 := rtMsg(afInet6, 128, rtnUnicast, u32(rtaOIF, 2), gwAttr("fe80::2"))
	check("IPv6 failover: through the backup router, the kernel's FIB match its default", lan, via2, "", r2)
	check("IPv6 failover: through the backup router, with the preferred router's default matched", lan, via2, "route_other_gateway", r1)
	check("IPv6 failover: through the backup router, with no FIB match", lan, via2, "route_other_gateway")
	check("IPv6 failover: through the preferred router, with the backup's default matched", lan,
		rtMsg(afInet6, 128, rtnUnicast, u32(rtaOIF, 2), gwAttr("fe80::1")), "", r2)
	// a more specific route through the backup router (an RA route option) adds nothing, and nor does a default route
	// of another table (an exit node's, say)
	check("the backup router's own /48: not a default route", lan, via2, "route_other_gateway",
		rtMsg(afInet6, 48, rtnUnicast, u32(rtaOIF, 2), gwAttr("fe80::2"), u32(rtaPriority, 1024)))
	other := rtMsg(afInet6, 0, rtnUnicast, u32(rtaOIF, 7), u32(rtaTable, 52), u32(rtaPriority, 0))
	check("a default route of table 52", lan, rtMsg(afInet6, 128, rtnUnicast, u32(rtaOIF, 7)), "route_not_default_interface", other)
	// a backup default that names a nexthop object takes its path from it (FillHops), as CheckRoute fills it
	nh := rtMsg(afInet6, 0, rtnUnicast, u32(rtaNhID, 5), u32(rtaPriority, 2048))
	fr, _ := ParseRoutes([]Msg{nh})
	if err := fr[0].FillHops(func(uint32) ([]Msg, error) {
		return []Msg{nhMsg(u32(nhaID, 5), u32(nhaOIF, 2), Attr(nil, nhaGateway, netip.MustParseAddr("fe80::2").AsSlice()))}, nil
	}); err != nil {
		t.Fatal(err)
	}
	rs, _ := ParseRoutes([]Msg{r1})
	def, ok := Default(rs)
	g, _ := ParseRoutes([]Msg{via2})
	if r := RouteCheck(g[0], WithMatched(def, fr[0]), ok); r != "" {
		t.Errorf("IPv6 failover to a nexthop-object default: %q", r)
	}
}

// nhMsg is one RTM_NEWNEXTHOP: a struct nhmsg, then its attributes.
func nhMsg(attrs ...[]byte) Msg {
	return Msg{rtmNewNh, append(make([]byte, 8), bytes.Join(attrs, nil)...)}
}

// #219 R146: a route that names only a nexthop object (RTA_NH_ID, with net.ipv4.nexthop_compat_mode=0) takes its
// paths from the object: its NHA_OIF and NHA_GATEWAY, or each member's for a group (NHA_GROUP).
func TestFillHops(t *testing.T) {
	grp := func(ids ...uint32) []byte {
		var b []byte
		for _, id := range ids {
			b = append(binary.NativeEndian.AppendUint32(b, id), 1, 0, 0, 0) // struct nexthop_grp: id, weight, weight_high, resvd2
		}
		return Attr(nil, nhaGroup, b)
	}
	objs := map[uint32]Msg{
		5: nhMsg(u32(nhaID, 5), u32(nhaOIF, 4), Attr(nil, nhaGateway, netip.MustParseAddr("192.168.1.1").AsSlice())),
		7: nhMsg(u32(nhaID, 7), grp(8, 9)),
		8: nhMsg(u32(nhaID, 8), u32(nhaOIF, 2), Attr(nil, nhaGateway, netip.MustParseAddr("fe80::1").AsSlice())),
		9: nhMsg(u32(nhaID, 9), u32(nhaOIF, 3), Attr(nil, nhaGateway, netip.MustParseAddr("fe80::2").AsSlice())),
		6: nhMsg(u32(nhaID, 6), grp(7)),
	}
	var asked []uint32
	get := func(id uint32) ([]Msg, error) {
		asked = append(asked, id)
		if m, ok := objs[id]; ok {
			return []Msg{m}, nil
		}
		return nil, errors.New("no such nexthop")
	}
	hop := func(oif uint32, gw string) Hop { return Hop{oif, netip.MustParseAddr(gw)} }
	for _, c := range []struct {
		id   uint32
		want []Hop
	}{{5, []Hop{hop(4, "192.168.1.1")}}, {7, []Hop{hop(2, "fe80::1"), hop(3, "fe80::2")}}} {
		rs, err := ParseRoutes([]Msg{rtMsg(afInet6, 0, rtnUnicast, u32(rtaNhID, c.id), u32(rtaPriority, 1024))})
		if err != nil || len(rs) != 1 || len(rs[0].Hops) != 0 {
			t.Fatalf("nhid %d: %+v %v, want a route with no paths of its own", c.id, rs, err)
		}
		if err := rs[0].FillHops(get); err != nil || !slices.Equal(rs[0].Hops, c.want) {
			t.Errorf("nhid %d: %+v %v, want %+v", c.id, rs[0].Hops, err, c.want)
		}
		def, _ := Default(rs)
		for _, h := range c.want {
			if r := RouteCheck(Route{Type: rtnUnicast, Hops: []Hop{h}}, def, true); r != "" {
				t.Errorf("nhid %d: an answer through %+v: %q", c.id, h, r)
			}
		}
		if r := RouteCheck(Route{Type: rtnUnicast, Hops: []Hop{hop(2, "fe80::3")}}, def, true); r == "" {
			t.Errorf("nhid %d: an answer through a router not in the group passed", c.id)
		}
	}
	// a route with paths of its own (compat mode lists them next to RTA_NH_ID) asks for nothing
	asked = nil
	r := Route{NhID: 7, Hops: []Hop{hop(2, "fe80::1")}}
	if err := r.FillHops(get); err != nil || len(asked) != 0 || len(r.Hops) != 1 {
		t.Errorf("compat mode: %+v %v, asked for %v", r, err, asked)
	}
	for _, id := range []uint32{6, 1} { // a group of a group, which the kernel refuses; an unknown id
		r := Route{NhID: id}
		if err := r.FillHops(get); err == nil {
			t.Errorf("nhid %d: %+v, want an error", id, r)
		}
	}
}

// ctEntry is one conntrack dump message: the original tuple src:sport -> dst:dport over proto, then the mark (nil:
// no CTA_MARK), the id and the zone (nil: none).
func ctEntry(src, dst netip.Addr, proto byte, sport, dport uint16, mark []byte, id uint32, zone []byte) (Msg, []byte) {
	ip := Attr(Attr(nil, 1, src.AsSlice()), ctaIPv4Dst, dst.AsSlice()) // CTA_IP_V4_SRC 1, CTA_IP_V4_DST 2
	if dst.Is6() {
		ip = Attr(Attr(nil, 3, src.AsSlice()), ctaIPv6Dst, dst.AsSlice()) // CTA_IP_V6_SRC 3, CTA_IP_V6_DST 4
	}
	pr := Attr(Attr(Attr(nil, ctaProtoNum, []byte{proto}), 2, binary.BigEndian.AppendUint16(nil, sport)), ctaDstPort,
		binary.BigEndian.AppendUint16(nil, dport)) // CTA_PROTO_SRC_PORT 2
	orig := Nest(Nest(nil, ctaTupleIP, ip), ctaTupleProt, pr)
	b := Nest(nfgen(dst), ctaTupleOrig, orig)
	b = Nest(b, 2, orig) // CTA_TUPLE_REPLY: its contents don't matter here
	if mark != nil {
		b = Attr(b, ctaMark, mark)
	}
	b = Attr(b, ctaID, binary.BigEndian.AppendUint32(nil, id))
	if zone != nil {
		b = Attr(b, ctaZone, zone)
	}
	return Msg{ctNew, b}, orig
}

// A revocation cuts only the revoked broker's flows (#219 R153): among the TCP entries to dst:port, only those with its
// conntrack mark get a delete. Another broker's flow to the same address and the host's (mark 0, or no CTA_MARK) get
// none. Each delete names the entry by its original tuple and its id, and keeps its zone.
func TestCTDeleteReqs(t *testing.T) {
	be := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	for _, c := range []struct{ src, dst, other string }{{"10.0.2.15", "192.88.96.30", "192.88.96.31"},
		{"fd00:96::1", "2600:ffff:96::30", "2600:ffff:96::31"}} {
		src, dst, other := netip.MustParseAddr(c.src), netip.MustParseAddr(c.dst), netip.MustParseAddr(c.other)
		keys, keysOrig := ctEntry(src, dst, ipprotoTCP, 40001, 443, be(2), 0x11, nil)
		zoned, zonedOrig := ctEntry(src, dst, ipprotoTCP, 40008, 443, be(2), 0x18, []byte{0, 1})
		var msgs []Msg
		for _, e := range []struct {
			proto        byte
			sport, dport uint16
			dst          netip.Addr
			mark         []byte
		}{
			{ipprotoTCP, 40002, 443, dst, be(3)},     // git's flow to the same address and port
			{ipprotoTCP, 40003, 443, dst, be(0)},     // the host's: no mark
			{ipprotoTCP, 40004, 443, dst, nil},       // no CTA_MARK at all
			{ipprotoTCP, 40005, 80, dst, be(2)},      // keys, another port
			{17, 40006, 443, dst, be(2)},             // keys, UDP
			{ipprotoTCP, 40007, 443, other, be(2)},   // keys, another address
			{ipprotoTCP, 40009, 443, dst, []byte{2}}, // a short mark
		} {
			m, _ := ctEntry(src, e.dst, e.proto, e.sport, e.dport, e.mark, 0x20, nil)
			msgs = append(msgs, m)
		}
		msgs = append([]Msg{keys}, append(msgs, zoned)...)
		reqs, err := CTDeleteReqs(7, msgs, dst, 443, 2)
		if err != nil || len(reqs) != 2 {
			t.Fatalf("%s: %d deletes, %v; want keys' two", dst, len(reqs), err)
		}
		for i, w := range []struct {
			orig, zone []byte
			id         uint32
		}{{keysOrig, nil, 0x11}, {zonedOrig, []byte{0, 1}, 0x18}} {
			got, _, err := Parse(reqs[i])
			if err != nil || len(got) != 1 || got[0].Type != ctDelete || binary.NativeEndian.Uint32(reqs[i][8:]) != uint32(8+i) ||
				!bytes.Equal(got[0].Data[:4], nfgen(dst)) {
				t.Fatalf("%s delete %d: %x %v", dst, i, reqs[i], err)
			}
			a, err := Attrs(got[0].Data[4:])
			if err != nil || !bytes.Equal(a[ctaTupleOrig], w.orig) || !bytes.Equal(a[ctaID], be(w.id)) || !bytes.Equal(a[ctaZone], w.zone) ||
				len(a) != 2+min(len(w.zone), 1) {
				t.Errorf("%s delete %d: attrs %x, %v", dst, i, a, err)
			}
		}
		// the host's flows carry no mark: a cut for mark 0 would take both, and none of keys'
		if reqs, err := CTDeleteReqs(7, msgs, dst, 443, 0); err != nil || len(reqs) != 2 {
			t.Errorf("%s: mark 0: %d deletes, %v", dst, len(reqs), err)
		}
	}
}

// #219 R151: CTFlows reads a conntrack dump's TCP entries, IPv4 and IPv6, each with its original destination and its
// mark (0 with no CTA_MARK). UDP, and an entry whose mark is not 4 bytes, give none.
func TestCTFlows(t *testing.T) {
	be := func(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
	src4, src6 := netip.MustParseAddr("10.0.2.15"), netip.MustParseAddr("fd00:96::1")
	d4, d6 := netip.MustParseAddr("192.88.96.30"), netip.MustParseAddr("2600:ffff:96::30")
	msgs := []Msg{{Type: typeDone}}
	for _, e := range []struct {
		src, dst netip.Addr
		proto    byte
		dport    uint16
		mark     []byte
	}{{src4, d4, ipprotoTCP, 443, be(2)}, {src6, d6, ipprotoTCP, 443, be(3)}, {src4, d4, ipprotoTCP, 80, nil},
		{src4, d4, 17, 53, be(2)}, {src4, d4, ipprotoTCP, 22, []byte{2}}} {
		m, _ := ctEntry(e.src, e.dst, e.proto, 40001, e.dport, e.mark, 1, nil)
		msgs = append(msgs, m)
	}
	want := []Flow{{d4, 443, 2}, {d6, 443, 3}, {d4, 80, 0}}
	if got, err := CTFlows(msgs); err != nil || !slices.Equal(got, want) {
		t.Fatalf("%v %v, want %v", got, err, want)
	}
}
