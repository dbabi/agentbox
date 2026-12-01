package nl

import (
	"bytes"
	"encoding/binary"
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
	def := Route{Type: rtnUnicast, Table: tableMain, OIF: 2, Gateway: true, Prio: 100}
	other := Route{Type: rtnUnicast, Table: tableMain, OIF: 2, Gateway: true, Prio: 50}
	if d, ok := Default([]Route{def, {Type: rtnUnicast, DstLen: 24, Table: tableMain, OIF: 9}, other}); !ok || d != other {
		t.Fatalf("Default picked %+v", d)
	}
	for name, c := range map[string]struct {
		got  Route
		want string
	}{
		"public via the gateway": {Route{Type: rtnUnicast, OIF: 2, Gateway: true}, ""},
		"the box's own address":  {Route{Type: 2 /* RTN_LOCAL */, OIF: 1}, "route_not_unicast"},
		"on-link LAN address":    {Route{Type: rtnUnicast, OIF: 2}, "route_on_link"},
		"tailnet subnet route":   {Route{Type: rtnUnicast, OIF: 7, Gateway: true}, "route_not_default_interface"},
	} {
		if got := RouteCheck(c.got, def, true); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	if RouteCheck(Route{Type: rtnUnicast}, Route{}, false) != NoDefaultRoute {
		t.Error("no default route")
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
