package nl

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

// FuzzParse feeds a netlink receive buffer through everything rootd reads from the kernel: the message split, route
// and nexthop replies, and the conntrack dump that revocation turns into deletes (issue #10).
func FuzzParse(f *testing.F) {
	rt := make([]byte, 12)
	rt[1], rt[4], rt[7] = 0, tableMain, rtnUnicast
	rt = Attr(Attr(rt, rtaOIF, binary.NativeEndian.AppendUint32(nil, 2)), rtaGateway, []byte{10, 0, 0, 1})
	nh := Attr(Attr(make([]byte, 8), nhaOIF, binary.NativeEndian.AppendUint32(nil, 2)), nhaGateway, []byte{10, 0, 0, 1})
	// a multipath default: two struct rtnexthop entries (length, flags, hops, ifindex), each with its gateway
	var paths []byte
	for _, oif := range []byte{2, 3} {
		paths = binary.NativeEndian.AppendUint32(append(binary.NativeEndian.AppendUint16(paths, 16), 0, 0), uint32(oif))
		paths = Attr(paths, rtaGateway, []byte{10, 0, oif, 1})
	}
	mp := make([]byte, 12)
	mp[4], mp[7] = tableMain, rtnUnicast
	mp = Attr(mp, rtaMultipath, paths)
	dst := netip.MustParseAddr("192.0.2.1")
	ip := Attr(nil, ctaIPv4Dst, dst.AsSlice())
	pr := Attr(Attr(nil, ctaProtoNum, []byte{ipprotoTCP}), ctaDstPort, []byte{1, 187})
	ct := Nest(nfgen(dst), ctaTupleOrig, Nest(Nest(nil, ctaTupleIP, ip), ctaTupleProt, pr))
	ct = Attr(Attr(Attr(ct, ctaMark, []byte{0, 0, 0, 2}), ctaID, []byte{0, 0, 0, 9}), ctaZone, []byte{0, 1})
	f.Add(append(append(append(Encode(rtmNewRoute, 0, 1, rt), Encode(rtmNewNh, 0, 1, nh)...), Encode(ctNew, 0, 1, ct)...), Encode(typeDone, 0, 1, nil)...))
	f.Add(Encode(rtmNewRoute, 0, 1, mp))
	f.Add(Encode(typeErr, 0, 1, []byte{0xfe, 0xff, 0xff, 0xff}))
	f.Add([]byte{16, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		msgs, _, err := Parse(b)
		if err != nil {
			return
		}
		if rs, err := ParseRoutes(msgs); err == nil {
			d, ok := Default(rs)
			for _, r := range rs {
				_ = RouteCheck(r, d, ok)
			}
			// a route out of one of the default route's own paths passes
			if ok && len(d.Hops) > 0 && RouteCheck(Route{Type: rtnUnicast, Hops: d.Hops[len(d.Hops)-1:]}, d, true) != "" {
				t.Fatalf("the default route's path %+v fails against it: %+v", d.Hops[len(d.Hops)-1], d)
			}
		}
		ParseNexthop(msgs)
		reqs, err := CTDeleteReqs(7, msgs, dst, 443, 2)
		if err != nil {
			return
		}
		for _, q := range reqs {
			// each delete is one well-formed message that carries the dump's original tuple back
			got, _, err := Parse(q)
			if err != nil || len(got) != 1 || got[0].Type != ctDelete || !bytes.Equal(got[0].Data[:4], nfgen(dst)) {
				t.Fatalf("delete request %x: %v %v", q, got, err)
			}
			if _, err := Attrs(got[0].Data[4:]); err != nil {
				t.Fatalf("delete request %x: %v", q, err)
			}
		}
	})
}
