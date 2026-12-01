package nl

import (
	"encoding/binary"
	"net/netip"
)

// ctnetlink (linux/netfilter/nfnetlink_conntrack.h).
const (
	ctNew        = 1 << 8 // | IPCTNL_MSG_CT_NEW, which is 0
	ctGet        = 1<<8 | 1
	ctDelete     = 1<<8 | 2
	ctaTupleOrig = 1
	ctaMark      = 8
	ctaID        = 12
	ctaZone      = 18
	ctaTupleIP   = 1
	ctaTupleProt = 2
	ctaIPv4Dst   = 2
	ctaIPv6Dst   = 4
	ctaProtoNum  = 1
	ctaDstPort   = 3
	ipprotoTCP   = 6
)

func nfgen(a netip.Addr) []byte { return []byte{family(a), 0, 0, 0} }

// CTDumpReq dumps the conntrack table of a's family.
func CTDumpReq(seq uint32, a netip.Addr) []byte { return Encode(ctGet, FRequest|FDump, seq, nfgen(a)) }

// Flow is a TCP conntrack entry: its original direction's destination, and its conntrack mark (0 with no CTA_MARK).
type Flow struct {
	Dst  netip.Addr
	Port uint16
	Mark uint32
}

// ctFlow reads one conntrack dump message. ok is false for a message that is no TCP entry, and for an entry whose
// CTA_MARK is not 4 bytes, which no mark matches. top is the entry's attributes, which a delete names it by.
func ctFlow(m Msg) (f Flow, top map[uint16][]byte, ok bool, err error) {
	if m.Type != ctNew {
		return f, nil, false, nil
	}
	if len(m.Data) < 4 {
		return f, nil, false, errShort("nfgenmsg")
	}
	if top, err = Attrs(m.Data[4:]); err != nil {
		return f, nil, false, err
	}
	t, err := Attrs(top[ctaTupleOrig])
	if err != nil {
		return f, nil, false, err
	}
	ip, err := Attrs(t[ctaTupleIP])
	if err != nil {
		return f, nil, false, err
	}
	pr, err := Attrs(t[ctaTupleProt])
	if err != nil {
		return f, nil, false, err
	}
	d, ok := ip[ctaIPv4Dst]
	if !ok {
		d = ip[ctaIPv6Dst]
	}
	f.Dst, ok = netip.AddrFromSlice(d)
	mark, marked := top[ctaMark]
	if !ok || len(pr[ctaProtoNum]) != 1 || pr[ctaProtoNum][0] != ipprotoTCP || len(pr[ctaDstPort]) != 2 ||
		(marked && len(mark) != 4) {
		return f, top, false, nil
	}
	f.Port = binary.BigEndian.Uint16(pr[ctaDstPort])
	if marked {
		f.Mark = binary.BigEndian.Uint32(mark)
	}
	return f, top, true, nil
}

// CTFlows returns the TCP entries of a conntrack dump (CTDumpReq).
func CTFlows(msgs []Msg) ([]Flow, error) {
	var out []Flow
	for _, m := range msgs {
		f, _, ok, err := ctFlow(m)
		if err != nil {
			return nil, err
		}
		if ok {
			out = append(out, f)
		}
	}
	return out, nil
}

// CTDeleteReqs returns one delete request per TCP entry whose original direction goes to dst:port with conntrack mark
// mark: the revocation that cuts one broker's established flows (Appendix B). Another broker's flow to the same
// address carries its own mark and the host's none, so they stay. A request names its entry by tuple and id, so an
// entry that took the tuple after the dump is not deleted.
func CTDeleteReqs(seq uint32, msgs []Msg, dst netip.Addr, port uint16, mark uint32) ([][]byte, error) {
	var out [][]byte
	for _, m := range msgs {
		f, top, ok, err := ctFlow(m)
		if err != nil {
			return nil, err
		}
		if !ok || f != (Flow{dst, port, mark}) {
			continue
		}
		b := Nest(nfgen(dst), ctaTupleOrig, top[ctaTupleOrig])
		if z, ok := top[ctaZone]; ok {
			b = Attr(b, ctaZone, z)
		}
		if id, ok := top[ctaID]; ok {
			b = Attr(b, ctaID, id)
		}
		seq++
		out = append(out, Encode(ctDelete, FRequest|FAck, seq, b))
	}
	return out, nil
}
