package attach

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"io"
	"testing"
)

// packObj is one object of a test pack: a blob (3), or an OFS_DELTA (6) or REF_DELTA (7) whose delta copies 4 base
// bytes, then inserts body in chunks of at most 127 bytes, as git cuts an insert.
type packObj struct {
	typ  byte
	body []byte
}

// data is what the object's stream inflates to.
func (o packObj) data() []byte {
	if o.typ < 6 {
		return o.body
	}
	b := binary.AppendUvarint(binary.AppendUvarint(nil, 4), uint64(4+len(o.body)))
	b = append(b, 0x90, 4) // copy 4 bytes from offset 0
	for rest := o.body; len(rest) > 0; rest = rest[min(len(rest), 127):] {
		b = append(append(b, byte(min(len(rest), 127))), rest[:min(len(rest), 127)]...)
	}
	return b
}

// packOf is a git pack, v2, of objs, for an object id of idLen bytes. inPack reads no trailer checksum.
func packOf(idLen int, objs ...packObj) []byte {
	b := bytes.NewBufferString("PACK")
	binary.Write(b, binary.BigEndian, [2]uint32{2, uint32(len(objs))})
	for _, o := range objs {
		data := o.data()
		n := len(data)
		c := o.typ<<4 | byte(n&15)
		for n >>= 4; n > 0; n >>= 7 {
			b.WriteByte(c | 0x80)
			c = byte(n & 0x7f)
		}
		b.WriteByte(c)
		switch o.typ {
		case 6:
			b.WriteByte(1) // the base's offset back
		case 7:
			b.Write(make([]byte, idLen))
		}
		w := zlib.NewWriter(b)
		w.Write(data)
		w.Close()
	}
	b.Write(make([]byte, idLen))
	return b.Bytes()
}

// mem is a file in memory, all of it data.
type mem struct{ *bytes.Reader }

func memFile(b []byte) mem { return mem{bytes.NewReader(b)} }

func (m mem) NextData(off int64) (int64, int64, error) { return min(off, m.Size()), m.Size(), nil }

// fuzzPack is the longest input FuzzInPack takes.
// shortcut: a longer input only runs slower
const fuzzPack = 1 << 20

// holds: b, or what b inserts if it is a delta, holds the token.
func holds(b []byte) bool {
	return bytes.Contains(b, []byte(access)) || bytes.Contains(new(delta).inserts(nil, b), []byte(access))
}

// nested: a zlib stream that starts anywhere in the pack p holds the token. zlib stores what it cannot make smaller as it
// is. So an object whose data is a zlib stream can put that stream into the pack, and inPack reads it like an object's.
func nested(p []byte) bool {
	for i := range p {
		if z, err := zlib.NewReader(bytes.NewReader(p[i:])); err == nil {
			if b, _ := io.ReadAll(io.LimitReader(z, inflateCap)); holds(b) {
				return true
			}
		}
	}
	return false
}

// FuzzInPack: a session writes the packs that the post-attach scan reads in rootd, so inPack takes any bytes. It never
// panics, and in a pack that git reads, a token in a blob or in what a delta inserts is found, and only then, or if a zlib
// stream inside the object's data holds one: inPack reads every object as both.
func FuzzInPack(f *testing.F) {
	f.Add([]byte(nil), []byte(access))
	f.Add(packOf(20, packObj{3, []byte("x " + access)}), []byte("no token"))
	f.Add(packOf(32, packObj{3, []byte("base")}, packObj{6, bytes.Repeat([]byte(access), 9)}, packObj{7, []byte(access)}), []byte(access[:10]))
	for _, p := range hostilePacks() {
		if m, ok := p.f.(mem); ok && m.Len() <= fuzzPack {
			raw, _ := io.ReadAll(m)
			f.Add(raw, []byte(nil))
		}
	}
	m := newMatcher([]string{access})
	// every object of a pack counts against the inflate budget (#224), so with it at 4 MiB an input of any length
	// inflates at most that, and a body of 1 MiB still fits whole
	defer func(n int64) { inflateCap = n }(inflateCap)
	inflateCap = 4 << 20
	f.Fuzz(func(t *testing.T, raw, body []byte) {
		if len(raw)+len(body) > fuzzPack {
			return
		}
		m.left, m.near = inflateMax, nearMax // each input is a scan of its own: the inputs of a long run would use them up
		m.inPack(memFile(raw), inflateCap)
		for _, typ := range []byte{3, 6, 7} {
			o := packObj{typ, body}
			p := packOf(20, packObj{3, []byte("base")}, o)
			want := bytes.Contains(body, []byte(access)) || holds(o.data())
			if got, _ := m.inPack(memFile(p), inflateCap); got != want && !(got && nested(p)) {
				t.Fatalf("type %d object %q: found %v", typ, body, got)
			}
		}
	})
}
