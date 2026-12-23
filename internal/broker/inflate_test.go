package broker

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math/rand/v2"
	"slices"
	"testing"
	"testing/iotest"
	"time"

	"agentbox/internal/broker/brokertest"
)

// Gunzip accepts, decodes and fails as compress/gzip does with Multistream(false) (#506): on what encoders write, on
// streams made to break each rule of RFC 1951 and 1952, and on thousands of random corruptions of them. The bytes
// before an error match too, and so does what a read capped at about the decoded size gets, as ReadBody reads: the
// cap, or the error that the last byte brings. Unzlib does the same against compress/zlib on the deflate data of each
// (#760), one stream after another in one decoder.
func TestGunzipMatchesGzip(t *testing.T) {
	text := bytes.Repeat([]byte("want 0123456789abcdef0123456789abcdef01234567 multi_ack side-band-64k ofs-delta\n"), 2000)
	rnd := rand.New(rand.NewPCG(1, 2))
	noise := make([]byte, 300<<10)
	for i := range noise {
		noise[i] = byte(rnd.Uint32())
	}
	var valid [][]byte
	for _, data := range [][]byte{nil, []byte("hi"), text[:1000], text, noise, make([]byte, 100<<10), append(noise[:5000:5000], text...)} {
		for _, level := range []int{gzip.HuffmanOnly, gzip.NoCompression, gzip.BestSpeed, 5, gzip.BestCompression} {
			for _, flush := range []int{0, 1000, 16 << 10} {
				valid = append(valid, gz(t, data, level, flush, gzip.Header{}))
			}
		}
	}
	h := gzip.Header{Name: "body.json", Comment: "a comment", Extra: []byte("extra field")}
	valid = append(valid, gz(t, text[:3000], 6, 0, h))
	plain := gz(t, text[:3000], 6, 0, gzip.Header{})
	two := append(gz(t, []byte("one"), 6, 0, gzip.Header{}), gz(t, []byte("two"), 6, 0, gzip.Header{})...)
	valid = append(valid, two, append(slicesClone(plain), "trailing bytes"...))
	for _, b := range valid {
		matchGzip(t, b)
	}
	// zlib headers cut short, with a wrong check, method or window size, and one that names a dictionary
	for _, h := range [][]byte{nil, {0x78}, {0x78, 0x9d}, {0x79, 0x18}, {0x88, 0x1c}, {0x78, 0xbb}} {
		matchZlib(t, append(slicesClone(h), plain[10:]...))
		matchZlib(t, h)
	}

	// the gzip header and trailer
	withFlags := func(flg byte, extra ...byte) []byte {
		b := append([]byte{0x1f, 0x8b, 8, flg, 0, 0, 0, 0, 0, 0xff}, extra...)
		return append(b, plain[10:]...)
	}
	hcrc := func(name string) []byte {
		hd := append([]byte{0x1f, 0x8b, 8, 8 | 2, 0, 0, 0, 0, 0, 0xff}, name...)
		hd = append(hd, 0)
		return binary.LittleEndian.AppendUint16(hd, uint16(crc32.ChecksumIEEE(hd)))
	}
	for _, b := range [][]byte{
		nil, plain[:5], plain[:10], {0x1f, 0x8c, 8, 0, 0, 0, 0, 0, 0, 0}, {0x1f, 0x8b, 7, 0, 0, 0, 0, 0, 0, 0},
		withFlags(0xe0), // reserved flags: compress/gzip ignores them
		withFlags(8, append(bytes.Repeat([]byte("n"), 511), 0)...), withFlags(8, append(bytes.Repeat([]byte("n"), 512), 0)...),
		withFlags(16, append(bytes.Repeat([]byte("c"), 511), 0)...), withFlags(16, bytes.Repeat([]byte("c"), 600)...),
		withFlags(4, 3, 0, 'x', 'y', 'z'), withFlags(4, 0xff, 0xff), withFlags(8), withFlags(2, 0, 0),
		append(hcrc("ok"), plain[10:]...), append(hcrc("ok")[:14], 0, 0, 0, 0),
		plain[:len(plain)-1], plain[:len(plain)-8],
		append(plain[:len(plain)-8:len(plain)-8], 0, 0, 0, 0, 0, 0, 0, 0),
		append(plain[:len(plain)-4:len(plain)-4], 1, 0, 0, 0),
	} {
		matchGzip(t, b)
	}

	// deflate streams that break a rule, each in a gzip member
	fixed := func(w *bitw) { w.put(1, 1); w.put(1, 2) } // BFINAL, fixed codes
	lit := func(w *bitw, c byte) {                      // a literal of the fixed code
		if c < 144 {
			w.code(0x30+uint32(c), 8)
		} else {
			w.code(0x190+uint32(c)-144, 9)
		}
	}
	eob := func(w *bitw) { w.code(0, 7) }
	dynamic := func(w *bitw, hlit, hdist, hclen uint32, cl []uint32) {
		w.put(1, 1)
		w.put(2, 2)
		w.put(hlit, 5)
		w.put(hdist, 5)
		w.put(hclen, 4)
		for _, l := range cl {
			w.put(l, 3)
		}
	}
	for name, f := range map[string]func(w *bitw){
		"literals":         func(w *bitw) { fixed(w); lit(w, 'a'); lit(w, 200); eob(w) },
		"symbol 286":       func(w *bitw) { fixed(w); lit(w, 'a'); w.code(0xc6, 8); eob(w) },
		"symbol 287":       func(w *bitw) { fixed(w); lit(w, 'a'); w.code(0xc7, 8); eob(w) },
		"distance code 30": func(w *bitw) { fixed(w); lit(w, 'a'); w.code(1, 7); w.code(30, 5); eob(w) },
		"distance 1":       func(w *bitw) { fixed(w); lit(w, 'a'); w.code(1, 7); w.code(0, 5); eob(w) },
		"distance 2 of 1":  func(w *bitw) { fixed(w); lit(w, 'a'); w.code(1, 7); w.code(1, 5); eob(w) },
		"a match first":    func(w *bitw) { fixed(w); w.code(1, 7); w.code(0, 5); eob(w) },
		"length 258":       func(w *bitw) { fixed(w); lit(w, 'a'); w.code(0xc5, 8); w.code(0, 5); eob(w) },
		"no final block":   func(w *bitw) { w.put(0, 1); w.put(1, 2); lit(w, 'a'); eob(w) },
		"reserved type":    func(w *bitw) { w.put(1, 1); w.put(3, 2) },
		"stored": func(w *bitw) {
			w.put(1, 1)
			w.put(0, 2)
			w.align()
			w.put(2, 16)
			w.put(0xfffd, 16)
			w.put('o', 8)
			w.put('k', 8)
		},
		"stored NLEN": func(w *bitw) {
			w.put(1, 1)
			w.put(0, 2)
			w.align()
			w.put(2, 16)
			w.put(0xfffe, 16)
			w.put('o', 8)
			w.put('k', 8)
		},
		"stored short": func(w *bitw) {
			w.put(1, 1)
			w.put(0, 2)
			w.align()
			w.put(9, 16)
			w.put(0xfff6, 16)
			w.put('o', 8)
		},
		"empty stored": func(w *bitw) {
			w.put(0, 1)
			w.put(0, 2)
			w.align()
			w.put(0, 16)
			w.put(0xffff, 16)
			fixed(w)
			eob(w)
		},
		"HLIT 287": func(w *bitw) { dynamic(w, 30, 0, 0, []uint32{0, 0, 0, 0}) },
		"HDIST 31": func(w *bitw) { dynamic(w, 0, 30, 0, []uint32{0, 0, 0, 0}) },
		// code length codes: 18 and 0 of one bit each is complete, and one bit decodes 257 lengths, then 1
		"no code lengths": func(w *bitw) { dynamic(w, 0, 0, 0, []uint32{0, 0, 0, 0}) },
		"one code length": func(w *bitw) { dynamic(w, 0, 0, 0, []uint32{0, 0, 1, 0}); w.code(0, 1) },
		"oversubscribed":  func(w *bitw) { dynamic(w, 0, 0, 0, []uint32{1, 1, 1, 0}) },
		// two code length codes of one bit: the lower symbol gets "0"
		"repeat first": func(w *bitw) { dynamic(w, 0, 0, 0, []uint32{1, 0, 0, 1}); w.code(1, 1) },
		"repeat past end": func(w *bitw) {
			dynamic(w, 0, 0, 0, []uint32{0, 0, 1, 1})
			for range 3 {
				w.code(1, 1) // 18: 138 zeros
				w.put(127, 7)
			}
		},
		// 257 literal/length lengths and 1 distance length, from code length codes 1 ("0") and 18 ("1"):
		// end-of-block is the literal code's one code, of 1 bit, and so is the distance code's
		"one literal code": func(w *bitw) {
			dynamic(w, 0, 0, 14, []uint32{0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
			w.code(1, 1)
			w.put(127, 7) // 138 zeros
			w.code(1, 1)
			w.put(107, 7) // 118 zeros: 256 so far
			w.code(0, 1)  // end-of-block's length, 1
			w.code(0, 1)  // the distance code's, 1
			w.code(0, 1)  // end-of-block
		},
		"one literal code, other half": func(w *bitw) {
			dynamic(w, 0, 0, 14, []uint32{0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1})
			w.code(1, 1)
			w.put(127, 7)
			w.code(1, 1)
			w.put(107, 7)
			w.code(0, 1)
			w.code(0, 1)
			w.code(1, 1) // the half of the code it lacks
		},
	} {
		var w bitw
		f(&w)
		w.align()
		b := append([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff}, w.b...)
		b = append(b, 0, 0, 0, 0, 0, 0, 0, 0)
		ours, oerr := io.ReadAll(mustGunzip(t, b))
		theirs, terr := io.ReadAll(stdGunzip(b))
		if !bytes.Equal(ours, theirs) || (oerr == nil) != (terr == nil) {
			t.Errorf("%s: %q, %v; compress/gzip %q, %v", name, ours, oerr, theirs, terr)
		}
		// with the trailer it decodes to, so a stream it accepts reaches EOF
		if terr == gzip.ErrChecksum {
			b = binary.LittleEndian.AppendUint32(b[:len(b)-8], crc32.ChecksumIEEE(theirs))
			matchGzip(t, binary.LittleEndian.AppendUint32(b, uint32(len(theirs))))
		}
	}

	// every cut, and random corruptions, of a few small bodies
	small := [][]byte{gz(t, text[:1500], 9, 0, gzip.Header{}), gz(t, text[:700], gzip.HuffmanOnly, 300, h),
		gz(t, noise[:600], 1, 0, gzip.Header{}), gz(t, []byte("aaaaaaaaaabbbbbbbbbbaaaaaaaaaa"), 9, 0, gzip.Header{}),
		brokertest.EmptyBlocksAfter(text[:500], 800)}
	for _, b := range small {
		for n := range len(b) {
			matchGzip(t, b[:n])
		}
		for range 3000 {
			c := slicesClone(b)
			for range 1 + rnd.IntN(3) {
				switch i := rnd.IntN(len(c)); rnd.IntN(3) {
				case 0:
					c[i] ^= 1 << rnd.IntN(8)
				case 1:
					c[i] = byte(rnd.Uint32())
				default:
					c = append(c[:i:i], c[i+1:]...)
				}
			}
			matchGzip(t, c)
		}
	}
}

// matchZlib fails t unless Unzlib, which has read other streams before, and compress/zlib read z alike and leave the same
// bytes after its stream unread. A checksum alone may differ: Unzlib checks none.
func matchZlib(t *testing.T, z []byte) {
	t.Helper()
	obr, tbr := bufio.NewReader(bytes.NewReader(z)), bufio.NewReader(bytes.NewReader(z))
	oerr := unzlib.Reset(obr)
	zr, terr := zlib.NewReader(tbr)
	if (oerr == nil) != (terr == nil) {
		t.Fatalf("% x: zlib header %v; compress/zlib %v", z[:min(len(z), 8)], oerr, terr)
	}
	if oerr != nil {
		return
	}
	ours, oerr := io.ReadAll(&unzlib)
	theirs, terr := io.ReadAll(zr)
	if terr == zlib.ErrChecksum {
		terr = nil
	}
	orest, _ := io.ReadAll(obr)
	trest, _ := io.ReadAll(tbr)
	if !bytes.Equal(ours, theirs) || (oerr == nil) != (terr == nil) || oerr == nil && len(orest) != len(trest) {
		t.Fatalf("%d bytes of zlib: %d decoded, %v, %d left; compress/zlib %d, %v, %d", len(z), len(ours), oerr, len(orest), len(theirs), terr, len(trest))
	}
}

var unzlib Unzlib // matchZlib's

// matchGzip fails t unless Gunzip and compress/gzip read b alike, also when b comes through a reader without
// ReadByte, and under a cap near the decoded size; and unless Unzlib and compress/zlib do on its deflate data.
func matchGzip(t *testing.T, b []byte) {
	t.Helper()
	if len(b) >= 10 && b[3] == 0 {
		matchZlib(t, append([]byte{0x78, 0x9c}, b[10:]...)) // gzip's trailer in place of the checksum
	}
	zr, oerr := Gunzip(bytes.NewReader(b))
	_, terr := gzip.NewReader(bytes.NewReader(b))
	if (oerr == nil) != (terr == nil) {
		t.Fatalf("% x: header %v; compress/gzip %v", b[:min(len(b), 32)], oerr, terr)
	}
	if oerr != nil {
		return
	}
	ours, oerr := io.ReadAll(zr)
	theirs, terr := io.ReadAll(stdGunzip(b))
	if !bytes.Equal(ours, theirs) || (oerr == nil) != (terr == nil) || errors.Is(oerr, ErrInflate) {
		t.Fatalf("%d bytes: %d decoded, %v; compress/gzip %d, %v", len(b), len(ours), oerr, len(theirs), terr)
	}
	zr, _ = Gunzip(iotest.HalfReader(bytes.NewReader(b)))
	if ours, oerr = io.ReadAll(zr); !bytes.Equal(ours, theirs) || (oerr == nil) != (terr == nil) {
		t.Fatalf("%d bytes, read in halves: %d decoded, %v; compress/gzip %d, %v", len(b), len(ours), oerr, len(theirs), terr)
	}
	for _, max := range []int{len(theirs) - 2, len(theirs) - 1, len(theirs), 4096} {
		if max < 0 {
			continue
		}
		zr, _ = Gunzip(bytes.NewReader(b))
		ours, oerr = io.ReadAll(io.LimitReader(zr, int64(max)+1))
		theirs, terr := io.ReadAll(io.LimitReader(stdGunzip(b), int64(max)+1))
		if !bytes.Equal(ours, theirs) || (oerr == nil) != (terr == nil) {
			t.Fatalf("%d bytes, capped at %d: %d decoded, %v; compress/gzip %d, %v", len(b), max+1, len(ours), oerr, len(theirs), terr)
		}
	}
}

// Past InflateBlocks blocks, each further block needs InflateBlockBytes decoded before it, exactly; and blocks of
// nothing cost the decode no allocation, also after 31 MiB of zeros, which would give a bound on bytes 31 MiB of room.
// 4 MiB of them cost it at most brokertest.Refusal of CPU time: it reads none past the bound, and InflateBlocks of them
// at what one costs.
func TestGunzipBlockBound(t *testing.T) {
	read := func(b []byte) (int64, error) {
		zr, err := Gunzip(bytes.NewReader(b))
		if err != nil {
			return 0, err
		}
		return io.Copy(io.Discard, zr)
	}
	// each Flush with nothing pending writes one empty stored block, and Close the last block
	flushes := func(data []byte, n int) []byte {
		var z bytes.Buffer
		w := gzip.NewWriter(&z)
		if len(data) > 0 {
			w.Write(data)
			w.Flush() // data's block, and an empty one
			n -= 2
		}
		for range n - 1 {
			w.Flush()
		}
		w.Close()
		return z.Bytes()
	}
	data := make([]byte, 3*InflateBlockBytes)
	for _, c := range []struct {
		data   []byte
		blocks int
		err    error
	}{
		{nil, InflateBlocks, nil},
		{nil, InflateBlocks + 1, ErrInflate},
		{data, InflateBlocks + 3, nil},
		{data, InflateBlocks + 4, ErrInflate},
		{data[:len(data)-1], InflateBlocks + 3, ErrInflate},
	} {
		b := flushes(c.data, c.blocks)
		if n, err := read(b); err != c.err || err == nil && n != int64(len(c.data)) {
			t.Errorf("%d bytes in %d blocks: %d decoded, %v; want %v", len(c.data), c.blocks, n, err, c.err)
		}
		// Unzlib ends at the same block, and counts them (#760)
		if err := unzlib.Reset(bufio.NewReader(bytes.NewReader(brokertest.Zlib(b, c.data)))); err != nil {
			t.Fatal(err)
		}
		if n, err := io.Copy(io.Discard, &unzlib); err != c.err || err == nil && n != int64(len(c.data)) || unzlib.Blocks() != int64(c.blocks) {
			t.Errorf("%d bytes in %d blocks of zlib: %d decoded, %v, after %d blocks; want %v", len(c.data), c.blocks, n, err, unzlib.Blocks(), c.err)
		}
	}
	for _, z := range []int{0, 1 << 20, 31 << 20} {
		body := brokertest.EmptyBlocksAfter(make([]byte, z), 32<<20)
		var n int64
		var err error
		if a := allocs(func() { n, err = read(body) }); err != ErrInflate || n != int64(z) || a > 64<<10 {
			t.Errorf("%d MiB of zeros, then blocks of nothing: %d decoded, %v, %d KiB allocated", z>>20, n, err, a>>10)
		}
	}
	// what a block costs is the time between two reads of the body, 8 blocks each, at the median. A host that takes the CPU
	// away lengthens the few reads it falls in. A clock over the whole decode counts it all, and so does the process's
	// CPU time in a VM, whose kernel can't see it (#845)
	const blocks, size = 8, 1241 // the blocks' 9,928 bits end on a byte
	r := &laps{b: brokertest.EmptyBlocks(4 << 20), n: size}
	zr, err := Gunzip(r)
	if err != nil {
		t.Fatal(err)
	}
	n, err := io.Copy(io.Discard, zr)
	slices.Sort(r.took)
	block := r.took[len(r.took)/2] / blocks
	if n != 0 || err != ErrInflate || r.read > (InflateBlocks/blocks+1)*size || block*InflateBlocks > brokertest.Refusal {
		t.Errorf("4 MiB of blocks of nothing: %d decoded, %v, after %d bytes read, %v a block; %d blocks cost %v, want %v at most",
			n, err, r.read, block, InflateBlocks, block*InflateBlocks, brokertest.Refusal)
	}
}

// laps hands out b in reads of n bytes, and times how long its reader takes from one read to the next.
type laps struct {
	b       []byte
	n, read int
	end     time.Time
	took    []time.Duration
}

func (l *laps) Read(p []byte) (int, error) {
	if l.read > 0 {
		l.took = append(l.took, time.Since(l.end))
	}
	n := copy(p, l.b[:min(l.n, len(l.b))])
	if n == 0 {
		return 0, io.EOF
	}
	l.b, l.read, l.end = l.b[n:], l.read+n, time.Now()
	return n, nil
}

// gz is data gzipped at level, with a sync flush every flush bytes when flush > 0.
func gz(t *testing.T, data []byte, level, flush int, h gzip.Header) []byte {
	t.Helper()
	var z bytes.Buffer
	w, err := gzip.NewWriterLevel(&z, level)
	if err != nil {
		t.Fatal(err)
	}
	w.Header = h
	for len(data) > 0 {
		k := len(data)
		if flush > 0 {
			k = min(k, flush)
		}
		w.Write(data[:k])
		if flush > 0 {
			w.Flush()
		}
		data = data[k:]
	}
	w.Close()
	return z.Bytes()
}

func mustGunzip(t *testing.T, b []byte) io.Reader {
	t.Helper()
	zr, err := Gunzip(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	return zr
}

// stdGunzip is compress/gzip's reader of b's first member, or one that fails as it does.
func stdGunzip(b []byte) io.Reader {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return iotest.ErrReader(err)
	}
	zr.Multistream(false)
	return zr
}

func slicesClone(b []byte) []byte { return append([]byte(nil), b...) }

// bitw packs deflate's bits, least significant first.
type bitw struct {
	b   []byte
	acc uint32
	n   uint
}

// put writes the n low bits of v, as deflate writes header fields and extra bits.
func (w *bitw) put(v uint32, n uint) {
	w.acc |= v << w.n
	for w.n += n; w.n >= 8; w.n -= 8 {
		w.b = append(w.b, byte(w.acc))
		w.acc >>= 8
	}
}

// code writes an n-bit Huffman code, highest bit first.
func (w *bitw) code(c uint32, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.put(c>>uint(i)&1, 1)
	}
}

func (w *bitw) align() {
	if w.n > 0 {
		w.put(0, 8-w.n)
	}
}
