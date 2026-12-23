package broker

import (
	"bufio"
	"compress/gzip"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"io"
	"math/bits"
)

// InflateBlocks and InflateBlockBytes bound a gzip body's deflate blocks by what they decode to (#506): past
// InflateBlocks blocks, the body must have decoded InflateBlockBytes bytes for each further block before it starts,
// or the decode fails with ErrInflate. A block costs its decoder work even when it decodes to nothing: a header to
// read and, for a dynamic block, new Huffman tables, about 3 µs here. So that work follows the decoded bytes, which
// the decode caps already limit: 32 MiB buys at most 12,288 blocks, about 40 ms. A bound on the bytes read can't do
// this: zeros cost a sender about one byte per KiB decoded, and real encoders write Huffman blocks almost as long as
// what they decode to. Their blocks are far longer than InflateBlockBytes: zlib at its default memory level, which git
// uses, ends a block after 16,383 symbols, and Go's compress/flate after 16,384, each symbol at least one byte; both
// store data that doesn't compress in blocks of up to 64 KiB. zlib set to a lower memory level writes shorter blocks:
// at level 5, 2,047 symbols, which reach the bound past about 16 MiB decoded. InflateBlocks covers a stream's last
// block and its flushes, and a body under 4 KiB never reaches the bound: no block is shorter than 10 bits.
const (
	InflateBlocks     = 4096
	InflateBlockBytes = 4096
)

// ErrInflate is a gzip body whose deflate blocks reach the bound of InflateBlocks and InflateBlockBytes.
var ErrInflate = errors.New("gzip body: more deflate blocks than its decoded bytes allow")

var errCorrupt = errors.New("gzip body: corrupt deflate data")

// Gunzip decodes r's first gzip member (RFC 1952), as ReadBody and the git service do. It accepts, decodes and fails
// as compress/gzip does with Multistream(false), but inflates with its own decoder: one that counts the stream's
// deflate blocks against InflateBlocks and InflateBlockBytes, and builds each block's Huffman tables in place, so a
// block allocates nothing. compress/flate allocates new link tables for each dynamic block whose codes pass 9 bits,
// up to about 36 KiB. Gunzip reads the gzip header before it returns, and a header that doesn't parse is its error.
func Gunzip(r io.Reader) (io.Reader, error) {
	z := &inflater{}
	if br, ok := r.(byteReader); ok {
		z.reset(br)
	} else {
		z.reset(bufio.NewReader(r))
	}
	if err := z.header(); err != nil {
		return nil, err
	}
	return z, nil
}

// Unzlib decodes zlib streams (RFC 1950), one after another, with Gunzip's decoder and its bound on deflate blocks. The
// attach token scan reads a workspace's git objects with it (#760): every stream decodes in the same tables, so an
// object allocates nothing, however many a pack holds. It accepts, decodes and fails as compress/zlib does, except that
// it takes any checksum, since the scan looks for a token in a damaged object too and goes on to the ones after it, and
// no preset dictionary, not even an empty one, since git takes none.
type Unzlib struct {
	z   inflater
	r   *bufio.Reader
	err error // Read's error, which sticks
}

// Reset starts the stream at r and reads its header. No Read takes a byte of r past the stream's end.
func (u *Unzlib) Reset(r *bufio.Reader) error {
	u.z.reset(r)
	u.r, u.err = r, nil
	cmf, err := r.ReadByte()
	if err != nil {
		return noEOF(err)
	}
	flg, err := r.ReadByte()
	if err != nil {
		return noEOF(err)
	}
	if cmf&0x0f != 8 || cmf>>4 > 7 || (uint(cmf)<<8|uint(flg))%31 != 0 {
		return zlib.ErrHeader
	}
	if flg&0x20 != 0 {
		return zlib.ErrDictionary
	}
	return nil
}

// Read hands out decoded bytes. Past the last block it reads the checksum: then io.EOF.
func (u *Unzlib) Read(p []byte) (int, error) {
	if u.err != nil {
		return 0, u.err
	}
	n, err := u.z.inflate(p)
	if err == io.EOF {
		if _, serr := u.r.Discard(4); serr != nil {
			err = noEOF(serr)
		}
	}
	u.err = err
	return n, err
}

// Blocks is how many deflate blocks of the stream Read has started. A block costs its decode work even when it holds
// nothing.
func (u *Unzlib) Blocks() int64 { return u.z.blocks }

type byteReader interface {
	io.Reader
	io.ByteReader
}

const (
	window   = 1 << 15 // deflate's history (RFC 1951 2)
	maxLit   = 286     // literal/length codes a stream may use; the fixed code has 288
	maxDist  = 30      // distance codes
	fastBits = 9       // a table lookup decodes a code up to this long; a longer one takes a short search
)

// inflater is one gzip member's decode. Its structure follows compress/flate's, step by step, so that it reads the
// same bytes and hands out the same output, then the same error, at the same points: ReadBody's answers stay those of
// compress/gzip.
type inflater struct {
	r  byteReader
	b  uint32 // input bits not yet used, the next one lowest
	nb uint   // how many bits b holds

	lit, dist huffman  // a dynamic block's codes
	hl, hd    *huffman // the codes in use; hd is nil for the fixed distance code
	lens      [maxLit + maxDist]uint8

	hist    [window]byte // the last window bytes decoded, a ring
	wr, rd  int          // where the next byte decoded goes, and how far hist has been handed out
	full    bool         // the ring has wrapped: all of hist is history
	flushed int64        // bytes handed out of hist

	step     func(*inflater) // the next step of the decode
	final    bool            // the block being decoded is the last
	copyLen  int             // bytes of a match still to copy, at copyDist back
	copyDist int
	stored   int    // bytes of a stored block still to copy
	blocks   int64  // blocks started
	toRead   []byte // decoded bytes for the next Read
	err      error  // the decode's error, io.EOF past the last block

	crc, size uint32 // of the decoded bytes, for the gzip trailer
	gzErr     error  // Read's error, which sticks
}

// reset starts the deflate stream at r. hist and the tables keep what the last stream left: a match can't reach past
// this stream's first byte, and a dynamic block writes its tables before it reads them.
func (z *inflater) reset(r byteReader) {
	z.r, z.b, z.nb = r, 0, 0
	z.wr, z.rd, z.full, z.flushed = 0, 0, false, 0
	z.step, z.final, z.copyLen, z.stored, z.blocks = (*inflater).nextBlock, false, 0, 0, 0
	z.toRead, z.err = nil, nil
}

// Read hands out decoded bytes. Past the last block it checks the gzip trailer: then io.EOF, or gzip.ErrChecksum.
func (z *inflater) Read(p []byte) (int, error) {
	if z.gzErr != nil {
		return 0, z.gzErr
	}
	n, err := z.inflate(p)
	z.crc = crc32.Update(z.crc, crc32.IEEETable, p[:n])
	z.size += uint32(n)
	if err != io.EOF {
		z.gzErr = err
		return n, err
	}
	var t [8]byte
	if _, err := io.ReadFull(z.r, t[:]); err != nil {
		z.gzErr = noEOF(err)
		return n, z.gzErr
	}
	if binary.LittleEndian.Uint32(t[:4]) != z.crc || binary.LittleEndian.Uint32(t[4:]) != z.size {
		z.gzErr = gzip.ErrChecksum
		return n, z.gzErr
	}
	z.gzErr = io.EOF
	return n, io.EOF
}

// header reads the gzip header as compress/gzip does: the magic and deflate method, then an extra field, a name and a
// comment of at most 511 bytes each, and the header CRC, by its flags.
func (z *inflater) header() error {
	var h [16]byte
	if _, err := io.ReadFull(z.r, h[:10]); err != nil {
		return err
	}
	if h[0] != 0x1f || h[1] != 0x8b || h[2] != 8 {
		return gzip.ErrHeader
	}
	flg := h[3]
	sum := crc32.ChecksumIEEE(h[:10])
	if flg&4 != 0 { // FEXTRA
		if _, err := io.ReadFull(z.r, h[:2]); err != nil {
			return noEOF(err)
		}
		sum = crc32.Update(sum, crc32.IEEETable, h[:2])
		for n := int(binary.LittleEndian.Uint16(h[:2])); n > 0; {
			k := min(n, len(h))
			if _, err := io.ReadFull(z.r, h[:k]); err != nil {
				return noEOF(err)
			}
			sum = crc32.Update(sum, crc32.IEEETable, h[:k])
			n -= k
		}
	}
	for _, f := range []byte{8, 16} { // FNAME, FCOMMENT
		for i := 0; flg&f != 0; i++ {
			if i >= 512 {
				return gzip.ErrHeader
			}
			c, err := z.r.ReadByte()
			if err != nil {
				return noEOF(err)
			}
			h[0] = c
			sum = crc32.Update(sum, crc32.IEEETable, h[:1])
			if c == 0 {
				break
			}
		}
	}
	if flg&2 != 0 { // FHCRC
		if _, err := io.ReadFull(z.r, h[:2]); err != nil {
			return noEOF(err)
		}
		if binary.LittleEndian.Uint16(h[:2]) != uint16(sum) {
			return gzip.ErrHeader
		}
	}
	return nil
}

// inflate decodes into p, as compress/flate's Read does: it hands out hist's bytes each time the ring fills, an empty
// stored block passes or the stream ends, and an error with the last bytes decoded before it.
func (z *inflater) inflate(p []byte) (int, error) {
	for {
		if len(z.toRead) > 0 {
			n := copy(p, z.toRead)
			z.toRead = z.toRead[n:]
			if len(z.toRead) == 0 {
				return n, z.err
			}
			return n, nil
		}
		if z.err != nil {
			return 0, z.err
		}
		z.step(z)
		if z.err != nil && len(z.toRead) == 0 {
			z.flush()
		}
	}
}

// flush hands out what hist holds past rd.
func (z *inflater) flush() {
	z.toRead = z.hist[z.rd:z.wr]
	z.flushed += int64(z.wr - z.rd)
	z.rd = z.wr
	if z.wr == window {
		z.wr, z.rd, z.full = 0, 0, true
	}
}

// nextBlock starts a block (RFC 1951 3.2.3), within the bound on blocks.
func (z *inflater) nextBlock() {
	z.blocks++
	if over := z.blocks - InflateBlocks; over > 0 && over > (z.flushed+int64(z.wr-z.rd))/InflateBlockBytes {
		z.err = ErrInflate
		return
	}
	if z.err = z.need(3); z.err != nil {
		return
	}
	z.final = z.b&1 == 1
	typ := z.b >> 1 & 3
	z.b >>= 3
	z.nb -= 3
	switch typ {
	case 0:
		z.storedBlock()
	case 1:
		z.hl, z.hd = fixedLit, nil
		z.huffmanBlock()
	case 2:
		if z.err = z.readCodes(); z.err == nil {
			z.hl, z.hd = &z.lit, &z.dist
			z.huffmanBlock()
		}
	default:
		z.err = errCorrupt
	}
}

func (z *inflater) finishBlock() {
	if z.final {
		if z.wr > z.rd {
			z.flush()
		}
		z.err = io.EOF
	}
	z.step = (*inflater).nextBlock
}

// need reads bytes until b holds at least n bits.
func (z *inflater) need(n uint) error {
	for z.nb < n {
		c, err := z.r.ReadByte()
		if err != nil {
			return noEOF(err)
		}
		z.b |= uint32(c) << z.nb
		z.nb += 8
	}
	return nil
}

// take uses n bits of b, which holds them.
func (z *inflater) take(n uint) uint32 {
	v := z.b & (1<<n - 1)
	z.b >>= n
	z.nb -= n
	return v
}

// storedBlock starts a stored block (RFC 1951 3.2.4): the rest of the current byte is dropped.
func (z *inflater) storedBlock() {
	z.b, z.nb = 0, 0
	var h [4]byte
	if _, err := io.ReadFull(z.r, h[:]); err != nil {
		z.err = noEOF(err)
		return
	}
	n := binary.LittleEndian.Uint16(h[:2])
	if binary.LittleEndian.Uint16(h[2:]) != ^n {
		z.err = errCorrupt
		return
	}
	if n == 0 {
		z.flush()
		z.finishBlock()
		return
	}
	z.stored = int(n)
	z.storedData()
}

func (z *inflater) storedData() {
	buf := z.hist[z.wr:]
	if len(buf) > z.stored {
		buf = buf[:z.stored]
	}
	n, err := io.ReadFull(z.r, buf)
	z.stored -= n
	z.wr += n
	if err != nil {
		z.err = noEOF(err)
		return
	}
	if z.wr == window || z.stored > 0 {
		z.flush()
		z.step = (*inflater).storedData
		return
	}
	z.finishBlock()
}

// clOrder is the order of a dynamic block's code length code lengths (RFC 1951 3.2.7).
var clOrder = [19]uint8{16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15}

// readCodes reads a dynamic block's codes (RFC 1951 3.2.7), the code length code in z.lit while it lasts.
func (z *inflater) readCodes() error {
	if err := z.need(14); err != nil {
		return err
	}
	nlit := int(z.take(5)) + 257
	if nlit > maxLit {
		return errCorrupt
	}
	ndist := int(z.take(5)) + 1
	if ndist > maxDist {
		return errCorrupt
	}
	nclen := int(z.take(4)) + 4
	var cl [19]uint8
	for i := range nclen {
		if err := z.need(3); err != nil {
			return err
		}
		cl[clOrder[i]] = uint8(z.take(3))
	}
	if !z.lit.init(cl[:]) {
		return errCorrupt
	}
	n := nlit + ndist
	for i := 0; i < n; {
		x, err := z.sym(&z.lit)
		if err != nil {
			return err
		}
		if x < 16 {
			z.lens[i] = uint8(x)
			i++
			continue
		}
		rep, nb, l := 3, uint(2), uint8(0) // 16: the last length, 3 to 6 times
		switch x {
		case 16:
			if i == 0 {
				return errCorrupt
			}
			l = z.lens[i-1]
		case 17: // zeros, 3 to 10 times
			nb = 3
		default: // 18: zeros, 11 to 138 times
			rep, nb = 11, 7
		}
		if err := z.need(nb); err != nil {
			return err
		}
		rep += int(z.take(nb))
		if i+rep > n {
			return errCorrupt
		}
		for range rep {
			z.lens[i] = l
			i++
		}
	}
	if !z.lit.init(z.lens[:nlit]) || !z.dist.init(z.lens[nlit:n]) {
		return errCorrupt
	}
	// compress/flate reads at least the end-of-block code's length before each symbol: every block ends with it
	z.lit.min = max(z.lit.min, uint(z.lens[256]))
	return nil
}

// Each length code's base and extra bits, from 257, and each distance code's (RFC 1951 3.2.5).
var (
	lenBase   = [29]uint16{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258}
	lenExtra  = [29]uint8{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	distBase  = [30]uint16{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
	distExtra = [30]uint8{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
)

// huffmanBlock decodes a block's symbols up to its end, or until hist fills: then it hands hist out and goes on from
// there at the next step, inside a match if it must.
func (z *inflater) huffmanBlock() {
	for {
		if z.copyLen > 0 {
			z.copyLen -= z.copyBack(z.copyDist, z.copyLen)
			if z.wr == window || z.copyLen > 0 {
				z.flush()
				z.step = (*inflater).huffmanBlock
				return
			}
		}
		v, err := z.sym(z.hl)
		if err != nil {
			z.err = err
			return
		}
		switch {
		case v < 256:
			z.hist[z.wr] = byte(v)
			z.wr++
			if z.wr == window {
				z.flush()
				z.step = (*inflater).huffmanBlock
				return
			}
			continue
		case v == 256:
			z.finishBlock()
			return
		case v >= maxLit:
			z.err = errCorrupt
			return
		}
		length := int(lenBase[v-257])
		if n := uint(lenExtra[v-257]); n > 0 {
			if z.err = z.need(n); z.err != nil {
				return
			}
			length += int(z.take(n))
		}
		var d int
		if z.hd == nil { // the fixed distance code: 5 bits, highest first
			if z.err = z.need(5); z.err != nil {
				return
			}
			d = int(bits.Reverse8(uint8(z.take(5)) << 3))
		} else if d, z.err = z.sym(z.hd); z.err != nil {
			return
		}
		if d >= maxDist {
			z.err = errCorrupt
			return
		}
		dist := int(distBase[d])
		if n := uint(distExtra[d]); n > 0 {
			if z.err = z.need(n); z.err != nil {
				return
			}
			dist += int(z.take(n))
		}
		if !z.full && dist > z.wr { // before the stream's first byte
			z.err = errCorrupt
			return
		}
		z.copyLen, z.copyDist = length, dist
	}
}

// copyBack copies up to length bytes from dist back into hist, as far as its end, and returns how many it copied.
func (z *inflater) copyBack(dist, length int) int {
	dst, end := z.wr, min(z.wr+length, window)
	src := dst - dist
	if src < 0 { // the match starts in the ring's older end
		dst += copy(z.hist[dst:end], z.hist[src+window:])
		src = 0
	}
	for dst < end { // an overlapping match repeats what it copied
		dst += copy(z.hist[dst:end], z.hist[src:dst])
	}
	n := dst - z.wr
	z.wr = dst
	return n
}

// huffman is a canonical Huffman code (RFC 1951 3.2.2) in tables of fixed size, which init rebuilds in place.
type huffman struct {
	min   uint                  // bits sym reads first: the shortest code's length, or more
	max   int                   // the longest code's length
	fast  [1 << fastBits]uint16 // by the next fastBits bits: symbol<<4 | length for a code that short, else 0
	count [16]uint16            // codes of each length
	first [16]uint16            // each length's first code
	index [16]uint16            // where each length's codes start in syms
	syms  [288]uint16           // the symbols in code order
}

// init builds h from code lengths, and accepts what compress/flate accepts: a complete code, a code of one 1-bit
// symbol, or none. A symbol never reads from an empty code, or from the missing half of the 1-bit one.
func (h *huffman) init(lengths []uint8) bool {
	var count [16]uint16
	lo, hi := 0, 0
	for _, n := range lengths {
		if n != 0 {
			if lo == 0 || int(n) < lo {
				lo = int(n)
			}
			hi = max(hi, int(n))
			count[n]++
		}
	}
	h.min, h.max, h.count = uint(lo), hi, count
	h.fast = [1 << fastBits]uint16{}
	if hi == 0 {
		return true
	}
	code := 0
	for l := lo; l <= hi; l++ {
		code = code<<1 + int(count[l])
	}
	if code != 1<<hi && !(code == 1 && hi == 1) {
		return false
	}
	var next [16]uint16
	for l, c, i := 1, 0, 0; l < 16; l++ {
		c = (c + int(count[l-1])) << 1
		h.first[l], h.index[l], next[l] = uint16(c), uint16(i), uint16(c)
		i += int(count[l])
	}
	pos := h.index
	for s, n := range lengths {
		if n == 0 {
			continue
		}
		h.syms[pos[n]] = uint16(s)
		pos[n]++
		if n <= fastBits {
			e := uint16(s)<<4 | uint16(n)
			for i := bits.Reverse16(next[n]) >> (16 - n); i < 1<<fastBits; i += 1 << n {
				h.fast[i] = e
			}
		}
		next[n]++
	}
	return true
}

// sym reads one symbol of h, as compress/flate does: at least h.min bits, then a byte at a time until b holds the
// whole code, so it never reads a byte past the stream's end.
func (z *inflater) sym(h *huffman) (int, error) {
	n := h.min
	for {
		if err := z.need(n); err != nil {
			return 0, err
		}
		e := h.fast[z.b&(1<<fastBits-1)]
		s, l := int(e>>4), uint(e&15)
		if e == 0 { // longer than fastBits, or no code. Bits b lacks read as zeros: a code longer than nb waits for more
			code := uint(bits.Reverse16(uint16(z.b))) >> 1 // the next 15 bits, the first highest
			for k := fastBits + 1; k <= h.max; k++ {
				if d := code>>(15-k) - uint(h.first[k]); d < uint(h.count[k]) {
					s, l = int(h.syms[uint(h.index[k])+d]), uint(k)
					break
				}
			}
			if l == 0 {
				return 0, errCorrupt
			}
		}
		if l <= z.nb {
			z.take(l)
			return s, nil
		}
		n = l
	}
}

// fixedLit is the fixed literal/length code (RFC 1951 3.2.6).
var fixedLit = func() *huffman {
	var l [288]uint8
	for s := range l {
		l[s] = 8
		switch {
		case s >= 144 && s < 256:
			l[s] = 9
		case s >= 256 && s < 280:
			l[s] = 7
		}
	}
	h := new(huffman)
	h.init(l[:])
	return h
}()

// noEOF is err, but an input that ends inside the stream is io.ErrUnexpectedEOF.
func noEOF(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
