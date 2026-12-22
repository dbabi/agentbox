// Package brokertest holds test inputs for the brokers' request bodies. It is never part of a release.
package brokertest

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"hash/adler32"
	"hash/crc32"
	"runtime"
	"time"

	"golang.org/x/sys/unix"
)

// Refusal is how much CPU time a broker may spend to refuse EmptyBlocks of 4 MiB (#506): 100 ms, and a second under
// the race detector.
const Refusal = refusal

// Cost runs f 3 times, and gives the least CPU time a run took and the most bytes a run allocated (#506). The CPU time
// is the whole process's, user and system: the broker's work and the test's own side of the request. Other processes
// on a busy host don't add to it, as they add to the time on a clock: a busy CI runner took 107 ms by the clock to
// refuse 4 MiB of empty blocks. The least of 3 counts, as a GC cycle can land in any one run.
func Cost(f func()) (time.Duration, uint64) {
	var least time.Duration
	var most uint64
	for i := range 3 {
		var m0, m1 runtime.MemStats
		runtime.ReadMemStats(&m0)
		c := cpu()
		f()
		d := cpu() - c
		runtime.ReadMemStats(&m1)
		if i == 0 || d < least {
			least = d
		}
		most = max(most, m1.TotalAlloc-m0.TotalAlloc)
	}
	return least, most
}

// cpu is the CPU time the process has used so far.
func cpu() time.Duration {
	var ru unix.Rusage
	if err := unix.Getrusage(unix.RUSAGE_SELF, &ru); err != nil {
		panic(err) // RUSAGE_SELF and a valid pointer: getrusage has no other way to fail
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// EmptyBlocks is one gzip member of at least size bytes that decodes to nothing (#506): dynamic deflate blocks of
// about 155 bytes, each holding only its end-of-block code, then one empty fixed block that ends the stream. Each
// block's literal code reaches 15 bits under 137 of its 512 9-bit prefixes, so Go's compress/flate builds 137 link
// tables for each block, about 36 KiB, while it decodes no byte.
func EmptyBlocks(size int) []byte { return EmptyBlocksAfter(nil, size) }

// EmptyBlocksAfter is EmptyBlocks after data: one gzip member of at least size bytes that decodes to data, compressed
// at level 9 and flushed, and then holds only blocks of nothing. Zeros cost little to send: 31 MiB of them deflate to
// about 31 KiB, so a body of them has room for nearly size bytes of empty blocks.
func EmptyBlocksAfter(data []byte, size int) []byte {
	var w bitWriter
	w.b.Write([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff}) // the gzip header: deflate, no name, no mtime
	if len(data) > 0 {
		fw, _ := flate.NewWriter(&w.b, flate.BestCompression)
		fw.Write(data)
		fw.Flush() // its blocks, then an empty stored one, which ends on a byte: not the last
	}
	for w.b.Len()+len(eightBlocks) <= size { // the bits line up with bytes again after 8 blocks
		w.b.Write(eightBlocks)
	}
	for w.b.Len() < size {
		emptyBlock(&w)
	}
	w.bits(1, 1) // BFINAL
	w.bits(1, 2) // BTYPE: fixed codes
	w.bits(0, 7) // end of block
	w.flush()
	w.b.Write(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(data))) // the trailer: data's CRC-32 and size
	w.b.Write(binary.LittleEndian.AppendUint32(nil, uint32(len(data))))
	return w.b.Bytes()
}

// Zlib is gzip member b, from EmptyBlocksAfter(data, ...), as a zlib stream (RFC 1950), git's framing of an object
// (#760).
func Zlib(b, data []byte) []byte {
	z := append([]byte{0x78, 0x9c}, b[10:len(b)-8]...)
	return binary.BigEndian.AppendUint32(z, adler32.Checksum(data))
}

// emptyBlock writes a dynamic block that holds only its end-of-block code: 1,241 bits.
func emptyBlock(w *bitWriter) {
	w.bits(0, 1)  // BFINAL: more blocks follow
	w.bits(2, 2)  // BTYPE: dynamic codes
	w.bits(29, 5) // HLIT: 286 literal/length codes
	w.bits(1, 5)  // HDIST: 2 distance codes
	w.bits(15, 4) // HCLEN: all 19 code length codes
	// code length code lengths, in the order 16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15:
	// symbols 0-15 get 4 bits each, a complete code whose canonical code for symbol s is s itself
	for i := range 19 {
		w.bits(uint32(min(i/3, 1))*4, 3)
	}
	for _, l := range litLens {
		w.code(uint32(l), 4)
	}
	w.code(1, 4) // two distance codes of 1 bit each: complete
	w.code(1, 4)
	w.code(eob, 15)
}

// eightBlocks is 8 of emptyBlock's blocks, 1,241 bytes.
var eightBlocks = func() []byte {
	var w bitWriter
	for range 8 {
		emptyBlock(&w)
	}
	return w.b.Bytes()
}()

// litLens are the blocks' literal/length code lengths, a complete code: seven short codes (1, 3, 4, 5, 7, 8 and 9
// bits) fill 375 of the 512 9-bit prefixes, 136 more hold two 10-bit codes each, and the last one a chain of codes down
// to two of 15 bits, one of them end-of-block (256).
var litLens = func() []int {
	l := make([]int, 286)
	copy(l, []int{1, 3, 4, 5, 7, 8, 9})
	for s := 7; s < 286; s++ {
		l[s] = 10
	}
	copy(l[279:], []int{10, 11, 12, 13, 14, 15})
	l[256] = 15
	return l
}()

// eob is end-of-block's canonical code under litLens (RFC 1951 3.2.2).
var eob = func() uint32 {
	var count [16]uint32
	for _, n := range litLens {
		count[n]++
	}
	count[0] = 0
	var next [16]uint32
	for b, code := 1, uint32(0); b < 16; b++ {
		code = (code + count[b-1]) << 1
		next[b] = code
	}
	for s, n := range litLens {
		if s == 256 {
			return next[n]
		}
		if n > 0 {
			next[n]++
		}
	}
	panic("no end-of-block code")
}()

// bitWriter packs deflate's bits, least significant first.
type bitWriter struct {
	b   bytes.Buffer
	acc uint32
	n   uint
}

// bits writes the n low bits of v, least significant first, as deflate writes its header fields.
func (w *bitWriter) bits(v uint32, n uint) {
	w.acc |= v << w.n
	for w.n += n; w.n >= 8; w.n -= 8 {
		w.b.WriteByte(byte(w.acc))
		w.acc >>= 8
	}
}

// code writes an n-bit Huffman code, most significant bit first.
func (w *bitWriter) code(c uint32, n uint) {
	for i := int(n) - 1; i >= 0; i-- {
		w.bits(c>>uint(i)&1, 1)
	}
}

func (w *bitWriter) flush() {
	if w.n > 0 {
		w.b.WriteByte(byte(w.acc))
		w.acc, w.n = 0, 0
	}
}
