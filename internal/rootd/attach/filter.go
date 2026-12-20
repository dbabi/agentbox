package attach

import (
	"io"
	"unicode/utf8"
)

// Filter is the attach output filter (ARCHITECTURE.md §4.2): rootd relays the session PTY's output through it, so a
// session can't make the admin's terminal write the clipboard (OSC 52), run a DCS, APC, PM or SOS string, or answer a
// report request whose reply would arrive as input. It drops those strings, every C1 control (8-bit, or UTF-8
// encoded), the report requests (ENQ, ESC Z and the CSI ones report lists) and ESC % (DOCS): a terminal that leaves
// UTF-8 mode obeys the 8-bit C1 controls inside the UTF-8 text that passes. Other CSI and ESC sequences and all other
// text pass, so TUIs still work. A sequence split across writes is handled: the state carries over.
type Filter struct {
	// ASCII passes no byte past 0x7F: each character that would pass as UTF-8 becomes '?'. It is for a terminal that may
	// not decode UTF-8, which would read the bytes 0x80-0x9F inside that text as C1 controls (#497).
	ASCII bool

	w     io.Writer
	st    state
	seq   []byte // the CSI or ESC sequence held until its final byte
	u8    []byte // an incomplete UTF-8 sequence
	out   []byte
	strEs bool // in a dropped string, the last byte was ESC
}

type state uint8

const (
	ground   state = iota
	esc            // after ESC
	escInter       // ESC and intermediates (0x20-0x2F), until the final byte
	csi            // after ESC [, until the final byte
	str            // inside a dropped OSC, DCS, APC, PM or SOS string
)

// maxSeq bounds a held CSI or ESC sequence; a longer one is dropped whole. Real sequences are far shorter.
const maxSeq = 256

func NewFilter(w io.Writer) *Filter { return &Filter{w: w} }

// Write filters p and writes what passes. It reports len(p) unless the underlying writer fails.
func (f *Filter) Write(p []byte) (int, error) {
	f.out = f.out[:0]
	for _, b := range p {
		f.byte(b)
	}
	if len(f.out) > 0 {
		if _, err := f.w.Write(f.out); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

func (f *Filter) byte(b byte) {
	switch f.st {
	case ground:
		f.text(b)
	case esc:
		f.seq = append(f.seq, b)
		switch {
		case b == ']' || b == 'P' || b == '_' || b == '^' || b == 'X': // OSC, DCS, APC, PM, SOS
			f.st, f.seq, f.strEs = str, f.seq[:0], false
		case b == '[':
			f.st = csi
		case b == 'Z': // DECID: the terminal answers with its DA reply
			f.st, f.seq = ground, f.seq[:0]
		case b == 0x1b:
			f.seq = f.seq[:1] // ESC ESC: the first is abandoned
		case b >= 0x20 && b <= 0x2f:
			f.st = escInter
		case b >= 0x30 && b <= 0x7e:
			f.emitSeq()
		case b == 0x18 || b == 0x1a: // CAN, SUB cancel the sequence
			f.st, f.seq = ground, f.seq[:0]
		case b < 0x20: // C0 inside a sequence is executed, the sequence goes on
			f.seq = f.seq[:len(f.seq)-1]
			f.ascii(b)
		default: // DEL or a byte >= 0x80: abandon the sequence
			f.st, f.seq = ground, f.seq[:0]
			f.text(b)
		}
	case escInter, csi:
		f.seq = append(f.seq, b)
		lo := byte(0x30)
		if f.st == csi {
			lo = 0x40
		}
		switch {
		case b >= lo && b <= 0x7e:
			if f.st == csi && report(f.seq) || f.st == escInter && f.seq[1] == '%' {
				f.st, f.seq = ground, f.seq[:0]
				return
			}
			f.emitSeq()
		case b >= 0x20 && b < lo:
			if len(f.seq) > maxSeq {
				f.st, f.seq = ground, f.seq[:0]
			}
		case b == 0x1b:
			f.st, f.seq = esc, append(f.seq[:0], b)
		case b == 0x18 || b == 0x1a:
			f.st, f.seq = ground, f.seq[:0]
		case b < 0x20:
			f.seq = f.seq[:len(f.seq)-1]
			f.ascii(b)
		default:
			f.st, f.seq = ground, f.seq[:0]
			f.text(b)
		}
	case str:
		// ST (ESC \), BEL, CAN or SUB ends the string. ESC and any other byte starts a new sequence: the terminal
		// never saw the string's introducer, so ending early only lets later bytes through the filter again.
		switch {
		case f.strEs && b == '\\':
			f.st = ground
		case f.strEs:
			f.st, f.seq = esc, append(f.seq[:0], 0x1b)
			f.byte(b)
		case b == 0x1b:
			f.strEs = true
		case b == 0x07 || b == 0x18 || b == 0x1a:
			f.st = ground
		}
	}
}

func (f *Filter) emitSeq() {
	f.out = append(f.out, f.seq...)
	f.st, f.seq = ground, f.seq[:0]
}

// report says whether a whole CSI sequence (ESC [, parameter and intermediate bytes, the final byte) asks the terminal
// for a reply: DA, DSR and window reports (final c, n, t), DECRQM, DECRQPSR, DECRQTSR, DECRQUPSS, kitty's keyboard
// flags query, XTVERSION, DECREQTPARM, DECRQCRA, XTQMODKEYS, XTSMGRAPHICS, XTREPORTSGR, DECRQLP, XTREPORTCOLORS or
// DECRQDE. The same final bytes with another prefix or intermediate set modes or move the cursor, and pass.
func report(seq []byte) bool {
	fin, pre, in := seq[len(seq)-1], seq[2], seq[len(seq)-2]
	if in < 0x20 || in > 0x2f {
		in = 0 // no intermediate
	}
	switch fin {
	case 'c', 'n', 't':
		return true
	case 'p', 'w':
		return in == '$'
	case 'u': // plain CSI u restores the cursor
		return in == '$' || in == '&' || pre == '?'
	case 'q':
		return pre == '>'
	case 'x':
		return in == 0
	case 'y':
		return in == '*'
	case 'm', 'S':
		return pre == '?'
	case '|':
		return in == '#' || in == '\''
	case 'R':
		return in == '#'
	case 'v':
		return in == '"'
	}
	return false
}

// text handles one byte in the ground state: ESC starts a sequence, ASCII other than ENQ passes, and UTF-8 is
// collected so a C1 code point (U+0080-U+009F, which some terminals obey), a stray continuation byte or an invalid byte
// is dropped.
func (f *Filter) text(b byte) {
	if len(f.u8) > 0 && (b < 0x80 || utf8.RuneStart(b)) {
		f.u8 = f.u8[:0] // an incomplete sequence: drop it
	}
	if b < 0x80 {
		if b == 0x1b {
			f.st, f.seq = esc, append(f.seq[:0], b)
			return
		}
		f.ascii(b)
		return
	}
	f.u8 = append(f.u8, b)
	if !utf8.FullRune(f.u8) {
		return
	}
	r, n := utf8.DecodeRune(f.u8)
	switch {
	case n != len(f.u8) || r == utf8.RuneError && n == 1 || r <= 0x9f: // invalid, or C1
	case f.ASCII:
		f.out = append(f.out, '?')
	default:
		f.out = append(f.out, f.u8...)
	}
	f.u8 = f.u8[:0]
}

// ascii passes an ASCII byte other than ESC, except ENQ: the terminal answers that with its answerback message, as
// input.
func (f *Filter) ascii(b byte) {
	if b != 0x05 {
		f.out = append(f.out, b)
	}
}
