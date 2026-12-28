// Package audit is agentbox-auditd (ARCHITECTURE.md §9): the hash-chained audit segments, taint.db with per-subject
// taint epochs, the producer sockets, and `agentbox audit verify`. Segment creation and sealing belong to rootd; this
// package holds both halves of that call (seal.go) so rootd and auditd share one implementation of the chain check.
package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
)

// Record is one line of a segment. Order comes from Seq and Prev, never from the timestamps (§9).
type Record struct {
	Seq      uint64          `json:"seq"`
	Prev     string          `json:"prev"`    // SHA-256 (hex) of the previous record's line, without its "\n"
	TsWall   int64           `json:"ts_wall"` // CLOCK_REALTIME, Unix ms
	TsBoot   int64           `json:"ts_boot"` // CLOCK_BOOTTIME, ms
	BootID   string          `json:"boot_id"`
	Type     string          `json:"type"`
	Producer string          `json:"producer"` // the socket's producer name, or "auditd" for auditd's own records
	UID      uint32          `json:"uid"`      // SO_PEERCRED of the connection that sent it
	PID      int32           `json:"pid,omitempty"`
	Body     json.RawMessage `json:"body,omitempty"`
}

// Record types auditd writes itself; no producer may send them.
const (
	TypeOpen        = "open"
	TypeClose       = "close"
	TypeTorn        = "torn"
	TypeClockStep   = "clock_step"
	TypeUnconfirmed = "unconfirmed"
	TypeViolation   = "violation"
	TypeAlert       = "alert"
)

// ZeroHash is the prev of the very first record of a box's chain.
var ZeroHash = hex.EncodeToString(make([]byte, sha256.Size))

func lineHash(line []byte) string { s := sha256.Sum256(line); return hex.EncodeToString(s[:]) }

type closeBody struct {
	Seq      uint64 `json:"seq"`       // seq of the last record before close
	LastHash string `json:"last_hash"` // its line hash
}

type tornBody struct {
	Offset int64  `json:"offset"`
	Len    int64  `json:"len"`
	SHA256 string `json:"sha256"`
}

type unconfirmedBody struct {
	Seq uint64 `json:"seq"` // of the INTENT before it, which taint.db never got: nobody had its ACK, and it gets no RESULT
}

type clockStepBody struct {
	DeltaMs int64 `json:"delta_ms"` // wall-clock delta minus CLOCK_BOOTTIME delta since the previous record
}

var segRe = regexp.MustCompile(`^seg-([0-9]{6,})\.jsonl$`)

// SegName is the file name of segment n: named by sequence, never by date (§9), in six digits or more.
func SegName(n uint64) string { return fmt.Sprintf("seg-%06d.jsonl", n) }

// Segments lists the segment numbers in dir, ascending.
func Segments(dir string) ([]uint64, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var ns []uint64
	for _, e := range ents {
		if n, ok := segNum(e.Name()); ok && e.Type().IsRegular() {
			ns = append(ns, n)
		}
	}
	sort.Slice(ns, func(i, j int) bool { return ns[i] < ns[j] })
	return ns, nil
}

// segNum is the number of the segment named name. A name that SegName does not give (more zeros, or a number past
// uint64) is no segment, so no file can alias one.
func segNum(name string) (uint64, bool) {
	m := segRe.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	n, err := strconv.ParseUint(m[1], 10, 64)
	return n, err == nil && SegName(n) == name
}

// Torn is a byte range that a torn record declared: bytes of a write that never completed, so never ACKed.
type Torn struct{ Offset, Len int64 }

// Scan is what one segment holds, read the way verify and auditd's start read it.
type Scan struct {
	Records    int
	OpenRec    *Record // the segment's open record, nil before it
	Last       *Record // last complete record in the chain
	LastHash   string  // line hash of Last ("" if empty)
	End        int64   // offset just past Last's "\n"
	Size       int64
	Torn       []Torn
	ClockSteps int
	Closed     bool // Last is a close record

	Unconfirmed []uint64 // the INTENTs that an unconfirmed record names
	Intent      *Record  // the last INTENT, unless such a record names it
}

// Undeclared is the number of bytes after the last complete record that no torn record covers yet: a crash mid-append
// that auditd marks torn at its next start.
func (s *Scan) Undeclared() int64 { return s.Size - s.End }

// ScanSegment checks one segment's chain. prev and seq are the line hash and seq of the record before this segment
// (the previous segment's close); with anchor false they are unknown (the oldest segment kept) and the first record is
// taken as given. Bytes that don't form a chained record are allowed only when a torn record right after them declares
// exactly their range and hash, or at the very end (Undeclared).
func ScanSegment(data []byte, prev string, seq uint64, anchor bool) (*Scan, error) {
	return scanSegment(data, prev, seq, anchor, nil)
}

// scanSegment is ScanSegment that hands each record, with its line's hash, to each as it takes it into the chain.
func scanSegment(data []byte, prev string, seq uint64, anchor bool, each func(Record, string)) (*Scan, error) {
	s := &Scan{Size: int64(len(data)), LastHash: prev}
	garbage := int64(-1) // start of bytes that are not part of the chain, awaiting their torn record
	for pos := int64(0); pos < int64(len(data)); {
		i := bytes.IndexByte(data[pos:], '\n')
		if i < 0 {
			break // an unterminated tail; End stays before it
		}
		line := data[pos : pos+int64(i)]
		next := pos + int64(i) + 1
		var r Record
		ok := json.Unmarshal(line, &r) == nil && r.Type != ""
		if ok && s.Records == 0 && !anchor {
			ok = r.Type == TypeOpen || (r.Type == TypeTorn && garbage >= 0)
		} else if ok {
			ok = r.Seq == seq+1 && r.Prev == s.LastHash
		}
		if !ok {
			if garbage < 0 {
				garbage = pos
			}
			pos = next
			continue
		}
		if s.Closed {
			return s, fmt.Errorf("record seq %d at offset %d follows close", r.Seq, pos)
		}
		// a torn record may come first (a crash mid-way through the segment's open), then open
		if s.OpenRec == nil && r.Type != TypeOpen && !(r.Type == TypeTorn && garbage >= 0) {
			return s, fmt.Errorf("first record at offset %d is %q, want open", pos, r.Type)
		}
		if garbage >= 0 {
			var t tornBody
			if r.Type != TypeTorn || json.Unmarshal(r.Body, &t) != nil || t.Offset != garbage || t.Offset+t.Len != pos ||
				t.SHA256 != lineHash(data[garbage:pos]) {
				return s, fmt.Errorf("bytes %d-%d are not a chained record, and the record after them (seq %d) does not declare them torn", garbage, pos, r.Seq)
			}
			s.Torn = append(s.Torn, Torn{t.Offset, t.Len})
			garbage = -1
		}
		switch r.Type {
		case TypeClose:
			var c closeBody
			if json.Unmarshal(r.Body, &c) != nil || c.Seq != seq || c.LastHash != s.LastHash {
				return s, fmt.Errorf("close at offset %d does not name the record before it", pos)
			}
			s.Closed = true
		case TypeClockStep:
			s.ClockSteps++
		case TypeUnconfirmed:
			var u unconfirmedBody
			if json.Unmarshal(r.Body, &u) != nil || s.Intent == nil || u.Seq != s.Intent.Seq {
				return s, fmt.Errorf("unconfirmed at offset %d does not name the last INTENT before it", pos)
			}
			s.Unconfirmed, s.Intent = append(s.Unconfirmed, u.Seq), nil
		case TypeOpen:
			if s.OpenRec != nil {
				return s, fmt.Errorf("second open at offset %d", pos)
			}
		}
		rr := r
		switch r.Type {
		case TypeOpen:
			s.OpenRec = &rr
		case "INTENT":
			s.Intent = &rr
		}
		s.Last, s.LastHash, seq, s.End = &rr, lineHash(line), r.Seq, next
		s.Records++
		if each != nil {
			each(rr, s.LastHash)
		}
		pos = next
	}
	return s, nil
}

// follows checks that a segment, read as data and scanned as sc (unanchored), follows prev, the bytes of the segment
// before it, as VerifyDir reads them: prev ends in close, and a scan anchored to that close finds the same records. A
// segment that starts a chain of its own finds none that way. It returns prev's scan.
func follows(prev, data []byte, sc *Scan) (*Scan, error) {
	p, err := ScanSegment(prev, "", 0, false)
	if err == nil && !p.Closed {
		err = errors.New("it does not end in close")
	}
	if err != nil {
		return nil, fmt.Errorf("the segment before it: %w", err)
	}
	a, err := ScanSegment(data, p.LastHash, p.Last.Seq, true)
	if err == nil && (a.Records != sc.Records || a.End != sc.End) {
		err = errors.New("its records do not chain to the close of the segment before it")
	}
	return p, err
}

// SegReport is one segment's result in a verify report.
type SegReport struct {
	Seg         uint64
	Records     int
	Torn        []Torn
	ClockSteps  int
	Unconfirmed []uint64
	Closed      bool
	Undeclared  int64
}

// VerifyDir checks every segment in dir, in order: the chain from seg-000001's first record, with seq 1 and prev all
// zeros (#133), each torn range, every sealed segment ending in close, and each open record chaining to the close
// before it. The newest segment may still be open, and may end in bytes a crash left (auditd declares them torn at its
// next start); no other segment may.
func VerifyDir(dir string) ([]SegReport, error) { return WalkDir(dir, nil) }

// WalkDir is VerifyDir that hands each record of the chain to each, in chain order, with its segment's number and its
// line's SHA-256, as `agentbox audit denial` and the heads check read them: bytes a torn record declares, and lines
// that don't chain, never reach it. A segment that fails ends the walk after the records before the failure.
func WalkDir(dir string, each func(seg uint64, r Record, hash string)) ([]SegReport, error) {
	ns, err := Segments(dir)
	if err != nil {
		return nil, err
	}
	w := walk{each: each}
	for _, n := range ns {
		data, err := os.ReadFile(filepath.Join(dir, SegName(n)))
		if err == nil {
			err = w.add(n, data)
		}
		if err != nil {
			return w.out, err
		}
	}
	return w.out, w.end()
}

// walk checks a chain one segment at a time, in order, as VerifyDir reads it: it keeps no segment's bytes.
type walk struct {
	each func(seg uint64, r Record, hash string)
	out  []SegReport
	last *Scan // the segment before the next one, nil before the first
}

// add checks segment n, the next one. The first must be seg-000001: when retention lands, it keeps an anchor record and
// the walk starts from it (#133).
func (w *walk) add(n uint64, data []byte) error {
	prev, seq := ZeroHash, uint64(0)
	if w.last != nil {
		p := w.out[len(w.out)-1].Seg
		if !w.last.Closed || w.last.Undeclared() != 0 {
			return fmt.Errorf("%s: a segment with a successor must end in close", SegName(p))
		}
		if n != p+1 {
			return fmt.Errorf("segment %s is missing", SegName(p+1))
		}
		prev, seq = w.last.LastHash, w.last.Last.Seq
	} else if n != 1 {
		return fmt.Errorf("segment %s is missing: the chain starts there", SegName(1))
	}
	s, err := scanSegment(data, prev, seq, true, func(r Record, h string) {
		if w.each != nil {
			w.each(n, r, h)
		}
	})
	if err != nil {
		return fmt.Errorf("%s: %w", SegName(n), err)
	}
	w.out = append(w.out, SegReport{n, s.Records, s.Torn, s.ClockSteps, s.Unconfirmed, s.Closed, s.Undeclared()})
	if s.Records == 0 && w.last == nil {
		return fmt.Errorf("%s: no record starts the chain, at seq 1 after prev all zeros", SegName(n))
	}
	w.last = s // an empty newest one, which the seal made, ends the chain: anything after it fails the close check
	return nil
}

// end is the walk's result once every segment is in.
func (w *walk) end() error {
	if w.last == nil {
		return errors.New("no segments")
	}
	return nil
}
