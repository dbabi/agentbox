package attach

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"math/bits"
	"path"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/wsfs"
)

// CredFiles are the session-home files that hold subscription logins (§4.3): Claude's OAuth tokens and Codex's.
var CredFiles = []string{".claude/.credentials.json", ".codex/auth.json"}

// minToken keeps short values (ids, expiry times written as strings) out of the scan.
const minToken = 20

var tokenKey = regexp.MustCompile(`(?i)token|key`)

// Tokens collects every string under a key naming a token or key in the session-home credential files. A missing or
// empty file holds no login. Any other file it can't read, such as a symlink, a FIFO, one over 1 MiB or one that is
// not JSON, is an error, with the tokens of the other files: a CLI may still read a login there (#224).
func Tokens(home string) ([]string, error) {
	var out []string
	var errs []error
	for _, f := range CredFiles {
		b, err := wsfs.ReadFile(home, f, 1<<20)
		if errors.Is(err, fs.ErrNotExist) || err == nil && len(bytes.TrimSpace(b)) == 0 {
			continue
		}
		var v any
		if err == nil {
			err = json.Unmarshal(b, &v)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("session-home's %s can't be read for the token scan: %v", f, err))
			continue
		}
		collect(v, false, &out)
	}
	return out, errors.Join(errs...)
}

func collect(v any, keyed bool, out *[]string) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			collect(x, keyed || tokenKey.MatchString(k), out)
		}
	case []any:
		for _, x := range t {
			collect(x, keyed, out)
		}
	case string:
		if keyed && len(t) >= minToken && !slices.Contains(*out, t) {
			*out = append(*out, t)
		}
	}
}

// Seen is every token version a session-home held during one attach (the issue's rotation case: a CLI refreshes its
// token mid-session, and the scan must still find the older one). It lives in rootd's memory only, at most maxSeen
// bytes of it per agent.
type Seen struct {
	mu     sync.Mutex
	tokens map[string]bool
	size   int
	full   bool // a version did not fit: the history is incomplete
}

// maxSeen bounds one agent's token history: the session writes its credential files, so it picks how many versions
// there are.
var maxSeen = 8 << 20

// ErrSeenFull is a token history past maxSeen. A scan against it could miss a version, so it counts as failed.
var ErrSeenFull = errors.New("the session-home token versions since rootd started passed 8 MiB, so a token scan can't be complete: " +
	"check the workspace by hand, restart agentbox-rootd, then agentbox attach rescan --ack-restart")

func (s *Seen) Add(ts []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tokens == nil {
		s.tokens = map[string]bool{}
	}
	for _, t := range ts {
		switch {
		case s.tokens[t]:
		case s.size+len(t) > maxSeen:
			s.full = true
		default:
			s.tokens[t] = true
			s.size += len(t)
		}
	}
}

// All is every version seen, or ErrSeenFull.
func (s *Seen) All() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.full {
		return nil, ErrSeenFull
	}
	return slices.Collect(maps.Keys(s.tokens)), nil
}

// Watch re-reads the credential files on each inotify event in their dirs, and every interval as a backstop, until
// stop closes, and once more then. A version a CLI replaces before rootd reads it after the event is still missed, and
// so is one a read in between fails on (a CLI may be mid-write). It returns the last read's error: the files the
// session left must be readable for its scan to count.
func (s *Seen) Watch(home string, every time.Duration, stop <-chan struct{}) error {
	t := time.NewTicker(every)
	defer t.Stop()
	ev, end := credEvents(home)
	defer end()
	for {
		ts, _ := Tokens(home)
		s.Add(ts)
		select {
		case <-stop:
			ts, err := Tokens(home)
			s.Add(ts)
			return err
		case <-t.C:
		case _, ok := <-ev:
			if !ok {
				ev = nil // inotify failed: the ticker alone
			}
		}
	}
}

// Hit is one file that holds a token, or, with Unread, one that the scan can't read to its end: it may hold a token too
// (#760). It never carries the token.
type Hit struct {
	Path   string
	Unread bool `json:",omitempty"`
}

// String is the hit as attach status and rootd's journal show it: quoted, since the agent named the file.
func (h Hit) String() string {
	s := strconv.QuoteToASCII(h.Path)
	if h.Unread {
		s += " (not read to its end)"
	}
	return s
}

// maxHits ends a scan: one hit keeps the agent's tasks blocked, and the next rescan lists the rest. A task can leave
// thousands of names of one small Unread object, each with a path of up to 64 KiB that rootd keeps, logs and sends (#760).
const maxHits = 100

// Scan looks for any of tokens in the workspace entries that changed since start (ctime: a session can't set it back):
// the first 256 MiB of each file (scanCap, #174), symlink targets, and the name of every entry (changed or not). Git
// stores its objects compressed, so in a file that starts as one of git's does (isPack, isLoose), whatever its name
// (#842), it looks in what they inflate to as well. Symlinks are not followed.
// The bounds on that inflate work hide no token (#760): a file with an object of more deflate blocks than git writes
// (broker.ErrInflate), or whose objects inflate past inflateCap, is an Unread hit, and a workspace whose objects take
// more than inflateMax is an error. Each keeps the agent's tasks blocked.
// shortcut: a deltified pack object is scanned as its delta's inserted bytes, not rebuilt from its base; a token
// spliced from copies of base bytes is missed, as an encoded one is anyway. The review diff (§7) is the backstop.
func Scan(ws string, start time.Time, tokens []string) ([]Hit, error) {
	if len(tokens) == 0 {
		return nil, nil
	}
	since := start.Add(-time.Second) // the kernel stamps ctime from a coarse clock, up to a tick behind time.Now
	m := newMatcher(tokens)
	var hits []Hit
	err := wsfs.Walk(ws, func(e wsfs.Entry) error {
		if len(hits) == maxHits {
			return fs.SkipAll
		}
		rel := e.Rel
		if rel != "." && m.has([]byte(e.Name)) {
			// the hit names the entry's dir, never the name itself; nothing under a named dir is listed either
			hits = append(hits, Hit{Path: path.Join(path.Dir(rel), "(an entry named with a token)")})
			if e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		t := e.Mode.Type()
		if !t.IsRegular() && t&fs.ModeSymlink == 0 || e.Ctime.Before(since) {
			return nil
		}
		var r result
		if t&fs.ModeSymlink != 0 {
			l, err := e.Readlink()
			if err != nil {
				return err
			}
			r.hit = m.has([]byte(l))
		} else {
			f, err := e.Open()
			if err != nil {
				return err
			}
			defer f.Close()
			if r, err = m.file(f); err == errInflateMax {
				return &fs.PathError{Op: "scan", Path: rel, Err: err}
			} else if err != nil {
				return fmt.Errorf("%s can't be read for the token scan: %w: remove it, or put a copy in its place, then agentbox attach rescan", rel, err)
			}
		}
		if r.hit {
			hits = append(hits, Hit{rel, r.unread})
		}
		return nil
	})
	if err == fs.SkipAll {
		err = nil
	}
	return hits, err
}

// wallNow is the wall clock Cutoff reads: tests step it.
var wallNow = time.Now

// Cutoff is the start to give Scan after a session that began at start, a time.Now reading: start, or the zero time, the
// whole workspace, once the wall clock is more than half a second behind where the monotonic clock puts it (#210).
// ctime comes from the wall clock, so after a step back a file the session changed can be dated before start; Scan's
// own second of slack covers a smaller step and the coarse ctime clock. A step forward hides nothing.
// shortcut: a step back and then forward again within one session nets out, and a file changed in between is missed; a
// timerfd with TFD_TIMER_CANCEL_ON_SET sees each step, if the box's time source ever becomes the session's to move.
func Cutoff(start time.Time) time.Time {
	if wallNow().Round(0).Sub(start.Round(0)) < time.Since(start)-time.Second/2 {
		return time.Time{}
	}
	return start
}

// scanCap bounds what Scan reads of one file, and inflateCap what the git objects in it inflate to: a real pack's 256
// MiB inflate to a few GiB, a zlib bomb's to 256. inflateMax bounds the inflate work of a whole scan, however many such
// files a task leaves: what its git objects inflate to, plus broker.InflateBlockBytes for each deflate block, since a
// block costs its decode work even when it holds nothing (vars: tests lower them).
// shortcut: each read stops at scanCap bytes of the file, so a sparse one costs at most that; a token past them is
// missed.
const scanCap = 256 << 20

var inflateCap, inflateMax int64 = 8 << 30, 256 << 30

var (
	errInflateCap = errors.New("a file's git objects inflate past inflateCap")
	errInflateMax = errors.New("the workspace's git objects take more than 256 GiB of inflating, so the token scan stopped: " +
		"remove the git dirs that hold them, then agentbox attach rescan")
)

// result is what the scan found in a file: a token, or, if unread, more than it reads.
type result struct{ hit, unread bool }

// matcher finds any token in a stream of any length: each chunk is searched with the last longest-1 bytes of the
// one before, so a token split across chunks is still found. Every file and git object of a scan uses its buffers and
// its decoder in turn, so none allocates its own, however many a task leaves (#760).
type matcher struct {
	pats    [][]byte
	longest int

	buf, ins []byte // the chunk searched, and what it inserts if it is of a git delta
	win      []byte // the part of a pack where the starts of its objects are looked for

	src   source           // the file whose git object is read
	raw   *bufio.Reader    // src: an io.ByteReader, so z reads no byte past its stream
	z     broker.Unzlib    // the object, from raw
	lim   io.LimitedReader // z, up to what is left of the bounds
	delta delta            // the object, read as a git delta
	left  int64            // of inflateMax
}

// chunk is how many bytes of a file or a git object are read and searched at a time.
const chunk = 256 << 10

func newMatcher(tokens []string) *matcher {
	m := &matcher{win: make([]byte, chunk), raw: bufio.NewReaderSize(nil, 4<<10), left: inflateMax}
	for _, t := range tokens {
		m.pats = append(m.pats, []byte(t))
		m.longest = max(m.longest, len(t))
	}
	m.buf = make([]byte, 0, m.longest-1+chunk)
	m.ins = make([]byte, 0, cap(m.buf))
	return m
}

func (m *matcher) has(b []byte) bool {
	for _, p := range m.pats {
		if bytes.Contains(b, p) {
			return true
		}
	}
	return false
}

// in looks for a token in the bytes of r, which follow the have bytes that m.buf starts with. If r may be a git delta,
// it looks in the bytes that it inserts as well (#224).
func (m *matcher) in(r io.Reader, have int, maybeDelta bool) (bool, error) {
	buf, ins := m.buf[:have], m.ins[:0]
	m.delta = delta{}
	for {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if m.has(buf) {
			return true, nil
		}
		if maybeDelta {
			ins = m.delta.inserts(ins, buf[len(buf)-n:])
			if m.has(ins) {
				return true, nil
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		buf, ins = m.rest(buf), m.rest(ins)
	}
}

// rest moves the last longest-1 bytes of b to its start: a token can start in them and end in the next chunk.
func (m *matcher) rest(b []byte) []byte {
	return append(b[:0], b[max(0, len(b)-m.longest+1):]...)
}

// packHeads are the first bytes of the files that git keeps many zlib streams in: a pack, a bundle (lines of text, then
// a pack) and a reftable, whose log blocks hold the reflogs.
var packHeads = [][]byte{[]byte("PACK\x00\x00\x00\x02"), []byte("PACK\x00\x00\x00\x03"), []byte("# v2 git"), []byte("# v3 git"), []byte("REFT")}

func isPack(head []byte) bool {
	return slices.ContainsFunc(packHeads, func(p []byte) bool { return bytes.HasPrefix(head, p) })
}

// file looks for a token in f's first scanCap bytes, and in what its git objects there inflate to if it holds any.
func (m *matcher) file(f *wsfs.File) (result, error) {
	r := io.NewSectionReader(f, 0, min(f.Size, scanCap))
	ok, err := m.in(r, 0, false)
	if !ok && err == nil {
		var head [8]byte
		if _, err = r.ReadAt(head[:], 0); err == nil || err == io.EOF {
			switch err = nil; {
			case isPack(head[:]):
				ok, err = m.inPack(r)
			case zlibHead(head[0], head[1]):
				ok, err = m.inLoose(r)
			}
		}
	}
	if err == errInflateCap || err == broker.ErrInflate {
		return result{true, true}, nil
	}
	return result{hit: ok}, err
}

// source reads a file from off on: first buf, the bytes at off that a window of it already holds, then the file.
type source struct {
	f   io.ReaderAt
	off int64
	buf []byte
	err error // the file's own, not the end of it
}

func (s *source) Read(p []byte) (int, error) {
	n := copy(p, s.buf)
	s.buf = s.buf[n:]
	var err error
	if n == 0 {
		if n, err = s.f.ReadAt(p, s.off); err != nil && err != io.EOF {
			s.err = err
		} else if n > 0 {
			err = nil
		}
	}
	s.off += int64(n)
	return n, err
}

// zlibHead: a zlib stream that git takes can start with the bytes a and b (RFC 1950), with no preset dictionary.
func zlibHead(a, b byte) bool {
	return a&0x8f == 8 && b&0x20 == 0 && (int(a)<<8|int(b))%31 == 0
}

// inPack looks for a token in every object that git can read in the pack f. git takes an object's offset from an index,
// the pack's own or a multi-pack-index, and the session writes those. So the scan reads none: it takes each place in the
// pack where a zlib stream can start for an object's (#842). A damaged object then hides only itself, an object inside
// another's data is found, and no index can name one that the scan misses, or make it read one twice. An object's type is
// before its stream, where the scan would have to guess it: it reads each as a delta too.
func (m *matcher) inPack(f io.ReaderAt) (bool, error) {
	for start, left := int64(0), inflateCap; ; {
		n, err := f.ReadAt(m.win, start)
		if err != nil && err != io.EOF {
			return false, err
		}
		// the last byte read starts no stream here: it is the next window's first, or the file's last
		for i := 0; i+1 < n; i++ {
			if !zlibHead(m.win[i], m.win[i+1]) {
				continue
			}
			m.src = source{f: f, off: start + int64(i), buf: m.win[i:n]}
			if ok, err := m.object(true, &left); ok || err != nil {
				return ok, err
			}
		}
		if n < len(m.win) {
			return false, nil
		}
		start += int64(n - 1)
	}
}

// inLoose looks for a token in f if it is a loose git object.
func (m *matcher) inLoose(f io.ReaderAt) (bool, error) {
	m.src = source{f: f}
	left := inflateCap
	return m.object(false, &left)
}

// looseHead is how many bytes of a loose object git reads for its header: a type, a space, a size and a NUL.
const looseHead = 32

func isLoose(b []byte) bool {
	h, _, ok := bytes.Cut(b, []byte{0})
	typ, size, sp := bytes.Cut(h, []byte{' '})
	return ok && sp && len(typ) > 0 && len(size) > 0 && len(bytes.Trim(size, "0123456789")) == 0
}

// object looks for a token in the git object whose zlib stream starts at m.src. It reads the stream to its end, or as
// far as it decodes: git may read that much of a damaged one. left is what the file's objects may still inflate to.
func (m *matcher) object(packed bool, left *int64) (bool, error) {
	m.raw.Reset(&m.src)
	n := min(*left, m.left)
	m.lim = io.LimitedReader{R: &m.z, N: n}
	err := m.z.Reset(m.raw)
	ok, have := false, 0
	if err == nil && !packed {
		have, _ = io.ReadFull(&m.lim, m.buf[:looseHead])
	}
	if err == nil && (have < looseHead || isLoose(m.buf[:looseHead])) { // any other zlib file is not git's
		ok, err = m.in(&m.lim, have, packed)
	}
	n -= m.lim.N
	*left -= n
	m.left -= n + broker.InflateBlockBytes*m.z.Blocks()
	switch {
	case ok:
		return true, nil
	case m.src.err != nil:
		return false, m.src.err
	case m.left <= 0:
		return false, errInflateMax
	case *left <= 0:
		return false, errInflateCap
	case err == broker.ErrInflate:
		return false, err
	}
	return false, nil
}

// delta is where a read of a git delta stands: it has the size of its base and of its result, then copies from the base
// and inserts.
type delta struct {
	sizes int // how many of the two sizes are read
	skip  int // bytes still to come of a copy's offset and size, or of a delta that git doesn't take
	left  int // of the current insert
}

// inserts appends to dst what the delta's next bytes b insert. git cuts an insert into chunks of at most 127 bytes, so
// a token in the raw delta can be split by an instruction byte.
func (d *delta) inserts(dst, b []byte) []byte {
	for len(b) > 0 {
		n := 1
		switch c := b[0]; {
		case d.sizes < 2: // a varint
			if c < 0x80 {
				d.sizes++
			}
		case d.skip > 0:
			n = min(d.skip, len(b))
			d.skip -= n
		case d.left > 0:
			n = min(d.left, len(b))
			d.left -= n
			dst = append(dst, b[:n]...)
		case c >= 0x80: // a copy
			d.skip = bits.OnesCount8(c & 0x7f)
		case c == 0: // git takes no delta with this instruction
			d.skip = math.MaxInt
		default:
			d.left = int(c)
		}
		b = b[n:]
	}
	return dst
}
