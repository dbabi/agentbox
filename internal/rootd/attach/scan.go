package attach

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"math/bits"
	"math/rand/v2"
	"path"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/task"
	"agentbox/internal/wsfs"
)

// CredFiles are the session-home files that hold subscription logins (§4.3): the Claude login a person saved for their
// attach sessions (#370), and the files Claude Code and Codex keep their own in.
var CredFiles = []string{task.LoginFile, ".claude/.credentials.json", ".codex/auth.json"}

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
		if keyed && len(t) >= minToken {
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

// Scan looks for any of tokens, each of at least minToken bytes, in the workspace entries that changed since start
// (ctime: a session can't set it back): in each file, each symlink target, and the name of every entry (changed or not).
// Git stores its objects compressed, so in a file that starts as one of git's does (isPack, isLoose), whatever its name
// (#842), it looks in what they inflate to as well. Symlinks are not followed.
// The agent picks how much a scan has to do. Its disk quota bounds what the scan reads: a file's holes are skipped, a
// file with many names is read once (#844), and an agent can't clone data, which the quota counts once (seccomp.Task). No
// other bound hides a token, since each keeps the agent's tasks blocked. A file is an Unread hit if one of its git
// objects has more deflate blocks than git writes (broker.ErrInflate), if they inflate past inflateCap, or if its text
// matches parts of the tokens too often (errNear). A workspace whose objects take more than inflateMax (#760), or that has
// too many files with more than one name (errLinked), is an error.
// shortcut: a deltified pack object is scanned as its delta's inserted bytes, not rebuilt from its base, and extended
// attributes are not read; a token spliced from copies of base bytes, or in an attribute, is missed, as an encoded one is
// anyway. The review diff (§7) is the backstop.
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
		if rel != "." {
			if r := m.text(e.Name); r.hit {
				// the hit names the entry's dir, never the name itself; nothing under a named dir is listed either
				hits = append(hits, Hit{path.Join(path.Dir(rel), "(an entry named with a token)"), r.unread})
				if e.IsDir() {
					return fs.SkipDir
				}
				return nil
			}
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
			r = m.text(l)
		} else {
			f, err := e.Open()
			if err != nil {
				return err
			}
			defer f.Close()
			if r, err = m.file(f); err == errInflateMax || err == errLinked {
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

// inflateCap bounds what the git objects in one file inflate to, and inflateMax the inflate work of a whole scan,
// however many such files a task leaves: what its git objects inflate to, plus broker.InflateBlockBytes for each deflate
// block, since a block costs its decode work even when it holds nothing. A file's bound is at least inflateRatio times
// its data: a real pack inflates to a few times its size, a zlib bomb to a thousand times (vars: tests lower them).
var inflateCap, inflateMax int64 = 8 << 30, 256 << 30

const inflateRatio = 32

// nearMax bounds how often a scan compares a token with text that matches only its end, each KiB of the token counted
// once more. The session picks both: with 400,000 versions that end alike, a few bytes of text could cost a comparison
// with each. A token ends in random characters, which other text matches by chance about never.
const nearMax = 16 << 20

// linkedMax is how many files a scan remembers so that it reads none of them again under another name: about 50 MiB in
// rootd's memory (var: a test lowers it). A smaller file than linkedMin costs less to read again than its name does to
// walk.
var linkedMax = 1 << 20

const linkedMin = 16 << 10

var (
	errInflateCap = errors.New("a file's git objects inflate past inflateCap")
	errInflateMax = errors.New("the workspace's git objects take more than 256 GiB of inflating, so the token scan stopped: " +
		"remove the git dirs that hold them, then agentbox attach rescan")
	errNear   = errors.New("the workspace's text matches the end of a token more than nearMax times")
	errLinked = errors.New("the workspace has more than a million files of over 16 KiB with more than one name, so the token scan stopped: " +
		"remove some of them, then agentbox attach rescan")
)

// result is what the scan found in a file, a name or a link's target: a token, or, if unread, more than it reads.
type result struct{ hit, unread bool }

// matcher finds any token in a stream of any length: each chunk is searched with the last longest-1 bytes of the
// one before, so a token split across chunks is still found. Every file and git object of a scan uses its buffers and
// its decoder in turn, so none allocates its own, however many a task leaves (#760).
//
// It finds every token in one pass, however many versions a session made (#844). The 8 bytes that start 8 to 15 bytes
// before a token's end are eight words of it, one of which is at a multiple of 8 in any text that holds the token. So has
// looks up each such word of the text in a hash table of all the tokens' words, and compares a token where one matches.
type matcher struct {
	tokens  [][]byte
	longest int
	mul     uint64  // the hash of a word is its product with this random odd number, from the top bit down to shift:
	shift   uint    // no session can choose words that share one
	head    []int32 // for each hash, 1 + the number of the first word that has it, or 0: token i's are 8i to 8i+7
	next    []int32 // for each word, the next one of its hash, the same way
	near    int64   // of nearMax

	buf, ins []byte // the chunk searched, and what it inserts if it is of a git delta
	win      []byte // the part of a pack where the starts of its objects are looked for
	data     dataReader
	linked   map[wsfs.FileID]result // the files read that have another name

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
	m := &matcher{
		mul: rand.Uint64() | 1, shift: 64 - uint(max(16, bits.Len(uint(16*len(tokens))))), next: make([]int32, 8*len(tokens)), near: nearMax,
		win: make([]byte, chunk), linked: map[wsfs.FileID]result{}, raw: bufio.NewReaderSize(nil, 4<<10), left: inflateMax,
	}
	m.head = make([]int32, 1<<(64-m.shift))
	for i, t := range tokens {
		m.tokens = append(m.tokens, []byte(t))
		m.longest = max(m.longest, len(t))
		for d := range 8 {
			h := binary.LittleEndian.Uint64(m.tokens[i][len(t)-8-d:]) * m.mul >> m.shift
			m.next[8*i+d], m.head[h] = m.head[h], int32(8*i+d+1)
		}
	}
	m.buf = make([]byte, 0, m.longest-1+max(chunk, m.longest)) // so no byte is searched more than twice, however long a token is
	m.ins = make([]byte, 0, cap(m.buf))
	return m
}

// has looks for a token in b. errNear: b matches part of one too often.
func (m *matcher) has(b []byte) (bool, error) {
	for p := 0; p+8 <= len(b); p += 8 {
		w := binary.LittleEndian.Uint64(b[p:])
		for i := m.head[w*m.mul>>m.shift]; i > 0; i = m.next[i-1] {
			t, end := m.tokens[(i-1)/8], p+8+int(i-1)%8 // the token w is a word of, and where it ends
			if binary.LittleEndian.Uint64(t[len(t)-(end-p):]) != w {
				continue // another word of the same hash
			}
			if end >= len(t) && end <= len(b) && bytes.Equal(b[end-len(t):end], t) {
				return true, nil
			}
			if m.near -= 1 + int64(len(t)>>10); m.near < 0 {
				return false, errNear
			}
		}
	}
	return false, nil
}

// text looks for a token in s, a name or a link's target.
func (m *matcher) text(s string) result {
	ok, err := m.has([]byte(s))
	return result{ok || err != nil, err != nil}
}

// in looks for a token in the bytes of r, which follow the have bytes that m.buf starts with. If r may be a git delta,
// it looks in the bytes that it inserts as well (#224).
func (m *matcher) in(r io.Reader, have int, maybeDelta bool) (bool, error) {
	buf, ins := m.buf[:have], m.ins[:0]
	m.delta = delta{}
	for {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if ok, err := m.has(buf); ok || err != nil {
			return ok, err
		}
		if maybeDelta {
			ins = m.delta.inserts(ins, buf[len(buf)-n:])
			if ok, err := m.has(ins); ok || err != nil {
				return ok, err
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

// file is what the scan reads of a wsfs.File: tests put one in memory.
type file interface {
	io.ReaderAt
	NextData(off int64) (start, end int64, err error)
}

// packHeads are the first bytes of the files that git keeps many zlib streams in: a pack, a bundle (lines of text, then
// a pack) and a reftable, whose log blocks hold the reflogs.
var packHeads = [][]byte{[]byte("PACK\x00\x00\x00\x02"), []byte("PACK\x00\x00\x00\x03"), []byte("# v2 git"), []byte("# v3 git"), []byte("REFT")}

func isPack(head []byte) bool {
	return slices.ContainsFunc(packHeads, func(p []byte) bool { return bytes.HasPrefix(head, p) })
}

// file looks for a token in f's data, and in what its git objects inflate to if it holds any.
func (m *matcher) file(f *wsfs.File) (result, error) {
	if r, ok := m.linked[f.ID]; ok {
		return r, nil
	}
	m.data = dataReader{f: f}
	ok, err := m.in(&m.data, 0, false)
	if !ok && err == nil {
		left := max(inflateCap, inflateRatio*m.data.n)
		if h := m.data.head[:]; isPack(h) {
			ok, err = m.inPack(f, left)
		} else if zlibHead(h[0], h[1]) {
			ok, err = m.inLoose(f, left)
		}
	}
	r := result{hit: ok}
	if err == errInflateCap || err == broker.ErrInflate || err == errNear {
		r, err = result{true, true}, nil
	}
	if err == nil && f.Links > 1 && m.data.n > linkedMin {
		if len(m.linked) == linkedMax {
			return result{}, errLinked
		}
		m.linked[f.ID] = r
	}
	return r, err
}

// dataReader reads a file's data in order, without its holes: they read as zeros, so they hold no token.
type dataReader struct {
	f        file
	off, end int64   // the range of data being read
	n        int64   // the data read so far
	head     [8]byte // the file's first bytes, if they are data
}

func (d *dataReader) Read(p []byte) (int, error) {
	if d.off == d.end {
		var err error
		if d.off, d.end, err = d.f.NextData(d.off); err != nil {
			return 0, err
		}
		if d.off == d.end {
			return 0, io.EOF
		}
	}
	n, err := d.f.ReadAt(p[:min(int64(len(p)), d.end-d.off)], d.off)
	if d.off < int64(len(d.head)) {
		copy(d.head[d.off:], p[:n])
	}
	d.off, d.n = d.off+int64(n), d.n+int64(n)
	if n > 0 {
		err = nil // the next read gives it again
	}
	return n, err
}

// source reads a file from off on: first buf, the bytes at off that a window of it already holds, then the file.
type source struct {
	f   file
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

// inPack looks for a token in every object that git can read in the pack f, whose objects may inflate to left bytes. git
// takes an object's offset from an index, the pack's own or a multi-pack-index, and the session writes those. So the
// scan reads none: it takes each place in the pack where a zlib stream can start for an object's (#842). A damaged
// object then hides only itself, an object inside another's data is found, and no index can name one that the scan
// misses, or make it read one twice. An object's type is before its stream, where the scan would have to guess it: it
// reads each as a delta too.
func (m *matcher) inPack(f file, left int64) (bool, error) {
	for start, end := int64(0), int64(0); ; {
		var err error
		if start, end, err = f.NextData(end); err != nil || start == end {
			return false, err
		}
		for start < end {
			// the last byte read starts no stream here: it is the next window's first, or the byte after the data
			n, err := f.ReadAt(m.win[:min(int64(len(m.win)), end-start+1)], start)
			if err != nil && err != io.EOF {
				return false, err
			}
			for i := 0; i+1 < n; i++ {
				if !zlibHead(m.win[i], m.win[i+1]) {
					continue
				}
				m.src = source{f: f, off: start + int64(i), buf: m.win[i:n]}
				if ok, err := m.object(true, &left); ok || err != nil {
					return ok, err
				}
			}
			if n < 2 {
				break // the file's last byte, or it got shorter
			}
			start += int64(n - 1)
		}
	}
}

// inLoose looks for a token in f if it is a loose git object, which may inflate to left bytes.
func (m *matcher) inLoose(f file, left int64) (bool, error) {
	m.src = source{f: f}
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
	case err == broker.ErrInflate || err == errNear:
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
