package attach

import (
	"bufio"
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math/bits"
	"path"
	"regexp"
	"slices"
	"sync"
	"time"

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

// Hit is one file that holds a token. It never carries the token.
type Hit struct{ Path string }

// Scan looks for any of tokens in the workspace entries that changed since start (ctime: a session can't set it back):
// the first 256 MiB of each file body (scanCap, #174), symlink targets, and the name of every entry (changed or not),
// including loose git objects, which hold a committed file zlib-compressed, and every object in a git packfile (git gc
// moves loose objects there), up to 1 GiB of what a file's git objects inflate to (inflateCap). Symlinks are not
// followed.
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
		rel := e.Rel
		hit := func() error { hits = append(hits, Hit{rel}); return nil }
		if rel != "." && m.has([]byte(e.Name)) {
			// the hit names the entry's dir, never the name itself; nothing under a named dir is listed either
			hits = append(hits, Hit{path.Join(path.Dir(rel), "(an entry named with a token)")})
			if e.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		t := e.Mode.Type()
		if !t.IsRegular() && t&fs.ModeSymlink == 0 || e.Ctime.Before(since) {
			return nil
		}
		if t&fs.ModeSymlink != 0 {
			if l, err := e.Readlink(); err != nil {
				return err
			} else if m.has([]byte(l)) {
				return hit()
			}
			return nil
		}
		f, err := e.Open()
		if err != nil {
			return err
		}
		defer f.Close()
		// shortcut: each read stops at scanCap bytes of the file, and inflateCap of what its git objects inflate to,
		// so a sparse or zlib-bomb file costs at most that; a token past them is missed
		if ok, err := m.in(io.LimitReader(f, scanCap)); err != nil || ok {
			if err != nil {
				return err
			}
			return hit()
		}
		if looseObject(rel) {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			if z, err := zlib.NewReader(io.LimitReader(f, scanCap)); err == nil {
				if ok, _ := m.in(io.LimitReader(z, inflateCap)); ok { // a corrupt object is still scanned up to the damage
					return hit()
				}
			}
		}
		if n := packRe.FindStringSubmatch(e.Name); n != nil {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return err
			}
			if m.inPack(io.LimitReader(f, scanCap), len(n[1])/2) {
				return hit()
			}
		}
		return nil
	})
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

// scanCap bounds what Scan reads of one file, and inflateCap what it inflates from one (a var: tests lower it).
const scanCap = 256 << 20

var inflateCap int64 = 1 << 30

// matcher finds any token in a stream of any length: each chunk is searched with the last longest-1 bytes of the
// one before, so a token split across chunks is still found.
type matcher struct {
	pats    [][]byte
	longest int
}

func newMatcher(tokens []string) *matcher {
	m := &matcher{}
	for _, t := range tokens {
		m.pats = append(m.pats, []byte(t))
		m.longest = max(m.longest, len(t))
	}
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

func (m *matcher) in(r io.Reader) (bool, error) {
	buf := make([]byte, 0, m.longest-1+1<<20)
	for {
		n, err := io.ReadFull(r, buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if m.has(buf) {
			return true, nil
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			return false, nil
		}
		if err != nil {
			return false, err
		}
		keep := min(len(buf), m.longest-1)
		buf = append(buf[:0], buf[len(buf)-keep:]...)
	}
}

// packRe is a pack's name; its hex is the pack's hash, so its length is the repo's object id length (SHA-1 or SHA-256).
var packRe = regexp.MustCompile(`^pack-([0-9a-f]{40}|[0-9a-f]{64})\.pack$`)

// inPack inflates each object of a git pack (v2 or v3) and looks for a token in it: a base object's body, or the
// bytes a delta inserts. A corrupt pack is scanned up to the damage, as git can read no further either.
func (m *matcher) inPack(r io.Reader, idLen int) bool {
	br := bufio.NewReaderSize(r, 64<<10)       // an io.ByteReader: flate then reads no byte past its stream
	budget := &io.LimitedReader{N: inflateCap} // for all of the pack's objects together
	var h [12]byte
	if _, err := io.ReadFull(br, h[:]); err != nil || string(h[:4]) != "PACK" {
		return false
	}
	for n := binary.BigEndian.Uint32(h[8:]); n > 0; n-- {
		c, err := br.ReadByte()
		typ := c >> 4 & 7
		for err == nil && c&0x80 != 0 { // the rest of the size
			c, err = br.ReadByte()
		}
		switch {
		case err != nil:
			return false
		case typ == 6: // OFS_DELTA: the base's offset, a varint
			for c = 0x80; err == nil && c&0x80 != 0; {
				c, err = br.ReadByte()
			}
		case typ == 7: // REF_DELTA: the base's object id
			_, err = br.Discard(idLen)
		}
		if err != nil {
			return false
		}
		z, err := zlib.NewReader(br)
		if err != nil {
			return false
		}
		budget.R = z
		var body io.Reader = budget
		if typ >= 6 {
			body = &literals{r: bufio.NewReader(budget)} // a delta's inserts count against the budget too (#224)
		}
		if ok, err := m.in(body); ok || err != nil {
			return ok
		}
	}
	return false
}

// literals reads the bytes a git delta inserts, without its two sizes and its copy instructions: git cuts an insert
// into chunks of at most 127 bytes, so a token in the raw delta can be split by an instruction byte.
type literals struct {
	r    *bufio.Reader
	left int // of the current insert
	hdr  bool
}

func (l *literals) Read(p []byte) (int, error) {
	for !l.hdr { // the base's size and the result's, varints
		for i := 0; i < 2; {
			c, err := l.r.ReadByte()
			if err != nil {
				return 0, err
			}
			if c&0x80 == 0 {
				i++
			}
		}
		l.hdr = true
	}
	for l.left == 0 {
		op, err := l.r.ReadByte()
		if err != nil {
			return 0, err
		}
		if op&0x80 == 0 {
			l.left = int(op)
		} else if _, err := l.r.Discard(bits.OnesCount8(op & 0x7f)); err != nil { // a copy: its offset and size bytes
			return 0, err
		}
	}
	n, err := l.r.Read(p[:min(len(p), l.left)])
	l.left -= n
	return n, err
}

// objRe is a loose object's path in any git dir: .git, a bare repo, a separate git dir, the workspace itself (#210). A
// file that only has the name fails zlib at once.
var objRe = regexp.MustCompile(`(^|/)objects/[0-9a-f]{2}/[0-9a-f]{38,62}$`)

func looseObject(rel string) bool { return objRe.MatchString(rel) }
