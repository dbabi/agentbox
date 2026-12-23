package attach

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"agentbox/internal/broker"
	"agentbox/internal/wsfs"
)

// blobID is the id git gives a blob of b.
func blobID(b string) string {
	h := sha1.Sum(fmt.Appendf(nil, "blob %d\x00%s", len(b), b))
	return hex.EncodeToString(h[:])
}

// idTable is the fan-out table and the sorted ids that a pack index and a multi-pack-index both have.
func idTable(ids []string) []byte {
	var fan [256]uint32
	var raw []byte
	for _, id := range ids {
		b, _ := hex.DecodeString(id)
		raw = append(raw, b...)
		for i := int(b[0]); i < len(fan); i++ {
			fan[i]++
		}
	}
	var t []byte
	for _, n := range fan {
		t = binary.BigEndian.AppendUint32(t, n)
	}
	return append(t, raw...)
}

// packIndex is a pack's .idx, v2: the offset in the pack of each object id in at. Git believes both.
func packIndex(pack []byte, at map[string]int) []byte {
	ids := slices.Sorted(maps.Keys(at))
	b := append([]byte("\xfftOc\x00\x00\x00\x02"), idTable(ids)...)
	b = append(b, make([]byte, 4*len(ids))...) // the CRCs, which only a repack reads
	for _, id := range ids {
		b = binary.BigEndian.AppendUint32(b, uint32(at[id]))
	}
	b = append(b, pack[len(pack)-20:]...)
	sum := sha1.Sum(b)
	return append(b, sum[:]...)
}

// multiPackIndex is a multi-pack-index of the pack named name: the offset in it of each object id in at.
func multiPackIndex(name string, at map[string]int) []byte {
	ids := slices.Sorted(maps.Keys(at))
	names := append([]byte(name), make([]byte, 4-len(name)%4)...)
	table := idTable(ids)
	var offs []byte
	for _, id := range ids {
		offs = binary.BigEndian.AppendUint32(append(offs, 0, 0, 0, 0), uint32(at[id])) // pack 0
	}
	b := []byte("MIDX\x01\x01\x04\x00\x00\x00\x00\x01") // v1, SHA-1, 4 chunks, 1 pack
	at0 := uint64(len(b) + 5*12)
	for _, c := range []struct {
		id  string
		len int
	}{{"PNAM", len(names)}, {"OIDF", 256 * 4}, {"OIDL", len(table) - 256*4}, {"OOFF", len(offs)}, {"\x00\x00\x00\x00", 0}} {
		b = binary.BigEndian.AppendUint64(append(b, c.id...), at0)
		at0 += uint64(c.len)
	}
	b = slices.Concat(b, names, table, offs)
	sum := sha1.Sum(b)
	return append(b, sum[:]...)
}

func deflate(b []byte, level int) []byte {
	var z bytes.Buffer
	w, _ := zlib.NewWriterLevel(&z, level)
	w.Write(b)
	w.Close()
	return z.Bytes()
}

// #842: whatever file of a workspace git reads a token's object from, the scan finds it there: after a damaged object,
// inside another object's data, in a pack or an object store of any name, behind a link, and at an offset that only a
// multi-pack-index gives. Each case has git print the object first.
func TestScanWhatGitReads(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	secret := "x := `" + access + "`\n"
	loose := deflate(fmt.Appendf(nil, "blob %d\x00%s", len(secret), secret), zlib.DefaultCompression)
	id := blobID(secret)

	// a pack of two blobs, the token in the second, and where each starts
	first := strings.Repeat("ordinary text, no token in it\n", 40)
	two := packOf(20, packObj{3, []byte(first)}, packObj{3, []byte(secret)})
	second := len(packOf(20, packObj{3, []byte(first)})) - 20
	broken := slices.Clone(two)
	copy(broken[20:24], "\xff\xff\xff\xff") // in the first's stream
	both := map[string]int{blobID(first): 12, id: second}

	// a pack of one blob whose data, stored as it is, holds the object with the token. The header counts both
	inner := packOf(20, packObj{3, []byte(secret)})
	inner = inner[12 : len(inner)-20]
	outer := string(inner) + "and more\n"
	nested := packOf(20, packObj{3, []byte(outer)})
	hdr := bytes.Index(nested, []byte{0x78, 0x9c})
	nested = slices.Concat(nested[:hdr], deflate([]byte(outer), zlib.NoCompression), make([]byte, 20))
	nested[11] = 2
	at := bytes.Index(nested, inner)
	if at < 0 {
		t.Fatal("the outer blob is not stored as it is")
	}

	// a pack whose header gives the object 5 bytes: git streams a blob over core.bigFileThreshold to its stream's end
	short := packOf(20, packObj{3, []byte(secret)})
	short = slices.Concat(short[:12], []byte{3<<4 | 5}, short[bytes.Index(short, []byte{0x78, 0x9c}):])

	const packs = ".git/objects/pack/"
	name := "pack-" + strings.Repeat("a", 40)
	git := func(dir string, args ...string) ([]byte, error) {
		c := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.com"}, args...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		return c.CombinedOutput()
	}
	// scan has git read the object in repo, then expects one hit in ws
	scan := func(t *testing.T, repo, ws, want string, args ...string) {
		t.Helper()
		if out, err := git(repo, append(args, "cat-file", "blob", id)...); err != nil || string(out) != secret {
			t.Fatalf("git doesn't read the object: %v %q", err, out)
		}
		if hits, err := Scan(ws, time.Time{}, []string{access}); err != nil || !slices.Equal(hits, []Hit{{Path: want}}) {
			t.Fatalf("hits %v %v, want %s", hits, err, want)
		}
	}
	for _, tc := range []struct {
		name  string
		files map[string][]byte
		links map[string]string
		want  string   // the file that holds the token
		args  []string // for git
	}{
		{"after a damaged object", map[string][]byte{packs + name + ".pack": broken, packs + name + ".idx": packIndex(broken, both)}, nil, packs + name + ".pack", nil},
		{"inside another object's data", map[string][]byte{packs + name + ".pack": nested, packs + name + ".idx": packIndex(nested, map[string]int{blobID(outer): 12, id: at})},
			nil, packs + name + ".pack", nil},
		{"past the size its header gives", map[string][]byte{packs + name + ".pack": short, packs + name + ".idx": packIndex(short, map[string]int{id: 12})},
			nil, packs + name + ".pack", []string{"-c", "core.bigFileThreshold=1"}},
		{"a pack of another name", map[string][]byte{packs + "cache.pack": two, packs + "cache.idx": packIndex(two, both)}, nil, packs + "cache.pack", nil},
		{"a pack and its index behind links", map[string][]byte{"assets/a.bin": two, "assets/b.bin": packIndex(two, both)},
			map[string]string{packs + "x.pack": "../../../assets/a.bin", packs + "x.idx": "../../../assets/b.bin"}, "assets/a.bin", nil},
		{"an offset only the multi-pack-index gives", map[string][]byte{packs + name + ".pack": nested,
			packs + name + ".idx": packIndex(nested, map[string]int{blobID(outer): 12, blobID("other"): 12}), packs + "multi-pack-index": multiPackIndex(name+".idx", map[string]int{id: at})},
			nil, packs + name + ".pack", nil},
		{"an object store of another name", map[string][]byte{"assets/" + id[:2] + "/" + id[2:]: loose, ".git/objects/info/alternates": []byte("../../assets\n")},
			nil, "assets/" + id[:2] + "/" + id[2:], nil},
		{"a loose object behind a link", map[string][]byte{"notes.dat": loose}, map[string]string{".git/objects/" + id[:2] + "/" + id[2:]: "../../../notes.dat"}, "notes.dat", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			if out, err := git(ws, "init", "-q"); err != nil {
				t.Fatalf("%v %s", err, out)
			}
			for p, b := range tc.files {
				os.MkdirAll(filepath.Dir(filepath.Join(ws, p)), 0o755)
				os.WriteFile(filepath.Join(ws, p), b, 0o644)
			}
			for p, to := range tc.links {
				os.MkdirAll(filepath.Dir(filepath.Join(ws, p)), 0o755)
				os.Symlink(to, filepath.Join(ws, p))
			}
			scan(t, ws, ws, tc.want, tc.args...)
		})
	}
	t.Run("a bundle", func(t *testing.T) {
		from, ws, to := t.TempDir(), t.TempDir(), t.TempDir()
		os.WriteFile(filepath.Join(from, "f.go"), []byte(secret), 0o644)
		for _, c := range [][]string{{from, "init", "-q"}, {from, "add", "f.go"}, {from, "commit", "-qm", "f"}, {from, "bundle", "create", "-q", filepath.Join(ws, "work"), "HEAD"},
			{to, "init", "-q"}, {to, "fetch", "-q", filepath.Join(ws, "work"), "HEAD"}} {
			if out, err := git(c[0], c[1:]...); err != nil {
				t.Fatalf("git %q: %v %s", c[1:], err, out)
			}
		}
		scan(t, to, ws, "work")
	})
	t.Run("a reflog in a reftable", func(t *testing.T) {
		ws := t.TempDir()
		for _, c := range [][]string{{"init", "-q", "--ref-format=reftable"}, {"commit", "-q", "--allow-empty", "-m", "first"}, {"update-ref", "-m", "note " + access, "HEAD", "HEAD"}} {
			if out, err := git(ws, c...); err != nil {
				t.Fatalf("git %q: %v %s", c, err, out)
			}
		}
		if out, err := git(ws, "reflog"); err != nil || !strings.Contains(string(out), access) {
			t.Fatalf("git doesn't print the token: %v %s", err, out)
		}
		hits, err := Scan(ws, time.Time{}, []string{access})
		if err != nil || len(hits) != 1 || hits[0].Unread || !strings.HasPrefix(hits[0].Path, ".git/reftable/") {
			t.Fatalf("hits %v %v, want the reftable", hits, err)
		}
	})
}

// #842: a file that git can't read an object from is no hit, as a repo's test data can be one: a damaged pack, a zlib
// stream of another program, whatever it inflates to, and text that starts as a pack does.
func TestScanNotGits(t *testing.T) {
	defer func(n int64) { inflateCap = n }(inflateCap)
	inflateCap = 1 << 20
	broken := packOf(20, packObj{3, []byte(strings.Repeat("ordinary text\n", 40))}, packObj{3, []byte("and more of it")})
	copy(broken[20:24], "\xff\xff\xff\xff")
	var flushed bytes.Buffer
	w := zlib.NewWriter(&flushed)
	for i := range 3 * broker.InflateBlocks {
		fmt.Fprintln(w, "record", i)
		w.Flush() // ends a deflate block
	}
	w.Close()
	ws := t.TempDir()
	for name, b := range map[string][]byte{
		"broken.pack": broken, "cut.pack": broken[:60], "PACKAGES": []byte("PACKAGES that hold zlib's x\x9c"),
		"bomb.zz": deflate(make([]byte, 8<<20), zlib.BestCompression), "log.zz": flushed.Bytes(), "short.zz": deflate([]byte("x"), 6),
	} {
		os.WriteFile(filepath.Join(ws, name), b, 0o644)
	}
	if hits, err := Scan(ws, time.Time{}, []string{access}); err != nil || len(hits) != 0 {
		t.Fatalf("hits %v %v, want none", hits, err)
	}
}

// failing is a file whose reads end at the byte at with err: a disk that fails there, or, with io.EOF, a file that got
// shorter once it was open.
type failing struct {
	b   []byte
	at  int64
	err error
}

var errDisk = errors.New("the disk fails")

func (f failing) ReadAt(p []byte, off int64) (int, error) {
	if off+int64(len(p)) <= f.at {
		return bytes.NewReader(f.b).ReadAt(p, off)
	}
	n, _ := bytes.NewReader(f.b).ReadAt(p[:max(0, f.at-off)], off)
	return n, f.err
}

// Packs that a session writes to hide a token from inPack, or to make it work without end. They are seeds for a fuzz
// target of the milestone 7 list (#745).
func TestInPackHostile(t *testing.T) {
	defer func(c, m int64) { inflateCap, inflateMax = c, m }(inflateCap, inflateMax)
	inflateCap, inflateMax = 4<<20, 1<<30
	head := []byte("PACK\x00\x00\x00\x02\x00\x00\x00\x01")
	blob := func(at int, b []byte, level int) []byte { // a pack whose one object's stream starts at the byte at
		return slices.Concat(head, make([]byte, at-len(head)-1), []byte{3 << 4}, deflate(b, level), make([]byte, 20))
	}
	noise := make([]byte, 3*chunk)
	rand.NewChaCha8([32]byte{}).Read(noise)
	long := append(noise, access...) // the token is 3 windows from its object's start, and not in the pack as it is
	chain := []packObj{{3, []byte("base")}}
	for range 1000 {
		chain = append(chain, packObj{6, []byte("one more")})
	}
	// each 7 bytes start a stream, whose stored block of 65,529 bytes ends where a later one's block starts: so each stream
	// covers the rest of the pack
	nest := append(head, bytes.Repeat([]byte("\x78\x01\x00\xf9\xff\x06\x00"), 1<<20/7)...)
	for _, tc := range []struct {
		name  string
		f     io.ReaderAt
		found bool
		err   error
	}{
		{"a stream that starts before the window's last byte", bytes.NewReader(blob(chunk-2, []byte(access), 6)), true, nil},
		{"a stream that starts at the window's last byte", bytes.NewReader(blob(chunk-1, []byte(access), 6)), true, nil},
		{"a stream that starts at the next window", bytes.NewReader(blob(chunk, []byte(access), 6)), true, nil},
		{"an object longer than the window", bytes.NewReader(blob(100, long, zlib.HuffmanOnly)), true, nil},
		{"an object cut before the token", bytes.NewReader(blob(100, long, zlib.HuffmanOnly)[:2*chunk]), false, nil},
		{"a delta with a SHA-256 base", bytes.NewReader(packOf(32, packObj{3, []byte("base")}, packObj{7, []byte(access)})), true, nil},
		{"the last of a chain of deltas", bytes.NewReader(packOf(20, append(chain, packObj{6, []byte(access)})...)), true, nil},
		{"no object by its header", bytes.NewReader(append([]byte("PACK\x00\x00\x00\x02\x00\x00\x00\x00"), packOf(20, packObj{3, []byte(access)})[12:]...)), true, nil},
		{"nothing after the start of a stream", bytes.NewReader(append(head[:12:12], 0x33, 0x78, 0x9c)), false, nil},
		{"streams that each cover the rest", bytes.NewReader(nest), false, errInflateCap},
		{"a stream at every other byte", bytes.NewReader(bytes.Repeat([]byte("\x78\x01"), 1<<20)), false, errInflateMax},
		{"a disk that fails where objects are looked for", failing{blob(3*chunk, []byte(access), 6), 2 * chunk, errDisk}, false, errDisk},
		{"a disk that fails inside an object", failing{blob(100, long, zlib.HuffmanOnly), 2 * chunk, errDisk}, false, errDisk},
		{"a pack cut while it is read", failing{blob(3*chunk, []byte(access), 6), 2*chunk + 1, io.EOF}, false, nil},
		{"a pack cut inside an object while it is read", failing{blob(100, long, zlib.HuffmanOnly), 2 * chunk, io.EOF}, false, nil},
	} {
		m := newMatcher([]string{access})
		if found, err := m.inPack(tc.f); found != tc.found || err != tc.err {
			t.Errorf("%s: %v %v, want %v %v", tc.name, found, err, tc.found, tc.err)
		}
	}
}

// A token is found wherever a chunk ends inside it, in a stream as it is and in what a git delta inserts: this one's
// instructions cut it every 16 bytes.
func TestInSplit(t *testing.T) {
	m := newMatcher([]string{"another-token-of-28-bytes-ab", access})
	first := cap(m.buf) // the first chunk's size
	for i := range len(access) + 20 {
		text := append(bytes.Repeat([]byte("x"), first-i), access...)
		if ok, err := m.in(bytes.NewReader(text), 0, false); !ok || err != nil {
			t.Fatalf("a token %d bytes before the first chunk's end: %v %v", i, ok, err)
		}
		d := []byte{0, 0}
		for rest := append(bytes.Repeat([]byte("x"), first/17*16-i), access...); len(rest) > 0; rest = rest[min(16, len(rest)):] {
			d = append(append(d, byte(min(16, len(rest)))), rest[:min(16, len(rest))]...)
		}
		if ok, err := m.in(bytes.NewReader(d), 0, true); !ok || err != nil {
			t.Fatalf("a token that a delta inserts, %d bytes before about the first chunk's end: %v %v", i, ok, err)
		}
	}
	if got := new(delta).inserts(nil, []byte{0, 0, 2, 'a', 'b', 0, 2, 'c', 'd'}); string(got) != "ab" {
		t.Errorf("a delta with the instruction 0, past which git reads nothing, inserts %q, want ab", got)
	}
}

// A file that can't be read to its end fails the scan: it is never clean. A disk may fail only the second time, when the
// scan reads the file's object.
func TestScanReadError(t *testing.T) {
	m := newMatcher([]string{access})
	f := failing{deflate(append([]byte("blob 9\x00"), make([]byte, 9*chunk)...), zlib.NoCompression), 2*chunk + 1, errDisk}
	if ok, err := m.in(io.NewSectionReader(f, 0, 9*chunk), 0, false); ok || err != errDisk {
		t.Errorf("a disk that fails: %v %v, want its error", ok, err)
	}
	if ok, err := m.inLoose(f); ok || err != errDisk {
		t.Errorf("a disk that fails inside an object: %v %v, want its error", ok, err)
	}
	ws := t.TempDir()
	os.WriteFile(filepath.Join(ws, "f"), []byte("ordinary text"), 0o644)
	err := wsfs.Walk(ws, func(e wsfs.Entry) error {
		if e.IsDir() {
			return nil
		}
		f, err := e.Open()
		if err != nil {
			return err
		}
		f.Close()
		r, err := m.file(f)
		if err == nil {
			t.Errorf("a closed file is %+v", r)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
