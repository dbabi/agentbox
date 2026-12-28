package audit

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"syscall"
	"testing"
)

// exportBox is a fake auditd's dir holding segments 1 to 3 or more, and Export's tar of it.
func exportBox(t testing.TB) (string, []byte) {
	t.Helper()
	dir := tempDir(t)
	s := fakeServer(t, dir, 1024)
	for i := 0; i < 15; i++ {
		if rep := s.Handle("proxy", 1000, 42, fmt.Appendf(nil, `{"type":"TAINT","subject":"task:T%d","source":"connect:example.com"}`, i)); !rep.OK {
			t.Fatalf("record %d: %+v", i, rep)
		}
	}
	if ns, _ := Segments(dir); len(ns) < 3 {
		t.Fatalf("segments %v, want 3 or more", ns)
	}
	var b bytes.Buffer
	if err := Export(&b, dir); err != nil {
		t.Fatal(err)
	}
	return dir, b.Bytes()
}

type tarEntry struct {
	h    tar.Header
	data string
}

// tarOf is a tar of es, with its end.
func tarOf(t testing.TB, es ...tarEntry) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, e := range es {
		e.h.Size = int64(len(e.data))
		if err := tw.WriteHeader(&e.h); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(e.data))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func reg(name, data string) tarEntry {
	return tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: 0o640}, data}
}

// #133: Export writes each segment, ascending, as a regular file named by SegName, mode 0640, with its bytes, and
// ReadExport hands each back as it was; WalkExport reports the chain as VerifyDir does. A symlink or a FIFO planted at
// a segment name is no segment, so it is never read, and a hard link fails the export before its bytes, leaving a tar
// without its end.
func TestExport(t *testing.T) {
	dir, out := exportBox(t)
	ns, _ := Segments(dir)
	var got []uint64
	err := ReadExport(bytes.NewReader(out), func(n uint64, data []byte) error {
		if want, _ := os.ReadFile(filepath.Join(dir, SegName(n))); !bytes.Equal(data, want) {
			t.Errorf("%s: %d bytes, want the file's %d", SegName(n), len(data), len(want))
		}
		got = append(got, n)
		return nil
	})
	if err != nil || !slices.Equal(got, ns) {
		t.Fatalf("ReadExport: %v, segments %v, want %v", err, got, ns)
	}
	tr := tar.NewReader(bytes.NewReader(out))
	for _, n := range ns {
		if h, err := tr.Next(); err != nil || h.Name != SegName(n) || h.Typeflag != tar.TypeReg || h.Mode != 0o640 || h.PAXRecords != nil {
			t.Fatalf("entry for %s: %+v, %v", SegName(n), h, err)
		}
	}
	rep, err := WalkExport(bytes.NewReader(out), nil)
	if want, werr := VerifyDir(dir); err != nil || werr != nil || !reflect.DeepEqual(rep, want) {
		t.Fatalf("WalkExport %+v, %v; VerifyDir %+v, %v", rep, err, want, werr)
	}

	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("a root-only file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	last := ns[len(ns)-1]
	if err := errors.Join(os.Symlink(secret, filepath.Join(dir, SegName(last+1))), syscall.Mkfifo(filepath.Join(dir, SegName(last+2)), 0o640)); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := Export(&b, dir); err != nil || !bytes.Equal(b.Bytes(), out) {
		t.Fatalf("with a symlink and a FIFO planted: %v; the tar changed: %v", err, !bytes.Equal(b.Bytes(), out))
	}
	if err := os.Link(secret, filepath.Join(dir, SegName(last+3))); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := Export(&b, dir); err == nil || bytes.Contains(b.Bytes(), []byte("root-only")) {
		t.Fatalf("with a hard link planted: %v, and the tar holds its bytes: %v", err, bytes.Contains(b.Bytes(), []byte("root-only")))
	}
	if err := ReadExport(bytes.NewReader(b.Bytes()), nil); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Fatalf("the failed export: %v, want cut short", err)
	}
}

// #133: ReadExport refuses an entry that is no segment file (a symlink, a hard link, a directory, a FIFO, a name with
// a path or ../, another name), a segment twice or out of order, one over MaxSegment before it reads its bytes, PAX
// records, a stream cut short at any byte, bytes after the tar's end, and anything that is no tar. seg's error ends it.
func TestReadExport(t *testing.T) {
	_, out := exportBox(t)
	seg1 := "{}\n"
	refused := map[string][]byte{
		"a symlink":           tarOf(t, tarEntry{tar.Header{Typeflag: tar.TypeSymlink, Name: SegName(1), Linkname: "/etc/shadow"}, ""}),
		"a hard link":         tarOf(t, reg(SegName(1), seg1), tarEntry{tar.Header{Typeflag: tar.TypeLink, Name: SegName(2), Linkname: SegName(1)}, ""}),
		"a directory":         tarOf(t, tarEntry{tar.Header{Typeflag: tar.TypeDir, Name: SegName(1) + "/"}, ""}),
		"a FIFO":              tarOf(t, tarEntry{tar.Header{Typeflag: tar.TypeFifo, Name: SegName(1)}, ""}),
		"../":                 tarOf(t, reg("../"+SegName(1), seg1)),
		"./":                  tarOf(t, reg("./"+SegName(1), seg1)),
		"an absolute path":    tarOf(t, reg("/"+SegName(1), seg1)),
		"a dir in the name":   tarOf(t, reg("audit/"+SegName(1), seg1)),
		"more zeros":          tarOf(t, reg("seg-0000001.jsonl", seg1)),
		"too few digits":      tarOf(t, reg("seg-1.jsonl", seg1)),
		"another file":        tarOf(t, reg("taint.db", seg1)),
		"a suffix":            tarOf(t, reg(SegName(1)+".bak", seg1)),
		"a segment twice":     tarOf(t, reg(SegName(1), seg1), reg(SegName(1), seg1)),
		"segments descending": tarOf(t, reg(SegName(2), seg1), reg(SegName(1), seg1)),
		"PAX records":         tarOf(t, tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: SegName(1), Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": "x"}}, seg1}),
		"bytes after the end": append(slices.Clone(out), 'x'),
		"zeros after the end": append(slices.Clone(out), make([]byte, 512)...),
		"no tar":              []byte("seg-000001.jsonl\n" + seg1),
		"nothing":             nil,
	}
	for name, b := range refused {
		if err := ReadExport(bytes.NewReader(b), nil); err == nil {
			t.Errorf("%s: passed", name)
		}
	}
	// over MaxSegment: refused at its header, with no read of its bytes, which never come
	var big bytes.Buffer
	if err := tar.NewWriter(&big).WriteHeader(&tar.Header{Typeflag: tar.TypeReg, Name: SegName(1), Size: MaxSegment + 1}); err != nil {
		t.Fatal(err)
	}
	if err := ReadExport(&big, nil); err == nil || !strings.Contains(err.Error(), "over 134217728") {
		t.Errorf("a segment over MaxSegment: %v", err)
	}
	// cut short at any byte, between two entries and inside the end included
	for n := range len(out) {
		if err := ReadExport(bytes.NewReader(out[:n]), nil); err == nil {
			t.Fatalf("cut at byte %d of %d: passed", n, len(out))
		}
	}
	stop := errors.New("stop")
	calls := 0
	if err := ReadExport(bytes.NewReader(out), func(uint64, []byte) error { calls++; return stop }); err != stop || calls != 1 {
		t.Errorf("seg's error: %v after %d calls", err, calls)
	}
	if err := ReadExport(bytes.NewReader(tarOf(t)), nil); err != nil {
		t.Errorf("an empty tar: %v", err) // no segment: the walk's to refuse
	}
	if _, err := WalkExport(bytes.NewReader(tarOf(t)), nil); err == nil || err.Error() != "no segments" {
		t.Errorf("WalkExport of an empty tar: %v", err)
	}
}

// chainSeg is one segment's lines of records of types, chained after prev and seq, with a close's body naming the
// record before it, and the last line's hash and seq.
func chainSeg(prev string, seq uint64, types ...string) ([]byte, string, uint64) {
	var b []byte
	for _, typ := range types {
		seq++
		r := Record{Seq: seq, Prev: prev, TsWall: 1, BootID: "b", Type: typ, Producer: "auditd"}
		if typ == TypeClose {
			r.Body, _ = json.Marshal(closeBody{seq - 1, prev})
		}
		line, _ := json.Marshal(r)
		prev = lineHash(line)
		b = append(append(b, line...), '\n')
	}
	return b, prev, seq
}

// #133: every verify needs the chain to start at seg-000001, whose first record has seq 1 and prev all zeros. A chain
// that is whole but starts at seg-000002, at seq 2 or after another prev fails, in a dir and in an export alike; so
// does a first segment with no record.
func TestVerifyChainStart(t *testing.T) {
	check := func(name string, segs map[uint64][]byte, want string) {
		t.Helper()
		dir := t.TempDir()
		for n, b := range segs {
			if err := os.WriteFile(filepath.Join(dir, SegName(n)), b, 0o640); err != nil {
				t.Fatal(err)
			}
		}
		var out bytes.Buffer
		if err := Export(&out, dir); err != nil {
			t.Fatal(err)
		}
		_, derr := VerifyDir(dir)
		_, xerr := WalkExport(&out, nil)
		for _, err := range []error{derr, xerr} {
			if want == "" && err != nil || want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s: %v, want %q", name, err, want)
			}
		}
	}
	s1, h, seq := chainSeg(ZeroHash, 0, TypeOpen, "TAINT", TypeClose)
	s2, h2, seq2 := chainSeg(h, seq, TypeOpen, "TAINT", TypeClose)
	s3, _, _ := chainSeg(h2, seq2, TypeOpen, "TAINT")
	check("a whole chain", map[uint64][]byte{1: s1, 2: s2, 3: s3}, "")
	check("seg-000001 gone", map[uint64][]byte{2: s2, 3: s3}, "segment seg-000001.jsonl is missing")
	late, _, _ := chainSeg(ZeroHash, 1, TypeOpen, "TAINT")
	check("a first record at seq 2", map[uint64][]byte{1: late}, "seg-000001.jsonl: no record starts the chain")
	other, _, _ := chainSeg(lineHash([]byte("x")), 0, TypeOpen, "TAINT")
	check("a first record after another prev", map[uint64][]byte{1: other}, "seg-000001.jsonl: no record starts the chain")
	check("seg-000001 empty", map[uint64][]byte{1: nil}, "seg-000001.jsonl: no record starts the chain")
	check("an empty newest segment", map[uint64][]byte{1: s1, 2: nil}, "")
	check("a segment after the empty one", map[uint64][]byte{1: s1, 2: nil, 3: s3}, "seg-000002.jsonl: a segment with a successor must end in close")
}

// #117: ReadChain hands out the segments of a chain that verifies, each up to its last whole record, and the last record's number and
// hash. A chain that doesn't verify, or a file that is no segment, is an error, and so is one of seg.
func TestReadChain(t *testing.T) {
	s1, h1, n1 := chainSeg(ZeroHash, 0, TypeOpen, "TAINT", TypeClose)
	s2, h2, n2 := chainSeg(h1, n1, TypeOpen, "TAINT", TypeClose)
	s3, h3, n3 := chainSeg(h2, n2, TypeOpen, "TAINT")
	bad := bytes.Replace(s2, []byte(`"TAINT"`), []byte(`"TAINX"`), 1)
	for _, c := range []struct {
		name string
		segs [][]byte
		want int // of segs
		seq  uint64
		hash string
		err  string
	}{
		{"an open one", [][]byte{s1, s2, s3}, 3, n3, h3, ""},
		{"a record half written", [][]byte{s1, s2, append(slices.Clone(s3), `{"seq":`...)}, 3, n3, h3, ""},
		{"lines that no record declares yet", [][]byte{s1, append(slices.Clone(s2[:len(s2)-1]), "x\ny\n"...)}, 2, 0, "", ""},
		{"an empty newest one", [][]byte{s1, s2, nil}, 2, n2, h2, ""},
		{"a changed record", [][]byte{s1, bad, s3}, 2, 0, "", "must end in close"}, // seg gets what comes before it
		{"no close", [][]byte{s1[:bytes.LastIndexByte(s1[:len(s1)-1], '\n')+1], s2}, 1, 0, "", "must end in close"},
		{"no segment", nil, 0, 0, "", "no segments"},
	} {
		dir := t.TempDir()
		for i, b := range c.segs {
			if err := os.WriteFile(filepath.Join(dir, SegName(uint64(i+1))), b, 0o640); err != nil {
				t.Fatal(err)
			}
		}
		var got [][]byte
		seq, hash, err := ReadChain(dir, func(n uint64, data []byte) error {
			if n != uint64(len(got)+1) {
				t.Errorf("%s: segment %d comes after %d", c.name, n, len(got))
			}
			got = append(got, slices.Clone(data))
			return nil
		})
		_, verr := VerifyDir(dir)
		if (err == nil) != (c.err == "") || err != nil && !strings.Contains(err.Error(), c.err) || (verr == nil) != (err == nil) {
			t.Errorf("%s: %v, and VerifyDir says %v; want %q", c.name, err, verr, c.err)
		}
		if len(got) != c.want {
			t.Fatalf("%s: %d segments, want %d", c.name, len(got), c.want)
		}
		for i, b := range got {
			if !bytes.HasPrefix(c.segs[i], b) || b[len(b)-1] != '\n' || bytes.HasSuffix(b, []byte("y\n")) {
				t.Errorf("%s: segment %d is %q", c.name, i+1, b)
			}
		}
		if c.hash != "" && (seq != c.seq || hash != c.hash) {
			t.Errorf("%s: ends at %d %s, want %d %s", c.name, seq, hash, c.seq, c.hash)
		}
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, SegName(1)), s1, 0o640); err != nil {
		t.Fatal(err)
	}
	full := errors.New("no room")
	if _, _, err := ReadChain(dir, func(uint64, []byte) error { return full }); err != full {
		t.Errorf("seg's error: %v", err)
	}
	if err := os.Link(filepath.Join(dir, SegName(1)), filepath.Join(dir, "x")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadChain(dir, func(uint64, []byte) error { return nil }); err == nil || !strings.Contains(err.Error(), "one link") {
		t.Errorf("a segment with a second name: %v", err)
	}
	big := t.TempDir()
	if err := os.WriteFile(filepath.Join(big, SegName(1)), nil, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(filepath.Join(big, SegName(1)), MaxSegment+1); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadChain(big, func(uint64, []byte) error { return nil }); err == nil || !strings.Contains(err.Error(), "over 134217728") {
		t.Errorf("a segment that is too long: %v", err)
	}
}
