package audit

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Fuzz targets for auditd's inputs: producer request lines, segment files read back at start and by verify, and the
// line reader both sockets use (issue #10).

// FuzzScanSegment reads segment files as auditd's start and verify do. Its seeds come from a server on fakeSeal, so it
// fuzzes without root, as the nightly jobs run it (#270).
func FuzzScanSegment(f *testing.F) {
	dir := f.TempDir()
	s := fakeServer(f, dir, 2048) // small segments: the seeds hold sealed ones and the open one
	for i := 0; i < 30; i++ {
		if rep := s.Handle("proxy", 1000, 42, fmt.Appendf(nil, `{"type":"TAINT","subject":"task:T%d","source":"connect:example.com"}`, i)); !rep.OK {
			f.Fatalf("seed record: %+v", rep)
		}
	}
	ns, _ := Segments(dir)
	for _, n := range ns {
		data, err := os.ReadFile(filepath.Join(dir, SegName(n)))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data, "", uint64(0), false)
		f.Add(append(data, "garbage\n{\"seq\":"...), ZeroHash, uint64(0), true)
	}
	f.Fuzz(func(t *testing.T, data []byte, prev string, seq uint64, anchor bool) {
		s, err := ScanSegment(data, prev, seq, anchor)
		if s == nil || s.End < 0 || s.End > s.Size || s.Undeclared() < 0 {
			t.Fatalf("scan %+v", s)
		}
		if err == nil && s.Records > 0 && (s.Last == nil || s.OpenRec == nil || data[s.End-1] != '\n') {
			t.Fatalf("scan %+v", s)
		}
	})
}

// fakeSeal is Files without chattr, so the fuzz server runs unprivileged on Linux too.
type fakeSeal struct{ dir string }

func (s fakeSeal) Create(seg uint64) error { return s.touch(seg) }
func (s fakeSeal) Seal(seg uint64, _ string) error {
	return s.touch(seg + 1)
}
func (s fakeSeal) touch(seg uint64) error {
	f, err := os.OpenFile(filepath.Join(s.dir, SegName(seg)), os.O_CREATE|os.O_RDONLY, 0o640)
	if err != nil {
		return err
	}
	return f.Close()
}

// fakeServer is a started auditd on dir with fakeSeal and test clocks; it closes when tb ends.
func fakeServer(tb testing.TB, dir string, segmentBytes int64) *Server {
	var wall, boot int64 = 1_800_000_000_000, 5000
	s := &Server{Dir: dir, Seal: fakeSeal{dir}, SegmentBytes: segmentBytes, ReserveBytes: 1 << 20, BootID: "boot-1",
		Wall: func() int64 { wall += 10; return wall }, Boot: func() int64 { boot += 10; return boot },
		Avail: func() (uint64, error) { return 100 << 30, nil }}
	if err := s.Start(); err != nil {
		tb.Fatal(err)
	}
	if err := s.Settle(); err != nil { // as the daemon, after READY=1
		tb.Fatal(err)
	}
	tb.Cleanup(func() { s.Close() })
	return s
}

// m8Seeds are records of milestone 8, which auditd takes from agentboxd in this order (#949): the two that are only
// logged, then an op of agentboxd with its text hashed, and its RESULT. TestHandleSeeds shows that it takes them.
var m8Seeds = []string{
	`{"type":"BUS_STRIP","task":"task_01JF0000000000000000000000","op":"bus.task.send","count":2}`,
	`{"type":"PAD_OVERRUN","op":"bus.task.get","code":"NOT_FOUND_OR_NOT_OWNED","ms":7}`,
	`{"type":"INTENT","opId":"op_01JF0000000000000000000001","name":"memory.write","agent":"a","args":{"scope":"agent/a","title":{"sha256":"` +
		strings.Repeat("4", 64) + `","len":9},"body":{"sha256":"` + strings.Repeat("5", 64) + `","len":40}},"taintEpochs":{}}`,
	`{"type":"RESULT","opId":"op_01JF0000000000000000000001","name":"memory.write","status":"executed","outputs":{"id":` +
		`"fact_01JF0000000000000000000000","state":"active","bound":false}}`,
}

// clearSeed is a workspace's TAINT, its signed clear (#951), whose RESULT is line 2, and the question what it is now, all of
// them rootd's.
var clearSeed = []string{
	`{"type":"TAINT","subject":"workspace:claude#3","source":"proxy:h.example:443"}`,
	clearRec(clearID(1), "workspace:claude#3", "snap_01M835M8X3M3NJE9SMNZESK3EY", 1),
	result(clearID(1), "executed"),
	`{"type":"taint.subject","subject":"workspace:claude#3"}`,
}

// boundSeed is a task's writer row, a TAINT of its workspace, and the INTENT of a write that is bound to it (#961): from rootd, the
// proxy and agentboxd.
var boundSeed = []string{
	`{"type":"WRITER_ADD","holder":"task:T1","workspace":"workspace:claude#1"}`,
	`{"type":"TAINT","subject":"workspace:claude#1","source":"proxy:h.example:443"}`,
	boundRec(1, "memory.write", "T1", "workspace:claude#1", 1),
}

// boundRows counts the rows of s's taint.db that say what line says: its one workspace is tainted at this epoch, with its task as
// a writer. ok is false for a line that isn't the INTENT of a bound fact.
func boundRows(tb testing.TB, s *Server, line []byte) (n int, ok bool) {
	var r request
	json.Unmarshal(line, &r)
	if r.Type != "INTENT" || r.Name != "memory.write" && r.Name != "memory.forget" || len(r.TaintEpochs) != 1 {
		return 0, false
	}
	for ws, e := range r.TaintEpochs {
		if ok = strings.HasPrefix(ws, "workspace:"); !ok {
			return 0, false
		}
		if err := s.db.QueryRow("SELECT count(*) FROM taint t JOIN writers w ON w.workspace=t.subject WHERE t.subject=? AND t.tainted=1 AND t.epoch=? AND w.holder=?",
			ws, e, "task:"+r.Task).Scan(&n); err != nil {
			tb.Fatal(err)
		}
	}
	return n, ok
}

// tainted are the subjects that s has tainted.
func tainted(tb testing.TB, s *Server) map[string]bool {
	m := map[string]bool{}
	rows, err := s.db.Query("SELECT subject FROM taint WHERE tainted")
	for err == nil && rows.Next() {
		var sub string
		err = rows.Scan(&sub)
		m[sub] = true
	}
	if err == nil {
		err = closeRows(rows)
	}
	if err != nil {
		tb.Fatal(err)
	}
	return m
}

func TestHandleSeeds(t *testing.T) {
	s := fakeServer(t, t.TempDir(), 4096)
	for _, l := range m8Seeds {
		if rep := s.Handle("agentboxd", 1000, 42, []byte(l)); !rep.OK {
			t.Errorf("%s: %+v", l, rep)
		}
	}
}

// FuzzHandle sends a short history of request lines (one per input line; sel[i] picks line i's producer) to a fresh
// auditd, so a crasher holds every line that built the state it needs (writers, subjects, ops, rotation) and replays
// the same way under go test. After every line the chain must still verify, and no subject may be clean that was tainted
// before it, unless it is rootd's RESULT and its reply says applied (#951). The INTENT of a bound fact is ACKed only if taint.db
// has its workspace tainted at its epoch, with its task as a writer (#961).
func FuzzHandle(f *testing.F) {
	producers := []string{rootdProducer, "agentboxd", "proxy", "taskrun", "keys"}
	seeds := []string{
		`{"type":"TAINT","subject":"task:T1","source":"connect:example.com"}`,
		`{"type":"WRITER_ADD","subject":"workspace:a","holder":"task:T1"}`,
		`{"type":"SUBJECT_ADD","subject":"session:s1"}`,
		clearSeed[1],
		clearSeed[2],
		`{"type":"taint.get","holder":"task:T1"}`,
		clearSeed[3],
		`{"type":"op.get","opId":"` + clearID(1) + `"}`,
		`{"type":"DENY","id":"dn_01JF0000000000000000000000","code":"EGRESS_NOT_ALLOWLISTED","by":"proxy","subject":{"host":"x.example","port":443},"count":1,"first":1,"last":1}`,
		`{"type":"TAINT","subject":"task:T1","tainted":0,"epoch":3}`,
		`{"type":"open"}`,
		// #342: a pending op's keys and their pairing, its RESULT, and audit.head: rootd's only, a violation from the rest
		`{"type":"INTENT","opId":"pnd_01JF0000000000000000000001","name":"repo.push","origin":"gate","signer":"boxadmin:ssh","args":{"remote":"o",` +
			`"ref":"refs/heads/agent/a/x","oid":"` + strings.Repeat("a", 40) + `"},"h":"` + strings.Repeat("1", 64) + `","bound":{"remote":"o",` +
			`"remoteUrl":"https://github.com/a/b","visibility":"private","ghNodeId":"R_1","project":"b","ref":"refs/heads/agent/a/x","oid":"` +
			strings.Repeat("a", 40) + `"},"sig":{"kind":"ssh","armored":"x"},` +
			`"batch":{"id":"pnd_01JF0000000000000000000003","idx":0,"n":2},"batchH":"` + strings.Repeat("3", 64) + `"}`,
		`{"type":"RESULT","opId":"pnd_01JF0000000000000000000001","status":"executed","batch":{"id":"pnd_01JF0000000000000000000003","idx":0,` +
			`"n":2},"batchH":"` + strings.Repeat("3", 64) + `"}`,
		`{"type":"audit.head"}`,
		// #356: a QUOTE record, rootd's only, its items' args with their op's audit classes; an unhashed body and an item
		// key outside the set are NACKed
		`{"type":"QUOTE","task":"task_01JF0000000000000000000000","trace":"trace_01JF0000000000000000000000","agent":"a","items":[{"name":` +
			`"gh.pr.comment","args":{"remote":"o","body":{"sha256":"` + strings.Repeat("2", 64) + `","len":9}},"cost":"ask_cli","reason":"signed",` +
			`"exact":false},{"name":"repo.push","args":{},"cost":"deny","reason":"NOT_FOUND_OR_NOT_OWNED","exact":true}],"taskCounters":{"items":2,` +
			`"deny":1},"traceCounters":{"items":2,"deny":1},"ts":1}`,
		`{"type":"QUOTE","task":"t","items":[{"name":"gh.pr.comment","args":{"body":"plain"},"cost":"run","exact":true,"note":"x"}]}`,
		// #736: a milestone 7 ALERT with exactly its keys (rootd's only) and one with a key short, an app's CONNECT (the
		// proxy's only), and keys' local LLM record, clean and tainted, after a TAINT of its task
		`{"type":"ALERT","reason":"unit_failed","unit":"agentbox-proxy.service","result":"restart","exit_code":0,"signal":9}`,
		`{"type":"ALERT","reason":"kernel_floor","entry":"agentbox-gen-3-7.0.0-43-generic"}`,
		`{"type":"CONNECT","app":7,"owner":"claude#3","host":"api.example.com","port":443,"class":"untrusted"}`,
		`{"type":"LLM","task":"task_01JF0000000000000000000000","agent":"a","vendor":"local","requestTainted":false}`,
		`{"type":"TAINT","subject":"task:task_01JF0000000000000000000000","source":"connect:example.com"}`,
		`{"type":"LLM","task":"task_01JF0000000000000000000000","agent":"a","vendor":"local","requestTainted":true}`,
	}
	// #949: a record with a key more, one that counts nothing, and an INTENT whose signer only rootd may name
	for _, l := range append(slices.Clone(m8Seeds), strings.Replace(m8Seeds[0], `"op"`, `"agent":"a","op"`, 1), strings.Replace(m8Seeds[0], `:2`, `:0`, 1),
		strings.Replace(m8Seeds[2], `"agent"`, `"signer":"boxadmin:ssh","agent"`, 1)) {
		for i := range producers {
			f.Add([]byte{uint8(i)}, []byte(l))
		}
	}
	f.Add([]byte{1}, []byte(strings.Join(m8Seeds, "\n")))
	for _, l := range seeds {
		for i := range producers {
			f.Add([]byte{uint8(i)}, []byte(l))
		}
	}
	f.Add([]byte{2, 0, 0, 1, 0}, []byte(strings.Join(seeds[:5], "\n"))) // taint, writer, subject, then an op on them
	c := fakeServer(f, f.TempDir(), 4096)
	for i, l := range clearSeed {
		was := len(tainted(f, c))
		rep := c.Handle(rootdProducer, 0, 42, []byte(l))
		if !rep.OK || i == 2 && (rep.Applied == nil || !*rep.Applied || was != 1 || len(tainted(f, c)) != 0) {
			f.Fatalf("no input reaches a clear, so the rule about one says nothing: %s: %+v", l, rep)
		}
	}
	f.Add([]byte{0}, []byte(strings.Join(clearSeed, "\n")))
	c = fakeServer(f, f.TempDir(), 4096)
	for i, l := range boundSeed {
		rep := c.Handle([]string{rootdProducer, "proxy", "agentboxd"}[i], 0, 42, []byte(l))
		if n, ok := boundRows(f, c, []byte(l)); !rep.OK || i == 2 && (!ok || n != 1) {
			f.Fatalf("no input binds a fact, so the rule about one says nothing: %s: %+v", l, rep)
		}
	}
	f.Add([]byte{0, 2, 1}, []byte(strings.Join(boundSeed, "\n")))
	f.Add([]byte{0, 2, 1}, []byte(strings.Join(boundSeed[:2], "\n")+"\n"+boundRec(2, "memory.forget", "T1", "workspace:claude#1", 1)))
	f.Add([]byte{0, 2, 1}, []byte(strings.Join(boundSeed[:2], "\n")+"\n"+boundRec(3, "memory.write", "T2", "workspace:claude#1", 1)))
	f.Add([]byte{1}, []byte(boundRec(4, "memory.write", "T1", "workspace:claude#1", 0)))
	clean, taint := seeds[len(seeds)-3], seeds[len(seeds)-2]
	f.Add([]byte{4, 2, 4}, []byte(clean+"\n"+taint+"\n"+clean)) // a clean LLM record, its task's TAINT, then the same record, which contradicts it
	f.Fuzz(func(t *testing.T, sel, lines []byte) {
		dir := t.TempDir()
		s := fakeServer(t, dir, 4096)
		for i, line := range bytes.SplitN(lines, []byte("\n"), 64) { // 64 lines keep one input's chain short
			p := producers[0]
			if len(sel) > 0 {
				p = producers[int(sel[i%len(sel)])%len(producers)]
			}
			uid := uint32(1000)
			if p == rootdProducer {
				uid = 0
			}
			was := tainted(t, s)
			rep := s.Handle(p, uid, 42, line)
			if rep.OK == (rep.Code != "") {
				t.Fatalf("line %d: reply %+v", i, rep)
			}
			if n, ok := boundRows(t, s, line); ok && rep.OK && n != 1 {
				t.Fatalf("line %d %q from %s: ACKed as a bound fact, and taint.db has %d rows for it", i, line, p, n)
			}
			var rec struct{ Type string }
			json.Unmarshal(line, &rec)
			is, applied := tainted(t, s), p == rootdProducer && rec.Type == "RESULT" && rep.Applied != nil && *rep.Applied
			for sub := range was {
				if !applied && !is[sub] {
					t.Fatalf("line %d %q from %s cleared %s: reply %+v", i, line, p, sub, rep)
				}
			}
			if rep, err := VerifyDir(dir); err != nil {
				t.Fatalf("after line %d %q from %s: %v (%+v)", i, line, p, err, rep)
			}
		}
	})
}

func FuzzReadLine(f *testing.F) {
	f.Add([]byte("{\"type\":\"TAINT\"}\nnext\n"), 64)
	f.Add([]byte(strings.Repeat("x", 100)+"\n"), 99)
	f.Add([]byte("no newline"), 4)
	f.Fuzz(func(t *testing.T, b []byte, max int) {
		max = max & 0xfff
		line, err := readLine(bufio.NewReaderSize(bytes.NewReader(b), 16), max)
		if err != nil {
			return
		}
		if len(line) > max || bytes.IndexByte(line, '\n') >= 0 || !bytes.HasPrefix(b, append(line, '\n')) {
			t.Fatalf("readLine(%q, %d) = %q", b, max, line)
		}
	})
}

// #133 FuzzExport: ReadExport on any stream. What it takes is segment files only, named by SegName, in strictly
// ascending order, each at most MaxSegment bytes. Export of those files gives a stream it takes again with the same
// segments, and the stream it took, one byte short, is cut short.
func FuzzExport(f *testing.F) {
	_, out := exportBox(f)
	f.Add(out)
	f.Add(out[:len(out)-1])
	f.Add(append(slices.Clone(out), 0))
	f.Add(tarOf(f, reg(SegName(1), "{}\n"), reg(SegName(1), "{}\n")))
	f.Add(tarOf(f, reg(SegName(2), "{}\n"), reg(SegName(1), "{}\n")))
	f.Add(tarOf(f, tarEntry{tar.Header{Typeflag: tar.TypeSymlink, Name: SegName(1), Linkname: "../x"}, ""}))
	f.Add(tarOf(f, reg("../"+SegName(1), "x")))
	f.Add(tarOf(f, tarEntry{tar.Header{Typeflag: tar.TypeReg, Name: SegName(1), Format: tar.FormatPAX, PAXRecords: map[string]string{"comment": "x"}}, "x"}))
	type seg struct {
		n    uint64
		data []byte
	}
	read := func(b []byte) ([]seg, error) {
		var got []seg
		return got, ReadExport(bytes.NewReader(b), func(n uint64, data []byte) error { got = append(got, seg{n, data}); return nil })
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		got, err := read(b)
		if err != nil {
			return
		}
		dir := t.TempDir()
		for i, s := range got {
			if i > 0 && s.n <= got[i-1].n || len(s.data) > MaxSegment {
				t.Fatalf("took segment %d of %d bytes after %+v", s.n, len(s.data), got[:i])
			}
			if err := os.WriteFile(filepath.Join(dir, SegName(s.n)), s.data, 0o640); err != nil {
				t.Fatal(err)
			}
		}
		var again bytes.Buffer
		if err := Export(&again, dir); err != nil {
			t.Fatal(err)
		}
		if back, err := read(again.Bytes()); err != nil || !reflect.DeepEqual(back, got) {
			t.Fatalf("Export of what it took: %v, %d segments, want %d", err, len(back), len(got))
		}
		if _, err := read(b[:len(b)-1]); err == nil || !strings.Contains(err.Error(), "cut short") {
			t.Fatalf("one byte short: %v", err)
		}
	})
}
