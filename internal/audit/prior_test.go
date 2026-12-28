package audit

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// importRec is an IMPORT record of an export with these logs, after change.
func importRec(change func(map[string]any), chains ...Chain) string {
	m := map[string]any{"type": TypeImport, "manifest": strings.Repeat("ab", 32), "release": "0.2.0", "at": 1_799_000_000_000, "signer": "boxadmin:ssh",
		"agents": []string{"claude#1", "codex#3"}, "chains": chains}
	if change != nil {
		change(m)
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// #117: an IMPORT record comes from rootd only and has exactly its keys, each in its grammar. rootd may send the same one twice.
func TestImportRecord(t *testing.T) {
	dir := tempDir(t)
	s := fakeServer(t, dir, 1<<20)
	good := Chain{7, strings.Repeat("0c", 32), 2}
	refused := func(p, rec, code, detail string) {
		t.Helper()
		if r := s.Handle(p, 0, 1, []byte(rec)); r.OK || r.Code != code || r.Detail != detail {
			t.Errorf("%s from %s: %+v, want %s %q", rec, p, r, code, detail)
		}
	}
	for _, p := range []string{"agentboxd", "proxy", "keys", "git"} {
		refused(p, importRec(nil, good), CodeViolation, "signer is rootd's only")
		refused(p, importRec(func(m map[string]any) { delete(m, "signer") }, good), CodeNotAllowed, "IMPORT comes only from rootd")
	}
	const grammar = "IMPORT is {manifest, release, at, signer, agents, chains}, each in its grammar"
	for k, vs := range map[string][]any{
		"manifest": {"", strings.Repeat("AB", 32), strings.Repeat("ab", 31), 7},
		"release":  {"", " ", "0.2.0\n", strings.Repeat("1", 65), 2},
		"at":       {0, -1, 0.5, "1", nil},
		"signer":   {"", "boxadmin", "boxadmin:pk:" + strings.Repeat("a", 64), nil},
		"agents":   {[]string{"claude"}, []string{"claude#1", ""}, "claude#1"},
		"chains": {nil, []Chain{}, []Chain{good, {0, good.Hash, 1}}, []Chain{{1, "", 1}}, []Chain{{1, good.Hash, 0}},
			[]any{map[string]any{"seq": 1, "hash": good.Hash, "segments": 1, "more": 1}}, []any{map[string]any{"Seq": 1, "hash": good.Hash, "segments": 1}}},
	} {
		if k != "signer" { // which is a key of request: checkKeys names its case variant first
			refused(rootdProducer, importRec(func(m map[string]any) { m[strings.ToUpper(k[:1])+k[1:]] = m[k]; delete(m, k) }, good), CodeBadRecord, grammar)
		}
		refused(rootdProducer, importRec(func(m map[string]any) { delete(m, k) }, good), CodeBadRecord, grammar)
		for _, v := range vs {
			refused(rootdProducer, importRec(func(m map[string]any) { m[k] = v }, good), CodeBadRecord, grammar)
		}
	}
	refused(rootdProducer, importRec(func(m map[string]any) { m["agent"] = "claude" }, good), CodeBadRecord, grammar)
	for _, v := range []string{"0.2.0", "0.2.0", "0.2.0-rc1", "0.2.0~rc_1"} {
		if r := s.Handle(rootdProducer, 0, 1, []byte(importRec(func(m map[string]any) { m["release"] = v }, good))); !r.OK {
			t.Fatalf("a good record: %+v", r)
		}
	}
	n := 0
	if _, err := WalkDir(dir, func(_ uint64, r Record, _ string) { n += map[bool]int{true: 1}[r.Type == TypeImport] }); err != nil || n != 4 {
		t.Errorf("%d IMPORT records in the chain, %v", n, err)
	}
}

// #117: the logs of earlier boxes stay beside the chain, and audit verify checks them with it: what the IMPORT record has must be there, as
// it was, and nothing else.
func TestVerifyBox(t *testing.T) {
	staged := filepath.Join(tempDir(t), "staged")
	var chains []Chain
	for i := range 2 {
		from, _ := exportBox(t)
		to := filepath.Join(staged, string(rune('1'+i)))
		if err := errors.Join(os.MkdirAll(staged, 0o700), os.CopyFS(to, os.DirFS(from))); err != nil {
			t.Fatal(err)
		}
		if i == 1 { // a chain that ends with a close
			ns, _ := Segments(to)
			if err := os.Remove(filepath.Join(to, SegName(ns[len(ns)-1]))); err != nil {
				t.Fatal(err)
			}
		}
		c := Chain{}
		var err error
		if c.Seq, c.Hash, err = ReadChain(to, func(uint64, []byte) error { c.Segments++; return nil }); err != nil {
			t.Fatal(err)
		}
		chains = append(chains, c)
	}
	dir := tempDir(t)
	s := fakeServer(t, dir, 1<<20)
	files := &Files{Dir: dir, UID: os.Getuid(), GID: os.Getgid()}
	if own, prior, err := VerifyBox(dir, false); err != nil || len(own) != 1 || prior != nil {
		t.Fatalf("a box with no import: %v, %v, %v", own, prior, err)
	}
	if err := files.Keep(staged); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(staged); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the logs are still where they were: %v", err)
	}
	for p, want := range map[string]fs.FileMode{"prior": 0o750, "prior/2": 0o750, "prior/1/" + SegName(2): 0o640} {
		if fi, err := os.Stat(filepath.Join(dir, p)); err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v, %v", p, fi, err)
		}
	}
	before := tempDir(t) // the box before rootd's record is in the chain
	record := func(rec string) {
		t.Helper()
		if r := s.Handle(rootdProducer, 0, 1, []byte(rec)); !r.OK {
			t.Fatalf("%+v", r)
		}
	}
	copied := func(to string) string {
		t.Helper()
		if err := os.CopyFS(to, os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
		return to
	}
	copied(before)
	record(importRec(nil, chains...))
	record(importRec(nil, chains...))
	record(`{"type":"TAINT","subject":"task:T1","source":"x"}`)
	twice := copied(tempDir(t))
	record(importRec(func(m map[string]any) { m["release"] = "0.3.0" }, chains...))

	at := func(i int, n uint64) string { return filepath.Join("prior", string(rune('0'+i)), SegName(n)) }
	last := uint64(chains[0].Segments)
	lines := func(p string, f func([][]byte) [][]byte) func(string) error {
		return func(d string) error {
			b, err := os.ReadFile(filepath.Join(d, p))
			if err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(d, p), bytes.Join(f(bytes.SplitAfter(b, []byte("\n"))), nil), 0o640)
		}
	}
	gone := func(p string) func(string) error {
		return func(d string) error { return os.RemoveAll(filepath.Join(d, p)) }
	}
	made := func(p string) func(string) error {
		return func(d string) error { return os.Mkdir(filepath.Join(d, p), 0o750) }
	}
	for _, c := range []struct {
		name   string
		from   string
		change func(d string) error
		err    string
		copyOK bool // a copy verifies nevertheless
	}{
		{"as it was imported", twice, nil, "", true},
		{"a changed record", twice, lines(at(1, 2), func(l [][]byte) [][]byte {
			l[1] = bytes.Replace(l[1], []byte("example"), []byte("exampel"), 1)
			return l
		}),
			"prior/1: ", false},
		{"a changed record in the oldest log", twice, lines(at(2, 1), func(l [][]byte) [][]byte {
			l[1] = bytes.Replace(l[1], []byte("example"), []byte("exampel"), 1)
			return l
		}),
			"prior/2: ", false},
		{"without its last record", twice, lines(at(1, last), func(l [][]byte) [][]byte { return l[:len(l)-2] }), "prior/1: it ends with record", false},
		{"without its last segment", twice, gone(at(1, last)), "prior/1: it ends with record", false},
		{"one more record", twice, lines(at(1, last), func(l [][]byte) [][]byte {
			var r Record
			json.Unmarshal(l[len(l)-2], &r)
			r.Seq, r.Prev = r.Seq+1, lineHash(l[len(l)-2][:len(l[len(l)-2])-1])
			b, _ := json.Marshal(r)
			return append(l[:len(l)-1], append(b, '\n'))
		}), "prior/1: it ends with record", false},
		{"the two logs changed places", twice, func(d string) error {
			p := filepath.Join(d, "prior")
			return errors.Join(os.Rename(p+"/1", p+"/x"), os.Rename(p+"/2", p+"/1"), os.Rename(p+"/x", p+"/2"))
		}, "prior/1: ", false},
		{"without the oldest log", twice, gone("prior/2"), "prior/2: ", true},
		{"without the logs", twice, gone("prior"), "prior/1: ", true},
		{"a log that no record has", twice, func(d string) error {
			return os.CopyFS(filepath.Join(d, "prior/3"), os.DirFS(filepath.Join(d, "prior/1")))
		},
			"prior/3: no IMPORT record", false},
		{"a log 0", twice, made("prior/0"), "prior/0: no IMPORT record", false},
		{"a number written another way", twice, made("prior/01"), "prior/01: no IMPORT record", false},
		{"a file beside the logs", twice, func(d string) error { return os.WriteFile(filepath.Join(d, "prior/x"), nil, 0o600) }, "prior/x: no IMPORT record", false},
		{"before the record", before, nil, "no IMPORT record of this chain names it", false},
		{"two records that differ", dir, nil, "two IMPORT records that differ", false},
	} {
		d := tempDir(t)
		if err := os.CopyFS(d, os.DirFS(c.from)); err != nil {
			t.Fatal(err)
		}
		if c.change != nil {
			if err := c.change(d); err != nil {
				t.Fatal(c.name, err)
			}
		}
		for _, isCopy := range []bool{false, true} {
			own, prior, err := VerifyBox(d, isCopy)
			if want := c.err == "" || isCopy && c.copyOK; want != (err == nil) || !want && !strings.Contains(err.Error(), c.err) {
				t.Errorf("%s, copy %v: %v, want %q", c.name, isCopy, err, c.err)
			}
			if len(own) != 1 {
				t.Errorf("%s: the box's own segments: %v", c.name, own)
			}
			if err != nil {
				continue
			}
			if len(prior) != 2 || prior[0].Chain != chains[0] || prior[1].Chain != chains[1] {
				t.Fatalf("%s: %+v", c.name, prior)
			}
			for i, p := range prior {
				_, err := os.Lstat(PriorDir(d, i+1))
				if (err == nil) != (len(p.Segs) == chains[i].Segments) || err != nil && p.Segs != nil {
					t.Errorf("%s: prior/%d has the segments %v, %v", c.name, i+1, p.Segs, err)
				}
			}
		}
	}

	// a chain that doesn't verify is what the reader hears of, before any other log
	d := tempDir(t)
	if err := os.CopyFS(d, os.DirFS(twice)); err != nil {
		t.Fatal(err)
	}
	if err := lines(SegName(1), func(l [][]byte) [][]byte { return l[1:] })(d); err != nil {
		t.Fatal(err)
	}
	if _, prior, err := VerifyBox(d, false); err == nil || !strings.Contains(err.Error(), SegName(1)+": ") || prior != nil {
		t.Errorf("a change in the box's own chain: %v, %v", prior, err)
	}

	if err := files.SealKept(); errors.Is(err, syscall.EPERM) {
		t.Skipf("skipped: chattr needs CAP_LINUX_IMMUTABLE, as rootd has (§9); run as root to cover it: %v", err)
	} else if err != nil {
		t.Fatal(err)
	}
	if flags(t, filepath.Join(dir, at(1, 1))) == 0 { // this system has no such flag
		return
	}
	for i, c := range chains {
		for n := range c.Segments {
			if v := flags(t, filepath.Join(dir, at(i+1, uint64(n+1)))); v&flagImmutable == 0 {
				t.Errorf("prior/%d, segment %d has the flags %#x", i+1, n+1, v)
			}
		}
	}
	if v := flags(t, filepath.Join(dir, SegName(1))); v&flagImmutable != 0 {
		t.Errorf("the box's open segment has the flags %#x", v)
	}
}

func flags(t *testing.T, p string) int {
	t.Helper()
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	v, err := GetFlags(f)
	if err != nil {
		t.Fatal(err)
	}
	return v
}
