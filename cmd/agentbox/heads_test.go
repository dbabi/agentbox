package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/ops"
)

// chainDir writes a box's chain to a new dir: segment i+1 holds an open, a TAINT record for each subject in segs[i]
// and, but for the last, a close, each chained to the one before it from seq 1 after prev all zeros. It returns the
// dir and each record's head, by its subject.
func chainDir(t *testing.T, segs ...[]string) (string, map[string]approval.Head) {
	t.Helper()
	dir, prev, seq := t.TempDir(), audit.ZeroHash, int64(0)
	heads := map[string]approval.Head{}
	for i, subjects := range segs {
		recs := []audit.Record{{TsWall: 1, BootID: "b", Type: audit.TypeOpen, Producer: "auditd"}}
		for _, s := range subjects {
			recs = append(recs, audit.Record{TsWall: 1, BootID: "b", Type: "TAINT", Producer: "rootd", Body: json.RawMessage(`{"subject":"` + s + `"}`)})
		}
		if i < len(segs)-1 {
			recs = append(recs, audit.Record{TsWall: 1, BootID: "b", Type: audit.TypeClose, Producer: "auditd"})
		}
		var data []byte
		for j, r := range recs {
			seq++
			r.Seq, r.Prev = uint64(seq), prev
			if r.Type == audit.TypeClose {
				r.Body, _ = json.Marshal(map[string]any{"seq": seq - 1, "last_hash": prev})
			}
			line, _ := json.Marshal(r)
			prev = approval.HashHex(line)
			data = append(append(data, line...), '\n')
			if j > 0 && j <= len(subjects) {
				heads[subjects[j-1]] = approval.Head{Segment: int64(i + 1), Seq: seq, Hash: prev}
			}
		}
		if err := os.WriteFile(filepath.Join(dir, audit.SegName(uint64(i+1))), data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := audit.VerifyDir(dir); err != nil {
		t.Fatalf("the fixture chain does not verify: %v", err)
	}
	return dir, heads
}

// exportOf is audit.Export's tar of dir.
func exportOf(t *testing.T, dir string) string {
	t.Helper()
	var b bytes.Buffer
	if err := audit.Export(&b, dir); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// headsLine is a heads file's line for box, pending id n and head h, as saveHead writes it.
func headsLine(box string, n int, h approval.Head) string {
	b, _ := json.Marshal(headLine{box, fmt.Sprintf("pnd_01M9000000000000000000000%d", n), strings.Repeat("a", 64), h.Segment, h.Seq, h.Hash, 1796000000000})
	return string(b) + "\n"
}

// #133: agentbox audit verify --heads FILE --box DEST [--ssh-config FILE] fetches the box's audit export over ssh with
// the laptop CLI's pinned options, checks the chain and finds each head FILE saved for DEST. A box whose log holds them
// passes. A record dropped before the newest head and re-sealed, a changed record re-sealed, a chain cut short, a lost
// segment and a deleted seg-000001 fail; rewriting after the newest head passes, as a head proves only the history
// before it. A heads file with no line for DEST, or a line that is not saveHead's, fails before any ssh; --dir checks
// a copy here with no ssh. A stream cut short, or ssh failing after a whole one, fails, and usage errors exit 2.
func TestLaptopVerifyHeads(t *testing.T) {
	r := newRig(t)
	box, heads := chainDir(t, []string{"task:a", "task:b"}, []string{"task:c", "task:d", "task:e"}, []string{"task:f", "task:g"})
	file := filepath.Join(r.dir, "heads")
	saved := headsLine("box", 1, heads["task:b"]) + headsLine("other", 2, heads["task:a"]) + headsLine("box", 3, heads["task:e"])
	if err := os.WriteFile(file, []byte(saved), 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"audit", "verify", "--heads", file, "--box", "box", "--ssh-config", "test.conf"}
	fetch := "ssh " + strings.Join(append(slices.Clone(sshPinned), "-F", "test.conf", "box", boxCLI, "audit", "export"), " ")
	verify := func(name, export string, wantErr string, args ...string) string {
		t.Helper()
		r.set("export", export)
		out, _, calls, err := r.run("", args...)
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr) || exitStatus(err) != 1) ||
			!slices.Equal(calls, []string{fetch}) {
			t.Errorf("%s: %v, calls %q, want %q\n%s", name, err, calls, wantErr, out)
		}
		return out
	}
	out := verify("an untouched box", exportOf(t, box), "", args...)
	if !strings.HasSuffix(out, "audit verify: OK: 3 segments, 12 records\naudit verify: heads: OK: the chain holds the 2 heads saved for box, "+
		"the newest at seq 8 in seg-000002.jsonl\n") {
		t.Errorf("an untouched box:\n%s", out)
	}
	dropped, _ := chainDir(t, []string{"task:a", "task:b"}, []string{"task:c", "task:e"}, []string{"task:f", "task:g"})
	out = verify("a record dropped and re-sealed", exportOf(t, dropped), "heads: FAILED: 1 of the 2 heads saved for box", args...)
	if !strings.Contains(out, "the head saved for pnd_01M90000000000000000000003, seq 8 in seg-000002.jsonl: the chain holds another record at that seq\n") ||
		strings.Contains(out, "pnd_01M90000000000000000000001") {
		t.Errorf("a record dropped and re-sealed:\n%s", out)
	}
	changed, _ := chainDir(t, []string{"task:a", "task:B"}, []string{"task:c", "task:d", "task:e"}, []string{"task:f", "task:g"})
	verify("a record changed and re-sealed", exportOf(t, changed), "heads: FAILED: 2 of the 2 heads saved for box", args...)
	cut, _ := chainDir(t, []string{"task:a", "task:b"}, []string{"task:c"})
	if out = verify("a chain cut short", exportOf(t, cut), "heads: FAILED: 1 of the 2", args...); !strings.Contains(out, "seq 8 in seg-000002.jsonl: it is past the chain's end, seq 6\n") {
		t.Errorf("a chain cut short:\n%s", out)
	}
	lost, _ := chainDir(t, []string{"task:a", "task:b"})
	if out = verify("a lost segment", exportOf(t, lost), "heads: FAILED: 1 of the 2", args...); !strings.Contains(out, "seq 8 in seg-000002.jsonl: the chain no longer has that segment\n") {
		t.Errorf("a lost segment:\n%s", out)
	}
	no1 := t.TempDir()
	for _, n := range []uint64{2, 3} {
		b, _ := os.ReadFile(filepath.Join(box, audit.SegName(n)))
		os.WriteFile(filepath.Join(no1, audit.SegName(n)), b, 0o640)
	}
	verify("a deleted seg-000001", exportOf(t, no1), "audit verify: FAILED: segment seg-000001.jsonl is missing: the chain starts there", args...)
	after, _ := chainDir(t, []string{"task:a", "task:b"}, []string{"task:c", "task:d", "task:e"}, []string{"task:g"})
	verify("rewritten after the newest head", exportOf(t, after), "", args...)
	// a head whose segment is not the one the chain holds its record in, the record itself the same
	moved := heads["task:e"]
	moved.Segment = 3
	os.WriteFile(file, []byte(headsLine("box", 1, heads["task:b"])+headsLine("box", 3, moved)), 0o600)
	if out = verify("a head in another segment", exportOf(t, box), "heads: FAILED: 1 of the 2", args...); !strings.Contains(out, "seq 8 in seg-000003.jsonl: the chain holds that seq in seg-000002.jsonl\n") {
		t.Errorf("a head in another segment:\n%s", out)
	}
	// #808: one head is "the 1 head", in the chain or not
	os.WriteFile(file, []byte(headsLine("box", 3, heads["task:e"])), 0o600)
	if out = verify("one head", exportOf(t, box), "", args...); !strings.HasSuffix(out, "audit verify: heads: OK: the chain holds the 1 head saved for box, at seq 8 in seg-000002.jsonl\n") {
		t.Errorf("one head:\n%s", out)
	}
	verify("one head, its record dropped", exportOf(t, dropped), "audit verify: heads: FAILED: the 1 head saved for box", args...)
	os.WriteFile(file, []byte(saved), 0o600)
	whole := exportOf(t, box)
	verify("a stream cut short", whole[:len(whole)-1], "the export is cut short", args...)
	r.set("rc", "1")
	verify("ssh failing after a whole stream", whole, "ssh box: exit status 1", args...)
	os.Remove(filepath.Join(r.box, "rc"))

	// no ssh: the heads file alone fails, and --dir reads a copy here
	local := func(name, wantErr string, args ...string) {
		t.Helper()
		_, _, calls, err := r.run("", args...)
		if wantErr == "" && err != nil || wantErr != "" && (err == nil || !strings.Contains(err.Error(), wantErr)) || len(calls) != 0 {
			t.Errorf("%s: %v, calls %q, want %q", name, err, calls, wantErr)
		}
	}
	local("no line for the box", "audit verify: FAILED: "+file+" holds no head saved for nobody", "audit", "verify", "--heads", file, "--box", "nobody")
	t.Setenv("AGENTBOX_BOX", "other")
	local("AGENTBOX_BOX names the box", "", "audit", "verify", "--heads", file, "--dir", box)
	t.Setenv("AGENTBOX_BOX", "")
	local("--dir, a copy here", "", "audit", "verify", "--heads", file, "--box", "box", "--dir", box)
	local("--dir, a copy re-sealed", "heads: FAILED", "audit", "verify", "--heads", file, "--box", "box", "--dir", dropped)
	bad := filepath.Join(r.dir, "bad-heads")
	os.WriteFile(bad, []byte(saved+strings.Replace(headsLine("box", 4, heads["task:g"]), `"seq":`, `"seq": `, 1)), 0o600)
	local("a line that is not saveHead's", bad+": line 4 is not a heads line as agentbox approve writes it", "audit", "verify", "--heads", bad, "--box", "box")
	for _, u := range [][]string{
		{"--box", "box"}, {"--ssh-config", "test.conf"}, {"--heads", file}, {"--heads", file, "--box", "-oProxyCommand=x"},
		{"--heads", file, "--box", "box", "--dir", box, "--ssh-config", "test.conf"},
	} {
		if _, _, calls, err := r.run("", append([]string{"audit", "verify"}, u...)...); !errors.Is(err, errUsage) || len(calls) != 0 {
			t.Errorf("audit verify %q: %v, calls %q; want a usage error", u, err, calls)
		}
	}
}

// #133: saveHead's lines are the lines readHeads takes, each value as it was saved.
func TestReadHeads(t *testing.T) {
	h := approval.Head{Segment: 3, Seq: ops.MaxInt, Hash: strings.Repeat("b", 64)}
	lines := headsLine("user@box.example", 1, h) + headsLine("box", 2, approval.Head{Segment: 1, Seq: 1, Hash: strings.Repeat("c", 64)})
	got, err := readHeads([]byte(lines))
	if err != nil || len(got) != 2 || got[0].Box != "user@box.example" || got[0].Segment != 3 || got[0].Seq != ops.MaxInt || got[0].Hash != h.Hash ||
		got[1].ID != "pnd_01M90000000000000000000002" {
		t.Fatalf("readHeads: %+v, %v", got, err)
	}
	if got, err := readHeads(nil); err != nil || got != nil {
		t.Errorf("an empty file: %+v, %v", got, err)
	}
	for name, edit := range map[string]func(string) string{
		"no LF":          func(l string) string { return strings.TrimSuffix(l, "\n") },
		"CRLF":           func(l string) string { return strings.TrimSuffix(l, "\n") + "\r\n" },
		"a space":        func(l string) string { return strings.Replace(l, `","h"`, `", "h"`, 1) },
		"keys reordered": reorder,
		"a key more":     func(l string) string { return strings.Replace(l, `}`, `,"x":1}`, 1) },
		"a key less":     func(l string) string { return strings.Replace(l, `,"signedAt":1796000000000`, ``, 1) },
		"a key twice":    func(l string) string { return strings.Replace(l, `{"box":"box"`, `{"box":"box","box":"box"`, 1) },
		"a key's case":   func(l string) string { return strings.Replace(l, `"box"`, `"Box"`, 1) },
		"seq 0":          func(l string) string { return strings.Replace(l, `"seq":1,`, `"seq":0,`, 1) },
		"segment 0":      func(l string) string { return strings.Replace(l, `"segment":1,`, `"segment":0,`, 1) },
		"seq past 2^53":  func(l string) string { return strings.Replace(l, `"seq":1,`, `"seq":9007199254740992,`, 1) },
		"seq 1.0":        func(l string) string { return strings.Replace(l, `"seq":1,`, `"seq":1.0,`, 1) },
		"upper hex":      func(l string) string { return strings.Replace(l, strings.Repeat("c", 64), strings.Repeat("C", 64), 1) },
		"a short hash":   func(l string) string { return strings.Replace(l, strings.Repeat("c", 64), strings.Repeat("c", 63), 1) },
		"an op id":       func(l string) string { return strings.Replace(l, "pnd_", "op_", 1) },
		"a bad box":      func(l string) string { return strings.Replace(l, `"box":"box"`, `"box":"-box"`, 1) },
		"signedAt < 0":   func(l string) string { return strings.Replace(l, `1796000000000`, `-1`, 1) },
		"an escape":      func(l string) string { return strings.Replace(l, `"box":"box"`, `"box":"\u0062ox"`, 1) },
		"not JSON":       func(string) string { return "{\n" },
		"a blank line":   func(l string) string { return "\n" + l },
	} {
		first, second, _ := strings.Cut(lines, "\n")
		if _, err := readHeads([]byte(first + "\n" + edit(second))); err == nil || !strings.HasPrefix(err.Error(), "line 2 ") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// reorder is l with its first two keys swapped.
func reorder(l string) string {
	var m headLine
	json.Unmarshal([]byte(l), &m)
	b, _ := json.Marshal(struct {
		ID  string `json:"id"`
		Box string `json:"box"`
		headLine
	}{m.ID, m.Box, m})
	return string(b) + "\n"
}

// #133: agentbox audit export sends audit.export on rootd-admin.sock and writes rootd's tar to stdout as it came. A
// refusal exits 1 with nothing written, and so do a tar cut short and one with bytes after its end, after the bytes
// read before.
func TestAuditExportCLI(t *testing.T) {
	box, _ := chainDir(t, []string{"task:a"}, []string{"task:b"})
	tarb := exportOf(t, box)
	for _, c := range []struct {
		name, reply, want string
	}{
		{"a tar", `{"ok":true}` + "\n" + tarb, ""},
		{"a refusal", `{"error":"open /var/lib/agentbox/audit: permission denied","ok":false}` + "\n", "audit export: refused: "},
		{"a tar cut short", `{"ok":true}` + "\n" + tarb[:len(tarb)-512], "audit export: the export is cut short"},
		{"bytes after the end", `{"ok":true}` + "\n" + tarb + "x", "audit export: the export has bytes after its end"},
		{"no reply line", "", "audit export: refused: "},
	} {
		got := fakeAdminBytes(t, []byte(c.reply))
		out, err := stdout(t, func() error { return run([]string{"audit", "export"}) })
		if c.want == "" && (err != nil || string(out) != tarb) || c.want != "" && (err == nil || !strings.HasPrefix(err.Error(), c.want)) ||
			!slices.Equal(got(), []string{`{"op":"audit.export"}`}) {
			t.Errorf("%s: %v, %d bytes out, requests %q", c.name, err, len(out), got())
		}
	}
}

// #133 FuzzHeads: readHeads on any bytes. A file it takes is lines as saveHead writes them: each one's values, marshaled
// again, give its bytes, each value is in its range, and there is one line for each LF.
func FuzzHeads(f *testing.F) {
	h := approval.Head{Segment: 2, Seq: 41, Hash: strings.Repeat("6", 64)}
	good := headsLine("box", 1, h)
	for _, s := range []string{good, good + headsLine("user@b.example", 2, h), strings.TrimSuffix(good, "\n"), strings.Replace(good, ":", ": ", 1),
		strings.Replace(good, `"seq":41`, `"seq":0`, 1), strings.Replace(good, `"box"`, `"BOX"`, 1), "\n", ""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		ls, err := readHeads(b)
		if err != nil {
			return
		}
		var again []byte
		for _, l := range ls {
			c, _ := json.Marshal(l)
			again = append(append(again, c...), '\n')
			if !reDest.MatchString(l.Box) || len(l.ID) != 30 || !approval.ValidH(l.H) || !approval.ValidH(l.Hash) || l.Segment < 1 || l.Seq < 1 ||
				l.Segment > ops.MaxInt || l.Seq > ops.MaxInt || l.SignedAt < 0 {
				t.Fatalf("a line out of range: %+v", l)
			}
		}
		if !bytes.Equal(again, b) || len(ls) != bytes.Count(b, []byte("\n")) {
			t.Fatalf("took %q as %+v", b, ls)
		}
	})
}
