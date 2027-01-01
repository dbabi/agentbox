package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
	"agentbox/internal/export"
	"agentbox/internal/recovery"
)

// exportKeys is a directory with recovery.key and recovery.pub, one for all tests, and the SHA-256 that keygen gave.
var exportKeys = sync.OnceValues(func() (dir, sum string) {
	dir, err := os.MkdirTemp("", "export-keys")
	if err == nil {
		_, _, sum, err = recovery.GenerateKey(dir, "")
	}
	if err != nil {
		panic(err)
	}
	return dir, sum
})

// anExport is an export of a box with the agent claude, after change.
func anExport(t *testing.T, change func(p *approval.P, parts map[string]string)) []byte {
	t.Helper()
	dir, sum := exportKeys()
	names := []string{"workspace/claude", export.Git, export.State, export.Memory, export.Segment(0, 1)}
	hash := strings.Repeat("ab", 32)
	m := export.Manifest{V: 1, Release: "0.6.0", At: 1_800_000_000_000, Agents: []export.Agent{{N: 1, Name: "claude", Active: true, CreatedAt: 1}},
		Remotes: []export.Remote{}, Audit: []audit.Chain{{Seq: 12, Hash: hash, Segments: 1}}}
	parts := map[string]string{}
	for _, n := range names {
		parts[n] = strings.Repeat("the bytes of "+n+"\n", 500)
		p, err := export.Measure(n, strings.NewReader(parts[n]))
		if err != nil {
			t.Fatal(err)
		}
		m.Parts = append(m.Parts, p)
	}
	manifest, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	p := approval.P{Name: export.Op, Args: map[string]any{"recoveryPub": sum},
		Bound: map[string]any{"recoveryPub": sum, "manifest": export.Head{Manifest: manifest}.Digest(), "agents": int64(1), "bytes": m.Bytes()},
		Chain: []string{"human:boxadmin"}, TaintEpochs: map[string]int64{}, FloorVersion: "0.6.0", PolicyDigest: hash, UpdatePolicyDigest: hash,
		AuditHead: approval.Head{Segment: 1, Seq: 12, Hash: hash}, Nonce: hash[:32], ExpiresAt: 1_800_000_900_000}
	if change != nil {
		change(&p, parts)
	}
	b, err := p.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(filepath.Join(dir, "recovery.pub"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := recovery.ParsePublic(pem)
	if err != nil {
		t.Fatal(err)
	}
	var file bytes.Buffer
	w, err := export.Seal(&file, pub)
	if err != nil {
		t.Fatal(err)
	}
	if err := export.WriteHead(w, export.Head{P: b, Sig: []byte("sig"), Manifest: manifest}); err != nil {
		t.Fatal(err)
	}
	for _, n := range append(names, "more") {
		if _, err := io.WriteString(w, parts[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return file.Bytes()
}

// framed is b in frames of 7,000 bytes, and the end of the frames.
func framed(b []byte) string {
	var out []byte
	for len(b) > 0 {
		n := min(len(b), 7000)
		out = append(binary.BigEndian.AppendUint32(out, uint32(n)), b[:n]...)
		b = b[n:]
	}
	return string(append(out, 0, 0, 0, 0))
}

// #117: agentbox export tells the human what the file will hold, which key opens it and what to run on the laptop, on standard error.
// The file alone goes to standard output, and an export that ends early exits with the reason and says that there is no whole file.
func TestExportCommand(t *testing.T) {
	dir, sum := exportKeys()
	file := anExport(t, nil)
	const head = `{"copied":1800000000000,"ok":true,"tasks":2}
{"bytes":1500000,"ok":true,"part":"workspace/claude"}
`
	const row = `{"agents":1,"bytes":1612345,"expiresAt":1800000900000,"h":"77","manifest":"m4n1f35t","ok":true,"pending":"pnd_1"}
`
	const stream = `{"ok":true,"stream":true}
`
	for _, c := range []struct {
		name, reply, err string
		out              []byte
	}{
		{"a whole one", head + row + stream + framed(file) + `{"ok":true}` + "\n", "", file},
		{"one with old notes", strings.Replace(head, `"ok":true`, `"ok":true,"oldNotes":true`, 1) + row + stream + framed(file) + `{"ok":true}` + "\n", "", file},
		{"another one runs", `{"error":"another export runs","ok":false,"reason":"busy"}` + "\n", "export: another export runs", nil},
		{"nobody signs", head + row + `{"error":"the approval pnd_1 is expired, so there is no file","ok":false,"reason":"ASK_EXPIRED"}` + "\n", "export: the approval pnd_1 is expired, so there is no file", nil},
		{"a reason alone", `{"ok":false,"reason":"busy"}` + "\n", "export: busy", nil},
		{"it fails in the middle", head + row + stream + framed(file[:9000]) + `{"error":"no room","ok":false}` + "\n", "export: no room. The file is cut short, so delete it", file[:9000]},
		{"rootd goes in the middle", head + row + stream + framed(file[:9000])[:8000], "export: the file is cut short, so delete it: EOF", file[:7992]},
		{"rootd goes after a frame", head + row + stream + framed(file[:7000])[:7004], "export: the file is cut short, so delete it: EOF", file[:7000]},
		{"no such last line", head + row + stream + framed(file) + "hello\n", "export: rootd answers with a line that this agentbox doesn't know. The file is cut short, so delete it", file},
		{"rootd goes at the end", head + row + stream + framed(file), "export: rootd has ended the call: EOF. The file is cut short, so delete it", file},
		{"rootd goes before the row", head, "export: rootd has ended the call: EOF", nil},
		{"no such line", "hello\n", "export: rootd answers with a line that this agentbox doesn't know", nil},
	} {
		got := fakeAdminBytes(t, []byte(c.reply))
		text := stderrTo(t)
		out, err := stdout(t, func() error { return run([]string{"export", "--to", filepath.Join(dir, "recovery.pub")}) })
		if (err == nil) != (c.err == "") || err != nil && err.Error() != c.err || !bytes.Equal(out, c.out) {
			t.Errorf("%s: %v\nwant %s\nand %d bytes, want %d", c.name, err, c.err, len(out), len(c.out))
		}
		var req struct{ Op, Key string }
		pub, _ := os.ReadFile(filepath.Join(dir, "recovery.pub"))
		if l := got(); len(l) != 1 || json.Unmarshal([]byte(l[0]), &req) != nil || req.Op != "box.export" || req.Key != string(pub) {
			t.Errorf("%s: requests %q", c.name, l)
		}
		said, _ := os.ReadFile(text)
		for _, want := range []string{sum, "Running tasks: 2\n", "2027-01-15T08:00:00.000Z", "read workspace/claude: 1.5 MB", "agents: 1. All parts: 1.6 MB. ", "\n  agentbox approve pnd_1\n", "m4n1f35t", "export verify"} {
			if c.err == "" && !strings.Contains(string(said), want) {
				t.Errorf("%s: it doesn't say %q:\n%s", c.name, want, said)
			}
		}
		if strings.Contains(string(said), "agents may use some of them again") != (c.name == "one with old notes") {
			t.Errorf("%s: of old notes it says\n%s", c.name, said)
		}
		if c.err != "" && strings.Contains(string(said), "whole") {
			t.Errorf("%s: it says\n%s", c.name, said)
		}
	}

	got := fakeAdmin(t, "{}")
	for want, args := range map[string][]string{
		"--to is required":                    {},
		"no such file":                        {"--to", filepath.Join(dir, "gone")},
		`expected a PEM "PUBLIC KEY" block`:   {"--to", filepath.Join(dir, "recovery.key")},
		"unexpected argument":                 {"--to", filepath.Join(dir, "recovery.pub"), "box.export"},
		"--key and --in are required":         {"verify", "--in", filepath.Join(dir, "gone")},
		"export verify: unexpected argument ": {"verify", "x"},
	} {
		if out, err := stdout(t, func() error { return run(append([]string{"export"}, args...)) }); err == nil || !strings.Contains(err.Error(), want) || len(out) > 0 {
			t.Errorf("export %q: %v, and %d bytes; want %q", args, err, len(out), want)
		}
	}
	old, null := os.Stdout, must1(os.OpenFile(os.DevNull, os.O_WRONLY, 0))(t)
	os.Stdout = null
	err := run([]string{"export", "--to", filepath.Join(dir, "recovery.pub")})
	os.Stdout = old
	if err == nil || !strings.Contains(err.Error(), "a terminal or /dev/null here") || len(got()) > 0 {
		t.Errorf("a file to a terminal: %v, and rootd got %q", err, got())
	}
}

func must1[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// #117: the key comes from standard input, as over ssh, and once the ssh is gone the export ends, though no signal says so: rootd then
// takes back the approval that nobody waits for, and the next export can begin. So does the export of a branch (#1127).
func TestExportOverSSH(t *testing.T) {
	dir, _ := exportKeys()
	stderrTo(t)
	oldIn, oldOut := os.Stdin, os.Stdout
	defer func() { os.Stdin, os.Stdout = oldIn, oldOut }()
	os.Stdin = must1(os.Open(filepath.Join(dir, "recovery.pub")))(t)
	for cmd, c := range map[string]struct {
		args              []string
		says, first, last string // what rootd says before it waits, and how the request that it got begins and ends
	}{
		"export": {[]string{"--to", "-"}, `{"agents":1,"bytes":1,"ok":true,"pending":"pnd_1"}` + "\n", // and the command waits, as for a signature
			`{"key":"-----BEGIN PUBLIC KEY-----\n`, `"op":"box.export"}`},
		"repo export": {[]string{"--agent", "claude", "--repo", "website"}, `{"oid":"3f","ok":true,"stream":true,"tainted":false}` + "\n",
			`{"agent":"claude","branch":"main"`, `"op":"repo.export","repo":"website"}`},
		"workspace get": {[]string{"--agent", "claude", "report.pdf"}, `{"bytes":1,"files":1,"ok":true,"stream":true,"tainted":false}` + "\n",
			`{"agent":"claude","op":"workspace.get"`, `"path":"report.pdf"}`},
	} {
		ended := make(chan string, 1)
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		fakeAdminTalk(t, func(line string, next func() string, to io.Writer) {
			io.WriteString(to, c.says)
			time.Sleep(50 * time.Millisecond)
			r.Close()
			ended <- line + next()
		})
		os.Stdout = w
		err = run(append(strings.Fields(cmd), c.args...))
		w.Close()
		if err == nil || err.Error() != cmd+": nobody reads the file any more, so the command has ended" {
			t.Errorf("%s: a client whose ssh is gone: %v", cmd, err)
		}
		select {
		case line := <-ended:
			if !strings.HasPrefix(line, c.first) || !strings.HasSuffix(line, c.last) {
				t.Errorf("%s: rootd got %s", cmd, line)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("%s: the call goes on", cmd)
		}
	}
}

// #117: export verify reads every byte of the file as an import would, and says OK of nothing else than a whole export.
func TestExportVerify(t *testing.T) {
	dir, _ := exportKeys()
	other := t.TempDir()
	if _, _, _, err := recovery.GenerateKey(other, ""); err != nil {
		t.Fatal(err)
	}
	file := anExport(t, nil)
	verify := func(b []byte, key string) (string, error) {
		t.Helper()
		p := filepath.Join(t.TempDir(), "box.export")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := stdout(t, func() error {
			return run([]string{"export", "verify", "--key", filepath.Join(key, "recovery.key"), "--in", p})
		})
		return string(out), err
	}
	out, err := verify(file, dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"export verify: OK: 5 parts, 0.1 MB\n", "2027-01-15T08:00:00Z, with agentbox 0.6.0\n", "agents: claude\n", "12 records, the last with SHA-256 " + strings.Repeat("ab", 32)} {
		if !strings.Contains(out, want) {
			t.Errorf("it doesn't say %q:\n%s", want, out)
		}
	}
	changed := bytes.Clone(file)
	changed[len(changed)-40] ^= 1
	for _, c := range []struct {
		name, key, want string
		file            []byte
	}{
		{"another key", other, "this key doesn't open the file", file},
		{"a changed byte", dir, "", changed},
		{"a file cut short", dir, "", file[:len(file)-40]},
		{"another file", dir, "not a file that agentbox export wrote", []byte("a disk image")},
		{"another manifest's approval", dir, "isn't of this manifest", anExport(t, func(p *approval.P, _ map[string]string) { p.Bound["manifest"] = strings.Repeat("0", 64) })},
		{"a part that isn't the manifest's", dir, "export: git: its bytes are not the ones", anExport(t, func(_ *approval.P, parts map[string]string) { parts["git"] = strings.ToUpper(parts["git"]) })},
		{"a part too few", dir, "export: audit/0/1: it ends too early", anExport(t, func(_ *approval.P, parts map[string]string) { parts["audit/0/1"] = "" })},
		{"more than its parts", dir, "it doesn't end after its last part", anExport(t, func(_ *approval.P, parts map[string]string) { parts["more"] = "x" })},
	} {
		if out, err := verify(c.file, c.key); err == nil || !strings.HasPrefix(err.Error(), "export verify: FAILED: ") || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), "<nil>") || out != "" {
			t.Errorf("%s: %v\n%s", c.name, err, out)
		}
	}
}
