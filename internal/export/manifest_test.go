package export

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"agentbox/internal/approval"
	"agentbox/internal/audit"
)

func part(name string, size int) Part {
	p, _ := Measure(name, bytes.NewReader(random(size)))
	return p
}

// whole is a manifest that Parse takes: two active agents, a removed one between them, a remote, and the audit chains of this box and
// of the one before it.
func whole() Manifest {
	return Manifest{V: 1, Release: "0.2.0", At: 1_800_000_000_000,
		Agents: []Agent{{N: 1, Name: "claude", Active: true, CreatedAt: 1, Disk: 20 << 30},
			{N: 2, Name: "codex", CreatedAt: 2, RetiredAt: 3}, {N: 4, Name: "codex", Active: true, CreatedAt: 4}},
		Remotes: []Remote{{ID: "origin", Project: "app", Agent: "codex", URL: "https://github.com/acme/app", NodeID: "R_1", Visibility: "private"}},
		Audit:   []audit.Chain{{Seq: 9, Hash: digest(nil), Segments: 2}, {Seq: 30, Hash: digest([]byte("older")), Segments: 1}},
		Parts: []Part{part("workspace/claude", 10), part("workspace/codex", piece+1), part("git", 3), part("state", 0), part("memory", 1),
			part("audit/0/1", 5), part("audit/0/2", 6), part("audit/1/1", 7)}}
}

func TestManifest(t *testing.T) {
	m := whole()
	b, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := got.Encode(); err != nil || !bytes.Equal(again, b) {
		t.Errorf("the manifest changes when it is read: %v\n%s\n%s", err, b, again)
	}
	if a := got.Active(); len(a) != 2 || a[0].N != 1 || a[1].N != 4 || len(got.Agents) != 3 {
		t.Errorf("active: %+v", a)
	}
	if n := got.Bytes(); n != 10+piece+1+3+0+1+5+6+7 {
		t.Errorf("bytes: %d", n)
	}
	for what, change := range map[string]func(*Manifest){
		"another format":              func(m *Manifest) { m.V = 2 },
		"a number twice":              func(m *Manifest) { m.Agents[1].N = 1 },
		"a number that goes back":     func(m *Manifest) { m.Agents[2].N = 1 },
		"no number":                   func(m *Manifest) { m.Agents[0].N = 0 },
		"a name twice":                func(m *Manifest) { m.Agents[0].Name, m.Parts[0].Name = "codex", "workspace/codex" },
		"a remote of a removed agent": func(m *Manifest) { m.Agents[2].Name, m.Parts[1].Name = "other", "workspace/other" },
		"a remote twice":              func(m *Manifest) { m.Remotes = append(m.Remotes, m.Remotes[0]) },
		"no workspace":                func(m *Manifest) { m.Parts = m.Parts[1:] },
		"workspaces the other way":    func(m *Manifest) { m.Parts[0], m.Parts[1] = m.Parts[1], m.Parts[0] },
		"a part that nobody knows":    func(m *Manifest) { m.Parts[3].Name = "secrets" },
		"no audit chain":              func(m *Manifest) { m.Audit, m.Parts = nil, m.Parts[:5] },
		"a chain without segments":    func(m *Manifest) { m.Audit[1].Segments, m.Parts = 0, m.Parts[:7] },
		"a chain twice":               func(m *Manifest) { m.Audit[1].Hash = m.Audit[0].Hash },
		"a segment left out":          func(m *Manifest) { m.Parts[6].Name = "audit/0/3" },
		"a segment twice":             func(m *Manifest) { m.Parts[6].Name = "audit/0/1" },
		"a segment's other spelling":  func(m *Manifest) { m.Parts[5].Name = "audit/0/01" },
		"a segment too few":           func(m *Manifest) { m.Parts = m.Parts[:7] },
		"a segment too many":          func(m *Manifest) { m.Parts = append(m.Parts, part("audit/1/2", 1)) },
		"segments below 0":            func(m *Manifest) { m.Audit[0].Segments = -1 },
		"more segments than parts":    func(m *Manifest) { m.Audit[1].Segments = 1 << 62 },
		"a piece too few":             func(m *Manifest) { m.Parts[1].Pieces = m.Parts[1].Pieces[:1] },
		"a piece too many":            func(m *Manifest) { m.Parts[0].Bytes = 0 },
		"a size below 0":              func(m *Manifest) { m.Parts[3].Bytes = -1 },
		"the largest size":            func(m *Manifest) { m.Parts[0].Bytes = 1<<63 - 1 },
		"a piece that is no hash":     func(m *Manifest) { m.Parts[0].Pieces[0] = strings.Repeat("G", 64) },
		"a hash that is too short":    func(m *Manifest) { m.Parts[0].Pieces[0] = m.Parts[0].Pieces[0][:63] },
		"a hash that is too long":     func(m *Manifest) { m.Parts[0].Pieces[0] += "0" },
		"a hash in capitals":          func(m *Manifest) { m.Parts[0].Pieces[0] = strings.ToUpper(m.Parts[0].Pieces[0]) },
		"an audit head with no hash":  func(m *Manifest) { m.Audit[0].Hash = "" },
	} {
		m := whole()
		change(&m)
		if _, err := m.Encode(); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
	// ReadHead takes no longer manifest, so none is written
	m.Parts[0].Pieces = slices.Repeat(m.Parts[0].Pieces, maxManifest/67)
	m.Parts[0].Bytes = piece * int64(len(m.Parts[0].Pieces))
	if _, err := m.Encode(); err == nil || !strings.Contains(err.Error(), "more than one export can") {
		t.Errorf("a manifest that is too long: %v", err)
	}
	for what, b := range map[string][]byte{
		"a member that nobody knows": bytes.Replace(b, []byte(`"v":1`), []byte(`"v":1,"x":1`), 1),
		"a member twice":             bytes.Replace(b, []byte(`"v":1`), []byte(`"v":1,"v":1`), 1),
		"a member in capitals":       bytes.Replace(b, []byte(`"parts"`), []byte(`"Parts"`), 1),
		"bytes after it":             append(bytes.Clone(b), ' ', '{', '}'),
		"half of it":                 b[:len(b)/2],
		"nothing":                    nil,
	} {
		if _, err := Parse(b); err == nil {
			t.Errorf("%s: no error", what)
		}
	}
}

func TestHead(t *testing.T) {
	h := Head{P: []byte(`{"name":"box.export"}`), Sig: []byte("-----BEGIN SSH SIGNATURE-----"), Manifest: random(maxP + 1)}
	var b bytes.Buffer
	if err := WriteHead(&b, h); err != nil {
		t.Fatal(err)
	}
	b.WriteString("the parts")
	all := b.Bytes()
	got, err := ReadHead(&b)
	if err != nil || !bytes.Equal(got.P, h.P) || !bytes.Equal(got.Sig, h.Sig) || !bytes.Equal(got.Manifest, h.Manifest) || got.Digest() != h.Digest() {
		t.Fatalf("not the same head: %v", err)
	}
	if b.String() != "the parts" {
		t.Errorf("left: %q", b.String())
	}
	for _, n := range []int{0, 3, 4, 10, 4 + len(h.P), 4 + len(h.P) + 7, len(all) - len("the parts") - 1} {
		if _, err := ReadHead(bytes.NewReader(all[:n])); err == nil {
			t.Errorf("cut after %d bytes: no error", n)
		}
	}
	// a length says what to hold in memory, so each block has its own bound
	for i, max := range []int{maxP, maxSig, maxManifest} {
		blocks := bytes.Repeat([]byte{0, 0, 0, 0}, i)
		if _, err := ReadHead(io.MultiReader(bytes.NewReader(blocks), bytes.NewReader([]byte{byte((max + 1) >> 24), byte((max + 1) >> 16), byte((max + 1) >> 8), byte(max + 1)}))); err == nil ||
			!strings.Contains(err.Error(), "over") {
			t.Errorf("block %d of %d bytes: %v", i+1, max+1, err)
		}
	}
}

// slow gives a part in odd steps, as a pipe does.
type slow struct{ r io.Reader }

func (s slow) Read(p []byte) (int, error) { return s.r.Read(p[:min(len(p), 65521)]) }

func TestPart(t *testing.T) {
	data := random(3*piece + 5)
	for _, n := range []int{0, 1, piece - 1, piece, piece + 1, 2 * piece, len(data)} {
		p, err := Measure("git", slow{bytes.NewReader(data[:n])})
		if err != nil || p.Bytes != int64(n) || len(p.Pieces) != (n+piece-1)/piece {
			t.Fatalf("%d bytes: %d in %d pieces, %v", n, p.Bytes, len(p.Pieces), err)
		}
		var out bytes.Buffer
		r := io.MultiReader(bytes.NewReader(data[:n]), strings.NewReader("the next part"))
		if err := p.Copy(&out, slow{r}); err != nil || !bytes.Equal(out.Bytes(), data[:n]) {
			t.Errorf("%d bytes: %d copied, %v", n, out.Len(), err)
		}
		if left, _ := io.ReadAll(r); string(left) != "the next part" {
			t.Errorf("%d bytes: %q is left", n, left)
		}
		if n == 0 {
			continue
		}
		if err := p.Copy(io.Discard, bytes.NewReader(data[:n-1])); err == nil || errors.Is(err, ErrOther) {
			t.Errorf("%d bytes, and one missing: %v", n, err)
		}
	}
	// a wrong byte: nothing of its piece goes out, and all before it does
	p, _ := Measure("git", bytes.NewReader(data))
	for _, at := range []int{0, piece - 1, piece, 2*piece + 7, len(data) - 1} {
		wrong := bytes.Clone(data)
		wrong[at] ^= 1
		var out bytes.Buffer
		if err := p.Copy(&out, bytes.NewReader(wrong)); !errors.Is(err, ErrOther) || !bytes.Equal(out.Bytes(), data[:at/piece*piece]) {
			t.Errorf("byte %d is wrong: %d bytes went out, %v", at, out.Len(), err)
		}
	}
	full := errors.New("no room")
	if err := p.Copy(failing{full}, bytes.NewReader(data)); !errors.Is(err, full) {
		t.Errorf("a full disk: %v", err)
	}
	if _, err := Measure("git", io.MultiReader(bytes.NewReader(data), errReader{full})); !errors.Is(err, full) {
		t.Errorf("a source that fails: %v", err)
	}
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type failing struct{ err error }

func (f failing) Write([]byte) (int, error) { return 0, f.err }

// #117: the approval in a file must be one of a box.export that binds the very manifest that stands there.
func TestRead(t *testing.T) {
	m := whole()
	manifest, err := m.Encode()
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("4", 64)
	read := func(name, binds string, args map[string]any, manifest []byte) (*Manifest, error) {
		t.Helper()
		p := approval.P{Name: name, Args: args, Bound: map[string]any{"recoveryPub": hash, "manifest": binds, "agents": int64(2), "bytes": m.Bytes()},
			Chain: []string{"human:boxadmin"}, TaintEpochs: map[string]int64{}, FloorVersion: "0.6.0", PolicyDigest: hash, UpdatePolicyDigest: hash,
			AuditHead: approval.Head{Segment: 1, Seq: 7, Hash: hash}, Nonce: hash[:32], ExpiresAt: 1_800_000_900_000}
		if name != Op {
			p.Bound = map[string]any{}
		}
		b, err := p.Canonical()
		if err != nil {
			t.Fatal(err)
		}
		var file bytes.Buffer
		if err := WriteHead(&file, Head{P: b, Sig: []byte("sig"), Manifest: manifest}); err != nil {
			t.Fatal(err)
		}
		h, got, m, err := Read(&file)
		if err == nil && (string(h.Sig) != "sig" || got.Bound["manifest"] != h.Digest()) {
			t.Errorf("the head %q, and the approval binds %v", h.Sig, got.Bound)
		}
		return m, err
	}
	pub := map[string]any{"recoveryPub": hash}
	if got, err := read(Op, digest(manifest), pub, manifest); err != nil || got.Bytes() != m.Bytes() {
		t.Errorf("a whole one: %v", err)
	}
	if _, err := read(Op, digest(manifest), pub, bytes.Replace(manifest, []byte("0.2.0"), []byte("0.2.1"), 1)); err == nil || !strings.Contains(err.Error(), "isn't of this manifest") {
		t.Errorf("another manifest than the approved one: %v", err)
	}
	if _, err := read("approver.remove", "", map[string]any{"name": "alice"}, manifest); err == nil || !strings.Contains(err.Error(), "of approver.remove, isn't") {
		t.Errorf("another op's approval: %v", err)
	}
	if _, err := read(Op, digest([]byte("{}")), pub, []byte("{}")); err == nil || !strings.Contains(err.Error(), "format 0") {
		t.Errorf("an approved manifest that says nothing: %v", err)
	}
	if _, _, _, err := Read(strings.NewReader("\x00\x00\x00\x02{}\x00\x00\x00\x00\x00\x00\x00\x00")); err == nil || !strings.Contains(err.Error(), "its approval") {
		t.Errorf("no approval: %v", err)
	}
	if _, _, _, err := Read(strings.NewReader("\x00\x00")); err == nil || !strings.Contains(err.Error(), "too early") {
		t.Errorf("a cut file: %v", err)
	}
}
