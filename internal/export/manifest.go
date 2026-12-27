package export

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"slices"

	jsonv2 "github.com/go-json-experiment/json"

	"agentbox/internal/approval"
)

const (
	// Op is the op whose approval an export holds. No other approval makes one.
	Op = "box.export"
	// piece is how many bytes one SHA-256 of a part covers, and so what Copy holds before it writes any of them.
	piece = 8 << 20
	// The most bytes of the three blocks before the parts: P as approval.MaxP bounds it, an armored signature, and a manifest of
	// about 7 TB in parts.
	maxP, maxSig, maxManifest = 512 << 10, 16 << 10, 64 << 20
)

// Head is what stands before the parts: the box.export that an approver signed, as canonical JSON, the signature, and the manifest
// whose SHA-256 it binds.
type Head struct{ P, Sig, Manifest []byte }

// Digest is the SHA-256 that a box.export binds.
func (h Head) Digest() string { return digest(h.Manifest) }

// WriteHead writes h to w, each block after its length.
func WriteHead(w io.Writer, h Head) error {
	for _, b := range [][]byte{h.P, h.Sig, h.Manifest} {
		if _, err := w.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(b))), b...)); err != nil {
			return err
		}
	}
	return nil
}

// ReadHead reads what WriteHead wrote. It checks no more than the lengths.
func ReadHead(r io.Reader) (h Head, err error) {
	for _, b := range []struct {
		to  *[]byte
		max uint32
	}{{&h.P, maxP}, {&h.Sig, maxSig}, {&h.Manifest, maxManifest}} {
		var n [4]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return h, cut(err)
		}
		k := binary.BigEndian.Uint32(n[:])
		if k > b.max {
			return h, fmt.Errorf("export: a block of %d bytes, over %d: this is not a decrypted export", k, b.max)
		}
		*b.to = make([]byte, k)
		if _, err := io.ReadFull(r, *b.to); err != nil {
			return h, cut(err)
		}
	}
	return h, nil
}

// Read reads what stands before the parts of a decrypted export, and checks that the approval there is this export's: a box.export that
// binds the manifest. Whether an approver of the box signed it is the caller's to check.
func Read(r io.Reader) (h Head, p *approval.P, m *Manifest, err error) {
	if h, err = ReadHead(r); err != nil {
		return h, nil, nil, err
	}
	if p, err = approval.ParseP(h.P); err != nil {
		return h, nil, nil, fmt.Errorf("export: its approval: %w", err)
	}
	if p.Name != Op || p.Bound["manifest"] != h.Digest() {
		return h, nil, nil, fmt.Errorf("export: its approval, of %s, isn't of this manifest", p.Name)
	}
	m, err = Parse(h.Manifest)
	return h, p, m, err
}

// Manifest is what an export holds. The box writes it once it has all copies, before the human signs.
type Manifest struct {
	V       int    `json:"v"`       // the format: 1
	Release string `json:"release"` // the box's agentbox release
	At      int64  `json:"at"`      // when the copies were made, in Unix milliseconds
	// Agents are the box's, by number, removed ones too: their numbers stand in the copies, and no later agent may get one.
	Agents  []Agent  `json:"agents"`
	Remotes []Remote `json:"remotes"`
	// Audit are the audit chains in the copies: the box's own, then that of the box it was imported from, and so on back.
	Audit []Chain `json:"audit"`
	Parts []Part  `json:"parts"`
}

// Agent is one agent of the box.
type Agent struct {
	N         int    `json:"n"`
	Name      string `json:"name"`
	Active    bool   `json:"active"`
	CreatedAt int64  `json:"createdAt"`
	RetiredAt int64  `json:"retiredAt,omitempty"`
	Disk      uint64 `json:"disk,omitempty"` // the limit that agent add was given, in bytes
}

// Remote is one row of the box's remotes.
type Remote struct {
	ID         string `json:"id"`
	Project    string `json:"project"`
	Agent      string `json:"agent"`
	URL        string `json:"url"`
	NodeID     string `json:"nodeId"`
	Visibility string `json:"visibility"`
}

// Chain is an audit chain: the number and the hash of its last record, and how many segments it has. They count from 1.
type Chain struct {
	Seq      uint64 `json:"seq"`
	Hash     string `json:"hash"`
	Segments int    `json:"segments"`
}

// Part is one stream of bytes in the file: a btrfs send of a workspace, of git/, state/ or memory/, or one audit segment.
type Part struct {
	Name   string   `json:"name"`
	Bytes  int64    `json:"bytes"`
	Pieces []string `json:"pieces"` // the SHA-256 of each 8 MiB, the last piece being what is left
}

// Workspace, Segment, Git, State and Memory are the parts' names. A segment's has the place of its chain in Manifest.Audit.
func Workspace(agent string) string { return "workspace/" + agent }

func Segment(chain, n int) string { return fmt.Sprintf("audit/%d/%d", chain, n) }

const (
	Git    = "git"
	State  = "state"
	Memory = "memory"
)

// Active are the agents that the box hasn't removed.
func (m *Manifest) Active() []Agent {
	return slices.DeleteFunc(slices.Clone(m.Agents), func(a Agent) bool { return !a.Active })
}

// Bytes is the size of all parts.
func (m *Manifest) Bytes() (n int64) {
	for _, p := range m.Parts {
		n += p.Bytes
	}
	return n
}

// Encode is m as the file has it, or an error if Parse wouldn't take it.
func (m *Manifest) Encode() ([]byte, error) {
	b, err := jsonv2.Marshal(m)
	if err != nil {
		return nil, err
	}
	if len(b) > maxManifest {
		return nil, fmt.Errorf("export: the manifest has %d bytes, over %d: the box holds more than one export can", len(b), maxManifest)
	}
	_, err = Parse(b)
	return b, err
}

// Parse reads a manifest and checks that it fits together: the parts are one workspace for each active agent, by number, then git,
// state and memory, then the segments of each audit chain, all in order. The names in it are the caller's to check.
func Parse(b []byte) (*Manifest, error) {
	var m Manifest
	if err := jsonv2.Unmarshal(b, &m, jsonv2.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("export: the manifest: %w", err)
	}
	if m.V != 1 {
		return nil, fmt.Errorf("export: the manifest has format %d, and this release reads 1", m.V)
	}
	bad := func(format string, a ...any) (*Manifest, error) {
		return nil, fmt.Errorf("export: the manifest: "+format, a...)
	}
	var names []string
	last, active := 0, map[string]bool{}
	for _, a := range m.Agents {
		if a.N <= last {
			return bad("agent %q has number %d after %d", a.Name, a.N, last)
		}
		if last = a.N; a.Active {
			if active[a.Name] {
				return bad("two agents have the name %q", a.Name)
			}
			active[a.Name] = true
			names = append(names, Workspace(a.Name))
		}
	}
	ids := map[string]bool{}
	for _, r := range m.Remotes {
		if !active[r.Agent] || ids[r.ID] {
			return bad("remote %q belongs to %q, or comes twice", r.ID, r.Agent)
		}
		ids[r.ID] = true
	}
	names = append(names, Git, State, Memory)
	heads := map[string]bool{}
	for i, c := range m.Audit {
		if !isDigest(c.Hash) || heads[c.Hash] || c.Segments < 1 || c.Segments > len(m.Parts)-len(names) {
			return bad("audit chain %d ends with %q and has %d segments", i, c.Hash, c.Segments)
		}
		heads[c.Hash] = true
		for n := range c.Segments {
			names = append(names, Segment(i, n+1))
		}
	}
	if len(m.Audit) == 0 || len(m.Parts) != len(names) {
		return bad("%d audit chains and %d parts, and there must be %d", len(m.Audit), len(m.Parts), len(names))
	}
	for i, p := range m.Parts {
		if p.Name != names[i] {
			return bad("part %d is %q, not %q", i+1, p.Name, names[i])
		}
		if p.Bytes < 0 || int64(len(p.Pieces)) != (p.Bytes+piece-1)/piece {
			return bad("part %s has %d bytes and %d pieces", p.Name, p.Bytes, len(p.Pieces))
		}
		for _, h := range p.Pieces {
			if !isDigest(h) {
				return bad("part %s has a piece %q", p.Name, h)
			}
		}
	}
	return &m, nil
}

func digest(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func isDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s
}

// Measure reads r to its end as the part name.
func Measure(name string, r io.Reader) (Part, error) {
	p := Part{Name: name, Pieces: []string{}}
	buf := make([]byte, piece)
	for {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			p.Bytes += int64(n)
			p.Pieces = append(p.Pieces, digest(buf[:n]))
		}
		switch {
		case err == io.EOF || err == io.ErrUnexpectedEOF:
			return p, nil
		case err != nil:
			return p, err
		}
	}
}

// ErrOther is a part whose bytes aren't the manifest's.
var ErrOther = errors.New("its bytes are not the ones that the manifest has")

// Copy copies the part from r to w. It writes a piece only once it knows that its bytes are the manifest's, so whatever reads w never
// sees another byte. It reads no byte past the part.
func (p Part) Copy(w io.Writer, r io.Reader) error {
	buf := make([]byte, min(piece, p.Bytes))
	for i, h := range p.Pieces {
		b := buf[:min(piece, p.Bytes-int64(i)*piece)]
		if _, err := io.ReadFull(r, b); err != nil {
			return fmt.Errorf("export: %s: %w", p.Name, cut(err))
		}
		if digest(b) != h {
			return fmt.Errorf("export: %s: %w", p.Name, ErrOther)
		}
		if _, err := w.Write(b); err != nil {
			return fmt.Errorf("export: %s: %w", p.Name, err)
		}
	}
	return nil
}

// cut is err of a read that must not meet the end.
func cut(err error) error {
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return errors.New("it ends too early")
	}
	return err
}
