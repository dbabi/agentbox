package audit

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	jsonv2 "github.com/go-json-experiment/json"

	"agentbox/internal/ops"
)

// An import (#117) brings the audit log of the box that the data came from, and those that this box had from its own import, and so on
// back. They stay beside this box's chain, in prior/1, prior/2 and so on, and nothing adds to them. The IMPORT record in this box's
// chain has the last hash of each, so a change in any of them breaks agentbox audit verify as a change in this chain does.

// TypeImport is the record that rootd writes once it has imported an export. Its body is an Import.
const TypeImport = "IMPORT"

// Chain is an audit chain: the number and the hash of its last record, and how many segments it has. They count from 1.
type Chain struct {
	Seq      uint64 `json:"seq"`
	Hash     string `json:"hash"`
	Segments int    `json:"segments"`
}

// Import is what an IMPORT record says.
type Import struct {
	Manifest string   `json:"manifest"` // the export's manifest, as the SHA-256 that its approval binds
	Release  string   `json:"release"`  // the agentbox release of the box that made the export
	At       int64    `json:"at"`       // when it made it, in Unix milliseconds
	Signer   string   `json:"signer"`   // the approver of this box whose signature the export has, as <name>:ssh
	Agents   []string `json:"agents"`   // the agents that came with it, as <name>#<N>
	Chains   []Chain  `json:"chains"`   // the logs in prior/1, prior/2 and so on
}

var reRelease = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._~-]{0,63}$`) // hack/release's

// ParseImport reads the body of an IMPORT record. Its keys are exactly Import's.
func ParseImport(body []byte) (im Import, err error) {
	var keys map[string]json.RawMessage
	switch {
	case json.Unmarshal(body, &keys) != nil || len(keys) != 6 || jsonv2.Unmarshal(body, &im, jsonv2.RejectUnknownMembers(true)) != nil,
		!isHash(im.Manifest), !reRelease.MatchString(im.Release), im.At < 1, im.At > ops.MaxInt, !reSSHSigner.MatchString(im.Signer),
		slices.ContainsFunc(im.Agents, func(a string) bool { return !ops.ValidOwner(a) }), len(im.Chains) == 0,
		slices.ContainsFunc(im.Chains, func(c Chain) bool { return c.Seq < 1 || c.Seq > ops.MaxInt || !isHash(c.Hash) || c.Segments < 1 }):
		return im, errors.New("IMPORT is {manifest, release, at, signer, agents, chains}, each in its grammar")
	}
	return im, nil
}

func isHash(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

// PriorDir is where dir has the log of the i-th box before this one, i from 1.
func PriorDir(dir string, i int) string { return filepath.Join(dir, "prior", strconv.Itoa(i)) }

// Prior is the check of one log in dir/prior.
type Prior struct {
	Chain Chain
	Segs  []SegReport // nil when the log isn't there
}

// VerifyBox is VerifyDir, and then the same for the logs of the boxes before this one, which must be those that the chain's IMPORT
// record has. A log that isn't there is an error, unless dir is a copy: agentbox audit export makes one without them.
func VerifyBox(dir string, isCopy bool) (own []SegReport, prior []Prior, err error) {
	var body []byte
	differ := false
	own, err = WalkDir(dir, func(_ uint64, r Record, _ string) {
		if r.Type == TypeImport { // rootd may send its record twice, when an ACK got lost
			differ = differ || body != nil && !bytes.Equal(body, r.Body)
			body = r.Body
		}
	})
	if err != nil {
		return own, nil, err
	}
	if differ {
		return own, nil, errors.New("the chain has two IMPORT records that differ, and a box imports once")
	}
	var im Import
	if body != nil {
		if im, err = ParseImport(body); err != nil {
			return own, nil, err
		}
	}
	es, err := os.ReadDir(filepath.Join(dir, "prior"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return own, nil, err
	}
	for _, e := range es {
		if i, err := strconv.Atoi(e.Name()); err != nil || i < 1 || i > len(im.Chains) || !e.IsDir() || strconv.Itoa(i) != e.Name() {
			return own, nil, fmt.Errorf("prior/%s: no IMPORT record of this chain names it", e.Name())
		}
	}
	for i, want := range im.Chains {
		at := PriorDir(dir, i+1)
		if _, err := os.Lstat(at); isCopy && errors.Is(err, fs.ErrNotExist) {
			prior = append(prior, Prior{Chain: want})
			continue
		}
		var got Chain
		segs, err := WalkDir(at, func(seg uint64, r Record, hash string) { got = Chain{r.Seq, hash, int(seg)} })
		if err == nil && got != want {
			err = fmt.Errorf("it ends with record %d, %s, in segment %d, and the IMPORT record has %d, %s, in segment %d", got.Seq, got.Hash, got.Segments,
				want.Seq, want.Hash, want.Segments)
		}
		if err != nil {
			return own, prior, fmt.Errorf("prior/%d: %w", i+1, err)
		}
		prior = append(prior, Prior{want, segs})
	}
	return own, prior, nil
}

// Keep moves from, a directory with checked logs as 1, 2 and so on, to dir/prior, for the readers of this box's own log. from is on the
// same file system. The logs stay root's: auditd reads them and can't add to them.
func (fs *Files) Keep(from string) error {
	if err := fs.each(from, func(f *os.File, dir bool) error {
		mode := os.FileMode(0o640)
		if dir {
			mode = 0o750
		}
		return errors.Join(f.Chown(-1, fs.GID), f.Chmod(mode), f.Sync())
	}); err != nil {
		return err
	}
	if err := os.Rename(from, filepath.Join(fs.Dir, "prior")); err != nil {
		return err
	}
	return syncDir(fs.Dir)
}

// SealKept sets +i on each segment in dir/prior.
func (fs *Files) SealKept() error {
	return fs.each(filepath.Join(fs.Dir, "prior"), func(f *os.File, dir bool) error {
		if dir {
			return nil
		}
		return AddFlags(f, flagImmutable)
	})
}

// each calls do for each segment of the logs in root, then for its directory, and last for root.
func (fs *Files) each(root string, do func(f *os.File, dir bool) error) error {
	open := func(p string) error {
		d, err := os.Open(p)
		if err != nil {
			return err
		}
		defer d.Close()
		return do(d, true)
	}
	for i := 1; ; i++ {
		at := filepath.Join(root, strconv.Itoa(i))
		if _, err := os.Lstat(at); errors.Is(err, os.ErrNotExist) {
			return open(root)
		}
		ns, err := Segments(at)
		if err != nil {
			return err
		}
		for _, n := range ns {
			f, err := openSeg(filepath.Join(at, SegName(n)), os.O_RDONLY)
			if err != nil {
				return err
			}
			err = do(f, false)
			f.Close()
			if err != nil {
				return fmt.Errorf("%s: %w", f.Name(), err)
			}
		}
		if err := open(at); err != nil {
			return err
		}
	}
}
