// Package secrets is the offline workspace credential scan (#104): a token an agent finds in a file can be used against
// any host its egress list allows, since the proxy doesn't strip credentials a task supplies itself. rootd runs Scan in
// a transient unit with no network (agentbox secretscan), before an agent's first task and at each egress grant, and
// blocks tasks on a hit until the file is fixed or the admin acknowledges it. It is a detection aid: a secret written
// after the scan, or encoded, is missed. A task's canary (#105) has a key's shape but is no credential: a match whose
// SHA-256 is one of the workspace's task canaries is counted apart, not a hit (#289).
package secrets

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"strings"

	"agentbox/internal/wsfs"
)

// Hit is one credential in a file. It never carries the credential.
type Hit struct {
	Path string `json:"path"`
	Rule string `json:"rule"`
	Line int    `json:"line"`
}

func (h Hit) String() string { return fmt.Sprintf("%s:%d (%s)", h.Path, h.Line, h.Rule) }

// Report is what `agentbox secretscan` prints: the network interfaces it saw (rootd refuses a report from a scan that
// could reach a network), how many files it read, and the hits. Truncated means the scan reached MaxHits and stopped:
// files after that were not read, so the list is not the whole set and can't be acknowledged. Canaries counts the
// matches that were one of the canaries the scan was given: no hit, and no part of MaxHits.
type Report struct {
	Netdevs   []string `json:"netdevs"`
	Files     int      `json:"files"`
	Hits      []Hit    `json:"hits"`
	Truncated bool     `json:"truncated"`
	Canaries  int      `json:"canaries"`
}

// Limits: a file is scanned up to FileCap bytes, a scan stops at MaxHits hits (the report is then Truncated), and it
// takes at most MaxCanaries canary hashes.
const (
	FileCap     = 16 << 20
	MaxHits     = 1000
	MaxCanaries = 1 << 20
)

// Scan reads every regular file under root through wsfs (no link is followed, no FIFO blocks it) and returns the
// hits, in path order. Git's object store is skipped: it is compressed, so no rule matches there; a secret only in git
// history is missed. A file is matched against a rule only if it holds one of the rule's keywords. A match whose
// SHA-256 is in canaries is counted in Canaries instead.
func Scan(root string, canaries map[[sha256.Size]byte]bool) (Report, error) {
	r := Report{Hits: []Hit{}}
	err := wsfs.Walk(root, func(e wsfs.Entry) error {
		if e.IsDir() && e.Name == "objects" && path.Base(path.Dir(e.Rel)) == ".git" {
			return fs.SkipDir
		}
		if !e.Mode.IsRegular() {
			return nil
		}
		if len(r.Hits) >= MaxHits {
			r.Truncated = true
			return fs.SkipAll
		}
		f, err := e.Open()
		if err != nil {
			return err
		}
		b, err := f.ReadAll(FileCap)
		f.Close()
		if err != nil && !errors.Is(err, wsfs.ErrTooLarge) {
			return err
		}
		if len(b) > FileCap { // shortcut: a secret past the first FileCap bytes of a file is missed
			b = b[:FileCap]
		}
		hits, n := Find(e.Rel, b, canaries)
		r.Files++
		r.Hits, r.Canaries = append(r.Hits, hits...), r.Canaries+n
		return nil
	})
	if err == fs.SkipAll { // wsfs.Walk passes it back: the walk stopped at MaxHits
		err = nil
	}
	if len(r.Hits) > MaxHits {
		r.Hits, r.Truncated = r.Hits[:MaxHits], true
	}
	return r, err
}

// Find returns the hits in one file's bytes, in rule order then offset order, and how many matches it counted as one
// of canaries (by SHA-256) instead.
func Find(rel string, b []byte, canaries map[[sha256.Size]byte]bool) ([]Hit, int) {
	var out []Hit
	n := 0
	low := bytes.ToLower(b)
	for _, ru := range Rules {
		if !hasAny(low, ru.Keywords) {
			continue
		}
		for _, m := range ru.Re.FindAllSubmatchIndex(b, -1) {
			s, e := m[0], m[1]
			if len(m) >= 4 && m[2] >= 0 {
				s, e = m[2], m[3]
			}
			if entropy(b[s:e]) < ru.Entropy {
				continue
			}
			if len(canaries) > 0 && canaries[sha256.Sum256(b[s:e])] {
				n++
				continue
			}
			out = append(out, Hit{Path: rel, Rule: ru.ID, Line: 1 + bytes.Count(b[:s], []byte{'\n'})})
		}
	}
	return out, n
}

// ReadCanaries reads the canary hashes rootd sends the scan on stdin (#289): one SHA-256 in hex a line, at most
// MaxCanaries lines. Anything else is an error, so a bad list never passes for an empty one.
func ReadCanaries(r io.Reader) (map[[sha256.Size]byte]bool, error) {
	set := map[[sha256.Size]byte]bool{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 128), 128)
	for i := 1; sc.Scan(); i++ {
		if i > MaxCanaries {
			return nil, fmt.Errorf("canary hashes: more than %d", MaxCanaries)
		}
		h, err := hex.DecodeString(sc.Text())
		if err != nil || len(h) != sha256.Size {
			return nil, fmt.Errorf("canary hashes: line %d is not a SHA-256 in hex", i)
		}
		set[[sha256.Size]byte(h)] = true
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("canary hashes: %v", err)
	}
	return set, nil
}

func hasAny(b []byte, kws []string) bool {
	for _, k := range kws {
		if bytes.Contains(b, []byte(k)) {
			return true
		}
	}
	return false
}

// entropy is the Shannon entropy of b in bits per byte, as gitleaks computes it.
func entropy(b []byte) float64 {
	var n [256]int
	for _, c := range b {
		n[c]++
	}
	h := 0.0
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(b))
			h -= p * math.Log2(p)
		}
	}
	return h
}

// Lookup returns the rule with id.
func Lookup(id string) (Rule, bool) {
	for _, r := range Rules {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}

// ForHost reports whether a credential of rule id works against host: the host is one of the rule's hosts, or under
// one. A rule with no hosts (a private key) matches none: it is named in the block, not at a grant.
func ForHost(id, host string) bool {
	r, ok := Lookup(id)
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range r.Hosts {
		if ok && (host == h || strings.HasSuffix(host, "."+h)) {
			return true
		}
	}
	return false
}
