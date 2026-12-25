// Package secrets is the offline workspace credential scan (#104): a token an agent finds in a file can be used against
// any host its egress list allows, since the proxy doesn't strip credentials a task supplies itself. rootd runs Scan in
// a transient unit with no network (agentbox secretscan), before an agent's first task and at each egress grant, and
// blocks tasks on a hit until the file is fixed or the admin acknowledges it. It is a detection aid: a secret written
// after the scan, or encoded, is missed. A task's canary (#105) has a key's shape but is no credential: a match whose
// SHA-256 is one of the workspace's task canaries is counted apart, not a hit (#289), and one inside a canary's copy is
// skipped (#881).
package secrets

import (
	"bufio"
	"bytes"
	"cmp"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"slices"
	"strings"

	"agentbox/internal/canary"
	"agentbox/internal/wsfs"
)

// Hit is one credential in a file, or in an entry's name (line 1). It never carries the credential: a name in Path
// that holds one is written "(a name holding a <rule>)" (#224). MAC is the HMAC-SHA256, in hex, of the credential under
// the box's key (Input.Key), so an ack of a hit covers that credential, not every one at its path, rule and line.
type Hit struct {
	Path string `json:"path"`
	Rule string `json:"rule"`
	Line int    `json:"line"`
	MAC  string `json:"mac"`
}

func (h Hit) String() string { return fmt.Sprintf("%s:%d (%s)", h.Path, h.Line, h.Rule) }

// Report is what `agentbox secretscan` prints: the network interfaces it saw (rootd refuses a report from a scan that
// could reach a network), how many files it read, and the hits. Truncated means the scan reached MaxHits and stopped:
// files after that were not read, so the list is not the whole set and can't be acknowledged. Canaries counts the
// matches that were one of the canaries the scan was given: no hit, and no part of MaxHits. Stopped is set if the scan
// failed at something in the tree that no walk takes in: the rest of the report is then of a part of the tree.
type Report struct {
	Netdevs   []string `json:"netdevs"`
	Files     int      `json:"files"`
	Hits      []Hit    `json:"hits"`
	Truncated bool     `json:"truncated"`
	Canaries  int      `json:"canaries"`
	Stopped   *Stop    `json:"stopped,omitempty"`
}

// Stop is a *wsfs.TreeError in a Report. Its path is as the agent wrote it, of any bytes, so that a person can be told
// what to delete.
type Stop struct {
	Path []byte `json:"path"`
	Why  string `json:"why"`
}

// Err is the walk's error again, for the tree at root, which the scan had at a path of its own. A walk's path has at most
// wsfs.MaxDepth names, of up to 255 bytes each.
func (s *Stop) Err(root string) error {
	p := string(s.Path)
	if s.Why != wsfs.TooMany && s.Why != wsfs.TooDeep || p == "" || len(p) >= 256*wsfs.MaxDepth || path.IsAbs(p) || path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") || strings.Contains(p, "\x00") {
		return fmt.Errorf("the scan report has a bad stop %.200q %.200q", p, s.Why)
	}
	return &wsfs.TreeError{Root: root, Path: p, Why: s.Why}
}

// Limits: a file is scanned up to FileCap bytes, a scan stops at MaxHits hits (the report is then Truncated), and it
// takes at most MaxCanaries canary hashes. KeyLen is the box key's length in bytes.
const (
	FileCap     = 16 << 20
	MaxHits     = 1000
	MaxCanaries = 1 << 20
	KeyLen      = 32
)

// Input is what rootd gives a scan (ReadInput): the box's key, which each hit's MAC is made under (#224), and the
// SHA-256 of each canary the workspace's tasks were given (#289). With no key a hit has no MAC.
type Input struct {
	Key      []byte
	Canaries map[[sha256.Size]byte]bool
}

func (in Input) canary(b []byte) bool { return len(in.Canaries) > 0 && in.Canaries[sha256.Sum256(b)] }

// MAC is a hit's MAC for the credential b: rootd also makes it for a canary the scan was not given (#421).
func (in Input) MAC(b []byte) string {
	if in.Key == nil {
		return ""
	}
	m := hmac.New(sha256.New, in.Key)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil))
}

// Scan reads every regular file under root through wsfs (no link is followed, no FIFO blocks it) and returns the
// hits, in path order. Git's object store is skipped: it is compressed, so no rule matches there; a secret only in git
// history is missed. A file is matched against a rule only if it holds one of the rule's keywords. The name of every
// entry is matched too: a credential there is a hit at line 1, and the name is shown as "(a name holding a <rule>)" in
// that hit, in each hit under it and in an error's path (#224). A match whose SHA-256 is one of in's canaries is
// counted in Canaries instead. A walk that a *wsfs.TreeError ends is an error, and the report's Stopped.
func Scan(root string, in Input) (Report, error) {
	r := Report{Hits: []Hit{}}
	shown := map[string]string{} // a dir whose path, as hits show it, differs from its own: that path
	err := wsfs.Walk(root, func(e wsfs.Entry) error {
		if len(r.Hits) >= MaxHits {
			r.Truncated = true
			return fs.SkipAll
		}
		rel := e.Rel
		if d, ok := shown[path.Dir(rel)]; ok {
			rel = d + "/" + e.Name
		}
		if ms := matches([]byte(e.Name)); len(ms) > 0 {
			rel = path.Join(path.Dir(rel), placeholder(ms[0].rule))
			hits, n := Find(rel, []byte(e.Name), in)
			for i := range hits {
				hits[i].Line = 1 // whatever newlines the name holds
			}
			r.Hits, r.Canaries = append(r.Hits, hits...), r.Canaries+n
		}
		if e.IsDir() && rel != e.Rel {
			shown[e.Rel] = rel
			if err := e.Keep(len(e.Rel) + len(rel) + 128); err != nil {
				return err
			}
		}
		if e.IsDir() && e.Name == "objects" && path.Base(path.Dir(e.Rel)) == ".git" {
			return fs.SkipDir
		}
		if !e.Mode.IsRegular() {
			return nil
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
		hits, n := Find(rel, b, in)
		r.Files++
		r.Hits, r.Canaries = append(r.Hits, hits...), r.Canaries+n
		return nil
	})
	if err == fs.SkipAll { // wsfs.Walk passes it back: the walk stopped at MaxHits
		err = nil
	}
	var pe *fs.PathError // each walk error names its path in one of these two, made for this walk alone
	var te *wsfs.TreeError
	if errors.As(err, &pe) {
		pe.Path = Clean(pe.Path)
	} else if errors.As(err, &te) {
		r.Stopped = &Stop{[]byte(te.Path), te.Why}
		te.Path = Clean(te.Path)
	}
	if len(r.Hits) > MaxHits {
		r.Hits, r.Truncated = r.Hits[:MaxHits], true
	}
	return r, err
}

func placeholder(rule string) string { return "(a name holding a " + rule + ")" }

// Clean is a path with each name in it that holds a credential shown as Scan shows it: a restore's diff shows its paths
// so too (#360).
func Clean(p string) string {
	parts := strings.Split(p, "/")
	for i, n := range parts {
		if ms := matches([]byte(n)); len(ms) > 0 {
			parts[i] = placeholder(ms[0].rule)
		}
	}
	return strings.Join(parts, "/")
}

// Find returns the hits in one file's bytes, in rule order then offset order, and how many matches it counted as one
// of in's canaries (by SHA-256) instead. A match inside a copy of one is neither (#881).
func Find(rel string, b []byte, in Input) ([]Hit, int) {
	var out []Hit
	n := 0
	for _, m := range matches(b) {
		secret := b[m.s:m.e]
		if c := around(b, m); in.canary(c) {
			if len(c) == len(secret) {
				n++
			}
			continue
		}
		out = append(out, Hit{Path: rel, Rule: m.rule, Line: 1 + bytes.Count(b[:m.s], []byte{'\n'}), MAC: in.MAC(secret)})
	}
	return out, n
}

// around is the text of a canary's shape that m is or lies inside, or m's own bytes if there is none. A canary's body
// is random, so about one in 190,000 holds a GitHub token's shape (#881).
// shortcut: where two such texts overlap it takes the first, so a match in a known canary can stay a hit when a cut-off
// key stands right before the copy; try both if that ever comes up.
func around(b []byte, m match) []byte {
	for i := max(0, m.e-canary.Len); i <= m.s && i+canary.Len <= len(b); i++ {
		if c := b[i : i+canary.Len]; canary.Valid(string(c)) {
			return c
		}
	}
	return b[m.s:m.e]
}

// match is a rule's match in some bytes: [s, e) is the secret itself.
type match struct {
	rule string
	s, e int
}

// Match is a rule's match in a file's bytes, the rule and the secret itself, in Find's order; for a match inside text of
// a canary's shape, Secret is that text (#881). The push hook hashes a secret shaped like a canary, so rootd can count a
// copy of one of the agent's canaries apart (#420).
type Match struct {
	Rule   string
	Secret []byte
}

// Matches returns every match of the rules in b, as Find finds them.
func Matches(b []byte) []Match {
	var out []Match
	for _, m := range matches(b) {
		out = append(out, Match{m.rule, around(b, m)})
	}
	return out
}

// Redact is b with each match of the rules in it written as token (app.logs, #752). It goes by the matches' places, in
// one pass, so a log made of a million tokens costs no more than another; two matches that overlap go together.
func Redact(b []byte, token string) []byte {
	ms := matches(b)
	slices.SortFunc(ms, func(x, y match) int { return cmp.Compare(x.s, y.s) })
	var out []byte
	at := 0 // b[:at] is in out
	for _, m := range ms {
		if m.s >= at {
			out = append(append(out, b[at:m.s]...), token...)
		}
		at = max(at, m.e)
	}
	return append(out, b[at:]...)
}

// matches is every match of the rules in b, in rule order then offset order, at or over its rule's entropy floor.
// A rule runs only if b holds one of its keywords.
func matches(b []byte) []match {
	var out []match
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
			if entropy(b[s:e]) >= ru.Entropy {
				out = append(out, match{ru.ID, s, e})
			}
		}
	}
	return out
}

// ReadInput reads what rootd sends the scan on stdin: the box's key in hex on the first line (#224), then the canary
// hashes (#289), one SHA-256 in hex a line, at most MaxCanaries. Anything else is an error, so a bad list never passes
// for an empty one.
func ReadInput(r io.Reader) (Input, error) {
	in := Input{Canaries: map[[sha256.Size]byte]bool{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 128), 128)
	for i := 0; sc.Scan(); i++ {
		h, err := hex.DecodeString(sc.Text())
		switch {
		case i == 0 && (err != nil || len(h) != KeyLen):
			return Input{}, fmt.Errorf("the scan's key: line 1 is not %d bytes in hex", KeyLen)
		case i == 0:
			in.Key = h
		case i > MaxCanaries:
			return Input{}, fmt.Errorf("canary hashes: more than %d", MaxCanaries)
		case err != nil || len(h) != sha256.Size:
			return Input{}, fmt.Errorf("canary hashes: line %d is not a SHA-256 in hex", i+1)
		default:
			in.Canaries[[sha256.Size]byte(h)] = true
		}
	}
	if err := sc.Err(); err != nil {
		return Input{}, fmt.Errorf("the scan's input: %v", err)
	}
	if in.Key == nil {
		return Input{}, errors.New("the scan's key: no line 1")
	}
	return in, nil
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
// one. A rule with no hosts (a private key) works against any host (#224).
func ForHost(id, host string) bool {
	r, ok := Lookup(id)
	if ok && len(r.Hosts) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, h := range r.Hosts {
		if ok && (host == h || strings.HasSuffix(host, "."+h)) {
			return true
		}
	}
	return false
}
