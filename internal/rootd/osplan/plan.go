package osplan

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"agentbox/internal/jcs"
	"agentbox/internal/ops"
	"agentbox/internal/rootd/gens"
)

// Plan kinds: a host closure (os.pkg.*), or #758's workbench image.
const (
	KindHost      = "host"
	KindWorkbench = "workbench"
)

// Plan is an OS closure as P binds it (ops' closure template, #737): its kind, the base it was planned on, each action
// with its origin, each .deb with its hash and size, the end state, and the signed lists it came from.
type Plan struct {
	Kind      string
	BaseGen   int64  // the running generation's N
	BaseDpkg  string // SHA-256 of its dpkg status
	BaseImage string // a workbench's, in place of the generation: its image's config digest, as hex
	Entries   []Entry
	Debs      []Deb
	EndState  []string // package:arch=version after the transaction, sorted
	Lists     map[string]string
	Snapshot  string
}

// Entry is one action of a closure (ops.KindEntries): the planner's own words from apt-get -s, and for an Inst the
// suite and key of the origin rootd's index finds it in.
type Entry struct {
	Op      string `json:"op"`
	Package string `json:"package"`
	Arch    string `json:"arch"`
	Old     string `json:"old"`
	Version string `json:"version"`
	Suite   string `json:"suite"`
	Key     string `json:"key"`
}

// Deb is one .deb a closure installs (ops.KindDebs): apt's archive file name, its size, and its SHA-512, else SHA-256,
// from the signed index.
type Deb struct {
	File string `json:"file"`
	Size int64  `json:"size"`
	Algo string `json:"algo"`
	Hash string `json:"hash"`
}

// Words checks an os.pkg request against the index and the base (#739) and returns apt's words for it: an install
// names a package the index lists, at a version it lists if it names one, as name or name=version; a removal names an
// installed package, as name-. bad is the index of the first word that fails, else -1.
func Words(remove bool, pkgs []string, x *Index, inst map[string]string, arch string) (words []string, bad int) {
	for i, p := range pkgs {
		name, ver, versioned := strings.Cut(p, "=")
		switch {
		case remove:
			if !installed(inst, name) {
				return nil, i
			}
			words = append(words, name+"-")
			continue
		case strings.HasSuffix(name, "-"), !x.Has(name), versioned && len(x.Lookup(name, ver, arch)) == 0:
			// a trailing - would read as a removal to apt
			return nil, i
		}
		words = append(words, p)
	}
	return words, -1
}

// installed reports whether the base has package name installed, of any architecture.
func installed(inst map[string]string, name string) bool {
	for k := range inst {
		if n, _, _ := strings.Cut(k, ":"); n == name {
			return true
		}
	}
	return false
}

// Unsigned is the signed kernel images a closure needs added (§3.1 signed kernels): linux-image-K for each Inst of
// linux-image-unsigned-K whose signed build the index lists. shim refuses an unsigned kernel under Secure Boot, and the
// two packages conflict, so asking for the signed one takes the unsigned one out of the closure.
func Unsigned(acts []gens.Action, x *Index) []string {
	var add []string
	for _, a := range acts {
		if k, ok := strings.CutPrefix(a.Package, "linux-image-unsigned-"); ok && a.Op == "Inst" && x.Has("linux-image-"+k) {
			add = append(add, "linux-image-"+k)
		}
	}
	slices.Sort(add)
	return slices.Compact(add)
}

// UpdateWords are apt's words for an os.update (§3.3 Updates, #744): acts, what apt upgrades, and the removal of each of
// olds, the base's old kernels. A closure has a limit, so they are in the order in which they matter: what
// resolute-security gives, then the protected packages, then by name. What comes from Tailscale's repository is left out:
// the floor lets no OS change have it without a delta rule, and no rule takes that repository, so one new version of it
// would hold every other update back.
func UpdateWords(acts []gens.Action, olds []string, x *Index) []string {
	type word struct {
		s    string
		rank int
	}
	rank := func(name, suite string) int {
		switch {
		case suite == ops.Origins[0].Suite:
			return 0
		case ops.Listed(ops.ProtectedPackages, name):
			return 1
		}
		return 2
	}
	var ws []word
	for _, n := range olds {
		ws = append(ws, word{n + "-", rank(n, "")})
	}
	for _, a := range acts {
		switch {
		case slices.Contains(olds, a.Package):
		case a.Op == "Remv":
			ws = append(ws, word{a.Package + "-", rank(a.Package, "")})
		default:
			suite, key := "", ""
			if vs := x.Lookup(a.Package, a.Version, a.Arch); len(vs) > 0 { // Closure refuses one that no origin lists
				suite, key = x.Origins[vs[0].Origin].Suite, x.Origins[vs[0].Origin].Key
			}
			if key != ops.TailscaleKey {
				ws = append(ws, word{a.Package + "=" + a.Version, rank(a.Package, suite)})
			}
		}
	}
	slices.SortFunc(ws, func(a, b word) int { return cmp.Or(a.rank-b.rank, strings.Compare(a.s, b.s)) })
	words := make([]string, len(ws))
	for i, w := range ws {
		words[i] = w.s
	}
	return words
}

// DebsWords are the words a debs unit downloads closure es with: each Inst at its version and each removal, so apt
// resolves the plan's own transaction, with the signed images Unsigned added.
func DebsWords(es []Entry) []string {
	words := make([]string, 0, len(es))
	for _, e := range es {
		if e.Op == "Remv" {
			words = append(words, e.Package+"-")
		} else {
			words = append(words, e.Package+"="+e.Version)
		}
	}
	return words
}

// Closure turns apt-get -s's actions and --print-uris' files into entries and .debs from the index (§3.3, #739). Each
// Inst takes its origin from the first origin that lists its package, version and architecture, and its .deb's SHA-512,
// else SHA-256, and size from that stanza; a stanza with only MD5sum or SHA1 fails, as does a version no origin lists.
// Each Remv takes its architecture from the base. apt's files must be exactly the Insts' .debs, each at the stanza's
// size and, where apt printed one, its hash.
func Closure(acts []gens.Action, uris []gens.URI, x *Index, inst map[string]string) ([]Entry, []Deb, error) {
	var es []Entry
	var debs []Deb
	byFile := map[string]gens.URI{}
	for _, u := range uris {
		if _, dup := byFile[u.File]; dup {
			return nil, nil, fmt.Errorf("apt would download %s twice", u.File)
		}
		byFile[u.File] = u
	}
	for _, a := range acts {
		name, qual, _ := strings.Cut(a.Package, ":")
		switch a.Op {
		case "Inst":
			if qual != "" && qual != a.Arch || !reArch.MatchString(a.Arch) {
				return nil, nil, fmt.Errorf("apt-get -s: Inst %s [%s]", a.Package, a.Arch)
			}
			vs := x.Lookup(name, a.Version, a.Arch)
			if len(vs) == 0 {
				return nil, nil, fmt.Errorf("apt chose %s %s %s, which no origin of the snapshot lists", name, a.Version, a.Arch)
			}
			st, err := x.Stanza(vs[0])
			if err != nil {
				return nil, nil, err
			}
			d := Deb{File: gens.DebFile(gens.Action{Package: name, Version: a.Version, Arch: a.Arch}), Size: st.Size, Algo: "sha512", Hash: st.SHA512}
			switch {
			case len(st.SHA512) == 128 && isHex(st.SHA512):
			case len(st.SHA256) == 64 && isHex(st.SHA256):
				d.Algo, d.Hash = "sha256", st.SHA256
			default:
				return nil, nil, fmt.Errorf("%s %s: the index has no SHA-512 or SHA-256 of its .deb", name, a.Version)
			}
			if st.Size < 1 || !reFilename.MatchString(st.Filename) {
				return nil, nil, fmt.Errorf("%s %s: the index's file %q of %d bytes", name, a.Version, st.Filename, st.Size)
			}
			u, ok := byFile[d.File]
			if !ok {
				return nil, nil, fmt.Errorf("apt would install %s with no %s to download", a.Package, d.File)
			}
			delete(byFile, d.File)
			if u.Size != st.Size || (u.HashType == "SHA512" && u.Hash != st.SHA512) || (u.HashType == "SHA256" && u.Hash != st.SHA256) {
				return nil, nil, fmt.Errorf("apt's %s (%d bytes, %s) is not the index's (%d bytes)", d.File, u.Size, u.HashType, st.Size)
			}
			o := x.Origins[vs[0].Origin]
			es = append(es, Entry{Op: "Inst", Package: name, Arch: a.Arch, Old: a.Old, Version: a.Version, Suite: o.Suite, Key: o.Key})
			debs = append(debs, d)
		case "Remv":
			var archs []string
			for k := range inst {
				if n, ar, _ := strings.Cut(k, ":"); n == name && (qual == "" || ar == qual) {
					archs = append(archs, ar)
				}
			}
			if len(archs) != 1 {
				return nil, nil, fmt.Errorf("remove %s: %d installed instances", a.Package, len(archs))
			}
			old := inst[name+":"+archs[0]]
			if a.Old != "" && a.Old != old {
				return nil, nil, fmt.Errorf("remove %s: apt removes %s, the base has %s", a.Package, a.Old, old)
			}
			es = append(es, Entry{Op: "Remv", Package: name, Arch: archs[0], Old: old})
		default:
			return nil, nil, fmt.Errorf("apt-get -s: %s %s", a.Op, a.Package)
		}
	}
	if len(byFile) > 0 {
		return nil, nil, fmt.Errorf("apt would download %s, which no Inst installs", strings.Join(slices.Sorted(maps.Keys(byFile)), ", "))
	}
	slices.SortFunc(debs, func(a, b Deb) int { return strings.Compare(a.File, b.File) })
	return es, debs, nil
}

func isHex(s string) bool { return strings.Trim(s, "0123456789abcdef") == "" }

// Bytes is what the closure's .debs hold: what admission charges (Ticket.Add).
func (p *Plan) Bytes() int64 {
	var n int64
	for _, d := range p.Debs {
		n += d.Size
	}
	return n
}

// digest is the hex SHA-256 of v's JCS.
func digest(v any) (string, error) {
	b, err := json.Marshal(v)
	if err == nil {
		b, err = jcs.Canonical(b)
	}
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

// ClosureHash is the SHA-256 of the entries' JCS: what a human types the first 8 hex digits of (#737), and what the
// build hashes the entries it installs to (#29).
func (p *Plan) ClosureHash() (string, error) { return digest(p.Entries) }

// Bound is the closure's bound inputs, exactly the keys of the closure template (ops' closure): the closure hash, the
// entries, the .debs, the base, the end state's digest (the SHA-256 of its JCS), the lists and the snapshot, as the
// plain values P holds. A workbench's are the closure hash, the entries, the .debs, the base image and the snapshot: its
// image fixes the end state, and the release pins the lists of the snapshot's time.
func (p *Plan) Bound() (map[string]any, error) {
	ch, err := p.ClosureHash()
	if err != nil {
		return nil, err
	}
	es, err := digest(p.EndState)
	if err != nil {
		return nil, err
	}
	entries, debs, lists := []any{}, []any{}, map[string]any{} // a removal downloads nothing; P holds no null
	for _, e := range p.Entries {
		entries = append(entries, map[string]any{"op": e.Op, "package": e.Package, "arch": e.Arch, "old": e.Old, "version": e.Version,
			"suite": e.Suite, "key": e.Key})
	}
	for _, d := range p.Debs {
		debs = append(debs, map[string]any{"file": d.File, "size": d.Size, "algo": d.Algo, "hash": d.Hash})
	}
	if p.Kind == KindWorkbench {
		return map[string]any{"closureHash": ch, "entries": entries, "debs": debs, "baseImage": p.BaseImage, "snapshot": p.Snapshot}, nil
	}
	for k, v := range p.Lists {
		lists[k] = v
	}
	return map[string]any{"closureHash": ch, "entries": entries, "debs": debs, "baseGen": p.BaseGen, "baseDpkg": p.BaseDpkg,
		"endStateDigest": es, "lists": lists, "snapshot": p.Snapshot}, nil
}
