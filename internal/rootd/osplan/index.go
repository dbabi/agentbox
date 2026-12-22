package osplan

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// Index is a snapshot's packages for this box's architecture (#739): each version its Packages files list, with the
// origin that gives it. A version's stanza is read again from the lists dir when a closure needs its file, hashes,
// Depends or Installed-Size ({{os-floor}} #126, #116), so the index itself holds only names and places.
type Index struct {
	Dir     string
	Origins []SnapOrigin // in source order, the order a version two of them list takes its origin from
	files   []string
	vers    []Ver
	byName  map[string][]int32
	skipped int
}

// Ver is one version a snapshot lists: its package, version and architecture, the origin that lists it, and where.
type Ver struct {
	Name, Version, Arch string
	Origin              int // into Index.Origins
	file                int32
	off                 int64
	n                   int32
}

// maxStanza bounds one Packages stanza: Ubuntu's longest are a few KiB.
const maxStanza = 1 << 20

// LoadIndex reads snapshot s, which Verify made of dir for srcs, into an index for arch. Each file must still hash to
// its snapshot sum, the InRelease files too, as each unit's apt reads them. A stanza whose package, version or
// architecture is outside the grammar of a closure entry (ops.KindEntries), of another architecture, or of a package
// its origin may not give is left out: apt can't install it through agentbox.
func LoadIndex(dir string, s *Snapshot, srcs []Source, arch string) (*Index, error) {
	if len(s.Origins) != len(srcs) {
		return nil, fmt.Errorf("snapshot %s has %d origins, the box %d", s.ID, len(s.Origins), len(srcs))
	}
	x := &Index{Dir: dir, Origins: s.Origins, byName: map[string][]int32{}}
	for i, o := range s.Origins {
		if o.Suite != srcs[i].Suite || o.Key != srcs[i].Key {
			return nil, fmt.Errorf("snapshot %s: origin %d is %s, the box's %s", s.ID, i, o.Suite, srcs[i].Suite)
		}
		for ln, want := range o.Files {
			if slices.Contains(o.Packages, ln) {
				continue // read hashes it as it goes
			}
			if got, n, err := fileSum(filepath.Join(dir, ln)); err != nil || got != want.SHA256 || n != want.Size {
				return nil, fmt.Errorf("%s: %s changed since its snapshot (%v)", o.Suite, ln, err)
			}
		}
		for _, ln := range o.Packages {
			if err := x.read(i, ln, o.Files[ln], srcs[i], arch); err != nil {
				return nil, fmt.Errorf("%s: %v", o.Suite, err)
			}
		}
	}
	return x, nil
}

func (x *Index) read(origin int, name string, want FileSum, src Source, arch string) error {
	f, err := os.Open(filepath.Join(x.Dir, name))
	if err != nil {
		return err
	}
	defer f.Close()
	fi := int32(len(x.files))
	x.files = append(x.files, name)
	h := sha256.New()
	sc := bufio.NewScanner(io.TeeReader(f, h))
	sc.Buffer(make([]byte, 0, 64<<10), maxStanza)
	var pos, start int64
	var pkg, ver, a string
	end := func() {
		if n := pos - start; pkg != "" && n <= maxStanza {
			switch {
			case !rePackage.MatchString(pkg) || !reVersion.MatchString(ver) || a != arch && a != "all" || !src.allows(pkg):
				if a == arch || a == "all" {
					x.skipped++
				}
			default:
				x.byName[pkg] = append(x.byName[pkg], int32(len(x.vers)))
				x.vers = append(x.vers, Ver{Name: pkg, Version: ver, Arch: a, Origin: origin, file: fi, off: start, n: int32(n)})
			}
		}
		pkg, ver, a = "", "", ""
	}
	for sc.Scan() {
		l := sc.Text()
		if l == "" {
			end()
			pos++
			start = pos
			continue
		}
		if v, ok := strings.CutPrefix(l, "Package: "); ok {
			pkg = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(l, "Version: "); ok {
			ver = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(l, "Architecture: "); ok {
			a = strings.TrimSpace(v)
		}
		pos += int64(len(l)) + 1
	}
	if err := sc.Err(); err != nil {
		return err
	}
	end()
	if got := hex.EncodeToString(h.Sum(nil)); got != want.SHA256 {
		return fmt.Errorf("%s changed since its snapshot: sha256 %s, not %s", name, got, want.SHA256)
	}
	return nil
}

// Has reports whether the index lists package name at any version.
func (x *Index) Has(name string) bool { return len(x.byName[name]) > 0 }

// Lookup is every version of package name at version for arch (or all), in the index's origin order.
func (x *Index) Lookup(name, version, arch string) []Ver {
	var vs []Ver
	for _, i := range x.byName[name] {
		if v := x.vers[i]; v.Version == version && (v.Arch == arch || v.Arch == "all") {
			vs = append(vs, v)
		}
	}
	slices.SortStableFunc(vs, func(a, b Ver) int { return a.Origin - b.Origin })
	return vs
}

// Skipped is how many stanzas of this box's architecture the index left out.
func (x *Index) Skipped() int { return x.skipped }

// Stanza is the fields of one Packages stanza a closure reads.
type Stanza struct {
	Package, Version, Architecture, Filename, SHA256, SHA512, Depends, PreDepends, Source string
	Size, InstalledSize                                                                   int64
	Weak                                                                                  bool // MD5sum or SHA1 only
}

// Stanza reads v's stanza again from the lists dir.
func (x *Index) Stanza(v Ver) (Stanza, error) {
	f, err := os.Open(filepath.Join(x.Dir, x.files[v.file]))
	if err != nil {
		return Stanza{}, err
	}
	defer f.Close()
	b := make([]byte, v.n)
	if _, err := f.ReadAt(b, v.off); err != nil {
		return Stanza{}, err
	}
	st, err := ParseStanza(string(b))
	if err == nil && (st.Package != v.Name || st.Version != v.Version || st.Architecture != v.Arch) {
		err = fmt.Errorf("the stanza of %s %s %s moved", v.Name, v.Version, v.Arch)
	}
	return st, err
}

// ParseStanza reads one Packages stanza's fields; a continuation line extends the field before it.
func ParseStanza(s string) (Stanza, error) {
	f := map[string]string{}
	cur := ""
	for _, l := range strings.Split(strings.TrimRight(s, "\n"), "\n") {
		if strings.HasPrefix(l, " ") || strings.HasPrefix(l, "\t") {
			if cur == "" {
				return Stanza{}, fmt.Errorf("a continuation line with no field: %q", l)
			}
			f[cur] += "\n" + l
			continue
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok || k == "" {
			return Stanza{}, fmt.Errorf("a line with no field: %q", l)
		}
		if _, dup := f[k]; dup {
			return Stanza{}, fmt.Errorf("field %s twice", k)
		}
		cur, f[k] = k, strings.TrimSpace(v)
	}
	st := Stanza{Package: f["Package"], Version: f["Version"], Architecture: f["Architecture"], Filename: f["Filename"],
		SHA256: f["SHA256"], SHA512: f["SHA512"], Depends: f["Depends"], PreDepends: f["Pre-Depends"], Source: f["Source"],
		Weak: f["SHA256"] == "" && f["SHA512"] == "" && (f["MD5sum"] != "" || f["SHA1"] != "")}
	var err error
	if st.Size, err = strconv.ParseInt(f["Size"], 10, 64); err != nil || st.Size < 0 {
		return st, fmt.Errorf("%s %s: Size %q", st.Package, st.Version, f["Size"])
	}
	if v := f["Installed-Size"]; v != "" {
		if st.InstalledSize, err = strconv.ParseInt(v, 10, 64); err != nil || st.InstalledSize < 0 {
			return st, fmt.Errorf("%s %s: Installed-Size %q", st.Package, st.Version, v)
		}
	}
	return st, nil
}

// Row is one pkg.search row (§5.3): a package, its newest version for this box, its architecture and the origin it
// comes from.
type Row struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Arch    string `json:"arch"`
	Suite   string `json:"suite"`
}

// Search is pkg.search's rows for query q (ops.KindQuery's grammar): the packages whose name holds q, the name itself
// first, then those it starts, then the rest, each in name order, at most n. Each row is the package's newest version
// (CompareVersions), from the first origin that lists it.
func (x *Index) Search(q string, n int) []Row {
	var names []string
	for name := range x.byName {
		if strings.Contains(name, q) {
			names = append(names, name)
		}
	}
	rank := func(s string) int {
		switch {
		case s == q:
			return 0
		case strings.HasPrefix(s, q):
			return 1
		}
		return 2
	}
	slices.SortFunc(names, func(a, b string) int {
		if d := rank(a) - rank(b); d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	var rows []Row
	for _, name := range names {
		if len(rows) == n {
			break
		}
		var best *Ver
		for _, i := range x.byName[name] {
			v := &x.vers[i]
			if best == nil || CompareVersions(v.Version, best.Version) > 0 || v.Version == best.Version && v.Origin < best.Origin {
				best = v
			}
		}
		rows = append(rows, Row{Name: best.Name, Version: best.Version, Arch: best.Arch, Suite: x.Origins[best.Origin].Suite})
	}
	return rows
}

// CompareVersions orders Debian versions as dpkg does (deb-version(7)): by epoch, then upstream version, then
// revision, each part by dpkg's verrevcmp, where ~ sorts before anything, even the end.
func CompareVersions(a, b string) int {
	split := func(v string) (int, string, string) {
		e := 0
		if ep, rest, ok := strings.Cut(v, ":"); ok {
			e, _ = strconv.Atoi(ep)
			v = rest
		}
		up, rev := v, ""
		if i := strings.LastIndexByte(v, '-'); i >= 0 {
			up, rev = v[:i], v[i+1:]
		}
		return e, up, rev
	}
	ae, au, ar := split(a)
	be, bu, br := split(b)
	if ae != be {
		return ae - be
	}
	if c := verrevcmp(au, bu); c != 0 {
		return c
	}
	return verrevcmp(ar, br)
}

func verrevcmp(a, b string) int {
	order := func(s string, i int) int {
		if i >= len(s) {
			return 0
		}
		switch c := s[i]; {
		case c >= '0' && c <= '9':
			return 0
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
			return int(c)
		case c == '~':
			return -1
		default:
			return int(c) + 256
		}
	}
	digit := func(s string, i int) bool { return i < len(s) && s[i] >= '0' && s[i] <= '9' }
	i, j := 0, 0
	for i < len(a) || j < len(b) {
		for i < len(a) && !digit(a, i) || j < len(b) && !digit(b, j) {
			if ac, bc := order(a, i), order(b, j); ac != bc {
				return ac - bc
			}
			i, j = i+1, j+1
		}
		for i < len(a) && a[i] == '0' {
			i++
		}
		for j < len(b) && b[j] == '0' {
			j++
		}
		first := 0
		for digit(a, i) && digit(b, j) {
			if first == 0 {
				first = int(a[i]) - int(b[j])
			}
			i, j = i+1, j+1
		}
		switch {
		case digit(a, i):
			return 1
		case digit(b, j):
			return -1
		case first != 0:
			return first
		}
	}
	return 0
}
