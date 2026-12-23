package osplan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"agentbox/internal/rootd/gens"
)

// MaxOut bounds what rootd and the root CLI read of a plan unit's sim.txt and uris.txt: a 1024-entry closure is about
// 200 KB of each.
const MaxOut = 8 << 20

// RootPlan is agentbox os plan's planner (§3.3 step 1, #739). It runs the lists, plan and debs units in a new dir
// under os/plans/, checks what they wrote against its own verified index, and moves the dir to its plan's hash: the
// plan, its .debs, the lists and the apt config it was planned with, out of CAS, where gens.Build reads them.
type RootPlan struct {
	AptDir string // the release's apt/
	Exe    string // the agentbox binary the units run
	Arch   string
	Tests  []TestOrigin
	Prev   map[string]time.Time // each suite's newest InRelease Date the box has seen: rootd's snapshot's
	Run    func(Unit) error     // nil: RunUnit
	Logf   func(format string, a ...any)
}

// Make plans req (apt's words: name, name=version, name-) on the running generation and returns the plan and its hash.
// reinstall re-installs named packages already at their version.
func (r RootPlan) Make(req []string, reinstall bool) (*gens.Plan, string, error) {
	run := r.Run
	if run == nil {
		run = RunUnit
	}
	gen, _, err := gens.Booted()
	if err != nil {
		return nil, "", err
	}
	status, err := os.ReadFile("/var/lib/dpkg/status")
	if err != nil {
		return nil, "", err
	}
	inst, err := gens.Installed(status)
	if err != nil {
		return nil, "", err
	}
	if err := os.MkdirAll(gens.PlansDir, 0o755); err != nil {
		return nil, "", err
	}
	w, err := os.MkdirTemp(gens.PlansDir, ".plan-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(w)                      // renamed away on success
	if err := os.Chmod(w, 0o755); err != nil { // the build reads etc/, debs/ and lists/ as an unprivileged container root
		return nil, "", err
	}
	etc := filepath.Join(w, "etc")
	if err := Etc(r.AptDir, etc, r.Tests); err != nil {
		return nil, "", err
	}
	// the units' one writable dir: the apt config, and the lists once checked, lie outside it, so root in a unit can't
	// change what a later unit, this plan or the build reads
	uw := filepath.Join(w, "unit")
	if err := Mkdirs(uw, "state/lists"); err != nil {
		return nil, "", err
	}
	if err := writeFile(filepath.Join(uw, "state", "status"), status); err != nil {
		return nil, "", err
	}
	if b, err := os.ReadFile("/var/lib/apt/extended_states"); err == nil {
		if err := os.WriteFile(filepath.Join(uw, "state", "extended_states"), b, 0o644); err != nil {
			return nil, "", err
		}
	}
	id := "root-" + strings.TrimPrefix(filepath.Base(w), ".plan-")
	unit := Unit{ID: id, Work: uw, Etc: etc, Exe: r.Exe, Arch: r.Arch}
	r.Logf("plan: lists (osbuild-fetch@%s)", id)
	u := unit
	u.Mode = ModeLists
	if err := run(u); err != nil {
		return nil, "", err
	}
	srcs, err := Sources(etc, r.Arch, r.Tests)
	if err != nil {
		return nil, "", err
	}
	if err := Dirs(uw, "state/lists"); err != nil {
		return nil, "", err
	}
	got := filepath.Join(uw, "state", "lists")
	snap, err := Verify(got, srcs, r.Arch, r.Prev)
	if err != nil {
		return nil, "", err
	}
	if err := Keep(got, snap); err != nil {
		return nil, "", err
	}
	// the checked lists leave the work dir, which keeps an empty state/lists for the plan and debs units' read-only bind
	lists := filepath.Join(w, "state", "lists")
	for _, step := range []func() error{
		func() error { return Mkdirs(w, "state") },
		func() error { return os.Rename(got, lists) },
		func() error { return Mkdirs(uw, "state/lists") },
	} {
		if err := step(); err != nil {
			return nil, "", err
		}
	}
	unit.Lists = lists
	x, err := LoadIndex(lists, snap, srcs, r.Arch)
	if err != nil {
		return nil, "", err
	}
	r.Logf("plan: snapshot %s, %d origins verified", snap.ID, len(snap.Origins))
	words, err := rootWords(req, x, inst, r.Arch)
	if err != nil {
		return nil, "", err
	}
	u = unit
	u.Mode, u.Reinstall = ModePlan, reinstall
	acts, uris, err := PlanUnit(run, u, words, x)
	if err != nil {
		return nil, "", err
	}
	if len(acts) == 0 {
		return nil, "", errors.New("plan: nothing to install or remove")
	}
	es, debs, err := Closure(acts, uris, x, inst)
	if err != nil {
		return nil, "", err
	}
	r.Logf("plan: download %d .debs (osbuild-fetch@%s)", len(debs), id)
	u.Mode, u.Words = ModeDebs, DebsWords(es) // the closure's own words: the request's would miss a signed image Unsigned added
	if len(debs) > 0 {
		if err := run(u); err != nil {
			return nil, "", err
		}
	}
	sums, err := CheckDebs(filepath.Join(uw, "debs"), debs)
	if err == nil {
		err = os.Rename(filepath.Join(uw, "debs"), filepath.Join(w, "debs"))
	}
	if err == nil {
		err = os.RemoveAll(uw) // what else the units wrote: no plan or build reads it
	}
	if err != nil {
		return nil, "", err
	}
	end, err := gens.EndState(inst, acts, r.Arch)
	if err != nil {
		return nil, "", err
	}
	for i := range acts {
		for _, e := range es {
			if e.Op == "Inst" && acts[i].Op == "Inst" && strings.Split(acts[i].Package, ":")[0] == e.Package && acts[i].Version == e.Version {
				acts[i].Origin = e.Suite + " " + e.Key // the origin rootd's index found, never apt's label
			}
		}
	}
	reqd := words
	if reinstall {
		reqd = append([]string{"--reinstall"}, words...)
	}
	p := &gens.Plan{BaseGen: gen, BaseDpkg: gens.Hash(status), Request: reqd, Actions: acts, Debs: sums, EndState: end}
	b := p.Marshal()
	h := gens.Hash(b)
	if err := os.WriteFile(filepath.Join(w, "plan.json"), b, 0o644); err != nil {
		return nil, "", err
	}
	return p, h, gens.Publish(w, filepath.Join(gens.PlansDir, h), b)
}

// rootWords checks the root CLI's words as Words checks an agent's: name and name=version install, name- removes.
func rootWords(req []string, x *Index, inst map[string]string, arch string) ([]string, error) {
	var words []string
	for _, r := range req {
		name, rm := r, false
		if !strings.Contains(r, "=") { // name=version- is no removal: its - is part of a version no list holds
			name, rm = strings.CutSuffix(r, "-")
		}
		w, bad := Words(rm, []string{name}, x, inst, arch)
		switch {
		case bad >= 0 && rm:
			return nil, fmt.Errorf("plan: %s is not installed", name)
		case bad >= 0:
			return nil, fmt.Errorf("plan: %q is not a package or version the signed lists hold", r)
		}
		words = append(words, w...)
	}
	return words, nil
}

// PlanUnit runs plan unit u for words and parses what it wrote, again once with the signed images Unsigned adds.
func PlanUnit(run func(Unit) error, u Unit, words []string, x *Index) ([]gens.Action, []gens.URI, error) {
	for try := 0; ; try++ {
		u.Words = words
		for _, f := range []string{SimFile, URIsFile} {
			if err := os.Remove(filepath.Join(u.Work, f)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				return nil, nil, err
			}
		}
		if err := run(u); err != nil {
			return nil, nil, err
		}
		sim, err := ReadOut(u.Work, SimFile, MaxOut)
		if err != nil {
			return nil, nil, err
		}
		acts, err := gens.ParseSim(sim)
		if err != nil {
			return nil, nil, err
		}
		add := Unsigned(acts, x)
		if len(add) > 0 && try == 0 {
			words = append(slices.Clone(words), add...)
			continue
		}
		out, err := ReadOut(u.Work, URIsFile, MaxOut)
		if err != nil {
			return nil, nil, err
		}
		uris, err := gens.ParseURIs(out)
		return acts, uris, err
	}
}

// aptHash is apt's name for each of a Deb's algorithms.
var aptHash = map[string]string{"sha512": "SHA512", "sha256": "SHA256"}

// CheckDebs checks the .debs a debs unit downloaded into dir against the closure: each at its size and its SHA-512 or
// SHA-256, and nothing else there but apt's lock, which goes, and its partial dir, which must be empty. An empty partial
// dir stays: the build's apt installs from the dir read-only, and its Acquire wants that dir there. It returns each
// file's SHA-256, as gens.Plan records it.
func CheckDebs(dir string, debs []Deb) ([]gens.Deb, error) {
	if fi, err := os.Lstat(dir); err == nil && !fi.IsDir() { // a symlink root in the unit made would point anywhere
		return nil, fmt.Errorf("debs: %s is not a dir", dir)
	}
	for _, n := range []string{"lock", "partial"} { // a partial dir that is not empty fails its Remove
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return nil, err
		}
	}
	es, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	want := map[string]Deb{}
	for _, d := range debs {
		want[d.File] = d
	}
	for _, e := range es {
		if _, ok := want[e.Name()]; !ok || !e.Type().IsRegular() {
			return nil, fmt.Errorf("debs: %q is not a .deb of the closure", e.Name())
		}
	}
	var out []gens.Deb
	for _, d := range debs {
		p := filepath.Join(dir, d.File)
		s256, sAlg, n, err := gens.HashFile(p, aptHash[d.Algo])
		if err != nil {
			return nil, err
		}
		if n != d.Size || sAlg != d.Hash {
			return nil, fmt.Errorf("debs: %s does not match the signed index (%d bytes, want %d)", d.File, n, d.Size)
		}
		out = append(out, gens.Deb{File: d.File, Size: n, SHA256: s256})
	}
	return out, Mkdirs(dir, "partial")
}

// Etc makes dir the apt config dir a plan reads as /etc/apt, and its build after it: a copy of the release's apt/ and,
// for test origins, a sources.list.d entry, an apt pin that takes only their packages from them, and their keyrings in
// trusted.gpg.d, each source signed-by its key's fingerprint.
func Etc(aptDir, dir string, tests []TestOrigin) error {
	err := filepath.WalkDir(aptDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(aptDir, p)
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, rel)
		switch {
		case d.IsDir():
			return Mkdirs(dir, rel)
		case !d.Type().IsRegular():
			return fmt.Errorf("%s: not a regular file", p)
		}
		b, err := os.ReadFile(p)
		if err == nil {
			err = writeFile(dst, b)
		}
		return err
	})
	if err == nil {
		err = Mkdirs(dir, "preferences.d", "sources.list.d") // apt warns of each it doesn't find
	}
	if err != nil || len(tests) == 0 {
		return err
	}
	var list, pin strings.Builder
	for i, t := range tests {
		b, err := os.ReadFile(t.KeyFile)
		if err != nil {
			return err
		}
		fp, err := Fingerprints(b)
		if err != nil || len(fp) != 1 {
			return fmt.Errorf("test origin %s: %s must hold one primary key", t.Suite, t.KeyFile)
		}
		if err := writeFile(filepath.Join(dir, "trusted.gpg.d", fmt.Sprintf("test-%d.gpg", i)), b); err != nil {
			return err
		}
		fmt.Fprintf(&list, "deb [signed-by=%s] %s %s main\n", fp[0], t.URI, t.Suite)
		fmt.Fprintf(&pin, "Package: *\nPin: release a=%s\nPin-Priority: -1\n\nPackage: %s\nPin: release a=%s\nPin-Priority: 500\n\n",
			t.Suite, strings.Join(t.Packages, " "), t.Suite)
	}
	for d, f := range map[string]string{"sources.list.d/agentbox-test.list": list.String(), "preferences.d/agentbox-test": pin.String()} {
		if err := Mkdirs(dir, filepath.Dir(d)); err != nil {
			return err
		}
		if err := writeFile(filepath.Join(dir, d), []byte(f)); err != nil {
			return err
		}
	}
	return nil
}

// Mkdirs makes root, each dir rel under it and the dirs between, 0755 whatever the umask: rootd's is 0077, and _apt must
// pass them to its partial dirs and read the keyrings.
func Mkdirs(root string, rels ...string) error {
	mk := func(p string) error {
		if err := os.Mkdir(p, 0o755); err != nil && !errors.Is(err, fs.ErrExist) {
			return err
		}
		return os.Chmod(p, 0o755)
	}
	if err := mk(root); err != nil {
		return err
	}
	for _, rel := range rels {
		p := root
		for _, c := range strings.Split(filepath.ToSlash(filepath.Clean(rel)), "/") {
			if c == "." {
				continue
			}
			if p = filepath.Join(p, c); !strings.HasPrefix(p, root+string(filepath.Separator)) {
				return fmt.Errorf("%s is not under %s", rel, root)
			}
			if err := mk(p); err != nil {
				return err
			}
		}
	}
	return nil
}

// writeFile writes b at p, 0644 whatever the umask (Mkdirs).
func writeFile(p string, b []byte) error {
	if err := os.WriteFile(p, b, 0o644); err != nil {
		return err
	}
	return os.Chmod(p, 0o644)
}

// Dirs checks that rel under a unit's work dir w is a dir all the way down, with no symlink: once the unit ends, rootd
// or the root CLI acts on it as root, and root in the unit could have made a symlink to any host path.
func Dirs(w, rel string) error {
	p := w
	for _, c := range strings.Split(rel, "/") {
		p = filepath.Join(p, c)
		if fi, err := os.Lstat(p); err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a dir (%v)", p, err)
		}
	}
	return nil
}

// Keep removes every file of lists dir that snapshot s doesn't hold, and apt's lock and partial dir, so whatever reads
// the dir after (a plan unit, the build's nspawn) reads only what Verify checked. It leaves an empty partial dir: the
// apt package has that dir, and dpkg can't make it on the build's read-only bind when apt itself is upgraded (#126).
func Keep(dir string, s *Snapshot) error {
	keep := map[string]bool{}
	for _, o := range s.Origins {
		for f := range o.Files {
			keep[f] = true
		}
	}
	es, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		if !keep[e.Name()] {
			if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return Mkdirs(dir, "partial")
}

// ReadPrev reads each suite's InRelease Date from the snapshot record rootd keeps (Current), or none.
func ReadPrev(path string) map[string]time.Time {
	var c struct {
		Dates map[string]time.Time `json:"dates"`
	}
	if b, err := os.ReadFile(path); err == nil && json.Unmarshal(b, &c) == nil {
		return c.Dates
	}
	return nil
}
