package osplan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"agentbox/internal/rootd/gens"
	"agentbox/internal/rootd/rmtree"
)

// MaxOut bounds what rootd reads of an offline unit's sim.txt and uris.txt: a 1024-entry closure is about 200 KB of each.
const MaxOut = 8 << 20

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

// Upgrades runs unit u, in ModeUpgrade or ModeFull, and parses what apt would change (#744).
func Upgrades(run func(Unit) error, u Unit) ([]gens.Action, error) {
	if err := run(u); err != nil {
		return nil, err
	}
	sim, err := ReadOut(u.Work, SimFile, MaxOut)
	if err != nil {
		return nil, err
	}
	return gens.ParseSim(sim)
}

// aptHash is apt's name for each of a Deb's algorithms.
var aptHash = map[string]string{"sha512": "SHA512", "sha256": "SHA256"}

// CheckDebs checks the .debs a debs unit downloaded into dir against the closure: each at its size and its SHA-512 or
// SHA-256, and nothing else there but apt's lock, which goes, and its partial dir, which must be empty. An empty partial
// dir stays: the build's apt installs from the dir read-only, and its Acquire wants that dir there.
func CheckDebs(dir string, debs []Deb) error {
	if fi, err := os.Lstat(dir); err == nil && !fi.IsDir() { // a symlink root in the unit made would point anywhere
		return fmt.Errorf("debs: %s is not a dir", dir)
	}
	for _, n := range []string{"lock", "partial"} { // a partial dir that is not empty fails its Remove
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	es, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	want := map[string]Deb{}
	for _, d := range debs {
		want[d.File] = d
	}
	for _, e := range es {
		if _, ok := want[e.Name()]; !ok || !e.Type().IsRegular() {
			return fmt.Errorf("debs: %q is not a .deb of the closure", e.Name())
		}
	}
	for _, d := range debs {
		if err := d.Check(dir); err != nil {
			return err
		}
	}
	return Mkdirs(dir, "partial")
}

// Check checks d's file in dir against the signed index: its size, and its SHA-512 or SHA-256.
func (d Deb) Check(dir string) error {
	_, sum, n, err := gens.HashFile(filepath.Join(dir, d.File), aptHash[d.Algo])
	if err == nil && (n != d.Size || sum != d.Hash) {
		err = fmt.Errorf("debs: %s does not match the signed index (%d bytes, want %d)", d.File, n, d.Size)
	}
	return err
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
// acts on it as root, and root in the unit could have made a symlink to any host path.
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
	if err := rmtree.Empty(dir, keepWait, keep); err != nil {
		return err
	}
	return Mkdirs(dir, "partial")
}

// keepWait bounds what Keep takes to delete what a unit left: past it, the refresh or the build fails.
const keepWait = 30 * time.Second
