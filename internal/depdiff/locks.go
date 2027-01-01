package depdiff

import (
	"bytes"
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"

	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/wsfs"
)

// Cargo.lock, uv.lock and the requirements files (#969). npm's and go's lockfiles are compared package by package (pinsAlone). These are
// compared file by file, because no package in the workspace goes with most of their pins: a task has no Rust, and a requirements file can
// be for another environment. Only the packages of a venv look for their pins here (pyLocks), and those of yarn, pnpm and bun (js.go).

// pip is whether the file at rel is a requirements file in one of the trees.
func (d *diff) pip(rel string) bool {
	for t := range 2 {
		if f := d.files[t][rel]; f != nil && f.pip {
			return true
		}
	}
	return false
}

// follow reads the files that the requirements files of each tree include with -r and -c, and those that these include. They can have any
// name. Such a file counts only in the tree that includes it, so its pins are new when S is the first to do so. Its pins count for the
// directory of the requirements file that leads to it, and if there are several, for that of the one nearest the root.
func (d *diff) follow() error {
	named := map[string]bool{}
	for t := range 2 {
		d.dirs[t] = map[string]string{}
		for p, f := range d.files[t] {
			if f.pip {
				named[p] = true
			}
		}
	}
	for _, first := range slices.SortedFunc(maps.Keys(named), fromRoot) {
		for next := [2][]string{{first}, {first}}; len(next[0])+len(next[1]) > 0; {
			var more [2][]string
			paths := map[string]bool{}
			for t, files := range next {
				for _, p := range files {
					f := d.files[t][p]
					if f == nil || !f.pip || d.dirs[t][p] != "" {
						continue // it isn't there, it has another reader, or an earlier one leads to it
					}
					d.dirs[t][p] = path.Dir(first)
					for _, l := range f.pins {
						at, ok := depcheck.Include(p, l)
						if !ok {
							continue
						}
						if d.files[t][at] == nil && len(paths) < d.rooms[lockfile].files {
							f, err := d.included(t, at)
							if err != nil {
								return err
							}
							if f != nil {
								d.files[t][at], paths[at] = f, true
							}
						}
						more[t] = append(more[t], at)
					}
				}
			}
			if err := d.read(lockfile, paths); err != nil {
				return err
			}
			next = more
		}
	}
	for t := range 2 {
		for p := range d.dirs[t] {
			was, now := d.files[0][p], d.files[1][p]
			if was == nil || now == nil || slices.ContainsFunc(was.pins, func(l depcheck.Pin) bool { return d.follows(0, p, l) && !d.follows(1, p, l) }) {
				d.locks[p] = true // also if the file itself is as it was
			}
		}
	}
	return nil
}

// included is the file at rel in tree t for a requirements file that includes it, or nil if nobody can follow the line: there is none, a
// link is above it, it is no file of the project's own, or a page would show another path. rootd finds the file by the path in the report.
func (d *diff) included(t int, rel string) (*file, error) {
	p, _, in := d.venvs.Of(d.roots[t], rel, false, false)
	if !d.isOwn(t, rel, in && !p.Loose) || depreport.Shown(rel) != rel {
		return nil, nil
	}
	f := &file{path: rel, meta: strconv.Itoa(t), read: depcheck.Requirements, pip: true} // meta: it is no walk's, so nobody knows whether both trees have the same
	mode, err := wsfs.Lstat(d.trees[t], rel)
	switch {
	case isMissing(err):
		return nil, nil
	case err != nil:
		return nil, err
	}
	if f.mode = mode; mode.IsRegular() {
		open, err := wsfs.Open(d.trees[t], rel)
		if err != nil {
			return nil, err
		}
		f.size = open.Size
		open.Close()
	}
	return f, nil
}

// isMissing is whether err says that nothing is at a path, that nothing can be, because it is too long, or that a file or a link is above it.
func isMissing(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, unix.ENAMETOOLONG) || errors.Is(err, unix.ENOTDIR) || errors.Is(err, unix.ELOOP)
}

// follows is whether l, a line of the requirements file at p in tree t, includes a file that was read.
func (d *diff) follows(t int, p string, l depcheck.Pin) bool {
	at, ok := depcheck.Include(p, l)
	if !ok {
		return false
	}
	f := d.files[t][at]
	return f != nil && f.pip && f.why == ""
}

// pinned are the pins of the file at p in tree t, one of those above: one for each version of a package from one source, with the hashes of
// all its lines, or with none if a line has none. There are none if the file is missing or can't be read. Those of npm's lockfile are as the
// other tools have them, by the names of the folders.
func (d *diff) pinned(t int, p string) []pin {
	f := d.files[t][p]
	if f == nil || f.why != "" {
		return nil
	}
	var pins []pin
	at, lines, hashes := map[key]int{}, map[int][]string{}, false // where each pin is, and the hashes of one with more than one line
	for _, l := range f.pins {
		hashes = hashes || l.Hash != ""
		q := pin{eco: l.Eco, name: l.Name, version: l.Version, hash: l.Hash, at: p, direct: l.Direct, pip: f.pip}
		if isNPMs(p) {
			if l.File == "" {
				continue // what a package asks for by a source of its own
			}
			q = byFolder(q, path.Clean(l.File))
		}
		i, twice := at[keyOf(q)]
		if !twice {
			at[keyOf(q)] = len(pins)
			q.loose, q.followed = f.pip && depcheck.IsRange(l), f.pip && d.follows(t, p, l)
			pins = append(pins, q)
			continue
		}
		if lines[i] == nil {
			lines[i] = []string{pins[i].hash}
		}
		lines[i] = append(lines[i], l.Hash)
	}
	for i, of := range lines {
		if pins[i].hash = ""; !slices.Contains(of, "") {
			all := strings.Fields(strings.Join(of, " "))
			slices.Sort(all)
			pins[i].hash = strings.Join(slices.Compact(all), " ")
		}
	}
	var had map[string]bool // the commits of the lockfile before this one, and whether they have no hash
	for i := range pins {
		pins[i].hashes = hashes
		commit := pins[i].commit()
		if t == 0 || commit == "" {
			continue
		}
		if had == nil {
			had = map[string]bool{}
			if f := d.files[0][d.from(p)]; f != nil {
				for _, l := range f.pins {
					if c := (pin{eco: l.Eco, version: l.Version}).commit(); c != "" {
						bare, twice := had[c]
						had[c] = l.Hash == "" && (bare || !twice)
					}
				}
			}
		}
		pins[i].known = had[commit]
	}
	return pins
}

// isNPMs is whether the lockfile at p is one of npm's.
func isNPMs(p string) bool { return slices.Contains(npmLocks, path.Base(p)) }

// byFolder is p, a pin of npm's for the package in the folder at, as the other lockfiles have it: an alias goes by the name of its folder there.
func byFolder(p pin, at string) pin {
	_, name := folder(at)
	if name != p.name && depcheck.NeedsHash(depcheck.Pin{Eco: p.eco, Version: p.version}) {
		p.version = depcheck.Alias(p.version, p.name)
	}
	p.name = name
	return p
}

// byOwn is p, a pin as byFolder gives it, as npm's lockfiles have it. It can be nil.
func byOwn(p *pin) *pin {
	if p == nil || aliasOf(*p) == "" {
		return p
	}
	q := *p
	q.name, q.version = depcheck.Own(p.version)
	return &q
}

// from is the lockfile of the base that the one at p of S goes on from: the same one, or if there was none, that of another tool in its directory.
// npm's go by folders, and each other one by names and versions.
func (d *diff) from(p string) string {
	dir := path.Dir(p)
	if d.files[0][p] != nil || isNPMs(p) && d.npmLock(0, dir) != nil {
		return p
	}
	for _, name := range slices.Concat(npmLocks, jsLocks) {
		if f := d.files[0][path.Join(dir, name)]; f != nil && len(f.pins) > 0 {
			return f.path
		}
	}
	return p
}

// key is what a file of these has once: a package in one version from one source.
type key struct{ name, version, source string }

func keyOf(p pin) key {
	version, source := depcheck.Split(p.version)
	if commit := p.commit(); commit != "" {
		version, source = "", commit
	}
	return key{p.name, depcheck.Key(p.eco, version), source}
}

// maxSources is from how many sources a lockfile can have one version of a package before the rest no longer counts for an installed one.
// Each source that is new has an entry of the lockfile anyway.
const maxSources = 8

// pyLocks are the lockfiles of a tree that the packages of a venv can go by.
type pyLocks struct {
	files map[[2]string][]string         // those that have a package, by the directory that they count for and its name, in the order in which they do
	pins  map[[2]string]map[string][]pin // of a file and a package: those that have a version, by its key
}

// pyLocks finds the pins of the packages with these names.
func (d *diff) pyLocks(t int, names map[string]bool) pyLocks {
	l := pyLocks{map[[2]string][]string{}, map[[2]string]map[string][]pin{}}
	var paths []string
	for p, f := range d.files[t] {
		if len(names) > 0 && (f.pip || path.Base(p) == "uv.lock") {
			paths = append(paths, p)
		}
	}
	place := func(p string) int { // a uv.lock comes first, and what another file includes last
		switch {
		case !d.files[t][p].pip:
			return 0
		case depcheck.IsRequirements(p):
			return 1
		}
		return 2
	}
	slices.SortFunc(paths, func(a, b string) int { return cmp.Or(cmp.Compare(place(a), place(b)), cmp.Compare(a, b)) })
	for _, p := range paths {
		dir := cmp.Or(d.dirs[t][p], path.Dir(p))
		for _, q := range d.pinned(t, p) {
			k := keyOf(q)
			if !names[q.name] {
				continue
			}
			of, in := [2]string{p, q.name}, [2]string{dir, q.name}
			if l.pins[of] == nil {
				l.pins[of], l.files[in] = map[string][]pin{}, append(l.files[in], p)
			}
			if pins := l.pins[of][k.version]; len(pins) < maxSources {
				l.pins[of][k.version] = append(pins, q)
			}
		}
	}
	return l
}

// of are the pins that the package i of a venv goes by. own is what the name of its .dist-info says, and base what this gave for the base.
//
// That is the pin with this version in the nearest lockfile that has one, or else own. So a file with several versions of the package, or an
// old requirements.txt beside a uv.lock, makes no unchanged package of one that got another version.
//
// But as long as the file that the base went by has the same pin, and not the installed version, the package goes by that: a task can write
// both the .dist-info and another lockfile, nearer to it.
func (l pyLocks) of(i id, own pin, base []pin) []pin {
	installed := depcheck.Key("python", own.version)
	if len(base) > 0 && base[0].at != "" {
		pins := l.pins[[2]string{base[0].at, i.name}]
		same := slices.DeleteFunc(slices.Clone(pins[keyOf(base[0]).version]), func(y pin) bool { return !equal(base[0], y) })
		if len(same) > 0 && pins[installed] == nil {
			return same
		}
	}
	for dir := range parents(path.Join(i.dir, "x")) {
		for _, p := range l.files[[2]string{dir, i.name}] {
			if pins := l.pins[[2]string{p, i.name}][installed]; pins != nil {
				return slices.Clip(pins) // other packages get them too
			}
		}
	}
	return []pin{own}
}

// compareLock adds an entry for each pin of the file at p that is new, changed or gone, unless the item of an installed package is for this
// pin: told has these of S, and those of the base whose packages are gone.
func (d *diff) compareLock(p, eco string, told [2]map[pin]bool) {
	was, f, whole := d.files[0][p], d.files[1][p], id{eco: eco, dir: p, file: true}
	if f != nil && f.why != "" {
		d.item(depreport.Anomaly, f.why, whole, nil, nil, nil)
		return
	}
	from := p
	if eco == "npm" {
		from = d.from(p)
	}
	pairs := d.pairs(from, p, eco)
	if from != p { // the other tool's lockfile can still be there
		pairs = slices.DeleteFunc(pairs, func(q pair) bool { return q.now == nil })
	}
	switch {
	case len(pairs) > 0 || f == nil:
	case eco == "npm" && was != nil && !bytes.Equal(was.text, f.text):
		d.item(depreport.NewPin, depreport.OtherText, whole, nil, nil, nil)
	default:
		d.item("", depreport.SamePins, whole, nil, nil, nil)
	}
	for _, q := range pairs {
		x, y := q.was, q.now
		if y == nil {
			if !told[0][*x] {
				d.item("", depreport.Removed, id{eco: eco, dir: path.Dir(p), name: x.name}, x, nil, nil)
			}
			continue
		}
		_, source := depcheck.Split(y.version)
		class, why := depreport.Anomaly, fault(x, *y, false)
		switch {
		case told[1][*y]:
			continue
		case isAsked(*y) && d.toProject(1, path.Join(path.Dir(p), "node_modules", y.name)):
			class, why = "", depreport.NoCode // yarn makes a link to it, and has no entry for it
		case why != "":
		case y.pip && !y.hashes && !y.followed:
			class, why = depreport.NewPin, depreport.Unhashed
		case eco == "npm" && source == "bundled":
			class, why = depreport.NewPin, depreport.Bundled
		default:
			class, why = "", depreport.NoCode
		}
		d.item(class, why, id{eco: eco, dir: path.Dir(p), name: y.name}, x, y, nil)
	}
}

// pair is a pin of S with what it was in the base, or nil. If S has none for the one of the base, now is nil.
type pair struct{ was, now *pin }

// pairs are the pins that only one of two files has: that at p of S, and that at from of the base.
//
// A file can have a package in more than one version. A pin that both trees have drops out. A new one is compared with the old one of the
// same version. The others are paired by version, the highest first: those of one major version, and then the rest. What is left over is
// new, or gone. A package that came in the archive of another one is only compared with one that did too.
func (d *diff) pairs(from, p, eco string) (pairs []pair) {
	was, now := d.pinned(0, from), d.pinned(1, p)
	old, version, hashed := map[key]*pin{}, map[key]*pin{}, map[key]*pin{} // the pins of the base, by all of a key, without the source, and by the hash in place of the version
	inVersion := func(p *pin) key {
		v, _ := depcheck.Split(p.version)
		return key{group(p), depcheck.Key(eco, v), ""}
	}
	for i := range was {
		x := &was[i]
		if old[keyOf(*x)] = x; inVersion(x).version != "" {
			version[inVersion(x)] = x
		}
		if x.hash != "" {
			hashed[key{x.name, x.hash, ""}] = x
		}
	}
	used := map[*pin]bool{}
	var fresh, news, gone []*pin
	for i := range now {
		y := &now[i]
		x := old[keyOf(*y)]
		if x != nil && from != p && algorithm(x.hash) < algorithm(y.hash) {
			x.hash = "" // another tool can take a stronger one, and nobody can compare the two
		}
		if x == nil || !equal(*x, *y) {
			x = hashed[key{y.name, y.hash, ""}]
		}
		if x == nil {
			fresh = append(fresh, y)
			continue
		}
		used[x] = true
	}
	for _, y := range fresh {
		x := cmp.Or(old[keyOf(*y)], version[inVersion(y)])
		if x == nil {
			news = append(news, y)
			continue
		}
		used[x] = true
		pairs = append(pairs, pair{x, y})
	}
	for i := range was {
		if x := &was[i]; !used[x] {
			gone = append(gone, x)
		}
	}
	order := func(a, b *pin) int {
		v, _ := depcheck.Split(a.version)
		w, _ := depcheck.Split(b.version)
		newer, _ := depcheck.Compare(eco, w, v)
		return cmp.Or(strings.Compare(group(a), group(b)), cmp.Compare(min(len(w), 1), min(len(v), 1)), newer, strings.Compare(a.version, b.version))
	}
	slices.SortFunc(news, order)
	slices.SortFunc(gone, order)
	majors := map[[2]string][]*pin{}
	for _, x := range gone {
		majors[majorOf(x)] = append(majors[majorOf(x)], x)
	}
	news = slices.DeleteFunc(news, func(y *pin) bool {
		of := majors[majorOf(y)]
		if len(of) == 0 {
			return false
		}
		pairs = append(pairs, pair{of[0], y})
		used[of[0]], majors[majorOf(y)] = true, of[1:]
		return true
	})
	gone = slices.DeleteFunc(gone, func(x *pin) bool { return used[x] })
	for len(news)+len(gone) > 0 {
		var next int // whose name comes first
		switch {
		case len(gone) == 0:
			next = -1
		case len(news) == 0:
			next = 1
		default:
			next = strings.Compare(group(news[0]), group(gone[0]))
		}
		var x, y *pin
		if next <= 0 {
			y, news = news[0], news[1:]
		}
		if next >= 0 {
			x, gone = gone[0], gone[1:]
		}
		pairs = append(pairs, pair{x, y})
	}
	return pairs
}

// inArchive is whether p says that the package comes in the archive of another one.
func inArchive(p pin) bool {
	_, source := p.split()
	return source == "bundled"
}

// group is the name of the package, and whether it comes in the archive of another one.
func group(p *pin) string {
	if inArchive(*p) {
		return p.name + " bundled"
	}
	return p.name
}

// algorithm is that of a hash of npm's. A stronger one comes later in the alphabet: sha1, sha224, sha256, sha384, sha512.
func algorithm(hash string) string {
	name, _, _ := strings.Cut(hash, "-")
	return name
}

// majorOf is the group of the package and its major version: 5 of 5.7.2, and 0.9 of 0.9.5, because each 0.x can break what the one before did.
func majorOf(p *pin) [2]string {
	version, _ := p.split()
	major, rest, _ := strings.Cut(version, ".")
	if major == "0" {
		minor, _, _ := strings.Cut(rest, ".")
		major += "." + minor
	}
	return [2]string{group(p), major}
}

// within is whether a has hashes, and b has all of them.
func within(a, b string) bool {
	has := map[string]bool{}
	for h := range strings.FieldsSeq(b) {
		has[h] = true
	}
	for h := range strings.FieldsSeq(a) {
		if !has[h] {
			return false
		}
	}
	return a != ""
}
