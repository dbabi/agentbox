package depdiff

import (
	"cmp"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// yarn.lock, pnpm-lock.yaml and bun.lock (#1068). They pin a package by its name and version, and don't say which folder has it. So a package in a
// node_modules/ goes by the name of its folder and by the version in its own package.json. A task can write that file too. But then it says a
// version that no lockfile has, or one that the base has a copy of, with other files. And as long as the lockfile that the base went by has the
// same pin, and not the installed version, the package goes by that: so another lockfile hides nothing.
//
// The lockfiles themselves are compared as those in locks.go are.

// jsLocks are these lockfiles.
var jsLocks = []string{"bun.lock", "pnpm-lock.yaml", "yarn.lock"}

// stores are where bun and pnpm can keep each version of each package. Such an entry has a node_modules/ with the package, and beside it links to
// the entries of what that one needs.
var stores = []string{".bun", ".pnpm"}

const (
	maxManifest = 1 << 20 // the bytes of a package.json, or of a script in a .bin/
	maxCopies   = 8       // how many copies of a package in the base one of S is compared with
)

// maxManifests is what one run reads of all these files, and maxCopied how large all the copies are that it compares. Vars: a test lowers them.
var (
	maxManifests int64 = 64 << 20
	maxCopied    int64 = 2 << 30
)

// js is what these lockfiles say, and what the comparison knows of the packages that go by them.
type js struct {
	dirs  map[string]bool      // the directories with one that has a pin, in either tree
	in    map[string]bool      // of a node_modules/: whether its packages go by one
	links [2]map[string]string // the links in the place of a package, and where they lead
	ties  []change             // the links and the scripts of a .bin/ that changed

	scripts []string        // the files in a .bin/ of the base, but for those that isKnown has read
	texts   map[string]bool // and what script says of these

	pins      [2]map[[3]string][]pin // of a lockfile, by its path, the name of a package and its version
	fresh     map[pin]*pin           // each pin of S that the same lockfile of the base lacks, and what it was there, or nil
	told      [2]map[pin]bool        // of the base those of a package that is gone, and of S those that an item of a package is for
	manifests [2]map[string]manifest // of the package in a folder
	homes     map[string]string      // of a folder: that of the package with a pin that it is part of, or ""
	folders   map[string][]string    // of the packages of the base, by the name: those that versions doesn't have yet
	versions  map[[2]string][]string // and by the name and the version
	left      int64                  // what the run can still read of manifests
	copied    int64                  // and of copies
	err       error                  // the first one of all these files
}

// manifest is what the package.json of an installed package says. ok is false if nobody can read it.
type manifest struct {
	version  string
	commands map[string]string // the file of each, as a path from the package's folder
	ok       bool
}

// jsDirs finds the directories with such a lockfile.
func (d *diff) jsDirs() {
	d.js = js{dirs: map[string]bool{}, in: map[string]bool{}, links: [2]map[string]string{{}, {}}, texts: map[string]bool{}}
	for t := range 2 {
		for _, f := range d.sortedFiles(t, jsLocks...) {
			if len(f.pins) > 0 {
				d.js.dirs[path.Dir(f.path)] = true
			}
		}
	}
}

// byName is whether the package at rel in a node_modules/ goes by such a lockfile, one in a directory above it. What a tool keeps there goes by none,
// but for a store.
func (d *diff) byName(rel string) bool {
	if len(d.js.dirs) == 0 {
		return false
	}
	in, known := d.js.in[path.Dir(rel)]
	if !known {
		for dir := range parents(rel) {
			if in = d.js.dirs[dir]; in || (id{dir: dir}).isTools() && !slices.Contains(stores, path.Base(dir)) {
				break
			}
		}
		d.js.in[path.Dir(rel)] = in
	}
	return in
}

// isTie is whether the path rel, which p has in a node_modules/, only ties packages: a link in the place of one, or a link or a file right in a .bin/.
func isTie(p depreport.Package, rel string, link bool) bool {
	return p.Eco == "npm" && (link && rel == p.Dir || path.Base(p.Dir) == ".bin" && path.Dir(rel) == p.Dir)
}

// jsPins takes the pins of these lockfiles, and pairs those of S with those of the base.
func (d *diff) jsPins() {
	d.js.fresh, d.js.told, d.js.homes = map[pin]*pin{}, [2]map[pin]bool{{}, {}}, map[string]string{}
	d.js.left, d.js.copied = maxManifests, maxCopied
	for t := range 2 {
		d.js.pins[t], d.js.manifests[t] = map[[3]string][]pin{}, map[string]manifest{}
		for _, f := range d.sortedFiles(t, jsLocks...) {
			for _, p := range d.pinned(t, f.path) {
				if pins := d.js.pins[t][jsKey(p)]; len(pins) < maxSources {
					d.js.pins[t][jsKey(p)] = append(pins, p)
				}
			}
			if t == 1 && d.locks[f.path] {
				for _, q := range d.pairs(f.path, "npm") {
					if q.now != nil {
						d.js.fresh[*q.now] = q.was
					}
				}
			}
		}
	}
}

// jsKey is where the pin p of such a lockfile stands in js.pins.
func jsKey(p pin) [3]string {
	version, _ := p.split()
	if version != "" {
		version = plainVersion(version)
	}
	return [3]string{p.at, p.name, version}
}

// plainVersion is the version of a package.json as npm's registry has it, which takes v1.0.0+x for 1.0.0. yarn writes 0.0.0 for none.
func plainVersion(v string) string {
	v, _, _ = strings.Cut(strings.TrimLeft(v, "=v "), "+")
	return cmp.Or(v, "0.0.0")
}

// readJS reads a small file of tree t. It is nil if that is no such file, or if the run has read too much of them.
func (d *diff) readJS(t int, rel string) []byte {
	f, err := wsfs.Open(d.trees[t], rel)
	if err != nil {
		if !isMissing(err) && !errors.Is(err, wsfs.ErrNotRegular) {
			d.js.err = cmp.Or(d.js.err, err)
		}
		return nil
	}
	defer f.Close()
	if d.js.left -= f.Size + 1024; f.Size > maxManifest || d.js.left < 0 {
		return nil
	}
	b, err := f.ReadAll(maxManifest)
	if err != nil {
		d.js.err = cmp.Or(d.js.err, err)
		return nil
	}
	return b
}

// manifest is the package.json in the folder at of tree t.
func (d *diff) manifest(t int, at string) manifest {
	m, known := d.js.manifests[t][at]
	if !known {
		if b := d.readJS(t, path.Join(at, "package.json")); b != nil {
			m.version, m.commands, m.ok = depcheck.Installed(b)
			d.js.left -= 128 * int64(len(m.commands)) // they take more memory than the file
		}
		d.js.manifests[t][at] = m
	}
	return m
}

// allPins are the pins of the package in the folder at of tree t: those of npm's lockfiles, which name the folder, and those of the others that have its
// name and its version, in the nearest directory above it with such a pin. A pin without a version, as one from git can be, needs only the name.
func (d *diff) allPins(t int, at string) []pin {
	pins := slices.Clip(d.pins[t][id{eco: "npm", dir: at}])
	m := d.manifest(t, at)
	if !m.ok {
		return pins
	}
	_, name := folder(at)
	for dir := range parents(at) {
		if !d.js.dirs[dir] {
			continue
		}
		n := len(pins)
		for _, lock := range jsLocks {
			for _, version := range []string{plainVersion(m.version), ""} {
				pins = append(pins, d.js.pins[t][[3]string{path.Join(dir, lock), name, version}]...)
			}
		}
		if len(pins) > n {
			break
		}
	}
	return pins
}

// home is the folder of the package that the one at is part of: itself if a list of either tree has a pin for it, or else the nearest one around it that
// has one, since it came in the archive of that one. It is itself if none has.
func (d *diff) home(at string) string { return cmp.Or(d.pinnedHome(at), at) }

// pinnedHome is home, or "" if no list has a pin for the package at or for one around it.
func (d *diff) pinnedHome(at string) string {
	if at == "" {
		return ""
	}
	home, known := d.js.homes[at]
	if !known {
		if home = at; len(d.allPins(0, at))+len(d.allPins(1, at)) == 0 {
			home = d.pinnedHome(around(at))
		}
		d.js.homes[at] = home
	}
	return home
}

// around is the folder of the package whose own node_modules/ has the path rel, or "" if that one is the project's or a store's.
func around(rel string) string {
	above, _ := folder(rel)
	dir, in := folder(above)
	names := strings.SplitN(in, "/", 3)
	switch {
	case in == "" || strings.HasPrefix(in, "."):
		return ""
	case strings.HasPrefix(in, "@") && len(names) > 1:
		in = names[0] + "/" + names[1]
	default:
		in = names[0]
	}
	return path.Join(dir, "node_modules", in)
}

// asker is the folder of the package that needs the link or the script at rel, or "" if that is the project. In an entry of a store that is the package
// that the entry has the name of, such as @types+ms@0.7.34.
func asker(rel string) string {
	above, _ := folder(rel)
	if !slices.Contains(stores, path.Base(path.Dir(above))) {
		return around(rel)
	}
	name := path.Base(above)
	if at := strings.Index(name[1:], "@"); at >= 0 {
		name = name[:at+1]
	}
	return path.Join(above, "node_modules", strings.Replace(name, "+", "/", 1))
}

// leads is where a link at rel leads, or "" if that is outside, or if its text isn't in the short form that each of these tools writes: a link on a longer
// way can lead elsewhere.
func leads(rel, to string) string {
	at := path.Join(path.Dir(rel), to)
	if to == "" || path.IsAbs(to) || path.Clean(to) != to || !fs.ValidPath(at) {
		return ""
	}
	return at
}

// target is the folder of the package that a link at rel in tree t leads to, and the rest of the way from there. in is false if that is none that goes by
// such a lockfile. The folder can be a link itself: in a store, all links to a package but those of its own .bin/ go through one.
func (d *diff) target(t int, rel, to string) (at, rest string, in bool) {
	to = leads(rel, to)
	for n := 0; n < 4 && to != ""; n++ {
		p, tree, isTree := d.venvs.Of(d.roots[t], to, false, true)
		i := id{eco: p.Eco, dir: p.Dir}
		if !isTree || p.Dir == tree || !d.isJS(i) {
			break
		}
		rest = strings.TrimPrefix(to[len(p.Dir):], "/")
		next, isLink := d.js.links[t][p.Dir]
		if !isLink {
			return p.Dir, rest, d.code[t][i] > 0
		}
		if to = leads(p.Dir, next); to != "" {
			to = path.Join(to, rest)
		}
	}
	return "", "", false
}

// toProject is whether a link in the place of a package leads to a directory of the project itself, as it does for a package of a workspace.
func (d *diff) toProject(t int, at string) bool {
	to := leads(at, d.js.links[t][at])
	_, _, in := d.venvs.Of(d.roots[t], to, true, false)
	return to != "" && !in
}

// rePath is each path that a script of pnpm's in a .bin/ can have: from its own directory as pnpm 10 writes it, the same as pnpm 11 and 12 do, and one from
// the root. None of them has a character that means something to a shell in its quotes. reRun is the one of the file that it runs.
var rePath, reRun = func() (all, run *regexp.Regexp) {
	const (
		word = "([^\n\"'$\\\\`:]+)"
		own  = `"\$basedir(?:/` + word + `"|_(?:abs|win)"/'` + word + `')`
	)
	return regexp.MustCompile(own + "|/" + word), regexp.MustCompile(own + ` +"\$@"`)
}()

// script is where the script of pnpm's at rel leads, a file in a .bin/ of tree t that stands in the place of a link, and its text without what depends on
// that: the path of the file, and those of the three directories where node looks for what the file needs. Both are "" if it is no such script.
//
// pnpm writes these scripts in another way with many a release. So there is no list of known texts: one that the base has is as good as a link.
func (d *diff) script(t int, rel string) (to, text string) {
	b := string(d.readJS(t, rel))
	for _, m := range reRun.FindAllStringSubmatch(b, -1) {
		if to != "" && to != m[1]+m[2] {
			return "", ""
		}
		to = m[1] + m[2]
	}
	at, rest, in := d.target(t, rel, to)
	if !in || strings.Contains(b, "\x00") {
		return "", ""
	}
	entry, _ := folder(at)
	file, places := path.Join(at, rest), []string{path.Join(at, "node_modules"), path.Join(entry, "node_modules"), path.Join(path.Dir(entry), "node_modules")}
	text = rePath.ReplaceAllStringFunc(b, func(s string) string {
		m := rePath.FindStringSubmatch(s)
		if own := m[1] + m[2]; own != "" {
			before, after := strings.TrimSuffix(s[:len(s)-1], own), s[len(s)-1:]
			if own == to {
				return before + "\x00file" + after
			}
			if n := slices.Index(places, leads(rel, own)); n >= 0 {
				return before + "\x00" + strconv.Itoa(n) + after
			}
			return s
		}
		for n, place := range append(places, file) {
			if root, ok := strings.CutSuffix(s, "/"+place); ok {
				return root + "\x00/" + strconv.Itoa(n)
			}
		}
		return s
	})
	return to, strings.Replace(text, "\n# cmd-shim-target="+to+"\n", "\n# cmd-shim-target=\x00file\n", 1)
}

// isKnown is whether the base has a script with this text (script). some is whether it has one at all.
func (d *diff) isKnown(text string) (known, some bool) {
	for !d.js.texts[text] && len(d.js.scripts) > 0 {
		if _, text := d.script(0, d.js.scripts[0]); text != "" {
			d.js.texts[text] = true
		}
		d.js.scripts = d.js.scripts[1:]
	}
	return d.js.texts[text], len(d.js.texts) > 0
}

// jsPackages sorts what changed in the trees that go by such a lockfile. A package that came in the archive of another one is part of that one. A link, or
// a script of pnpm's, goes with the package that it leads to if that one changed, or else with the one that needs it if that one did. If neither did,
// it is all that changed of what it leads to. Any other file of a .bin/ is code of its own, and so is a script unlike all that the base has.
func (d *diff) jsPackages() {
	give := func(at string, c change) *pkg {
		i := id{eco: "npm", dir: at}
		g := d.pkgs[i]
		if g == nil {
			g = &pkg{id: i}
			d.pkgs[i] = g
		}
		g.files = append(g.files, c)
		return g
	}
	for _, i := range d.inOrder() {
		if !d.isJS(i) || d.home(i.dir) == i.dir {
			continue
		}
		g := d.pkgs[i]
		delete(d.pkgs, i)
		for _, c := range g.files {
			give(d.home(i.dir), c)
		}
	}
	type tie struct {
		change
		own, to, asker string // the folders of the packages: the one that has it, and the two that it ties
		plain          bool   // it says no more than the lists and the package.json files do
	}
	var ties []tie
	for _, c := range d.js.ties {
		t := 1
		if c.verb == deleted {
			t = 0
		}
		p, _, _ := d.venvs.Of(d.roots[t], c.path, false, true)
		q, plain := tie{change: c, own: d.home(p.Dir)}, true
		if q.change.to == "" {
			to, text := d.script(t, c.path)
			known, some := d.isKnown(text)
			if plain = known; known || !some {
				q.change.to = to
			}
		}
		at, rest, in := d.target(t, c.path, q.change.to)
		_, name := folder(c.path)
		_, its := folder(at)
		command, ofBin := strings.CutPrefix(name, ".bin/")
		switch {
		case !in || at == p.Dir:
			g := give(q.own, c)
			g.odd = g.odd || c.verb != deleted
			continue
		case ofBin:
			q.to, q.plain = d.home(at), plain && rest != "" && d.manifest(t, at).commands[command] == rest
		case name == its && rest == "":
			q.to, q.plain = d.home(at), true
		} // else it gives a package another name, or leads to a part of one
		if q.asker = asker(c.path); q.asker != "" {
			q.asker = d.home(q.asker)
		}
		ties = append(ties, q)
	}
	changed := map[string]bool{}
	for i := range d.pkgs {
		changed[i.dir] = true
	}
	for _, q := range ties {
		at, tied := q.to, false
		switch {
		case changed[q.to]:
		case changed[q.asker]:
			at = q.asker
		case q.to == "":
			at = q.own
		default:
			tied = true
		}
		g := give(at, q.change)
		g.tied, g.odd = tied, g.odd || !q.plain && q.verb != deleted
	}
}

// isJS is whether i is a package that goes by such a lockfile, or something else in the place of one.
func (d *diff) isJS(i id) bool {
	return i.eco == "npm" && !i.file && !i.isTools() && d.byName(i.dir)
}

// packJS is pack for a package that goes by such a lockfile.
//
// If S has another version in its folder, the lockfile has to be the reason: a pin that it has anew says what it was before. A pin that the base has too
// says that the package comes from another folder, or that the lists of S name one that nobody installed. So its files have to be those of a copy that
// the base has.
func (d *diff) packJS(g *pkg) error {
	base, now := d.allPins(0, g.dir), d.allPins(1, g.dir)
	was, is := d.manifest(0, g.dir), d.manifest(1, g.dir)
	had, gone := d.inBase(g.dir), true
	for _, c := range g.files {
		had, gone = had || c.verb != added, gone && c.verb == deleted
	}
	for _, x := range base {
		if !slices.ContainsFunc(now, func(y pin) bool { return y.at == x.at }) {
			now = append(now, d.js.pins[1][jsKey(x)]...)
		}
	}
	first := func(pins []pin) *pin {
		if len(pins) == 0 {
			return nil
		}
		return &pins[0]
	}
	x, y := first(base), first(now)
	d.said[g.id] = true
	if gone && (g.tied || d.code[1][g.id] == 0) {
		why := depreport.Removed
		if g.tied && y != nil {
			x, why = y, depreport.Linked
		} else {
			for _, p := range base {
				d.js.told[0][p] = true
			}
		}
		d.item("", why, g.id, x, nil, g.files)
		d.went[g.id] = true
		return nil
	}
	same := had && !g.tied && was.ok && is.ok && was.version == is.version && len(base)*len(now) == 0
	for i := 0; i < len(now) && !same && had && !g.tied; i++ {
		if at := slices.IndexFunc(base, func(p pin) bool { return equal(p, now[i]) }); at >= 0 {
			x, y, same = &base[at], &now[i], true
		}
	}
	switch {
	case same && cmp.Or(x, y) != nil:
		d.item(depreport.Drift, depreport.SameVersion, g.id, x, y, g.files)
		d.told[g.id] = y
		return nil
	case y == nil:
		class, why := depreport.Drift, depreport.NoLockfile
		if d.toProject(1, g.dir) && len(base) == 0 {
			if d.toProject(0, g.dir) {
				class, why = depreport.NewPin, depreport.Linked
			} else if !had {
				class, why = depreport.NewCode, depreport.Installed
			}
		}
		d.item(class, why, g.id, x, nil, g.files)
		return nil
	}

	moved, before, news := false, (*pin)(nil), (*pin)(nil)
	for i := range now {
		b, isNew := d.wasJS(base, now, now[i])
		if !isNew {
			moved = true
			continue
		}
		if d.js.told[1][now[i]] = true; news == nil {
			before, news = b, &now[i]
		}
		if why := fault(b, now[i], true); why != "" {
			d.item(depreport.Anomaly, why, g.id, b, &now[i], g.files)
			d.told[g.id] = &now[i]
			return nil
		}
	}
	y = cmp.Or(news, y)
	class, why := depreport.NewCode, depreport.Installed
	if had || before != nil {
		class, why = depreport.NewPin, depreport.Upgraded
	}
	switch {
	case g.tied && g.odd:
		class, why = depreport.Drift, depreport.SameVersion
	case g.tied:
		class, why = depreport.NewPin, depreport.Linked
	case moved:
		some, same, err := d.copies(g.dir, is.version)
		if err != nil {
			return err
		}
		if same && !g.odd {
			class, why = depreport.NewPin, depreport.Copied
		} else if had || some {
			class, why = depreport.Drift, depreport.SameVersion
		}
	}
	d.item(class, why, g.id, cmp.Or(x, before), y, g.files)
	d.told[g.id] = y
	return nil
}

// wasJS is what y, one of the pins now of a package in S, was in the base, which has the pins base for its folder. isNew is whether the base lacks it.
//
// That is what the same lockfile says. The folder can have had a higher version, and that is no downgrade: these tools give each package a new place
// when one comes or goes, and npm doesn't.
func (d *diff) wasJS(base, now []pin, y pin) (x *pin, isNew bool) {
	x, isNew = d.js.fresh[y]
	switch {
	case slices.Contains(npmLocks, path.Base(y.at)):
		return before(base, now, y), !slices.ContainsFunc(base, func(x pin) bool { return equal(x, y) })
	case isNew && d.files[0][y.at] == nil: // the project has another tool now
		x = before(base, now, y)
	}
	return x, isNew
}

// errOther ends the comparison with a copy at the first file that isn't the same.
var errOther = errors.New("another file")

// copies is whether the base has a copy of the package in the folder at of S, which has this version, in any folder, and whether one of them has the same
// files.
func (d *diff) copies(at, version string) (some, same bool, err error) {
	if d.js.folders == nil {
		d.js.folders, d.js.versions = map[string][]string{}, map[[2]string][]string{}
		for i := range d.code[0] {
			if d.isJS(i) {
				_, name := folder(i.dir)
				d.js.folders[name] = append(d.js.folders[name], i.dir)
			}
		}
		for _, dirs := range d.js.folders {
			slices.Sort(dirs)
		}
	}
	_, name := folder(at)
	for _, from := range d.js.folders[name] {
		is := [2]string{name, d.manifest(0, from).version}
		d.js.versions[is] = append(d.js.versions[is], from)
	}
	delete(d.js.folders, name)
	dirs := d.js.versions[[2]string{name, version}]
	for _, from := range dirs[:min(len(dirs), maxCopies)] {
		if err := d.isCopy(from, at); err == nil {
			return true, true, nil
		} else if err != errOther {
			return true, false, err
		}
	}
	return len(dirs) > 0, false, nil
}

// isCopy is errOther if the package in the folder at of S has other files than the one in the folder from of the base.
func (d *diff) isCopy(from, at string) error {
	see := func(e wsfs.Entry) error {
		d.js.copied -= 1024
		if !e.IsDir() { // the size of a directory depends on the file system
			d.js.copied -= e.Size
		}
		if d.js.copied < 0 {
			return errOther
		}
		return nil
	}
	_, err := treediff.InStep(treediff.Nodes(d.l, path.Join(d.trees[0], from), see), treediff.Nodes(d.l, path.Join(d.trees[1], at), see), func(a, b *treediff.Node) error {
		n, t, in := b, 1, at
		if b == nil {
			n, t, in = a, 0, from
		}
		if n.Dir {
			return nil
		}
		rel, link := path.Join(in, n.Rel), isLink(n)
		if p, _, _ := d.venvs.Of(d.roots[t], rel, false, link); isTie(p, rel, link) || d.home(p.Dir) != in {
			return nil // the tool made it (jsPackages), or it is of another package, in a node_modules/ of this one
		}
		if a == nil || b == nil {
			return errOther
		}
		differ, unknown, err := treediff.Changed(a, b)
		if unknown {
			differ, err = treediff.Same(d.l, d.trees[1], a, b)
			differ = !differ
		}
		if err == nil && differ {
			err = errOther
		}
		return err
	})
	return err
}
