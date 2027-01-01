package depdiff

import (
	"cmp"
	"errors"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// yarn.lock, pnpm-lock.yaml and bun.lock (#1068). They pin a package by its name and version, and don't say which folder has it. So a package in a
// node_modules/ goes by the name of its folder and by the version in its own package.json. A task can write that file too. But then it says a
// version that no lockfile has, or one that is new there, or one that was. If the base has a copy of that one, the files have to be the same. And as
// long as the lockfile that the base went by has the same pin, and not the installed version, the package goes by that.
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

// bunTag is a file that bun puts into a package from git or from an address of its own. It has one word: the commit, or the hash of the archive.
const bunTag = ".bun-tag"

var reTag = regexp.MustCompile(`^[\w+/=.-]{1,256}$`)

// natives are the packages whose commands bun links straight to a program that a package for this platform has. The names of those begin like this.
var natives = map[string]string{"esbuild": "@esbuild/", "@anthropic-ai/claude-code": "@anthropic-ai/claude-code-"}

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
	ties  []change             // the links, the scripts of a .bin/ and the tags of bun that changed
	put   map[string]bool      // the places where a link to a package changed

	scripts []string        // the files in a .bin/ of the base, but for those that knows has read
	known   map[string]bool // and what script says of these

	pins      [3]map[[3]string][]pin        // of a lockfile, by its path, the name of a package and its version (jsKey, aliasKey); at lost those that one of S had before
	fresh     map[[3]string]*pin            // each pin of a changed lockfile of S (freshKey) that the one before it (from) lacks, and what it was there, or nil
	told      [2]map[pin]bool               // of the base those of a package that is gone, and of S those that an item of a package is for
	manifests [2]map[string]manifest        // of the package in a folder
	homes     map[string]string             // of a folder: that of the package with a pin that it is part of, or ""
	archives  [2]map[string]map[string]bool // of a folder: the names of the packages that came in the archive of the one there (archive)
	brought   [2]map[string]bool            // and whether that one itself came in one (isBrought)
	aliases   map[string][]string           // by the own name of a package: the other names that the lockfiles of the base give it
	folders   map[string][]string           // of the packages of the base, by the name: those that versions doesn't have yet
	versions  map[[3]string][]string        // and by their own name, with their version and their source or with their hash (noteCopy)
	unread    map[string]bool               // the names of those whose package.json is too much for the limits
	linked    map[string]bool               // where the links of the base in the place of a package lead
	left      int64                         // what the run can still read of manifests
	copied    int64                         // and of copies
	err       error                         // the first one of all these files
}

// lost is where js.pins has the pins of the lockfile before one of S (from) that this one doesn't have.
const lost = 2

// manifest is what the package.json of a package says. ok is false if nobody can read it, and unread is whether that is because of a limit.
type manifest struct {
	depcheck.Manifest
	ok, unread bool
}

// jsDirs finds the directories with such a lockfile.
func (d *diff) jsDirs() {
	d.js = js{dirs: map[string]bool{}, in: map[string]bool{}, links: [2]map[string]string{{}, {}}, put: map[string]bool{}, known: map[string]bool{}}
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

// isTie is whether the path rel, which p has in the node_modules/ at tree, is one that a tool made: a link in the place of a package, anything in a .bin/, or a tag.
func isTie(p depreport.Package, tree, rel string, link bool) bool {
	return p.Eco == "npm" && p.Dir != tree && (link && rel == p.Dir || path.Base(p.Dir) == ".bin" || rel == p.Dir+"/"+bunTag)
}

// jsPins takes the pins of these lockfiles, and pairs those of S with those of the base.
func (d *diff) jsPins() {
	d.js.fresh, d.js.told, d.js.homes, d.js.aliases = map[[3]string]*pin{}, [2]map[pin]bool{{}, {}}, map[string]string{}, map[string][]string{}
	d.js.left, d.js.copied = maxManifests, maxCopied
	d.js.manifests, d.js.archives, d.js.brought = [2]map[string]manifest{{}, {}}, [2]map[string]map[string]bool{{}, {}}, [2]map[string]bool{{}, {}}
	for t := range d.js.pins {
		d.js.pins[t] = map[[3]string][]pin{}
	}
	for t := range 2 {
		for _, f := range d.sortedFiles(t, jsLocks...) {
			for _, p := range d.pinned(t, f.path) {
				if !isAsked(p) { // else it is of no folder
					d.js.note(t, p)
				}
			}
		}
	}
	for i, pins := range d.pins[0] {
		for _, p := range pins {
			_, name := folder(i.dir)
			if own, _, _ := ownOf(p); i.eco == "npm" && own != name {
				d.js.aliases[own] = append(d.js.aliases[own], name)
			}
		}
	}
	for _, f := range d.sortedFiles(1, slices.Concat(npmLocks, jsLocks)...) {
		if from := d.from(f.path); d.locks[f.path] && (from != f.path || !isNPMs(f.path)) {
			for _, q := range d.pairs(from, f.path, "npm") {
				if q.now != nil {
					d.js.fresh[freshKey(*q.now)] = q.was
				}
				if q.was != nil {
					p := *q.was
					p.at = f.path
					d.js.note(lost, p)
				}
			}
		}
	}
}

// note puts the pin p into the pins at t: by its name, and an alias by the own name of the package too.
func (j *js) note(t int, p pin) {
	keys := [][3]string{jsKey(p)}
	if aliasOf(p) != "" {
		keys = append(keys, aliasKey(p))
	}
	if own, _, _ := ownOf(p); t == 0 && own != p.name {
		j.aliases[own] = append(j.aliases[own], p.name)
	}
	for _, key := range keys {
		if pins := j.pins[t][key]; len(pins) < maxSources {
			j.pins[t][key] = append(pins, p)
		}
	}
}

// isAsked is whether p is what a package asks for and yarn.lock has no entry for.
func isAsked(p pin) bool {
	_, source := p.split()
	return strings.Contains(source, " for ")
}

// freshKey is where the pin p stands in js.fresh. A lockfile has each of these once (pinned).
func freshKey(p pin) [3]string { return [3]string{p.at, p.name, p.version} }

// jsKey is where the pin p of such a lockfile stands in js.pins.
func jsKey(p pin) [3]string {
	version, _ := p.split()
	if version != "" {
		version = plainVersion(version)
	}
	return [3]string{p.at, p.name, version}
}

// aliasOf is the own name of the package that the pin p gives another one, or "" if it gives it none.
func aliasOf(p pin) string {
	own, _ := depcheck.Own(p.version)
	return own
}

// aliasKey is where all aliases of the package of p in its version stand too. In a store the folder of a package has its own name.
func aliasKey(p pin) [3]string {
	key := jsKey(p)
	key[1] = "npm:" + cmp.Or(aliasOf(p), p.name)
	return key
}

// plainVersion is the version of a package.json as npm's registry has it, which takes v1.0.0+x for 1.0.0. yarn writes 0.0.0 for none.
func plainVersion(v string) string {
	v, _, _ = strings.Cut(strings.TrimLeft(v, "=v "), "+")
	return cmp.Or(v, "0.0.0")
}

// readJS reads a small file of tree t. It is nil if that is no such file, and unread if it is one that is too much for the limits.
func (d *diff) readJS(t int, rel string) (b []byte, unread bool) {
	f, err := wsfs.Open(d.trees[t], rel)
	if err != nil {
		if !isMissing(err) && !errors.Is(err, wsfs.ErrNotRegular) {
			d.js.err = cmp.Or(d.js.err, err)
		}
		return nil, false
	}
	defer f.Close()
	if d.js.left -= f.Size + 1024; f.Size > maxManifest || d.js.left < 0 {
		return nil, true
	}
	if b, err = f.ReadAll(maxManifest); err != nil {
		d.js.err = cmp.Or(d.js.err, err)
		return nil, true
	}
	return b, false
}

// manifest is the package.json in the directory at of tree t.
func (d *diff) manifest(t int, at string) manifest {
	m, known := d.js.manifests[t][at]
	if !known {
		var b []byte
		if b, m.unread = d.readJS(t, path.Join(at, "package.json")); b != nil {
			m.Manifest, m.ok = depcheck.Installed(b)
			for _, files := range m.Commands {
				d.js.left -= 128 * int64(len(files)) // they take more memory than the file
			}
			d.js.left -= 32 * int64(len(m.Needs)+len(m.Bundled))
		}
		d.js.manifests[t][at] = m
	}
	return m
}

// allPins are the pins of the package in the folder at of tree t, from the nearest directory above it that has one: those of npm's lockfile, which names
// the folder (byFolder), and those of the others that have its name and its version. A pin without a version, as one from git can be, needs only the name. In the
// base it counts if there is none with the version, and in S always: a task can have added that one. One of what comes in an archive counts only for a
// package that came in one. In a store an alias counts if the package has no pin of its own, because its folder has its own name. And for a while a store
// keeps what nobody needs any more: a package that is new there in S, and has no pin, goes by those of before (lost).
func (d *diff) allPins(t int, at string) (pins []pin) {
	_, name := folder(at)
	tree := min(t, 1)
	m, npms := d.manifest(tree, at), d.pins[tree][id{eco: "npm", dir: at}]
	version := plainVersion(m.Version)
	for dir := range parents(at) {
		for _, p := range npms {
			if path.Dir(p.at) == dir {
				pins = append(pins, byFolder(p, at))
			}
		}
		add := func(name string) {
			npms := len(pins)
			for _, v := range []string{version, ""} {
				for _, lock := range jsLocks {
					for _, p := range d.js.pins[t][[3]string{path.Join(dir, lock), name, v}] {
						if !inArchive(p) || d.isBrought(tree, at) {
							pins = append(pins, p)
						}
					}
				}
				if tree == 0 && len(pins) > npms {
					return
				}
			}
		}
		if m.ok && d.js.dirs[dir] {
			if add(name); len(pins) == 0 && isStored(at) {
				add("npm:" + name)
			}
		}
		if len(pins) > 0 {
			return pins
		}
	}
	if t == 1 && isStored(at) && d.code[0][id{eco: "npm", dir: at}] == 0 {
		return d.allPins(lost, at)
	}
	return nil
}

// home is the folder of the package that the one at is part of: itself if a list of either tree has a pin for it, or else the nearest one around it that
// has one, since it came in the archive of that one. It is itself if none has, or if its package.json is too much for the limits. But a pin can be for
// another copy, so it doesn't count if the one around it is new and brought it (brings), or if that one is itself part of another one.
func (d *diff) home(at string) string { return cmp.Or(d.pinnedHome(at), at) }

// pinnedHome is home, or "" if no list has a pin for the package at or for one around it.
func (d *diff) pinnedHome(at string) string {
	if at == "" {
		return ""
	}
	home, known := d.js.homes[at]
	if !known {
		up := around(at)
		of := d.pinnedHome(up)
		if home = at; of != "" && of != up || d.brings(up, at) ||
			len(d.allPins(0, at))+len(d.allPins(1, at)) == 0 && !d.manifest(0, at).unread && !d.manifest(1, at).unread {
			home = of
		}
		d.js.homes[at] = home
	}
	return home
}

// isDeep is whether the package in the folder at is in a node_modules/ further down in the one in the folder up, such as up/dist/node_modules/: there it
// can only have come in the archive of that one.
func isDeep(at, up string) bool { return up != "" && !strings.HasPrefix(at, up+"/node_modules/") }

// brings is whether the package in the folder at is a part of the one around it, in the folder up: no tool puts one there, or S has another version of the
// one around it than the base, and it came in the archive of one of these two.
func (d *diff) brings(up, at string) bool {
	if up == "" || isDeep(at, up) {
		return up != ""
	}
	was, is := d.manifest(0, up), d.manifest(1, up)
	return is.ok && (!was.ok || plainVersion(was.Version) != plainVersion(is.Version)) && (d.comesWith(0, up, at) || d.comesWith(1, up, at))
}

// comesWith is whether the package in the folder at of tree t came in the archive of the one around it, in the folder up.
func (d *diff) comesWith(t int, up, at string) bool {
	return isDeep(at, up) || d.archive(t, up)[strings.TrimPrefix(at, up+"/node_modules/")]
}

// isBrought is whether it came in the archive of any one around it.
func (d *diff) isBrought(t int, at string) bool {
	is, known := d.js.brought[t][at]
	if !known {
		up := around(at)
		is = up != "" && (d.comesWith(t, up, at) || d.isBrought(t, up))
		d.js.brought[t][at] = is
	}
	return is
}

// archive are the names of the packages in the node_modules/ of the one in the folder up of tree t that came in its archive: those that its package.json
// says so of, and what these need. A tool can put others beside them.
func (d *diff) archive(t int, up string) map[string]bool {
	names, known := d.js.archives[t][up]
	if !known {
		names = map[string]bool{}
		for next := slices.Clip(d.manifest(t, up).Bundled); len(next) > 0; next = next[1:] {
			if name := next[0]; !names[name] {
				names[name] = true
				if at := path.Join(up, "node_modules", name); d.code[t][id{eco: "npm", dir: at}] > 0 {
					next = append(next, d.manifest(t, at).Needs...)
				}
			}
		}
		d.js.archives[t][up] = names
	}
	return names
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
	if !isStored(rel) {
		return around(rel)
	}
	above, _ := folder(rel)
	name := path.Base(above)
	if at := strings.Index(name[1:], "@"); at >= 0 {
		name = name[:at+1]
	}
	return path.Join(above, "node_modules", strings.Replace(name, "+", "/", 1))
}

// isStored is whether the path rel is in the node_modules/ of an entry of a store.
func isStored(rel string) bool {
	above, _ := folder(rel)
	return slices.Contains(stores, path.Base(path.Dir(above)))
}

// leads is where a link at rel leads, or "" if that is outside, or if its text isn't in the short form that each of these tools writes: a link on a longer
// way can lead elsewhere.
func leads(rel, to string) string {
	at := path.Join(path.Dir(rel), to)
	if path.IsAbs(to) || path.Clean(to) != to || !fs.ValidPath(at) {
		return ""
	}
	return at
}

// place is where a link or a script leads. at is the folder of a package in a node_modules/, or the link there to one of the project. dir is the directory
// that has its files, and file is the rest of the way.
type place struct{ at, dir, file string }

// target is where the way to of a link or a script at rel in tree t leads. ok is false if that is no package that goes by such a lockfile. A way can go by
// other links: in a store, each link to a package but those of its own .bin/ does.
func (d *diff) target(t int, rel, to string) (p place, ok bool) {
	to = leads(rel, to)
	for n := 0; n < 4 && to != ""; n++ {
		in, _, _ := d.venvs.Of(d.roots[t], to, false, true)
		i := id{eco: in.Eco, dir: in.Dir}
		if !d.isJS(i) {
			break
		}
		p = place{i.dir, i.dir, strings.TrimPrefix(to[len(i.dir):], "/")}
		next, isLink := d.js.links[t][i.dir]
		if !isLink {
			return p, d.code[t][i] > 0
		}
		if p.dir = leads(i.dir, next); d.toProject(t, i.dir) {
			return p, true
		}
		if to = p.dir; to != "" {
			to = path.Join(to, p.file)
		}
	}
	if to == "" {
		return place{}, false
	}
	for dir := range parents(to) { // yarn and pnpm name a file of the project itself, and not the link to its package
		name := d.manifest(t, dir).Name
		if name == "" {
			continue
		}
		for above := range parents(rel) {
			at := path.Join(above, "node_modules", name)
			if leads(at, d.js.links[t][at]) == dir {
				return place{at, dir, below(dir, to)}, d.toProject(t, at)
			}
		}
		break
	}
	return place{}, false
}

// toProject is whether at has a link to a package of the project in tree t, as those of a workspace have it: a directory with a package.json of that name.
func (d *diff) toProject(t int, at string) bool {
	to := leads(at, d.js.links[t][at])
	_, name := folder(at)
	if to == "" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "@") != strings.Contains(name, "/") {
		return false
	}
	_, _, in := d.venvs.Of(d.roots[t], to, true, false)
	return !in && d.manifest(t, to).Name == name
}

// isPlain is whether the link or the script at rel, which leads to p in tree t, says no more than the lists and the package.json files do: that the
// package has a command of this name, or that it is the one that others look for by this name.
func (d *diff) isPlain(t int, rel string, p place) bool {
	_, name := folder(rel)
	_, its := folder(p.at)
	if command, ok := strings.CutPrefix(name, ".bin/"); ok {
		has := d.manifest(t, p.dir).Has(command, p.file)
		for of, begins := range natives {
			if has || !strings.HasPrefix(its, begins) || !d.isBuns(t, rel) {
				continue
			}
			if q, ok := d.target(t, rel, "../"+of); ok { // the program has the path of the command's file there, or the name of the command
				m := d.manifest(t, q.dir)
				has = m.Has(command, p.file) || p.file == command && len(m.Commands[command]) > 0
			}
		}
		return has
	}
	if p.file != "" || d.home(p.at) != p.at {
		return false
	}
	return name == its || slices.ContainsFunc(d.allPins(t, p.at), func(x pin) bool {
		key := jsKey(x)
		key[1] = name
		return slices.ContainsFunc(d.js.pins[t][key], func(y pin) bool { return aliasOf(y) == its })
	})
}

// isNPMsOwn is whether only npm makes what is at rel: in both trees the nearest lockfile above it is one of npm's, and none of these is beside it.
func (d *diff) isNPMsOwn(rel string) bool {
	own := func(t int) bool {
		for dir := range parents(rel) {
			for _, name := range jsLocks {
				if f := d.files[t][path.Join(dir, name)]; f != nil && len(f.pins) > 0 {
					return false
				}
			}
			if d.npmLock(t, dir) != nil {
				return true
			}
		}
		return false
	}
	return own(0) && own(1)
}

// isBuns is whether bun made what is at rel in tree t: the nearest directory with such a lockfile has one of bun's.
func (d *diff) isBuns(t int, rel string) bool {
	for dir := range parents(rel) {
		if d.js.dirs[dir] {
			return d.files[t][path.Join(dir, "bun.lock")] != nil
		}
	}
	return false
}

// isTag is whether the file at rel in tree t is a tag of bun's and has no more in it than that.
func (d *diff) isTag(t int, rel string) bool {
	if path.Base(rel) != bunTag || !d.isBuns(t, rel) {
		return false
	}
	b, _ := d.readJS(t, rel)
	return reTag.Match(b)
}

// jsPackages sorts what changed in the trees that go by such a lockfile. A package that came in the archive of another one is part of that one.
//
// A link, or a script of pnpm's, that says no more than the lists and the package.json files do goes with the package that it leads to if that one changed,
// or else with the one that needs it if that one did. If neither did, it is all that changed of what it leads to. Any other link has an item of its own,
// and so has any other file of a .bin/, unless the package that it is part of is new, or gone.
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
		for _, p := range d.allPins(1, i.dir) { // the item of the other one has its files
			if x, isNew := d.js.fresh[freshKey(p)]; isNew && fault(x, p, false) == "" {
				d.js.told[1][p] = true
			}
		}
		g := d.pkgs[i]
		delete(d.pkgs, i)
		for _, c := range g.files {
			give(d.home(i.dir), c)
		}
	}
	type tie struct {
		change
		to, asker string // the folders of the two packages that it ties
	}
	var ties []tie
	for _, c := range d.js.ties {
		t, to, known := 1, c.to, true
		if c.verb == deleted {
			t = 0
		}
		in, _, _ := d.venvs.Of(d.roots[t], c.path, false, true)
		of := id{eco: "npm", dir: d.home(in.Dir)}
		if d.isTag(t, c.path) {
			ties = append(ties, tie{change: c, to: of.dir})
			continue
		}
		if to == "" {
			var says string
			to, says = d.script(t, c.path)
			known = d.knows(says)
		}
		p, ok := d.target(t, c.path, to)
		switch {
		case ok && (c.verb == deleted || known && d.isPlain(t, c.path, p)):
			q := tie{change: c, to: d.home(p.at), asker: asker(c.path)}
			if q.asker != "" {
				q.asker = d.home(q.asker)
			}
			ties = append(ties, q)
			d.js.put[c.path] = true
		case d.code[0][of] > 0 && (c.verb != deleted || d.code[1][of] > 0):
			give(in.Dir, c)
		default:
			give(of.dir, c).odd = true
		}
	}
	changed := map[string]bool{}
	for i := range d.pkgs {
		changed[i.dir] = true
	}
	for _, q := range ties {
		at := q.to
		if !changed[at] && changed[q.asker] {
			at = q.asker
		}
		give(at, q.change).tied = !changed[at]
	}
}

// isJS is whether i is a package that goes by such a lockfile, or something else in the place of one.
func (d *diff) isJS(i id) bool {
	return i.eco == "npm" && !i.isTools() && d.byName(i.dir)
}

// packJS is pack for a package that goes by such a lockfile.
//
// If S has another version in its folder, the lockfile has to have it. A pin that is new there says what it was before. One that isn't says that the package
// comes from another folder, or that this is the install for a lockfile that was there already. If the base has a copy of the package in this version, it has
// to have the same files, whether the pin is new or not.
func (d *diff) packJS(g *pkg) error {
	base, now := d.allPins(0, g.dir), d.allPins(1, g.dir)
	was, is := d.manifest(0, g.dir), d.manifest(1, g.dir)
	had, gone := d.code[0][g.id] > 0, !slices.ContainsFunc(g.files, func(c change) bool { return c.verb != deleted })
	built := !had && d.isOutput(g.dir)
	for _, x := range base {
		in := func(y pin) bool { return y.at == x.at }
		if slices.ContainsFunc(now, in) {
			continue
		}
		now = append(now, d.js.pins[1][jsKey(x)]...)
		if i := slices.IndexFunc(d.pins[1][g.id], in); i >= 0 {
			now = append(now, byFolder(d.pins[1][g.id][i], g.dir))
		}
	}
	first := func(pins []pin) *pin {
		if len(pins) == 0 {
			return nil
		}
		return &pins[0]
	}
	x, y := first(base), first(now)
	say := func(class, why string, x, y *pin) {
		if p := cmp.Or(y, x); p != nil && isNPMs(p.at) {
			x, y = byOwn(x), byOwn(y)
		}
		d.item(class, why, g.id, x, y, g.files)
		d.told[g.id] = y
	}
	if gone && (g.tied || d.code[1][g.id] == 0 || d.js.put[g.dir] || path.Base(g.dir) == ".bin") {
		why := depreport.Removed
		if g.tied {
			why = depreport.Linked
		} else {
			for _, p := range base {
				d.js.told[0][p] = true
			}
		}
		say("", why, x, nil)
		d.went[g.id] = true // so a pin that S has for it can still have an entry
		return nil
	}
	d.said[g.id] = true
	version := plainVersion(is.Version)
	kept := was.ok == is.ok && plainVersion(was.Version) == version // the version. The place of a link has no package.json
	same := had && !g.tied && kept && len(base)*len(now) == 0
	other := !kept && slices.ContainsFunc(now, func(p pin) bool { return jsKey(p)[2] == version }) // so a pin that has none is for another folder
	for i := 0; i < len(now) && !same && had && !g.tied; i++ {
		if at := slices.IndexFunc(base, func(p pin) bool { return equal(p, now[i]) }); at >= 0 && (!other || jsKey(now[i])[2] != "") {
			x, y, same = &base[at], &now[i], true
		}
	}
	switch {
	case same && cmp.Or(x, y) != nil:
		say(depreport.Drift, depreport.SameVersion, x, y)
		return nil
	case y == nil:
		class, why := depreport.Drift, depreport.NoLockfile
		switch isLink := d.toProject(1, g.dir); {
		case isLink && d.toProject(0, g.dir):
			class, why = depreport.NewPin, depreport.Linked
		case isLink && !had, built:
			class, why = depreport.NewCode, depreport.Installed
		}
		say(class, why, x, nil)
		return nil
	}

	moved, before, odd := false, (*pin)(nil), ""
	for i := 0; i < len(now) && odd == ""; i++ { // the last one that is new counts: npm's come first, and can have another version than the one here
		b, isNew := d.wasJS(base, now, now[i])
		if !isNew {
			moved = true
			continue
		}
		before, y, odd = b, &now[i], fault(b, now[i], true)
	}
	for _, p := range now { // two lockfiles can have one pin
		if equal(p, *y) {
			d.js.told[1][p] = true
		}
	}
	own, all := jsKey(*y), aliasKey(*y) // and one can have one for each name of the package
	own[1] = strings.TrimPrefix(all[1], "npm:")
	for _, p := range slices.Concat(d.js.pins[1][own], d.js.pins[1][all]) {
		if p.hash != "" && p.hash == y.hash && fault(d.js.fresh[freshKey(p)], p, false) == "" {
			d.js.told[1][p] = true
		}
	}
	class, why := depreport.NewCode, depreport.Installed
	if had || before != nil {
		class, why = depreport.NewPin, depreport.Upgraded
	}
	switch {
	case odd != "":
		class, why, x = depreport.Anomaly, odd, before
	case g.tied:
		class, why = depreport.NewPin, depreport.Linked
	default:
		found, err := d.copies(g.dir, is.Version, *y)
		if err != nil {
			return err
		}
		switch {
		case found == sameCopy && !g.odd:
			class, why = depreport.NewPin, depreport.Copied
		case found != noCopy && (found != unsureCopy || moved) && !built:
			class, why = depreport.Drift, depreport.SameVersion
		}
	}
	if x = cmp.Or(x, before); x == nil { // no list of the base has what was in the folder
		v := plainVersion(was.Version)
		if _, ok := depcheck.Compare("npm", v, v); ok && was.Version != "" {
			x = &pin{eco: "npm", name: y.name, version: v}
		}
	}
	say(class, why, x, y)
	return nil
}

// isOutput is whether the folder at is in a tree that a build made: one below a directory with a dot before its name, such as .next/standalone/. A
// project can be in such a directory too. That one has a lockfile of its own.
func (d *diff) isOutput(at string) bool {
	top, _, _ := strings.Cut("/"+at, "/node_modules/")
	for dir := range parents(path.Join("/", top, "x")[1:]) {
		for _, name := range slices.Concat(npmLocks, jsLocks) {
			if lock := path.Join(dir, name); d.files[0][lock] != nil || d.files[1][lock] != nil {
				return false
			}
		}
		if strings.HasPrefix(path.Base(dir), ".") {
			return true
		}
	}
	return false
}

// wasJS is what y, one of the pins now of a package in S, was in the base, which has the pins base for its folder. isNew is whether the base lacks it.
//
// That is what the lockfile says that the one of y goes on from. The folder can have had a higher version, and that is no downgrade: these tools give each
// package a new place when one comes or goes, and npm doesn't. But another one can have had this very version for the folder. And if there was none in its
// directory, the project was part of another one. By one tool a package can come in the archive of another one, and by the next from the registry.
func (d *diff) wasJS(base, now []pin, y pin) (x *pin, isNew bool) {
	from := d.from(y.at)
	if isNPMs(y.at) && from == y.at {
		return before(base, now, y), !slices.ContainsFunc(base, func(x pin) bool { return equal(x, y) })
	}
	x, isNew = d.js.fresh[freshKey(y)]
	switch {
	case isNew && d.files[0][from] == nil:
		x = before(base, now, y)
	case isNew:
		is := func(x pin) bool {
			return x.name == y.name && jsKey(x)[2] == jsKey(y)[2] && (from == y.at || group(&x) == group(&y))
		}
		if i := slices.IndexFunc(base, is); i >= 0 {
			x = &base[i]
		}
	}
	return x, isNew && (x == nil || !equal(*x, y))
}

// copyState is what copies finds in the base.
type copyState int

const (
	noCopy     copyState = iota
	sameCopy             // one has the same files
	otherCopy            // each has other files
	unsureCopy           // nobody compared it: a limit of this run came first, or the base has a link to a package of the project in its place
)

// errOther ends the comparison with a copy at the first file that isn't the same.
var errOther = errors.New("another file")

// copies compares the package in the folder at of S, which goes by the pin y and says that it has this version, with those that the base has of it, in any
// folder and by any name.
func (d *diff) copies(at, version string, y pin) (copyState, error) {
	if d.js.folders == nil {
		d.js.folders, d.js.versions = map[string][]string{}, map[[3]string][]string{}
		d.js.unread, d.js.linked = map[string]bool{}, map[string]bool{}
		for i := range d.code[0] {
			if i.eco == "npm" {
				_, name := folder(i.dir)
				d.js.folders[name] = append(d.js.folders[name], i.dir)
			}
		}
		for _, dirs := range d.js.folders {
			slices.Sort(dirs)
		}
		for from, to := range d.js.links[0] {
			d.js.linked[leads(from, to)] = true
		}
	}
	own, v, source := ownOf(y)
	names := append(d.js.aliases[own], own)
	slices.Sort(names)
	for _, name := range slices.Compact(names) {
		for _, from := range d.js.folders[name] {
			d.noteCopy(own, from)
		}
		delete(d.js.folders, name)
	}
	delete(d.js.aliases, own)

	if v != "" {
		v = plainVersion(version)
	}
	state, dirs := noCopy, d.js.versions[[3]string{own, v, source}]
	if len(dirs) == 0 && y.hash != "" {
		dirs = d.js.versions[[3]string{own, sameHash, y.hash}]
	}
	if dir, ok := strings.CutPrefix(source, "file:"); ok && d.js.linked[path.Join(path.Dir(y.at), dir)] {
		state = unsureCopy
	}
	for _, from := range dirs[:min(len(dirs), maxCopies)] {
		switch err := d.isCopy(from, at); err {
		case nil:
			return sameCopy, nil
		case errOther:
			state = otherCopy
		default:
			return noCopy, err
		}
	}
	if state == noCopy && d.js.unread[own] || state == otherCopy && d.js.copied < 0 {
		state = unsureCopy
	}
	return state, nil
}

// sameHash stands in js.versions where another key has the version.
const sameHash = "hash"

// ownOf is what a package that goes by the pin p can be a copy by: its own name, and the version and the source of the pin. One from git goes by its commit
// alone, with no name.
func ownOf(p pin) (own, version, source string) {
	if commit := p.commit(); commit != "" {
		return "", "", commit
	}
	own, p.version = depcheck.Own(p.version)
	version, source = p.split()
	return cmp.Or(own, p.name), version, source
}

// noteCopy puts the package in the folder from of the base into js.versions. own is a name that it can have. A link in the place of a package is none. One that
// came in the archive of another package or that a build made doesn't count, because it can have less files there than in its own.
//
// It stands there by the version of its package.json and its source. A pin of S that has no version finds it by the source alone, and one from another address
// by the hash. But npm's pin for the folder can have a version that isn't installed yet.
func (d *diff) noteCopy(own, from string) {
	m, pins := d.manifest(0, from), d.allPins(0, from)
	version := plainVersion(m.Version)
	switch {
	case m.unread:
		d.js.unread[own] = true
		return
	case !m.ok || len(pins) == 0 && around(from) != "" || d.isBrought(0, from) || d.isOutput(from):
		return
	case len(pins) == 0:
		_, name := folder(from)
		pins = []pin{{name: name, version: version}}
	}
	for _, p := range pins {
		own, v, source := ownOf(p)
		keys := [][3]string{{own, version, source}, {own, "", source}}
		if v == "" || plainVersion(v) == version {
			keys = append(keys, [3]string{own, sameHash, p.hash})
		}
		for _, key := range keys {
			if dirs := d.js.versions[key]; len(dirs) == 0 || dirs[len(dirs)-1] != from {
				d.js.versions[key] = append(dirs, from)
			}
		}
	}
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
		n, t, in, other := b, 1, at, from
		if b == nil {
			n, t, in, other = a, 0, from, at
		}
		if n.Dir {
			return nil
		}
		rel, link := path.Join(in, n.Rel), isLink(n)
		p, tree, _ := d.venvs.Of(d.roots[t], rel, false, link)
		if isTie(p, tree, rel, link) {
			return nil // the tool made it (jsPackages)
		}
		twin := id{eco: "npm", dir: other + strings.TrimPrefix(p.Dir, in)}
		if d.home(p.Dir) != in && (d.code[1-t][twin] == 0 || d.home(twin.dir) != other) {
			return nil // it is of another package, in a node_modules/ of this one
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
