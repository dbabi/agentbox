// Package depdiff compares the installed packages and the lockfiles of two trees, and sorts what changed into the classes of the
// dependency report (ARCHITECTURE.md §7 "Dependency report", #35). "agentbox depcheck" is it, in a sandbox, because a task wrote
// every byte that it reads. So the report is only a claim: rootd checks it against its own list of the changed files.
//
// Two rules hold wherever a task could have made two files disagree. A package whose files changed counts as one whose version is the
// same if any list of the snapshot still gives it a version that a list of the base gives it: so a second lockfile, nearer to the
// package, hides nothing. But a module that the snapshot's modules.txt names goes by modules.txt alone, because a go.mod can require
// another version than vendor/ has. A Python package goes by one lockfile too (pyLocks.of), because a requirements.txt beside a uv.lock is
// often an old one. And what no list names goes by its directory: beside packages that a list names, it is no new one, but drift.
package depdiff

import (
	"archive/zip"
	"cmp"
	"context"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"agentbox/internal/controlpaths"
	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// id is one package: npm's by its folder, go's by the directory of the vendor/ or go.mod and the module, python's by the environment
// and the name, or by its directory if no list has it. An environment itself has no name. file is for a file that is no package's:
// its item is its own, and dir its path.
type id struct {
	eco, dir, name string
	file           bool
}

// at is where i is in a tree of files.
func (i id) at() string {
	if i.eco == "go" && !i.file {
		return path.Join(i.dir, "vendor", i.name)
	}
	return i.dir
}

// verb is how a file changed.
type verb int

const (
	added verb = iota
	changed
	deleted
)

// change is a changed file of a package.
type change struct {
	path     string
	verb     verb
	was, now fs.FileMode // in the base and in S, 0 for none
	zip      zipState
	to       string // of a link that only ties packages (js.go): where it leads
}

// pkg is a package with changed files. dirs are itself, and the packages that their directories say.
type pkg struct {
	id
	files []change
	dirs  map[id]bool

	// of one that goes by its name and version (js.go)
	tied bool // no file of it changed: these are links and scripts that lead to it
	odd  bool // a link or a script of it says more than the lists and the package.json files do
}

// diff is one comparison. Index 0 is the base and 1 is S.
type diff struct {
	l     *wsfs.Limit
	trees [2]string
	roots [2]controlpaths.Roots
	venvs depreport.Venvs
	zips  zips
	lists
	js js

	pkgs   map[id]*pkg
	code   [2]map[id]int      // how many files a package has
	given  map[id]int         // how many of a package of the base are still there, and are another one's by a list of S
	goDirs [2]map[string]bool // the directories below a vendor/ with a Go file
	named  map[string]bool    // of those in S, the packages that its modules.txt names
	goCode [2]map[id]bool     // the modules with one, in the base one that is no link
	locks  map[string]bool    // the lockfiles that changed
	tools  []change           // the lists of npm and go that did
	above  map[string]bool    // the directories above each other changed file of a tree
	direct map[id]bool        // the modules that the project's own Go files import
	source int64              // of these files, the bytes still to read

	high, routine []depreport.Item
	said          map[id]bool        // the packages with an item
	told          map[id]*pin        // the pin that the item of a package's files is for
	went          map[id]bool        // those with an entry that their files are gone, which says nothing of a pin that S has
	moved         map[string]bool    // the directories where a pin of go's changed
	hashes        map[[3]string]bool // the workspace or the directory of a go.sum, a module there, and a hash of it that an item is for
	inVendor      map[[2]string]bool // the directory of a vendor/, and a module there with another hash or none that an item is for

	goes map[[3]string]string // the Go version of each module that was compared with its zip, by the directory, its "path version" and its hash
}

// maxImports is what one run reads of each Go file of the project.
const maxImports = 64 << 10

// maxSource is what it reads of all of them together. A var: a test lowers it.
var maxSource int64 = 1 << 30

// Report compares the tree at the directory snapshot with the one at base. cache holds the Go modules that the proxy keeps for the
// agent, in blobs/. The report's own names of the two trees are empty.
func Report(base, snapshot, cache string) (*depreport.Report, error) {
	d := &diff{l: &wsfs.Limit{Ctx: context.Background(), Entries: wsfs.MaxEntries}, trees: [2]string{base, snapshot}, venvs: depreport.Venvs{},
		pkgs: map[id]*pkg{}, code: [2]map[id]int{{}, {}}, given: map[id]int{}, goDirs: [2]map[string]bool{{}, {}}, named: map[string]bool{}, goCode: [2]map[id]bool{{}, {}}, locks: map[string]bool{},
		above: map[string]bool{}, direct: map[id]bool{}, source: maxSource, said: map[id]bool{}, told: map[id]*pin{}, went: map[id]bool{}, moved: map[string]bool{}, hashes: map[[3]string]bool{}, inVendor: map[[2]string]bool{}, goes: map[[3]string]string{}}
	if cache != "" {
		d.zips.dir = path.Join(cache, "blobs")
	}
	for t, dir := range d.trees {
		roots, err := controlpaths.FindRootsIn(d.l, dir, func(string, int) error { return nil })
		if err != nil {
			return nil, err
		}
		d.roots[t] = roots
		for _, v := range roots.Venvs {
			d.venvs[v] = true
		}
	}
	if err := d.readLists(); err != nil {
		return nil, err
	}
	d.jsDirs()
	if _, err := treediff.InStep(treediff.Nodes(d.l, base, d.see(0)), treediff.Nodes(d.l, snapshot, d.see(1)), d.differs); err != nil {
		return nil, err
	}
	if err := d.goNames(); err != nil {
		return nil, err
	}
	if len(d.js.dirs) > 0 {
		d.jsPins()
		d.jsPackages()
	}
	if err := cmp.Or(d.packages(), d.js.err); err != nil {
		return nil, err
	}
	if err := d.toolLists(); err != nil {
		return nil, err
	}
	d.otherSums()
	d.pinsAlone()
	d.requests()
	d.replaces()
	d.lockfiles()
	r := depreport.New("", "", d.high)
	r.By = "depcheck"
	slices.SortFunc(r.High, depreport.Order)
	slices.SortFunc(d.routine, depreport.Order)
	for _, i := range d.routine {
		if i.Direct {
			r.Routine.Direct = append(r.Routine.Direct, i)
		} else {
			r.Routine.Rest = append(r.Routine.Rest, i)
		}
	}
	r.Routine.Count = int64(len(r.Routine.Rest))
	return r, nil
}

func isLink(n *treediff.Node) bool { return n != nil && n.E.Mode&fs.ModeSymlink != 0 }

// see notes each file of tree t: the package that it is of, and what the project's own Go files import.
func (d *diff) see(t int) func(wsfs.Entry) error {
	return func(e wsfs.Entry) error {
		if e.IsDir() {
			return nil
		}
		link, to := e.Mode&fs.ModeSymlink != 0, ""
		if link {
			var err error
			if to, err = e.Readlink(); err != nil {
				return err
			}
		}
		p, tree, in := d.venvs.Of(d.roots[t], e.Rel, false, link)
		if in {
			if isTie(p, tree, e.Rel, link) && d.byName(p.Dir) {
				switch {
				case link && e.Rel == p.Dir:
					d.js.links[t][e.Rel] = to
				case !link && t == 0 && path.Base(p.Dir) == ".bin":
					d.js.scripts = append(d.js.scripts, e.Rel)
				}
				if err := e.Keep(len(e.Rel) + len(to) + 64); err != nil {
					return err
				}
			}
			i, _ := d.owner(t, p, tree, e.Rel, link, to)
			if d.code[t][i]++; i.eco == "go" && strings.HasSuffix(e.Name, ".go") {
				d.goDirs[t][path.Dir(e.Rel)] = true
				// in S all with such a name is code, since go reads through a link. In the base only a file is: the first one in place of a link is new
				d.goCode[t][i] = d.goCode[t][i] || t == 1 || e.Mode.IsRegular()
			}
			if t == 0 && d.passed(i, p.Eco, tree, e.Rel) {
				d.given[i]++ // until differs finds that S doesn't have it
			}
		}
		if t == 1 && (!in || p.Loose) && e.Mode.IsRegular() && strings.HasSuffix(e.Name, ".go") {
			d.imports(e)
		}
		return nil
	}
}

// imports marks the modules that the Go file e of the project imports. Past the limit, or for a file that can't be read, a module only
// stands further down in the report.
func (d *diff) imports(e wsfs.Entry) {
	if d.source < min(e.Size, maxImports) {
		return
	}
	f, err := e.Open()
	if err != nil {
		return
	}
	defer f.Close()
	b := make([]byte, min(e.Size, maxImports))
	n, _ := f.ReadAt(b, 0)
	d.source -= int64(n)
	pins, _ := depcheck.GoImports(b[:n])
	for _, p := range pins {
		for dir := range parents(e.Rel) {
			for m := p.Name; m != "."; m = path.Dir(m) {
				if d.modules[dir][m] {
					d.direct[id{eco: "go", dir: dir, name: m}] = true
					break
				}
			}
		}
	}
}

// owner is the package that has the file at rel in tree t, by the lists of t, and by its directory if they don't name it, which is dir.
// The file is in the dependency tree at the directory tree, and p is what depreport says of it. to is where a link leads.
func (d *diff) owner(t int, p depreport.Package, tree, rel string, link bool, to string) (i, dir id) {
	if at, rest := d.roots[t].InGit(rel); gitdir.IsGits(rest) {
		rel, link = path.Join(at, "HEAD"), false // where git's own files go, as depreport.Of says
	}
	dir = byDir(p, tree, rel)
	if i, ok := d.listed(t, p.Eco, tree, rel); ok {
		return i, dir
	}
	switch {
	case p.Eco == "npm" && d.byName(p.Dir): // jsPackages looks where a link leads
	case p.Eco == "npm" && link && !path.IsAbs(to): // what a tool made, such as .bin/tsc, is part of what it leads to
		at := path.Join(path.Dir(rel), to)
		if !fs.ValidPath(at) {
			break
		}
		if p, its, in := d.venvs.Of(d.roots[t], at, false, true); in && p.Eco == "npm" {
			i, known := d.listed(t, p.Eco, its, at)
			if !known && p.Dir != its {
				// beside packages that a list names, a link is no part of one where no list names any, and nowhere of what a tool keeps: it is
				// new code there
				i = byDir(p, its, at)
				known = !i.isTools() && (d.listsAt(its) || !d.listsAt(tree))
			}
			if known && i.eco == p.Eco { // no tool makes a link to a file of Python's
				return i, dir
			}
		}
	case p.Eco == "python" && strings.HasSuffix(rel, ".pyc"):
		at, name := path.Split(rel)
		name, _, _ = strings.Cut(name, ".")
		at = path.Join(strings.TrimSuffix(at, "__pycache__/"), name+".py")
		if p, tree, in := d.venvs.Of(d.roots[t], at, false, false); in && p.Eco == "python" {
			if i, ok := d.listed(t, p.Eco, tree, at); ok {
				return i, dir
			}
			return byDir(p, tree, at), dir
		}
	}
	return dir, dir
}

// passed is whether a list of S gives the file at rel, which is of the package i in the base, to another one. eco is that of the tree.
func (d *diff) passed(i id, eco, tree, rel string) bool {
	now, ok := d.listed(1, eco, tree, rel)
	return ok && now != i
}

// byDir is the package that the file at rel is of by its directory. A file of the tree itself is its own item, but for an environment's,
// and so is a .git/ right in the tree.
func byDir(p depreport.Package, tree, rel string) id {
	switch {
	case p.Eco == "python" || p.Eco == "npm" && p.Dir != tree:
		return id{eco: p.Eco, dir: p.Dir}
	case p.Dir != tree:
		return id{eco: "go", dir: path.Dir(tree), name: p.Name}
	}
	if git := strings.Index(rel, "/.git/"); git > 0 {
		rel = rel[:git+len("/.git")]
	}
	return id{eco: p.Eco, dir: rel, file: true}
}

// differs takes a path that isn't the same in the two trees (treediff.InStep). A directory is no package's file.
func (d *diff) differs(a, b *treediff.Node) error {
	n, t, c := b, 1, change{verb: changed}
	switch {
	case a == nil:
		c.verb = added
	case b == nil:
		n, t, c.verb = a, 0, deleted
	}
	if n.Dir {
		return nil
	}
	if c.path = n.Rel; a != nil {
		c.was = a.E.Mode
	}
	if b != nil {
		c.now = b.E.Mode
	}
	if c.verb == changed {
		differ, unknown, err := treediff.Changed(a, b)
		if unknown {
			differ, err = treediff.Same(d.l, d.trees[1], a, b)
			differ = !differ
		}
		if err != nil || !differ {
			return err
		}
	}
	link := isLink(a) || isLink(b)
	p, tree, in := d.venvs.Of(d.roots[t], n.Rel, false, link)
	if d.isLock(t, n.Rel, in && !p.Loose) {
		d.locks[n.Rel] = true
	}
	switch {
	case !in:
		return nil
	case p.IsList(n.Rel):
		d.tools = append(d.tools, c)
		return nil
	}
	for dir := range parents(n.Rel) {
		d.above[dir] = true
	}
	to, _ := n.Target()
	if isTie(p, tree, n.Rel, isLink(n)) && d.byName(p.Dir) {
		if i, ok := d.listed(t, p.Eco, tree, n.Rel); !ok || i.eco == "npm" && !d.isNPMsOwn(n.Rel) { // else npm made it, or pip
			c.to = to
			d.js.ties = append(d.js.ties, c)
			return nil
		}
	}
	i, dir := d.owner(t, p, tree, n.Rel, isLink(n), to)
	if b == nil && d.passed(i, p.Eco, tree, n.Rel) {
		d.given[i]--
	}
	g := d.pkgs[i]
	if g == nil {
		g = &pkg{id: i, dirs: map[id]bool{i: true}}
		d.pkgs[i] = g
	}
	g.files, g.dirs[dir] = append(g.files, c), true
	return nil
}

// compare says of each file of g that S has, all below dir, what the zip of its module has at the same path. found is whether there is a
// zip.
func (d *diff) compare(g *pkg, dir string, p pin) (found bool, err error) {
	z, goes, err := d.zips.find(module(p), p.hash)
	if z == nil {
		return false, err
	}
	defer z.Close()
	d.goes[[3]string{g.dir, module(p), p.hash}] = goes
	entries, prefix := make(map[string]*zip.File, len(z.File)), strings.Replace(module(p), " ", "@", 1)+"/"
	for _, f := range z.File {
		entries[f.Name] = f
	}
	for i := range g.files {
		c := &g.files[i]
		if c.verb == deleted {
			continue
		}
		c.zip = otherZip
		if e := entries[prefix+below(dir, c.path)]; e != nil && c.now.IsRegular() {
			if c.zip, err = d.sameAs(e, c); err != nil {
				return true, err
			}
		}
	}
	return true, nil
}

// sameAs compares the file of S in c with the entry e of a zip.
func (d *diff) sameAs(e *zip.File, c *change) (zipState, error) {
	f, err := wsfs.Open(d.trees[1], c.path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	r, err := e.Open()
	if err != nil {
		return 0, err
	}
	defer r.Close()
	if same, err := treediff.Equal(d.l, d.trees[1], c.path, f, r); !same {
		return otherZip, err
	}
	state := sameZip
	if f.Links != 1 || c.now&^c.was&(0o111|fs.ModeSetuid|fs.ModeSetgid) != 0 {
		state = oddFile
	}
	return state, f.Attrs(d.trees[1], c.path, func(string, []byte) error {
		state = oddFile
		return nil
	})
}

// parents are the directories above the path rel, the nearest first and "." last.
func parents(rel string) func(func(string) bool) {
	return func(yield func(string) bool) {
		for rel != "." {
			if rel = rel[:max(strings.LastIndexByte(rel, '/'), 0)]; rel == "" { // path.Dir reads all of it each time, and it can be 256 deep
				rel = "."
			}
			if !yield(rel) {
				return
			}
		}
	}
}

// below is rel as a path from dir, which is above it.
func below(dir, rel string) string {
	rest, _ := controlpaths.Under(rel, dir)
	return rest
}

// reURL is a URL's user and password.
var reURL = regexp.MustCompile(`://[^/?#\\\s]*@`)

// shown is a version as the report has it.
func shown(v string) string { return depreport.Shown(reURL.ReplaceAllLiteralString(v, "://***@")) }
