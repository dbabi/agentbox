package depdiff

import (
	"cmp"
	"errors"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strings"

	"agentbox/internal/controlpaths"
	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/gitdir"
	"agentbox/internal/treediff"
	"agentbox/internal/wsfs"
)

// kind is what a file that names packages is for. Each kind has limits of its own, so none can use up what another needs.
type kind int

const (
	lockfile  kind = iota // of the project: what it pins
	installed             // a modules.txt, a RECORD or a pyvenv.cfg: what is in a dependency tree
	project               // the package.json beside a lockfile of npm, yarn, pnpm or bun
	kinds
)

// maxFiles is the most files of each kind that one run reads, in both trees together. A file has at most depcheck.MaxFile.
const maxFiles = 2000

// room is what is left of it.
type room struct {
	files int
	bytes int64
	pins  int
}

// maxBytes is the most that these files can have together, and maxPins the most pins, which would take some 500 MB. Vars: a test lowers them.
var (
	maxBytes int64 = 64 << 20
	maxPins        = 1_000_000
)

// file is one of them, in one tree. why is why it can't be read, "" if it was.
type file struct {
	path, meta string
	kind       kind
	mode       fs.FileMode
	size       int64
	read       func([]byte) ([]depcheck.Pin, error) // nil once it was read
	pip        bool                                 // a requirements file, by its name or because another one includes it

	why    string
	text   []byte // of a lockfile
	pins   []depcheck.Pin
	hashes map[string]string // of a go.sum, in place of its pins: by "path version"
}

// lists are what these files of the two trees say.
type lists struct {
	files  [2]map[string]*file
	rooms  [kinds]room
	dirs   [2]map[string]string                        // of each requirements file: the directory that its pins count for
	owners [2]map[id]func(string) (depcheck.Pin, bool) // of a directory: what each kind of list there names
	pins   [2]map[id][]pin                             // those of a package, that of the list that is nearest to it first
	asks   [2]map[ask][]pin                            // the pins of npm that have no folder
	swaps  [2]map[ask][]pin                            // the replaces of the go.mod and go.work files
	sums   [2]map[string][]*file                       // of a directory: the files with the hashes for it

	modules map[string]map[string]bool // the modules of each directory with a go.mod or a vendor/, in either tree
	names   map[string]map[string]bool // that the package.json of a directory names, in S
	tracked map[string]bool            // each node_modules/, vendor/ and site-packages/ of which a list of either tree names a package
}

// pin is what a list says of a package.
type pin struct {
	eco, name, version, hash string
	at                       string // the lockfile, "" for the list of a dependency tree
	noZip                    bool   // of go: the module's go.mod has a hash, its files have none
	unsure                   bool   // a file that can have its hash can't be read, or none can have it
	known                    bool   // of S and from git: the lockfile before this one (from) has its commit, by any name, and no hash there either
	used                     bool   // of a replace: a require of its file goes by it, in S one whose pin the base doesn't have, so that it has an entry
	direct                   bool   // of the three files of locks.go: the project names it itself

	// of a line of a requirements file
	pip      bool
	hashes   bool // a line of the file has a hash
	loose    bool // it takes more than one version
	followed bool // it includes a file, and that one was read too
}

// split is a pin's version and its source. A line that takes more than one version has no source for this: what it says is which ones.
func (p pin) split() (version, source string) {
	if p.loose {
		return "", ""
	}
	if source = p.commit(); source != "" {
		return "", source
	}
	return depcheck.Split(p.version)
}

// commit is the source of an npm package from git, and "" for any other pin. The commit in it says which package it is. Its version doesn't count, because
// bun's lockfile has none there, and its own name doesn't, because yarn's has only the one in the project.
func (p pin) commit() string {
	_, of := depcheck.Own(p.version)
	if _, source := depcheck.Split(of); p.eco == "npm" && strings.Contains(source, "#") {
		return source
	}
	return ""
}

// ask names a pin that no folder goes with: what the package in the folder by asks for in the lockfile of dir, or the project itself
// if by is "". For a replace of go's by is the name of its file.
type ask struct{ dir, by, name string }

// Why depcheck's readers refuse a file, as the report says it.
var reasons = map[string]string{"too_large": depreport.TooLarge, "syntax": depreport.NoParse, "version": depreport.NoVersion, "too_many": depreport.TooMany}

// npmLocks are npm's lockfiles. If both are in one directory, npm reads only the first.
var npmLocks = []string{"npm-shrinkwrap.json", "package-lock.json"}

// isLock is whether the file at rel in tree t is a lockfile of the project. in is whether a dependency tree has it.
func (d *diff) isLock(t int, rel string, in bool) bool {
	return d.isOwn(t, rel, in) && (depcheck.Reader(rel) != nil || d.pip(rel))
}

// isOwn is whether the file at rel in tree t is one of the project itself. Git's own aren't: a branch can have the name of a lockfile.
func (d *diff) isOwn(t int, rel string, in bool) bool {
	_, rest := d.roots[t].InGit(rel)
	return !in && !gitdir.IsGits(rest)
}

// readLists finds and reads the files of both trees that name packages.
func (d *diff) readLists() error {
	for t := range 2 {
		d.files[t] = map[string]*file{}
		if err := d.l.Walk(d.trees[t], func(e wsfs.Entry) error { return d.find(t, e) }); err != nil {
			return err
		}
	}
	for k := range kinds {
		paths := map[string]bool{}
		for t := range 2 {
			for p, f := range d.files[t] {
				if f.kind == k {
					paths[p] = true
				}
			}
		}
		d.rooms[k] = room{maxFiles, maxBytes, maxPins}
		if err := d.read(k, paths); err != nil {
			return err
		}
	}
	if err := d.follow(); err != nil {
		return err
	}
	d.modules, d.names, d.tracked = map[string]map[string]bool{}, map[string]map[string]bool{}, map[string]bool{}
	for t := range 2 {
		d.owners[t], d.pins[t], d.asks[t], d.swaps[t], d.sums[t] = map[id]func(string) (depcheck.Pin, bool){}, map[id][]pin{}, map[ask][]pin{}, map[ask][]pin{}, map[string][]*file{}
		d.npmPins(t)
		d.goPins(t)
		d.pythonPins(t)
	}
	for p, f := range d.files[1] {
		if f.kind == project {
			names := map[string]bool{}
			for _, p := range f.pins {
				names[p.Name] = true
			}
			d.names[path.Dir(p)] = names
		}
	}
	return nil
}

// find keeps e if it names packages.
func (d *diff) find(t int, e wsfs.Entry) error {
	if e.IsDir() {
		return nil
	}
	f := &file{path: e.Rel, mode: e.Mode, size: e.Size}
	p, tree, in := d.venvs.Of(d.roots[t], e.Rel, false, e.Mode&fs.ModeSymlink != 0)
	in = in && !p.Loose
	switch name := path.Base(e.Rel); {
	case d.isLock(t, e.Rel, in):
		f.read, f.pip = depcheck.Reader(e.Rel), depcheck.IsRequirements(e.Rel)
	case name == "package.json" && t == 1 && !in:
		dir := path.Dir(e.Rel)
		if d.npmLock(1, dir) == nil && d.npmLock(0, dir) == nil && !slices.ContainsFunc(jsLocks, func(lock string) bool { // a walk comes to npm's before
			_, err := wsfs.Lstat(d.trees[1], path.Join(dir, lock))
			return err == nil
		}) {
			return nil
		}
		f.kind, f.read = project, depcheck.PackageJSON
	case p.IsList(e.Rel) && p.Eco == "go":
		f.kind, f.read = installed, depcheck.ModulesTxt
	case p.Eco == "python" && name == "RECORD" && strings.HasSuffix(path.Dir(e.Rel), ".dist-info"):
		f.kind, f.read = installed, func(b []byte) ([]depcheck.Pin, error) { return depcheck.Record(below(tree, e.Rel), b) }
	case p.Eco == "python" && e.Rel == path.Join(tree, "pyvenv.cfg"):
		f.kind, f.read = installed, depcheck.PyVenv
	default:
		return nil
	}
	n, err := treediff.NodeOf(e)
	if err != nil {
		return err
	}
	f.meta, d.files[t][e.Rel] = n.Meta, f
	return e.Keep(len(f.path) + len(f.meta) + 256)
}

// fromRoot sorts paths, those nearest the root first.
func fromRoot(a, b string) int {
	return cmp.Or(cmp.Compare(strings.Count(a, "/"), strings.Count(b, "/")), cmp.Compare(a, b))
}

// read reads the files of one kind at paths, those nearest the root first, as far as the limits of one run go. A file that is the same in
// both trees is read once. If there is no room for one of the versions of a file, neither counts: with one of them alone, every pin would
// look like a new one. That holds too if they come one after the other, as those of a file that another one includes can.
func (d *diff) read(k kind, paths map[string]bool) error {
	left := &d.rooms[k]
	for _, p := range slices.SortedFunc(maps.Keys(paths), fromRoot) {
		both := [2]*file{d.files[0][p], d.files[1][p]}
		if both[0] != nil && both[1] != nil && both[0].meta == both[1].meta {
			both[0] = nil
		}
		n, size, fits := 0, int64(0), left.pins > 0
		for _, f := range both {
			switch {
			case f == nil || f.read == nil:
			case f.why == depreport.OverLimit:
				fits = false
			case !f.mode.IsRegular():
				f.why = depreport.NotRegular
			case f.size > depcheck.MaxFile:
				f.why = depreport.TooLarge
			default:
				n, size = n+1, size+f.size
			}
		}
		if fits = fits && n <= left.files && size <= left.bytes; fits {
			left.files, left.bytes = left.files-n, left.bytes-size
		}
		for t, f := range both {
			switch {
			case f == nil || f.why != "":
				continue
			case !fits:
				f.why = depreport.OverLimit
				continue
			case f.read == nil:
				continue
			}
			b, err := wsfs.ReadFile(d.trees[t], p, depcheck.MaxFile)
			if err != nil {
				return err
			}
			if k == lockfile {
				f.text = b
			}
			var bad *depcheck.Error
			if f.pins, err = f.read(b); errors.As(err, &bad) {
				f.why = reasons[bad.Reason]
			} else if err != nil {
				return err
			}
			f.read = nil
			if left.pins -= len(f.pins); strings.HasSuffix(p, ".sum") && !f.pip {
				f.hashes = make(map[string]string, len(f.pins))
				for _, l := range f.pins {
					f.hashes[l.Name+" "+l.Version] = l.Hash
				}
				f.pins = nil
			}
		}
		if both[0] == nil && d.files[0][p] != nil {
			d.files[0][p] = both[1]
		}
	}
	return nil
}

// npmLock is the lockfile that npm reads in a directory of tree t, or nil.
func (d *diff) npmLock(t int, dir string) *file {
	for _, name := range npmLocks {
		if f := d.files[t][path.Join(dir, name)]; f != nil {
			return f
		}
	}
	return nil
}

// sortedFiles are the files of tree t with one of names, those furthest from the root first: a package's nearest list is the one that
// counts most. A requirements file can have any name.
func (d *diff) sortedFiles(t int, names ...string) []*file {
	return slices.SortedFunc(func(yield func(*file) bool) {
		for p, f := range d.files[t] {
			if !f.pip && slices.Contains(names, path.Base(p)) && !yield(f) {
				return
			}
		}
	}, func(a, b *file) int {
		return cmp.Or(cmp.Compare(strings.Count(b.path, "/"), strings.Count(a.path, "/")), cmp.Compare(a.path, b.path))
	})
}

// npmPins takes the pins of the lockfiles of npm. One beside a npm-shrinkwrap.json means nothing.
func (d *diff) npmPins(t int) {
	for _, f := range d.sortedFiles(t, npmLocks...) {
		dir := path.Dir(f.path)
		if f != d.npmLock(t, dir) {
			continue
		}
		d.owners[t][id{eco: "npm", dir: dir}] = depcheck.Owners(f.pins)
		for _, p := range f.pins {
			q := pin{eco: "npm", name: p.Name, version: p.Version, hash: p.Hash, at: f.path}
			if p.File != "" {
				i := id{eco: "npm", dir: path.Join(dir, p.File)}
				d.pins[t][i] = append(d.pins[t][i], q)
				above, _ := folder(i.dir)
				d.tracked[path.Join(above, "node_modules")] = true
				continue
			}
			_, source := depcheck.Split(p.Version)
			_, by, _ := strings.Cut(source, " for ")
			a := ask{dir, by, p.Name}
			d.asks[t][a] = append(d.asks[t][a], q)
		}
	}
}

// goPins takes the pins of the modules.txt files, and then those of the go.mod and go.work files. A replace changes the pin of what a
// go.mod requires. The others are pins of their own: which version of a module go takes depends on more than one go.mod.
func (d *diff) goPins(t int) {
	put := func(dir string, p pin) {
		i := id{eco: "go", dir: dir, name: p.name}
		d.pins[t][i] = append(d.pins[t][i], p)
		if d.modules[dir] == nil {
			d.modules[dir] = map[string]bool{}
		}
		d.modules[dir][p.name] = true
	}
	for _, f := range d.sortedFiles(t, "modules.txt") {
		dir := path.Dir(path.Dir(f.path))
		d.owners[t][id{eco: "go", dir: dir}] = depcheck.Owners(f.pins)
		for _, p := range f.pins {
			if p.File == "vendor/"+p.Name+"/" {
				put(dir, d.goPin(t, dir, "", p.Name, p.Version))
				d.tracked[path.Dir(f.path)] = true
			}
		}
	}
	for _, f := range d.sortedFiles(t, "go.mod", "go.work") {
		dir, replaces := path.Dir(f.path), map[string]string{}
		for _, p := range f.pins {
			if version, source := depcheck.Split(p.Version); source != "" {
				replaces[p.Name+" "+version] = p.Version
			}
		}
		used := map[string]bool{}
		for _, p := range f.pins {
			version, source := depcheck.Split(p.Version)
			if source != "" {
				continue
			}
			// line is the replace that it goes by. go takes the one for a version first
			line := ""
			for _, key := range []string{p.Name + " " + version, p.Name + " "} {
				if to, ok := replaces[key]; ok {
					_, source = depcheck.Split(to)
					version, line = version+" => "+source, key
					break
				}
			}
			q := d.goPin(t, dir, f.path, p.Name, version)
			put(dir, q)
			was := ofFiles(d.pins[0][id{eco: "go", dir: dir, name: p.Name}])
			used[line] = used[line] || t == 0 || !slices.ContainsFunc(was, func(x pin) bool { return equal(x, q) })
		}
		for _, p := range f.pins {
			if version, source := depcheck.Split(p.Version); source != "" {
				a, q := ask{dir, path.Base(f.path), p.Name}, d.goPin(t, dir, f.path, p.Name, p.Version)
				q.used = used[p.Name+" "+version]
				d.swaps[t][a] = append(d.swaps[t][a], q)
			}
		}
	}
}

// goPin is a version of a module with its hash, which the module that replaces it has.
func (d *diff) goPin(t int, dir, at, name, version string) pin {
	p := pin{eco: "go", name: name, version: version, at: at}
	if !depcheck.NeedsHash(depcheck.Pin{Eco: "go", Version: version}) {
		return p
	}
	m := module(p)
	p.hash, p.unsure = d.goHash(t, dir, m)
	if p.hash == "" {
		mod, _ := d.goHash(t, dir, m+"/go.mod")
		p.noZip = mod != ""
	}
	return p
}

// module is the one that p's files come from, as a go.sum has it: "path version".
func module(p pin) string {
	version, source := depcheck.Split(p.version)
	if source != "" {
		return source
	}
	return p.name + " " + version
}

// goHash is the hash of a line of the go.sum files for the go.mod or the vendor/ in dir: two of them that differ are both in it. unsure
// is whether one of the files can't be read.
func (d *diff) goHash(t int, dir, line string) (hash string, unsure bool) {
	var hashes []string
	for _, f := range d.sumFiles(t, dir) {
		if f.why != "" {
			unsure = true
		} else if h := f.hashes[line]; h != "" && !slices.Contains(hashes, h) {
			hashes = append(hashes, h)
		}
	}
	slices.Sort(hashes)
	return strings.Join(hashes, " "), unsure
}

// sumFiles are the files with the hashes for dir: its go.sum and go.work.sum, those of the modules below a go.work, and the go.work.sum
// of a workspace around it.
func (d *diff) sumFiles(t int, dir string) []*file {
	if s, ok := d.sums[t][dir]; ok {
		return s
	}
	var fs []*file
	add := func(p string) {
		if f := d.files[t][p]; f != nil {
			fs = append(fs, f)
		}
	}
	add(path.Join(dir, "go.sum"))
	add(path.Join(dir, "go.work.sum"))
	for up := range parents(dir) {
		if d.files[t][path.Join(up, "go.work")] != nil {
			add(path.Join(up, "go.work.sum"))
		}
	}
	if d.files[t][path.Join(dir, "go.work")] != nil {
		for _, f := range d.sortedFiles(t, "go.sum") {
			if _, in := controlpaths.Under(f.path, dir); in {
				add(f.path)
			}
		}
	}
	d.sums[t][dir] = fs
	return fs
}

// pythonPins takes the pins of the packages of each environment, and that of the environment itself. All rows of a RECORD are of one
// package.
func (d *diff) pythonPins(t int) {
	all, lists := map[string][]depcheck.Pin{}, slices.DeleteFunc(d.sortedFiles(t, "RECORD", "pyvenv.cfg"), func(f *file) bool { return len(f.pins) == 0 })
	names := map[string]bool{}
	for _, f := range lists {
		names[f.pins[0].Name] = true
	}
	locks := d.pyLocks(t, names)
	for _, f := range lists {
		_, tree, _ := d.venvs.Of(d.roots[t], f.path, false, false)
		i, p := id{eco: "python", dir: tree}, f.pins[0]
		own := pin{eco: "python", name: p.Name, version: p.Version, unsure: true}
		if path.Base(f.path) != "RECORD" {
			d.pins[t][i] = append(d.pins[t][i], own)
			continue
		}
		i.name, all[tree] = p.Name, append(all[tree], f.pins...)
		d.tracked[path.Dir(path.Dir(f.path))] = true
		if len(d.pins[t][i]) > 0 { // a second RECORD of the package
			d.pins[t][i] = append(d.pins[t][i], own)
			continue
		}
		var base []pin
		if t == 1 {
			base = d.pins[0][i]
		}
		d.pins[t][i] = locks.of(i, own, base)
	}
	for tree, pins := range all {
		d.owners[t][id{eco: "python", dir: tree}] = depcheck.Owners(pins)
	}
}

// records is what the RECORD files of a Python environment of tree t say of the files in the dependency tree at the directory tree, and where that
// environment is. It is nil if they say nothing. A Python package can come with a node_modules/, as nodejs-wheel-binaries does with npm's: that
// is part of the package. But no RECORD says anything of the project's own node_modules/.
func (d *diff) records(t int, eco, tree string) (own func(string) (depcheck.Pin, bool), venv string) {
	switch {
	case eco == "python":
		return d.owners[t][id{eco: eco, dir: tree}], tree
	case eco == "npm" && strings.Contains(tree, "/site-packages/"):
		for dir := range parents(tree) {
			if own := d.owners[t][id{eco: "python", dir: dir}]; own != nil {
				return own, dir
			}
		}
	}
	return nil, ""
}

// shared is whether two packages of a Python environment of S have the file at rel, as the __init__.py of a namespace can be in two RECORD
// files. Then it has no owner.
func (d *diff) shared(rel string) bool {
	p, tree, _ := d.venvs.Of(d.roots[1], rel, false, false)
	own, venv := d.records(1, p.Eco, tree)
	if own == nil {
		return false
	}
	q, ok := own(below(venv, rel))
	return !ok && q.File != ""
}

// listed is the package that has the file at rel in the dependency tree at the directory tree, by the lists of tree t: npm's lockfile
// that is the nearest one to name it, go's modules.txt, and python's RECORD files.
func (d *diff) listed(t int, eco, tree, rel string) (id, bool) {
	switch eco {
	case "npm":
		for dir := range parents(tree) {
			if own := d.owners[t][id{eco: eco, dir: dir}]; own != nil {
				if p, ok := own(below(dir, rel)); ok {
					return id{eco: eco, dir: path.Join(dir, p.File)}, true
				}
			}
		}
	case "go":
		dir := path.Dir(tree)
		if own := d.owners[t][id{eco: eco, dir: dir}]; own != nil {
			if p, ok := own(below(dir, rel)); ok {
				return id{eco: eco, dir: dir, name: p.Name}, true
			}
		}
	}
	if own, venv := d.records(t, eco, tree); own != nil {
		if p, ok := own(below(venv, rel)); ok {
			return id{eco: "python", dir: venv, name: p.Name}, true
		}
	}
	return id{}, false
}
