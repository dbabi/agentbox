package depdiff

import (
	"bytes"
	goversion "go/version"
	"maps"
	"path"
	"slices"
	"strings"

	"agentbox/internal/depcheck"
	"agentbox/internal/depreport"
	"agentbox/internal/wsfs"
)

// equal is whether the pin y of S is the pin x of the base. The hash decides if both have one. A hash that only the base lacks is no
// change, and for a Python package, which can have several files, neither is one that only S lacks. But a line that includes a file is
// another one once nobody can read that file.
func equal(x, y pin) bool {
	if x.hash != "" && x.hash == y.hash {
		return true
	}
	python := x.eco == "python"
	return x.name == y.name && (x.version == y.version || keyOf(x) == keyOf(y)) &&
		(x.hash == "" || y.unsure || python && within(y.hash, x.hash)) && (y.followed || !x.followed)
}

// sameVersion is whether v and w are one version of a package, each in some form.
func sameVersion(eco, v, w string) bool { return depcheck.Key(eco, v) == depcheck.Key(eco, w) }

// ofTree are those of a package's pins that the list of its dependency tree gives, or all if it gives none.
func ofTree(pins []pin) []pin {
	if n := slices.IndexFunc(pins, func(p pin) bool { return p.at != "" }); n > 0 {
		return pins[:n]
	}
	return pins
}

// ofFiles are those that lockfiles give, or all if they give none. For go that is the one go.mod in its directory.
func ofFiles(pins []pin) []pin {
	return pins[max(0, slices.IndexFunc(pins, func(p pin) bool { return p.at != "" })):]
}

// installs are the pins of a package in the base and in S that go with its files. If S has a modules.txt that names a module, only such
// files count: a go.mod can require another version than its vendor/ has, in a workspace or until the next "go mod vendor".
func installs(base, now []pin) (was, is []pin) {
	if len(now) == 0 || now[0].at != "" {
		return base, now
	}
	return ofTree(base), ofTree(now)
}

// before is what y, one of the pins now of a package in S, was in the base, which has the pins base: the one with the same version, or else
// that of the same file, or else the first. It is nil if there is none, or if y is new in a go.mod, S's modules.txt has the module, and y
// names no source.
func before(base, now []pin, y pin) *pin {
	if y.at == "" {
		base = ofTree(base)
	}
	version, source := depcheck.Split(y.version)
	at := slices.IndexFunc(base, func(x pin) bool {
		v, _ := depcheck.Split(x.version)
		return x.name == y.name && sameVersion(x.eco, v, version)
	})
	if at < 0 {
		at = slices.IndexFunc(base, func(x pin) bool { return x.at == y.at })
	}
	if at < 0 && (len(base) == 0 || y.at != "" && now[0].at == "" && source == "") {
		return nil
	}
	return &base[max(at, 0)]
}

// fault is what is odd about y, a pin of S that the base doesn't have and that was x before; "" for nothing. files is whether files of the
// package changed: then its go.sum needs the hash of these.
func fault(x *pin, y pin, files bool) string {
	if y.followed {
		return "" // the file that it includes has entries of its own
	}
	version, source := y.split()
	ofVenv := y.eco == "python" && y.at == "" // the pin of a venv itself, or what the name of a .dist-info says
	v, s := "", ""
	if x != nil {
		if v, s = x.split(); ofVenv && source == "" {
			s = "" // that name doesn't say where the package is from
		}
		switch {
		case x.name != y.name || s != source:
			return depreport.OtherSource
		case y.hash != "" && !x.loose && !y.loose && sameVersion(y.eco, v, version): // x has a hash too, or y would be x
			return depreport.OtherHash
		}
	}
	if y.hash == "" && !y.unsure && !y.known && (files || !y.noZip) && needsHash(x, y) {
		return depreport.NoHash
	}
	// without a version there is no order. But if a line that takes more than one has a hash now, that can be the hash of an older one. A venv's
	// own version has no order either: it can have another form than a package's. bun.lock has no version of a package from an address of its own
	if x == nil || v == "" || version == "" && (y.hash == "" || y.eco == "npm" && !isNPMs(y.at)) || ofVenv && source != "" {
		return ""
	}
	switch order, ok := depcheck.Compare(y.eco, v, version); {
	case !ok:
		return depreport.NoOrder
	case order > 0 && (source != "bundled" || isNPMs(x.at) == isNPMs(y.at)): // npm has the version in the archive, and bun the one that it would fetch
		return depreport.Downgrade
	}
	return ""
}

// needsHash is whether it is odd that the pin y, which was x before, has no hash. Most requirements files have none at all. But if one line
// has a hash, each of them needs one.
func needsHash(x *pin, y pin) bool {
	if y.pip {
		return y.hashes || x != nil && x.hash != ""
	}
	return depcheck.NeedsHash(depcheck.Pin{Eco: y.eco, Version: y.version})
}

// faults looks for something odd about the pins that go with the files of a package and that the base has none of, and gives the first
// one: why, what it was before, and the pin itself. If nothing is odd, x and y are of the first of these pins, or nil if the base has all.
func faults(base, now []pin) (why string, x, y *pin) {
	was, is := installs(base, now)
	for i := range is {
		if slices.ContainsFunc(was, func(x pin) bool { return equal(x, is[i]) }) {
			continue
		}
		b := before(base, now, is[i])
		if f := fault(b, is[i], true); f != "" {
			return f, b, &is[i]
		}
		if y == nil {
			x, y = b, &is[i]
		}
	}
	return "", x, y
}

// goNames marks the packages that the modules.txt of each vendor/ with a changed file names in S.
func (d *diff) goNames() error {
	for _, f := range d.sortedFiles(1, "modules.txt") {
		vendor := path.Dir(f.path)
		if f.why != "" || !d.above[vendor] {
			continue
		}
		b, err := wsfs.ReadFile(d.trees[1], f.path, depcheck.MaxFile)
		if err != nil {
			return err
		}
		for name := range depcheck.GoPackages(b) {
			if at := path.Join(vendor, name); d.goDirs[1][at] {
				d.named[at] = true
			}
		}
	}
	return nil
}

// packages puts each package with changed files into the first class that fits.
func (d *diff) packages() error {
	for _, i := range d.inOrder() {
		if err := d.pack(d.pkgs[i]); err != nil {
			return err
		}
	}
	return nil
}

// inOrder are the packages with changed files, by their folders. What one run reads of them has limits (js.go), and each run has to spend it on the same.
func (d *diff) inOrder() []id {
	return slices.SortedFunc(maps.Keys(d.pkgs), func(a, b id) int { return strings.Compare(a.dir, b.dir) })
}

// toolLists adds each list of a tool that says what no item of a package does.
func (d *diff) toolLists() error {
	for _, c := range d.tools {
		i, told, odd := id{eco: "npm", dir: c.path, file: true}, d.above[path.Dir(c.path)], false // whether what it lists changed too
		if path.Base(c.path) == "modules.txt" {
			i.eco = "go"
			some, err := d.versions(path.Dir(path.Dir(c.path)))
			if err == nil {
				odd, err = d.goVersions(c.path)
			}
			if err != nil {
				return err
			}
			told = told || some
		} else if c.verb == deleted { // npm makes it again, and the other tools have none
			continue
		}
		switch {
		case odd, !told && c.verb != added:
			d.item(depreport.Drift, depreport.NoLockfile, i, nil, nil, []change{c})
		case !told:
			d.item(depreport.NewCode, depreport.Installed, i, nil, nil, []change{c})
		}
	}
	return nil
}

// versions adds an item for each module of the vendor/ in dir that has code in S in a version in which the base had none, if none of its
// files changed. In the next review a new file of it is routine if it is as in the zip of that version, so this is the last time that
// somebody is asked. some is whether there is one. A version that has only another hash gets its item from otherSums, but goVersions needs the
// Go version of its new zip.
func (d *diff) versions(dir string) (some bool, err error) {
	for name := range d.modules[dir] {
		i := id{eco: "go", dir: dir, name: name}
		base, now := d.pins[0][i], d.pins[1][i]
		if len(now) == 0 || now[0].at != "" || !d.goCode[1][i] || d.goCode[0][i] && kept(base, now) {
			continue
		}
		if _, known := d.goes[[3]string{dir, module(now[0]), now[0].hash}]; !known { // the Go version of its zip
			if _, err := d.compare(&pkg{id: i}, "", now[0]); err != nil {
				return some, err
			}
		}
		if d.said[i] || d.goCode[0][i] && sole(base) && base[0].version == now[0].version {
			continue
		}
		class, why := depreport.NewCode, depreport.NoCode
		if d.goCode[0][i] {
			class = depreport.NewPin
		}
		f, x, y := faults(base, now)
		switch {
		case f != "":
			class, why = depreport.Anomaly, f
		case y == nil: // the base had this version, with no code or beside another one
			x, y = &base[0], &now[0]
		}
		d.item(class, why, i, x, y, nil)
		d.said[i], d.moved[dir], some = true, true, true
	}
	return some, nil
}

// otherSums adds an item for each module with code in a vendor/ whose version stays and whose hash doesn't: the go.sum files have another one
// now, or none. In the next review a hash more is no change, and new files as in the zip with that one are routine, so this is the only time
// that somebody is asked.
func (d *diff) otherSums() {
	for i := range d.goCode[1] {
		why, x, y := faults(d.pins[0][i], d.pins[1][i])
		if x != nil && x.version == y.version && !d.said[i] { // only the hash can differ then
			d.item(depreport.Anomaly, why, i, x, y, nil)
			d.said[i], d.moved[i.dir] = true, true
		}
	}
}

// space is the directory of the vendor/ that go takes for the go.mod or go.sum in dir: that of the workspace around it in S, or its own.
func (d *diff) space(dir string) string {
	for up := range parents(dir + "/go.mod") {
		if d.files[1][path.Join(up, "go.work")] != nil {
			return up
		}
	}
	return dir
}

// goVersions is whether the modules.txt at p has other Go versions than it should. go compiles a package for the one of its module. In a
// project for Go 1.22 or older it takes a package that the file doesn't name too, and compiles it for the newest one that it knows. So odd is
//   - another one for a version of a module than in the base,
//   - another one than in the module's zip, unless the base has this version with this hash: then it said so too,
//   - a package that only one of the two files names, if both trees have code of it,
//   - one of a module that has packages in two versions, or right at the path of another module, because its files have no owner,
//   - one that S has no code of, unless the base's file says the same of it: once the code comes, nobody would compare these versions, and
//   - a file that can't be read, because go reads on where depcheck stops.
func (d *diff) goVersions(p string) (odd bool, err error) {
	vendor := path.Dir(p)
	dir := path.Dir(vendor)
	workspace := false // whether "go work vendor" wrote S's file
	var packages [2]map[string]*depcheck.GoModule
	for t := range packages {
		f := d.files[t][p]
		if f == nil {
			continue
		}
		if f.why != "" {
			return true, nil
		}
		b, err := wsfs.ReadFile(d.trees[t], p, depcheck.MaxFile)
		if err != nil {
			return false, err
		}
		packages[t], workspace = depcheck.GoPackages(b), bytes.HasPrefix(b, []byte("## "))
	}
	for t := range packages {
		for name := range packages[t] {
			if at := path.Join(vendor, name); packages[1-t][name] == nil && d.goDirs[0][at] && d.goDirs[1][at] {
				return true, nil
			}
		}
	}
	old := map[[2]string]string{} // by the module and its version
	for _, m := range packages[0] {
		old[[2]string{m.Name, m.Version}] = m.Go
	}
	noted := true // "go mod vendor" writes no Go versions in a project for Go 1.16 or an older one
	if main := d.files[1][path.Join(dir, "go.mod")]; main != nil && main.why == "" && !workspace {
		noted = goversion.Compare("go"+depcheck.GoVersion(main.text), "go1.17") >= 0
	}
	own := d.owners[1][id{eco: "go", dir: dir}]
	for name, y := range packages[1] {
		x, i := packages[0][name], id{eco: "go", dir: dir, name: y.Name}
		if _, ok := own("vendor/" + name); !ok || !sole(d.pins[1][i]) || !d.goDirs[1][path.Join(vendor, name)] && (x == nil || *x != *y) {
			return true, nil
		}
		before, had := old[[2]string{y.Name, y.Version}]
		if had && (y.Go != before || x != nil && x.Go != y.Go) {
			return true, nil
		}
		pinned := d.pins[1][i][0] // the only one, as sole says
		inZip, known := d.goes[[3]string{dir, module(pinned), pinned.hash}]
		if known && !(had && kept(d.pins[0][i], d.pins[1][i])) && y.Go != inZip && (y.Go != depcheck.DefaultGo || noted) {
			return true, nil
		}
	}
	return false, nil
}

func (d *diff) pack(g *pkg) error {
	if d.isJS(g.id) {
		return d.packJS(g)
	}
	base, now := d.pins[0][g.id], d.pins[1][g.id]
	isModule := g.eco == "go" && !g.file
	had, less, lost := d.goCode[0][g.id], true, 0 // the base has code of it, nothing of it is new, and how many files are gone
	for i := range g.dirs {
		had = had || !isModule && d.code[0][i] > 0
	}
	for _, c := range g.files {
		had, less = had || c.verb != added && (!isModule || c.was.IsRegular()), less && c.verb == deleted
		if c.verb == deleted {
			lost++
		}
	}
	gone := d.code[1][g.id] == 0 && lost == d.code[0][g.id]
	var x, y *pin // of the base and of S
	same := false
	was, is := installs(base, now)
	for i := 0; i < len(is) && !same; i++ {
		if j := slices.IndexFunc(was, func(x pin) bool { return equal(x, is[i]) }); j >= 0 {
			x, y, same = &was[j], &is[i], true
		}
	}
	moved := !same && len(base)+len(now) > 0
	switch {
	case same:
	case len(now) > 0 && !gone:
		y = &now[0]
	case len(base) > 0: // S has no pin of it, or none of its files: so it is still the one that the base has, unless what is left of it is another package's now
		x, y, same = &base[0], &base[0], !less || d.given[g.id] == 0
	}
	if g.eco == "go" && (moved || same && x.hash != y.hash) {
		d.moved[g.dir] = true
	}
	zip := false
	if g.eco == "go" && !less && y != nil {
		var err error
		if zip, err = d.compare(g, g.at(), *y); err != nil {
			return err
		}
	}

	// what is routine: a file that a cached zip vouches for, of a module that the modules.txt of both trees has in this version and no other
	// and that the base has code of, so that a human has seen it, what a tool took from its own files, and what went whole: S's lists alone
	// can't say that, because a task can take a package off them. A Go file needs its package in S's modules.txt: go can compile another one for
	// a newer Go version
	verified := d.goCode[0][g.id] && kept(base, now)
	var files, ok []change
	for _, c := range g.files {
		if verified && c.zip == sameZip && (path.Ext(c.path) != ".go" || d.named[path.Dir(c.path)]) || c.verb == deleted && (gone || g.isTools() || g.eco == "go" && same && d.dropped(g, c.path)) {
			ok = append(ok, c)
		} else {
			files = append(files, c)
		}
	}
	if len(ok) > 0 {
		why := depreport.Removed
		if slices.ContainsFunc(ok, func(c change) bool { return c.verb != deleted }) {
			why = depreport.SameZip
		}
		d.item("", why, g.id, x, y, ok)
		d.went[g.id] = gone
	}
	if len(files) == 0 {
		return nil
	}

	other := slices.ContainsFunc(files, func(c change) bool { return c.zip == otherZip })
	class, why := depreport.NewCode, depreport.Installed
	if !slices.ContainsFunc(files, func(c change) bool { return c.zip != sameZip }) {
		why = depreport.InstalledZip
	}
	switch {
	case g.isTools():
	case y == nil && had || len(now) == 0 && !had && d.stray(g):
		class, why = depreport.Drift, depreport.NoLockfile
	case same && had:
		class, why = depreport.Drift, depreport.SameVersion
		switch {
		case g.eco != "go" || less || y.hash == "":
		case x.hash == "":
			why = depreport.NewHash
		case !zip:
			why = depreport.NoZip
		case other:
			why = depreport.ZipDiffers
		}
	case same:
		if other {
			class, why = depreport.Drift, depreport.ZipDiffers
		}
	default:
		if had {
			class, why = depreport.NewPin, depreport.Upgraded
		}
		if f, b, n := faults(base, now); n != nil {
			if x, y = b, n; f != "" {
				class, why = depreport.Anomaly, f
			}
		}
	}
	d.item(class, why, g.id, x, y, files)
	d.said[g.id], d.told[g.id] = true, y
	return nil
}

// isTools is whether i is what a tool keeps in a node_modules/ under a name with a dot, such as .vite/. That is no package: npm takes no such
// name. It has other code on each normal day. But npm runs what is in .bin/, pnpm what is in .hooks/, and git what a config in .git/ says.
func (i id) isTools() bool {
	_, name := folder(i.dir)
	return strings.HasPrefix(name, ".") && !strings.Contains(name, "/") && name != ".bin" && name != ".hooks" && name != ".git"
}

// stray is whether g, which no list of S names and of which the base has no code, isn't just a new package: a list names others beside it, the
// base has code in its place that a list gives to another one, or it is a file right in a node_modules/ that the base has, where npm puts none.
func (d *diff) stray(g *pkg) bool {
	in := path.Dir(g.dir)
	if !d.inBase(g.at()) && !d.listsAt(g.at()) && !(g.file && path.Base(in) == "node_modules" && d.inBase(in)) {
		return false
	}
	return slices.ContainsFunc(g.files, func(c change) bool { return !d.shared(c.path) })
}

// listsAt is whether a list names packages in a dependency tree at rel, or in one around it. What a tool keeps is part of none, so pnpm's
// trees below .pnpm/ go by themselves. But a RECORD names each file of its package.
func (d *diff) listsAt(rel string) bool {
	for dir := range parents(path.Join(rel, "x")) {
		if d.tracked[dir] {
			return true
		}
		if (id{dir: dir}).isTools() && !strings.Contains(dir, "/site-packages/") {
			return false
		}
	}
	return false
}

// inBase is whether the base has something at rel, or nobody can say that it hasn't.
func (d *diff) inBase(rel string) bool {
	_, err := wsfs.Lstat(d.trees[0], rel)
	return !isMissing(err)
}

// sole is whether these pins of a package have one from the list of its dependency tree, and only one. Those come first.
func sole(pins []pin) bool {
	return len(pins) > 0 && pins[0].at == "" && (len(pins) == 1 || pins[1].at != "")
}

// kept is whether the modules.txt of both trees has a module in one version only, the same one with the same hash.
func kept(base, now []pin) bool {
	return sole(base) && sole(now) && base[0].version == now[0].version && base[0].hash == now[0].hash
}

// dropped is whether the Go package that the file at p was part of, one of the module g, is gone from S. A package can embed what lies
// below its directory, so that is the nearest one in which the base has a Go file.
func (d *diff) dropped(g *pkg, p string) bool {
	module := g.at()
	if p == module {
		return false // a link in its place
	}
	for dir := range parents(p) {
		if d.goDirs[0][dir] || dir == module {
			return !d.goDirs[1][dir]
		}
	}
	return false
}

// item adds an item, or a routine entry if class is "", with the pin x of the base and y of S, each of which can be nil.
func (d *diff) item(class, why string, i id, x, y *pin, files []change) {
	name, dir := i.name, i.dir
	switch {
	case i.eco == "go" && !i.file:
		dir = path.Join(dir, "vendor", name)
	case i.eco == "npm" && !i.file && name == "":
		_, name = folder(dir)
	case name == "":
		name = path.Base(dir)
	}
	it := depreport.Item{Class: class, Why: why, Eco: i.eco, Direct: d.isDirect(i) || y != nil && y.direct}
	if y == nil {
		y = x
	}
	if y != nil {
		if i.eco == "npm" { // the folder of an alias has another name
			name = y.name
		}
		it.Version = shown(y.version)
		if x != nil && x.version != y.version {
			it.From = shown(x.version)
		}
		if len(files) == 0 && y.at != "" {
			dir = y.at
		}
		if i.eco == "go" && (why == depreport.OtherHash || why == depreport.NoHash) {
			for _, h := range strings.Fields(y.hash) {
				d.hashes[[3]string{d.space(i.dir), module(*y), h}] = true
			}
			if y.at == "" {
				d.inVendor[[2]string{i.dir, module(*y)}] = true
			}
		}
	}
	it.Name, it.Dir = shown(name), depreport.Shown(dir) // a line of a requirements file can have an address as its name
	var n [3]int64
	for _, c := range files {
		if n[c.verb]++; class != "" {
			it.Paths = append(it.Paths, depreport.Shown(c.path))
		}
	}
	slices.Sort(it.Paths)
	it.Added, it.Changed, it.Deleted, it.Files = n[added], n[changed], n[deleted], int64(len(files))
	if class == "" {
		d.routine = append(d.routine, it)
	} else {
		d.high = append(d.high, it)
	}
}

// folder splits the folder of an npm package into the directory with its node_modules and its name there, "" if it is in none.
func folder(at string) (dir, name string) {
	i := strings.LastIndex("/"+at, "/node_modules/")
	if i < 0 {
		return at, ""
	}
	return path.Clean(at[:max(i-1, 0)]), at[i+len("node_modules/"):]
}

// isDirect is whether the project itself names i: a module that its Go files import, or a name in the package.json beside a lockfile.
func (d *diff) isDirect(i id) bool {
	switch {
	case i.eco == "npm" && i.name != "":
		return d.names[i.dir][i.name]
	case i.eco == "npm":
		dir, name := folder(i.dir)
		if top, in := folder(dir); strings.HasPrefix(in, ".") { // an entry of a store: which one the project uses is what its link says
			link := path.Join(top, "node_modules", name)
			return d.names[top][name] && path.Join(path.Dir(link), d.js.links[1][link]) == i.dir
		}
		return d.names[dir][name]
	}
	return d.direct[i]
}

// alone adds the entry of a new or changed pin y with no changed file. base and now are the pins of the same package in the two trees.
func (d *diff) alone(i id, base, now []pin, y pin) {
	x := before(base, now, y)
	if i.eco == "go" && x != nil && x.version == y.version && d.inVendor[[2]string{d.space(i.dir), module(y)}] {
		d.moved[i.dir] = true
		return // the item of its code says it
	}
	class, why := depreport.Anomaly, fault(x, y, false)
	if _, source := depcheck.Split(y.version); why == "" && source == "bundled" {
		class, why = depreport.NewPin, depreport.Bundled // that it comes with another package is only the lockfile's word (#993)
	} else if why == "" {
		class, why = "", depreport.NoCode
	}
	d.item(class, why, i, x, &y, nil)
	if i.eco == "go" {
		d.moved[i.dir] = true
	}
}

// pinsAlone adds an entry for each pin of a lockfile of npm or go that is new, changed or gone, unless the item of its package is for this
// pin. What a go.mod says is compared with what it said before, and not with the vendor/ beside it, which in a workspace can have another
// version.
func (d *diff) pinsAlone() {
	for i, now := range d.pins[1] {
		if i.eco == "python" {
			continue // compareLock
		}
		base, seen := ofFiles(d.pins[0][i]), map[pin]bool{} // two lockfiles can have one pin
		told := ofTree(now)
		if y := d.told[i]; y != nil && y.at != "" { // no list of the tree has it, and two lockfiles can have two pins
			told = []pin{*y}
		}
		for _, y := range now {
			key := y
			key.at = ""
			is := func(x pin) bool { return equal(x, y) }
			if y.at == "" || seen[key] || slices.ContainsFunc(base, is) || d.said[i] && slices.ContainsFunc(told, is) {
				continue
			}
			seen[key] = true
			was := base
			if i.eco == "npm" && d.from(y.at) != y.at { // the base has another tool's lockfile there
				x, isNew := d.js.fresh[freshKey(byFolder(y, i.dir))]
				if !isNew {
					continue
				}
				if x != nil {
					was = []pin{*byOwn(x)}
				}
			}
			d.alone(i, was, now, y)
		}
	}
	for i, base := range d.pins[0] {
		at := slices.IndexFunc(base, func(p pin) bool { return p.at != "" })
		if i.eco == "python" || at < 0 || len(d.pins[1][i]) > 0 || d.code[1][i] > 0 || d.said[i] || d.went[i] || d.isBroken(base[at]) {
			continue // a package that keeps its code keeps its pin
		}
		d.item("", depreport.Removed, i, &base[at], nil, nil)
		if i.eco == "go" {
			d.moved[i.dir] = true
		}
	}
}

// isBroken is whether S has a lockfile that can't be read in the place of that of p, a pin of the base: then nobody knows what it pins.
func (d *diff) isBroken(p pin) bool {
	f := d.files[1][p.at]
	if p.eco == "npm" {
		f = d.npmLock(1, path.Dir(p.at))
	}
	return f != nil && f.why != ""
}

// requests adds an entry for each pin of npm that goes with no folder and is new, changed or gone: what a package asks for by a source of
// its own. If nobody asks for a package from there any more, npm can take the registry's in place of the one that the lockfile still
// has, which is odd (#993). Another tool's lockfile has the package from there, and not who asks for it.
func (d *diff) requests() {
	source := func(version string) string {
		_, version = depcheck.Own(version)
		_, s := depcheck.Split(version)
		s, _, _ = strings.Cut(s, " for ")
		return s
	}
	asked := [2]map[[3]string]bool{{}, {}} // in the lockfile of a directory, for a name, from a source: by any package of S; and of the base what another tool had
	for _, f := range d.sortedFiles(1, npmLocks...) {
		if from := d.from(f.path); from != f.path {
			for _, l := range d.files[0][from].pins {
				asked[0][[3]string{path.Dir(from), l.Name, source(l.Version)}] = true
			}
		}
	}
	for a, now := range d.asks[1] {
		for _, y := range now {
			from := [3]string{a.dir, a.name, source(y.version)}
			asked[1][from] = true
			if !asked[0][from] && !slices.ContainsFunc(d.asks[0][a], func(x pin) bool { return equal(x, y) }) {
				d.alone(id{eco: "npm", dir: a.dir, name: a.name}, d.asks[0][a], now, y)
			}
		}
	}
	for a, base := range d.asks[0] {
		if len(d.asks[1][a]) > 0 || d.npmLock(1, a.dir) == nil || d.isBroken(base[0]) {
			continue
		}
		for _, x := range base {
			class, why, y := "", depreport.Removed, (*pin)(nil)
			if !asked[1][[3]string{a.dir, a.name, source(x.version)}] {
				if y = d.answer(a); y != nil {
					class, why = depreport.Anomaly, depreport.OtherSource
				}
			}
			d.item(class, why, id{eco: "npm", dir: a.dir, name: a.name}, &x, y, nil)
		}
	}
}

// answer is the pin of the package that npm takes for a in S, or nil if the base has another one there. npm looks in the node_modules of
// the package that asks, then in those above it.
func (d *diff) answer(a ask) *pin {
	for at := path.Clean(a.by); ; at = path.Dir(at) {
		i := id{eco: "npm", dir: path.Join(a.dir, at, "node_modules", a.name)}
		if now := d.pins[1][i]; len(now) > 0 {
			if slices.ContainsFunc(d.pins[0][i], func(x pin) bool { return equal(x, now[0]) }) {
				return &now[0]
			}
			return nil
		}
		if at == "." { // each folder of a lockfile is a path from it
			return nil
		}
	}
}

// replaces adds an entry for each replace of go's that is new or gone, unless the entry of a pin beside it says so. The module can be one
// that another one requires, so its code comes from elsewhere now. If the line is as it was, only another hash of what it leads to is odd,
// unless the item of its code says it: once nothing needs the module, "go mod tidy" takes the hash away and leaves the line.
func (d *diff) replaces() {
	line := func(t int, a ask, like pin) *pin {
		for i, p := range d.swaps[t][a] {
			if p.version == like.version {
				return &d.swaps[t][a][i]
			}
		}
		return nil
	}
	for a, now := range d.swaps[1] {
		for _, y := range now {
			why, x := depreport.OtherSource, line(0, a, y)
			if x != nil {
				why = depreport.OtherHash
			}
			if y.used || x != nil && (y.hash == "" || equal(*x, y) || d.inVendor[[2]string{d.space(a.dir), module(y)}]) {
				continue
			}
			d.item(depreport.Anomaly, why, id{eco: "go", dir: a.dir, name: a.name}, x, &y, nil)
			d.moved[a.dir] = true
		}
	}
	for a, base := range d.swaps[0] {
		for _, x := range base {
			if x.used || d.isBroken(x) || line(1, a, x) != nil {
				continue
			}
			d.item("", depreport.Removed, id{eco: "go", dir: a.dir, name: a.name}, &x, nil, nil)
			d.moved[a.dir] = true
		}
	}
}

// lockfiles adds what a changed lockfile says beside the pins that have an entry: that it can't be read, that it has no reader, another
// hash of go's, another text of npm's, or that its pins are the same. Those of locks.go and js.go have no entry yet.
func (d *diff) lockfiles() {
	told := [2]map[pin]bool{{}, {}} // of Python's packages: the pins that the item of one is for, and those of one that is gone
	for i, y := range d.told {
		if i.eco == "python" && y != nil {
			told[1][*y] = true
		}
	}
	for i, gone := range d.went {
		for _, x := range d.pins[0][i] {
			told[0][x] = told[0][x] || gone && i.eco == "python"
		}
	}
	var goFiles []string
	for _, p := range slices.Sorted(maps.Keys(d.locks)) { // else which go.sum has the item of a hash could change from run to run
		f, i, dir := d.files[1][p], id{eco: "go", dir: p, file: true}, path.Dir(p)
		isNPM, isJS := isNPMs(p), slices.Contains(jsLocks, path.Base(p))
		if isNPM || isJS {
			i.eco = "npm"
		}
		if isNPM {
			if next := d.npmLock(1, dir); f == nil && next != nil && !d.locks[next.path] && d.npmLock(0, dir) == d.files[0][p] {
				f, i.dir = next, next.path // npm goes by this one now, and nobody has compared it yet
			}
		}
		switch {
		case d.pip(p) || path.Base(p) == "uv.lock":
			d.compareLock(p, "python", told)
		case path.Base(p) == "Cargo.lock":
			d.compareLock(p, "cargo", told)
		case f == nil: // it is gone, and the packages keep their pins
		case isJS && f.why == depreport.NoVersion && (d.files[0][p] == nil || d.files[0][p].why == f.why): // yarn 2, say, and it was that before
			d.item(depreport.NewPin, depreport.NoReader, i, nil, nil, nil)
		case f.why != "":
			d.item(depreport.Anomaly, f.why, i, nil, nil, nil)
		case isJS:
			d.compareLock(p, "npm", d.js.told)
		case isNPM && f != d.npmLock(1, dir): // npm goes by the one beside it
			d.item("", depreport.SamePins, i, nil, nil, nil)
		case isNPM && d.from(p) != p: // the base has another tool's lockfile there
			if !slices.ContainsFunc(d.pairs(d.from(p), p, "npm"), func(q pair) bool { return q.now != nil }) {
				d.item("", depreport.SamePins, i, nil, nil, nil)
			}
		case isNPM:
			if d.otherText(dir, d.npmLock(0, dir), f) {
				d.item(depreport.NewPin, depreport.OtherText, i, nil, nil, nil)
			}
		default:
			goFiles = append(goFiles, p)
			d.otherHashes(dir, f)
		}
	}
	for _, p := range goFiles {
		if !d.moved[path.Dir(p)] {
			d.item("", depreport.SamePins, id{eco: "go", dir: p, file: true}, nil, nil, nil)
		}
	}
}

// otherHashes adds each version in the go.sum f of S that has another hash than in the base, whether something requires it or not, unless
// its workspace has an item for this very hash already.
func (d *diff) otherHashes(dir string, f *file) {
	other := func(line string) bool {
		old, _ := d.goHash(0, dir, line)
		return old != "" && f.hashes[line] != "" && !slices.Contains(strings.Fields(old), f.hashes[line])
	}
	space := d.space(dir)
	for line, hash := range f.hashes {
		if !other(line) {
			continue
		}
		d.moved[dir] = true
		m, ofMod := strings.CutSuffix(line, "/go.mod")
		if ofMod && other(m) || d.hashes[[3]string{space, m, hash}] {
			continue // the hash of the zip says it for both lines
		}
		name, version, _ := strings.Cut(m, " ")
		d.item(depreport.Anomaly, depreport.OtherHash, id{eco: "go", dir: dir, name: name}, nil, &pin{name: name, version: version, hash: hash, at: f.path}, nil)
	}
}

// otherText is whether the npm lockfile now of S says something that was, that of the same directory in the base, doesn't, and that no
// entry of a pin tells (#993): npm goes by more of it than its pins (depcheck.NPMRest).
func (d *diff) otherText(dir string, was, now *file) bool {
	if was == nil || was.why != "" || bytes.Equal(was.text, now.text) {
		return false // each pin of it is a new one, or it is as it was
	}
	folders, names := map[string]bool{}, map[string]bool{} // of the pins that have an entry
	var links []string
	tell := func(p depcheck.Pin) {
		if p.File == "" {
			names[p.Name] = true
			return
		}
		at := path.Clean(p.File)
		_, name := folder(at)
		folders[at], names[name] = true, true
		if _, source := depcheck.Split(p.Version); strings.HasPrefix(source, "file:") {
			links = append(links, strings.TrimPrefix(source, "file:"))
		}
	}
	type key struct{ file, name, version string }
	of := func(p depcheck.Pin) key {
		if p.File != "" {
			return key{file: p.File}
		}
		return key{"", p.Name, p.Version}
	}
	old := make(map[key]depcheck.Pin, len(was.pins))
	for _, p := range was.pins {
		old[of(p)] = p
	}
	for _, p := range now.pins {
		x := old[of(p)]
		if delete(old, of(p)); x == p {
			continue
		}
		if equal(pin{name: x.Name, version: x.Version, hash: x.Hash}, pin{name: p.Name, version: p.Version, hash: p.Hash}) {
			return true // such as another address with the same hash
		}
		tell(p)
	}
	for _, p := range old {
		if i := (id{eco: "npm", dir: path.Join(dir, p.File)}); d.code[1][i] > 0 && !d.said[i] {
			return true // it has no pin any more, and its code is still there
		}
		tell(p)
	}

	var rest [2]map[[2]string]string
	var has [2]map[string]bool // the folders with an entry
	for t, f := range []*file{was, now} {
		var err error
		if rest[t], err = depcheck.NPMRest(f.text); err != nil {
			return true
		}
		has[t] = map[string]bool{}
		for at := range rest[t] {
			has[t][at[0]] = true
		}
	}
	for _, to := range links { // the entry of a workspace comes and goes with the link to it
		if to = path.Clean(to); !has[0][to] || !has[1][to] {
			folders[to] = true
		}
	}
	for _, r := range rest {
		for at := range r {
			if rest[0][at] != rest[1][at] && !folders[at[0]] && !names[at[1]] {
				return true
			}
		}
	}
	return len(names) == 0
}
