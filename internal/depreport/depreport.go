// Package depreport is the report of the installed packages that changed in a workspace since the last review of it
// (ARCHITECTURE.md §7 "Dependency report", #955), and says which package a file belongs to. It goes by the file's path, which a
// task wrote: it walks nothing and reads no file. depcheck writes the report in a sandbox and rootd reads it (parse.go, #35).
package depreport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"path"
	"slices"
	"strings"

	"agentbox/internal/controlpaths"
	"agentbox/internal/escape"
	"agentbox/internal/gitdir"
	"agentbox/internal/jcs"
	"agentbox/internal/secrets"
)

// Venvs are the directories with a pyvenv.cfg in either of the two trees that a review compares, "." for the root. So a task that
// deletes a pyvenv.cfg takes no package out of the count.
type Venvs map[string]bool

// Package is one package of a dependency tree, or the tree itself for what is in none of its packages.
type Package struct {
	Eco  string // npm for a node_modules/, go for a vendor/, python for a venv
	Name string
	Dir  string // in the workspace, "." for its root
	// Loose is a venv's file that isn't below its site-packages/. It needn't be an installer's: with one pyvenv.cfg a task makes a
	// venv of a whole project.
	Loose bool
}

// Package is the package that holds the file at rel, if a dependency tree does. link is whether that file is a link, or was one.
//
// The innermost tree owns a file, with two exceptions: a vendor/ in an installed package is part of that package, and so is a venv in
// a node_modules/, in a vendor/ or below the site-packages/ of another. So a pyvenv.cfg that a task writes turns two packages into
// one only if both are in one directory below its site-packages/. .git/ is no tree and holds none: it is part of the directory that
// it is in.
func (v Venvs) Package(rel string, link bool) (Package, bool) {
	p, _, in := v.find(rel, link)
	return p, in
}

// Of is the package of the entry at rel in a tree of files, and the directory of the dependency tree that it is in. roots are the git
// dirs of the tree of files, whichever of the two that is. A directory is where a file right below it would be. What git keeps in a git
// dir is where that dir is: no branch is a package, whatever its name is. rootd and depcheck both go by this alone, so what is a changed
// file of a dependency tree for one is one for the other (#35).
func (v Venvs) Of(roots controlpaths.Roots, rel string, dir, link bool) (p Package, tree string, in bool) {
	if at, rest := roots.InGit(rel); gitdir.IsGits(rest) {
		return v.find(path.Join(at, "HEAD"), false)
	}
	if dir {
		return v.find(rel+"/x", false)
	}
	return v.find(rel, link)
}

func (v Venvs) find(rel string, link bool) (p Package, tree string, in bool) {
	names := strings.Split(rel, "/")
	file := len(names) - 1 // the names before it are directories
	if git := slices.Index(names[:file], ".git"); git >= 0 {
		file, link = git, false
	}
	eco, at, site := "", 0, 0 // the tree, and how many names lead to it and to its site-packages/
	if v["."] {
		eco = "python"
	}
	end := -1 // of rel up to name
	for i, name := range names {
		if i == file && !link {
			break
		}
		end += 1 + len(name)
		switch {
		case name == "node_modules":
			eco, at = "npm", i+1
		case eco == "npm" || eco == "go" || site > 0:
		case name == "vendor":
			eco, at = "go", i+1
		default:
			if eco == "python" && name == "site-packages" && i < file { // a link in its place is the venv's own
				site = i + 1
			}
			if v[rel[:end]] {
				eco, at = "python", i+1
			}
		}
	}
	from, n := at, 0 // the names of the package: none for the tree itself
	switch dirs := file - at; eco {
	case "":
		return Package{}, "", false
	case "npm":
		if n = 1; dirs > 0 && strings.HasPrefix(names[at], "@") {
			n = 2
		}
		if dirs < n && !(link && dirs == n-1) {
			n = 0
		}
	case "go":
		n = max(0, min(dirs, 3))
		if vendor := slices.Index(names[at:at+n], "vendor"); vendor >= 0 {
			n = vendor
		}
	case "python":
		if from = site; site > 0 && file > site {
			n = 1
		}
	}
	p, tree = Package{Eco: eco, Name: ".", Dir: ".", Loose: eco == "python" && site == 0}, "."
	if at > 0 {
		tree = strings.Join(names[:at], "/")
		p.Name, p.Dir = names[at-1], tree
	}
	if n > 0 {
		p.Name, p.Dir = strings.Join(names[from:from+n], "/"), strings.Join(names[:from+n], "/")
	}
	return p, tree, true
}

// Report is the dependency report of one review. A field that only depcheck fills in is left out if it is empty, so the count of #955
// has the form that it had without them.
type Report struct {
	V        string  `json:"v"`
	Base     string  `json:"base"` // the snapshot of the last clear, "" for the empty tree
	Snapshot string  `json:"snapshot"`
	By       string  `json:"by"`               // depcheck, or count
	Failed   string  `json:"failed,omitempty"` // why the count stands for depcheck's report: exit, timeout, size or schema
	High     []Item  `json:"high"`             // what the human has to count
	Routine  Routine `json:"routine"`
}

// Routine is the changes that are no high-risk ones, an Item without a class each: of the packages that the project names itself, and of
// all others, Count of them.
type Routine struct {
	Direct []Item `json:"direct"`
	Rest   []Item `json:"rest,omitempty"`
	Count  int64  `json:"count"`
}

// Item is one package or lockfile that changed. Its texts are in the form that a review prints (Shown).
type Item struct {
	Class   string   `json:"class,omitempty"`
	Eco     string   `json:"eco"`
	Name    string   `json:"name"`
	Version string   `json:"version,omitempty"` // in S, with its source, as internal/depcheck gives it
	From    string   `json:"from,omitempty"`    // the one of the base, if it is another
	Dir     string   `json:"dir"`               // of the package, the venv of a Python one, or the lockfile if no file of it changed
	Files   int64    `json:"files"`             // the next three together
	Added   int64    `json:"added"`
	Changed int64    `json:"changed"`
	Deleted int64    `json:"deleted"`
	Why     string   `json:"why"`
	Direct  bool     `json:"direct,omitempty"`
	Paths   []string `json:"paths,omitempty"` // of these files, sorted
}

// Shown is a text that a task wrote as a report has it and a review prints it: credentials masked, then escaped.
func Shown(s string) string { return escape.Name(secrets.Clean(s)) }

// Item is what p has in a report that reads no lockfile, with that many files and links added, changed and deleted.
func (p Package) Item(added, changed, deleted int64) Item {
	return Item{Class: Tree, Eco: p.Eco, Name: Shown(p.Name), Dir: Shown(p.Dir), Files: added + changed + deleted,
		Added: added, Changed: changed, Deleted: deleted, Why: "changed since the last review; no lockfile was read"}
}

// New is the report of a review that reads no lockfile, of the snapshot against the one at base. high is in byte order of the
// packages' directories.
func New(base, snapshot string, high []Item) *Report {
	return &Report{V: version, Base: base, Snapshot: snapshot, By: "count", High: append([]Item{}, high...), Routine: Routine{Direct: []Item{}}}
}

// File is a file or a link of a dependency tree that changed, in rootd's own list of them.
type File struct {
	Path   string // in the workspace, as a task wrote it
	Verb   string // add, change or delete
	Of     *Package
	Unsure bool // rootd had no room left to compare it: it can be as it was
}

// Count is New for the packages of files, each of which is one item, wherever in it a file is.
func Count(base, snapshot string, files []File) *Report {
	type count struct {
		of *Package
		n  [len(verbs)]int64
	}
	in := map[string]*count{} // by directory: what a venv has outside its site-packages/ is Loose, and still its own
	for _, f := range files {
		c := in[f.Of.Dir]
		if c == nil {
			c = &count{of: f.Of}
			in[f.Of.Dir] = c
		}
		c.n[slices.Index(verbs[:], f.Verb)]++
	}
	var high []Item
	for _, dir := range slices.Sorted(maps.Keys(in)) {
		c := in[dir]
		high = append(high, c.of.Item(c.n[0], c.n[1], c.n[2]))
	}
	return New(base, snapshot, high)
}

// Fail makes r, a count, the report of a check that failed: why goes into it, and one more item stands for the failure, so the number
// to type is never 0. That item is the same for every why: an attach is accepted by the report's digest, and the next try can fail in
// another way.
func (r *Report) Fail(why string) {
	r.Failed = why
	r.High = slices.Insert(r.High, 0, Item{Class: Anomaly, Name: "depcheck", Why: CheckFailed})
}

// Mismatch is how many items of r are the signs of an attack: files that don't fit their lockfile, and odd pins.
func (r *Report) Mismatch() (n int64) {
	for _, i := range r.High {
		if i.Class == Drift || i.Class == Anomaly {
			n++
		}
	}
	return n
}

// Digest is the SHA-256 of r's RFC 8785 form, in hex: a clear binds it as report.
func (r *Report) Digest() (string, error) {
	b, err := json.Marshal(r)
	if err == nil {
		b, err = jcs.Canonical(b)
	}
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}
