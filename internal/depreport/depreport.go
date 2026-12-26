// Package depreport is the report of the installed packages that changed in a workspace since the last review of it
// (ARCHITECTURE.md §7 "Dependency report", #955), and says which package a file belongs to. It goes by the file's path, which a
// task wrote: it walks nothing and reads no file.
package depreport

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"agentbox/internal/escape"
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
		installed := eco != "" && (eco != "python" || site > 0)
		switch {
		case name == "node_modules":
			eco, at = "npm", i+1
		case installed:
		case name == "vendor":
			eco, at = "go", i+1
		case eco == "python" && name == "site-packages":
			if i < file { // a link in its place is the venv's own
				site = i + 1
			}
		case v[rel[:end]]:
			eco, at = "python", i+1
		}
	}
	from, n := at, 0 // the names of the package: none for the tree itself
	switch dirs := file - at; eco {
	case "":
		return Package{}, false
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
	p := Package{Eco: eco, Name: ".", Dir: ".", Loose: eco == "python" && site == 0}
	if n > 0 {
		p.Name, p.Dir = strings.Join(names[from:from+n], "/"), strings.Join(names[:from+n], "/")
	} else if at > 0 {
		p.Name, p.Dir = names[at-1], strings.Join(names[:at], "/")
	}
	return p, true
}

// Report is the dependency report of one review. Its zero values are left in, so that one report has one form.
type Report struct {
	V        string  `json:"v"`
	Base     string  `json:"base"` // the snapshot of the last clear, "" for the empty tree
	Snapshot string  `json:"snapshot"`
	By       string  `json:"by"`
	High     []Item  `json:"high"` // what the human has to count
	Routine  Routine `json:"routine"`
}

// Routine is the changes that are no high-risk ones: none, until #35 reads lockfiles.
type Routine struct {
	Direct []Item `json:"direct"`
	Count  int64  `json:"count"`
}

// Item is one package that changed. Name and Dir are in the form that a review prints: credentials masked, then escaped.
type Item struct {
	Class   string `json:"class"`
	Eco     string `json:"eco"`
	Name    string `json:"name"`
	Dir     string `json:"dir"`
	Files   int64  `json:"files"` // the next three together
	Added   int64  `json:"added"`
	Changed int64  `json:"changed"`
	Deleted int64  `json:"deleted"`
	Why     string `json:"why"`
}

// Item is what p has in a report that reads no lockfile, with that many files and links added, changed and deleted.
func (p Package) Item(added, changed, deleted int64) Item {
	shown := func(s string) string { return escape.Name(secrets.Clean(s)) }
	return Item{Class: "tree", Eco: p.Eco, Name: shown(p.Name), Dir: shown(p.Dir), Files: added + changed + deleted,
		Added: added, Changed: changed, Deleted: deleted, Why: "changed since the last review; no lockfile was read"}
}

// New is the report of a review that reads no lockfile, of the snapshot against the one at base. high is in byte order of the
// packages' directories.
func New(base, snapshot string, high []Item) *Report {
	return &Report{V: "agentbox-depreport/v1", Base: base, Snapshot: snapshot, By: "count", High: append([]Item{}, high...), Routine: Routine{Direct: []Item{}}}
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
