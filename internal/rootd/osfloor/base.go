package osfloor

import (
	"fmt"
	"slices"
	"strings"

	"agentbox/internal/rootd/gens"
)

// Package is one installed package of a base.
type Package struct {
	Arch, Version        string
	Essential, Protected bool
	Depends              []string // its Depends and Pre-Depends, one string for each comma-separated group
	Provides             []string // the names it provides
}

// Base is the dpkg state a closure changes: a host generation's or a workbench image's.
type Base struct {
	Dpkg string               // the SHA-256 of its dpkg status file, which a plan binds as baseDpkg
	Pkgs map[string][]Package // the installed packages by name, one for each architecture
}

// oneLine are the fields that hold words, which dpkg takes on the field's own line only.
var oneLine = []string{"Package", "Status", "Architecture", "Version", "Essential", "Protected", "Important"}

// ParseStatus reads a dpkg status file. It takes only the packages dpkg lists as installed, and refuses a file it can't
// read whole: a line that is no field, a field twice, one of oneLine that goes on in the next line, a Status that is not
// dpkg's three words, an installed package without a name, an architecture and a version, each one word, or one listed twice.
func ParseStatus(b []byte) (*Base, error) {
	base := &Base{Dpkg: gens.Hash(b), Pkgs: map[string][]Package{}}
	for _, st := range strings.Split(string(b), "\n\n") {
		f, last := map[string]string{}, ""
		for _, l := range strings.Split(st, "\n") {
			if l == "" {
				continue
			}
			k, v, ok := strings.Cut(l, ":")
			if l[0] == ' ' || l[0] == '\t' {
				k, v, ok = last, f[last]+"\n"+l, !slices.Contains(oneLine, last)
			} else if _, dup := f[k]; dup {
				ok = false
			}
			if !ok || k == "" {
				return nil, fmt.Errorf("dpkg status: package %q: the line %q", f["Package"], l)
			}
			last, f[k] = k, strings.TrimSpace(v)
		}
		if len(f) == 0 {
			continue // blank lines
		}
		n, s := f["Package"], strings.Fields(f["Status"])
		if len(s) != 3 {
			return nil, fmt.Errorf("dpkg status: package %q: the status %q", n, f["Status"])
		}
		if s[2] != "installed" {
			continue
		}
		p := Package{Arch: f["Architecture"], Version: f["Version"], Essential: f["Essential"] == "yes",
			Protected: f["Protected"] == "yes" || f["Important"] == "yes", // apt's older name for it, the only one e2fsprogs has
			Depends:   append(groups(f["Pre-Depends"]), groups(f["Depends"])...)}
		for _, v := range []string{n, p.Arch, p.Version} {
			if len(strings.Fields(v)) != 1 {
				return nil, fmt.Errorf("dpkg status: package %q %q %q: an installed package has a name, an architecture and a version", n, p.Arch, p.Version)
			}
		}
		for _, g := range groups(f["Provides"]) {
			p.Provides = append(p.Provides, names(g)...)
		}
		for _, q := range base.Pkgs[n] {
			if q.Arch == p.Arch {
				return nil, fmt.Errorf("dpkg status: %s:%s is installed twice", n, p.Arch)
			}
		}
		base.Pkgs[n] = append(base.Pkgs[n], p)
	}
	return base, nil
}

// Instance is the installed package name of arch, and whether there is one. dpkg keeps one package in the native slot,
// of the box's architecture or of all, so an entry of the one names an installed package of the other; arch "" is
// whichever is installed. A second architecture's package (Multi-Arch: same) is its own.
func (b *Base) Instance(name, arch string) (Package, bool) {
	ps := b.Pkgs[name]
	for _, p := range ps {
		if p.Arch == arch {
			return p, true
		}
	}
	if len(ps) == 1 && (arch == "" || arch == "all" || ps[0].Arch == "all") {
		return ps[0], true
	}
	return Package{}, false
}

// groups splits a dependency field into its groups, each with single spaces.
func groups(dep string) []string {
	var gs []string
	for _, g := range strings.Split(dep, ",") {
		if g = strings.Join(strings.Fields(g), " "); g != "" {
			gs = append(gs, g)
		}
	}
	return gs
}

// names are the packages a dependency group names, one for each of its alternatives.
func names(group string) []string {
	var ns []string
	for _, a := range strings.Split(group, "|") {
		a = strings.TrimSpace(a)
		if i := strings.IndexAny(a+" ", " :([<"); i > 0 { // before a version, an :any, an architecture or a profile
			ns = append(ns, a[:i])
		}
	}
	return ns
}
