package osfloor

import (
	"regexp"
	"slices"

	"agentbox/internal/ops"
	"agentbox/internal/rootd/osplan"
)

// Rule is the rule of the signed update delta (§3.3 Updates) that allows one entry of an os.update closure.
type Rule string

const (
	NoRule Rule = ""  // none does: the closure waits for a signature
	RuleA  Rule = "a" // an upgrade of an installed package
	RuleB  Rule = "b" // a new package that a kernel of an installed flavor or an upgrade under a needs
	RuleC  Rule = "c" // the removal of a kernel older than the two newest
)

// reKernel is a package of one kernel build: linux-<what>-<abi>, or linux-<what>-<abi>-<flavor>.
var reKernel = regexp.MustCompile(`^linux-([a-z0-9][a-z0-9.-]*)-([0-9]+\.[0-9]+\.[0-9]+-[0-9]+)(?:-([a-z][a-z0-9-]*))?$`)

// kernel splits the name of a package of one kernel build: what it is, its ABI and its flavor, "" for the packages every
// flavor shares, such as linux-headers-<abi>. abi is "" for any other name.
func kernel(name string) (what, abi, flavor string) {
	if m := reKernel.FindStringSubmatch(name); m != nil {
		return m[1], m[2], m[3]
	}
	return "", "", ""
}

// kernels are the ABIs of each flavor's kernel images in base, newest first.
func (b *Base) kernels() map[string][]string {
	ks := map[string][]string{}
	for n := range b.Pkgs {
		if what, abi, flavor := kernel(n); (what == "image" || what == "image-unsigned") && flavor != "" && !slices.Contains(ks[flavor], abi) {
			ks[flavor] = append(ks[flavor], abi)
		}
	}
	for _, abis := range ks {
		slices.SortFunc(abis, func(a, b string) int { return osplan.CompareVersions(b, a) })
	}
	return ks
}

// OldKernels are the packages of base's old kernels, sorted: what rule (c) lets an os.update remove. Each flavor keeps
// its two newest kernel images' ABIs, and every package of an older ABI of it goes. A package every flavor shares goes
// once its ABI is old for a flavor and kept for none.
func OldKernels(base *Base) []string {
	ks := base.kernels()
	keep, old := map[string]bool{}, map[string]bool{}
	for _, abis := range ks {
		for i, abi := range abis {
			if i < 2 {
				keep[abi] = true
			} else {
				old[abi] = true
			}
		}
	}
	var names []string
	for n := range base.Pkgs {
		_, abi, flavor := kernel(n)
		if abis := ks[flavor]; flavor == "" && old[abi] && !keep[abi] || len(abis) > 2 && osplan.CompareVersions(abi, abis[1]) < 0 {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return names
}

// InDelta is the rule that allows each entry of closure p on base, in p's order (§3.3 Updates):
//
//	(a) an upgrade of an installed package, protected ones included;
//	(b) a new package of a kernel build of an installed flavor, or one that a new dependency group of a package upgraded
//	    under (a) names, where the installed version has no such group and base has nothing it names;
//	(c) the removal of one of OldKernels.
//
// (a) and (b) take only the three Ubuntu pockets: never Tailscale's repository or a test box's origins. idx is the
// snapshot p was planned on, which has each new version's Depends; a version it can't read allows nothing.
func InDelta(p *osplan.Plan, base *Base, idx *osplan.Index) []Rule {
	rules := make([]Rule, len(p.Entries))
	ks, olds := base.kernels(), OldKernels(base)
	abis, needed := map[string]bool{}, map[string]bool{} // the kernels p and base have, and the names (a)'s upgrades newly need
	for _, l := range ks {
		for _, abi := range l {
			abis[abi] = true
		}
	}
	provided := map[string]bool{}
	for n, ps := range base.Pkgs {
		provided[n] = true
		for _, q := range ps {
			for _, v := range q.Provides {
				provided[v] = true
			}
		}
	}
	for i, e := range p.Entries {
		old, was := base.Instance(e.Package, e.Arch)
		switch {
		case e.Op == "Remv":
			if slices.Contains(olds, e.Package) {
				rules[i] = RuleC
			}
		case e.Op != "Inst" || !ubuntu(e):
		case was && osplan.CompareVersions(e.Version, old.Version) > 0:
			rules[i] = RuleA
			for _, g := range newGroups(e, old, idx) {
				if ns := names(g); !slices.ContainsFunc(ns, func(n string) bool { return provided[n] }) {
					for _, n := range ns {
						needed[n] = true
					}
				}
			}
		case !was:
			if what, abi, flavor := kernel(e.Package); what == "image" && ks[flavor] != nil {
				abis[abi] = true
			}
		}
	}
	for i, e := range p.Entries {
		if _, was := base.Instance(e.Package, e.Arch); e.Op != "Inst" || was || !ubuntu(e) {
			continue
		}
		_, abi, flavor := kernel(e.Package)
		if abi != "" && (ks[flavor] != nil || flavor == "" && abis[abi]) || needed[e.Package] {
			rules[i] = RuleB
		}
	}
	return rules
}

// ubuntu reports whether e comes from one of the Ubuntu pockets the delta takes, signed by the archive key.
func ubuntu(e osplan.Entry) bool {
	return slices.ContainsFunc(ops.Origins, func(o ops.Origin) bool {
		return o.Key == ops.UbuntuArchiveKey && o.Key == e.Key && o.Suite == e.Suite
	})
}

// newGroups are the dependency groups of e's version that old, the installed one, doesn't have.
func newGroups(e osplan.Entry, old Package, idx *osplan.Index) []string {
	vs := idx.Lookup(e.Package, e.Version, e.Arch)
	if len(vs) == 0 {
		return nil
	}
	st, err := idx.Stanza(vs[0])
	if err != nil {
		return nil
	}
	return slices.DeleteFunc(append(groups(st.PreDepends), groups(st.Depends)...), func(g string) bool { return slices.Contains(old.Depends, g) })
}
